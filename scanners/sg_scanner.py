"""
scanners/sg_scanner.py - Security Check 2: Security Groups with Open SSH/RDP.

Checks EC2 security groups for inbound rules that allow:
- Port 22 (SSH) or Port 3389 (RDP), or a port range covering them
- From anywhere on the internet: 0.0.0.0/0 (IPv4) or ::/0 (IPv6)

Supports Auto-Fix (revoking only the offending public SSH/RDP ingress rules).
"""

from typing import Any, Dict, List, Optional, Tuple

import boto3

import config
from models import Finding

PUBLIC_IPV4 = "0.0.0.0/0"
PUBLIC_IPV6 = "::/0"


def _matching_risky_ports(permission: Dict[str, Any]) -> List[Tuple[int, str]]:
    """
    Return risky (port, name) pairs covered by an inbound security group rule.
    Checks TCP rules and 'all traffic' (-1) rules.
    """
    protocol = str(permission.get("IpProtocol", "")).lower()
    if protocol not in ("tcp", "-1"):
        return []

    if protocol == "-1":
        return list(config.RISKY_PORTS.items())

    from_port = permission.get("FromPort")
    to_port = permission.get("ToPort")
    if from_port is None or to_port is None:
        return []

    matched = []
    for port, name in config.RISKY_PORTS.items():
        if from_port <= port <= to_port:
            matched.append((port, name))
    return matched


def _is_exact_single_risky_port(permission: Dict[str, Any]) -> bool:
    """
    Return True ONLY when a rule targets a single risky port (exactly 22 or 3389).
    Wide rules like 0-65535 or '-1' return False so auto-fix never breaks unrelated ports.
    """
    protocol = str(permission.get("IpProtocol", "")).lower()
    if protocol != "tcp":
        return False
    from_port = permission.get("FromPort")
    to_port = permission.get("ToPort")
    return from_port == to_port and from_port in config.RISKY_PORTS


def check_open_ssh_rdp_security_groups(
    session: boto3.Session,
    region: Optional[str] = None,
) -> List[Finding]:
    """
    Check 2: Detect security groups allowing SSH (22) or RDP (3389)
    from 0.0.0.0/0 or ::/0.
    """
    target_region = region or session.region_name or config.DEFAULT_REGION
    ec2_client = session.client("ec2", region_name=target_region)
    findings: List[Finding] = []

    paginator = ec2_client.get_paginator("describe_security_groups")

    for page in paginator.paginate():
        for sg in page.get("SecurityGroups", []):
            group_id = sg["GroupId"]
            group_name = sg.get("GroupName", "")

            exact_offending_permissions: List[Dict[str, Any]] = []
            wide_range_rules: List[Dict[str, Any]] = []
            exposed_summary: List[str] = []

            for permission in sg.get("IpPermissions", []):
                risky_ports = _matching_risky_ports(permission)
                if not risky_ports:
                    continue

                public_ipv4 = [
                    r for r in permission.get("IpRanges", [])
                    if r.get("CidrIp") == PUBLIC_IPV4
                ]
                public_ipv6 = [
                    r for r in permission.get("Ipv6Ranges", [])
                    if r.get("CidrIpv6") == PUBLIC_IPV6
                ]

                if not public_ipv4 and not public_ipv6:
                    continue

                port_labels = "/".join(f"{name} ({port})" for port, name in risky_ports)
                cidrs = []
                if public_ipv4:
                    cidrs.append(PUBLIC_IPV4)
                if public_ipv6:
                    cidrs.append(PUBLIC_IPV6)
                exposed_summary.append(f"{port_labels} from {', '.join(cidrs)}")

                # Build a minimal revoke dictionary containing ONLY the public CIDR(s)
                minimal_rule: Dict[str, Any] = {
                    "IpProtocol": permission["IpProtocol"],
                }
                if "FromPort" in permission:
                    minimal_rule["FromPort"] = permission["FromPort"]
                if "ToPort" in permission:
                    minimal_rule["ToPort"] = permission["ToPort"]
                if public_ipv4:
                    minimal_rule["IpRanges"] = [{"CidrIp": PUBLIC_IPV4}]
                if public_ipv6:
                    minimal_rule["Ipv6Ranges"] = [{"CidrIpv6": PUBLIC_IPV6}]

                if _is_exact_single_risky_port(permission):
                    exact_offending_permissions.append(minimal_rule)
                else:
                    wide_range_rules.append(minimal_rule)

            if not exact_offending_permissions and not wide_range_rules:
                continue

            findings.append(
                Finding(
                    check_id="CHECK_2_OPEN_SSH_RDP",
                    service="EC2",
                    resource_id=group_id,
                    region=target_region,
                    severity="Critical",
                    title=f"Security group allows {'; '.join(exposed_summary)}",
                    risk_explanation=(
                        "Allowing SSH (port 22) or RDP (port 3389) from the entire "
                        "internet lets automated attackers scan and attempt brute-force "
                        "or exploit attacks against your servers around the clock."
                    ),
                    remediation_steps=(
                        f"1. Open the AWS EC2 Console -> 'Security Groups' -> '{group_id}'.\n"
                        "2. Click the 'Inbound rules' tab and select 'Edit inbound rules'.\n"
                        "3. Delete rules allowing SSH (22) or RDP (3389) from 0.0.0.0/0 or ::/0.\n"
                        "4. Restrict access to your trusted IP (/32), VPN range, or AWS SSM Session Manager."
                    ),
                    auto_fixable=True,
                    details={
                        "group_id": group_id,
                        "group_name": group_name,
                        "offending_permissions": exact_offending_permissions,
                        "wide_range_rules": wide_range_rules,
                    },
                )
            )

    return findings
