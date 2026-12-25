"""
remediation/sg_remediation.py - Safe Auto-Fix for Check 2 (Open SSH/RDP SGs).

What this fix does:
- Revokes ONLY the exact inbound rule(s) allowing TCP port 22 (SSH) or 3389 (RDP)
  from 0.0.0.0/0 or ::/0.
- Leaves all other rules (such as internal CIDRs like 10.0.0.0/8 or port 443) untouched.
- If a rule covers a wide port range (e.g., 0-65535), skips auto-fix safely and
  asks you to fix it manually so unrelated traffic is never broken.

Safety rules:
- dry_run=True by default (no AWS changes).
- Requires confirmed=True when dry_run=False.
- Logs previous and new settings to SQLite every time.
"""

from pathlib import Path
from typing import Any, Dict, List, Optional

import boto3
from botocore.exceptions import ClientError

from database.db import mark_finding_fixed
from models import Finding, RemediationResult
from remediation.logger import record_remediation_action


def fix_open_ssh_rdp(
    finding: Finding,
    session: Optional[boto3.Session] = None,
    dry_run: bool = True,
    confirmed: bool = False,
    demo_mode: bool = False,
    db_path: Optional[Path] = None,
) -> RemediationResult:
    """
    Revoke exact public SSH (22) / RDP (3389) ingress rules from a security group.
    """
    group_id = finding.details.get("group_id") or finding.resource_id
    action = "revoke_public_ssh_rdp_ingress"

    offending: List[Dict[str, Any]] = list(
        finding.details.get("offending_permissions", [])
    )
    wide_rules: List[Dict[str, Any]] = list(
        finding.details.get("wide_range_rules", [])
    )

    # Guardrail: do not blindly revoke broad rules like 0-65535 or all-traffic (-1)
    if not offending and wide_rules:
        result = RemediationResult(
            resource_id=group_id,
            service="EC2",
            region=finding.region,
            action=action,
            dry_run=dry_run,
            status="skipped",
            previous_setting={"wide_range_rules": wide_rules},
            new_setting={"wide_range_rules": wide_rules},
            message=(
                "Skipped auto-fix: this security group uses a wide port range rule "
                "(not strictly port 22 or 3389). Please narrow or replace it manually "
                "so unrelated services are not interrupted."
            ),
        )
        record_remediation_action(result, finding_id=finding.db_id, db_path=db_path)
        return result

    if not offending:
        result = RemediationResult(
            resource_id=group_id,
            service="EC2",
            region=finding.region,
            action=action,
            dry_run=dry_run,
            status="skipped",
            previous_setting={"offending_permissions": []},
            new_setting={"offending_permissions": []},
            message="No exact public SSH/RDP rules found to revoke.",
        )
        record_remediation_action(result, finding_id=finding.db_id, db_path=db_path)
        return result

    previous_state = {"revoked_ingress_rules": offending}
    new_state = {"revoked_ingress_rules": [], "status": "public SSH/RDP rules removed"}

    # 1. Dry-run preview (default)
    if dry_run:
        result = RemediationResult(
            resource_id=group_id,
            service="EC2",
            region=finding.region,
            action=action,
            dry_run=True,
            status="preview",
            previous_setting=previous_state,
            new_setting=new_state,
            message=(
                f"[DRY-RUN] Would revoke {len(offending)} public SSH/RDP ingress "
                f"rule(s) on security group '{group_id}'. No changes were made."
            ),
        )
        record_remediation_action(result, finding_id=finding.db_id, db_path=db_path)
        return result

    # 2. Explicit confirmation required before applying any change
    if not confirmed:
        result = RemediationResult(
            resource_id=group_id,
            service="EC2",
            region=finding.region,
            action=action,
            dry_run=False,
            status="skipped",
            previous_setting=previous_state,
            new_setting=previous_state,
            message="Confirmation required before applying changes. Action skipped.",
        )
        record_remediation_action(result, finding_id=finding.db_id, db_path=db_path)
        return result

    # 3. Demo mode simulation
    if demo_mode:
        if finding.db_id is not None:
            mark_finding_fixed(finding.db_id, db_path=db_path)
        finding.status = "fixed"
        result = RemediationResult(
            resource_id=group_id,
            service="EC2",
            region=finding.region,
            action=action,
            dry_run=False,
            status="applied",
            previous_setting=previous_state,
            new_setting=new_state,
            message=(
                f"[DEMO] Revoked {len(offending)} public SSH/RDP rule(s) from "
                f"'{group_id}' (simulated — AWS was not called)."
            ),
        )
        record_remediation_action(result, finding_id=finding.db_id, db_path=db_path)
        return result

    # 4. Live AWS remediation
    if session is None:
        result = RemediationResult(
            resource_id=group_id,
            service="EC2",
            region=finding.region,
            action=action,
            dry_run=False,
            status="failed",
            previous_setting=previous_state,
            new_setting=previous_state,
            message="No boto3 AWS session provided for live remediation.",
        )
        record_remediation_action(result, finding_id=finding.db_id, db_path=db_path)
        return result

    try:
        ec2_client = session.client("ec2", region_name=finding.region)
        ec2_client.revoke_security_group_ingress(
            GroupId=group_id,
            IpPermissions=offending,
        )
        if finding.db_id is not None:
            mark_finding_fixed(finding.db_id, db_path=db_path)
        finding.status = "fixed"
        result = RemediationResult(
            resource_id=group_id,
            service="EC2",
            region=finding.region,
            action=action,
            dry_run=False,
            status="applied",
            previous_setting=previous_state,
            new_setting=new_state,
            message=(
                f"Revoked {len(offending)} public SSH/RDP ingress rule(s) from "
                f"security group '{group_id}'."
            ),
        )
    except ClientError as exc:
        result = RemediationResult(
            resource_id=group_id,
            service="EC2",
            region=finding.region,
            action=action,
            dry_run=False,
            status="failed",
            previous_setting=previous_state,
            new_setting=previous_state,
            message=f"AWS API error: {exc}",
        )

    record_remediation_action(result, finding_id=finding.db_id, db_path=db_path)
    return result
