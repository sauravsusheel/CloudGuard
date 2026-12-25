"""
scanners/ebs_scanner.py - Security Check 7: Unencrypted EBS Volumes.

Scans all EC2 EBS volumes in the configured region and flags any volume
that does not have encryption at rest enabled.
"""

from typing import List, Optional

import boto3

import config
from models import Finding


def check_unencrypted_ebs_volumes(
    session: boto3.Session,
    region: Optional[str] = None,
) -> List[Finding]:
    """
    Check 7: Detect EBS volumes where Encrypted is False.
    """
    target_region = region or session.region_name or config.DEFAULT_REGION
    ec2_client = session.client("ec2", region_name=target_region)
    findings: List[Finding] = []

    paginator = ec2_client.get_paginator("describe_volumes")
    for page in paginator.paginate():
        for volume in page.get("Volumes", []):
            if volume.get("Encrypted", False):
                continue

            volume_id = volume["VolumeId"]
            size_gb = volume.get("Size", 0)
            state = volume.get("State", "unknown")

            findings.append(
                Finding(
                    check_id="CHECK_7_UNENCRYPTED_EBS",
                    service="EBS",
                    resource_id=volume_id,
                    region=target_region,
                    severity="Medium",
                    title=f"EBS volume '{volume_id}' ({size_gb} GiB) is not encrypted",
                    risk_explanation=(
                        "Data written to an unencrypted EBS volume—and any snapshots "
                        "made from it—is stored without encryption keys. Encrypting "
                        "volumes protects sensitive files at rest and supports compliance."
                    ),
                    remediation_steps=(
                        f"1. In the EC2 Console, create a snapshot of '{volume_id}'.\n"
                        "2. Copy the snapshot and turn on 'Encrypt this snapshot' using KMS.\n"
                        "3. Create a new encrypted volume from that copied snapshot.\n"
                        "4. Replace the old volume and enable EBS encryption by default in this region."
                    ),
                    auto_fixable=False,
                    details={
                        "volume_id": volume_id,
                        "size_gb": size_gb,
                        "state": state,
                        "availability_zone": volume.get("AvailabilityZone", ""),
                    },
                )
            )

    return findings
