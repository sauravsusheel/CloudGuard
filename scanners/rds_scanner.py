"""
scanners/rds_scanner.py - Security Check 8: Publicly Accessible RDS Instances.

Checks all RDS database instances in the configured region and flags any
instance where PubliclyAccessible is set to True.
"""

from typing import List, Optional

import boto3

import config
from models import Finding


def check_public_rds_instances(
    session: boto3.Session,
    region: Optional[str] = None,
) -> List[Finding]:
    """
    Check 8: Detect RDS database instances marked as PubliclyAccessible=True.
    """
    target_region = region or session.region_name or config.DEFAULT_REGION
    rds_client = session.client("rds", region_name=target_region)
    findings: List[Finding] = []

    paginator = rds_client.get_paginator("describe_db_instances")
    for page in paginator.paginate():
        for db in page.get("DBInstances", []):
            if not db.get("PubliclyAccessible", False):
                continue

            db_id = db["DBInstanceIdentifier"]
            engine = db.get("Engine", "database")

            findings.append(
                Finding(
                    check_id="CHECK_8_PUBLIC_RDS",
                    service="RDS",
                    resource_id=db_id,
                    region=target_region,
                    severity="Critical",
                    title=f"RDS instance '{db_id}' ({engine}) is publicly accessible",
                    risk_explanation=(
                        "This database is assigned a public IP address and can be reached "
                        "from outside your private VPC if firewall rules allow it. "
                        "Databases should stay private so attackers cannot directly target them."
                    ),
                    remediation_steps=(
                        f"1. Open the AWS RDS Console -> 'Databases' -> '{db_id}'.\n"
                        "2. Click 'Modify'.\n"
                        "3. Under 'Connectivity' -> 'Additional configuration', select 'Not publicly accessible'.\n"
                        "4. Confirm the DB sits in private subnets and allows only your app's security group."
                    ),
                    auto_fixable=False,
                    details={
                        "db_instance_identifier": db_id,
                        "engine": engine,
                    },
                )
            )

    return findings
