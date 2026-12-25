"""
scanners/cloudtrail_scanner.py - Security Check 6: CloudTrail Logging.

Verifies that at least one AWS CloudTrail trail exists and is actively logging
API events in the configured region (or as a multi-region trail).
"""

from typing import List, Optional

import boto3

import config
from models import Finding


def check_cloudtrail_logging(
    session: boto3.Session,
    region: Optional[str] = None,
) -> List[Finding]:
    """
    Check 6: Detect when CloudTrail is not configured or not actively logging.
    """
    target_region = region or session.region_name or config.DEFAULT_REGION
    ct_client = session.client("cloudtrail", region_name=target_region)

    trails = ct_client.describe_trails(includeShadowTrails=True).get("trailList", [])

    if not trails:
        return [
            Finding(
                check_id="CHECK_6_CLOUDTRAIL_OFF",
                service="CloudTrail",
                resource_id="account-trails",
                region=target_region,
                severity="High",
                title="No CloudTrail trail is configured",
                risk_explanation=(
                    "Without CloudTrail, AWS does not keep an audit log of who created, "
                    "changed, or deleted resources. If an attack happens, you will not "
                    "be able to trace what actions were taken."
                ),
                remediation_steps=(
                    "1. Open the AWS CloudTrail Console -> 'Trails'.\n"
                    "2. Click 'Create trail' and enable a multi-region trail.\n"
                    "3. Send logs to a dedicated, private S3 bucket.\n"
                    "4. Enable log file validation for extra tamper protection."
                ),
                auto_fixable=False,
                details={"trail_count": 0, "logging_trails": 0},
            )
        ]

    logging_trails = 0
    for trail in trails:
        trail_id = trail.get("TrailARN") or trail.get("Name")
        status = ct_client.get_trail_status(Name=trail_id)
        if status.get("IsLogging", False):
            logging_trails += 1

    if logging_trails > 0:
        return []

    trail_names = [t.get("Name", "unknown") for t in trails]
    return [
        Finding(
            check_id="CHECK_6_CLOUDTRAIL_OFF",
            service="CloudTrail",
            resource_id=", ".join(trail_names),
            region=target_region,
            severity="High",
            title="CloudTrail exists but logging is turned off",
            risk_explanation=(
                "Although one or more CloudTrail trails exist, none of them are "
                "currently recording API events. Security changes and suspicious logins "
                "will go unrecorded until logging is re-enabled."
            ),
            remediation_steps=(
                "1. Open the AWS CloudTrail Console -> 'Trails'.\n"
                f"2. Select your trail ({', '.join(trail_names)}).\n"
                "3. Click 'Start logging' to resume recording AWS API activity.\n"
                "4. Verify that the trail covers all regions."
            ),
            auto_fixable=False,
            details={
                "trail_count": len(trails),
                "logging_trails": 0,
                "trail_names": trail_names,
            },
        )
    ]
