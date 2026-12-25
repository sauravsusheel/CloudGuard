"""
remediation/s3_remediation.py - Safe Auto-Fix for Check 1 (S3 Public Access).

What this fix does:
- Enables all 4 S3 Block Public Access flags on the affected bucket.
- Does NOT delete objects or erase bucket policies.

Safety rules:
- dry_run=True by default (no AWS changes).
- Requires confirmed=True when dry_run=False.
- Logs previous and new settings to SQLite every time.
"""

from pathlib import Path
from typing import Dict, Optional

import boto3
from botocore.exceptions import ClientError

from database.db import mark_finding_fixed
from models import Finding, RemediationResult
from remediation.logger import record_remediation_action
from scanners.s3_scanner import BPA_FLAGS

BLOCK_ALL_PUBLIC_ACCESS: Dict[str, bool] = {flag: True for flag in BPA_FLAGS}


def _read_current_bpa(s3_client, bucket_name: str) -> Dict[str, bool]:
    """Fetch the bucket's current Block Public Access flags from AWS."""
    try:
        response = s3_client.get_public_access_block(Bucket=bucket_name)
        config = response.get("PublicAccessBlockConfiguration", {})
        return {flag: bool(config.get(flag, False)) for flag in BPA_FLAGS}
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchPublicAccessBlockConfiguration":
            return {flag: False for flag in BPA_FLAGS}
        raise


def fix_s3_public_access(
    finding: Finding,
    session: Optional[boto3.Session] = None,
    dry_run: bool = True,
    confirmed: bool = False,
    demo_mode: bool = False,
    db_path: Optional[Path] = None,
) -> RemediationResult:
    """
    Enable all 4 Block Public Access settings on an S3 bucket.
    """
    bucket_name = finding.details.get("bucket_name") or finding.resource_id
    action = "enable_s3_block_public_access"

    # Determine current setting safely without modifying anything
    s3_client = None
    if demo_mode or session is None:
        previous_bpa = dict(
            finding.details.get(
                "public_access_block",
                {flag: False for flag in BPA_FLAGS},
            )
        )
    else:
        s3_client = session.client("s3", region_name=finding.region)
        previous_bpa = _read_current_bpa(s3_client, bucket_name)

    new_bpa = dict(BLOCK_ALL_PUBLIC_ACCESS)

    # 1. Dry-run preview (default)
    if dry_run:
        result = RemediationResult(
            resource_id=bucket_name,
            service="S3",
            region=finding.region,
            action=action,
            dry_run=True,
            status="preview",
            previous_setting={"public_access_block": previous_bpa},
            new_setting={"public_access_block": new_bpa},
            message=(
                f"[DRY-RUN] Would enable all 4 Block Public Access flags on "
                f"S3 bucket '{bucket_name}'. No changes were made."
            ),
        )
        record_remediation_action(result, finding_id=finding.db_id, db_path=db_path)
        return result

    # 2. Explicit confirmation required before applying any real/demo change
    if not confirmed:
        result = RemediationResult(
            resource_id=bucket_name,
            service="S3",
            region=finding.region,
            action=action,
            dry_run=False,
            status="skipped",
            previous_setting={"public_access_block": previous_bpa},
            new_setting={"public_access_block": previous_bpa},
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
            resource_id=bucket_name,
            service="S3",
            region=finding.region,
            action=action,
            dry_run=False,
            status="applied",
            previous_setting={"public_access_block": previous_bpa},
            new_setting={"public_access_block": new_bpa},
            message=(
                f"[DEMO] Enabled all 4 Block Public Access flags on "
                f"'{bucket_name}' (simulated — AWS was not called)."
            ),
        )
        record_remediation_action(result, finding_id=finding.db_id, db_path=db_path)
        return result

    # 4. Live AWS remediation
    if s3_client is None:
        result = RemediationResult(
            resource_id=bucket_name,
            service="S3",
            region=finding.region,
            action=action,
            dry_run=False,
            status="failed",
            previous_setting={"public_access_block": previous_bpa},
            new_setting={"public_access_block": previous_bpa},
            message="No boto3 AWS session provided for live remediation.",
        )
        record_remediation_action(result, finding_id=finding.db_id, db_path=db_path)
        return result

    try:
        s3_client.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration=new_bpa,
        )
        if finding.db_id is not None:
            mark_finding_fixed(finding.db_id, db_path=db_path)
        finding.status = "fixed"
        result = RemediationResult(
            resource_id=bucket_name,
            service="S3",
            region=finding.region,
            action=action,
            dry_run=False,
            status="applied",
            previous_setting={"public_access_block": previous_bpa},
            new_setting={"public_access_block": new_bpa},
            message=f"Enabled all 4 Block Public Access flags on S3 bucket '{bucket_name}'.",
        )
    except ClientError as exc:
        result = RemediationResult(
            resource_id=bucket_name,
            service="S3",
            region=finding.region,
            action=action,
            dry_run=False,
            status="failed",
            previous_setting={"public_access_block": previous_bpa},
            new_setting={"public_access_block": previous_bpa},
            message=f"AWS API error: {exc}",
        )

    record_remediation_action(result, finding_id=finding.db_id, db_path=db_path)
    return result
