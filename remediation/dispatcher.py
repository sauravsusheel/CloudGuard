"""
remediation/dispatcher.py - Single safe entry point for Auto-Fix remediation.

Strictly allows auto-fix ONLY for Checks 1 and 2:
- CHECK_1_S3_PUBLIC
- CHECK_2_OPEN_SSH_RDP

Also refreshes the parent scan's security score in SQLite after a successful fix.
"""

from pathlib import Path
from typing import Optional

import boto3

import config
from database.db import get_findings_for_scan, update_scan_score
from models import Finding, RemediationResult
from remediation.s3_remediation import fix_s3_public_access
from remediation.sg_remediation import fix_open_ssh_rdp
from reports.score import calculate_security_score, count_open_by_severity
from scanners.aws_session import create_aws_session


def apply_remediation(
    finding: Finding,
    dry_run: bool = True,
    confirmed: bool = False,
    demo_mode: bool = True,
    profile_name: Optional[str] = None,
    session: Optional[boto3.Session] = None,
    scan_id: Optional[int] = None,
    db_path: Optional[Path] = None,
) -> RemediationResult:
    """
    Run a dry-run preview or confirmed auto-fix for a supported finding.
    Raises ValueError if the finding does not belong to Check 1 or Check 2.
    """
    if finding.check_id not in config.AUTO_FIXABLE_CHECKS:
        raise ValueError(
            f"Auto-fix is only supported for Checks 1 and 2 (S3 and Security Groups), "
            f"not '{finding.check_id}'."
        )

    aws_session = session
    if not demo_mode and not dry_run and aws_session is None:
        aws_session = create_aws_session(
            profile_name=profile_name,
            region_name=finding.region,
        )

    if finding.check_id == "CHECK_1_S3_PUBLIC":
        result = fix_s3_public_access(
            finding=finding,
            session=aws_session,
            dry_run=dry_run,
            confirmed=confirmed,
            demo_mode=demo_mode,
            db_path=db_path,
        )
    else:
        result = fix_open_ssh_rdp(
            finding=finding,
            session=aws_session,
            dry_run=dry_run,
            confirmed=confirmed,
            demo_mode=demo_mode,
            db_path=db_path,
        )

    # Refresh the scan's saved score after a finding is fixed
    if result.status == "applied" and scan_id is not None:
        updated_findings = get_findings_for_scan(scan_id, db_path=db_path)
        new_score = calculate_security_score(updated_findings)
        open_counts = count_open_by_severity(updated_findings)
        update_scan_score(scan_id, new_score, open_counts, db_path=db_path)

    return result
