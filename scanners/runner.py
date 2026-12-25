"""
scanners/runner.py - Coordinates all 8 CloudGuard security checks.

Supports:
- Demo Mode (mock findings, no AWS account required)
- Live AWS Mode (runs all 8 read-only checks via your AWS CLI profile)
"""

from pathlib import Path
from typing import Callable, List, Optional, Tuple

import boto3

import config
from database.db import save_scan, utc_now_iso
from models import Finding, ScanResult
from reports.score import calculate_security_score
from scanners.aws_session import create_aws_session
from scanners.cloudtrail_scanner import check_cloudtrail_logging
from scanners.demo_data import get_demo_findings
from scanners.ebs_scanner import check_unencrypted_ebs_volumes
from scanners.iam_scanner import (
    check_iam_users_without_mfa,
    check_old_iam_access_keys,
    check_root_account_mfa,
)
from scanners.rds_scanner import check_public_rds_instances
from scanners.s3_scanner import check_s3_public_access
from scanners.sg_scanner import check_open_ssh_rdp_security_groups

# Registry of all 8 checks in order: (human_name, check_function)
ALL_CHECKS: List[Tuple[str, Callable[..., List[Finding]]]] = [
    ("Check 1: S3 Public Access", check_s3_public_access),
    ("Check 2: Open SSH/RDP Security Groups", check_open_ssh_rdp_security_groups),
    ("Check 3: IAM Users Without MFA", check_iam_users_without_mfa),
    ("Check 4: Root Account MFA", check_root_account_mfa),
    ("Check 5: Old IAM Access Keys", check_old_iam_access_keys),
    ("Check 6: CloudTrail Logging", check_cloudtrail_logging),
    ("Check 7: Unencrypted EBS Volumes", check_unencrypted_ebs_volumes),
    ("Check 8: Public RDS Instances", check_public_rds_instances),
]


def sort_findings(findings: List[Finding]) -> List[Finding]:
    """Sort findings from most severe (Critical) to least severe (Low)."""
    rank = {level: index for index, level in enumerate(config.SEVERITY_ORDER)}
    return sorted(
        findings,
        key=lambda f: (rank.get(f.severity, 99), f.service, f.resource_id),
    )


def run_demo_scan(
    region: Optional[str] = None,
    save_to_db: bool = True,
    db_path: Optional[Path] = None,
) -> ScanResult:
    """Run a safe Demo Mode scan using mock findings (no AWS calls)."""
    target_region = region or config.DEFAULT_REGION
    findings = sort_findings(get_demo_findings(region=target_region))
    score = calculate_security_score(findings)

    result = ScanResult(
        timestamp=utc_now_iso(),
        mode="demo",
        region=target_region,
        profile="demo",
        findings=findings,
        score=score,
    )

    if save_to_db:
        save_scan(result, db_path=db_path)

    return result


def run_live_scan(
    region: Optional[str] = None,
    profile_name: Optional[str] = None,
    session: Optional[boto3.Session] = None,
    save_to_db: bool = True,
    db_path: Optional[Path] = None,
) -> ScanResult:
    """
    Run all 8 read-only security checks against AWS using the configured
    CLI profile and region. Never modifies AWS resources.
    """
    target_region = region or config.DEFAULT_REGION
    aws_session = session or create_aws_session(
        profile_name=profile_name,
        region_name=target_region,
    )

    all_findings: List[Finding] = []
    errors: List[str] = []

    for check_name, check_fn in ALL_CHECKS:
        try:
            found = check_fn(aws_session, region=target_region)
            all_findings.extend(found)
        except Exception as exc:
            # Record the error and keep running the remaining checks
            errors.append(f"{check_name} failed: {exc}")

    sorted_findings = sort_findings(all_findings)
    score = calculate_security_score(sorted_findings)

    result = ScanResult(
        timestamp=utc_now_iso(),
        mode="live",
        region=target_region,
        profile=profile_name or "default",
        findings=sorted_findings,
        score=score,
        errors=errors,
    )

    if save_to_db:
        save_scan(result, db_path=db_path)

    return result


def run_scan(
    mode: str = "demo",
    region: Optional[str] = None,
    profile_name: Optional[str] = None,
    save_to_db: bool = True,
    db_path: Optional[Path] = None,
) -> ScanResult:
    """Main entry point to run either a 'demo' or 'live' AWS scan."""
    if mode == "demo":
        return run_demo_scan(region=region, save_to_db=save_to_db, db_path=db_path)

    if mode == "live":
        return run_live_scan(
            region=region,
            profile_name=profile_name,
            save_to_db=save_to_db,
            db_path=db_path,
        )

    raise ValueError(f"Unsupported scan mode: {mode!r}. Use 'demo' or 'live'.")
