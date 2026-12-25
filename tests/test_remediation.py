"""
tests/test_remediation.py - Phase 5 unit tests for safe Auto-Fix (Checks 1 & 2).
"""

from pathlib import Path

import boto3
import pytest
from moto import mock_aws

from database.db import get_findings_for_scan, get_latest_scan, get_remediation_logs
from models import Finding
from remediation.dispatcher import apply_remediation
from scanners.runner import run_demo_scan
from scanners.s3_scanner import check_s3_public_access
from scanners.sg_scanner import check_open_ssh_rdp_security_groups


def test_unsupported_check_is_rejected(temp_db: Path):
    iam_finding = Finding(
        check_id="CHECK_3_IAM_USER_NO_MFA",
        service="IAM",
        resource_id="alice",
        region="global",
        severity="High",
        title="No MFA",
        risk_explanation="Risk",
        remediation_steps="Fix",
        auto_fixable=False,
    )
    with pytest.raises(ValueError, match="Checks 1 and 2"):
        apply_remediation(iam_finding, dry_run=True, demo_mode=True, db_path=temp_db)


@mock_aws
def test_s3_dry_run_does_not_modify_bucket_and_logs_preview(aws_credentials, temp_db: Path):
    session = boto3.Session(region_name="us-east-1")
    session.client("s3").create_bucket(Bucket="dry-run-bucket")

    findings = check_s3_public_access(session, region="us-east-1")
    assert len(findings) == 1

    res = apply_remediation(
        findings[0],
        dry_run=True,
        confirmed=False,
        demo_mode=False,
        session=session,
        db_path=temp_db,
    )

    assert res.status == "preview"
    assert res.dry_run is True
    # Bucket must STILL be flagged after dry-run
    assert len(check_s3_public_access(session, region="us-east-1")) == 1

    logs = get_remediation_logs(temp_db)
    assert len(logs) == 1
    assert logs[0]["status"] == "preview"
    assert logs[0]["previous_setting"]["public_access_block"]["BlockPublicAcls"] is False
    assert logs[0]["new_setting"]["public_access_block"]["BlockPublicAcls"] is True


@mock_aws
def test_s3_live_fix_requires_confirmation(aws_credentials, temp_db: Path):
    session = boto3.Session(region_name="us-east-1")
    session.client("s3").create_bucket(Bucket="confirm-bucket")
    findings = check_s3_public_access(session, region="us-east-1")

    res = apply_remediation(
        findings[0],
        dry_run=False,
        confirmed=False,
        demo_mode=False,
        session=session,
        db_path=temp_db,
    )

    assert res.status == "skipped"
    assert len(check_s3_public_access(session, region="us-east-1")) == 1


@mock_aws
def test_s3_live_fix_enables_all_four_bpa_flags(aws_credentials, temp_db: Path):
    session = boto3.Session(region_name="us-east-1")
    session.client("s3").create_bucket(Bucket="fix-me-bucket")
    findings = check_s3_public_access(session, region="us-east-1")

    res = apply_remediation(
        findings[0],
        dry_run=False,
        confirmed=True,
        demo_mode=False,
        session=session,
        db_path=temp_db,
    )

    assert res.status == "applied"
    assert res.dry_run is False
    assert check_s3_public_access(session, region="us-east-1") == []

    logs = get_remediation_logs(temp_db)
    assert len(logs) == 1
    assert logs[0]["status"] == "applied"


@mock_aws
def test_sg_live_fix_revokes_only_public_ssh_rule(aws_credentials, temp_db: Path):
    session = boto3.Session(region_name="us-east-1")
    ec2 = session.client("ec2")
    sg = ec2.create_security_group(GroupName="mixed-sg", Description="Mixed rules")
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}, {"CidrIp": "10.0.0.0/8"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
        ],
    )

    findings = check_open_ssh_rdp_security_groups(session, region="us-east-1")
    assert len(findings) == 1

    # Dry-run leaves rule untouched
    preview = apply_remediation(
        findings[0], dry_run=True, demo_mode=False, session=session, db_path=temp_db
    )
    assert preview.status == "preview"
    assert len(check_open_ssh_rdp_security_groups(session, region="us-east-1")) == 1

    # Confirmed live fix removes ONLY 0.0.0.0/0 on port 22
    applied = apply_remediation(
        findings[0],
        dry_run=False,
        confirmed=True,
        demo_mode=False,
        session=session,
        db_path=temp_db,
    )
    assert applied.status == "applied"
    assert check_open_ssh_rdp_security_groups(session, region="us-east-1") == []

    # Verify safe internal SSH rule (10.0.0.0/8) and HTTPS (443) still exist!
    updated_sg = ec2.describe_security_groups(GroupIds=[sg["GroupId"]])["SecurityGroups"][0]
    ssh_rules = [p for p in updated_sg["IpPermissions"] if p.get("FromPort") == 22]
    assert ssh_rules[0]["IpRanges"] == [{"CidrIp": "10.0.0.0/8"}]
    https_rules = [p for p in updated_sg["IpPermissions"] if p.get("FromPort") == 443]
    assert len(https_rules) == 1


@mock_aws
def test_sg_wide_port_range_skipped_safely(aws_credentials, temp_db: Path):
    session = boto3.Session(region_name="us-east-1")
    ec2 = session.client("ec2")
    sg = ec2.create_security_group(GroupName="wide-sg", Description="Wide range")
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 0,
                "ToPort": 65535,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )

    findings = check_open_ssh_rdp_security_groups(session, region="us-east-1")
    res = apply_remediation(
        findings[0],
        dry_run=False,
        confirmed=True,
        demo_mode=False,
        session=session,
        db_path=temp_db,
    )
    assert res.status == "skipped"
    assert "wide port range" in res.message.lower()


def test_demo_auto_fix_updates_finding_and_scan_score(temp_db: Path):
    scan = run_demo_scan(db_path=temp_db)
    original_score = scan.score
    s3_finding = [f for f in get_findings_for_scan(scan.scan_id, db_path=temp_db) if f.check_id == "CHECK_1_S3_PUBLIC"][0]

    res = apply_remediation(
        s3_finding,
        dry_run=False,
        confirmed=True,
        demo_mode=True,
        scan_id=scan.scan_id,
        db_path=temp_db,
    )

    assert res.status == "applied"
    latest = get_latest_scan(temp_db)
    reloaded = get_findings_for_scan(scan.scan_id, db_path=temp_db)
    from reports.score import calculate_security_score

    # Demo scan starts with 105 penalty points (clamped to 0); fixing 1 Critical
    # reduces penalty to 90, so the new score is 100 - 90 = 10.
    assert latest["score"] == calculate_security_score(reloaded)
    assert latest["score"] > original_score
    assert latest["total_findings"] == len(scan.findings) - 1
    logs = get_remediation_logs(temp_db)
    assert len(logs) == 1
    assert logs[0]["status"] == "applied"
