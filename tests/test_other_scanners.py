"""
tests/test_other_scanners.py - Phase 3 unit tests for Checks 3-8 using moto.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

import boto3
from moto import mock_aws

from scanners.cloudtrail_scanner import check_cloudtrail_logging
from scanners.ebs_scanner import check_unencrypted_ebs_volumes
from scanners.iam_scanner import (
    check_iam_users_without_mfa,
    check_old_iam_access_keys,
    check_root_account_mfa,
)
from scanners.rds_scanner import check_public_rds_instances
from scanners.runner import run_live_scan


@mock_aws
def test_iam_user_console_without_mfa_detected(aws_credentials):
    session = boto3.Session(region_name="us-east-1")
    iam = session.client("iam")

    # User WITH console login and NO MFA -> flagged
    iam.create_user(UserName="no-mfa-user")
    iam.create_login_profile(UserName="no-mfa-user", Password="TempPassword123!")

    # User WITHOUT console login -> NOT flagged
    iam.create_user(UserName="programmatic-only")

    # User WITH console login AND virtual MFA -> NOT flagged
    iam.create_user(UserName="mfa-user")
    iam.create_login_profile(UserName="mfa-user", Password="TempPassword123!")
    vdev = iam.create_virtual_mfa_device(VirtualMFADeviceName="mfa-dev")
    iam.enable_mfa_device(
        UserName="mfa-user",
        SerialNumber=vdev["VirtualMFADevice"]["SerialNumber"],
        AuthenticationCode1="123456",
        AuthenticationCode2="654321",
    )

    findings = check_iam_users_without_mfa(session)
    assert len(findings) == 1
    assert findings[0].resource_id == "no-mfa-user"
    assert findings[0].severity == "High"
    assert findings[0].auto_fixable is False


@mock_aws
def test_root_account_mfa_disabled_detected(aws_credentials):
    session = boto3.Session(region_name="us-east-1")
    # Default moto account summary has AccountMFAEnabled = 0
    findings = check_root_account_mfa(session)
    assert len(findings) == 1
    assert findings[0].resource_id == "root-account"
    assert findings[0].severity == "Critical"


def test_root_account_mfa_enabled_compliant():
    fake_iam = MagicMock()
    fake_iam.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1}}
    fake_session = MagicMock()
    fake_session.client.return_value = fake_iam

    findings = check_root_account_mfa(fake_session)
    assert findings == []


@mock_aws
def test_old_iam_access_keys_detected(aws_credentials):
    session = boto3.Session(region_name="us-east-1")
    iam = session.client("iam")
    iam.create_user(UserName="bot-user")
    key = iam.create_access_key(UserName="bot-user")["AccessKey"]

    # Pretend 'today' is 120 days after key creation -> should flag
    future_now = key["CreateDate"] + timedelta(days=120)
    findings = check_old_iam_access_keys(session, max_age_days=90, now=future_now)
    assert len(findings) == 1
    assert key["AccessKeyId"] in findings[0].resource_id
    assert findings[0].severity == "Medium"
    assert findings[0].details["age_days"] == 120

    # Pretend 'today' is 30 days after key creation -> should NOT flag
    recent_now = key["CreateDate"] + timedelta(days=30)
    assert check_old_iam_access_keys(session, max_age_days=90, now=recent_now) == []

    # Inactive old key -> should NOT flag
    iam.update_access_key(
        UserName="bot-user",
        AccessKeyId=key["AccessKeyId"],
        Status="Inactive",
    )
    assert check_old_iam_access_keys(session, max_age_days=90, now=future_now) == []


@mock_aws
def test_cloudtrail_missing_and_stopped_and_logging(aws_credentials):
    session = boto3.Session(region_name="us-east-1")
    # 1. No trail exists
    findings = check_cloudtrail_logging(session, region="us-east-1")
    assert len(findings) == 1
    assert findings[0].severity == "High"

    # Create bucket and trail (initially NOT logging)
    s3 = session.client("s3")
    s3.create_bucket(Bucket="ct-logs-bucket")
    ct = session.client("cloudtrail")
    ct.create_trail(Name="main-trail", S3BucketName="ct-logs-bucket", IsMultiRegionTrail=True)

    # 2. Trail exists but stopped
    stopped_findings = check_cloudtrail_logging(session, region="us-east-1")
    assert len(stopped_findings) == 1
    assert "main-trail" in stopped_findings[0].resource_id

    # 3. Start logging -> compliant
    ct.start_logging(Name="main-trail")
    assert check_cloudtrail_logging(session, region="us-east-1") == []


@mock_aws
def test_unencrypted_ebs_volume_detected(aws_credentials):
    session = boto3.Session(region_name="us-east-1")
    ec2 = session.client("ec2")

    plain = ec2.create_volume(AvailabilityZone="us-east-1a", Size=10, Encrypted=False)
    ec2.create_volume(AvailabilityZone="us-east-1a", Size=10, Encrypted=True)

    findings = check_unencrypted_ebs_volumes(session, region="us-east-1")
    assert len(findings) == 1
    assert findings[0].resource_id == plain["VolumeId"]
    assert findings[0].severity == "Medium"


@mock_aws
def test_public_rds_instance_detected(aws_credentials):
    session = boto3.Session(region_name="us-east-1")
    rds = session.client("rds")

    rds.create_db_instance(
        DBInstanceIdentifier="public-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="admin",
        MasterUserPassword="Password123!",
        PubliclyAccessible=True,
    )
    rds.create_db_instance(
        DBInstanceIdentifier="private-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="admin",
        MasterUserPassword="Password123!",
        PubliclyAccessible=False,
    )

    findings = check_public_rds_instances(session, region="us-east-1")
    assert len(findings) == 1
    assert findings[0].resource_id == "public-db"
    assert findings[0].severity == "Critical"


@mock_aws
def test_full_live_scan_runs_all_checks_and_saves_to_db(aws_credentials, temp_db: Path):
    session = boto3.Session(region_name="us-east-1")
    session.client("s3").create_bucket(Bucket="runner-test-bucket")
    session.client("ec2").create_volume(AvailabilityZone="us-east-1a", Size=8, Encrypted=False)

    result = run_live_scan(region="us-east-1", session=session, db_path=temp_db)

    assert result.mode == "live"
    assert result.scan_id is not None
    assert 0 <= result.score <= 100
    assert result.errors == []
    check_ids = {f.check_id for f in result.findings}
    assert "CHECK_1_S3_PUBLIC" in check_ids
    assert "CHECK_4_ROOT_NO_MFA" in check_ids
    assert "CHECK_6_CLOUDTRAIL_OFF" in check_ids
    assert "CHECK_7_UNENCRYPTED_EBS" in check_ids
