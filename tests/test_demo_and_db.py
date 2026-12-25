"""
tests/test_demo_and_db.py - Phase 1 tests for Demo Mode, SQLite DB, and safety config.
"""

from pathlib import Path

import pytest

from database.db import (
    get_findings_for_scan,
    get_latest_scan,
    get_remediation_logs,
    get_scans,
    init_db,
    log_remediation,
    mark_finding_fixed,
)
from models import RemediationResult
from scanners.runner import run_demo_scan, run_scan


def test_demo_scan_returns_all_eight_checks(temp_db: Path):
    result = run_demo_scan(region="ap-south-1", db_path=temp_db)

    assert result.mode == "demo"
    assert result.region == "ap-south-1"
    assert result.scan_id is not None
    assert 0 <= result.score <= 100

    check_ids = {f.check_id for f in result.findings}
    assert check_ids == {
        "CHECK_1_S3_PUBLIC",
        "CHECK_2_OPEN_SSH_RDP",
        "CHECK_3_IAM_USER_NO_MFA",
        "CHECK_4_ROOT_NO_MFA",
        "CHECK_5_OLD_ACCESS_KEY",
        "CHECK_6_CLOUDTRAIL_OFF",
        "CHECK_7_UNENCRYPTED_EBS",
        "CHECK_8_PUBLIC_RDS",
    }


def test_only_checks_1_and_2_are_auto_fixable(temp_db: Path):
    result = run_demo_scan(save_to_db=False, db_path=temp_db)

    for finding in result.findings:
        if finding.check_id in {"CHECK_1_S3_PUBLIC", "CHECK_2_OPEN_SSH_RDP"}:
            assert finding.auto_fixable is True
        else:
            assert finding.auto_fixable is False


def test_scan_and_findings_persist_in_sqlite(temp_db: Path):
    init_db(temp_db)
    saved = run_scan(mode="demo", region="eu-west-1", db_path=temp_db)

    scans = get_scans(temp_db)
    assert len(scans) == 1
    assert scans[0]["id"] == saved.scan_id
    assert scans[0]["region"] == "eu-west-1"

    latest = get_latest_scan(temp_db)
    assert latest is not None
    assert latest["score"] == saved.score

    loaded_findings = get_findings_for_scan(saved.scan_id, db_path=temp_db)
    assert len(loaded_findings) == len(saved.findings)
    assert loaded_findings[0].severity == "Critical"


def test_mark_finding_fixed_and_audit_log(temp_db: Path):
    saved = run_demo_scan(db_path=temp_db)
    target = saved.findings[0]
    assert target.db_id is not None

    mark_finding_fixed(target.db_id, db_path=temp_db)
    reloaded = get_findings_for_scan(saved.scan_id, db_path=temp_db)
    updated = [f for f in reloaded if f.db_id == target.db_id][0]
    assert updated.status == "fixed"

    log_entry = RemediationResult(
        resource_id=target.resource_id,
        service=target.service,
        region=target.region,
        action="enable_block_public_access",
        dry_run=True,
        status="preview",
        previous_setting={"BlockPublicAcls": False},
        new_setting={"BlockPublicAcls": True},
        message="Dry-run preview only.",
    )
    log_remediation(log_entry, finding_id=target.db_id, db_path=temp_db)

    logs = get_remediation_logs(temp_db)
    assert len(logs) == 1
    assert logs[0]["dry_run"] is True
    assert logs[0]["previous_setting"] == {"BlockPublicAcls": False}
    assert logs[0]["new_setting"] == {"BlockPublicAcls": True}


def test_invalid_scan_mode_raises_value_error(temp_db: Path):
    with pytest.raises(ValueError):
        run_scan(mode="unknown", db_path=temp_db)
