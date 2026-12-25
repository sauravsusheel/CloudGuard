"""
scanners/iam_scanner.py - Security Checks 3, 4, and 5 (AWS IAM).

Each check lives in its own function:
- Check 3: check_iam_users_without_mfa()  - Console users with no MFA
- Check 4: check_root_account_mfa()       - Root account without MFA
- Check 5: check_old_iam_access_keys()    - Active access keys older than 90 days

SAFETY NOTE: These checks are read-only and never read or log secret keys.
"""

from datetime import datetime, timezone
from typing import List, Optional

import boto3
from botocore.exceptions import ClientError

import config
from models import Finding


def _has_console_access(iam_client, username: str) -> bool:
    """Return True if the IAM user has a password (console login profile)."""
    try:
        iam_client.get_login_profile(UserName=username)
        return True
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchEntity":
            return False
        raise


def check_iam_users_without_mfa(
    session: boto3.Session,
    region: Optional[str] = None,
) -> List[Finding]:
    """
    Check 3: Find IAM users who can sign into the AWS Console (have a login
    profile) but do not have any MFA device enabled.
    """
    iam_client = session.client("iam")
    findings: List[Finding] = []

    paginator = iam_client.get_paginator("list_users")
    for page in paginator.paginate():
        for user in page.get("Users", []):
            username = user["UserName"]

            if not _has_console_access(iam_client, username):
                continue

            mfa_devices = iam_client.list_mfa_devices(UserName=username).get(
                "MFADevices", []
            )
            if mfa_devices:
                continue

            findings.append(
                Finding(
                    check_id="CHECK_3_IAM_USER_NO_MFA",
                    service="IAM",
                    resource_id=username,
                    region="global",
                    severity="High",
                    title=f"IAM user '{username}' has console access without MFA",
                    risk_explanation=(
                        "This user can sign into the AWS Console with only a password. "
                        "If the password is leaked, guessed, or phished, an attacker can "
                        "access all permissions assigned to this user."
                    ),
                    remediation_steps=(
                        f"1. Open the AWS IAM Console -> 'Users' -> '{username}'.\n"
                        "2. Open the 'Security credentials' tab.\n"
                        "3. Under 'Multi-factor authentication (MFA)', click 'Assign MFA device'.\n"
                        "4. Register an authenticator app or hardware security key."
                    ),
                    auto_fixable=False,
                    details={
                        "username": username,
                        "has_console_access": True,
                        "mfa_count": 0,
                    },
                )
            )

    return findings


def check_root_account_mfa(
    session: boto3.Session,
    region: Optional[str] = None,
) -> List[Finding]:
    """
    Check 4: Verify that the AWS root account has MFA enabled.
    """
    iam_client = session.client("iam")
    summary = iam_client.get_account_summary().get("SummaryMap", {})
    mfa_enabled = summary.get("AccountMFAEnabled", 0)

    if mfa_enabled == 1:
        return []

    return [
        Finding(
            check_id="CHECK_4_ROOT_NO_MFA",
            service="IAM",
            resource_id="root-account",
            region="global",
            severity="Critical",
            title="AWS root account does not have MFA enabled",
            risk_explanation=(
                "The root account has unrestricted control over your entire AWS "
                "account (billing, IAM, data, and deleting resources). Without MFA, "
                "a single compromised password gives attackers total control."
            ),
            remediation_steps=(
                "1. Sign in to the AWS Console as the root user.\n"
                "2. Open 'Account settings' -> 'Security credentials'.\n"
                "3. Under 'Multi-factor authentication (MFA)', click 'Assign MFA device'.\n"
                "4. Use a hardware security key or authenticator app, and avoid daily root usage."
            ),
            auto_fixable=False,
            details={"account_mfa_enabled": False},
        )
    ]


def check_old_iam_access_keys(
    session: boto3.Session,
    region: Optional[str] = None,
    max_age_days: Optional[int] = None,
    now: Optional[datetime] = None,
) -> List[Finding]:
    """
    Check 5: Find ACTIVE IAM access keys older than max_age_days (default 90 days).
    """
    threshold = max_age_days if max_age_days is not None else config.ACCESS_KEY_MAX_AGE_DAYS
    current_time = now or datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)

    iam_client = session.client("iam")
    findings: List[Finding] = []

    paginator = iam_client.get_paginator("list_users")
    for page in paginator.paginate():
        for user in page.get("Users", []):
            username = user["UserName"]
            keys = iam_client.list_access_keys(UserName=username).get(
                "AccessKeyMetadata", []
            )

            for key in keys:
                if key.get("Status") != "Active":
                    continue

                create_date = key.get("CreateDate")
                if not create_date:
                    continue
                if create_date.tzinfo is None:
                    create_date = create_date.replace(tzinfo=timezone.utc)

                age_days = (current_time - create_date).days
                if age_days <= threshold:
                    continue

                access_key_id = key["AccessKeyId"]
                findings.append(
                    Finding(
                        check_id="CHECK_5_OLD_ACCESS_KEY",
                        service="IAM",
                        resource_id=f"{username}/{access_key_id}",
                        region="global",
                        severity="Medium",
                        title=(
                            f"Active IAM access key for '{username}' is {age_days} days old "
                            f"(limit: {threshold} days)"
                        ),
                        risk_explanation=(
                            "Access keys that are never rotated stay valid for months if "
                            "accidentally leaked to GitHub or logs. Rotating keys every "
                            f"{threshold} days limits how long a stolen key can be abused."
                        ),
                        remediation_steps=(
                            f"1. Open the AWS IAM Console -> 'Users' -> '{username}'.\n"
                            "2. Go to 'Security credentials' -> 'Access keys' and create a new key.\n"
                            "3. Update your app or CLI profile to use the new access key.\n"
                            f"4. Deactivate and delete the old key ('{access_key_id}')."
                        ),
                        auto_fixable=False,
                        details={
                            "username": username,
                            "access_key_id": access_key_id,
                            "age_days": age_days,
                            "max_age_days": threshold,
                        },
                    )
                )

    return findings
