"""
scanners/s3_scanner.py - Security Check 1: Public S3 Buckets.

Checks every S3 bucket in the AWS account for:
1. Block Public Access settings turned off (or not configured at all)
2. Public bucket ACL grants (AllUsers or AuthenticatedUsers)
3. Bucket policies marked as public by AWS

Supports Auto-Fix (enabling all 4 Block Public Access settings).
"""

from typing import Dict, List, Optional

import boto3
from botocore.exceptions import ClientError

from models import Finding

# AWS group URIs that represent public access in S3 ACLs
PUBLIC_ACL_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}

# The 4 flags inside S3 Block Public Access configuration
BPA_FLAGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def _get_bucket_region(s3_client, bucket_name: str, default_region: str) -> str:
    """Look up the AWS region where an S3 bucket lives."""
    try:
        response = s3_client.get_bucket_location(Bucket=bucket_name)
        location = response.get("LocationConstraint")
        # AWS returns None when a bucket is hosted in us-east-1
        return location or "us-east-1"
    except ClientError:
        return default_region


def _get_public_access_block(s3_client, bucket_name: str) -> Dict[str, bool]:
    """Return the 4 Block Public Access flags; missing config counts as all False."""
    default_off = {flag: False for flag in BPA_FLAGS}
    try:
        response = s3_client.get_public_access_block(Bucket=bucket_name)
        config = response.get("PublicAccessBlockConfiguration", {})
        return {flag: bool(config.get(flag, False)) for flag in BPA_FLAGS}
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchPublicAccessBlockConfiguration":
            return default_off
        raise


def _has_public_acl(s3_client, bucket_name: str) -> bool:
    """Return True if the bucket ACL grants access to AllUsers or AuthenticatedUsers."""
    response = s3_client.get_bucket_acl(Bucket=bucket_name)
    for grant in response.get("Grants", []):
        grantee = grant.get("Grantee", {})
        if grantee.get("Type") == "Group" and grantee.get("URI") in PUBLIC_ACL_URIS:
            return True
    return False


def _has_public_policy(s3_client, bucket_name: str) -> bool:
    """Return True if AWS reports the bucket's policy allows public access."""
    try:
        response = s3_client.get_bucket_policy_status(Bucket=bucket_name)
        return bool(response.get("PolicyStatus", {}).get("IsPublic", False))
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchBucketPolicy":
            return False
        raise


def check_s3_public_access(
    session: boto3.Session,
    region: Optional[str] = None,
) -> List[Finding]:
    """
    Check 1: Detect S3 buckets with public access or Block Public Access off.
    """
    default_region = region or session.region_name or "us-east-1"
    s3_client = session.client("s3", region_name=default_region)
    findings: List[Finding] = []

    buckets = s3_client.list_buckets().get("Buckets", [])

    for bucket in buckets:
        bucket_name = bucket["Name"]
        bucket_region = _get_bucket_region(s3_client, bucket_name, default_region)
        bpa = _get_public_access_block(s3_client, bucket_name)
        public_acl = _has_public_acl(s3_client, bucket_name)
        public_policy = _has_public_policy(s3_client, bucket_name)

        disabled_flags = [flag for flag, enabled in bpa.items() if not enabled]
        is_risky = bool(disabled_flags) or public_acl or public_policy

        if not is_risky:
            continue

        # Critical if the bucket is actually exposed publicly right now;
        # High if only the Block Public Access guardrail is turned off.
        if public_acl or public_policy:
            severity = "Critical"
            reasons = []
            if public_acl:
                reasons.append("public ACL")
            if public_policy:
                reasons.append("public bucket policy")
            if disabled_flags:
                reasons.append("Block Public Access disabled")
            title = f"S3 bucket is publicly exposed ({', '.join(reasons)})"
        else:
            severity = "High"
            title = (
                "S3 bucket has Block Public Access turned off "
                f"({len(disabled_flags)}/4 flags disabled)"
            )

        findings.append(
            Finding(
                check_id="CHECK_1_S3_PUBLIC",
                service="S3",
                resource_id=bucket_name,
                region=bucket_region,
                severity=severity,
                title=title,
                risk_explanation=(
                    "Without all four S3 Block Public Access settings enabled (or with "
                    "a public ACL/policy), files in this bucket can be read or leaked "
                    "to anyone on the internet—especially if a policy mistake happens later."
                ),
                remediation_steps=(
                    f"1. Open the AWS S3 Console and select '{bucket_name}'.\n"
                    "2. Go to the 'Permissions' tab.\n"
                    "3. Under 'Block public access (bucket settings)', click 'Edit'.\n"
                    "4. Check 'Block all public access' (all 4 flags) and click 'Save changes'.\n"
                    "5. Review the bucket ACL and bucket policy to remove unintended public access."
                ),
                auto_fixable=True,
                details={
                    "bucket_name": bucket_name,
                    "public_access_block": bpa,
                    "public_acl": public_acl,
                    "public_policy": public_policy,
                },
            )
        )

    return findings
