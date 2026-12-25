"""
tests/test_s3_sg_scanners.py - Phase 2 unit tests using moto (no real AWS calls).
"""

import boto3
from moto import mock_aws

from scanners.s3_scanner import check_s3_public_access
from scanners.sg_scanner import check_open_ssh_rdp_security_groups


@mock_aws
def test_s3_compliant_bucket_has_no_findings(aws_credentials):
    session = boto3.Session(region_name="us-east-1")
    s3 = session.client("s3")
    s3.create_bucket(Bucket="safe-private-bucket")
    s3.put_public_access_block(
        Bucket="safe-private-bucket",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )

    findings = check_s3_public_access(session, region="us-east-1")
    assert findings == []


@mock_aws
def test_s3_bucket_without_block_public_access_is_high(aws_credentials):
    session = boto3.Session(region_name="us-east-1")
    s3 = session.client("s3")
    s3.create_bucket(Bucket="missing-bpa-bucket")

    findings = check_s3_public_access(session, region="us-east-1")
    assert len(findings) == 1
    assert findings[0].resource_id == "missing-bpa-bucket"
    assert findings[0].severity == "High"
    assert findings[0].auto_fixable is True
    assert findings[0].check_id == "CHECK_1_S3_PUBLIC"


@mock_aws
def test_s3_bucket_with_partial_block_public_access_flagged(aws_credentials):
    session = boto3.Session(region_name="us-east-1")
    s3 = session.client("s3")
    s3.create_bucket(Bucket="partial-bpa-bucket")
    s3.put_public_access_block(
        Bucket="partial-bpa-bucket",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": False,
        },
    )

    findings = check_s3_public_access(session, region="us-east-1")
    assert len(findings) == 1
    assert findings[0].severity == "High"
    assert findings[0].details["public_access_block"]["RestrictPublicBuckets"] is False


@mock_aws
def test_s3_bucket_with_public_acl_is_critical(aws_credentials):
    session = boto3.Session(region_name="us-east-1")
    s3 = session.client("s3")
    s3.create_bucket(Bucket="public-acl-bucket", ACL="public-read")

    findings = check_s3_public_access(session, region="us-east-1")
    assert len(findings) == 1
    assert findings[0].resource_id == "public-acl-bucket"
    assert findings[0].severity == "Critical"
    assert findings[0].details["public_acl"] is True


@mock_aws
def test_sg_compliant_rules_produce_no_findings(aws_credentials):
    session = boto3.Session(region_name="us-east-1")
    ec2 = session.client("ec2")
    sg = ec2.create_security_group(GroupName="safe-sg", Description="Safe SG")
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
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
    assert findings == []


@mock_aws
def test_sg_open_ssh_ipv4_and_mixed_cidr(aws_credentials):
    session = boto3.Session(region_name="us-east-1")
    ec2 = session.client("ec2")
    sg = ec2.create_security_group(GroupName="open-ssh-sg", Description="Open SSH")
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}, {"CidrIp": "10.0.0.0/8"}],
            }
        ],
    )

    findings = check_open_ssh_rdp_security_groups(session, region="us-east-1")
    assert len(findings) == 1
    assert findings[0].resource_id == sg["GroupId"]
    assert findings[0].severity == "Critical"
    assert findings[0].auto_fixable is True
    # Only the public CIDR should be marked for auto-fix removal
    perms = findings[0].details["offending_permissions"]
    assert len(perms) == 1
    assert perms[0]["IpRanges"] == [{"CidrIp": "0.0.0.0/0"}]


@mock_aws
def test_sg_open_rdp_ipv6(aws_credentials):
    session = boto3.Session(region_name="us-east-1")
    ec2 = session.client("ec2")
    sg = ec2.create_security_group(GroupName="open-rdp-v6", Description="Open RDP v6")
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 3389,
                "ToPort": 3389,
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            }
        ],
    )

    findings = check_open_ssh_rdp_security_groups(session, region="us-east-1")
    assert len(findings) == 1
    assert "RDP (3389)" in findings[0].title
    assert "::/0" in findings[0].title


@mock_aws
def test_sg_wide_port_range_recorded_separately(aws_credentials):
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
    assert len(findings) == 1
    assert findings[0].details["offending_permissions"] == []
    assert len(findings[0].details["wide_range_rules"]) == 1
