"""
scanners/demo_data.py - Mock findings for CloudGuard Demo Mode.

Demo Mode lets beginners explore the full CloudGuard workflow (scanning,
security scoring, filtering, history charts, auto-fix previews, and reports)
WITHOUT needing an AWS account or credentials.
"""

from typing import List

from models import Finding


def get_demo_findings(region: str = "us-east-1") -> List[Finding]:
    """
    Return a realistic set of sample findings covering all 8 security checks.
    Returns fresh Finding objects on every call so scans never mutate each other.
    """
    return [
        # Check 1: S3 bucket with Block Public Access turned off & public ACL
        Finding(
            check_id="CHECK_1_S3_PUBLIC",
            service="S3",
            resource_id="cloudguard-demo-public-assets",
            region=region,
            severity="Critical",
            title="S3 bucket allows public access (Block Public Access disabled)",
            risk_explanation=(
                "Anyone on the internet may be able to read or download files "
                "stored in this S3 bucket. If sensitive backups, customer data, "
                "or logs are uploaded here, they could be leaked immediately."
            ),
            remediation_steps=(
                "1. Open the AWS S3 Console and select 'cloudguard-demo-public-assets'.\n"
                "2. Go to the 'Permissions' tab.\n"
                "3. Under 'Block public access (bucket settings)', click 'Edit'.\n"
                "4. Check 'Block all public access' (all 4 settings) and click 'Save changes'.\n"
                "5. Review the bucket policy and ACL to ensure no unintended public grants remain."
            ),
            auto_fixable=True,
            details={
                "bucket_name": "cloudguard-demo-public-assets",
                "public_access_block": {
                    "BlockPublicAcls": False,
                    "IgnorePublicAcls": False,
                    "BlockPublicPolicy": False,
                    "RestrictPublicBuckets": False,
                },
                "public_acl": True,
                "public_policy": False,
            },
        ),
        # Check 2: Security group allowing SSH from 0.0.0.0/0
        Finding(
            check_id="CHECK_2_OPEN_SSH_RDP",
            service="EC2",
            resource_id="sg-0a1b2c3d4e5f00001",
            region=region,
            severity="Critical",
            title="Security group allows SSH (port 22) from 0.0.0.0/0",
            risk_explanation=(
                "Port 22 (SSH) is open to every IP address on the internet. "
                "Automated bots constantly scan for open SSH ports and try to "
                "guess passwords or exploit vulnerabilities to break into servers."
            ),
            remediation_steps=(
                "1. Open the AWS EC2 Console -> 'Security Groups'.\n"
                "2. Select 'sg-0a1b2c3d4e5f00001' and open the 'Inbound rules' tab.\n"
                "3. Remove the rule allowing TCP port 22 from 0.0.0.0/0.\n"
                "4. Replace it with your own IP address (/32), a VPN CIDR, or use AWS SSM Session Manager."
            ),
            auto_fixable=True,
            details={
                "group_id": "sg-0a1b2c3d4e5f00001",
                "group_name": "demo-web-ssh-sg",
                "offending_permissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    }
                ],
                "wide_range_rules": [],
            },
        ),
        # Check 2 (second example): Security group allowing RDP from ::/0
        Finding(
            check_id="CHECK_2_OPEN_SSH_RDP",
            service="EC2",
            resource_id="sg-0a1b2c3d4e5f00002",
            region=region,
            severity="Critical",
            title="Security group allows RDP (port 3389) from ::/0",
            risk_explanation=(
                "Port 3389 (Windows Remote Desktop) is open to all IPv6 addresses "
                "on the internet. Exposed RDP endpoints are one of the most common "
                "ways ransomware attackers gain initial access to cloud servers."
            ),
            remediation_steps=(
                "1. Open the AWS EC2 Console -> 'Security Groups'.\n"
                "2. Select 'sg-0a1b2c3d4e5f00002' and open the 'Inbound rules' tab.\n"
                "3. Remove the rule allowing TCP port 3389 from ::/0.\n"
                "4. Restrict RDP access to a trusted corporate IP range or VPN."
            ),
            auto_fixable=True,
            details={
                "group_id": "sg-0a1b2c3d4e5f00002",
                "group_name": "demo-windows-rdp-sg",
                "offending_permissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 3389,
                        "ToPort": 3389,
                        "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                    }
                ],
                "wide_range_rules": [],
            },
        ),
        # Check 3: IAM user with console access but no MFA
        Finding(
            check_id="CHECK_3_IAM_USER_NO_MFA",
            service="IAM",
            resource_id="alice-developer",
            region="global",
            severity="High",
            title="IAM user with console access has no MFA enabled",
            risk_explanation=(
                "This user can sign into the AWS Console using only a password. "
                "If the password is guessed, reused, or phished, an attacker gains "
                "full access to everything this user is allowed to touch."
            ),
            remediation_steps=(
                "1. Open the AWS IAM Console -> 'Users' -> 'alice-developer'.\n"
                "2. Go to the 'Security credentials' tab.\n"
                "3. Under 'Multi-factor authentication (MFA)', click 'Assign MFA device'.\n"
                "4. Register an authenticator app or hardware security key."
            ),
            auto_fixable=False,
            details={"username": "alice-developer", "has_console_access": True, "mfa_count": 0},
        ),
        # Check 4: Root account without MFA
        Finding(
            check_id="CHECK_4_ROOT_NO_MFA",
            service="IAM",
            resource_id="root-account",
            region="global",
            severity="Critical",
            title="AWS root account does not have MFA enabled",
            risk_explanation=(
                "The root account has unrestricted control over your entire AWS "
                "account, including billing, security settings, and deleting all "
                "resources. Without MFA, a single stolen password compromises everything."
            ),
            remediation_steps=(
                "1. Sign in to the AWS Console as the root user.\n"
                "2. Open 'Account settings' -> 'Security credentials'.\n"
                "3. Under 'Multi-factor authentication (MFA)', click 'Assign MFA device'.\n"
                "4. Use a strong hardware key or authenticator app, then stop using root for daily work."
            ),
            auto_fixable=False,
            details={"account_mfa_enabled": False},
        ),
        # Check 5: IAM access key older than 90 days
        Finding(
            check_id="CHECK_5_OLD_ACCESS_KEY",
            service="IAM",
            resource_id="ci-deploy-bot/AKIAEXAMPLE1234",
            region="global",
            severity="Medium",
            title="IAM access key is 142 days old (limit: 90 days)",
            risk_explanation=(
                "Long-lived access keys increase the risk that a leaked key stays "
                "valid for months without anyone noticing. Rotating keys every 90 days "
                "limits how long a compromised credential can be abused."
            ),
            remediation_steps=(
                "1. Open the AWS IAM Console -> 'Users' -> 'ci-deploy-bot'.\n"
                "2. Under 'Security credentials' -> 'Access keys', create a new access key.\n"
                "3. Update your app or CI/CD pipeline to use the new key.\n"
                "4. Disable and then delete the old key (AKIAEXAMPLE1234)."
            ),
            auto_fixable=False,
            details={"username": "ci-deploy-bot", "access_key_id": "AKIAEXAMPLE1234", "age_days": 142},
        ),
        # Check 6: CloudTrail not logging
        Finding(
            check_id="CHECK_6_CLOUDTRAIL_OFF",
            service="CloudTrail",
            resource_id="account-trails",
            region=region,
            severity="High",
            title="CloudTrail is not actively logging AWS API activity",
            risk_explanation=(
                "Without CloudTrail logging, you have no audit trail showing who "
                "created, changed, or deleted resources. If a breach occurs, it is "
                "very difficult to investigate what happened or prove compliance."
            ),
            remediation_steps=(
                "1. Open the AWS CloudTrail Console -> 'Trails'.\n"
                "2. Create a new multi-region trail (or select an existing trail).\n"
                "3. Make sure logging is turned ON and sends logs to a dedicated, private S3 bucket.\n"
                "4. Enable log file validation to detect tampering."
            ),
            auto_fixable=False,
            details={"trail_count": 0, "logging_trails": 0},
        ),
        # Check 7: Unencrypted EBS volume
        Finding(
            check_id="CHECK_7_UNENCRYPTED_EBS",
            service="EBS",
            resource_id="vol-0f1e2d3c4b5a99887",
            region=region,
            severity="Medium",
            title="EBS volume is not encrypted at rest",
            risk_explanation=(
                "Data stored on an unencrypted EBS volume (and snapshots taken from it) "
                "is not protected with encryption keys. Encryption helps protect sensitive "
                "data and is required by most security standards."
            ),
            remediation_steps=(
                "1. Take a snapshot of volume 'vol-0f1e2d3c4b5a99887' in the EC2 Console.\n"
                "2. Copy the snapshot and check 'Encrypt this snapshot' using KMS.\n"
                "3. Create a new encrypted EBS volume from the copied snapshot.\n"
                "4. Swap the volume on your EC2 instance and enable default EBS encryption for this region."
            ),
            auto_fixable=False,
            details={"volume_id": "vol-0f1e2d3c4b5a99887", "size_gb": 50, "state": "in-use"},
        ),
        # Check 8: Publicly accessible RDS instance
        Finding(
            check_id="CHECK_8_PUBLIC_RDS",
            service="RDS",
            resource_id="demo-orders-db",
            region=region,
            severity="Critical",
            title="RDS database instance is publicly accessible",
            risk_explanation=(
                "A publicly accessible database receives a public IP address and can "
                "be reached from outside your private network (VPC) if security groups "
                "permit it. Databases should stay inside private subnets to prevent leaks."
            ),
            remediation_steps=(
                "1. Open the AWS RDS Console -> 'Databases' -> 'demo-orders-db'.\n"
                "2. Click 'Modify'.\n"
                "3. Under 'Connectivity' -> 'Additional configuration', set 'Public access' to 'Not publicly accessible'.\n"
                "4. Ensure the database sits in private subnets and allows connections only from your app security group."
            ),
            auto_fixable=False,
            details={"db_instance_identifier": "demo-orders-db", "engine": "postgres"},
        ),
    ]
