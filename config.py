"""
config.py - Central configuration for CloudGuard.

Keeping settings in one file makes it easy for beginners to change defaults
(like the AWS region, access key age limit, or security score penalties)
without hunting through every module.

SAFETY NOTE: Never store AWS access keys, secret keys, or session tokens here.
CloudGuard always relies on your AWS CLI profile or environment chain.
"""

import os
from pathlib import Path

# Project root folder (the folder that contains this file)
BASE_DIR = Path(__file__).resolve().parent

# SQLite database file path (ignored by .gitignore so scan data stays local)
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "cloudguard.db"

# Default AWS region (can be overridden by AWS_DEFAULT_REGION / AWS_REGION env var
# or directly in the dashboard sidebar / scanner functions)
DEFAULT_REGION = os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "us-east-1"

# Common AWS regions shown in the dashboard dropdown
COMMON_AWS_REGIONS = [
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "ap-south-1",
    "ap-southeast-1",
    "eu-west-1",
    "eu-central-1",
]

# Optional AWS CLI profile name (None means "use the default AWS CLI profile")
DEFAULT_PROFILE = os.getenv("AWS_PROFILE") or None

# Threshold (in days) for Check 5: IAM access key age
ACCESS_KEY_MAX_AGE_DAYS = 90

# Sensitive ports checked in Check 2: Security Groups
RISKY_PORTS = {
    22: "SSH",
    3389: "RDP",
}

# Security Score deduction points per open finding
# Formula: max(0, 100 - sum of penalties for each open finding)
SCORE_PENALTIES = {
    "Critical": 15,
    "High": 10,
    "Medium": 5,
    "Low": 2,
}

# Consistent ordering for severities (most severe first)
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]

# Only these check IDs support automated remediation (Auto-Fix)
AUTO_FIXABLE_CHECKS = {"CHECK_1_S3_PUBLIC", "CHECK_2_OPEN_SSH_RDP"}
