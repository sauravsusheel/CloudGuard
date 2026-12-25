"""
scanners/aws_session.py - Safe helper for creating boto3 AWS sessions.

SAFETY RULES:
- Never hardcode AWS access keys or secret keys.
- Never log or print credential values.
- Always use the AWS CLI profile (or standard AWS credential chain).
- Always keep the AWS region configurable.
"""

from typing import Optional

import boto3

import config


def create_aws_session(
    profile_name: Optional[str] = None,
    region_name: Optional[str] = None,
) -> boto3.Session:
    """
    Create and return a configured boto3 Session.

    Parameters
    ----------
    profile_name : str or None
        AWS CLI profile name (from ~/.aws/credentials or ~/.aws/config).
        If None or blank, boto3 uses the default AWS credential chain.
    region_name : str or None
        AWS region to connect to (e.g. "us-east-1", "ap-south-1").
        Falls back to config.DEFAULT_REGION if not provided.
    """
    cleaned_profile = profile_name.strip() if isinstance(profile_name, str) else None
    if cleaned_profile == "":
        cleaned_profile = None

    target_region = (
        region_name.strip()
        if isinstance(region_name, str) and region_name.strip()
        else config.DEFAULT_REGION
    )

    if cleaned_profile:
        return boto3.Session(profile_name=cleaned_profile, region_name=target_region)
    return boto3.Session(region_name=target_region)
