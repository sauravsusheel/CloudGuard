"""
tests/conftest.py - Shared pytest fixtures for CloudGuard tests.

Fixtures keep tests clean, fast, and isolated from your real AWS account
and from your local data/cloudguard.db database file.
"""

import os
from pathlib import Path

import pytest


@pytest.fixture
def temp_db(tmp_path: Path) -> Path:
    """Provide a temporary SQLite database path for each test."""
    return tmp_path / "test_cloudguard.db"


@pytest.fixture
def aws_credentials(monkeypatch):
    """Set fake AWS credentials so moto never touches real AWS credentials."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    # Ensure no user AWS profile accidentally overrides moto mocks
    os.environ.pop("AWS_PROFILE", None)
