"""
models.py - Shared data models (simple Python dataclasses) for CloudGuard.

Using dataclasses gives every scanner, database helper, dashboard view, and
report generator the exact same structure for findings and scan results.
"""

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class Finding:
    """Represents a single security misconfiguration found during a scan."""

    check_id: str                 # e.g. "CHECK_1_S3_PUBLIC"
    service: str                  # e.g. "S3", "EC2", "IAM", "CloudTrail", "EBS", "RDS"
    resource_id: str              # Bucket name, SG ID, username, volume ID, etc.
    region: str                   # AWS region (or "global" for IAM)
    severity: str                 # "Critical", "High", "Medium", or "Low"
    title: str                    # Short one-line summary
    risk_explanation: str         # Plain-language explanation of why this is risky
    remediation_steps: str        # Clear step-by-step instructions to fix manually
    auto_fixable: bool = False    # True ONLY for checks 1 and 2
    status: str = "open"          # "open" or "fixed"
    details: Dict[str, Any] = field(default_factory=dict)  # Extra info for auto-fix preview
    db_id: Optional[int] = None   # Database row ID once saved in SQLite

    def to_dict(self) -> Dict[str, Any]:
        """Convert this finding to a plain Python dictionary."""
        return asdict(self)


@dataclass
class ScanResult:
    """Represents the complete outcome of one CloudGuard scan."""

    timestamp: str                # UTC ISO-8601 timestamp string
    mode: str                     # "demo" or "live"
    region: str                   # AWS region scanned
    profile: Optional[str]        # AWS CLI profile name used (never a secret!)
    findings: List[Finding]       # All open findings detected
    score: int                    # Security score from 0 to 100
    scan_id: Optional[int] = None # Database row ID once saved in SQLite
    errors: List[str] = field(default_factory=list)  # Non-fatal warnings/errors

    @property
    def severity_counts(self) -> Dict[str, int]:
        """Count findings grouped by severity level."""
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for finding in self.findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        return counts


@dataclass
class RemediationResult:
    """Represents the outcome of a dry-run preview or applied auto-fix."""

    resource_id: str
    service: str
    region: str
    action: str
    dry_run: bool
    status: str                   # "preview", "applied", "skipped", or "failed"
    previous_setting: Dict[str, Any]
    new_setting: Dict[str, Any]
    message: str
    timestamp: str = ""
