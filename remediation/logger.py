"""
remediation/logger.py - Audit logging helper for CloudGuard auto-fix actions.

Every auto-fix preview (dry-run) and real/demo change is saved to SQLite with:
- UTC timestamp
- Resource ID, service, and region
- Action name and dry_run flag
- Previous setting and new setting (as JSON)
- Status ('preview', 'applied', 'skipped', or 'failed')
"""

from pathlib import Path
from typing import Optional

from database.db import log_remediation, utc_now_iso
from models import RemediationResult


def record_remediation_action(
    result: RemediationResult,
    finding_id: Optional[int] = None,
    db_path: Optional[Path] = None,
) -> int:
    """Attach a UTC timestamp if missing and save the result to SQLite."""
    if not result.timestamp:
        result.timestamp = utc_now_iso()
    return log_remediation(result, finding_id=finding_id, db_path=db_path)
