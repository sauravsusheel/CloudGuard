"""
database/db.py - SQLite storage for CloudGuard scan history and audit logs.

Why SQLite?
- Built directly into Python (no separate database server to install)
- Stores everything in one local file: data/cloudguard.db
- Automatically ignored by .gitignore so your scan history stays private
"""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import config
from models import Finding, RemediationResult, ScanResult


def utc_now_iso() -> str:
    """Return the current UTC time as a clean ISO-8601 string."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    """Open a SQLite connection and make sure the parent folder exists."""
    target = Path(db_path) if db_path else config.DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target))
    conn.row_factory = sqlite3.Row  # Lets us read columns by name (dict-like)
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Optional[Path] = None) -> None:
    """Create the database tables if they do not already exist."""
    with get_connection(db_path) as conn:
        # Table 1: High-level summary of every scan run
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                mode TEXT NOT NULL,
                region TEXT NOT NULL,
                profile TEXT,
                total_findings INTEGER NOT NULL,
                critical_count INTEGER NOT NULL,
                high_count INTEGER NOT NULL,
                medium_count INTEGER NOT NULL,
                low_count INTEGER NOT NULL,
                score INTEGER NOT NULL
            )
            """
        )

        # Table 2: Individual findings belonging to each scan
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                check_id TEXT NOT NULL,
                service TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                region TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                risk_explanation TEXT NOT NULL,
                remediation_steps TEXT NOT NULL,
                auto_fixable INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'open',
                details_json TEXT NOT NULL DEFAULT '{}',
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            )
            """
        )

        # Table 3: Audit log for every auto-fix preview and applied change
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS remediation_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                finding_id INTEGER,
                service TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                region TEXT NOT NULL,
                action TEXT NOT NULL,
                dry_run INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL,
                previous_setting_json TEXT NOT NULL DEFAULT '{}',
                new_setting_json TEXT NOT NULL DEFAULT '{}',
                message TEXT NOT NULL DEFAULT '',
                FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE SET NULL
            )
            """
        )
        conn.commit()


def save_scan(result: ScanResult, db_path: Optional[Path] = None) -> int:
    """
    Save a ScanResult and all of its findings to SQLite.
    Updates result.scan_id and each finding.db_id in place, and returns scan_id.
    """
    init_db(db_path)
    counts = result.severity_counts

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                timestamp, mode, region, profile,
                total_findings, critical_count, high_count,
                medium_count, low_count, score
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result.timestamp,
                result.mode,
                result.region,
                result.profile,
                len(result.findings),
                counts["Critical"],
                counts["High"],
                counts["Medium"],
                counts["Low"],
                result.score,
            ),
        )
        scan_id = int(cursor.lastrowid)
        result.scan_id = scan_id

        for finding in result.findings:
            f_cursor = conn.execute(
                """
                INSERT INTO findings (
                    scan_id, check_id, service, resource_id, region,
                    severity, title, risk_explanation, remediation_steps,
                    auto_fixable, status, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    finding.check_id,
                    finding.service,
                    finding.resource_id,
                    finding.region,
                    finding.severity,
                    finding.title,
                    finding.risk_explanation,
                    finding.remediation_steps,
                    1 if finding.auto_fixable else 0,
                    finding.status,
                    json.dumps(finding.details),
                ),
            )
            finding.db_id = int(f_cursor.lastrowid)

        conn.commit()
    return scan_id


def get_scans(db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Return all past scans ordered from oldest to newest (good for charts)."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY id ASC"
        ).fetchall()
    return [dict(row) for row in rows]


def get_latest_scan(db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """Return the most recent scan summary, or None if no scans exist yet."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT 1"
        ).fetchone()
    return dict(row) if row else None


def get_findings_for_scan(
    scan_id: int,
    db_path: Optional[Path] = None,
) -> List[Finding]:
    """Load all findings belonging to a specific scan ID."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC",
            (scan_id,),
        ).fetchall()

    findings: List[Finding] = []
    for row in rows:
        findings.append(
            Finding(
                check_id=row["check_id"],
                service=row["service"],
                resource_id=row["resource_id"],
                region=row["region"],
                severity=row["severity"],
                title=row["title"],
                risk_explanation=row["risk_explanation"],
                remediation_steps=row["remediation_steps"],
                auto_fixable=bool(row["auto_fixable"]),
                status=row["status"],
                details=json.loads(row["details_json"] or "{}"),
                db_id=row["id"],
            )
        )
    return findings


def mark_finding_fixed(
    finding_id: int,
    db_path: Optional[Path] = None,
) -> None:
    """Update a finding's status to 'fixed' after a successful remediation."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        conn.execute(
            "UPDATE findings SET status = 'fixed' WHERE id = ?",
            (finding_id,),
        )
        conn.commit()


def update_scan_score(
    scan_id: int,
    new_score: int,
    open_counts: Dict[str, int],
    db_path: Optional[Path] = None,
) -> None:
    """Refresh a scan's score and open counts after auto-fix updates a finding."""
    init_db(db_path)
    total_open = sum(open_counts.values())
    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE scans
            SET total_findings = ?,
                critical_count = ?,
                high_count = ?,
                medium_count = ?,
                low_count = ?,
                score = ?
            WHERE id = ?
            """,
            (
                total_open,
                open_counts.get("Critical", 0),
                open_counts.get("High", 0),
                open_counts.get("Medium", 0),
                open_counts.get("Low", 0),
                new_score,
                scan_id,
            ),
        )
        conn.commit()


def log_remediation(
    result: RemediationResult,
    finding_id: Optional[int] = None,
    db_path: Optional[Path] = None,
) -> int:
    """Record a remediation preview or executed fix in the audit log table."""
    init_db(db_path)
    timestamp = result.timestamp or utc_now_iso()
    result.timestamp = timestamp

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO remediation_logs (
                timestamp, finding_id, service, resource_id, region,
                action, dry_run, status, previous_setting_json,
                new_setting_json, message
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                finding_id,
                result.service,
                result.resource_id,
                result.region,
                result.action,
                1 if result.dry_run else 0,
                result.status,
                json.dumps(result.previous_setting),
                json.dumps(result.new_setting),
                result.message,
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_remediation_logs(db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Return all remediation log entries (newest first)."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM remediation_logs ORDER BY id DESC"
        ).fetchall()

    logs: List[Dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        item["dry_run"] = bool(item["dry_run"])
        item["previous_setting"] = json.loads(item.pop("previous_setting_json") or "{}")
        item["new_setting"] = json.loads(item.pop("new_setting_json") or "{}")
        logs.append(item)
    return logs
