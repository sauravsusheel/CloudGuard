"""
reports/csv_report.py - Export CloudGuard findings to CSV format.

Uses Python's built-in csv and io modules (no extra dependencies).
"""

import csv
import io
from typing import Iterable

from models import Finding

CSV_HEADERS = [
    "Check ID",
    "Status",
    "Severity",
    "Service",
    "Resource ID",
    "Region",
    "Title",
    "Auto-Fix Supported",
    "Risk Explanation",
    "Remediation Steps",
]


def findings_to_csv_bytes(findings: Iterable[Finding]) -> bytes:
    """Serialize findings into UTF-8 CSV bytes ready for Streamlit download."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(CSV_HEADERS)

    for f in findings:
        writer.writerow(
            [
                f.check_id,
                f.status,
                f.severity,
                f.service,
                f.resource_id,
                f.region,
                f.title,
                "Yes" if f.auto_fixable else "No",
                f.risk_explanation,
                f.remediation_steps.replace("\n", " | "),
            ]
        )

    return buffer.getvalue().encode("utf-8")
