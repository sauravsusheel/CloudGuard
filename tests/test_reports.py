"""
tests/test_reports.py - Phase 6 unit tests for CSV and PDF report exports.
"""

import csv
import io

from reports.csv_report import CSV_HEADERS, findings_to_csv_bytes
from reports.pdf_report import build_pdf_report
from reports.score import explain_score
from scanners.runner import run_demo_scan


def test_csv_report_contains_headers_and_all_findings():
    scan = run_demo_scan(region="us-east-1", save_to_db=False)
    csv_bytes = findings_to_csv_bytes(scan.findings)

    text = csv_bytes.decode("utf-8")
    rows = list(csv.reader(io.StringIO(text)))

    assert rows[0] == CSV_HEADERS
    assert len(rows) == len(scan.findings) + 1
    assert any("cloudguard-demo-public-assets" in row for row in rows)


def test_pdf_report_returns_valid_pdf_bytes():
    scan = run_demo_scan(region="ap-south-1", save_to_db=False)
    scan_info = {
        "id": 1,
        "mode": scan.mode,
        "region": scan.region,
        "timestamp": scan.timestamp,
    }
    score_info = explain_score(scan.findings)

    pdf_bytes = build_pdf_report(scan_info, scan.findings, score_info)

    assert isinstance(pdf_bytes, bytes)
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 1000
