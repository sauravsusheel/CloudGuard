"""
reports/pdf_report.py - Export a clean CloudGuard security report as PDF.

Uses fpdf2 (pure Python, lightweight, beginner-friendly).
"""

from typing import Any, Dict, Iterable

from fpdf import FPDF

from models import Finding


def _latin1_safe(text: Any) -> str:
    """
    Convert common Unicode punctuation to plain ASCII so PDF core fonts
    (Helvetica) render every line cleanly without raising encoding errors.
    """
    raw = str(text or "")
    replacements = {
        "\u2014": "-",   # em dash
        "\u2013": "-",   # en dash
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u00d7": "x",   # multiplication sign
        "\u2192": "->",  # arrow
        "\u2022": "*",   # bullet
    }
    for src, dst in replacements.items():
        raw = raw.replace(src, dst)
    return raw.encode("latin-1", errors="replace").decode("latin-1")


class CloudGuardPDF(FPDF):
    """Simple custom PDF class with a consistent header and page footer."""

    def header(self) -> None:
        self.set_font("Helvetica", "B", 14)
        self.cell(0, 8, "CloudGuard Security Assessment Report", new_x="LMARGIN", new_y="NEXT")
        self.set_font("Helvetica", "", 9)
        self.set_text_color(100, 100, 100)
        self.cell(0, 5, "Automated Detection and Remediation for AWS", new_x="LMARGIN", new_y="NEXT")
        self.set_text_color(0, 0, 0)
        self.ln(3)

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(120, 120, 120)
        self.cell(0, 8, f"Page {self.page_no()}", align="C")


def build_pdf_report(
    scan_info: Dict[str, Any],
    findings: Iterable[Finding],
    score_info: Dict[str, Any],
) -> bytes:
    """Generate a PDF summary report and return it as raw bytes."""
    pdf = CloudGuardPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Scan Metadata Summary
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 7, "Scan Summary", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(
        0,
        6,
        _latin1_safe(
            f"Scan ID: #{scan_info.get('id', 'N/A')}   |   "
            f"Mode: {str(scan_info.get('mode', 'demo')).upper()}   |   "
            f"Region: {scan_info.get('region', 'us-east-1')}"
        ),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.cell(
        0,
        6,
        _latin1_safe(f"Timestamp (UTC): {scan_info.get('timestamp', '')}"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.ln(3)

    # Security Score Box
    counts = score_info.get("counts", {})
    pdf.set_fill_color(240, 244, 248)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(
        0,
        9,
        _latin1_safe(
            f"Security Score: {score_info.get('score', 0)} / 100 "
            f"({score_info.get('label', '')})"
        ),
        fill=True,
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.set_font("Helvetica", "", 9)
    pdf.multi_cell(pdf.epw, 5, _latin1_safe(score_info.get("formula_text", "")), new_x="LMARGIN", new_y="NEXT")
    pdf.cell(
        0,
        6,
        _latin1_safe(
            f"Open counts -> Critical: {counts.get('Critical', 0)}  |  "
            f"High: {counts.get('High', 0)}  |  "
            f"Medium: {counts.get('Medium', 0)}  |  "
            f"Low: {counts.get('Low', 0)}"
        ),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.ln(4)

    # Detailed Findings List
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 7, "Detailed Findings", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1)

    findings_list = list(findings)
    if not findings_list:
        pdf.set_font("Helvetica", "", 10)
        pdf.cell(0, 6, "No security misconfigurations found.", new_x="LMARGIN", new_y="NEXT")
    else:
        for idx, f in enumerate(findings_list, start=1):
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "B", 10)
            pdf.multi_cell(
                pdf.epw,
                5,
                _latin1_safe(
                    f"{idx}. [{f.severity.upper()} | {f.status.upper()}] "
                    f"{f.service} - {f.resource_id} ({f.region})"
                ),
                new_x="LMARGIN",
                new_y="NEXT",
            )
            pdf.set_font("Helvetica", "I", 9)
            pdf.multi_cell(pdf.epw, 5, _latin1_safe(f"Issue: {f.title}"), new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 9)
            pdf.multi_cell(pdf.epw, 4.5, _latin1_safe(f"Risk: {f.risk_explanation}"), new_x="LMARGIN", new_y="NEXT")
            pdf.multi_cell(
                pdf.epw,
                4.5,
                _latin1_safe(f"Remediation Steps:\n{f.remediation_steps}"),
                new_x="LMARGIN",
                new_y="NEXT",
            )
            auto_label = "Yes (S3 / SG only)" if f.auto_fixable else "No (manual fix)"
            pdf.cell(0, 5, _latin1_safe(f"Auto-Fix Supported: {auto_label}"), new_x="LMARGIN", new_y="NEXT")
            pdf.ln(3)

    output = pdf.output()
    return bytes(output)
