"""
tests/test_score.py - Phase 4 unit tests for the CloudGuard security score formula.
"""

from models import Finding
from reports.score import calculate_security_score, explain_score, get_score_label


def _make_finding(severity: str, status: str = "open") -> Finding:
    return Finding(
        check_id="TEST",
        service="S3",
        resource_id="res-1",
        region="us-east-1",
        severity=severity,
        title="Test finding",
        risk_explanation="Risk",
        remediation_steps="Fix",
        status=status,
    )


def test_perfect_score_with_no_findings():
    assert calculate_security_score([]) == 100
    assert get_score_label(100) == ("Strong", "green")


def test_score_deductions_match_formula():
    findings = [
        _make_finding("Critical"),  # -15
        _make_finding("High"),      # -10
        _make_finding("Medium"),    # -5
        _make_finding("Low"),       # -2
    ]
    # 100 - (15 + 10 + 5 + 2) = 68
    assert calculate_security_score(findings) == 68
    assert get_score_label(68)[0] == "Needs Attention"


def test_fixed_findings_do_not_reduce_score():
    findings = [
        _make_finding("Critical", status="fixed"),
        _make_finding("High", status="open"),
    ]
    assert calculate_security_score(findings) == 90


def test_score_never_drops_below_zero():
    findings = [_make_finding("Critical") for _ in range(10)]
    assert calculate_security_score(findings) == 0
    assert get_score_label(0) == ("High Risk", "red")


def test_explain_score_includes_formula_and_breakdown():
    findings = [_make_finding("Critical"), _make_finding("Medium")]
    info = explain_score(findings)
    assert info["score"] == 80
    assert info["total_penalty"] == 20
    assert "15×1 Critical" in info["formula_text"]
    assert "5×1 Medium" in info["formula_text"]
