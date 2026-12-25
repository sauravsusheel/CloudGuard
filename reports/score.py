"""
reports/score.py - Security score calculation (0 to 100) for CloudGuard.

Formula:
    score = max(0, 100 - (15*Critical + 10*High + 5*Medium + 2*Low))

Why this formula?
- Simple enough for any beginner or reviewer to double-check in their head
- Weights more dangerous risks higher than lower ones
- Always stays cleanly between 0 and 100
"""

from typing import Dict, Iterable, Tuple

import config
from models import Finding


def calculate_security_score(findings: Iterable[Finding]) -> int:
    """
    Calculate the 0-100 security score from all *open* findings.
    Findings marked as 'fixed' no longer subtract points.
    """
    penalty = 0
    for finding in findings:
        if finding.status != "open":
            continue
        penalty += config.SCORE_PENALTIES.get(finding.severity, 0)

    return max(0, 100 - penalty)


def count_open_by_severity(findings: Iterable[Finding]) -> Dict[str, int]:
    """Count open findings grouped by severity."""
    counts = {level: 0 for level in config.SEVERITY_ORDER}
    for finding in findings:
        if finding.status == "open" and finding.severity in counts:
            counts[finding.severity] += 1
    return counts


def get_score_label(score: int) -> Tuple[str, str]:
    """Return (label, color_name) describing how healthy a score is."""
    if score >= 90:
        return ("Strong", "green")
    if score >= 70:
        return ("Fair", "orange")
    if score >= 40:
        return ("Needs Attention", "orange")
    return ("High Risk", "red")


def explain_score(findings: Iterable[Finding]) -> Dict[str, object]:
    """Return a full breakdown of how the security score was calculated."""
    counts = count_open_by_severity(findings)
    penalties = {
        level: counts[level] * config.SCORE_PENALTIES[level]
        for level in config.SEVERITY_ORDER
    }
    total_penalty = sum(penalties.values())
    score = max(0, 100 - total_penalty)
    label, color = get_score_label(score)

    return {
        "score": score,
        "label": label,
        "color": color,
        "counts": counts,
        "penalties": penalties,
        "total_penalty": total_penalty,
        "formula_text": (
            "Score = max(0, 100 - ("
            f"15×{counts['Critical']} Critical + "
            f"10×{counts['High']} High + "
            f"5×{counts['Medium']} Medium + "
            f"2×{counts['Low']} Low"
            f")) = max(0, 100 - {total_penalty}) = {score}"
        ),
    }
