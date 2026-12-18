"""CVSS v3.x base score from a vector string (OSV only ships vectors)."""
from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}

SEVERITIES = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def rank(severity: str) -> int:
    try:
        return SEVERITIES.index((severity or "UNKNOWN").upper())
    except ValueError:
        return 0


def normalize_severity(label: str | None) -> str:
    s = (label or "").strip().upper()
    if s == "MODERATE":
        s = "MEDIUM"
    if s in ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
        return "LOW" if s == "NONE" else s
    return "UNKNOWN"


def severity_for(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _roundup(x: float) -> float:
    i = round(x * 100000)
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def base_score_v3(vector: str) -> float | None:
    """Return the CVSS 3.0/3.1 base score, or None if the vector is not v3."""
    if not vector or not vector.upper().startswith("CVSS:3"):
        return None
    try:
        m = dict(p.split(":", 1) for p in vector.upper().split("/")[1:])
        changed = m["S"] == "C"
        pr = (_PR_C if changed else _PR_U)[m["PR"]]
        iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    if changed:
        return _roundup(min(1.08 * (impact + expl), 10))
    return _roundup(min(impact + expl, 10))
