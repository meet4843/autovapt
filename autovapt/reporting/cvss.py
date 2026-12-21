"""CVSS v3.1 base-score calculator.

Scores are computed from a CVSS v3.1 base vector using the official formula
(FIRST.org CVSS v3.1 specification, section 7.1). AutoVAPT attaches a *documented*
base vector to each vulnerability class and derives the numeric score here - it does
not invent scores. The vector is printed alongside the score so an authorized tester
can re-derive or adjust it (e.g. in an official CVSS calculator) for their environment.
"""
from __future__ import annotations

import math
from typing import Tuple

# Metric weights per CVSS v3.1 specification.
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.00}
# Privileges Required depends on Scope.
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}


def _roundup(value: float) -> float:
    """Official CVSS v3.1 Roundup: round up to one decimal place."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict:
    metrics = {}
    v = vector.strip()
    if v.upper().startswith("CVSS:3"):
        v = v.split("/", 1)[1] if "/" in v else v
    for part in v.split("/"):
        if ":" in part:
            k, val = part.split(":", 1)
            metrics[k.upper()] = val.upper()
    return metrics


def base_score(vector: str) -> Tuple[float, str]:
    """Return (base_score, severity_label) for a CVSS v3.1 base vector string.

    Accepts e.g. 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N' or the metrics only.
    """
    m = parse_vector(vector)
    try:
        av = _AV[m["AV"]]
        ac = _AC[m["AC"]]
        ui = _UI[m["UI"]]
        scope_changed = m["S"] == "C"
        pr_table = _PR_CHANGED if scope_changed else _PR_UNCHANGED
        pr = pr_table[m["PR"]]
        c = _CIA[m["C"]]
        i = _CIA[m["I"]]
        a = _CIA[m["A"]]
    except KeyError as exc:
        raise ValueError(f"Invalid/incomplete CVSS v3.1 vector '{vector}' (missing {exc})")

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * math.pow(iss - 0.02, 15)
    else:
        impact = 6.42 * iss

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        score = 0.0
    elif scope_changed:
        score = _roundup(min(1.08 * (impact + exploitability), 10))
    else:
        score = _roundup(min(impact + exploitability, 10))

    return round(score, 1), severity_label(score)


def severity_label(score: float) -> str:
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def full_vector(metrics_only: str) -> str:
    """Prefix a metrics-only string with the CVSS:3.1 identifier."""
    metrics_only = metrics_only.strip()
    if metrics_only.upper().startswith("CVSS:3"):
        return metrics_only
    return "CVSS:3.1/" + metrics_only
