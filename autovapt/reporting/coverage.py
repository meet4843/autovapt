"""OWASP Top 10 (2021) coverage matrix.

Produces an honest, per-category view of what the scan actually tested:
  Tested            - the automated engines exercise this category meaningfully.
  Partially Tested  - only some aspects are automated; human testing is still needed.
  Not Tested        - this category is not covered by automation here and MUST be
                      assessed manually. It is NEVER reported as 'secure'.

The status is derived from which engines ran (native / nuclei / zap[+active]) and the
documented capability of each, not from whether findings happened to appear.
"""
from __future__ import annotations

from ..models import OWASP_2021

TESTED = "Tested"
PARTIAL = "Partially Tested"
NOT_TESTED = "Not Tested (manual required)"

# Static description of automation capability + the manual gap per category.
_CAPABILITY = {
    "A01": {
        "native": "CSRF token-absence, IDOR parameter flagging, open-redirect probing, unauthenticated access to admin-looking paths.",
        "native_status": PARTIAL,
        "manual": "Authorization logic (horizontal/vertical access, IDOR ownership) must be verified with multiple accounts - automation cannot judge who should access what.",
    },
    "A02": {
        "native": "Cleartext-HTTP / login-over-HTTP detection, HSTS presence.",
        "native_status": PARTIAL,
        "manual": "TLS protocol/cipher strength and certificate validity require testssl.sh / sslscan - not assessed natively.",
    },
    "A03": {
        "native": "Error-based & boolean SQL injection, reflected XSS (context-aware reflection).",
        "native_status": TESTED,
        "manual": "Stored/DOM XSS, second-order & blind injection, and non-SQL injection (command/LDAP/XXE/SSTI) need manual testing or active-scan engines.",
    },
    "A04": {
        "native": "Not automatable - insecure design is a threat-modelling / business-logic concern.",
        "native_status": NOT_TESTED,
        "manual": "Perform threat modelling and business-logic abuse-case testing manually. No scanner can confirm secure design.",
    },
    "A05": {
        "native": "Missing security headers, insecure cookie flags, directory listing, verbose errors, permissive CORS, clickjacking, sensitive-file/VCS exposure, comment leakage.",
        "native_status": TESTED,
        "manual": "Environment hardening (unused services, default accounts, cloud config) needs manual/infra review.",
    },
    "A06": {
        "native": "Technology/version disclosure (pointer to NVD).",
        "native_status": PARTIAL,
        "manual": "Mapping disclosed versions to CVEs and dependency/SBOM review. Nuclei adds CVE template matching.",
    },
    "A07": {
        "native": "Login-form detection; lockout & default-credential checks (manual unless --allow-intrusive).",
        "native_status": PARTIAL,
        "manual": "Brute-force resistance, MFA, session fixation/rotation and password policy need authorized active testing (Burp Intruder / Hydra).",
    },
    "A08": {
        "native": "Not covered natively.",
        "native_status": NOT_TESTED,
        "manual": "Insecure deserialization, unsigned updates and CI/CD integrity require code/config review. Nuclei may add some detections.",
    },
    "A09": {
        "native": "Not externally observable.",
        "native_status": NOT_TESTED,
        "manual": "Logging/alerting/monitoring coverage must be reviewed with the operations team - it cannot be tested from the outside.",
    },
    "A10": {
        "native": "URL-handling parameter flagging (SSRF-suspect).",
        "native_status": PARTIAL,
        "manual": "Confirm SSRF with an out-of-band collaborator (Burp Collaborator / interactsh). Native engine does not send OOB payloads.",
    },
}

# Engine upgrades: engine -> {category: upgraded_status}
_NUCLEI_UPGRADE = {"A06": TESTED, "A03": TESTED, "A05": TESTED, "A10": PARTIAL,
                   "A08": PARTIAL, "A07": PARTIAL, "A02": PARTIAL}
_ZAP_PASSIVE_UPGRADE = {"A05": TESTED, "A03": PARTIAL, "A01": PARTIAL, "A02": PARTIAL}
_ZAP_ACTIVE_UPGRADE = {"A03": TESTED, "A01": PARTIAL, "A10": PARTIAL, "A07": PARTIAL}

_RANK = {NOT_TESTED: 0, PARTIAL: 1, TESTED: 2}


def _best(a, b):
    return a if _RANK[a] >= _RANK[b] else b


def compute_coverage(engines_used, findings, zap_active=False) -> dict:
    counts = {}
    for f in findings:
        counts[f.owasp_category] = counts.get(f.owasp_category, 0) + 1

    matrix = {}
    for key in OWASP_2021:
        cap = _CAPABILITY[key]
        status = cap["native_status"] if "native" in engines_used else NOT_TESTED
        engine_notes = []
        if "native" in engines_used:
            engine_notes.append("native")
        if "nuclei" in engines_used:
            status = _best(status, _NUCLEI_UPGRADE.get(key, NOT_TESTED))
            if key in _NUCLEI_UPGRADE:
                engine_notes.append("nuclei")
        if "zap" in engines_used:
            status = _best(status, _ZAP_PASSIVE_UPGRADE.get(key, NOT_TESTED))
            if zap_active:
                status = _best(status, _ZAP_ACTIVE_UPGRADE.get(key, NOT_TESTED))
            engine_notes.append("zap" + ("(+active)" if zap_active else ""))

        # A04/A09 are never "Tested" by any engine here.
        if key in ("A04", "A09"):
            status = NOT_TESTED

        matrix[key] = {
            "key": key,
            "label": OWASP_2021[key],
            "status": status,
            "automated_methods": cap["native"],
            "engines": engine_notes,
            "manual_gap": cap["manual"],
            "findings": counts.get(key, 0),
        }
    return matrix


def coverage_summary(matrix) -> dict:
    out = {TESTED: 0, PARTIAL: 0, NOT_TESTED: 0}
    for v in matrix.values():
        out[v["status"]] += 1
    return out
