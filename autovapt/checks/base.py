"""Check framework: base class, context, and the finding-builder.

`build_finding` is the single place that turns a detection (a vuln *kind* plus the
concrete location/evidence the engine found) into a fully-populated Finding:
it pulls the factual template from the knowledge base, computes the CVSS score from
the documented vector, and attaches the manual-verification playbook. This guarantees
every finding in the report carries payloads, manual steps, tools, impact, remediation,
references, CWE and a (re-derivable) CVSS score.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ..logging_setup import get_logger
from ..models import (Finding, HttpEvidence, ManualVerification, Severity,
                      Confidence, Status)
from ..reporting import cvss
from .knowledge import get_kb

logger = get_logger()


@dataclass
class CheckContext:
    client: object            # HttpClient
    scope: object             # ScopeGuard
    config: object            # ScanConfig
    profile: object           # TargetProfile
    progress: object = None   # optional callback(str)

    def emit(self, msg: str):
        logger.info(msg)
        if self.progress:
            self.progress(msg)


def build_finding(kind: str, *, url="", page="", feature="", endpoint="",
                  http_method="GET", parameter="", evidence=None,
                  extra_desc="", status: Optional[Status] = None,
                  severity: Optional[Severity] = None,
                  confidence: Optional[Confidence] = None,
                  name_suffix="", source_engine="native") -> Finding:
    kb = get_kb(kind)
    vector = cvss.full_vector(kb["cvss"])
    score, _label = cvss.base_score(vector)

    sev = severity or kb["severity"]
    conf = confidence or kb["confidence"]

    # Default status derived from confidence unless caller overrides.
    if status is None:
        if conf == Confidence.HIGH:
            status = Status.CONFIRMED
        elif conf == Confidence.MEDIUM:
            status = Status.SUSPECTED
        else:
            status = Status.MANUAL

    description = _build_description(kb, kind, parameter, feature, extra_desc)

    manual = ManualVerification(
        tools=list(kb.get("tools", [])),
        steps=list(kb.get("steps", [])),
        payloads=list(kb.get("payloads", [])),
        expected_behaviour=kb.get("expected", ""),
        evidence_to_capture=kb.get("evidence", ""),
    )

    name = kb["name"] + (f" - {name_suffix}" if name_suffix else "")

    return Finding(
        name=name,
        owasp_category=kb["owasp"],
        cwe=kb["cwe"],
        severity=sev,
        confidence=conf,
        status=status,
        url=url,
        page=page,
        feature=feature,
        endpoint=endpoint or url,
        http_method=http_method,
        parameter=parameter,
        cvss_vector=vector,
        cvss_score=score,
        description=description,
        impact=kb["impact"],
        remediation=kb["remediation"],
        references=list(kb.get("refs", [])),
        evidence=list(evidence or []),
        manual=manual,
        source_engine=source_engine,
    )


def _build_description(kb, kind, parameter, feature, extra_desc):
    loc_bits = []
    if feature:
        loc_bits.append(f"application feature '{feature}'")
    if parameter:
        loc_bits.append(f"parameter '{parameter}'")
    loc = (" affecting the " + " / ".join(loc_bits)) if loc_bits else ""
    base = f"This {kb['name'].split(' - ')[0]} was flagged{loc}. "
    why = extra_desc or "The automated engine observed behaviour consistent with this weakness."
    return base + why


class BaseCheck:
    """Subclass and implement run(); set `kind`, `owasp`, `title`."""
    title = "base"
    owasp = ""              # category this check contributes coverage to
    requires_active = True  # whether it sends payloads (vs passive inspection)
    requires_intrusive = False

    def enabled(self, config) -> bool:
        if self.requires_intrusive and not config.allow_intrusive:
            return False
        if self.requires_active and not config.allow_active:
            return False
        return True

    def run(self, ctx: CheckContext) -> list:
        raise NotImplementedError
