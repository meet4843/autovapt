"""Core data models for AutoVAPT.

These dataclasses are the single source of truth that flows from the discovery
and detection phases into the reporting phase. Keeping them strongly typed avoids
"generic vulnerability list" reports: every Finding is anchored to a concrete
URL / endpoint / parameter with redacted request + response evidence.
"""
from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"

    @property
    def order(self) -> int:
        return {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}[self.value]


class Confidence(str, Enum):
    """How certain the automated engine is. Drives the human-review workflow."""
    HIGH = "High"        # Deterministic evidence (e.g. payload reflected unencoded)
    MEDIUM = "Medium"    # Strong indicator, some chance of false positive
    LOW = "Low"          # Heuristic / weak signal
    INFO = "Informational"


class Status(str, Enum):
    """Verification status of a finding.

    CONFIRMED  - automated evidence is conclusive for an authorized tester.
    SUSPECTED  - strong indicators; needs a human to confirm exploitability.
    MANUAL     - the category inherently needs human judgement (e.g. IDOR, access control).
    NOT_DETECTED - the check ran and found nothing (NOT the same as "secure").
    """
    CONFIRMED = "Confirmed"
    SUSPECTED = "Suspected"
    MANUAL = "Manual Testing Required"
    NOT_DETECTED = "Not Detected"


# OWASP Top 10 - 2021 canonical categories.
OWASP_2021 = {
    "A01": "A01:2021 - Broken Access Control",
    "A02": "A02:2021 - Cryptographic Failures",
    "A03": "A03:2021 - Injection",
    "A04": "A04:2021 - Insecure Design",
    "A05": "A05:2021 - Security Misconfiguration",
    "A06": "A06:2021 - Vulnerable and Outdated Components",
    "A07": "A07:2021 - Identification and Authentication Failures",
    "A08": "A08:2021 - Software and Data Integrity Failures",
    "A09": "A09:2021 - Security Logging and Monitoring Failures",
    "A10": "A10:2021 - Server-Side Request Forgery (SSRF)",
}


@dataclass
class HttpEvidence:
    """A redacted request/response pair captured as proof for a finding."""
    method: str = "GET"
    url: str = ""
    request_headers: dict = field(default_factory=dict)
    request_body: str = ""
    response_status: Optional[int] = None
    response_headers: dict = field(default_factory=dict)
    response_excerpt: str = ""          # trimmed + redacted body snippet
    note: str = ""                       # what to look at in this evidence

    def to_dict(self) -> dict:
        return {
            "method": self.method,
            "url": self.url,
            "request_headers": self.request_headers,
            "request_body": self.request_body,
            "response_status": self.response_status,
            "response_headers": self.response_headers,
            "response_excerpt": self.response_excerpt,
            "note": self.note,
        }


@dataclass
class ManualVerification:
    """Everything an authorized tester needs to reproduce/confirm by hand."""
    tools: list = field(default_factory=list)          # e.g. ["Burp Suite", "browser"]
    steps: list = field(default_factory=list)          # ordered human steps
    payloads: list = field(default_factory=list)       # concrete payloads to try
    expected_behaviour: str = ""                       # what "vulnerable" looks like
    evidence_to_capture: str = ""                      # what proves it

    def to_dict(self) -> dict:
        return {
            "tools": self.tools,
            "steps": self.steps,
            "payloads": self.payloads,
            "expected_behaviour": self.expected_behaviour,
            "evidence_to_capture": self.evidence_to_capture,
        }


@dataclass
class Finding:
    name: str
    owasp_category: str                     # key in OWASP_2021, e.g. "A03"
    cwe: str = ""                           # e.g. "CWE-89"
    severity: Severity = Severity.INFO
    confidence: Confidence = Confidence.LOW
    status: Status = Status.SUSPECTED

    # Exact location
    url: str = ""
    page: str = ""                          # human label, e.g. "Search page"
    feature: str = ""                       # app feature, e.g. "Product search"
    endpoint: str = ""
    http_method: str = "GET"
    parameter: str = ""                     # the affected parameter / field / cookie

    # CVSS v3.1 (computed from a documented vector, never fabricated)
    cvss_vector: str = ""
    cvss_score: float = 0.0

    description: str = ""                    # why this is suspected
    impact: str = ""
    remediation: str = ""
    references: list = field(default_factory=list)

    evidence: list = field(default_factory=list)       # list[HttpEvidence]
    manual: Optional[ManualVerification] = None

    source_engine: str = "native"           # native | zap | nuclei
    finding_id: str = ""

    def __post_init__(self):
        if not self.finding_id:
            self.finding_id = self._generate_id()

    def _generate_id(self) -> str:
        """Stable, human-friendly ID derived from the finding's fingerprint."""
        basis = f"{self.owasp_category}|{self.name}|{self.endpoint}|{self.parameter}|{self.http_method}"
        digest = hashlib.sha1(basis.encode("utf-8")).hexdigest()[:8].upper()
        return f"AV-{self.owasp_category}-{digest}"

    @property
    def owasp_label(self) -> str:
        return OWASP_2021.get(self.owasp_category, self.owasp_category)

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "name": self.name,
            "owasp_category": self.owasp_category,
            "owasp_label": self.owasp_label,
            "cwe": self.cwe,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "status": self.status.value,
            "url": self.url,
            "page": self.page,
            "feature": self.feature,
            "endpoint": self.endpoint,
            "http_method": self.http_method,
            "parameter": self.parameter,
            "cvss_vector": self.cvss_vector,
            "cvss_score": self.cvss_score,
            "description": self.description,
            "impact": self.impact,
            "remediation": self.remediation,
            "references": self.references,
            "evidence": [e.to_dict() for e in self.evidence],
            "manual": self.manual.to_dict() if self.manual else None,
            "source_engine": self.source_engine,
        }


@dataclass
class Form:
    url: str                                # page the form lives on
    action: str                             # resolved absolute submit URL
    method: str = "GET"
    inputs: list = field(default_factory=list)   # list[dict(name,type,value)]
    has_csrf_token: bool = False
    csrf_field: str = ""

    @property
    def param_names(self) -> list:
        return [i.get("name") for i in self.inputs if i.get("name")]


@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    params: list = field(default_factory=list)      # query/body param names
    source: str = "crawl"                            # crawl | form | robots | sitemap | api

    def key(self) -> str:
        return f"{self.method} {self.url}"


@dataclass
class CookieInfo:
    name: str
    domain: str = ""
    path: str = "/"
    secure: bool = False
    httponly: bool = False
    samesite: str = ""


@dataclass
class TargetProfile:
    """Everything discovery learned about the target. Feeds all checks + report."""
    base_url: str
    discovered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    endpoints: list = field(default_factory=list)       # list[Endpoint]
    forms: list = field(default_factory=list)           # list[Form]
    cookies: list = field(default_factory=list)         # list[CookieInfo]
    technologies: list = field(default_factory=list)    # list[dict(name,version,source)]
    api_endpoints: list = field(default_factory=list)
    emails: list = field(default_factory=list)
    comments: list = field(default_factory=list)

    def summary(self) -> dict:
        return {
            "base_url": self.base_url,
            "endpoints": len(self.endpoints),
            "forms": len(self.forms),
            "cookies": len(self.cookies),
            "technologies": len(self.technologies),
            "api_endpoints": len(self.api_endpoints),
        }


@dataclass
class ScanResult:
    target: str
    started_at: str
    finished_at: str = ""
    profile: Optional[TargetProfile] = None
    findings: list = field(default_factory=list)        # list[Finding]
    coverage: dict = field(default_factory=dict)        # category -> CoverageEntry dict
    engines_used: list = field(default_factory=list)
    authenticated: bool = False
    scan_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def findings_sorted(self) -> list:
        return sorted(
            self.findings,
            key=lambda f: (f.severity.order, -f.cvss_score, f.owasp_category),
        )
