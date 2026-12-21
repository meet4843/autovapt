"""Server-Side Request Forgery (A10) - suspected-parameter detection.

Confirming SSRF reliably needs an out-of-band interaction (Burp Collaborator /
interactsh), which is out of scope for a safe automated run. AutoVAPT therefore
flags parameters that look like they drive a server-side fetch and hands the tester
a precise OOB verification playbook ('Manual Testing Required').
"""
from __future__ import annotations

import re

from ..models import Status, Confidence, HttpEvidence
from .base import BaseCheck, CheckContext, build_finding
from ._points import iter_injection_points

_SSRF_PARAMS = {"url", "uri", "path", "dest", "destination", "redirect", "feed",
                "host", "domain", "site", "callback", "webhook", "proxy", "fetch",
                "load", "page", "file", "src", "source", "target", "link", "image",
                "imageurl", "img", "remote", "resource", "endpoint", "api"}
_URLISH_RE = re.compile(r"^https?://|^//|%2f%2f", re.I)


class SsrfCheck(BaseCheck):
    title = "SSRF (URL-handling parameters)"
    owasp = "A10"
    requires_active = False

    def run(self, ctx: CheckContext) -> list:
        findings = []
        seen = set()
        for pt in iter_injection_points(ctx.profile):
            name = pt["param"].lower()
            val = str(pt["base_params"].get(pt["param"], ""))
            if name not in _SSRF_PARAMS and not _URLISH_RE.search(val):
                continue
            key = (pt["url"].split("?")[0], pt["param"])
            if key in seen:
                continue
            seen.add(key)
            ev = HttpEvidence(method=pt["method"], url=pt["url"],
                              note=f"Parameter '{pt['param']}' appears to control a server-side fetch.")
            findings.append(build_finding(
                "ssrf", url=pt["url"], page=pt["page"], feature=pt["feature"],
                endpoint=pt["url"].split("?")[0], http_method=pt["method"],
                parameter=pt["param"], evidence=[ev], status=Status.MANUAL,
                confidence=Confidence.LOW,
                extra_desc=(f"Parameter '{pt['param']}' may cause the server to fetch a URL. Verify "
                            "with an out-of-band collaborator per the steps below."),
            ))
        return findings
