"""Sensitive information disclosure from crawled content (HTML comments, markers).

Flags HTML comments and inline markers that leak secrets, internal hosts, debug
notes or credentials. Keeps noise low by requiring a sensitive keyword.
"""
from __future__ import annotations

import re

from ..models import Status, Confidence, HttpEvidence
from .base import BaseCheck, CheckContext, build_finding
from ._points import page_label

_SENSITIVE_WORDS = re.compile(
    r"\b(password|passwd|pwd|secret|api[_-]?key|apikey|token|todo|fixme|hack|"
    r"backdoor|debug|internal|staging|localhost|root|credential|aws_|private[_-]?key|"
    r"bearer|authorization)\b", re.I)


class DisclosureCheck(BaseCheck):
    title = "Sensitive information disclosure (comments/markers)"
    owasp = "A05"
    requires_active = False

    def run(self, ctx: CheckContext) -> list:
        findings = []
        for comment in ctx.profile.comments:
            m = _SENSITIVE_WORDS.search(comment)
            if not m:
                continue
            snippet = comment.strip()
            if len(snippet) > 200:
                snippet = snippet[:200] + "..."
            ev = HttpEvidence(method="GET", url=ctx.config.target,
                              response_excerpt=f"<!-- {snippet} -->",
                              note=f"Sensitive keyword '{m.group(0)}' in an HTML comment.")
            findings.append(build_finding(
                "info_disclosure", url=ctx.config.target, page="(various crawled pages)",
                feature="HTML source comments", endpoint=ctx.config.target,
                parameter=f"comment containing '{m.group(0)}'", evidence=[ev],
                status=Status.SUSPECTED, confidence=Confidence.MEDIUM,
                name_suffix="HTML comment",
                extra_desc=(f"An HTML comment exposes a sensitive keyword ('{m.group(0)}'). Review "
                            "whether it leaks credentials, internal hosts or logic."),
            ))
        return findings
