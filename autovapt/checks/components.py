"""Vulnerable & Outdated Components (A06).

Reports technologies/versions the target *discloses*. Because AutoVAPT does not
ship an offline CVE database, each disclosed version is a 'Manual Testing Required'
item directing the tester to NVD/searchsploit. Nuclei (when enabled) provides the
CVE-matching detections for this category.
"""
from __future__ import annotations

from ..models import Status, Confidence, HttpEvidence
from .base import BaseCheck, CheckContext, build_finding
from ._points import page_label


class ComponentsCheck(BaseCheck):
    title = "Vulnerable/outdated components (version disclosure)"
    owasp = "A06"
    requires_active = False

    def run(self, ctx: CheckContext) -> list:
        findings = []
        for tech in ctx.profile.technologies:
            name = tech.get("name")
            version = tech.get("version")
            source = tech.get("source", "")
            if not name:
                continue
            if not version:
                continue  # only flag when a concrete version is disclosed
            ev = HttpEvidence(method="GET", url=ctx.config.target,
                              note=f"Disclosed via {source}: {name} {version}")
            findings.append(build_finding(
                "outdated_component", url=ctx.config.target, page=page_label(ctx.config.target),
                feature="Technology stack", endpoint=ctx.config.target,
                parameter=f"{name} {version}", evidence=[ev], status=Status.MANUAL,
                confidence=Confidence.LOW, name_suffix=f"{name} {version}",
                extra_desc=(f"The target discloses {name} version {version} (via {source}). "
                            "Look this version up on NVD/searchsploit for known CVEs."),
            ))
        return findings
