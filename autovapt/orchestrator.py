"""Scan orchestration: discovery -> native checks -> engines -> coverage -> report."""
from __future__ import annotations

import os
import time
from datetime import datetime, timezone

from .config import ScanConfig
from .logging_setup import get_logger
from .scope import ScopeGuard, ScopeError
from .http_client import HttpClient, BudgetExceeded
from .discovery import Crawler, fingerprint
from .checks.base import CheckContext
from .checks.registry import native_checks
from .engines.nuclei_engine import NucleiEngine
from .engines.zap_engine import ZapEngine
from .models import ScanResult
from .reporting.coverage import compute_coverage
from .reporting.pdf_report import generate_pdf
from .reporting.json_report import generate_json

logger = get_logger()


class Orchestrator:
    def __init__(self, config: ScanConfig, progress=None):
        self.config = config
        self.progress = progress or (lambda m: None)

    def _emit(self, msg):
        logger.info(msg)
        self.progress(msg)

    def run(self) -> tuple:
        started = datetime.now(timezone.utc).isoformat()
        scope = ScopeGuard(self.config.target, self.config.scope_hosts, self.config.allow_subdomains)
        # Stash scope description for the report cover.
        setattr(self.config, "_scope_desc", scope.describe())
        self._emit(f"Authorized scope: {scope.describe()}")

        client = HttpClient(self.config, scope)
        authenticated = False
        if self.config.auth and self.config.auth.enabled:
            if self.config.auth.login_url:
                self._emit("Performing authenticated login...")
                authenticated = client.login()
            elif self.config.auth.cookies or self.config.auth.headers:
                authenticated = True
                self._emit("Using supplied session material for authenticated scan.")

        # --- Discovery ---
        self._emit("Phase 1/4: Discovery")
        crawler = Crawler(client, scope, self.config, progress=self.progress)
        try:
            profile = crawler.crawl()
        except BudgetExceeded as exc:
            logger.warning("%s", exc)
            profile = crawler.profile
        fingerprint(client, self.config, profile)

        findings = []
        engines_used = []
        ctx = CheckContext(client=client, scope=scope, config=self.config,
                           profile=profile, progress=self.progress)

        # --- Native checks ---
        if self.config.use_native:
            engines_used.append("native")
            self._emit("Phase 2/4: Native vulnerability checks")
            for check in native_checks():
                if not check.enabled(self.config):
                    logger.debug("Skipping %s (disabled by safety flags).", check.title)
                    continue
                self._emit(f"  - {check.title}")
                try:
                    results = check.run(ctx)
                    findings.extend(results)
                    if results:
                        logger.info("    %d finding(s) from %s", len(results), check.title)
                except BudgetExceeded as exc:
                    logger.warning("Request budget reached during %s: %s", check.title, exc)
                    break
                except Exception as exc:
                    logger.error("Check %s failed: %s", check.title, exc, exc_info=True)

        # --- Nuclei ---
        if self.config.use_nuclei:
            self._emit("Phase 3/4: Nuclei engine")
            nuclei = NucleiEngine(self.config)
            if nuclei.available():
                engines_used.append("nuclei")
                findings.extend(nuclei.run(self.config.target, progress=self.progress))
            else:
                self._emit("  Nuclei not installed/available - skipped (category coverage adjusted).")

        # --- ZAP ---
        if self.config.use_zap:
            self._emit("Phase 3/4: OWASP ZAP engine")
            zap = ZapEngine(self.config)
            if zap.available():
                engines_used.append("zap")
                findings.extend(zap.run(self.config.target, progress=self.progress))
            else:
                self._emit("  ZAP daemon not reachable - skipped (category coverage adjusted).")

        findings = self._dedupe(findings)

        # --- Coverage + result ---
        coverage = compute_coverage(engines_used, findings, zap_active=self.config.allow_zap_active)
        finished = datetime.now(timezone.utc).isoformat()
        result = ScanResult(
            target=self.config.target, started_at=started, finished_at=finished,
            profile=profile, findings=findings, coverage=coverage,
            engines_used=engines_used, authenticated=authenticated,
        )

        # --- Reports ---
        self._emit("Phase 4/4: Reporting")
        report_paths = self._write_reports(result)
        self._emit(f"Scan complete: {len(findings)} finding(s). Requests sent: {client.request_count}.")
        return result, report_paths

    def _dedupe(self, findings):
        seen = {}
        for f in findings:
            key = (f.owasp_category, f.name, f.endpoint, f.parameter, f.http_method)
            if key not in seen:
                seen[key] = f
            else:
                # Prefer the higher-confidence / confirmed one.
                existing = seen[key]
                if f.status.value == "Confirmed" and existing.status.value != "Confirmed":
                    seen[key] = f
        return list(seen.values())

    def _write_reports(self, result):
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        safe = result.target.replace("://", "_").replace("/", "_").replace(":", "_")
        base = os.path.join(self.config.output_dir, f"autovapt-{safe}-{ts}")
        paths = {}
        if "json" in self.config.report_formats:
            p = generate_json(result, self.config, base + ".json")
            paths["json"] = p
            self._emit(f"  JSON report:  {p}")
        if "pdf" in self.config.report_formats:
            try:
                p = generate_pdf(result, self.config, base + ".pdf")
                paths["pdf"] = p
                self._emit(f"  PDF report:   {p}")
            except Exception as exc:
                logger.error("PDF generation failed: %s", exc, exc_info=True)
        return paths
