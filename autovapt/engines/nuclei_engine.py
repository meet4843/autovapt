"""Nuclei integration.

Runs ProjectDiscovery Nuclei against the authorized target and converts its JSONL
output into AutoVAPT Findings. CVSS scores/vectors and CWE come straight from the
matching template's own metadata (not fabricated by AutoVAPT). Nuclei is optional:
if the binary is missing, the engine reports unavailable and the scan continues.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import re

from ..logging_setup import get_logger
from ..models import (Finding, HttpEvidence, ManualVerification, Severity,
                      Confidence, Status)
from ..reporting import cvss as cvss_mod

logger = get_logger()

_SEV_MAP = {
    "critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM,
    "low": Severity.LOW, "info": Severity.INFO, "unknown": Severity.INFO,
}

# Heuristic OWASP 2021 mapping from nuclei tags / template ids.
_OWASP_TAG_MAP = [
    (("sqli", "sql-injection", "injection", "xss", "rce", "ssti", "command-injection",
      "lfi", "rfi", "xxe", "crlf"), "A03"),
    (("ssrf",), "A10"),
    (("default-login", "default-credential", "auth-bypass", "weak-password", "jwt"), "A07"),
    (("cve", "wordpress", "joomla", "drupal", "tech", "version", "outdated"), "A06"),
    (("exposure", "exposures", "config", "backup", "logs", "debug", "listing",
      "disclosure", "files", "misconfig", "cors", "headers", "takeover"), "A05"),
    (("tls", "ssl", "crypto", "weak-cipher"), "A02"),
    (("idor", "auth", "access", "unauth"), "A01"),
    (("deserialization", "integrity"), "A08"),
]


class NucleiEngine:
    name = "nuclei"

    def __init__(self, config):
        self.config = config
        self.binary = shutil.which(config.nuclei_path) or config.nuclei_path

    def available(self) -> bool:
        path = shutil.which(self.config.nuclei_path)
        if not path and not _is_runnable(self.config.nuclei_path):
            return False
        try:
            out = subprocess.run([self.config.nuclei_path, "-version"],
                                 capture_output=True, text=True, timeout=30)
            return out.returncode == 0 or "nuclei" in (out.stderr + out.stdout).lower()
        except Exception as exc:
            logger.debug("Nuclei availability check failed: %s", exc)
            return False

    def run(self, target, progress=None) -> list:
        if not self.available():
            logger.warning("Nuclei not available - skipping (install it to enable this engine).")
            return []

        cmd = [
            self.config.nuclei_path, "-u", target,
            "-jsonl", "-silent", "-no-color",
            "-severity", self.config.nuclei_severity,
            "-rate-limit", str(int(max(1, self.config.requests_per_second))),
            "-timeout", str(int(self.config.timeout)),
            "-retries", "1",
            "-disable-update-check",
        ]
        if self.config.nuclei_templates:
            cmd += ["-t", self.config.nuclei_templates]
        if not self.config.allow_intrusive:
            # Exclude the most intrusive template classes by default.
            cmd += ["-exclude-tags", "dos,fuzz,intrusive,bruteforce"]

        logger.info("Launching Nuclei: %s", " ".join(cmd))
        if progress:
            progress("Running Nuclei scan (this can take a few minutes)...")

        findings = []
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, bufsize=1)
            for line in proc.stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue
                f = self._to_finding(data)
                if f:
                    findings.append(f)
                    if progress:
                        progress(f"Nuclei: {f.name} @ {f.url}")
            proc.wait(timeout=self.config.timeout * 20 + 600)
        except subprocess.TimeoutExpired:
            logger.warning("Nuclei timed out; returning partial results.")
            try:
                proc.kill()
            except Exception:
                pass
        except Exception as exc:
            logger.error("Nuclei execution error: %s", exc)
        logger.info("Nuclei produced %d finding(s).", len(findings))
        return findings

    def _to_finding(self, data) -> Finding | None:
        info = data.get("info", {}) or {}
        name = info.get("name") or data.get("template-id", "Nuclei finding")
        sev = _SEV_MAP.get((info.get("severity") or "info").lower(), Severity.INFO)
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",")]
        owasp = self._map_owasp(tags, data.get("template-id", ""))

        classif = info.get("classification") or {}
        cwe = ""
        cwe_ids = classif.get("cwe-id") or []
        if cwe_ids:
            cwe = (cwe_ids[0] if isinstance(cwe_ids, list) else str(cwe_ids)).upper()
        cvss_vector = classif.get("cvss-metrics") or ""
        cvss_score = 0.0
        if cvss_vector:
            try:
                cvss_vector = cvss_mod.full_vector(cvss_vector)
                cvss_score, _ = cvss_mod.base_score(cvss_vector)
            except Exception:
                cvss_score = float(classif.get("cvss-score") or 0.0)
        else:
            cvss_score = float(classif.get("cvss-score") or 0.0)

        matched = data.get("matched-at") or data.get("host") or ""
        method = (data.get("request", "").split(" ", 1)[0] if data.get("request") else "GET") or "GET"

        ev = HttpEvidence(
            method=method, url=matched,
            request_body=_trim(data.get("request", "")),
            response_excerpt=_trim(data.get("response", "")),
            note=f"Nuclei template '{data.get('template-id','')}' matched"
                 + (f" ({data.get('matcher-name')})" if data.get("matcher-name") else ""),
        )
        refs = info.get("reference") or []
        if isinstance(refs, str):
            refs = [refs]

        manual = ManualVerification(
            tools=["Nuclei", "Burp Suite", "browser"],
            steps=[
                f"Re-run the single template to reproduce:  nuclei -u {matched} -id {data.get('template-id','')} -v",
                "Review the matched request/response evidence included in this finding.",
                "Manually confirm the condition the template matched on the stated URL.",
            ],
            payloads=[data.get("matcher-name", "")] if data.get("matcher-name") else [],
            expected_behaviour=info.get("description", "") or "The template's matcher condition is met.",
            evidence_to_capture="The reproduced request/response that satisfies the template matcher.",
        )

        status = Status.CONFIRMED if sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM) \
            else Status.SUSPECTED
        confidence = Confidence.HIGH if sev != Severity.INFO else Confidence.INFO

        return Finding(
            name=name, owasp_category=owasp, cwe=cwe, severity=sev, confidence=confidence,
            status=status, url=matched, page=matched, feature="(Nuclei template match)",
            endpoint=matched, http_method=method,
            parameter=data.get("template-id", ""),
            cvss_vector=cvss_vector if isinstance(cvss_vector, str) else "",
            cvss_score=cvss_score,
            description=info.get("description", "") or f"Nuclei matched template {data.get('template-id','')}.",
            impact=info.get("impact", "") or "See referenced template/CVE for impact detail.",
            remediation=info.get("remediation", "") or "Apply the vendor patch / template-referenced fix.",
            references=list(refs), evidence=[ev], manual=manual, source_engine="nuclei",
        )

    @staticmethod
    def _map_owasp(tags, template_id):
        hay = " ".join(tags).lower() + " " + (template_id or "").lower()
        for keys, cat in _OWASP_TAG_MAP:
            if any(k in hay for k in keys):
                return cat
        return "A06"  # components/CVE default bucket


def _trim(s, n=1500):
    if not s:
        return ""
    s = str(s)
    # Redact obvious secrets in captured traffic.
    s = re.sub(r"(?i)(authorization:|cookie:|set-cookie:)[^\r\n]+", r"\1 ***REDACTED***", s)
    return s[:n] + (f"\n...[truncated {len(s)-n} bytes]" if len(s) > n else "")


def _is_runnable(path):
    import os
    return os.path.sep in path and os.path.exists(path)
