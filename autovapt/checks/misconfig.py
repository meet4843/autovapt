"""Security misconfiguration + sensitive-exposure checks (mostly passive).

Covers A05 (missing security headers, cookie flags, directory listing, verbose
errors, permissive CORS, clickjacking) and sensitive file/VCS exposure.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin

from ..models import Status, Confidence, Severity, HttpEvidence
from ..http_client import redact_headers, redact_body
from .base import BaseCheck, CheckContext, build_finding
from ._points import page_label

_SECURITY_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "strict-transport-security": "Strict-Transport-Security",
    "referrer-policy": "Referrer-Policy",
}

# Common sensitive files worth a direct, low-noise probe.
_SENSITIVE_PATHS = [
    (".git/config", "sensitive_file"),
    (".git/HEAD", "sensitive_file"),
    (".env", "sensitive_file"),
    ("config.php.bak", "sensitive_file"),
    ("backup.zip", "sensitive_file"),
    ("wp-config.php.bak", "sensitive_file"),
    ("phpinfo.php", "info_disclosure"),
    (".DS_Store", "info_disclosure"),
    ("server-status", "info_disclosure"),
    ("web.config", "sensitive_file"),
]


def _evidence_from_resp(resp, note=""):
    try:
        excerpt = resp.text[:3000]
    except Exception:
        excerpt = "<non-text>"
    return HttpEvidence(
        method=resp.request.method if resp.request else "GET",
        url=resp.url,
        request_headers=redact_headers(dict(resp.request.headers) if resp.request else {}),
        response_status=resp.status_code,
        response_headers=redact_headers(dict(resp.headers)),
        response_excerpt=redact_body(excerpt),
        note=note,
    )


class SecurityHeadersCheck(BaseCheck):
    title = "Security headers / cookies / clickjacking / CORS"
    owasp = "A05"
    requires_active = False

    def run(self, ctx: CheckContext) -> list:
        findings = []
        resp, _ = ctx.client.get(ctx.config.target, capture=False)
        if resp is None:
            return findings
        headers = {k.lower(): v for k, v in resp.headers.items()}

        # Missing security headers (one consolidated finding).
        missing = [label for h, label in _SECURITY_HEADERS.items() if h not in headers]
        if missing:
            ev = _evidence_from_resp(resp, note=f"Missing header(s): {', '.join(missing)}")
            f = build_finding(
                "missing_security_headers", url=ctx.config.target,
                page=page_label(ctx.config.target), feature="HTTP response headers",
                endpoint=ctx.config.target, parameter=", ".join(missing), evidence=[ev],
                status=Status.CONFIRMED,
                extra_desc=f"The response is missing: {', '.join(missing)}.",
            )
            findings.append(f)

        # Clickjacking (no X-Frame-Options and no CSP frame-ancestors).
        csp = headers.get("content-security-policy", "")
        if "x-frame-options" not in headers and "frame-ancestors" not in csp.lower():
            ev = _evidence_from_resp(resp, note="No X-Frame-Options and no CSP frame-ancestors.")
            findings.append(build_finding(
                "clickjacking", url=ctx.config.target, page=page_label(ctx.config.target),
                feature="Framing protection", endpoint=ctx.config.target,
                parameter="X-Frame-Options/frame-ancestors", evidence=[ev],
                status=Status.SUSPECTED,
            ))

        # Permissive CORS (reflected arbitrary origin w/ credentials).
        cors_f = self._check_cors(ctx)
        if cors_f:
            findings.append(cors_f)

        # Cookie flags.
        findings.extend(self._check_cookies(ctx, resp))
        return findings

    def _check_cors(self, ctx):
        evil = "https://evil.example"
        resp, ev = ctx.client.get(ctx.config.target, headers={"Origin": evil}, capture=True)
        if resp is None:
            return None
        acao = resp.headers.get("Access-Control-Allow-Origin", "")
        acac = resp.headers.get("Access-Control-Allow-Credentials", "")
        if acao == evil and acac.lower() == "true":
            ev.note = f"Arbitrary Origin reflected (ACAO={acao}) with Allow-Credentials: true."
            return build_finding(
                "cors_misconfig", url=ctx.config.target, page=page_label(ctx.config.target),
                feature="CORS policy", endpoint=ctx.config.target, parameter="Origin",
                evidence=[ev], status=Status.CONFIRMED, confidence=Confidence.HIGH,
                extra_desc="The server reflected an arbitrary Origin and allows credentials.",
            )
        return None

    def _check_cookies(self, ctx, resp):
        findings = []
        for c in ctx.profile.cookies:
            missing = []
            if not c.secure:
                missing.append("Secure")
            if not c.httponly:
                missing.append("HttpOnly")
            if not c.samesite:
                missing.append("SameSite")
            if missing:
                ev = HttpEvidence(
                    method="GET", url=ctx.config.target,
                    response_status=resp.status_code,
                    response_headers={"Set-Cookie": f"{c.name}=<redacted>; (attributes present: "
                                      f"Secure={c.secure}, HttpOnly={c.httponly}, SameSite={c.samesite or 'none'})"},
                    note=f"Cookie '{c.name}' missing: {', '.join(missing)}",
                )
                sev = Severity.MEDIUM if "HttpOnly" in missing and "session" in c.name.lower() else Severity.LOW
                findings.append(build_finding(
                    "cookie_flags", url=ctx.config.target, page=page_label(ctx.config.target),
                    feature="Session/cookie management", endpoint=ctx.config.target,
                    parameter=c.name, evidence=[ev], status=Status.CONFIRMED, severity=sev,
                    name_suffix=f"{c.name} missing {'/'.join(missing)}",
                    extra_desc=f"Cookie '{c.name}' is missing: {', '.join(missing)}.",
                ))
        return findings


class SensitiveFilesCheck(BaseCheck):
    title = "Sensitive file / directory-listing exposure"
    owasp = "A05"
    requires_active = True   # sends extra GETs for known paths

    def run(self, ctx: CheckContext) -> list:
        findings = []
        base = ctx.config.target.rstrip("/") + "/"

        for path, kind in _SENSITIVE_PATHS:
            url = urljoin(base, path)
            resp, ev = ctx.client.get(url, capture=True)
            if resp is None or resp.status_code != 200:
                continue
            body = resp.text or ""
            if len(body.strip()) == 0:
                continue
            # Avoid false positives: a catch-all 200 that returns the home page.
            if self._looks_like_sensitive(path, body):
                ev.note = f"Sensitive path '{path}' returned HTTP 200 with matching content."
                findings.append(build_finding(
                    kind, url=url, page=page_label(url), feature="Exposed file",
                    endpoint=url, parameter=path, evidence=[ev], status=Status.CONFIRMED,
                    name_suffix=path,
                    extra_desc=f"The path /{path} is accessible and returns sensitive content.",
                ))

        # Directory listing on a few common dirs.
        for d in ("", "uploads/", "backup/", "files/", "images/", "assets/"):
            url = urljoin(base, d)
            resp, ev = ctx.client.get(url, capture=True)
            if resp is None or resp.status_code != 200:
                continue
            if re.search(r"<title>\s*index of /", resp.text or "", re.I) or \
               re.search(r"\[DIR\]|Directory listing for", resp.text or "", re.I):
                ev.note = "Directory listing ('Index of /') detected."
                findings.append(build_finding(
                    "directory_listing", url=url, page=page_label(url),
                    feature="Directory browsing", endpoint=url, parameter=d or "/",
                    evidence=[ev], status=Status.CONFIRMED,
                    extra_desc=f"Directory listing is enabled at /{d}.",
                ))
        return findings

    @staticmethod
    def _looks_like_sensitive(path, body):
        lb = body.lower()
        if path.startswith(".git"):
            return "ref:" in lb or "[core]" in lb or "repositoryformatversion" in lb
        if path == ".env":
            return bool(re.search(r"^[A-Z0-9_]+=", body, re.M))
        if path == "phpinfo.php":
            return "phpinfo()" in lb or "php version" in lb
        if path == ".DS_Store":
            return "\x00\x00\x00" in body[:20] or "Bud1" in body[:20]
        if path == "server-status":
            return "apache server status" in lb
        if path == "web.config":
            return "<configuration" in lb
        # Backups/zip: non-HTML content is a good signal.
        return "<html" not in lb[:200]
