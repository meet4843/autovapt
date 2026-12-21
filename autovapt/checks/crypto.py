"""Cryptographic Failures (A02): cleartext transport + TLS review.

no_https findings are asserted from observed behaviour (form over HTTP / no HSTS).
TLS cipher/protocol strength is NOT assessed natively (that needs a handshake
analyser), so it is reported as 'Manual Testing Required' pointing at testssl.sh -
never silently assumed secure.
"""
from __future__ import annotations

from urllib.parse import urlparse

from ..models import Status, Confidence, HttpEvidence
from .base import BaseCheck, CheckContext, build_finding
from ._points import page_label
from .auth import _login_forms


class CryptoCheck(BaseCheck):
    title = "Cryptographic transport (HTTP/HTTPS/TLS)"
    owasp = "A02"
    requires_active = False

    def run(self, ctx: CheckContext) -> list:
        findings = []
        target = ctx.config.target
        scheme = urlparse(target).scheme

        # 1) Login/sensitive form submitted over cleartext HTTP.
        for form in _login_forms(ctx.profile):
            if urlparse(form.action).scheme == "http":
                ev = HttpEvidence(method=form.method.upper(), url=form.action,
                                  note="Login form submits over cleartext HTTP (no TLS).")
                findings.append(build_finding(
                    "no_https", url=form.action, page=page_label(form.url),
                    feature="Login over HTTP", endpoint=form.action,
                    http_method=form.method.upper(), parameter="(credentials)",
                    evidence=[ev], status=Status.CONFIRMED, confidence=Confidence.HIGH,
                    extra_desc="Credentials are transmitted without TLS and can be intercepted.",
                ))

        if scheme == "http":
            # Whole site over HTTP; check if HTTPS is even offered / if it redirects.
            resp, ev = ctx.client.get(target, capture=True)
            redirected_https = resp is not None and resp.url.startswith("https")
            if not redirected_https:
                note = "Site served over HTTP and does not redirect to HTTPS."
                if ev:
                    ev.note = note
                findings.append(build_finding(
                    "no_https", url=target, page=page_label(target),
                    feature="Transport security", endpoint=target,
                    parameter="(whole site)", evidence=[ev] if ev else [],
                    status=Status.CONFIRMED, confidence=Confidence.MEDIUM,
                    name_suffix="site over HTTP",
                    extra_desc="The application is reachable over plain HTTP without forced HTTPS.",
                ))
        else:
            # HTTPS: native engine cannot grade ciphers -> manual review item (not assumed secure).
            resp, _ = ctx.client.get(target, capture=False)
            hsts = resp is not None and "strict-transport-security" in {k.lower() for k in resp.headers}
            note = ("TLS is in use. Cipher/protocol strength and certificate validity require a "
                    "dedicated analyser (testssl.sh / sslscan).")
            if not hsts:
                note += " HSTS header is also absent."
            ev = HttpEvidence(method="GET", url=target, response_status=getattr(resp, "status_code", None),
                              note=note)
            findings.append(build_finding(
                "weak_tls", url=target, page=page_label(target), feature="TLS configuration",
                endpoint=target, parameter="TLS/HSTS", evidence=[ev], status=Status.MANUAL,
                confidence=Confidence.LOW,
                extra_desc="Run testssl.sh/sslscan to grade protocols and ciphers; AutoVAPT does not test these natively.",
            ))
        return findings
