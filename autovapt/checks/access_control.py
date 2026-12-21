"""Broken Access Control family (A01): CSRF, IDOR, open redirect, protected-area access.

IDOR and protected-area access inherently need human judgement, so those are
reported as 'Manual Testing Required' with a precise playbook rather than asserted.
CSRF (missing token on a state-changing form) and open redirect are detected with
higher confidence.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

from ..models import Status, Confidence, Severity, HttpEvidence
from ..http_client import redact_headers, redact_body
from .base import BaseCheck, CheckContext, build_finding
from ._points import iter_injection_points, page_label, feature_for_param

_ID_PARAM_RE = re.compile(r"(^|_)(id|uid|pid|uuid|guid|account|acct|order|invoice|doc|user|file|num)s?$", re.I)
_REDIRECT_PARAMS = {"url", "redirect", "redirect_url", "redirect_uri", "next", "return",
                    "returnurl", "return_url", "dest", "destination", "target", "u",
                    "link", "goto", "continue", "r", "rurl"}
_PROTECTED_HINTS = ["/admin", "/administrator", "/manage", "/dashboard", "/config",
                    "/settings", "/console", "/wp-admin/", "/phpmyadmin/", "/.git/",
                    "/backup", "/debug", "/actuator", "/server-status"]


class CsrfCheck(BaseCheck):
    title = "CSRF (missing anti-CSRF token)"
    owasp = "A01"
    requires_active = False

    def run(self, ctx: CheckContext) -> list:
        findings = []
        for form in ctx.profile.forms:
            if form.method.upper() != "POST":
                continue  # only state-changing forms
            if form.has_csrf_token:
                continue
            # Login forms are a special auth case but still CSRF-relevant; flag all POST forms.
            ev = HttpEvidence(
                method="POST", url=form.action,
                request_body="(form fields: " + ", ".join(form.param_names) + ")",
                note="POST form has no detectable anti-CSRF token field.",
            )
            feature = "Form on " + page_label(form.url)
            findings.append(build_finding(
                "csrf", url=form.action, page=page_label(form.url), feature=feature,
                endpoint=form.action, http_method="POST",
                parameter=", ".join(form.param_names) or "(form)", evidence=[ev],
                status=Status.SUSPECTED,
                extra_desc=("The state-changing POST form exposes no unpredictable anti-CSRF token, "
                            "so it may be forgeable from another origin. Confirm the request is "
                            "accepted without a token."),
            ))
        return findings


class IdorCheck(BaseCheck):
    title = "IDOR (object-reference parameters)"
    owasp = "A01"
    requires_active = False

    def run(self, ctx: CheckContext) -> list:
        findings = []
        seen = set()
        for pt in iter_injection_points(ctx.profile):
            if not _ID_PARAM_RE.search(pt["param"]):
                continue
            key = (pt["url"].split("?")[0], pt["param"])
            if key in seen:
                continue
            seen.add(key)
            ev = HttpEvidence(
                method=pt["method"], url=pt["url"],
                note=f"Object-reference parameter '{pt['param']}' detected - test for horizontal/vertical access.",
            )
            findings.append(build_finding(
                "idor", url=pt["url"], page=pt["page"],
                feature=pt["feature"], endpoint=pt["url"].split("?")[0],
                http_method=pt["method"], parameter=pt["param"], evidence=[ev],
                status=Status.MANUAL, confidence=Confidence.LOW,
                extra_desc=(f"The parameter '{pt['param']}' looks like a direct object reference. "
                            "Automated tools cannot judge ownership/authorization - verify manually "
                            "with two accounts per the steps below."),
            ))
        return findings


class OpenRedirectCheck(BaseCheck):
    title = "Open redirect"
    owasp = "A01"
    requires_active = True

    def run(self, ctx: CheckContext) -> list:
        findings = []
        evil = "https://evil.example/"
        seen = set()
        for pt in iter_injection_points(ctx.profile):
            if pt["param"].lower() not in _REDIRECT_PARAMS:
                continue
            key = (pt["url"].split("?")[0], pt["param"])
            if key in seen:
                continue
            seen.add(key)
            params = dict(pt["base_params"])
            params[pt["param"]] = evil
            if pt["method"] == "GET":
                resp, ev = ctx.client.get(pt["url"].split("?")[0], params=params,
                                          capture=True, allow_redirects=False)
            else:
                resp, ev = ctx.client.post(pt["url"], data=params, capture=True,
                                           allow_redirects=False)
            if resp is None:
                continue
            loc = resp.headers.get("Location", "")
            if resp.status_code in (301, 302, 303, 307, 308) and "evil.example" in loc:
                ev.note = f"Redirect Location set to attacker domain: {loc}"
                findings.append(build_finding(
                    "open_redirect", url=pt["url"], page=pt["page"], feature=pt["feature"],
                    endpoint=pt["url"].split("?")[0], http_method=pt["method"],
                    parameter=pt["param"], evidence=[ev], status=Status.CONFIRMED,
                    confidence=Confidence.HIGH,
                    extra_desc=f"Parameter '{pt['param']}' redirects to an external attacker-controlled URL.",
                ))
        return findings


class ProtectedAreaCheck(BaseCheck):
    title = "Unauthenticated access to protected areas"
    owasp = "A01"
    requires_active = True

    def run(self, ctx: CheckContext) -> list:
        findings = []
        base = ctx.config.target.rstrip("/")
        # Only probe hints that also look reachable from discovered endpoints, plus common ones.
        candidates = set()
        for hint in _PROTECTED_HINTS:
            candidates.add(urljoin(base + "/", hint.lstrip("/")))
        for ep in ctx.profile.endpoints:
            p = urlparse(ep.url).path.lower()
            if any(h in p for h in _PROTECTED_HINTS):
                candidates.add(ep.url)

        for url in sorted(candidates):
            if not ctx.scope.url_in_scope(url):
                continue
            resp, ev = ctx.client.get(url, capture=True, allow_redirects=False)
            if resp is None:
                continue
            # 200 on an admin-ish path, with content and NOT a login page -> suspected.
            if resp.status_code == 200 and len(resp.text or "") > 200:
                low = resp.text.lower()
                looks_login = any(w in low for w in ("login", "sign in", "password", "unauthor"))
                if not looks_login:
                    ev.note = f"Protected-looking path returned HTTP 200 without authentication."
                    findings.append(build_finding(
                        "access_control_unauth", url=url, page=page_label(url),
                        feature="Restricted/administrative area", endpoint=url,
                        parameter=urlparse(url).path, evidence=[ev], status=Status.SUSPECTED,
                        extra_desc=("An administrative/restricted-looking path was served with HTTP 200 "
                                    "and no redirect to authentication. Confirm it exposes privileged "
                                    "functionality."),
                    ))
        return findings
