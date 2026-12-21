"""Identification & Authentication Failures (A07).

By default these are reported as 'Manual Testing Required' with a full brute-force /
default-credential playbook, because actively brute-forcing or trying credentials is
potentially disruptive. With --allow-intrusive (explicit approval), a bounded,
non-locking probe is performed to raise confidence.
"""
from __future__ import annotations

from urllib.parse import urlparse

from ..models import Status, Confidence, HttpEvidence
from .base import BaseCheck, CheckContext, build_finding
from ._points import page_label

_DEFAULT_CREDS = [("admin", "admin"), ("admin", "password"), ("admin", "admin123"),
                  ("root", "root"), ("test", "test"), ("admin", "")]


def _login_forms(profile):
    out = []
    for form in profile.forms:
        has_pw = any((i.get("type") or "").lower() == "password" for i in form.inputs)
        if has_pw:
            out.append(form)
    return out


class AuthCheck(BaseCheck):
    title = "Authentication weaknesses (lockout / default creds)"
    owasp = "A07"
    requires_active = False   # base detection is passive; intrusive probe is gated

    def run(self, ctx: CheckContext) -> list:
        findings = []
        forms = _login_forms(ctx.profile)
        for form in forms:
            pw_field = next((i["name"] for i in form.inputs
                             if (i.get("type") or "").lower() == "password"), "password")
            user_field = next((i["name"] for i in form.inputs
                               if (i.get("type") or "").lower() in ("text", "email")
                               and i["name"] != pw_field), "username")
            feature = "Login (" + page_label(form.url) + ")"

            lockout = self._lockout_finding(ctx, form, user_field, pw_field, feature)
            findings.append(lockout)
            findings.append(self._default_creds_finding(ctx, form, user_field, pw_field, feature))
        return findings

    def _lockout_finding(self, ctx, form, user_field, pw_field, feature):
        status = Status.MANUAL
        extra = ("A login form was found. Automated lockout testing is disruptive; verify manually "
                 "(or re-run with --allow-intrusive for a bounded probe).")
        evidence = [HttpEvidence(method="POST", url=form.action,
                                 note="Login form detected (password field present).")]
        if ctx.config.allow_intrusive:
            # Bounded, non-locking probe: 6 wrong attempts, check for throttle/lockout signals.
            blocked = False
            for n in range(6):
                data = {i["name"]: (i.get("value") or "x") for i in form.inputs}
                data[user_field] = "autovapt_probe_user"
                data[pw_field] = f"wrong_pw_{n}"
                resp, ev = ctx.client.post(form.action, data=data, capture=(n == 5))
                if resp is None:
                    break
                low = (resp.text or "").lower()
                if any(w in low for w in ("locked", "too many", "try again later", "rate limit", "temporarily")):
                    blocked = True
                    break
            if not blocked and resp is not None:
                status = Status.SUSPECTED
                extra = ("6 consecutive failed logins produced no lockout/throttle/CAPTCHA message, "
                         "suggesting brute-force protections are absent.")
                evidence = [ev] if ev else evidence
        return build_finding(
            "auth_no_lockout", url=form.action, page=page_label(form.url), feature=feature,
            endpoint=form.action, http_method="POST", parameter=pw_field,
            evidence=evidence, status=status, extra_desc=extra,
        )

    def _default_creds_finding(self, ctx, form, user_field, pw_field, feature):
        status = Status.MANUAL
        extra = ("A login form was found. Trying default credentials is an active auth attempt; "
                 "verify manually (or re-run with --allow-intrusive to test the common pairs).")
        evidence = [HttpEvidence(method="POST", url=form.action,
                                 note="Login form detected; test default/weak credentials manually.")]
        if ctx.config.allow_intrusive:
            baseline, _ = ctx.client.post(form.action, data={
                **{i["name"]: (i.get("value") or "x") for i in form.inputs},
                user_field: "autovapt_probe_user", pw_field: "definitely_wrong_pw_123",
            }, capture=False)
            base_len = len(baseline.text) if baseline is not None else -1
            for user, pw in _DEFAULT_CREDS:
                data = {i["name"]: (i.get("value") or "x") for i in form.inputs}
                data[user_field] = user
                data[pw_field] = pw
                resp, ev = ctx.client.post(form.action, data=data, capture=True)
                if resp is None:
                    continue
                low = (resp.text or "").lower()
                success = (resp.status_code in (301, 302) or
                           abs(len(resp.text) - base_len) > max(100, 0.2 * max(1, base_len)) and
                           not any(w in low for w in ("invalid", "incorrect", "failed", "wrong")))
                if success and any(w in low for w in ("logout", "dashboard", "welcome", "sign out")):
                    ev.note = f"Login appears to succeed with default credentials {user}:<redacted>."
                    return build_finding(
                        "default_credentials", url=form.action, page=page_label(form.url),
                        feature=feature, endpoint=form.action, http_method="POST",
                        parameter=user_field, evidence=[ev], status=Status.CONFIRMED,
                        confidence=Confidence.HIGH,
                        extra_desc=f"Default credentials '{user}' were accepted by the login form.",
                    )
        return build_finding(
            "default_credentials", url=form.action, page=page_label(form.url), feature=feature,
            endpoint=form.action, http_method="POST", parameter=user_field,
            evidence=evidence, status=status, extra_desc=extra,
        )
