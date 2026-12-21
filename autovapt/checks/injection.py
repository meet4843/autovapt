"""Active injection checks: SQL injection and reflected XSS.

All payloads are read-only / non-destructive (quotes, boolean conditions, benign
reflected markers). Time-based/blind probes are gated behind --allow-intrusive.
Each positive result is anchored to the exact URL, method, parameter, page and
feature, with a redacted request/response pair as evidence.
"""
from __future__ import annotations

import re

from ..models import Status, Confidence, HttpEvidence
from ..http_client import redact_headers, redact_body
from .base import BaseCheck, CheckContext, build_finding
from ._points import iter_injection_points

# Database error signatures (error-based SQLi).
_SQL_ERRORS = [
    r"you have an error in your sql syntax",
    r"warning:\s+mysql",
    r"unclosed quotation mark after the character string",
    r"quoted string not properly terminated",
    r"pg_query\(\)|pg_exec\(\)",
    r"psqlexception",
    r"org\.postgresql\.util\.psqlexception",
    r"sqlite3?::|sqlite_error|near \".*\": syntax error",
    r"unrecognized token|incomplete input|no such column|sqlite",
    r"ora-\d{5}",
    r"microsoft ole db provider for sql server",
    r"odbc sql server driver",
    r"system\.data\.sqlclient\.sqlexception",
    r"pdoexception|sqlstate\[",
    r"mysql_fetch_array\(\)",
    r"supplied argument is not a valid mysql",
    r"com\.mysql\.jdbc",
    r"java\.sql\.sqlexception",
]
_SQL_ERR_RE = re.compile("|".join(_SQL_ERRORS), re.I)

_XSS_MARKER = "av9z3xss"
# Benign-but-telltale reflected XSS probe: if it comes back unencoded the context
# allows HTML injection. onerror=1 does nothing harmful; we only check reflection.
_XSS_PROBE = f'{_XSS_MARKER}"><svg/onload=1>'


class SqlInjectionCheck(BaseCheck):
    title = "SQL Injection (error/boolean)"
    owasp = "A03"
    requires_active = True

    def run(self, ctx: CheckContext) -> list:
        findings = []
        for pt in iter_injection_points(ctx.profile):
            f = self._probe(ctx, pt)
            if f:
                findings.append(f)
        return findings

    def _send(self, ctx, pt, value):
        params = dict(pt["base_params"])
        params[pt["param"]] = value
        if pt["method"] == "GET":
            return ctx.client.get(pt["url"].split("?")[0], params=params, capture=True)
        return ctx.client.post(pt["url"], data=params, capture=True)

    def _probe(self, ctx, pt):
        # 1) Error-based: send a single quote.
        resp, ev = self._send(ctx, pt, "av'\"")
        if resp is None:
            return None
        if _SQL_ERR_RE.search(resp.text or ""):
            m = _SQL_ERR_RE.search(resp.text)
            ev.note = f"Database error signature returned: '{resp.text[m.start():m.start()+80].strip()}'"
            return build_finding(
                "sqli_error", url=pt["url"], page=pt["page"], feature=pt["feature"],
                endpoint=pt["url"].split("?")[0], http_method=pt["method"],
                parameter=pt["param"], evidence=[ev], status=Status.CONFIRMED,
                extra_desc=("A single-quote payload triggered a database error, proving the "
                            "input reaches an SQL query without proper sanitisation."),
            )

        # 2) Boolean-based differential (non-destructive, read-only).
        if not ctx.config.allow_intrusive:
            return None  # differential adds more requests; gate behind intrusive budget
        r_true, ev_t = self._send(ctx, pt, "1' AND '1'='1")
        r_false, ev_f = self._send(ctx, pt, "1' AND '1'='2")
        if r_true is None or r_false is None:
            return None
        lt, lf = len(r_true.text or ""), len(r_false.text or "")
        if lt and lf and abs(lt - lf) > max(40, 0.1 * max(lt, lf)):
            ev_t.note = f"TRUE condition response length={lt}"
            ev_f.note = f"FALSE condition response length={lf} (differs -> boolean SQLi suspected)"
            return build_finding(
                "sqli_boolean", url=pt["url"], page=pt["page"], feature=pt["feature"],
                endpoint=pt["url"].split("?")[0], http_method=pt["method"],
                parameter=pt["param"], evidence=[ev_t, ev_f], status=Status.SUSPECTED,
                extra_desc=("A TRUE vs FALSE boolean condition produced consistently different "
                            "response sizes, suggesting the input influences an SQL query."),
            )
        return None


class ReflectedXssCheck(BaseCheck):
    title = "Reflected XSS"
    owasp = "A03"
    requires_active = True

    def run(self, ctx: CheckContext) -> list:
        findings = []
        for pt in iter_injection_points(ctx.profile):
            f = self._probe(ctx, pt)
            if f:
                findings.append(f)
        return findings

    def _probe(self, ctx, pt):
        params = dict(pt["base_params"])
        params[pt["param"]] = _XSS_PROBE
        if pt["method"] == "GET":
            resp, ev = ctx.client.get(pt["url"].split("?")[0], params=params, capture=True)
        else:
            resp, ev = ctx.client.post(pt["url"], data=params, capture=True)
        if resp is None:
            return None
        body = resp.text or ""
        ctype = resp.headers.get("Content-Type", "")
        if "html" not in ctype.lower() and "xml" not in ctype.lower():
            return None
        if _XSS_PROBE in body:
            # Full payload reflected verbatim (unencoded) -> executable context.
            ev.note = "The exact payload '<svg/onload=1>' was reflected UNENCODED in an HTML response."
            return build_finding(
                "xss_reflected", url=pt["url"], page=pt["page"], feature=pt["feature"],
                endpoint=pt["url"].split("?")[0], http_method=pt["method"],
                parameter=pt["param"], evidence=[ev],
                status=Status.CONFIRMED, confidence=Confidence.HIGH,
                extra_desc=("The injected HTML/script payload was returned unencoded in the "
                            "response body, so a browser would execute it."),
            )
        if _XSS_MARKER in body and ('"&gt;' in body or "&lt;svg" in body):
            # Reflected but encoded -> likely safe; report only as suspected if partially encoded.
            # Check for partial encoding (e.g. quotes not encoded).
            idx = body.find(_XSS_MARKER)
            snippet = body[max(0, idx - 10): idx + 40]
            if "<svg" in snippet.lower():
                ev.note = f"Marker reflected with partial encoding near: {snippet!r}"
                return build_finding(
                    "xss_reflected", url=pt["url"], page=pt["page"], feature=pt["feature"],
                    endpoint=pt["url"].split("?")[0], http_method=pt["method"],
                    parameter=pt["param"], evidence=[ev],
                    status=Status.SUSPECTED, confidence=Confidence.MEDIUM,
                    name_suffix="partial encoding",
                    extra_desc=("Input is reflected with only partial encoding; test the other "
                                "context-specific payloads manually."),
                )
        return None
