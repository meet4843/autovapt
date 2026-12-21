"""Rate-limited, scope-enforced HTTP client with evidence capture.

All native-engine traffic goes through this client so that:
  * every request is checked against the ScopeGuard (no out-of-scope traffic);
  * a token-bucket rate limiter keeps the scan polite / non-destructive;
  * a global request budget caps total load;
  * request/response pairs can be captured as redacted HttpEvidence for findings.
"""
from __future__ import annotations

import threading
import time
from typing import Optional

import requests
from requests.adapters import HTTPAdapter

from .config import ScanConfig
from .logging_setup import get_logger
from .models import HttpEvidence
from .scope import ScopeGuard

logger = get_logger()

# Headers whose values must never appear in stored evidence.
_SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"}
_MAX_EVIDENCE_BODY = 1200


class RateLimiter:
    """Simple thread-safe token bucket."""
    def __init__(self, rate_per_sec: float):
        self.rate = max(0.1, rate_per_sec)
        self._lock = threading.Lock()
        self._next_time = time.monotonic()

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            interval = 1.0 / self.rate
            if self._next_time < now:
                self._next_time = now
            delay = self._next_time - now
            self._next_time += interval
        if delay > 0:
            time.sleep(delay)


class BudgetExceeded(Exception):
    pass


def redact_headers(headers: dict) -> dict:
    out = {}
    for k, v in (headers or {}).items():
        if k.lower() in _SENSITIVE_HEADERS:
            out[k] = "***REDACTED***"
        else:
            out[k] = v
    return out


def redact_body(body: str) -> str:
    if not body:
        return ""
    import re
    s = str(body)
    s = re.sub(r"(password=)[^&\s\"']+", r"\1***REDACTED***", s, flags=re.I)
    s = re.sub(r"(passwd=)[^&\s\"']+", r"\1***REDACTED***", s, flags=re.I)
    s = re.sub(r"(token=)[^&\s\"']+", r"\1***REDACTED***", s, flags=re.I)
    if len(s) > _MAX_EVIDENCE_BODY:
        s = s[:_MAX_EVIDENCE_BODY] + f"\n...[truncated {len(s) - _MAX_EVIDENCE_BODY} bytes]"
    return s


class HttpClient:
    def __init__(self, config: ScanConfig, scope: ScopeGuard):
        self.config = config
        self.scope = scope
        self.limiter = RateLimiter(config.requests_per_second)
        self.request_count = 0
        self._lock = threading.Lock()

        self.session = requests.Session()
        adapter = HTTPAdapter(pool_connections=10, pool_maxsize=20, max_retries=0)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        self.session.headers.update({"User-Agent": config.user_agent})
        self.session.verify = config.verify_tls

        # Apply any pre-supplied auth material (sent only to in-scope hosts).
        if config.auth and config.auth.enabled:
            if config.auth.cookies:
                for name, val in config.auth.cookies.items():
                    self.session.cookies.set(name, val)
            if config.auth.headers:
                self.session.headers.update(config.auth.headers)

    def _check_budget(self):
        with self._lock:
            if self.request_count >= self.config.max_requests:
                raise BudgetExceeded(
                    f"Request budget of {self.config.max_requests} reached - stopping to stay non-destructive."
                )
            self.request_count += 1

    def request(self, method: str, url: str, allow_out_of_scope: bool = False,
                capture: bool = False, **kwargs):
        """Perform a rate-limited, scope-checked request.

        Returns (response, HttpEvidence|None). Response may be None on error.
        """
        if not allow_out_of_scope:
            self.scope.assert_in_scope(url)
        self._check_budget()
        self.limiter.wait()

        kwargs.setdefault("timeout", self.config.timeout)
        kwargs.setdefault("allow_redirects", self.config.follow_redirects)

        evidence = None
        try:
            resp = self.session.request(method.upper(), url, **kwargs)
        except requests.RequestException as exc:
            logger.debug("Request error %s %s: %s", method, url, exc)
            return None, None

        if capture:
            evidence = self._capture(method, url, kwargs, resp)
        return resp, evidence

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def post(self, url, **kw):
        return self.request("POST", url, **kw)

    def _capture(self, method, url, kwargs, resp) -> HttpEvidence:
        body = ""
        if "data" in kwargs and kwargs["data"]:
            body = kwargs["data"] if isinstance(kwargs["data"], str) else str(kwargs["data"])
        elif "params" in kwargs and kwargs["params"]:
            body = str(kwargs["params"])
        excerpt = ""
        try:
            excerpt = resp.text[:4000]
        except Exception:
            excerpt = "<non-text response>"
        return HttpEvidence(
            method=method.upper(),
            url=url,
            request_headers=redact_headers(dict(resp.request.headers) if resp.request else {}),
            request_body=redact_body(body),
            response_status=resp.status_code,
            response_headers=redact_headers(dict(resp.headers)),
            response_excerpt=redact_body(excerpt),
        )

    def login(self) -> bool:
        """Perform form-based login if configured. Returns success flag."""
        auth = self.config.auth
        if not (auth and auth.enabled and auth.login_url and auth.username):
            return False
        data = {auth.username_field: auth.username, auth.password_field: auth.password}
        resp, _ = self.request("POST", auth.login_url, data=data)
        if resp is None:
            logger.warning("Login request failed (no response).")
            return False
        ok = True
        if auth.logged_in_indicator:
            ok = auth.logged_in_indicator in resp.text
        elif auth.logged_out_indicator:
            ok = auth.logged_out_indicator not in resp.text
        logger.info("Authenticated login %s (status %s).", "succeeded" if ok else "FAILED", resp.status_code)
        return ok
