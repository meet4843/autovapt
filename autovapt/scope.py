"""Authorized-scope enforcement.

This is the guard rail that keeps the scanner from ever touching a host the user
did not authorize. Every outbound request in the native engine is checked against
a ScopeGuard instance before it is sent.
"""
from __future__ import annotations

from urllib.parse import urlparse


class ScopeError(Exception):
    """Raised when something tries to act outside the authorized scope."""


class ScopeGuard:
    def __init__(self, base_url: str, extra_hosts=None, allow_subdomains: bool = False):
        parsed = urlparse(base_url if "://" in base_url else "http://" + base_url)
        if not parsed.hostname:
            raise ScopeError(f"Cannot determine host from target '{base_url}'")
        self.base_host = parsed.hostname.lower()
        self.base_scheme = parsed.scheme or "http"
        self.allow_subdomains = allow_subdomains
        self.allowed_hosts = {self.base_host}
        for h in (extra_hosts or []):
            self.allowed_hosts.add(h.lower())

    def host_in_scope(self, host: str) -> bool:
        if not host:
            return False
        host = host.lower()
        if host in self.allowed_hosts:
            return True
        if self.allow_subdomains:
            for allowed in self.allowed_hosts:
                if host == allowed or host.endswith("." + allowed):
                    return True
        return False

    def url_in_scope(self, url: str) -> bool:
        try:
            host = urlparse(url).hostname
        except Exception:
            return False
        return self.host_in_scope(host or "")

    def assert_in_scope(self, url: str) -> None:
        if not self.url_in_scope(url):
            raise ScopeError(
                f"Refusing to request out-of-scope URL: {url} "
                f"(authorized hosts: {sorted(self.allowed_hosts)})"
            )

    def describe(self) -> str:
        subs = " (+subdomains)" if self.allow_subdomains else ""
        return ", ".join(sorted(self.allowed_hosts)) + subs
