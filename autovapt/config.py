"""Scan configuration + authorization gate.

Everything that controls *how aggressive* and *how wide* a scan may go lives here,
so the safety posture of a run is auditable in one place.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class AuthConfig:
    """Credentials / session material for authenticated scanning.

    Credentials are only ever sent to the authorized target host. They are
    redacted from all evidence and logs.
    """
    enabled: bool = False
    # Form login
    login_url: str = ""
    username: str = ""
    password: str = ""
    username_field: str = "username"
    password_field: str = "password"
    # Or supply ready-made session material
    cookies: dict = field(default_factory=dict)      # name -> value
    headers: dict = field(default_factory=dict)       # e.g. Authorization bearer
    # A string that, if present in a response, means we are logged in
    logged_in_indicator: str = ""
    logged_out_indicator: str = ""


@dataclass
class ScanConfig:
    target: str                                   # authorized base URL
    scope_hosts: list = field(default_factory=list)   # extra in-scope hostnames
    allow_subdomains: bool = False

    # Rate limiting / politeness (non-destructive defaults)
    requests_per_second: float = 5.0
    max_requests: int = 3000
    timeout: float = 15.0
    max_crawl_depth: int = 3
    max_pages: int = 300
    user_agent: str = "AutoVAPT/1.0 (+authorized-security-testing)"

    # Safety switches. Intrusive/disruptive checks are OFF unless explicitly enabled.
    allow_active: bool = True          # active but non-destructive payloads (SQLi/XSS probes)
    allow_intrusive: bool = False      # time-based / blind / heavier probes (needs approval)
    allow_zap_active: bool = False     # ZAP active scan (can be disruptive) -> approval
    verify_tls: bool = True
    follow_redirects: bool = True

    # Engines
    use_native: bool = True
    use_nuclei: bool = True
    use_zap: bool = False
    nuclei_path: str = "nuclei"
    nuclei_severity: str = "info,low,medium,high,critical"
    nuclei_templates: str = ""         # optional custom template dir
    zap_api_url: str = "http://127.0.0.1:8080"
    zap_api_key: str = ""

    auth: AuthConfig = field(default_factory=AuthConfig)

    # Output
    output_dir: str = "reports"
    report_formats: list = field(default_factory=lambda: ["pdf", "json"])
    organization: str = ""
    tester: str = ""

    def to_json(self) -> str:
        d = asdict(self)
        # Redact secrets if ever serialized
        if d.get("auth"):
            if d["auth"].get("password"):
                d["auth"]["password"] = "***REDACTED***"
            if d["auth"].get("cookies"):
                d["auth"]["cookies"] = {k: "***" for k in d["auth"]["cookies"]}
            d["auth"]["headers"] = {k: "***" for k in d["auth"].get("headers", {})}
        return json.dumps(d, indent=2)

    @classmethod
    def from_file(cls, path: str) -> "ScanConfig":
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        auth_data = data.pop("auth", None)
        cfg = cls(**data)
        if auth_data:
            cfg.auth = AuthConfig(**auth_data)
        return cfg
