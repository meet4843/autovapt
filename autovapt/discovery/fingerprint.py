"""Lightweight technology fingerprinting.

Infers server-side and client-side technologies from response headers, cookies,
meta generator tags and well-known file markers. Signals feed A06 (Vulnerable and
Outdated Components) and A05 (Security Misconfiguration). Version numbers are only
reported when the target itself discloses them (e.g. a Server header) - never guessed.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin

from ..logging_setup import get_logger

logger = get_logger()

# header/cookie -> technology name
_HEADER_SIGNS = {
    "x-powered-by": None,          # value is the tech
    "server": None,
    "x-aspnet-version": "ASP.NET",
    "x-aspnetmvc-version": "ASP.NET MVC",
    "x-drupal-cache": "Drupal",
    "x-generator": None,
    "x-shopify-stage": "Shopify",
}
_COOKIE_SIGNS = {
    "phpsessid": "PHP",
    "jsessionid": "Java (Servlet)",
    "asp.net_sessionid": "ASP.NET",
    "aspsessionid": "ASP (classic)",
    "laravel_session": "Laravel (PHP)",
    "ci_session": "CodeIgniter (PHP)",
    "django": "Django (Python)",
    "csrftoken": "Django (Python)",
    "connect.sid": "Node.js/Express",
    "_rails_session": "Ruby on Rails",
}
_BODY_SIGNS = [
    (re.compile(r'name="generator"\s+content="([^"]+)"', re.I), None),
    (re.compile(r"/wp-content/|/wp-includes/", re.I), "WordPress"),
    (re.compile(r"Drupal\.settings", re.I), "Drupal"),
    (re.compile(r"/sites/default/files", re.I), "Drupal"),
    (re.compile(r"jQuery v?([\d.]+)", re.I), "jQuery"),
    (re.compile(r"react(?:-dom)?(?:\.production)?\.min\.js", re.I), "React"),
    (re.compile(r"ng-version=\"([\d.]+)\"", re.I), "Angular"),
    (re.compile(r"vue(?:\.runtime)?(?:\.min)?\.js", re.I), "Vue.js"),
    (re.compile(r"bootstrap(?:\.min)?\.(?:css|js)", re.I), "Bootstrap"),
]


def _add(techs, name, version="", source=""):
    if not name:
        return
    for t in techs:
        if t["name"].lower() == name.lower():
            if version and not t.get("version"):
                t["version"] = version
            return
    techs.append({"name": name, "version": version, "source": source})


def fingerprint(client, config, profile) -> list:
    """Populate and return profile.technologies."""
    techs = profile.technologies
    try:
        resp, _ = client.get(config.target)
    except Exception as exc:
        logger.debug("Fingerprint fetch failed: %s", exc)
        return techs
    if resp is None:
        return techs

    headers = {k.lower(): v for k, v in resp.headers.items()}
    for h, name in _HEADER_SIGNS.items():
        if h in headers:
            val = headers[h]
            if name is None:
                # Value is the tech string, may contain version (e.g. "PHP/5.4.1").
                m = re.match(r"([A-Za-z][A-Za-z0-9 _\-]*?)(?:[/ ]v?([\d][\d.]*))?\s*$", val.strip())
                if m:
                    _add(techs, m.group(1).strip(), (m.group(2) or "").strip(), source=f"{h} header")
            else:
                m = re.search(r"([\d.]+)", val)
                _add(techs, name, m.group(1) if m else "", source=f"{h} header")

    for c in profile.cookies:
        for sign, name in _COOKIE_SIGNS.items():
            if sign in c.name.lower():
                _add(techs, name, source=f"cookie {c.name}")

    try:
        body = resp.text
    except Exception:
        body = ""
    for pat, name in _BODY_SIGNS:
        m = pat.search(body)
        if m:
            if name is None:
                _add(techs, m.group(1), source="meta/body")
            else:
                ver = m.group(1) if m.groups() and m.lastindex else ""
                _add(techs, name, ver if ver and ver.replace(".", "").isdigit() else "", source="body")

    logger.info("Fingerprinted %d technolog%s.", len(techs), "y" if len(techs) == 1 else "ies")
    return techs
