"""Helpers to enumerate injection points and label app features.

An 'injection point' is a concrete (url, method, parameter, base_params) tuple the
active checks can fuzz. Feature labelling turns a raw parameter/URL into a
human-readable application feature for the report ('Search', 'Login', 'Redirect').
"""
from __future__ import annotations

from urllib.parse import urlparse, parse_qs

_FEATURE_HINTS = [
    (("q", "query", "search", "s", "keyword", "term", "find"), "Search"),
    (("user", "username", "login", "email", "pass", "password"), "Login / user"),
    (("id", "uid", "pid", "user_id", "account", "acct", "order", "invoice", "doc", "file_id"), "Object/record lookup"),
    (("url", "redirect", "next", "return", "returnurl", "dest", "destination", "target", "u", "link", "goto", "continue"), "Redirect / URL handling"),
    (("page", "cat", "category", "lang", "view", "sort", "filter"), "Content navigation"),
    (("comment", "message", "msg", "body", "content", "text", "name", "subject"), "User content"),
]


def feature_for_param(param: str, page_url: str = "") -> str:
    p = (param or "").lower()
    for names, label in _FEATURE_HINTS:
        if p in names:
            return label
    path = urlparse(page_url).path if page_url else ""
    if path and path not in ("/", ""):
        return f"Page {path}"
    return "Request parameter"


def page_label(url: str) -> str:
    path = urlparse(url).path or "/"
    return path if path else "/"


def iter_injection_points(profile):
    """Yield dicts: {url, method, param, base_params, page, feature, kind}.

    kind is 'query' or 'form'. base_params carries the other fields so each request
    is realistic (we only change the targeted parameter).
    """
    seen = set()

    # Query-string endpoints.
    for ep in profile.endpoints:
        if ep.method.upper() != "GET":
            continue
        qs = parse_qs(urlparse(ep.url).query)
        base = {k: (v[0] if v else "") for k, v in qs.items()}
        for param in ep.params:
            key = (ep.url.split("?")[0], "GET", param)
            if key in seen:
                continue
            seen.add(key)
            yield {
                "url": ep.url, "method": "GET", "param": param,
                "base_params": dict(base), "page": page_label(ep.url),
                "feature": feature_for_param(param, ep.url), "kind": "query",
            }

    # Forms.
    for form in profile.forms:
        base = {}
        for i in form.inputs:
            if i.get("name"):
                base[i["name"]] = i.get("value") or "test"
        for param in form.param_names:
            if form.has_csrf_token and param == form.csrf_field:
                continue
            key = (form.action, form.method, param)
            if key in seen:
                continue
            seen.add(key)
            yield {
                "url": form.action, "method": form.method.upper(), "param": param,
                "base_params": dict(base), "page": page_label(form.url),
                "feature": feature_for_param(param, form.url), "kind": "form",
            }
