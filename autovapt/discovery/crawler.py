"""Web crawler / content discovery.

Builds a TargetProfile by spidering in-scope pages and extracting:
  * endpoints (links, with their query parameters)
  * forms (action, method, inputs, CSRF-token presence)
  * cookies (with security attributes)
  * likely API endpoints (fetch/XHR URLs in inline scripts, .json links)
  * HTML comments + emails (for information-disclosure signals)
It also reads robots.txt and sitemap.xml for additional seeds.

The crawler is deliberately bounded (depth, page count, request budget, rate limit)
so it stays non-destructive.
"""
from __future__ import annotations

import re
from collections import deque
from urllib.parse import urljoin, urlparse, urldefrag, parse_qs

from bs4 import BeautifulSoup

from ..http_client import HttpClient
from ..logging_setup import get_logger
from ..models import Endpoint, Form, CookieInfo, TargetProfile
from ..scope import ScopeGuard

logger = get_logger()

_CSRF_HINTS = ("csrf", "token", "authenticity", "nonce", "_token", "xsrf")
_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
_API_RE = re.compile(r"""['"](/[a-zA-Z0-9_\-/]*(?:api|v\d|graphql|rest)[a-zA-Z0-9_\-/]*)['"]""", re.I)
_STATIC_EXT = (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff",
               ".woff2", ".ttf", ".eot", ".mp4", ".webp", ".pdf", ".zip")


class Crawler:
    def __init__(self, client: HttpClient, scope: ScopeGuard, config, progress=None):
        self.client = client
        self.scope = scope
        self.config = config
        self.progress = progress        # optional callback(str)
        self.profile = TargetProfile(base_url=config.target)
        self._seen_urls = set()
        self._seen_endpoint_keys = set()
        self._seen_form_keys = set()

    def _emit(self, msg):
        logger.info(msg)
        if self.progress:
            self.progress(msg)

    def crawl(self) -> TargetProfile:
        base = self.config.target
        self._emit(f"Starting discovery on {base}")
        self._seed_from_robots_and_sitemap(base)

        queue = deque([(base, 0)])
        pages_fetched = 0

        while queue and pages_fetched < self.config.max_pages:
            url, depth = queue.popleft()
            url = urldefrag(url)[0]
            if url in self._seen_urls or depth > self.config.max_crawl_depth:
                continue
            if not self.scope.url_in_scope(url):
                continue
            if url.lower().endswith(_STATIC_EXT):
                continue
            self._seen_urls.add(url)

            try:
                resp, _ = self.client.get(url)
            except Exception as exc:
                logger.debug("Crawl stop/skip %s: %s", url, exc)
                if "budget" in str(exc).lower():
                    break
                continue
            if resp is None:
                continue
            pages_fetched += 1
            self._record_cookies(resp)

            ctype = resp.headers.get("Content-Type", "")
            if "html" not in ctype.lower():
                # Still record as an endpoint (e.g. a JSON API hit directly)
                self._add_endpoint_from_url(url, source="crawl")
                continue

            self._emit(f"[{pages_fetched}] crawled {url}")
            html = resp.text
            self._extract_comments_and_emails(html)
            self._extract_apis(html)
            soup = BeautifulSoup(html, "html.parser")
            self._extract_forms(url, soup)
            for link in self._extract_links(url, soup):
                if link not in self._seen_urls:
                    queue.append((link, depth + 1))
            self._add_endpoint_from_url(url, source="crawl")

        self._emit(f"Discovery complete: {self.profile.summary()}")
        return self.profile

    # ---- seeds ---------------------------------------------------------------
    def _seed_from_robots_and_sitemap(self, base):
        for path in ("robots.txt", "sitemap.xml"):
            url = urljoin(base.rstrip("/") + "/", path)
            try:
                resp, _ = self.client.get(url)
            except Exception:
                continue
            if not resp or resp.status_code != 200:
                continue
            if path == "robots.txt":
                for m in re.finditer(r"(?:Allow|Disallow|Sitemap):\s*(\S+)", resp.text, re.I):
                    candidate = m.group(1)
                    full = candidate if candidate.startswith("http") else urljoin(base, candidate)
                    if self.scope.url_in_scope(full):
                        self._add_endpoint_from_url(full, source="robots")
            else:
                for m in re.finditer(r"<loc>(.*?)</loc>", resp.text, re.I):
                    full = m.group(1).strip()
                    if self.scope.url_in_scope(full):
                        self._add_endpoint_from_url(full, source="sitemap")

    # ---- extraction ----------------------------------------------------------
    def _extract_links(self, base_url, soup):
        links = []
        for tag in soup.find_all(["a", "link", "area"], href=True):
            links.append(urljoin(base_url, tag["href"]))
        for tag in soup.find_all(["script", "iframe", "img"], src=True):
            links.append(urljoin(base_url, tag["src"]))
        out = []
        for l in links:
            l = urldefrag(l)[0]
            if self.scope.url_in_scope(l):
                out.append(l)
        return out

    def _extract_forms(self, page_url, soup):
        for form in soup.find_all("form"):
            action = form.get("action") or page_url
            action_url = urljoin(page_url, action)
            if not self.scope.url_in_scope(action_url):
                continue
            method = (form.get("method") or "GET").upper()
            inputs = []
            has_csrf = False
            csrf_field = ""
            for el in form.find_all(["input", "textarea", "select"]):
                name = el.get("name")
                if not name:
                    continue
                itype = el.get("type", el.name)
                value = el.get("value", "")
                inputs.append({"name": name, "type": itype, "value": value})
                lname = name.lower()
                if any(h in lname for h in _CSRF_HINTS) or itype == "hidden" and any(h in lname for h in _CSRF_HINTS):
                    if any(h in lname for h in _CSRF_HINTS):
                        has_csrf = True
                        csrf_field = name
            f = Form(url=page_url, action=action_url, method=method, inputs=inputs,
                     has_csrf_token=has_csrf, csrf_field=csrf_field)
            key = f"{method} {action_url} {sorted(f.param_names)}"
            if key not in self._seen_form_keys:
                self._seen_form_keys.add(key)
                self.profile.forms.append(f)
                # A form is also a parameterized endpoint.
                self._add_endpoint(action_url, method, f.param_names, source="form")

    def _extract_comments_and_emails(self, html):
        for m in re.finditer(r"<!--(.*?)-->", html, re.S):
            c = m.group(1).strip()
            if c and len(c) < 400 and c not in self.profile.comments:
                self.profile.comments.append(c)
        for e in set(_EMAIL_RE.findall(html)):
            if e not in self.profile.emails:
                self.profile.emails.append(e)

    def _extract_apis(self, html):
        for m in set(_API_RE.findall(html)):
            full = urljoin(self.config.target, m)
            if self.scope.url_in_scope(full) and full not in self.profile.api_endpoints:
                self.profile.api_endpoints.append(full)
                self._add_endpoint_from_url(full, source="api")

    def _record_cookies(self, resp):
        for cookie in resp.cookies:
            if any(c.name == cookie.name for c in self.profile.cookies):
                continue
            # requests exposes attributes via _rest for httponly / samesite
            rest = getattr(cookie, "_rest", {}) or {}
            httponly = any(k.lower() == "httponly" for k in rest)
            samesite = ""
            for k, v in rest.items():
                if k.lower() == "samesite":
                    samesite = v or ""
            self.profile.cookies.append(CookieInfo(
                name=cookie.name, domain=cookie.domain or "", path=cookie.path or "/",
                secure=bool(cookie.secure), httponly=httponly, samesite=samesite,
            ))

    # ---- endpoint bookkeeping -----------------------------------------------
    def _add_endpoint_from_url(self, url, source):
        qs = parse_qs(urlparse(url).query)
        self._add_endpoint(url, "GET", list(qs.keys()), source=source)

    def _add_endpoint(self, url, method, params, source):
        params = sorted(set(params or []))
        key = f"{method} {urlparse(url).scheme}://{urlparse(url).netloc}{urlparse(url).path}|{params}"
        if key in self._seen_endpoint_keys:
            return
        self._seen_endpoint_keys.add(key)
        self.profile.endpoints.append(Endpoint(url=url, method=method, params=params, source=source))
