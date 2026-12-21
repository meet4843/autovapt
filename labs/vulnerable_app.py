#!/usr/bin/env python3
"""Intentionally-vulnerable demo web app for testing AutoVAPT.

!!! DELIBERATELY INSECURE - FOR LOCAL LAB USE ONLY !!!
It binds to 127.0.0.1 only and must never be exposed to a network. It contains, on
purpose, examples of several OWASP Top 10 (2021) weaknesses so you can verify that
AutoVAPT discovers the exact page / feature / parameter for each:

  * A03 Reflected XSS            -> /search?q=
  * A03 SQL injection (sqlite)   -> /product?id=
  * A01 CSRF (no token)          -> POST /login
  * A07 Default credentials      -> /login  (admin:admin)
  * A01 IDOR                     -> /profile?user_id=
  * A01 Open redirect            -> /redirect?url=
  * A01 Broken access control    -> /admin  (no auth)
  * A05 Sensitive file exposure  -> /.env
  * A05 Missing security headers -> all responses
  * A05 Insecure cookie flags    -> session cookie
  * A06 Version disclosure       -> X-Powered-By header
  * A05 Info disclosure          -> HTML comment on /

Run:  python labs/vulnerable_app.py --port 5000
"""
from __future__ import annotations

import argparse
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

_DB = sqlite3.connect(":memory:", check_same_thread=False)
_DB.execute("CREATE TABLE products (id INTEGER, name TEXT, price TEXT)")
_DB.executemany("INSERT INTO products VALUES (?,?,?)",
                [(1, "Widget", "9.99"), (2, "Gadget", "19.99"), (3, "Gizmo", "4.50")])
_DB.commit()

_USERS = {
    1: {"name": "admin", "email": "admin@lab.local", "role": "admin"},
    2: {"name": "alice", "email": "alice@lab.local", "role": "user"},
    3: {"name": "bob", "email": "bob@lab.local", "role": "user"},
}
_CREDS = {"admin": "admin", "alice": "Password1"}

_PAGE = """<!DOCTYPE html><html><head><title>{title}</title></head>
<body style="font-family:sans-serif;max-width:720px;margin:40px auto">
<!-- TODO: remove debug admin password (admin/admin) before release; internal api_key=TEST123 -->
<h1>{title}</h1>{body}
<hr><nav>
<a href="/">Home</a> | <a href="/search?q=test">Search</a> |
<a href="/product?id=1">Product</a> | <a href="/login">Login</a> |
<a href="/profile?user_id=2">Profile</a> | <a href="/redirect?url=/">Redirect</a> |
<a href="/admin">Admin</a>
</nav></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "VulnLab/1.0"

    def log_message(self, *a):  # keep the lab quiet
        pass

    def _send(self, body, status=200, ctype="text/html", extra_headers=None, set_cookie=True):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        # A06: version disclosure
        self.send_header("X-Powered-By", "PHP/5.4.1")
        # A05: deliberately NO security headers (CSP/X-Frame-Options/HSTS/...)
        if set_cookie:
            # A05: insecure cookie (no HttpOnly/Secure/SameSite)
            self.send_header("Set-Cookie", "session=labsession123")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        path = u.path

        if path == "/":
            return self._send(_PAGE.format(title="VulnLab Home",
                              body="<p>Welcome to the intentionally-vulnerable lab app.</p>"))
        if path == "/robots.txt":
            return self._send("User-agent: *\nDisallow: /admin\nDisallow: /.env\n",
                              ctype="text/plain")
        if path == "/.env":
            # A05: sensitive file exposure
            return self._send("DB_PASSWORD=supersecret\nAPI_KEY=sk_live_TESTKEY123\nDEBUG=true\n",
                              ctype="text/plain", set_cookie=False)
        if path == "/search":
            term = (q.get("q", [""])[0])
            # A03: reflected XSS - term echoed WITHOUT encoding
            return self._send(_PAGE.format(title="Search",
                              body=f"<p>Results for: {term}</p><form method='GET'>"
                                   f"<input name='q' value=''><button>Search</button></form>"))
        if path == "/product":
            pid = q.get("id", ["1"])[0]
            # A03: SQL injection - string-concatenated query
            try:
                cur = _DB.execute(f"SELECT id,name,price FROM products WHERE id = '{pid}'")
                rows = cur.fetchall()
                body = "<ul>" + "".join(f"<li>{r[1]} - ${r[2]}</li>" for r in rows) + "</ul>"
                if not rows:
                    body = "<p>No such product.</p>"
            except Exception as exc:
                body = f"<p>Database error: {exc}</p>"  # leaks the sqlite error
            return self._send(_PAGE.format(title="Product", body=body))
        if path == "/profile":
            uid = q.get("user_id", ["2"])[0]
            # A01: IDOR - no authorization check on user_id
            try:
                user = _USERS.get(int(uid))
            except ValueError:
                user = None
            if user:
                body = (f"<p>Name: {user['name']}</p><p>Email: {user['email']}</p>"
                        f"<p>Role: {user['role']}</p>")
            else:
                body = "<p>User not found.</p>"
            return self._send(_PAGE.format(title="Profile", body=body))
        if path == "/login":
            body = ("<form method='POST' action='/login'>"
                    "<input name='username' placeholder='username'><br>"
                    "<input name='password' type='password' placeholder='password'><br>"
                    "<button type='submit'>Log in</button></form>")  # A01: no CSRF token
            return self._send(_PAGE.format(title="Login", body=body))
        if path == "/redirect":
            # A01: open redirect
            dest = q.get("url", ["/"])[0]
            return self._send("", status=302, extra_headers={"Location": dest}, set_cookie=False)
        if path == "/admin":
            # A01: broken access control - admin page served with no authentication
            return self._send(_PAGE.format(title="Admin Dashboard",
                              body="<p>User management console. Total users: 3. "
                                   "This should require authentication but does not.</p>"))
        return self._send(_PAGE.format(title="404", body="<p>Not found.</p>"), status=404)

    def do_POST(self):
        u = urlparse(self.path)
        if u.path == "/login":
            length = int(self.headers.get("Content-Length", 0) or 0)
            raw = self.rfile.read(length).decode("utf-8", "replace")
            form = parse_qs(raw)
            user = form.get("username", [""])[0]
            pw = form.get("password", [""])[0]
            # A07: default credentials accepted; no lockout/rate limiting
            if _CREDS.get(user) == pw:
                body = (f"<p>Welcome {user}! You are now signed in.</p>"
                        "<p><a href='/admin'>Go to dashboard</a> | <a href='/logout'>Sign out</a></p>")
                return self._send(_PAGE.format(title="Dashboard", body=body))
            return self._send(_PAGE.format(title="Login failed",
                              body="<p>Invalid username or password. Please try again.</p>"),
                              status=401)
        return self._send("Not found", status=404)


def main():
    ap = argparse.ArgumentParser(description="Intentionally-vulnerable lab app (LOCAL ONLY).")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--host", default="127.0.0.1",
                    help="Bind host (keep 127.0.0.1 - do NOT expose this app).")
    args = ap.parse_args()
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("Refusing to bind to a non-loopback address - this app is deliberately insecure.")
        raise SystemExit(2)
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"VulnLab running at http://{args.host}:{args.port}  (Ctrl+C to stop)")
    print("!!! Intentionally vulnerable - local lab use only !!!")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping VulnLab.")
        srv.shutdown()


if __name__ == "__main__":
    main()
