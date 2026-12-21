# Manual Verification Guide

This guide is the companion to an AutoVAPT report. Each automated finding points you to a
specific **page / feature / parameter**; use the matching section below to confirm it by
hand in an **authorized lab**. Every finding in the PDF also embeds its own tools, steps,
payloads and expected behaviour — this document is the extended reference, including
payload lists ([payloads/](payloads)) and brute-force guidance.

> **Authorized testing only.** Confirm exploitability against targets you own or are
> explicitly permitted to test. Prefer the least intrusive proof that establishes the issue.

## Toolbox
- **Burp Suite** (Community/Pro) — intercepting proxy, Repeater, Intruder, Comparer, Collaborator.
- **Browser + DevTools** — reflection, cookies, headers, DOM.
- **sqlmap** — SQL injection confirmation/exploitation.
- **ffuf / gobuster** — content & parameter discovery.
- **testssl.sh / sslscan / nmap** — TLS configuration.
- **Hydra / Burp Intruder** — authentication testing.
- **SecLists** — payload & wordlist collection (https://github.com/danielmiessler/SecLists).

---

## A03 — Injection

### SQL Injection (`/product?id=` style)
1. Capture the request in Burp Repeater.
2. Send `'` then `"`; watch for a DB error (section payloads: [payloads/sqli.txt](payloads/sqli.txt)).
3. Compare `' AND '1'='1` vs `' AND '1'='2` with Burp Comparer (boolean-based).
4. Confirm/extract in the lab: `sqlmap -u "<URL>" -p <param> --batch --level=2 --risk=2`.
- **Vulnerable if:** DB error appears, or TRUE/FALSE responses differ reliably.

### Reflected / Stored XSS (e.g. the search bar `q`)
1. Open the page, enter `<script>alert(document.domain)</script>` in the parameter.
2. If an alert fires → confirmed. If encoded, try the context payloads in [payloads/xss.txt](payloads/xss.txt).
3. For stored XSS, submit on one page and view where the content is rendered (possibly as another user).
- **Vulnerable if:** the script executes or raw tags appear unencoded in the response.

Other injection to test manually: command injection, LDAP, XXE, SSTI, path traversal —
see [payloads/](payloads).

---

## A01 — Broken Access Control

### IDOR (`?id=`, `?user_id=`, …)
1. Log in as **user A**; open the resource with its identifier.
2. Change the id to **user B**'s value; resend with A's session.
3. **Vulnerable if:** B's data is returned/modified. Repeat for update/delete.

### CSRF (state-changing POST with no token)
1. Confirm the request carries no unpredictable anti-CSRF token (or works without it).
2. Burp → Engagement tools → **Generate CSRF PoC**.
3. While logged in as the victim test account, open the PoC; **vulnerable if** the action executes.

### Open redirect (`?url=`, `?next=`, …)
1. Set the parameter to `https://evil.example`.
2. **Vulnerable if** the server 3xx-redirects you to that external domain.

### Unauthenticated access to protected areas
1. Open the admin/management URL in a **logged-out** private window.
2. **Vulnerable if** it serves the protected page instead of redirecting to login.

---

## A02 — Cryptographic Failures
- Load the site over `http://`; **vulnerable if** no redirect to HTTPS, or a login submits over HTTP.
- TLS strength: `testssl.sh <host>` or `nmap --script ssl-enum-ciphers -p 443 <host>` — flag
  SSLv3/TLS1.0/1.1, RC4/3DES, expired/weak certs, missing HSTS.

---

## A05 — Security Misconfiguration
- **Headers:** `curl -I <URL>` — check CSP, X-Content-Type-Options, X-Frame-Options, HSTS, Referrer-Policy.
- **Cookies:** DevTools → Application → Cookies — check Secure / HttpOnly / SameSite.
- **Directory listing:** open the directory URL; "Index of /" = enabled.
- **Sensitive files:** request `/.git/config`, `/.env`, `/backup.zip`, `/phpinfo.php`, `/server-status`.
- **CORS:** send `Origin: https://evil.example`; vulnerable if reflected with `Allow-Credentials: true`.
- **Clickjacking:** frame the page in a local `<iframe>`; vulnerable if it renders.

---

## A06 — Vulnerable & Outdated Components
1. Note the disclosed component/version from the report.
2. Look it up on NVD (https://nvd.nist.gov) / `searchsploit <product> <version>`.
3. Validate a candidate CVE safely in the lab. Nuclei (`-tags cve`) automates much of this.

---

## A07 — Identification & Authentication Failures
- **Brute-force resistance / lockout:** see [payloads/bruteforce.md](payloads/bruteforce.md).
- **Default credentials:** try the pairs in [payloads/default-credentials.txt](payloads/default-credentials.txt).
- Also test: session fixation/rotation after login, password policy, MFA, "remember me".

---

## A10 — SSRF
1. Find a parameter that makes the server fetch a URL (`url=`, `feed=`, `image=`, …).
2. Point it at a **Burp Collaborator** / **interactsh** host; watch for an out-of-band hit.
3. In the lab, try `http://127.0.0.1/`, `http://169.254.169.254/latest/meta-data/`.
- **Vulnerable if** the server contacts your host or returns internal/metadata content.

---

## Categories that automation cannot confirm (always manual)
- **A04 Insecure Design** — threat modelling, business-logic abuse cases.
- **A08 Software & Data Integrity** — insecure deserialization, unsigned updates, CI/CD.
- **A09 Logging & Monitoring** — review detection/alerting with the ops team.

These appear as **Not Tested** in the coverage matrix and must be assessed by a human.
