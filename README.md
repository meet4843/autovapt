# AutoVAPT — Automated Web Application VAPT Tool

> **For AUTHORIZED security testing and educational lab environments only.**
> You must have explicit, written permission to test any target. See [LICENSE](LICENSE).

AutoVAPT is a beginner-friendly Python tool that automates the *discovery* phase of a
web-application penetration test and produces a **professional PDF report that doubles as
a manual-testing roadmap**. For every finding it tells you the exact page, feature,
endpoint, HTTP method and parameter affected, plus the payloads, tools and step-by-step
instructions to confirm it by hand (e.g. in Burp Suite).

It is aligned to the **OWASP Top 10 — 2021** edition and integrates the industry-standard
scanners **OWASP ZAP** and **Nuclei** alongside its own native non-destructive checks.

---

## Why this tool

The goal is to **reduce vulnerability-discovery time** during authorized assessments and
hand you a roadmap for manual validation. Example: if the report says *"Reflected XSS in
the `q` parameter of the search page (`/search`)"*, you open the search bar, send the
payload listed in the finding, and confirm — no guessing where to look.

It is explicit about its limits: findings can be false positives, and the **OWASP coverage
matrix** marks which categories were *Tested*, *Partially Tested*, or ***Not Tested*
(manual required)**. An untested category is **never** reported as secure.

---

## Features

- **Automated discovery:** crawls the target and extracts pages, endpoints, forms,
  parameters, cookies (with security flags), likely APIs and technologies.
- **OWASP Top 10 (2021) coverage** with a transparent coverage matrix.
- **Native non-destructive checks:** reflected XSS, error/boolean SQL injection, CSRF,
  IDOR flagging, open redirect, broken-access-control probing, missing security headers,
  insecure cookies, directory listing, sensitive-file/VCS exposure, permissive CORS,
  clickjacking, version disclosure, SSRF-suspect parameters, info disclosure.
- **Engine integration:** OWASP ZAP (spider + passive, optional active) and Nuclei
  (CVE/template matching). Engines are optional and degrade gracefully — the coverage
  matrix adjusts automatically when one is absent.
- **Authenticated & unauthenticated scanning** (form login, cookies, or bearer headers).
- **Safety first:** authorized-scope enforcement, rate limiting, request budget,
  non-destructive defaults. Disruptive checks require explicit approval
  (`--allow-intrusive`, `--allow-zap-active`).
- **Professional reporting:** PDF + JSON. Each finding carries a unique ID, OWASP
  category, CWE, CVSS v3.1 (vector + computed score), severity, confidence, status,
  exact location, redacted request/response evidence, impact, remediation, references,
  and a manual-verification playbook.
- **Cross-platform:** Windows and Kali Linux, with setup scripts and an optional Docker image.

---

## Quick start

### 1. Clone
```bash
git clone https://github.com/meet4843/autovapt.git
cd autovapt
```

### 2. Set up (installs Python deps + Nuclei)

**Windows (PowerShell):**
```powershell
.\scripts\setup.ps1
```

**Kali / Linux (bash):**
```bash
chmod +x scripts/setup.sh
./scripts/setup.sh
```

### 3. Scan (enter your authorized target URL)
```bash
# Windows
.\.venv\Scripts\autovapt.exe https://your-authorized-target --i-am-authorized

# Linux
source .venv/bin/activate
autovapt https://your-authorized-target --i-am-authorized
```

The report is written to `reports/` as a timestamped `.pdf` and `.json`.

> `--i-am-authorized` confirms you have permission. Without it, an interactive run will
> prompt you to confirm; non-interactive runs refuse to start.

---

## Try it safely against the bundled lab

A deliberately-vulnerable demo app is included so you can see a real report immediately —
it binds to `127.0.0.1` only and sends no external traffic.

```bash
# Terminal 1 — start the lab
python labs/vulnerable_app.py --port 5000

# Terminal 2 — scan it
autovapt http://127.0.0.1:5000 --i-am-authorized
```

You should see findings such as *SQL injection in `/product?id=`*, *Reflected XSS in
`/search?q=`*, *IDOR in `/profile?user_id=`*, *open redirect in `/redirect?url=`*,
*sensitive `.env` exposure*, missing security headers and more — each pinpointed to its
page and parameter.

---

## Common options

```
autovapt TARGET [options]

Authorization:
  --i-am-authorized        Confirm you are authorized (required non-interactively)
  --yes                    Assume yes to all confirmations (CI)

Scope & safety:
  --scope-host HOST        Extra in-scope hostname (repeatable)
  --subdomains             Include subdomains of the target in scope
  --rps FLOAT              Max requests/second (default 5)
  --max-requests N         Hard cap on total requests (default 3000)
  --depth N                Max crawl depth (default 3)
  --max-pages N            Max pages to crawl (default 300)
  --insecure               Do not verify TLS certificates
  --allow-intrusive        DISRUPTIVE: blind/time-based probes + bounded login brute-force
  --allow-zap-active       DISRUPTIVE: ZAP active scan

Engines:
  --no-native              Disable native checks
  --no-nuclei              Disable Nuclei
  --use-zap                Enable OWASP ZAP (needs a running ZAP daemon)
  --nuclei-path PATH       Path to the nuclei binary
  --zap-url URL            ZAP daemon API (default http://127.0.0.1:8080)
  --zap-key KEY            ZAP API key

Authenticated scan:
  --login-url URL --username U --password P
  --login-user-field NAME --login-pass-field NAME --logged-in-indicator STRING
  --auth-cookie name=value     (repeatable)
  --auth-header "Authorization: Bearer ..."   (repeatable)

Output:
  --output-dir DIR         Default: reports
  -f, --format {pdf,json}  Repeatable (default both)
  --tester NAME --org NAME
  -v / -q                  Verbose / quiet
```

Full list: `autovapt --help`. You can also drive everything from a JSON config:
`autovapt --config config.example.json`.

---

## Authenticated scanning

```bash
# Form login
autovapt https://app.local --i-am-authorized \
  --login-url https://app.local/login --username tester --password 'secret' \
  --logged-in-indicator "Sign out"

# Session cookie / bearer token
autovapt https://app.local --i-am-authorized \
  --auth-cookie "session=abc123" \
  --auth-header "Authorization: Bearer eyJ..."
```
Credentials are only ever sent to in-scope hosts and are **redacted** from the report and logs.

---

## Enabling OWASP ZAP

ZAP runs as a daemon and AutoVAPT talks to its API.

```bash
# Start ZAP in daemon mode (adjust path to your install)
zap.sh -daemon -port 8080 -config api.key=changeme -config api.addrs.addr.name=.*

# Scan with ZAP (passive by default; add --allow-zap-active for active scanning)
pip install -r requirements-optional.txt     # installs the zaproxy client
autovapt https://your-target --i-am-authorized --use-zap --zap-key changeme
```

Nuclei is enabled automatically if the `nuclei` binary is on your PATH (the setup script
installs it). Disable with `--no-nuclei`.

---

## Docker

```bash
docker build -t autovapt .
# scan (reports land in ./reports on your host)
docker run --rm -v "$(pwd)/reports:/app/reports" autovapt \
    https://your-authorized-target --i-am-authorized
```
The image bundles Python deps and Nuclei. See [docker-compose.yml](docker-compose.yml)
for a ZAP + AutoVAPT stack.

---

## Understanding a finding

Each finding in the report contains:

| Field | Meaning |
|------|---------|
| ID / Name | Unique `AV-Axx-xxxxxxxx` id + title |
| OWASP / CWE | OWASP Top 10 2021 category and CWE id |
| CVSS v3.1 | Base **vector** + computed **score** (re-derivable; adjust for your env) |
| Severity / Confidence / Status | `Confirmed` / `Suspected` / `Manual Testing Required` / `Not Detected` |
| Location | Exact URL, page, feature, endpoint, method, **parameter** |
| Evidence | Redacted request/response proving the signal |
| Why suspected | What the engine observed |
| Manual verification | Tools, step-by-step, **payloads**, expected behaviour, evidence to capture |
| Impact / Remediation / References | — |

See [docs/manual-verification-guide.md](docs/manual-verification-guide.md) for the full
per-category manual-testing playbook, payload lists ([docs/payloads/](docs/payloads)) and
brute-force guidance.

---

## Automation limitations (read this)

AutoVAPT accelerates discovery; it does **not** replace a human pentester.

- **Confirm before reporting externally.** Automated indicators produce false positives
  and false negatives.
- **Needs human judgement (flagged as *Manual Testing Required*):** insecure design (A04),
  access-control/IDOR ownership (A01), logging & monitoring (A09), stored/DOM XSS,
  blind/second-order injection, SSRF confirmation (out-of-band), brute-force/MFA testing.
- **Absence of a finding is not proof of security.** Check the coverage matrix.
- **Non-destructive by default.** Intrusive behaviour is opt-in and prompts for approval.

---

## Project layout

```
autovapt/
├── autovapt/              # the package
│   ├── cli.py             # command-line interface + authorization gate
│   ├── orchestrator.py    # discovery -> checks -> engines -> coverage -> report
│   ├── config.py scope.py http_client.py logging_setup.py models.py
│   ├── discovery/         # crawler + fingerprinting
│   ├── checks/            # native OWASP Top 10 checks + knowledge base
│   ├── engines/           # nuclei + zap integrations
│   └── reporting/         # cvss, coverage matrix, pdf + json
├── labs/vulnerable_app.py # bundled intentionally-vulnerable app (localhost only)
├── docs/                  # manual-verification guide + payload lists
├── scripts/               # setup.ps1 / setup.sh / install_tools.*
├── tests/                 # pytest suite incl. full integration scan
├── Dockerfile docker-compose.yml
└── requirements*.txt pyproject.toml
```

## Development / tests
```bash
pip install -r requirements.txt pytest
python -m pytest -q
```

## Contributing & responsible use
Issues and PRs welcome. Only ever point this tool at systems you are authorized to test.
```
🤖 Generated with [Claude Code](https://claude.com/claude-code)
```
