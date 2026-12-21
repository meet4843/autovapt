"""Vulnerability knowledge base.

Each entry maps a vulnerability *kind* to the stable, factual material that a
finding of that kind must carry in the report: OWASP 2021 category, CWE, a
documented CVSS v3.1 base vector, impact, remediation, references, and - most
importantly for the user's workflow - a manual-verification playbook (tools,
step-by-step instructions, concrete payloads, expected vulnerable behaviour, and
the evidence needed to confirm).

These are generic-but-accurate templates. The detection engines fill in the
*specific* URL / page / feature / parameter / payload at runtime, so the final
report reads e.g. "Reflected XSS in the `q` parameter of the search page
(/search), payload <svg onload=...> was reflected unencoded."
"""
from __future__ import annotations

from ..models import Severity, Confidence

# CVSS vectors below are standard base vectors for each weakness class. The numeric
# score is computed from the vector by reporting.cvss (never hard-coded/fabricated).
VULN_KB = {
    # -------------------------------------------------------------- A03 Injection
    "sqli_error": {
        "name": "SQL Injection (error-based)",
        "owasp": "A03", "cwe": "CWE-89",
        "severity": Severity.CRITICAL, "confidence": Confidence.HIGH,
        "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "impact": ("An attacker can read, modify or delete arbitrary database contents, "
                   "bypass authentication, and in some configurations achieve remote code "
                   "execution or pivot into the internal network."),
        "remediation": ("Use parameterized queries / prepared statements for ALL database "
                        "access. Never build SQL by string concatenation. Apply least-privilege "
                        "DB accounts and an allow-list input validation layer. Disable verbose "
                        "database error messages in production."),
        "refs": ["https://owasp.org/Top10/A03_2021-Injection/",
                 "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
                 "https://cwe.mitre.org/data/definitions/89.html"],
        "tools": ["Burp Suite (Repeater/Intruder)", "sqlmap", "browser"],
        "payloads": ["'", "\"", "' OR '1'='1", "') OR ('1'='1",
                     "1' ORDER BY 1-- -", "1' UNION SELECT NULL-- -",
                     "' AND 1=CONVERT(int,@@version)-- -"],
        "steps": [
            "Open the affected URL in Burp Suite and capture the request to the stated parameter.",
            "Send a single quote (') as the parameter value and resubmit via Repeater.",
            "Look for a database error string (SQL syntax, ODBC, PDOException, ORA-, etc.) in the response.",
            "If an error appears, try a balanced boolean payload like  ' OR '1'='1  and compare the response size/content to a false condition  ' OR '1'='2 .",
            "Only in an authorized lab, confirm with sqlmap:  sqlmap -u '<URL>' -p <parameter> --batch --level=2 .",
        ],
        "expected": ("A database error message is returned for a broken-syntax payload, OR the "
                     "'always true' and 'always false' payloads produce clearly different responses "
                     "(different length/records), indicating the input reaches the SQL query."),
        "evidence": "Screenshot/HTTP log of the DB error, or the true-vs-false response-length difference.",
    },
    "sqli_boolean": {
        "name": "SQL Injection (boolean/blind - suspected)",
        "owasp": "A03", "cwe": "CWE-89",
        "severity": Severity.HIGH, "confidence": Confidence.MEDIUM,
        "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
        "impact": ("Blind SQL injection allows an attacker to infer and extract database contents "
                   "one bit at a time and may enable authentication bypass."),
        "remediation": ("Use parameterized queries / prepared statements. Validate and canonicalize "
                        "all input. Use least-privilege DB accounts."),
        "refs": ["https://owasp.org/Top10/A03_2021-Injection/",
                 "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"],
        "tools": ["Burp Suite (Repeater/Comparer)", "sqlmap"],
        "payloads": ["' AND '1'='1", "' AND '1'='2", "1 AND 1=1", "1 AND 1=2",
                     "' AND SLEEP(5)-- -  (time-based, intrusive - authorized only)"],
        "steps": [
            "Capture the request to the affected parameter in Burp Repeater.",
            "Submit a TRUE condition payload ( ' AND '1'='1 ) and record the response length/content.",
            "Submit a FALSE condition payload ( ' AND '1'='2 ) and compare with Burp Comparer.",
            "A consistent, reproducible difference between TRUE and FALSE confirms boolean-based SQLi.",
            "Confirm/extract only in an authorized lab with sqlmap.",
        ],
        "expected": "TRUE vs FALSE conditions produce reliably different responses.",
        "evidence": "Burp Comparer diff of TRUE vs FALSE responses.",
    },
    "xss_reflected": {
        "name": "Reflected Cross-Site Scripting (XSS)",
        "owasp": "A03", "cwe": "CWE-79",
        "severity": Severity.HIGH, "confidence": Confidence.HIGH,
        "cvss": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "impact": ("An attacker can execute arbitrary JavaScript in a victim's browser in the "
                   "context of the application: steal session cookies/tokens, perform actions as "
                   "the victim, deface content or deliver further attacks."),
        "remediation": ("Context-aware output encoding (HTML/attribute/JS/URL) of all user input. "
                        "Use framework auto-escaping, a strict Content-Security-Policy, and input "
                        "validation. Set HttpOnly on session cookies to reduce theft impact."),
        "refs": ["https://owasp.org/Top10/A03_2021-Injection/",
                 "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
                 "https://cwe.mitre.org/data/definitions/79.html"],
        "tools": ["Browser (with DevTools)", "Burp Suite"],
        "payloads": ["<script>alert(document.domain)</script>",
                     "\"><script>alert(1)</script>",
                     "<svg/onload=alert(1)>",
                     "'><img src=x onerror=alert(1)>",
                     "javascript:alert(1)"],
        "steps": [
            "Open the affected URL/feature in a browser.",
            "Enter the payload  <script>alert(document.domain)</script>  into the stated parameter/field and submit.",
            "If a JavaScript alert box pops up, the XSS is confirmed.",
            "If the tags are shown as text (encoded), try the attribute-breakout payload  \"><svg/onload=alert(1)>  and context variants.",
            "Use Burp to inspect exactly how/where the input is reflected (HTML body, attribute, script block).",
        ],
        "expected": "The injected script executes (alert box appears) or the raw tags appear unencoded in the HTML source.",
        "evidence": "Screenshot of the alert box, plus the HTTP response showing the unencoded payload.",
    },
    "xss_stored": {
        "name": "Stored Cross-Site Scripting (XSS) - suspected",
        "owasp": "A03", "cwe": "CWE-79",
        "severity": Severity.HIGH, "confidence": Confidence.MEDIUM,
        "cvss": "AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
        "impact": ("Stored XSS executes against every user who views the affected content, enabling "
                   "mass session theft, worms and persistent defacement."),
        "remediation": ("Context-aware output encoding on display, input validation on write, and a "
                        "strict CSP. Treat all stored data as untrusted on render."),
        "refs": ["https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"],
        "tools": ["Browser", "Burp Suite", "a second browser/account to view stored content"],
        "payloads": ["<script>alert(document.domain)</script>", "<svg/onload=alert(1)>"],
        "steps": [
            "Submit the payload into the stated input (comment, profile field, message, etc.).",
            "Navigate to the page where that content is displayed back (possibly as another user).",
            "If the script executes when the content is rendered, stored XSS is confirmed.",
        ],
        "expected": "The payload executes when the saved content is later viewed.",
        "evidence": "Screenshot of execution on the display page; note which account/view triggers it.",
    },
    # ------------------------------------------------- A01 Broken Access Control
    "idor": {
        "name": "Insecure Direct Object Reference (IDOR) - manual verification required",
        "owasp": "A01", "cwe": "CWE-639",
        "severity": Severity.HIGH, "confidence": Confidence.LOW,
        "cvss": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
        "impact": ("An attacker can access or modify other users' records by changing an object "
                   "identifier (id, uuid, account number), leading to data disclosure or tampering."),
        "remediation": ("Enforce per-object authorization checks server-side for every request "
                        "('does THIS user own THIS object?'). Use unpredictable identifiers as "
                        "defence-in-depth, never as the only control."),
        "refs": ["https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
                 "https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html"],
        "tools": ["Burp Suite (Repeater)", "two separate user accounts"],
        "payloads": ["id=<increment/decrement>", "id=1, id=2, id=1000", "swap UUID with another user's"],
        "steps": [
            "Log in as user A and access the resource using the stated identifier parameter (note the value).",
            "Change the identifier to a value belonging to user B (e.g. increment the id).",
            "Resubmit WITHOUT user B's session. If user B's data is returned, access control is broken.",
            "Repeat for write/update/delete operations if present.",
        ],
        "expected": "Changing the object id returns or modifies another user's data without authorization.",
        "evidence": "Two requests (same session) showing access to a different user's object.",
    },
    "access_control_unauth": {
        "name": "Broken Access Control - unauthenticated access to protected area (suspected)",
        "owasp": "A01", "cwe": "CWE-284",
        "severity": Severity.HIGH, "confidence": Confidence.MEDIUM,
        "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "impact": "Sensitive functionality or data is reachable without proper authentication/authorization.",
        "remediation": ("Deny by default. Enforce authentication and role checks server-side on every "
                        "sensitive route, not just by hiding links in the UI."),
        "refs": ["https://owasp.org/Top10/A01_2021-Broken_Access_Control/"],
        "tools": ["Burp Suite", "browser (logged out / private window)"],
        "payloads": ["Access the admin/management URL directly while logged out"],
        "steps": [
            "Open the stated URL in a fresh private browser window (no session).",
            "If the protected page/functionality loads instead of redirecting to login, access control is broken.",
            "Confirm by performing a privileged action while unauthenticated.",
        ],
        "expected": "A protected/admin page is served without authentication.",
        "evidence": "HTTP response of the protected page with no valid session cookie.",
    },
    # ---------------------------------------------------------------- A01 CSRF
    "csrf": {
        "name": "Cross-Site Request Forgery (CSRF) - missing anti-CSRF token",
        "owasp": "A01", "cwe": "CWE-352",
        "severity": Severity.MEDIUM, "confidence": Confidence.MEDIUM,
        "cvss": "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
        "impact": ("An attacker can trick an authenticated victim into submitting a state-changing "
                   "request (change email/password, transfer, delete) without their consent."),
        "remediation": ("Add a per-session/per-request anti-CSRF token validated server-side on all "
                        "state-changing requests. Use SameSite=Lax/Strict cookies and, for sensitive "
                        "actions, re-authentication."),
        "refs": ["https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
                 "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"],
        "tools": ["Burp Suite (Generate CSRF PoC)", "browser"],
        "payloads": ["Auto-submitting HTML <form> that replays the request from an attacker page"],
        "steps": [
            "Capture the state-changing POST request in Burp.",
            "Confirm there is no unpredictable anti-CSRF token in the request (or that removing it is still accepted).",
            "Use Burp > Engagement tools > Generate CSRF PoC to build an auto-submitting form.",
            "While logged in as the victim (authorized test account), open the PoC page and confirm the action executes.",
        ],
        "expected": "The state-changing request succeeds when replayed cross-site without a valid token.",
        "evidence": "The CSRF PoC HTML and a response proving the action executed.",
    },
    # ---------------------------------------------- A07 Auth / A05 Misconfig
    "auth_no_lockout": {
        "name": "Authentication - no account lockout / rate limiting (suspected)",
        "owasp": "A07", "cwe": "CWE-307",
        "severity": Severity.MEDIUM, "confidence": Confidence.MEDIUM,
        "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "impact": "Credential brute-force / password-spraying attacks become feasible.",
        "remediation": ("Implement throttling, account lockout with backoff, CAPTCHA after failures, "
                        "and MFA. Monitor and alert on repeated failures (A09)."),
        "refs": ["https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
                 "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"],
        "tools": ["Burp Suite (Intruder)", "Hydra (authorized lab only)", "a brute-force wordlist (e.g. SecLists)"],
        "payloads": ["Repeated login attempts with wrong passwords from a wordlist"],
        "steps": [
            "Capture the login POST request in Burp.",
            "In Burp Intruder, set the password field as the payload position.",
            "Load a small wordlist (SecLists rockyou-sample) and run - AUTHORIZED LAB ONLY.",
            "If many attempts are accepted with no lockout/throttle/CAPTCHA, the control is missing.",
            "CLI alternative (authorized lab): hydra -l <user> -P <wordlist> <host> http-post-form \"<path>:<body>:<fail-string>\".",
        ],
        "expected": "No lockout, delay, or CAPTCHA appears after many failed logins.",
        "evidence": "Intruder results showing N attempts all returning the normal failure page with no throttling.",
    },
    "default_credentials": {
        "name": "Authentication - default/weak credentials accepted (suspected)",
        "owasp": "A07", "cwe": "CWE-1392",
        "severity": Severity.HIGH, "confidence": Confidence.MEDIUM,
        "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "impact": "Trivial account/admin takeover.",
        "remediation": "Force credential change on first use; ban common/default passwords; require MFA.",
        "refs": ["https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"],
        "tools": ["Browser", "Burp Suite", "default-credentials list"],
        "payloads": ["admin:admin", "admin:password", "root:root", "admin:admin123", "test:test"],
        "steps": [
            "Try each common default credential pair on the login form (authorized testing only).",
            "A successful login confirms default/weak credentials are accepted.",
        ],
        "expected": "A default credential pair logs in successfully.",
        "evidence": "The successful login response / authenticated session.",
    },
    # ---------------------------------------------- A02 Cryptographic Failures
    "no_https": {
        "name": "Cryptographic Failures - sensitive data over cleartext HTTP",
        "owasp": "A02", "cwe": "CWE-319",
        "severity": Severity.HIGH, "confidence": Confidence.HIGH,
        "cvss": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "impact": "Credentials/session tokens/PII can be intercepted on the network (MITM).",
        "remediation": ("Serve the whole site over HTTPS, redirect HTTP->HTTPS, enable HSTS, and "
                        "never submit forms (especially login) over HTTP."),
        "refs": ["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"],
        "tools": ["Browser", "Wireshark (lab)", "curl"],
        "payloads": [],
        "steps": [
            "Load the page over http:// and confirm it is not redirected to https://.",
            "If a login/sensitive form submits over HTTP, capture the request to show cleartext credentials (lab).",
        ],
        "expected": "Sensitive form data is transmitted without TLS.",
        "evidence": "curl -v / Wireshark capture showing cleartext submission, or missing redirect to HTTPS.",
    },
    "weak_tls": {
        "name": "Cryptographic Failures - weak/outdated TLS configuration (suspected)",
        "owasp": "A02", "cwe": "CWE-327",
        "severity": Severity.MEDIUM, "confidence": Confidence.MEDIUM,
        "cvss": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "impact": "Weak protocols/ciphers (SSLv3, TLS1.0/1.1, RC4) can be downgraded or decrypted.",
        "remediation": "Disable SSLv3/TLS1.0/1.1 and weak ciphers; enforce TLS1.2+ with strong suites; enable HSTS.",
        "refs": ["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
                 "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"],
        "tools": ["sslscan", "testssl.sh", "nmap --script ssl-enum-ciphers"],
        "payloads": [],
        "steps": [
            "Run:  testssl.sh <host>:443   or   nmap --script ssl-enum-ciphers -p 443 <host> .",
            "Review for SSLv3/TLS1.0/1.1 support, weak ciphers (RC4/3DES/EXPORT) and expired/weak certs.",
        ],
        "expected": "Server negotiates deprecated protocols or weak ciphers.",
        "evidence": "testssl.sh / sslscan report output.",
    },
    # ---------------------------------------------- A05 Security Misconfiguration
    "missing_security_headers": {
        "name": "Security Misconfiguration - missing security header(s)",
        "owasp": "A05", "cwe": "CWE-693",
        "severity": Severity.LOW, "confidence": Confidence.HIGH,
        "cvss": "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "impact": ("Absence of hardening headers increases exposure to clickjacking, MIME sniffing, "
                   "XSS and protocol-downgrade attacks."),
        "remediation": ("Add the missing headers: Content-Security-Policy, X-Content-Type-Options: "
                        "nosniff, X-Frame-Options: DENY (or CSP frame-ancestors), "
                        "Strict-Transport-Security, Referrer-Policy and Permissions-Policy."),
        "refs": ["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
                 "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"],
        "tools": ["Browser DevTools (Network)", "curl -I"],
        "payloads": [],
        "steps": [
            "Run  curl -I <URL>  (or inspect the response headers in DevTools).",
            "Confirm the stated header(s) are absent from the response.",
        ],
        "expected": "The response is missing the named security header(s).",
        "evidence": "curl -I output / DevTools response headers.",
    },
    "cookie_flags": {
        "name": "Security Misconfiguration - cookie missing Secure/HttpOnly/SameSite",
        "owasp": "A05", "cwe": "CWE-1004",
        "severity": Severity.LOW, "confidence": Confidence.HIGH,
        "cvss": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "impact": ("Session cookies without HttpOnly can be stolen via XSS; without Secure they leak "
                   "over HTTP; without SameSite they are exposed to CSRF."),
        "remediation": "Set HttpOnly, Secure and SameSite=Lax/Strict on session and sensitive cookies.",
        "refs": ["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
                 "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"],
        "tools": ["Browser DevTools (Application > Cookies)", "curl -I"],
        "payloads": [],
        "steps": [
            "Inspect the Set-Cookie header for the named cookie (curl -I or DevTools).",
            "Confirm the missing attribute(s) listed in this finding.",
        ],
        "expected": "The Set-Cookie header lacks the named attribute(s).",
        "evidence": "Set-Cookie header value.",
    },
    "directory_listing": {
        "name": "Security Misconfiguration - directory listing enabled",
        "owasp": "A05", "cwe": "CWE-548",
        "severity": Severity.MEDIUM, "confidence": Confidence.HIGH,
        "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "impact": "Exposes file/directory structure and potentially sensitive files.",
        "remediation": "Disable auto-indexing (e.g. Options -Indexes / autoindex off); restrict access.",
        "refs": ["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"],
        "tools": ["Browser", "curl"],
        "payloads": [],
        "steps": ["Open the stated directory URL and confirm a file index ('Index of /') is shown."],
        "expected": "An automatic file listing is returned instead of a page or 403.",
        "evidence": "Screenshot/HTML of the 'Index of' listing.",
    },
    "verbose_error": {
        "name": "Security Misconfiguration - verbose error / stack trace disclosure",
        "owasp": "A05", "cwe": "CWE-209",
        "severity": Severity.LOW, "confidence": Confidence.MEDIUM,
        "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "impact": "Stack traces/framework errors leak internal paths, versions and logic aiding further attacks.",
        "remediation": "Return generic error pages in production; log details server-side only; disable debug mode.",
        "refs": ["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"],
        "tools": ["Browser", "Burp Suite"],
        "payloads": ["Malformed input / unexpected type to trigger an error"],
        "steps": ["Send malformed input to the stated endpoint and observe whether a stack trace / detailed error is returned."],
        "expected": "A detailed stack trace or framework error page is shown to the client.",
        "evidence": "The error-page response containing the stack trace.",
    },
    "cors_misconfig": {
        "name": "Security Misconfiguration - permissive CORS policy",
        "owasp": "A05", "cwe": "CWE-942",
        "severity": Severity.MEDIUM, "confidence": Confidence.MEDIUM,
        "cvss": "AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N",
        "impact": "A permissive CORS policy may let a malicious site read authenticated responses.",
        "remediation": ("Use an allow-list of trusted origins; never reflect arbitrary Origin with "
                        "Access-Control-Allow-Credentials: true; avoid '*' for credentialed endpoints."),
        "refs": ["https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html"],
        "tools": ["Burp Suite", "curl"],
        "payloads": ["Origin: https://evil.example"],
        "steps": [
            "Send a request with  Origin: https://evil.example .",
            "If the response reflects that origin in Access-Control-Allow-Origin with Allow-Credentials: true, it is exploitable.",
        ],
        "expected": "Arbitrary origin is reflected and credentials are allowed.",
        "evidence": "Response headers reflecting the attacker origin.",
    },
    "clickjacking": {
        "name": "Security Misconfiguration - clickjacking (no frame protection)",
        "owasp": "A05", "cwe": "CWE-1021",
        "severity": Severity.LOW, "confidence": Confidence.MEDIUM,
        "cvss": "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "impact": "The page can be framed by an attacker to trick users into clicking hidden controls.",
        "remediation": "Set X-Frame-Options: DENY or CSP frame-ancestors 'none'/'self'.",
        "refs": ["https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html"],
        "tools": ["Browser", "a test HTML page with an <iframe>"],
        "payloads": ["<iframe src='<URL>'></iframe>"],
        "steps": ["Create a local HTML page framing the target URL in an <iframe> and open it; if it renders, framing is allowed."],
        "expected": "The target page renders inside the attacker's iframe.",
        "evidence": "Screenshot of the target framed in your test page.",
    },
    # ---------------------------------------------- A06 Vulnerable Components
    "outdated_component": {
        "name": "Vulnerable and Outdated Components - version disclosed",
        "owasp": "A06", "cwe": "CWE-1035",
        "severity": Severity.MEDIUM, "confidence": Confidence.LOW,
        "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
        "impact": "A disclosed component/version may map to known CVEs with public exploits.",
        "remediation": ("Maintain a software inventory (SBOM), patch/upgrade components, remove unused "
                        "dependencies and suppress version banners."),
        "refs": ["https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"],
        "tools": ["Nuclei", "searchsploit", "the vendor's CVE database / NVD"],
        "payloads": [],
        "steps": [
            "Note the disclosed component and version from this finding.",
            "Look it up on NVD / searchsploit for known CVEs affecting that version.",
            "Validate any candidate CVE safely in an authorized lab.",
        ],
        "expected": "The disclosed version matches one or more published CVEs.",
        "evidence": "The version banner plus the matching CVE reference.",
    },
    # ---------------------------------------------- A09 Sensitive data / disclosure
    "info_disclosure": {
        "name": "Sensitive Information Disclosure",
        "owasp": "A05", "cwe": "CWE-200",
        "severity": Severity.MEDIUM, "confidence": Confidence.MEDIUM,
        "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "impact": "Exposed secrets/paths/internal data aid targeted attacks or are directly damaging.",
        "remediation": "Remove sensitive files/comments from the web root; restrict access; rotate any exposed secrets.",
        "refs": ["https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
                 "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"],
        "tools": ["Browser", "curl", "gobuster/ffuf (content discovery, authorized)"],
        "payloads": [],
        "steps": ["Open the stated URL/path and confirm the sensitive content is accessible without authorization."],
        "expected": "Sensitive content is retrievable.",
        "evidence": "The response containing the sensitive data (redact secrets in the report).",
    },
    "sensitive_file": {
        "name": "Sensitive File Exposure",
        "owasp": "A05", "cwe": "CWE-538",
        "severity": Severity.HIGH, "confidence": Confidence.HIGH,
        "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "impact": "Exposed config/VCS/backup files can reveal credentials, source code or infrastructure detail.",
        "remediation": "Block access to dotfiles, VCS metadata (.git), backups and config; keep them out of the web root.",
        "refs": ["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"],
        "tools": ["Browser", "curl", "git-dumper (for exposed .git, authorized lab)"],
        "payloads": [],
        "steps": ["Request the stated file URL and confirm it returns the sensitive file contents (HTTP 200)."],
        "expected": "The sensitive file is served (HTTP 200 with its contents).",
        "evidence": "The HTTP 200 response and a redacted snippet of the file.",
    },
    # ---------------------------------------------- A10 SSRF
    "ssrf": {
        "name": "Server-Side Request Forgery (SSRF) - suspected",
        "owasp": "A10", "cwe": "CWE-918",
        "severity": Severity.HIGH, "confidence": Confidence.LOW,
        "cvss": "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N",
        "impact": ("The server can be coerced into making requests to internal services or cloud "
                   "metadata endpoints, exposing internal data or credentials."),
        "remediation": ("Allow-list outbound destinations, resolve+validate URLs, block internal IP "
                        "ranges and cloud metadata (169.254.169.254), and disable unused URL schemes."),
        "refs": ["https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
                 "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"],
        "tools": ["Burp Suite (Collaborator)", "an OOB interaction server (interactsh)"],
        "payloads": ["http://169.254.169.254/latest/meta-data/",
                     "http://127.0.0.1:80/", "http://localhost/",
                     "http://<your-collaborator-domain>"],
        "steps": [
            "Identify a parameter that makes the server fetch a URL (the stated parameter looks URL-like).",
            "Set it to a Burp Collaborator / interactsh URL and watch for an out-of-band DNS/HTTP hit from the server.",
            "In an authorized lab, point it at 169.254.169.254 or 127.0.0.1 and look for internal responses.",
        ],
        "expected": "The server initiates a request to your controlled host, or returns internal/metadata content.",
        "evidence": "Collaborator/interactsh interaction, or an internal-service response in the reply.",
    },
    "open_redirect": {
        "name": "Open Redirect",
        "owasp": "A01", "cwe": "CWE-601",
        "severity": Severity.LOW, "confidence": Confidence.MEDIUM,
        "cvss": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "impact": "Attackers can abuse the trusted domain to redirect victims to phishing/malware sites.",
        "remediation": "Use an allow-list of redirect targets; avoid user-controlled redirect URLs; use relative paths.",
        "refs": ["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"],
        "tools": ["Browser", "curl -I"],
        "payloads": ["https://evil.example", "//evil.example", "/\\evil.example"],
        "steps": [
            "Set the stated redirect parameter to  https://evil.example .",
            "Follow the response; if you are redirected off-site to that domain, it is an open redirect.",
        ],
        "expected": "The server issues a redirect (3xx Location) to the attacker-controlled external domain.",
        "evidence": "The 3xx response with Location set to the external domain.",
    },
}


def get_kb(kind: str) -> dict:
    return VULN_KB[kind]
