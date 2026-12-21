# Brute-force / credential-testing guide (authorized testing only)

Use this when a report flags **A07 — no account lockout / rate limiting** or **default
credentials**. Only ever run against an authorized lab target.

## Wordlists (SecLists)
Install SecLists: `sudo apt install seclists` (Kali) or clone
https://github.com/danielmiessler/SecLists.

Useful lists:
- `SecLists/Passwords/Common-Credentials/10-million-password-list-top-100.txt` (quick)
- `SecLists/Passwords/Common-Credentials/rockyou-75.txt`
- `SecLists/Usernames/top-usernames-shortlist.txt`
- `SecLists/Passwords/Default-Credentials/default-passwords.csv`

## Burp Suite Intruder (recommended)
1. Capture the login POST in Burp.
2. Send to Intruder; clear markers; mark the password value (and username for cluster-bomb).
3. Attack type: **Sniper** (one field) or **Cluster bomb** (user × pass).
4. Payloads: load a wordlist. Set a sensible throttle in *Resource pool*.
5. Sort results by response length/status to spot a successful login.

## Hydra (CLI)
```bash
# http-post-form:  "<path>:<body-with-^USER^-^PASS^>:<failure-string>"
hydra -L users.txt -P passwords.txt <host> http-post-form \
  "/login:username=^USER^&password=^PASS^:Invalid username or password"

# Single user, password list
hydra -l admin -P /usr/share/seclists/Passwords/rockyou-75.txt \
  <host> http-post-form "/login:username=^USER^&password=^PASS^:F=incorrect"
```

## ffuf (login fuzzing alternative)
```bash
ffuf -w passwords.txt -X POST -d "username=admin&password=FUZZ" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -u https://target/login -fr "Invalid"
```

## What to conclude
- **No lockout/throttle/CAPTCHA** after many attempts → brute-force protection missing (A07).
- **A pair logs in** → default/weak credentials (A07) — report immediately, do not pivot further
  than needed to prove access.

## Directory / parameter brute-forcing (content discovery)
```bash
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt -u https://target/FUZZ
gobuster dir -u https://target -w /usr/share/wordlists/dirb/common.txt
```
