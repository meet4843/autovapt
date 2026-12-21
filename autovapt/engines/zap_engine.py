"""OWASP ZAP integration (via the ZAP daemon API).

Drives a running ZAP instance: spider -> passive scan (always) -> active scan
(only with --allow-zap-active, because active scanning can be disruptive). ZAP
alerts are converted into AutoVAPT Findings. ZAP is optional: if the python client
is missing or the daemon is unreachable, the engine reports unavailable and the
scan continues with the other engines.

Start ZAP in daemon mode, e.g.:
    zap.sh -daemon -port 8080 -config api.key=<KEY> -config api.addrs.addr.name=.*
"""
from __future__ import annotations

import time

from ..logging_setup import get_logger
from ..models import (Finding, HttpEvidence, ManualVerification, Severity,
                      Confidence, Status)

logger = get_logger()

try:
    from zapv2 import ZAPv2  # python-owasp-zap-v2.4 / zaproxy
    _HAS_ZAP_LIB = True
except Exception:  # pragma: no cover
    _HAS_ZAP_LIB = False

_RISK_MAP = {
    "High": Severity.HIGH, "Medium": Severity.MEDIUM,
    "Low": Severity.LOW, "Informational": Severity.INFO, "Info": Severity.INFO,
}
_CONF_MAP = {
    "High": Confidence.HIGH, "Medium": Confidence.MEDIUM,
    "Low": Confidence.LOW, "Confirmed": Confidence.HIGH, "Informational": Confidence.INFO,
}
# ZAP CWE id -> OWASP 2021 category (common cases; falls back by risk/name).
_CWE_OWASP = {
    "89": "A03", "79": "A03", "78": "A03", "90": "A03", "91": "A03", "94": "A03",
    "943": "A03", "22": "A03", "611": "A03",
    "352": "A01", "639": "A01", "284": "A01", "601": "A01", "548": "A05",
    "319": "A02", "327": "A02", "326": "A02",
    "693": "A05", "16": "A05", "209": "A05", "538": "A05", "200": "A05",
    "1004": "A05", "614": "A05", "1021": "A05", "942": "A05",
    "287": "A07", "307": "A07", "798": "A07", "1392": "A07",
    "918": "A10", "937": "A06", "1035": "A06",
    "502": "A08", "829": "A08",
}


class ZapEngine:
    name = "zap"

    def __init__(self, config):
        self.config = config
        self._zap = None

    def _connect(self):
        if self._zap is not None:
            return self._zap
        if not _HAS_ZAP_LIB:
            return None
        proxies = {"http": self.config.zap_api_url, "https": self.config.zap_api_url}
        self._zap = ZAPv2(apikey=self.config.zap_api_key or None, proxies=proxies)
        return self._zap

    def available(self) -> bool:
        if not _HAS_ZAP_LIB:
            logger.debug("zaproxy python package not installed - ZAP engine unavailable.")
            return False
        try:
            zap = self._connect()
            _ = zap.core.version
            return True
        except Exception as exc:
            logger.debug("ZAP daemon unreachable at %s: %s", self.config.zap_api_url, exc)
            return False

    def run(self, target, progress=None) -> list:
        if not self.available():
            logger.warning("ZAP not available - skipping (start the ZAP daemon to enable this engine).")
            return []
        zap = self._connect()

        def say(m):
            logger.info(m)
            if progress:
                progress(m)

        try:
            say(f"ZAP: accessing {target}")
            zap.urlopen(target)
            time.sleep(2)

            say("ZAP: spidering target...")
            scan_id = zap.spider.scan(target)
            self._await(lambda: int(zap.spider.status(scan_id)), say, "spider")

            say("ZAP: passive scan (waiting for queue to drain)...")
            while int(zap.pscan.records_to_scan) > 0:
                time.sleep(2)

            if self.config.allow_zap_active:
                say("ZAP: ACTIVE scan (approved) - this is more intrusive...")
                ascan_id = zap.ascan.scan(target)
                self._await(lambda: int(zap.ascan.status(ascan_id)), say, "active scan")
            else:
                say("ZAP: active scan skipped (enable with --allow-zap-active).")

            alerts = zap.core.alerts(baseurl=target)
            findings = [self._to_finding(a, zap) for a in alerts]
            findings = [f for f in findings if f]
            logger.info("ZAP produced %d finding(s).", len(findings))
            return findings
        except Exception as exc:
            logger.error("ZAP scan error: %s", exc)
            return []

    @staticmethod
    def _await(status_fn, say, label, limit=600):
        start = time.time()
        last = -1
        while True:
            try:
                pct = status_fn()
            except Exception:
                break
            if pct != last:
                say(f"ZAP {label}: {pct}%")
                last = pct
            if pct >= 100:
                break
            if time.time() - start > limit:
                say(f"ZAP {label}: timeout, continuing with partial results.")
                break
            time.sleep(3)

    def _to_finding(self, alert, zap) -> Finding | None:
        name = alert.get("alert") or alert.get("name") or "ZAP alert"
        sev = _RISK_MAP.get(alert.get("risk", "Informational"), Severity.INFO)
        conf = _CONF_MAP.get(alert.get("confidence", "Low"), Confidence.LOW)
        cweid = str(alert.get("cweid", "")).strip()
        cwe = f"CWE-{cweid}" if cweid and cweid not in ("-1", "0") else ""
        owasp = _CWE_OWASP.get(cweid, self._fallback_owasp(name))
        url = alert.get("url", "")
        param = alert.get("param", "")

        # Pull the raw request/response for this alert's message if available.
        req_excerpt = resp_excerpt = ""
        try:
            mid = alert.get("messageId")
            if mid:
                msg = zap.core.message(mid)
                req_excerpt = _trim((msg.get("requestHeader", "") + msg.get("requestBody", "")))
                resp_excerpt = _trim((msg.get("responseHeader", "") + msg.get("responseBody", "")))
        except Exception:
            pass

        ev = HttpEvidence(
            method="GET", url=url, request_body=req_excerpt, response_excerpt=resp_excerpt,
            note=f"ZAP alert (risk={alert.get('risk')}, confidence={alert.get('confidence')})."
                 + (f" Attack: {alert.get('attack')}" if alert.get("attack") else "")
                 + (f" Evidence: {alert.get('evidence')}" if alert.get("evidence") else ""),
        )
        refs = [r for r in (alert.get("reference", "") or "").split("\n") if r.strip()]
        status = Status.CONFIRMED if conf == Confidence.HIGH and sev != Severity.INFO else Status.SUSPECTED

        manual = ManualVerification(
            tools=["OWASP ZAP", "Burp Suite", "browser"],
            steps=[
                f"Open {url} and locate the affected parameter '{param}'." if param else f"Open {url}.",
                "Reproduce ZAP's attack string (see evidence note) and observe the response.",
                "Confirm the condition ZAP matched manually.",
            ],
            payloads=[alert.get("attack")] if alert.get("attack") else [],
            expected_behaviour=alert.get("otherinfo", "") or "The condition ZAP flagged is reproducible.",
            evidence_to_capture="The request/response proving the flagged behaviour.",
        )
        return Finding(
            name=name, owasp_category=owasp, cwe=cwe, severity=sev, confidence=conf,
            status=status, url=url, page=url, feature="(ZAP alert)", endpoint=url,
            http_method="GET", parameter=param, cvss_vector="", cvss_score=0.0,
            description=_strip_html(alert.get("description", "")),
            impact=_strip_html(alert.get("otherinfo", "")) or "See ZAP description.",
            remediation=_strip_html(alert.get("solution", "")),
            references=refs, evidence=[ev], manual=manual, source_engine="zap",
        )

    @staticmethod
    def _fallback_owasp(name):
        n = name.lower()
        if "sql" in n or "injection" in n or "xss" in n or "script" in n:
            return "A03"
        if "csrf" in n:
            return "A01"
        if "header" in n or "cookie" in n or "disclosure" in n or "directory" in n:
            return "A05"
        if "tls" in n or "ssl" in n or "cipher" in n:
            return "A02"
        return "A05"


def _trim(s, n=1500):
    if not s:
        return ""
    s = str(s)
    import re
    s = re.sub(r"(?i)(authorization:|cookie:|set-cookie:)[^\r\n]+", r"\1 ***REDACTED***", s)
    return s[:n] + (f"\n...[truncated {len(s)-n} bytes]" if len(s) > n else "")


def _strip_html(s):
    if not s:
        return ""
    import re
    return re.sub(r"<[^>]+>", "", str(s)).strip()
