"""End-to-end integration test: scan the local vulnerable lab and assert that the
report pinpoints the exact page/feature/parameter for each planted vulnerability.

This is the acceptance test for the user's key requirement: findings must name the
specific affected page and parameter, not generic categories.
"""
import os

import pytest

from autovapt.config import ScanConfig
from autovapt.orchestrator import Orchestrator


@pytest.fixture(scope="module")
def scan(lab_server, tmp_path_factory):
    out = tmp_path_factory.mktemp("reports")
    cfg = ScanConfig(
        target=lab_server,
        requests_per_second=50,        # fast for local test
        max_requests=2000,
        use_nuclei=False,              # deterministic: native engine only
        use_zap=False,
        output_dir=str(out),
        report_formats=["pdf", "json"],
        tester="pytest", organization="LabCo",
    )
    orch = Orchestrator(cfg, progress=lambda m: None)
    result, paths = orch.run()
    return result, paths


def _find(result, **kw):
    """Return findings matching all given attribute substrings (case-insensitive)."""
    out = []
    for f in result.findings:
        ok = True
        for k, v in kw.items():
            val = str(getattr(f, k, "")).lower()
            if v.lower() not in val:
                ok = False
                break
        if ok:
            out.append(f)
    return out


def test_discovery_found_surface(scan):
    result, _ = scan
    s = result.profile.summary()
    assert s["endpoints"] >= 5
    assert s["forms"] >= 1
    assert s["cookies"] >= 1


def test_reflected_xss_on_search_q(scan):
    result, _ = scan
    hits = _find(result, name="reflected cross-site", parameter="q")
    assert hits, "expected reflected XSS on the 'q' parameter"
    f = hits[0]
    assert "search" in f.page.lower() or "search" in f.url.lower()
    assert f.status.value in ("Confirmed", "Suspected")
    assert any("svg" in p.lower() for p in f.manual.payloads)  # has concrete payloads


def test_sql_injection_on_product_id(scan):
    result, _ = scan
    hits = _find(result, owasp_category="A03", parameter="id")
    sqli = [h for h in hits if "sql" in h.name.lower()]
    assert sqli, "expected SQL injection on the 'id' parameter"
    f = sqli[0]
    assert "product" in f.url.lower()
    assert f.cwe == "CWE-89"
    assert f.cvss_score > 0
    assert f.evidence and f.evidence[0].response_excerpt


def test_open_redirect(scan):
    result, _ = scan
    hits = _find(result, name="open redirect", parameter="url")
    assert hits, "expected open redirect on 'url'"
    assert "redirect" in hits[0].url.lower()


def test_missing_security_headers(scan):
    result, _ = scan
    assert _find(result, name="missing security header")


def test_insecure_cookie_flags(scan):
    result, _ = scan
    hits = _find(result, name="cookie missing")
    assert hits, "expected insecure cookie finding"
    assert "session" in hits[0].parameter.lower()


def test_sensitive_env_file(scan):
    result, _ = scan
    hits = _find(result, parameter=".env")
    assert hits, "expected sensitive .env exposure"
    assert hits[0].status.value == "Confirmed"


def test_idor_profile_user_id(scan):
    result, _ = scan
    hits = _find(result, name="insecure direct object", parameter="user_id")
    assert hits, "expected IDOR on user_id"
    assert hits[0].status.value == "Manual Testing Required"


def test_csrf_on_login(scan):
    result, _ = scan
    assert _find(result, name="cross-site request forgery")


def test_default_credentials_flagged(scan):
    result, _ = scan
    assert _find(result, name="default"), "expected default-credentials finding for the login form"


def test_version_disclosure_component(scan):
    result, _ = scan
    hits = _find(result, owasp_category="A06")
    assert any("php" in h.parameter.lower() for h in hits), "expected PHP version disclosure"


def test_every_finding_in_scope(scan):
    result, _ = scan
    host = result.target.split("://")[1].split(":")[0]
    for f in result.findings:
        if f.url:
            assert host in f.url, f"finding URL out of scope: {f.url}"


def test_every_finding_fully_populated(scan):
    """The report-roadmap requirement: each finding carries the manual material."""
    result, _ = scan
    for f in result.findings:
        assert f.finding_id and f.name and f.owasp_category
        assert f.impact and f.remediation
        assert f.manual is not None
        assert f.manual.steps, f"{f.name} missing manual steps"
        assert f.manual.tools, f"{f.name} missing required tools"


def test_reports_written(scan):
    result, paths = scan
    assert os.path.exists(paths["json"])
    assert os.path.exists(paths["pdf"])
    assert os.path.getsize(paths["pdf"]) > 2000


def test_coverage_matrix_complete_and_honest(scan):
    result, _ = scan
    assert len(result.coverage) == 10
    # Categories with no automation must not be marked tested.
    assert result.coverage["A04"]["status"].startswith("Not Tested")
    assert result.coverage["A09"]["status"].startswith("Not Tested")
