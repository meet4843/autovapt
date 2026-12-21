"""Models + coverage-matrix behaviour."""
from autovapt.models import Finding, Severity, Confidence, Status, OWASP_2021
from autovapt.reporting.coverage import (compute_coverage, TESTED, PARTIAL,
                                         NOT_TESTED, coverage_summary)


def test_finding_id_is_stable_and_prefixed():
    f1 = Finding(name="X", owasp_category="A03", endpoint="/s", parameter="q")
    f2 = Finding(name="X", owasp_category="A03", endpoint="/s", parameter="q")
    assert f1.finding_id == f2.finding_id
    assert f1.finding_id.startswith("AV-A03-")


def test_severity_ordering():
    assert Severity.CRITICAL.order < Severity.HIGH.order < Severity.LOW.order


def test_coverage_has_all_ten_categories():
    m = compute_coverage(["native"], [])
    assert set(m.keys()) == set(OWASP_2021.keys())


def test_a04_a09_never_tested():
    m = compute_coverage(["native", "nuclei", "zap"], [], zap_active=True)
    assert m["A04"]["status"] == NOT_TESTED
    assert m["A09"]["status"] == NOT_TESTED


def test_native_only_injection_is_tested():
    m = compute_coverage(["native"], [])
    assert m["A03"]["status"] == TESTED


def test_components_partial_without_nuclei_tested_with():
    assert compute_coverage(["native"], [])["A06"]["status"] == PARTIAL
    assert compute_coverage(["native", "nuclei"], [])["A06"]["status"] == TESTED


def test_no_engine_means_not_tested():
    m = compute_coverage([], [])
    assert all(v["status"] == NOT_TESTED for v in m.values())


def test_summary_counts_to_ten():
    s = coverage_summary(compute_coverage(["native"], []))
    assert sum(s.values()) == 10
