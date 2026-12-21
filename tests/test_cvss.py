"""CVSS v3.1 calculator against official reference scores."""
import pytest
from autovapt.reporting import cvss


@pytest.mark.parametrize("vector,expected", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),   # unauth full compromise
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),   # confidentiality only
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),   # reflected XSS (canonical)
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),   # availability only
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),   # local privilege
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),   # high AC confidentiality
])
def test_known_scores(vector, expected):
    score, _ = cvss.base_score(vector)
    assert score == expected


def test_severity_labels():
    assert cvss.severity_label(9.8) == "Critical"
    assert cvss.severity_label(7.5) == "High"
    assert cvss.severity_label(6.1) == "Medium"
    assert cvss.severity_label(3.1) == "Low"
    assert cvss.severity_label(0) == "None"


def test_metrics_only_vector_is_prefixed():
    v = cvss.full_vector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert v.startswith("CVSS:3.1/")
    assert cvss.base_score(v)[0] == 9.8


def test_invalid_vector_raises():
    with pytest.raises(ValueError):
        cvss.base_score("CVSS:3.1/AV:N/AC:L")
