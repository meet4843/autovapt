"""Scope enforcement tests - the key safety guard rail."""
import pytest
from autovapt.scope import ScopeGuard, ScopeError


def test_in_scope_same_host():
    g = ScopeGuard("http://example.com")
    assert g.url_in_scope("http://example.com/path?x=1")
    assert g.url_in_scope("http://example.com:8080/a")


def test_out_of_scope_other_host():
    g = ScopeGuard("http://example.com")
    assert not g.url_in_scope("http://evil.com/")
    assert not g.url_in_scope("http://notexample.com/")


def test_subdomains_only_when_enabled():
    g = ScopeGuard("http://example.com")
    assert not g.url_in_scope("http://api.example.com/")
    g2 = ScopeGuard("http://example.com", allow_subdomains=True)
    assert g2.url_in_scope("http://api.example.com/")
    assert not g2.url_in_scope("http://example.com.evil.com/")


def test_extra_hosts():
    g = ScopeGuard("http://example.com", extra_hosts=["cdn.example.net"])
    assert g.url_in_scope("http://cdn.example.net/x")


def test_assert_raises_out_of_scope():
    g = ScopeGuard("http://example.com")
    with pytest.raises(ScopeError):
        g.assert_in_scope("http://evil.com/")


def test_bad_target():
    with pytest.raises(ScopeError):
        ScopeGuard("http://")
