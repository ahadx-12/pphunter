"""Tests for scope_guard.py."""

import pytest
from pphunter.scope_guard import ScopeGuard, ScopeViolationError


def test_exact_hostname_match():
    """Exact hostname match: app.example.com in scope -> allowed."""
    guard = ScopeGuard(scope=["app.example.com"])
    assert guard.is_in_scope("https://app.example.com/js/app.js")
    assert guard.is_in_scope("http://app.example.com:8080/api/data")


def test_exact_hostname_rejection():
    """evil.com NOT in scope -> rejected."""
    guard = ScopeGuard(scope=["app.example.com"])
    assert not guard.is_in_scope("https://evil.com/js/app.js")


def test_wildcard_subdomain_match():
    """*.example.com -> api.example.com in, example.com out."""
    guard = ScopeGuard(scope=["*.example.com"])
    assert guard.is_in_scope("https://api.example.com/js/app.js")
    assert guard.is_in_scope("https://sub.api.example.com/js/app.js")
    assert not guard.is_in_scope("https://example.com/")


def test_wildcard_rejects_root_domain():
    """Wildcard *.example.com does NOT match the root domain example.com."""
    guard = ScopeGuard(scope=["*.example.com"])
    assert not guard.is_in_scope("https://example.com/")


def test_cidr_match():
    """10.0.0.0/8 -> 10.0.0.5 in, 192.168.1.1 out."""
    guard = ScopeGuard(scope=["10.0.0.0/8"])
    assert guard.is_in_scope("https://10.0.0.5/api/data")
    assert guard.is_in_scope("http://10.255.255.255:8080/")
    assert not guard.is_in_scope("https://192.168.1.1/")


def test_cidr_rejects_outside_range():
    """192.168.1.0/24 -> 192.168.1.1 in, 192.168.2.1 out."""
    guard = ScopeGuard(scope=["192.168.1.0/24"])
    assert guard.is_in_scope("https://192.168.1.1/")
    assert not guard.is_in_scope("https://192.168.2.1/")


def test_ip_address_match():
    """Exact IP in scope -> allowed."""
    guard = ScopeGuard(scope=["192.168.1.100"])
    assert guard.is_in_scope("http://192.168.1.100/api")


def test_ip_with_port_match():
    """IP+port entry matches host and port."""
    guard = ScopeGuard(scope=["192.168.1.100:8080"])
    assert guard.is_in_scope("http://192.168.1.100:8080/api")
    assert not guard.is_in_scope("http://192.168.1.100/api")  # port mismatch


def test_assert_in_scope_raises():
    """assert_in_scope raises ScopeViolationError for out-of-scope URL."""
    guard = ScopeGuard(scope=["example.com"])
    with pytest.raises(ScopeViolationError) as exc_info:
        guard.assert_in_scope("https://evil.com/")
    assert "evil.com" in str(exc_info.value)


def test_filter_urls_in_scope():
    """filter_urls returns only in-scope URLs."""
    guard = ScopeGuard(scope=["example.com"])
    urls = [
        "https://example.com/a.js",
        "https://evil.com/b.js",
        "https://sub.example.com/c.js",
    ]
    filtered = guard.filter_urls(urls)
    assert len(filtered) == 2
    assert "https://example.com/a.js" in filtered
    assert "https://sub.example.com/c.js" in filtered
    assert "https://evil.com/b.js" not in filtered


def test_multiple_scope_entries():
    """Multiple scope entries are all checked."""
    guard = ScopeGuard(scope=["app.example.com", "api.example.com"])
    assert guard.is_in_scope("https://app.example.com/")
    assert guard.is_in_scope("https://api.example.com/")
    assert not guard.is_in_scope("https://other.example.com/")


def test_scope_violation_error_attributes():
    """ScopeViolationError stores url and scope."""
    guard = ScopeGuard(scope=["example.com"])
    try:
        guard.assert_in_scope("https://evil.com/")
    except ScopeViolationError as e:
        assert e.url == "https://evil.com/"
        assert e.scope == ["example.com"]


def test_wildcard_with_port():
    """Wildcard entry with port matches subdomain on that port."""
    guard = ScopeGuard(scope=["*.example.com:8080"])
    assert guard.is_in_scope("https://api.example.com:8080/api")
    assert not guard.is_in_scope("https://api.example.com/api")  # port mismatch
    assert not guard.is_in_scope("https://example.com:8080/")   # root domain excluded by wildcard


def test_empty_url():
    """Empty URL is not in scope."""
    guard = ScopeGuard(scope=["example.com"])
    assert not guard.is_in_scope("")
