"""Tests for input_surface.py."""

from pphunter.input_surface import enumerate_surfaces, InputSurface, PRIORITY_MAP


def test_json_body_priority():
    """Assert json_body gets priority 1 (highest)."""
    surfaces = enumerate_surfaces(
        target="https://example.com",
        url_params=["page"],
        json_endpoints=["https://api.example.com/data"],
    )
    json_surfaces = [s for s in surfaces if s.type == "json_body"]
    assert len(json_surfaces) == 1
    assert json_surfaces[0].priority == 1


def test_url_hash_priority():
    """Assert url_hash gets priority 1 (highest)."""
    surfaces = enumerate_surfaces(
        target="https://example.com",
        url_params=[],
        json_endpoints=[],
        observed_hashes=["__proto__", "constructor"],
    )
    hash_surfaces = [s for s in surfaces if s.type == "url_hash"]
    assert len(hash_surfaces) == 2
    for s in hash_surfaces:
        assert s.priority == 1


def test_url_param_priority():
    """Assert url_param gets priority 2."""
    surfaces = enumerate_surfaces(
        target="https://example.com",
        url_params=["page", "id"],
        json_endpoints=[],
    )
    param_surfaces = [s for s in surfaces if s.type == "url_param"]
    assert len(param_surfaces) == 2
    for s in param_surfaces:
        assert s.priority == 2


def test_cookie_header_priority():
    """Assert cookie and header get priority 3 (lowest)."""
    surfaces = enumerate_surfaces(
        target="https://example.com",
        url_params=[],
        json_endpoints=[],
        cookies={"session": "abc123"},
        headers={"X-Custom": "value"},
    )
    cookie_surfaces = [s for s in surfaces if s.type == "cookie"]
    header_surfaces = [s for s in surfaces if s.type == "header"]
    assert len(cookie_surfaces) == 1
    assert cookie_surfaces[0].priority == 3
    assert len(header_surfaces) == 1
    assert header_surfaces[0].priority == 3


def test_surfaces_sorted_by_priority():
    """Assert surfaces are sorted by priority (1=highest first)."""
    surfaces = enumerate_surfaces(
        target="https://example.com",
        url_params=["page"],
        json_endpoints=["https://api.example.com/data"],
        cookies={"session": "abc123"},
        observed_hashes=["__proto__"],
    )
    priorities = [s.priority for s in surfaces]
    assert priorities == sorted(priorities)
    # Priority 1 items should come first
    assert surfaces[0].priority == 1
    assert surfaces[0].type in ("json_body", "url_hash")


def test_input_surface_dataclass():
    """Test InputSurface dataclass."""
    s = InputSurface(
        type="url_param",
        location="https://example.com",
        param_name="q",
        example_value="test",
        priority=2,
    )
    assert s.type == "url_param"
    assert s.param_name == "q"
    assert s.priority == 2
