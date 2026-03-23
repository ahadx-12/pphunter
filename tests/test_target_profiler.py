"""Tests for target_profiler.py."""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from pphunter.target_profiler import profile_target, TargetProfile, _probe_graphql


@pytest.mark.asyncio
async def test_lab_profile_spa_detected(lab_server):
    """Lab target: SPA detected (id=root), has_graphql=True, auth_required=False."""
    with patch("pphunter.target_profiler._probe_graphql", new_callable=AsyncMock) as mock_probe:
        mock_probe.return_value = True
        profile = await profile_target(lab_server, timeout=10000)
    assert profile.target_type == "spa"
    assert profile.has_graphql is True
    assert profile.auth_required is False


@pytest.mark.asyncio
async def test_mock_cloudflare_response():
    """Mock Cloudflare response (cf-ray header) -> waf_detected=True, waf_type=cloudflare."""
    with patch("pphunter.target_profiler.httpx.AsyncClient") as mock_client_class:
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.text = '<div id="root"></div>'
        mock_response.headers = {
            "Content-Type": "text/html",
            "cf-ray": "abc123",
            "cf-cache-status": "HIT",
        }
        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_response)
        mock_client.post = AsyncMock(return_value=mock_response)
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock()
        mock_client_class.return_value = mock_client

        profile = await profile_target("https://example.com")
        assert profile.waf_detected is True
        assert profile.waf_type == "cloudflare"
        assert profile.recommended_stealth is True
        assert any("WAF detected" in note for note in profile.notes)


@pytest.mark.asyncio
async def test_mock_next_js_framework():
    """Mock Next.js response (__NEXT_DATA__ in body) -> framework=next.js."""
    with patch("pphunter.target_profiler.httpx.AsyncClient") as mock_client_class:
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.text = '<script id="__NEXT_DATA__">{"props":{}}</script><div id="root"></div>'
        mock_response.headers = {
            "Content-Type": "text/html",
            "x-nextjs-cache": "HIT",
        }
        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_response)
        mock_client.post = AsyncMock(return_value=mock_response)
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock()
        mock_client_class.return_value = mock_client

        profile = await profile_target("https://example.com")
        assert profile.framework == "next.js"


@pytest.mark.asyncio
async def test_probe_graphql_found():
    """POST /graphql returns {"data":{"__typename":"Query"}} -> has_graphql=True."""
    with patch("pphunter.target_profiler.httpx.AsyncClient") as mock_client_class:
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json = lambda: {"data": {"__typename": "Query"}}
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(return_value=mock_response)
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock()
        mock_client_class.return_value = mock_client

        found = await _probe_graphql("https://example.com")
        assert found is True


@pytest.mark.asyncio
async def test_probe_graphql_not_found():
    """POST /graphql returns 404 -> has_graphql=False."""
    with patch("pphunter.target_profiler.httpx.AsyncClient") as mock_client_class:
        mock_response = MagicMock()
        mock_response.status_code = 404
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(return_value=mock_response)
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock()
        mock_client_class.return_value = mock_client

        found = await _probe_graphql("https://example.com")
        assert found is False


def test_target_profile_dataclass_defaults():
    """TargetProfile has correct defaults."""
    p = TargetProfile()
    assert p.target_type == "unknown"
    assert p.framework is None
    assert p.has_graphql is False
    assert p.waf_detected is False
    assert p.waf_type is None
    assert p.recommended_rate == 2.0
    assert p.recommended_stealth is False
    assert p.json_api_present is False
    assert p.auth_required is False
    assert p.notes == []
