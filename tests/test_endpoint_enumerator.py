"""Tests for endpoint_enumerator.py — multi-method endpoint discovery."""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from pphunter.endpoint_enumerator import (
    _extract_from_js,
    _probe_common_paths,
    enumerate_endpoints,
    DiscoveredEndpoint,
)


class TestExtractFromJS:
    """Method 1 — JS bundle extraction."""

    def test_extracts_api_paths(self):
        content = """
        fetch('/api/users')
        axios.get('/api/admin')
        .post('/api/config')
        """
        result = _extract_from_js(content)
        assert '/api/users' in result
        assert '/api/admin' in result
        assert '/api/config' in result

    def test_extracts_versioned_paths(self):
        content = 'fetch("/v1/users")\naxios.post("/v2/admin")'
        result = _extract_from_js(content)
        assert '/v1/users' in result
        assert '/v2/admin' in result

    def test_extracts_graphql(self):
        content = 'fetch("/graphql")\nfetch("/api/graphql")'
        result = _extract_from_js(content)
        assert '/graphql' in result
        assert '/api/graphql' in result

    def test_no_false_positives_short_strings(self):
        content = '"/a"'
        result = _extract_from_js(content)
        assert '/a' not in result  # too short

    def test_handles_minified_js(self):
        content = 'fetch("/api/v3/users")'
        result = _extract_from_js(content)
        assert '/api/v3/users' in result


class TestProbeCommonPaths:
    """Method 2 — Common path probe (HEAD only, never GET)."""

    @pytest.mark.asyncio
    async def test_probes_with_head_only(self):
        """Verify only HEAD requests are made — no GET."""
        mock_client = AsyncMock()
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.headers = {"content-type": "application/json"}
        mock_client.head.return_value = mock_response

        mock_limiter = AsyncMock()
        mock_limiter.acquire = AsyncMock()
        mock_limiter.release = AsyncMock()

        results = []
        async for ep in _probe_common_paths(
            "http://example.com",
            ["/api/users"],
            mock_client,
            mock_limiter,
        ):
            results.append(ep)

        assert len(results) == 1
        assert results[0].method == "HEAD"
        assert results[0].url == "http://example.com/api/users"
        # Verify head was called, not get
        mock_client.head.assert_called_once()
        mock_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_flags_401_as_interesting(self):
        mock_client = AsyncMock()
        mock_response = MagicMock()
        mock_response.status_code = 401
        mock_response.headers = {}
        mock_client.head.return_value = mock_response

        mock_limiter = AsyncMock()
        mock_limiter.acquire = AsyncMock()
        mock_limiter.release = AsyncMock()

        results = []
        async for ep in _probe_common_paths(
            "http://example.com", ["/api/admin"], mock_client, mock_limiter
        ):
            results.append(ep)

        assert results[0].interesting is True
        assert results[0].auth_required is True

    @pytest.mark.asyncio
    async def test_flags_405_as_interesting(self):
        mock_client = AsyncMock()
        mock_response = MagicMock()
        mock_response.status_code = 405
        mock_response.headers = {}
        mock_client.head.return_value = mock_response

        mock_limiter = AsyncMock()
        mock_limiter.acquire = AsyncMock()
        mock_limiter.release = AsyncMock()

        results = []
        async for ep in _probe_common_paths(
            "http://example.com", ["/graphql"], mock_client, mock_limiter
        ):
            results.append(ep)

        assert results[0].interesting is True


class TestEnumerateEndpoints:
    """Full enumerate_endpoints integration."""

    @pytest.mark.asyncio
    async def test_js_bundle_extraction(self):
        """bundle.js contains '/api/secret' — should be found."""
        js_contents = {
            "http://example.com/static/bundle.js": """
                var SECRET_API = "/api/secret";
                fetch('/api/v1/users')
            """
        }
        mock_limiter = AsyncMock()
        mock_limiter.acquire = AsyncMock()
        mock_limiter.release = AsyncMock()

        with patch("httpx.AsyncClient") as mock_client_cls:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.headers = {}
            mock_response.json.return_value = []
            mock_response.text = "User-agent: *\nDisallow: /api/admin"
            mock_client.head.return_value = mock_response
            mock_client.get.return_value = mock_response
            mock_client_cls.return_value.__aenter__.return_value = mock_client

            results = await enumerate_endpoints(
                "http://example.com",
                js_contents,
                mock_limiter,
                use_wayback=False,
            )

        urls = [r.url for r in results]
        assert any("/api/secret" in u for u in urls)
        assert any("/api/v1/users" in u for u in urls)

    @pytest.mark.asyncio
    async def test_returns_discovered_endpoint_dataclass(self):
        mock_limiter = AsyncMock()
        mock_limiter.acquire = AsyncMock()
        mock_limiter.release = AsyncMock()

        with patch("httpx.AsyncClient") as mock_client_cls:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.headers = {"content-type": "application/json"}
            mock_response.json.return_value = []
            mock_response.text = ""
            mock_client.head.return_value = mock_response
            mock_client.get.return_value = mock_response
            mock_client_cls.return_value.__aenter__.return_value = mock_client

            results = await enumerate_endpoints(
                "http://example.com",
                {},
                mock_limiter,
                use_wayback=False,
            )

        for ep in results:
            assert isinstance(ep, DiscoveredEndpoint)
            assert ep.url
            assert ep.source in ("js_bundle", "common_path", "robots", "sitemap", "wayback")
