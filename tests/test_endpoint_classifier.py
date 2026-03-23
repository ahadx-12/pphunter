"""Tests for endpoint_classifier.py — endpoint classification (JSON API vs HTML)."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from pphunter.endpoint_classifier import (
    _looks_like_json,
    _looks_like_html,
    _is_sensitive,
    _classify_endpoint,
    classify_endpoints,
    filter_api_endpoints,
    filter_sensitive_endpoints,
    EndpointClassification,
)


class TestLooksLikeJSON:
    def test_valid_json_object(self):
        looks, keys = _looks_like_json('{"key": "value", "count": 42}')
        assert looks is True
        assert "key" in keys

    def test_valid_json_array(self):
        looks, keys = _looks_like_json('[{"id": 1}, {"id": 2}]')
        assert looks is True

    def test_plain_html_rejected(self):
        looks, _ = _looks_like_json("<html><body>Hello</body></html>")
        assert looks is False

    def test_empty_string(self):
        looks, _ = _looks_like_json("")
        assert looks is False

    def test_random_text_rejected(self):
        looks, _ = _looks_like_json("This is not JSON at all")
        assert looks is False

    def test_extracts_keys_from_object(self):
        looks, keys = _looks_like_json('{"users": [], "meta": {"page": 1}}')
        assert looks is True
        assert "users" in keys


class TestLooksLikeHTML:
    def test_detects_html(self):
        assert _looks_like_html("<!DOCTYPE html><html><body></body></html>") is True

    def test_detects_react_root(self):
        assert _looks_like_html('<div id="root"></div>') is True

    def test_rejects_json(self):
        assert _looks_like_html('{"key": "value"}') is False


class TestIsSensitive:
    def test_sensitive_urls(self):
        sensitive = [
            "https://example.com/api/users",
            "https://example.com/auth/login",
            "https://example.com/admin/dashboard",
            "https://example.com/api/graphql",
            "https://example.com/token/refresh",
        ]
        for url in sensitive:
            assert _is_sensitive(url) is True, f"Expected {url} to be sensitive"

    def test_non_sensitive_urls(self):
        safe = [
            "https://example.com/about",
            "https://example.com/contact",
            "https://example.com/static/app.js",
            "https://example.com/images/logo.png",
        ]
        for url in safe:
            assert _is_sensitive(url) is False, f"Expected {url} to NOT be sensitive"


class TestClassifyEndpoint:
    @pytest.mark.asyncio
    async def test_json_endpoint_by_content_type(self):
        result = await _classify_endpoint(
            endpoint="https://example.com/api/users",
            method="GET",
            status_code=200,
            response_body='{"users": [{"id": 1}]}',
            response_headers={"content-type": "application/json"},
            rate_limiter=MagicMock(),
        )
        assert result.is_json_api is True
        assert result.is_sensitive is True
        assert result.confidence == "high"
        assert result.json_keys == ["users"]

    @pytest.mark.asyncio
    async def test_html_endpoint(self):
        result = await _classify_endpoint(
            endpoint="https://example.com/about",
            method="GET",
            status_code=200,
            response_body="<!DOCTYPE html><html><body>About Us</body></html>",
            response_headers={"content-type": "text/html"},
            rate_limiter=MagicMock(),
        )
        assert result.is_html is True
        assert result.is_json_api is False

    @pytest.mark.asyncio
    async def test_static_js_file(self):
        result = await _classify_endpoint(
            endpoint="https://example.com/static/app.js",
            method="GET",
            status_code=200,
            response_body="console.log('hello')",
            response_headers={"content-type": "application/javascript"},
            rate_limiter=MagicMock(),
        )
        assert result.is_static is True
        assert result.confidence == "high"

    @pytest.mark.asyncio
    async def test_json_by_body_alone(self):
        result = await _classify_endpoint(
            endpoint="https://example.com/data",
            method="GET",
            status_code=200,
            response_body='{"result": "ok"}',
            response_headers={},  # no content-type header
            rate_limiter=MagicMock(),
        )
        assert result.is_json_api is True
        assert result.confidence in ("medium", "low")


class TestFilterFunctions:
    def test_filter_api_endpoints(self):
        endpoints = [
            EndpointClassification("https://ex.com/api", True, False, False, True, "high", ["data"], "application/json"),
            EndpointClassification("https://ex.com/about", False, True, False, False, "high", None, "text/html"),
            EndpointClassification("https://ex.com/graphql", True, False, False, True, "medium", ["data"], "application/json"),
        ]
        api_only = filter_api_endpoints(endpoints)
        assert len(api_only) == 2

    def test_filter_sensitive_endpoints(self):
        endpoints = [
            EndpointClassification("https://ex.com/about", False, True, False, False, "high", None, "text/html"),
            EndpointClassification("https://ex.com/api/admin", True, False, False, True, "high", ["data"], "application/json"),
        ]
        sensitive = filter_sensitive_endpoints(endpoints)
        assert len(sensitive) == 1
        assert "admin" in sensitive[0].url
