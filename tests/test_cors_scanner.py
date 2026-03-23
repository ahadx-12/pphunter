"""Tests for cors_scanner.py — CORS misconfiguration detection."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from pphunter.cors_scanner import (
    test_cors_on_endpoint as _test_cors_on_endpoint,
    scan_cors,
    CORSResult,
    CORSFinding,
)


class TestCORSResult:
    def test_dataclass_fields(self):
        result = CORSResult(
            endpoint="https://example.com/api",
            origin="https://evil.com",
            acao="https://evil.com",
            acac=False,
            acam="GET,POST",
            acah="Content-Type",
            vulnerable=True,
            issue="ACAO reflects arbitrary Origin",
        )
        assert result.acao == "https://evil.com"
        assert result.acac is False
        assert result.vulnerable is True


class TestCORSFindings:
    def test_dataclass_fields(self):
        finding = CORSFinding(
            endpoint="https://example.com/api",
            issue="ACAO=* with credentials",
            severity="high",
            evidence="ACAO=*, ACAC=true",
            vulnerable=True,
        )
        assert finding.severity == "high"
        assert finding.vulnerable is True


class TestScanCORS:
    @pytest.mark.asyncio
    async def test_no_json_endpoints_returns_empty(self):
        mock_session = MagicMock()
        mock_session.json_endpoints = []
        mock_rate = MagicMock()
        mock_rate.acquire = AsyncMock()
        mock_rate.release = AsyncMock()

        result = await scan_cors(mock_session, mock_rate)
        assert result == []

    @pytest.mark.asyncio
    async def test_reflected_origin_vulnerable(self):
        mock_client = AsyncMock()
        mock_response = MagicMock()
        mock_response.headers = {
            "access-control-allow-origin": "https://evil.com",
            "access-control-allow-credentials": "false",
        }
        mock_client.options = AsyncMock(return_value=mock_response)

        result = await _test_cors_on_endpoint("https://example.com/api", mock_client)
        assert result is not None
        assert result.vulnerable is True
        assert "reflects" in result.issue

    @pytest.mark.asyncio
    async def test_wildcard_with_credentials_vulnerable(self):
        mock_client = AsyncMock()
        mock_response = MagicMock()
        mock_response.headers = {
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true",
        }
        mock_client.options = AsyncMock(return_value=mock_response)

        result = await _test_cors_on_endpoint("https://example.com/api", mock_client)
        assert result is not None
        assert result.vulnerable is True
        assert "critical" in result.issue

    @pytest.mark.asyncio
    async def test_wildcard_on_sensitive_endpoint_vulnerable(self):
        mock_client = AsyncMock()
        mock_response = MagicMock()
        mock_response.headers = {
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "false",
        }
        mock_client.options = AsyncMock(return_value=mock_response)

        result = await _test_cors_on_endpoint("https://example.com/api/user", mock_client)
        assert result is not None
        assert result.vulnerable is True
        assert "ACAO='*'" in result.issue
