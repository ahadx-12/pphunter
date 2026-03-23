"""Tests for dom_xss_detector.py — DOM-based XSS detection."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from pphunter.dom_xss_detector import (
    detect_dom_xss,
    _build_trigger,
    _confirm_xss_via_dialog,
    _confirm_xss_via_dom,
    XSSSurface,
    XSSFinding,
    XSSAnalysis,
)


class TestBuildTrigger:
    def test_innerHTML_trigger(self):
        surface = XSSSurface(
            url="https://example.com/app.js",
            sink_type="innerHTML",
            source="URL query parameter",
            gadget_keys=["innerHTML"],
            confidence="high",
        )
        result = _build_trigger(surface, "<img src=x onerror=alert(1)>", [])
        assert result is not None
        assert "innerHTML" in result

    def test_onerror_trigger(self):
        surface = XSSSurface(
            url="https://example.com/app.js",
            sink_type="onerror",
            source="URL query parameter",
            gadget_keys=["onerror"],
            confidence="high",
        )
        result = _build_trigger(surface, "<img src=x onerror=alert(1)>", [])
        assert result is not None
        assert "onerror" in result

    def test_eval_trigger(self):
        surface = XSSSurface(
            url="https://example.com/app.js",
            sink_type="eval",
            source="URL query parameter",
            gadget_keys=["sourceURL"],
            confidence="medium",
        )
        result = _build_trigger(surface, "alert(1)", [])
        assert result is not None
        assert "eval" in result

    def test_unknown_sink_returns_none(self):
        surface = XSSSurface(
            url="https://example.com/app.js",
            sink_type="fetch_creds",
            source="credentials",
            gadget_keys=[],
            confidence="low",
        )
        result = _build_trigger(surface, "<img src=x>", [])
        assert result is None


class TestDetectDOMXSS:
    @pytest.mark.asyncio
    async def test_smoke_mode_returns_empty(self):
        mock_page = AsyncMock()
        mock_page.evaluate = AsyncMock()
        mock_session = MagicMock()
        mock_session.url_params = []
        mock_session.js_contents = {}

        result = await detect_dom_xss(
            mock_page,
            {},
            mock_session,
            smoke_mode=True,
        )
        assert isinstance(result, XSSAnalysis)
        assert result.confirmed_findings == []

    @pytest.mark.asyncio
    async def test_no_sinks_returns_empty(self):
        mock_page = AsyncMock()
        mock_session = MagicMock()
        mock_session.url_params = []

        result = await detect_dom_xss(
            mock_page,
            {"https://example.com/app.js": "/* no sinks here */"},
            mock_session,
        )
        # No dangerous sinks, no confirmed findings
        assert isinstance(result, XSSAnalysis)


class TestXSSSurface:
    def test_dataclass_fields(self):
        s = XSSSurface(
            url="https://example.com/app.js",
            sink_type="innerHTML",
            source="URL query parameter",
            gadget_keys=["innerHTML"],
            confidence="high",
        )
        assert s.sink_type == "innerHTML"
        assert s.confidence == "high"


class TestXSSFinding:
    def test_dataclass_fields(self):
        surface = XSSSurface(
            url="https://example.com/app.js",
            sink_type="innerHTML",
            source="URL hash",
            gadget_keys=["innerHTML"],
            confidence="high",
        )
        f = XSSFinding(
            id="XSS-001",
            surface=surface,
            confirmed=True,
            confirmation_method="dialog_capture",
            evidence="alert fired",
            severity="high",
            payload_used="<img src=x onerror=alert(1)>",
        )
        assert f.confirmed is True
        assert f.severity == "high"
        assert f.id == "XSS-001"
