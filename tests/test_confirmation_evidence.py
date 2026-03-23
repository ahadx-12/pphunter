"""Tests for confirmation_evidence.py — evidence capture for confirmed gadgets."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from pphunter.confirmation_evidence import (
    ConfirmationEvidence,
    capture_confirmation_screenshot,
    now_iso,
)


class TestConfirmationEvidence:
    """Evidence dataclass serialization."""

    def test_to_dict_includes_screenshot_flag(self):
        evidence = ConfirmationEvidence(
            finding_id="CSPP-001",
            gadget_id="GADGET-001",
            confirmation_method="dialog_capture",
            timestamp="2026-03-21T00:00:00Z",
            dialog_message="pphunter_xss_abc12345",
            dialog_screenshot=b"\x89PNG...",
            dom_marker_found=False,
            payload_used="alert('pphunter_xss_abc12345')",
            target_url="http://example.com",
            browser_url="http://example.com/page",
        )

        d = evidence.to_dict()

        assert d["finding_id"] == "CSPP-001"
        assert d["dialog_screenshot_present"] is True
        assert "dialog_screenshot" not in d  # bytes excluded from dict

    def test_to_dict_dom_marker_found(self):
        evidence = ConfirmationEvidence(
            finding_id="CSPP-002",
            gadget_id="GADGET-002",
            confirmation_method="dom_mutation",
            timestamp="2026-03-21T00:00:00Z",
            dom_marker_found=True,
            dom_snippet="<span id='pphunter_marker'>CONFIRMED</span>",
            payload_used="<span id='pphunter_marker'>CONFIRMED</span>",
            target_url="http://example.com",
            browser_url="http://example.com/page",
        )

        d = evidence.to_dict()

        assert d["dom_marker_found"] is True
        assert "pphunter_marker" in d["dom_snippet"]


class TestNowISO:
    """Timestamp generation."""

    def test_returns_iso_format(self):
        ts = now_iso()
        assert "T" in ts
        assert "+" in ts  # UTC offset indicator


class TestCaptureScreenshot:
    """Screenshot capture from Playwright page."""

    @pytest.mark.asyncio
    async def test_returns_bytes_on_success(self):
        mock_page = MagicMock()
        mock_screenshot = AsyncMock(return_value=b"\x89PNG screenshot data")
        mock_page.screenshot = mock_screenshot

        result = await capture_confirmation_screenshot(mock_page, "CSPP-001")

        assert result == b"\x89PNG screenshot data"

    @pytest.mark.asyncio
    async def test_returns_none_on_error(self):
        mock_page = MagicMock()
        mock_page.screenshot = AsyncMock(side_effect=Exception("screenshot failed"))

        result = await capture_confirmation_screenshot(mock_page, "CSPP-001")

        assert result is None
