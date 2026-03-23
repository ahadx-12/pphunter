"""Tests for sanitizer_bypass.py — DOMPurify/sanitize-html PP bypass detection."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from pphunter.sanitizer_bypass import (
    detect_sanitizers,
    _parse_version,
    check_dompurify_bypass,
)


class TestDetectSanitizers:
    """Library detection from JS bundle contents."""

    def test_detects_dompurify_by_object(self):
        content = 'var DOMPurify = { version: "3.0.8", sanitize: function(){}};'
        result = detect_sanitizers({"http://x/b.js": content})
        assert "dompurify" in result
        assert result["dompurify"]["version"] == "3.0.8"

    def test_detects_dompurify_by_version(self):
        # Version detection via direct attribute access that matches regex
        content = 'DOMPurify.version = "2.0.0";'
        result = detect_sanitizers({"http://x/b.js": content})
        assert "dompurify" in result
        assert result["dompurify"]["version"] == "2.0.0"

    def test_detects_dompurify_by_string_match(self):
        content = '"dompurify"'
        result = detect_sanitizers({"http://x/b.js": content})
        assert "dompurify" in result

    def test_detects_sanitize_html(self):
        content = 'function sanitizeHtml(html) {}'
        result = detect_sanitizers({"http://x/b.js": content})
        assert "sanitize-html" in result

    def test_empty_content_returns_empty(self):
        result = detect_sanitizers({})
        assert result == {}


class TestParseVersion:
    """Version string parsing."""

    def test_parses_standard_version(self):
        assert _parse_version("3.0.8") == (3, 0, 8)

    def test_parses_single_digit(self):
        assert _parse_version("1.2.3") == (1, 2, 3)

    def test_invalid_version_returns_zero_tuple(self):
        assert _parse_version("invalid") == (0, 0, 0)

    def test_partial_version(self):
        assert _parse_version("1.2") == (1, 2, 0)


class TestDOMPurifyBypass:
    """DOMPurify bypass detection via Playwright."""

    @pytest.mark.asyncio
    async def test_injects_proto_after_gadget(self):
        from unittest.mock import patch
        page = AsyncMock()
        # DOMPurify returns the HTML with the img onerror tag containing our marker
        page.evaluate = AsyncMock(
            return_value='<b>test</b><img onerror=alert("pphunter_dompurify_test1234")>'
        )

        with patch("uuid.uuid4") as mock_uuid:
            mock_uuid.return_value.hex = "test1234"
            result = await check_dompurify_bypass(page, "3.0.8")

        assert result.library == "dompurify"
        assert result.version == "3.0.8"
        assert result.cve == "CVE-2024-45801"
        assert result.bypass_confirmed is True

    @pytest.mark.asyncio
    async def test_version_above_308_no_cve(self):
        page = AsyncMock()
        page.evaluate = AsyncMock(return_value='<b>test</b><img onerror=alert("marker")>')

        result = await check_dompurify_bypass(page, "3.0.9")

        assert result.cve is None  # newer version not affected

    @pytest.mark.asyncio
    async def test_bypass_not_confirmed_when_marker_missing(self):
        page = AsyncMock()
        page.evaluate = AsyncMock(return_value='<b>test</b>')  # no marker

        result = await check_dompurify_bypass(page, "3.0.8")

        assert result.bypass_confirmed is False
        assert "did not contain marker" in result.evidence
