"""Tests for websocket_surface.py — WebSocket PP injection."""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from pphunter.websocket_surface import (
    detect_websocket_surfaces,
    inject_ws_pp,
    WebSocketSurface,
    WS_PAYLOADS,
)


class TestWS_PAYLOADS:
    """WebSocket payloads for PP injection."""

    def test_payloads_are_json(self):
        import json
        for p in WS_PAYLOADS:
            # Should not raise
            parsed = json.loads(p)
            assert isinstance(parsed, dict)

    def test_payloads_contain_proto_pollution(self):
        import json
        for p in WS_PAYLOADS:
            parsed = json.loads(p)
            # Should target prototype somehow
            assert any(k in ("__proto__", "constructor") for k in parsed.keys())


class TestDetectWebSocketSurfaces:
    """WebSocket connection detection via Playwright events."""

    @pytest.mark.asyncio
    async def test_returns_websocket_surface(self):
        page = MagicMock()
        mock_context = MagicMock()
        page.context = mock_context

        mock_context.on = MagicMock()
        mock_context.off = MagicMock()

        with patch("asyncio.sleep", new_callable=AsyncMock) as mock_sleep:
            mock_sleep.return_value = None
            surfaces = await detect_websocket_surfaces(page)

        # Verify websocket event handler was registered and unregistered
        mock_context.on.assert_called()
        mock_context.remove_listener.assert_called()
        # Verify surfaces list is returned
        assert isinstance(surfaces, list)


class TestInjectWSPP:
    """WebSocket PP injection."""

    @pytest.mark.asyncio
    async def test_returns_websocket_surface_object(self):
        page = MagicMock()
        page.context = AsyncMock()
        page.evaluate = AsyncMock(return_value=False)
        page.url = "http://example.com"

        mock_ws = AsyncMock()
        mock_ws.protocol = "json"
        page.context.new_websocket = AsyncMock(return_value=mock_ws)
        mock_ws.connect = AsyncMock()
        mock_ws.send = AsyncMock()
        mock_ws.close = AsyncMock()

        result = await inject_ws_pp(page, "ws://example.com/ws")

        assert isinstance(result, WebSocketSurface)
        assert result.url == "ws://example.com/ws"

    @pytest.mark.asyncio
    async def test_marks_vulnerable_when_proto_polluted(self):
        page = MagicMock()
        page.context = AsyncMock()
        page.evaluate = AsyncMock(return_value=True)  # prototype is polluted
        page.url = "http://example.com"

        mock_ws = AsyncMock()
        mock_ws.protocol = "json"
        page.context.new_websocket = AsyncMock(return_value=mock_ws)
        mock_ws.connect = AsyncMock()
        mock_ws.send = AsyncMock()
        mock_ws.close = AsyncMock()

        result = await inject_ws_pp(page, "ws://example.com/ws")

        assert result.pp_vulnerable is True
        assert result.payload_used is not None

    @pytest.mark.asyncio
    async def test_exception_returns_not_vulnerable(self):
        page = MagicMock()
        page.context = AsyncMock()
        page.context.new_websocket = AsyncMock(side_effect=Exception("connection failed"))
        page.url = "http://example.com"

        result = await inject_ws_pp(page, "ws://invalid:9999/ws")

        assert result.pp_vulnerable is False
