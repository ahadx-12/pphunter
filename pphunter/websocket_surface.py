"""PPHunter — WebSocket endpoint detection and PP injection."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any


WS_PAYLOADS = [
    '{"__proto__": {"pphunter_test": "1"}}',
    '{"constructor": {"prototype": {"pphunter_test": "1"}}}',
]


@dataclass
class WebSocketSurface:
    url: str
    protocol: str | None
    message_format: str
    pp_vulnerable: bool
    payload_used: str | None


async def detect_websocket_surfaces(
    page: Any,
) -> list[WebSocketSurface]:
    """
    Detect WebSocket connections made by the page during crawling.
    Uses Playwright's websocket event to capture active WS connections.
    """
    ws_surfaces: list[WebSocketSurface] = []

    ws_sessions: list[dict] = []

    def on_websocket(ws: Any) -> None:
        ws_sessions.append({
            "url": ws.url,
            "protocol": ws.protocol if hasattr(ws, 'protocol') else None,
            "messages_sent": [],
            "messages_received": [],
        })

    page.context.on("websocket", on_websocket)

    try:
        # Wait briefly for any WS connections to establish
        await asyncio.sleep(1)
    finally:
        # Remove handler
        page.context.remove_listener("websocket", on_websocket)

    for session in ws_sessions:
        ws_surfaces.append(WebSocketSurface(
            url=session["url"],
            protocol=session.get("protocol"),
            message_format="json",  # assume JSON for now
            pp_vulnerable=False,
            payload_used=None,
        ))

    return ws_surfaces


async def inject_ws_pp(
    page: Any,
    ws_url: str,
) -> WebSocketSurface:
    """
    Attempt PP injection via WebSocket message.

    Returns a WebSocketSurface with pp_vulnerable=True if pollution is confirmed.
    """
    ws = None
    try:
        async with asyncio.timeout(5):
            ws = await page.context.new_websocket(ws_url)
            await ws.connect()

            for payload in WS_PAYLOADS:
                await ws.send(payload)
                await asyncio.sleep(0.5)

                # Check if prototype was polluted
                result = await page.evaluate("""
                    () => Object.prototype.hasOwnProperty('pphunter_test')
                """)
                if result:
                    return WebSocketSurface(
                        url=ws_url,
                        protocol=ws.protocol if ws else None,
                        message_format="json",
                        pp_vulnerable=True,
                        payload_used=payload,
                    )
            return WebSocketSurface(
                url=ws_url,
                protocol=ws.protocol if ws else None,
                message_format="json",
                pp_vulnerable=False,
                payload_used=None,
            )
    except Exception:
        return WebSocketSurface(
            url=ws_url,
            protocol=None,
            message_format="unknown",
            pp_vulnerable=False,
            payload_used=None,
        )
    finally:
        if ws:
            try:
                await ws.close()
            except Exception:
                pass
