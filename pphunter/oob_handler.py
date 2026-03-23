"""PPHunter — Local OOB callback server for async DNS/HTTP confirmation."""

from __future__ import annotations

import asyncio
import socket
import uuid
from dataclasses import dataclass, field
from datetime import datetime, UTC
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any


@dataclass
class OOBCallback:
    """Recorded OOB callback from a target server."""

    host: str
    port: int
    interaction_id: str
    received: list[dict[str, Any]] = field(default_factory=list)


class _OOBRequestHandler(BaseHTTPRequestHandler):
    """HTTP handler that records all incoming requests."""

    received: list[dict[str, Any]] = []

    def do_GET(self) -> None:
        self.received.append({
            "timestamp": datetime.now(UTC).isoformat(),
            "path": self.path,
            "headers": dict(self.headers),
        })
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"PPHunter OOB callback received")

    def log_message(self, format, *args) -> None:
        pass  # Suppress logging noise


class OOBHandler:
    """
    Lightweight local OOB callback server.

    Used as a mock OOB destination during SSPP testing.
    In production, replace with a live interactsh instance
    or Burp Collaborator equivalent.
    """

    def __init__(self) -> None:
        self._server: HTTPServer | None = None
        self._thread: __import__("threading").Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self.callback: OOBCallback | None = None

    async def start(self) -> OOBCallback:
        """Start the OOB server on a random free port on 127.0.0.1."""
        # Find a free port
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()

        interaction_id = str(uuid.uuid4())
        _OOBRequestHandler.received = []

        self._server = HTTPServer(
            ("127.0.0.1", port),
            _OOBRequestHandler,
        )

        # Run server in a background thread
        import threading
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

        self.callback = OOBCallback(
            host="127.0.0.1",
            port=port,
            interaction_id=interaction_id,
            received=_OOBRequestHandler.received,
        )

        return self.callback

    async def stop(self) -> None:
        """Stop the OOB server."""
        if self._server:
            self._server.shutdown()
            self._server = None
        if self._thread:
            self._thread.join(timeout=2)
            self._thread = None

    async def wait_for_callback(self, timeout: int = 10) -> bool:
        """
        Wait for any callback to be received.

        Polls the received list every 0.5 seconds.
        Returns True if any callback was received within timeout.
        """
        if not self.callback:
            return False

        received = _OOBRequestHandler.received
        elapsed = 0
        interval = 0.5

        while elapsed < timeout:
            await asyncio.sleep(interval)
            if received:
                return True
            elapsed += interval

        return False

    def get_payload_host(self) -> str:
        """Return the payload host string for use in SSPP payloads."""
        if not self.callback:
            raise RuntimeError("OOBHandler not started")
        return f"{self.callback.interaction_id}.{self.callback.host}:{self.callback.port}"

    async def poll_interactions(
        self,
        interaction_id: str,
        timeout: int = 30,
    ):
        """
        Yield OOB interactions as they arrive.
        Used by InteractshClient as local fallback.
        """
        received = _OOBRequestHandler.received
        elapsed = 0
        interval = 0.5

        while elapsed < timeout:
            await asyncio.sleep(interval)
            for r in received:
                yield {
                    "source": r.get("headers", {}).get("Host", "unknown"),
                    "timestamp": r.get("timestamp", ""),
                    "type": "http",
                    "host": r.get("path", ""),
                }
            if received:
                return
            elapsed += interval
