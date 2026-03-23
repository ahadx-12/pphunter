"""Integration tests — pytest configuration and fixtures."""

import asyncio
import socket
import sys
import os

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from lab.app import create_app
from aiohttp import web


def _find_free_port() -> int:
    """Find a free port on 127.0.0.1."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@pytest.fixture(scope="function")
async def lab_server():
    """Start the PPHunter Lab and reset state before each test."""
    port = _find_free_port()
    app = create_app()
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", port)
    await site.start()

    base_url = f"http://127.0.0.1:{port}"

    # Reset pollution state before test
    import httpx
    async with httpx.AsyncClient() as client:
        await client.get(f"{base_url}/reset")

    yield base_url

    await runner.cleanup()
