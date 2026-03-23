"""Tests for oob_handler.py."""

import pytest
import httpx
from pphunter.oob_handler import OOBHandler


@pytest.mark.asyncio
async def test_oob_handler_lifecycle():
    """Start handler, send a callback, verify it was received, then stop."""
    handler = OOBHandler()

    # Start the server
    callback = await handler.start()
    assert callback.host == "127.0.0.1"
    assert callback.port > 0
    assert len(callback.interaction_id) == 36  # uuid4 format

    # Send an HTTP request that mimics an OOB DNS callback
    payload_url = f"http://{callback.host}:{callback.port}/{callback.interaction_id}/test"
    async with httpx.AsyncClient() as client:
        resp = await client.get(payload_url)
        assert resp.status_code == 200

    # Wait for callback with timeout
    received = await handler.wait_for_callback(timeout=5)
    assert received is True
    assert len(callback.received) == 1
    assert callback.interaction_id in callback.received[0]["path"]

    # Stop the server
    await handler.stop()


@pytest.mark.asyncio
async def test_get_payload_host():
    """Test that get_payload_host returns correctly formatted string."""
    handler = OOBHandler()
    callback = await handler.start()
    try:
        host = handler.get_payload_host()
        assert callback.interaction_id in host
        assert "127.0.0.1" in host
        assert str(callback.port) in host
    finally:
        await handler.stop()


@pytest.mark.asyncio
async def test_wait_for_callback_timeout():
    """Test that wait_for_callback returns False when no callback arrives."""
    handler = OOBHandler()
    callback = await handler.start()
    try:
        received = await handler.wait_for_callback(timeout=2)
        assert received is False
        assert len(callback.received) == 0
    finally:
        await handler.stop()
