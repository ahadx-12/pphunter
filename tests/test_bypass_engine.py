"""Integration tests for the full WAF bypass engine pipeline."""

from __future__ import annotations

import asyncio
import json
import socket
import sys
import os

import httpx
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from aiohttp import web
from lab.app import create_app, find_free_port
from pphunter.waf_bypass_engine import WAFBypassEngine
from pphunter.waf_fingerprinter import WAFFingerprinter
from pphunter.bypass_validator import BypassValidator, find_working_bypass, is_blocked
from pphunter.structural_mutator import StructuralMutator


@pytest.fixture
async def lab_server():
    """Start the lab app on a free port."""
    port = find_free_port()
    app = create_app()
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", port)
    await site.start()

    yield port

    await runner.cleanup()


@pytest.fixture
def lab_url(lab_server):
    return f"http://127.0.0.1:{lab_server}"


@pytest.fixture
def rate_limiter():
    """Simple no-op rate limiter for testing."""
    class NoOpLimiter:
        async def acquire(self):
            pass
        async def release(self):
            pass
    return NoOpLimiter()


class TestWAFFingerprinterLab:
    """Test WAF fingerprinting against lab WAF simulation routes."""

    async def test_cloudflare_sim_detected(self, lab_url):
        """Cloudflare headers must be detected."""
        async with httpx.AsyncClient() as client:
            class NoOpLimiter:
                async def acquire(self): pass
                async def release(self): pass

            fp = WAFFingerprinter()
            profile = await fp.fingerprint(
                f"{lab_url}/waf/cloudflare_sim",
                client,
                NoOpLimiter()
            )
            assert profile.waf_vendor == "cloudflare"
            assert profile.waf_confidence == "high"

    async def test_akamai_sim_detected(self, lab_url):
        """Akamai headers must be detected."""
        async with httpx.AsyncClient() as client:
            class NoOpLimiter:
                async def acquire(self): pass
                async def release(self): pass

            fp = WAFFingerprinter()
            profile = await fp.fingerprint(
                f"{lab_url}/waf/akamai_sim",
                client,
                NoOpLimiter()
            )
            assert profile.waf_vendor == "akamai"
            assert profile.waf_confidence == "high"

    async def test_block_sim_blocks_proto(self, lab_url):
        """The block sim must block __proto__ in JSON body."""
        async with httpx.AsyncClient() as client:
            class NoOpLimiter:
                async def acquire(self): pass
                async def release(self): pass

            response = await client.post(
                f"{lab_url}/waf/block",
                json={"__proto__": {"x": 1}}
            )
            assert response.status_code == 403


class TestBypassValidator:
    """Test bypass validation logic."""

    async def test_is_blocked_cloudflare_403(self):
        """403 with Cloudflare body must be detected as blocked."""
        class MockResponse:
            status_code = 403
            text = '<html><title>Attention Required</title><p>Ray ID: fake</p></html>'
            headers = {"cf-ray": "blocked-123"}

        assert is_blocked(MockResponse(), "cloudflare") is True

    async def test_is_blocked_generic_403(self):
        """403 with blocked in body must be generic blocked."""
        class MockResponse:
            status_code = 403
            text = "access denied"
            headers = {}

        assert is_blocked(MockResponse(), "generic") is True

    async def test_not_blocked_200(self):
        """200 OK must not be detected as blocked."""
        class MockResponse:
            status_code = 200
            text = '{"status": "ok"}'
            headers = {}

        assert is_blocked(MockResponse(), "cloudflare") is False


class TestStructuralMutatorAgainstLab:
    """Test that mutations can be sent to the lab."""

    async def test_text_plain_bypasses_block_sim(self, lab_url):
        """text/plain Content-Type with JSON body bypasses the block sim."""
        async with httpx.AsyncClient() as client:
            # This should NOT be blocked — WAF only blocks application/json
            response = await client.post(
                f"{lab_url}/waf/block",
                content=json.dumps({"__proto__": {"x": 1}}).encode(),
                headers={"Content-Type": "text/plain"}
            )
            # The block sim only blocks application/json
            assert response.status_code == 200

    async def test_multipart_bypasses_block_sim(self, lab_url):
        """multipart/form-data bypasses the block sim."""
        boundary = "pphunter-test-boundary"
        body = (
            f"--{boundary}\r\n"
            f"Content-Disposition: form-data; name=\"data\"\r\n"
            f"Content-Type: application/json\r\n\r\n"
            f'{{"__proto__": {{"x": 1}}}}\r\n'
            f"--{boundary}--"
        )
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{lab_url}/waf/block",
                content=body.encode(),
                headers={"Content-Type": f"multipart/form-data; boundary={boundary}"}
            )
            assert response.status_code == 200


class TestWafSimJsonBypass:
    """Test that the bypass engine can find a working bypass against waf_sim."""

    async def test_raw_json_blocked(self, lab_url):
        """Raw JSON with __proto__ must be blocked by waf_sim."""
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{lab_url}/waf_sim",
                json={"__proto__": {"json spaces": 10}}
            )
            assert response.status_code == 403

    async def test_text_plain_passes_waf_sim(self, lab_url):
        """text/plain Content-Type bypasses waf_sim and delivers payload."""
        async with httpx.AsyncClient() as client:
            # Reset state first
            await client.get(f"{lab_url}/reset")

            # Send with text/plain — waf_sim only blocks application/json
            response = await client.post(
                f"{lab_url}/waf_sim",
                content=json.dumps({"__proto__": {"json spaces": 10}}).encode(),
                headers={"Content-Type": "text/plain"}
            )
            assert response.status_code == 200

            # The response should have indentation because json spaces was set
            # (waf_sim processes the body and applies the indent based on json spaces)
            assert '"status": "ok"' in response.text

    async def test_bypass_engine_finds_working_bypass(self, lab_url):
        """The bypass engine must find a working bypass against waf_sim."""
        async with httpx.AsyncClient() as client:
            class NoOpLimiter:
                async def acquire(self): pass
                async def release(self): pass

            # Reset lab state
            await client.get(f"{lab_url}/reset")

            engine = WAFBypassEngine()
            result = await engine.probe_and_bypass(
                payload={"__proto__": {"json spaces": 10}},
                endpoint=f"{lab_url}/waf_sim",
                client=client,
                rate_limiter=NoOpLimiter(),
            )

            # The engine should find a bypass (any working strategy)
            assert result.bypass_found is True
            assert result.working_strategy is not None
            # Check it got a response through
            assert result.working_strategy.response_status == 200


