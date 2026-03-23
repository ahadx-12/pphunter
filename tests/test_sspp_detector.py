"""Tests for sspp_detector.py — mandatory confirmed positive test."""

import asyncio
import socket
import threading

import aiohttp
import pytest
import httpx

from pphunter.sspp_detector import detect_sspp, SSPPResult, measure_indentation
from pphunter.crawler import Session


# Import vulnerable server fixture
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'fixtures'))
from vulnerable_server import create_app
from aiohttp import web


def _find_free_port() -> int:
    """Find a free port on 127.0.0.1."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@pytest.fixture
async def vuln_server():
    """Start the vulnerable server in a thread."""
    port = _find_free_port()
    app = create_app()
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", port)
    await site.start()

    yield f"http://127.0.0.1:{port}"

    await runner.cleanup()


def _make_session(endpoint: str) -> Session:
    """Create a minimal Session for testing."""
    return Session(
        target=endpoint,
        scope=["127.0.0.1"],
        scripts=[],
        requests=[],
        proto_baseline={},
        url_params=[],
        json_endpoints=[endpoint],
    )


def _measure(body: str) -> int:
    """Helper to measure indentation."""
    return measure_indentation(body)


@pytest.mark.asyncio
async def test_sspp_confirmed_positive_json_spaces(vuln_server):
    """
    MANDATORY TEST: Confirmed positive on local vulnerable server.

    Tests the json_spaces technique:
    1. Baseline GET → indentation = 0
    2. POST pollution {"__proto__": {"json spaces": 10}}
    3. Follow-up GET → indentation = 10
    4. Assert SSPPResult.confirmed == True
    5. Assert technique == "json_spaces"
    6. Assert cleanup_sent == True
    7. POST cleanup → GET → indentation = 0 (server restored)
    """
    endpoint = vuln_server
    session = _make_session(endpoint)

    # Reset server state
    async with httpx.AsyncClient() as client:
        await client.get(f"{endpoint}/reset")

    # Baseline: GET should be compact (no indentation)
    async with httpx.AsyncClient() as client:
        resp = await client.get(endpoint)
        assert resp.status_code == 200
        indent_before = _measure(resp.text)
        assert indent_before == 0

    # Run SSPP detection
    results = await detect_sspp(
        session=session,
        oob=None,
        techniques=["json_spaces"],
        timeout=10000,
    )

    # Should have at least one confirmed result
    confirmed = [r for r in results if r.confirmed]
    assert len(confirmed) > 0, f"No confirmed SSPP results. All: {results}"

    result = confirmed[0]
    assert result.technique_used == "json_spaces"
    assert result.confirmed is True
    assert result.cleanup_sent is True

    # Verify cleanup worked: follow-up GET should be compact again
    async with httpx.AsyncClient() as client:
        resp = await client.get(endpoint)
        indent_after_cleanup = _measure(resp.text)
        assert indent_after_cleanup == 0, \
            f"Server not restored after cleanup. Indentation: {indent_after_cleanup}"


@pytest.mark.asyncio
async def test_measure_indentation():
    """Test the indentation measurement helper."""
    compact = '{"user": {"id": 1}}'
    assert measure_indentation(compact) == 0

    indented = '''{
  "user": {
    "id": 1
  }
}'''
    assert measure_indentation(indented) == 2

    # Real json.dumps with indent=10
    import json
    body = json.dumps({"a": 1}, indent=10)
    assert measure_indentation(body) == 10


def test_sspp_result_dataclass():
    """Test SSPPResult dataclass instantiation."""
    result = SSPPResult(
        confirmed=True,
        technique_used="json_spaces",
        endpoint="http://127.0.0.1:9999/",
        payload_used={"__proto__": {"json spaces": 10}},
        response_before='{"id":1}',
        response_after='{\n          "id": 1\n        }',
        oob_confirmed=False,
        rce_viable=False,
        cleanup_sent=True,
    )
    assert result.confirmed is True
    assert result.technique_used == "json_spaces"
    assert result.cleanup_sent is True
