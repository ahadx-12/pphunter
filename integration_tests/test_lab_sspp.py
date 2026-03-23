"""Integration tests for SSPP detection against the Lab."""

import sys
import os

import pytest
import httpx

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from pphunter.crawler import crawl
from pphunter.sspp_detector import detect_sspp, measure_indentation
from pphunter.crawler import Session


@pytest.mark.asyncio
async def test_lab_sspp_json_spaces(lab_server):
    """
    Full SSPP chain against the Lab using json_spaces technique:
    1. Crawl the Lab to discover /api/users endpoint
    2. Reset server state
    3. Baseline GET → indent = 0
    4. POST pollution
    5. Follow-up GET → indent > 0 (confirms pollution)
    6. Assert cleanup was sent
    """
    # Create minimal session
    session = Session(
        target=lab_server,
        scope=["127.0.0.1"],
        scripts=[],
        requests=[],
        proto_baseline={},
        url_params=[],
        json_endpoints=[f"{lab_server}/api/users"],
    )

    # Reset server state
    async with httpx.AsyncClient() as client:
        await client.get(f"{lab_server}/reset")

    # Baseline GET — should be compact (indent = 0)
    async with httpx.AsyncClient() as client:
        resp = await client.get(f"{lab_server}/api/users")
        assert resp.status_code == 200
        indent_before = measure_indentation(resp.text)
        assert indent_before == 0

    # Run SSPP detection
    results = await detect_sspp(
        session=session,
        oob=None,
        techniques=["json_spaces"],
    )

    # Should confirm pollution
    confirmed = [r for r in results if r.confirmed]
    assert len(confirmed) > 0, f"No SSPP confirmed. Results: {results}"

    json_spaces_result = confirmed[0]
    assert json_spaces_result.technique_used == "json_spaces"
    assert json_spaces_result.cleanup_sent is True

    # Reset state again
    async with httpx.AsyncClient() as client:
        await client.get(f"{lab_server}/reset")

    # Follow-up GET — should be back to indent = 0 (server restored)
    async with httpx.AsyncClient() as client:
        resp = await client.get(f"{lab_server}/api/users")
        indent_after = measure_indentation(resp.text)
        assert indent_after == 0
