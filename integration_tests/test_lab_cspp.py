"""Integration tests for CSPP detection against the Lab."""

import sys
import os

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from playwright.async_api import async_playwright
from pphunter.crawler import crawl
from pphunter.js_analyzer import analyze_libraries
from pphunter.input_surface import enumerate_surfaces, detect_postmessage_surfaces
from pphunter.cspp_detector import detect_cspp, _heap_snapshot


@pytest.mark.asyncio
async def test_lab_cspp_chain(lab_server):
    """
    Full CSPP chain against the Lab:
    1. Crawl the Lab
    2. Detect url_hash surface and postMessage surface
    3. Run CSPP detection and confirm pollution
    4. Verify lodash and jquery are detected in bundle.js
    """
    # Crawl the Lab
    session = await crawl(
        target=lab_server,
        scope=["127.0.0.1"],
    )

    # Verify bundle.js was discovered
    assert any("bundle.js" in s for s in session.scripts), \
        f"bundle.js not in scripts: {session.scripts}"

    # Verify /api/users was found as a json endpoint
    assert any("/api/users" in ep for ep in session.json_endpoints), \
        f"/api/users not in json_endpoints: {session.json_endpoints}"

    # Analyze libraries in bundle.js
    bundle_url = f"{lab_server}/static/bundle.js"
    index_url = f"{lab_server}/static/index.html"
    import httpx
    async with httpx.AsyncClient() as client:
        resp_bundle = await client.get(bundle_url)
        resp_index = await client.get(index_url)
    bundle_content = resp_bundle.text
    index_content = resp_index.text

    js_contents = {bundle_url: bundle_content, index_url: index_content}

    lib_results = analyze_libraries(js_contents)

    # Should detect lodash and jquery
    lib_names = [r.name for r in lib_results]
    assert "lodash" in lib_names, f"lodash not detected in {lib_names}"
    assert "jquery" in lib_names, f"jquery not detected in {lib_names}"

    # Get lodash version
    lodash_lib = next((r for r in lib_results if r.name == "lodash"), None)
    assert lodash_lib is not None
    assert lodash_lib.version == "4.17.11"

    # Enumerate surfaces
    surfaces = enumerate_surfaces(
        target=lab_server,
        url_params=session.url_params,
        json_endpoints=session.json_endpoints,
        observed_hashes=["__proto__[pphunter_test]", "constructor[prototype][pphunter_test]"],
    )

    # Should have url_hash surface and json_body surface
    surface_types = [s.type for s in surfaces]
    assert "url_hash" in surface_types
    assert "json_body" in surface_types

    # Detect postMessage surfaces from index.html (where the handler lives)
    pm_surfaces = detect_postmessage_surfaces(lab_server, {index_url: index_content})
    assert len(pm_surfaces) >= 1
    assert pm_surfaces[0].type == "postmessage"

    # Run CSPP detection with url_hash surface
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        page = await browser.new_page()

        await page.goto(lab_server, wait_until="networkidle")
        baseline = await _heap_snapshot(page)

        url_hash_surface = next(s for s in surfaces if s.type == "url_hash")

        results = await detect_cspp(
            page=page,
            surface=url_hash_surface,
            payloads=["1"],
            baseline=baseline,
        )

        await browser.close()

    # Should confirm pollution
    confirmed = [r for r in results if r.confirmed]
    assert len(confirmed) > 0, f"No CSPP confirmed. Results: {results}"
    assert "pphunter_test" in confirmed[0].polluted_keys
