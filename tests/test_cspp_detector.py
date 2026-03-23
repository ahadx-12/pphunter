"""Tests for cspp_detector.py — mandatory confirmed positive test."""

import http.server
import threading
import pytest
import asyncio
import sys
import os

from playwright.async_api import async_playwright
from pphunter.cspp_detector import detect_cspp, CSPPResult
from pphunter.input_surface import InputSurface


# Local vulnerable HTML page that merges URL hash params into Object.prototype
VULNERABLE_HTML = """<!DOCTYPE html>
<html>
<head><title>PPHunter Test Page</title></head>
<body>
<script>
(function() {
    // Vulnerable hash merge — known CSPP pattern found in many SPAs
    // This properly parses __proto__[key]=value and constructor[prototype][key]=value
    const hash = location.hash.slice(1);
    if (!hash) return;

    // Manually parse key=value pairs, handling URL-encoded components
    const segments = hash.split('&');
    for (let seg of segments) {
        const eqIdx = seg.indexOf('=');
        if (eqIdx === -1) continue;
        const rawKey = seg.slice(0, eqIdx);
        const val = seg.slice(eqIdx + 1);
        const k = decodeURIComponent(rawKey);
        const v = decodeURIComponent(val);

        // Pattern: __proto__[someKey]
        const protoMatch = k.match(/^__proto__\\[([^\\]]+)\\]/);
        if (protoMatch) {
            const propName = protoMatch[1];
            try { Object.prototype[propName] = v; } catch(e) {}
            continue;
        }

        // Pattern: constructor[prototype][someKey]
        const ctorMatch = k.match(/^constructor\\[prototype\\]\\[([^\\]]+)\\]/);
        if (ctorMatch) {
            const propName = ctorMatch[1];
            try { Object.prototype[propName] = v; } catch(e) {}
        }
    }
})();
</script>
<h1>Vulnerable Test Page</h1>
<p>If you see this, the page loaded successfully.</p>
</body>
</html>
"""


class VulnerableHandler(http.server.SimpleHTTPRequestHandler):
    """HTTP handler serving the vulnerable HTML."""

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(VULNERABLE_HTML.encode())

    def log_message(self, format, *args):
        pass  # Suppress logging noise in tests


@pytest.fixture(scope="module")
def vulnerable_server():
    """Start a local server serving the vulnerable page."""
    server = http.server.HTTPServer(("localhost", 9999), VulnerableHandler)
    thread = threading.Thread(target=server.serve_forever)
    thread.daemon = True
    thread.start()
    yield server
    server.shutdown()


@pytest.mark.asyncio
async def test_cspp_detector_confirmed_positive(vulnerable_server):
    """
    MANDATORY TEST: Confirmed positive on local vulnerable page.

    This test is non-negotiable — the tool is worthless without a
    confirmed positive on a known-vulnerable target.
    """
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        page = await browser.new_page()

        # Navigate to the vulnerable page first
        await page.goto("http://localhost:9999", wait_until="networkidle")

        # Take baseline snapshot
        baseline = await page.evaluate("""
            () => {
                const keys = Object.getOwnPropertyNames(Object.prototype);
                const snap = {};
                keys.forEach(k => { snap[k] = typeof Object.prototype[k]; });
                return snap;
            }
        """)

        # Create a url_hash surface pointing to the vulnerable page
        surface = InputSurface(
            type="url_hash",
            location="http://localhost:9999",
            param_name="__proto__[pphunter_test]",
            example_value=None,
            priority=1,
        )

        # Run detection with hash payload
        results = await detect_cspp(
            page=page,
            surface=surface,
            payloads=["1"],
            baseline=baseline,
        )

        await browser.close()

    # Assert we got a confirmed result
    assert len(results) > 0, "No CSPP results returned"

    # Find confirmed pollution
    confirmed = [r for r in results if r.confirmed]
    assert len(confirmed) > 0, "No confirmed CSPP pollution detected"

    result = confirmed[0]

    # Assert the canary key is present
    assert "pphunter_test" in result.polluted_keys, \
        f"Expected 'pphunter_test' in polluted_keys, got: {result.polluted_keys}"

    # Assert the surface is correct
    assert result.surface.type == "url_hash"

    # Assert the payload was recorded
    assert result.payload_used is not None
    assert "pphunter_test" in result.payload_used


def test_cspp_result_dataclass():
    """Test CSPPResult dataclass."""
    surface = InputSurface(
        type="url_hash",
        location="http://localhost:9999",
        param_name="__proto__[test]",
        example_value=None,
        priority=1,
    )
    result = CSPPResult(
        confirmed=True,
        surface=surface,
        payload_used="__proto__[pphunter_test]=1",
        polluted_keys=["pphunter_test"],
        tier_used="tier1_canonical",
    )
    assert result.confirmed is True
    assert result.polluted_keys == ["pphunter_test"]
    assert result.tier_used == "tier1_canonical"


def test_detect_postmessage_surfaces():
    """Test postMessage surface detection from JS bundle content."""
    from pphunter.input_surface import detect_postmessage_surfaces

    js_contents = {
        "https://example.com/app.js": """
            window.addEventListener('message', function(event) {
                const data = JSON.parse(event.data);
                if (data.__proto__) { Object.assign(Object.prototype, data.__proto__); }
            });
        """,
        "https://example.com/other.js": """
            // No postMessage handler here
            var x = 1;
        """,
    }

    surfaces = detect_postmessage_surfaces("https://example.com", js_contents)

    # Should find exactly one surface (from app.js, not other.js)
    assert len(surfaces) == 1
    assert surfaces[0].type == "postmessage"
    assert surfaces[0].location == "https://example.com"
    assert surfaces[0].priority == 1


def test_detect_postmessage_surfaces_window_onmessage():
    """Test detection of window.onmessage assignment pattern."""
    from pphunter.input_surface import detect_postmessage_surfaces

    js_contents = {
        "https://example.com/app.js": """
            self.onmessage = function(event) {
                try {
                    var msg = JSON.parse(event.data);
                    Object.assign(Object.prototype, msg);
                } catch(e) {}
            };
        """,
    }

    surfaces = detect_postmessage_surfaces("https://example.com", js_contents)
    assert len(surfaces) == 1
    assert surfaces[0].type == "postmessage"


@pytest.fixture
async def lab_server():
    """Start the PPHunter Lab HTTP server."""
    import socket
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'lab'))
    from app import create_app
    from aiohttp import web

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    app = create_app()
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", port)
    await site.start()

    yield f"http://127.0.0.1:{port}"

    await runner.cleanup()


@pytest.mark.asyncio
async def test_cspp_detector_postmessage_positive(lab_server):
    """
    MANDATORY TEST: Confirmed positive via postMessage injection.

    Tests that the Lab's vulnerable postMessage handler is detected
    and pollution is confirmed via heap diff.
    """
    from pphunter.cspp_detector import _heap_snapshot, detect_cspp

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        page = await browser.new_page()

        # Navigate to Lab — it has the vulnerable postMessage handler
        await page.goto(lab_server, wait_until="networkidle")

        # Baseline snapshot
        baseline = await _heap_snapshot(page)

        # Create postmessage surface pointing to Lab
        surface = InputSurface(
            type="postmessage",
            location=lab_server,
            param_name=None,
            example_value=None,
            priority=1,
        )

        # Run detection
        results = await detect_cspp(
            page=page,
            surface=surface,
            payloads=["1"],
            baseline=baseline,
        )

        await browser.close()

    # Should confirm pollution
    confirmed = [r for r in results if r.confirmed]
    assert len(confirmed) > 0, f"No confirmed postMessage CSPP. All results: {results}"
    assert "pphunter_test" in confirmed[0].polluted_keys
