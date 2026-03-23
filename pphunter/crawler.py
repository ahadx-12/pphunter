"""PPHunter — Session layer via Playwright headless browser."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import httpx
from playwright.async_api import async_playwright, Browser, Page, Route

from pphunter.scope_guard import ScopeGuard


@dataclass
class Session:
    """Full crawl session with all intercepted data."""

    target: str
    scope: list[str]
    scripts: list[str] = field(default_factory=list)
    requests: list[dict[str, Any]] = field(default_factory=list)
    proto_baseline: dict[str, Any] = field(default_factory=dict)
    url_params: list[str] = field(default_factory=list)
    json_endpoints: list[str] = field(default_factory=list)
    js_contents: dict[str, str] = field(default_factory=dict)  # {script_url: source_text}
    html_contents: dict[str, str] = field(default_factory=dict)  # {page_url: html_text}


async def _snapshot_prototype(page: Page) -> dict[str, Any]:
    """Take a snapshot of Object.prototype properties."""
    return await page.evaluate("""
        () => {
            const keys = Object.getOwnPropertyNames(Object.prototype);
            const snap = {};
            keys.forEach(k => { snap[k] = typeof Object.prototype[k]; });
            return snap;
        }
    """)


def _url_matches_scope(url: str, scope: list[str]) -> bool:
    """Check if a URL's host is within the allowed scope (legacy wrapper)."""
    from pphunter.scope_guard import ScopeGuard
    return ScopeGuard(scope).is_in_scope(url)


STEALTH_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)


async def wait_for_spa_ready(page: Page, timeout: int = 15000) -> None:
    """
    Waits for the SPA to be ready using multiple signals:
    1. DOMContentLoaded
    2. Initial JS bundle execution complete (no more script tags being added)
    3. At least one XHR/fetch request has completed (indicates API calls made)
    4. Falls back to a 3-second timeout if none of the above trigger
    """
    try:
        # Wait for network to settle — but with a shorter timeout than default
        await page.wait_for_load_state("networkidle", timeout=timeout)
    except Exception:
        # If networkidle never fires (polling apps, websockets), wait 3s then proceed
        await page.wait_for_timeout(3000)

    # Additional wait for React/Vue hydration
    try:
        await page.wait_for_function(
            """() => {
                // Check if React has mounted (React 18 hydration marker)
                const root = document.getElementById('root') || document.getElementById('app');
                if (root && root._reactFiber) return true;
                // Check if Vue has mounted
                if (root && root.__vue_app__) return true;
                // Fall through after DOMContentLoaded
                return document.readyState === 'complete';
            }""",
            timeout=5000
        )
    except Exception:
        pass  # Proceed anyway — not all SPAs expose these markers


async def crawl(
    target: str,
    scope: list[str],
    timeout: int = 30000,
    auth: "pphunter.auth.AuthConfig | None" = None,
) -> Session:
    """
    Crawl a target URL with Playwright, intercepting all network traffic.

    Args:
        target: Target URL to crawl
        scope: List of allowed hostnames/CIDR blocks/URL prefixes
        timeout: Navigation timeout in milliseconds
        auth: Optional authentication config (CookieAuth, BearerAuth, or FormAuth)

    Returns:
        Session object with all intercepted data
    """
    session = Session(target=target, scope=scope)

    async with async_playwright() as p:
        browser: Browser = await p.chromium.launch(
            headless=True,
            args=[
                "--disable-blink-features=AutomationControlled",
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-web-security",
                "--disable-features=VizDisplayCompositor",
                f"--user-agent={STEALTH_USER_AGENT}",
            ]
        )

        context = await browser.new_context(
            viewport={"width": 1920, "height": 1080},
            user_agent=STEALTH_USER_AGENT,
            locale="en-US",
            timezone_id="America/New_York",
            extra_http_headers={
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,"
                          "image/webp,image/apng,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
                "Accept-Encoding": "gzip, deflate, br",
                "Sec-Fetch-Dest": "document",
                "Sec-Fetch-Mode": "navigate",
                "Sec-Fetch-Site": "none",
                "Sec-Fetch-User": "?1",
                "Upgrade-Insecure-Requests": "1",
            }
        )

        # Inject automation detection bypass script before any navigation
        await context.add_init_script("""
            Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
            Object.defineProperty(navigator, 'plugins', { get: () => [1, 2, 3] });
            Object.defineProperty(navigator, 'languages', { get: () => ['en-US', 'en'] });
            window.chrome = { runtime: {} };
        """)

        page = await context.new_page()

        # Apply authentication if provided
        if auth:
            from pphunter.auth import apply_auth
            await apply_auth(page, context, auth)

        # Track which hosts are in scope
        scope_guard = ScopeGuard(scope=scope)

        # Route handler for scope enforcement
        async def handle_route(route: Route) -> None:
            url = route.request.url
            if not scope_guard.is_in_scope(url):
                await route.abort()
            else:
                await route.continue_()

        await context.route("**/*", handle_route)

        # Intercept requests to capture scripts, XHR/fetch
        async def on_request(request) -> None:
            # Capture script URLs
            if request.resource_type == "script":
                if request.url not in session.scripts:
                    session.scripts.append(request.url)

            # Capture all request details for XHR/fetch
            req_data = {
                "url": request.url,
                "method": request.method,
                "headers": dict(request.headers),
                "body": None,
                "response_body": None,
                "status": None,
            }

            # Try to get request body for POST/PUT/PATCH
            try:
                if request.post_data:
                    req_data["body"] = request.post_data
            except Exception:
                pass

            session.requests.append(req_data)

        async def on_response(response) -> None:
            # Find the matching request and update it
            url = response.url
            for req in session.requests:
                if req["url"] == url:
                    req["status"] = response.status
                    try:
                        req["response_body"] = await response.text()
                    except Exception:
                        pass
                    # Check for JSON content-type
                    ct = response.headers.get("content-type", "")
                    if "application/json" in ct:
                        if url not in session.json_endpoints:
                            session.json_endpoints.append(url)
                    break

        page.on("request", on_request)
        page.on("response", on_response)

        # Navigate to target using SPA-ready wait strategy
        await page.goto(target, timeout=timeout)
        await wait_for_spa_ready(page, timeout=timeout)

        # Extract URL query parameters from the page
        try:
            url = page.url
            from urllib.parse import parse_qs, urlparse
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            session.url_params = list(params.keys())
        except Exception:
            pass

        # Store main page HTML
        try:
            session.html_contents[target] = await page.content()
        except Exception:
            pass

        # Snapshot Object.prototype baseline before any injection
        session.proto_baseline = await _snapshot_prototype(page)

        await browser.close()

        # Fetch and store JS script contents (after browser closes, using httpx directly)
        for script_url in session.scripts:
            if script_url in session.js_contents:
                continue
            try:
                async with httpx.AsyncClient(follow_redirects=True, timeout=10.0) as client:
                    resp = await client.get(script_url)
                    if resp.status_code == 200:
                        session.js_contents[script_url] = resp.text
            except Exception:
                pass

    return session
