"""PPHunter — Multi-method endpoint discovery from domain alone."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from typing import AsyncIterator

import httpx


# Method 1: Extract URL-like strings from JS bundle content
ENDPOINT_PATTERNS = [
    r'["\'](/api/[^"\'?\s]+)',
    r'["\'](\/v\d+\/[^"\'?\s]+)',
    r'["\'](\/graphql[^"\'?\s]*)',
    r'fetch\s*\(\s*["\']([^"\']+)["\']',
    r'axios\.[a-z]+\s*\(\s*["\']([^"\']+)["\']',
    r'\.get\s*\(\s*["\']([^"\']{3,50})["\']',
    r'\.post\s*\(\s*["\']([^"\']{3,50})["\']',
]

# Method 2: Common high-value paths to probe
COMMON_PATHS = [
    "/api", "/api/v1", "/api/v2", "/api/v3",
    "/graphql", "/api/graphql", "/query",
    "/swagger.json", "/openapi.json", "/api-docs",
    "/swagger/v1/swagger.json", "/.well-known/openapi",
    "/api/users", "/api/user", "/api/auth", "/api/login",
    "/api/admin", "/api/config", "/api/settings",
    "/api/health", "/api/status", "/api/version",
    "/api/me", "/api/profile", "/api/account",
    "/v1/users", "/v2/users", "/v1/auth",
    "/api/secret",
]


@dataclass
class DiscoveredEndpoint:
    url: str
    method: str
    status_code: int
    source: str
    accepts_json: bool
    auth_required: bool
    interesting: bool


def _extract_from_js(js_content: str) -> set[str]:
    """Extract URL-like paths from JS bundle content."""
    endpoints: set[str] = set()
    for pattern in ENDPOINT_PATTERNS:
        for match in re.finditer(pattern, js_content):
            path = match.group(1)
            if len(path) >= 3:
                endpoints.add(path)
    return endpoints


async def _probe_common_paths(
    target: str,
    paths: list[str],
    client: httpx.AsyncClient,
    rate_limiter,
) -> AsyncIterator[DiscoveredEndpoint]:
    """Probe common paths using HEAD requests only."""
    for path in paths:
        url = target.rstrip("/") + path
        try:
            await rate_limiter.acquire()
            resp = await client.head(url, follow_redirects=True, timeout=10.0)
            status = resp.status_code

            # Accept 2xx, 401, 403, 405 as "interesting"
            interesting = status in (200, 401, 403, 405)

            # Check if accepts JSON
            accepts_json = "application/json" in resp.headers.get("content-type", "")

            yield DiscoveredEndpoint(
                url=url,
                method="HEAD",
                status_code=status,
                source="common_path",
                accepts_json=accepts_json,
                auth_required=status in (401, 403),
                interesting=interesting,
            )
        except httpx.RequestError:
            continue
        finally:
            await rate_limiter.release()


async def _probe_wayback(
    domain: str,
    client: httpx.AsyncClient,
) -> list[str]:
    """Query Wayback Machine CDX API for historical endpoints."""
    try:
        resp = await client.get(
            "https://web.archive.org/cdx/search/cdx",
            params={
                "url": f"{domain}/*",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
                "limit": "500",
            },
            timeout=15.0,
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
        if not data or len(data) <= 1:
            return []
        # Skip header row
        return [row[0] for row in data[1:] if row]
    except (httpx.RequestError, ValueError):
        return []


async def _parse_robots(target: str, client: httpx.AsyncClient) -> list[str]:
    """Fetch and parse robots.txt for Disallow entries."""
    try:
        resp = await client.get(f"{target.rstrip('/')}/robots.txt", timeout=10.0)
        if resp.status_code != 200:
            return []
        paths: list[str] = []
        for line in resp.text.splitlines():
            if line.startswith("Disallow:"):
                path = line.split(":", 1)[1].strip()
                if path and not path.startswith("*"):  # skip wildcard patterns
                    paths.append(path)
        return paths
    except httpx.RequestError:
        return []


async def _parse_sitemap(target: str, client: httpx.AsyncClient) -> list[str]:
    """Fetch and parse sitemap.xml for URL paths."""
    try:
        resp = await client.get(f"{target.rstrip('/')}/sitemap.xml", timeout=10.0)
        if resp.status_code != 200:
            return []
        # Simple regex — look for <loc> tags
        urls = re.findall(r"<loc>([^<]+)</loc>", resp.text)
        return [u for u in urls if u.startswith(target)]
    except httpx.RequestError:
        return []


async def enumerate_endpoints(
    target: str,
    js_contents: dict[str, str],
    rate_limiter,
    use_wayback: bool = False,
) -> list[DiscoveredEndpoint]:
    """
    Discover all endpoints using 5 methods.

    Args:
        target: Base URL of the target
        js_contents: Dict of script_url -> script_content
        rate_limiter: RateLimiter instance for throttling
        use_wayback: If True, query Wayback Machine (off by default)
    """
    results: list[DiscoveredEndpoint] = []
    seen_urls: set[str] = set()

    def _add(url: str, method: str, status: int, source: str,
             accepts_json: bool = False, auth_required: bool = False):
        if url not in seen_urls:
            seen_urls.add(url)
            results.append(DiscoveredEndpoint(
                url=url,
                method=method,
                status_code=status,
                source=source,
                accepts_json=accepts_json,
                auth_required=auth_required,
                interesting=status in (200, 401, 403, 405),
            ))

    # Method 1: Extract from JS bundles
    for script_url, content in js_contents.items():
        for endpoint in _extract_from_js(content):
            full_url = target.rstrip("/") + endpoint
            _add(full_url, "JS_BUNDLE", 0, "js_bundle")

    # Async client for HTTP methods
    async with httpx.AsyncClient(follow_redirects=True) as client:
        # Method 2: Probe common paths
        async for ep in _probe_common_paths(target, COMMON_PATHS, client, rate_limiter):
            _add(ep.url, ep.method, ep.status_code, ep.source,
                 ep.accepts_json, ep.auth_required)

        # Method 3: Wayback Machine
        if use_wayback:
            from urllib.parse import urlparse
            parsed = urlparse(target)
            domain = parsed.hostname or ""
            wayback_urls = await _probe_wayback(domain, client)
            for url in wayback_urls[:50]:  # limit to 50 from wayback
                _add(url, "WAYBACK", 0, "wayback")

        # Method 4: robots.txt
        robot_paths = await _parse_robots(target, client)
        for path in robot_paths:
            full_url = target.rstrip("/") + path
            # Re-probe the robots.txt path
            try:
                resp = await client.head(full_url, timeout=10.0)
                _add(full_url, "ROBOTS", resp.status_code, "robots",
                     auth_required=resp.status_code in (401, 403))
            except httpx.RequestError:
                _add(full_url, "ROBOTS", 0, "robots")

        # Method 5: sitemap.xml
        sitemap_urls = await _parse_sitemap(target, client)
        for url in sitemap_urls[:50]:  # limit to 50 from sitemap
            _add(url, "SITEMAP", 0, "sitemap")

    return results
