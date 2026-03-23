"""PPHunter — Classify endpoints as JSON API vs HTML vs Static to focus testing energy."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any


# Response structure signatures for JSON API detection
JSON_API_SIGNATURES = [
    r'\{"[\w]+":',          # starts with {"key":
    r'\[\s*\{',             # starts with [{ ... }]
    r'\{"result":',          # GraphQL / RPC style
    r'\{"data":',            # REST / GraphQL envelope
    r'\{"items":',           # pagination style
    r'\{"error":',           # error response
    r'^\s*\{',               # anything that looks like JSON object root
]


# Patterns that indicate an HTML page, not an API
HTML_SIGNATURES = [
    r'<!DOCTYPE\s+html',
    r'<html',
    r'<head>',
    r'<body',
    r'<div id="root"',
    r'<div id="app"',
    r'React.*render',
    r'__NEXT_DATA__',
    r'__NUXT__',
]


# Sensitive endpoint patterns — always worth checking regardless of content type
SENSITIVE_PATTERNS = [
    "/api/", "/api/v1/", "/api/v2/",
    "/graphql", "/query",
    "/auth", "/login", "/signup", "/register",
    "/admin", "/dashboard",
    "/user", "/users", "/account", "/profile",
    "/token", "/refresh", "/oauth",
    "/secret", "/config", "/settings",
    "/payment", "/checkout", "/order",
    "/upload", "/file", "/download",
    "/search", "/query", "/find",
]


@dataclass
class EndpointClassification:
    url: str
    is_json_api: bool
    is_html: bool
    is_static: bool
    is_sensitive: bool
    confidence: str  # "high" | "medium" | "low"
    json_keys: list[str] | None  # top-level keys if JSON detected
    content_type: str | None


def _looks_like_json(body: str) -> tuple[bool, list[str]]:
    """Check if response body looks like JSON and extract top-level keys."""
    body = body.strip()
    if not body:
        return False, []

    # Must start with { or [
    if not (body.startswith("{") or body.startswith("[")):
        return False, []

    # Try to parse
    try:
        parsed = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return False, []

    # Extract top-level keys
    keys = []
    if isinstance(parsed, dict):
        keys = list(parsed.keys())
    elif isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
        keys = list(parsed[0].keys())

    return True, keys


def _looks_like_html(body: str) -> bool:
    """Check if response body is HTML."""
    body = body.strip()[:200]
    for sig in HTML_SIGNATURES:
        if re.search(sig, body, re.IGNORECASE):
            return True
    return False


def _is_sensitive(url: str) -> bool:
    """Check if endpoint URL matches sensitive patterns."""
    url_lower = url.lower()
    return any(pat in url_lower for pat in SENSITIVE_PATTERNS)


async def _classify_endpoint(
    endpoint: str,
    method: str,
    status_code: int,
    response_body: str | None,
    response_headers: dict[str, str] | None,
    rate_limiter: Any,
) -> EndpointClassification:
    """
    Classify a single endpoint based on its URL, status code, and response.
    """
    if response_headers is None:
        response_headers = {}
    ct = response_headers.get("content-type", "").lower()
    is_json_ct = "application/json" in ct or "application/vnd.api" in ct
    is_html_ct = "text/html" in ct or "application/xhtml" in ct

    is_json_api = False
    is_html = False
    is_static = False
    json_keys = None
    confidence = "low"

    body = (response_body or "").strip()

    # Classify based on content-type header first (fast path)
    if is_json_ct:
        is_json_api = True
        confidence = "high"
        _, json_keys = _looks_like_json(body)

    elif is_html_ct:
        is_html = _looks_like_html(body)
        if is_html:
            confidence = "high"

    elif status_code == 204 or "octet-stream" in ct or "binary" in ct:
        is_static = True
        confidence = "medium"

    # Fallback: try body content analysis
    if not is_json_api and not is_html and body:
        looks_json, keys = _looks_like_json(body)
        if looks_json:
            is_json_api = True
            json_keys = keys
            confidence = "medium"

        elif _looks_like_html(body):
            is_html = True
            confidence = "low"

    # Any JS/CSS/font file is static
    if any(endpoint.lower().endswith(ext) for ext in (".js", ".css", ".woff", ".png", ".jpg", ".svg", ".ico")):
        is_static = True
        confidence = "high"
        is_json_api = False
        is_html = False

    # Sensitive check
    is_sensitive = _is_sensitive(endpoint)

    return EndpointClassification(
        url=endpoint,
        is_json_api=is_json_api,
        is_html=is_html,
        is_static=is_static,
        is_sensitive=is_sensitive,
        confidence=confidence,
        json_keys=json_keys,
        content_type=ct or None,
    )


async def classify_endpoints(
    session,
    rate_limiter,
) -> list[EndpointClassification]:
    """
    Classify all discovered endpoints to focus testing on actual API surfaces.

    Args:
        session: Session object with .requests from crawl
        rate_limiter: RateLimiter for throttling

    Returns:
        List of EndpointClassification, sorted: sensitive API first, then all JSON APIs
    """
    from pphunter.endpoint_enumerator import DiscoveredEndpoint

    # Start with endpoints discovered by endpoint_enumerator
    discovered: list[EndpointClassification] = []

    requests = getattr(session, "requests", [])
    seen_urls = set()

    for req in requests:
        url = req.get("url", "")
        if url in seen_urls:
            continue
        seen_urls.add(url)

        body = req.get("response_body")
        headers = req.get("headers", {})
        status = req.get("status")

        classification = await _classify_endpoint(
            endpoint=url,
            method=req.get("method", "GET"),
            status_code=status or 0,
            response_body=body,
            response_headers=headers,
            rate_limiter=rate_limiter,
        )
        discovered.append(classification)

    # Sort: sensitive + JSON first, then all JSON, then everything else
    def sort_key(c: EndpointClassification) -> tuple[int, int, int]:
        score = 0
        if c.is_sensitive and c.is_json_api:
            score = 3
        elif c.is_json_api:
            score = 2
        elif c.is_sensitive:
            score = 1
        else:
            score = 0
        conf_score = {"high": 2, "medium": 1, "low": 0}.get(c.confidence, 0)
        return (score, conf_score, 0)

    discovered.sort(key=sort_key, reverse=True)
    return discovered


def filter_api_endpoints(
    classifications: list[EndpointClassification],
) -> list[EndpointClassification]:
    """Return only endpoints classified as JSON API."""
    return [c for c in classifications if c.is_json_api]


def filter_sensitive_endpoints(
    classifications: list[EndpointClassification],
) -> list[EndpointClassification]:
    """Return only sensitive endpoints (API or not)."""
    return [c for c in classifications if c.is_sensitive]
