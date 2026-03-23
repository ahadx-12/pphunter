"""PPHunter — Pre-scan target fingerprinting to configure scan strategy."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx


@dataclass
class TargetProfile:
    """Pre-scan fingerprint of the target."""
    target_type: str = "unknown"   # "spa" | "ssr" | "api" | "static" | "unknown"
    framework: str | None = None   # "next.js" | "nuxt" | "create-react-app" | None
    has_graphql: bool = False
    likely_node_backend: bool = False
    waf_detected: bool = False
    waf_type: str | None = None    # "cloudflare" | "akamai" | "aws_waf" | "generic" | None
    recommended_rate: float = 2.0
    recommended_stealth: bool = False
    json_api_present: bool = False
    auth_required: bool = False
    notes: list[str] = field(default_factory=list)


async def profile_target(target: str, timeout: int = 10000) -> TargetProfile:
    """
    Probe the target and build a fingerprint profile.

    Detection signals:
    - SPA: <div id="root"> or <div id="app"> in response body
    - Framework: __NEXT_DATA__, x-powered-by header, __nuxt global
    - WAF: cf-ray header (Cloudflare), x-amzn-requestid (AWS), 403 on first request
    - GraphQL: POST /graphql with {"query":"{__typename}"} → 200 with {"data":} = found
    - Rate limiting: 5 rapid requests, check for 429 or response time increase > 3x
    """
    profile = TargetProfile()
    profile.notes = []

    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=timeout,
            headers={
                "User-Agent": "Mozilla/5.0 (compatible; PPHunter/1.0)",
            }
        ) as client:
            # Probe the root page
            response = await client.get(target)
            status = response.status_code
            body = response.text
            headers = {k.lower(): v for k, v in response.headers.items()}

            # WAF detection from response headers
            if "cf-ray" in headers or "cf-cache-status" in headers:
                profile.waf_detected = True
                profile.waf_type = "cloudflare"
                profile.recommended_stealth = True
                profile.notes.append(
                    "WAF detected — stealth mode enabled. If 0 scripts captured, "
                    "use --auth cookie with manually captured session."
                )
            elif "x-amzn-requestid" in headers or "x-amz-cf-id" in headers:
                profile.waf_detected = True
                profile.waf_type = "aws_waf"
                profile.notes.append("AWS WAF detected — stealth mode recommended.")
            elif status == 403:
                profile.waf_detected = True
                profile.waf_type = "generic"
                profile.notes.append("403 response — possible WAF or auth required.")

            # Content-type check
            ct = headers.get("content-type", "")
            if "application/json" in ct:
                profile.target_type = "api"
                profile.json_api_present = True

            # Probe for common JSON API paths
            api_paths = ["/api/users", "/api/data", "/api/v1/users"]
            for api_path in api_paths:
                try:
                    api_url = target.rstrip("/") + api_path
                    r = await client.get(api_url, timeout=3.0)
                    if r.status_code == 200 and "application/json" in r.headers.get("content-type", ""):
                        profile.json_api_present = True
                        break
                except Exception:
                    continue

            # SPA detection: root div markers
            if any(tag in body for tag in ['id="root"', 'id="app"', 'data-reactroot', 'data-vueapp']):
                profile.target_type = "spa"
                profile.notes.append("SPA detected — headless stealth enabled.")

            # SSR detection: server-rendered markers
            if profile.target_type == "unknown":
                if any(marker in body for marker in ["__NUXT__", "__NEXT_DATA__", "__VUE__"]):
                    profile.target_type = "ssr"

            # Framework detection
            if "__NEXT_DATA__" in body or "x-nextjs-cache" in headers:
                profile.framework = "next.js"
            elif "__NUXT__" in body:
                profile.framework = "nuxt"
            elif "x-powered-by" in headers:
                powered = headers["x-powered-by"].lower()
                if "express" in powered:
                    profile.likely_node_backend = True

            # 401/403 → auth required
            if status in (401, 403):
                profile.auth_required = True
                profile.notes.append("Auth required — use --auth cookie/bearer/form.")

            # Rate limit probe: 5 rapid requests
            await client.get(target)
            times: list[float] = []
            import time
            for _ in range(5):
                t0 = time.monotonic()
                r = await client.get(target)
                times.append(time.monotonic() - t0)
                if r.status_code == 429:
                    profile.recommended_rate = 0.5
                    profile.notes.append("Rate limiting detected — reduced to 0.5 rps.")
                    break
            else:
                # No 429; check if response time grew >3x
                if len(times) >= 3:
                    avg_first = sum(times[:2]) / 2
                    avg_last = sum(times[-2:]) / 2
                    if avg_last > avg_first * 3:
                        profile.recommended_rate = 1.0
                        profile.notes.append("Response time degradation detected — reduced rate.")

    except httpx.TimeoutException:
        profile.notes.append("Target probe timed out — check connectivity.")
    except Exception as e:
        profile.notes.append(f"Target probe error: {type(e).__name__} — using defaults.")

    # GraphQL probe
    graphql_found = await _probe_graphql(target)
    if graphql_found:
        profile.has_graphql = True
        profile.notes.append("GraphQL endpoint detected — use --graphql for schema recon.")

    return profile


async def _probe_graphql(target: str) -> bool:
    """Probe for GraphQL endpoint at common paths."""
    import json as json_mod
    paths = ["/graphql", "/api/graphql", "/query", "/gql"]
    for path in paths:
        try:
            graphql_url = target.rstrip("/") + path
            async with httpx.AsyncClient(follow_redirects=True, timeout=5.0) as client:
                resp = await client.post(
                    graphql_url,
                    json={"query": "{ __typename }"},
                    headers={"Content-Type": "application/json"},
                )
                if resp.status_code == 200:
                    try:
                        data = resp.json()
                        if isinstance(data, dict) and "data" in data:
                            return True
                    except (json_mod.JSONDecodeError, ValueError, AttributeError):
                        pass
        except Exception:
            continue
    return False
