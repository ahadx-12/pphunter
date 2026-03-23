"""PPHunter — WAF bypass validator.

Sends mutated requests, determines if the WAF blocked or bypassed,
and provides evidence for bypass confirmation.
"""

from __future__ import annotations

import asyncio
import random
import time
from dataclasses import dataclass

import httpx

from pphunter.structural_mutator import MutatedRequest
from pphunter.waf_fingerprinter import WAFProfile


# Block detection signals per WAF vendor
BLOCK_SIGNALS: dict[str, dict[str, Any]] = {
    "cloudflare": {
        "status_codes": [403, 503],
        "body_patterns": ["Ray ID", "Attention Required", "cf-ray", "cf-mitigated", "Cloudflare"],
        "header_patterns": {"cf-mitigated": "challenge"},
    },
    "akamai": {
        "status_codes": [403, 406],
        "body_patterns": ["Access Denied", "Reference #", "AkamaiGHost"],
        "header_patterns": {},
    },
    "aws_waf": {
        "status_codes": [403],
        "body_patterns": ["AWS WAF could not forward", "Request blocked", "aws-waf", "AmazonCloudFront"],
        "header_patterns": {"x-amzn-requestid": ""},
    },
    "azure_waf": {
        "status_codes": [403, 406],
        "body_patterns": ["Microsoft-Azure-Application-Gateway", "Azure WAF", "Reference ID"],
        "header_patterns": {},
    },
    "google_cloud_armor": {
        "status_codes": [403],
        "body_patterns": ["Your client does not have permission", "Google Cloud Armor", "cloud_armor"],
        "header_patterns": {},
    },
    "modsecurity": {
        "status_codes": [403, 406],
        "body_patterns": ["ModSecurity", "Mod_Security", "NOYB", "mod_security"],
        "header_patterns": {"x-modsecurity-action": ""},
    },
    "imperva": {
        "status_codes": [403, 406],
        "body_patterns": ["Incapsula", "_Incapsula_Resource", "incap_ses", "visid_incap"],
        "header_patterns": {},
    },
    "f5_big_ip": {
        "status_codes": [403],
        "body_patterns": ["The requested URL was rejected", "F5", "BIG-IP", "x-waf-status"],
        "header_patterns": {},
    },
    "generic": {
        "status_codes": [403, 406, 429, 503],
        "body_patterns": [
            "blocked", "forbidden", "access denied",
            "security violation", "malicious", "attack", "waf"
        ],
        "header_patterns": {},
    },
}


def is_blocked(response: httpx.Response, waf_vendor: str | None) -> bool:
    """
    Determine if the response indicates the WAF blocked the request.

    Args:
        response: The HTTP response from the target
        waf_vendor: Detected WAF vendor string

    Returns:
        True if blocked, False if the request got through
    """
    signals = BLOCK_SIGNALS.get(waf_vendor or "generic", BLOCK_SIGNALS["generic"])

    # Status code check
    if response.status_code in signals["status_codes"]:
        return True

    # Body pattern check
    body_lower = response.text.lower()
    for pattern in signals.get("body_patterns", []):
        if pattern.lower() in body_lower:
            return True

    # Header pattern check
    for header_key, header_val in signals.get("header_patterns", {}).items():
        if header_key.lower() in {k.lower() for k in response.headers}:
            if header_val == "" or header_val.lower() in str(response.headers.get(header_key, "")).lower():
                return True

    return False


def is_bypassed(response: httpx.Response, baseline_response: httpx.Response | None) -> tuple[bool, str]:
    """
    Determine if the response indicates the bypass succeeded.

    Compares the response to a known-clean baseline. If the response looks
    similar to baseline (not a block page), the WAF likely let it through.

    Args:
        response: The HTTP response from the bypass attempt
        baseline_response: A known-clean baseline response (if available)

    Returns:
        (bypassed: bool, evidence: str)
    """
    # Same status as baseline = WAF didn't block us
    if baseline_response and response.status_code == baseline_response.status_code:
        return True, f"status_match: {response.status_code}"

    # Success status codes mean we got through
    if response.status_code in [200, 201, 204]:
        return True, f"success_status: {response.status_code}"

    # If we didn't get a block response and the status isn't a known block code
    if response.status_code not in [403, 406, 429, 503]:
        return True, f"non_block_status: {response.status_code}"

    return False, f"unexpected_status: {response.status_code}"


@dataclass
class BypassResult:
    """Result of a single bypass attempt."""
    strategy_id: str
    strategy_name: str
    bypassed: bool
    blocked: bool
    request_sent: MutatedRequest
    response_status: int
    response_body_preview: str
    bypass_evidence: str
    time_ms: int


class BypassValidator:
    """
    Validates whether a structural mutation successfully bypassed the WAF.
    Sends the mutated request and compares the response against block signals.
    """

    async def validate(
        self,
        mutation: MutatedRequest,
        endpoint: str,
        waf_profile: WAFProfile,
        client: httpx.AsyncClient,
        rate_limiter,
        baseline_response: httpx.Response | None = None,
    ) -> BypassResult:
        """
        Send a single mutated request and determine if the WAF was bypassed.

        Args:
            mutation: The MutatedRequest to send
            endpoint: Target URL (overrides mutation.url)
            waf_profile: WAF profile for block detection
            client: httpx AsyncClient
            rate_limiter: Rate limiter
            baseline_response: Known-clean baseline response (optional)

        Returns:
            BypassResult with bypass/block determination and evidence
        """
        start = time.monotonic()
        waf_vendor = waf_profile.waf_vendor

        # Prepare request kwargs
        kwargs: dict[str, Any] = {
            "url": endpoint or mutation.url,
            "headers": dict(mutation.headers),
            "timeout": 10.0,
        }

        method = mutation.method.upper()
        if method == "POST":
            kwargs["content"] = mutation.body
        elif method == "GET":
            pass  # No body for GET

        try:
            await rate_limiter.acquire()
            req_method = getattr(client, method.lower())
            response = await req_method(**kwargs)
            await rate_limiter.release()
        except httpx.RequestError as e:
            await rate_limiter.release()
            return BypassResult(
                strategy_id=mutation.strategy_id,
                strategy_name=mutation.strategy_name,
                bypassed=False,
                blocked=True,
                request_sent=mutation,
                response_status=0,
                response_body_preview=f"request_error: {str(e)}",
                bypass_evidence="request_failed",
                time_ms=int((time.monotonic() - start) * 1000),
            )

        time_ms = int((time.monotonic() - start) * 1000)
        blocked = is_blocked(response, waf_vendor)
        bypassed, evidence = is_bypassed(response, baseline_response)

        return BypassResult(
            strategy_id=mutation.strategy_id,
            strategy_name=mutation.strategy_name,
            bypassed=bypassed,
            blocked=blocked,
            request_sent=mutation,
            response_status=response.status_code,
            response_body_preview=response.text[:200],
            bypass_evidence=evidence,
            time_ms=time_ms,
        )


async def find_working_bypass(
    mutations: list[MutatedRequest],
    endpoint: str,
    waf_profile: WAFProfile,
    client: httpx.AsyncClient,
    rate_limiter,
    max_attempts: int = 6,
    baseline_response: httpx.Response | None = None,
) -> BypassResult | None:
    """
    Try mutations in order until one successfully bypasses the WAF.

    Args:
        mutations: Pre-ranked list of MutatedRequests (from BypassSelector)
        endpoint: Target URL
        waf_profile: WAF profile
        client: httpx AsyncClient
        rate_limiter: Rate limiter
        max_attempts: Maximum strategies to try (default 6)
        baseline_response: Known-clean baseline response

    Returns:
        BypassResult for the first working bypass, or None if all blocked
    """
    validator = BypassValidator()

    for mutation in mutations[:max_attempts]:
        result = await validator.validate(
            mutation, endpoint, waf_profile, client, rate_limiter, baseline_response
        )
        if result.bypassed and not result.blocked:
            return result
        # Small delay between attempts to avoid triggering rate-based rules
        await asyncio.sleep(0.5 + random.uniform(0, 0.5))

    return None  # all strategies blocked
