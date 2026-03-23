"""PPHunter — Client-side prototype pollution detection via heap diff."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from playwright.async_api import Page

from pphunter.input_surface import InputSurface


# Payload tiers derived from research
# __PP_VAL__ is replaced with the actual payload value during injection
PAYLOAD_TIERS = {
    "tier1_canonical": [
        "__proto__[pphunter_test]=__PP_VAL__",
        "constructor[prototype][pphunter_test]=__PP_VAL__",
    ],
    "tier2_encoded": [
        "%5F%5Fproto%5F%5F[pphunter_test]=__PP_VAL__",
        "__proto__[pphunter_test]=__PP_VAL__&constructor[prototype][pphunter_test]=__PP_VAL__",
    ],
    "tier3_json": [
        '{"__proto__": {"pphunter_test": __PP_VAL__}}',
        '{"constructor": {"prototype": {"pphunter_test": __PP_VAL__}}}',
    ],
    "tier4_depth": [
        "__proto__.__proto__[pphunter_test]=__PP_VAL__",
    ],
}


# postMessage uses JSON payloads
POSTMESSAGE_PAYLOADS = [
    '{"__proto__": {"pphunter_test": "__PP_VAL__"}}',
]


@dataclass
class CSPPResult:
    """Result of a client-side PP detection attempt."""

    confirmed: bool
    surface: InputSurface
    payload_used: str
    polluted_keys: list[str]
    tier_used: str


async def _heap_snapshot(page: Page) -> dict[str, str]:
    """Take a snapshot of Object.prototype keys and their types."""
    return await page.evaluate("""
        () => {
            const keys = Object.getOwnPropertyNames(Object.prototype);
            const snap = {};
            keys.forEach(k => { snap[k] = typeof Object.prototype[k]; });
            return snap;
        }
    """)


def _diff_keys(baseline: dict[str, Any], post: dict[str, Any]) -> list[str]:
    """Return keys present in post but not in baseline."""
    return [k for k in post if k not in baseline]


async def _inject_payload(page: Page, surface: InputSurface, payload: str) -> None:
    """Inject a payload into the given surface."""
    if surface.type == "url_param":
        # Navigate with the param set to payload
        from urllib.parse import urlparse, parse_qs, urlencode
        parsed = urlparse(surface.location)
        params = parse_qs(parsed.query)
        param_name = surface.param_name or "__proto__"
        params[param_name] = [payload]
        new_query = urlencode(params, doseq=True)
        new_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{new_query}{parsed.fragment or ''}"
        await page.goto(new_url, wait_until="networkidle")

    elif surface.type == "url_hash":
        # Navigate with hash set to payload
        new_url = f"{surface.location}#{payload}"
        await page.goto(new_url, wait_until="networkidle")

    elif surface.type == "postmessage":
        # Inject via window.postMessage — send the raw JSON string so that
        # __proto__ is preserved as a property key (not the object's prototype)
        payload_str = json.dumps({"__proto__": {"pphunter_test": payload}})
        await page.evaluate(f"window.postMessage({json.dumps(payload_str)}, '*')")
        await page.wait_for_timeout(500)

    elif surface.type == "json_body":
        # For JSON body, we'd need request interception
        # This is a simplified version — full impl would intercept the request
        pass


async def detect_cspp(
    page: Page,
    surface: InputSurface,
    payloads: list[str],
    baseline: dict[str, Any],
) -> list[CSPPResult]:
    """
    Detect client-side prototype pollution via heap diff.

    Args:
        page: Playwright page
        surface: The injection surface to test
        payloads: List of payloads to try
        baseline: Object.prototype baseline snapshot from crawler

    Returns:
        List of CSPPResult — one per payload tried
    """
    results: list[CSPPResult] = []

    for tier_name, tier_payloads in PAYLOAD_TIERS.items():
        for base_payload in tier_payloads:
            for payload in payloads:
                # Build full payload combining tier pattern with target payload
                full_payload = base_payload.replace("__PP_VAL__", payload)

                # Reload page to clean state (critical — CSPP persists until reload)
                await page.reload(wait_until="networkidle")

                # Inject the payload
                await _inject_payload(page, surface, full_payload)

                # Wait for network to settle
                await page.wait_for_load_state("networkidle")

                # Take post-injection heap snapshot
                post_snapshot = await _heap_snapshot(page)

                # Diff against baseline
                new_keys = _diff_keys(baseline, post_snapshot)

                if new_keys:
                    results.append(CSPPResult(
                        confirmed=True,
                        surface=surface,
                        payload_used=full_payload,
                        polluted_keys=new_keys,
                        tier_used=tier_name,
                    ))

    return results
