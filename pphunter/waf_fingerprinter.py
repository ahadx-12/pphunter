"""PPHunter — WAF and backend framework fingerprinting via HTTP response analysis."""

from __future__ import annotations

import httpx
import re
from dataclasses import dataclass, field
from typing import Any


WAF_SIGNATURES: dict[str, dict[str, Any]] = {
    "cloudflare": {
        "headers": ["cf-ray", "cf-cache-status", "cf-request-id"],
        "server_values": ["cloudflare"],
        "block_page_patterns": ["Attention Required", "Ray ID", "Cloudflare"],
        "cookie_names": ["__cflb", "__cfduid", "cf_clearance"],
    },
    "akamai": {
        "headers": ["x-akamai-request-id", "x-check-cacheable"],
        "server_values": ["AkamaiGHost"],
        "block_page_patterns": ["Access Denied", "Reference #"],
    },
    "aws_waf": {
        "headers": ["x-amzn-requestid", "x-amz-cf-id", "x-amzn-trace-id"],
        "block_page_patterns": ["AWS WAF could not forward"],
        "status_on_block": 403,
    },
    "azure_waf": {
        "headers": ["x-ms-request-id", "x-azure-ref"],
        "block_page_patterns": ["Microsoft-Azure-Application-Gateway"],
    },
    "google_cloud_armor": {
        "headers": ["x-cloud-trace-context"],
        "block_page_patterns": ["Your client does not have permission"],
    },
    "modsecurity": {
        "block_page_patterns": ["ModSecurity", "Mod_Security", "NOYB"],
        "status_on_block": 403,
        "headers": ["x-modsecurity-action"],
    },
    "imperva": {
        "headers": ["x-iinfo", "x-cdn"],
        "block_page_patterns": ["Incapsula incident", "_Incapsula_Resource"],
        "cookie_names": ["incap_ses", "visid_incap"],
    },
    "f5_big_ip": {
        "headers": ["x-waf-status", "x-cnection"],
        "block_page_patterns": ["The requested URL was rejected", "F5"],
        "cookie_names": ["TS", "BIGipServer"],
    },
}

FRAMEWORK_SIGNATURES: dict[str, dict[str, Any]] = {
    "express": {
        "headers": {"x-powered-by": "express"},
        "error_patterns": ["Cannot GET", "Cannot POST", "at router.handle"],
    },
    "flask": {
        "headers": {"server": "werkzeug"},
        "error_patterns": ["werkzeug", "Flask"],
    },
    "laravel": {
        "headers": {"x-powered-by": "php"},
        "error_patterns": ["Laravel", "Illuminate\\"],
        "cookie_names": ["laravel_session", "XSRF-TOKEN"],
    },
    "fastapi": {
        "headers": {"server": "uvicorn"},
        "error_patterns": ["FastAPI", "pydantic"],
    },
    "spring_boot": {
        "headers": {"x-application-context": None},
        "error_patterns": ["Whitelabel Error Page", "Spring"],
    },
    "django": {
        "headers": {"x-content-type-options": "nosniff"},
        "error_patterns": ["Django", "WSGI"],
        "cookie_names": ["csrftoken", "sessionid"],
    },
    "rails": {
        "headers": {"x-powered-by": "phusion passenger"},
        "error_patterns": ["ActionController", "Rails"],
        "cookie_names": ["_session_id"],
    },
    "gin": {
        "error_patterns": ["gin-gonic", "github.com/gin-gonic"],
    },
}


@dataclass
class WAFProfile:
    waf_vendor: str | None
    backend_framework: str | None
    waf_confidence: str
    framework_confidence: str
    detection_signals: list[str] = field(default_factory=list)
    recommended_bypass_category: str = "json_structural"
    content_types_accepted: list[str] = field(default_factory=list)


def _detect_waf_from_response(response: httpx.Response) -> tuple[str | None, str, list[str]]:
    """
    Analyze response headers and body to identify WAF vendor.
    Returns (waf_vendor, confidence, signals).
    """
    headers = dict(response.headers)
    header_str = str(headers).lower()
    body = response.text.lower()
    status = response.status_code
    signals: list[str] = []

    for vendor, sigs in WAF_SIGNATURES.items():
        hits = 0

        # Header hits
        for hdr in sigs.get("headers", []):
            if hdr.lower() in header_str:
                signals.append(f"header:{hdr}")
                hits += 1

        # Server value hits
        server = headers.get("server", "").lower()
        for val in sigs.get("server_values", []):
            if val.lower() in server:
                signals.append(f"server:{val}")
                hits += 1

        # Cookie hits
        cookie_str = headers.get("set-cookie", "").lower()
        for name in sigs.get("cookie_names", []):
            if name.lower() in cookie_str:
                signals.append(f"cookie:{name}")
                hits += 1

        # Block page pattern hits (only if status is blocking)
        if status in (403, 406, 429, 503):
            for pat in sigs.get("block_page_patterns", []):
                if pat.lower() in body:
                    signals.append(f"block_page:{pat}")
                    hits += 1

        if hits >= 1:
            confidence = "high" if hits >= 2 else "medium"
            return vendor, confidence, signals[:5]

    return None, "low", []


def _detect_framework_from_response(response: httpx.Response) -> tuple[str | None, str, list[str]]:
    """
    Analyze response headers and body to identify backend framework.
    Returns (framework, confidence, signals).
    """
    headers = dict(response.headers)
    header_str = str(headers).lower()
    body = response.text
    signals: list[str] = []

    for framework, sigs in FRAMEWORK_SIGNATURES.items():
        hits = 0

        # Header value matching
        for hdr_name, expected_val in sigs.get("headers", {}).items():
            actual = headers.get(hdr_name, "").lower()
            if expected_val is None:
                # Header must exist
                if hdr_name.lower() in header_str:
                    signals.append(f"header:{hdr_name}")
                    hits += 1
            elif expected_val.lower() in actual:
                signals.append(f"header:{hdr_name}={expected_val}")
                hits += 1

        # Cookie hits
        cookie_str = headers.get("set-cookie", "").lower()
        for name in sigs.get("cookie_names", []):
            if name.lower() in cookie_str:
                signals.append(f"cookie:{name}")
                hits += 1

        # Error pattern hits
        for pat in sigs.get("error_patterns", []):
            if pat.lower() in body.lower():
                signals.append(f"error:{pat}")
                hits += 1

        if hits >= 1:
            confidence = "high" if hits >= 2 else "medium"
            return framework, confidence, signals[:5]

    return None, "low", []


def _recommend_bypass_category(waf_vendor: str | None) -> str:
    """Map WAF vendor to recommended primary bypass category."""
    mapping = {
        "cloudflare": "multipart_boundary",
        "akamai": "multipart_boundary",
        "aws_waf": "json_structural",
        "azure_waf": "multipart_boundary",
        "google_cloud_armor": "json_structural",
        "modsecurity": "encoding_evasion",
        "imperva": "multipart_boundary",
        "f5_big_ip": "json_structural",
    }
    return mapping.get(waf_vendor or "", "json_structural")


async def probe_content_type_acceptance(
    endpoint: str,
    client: httpx.AsyncClient,
    rate_limiter,
) -> list[str]:
    """
    Send innocuous probes with different content types.
    Returns list of accepted content types.
    Probe payload: {"probe": "pphunter_ct_probe"} — benign, no attack content.
    """
    accepted = []
    probes = [
        ("application/json", '{"probe": "pphunter_ct_probe"}'),
        ("multipart/form-data", None),
        ("application/xml", "<probe>pphunter_ct_probe</probe>"),
        ("application/x-www-form-urlencoded", "probe=pphunter_ct_probe"),
        ("text/plain", "probe=pphunter_ct_probe"),
    ]
    for content_type, body in probes:
        try:
            await rate_limiter.acquire()
            kwargs: dict[str, Any] = {"timeout": 5.0}
            if body is not None:
                kwargs["content"] = body
                kwargs["headers"] = {"Content-Type": content_type}
            else:
                # Multipart — generate minimal body
                boundary = "pphunter-boundary-" + "x" * 8
                multipart_body = (
                    f"--{boundary}\r\n"
                    f'Content-Disposition: form-data; name="probe"\r\n\r\n'
                    f"pphunter_ct_probe\r\n--{boundary}--"
                )
                kwargs["content"] = multipart_body.encode()
                kwargs["headers"] = {"Content-Type": f"multipart/form-data; boundary={boundary}"}

            response = await client.post(endpoint, **kwargs)
            await rate_limiter.release()

            if response.status_code != 415:
                accepted.append(content_type)
        except httpx.RequestError:
            await rate_limiter.release()
            pass

    return accepted


class WAFFingerprinter:
    def __init__(self) -> None:
        self._cached_profile: dict[str, WAFProfile] = {}

    async def fingerprint(
        self,
        target: str,
        client: httpx.AsyncClient,
        rate_limiter,
    ) -> WAFProfile:
        """
        Perform full WAF + framework fingerprinting against a target.
        Makes minimal probe requests (1-3) to determine protections.
        """
        # Check cache
        if target in self._cached_profile:
            return self._cached_profile[target]

        signals: list[str] = []

        # Step 1: Send a clean probe to get baseline and detect WAF/framework
        try:
            await rate_limiter.acquire()
            response = await client.get(target, timeout=10.0)
            await rate_limiter.release()
        except httpx.RequestError:
            await rate_limiter.release()
            return WAFProfile(
                waf_vendor=None,
                backend_framework=None,
                waf_confidence="low",
                framework_confidence="low",
                detection_signals=["probe_failed"],
            )

        # Detect WAF
        waf_vendor, waf_confidence, waf_signals = _detect_waf_from_response(response)
        signals.extend(waf_signals)

        # Detect framework
        framework, fw_confidence, fw_signals = _detect_framework_from_response(response)
        signals.extend(fw_signals)

        # Step 2: Probe content-type acceptance
        # Find a good endpoint to probe (try /api, /, /endpoint from target)
        endpoints_to_try = [
            target.rstrip("/") + "/api",
            target,
        ]
        content_types: list[str] = []
        for ep in endpoints_to_try:
            try:
                content_types = await probe_content_type_acceptance(ep, client, rate_limiter)
                if content_types:
                    break
            except Exception:
                continue

        recommended = _recommend_bypass_category(waf_vendor)

        profile = WAFProfile(
            waf_vendor=waf_vendor,
            backend_framework=framework,
            waf_confidence=waf_confidence,
            framework_confidence=fw_confidence,
            detection_signals=signals[:8],
            recommended_bypass_category=recommended,
            content_types_accepted=content_types,
        )

        self._cached_profile[target] = profile
        return profile

    def get_cached(self, target: str) -> WAFProfile | None:
        return self._cached_profile.get(target)
