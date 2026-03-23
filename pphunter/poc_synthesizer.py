"""PPHunter — Submission-ready PoC generation per gadget chain."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pphunter.cspp_detector import CSPPResult
from pphunter.sspp_detector import SSPPResult
from pphunter.gadget_matcher import GadgetMatch
from pphunter.input_surface import InputSurface
from pphunter.waf_encoder import WAFEncoder, EncodedPayload


# CVSS severity thresholds
CVSS_CRITICAL = 9.0
CVSS_HIGH = 7.0
CVSS_MEDIUM = 4.0

# Hardcoded CVSS vectors per impact type
CVSS_VECTORS = {
    "RCE": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "XSS": "AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
    "AUTHBYPASS": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "DOS": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
}


def _cvss_to_severity(cvss: float) -> str:
    """Map a CVSS score to a severity label."""
    if cvss >= CVSS_CRITICAL:
        return "CRITICAL"
    elif cvss >= CVSS_HIGH:
        return "HIGH"
    elif cvss >= CVSS_MEDIUM:
        return "MEDIUM"
    return "LOW"


def _fill_template(template: str, gadget: GadgetMatch, target: str) -> str:
    """Fill template placeholders with safe PoC defaults."""
    filled = template
    filled = filled.replace("{XSS_PAYLOAD}", "alert(document.domain)")
    filled = filled.replace("{CMD}", "id")
    filled = filled.replace("{OOB_HOST}", "YOUR_OOB_HOST_HERE")
    return filled


def _build_curl(target: str, payload: str, method: str = "POST", content_type: str = "application/json") -> str:
    """Build a curl command for the given target and payload."""
    return (
        f"curl -s -X {method} '{target}' "
        f"-H 'Content-Type: {content_type}' "
        f"-d '{payload}'"
    )


def _build_browser_url(target: str, surface: InputSurface, payload: str) -> str | None:
    """Build a browser URL for CSPP PoC demonstration."""
    if surface.type == "url_hash":
        return f"{target}#{payload}"
    elif surface.type == "url_param":
        return f"{target}?{payload}"
    return None


@dataclass
class PoCPackage:
    """A submission-ready PoC package for a confirmed finding."""

    finding_id: str
    finding_type: str  # "cspp" | "sspp"
    gadget: GadgetMatch
    target: str
    poc_payload: str
    poc_curl: str
    poc_browser_url: str | None
    waf_encoded_variants: list[EncodedPayload]
    cvss_estimate: float
    cvss_vector: str
    severity: str
    description: str


def synthesize(
    findings: list[CSPPResult | SSPPResult],
    gadgets: list[GadgetMatch],
    target: str,
    encoder: WAFEncoder,
) -> list[PoCPackage]:
    """
    Generate submission-ready PoC packages for confirmed findings.

    Args:
        findings: Confirmed CSPP or SSPP results
        gadgets: Matched gadget chains from gadget_matcher
        target: Target URL
        encoder: WAFEncoder instance for generating encoded variants

    Returns:
        List of PoCPackage, one per (finding, gadget) pair
    """
    packages: list[PoCPackage] = []
    finding_counter = {"cspp": 0, "sspp": 0}

    for finding in findings:
        if not finding.confirmed:
            continue

        # Determine finding type
        if isinstance(finding, CSPPResult):
            finding_type = "cspp"
            surface = finding.surface
        else:
            finding_type = "sspp"
            surface = None

        finding_counter[finding_type] += 1
        finding_id = f"{finding_type.upper()}-{finding_counter[finding_type]:03d}"

        # Find matching gadgets
        for gadget in gadgets:
            # Gadgets are already filtered by match_gadgets, so include all

            # Fill the template
            filled_payload = _fill_template(gadget.payload_template, gadget, target)

            # Build curl command
            curl_cmd = _build_curl(target, filled_payload)

            # Build browser URL for CSPP
            browser_url: str | None = None
            if isinstance(finding, CSPPResult) and surface:
                browser_url = _build_browser_url(target, surface, filled_payload)

            # Generate WAF encoded variants
            payload_dict = {"__proto__": {"pphunter_test": "1"}}
            try:
                encoded = encoder.encode_all(payload_dict)
            except Exception:
                encoded = []

            # CVSS vector
            cvss_vector = CVSS_VECTORS.get(gadget.impact, CVSS_VECTORS["DOS"])
            severity = _cvss_to_severity(gadget.cvss)

            # Description
            description = (
                f"{gadget.impact} via prototype pollution in {gadget.library} "
                f"(affected: {gadget.version_matched}). "
                f"Confirmed via {getattr(finding, 'technique_used', 'unknown')} technique. "
                f"Gadget chain: {gadget.gadget_id} → {gadget.sink_function}."
            )

            packages.append(PoCPackage(
                finding_id=finding_id,
                finding_type=finding_type,
                gadget=gadget,
                target=target,
                poc_payload=filled_payload,
                poc_curl=curl_cmd,
                poc_browser_url=browser_url,
                waf_encoded_variants=encoded,
                cvss_estimate=gadget.cvss,
                cvss_vector=cvss_vector,
                severity=severity,
                description=description,
            ))

    return packages
