"""PPHunter — DOM-based XSS detection using sink scanner + property access hooks."""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from typing import Any

from pphunter.dom_sink_scanner import SINK_PATTERNS, SINK_TO_GADGET_KEYS, SinkOccurrence, scan_js_for_sinks
from pphunter.property_access_hooker import DANGEROUS_KEYS, INJECT_SCRIPT, PrototypeAccess


# XSS source patterns — where attacker-controlled input enters the DOM
XSS_SOURCE_PATTERNS = [
    (r'location\.search', "URL query parameter"),
    (r'location\.hash', "URL fragment"),
    (r'location\.href', "Full URL"),
    (r'document\.URL', "Document URL"),
    (r'document\.referrer', "Referrer"),
    (r'\.innerHTML\s*=', "innerHTML assignment from dynamic source"),
    (r'\.outerHTML\s*=', "outerHTML assignment"),
    (r'document\.write\s*\(', "document.write"),
    (r'\.insertAdjacentHTML\s*\(', "insertAdjacentHTML"),
    (r'eval\s*\(', "eval of dynamic input"),
    (r'new\s+Function\s*\(', "Function constructor"),
    (r'setTimeout\s*\([^,]+,\s*0\)', "setTimeout with string"),
    (r'postMessage\s*\(', "postMessage receiver"),
]


@dataclass
class XSSSurface:
    url: str
    sink_type: str
    source: str  # what controls the sink
    gadget_keys: list[str]
    confidence: str


@dataclass
class XSSFinding:
    id: str
    surface: XSSSurface
    confirmed: bool
    confirmation_method: str | None
    evidence: str
    severity: str  # "critical" | "high" | "medium"
    payload_used: str | None


@dataclass
class XSSAnalysis:
    surfaces: list[XSSSurface]
    confirmed_findings: list[XSSFinding]
    sink_occurrences: list[SinkOccurrence]
    proto_accesses: list[PrototypeAccess]


async def _confirm_xss_via_dialog(
    page: Any,
    xss_payload: str,
    trigger_fn: str,
    timeout_ms: int = 5000,
) -> bool:
    """Inject XSS payload and wait for a dialog (alert/confirm/prompt)."""
    dialog_received = []

    async def handle_dialog(dialog: Any) -> None:
        dialog_received.append({"type": dialog.type, "message": dialog.message})
        await dialog.dismiss()

    page.on("dialog", handle_dialog)
    try:
        await asyncio.wait_for(
            page.evaluate(f"""
                () => {{
                    {trigger_fn}
                }}
            """),
            timeout=timeout_ms / 1000,
        )
        async with asyncio.timeout(timeout_ms / 1000):
            while True:
                await asyncio.sleep(0.2)
                for d in dialog_received:
                    msg = d.get("message", "")
                    if xss_payload[:20] in msg or "<" in msg:
                        return True
    except (asyncio.TimeoutError, Exception):
        return False
    finally:
        page.off("dialog", handle_dialog)

    return False


async def _confirm_xss_via_dom(
    page: Any,
    marker: str,
    trigger_fn: str,
    timeout_ms: int = 5000,
) -> bool:
    """Check if XSS payload created a DOM element with the marker."""
    try:
        await asyncio.wait_for(
            page.evaluate(f"""
                () => {{
                    {trigger_fn}
                }}
            """),
            timeout=timeout_ms / 1000,
        )
        await asyncio.sleep(1)
        html = await page.evaluate("() => document.documentElement.innerHTML")
        return marker in html
    except (asyncio.TimeoutError, Exception):
        return False


async def _confirm_xss_in_browser(
    page: Any,
    surface: XSSSurface,
    payload: str,
    trigger_script: str,
) -> tuple[bool, str]:
    """
    Try to confirm XSS by injecting payload via the detected source.

    Returns (confirmed, method).
    """
    marker = f"pphunter_xss_{uuid.uuid4().hex[:8]}"

    # Dialog capture method
    confirmed = await _confirm_xss_via_dialog(
        page, payload, trigger_script, timeout_ms=3000,
    )
    if confirmed:
        return True, "dialog_capture"

    # DOM marker check
    confirmed = await _confirm_xss_via_dom(
        page, marker, trigger_script, timeout_ms=3000,
    )
    if confirmed:
        return True, "dom_marker"

    return False, ""


async def detect_dom_xss(
    page: Any,
    js_contents: dict[str, str],
    session,
    smoke_mode: bool = False,
) -> XSSAnalysis:
    """
    Full DOM XSS detection pipeline:
    1. Scan JS for dangerous sink occurrences
    2. Correlate with prototype property accesses (gadget viability)
    3. Confirm via Playwright execution

    Args:
        page: Playwright page
        js_contents: dict of script_url -> source
        session: Session object for URL/hash params
        smoke_mode: If True, skip confirmation (passive scan only)

    Returns:
        XSSAnalysis with surfaces and confirmed findings
    """
    surfaces: list[XSSSurface] = []
    findings: list[XSSFinding] = []

    # Step 1: Scan all JS for dangerous sinks
    sink_occurrences = scan_js_for_sinks(js_contents)

    # Step 2: Identify XSS surfaces — sinks with known source patterns
    for sink in sink_occurrences:
        if sink.sink_type not in ("innerHTML", "srcdoc", "onerror", "eval",
                                    "document_write", "insertAdjacentHTML"):
            continue

        # Check if any XSS source patterns are near this sink in the same script
        script_content = js_contents.get(sink.source_url, "")
        for pattern, source_name in XSS_SOURCE_PATTERNS:
            import re
            if re.search(pattern, script_content):
                surfaces.append(XSSSurface(
                    url=sink.source_url,
                    sink_type=sink.sink_type,
                    source=source_name,
                    gadget_keys=sink.gadget_keys,
                    confidence=sink.confidence,
                ))
                break

    # Step 3: If smoke mode, return without confirmation
    if smoke_mode or not surfaces:
        return XSSAnalysis(
            surfaces=surfaces,
            confirmed_findings=[],
            sink_occurrences=sink_occurrences,
            proto_accesses=[],
        )

    # Step 4: Confirm each surface via Playwright
    url_hash = getattr(session, "url_params", [])
    url_params = list(url_hash) if url_hash else []

    standard_payloads = [
        "<img src=x onerror=alert(document.domain)>",
        "<svg onload=alert(document.domain)>",
        "<script>alert(document.domain)</script>",
        "javascript:alert(document.domain)",
    ]

    for surface in surfaces:
        for payload in standard_payloads:
            # Build trigger script based on sink type and source
            trigger = _build_trigger(surface, payload, url_params)
            if not trigger:
                continue

            try:
                confirmed, method = await _confirm_xss_in_browser(
                    page, surface, payload, trigger,
                )
                if confirmed:
                    findings.append(XSSFinding(
                        id=f"XSS-{len(findings) + 1:03d}",
                        surface=surface,
                        confirmed=True,
                        confirmation_method=method,
                        evidence=f"Payload executed via {surface.sink_type}",
                        severity="high",
                        payload_used=payload,
                    ))
                    break  # One confirmation is enough per surface
            except Exception:
                continue

    return XSSAnalysis(
        surfaces=surfaces,
        confirmed_findings=findings,
        sink_occurrences=sink_occurrences,
        proto_accesses=[],
    )


def _build_trigger(surface: XSSSurface, payload: str, url_params: list[str]) -> str | None:
    """
    Build a JS snippet that injects the XSS payload via the detected source.
    """
    if surface.sink_type == "innerHTML":
        if surface.source == "URL query parameter":
            # Simulate URL param injection
            return f"Object.prototype.innerHTML = '{payload}';"
        return f"Object.prototype.innerHTML = '{payload}';"

    if surface.sink_type == "onerror":
        return f"Object.prototype.onerror = function(){{alert('{payload}')}};"

    if surface.sink_type == "eval":
        if surface.source == "URL query parameter":
            return f"Object.prototype.sourceURL = '{payload}'; eval('{payload}');"
        return f"eval('{payload}');"

    if surface.sink_type == "script_src":
        return f"Object.prototype.src = 'data:text/html,<script>alert(document.domain)</script>';"

    if surface.sink_type == "document_write":
        return f"Object.prototype.innerHTML = '{payload}';"

    return None
