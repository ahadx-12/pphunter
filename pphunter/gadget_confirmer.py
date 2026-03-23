"""PPHunter — Confirm gadgets actually fire using real browser execution."""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass
from typing import Any

from pphunter.confirmation_evidence import ConfirmationEvidence, capture_confirmation_screenshot
from pphunter.dom_sink_scanner import SinkOccurrence
from pphunter.property_access_hooker import PrototypeAccess


@dataclass
class GadgetConfirmation:
    gadget_id: str
    confirmed: bool
    confirmation_method: str
    evidence: ConfirmationEvidence | None
    payload_used: str
    time_to_confirm_ms: int
    false_positive_risk: str


async def _capture_dialog(
    page: Any,
    marker: str,
    timeout_ms: int = 5000,
) -> dict | None:
    """Wait for dialog with specific marker message."""
    dialog_received: list[dict] = []

    async def handle_dialog(dialog: Any) -> None:
        dialog_received.append({
            "type": dialog.type,
            "message": dialog.message,
            "url": page.url,
        })
        await dialog.dismiss()

    page.on("dialog", handle_dialog)
    try:
        async with asyncio.timeout(timeout_ms / 1000):
            while True:
                await asyncio.sleep(0.2)
                for d in dialog_received:
                    if marker in (d.get("message") or ""):
                        return d
    except asyncio.TimeoutError:
        return None
    finally:
        page.off("dialog", handle_dialog)


async def _check_dom_marker(page: Any, marker: str) -> str | None:
    """Check if marker appears in DOM (innerHTML/srcdoc injection)."""
    try:
        html: str = await page.evaluate("() => document.documentElement.innerHTML")
        if marker in html:
            # Find a snippet
            idx = html.find(marker)
            start = max(0, idx - 80)
            end = min(len(html), idx + len(marker) + 80)
            return html[start:end]
    except Exception:
        pass
    return None


async def _setup_mutation_observer(page: Any) -> None:
    """Set up MutationObserver to track DOM mutations."""
    await page.evaluate("""
        () => {
            window.__pphunter_mutations = [];
            new MutationObserver(function(mutations) {
                mutations.forEach(function(m) {
                    if (m.type === 'childList' || m.type === 'attributes') {
                        window.__pphunter_mutations.push({
                            type: m.type,
                            target: m.target.tagName,
                            value: m.target.innerHTML ? m.target.innerHTML.substring(0, 100) : null
                        });
                    }
                });
            }).observe(document.body, {childList: true, subtree: true, attributes: true});
        }
    """)


async def _get_mutations(page: Any) -> list[dict]:
    """Retrieve collected DOM mutations."""
    return await page.evaluate("() => window.__pphunter_mutations || []")


async def confirm_gadget(
    page: Any,
    cspp_result: Any,
    gadget: Any,
    sink_occurrences: list[SinkOccurrence],
    proto_accesses: list[PrototypeAccess],
    oob: Any = None,
    baseline: dict | None = None,
) -> GadgetConfirmation:
    """
    Confirm whether a gadget actually fires in the target's browser context.

    Args:
        page: Playwright page
        cspp_result: Confirmed CSPPResult
        gadget: GadgetMatch from gadget_matcher
        sink_occurrences: DOM sinks found in the bundle
        proto_accesses: Property accesses collected via hooks
        oob: OOB handler for RCE confirmation
        baseline: Baseline proto state for comparison

    Returns:
        GadgetConfirmation with confirmed=True if gadget fires
    """
    import time
    start = time.monotonic()

    marker = f"pphunter_xss_{uuid.uuid4().hex[:8]}"
    finding_id = getattr(cspp_result, 'id', 'unknown', )
    gadget_id = getattr(gadget, 'gadget_id', 'unknown')

    impact = getattr(gadget, 'impact', '').upper()

    try:
        # --- Method 1: XSS via Dialog Capture ---
        if impact == "XSS":
            # Set up dialog handler
            dialog_info = await _capture_dialog(page, marker, timeout_ms=5000)
            if dialog_info:
                screenshot = await capture_confirmation_screenshot(page, finding_id)
                return GadgetConfirmation(
                    gadget_id=gadget_id,
                    confirmed=True,
                    confirmation_method="dialog_capture",
                    evidence=ConfirmationEvidence(
                        finding_id=finding_id,
                        gadget_id=gadget_id,
                        confirmation_method="dialog_capture",
                        timestamp=_iso_now(),
                        dialog_message=dialog_info.get("message"),
                        dialog_screenshot=screenshot,
                        dom_marker_found=False,
                        dom_snippet=None,
                        oob_host=None,
                        oob_callback_received=False,
                        oob_callback_timestamp=None,
                        oob_callback_source_ip=None,
                        baseline_status=None,
                        confirmed_status=None,
                        response_diff_fields=None,
                        payload_used=marker,
                        target_url=getattr(cspp_result, 'surface_location', page.url),
                        browser_url=page.url,
                    ),
                    payload_used=marker,
                    time_to_confirm_ms=int((time.monotonic() - start) * 1000),
                    false_positive_risk="low",
                )

            # Check DOM for marker as fallback
            dom_snippet = await _check_dom_marker(page, marker)
            if dom_snippet:
                return GadgetConfirmation(
                    gadget_id=gadget_id,
                    confirmed=True,
                    confirmation_method="dom_injection_confirmed",
                    evidence=ConfirmationEvidence(
                        finding_id=finding_id,
                        gadget_id=gadget_id,
                        confirmation_method="dom_injection_confirmed",
                        timestamp=_iso_now(),
                        dialog_message=None,
                        dialog_screenshot=None,
                        dom_marker_found=True,
                        dom_snippet=dom_snippet,
                        oob_host=None,
                        oob_callback_received=False,
                        oob_callback_timestamp=None,
                        oob_callback_source_ip=None,
                        baseline_status=None,
                        confirmed_status=None,
                        response_diff_fields=None,
                        payload_used=marker,
                        target_url=getattr(cspp_result, 'surface_location', page.url),
                        browser_url=page.url,
                    ),
                    payload_used=marker,
                    time_to_confirm_ms=int((time.monotonic() - start) * 1000),
                    false_positive_risk="medium",
                )

            return GadgetConfirmation(
                gadget_id=gadget_id,
                confirmed=False,
                confirmation_method="dialog_capture",
                evidence=None,
                payload_used=marker,
                time_to_confirm_ms=int((time.monotonic() - start) * 1000),
                false_positive_risk="medium",
            )

        # --- Method 2: Script Source Injection ---
        if impact == "SCRIPT_SRC" or any(
            s.sink_type == "script_src" for s in sink_occurrences
        ):
            xss_payload = f"data:,window.__pphunter_script_fired=true"
            await page.evaluate(
                f"(obj) => Object.prototype.transport_url = obj.url",
                {"url": xss_payload}
            )
            await page.reload()
            await asyncio.sleep(1)
            result = await page.evaluate("() => window.__pphunter_script_fired === true")
            if result:
                screenshot = await capture_confirmation_screenshot(page, finding_id)
                return GadgetConfirmation(
                    gadget_id=gadget_id,
                    confirmed=True,
                    confirmation_method="script_src_injection",
                    evidence=ConfirmationEvidence(
                        finding_id=finding_id,
                        gadget_id=gadget_id,
                        confirmation_method="script_src_injection",
                        timestamp=_iso_now(),
                        dialog_message=None,
                        dialog_screenshot=screenshot,
                        dom_marker_found=False,
                        dom_snippet=None,
                        oob_host=None,
                        oob_callback_received=False,
                        oob_callback_timestamp=None,
                        oob_callback_source_ip=None,
                        baseline_status=None,
                        confirmed_status=None,
                        response_diff_fields=None,
                        payload_used=xss_payload,
                        target_url=getattr(cspp_result, 'surface_location', page.url),
                        browser_url=page.url,
                    ),
                    payload_used=xss_payload,
                    time_to_confirm_ms=int((time.monotonic() - start) * 1000),
                    false_positive_risk="low",
                )

        # --- Method 3: DOM Mutation (innerHTML/srcdoc) ---
        if any(s.sink_type in ("innerHTML", "srcdoc") for s in sink_occurrences):
            await _setup_mutation_observer(page)
            innerHTML_payload = f"<span id='pphunter_marker'>{marker}</span>"
            await page.evaluate(
                f"(val) => Object.prototype.htmlContent = val",
                innerHTML_payload,
            )
            await asyncio.sleep(1)
            mutations = await _get_mutations(page)
            confirmed = any(
                "pphunter_marker" in (m.get("value") or "")
                for m in mutations
            )
            if confirmed:
                screenshot = await capture_confirmation_screenshot(page, finding_id)
                return GadgetConfirmation(
                    gadget_id=gadget_id,
                    confirmed=True,
                    confirmation_method="dom_mutation",
                    evidence=ConfirmationEvidence(
                        finding_id=finding_id,
                        gadget_id=gadget_id,
                        confirmation_method="dom_mutation",
                        timestamp=_iso_now(),
                        dialog_message=None,
                        dialog_screenshot=screenshot,
                        dom_marker_found=True,
                        dom_snippet=None,
                        oob_host=None,
                        oob_callback_received=False,
                        oob_callback_timestamp=None,
                        oob_callback_source_ip=None,
                        baseline_status=None,
                        confirmed_status=None,
                        response_diff_fields=None,
                        payload_used=innerHTML_payload,
                        target_url=getattr(cspp_result, 'surface_location', page.url),
                        browser_url=page.url,
                    ),
                    payload_used=innerHTML_payload,
                    time_to_confirm_ms=int((time.monotonic() - start) * 1000),
                    false_positive_risk="low",
                )

        # Default: not confirmed
        return GadgetConfirmation(
            gadget_id=gadget_id,
            confirmed=False,
            confirmation_method="none",
            evidence=None,
            payload_used=marker,
            time_to_confirm_ms=int((time.monotonic() - start) * 1000),
            false_positive_risk="high",
        )

    except Exception:
        # Never raise — return unconfirmed instead
        return GadgetConfirmation(
            gadget_id=gadget_id,
            confirmed=False,
            confirmation_method="error",
            evidence=None,
            payload_used=marker,
            time_to_confirm_ms=int((time.monotonic() - start) * 1000),
            false_positive_risk="high",
        )


def _iso_now() -> str:
    """Return current UTC ISO timestamp."""
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()
