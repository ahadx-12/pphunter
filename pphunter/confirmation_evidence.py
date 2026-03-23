"""PPHunter — Confirmation evidence: screenshots, dialog captures, OOB timestamps."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class ConfirmationEvidence:
    finding_id: str
    gadget_id: str
    confirmation_method: str
    timestamp: str

    # XSS evidence
    dialog_message: str | None = None
    dialog_screenshot: bytes | None = None

    # DOM evidence
    dom_marker_found: bool = False
    dom_snippet: str | None = None

    # OOB evidence
    oob_host: str | None = None
    oob_callback_received: bool = False
    oob_callback_timestamp: str | None = None
    oob_callback_source_ip: str | None = None

    # Response evidence (for AUTHBYPASS)
    baseline_status: int | None = None
    confirmed_status: int | None = None
    response_diff_fields: list[str] | None = None

    # Metadata
    payload_used: str = ""
    target_url: str = ""
    browser_url: str = ""

    def to_dict(self) -> dict:
        """Serialize evidence to dict (screenshots excluded from JSON)."""
        return {
            "finding_id": self.finding_id,
            "gadget_id": self.gadget_id,
            "confirmation_method": self.confirmation_method,
            "timestamp": self.timestamp,
            "dialog_message": self.dialog_message,
            "dialog_screenshot_present": self.dialog_screenshot is not None,
            "dom_marker_found": self.dom_marker_found,
            "dom_snippet": self.dom_snippet,
            "oob_host": self.oob_host,
            "oob_callback_received": self.oob_callback_received,
            "oob_callback_timestamp": self.oob_callback_timestamp,
            "oob_callback_source_ip": self.oob_callback_source_ip,
            "baseline_status": self.baseline_status,
            "confirmed_status": self.confirmed_status,
            "response_diff_fields": self.response_diff_fields,
            "payload_used": self.payload_used,
            "target_url": self.target_url,
            "browser_url": self.browser_url,
        }


async def capture_confirmation_screenshot(
    page: Any,
    finding_id: str,
) -> bytes | None:
    """
    Capture a viewport screenshot of the browser at confirmation time.

    Uses clip={"x": 0, "y": 0, "width": 1280, "height": 720} to capture
    viewport only — never full page (may contain sensitive data).
    """
    try:
        screenshot = await page.screenshot(
            type="png",
            full_page=False,
            clip={"x": 0, "y": 0, "width": 1280, "height": 720},
        )
        return screenshot
    except Exception:
        return None


def now_iso() -> str:
    """Return current UTC ISO timestamp."""
    return datetime.now(timezone.utc).isoformat()
