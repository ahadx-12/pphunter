"""PPHunter — Attack surface enumeration."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass
class InputSurface:
    """A single injection surface."""

    type: str  # "url_param" | "url_hash" | "json_body" | "cookie" | "header" | "postmessage"
    location: str  # the endpoint or page URL
    param_name: str | None
    example_value: str | None
    priority: int  # 1 (highest) to 3 (lowest)


PRIORITY_MAP = {
    "json_body": 1,
    "url_hash": 1,
    "postmessage": 1,
    "url_param": 2,
    "cookie": 3,
    "header": 3,
}


POSTMESSAGE_PATTERNS = [
    r"addEventListener\(['\"]message['\"]",
    r"window\.onmessage\s*=",
    r"self\.onmessage\s*=",
]


def detect_postmessage_surfaces(
    target: str,
    js_contents: dict[str, str],
) -> list[InputSurface]:
    """
    Scan JS bundle content for postMessage handler patterns.

    Args:
        target: Target URL
        js_contents: dict of {script_url: script_source_text}

    Returns:
        InputSurface entries for any postMessage handler found.
    """
    surfaces: list[InputSurface] = []

    for url, content in js_contents.items():
        for pattern in POSTMESSAGE_PATTERNS:
            if re.search(pattern, content):
                surfaces.append(InputSurface(
                    type="postmessage",
                    location=target,
                    param_name=None,
                    example_value=None,
                    priority=PRIORITY_MAP["postmessage"],
                ))
                break  # one surface per script

    return surfaces


def enumerate_surfaces(
    target: str,
    url_params: list[str],
    json_endpoints: list[str],
    observed_hashes: list[str] | None = None,
    cookies: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
) -> list[InputSurface]:
    """
    Enumerate all injection surfaces from session data.

    Args:
        target: Target URL
        url_params: Observed URL query parameter names
        json_endpoints: Endpoints accepting application/json
        observed_hashes: Observed URL hash fragment patterns
        cookies: Dict of cookie name -> value
        headers: Dict of header name -> value

    Returns:
        List of InputSurface sorted by priority (1=highest first)
    """
    surfaces: list[InputSurface] = []

    # JSON body endpoints — highest priority
    for endpoint in json_endpoints:
        surfaces.append(InputSurface(
            type="json_body",
            location=endpoint,
            param_name=None,
            example_value=None,
            priority=PRIORITY_MAP["json_body"],
        ))

    # URL hash fragments — highest priority
    if observed_hashes:
        for h in observed_hashes:
            surfaces.append(InputSurface(
                type="url_hash",
                location=target,
                param_name=h,
                example_value=None,
                priority=PRIORITY_MAP["url_hash"],
            ))

    # URL query parameters — medium priority
    for param in url_params:
        surfaces.append(InputSurface(
            type="url_param",
            location=target,
            param_name=param,
            example_value=None,
            priority=PRIORITY_MAP["url_param"],
        ))

    # Cookies — lowest priority
    if cookies:
        for name, value in cookies.items():
            surfaces.append(InputSurface(
                type="cookie",
                location=target,
                param_name=name,
                example_value=value,
                priority=PRIORITY_MAP["cookie"],
            ))

    # Headers — lowest priority
    if headers:
        for name, value in headers.items():
            surfaces.append(InputSurface(
                type="header",
                location=target,
                param_name=name,
                example_value=value,
                priority=PRIORITY_MAP["header"],
            ))

    # Sort by priority (1=highest first), then by type
    surfaces.sort(key=lambda s: (s.priority, s.type))
    return surfaces
