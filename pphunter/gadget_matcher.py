"""PPHunter — Gadget database lookup and version matching."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any

import semver

from pphunter.js_analyzer import LibraryResult


GADGET_DB_PATH = os.path.join(os.path.dirname(__file__), "gadget_db.json")


@dataclass
class GadgetMatch:
    """A matched gadget from the database."""

    gadget_id: str
    library: str
    version_matched: str
    impact: str  # "XSS" | "RCE" | "AUTHBYPASS" | "DOS"
    cvss: float
    cve: str | None
    payload_template: str
    sink_function: str
    confidence: str  # "high" | "medium" | "low"


def _load_db() -> dict[str, Any]:
    """Load the gadget database from JSON file."""
    with open(GADGET_DB_PATH, "r") as f:
        return json.load(f)


def _version_matches(affected_versions: str, lib_version: str) -> bool:
    """
    Check if a library version matches an affected_versions range.

    Handles:
    - Wildcard: "*" matches any version
    - Semver ranges: "<4.17.20", ">=3.0.0,<3.4.0", etc.
    - If lib_version is "unknown", returns True (low confidence match)
    """
    if affected_versions == "*":
        return True

    if lib_version == "unknown":
        return True

    try:
        # Parse the affected_versions string
        av = affected_versions.strip()
        lib_ver = semver.Version.parse(lib_version)

        # Handle simple comparison operators
        if av.startswith("<"):
            target = semver.Version.parse(av[1:].strip())
            return lib_ver < target

        if av.startswith("<="):
            target = semver.Version.parse(av[2:].strip())
            return lib_ver <= target

        if av.startswith(">="):
            target = semver.Version.parse(av[2:].strip())
            return lib_ver >= target

        if av.startswith(">"):
            target = semver.Version.parse(av[1:].strip())
            return lib_ver > target

        # Handle comma-separated ranges like ">=3.0.0,<3.4.0"
        if "," in av:
            parts = av.split(",")
            for part in parts:
                part = part.strip()
                if part.startswith(">="):
                    target = semver.Version.parse(part[2:].strip())
                    if lib_ver < target:
                        return False
                elif part.startswith("<="):
                    target = semver.Version.parse(part[2:].strip())
                    if lib_ver > target:
                        return False
                elif part.startswith(">"):
                    target = semver.Version.parse(part[1:].strip())
                    if lib_ver <= target:
                        return False
                elif part.startswith("<"):
                    target = semver.Version.parse(part[1:].strip())
                    if lib_ver >= target:
                        return False
            return True

        # Exact version match
        target = semver.Version.parse(av)
        return lib_ver == target

    except Exception:
        # If semver parsing fails, fall back to string contains
        return lib_version in affected_versions


def match_gadgets(
    libraries: list[LibraryResult],
    side: str,  # "client" | "server" | "both"
    pollution_confirmed: bool = True,
) -> list[GadgetMatch]:
    """
    Query the gadget database given a library list and side.

    Args:
        libraries: List of detected LibraryResult from js_analyzer
        side: "client" | "server" | "both"
        pollution_confirmed: If False, only return gadgets that don't require confirmation

    Returns:
        List of GadgetMatch sorted by CVSS descending
    """
    db = _load_db()
    matches: list[GadgetMatch] = []

    for gadget in db.get("gadgets", []):
        # Check side compatibility
        gadget_side = gadget.get("side", "both")
        if gadget_side not in (side, "both"):
            continue

        # Find matching libraries
        for lib in libraries:
            if lib.name.lower() == gadget["library"].lower():
                # Check version match
                if _version_matches(gadget["affected_versions"], lib.version):
                    matches.append(GadgetMatch(
                        gadget_id=gadget["id"],
                        library=gadget["library"],
                        version_matched=lib.version,
                        impact=gadget["impact"],
                        cvss=gadget["cvss"],
                        cve=gadget.get("cve"),
                        payload_template=gadget.get("payload_template", ""),
                        sink_function=gadget.get("sink_function", ""),
                        confidence=lib.confidence,
                    ))
                    break

    # Sort by CVSS descending
    matches.sort(key=lambda m: m.cvss, reverse=True)
    return matches
