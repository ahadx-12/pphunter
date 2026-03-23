#!/usr/bin/env python3
"""Validate the gadget database — 25 entries required."""

import json
import sys
from pathlib import Path

DB_PATH = Path(__file__).parent.parent / "pphunter" / "gadget_db.json"

def main():
    with open(DB_PATH) as f:
        db = json.load(f)

    gadgets = db["gadgets"]
    print(f"Gadgets found: {len(gadgets)}")

    required_ids = {f"GADGET-{i:03d}" for i in range(1, 26)}
    found_ids = {g["id"] for g in gadgets}

    missing = required_ids - found_ids
    if missing:
        print(f"FAIL — missing IDs: {sorted(missing)}")
        sys.exit(1)

    # Validate each entry has required fields
    required_fields = {"id", "library", "affected_versions", "cve", "cvss", "side", "impact", "sink_function"}
    for g in gadgets:
        missing_fields = required_fields - set(g.keys())
        if missing_fields:
            print(f"FAIL — {g['id']} missing fields: {missing_fields}")
            sys.exit(1)
        if not isinstance(g["cvss"], (int, float)):
            print(f"FAIL — {g['id']} cvss is not a number: {g['cvss']}")
            sys.exit(1)
        if g["cvss"] < 0 or g["cvss"] > 10:
            print(f"FAIL — {g['id']} cvss out of range: {g['cvss']}")
            sys.exit(1)

    print("OK — 25 gadgets validated")

if __name__ == "__main__":
    main()
