"""PPHunter — WAF-aware bypass strategy selector.

Given a WAFProfile, ranks the 12 structural mutations by probability of success
against the detected WAF vendor and framework combination.
"""

from __future__ import annotations

from typing import Any

from pphunter.structural_mutator import MutatedRequest
from pphunter.waf_fingerprinter import WAFProfile


# WAF vendor → ordered list of strategy IDs (highest priority first)
# Based on WAFFLED paper empirical results per vendor
WAF_STRATEGY_PRIORITY: dict[str, list[str]] = {
    "cloudflare": [
        "MULTI-01",   # Boundary continuation — high success vs Cloudflare
        "MULTI-03",   # Tab whitespace
        "STRUCT-03",  # HPP with CT switch
        "STRUCT-04",  # Chunked delay
        "JSON-02",    # Duplicate key
        "JSON-01",    # Null byte
        "JSON-03",    # Whitespace flood
        "STRUCT-02",  # Gzip
        "STRUCT-01",  # text/plain confusion
        "COOKIE-01",  # Phantom $Version
        "XML-01",     # XML wrapping
        "MULTI-02",   # Boundary semicolon
    ],
    "akamai": [
        "MULTI-01",   # Boundary continuation
        "MULTI-02",   # Boundary semicolon
        "MULTI-03",   # Tab whitespace
        "STRUCT-04",  # Chunked delay
        "JSON-02",    # Duplicate key
        "JSON-01",    # Null byte
        "JSON-03",    # Whitespace flood
        "STRUCT-01",  # text/plain confusion
        "STRUCT-03",  # HPP
        "STRUCT-02",  # Gzip
        "COOKIE-01",  # Phantom $Version
        "XML-01",     # XML wrapping
    ],
    "aws_waf": [
        "JSON-02",    # Duplicate key — AWS uses first key
        "STRUCT-01",  # text/plain confusion
        "MULTI-02",   # Boundary semicolon
        "COOKIE-01",  # Phantom $Version
        "JSON-03",    # Whitespace flood
        "XML-01",     # XML wrapping
        "MULTI-01",   # Boundary continuation
        "MULTI-03",   # Tab whitespace
        "STRUCT-03",  # HPP
        "STRUCT-04",  # Chunked delay
        "STRUCT-02",  # Gzip
        "JSON-01",    # Null byte
    ],
    "azure_waf": [
        "MULTI-02",   # Boundary semicolon
        "XML-01",     # XML wrapping
        "JSON-01",    # Null byte
        "STRUCT-02",  # Gzip
        "MULTI-03",   # Tab whitespace
        "JSON-02",    # Duplicate key
        "JSON-03",    # Whitespace flood
        "STRUCT-01",  # text/plain confusion
        "STRUCT-03",  # HPP
        "STRUCT-04",  # Chunked delay
        "MULTI-01",   # Boundary continuation
        "COOKIE-01",  # Phantom $Version
    ],
    "google_cloud_armor": [
        "JSON-03",    # Whitespace flood
        "STRUCT-02",  # Gzip
        "MULTI-01",   # Boundary continuation
        "JSON-01",    # Null byte
        "STRUCT-01",  # text/plain confusion
        "STRUCT-03",  # HPP
        "MULTI-02",   # Boundary semicolon
        "MULTI-03",   # Tab whitespace
        "JSON-02",    # Duplicate key
        "STRUCT-04",  # Chunked delay
        "COOKIE-01",  # Phantom $Version
        "XML-01",     # XML wrapping
    ],
    "modsecurity": [
        "STRUCT-02",  # Gzip — ModSecurity often skips compressed inspection
        "JSON-03",    # Whitespace flood
        "MULTI-02",   # Boundary semicolon
        "XML-01",     # XML wrapping
        "JSON-01",    # Null byte
        "STRUCT-04",  # Chunked delay
        "JSON-02",    # Duplicate key
        "STRUCT-01",  # text/plain confusion
        "STRUCT-03",  # HPP
        "MULTI-01",   # Boundary continuation
        "MULTI-03",   # Tab whitespace
        "COOKIE-01",  # Phantom $Version
    ],
    "imperva": [
        "MULTI-01",   # Boundary continuation
        "MULTI-03",   # Tab whitespace
        "STRUCT-03",  # HPP with CT switch
        "MULTI-02",   # Boundary semicolon
        "JSON-02",    # Duplicate key
        "JSON-01",    # Null byte
        "JSON-03",    # Whitespace flood
        "STRUCT-01",  # text/plain confusion
        "STRUCT-02",  # Gzip
        "STRUCT-04",  # Chunked delay
        "COOKIE-01",  # Phantom $Version
        "XML-01",     # XML wrapping
    ],
    "f5_big_ip": [
        "JSON-01",    # Null byte
        "JSON-02",    # Duplicate key
        "JSON-03",    # Whitespace flood
        "STRUCT-02",  # Gzip
        "MULTI-01",   # Boundary continuation
        "MULTI-02",   # Boundary semicolon
        "MULTI-03",   # Tab whitespace
        "STRUCT-01",  # text/plain confusion
        "STRUCT-03",  # HPP
        "STRUCT-04",  # Chunked delay
        "COOKIE-01",  # Phantom $Version
        "XML-01",     # XML wrapping
    ],
    "generic": [
        "JSON-01", "JSON-02", "JSON-03",
        "MULTI-01", "MULTI-02", "MULTI-03",
        "STRUCT-01", "STRUCT-02", "STRUCT-03",
        "COOKIE-01", "XML-01", "STRUCT-04",
    ],
}


class BypassSelector:
    """
    Ranks structural mutations by probability of success against a detected WAF.
    Filters out strategies that won't work based on content-type acceptance probing.
    """

    def rank_strategies(
        self,
        waf_profile: WAFProfile,
        available_mutations: list[MutatedRequest],
    ) -> list[MutatedRequest]:
        """
        Return mutations sorted by probability of success against the detected WAF.

        Higher-ranked = try first. Strategies are filtered based on what content
        types the target actually accepts (from WAFProfile.content_types_accepted).

        Args:
            waf_profile: The detected WAF + framework profile
            available_mutations: All 12 mutations from StructuralMutator

        Returns:
            Mutations sorted by WAF-appropriate priority, filtered by content-type acceptance
        """
        vendor = waf_profile.waf_vendor or "generic"
        priority_order = WAF_STRATEGY_PRIORITY.get(vendor, WAF_STRATEGY_PRIORITY["generic"])

        # Build strategy_id → mutation map
        id_to_mutation = {m.strategy_id: m for m in available_mutations}

        # Filter based on content-type acceptance
        accepted = set(waf_profile.content_types_accepted)
        filtered: list[MutatedRequest] = []

        for mr in available_mutations:
            if mr.bypass_category == "multipart_boundary" or mr.bypass_category == "multipart_whitespace":
                if "multipart/form-data" not in accepted:
                    continue
            elif mr.bypass_category == "xml_structural":
                if "application/xml" not in accepted:
                    continue
            elif mr.bypass_category == "json_structural":
                if "application/json" not in accepted:
                    continue
            filtered.append(mr)

        # Sort by priority order
        def sort_key(mr: MutatedRequest) -> int:
            try:
                return priority_order.index(mr.strategy_id)
            except ValueError:
                return len(priority_order)  # Unknown strategies go last

        filtered.sort(key=sort_key)
        return filtered

    def get_top_strategies(
        self,
        waf_profile: WAFProfile,
        available_mutations: list[MutatedRequest],
        top_n: int = 6,
    ) -> list[MutatedRequest]:
        """Return the top N ranked strategies (default 6 for adaptive retry)."""
        ranked = self.rank_strategies(waf_profile, available_mutations)
        return ranked[:top_n]
