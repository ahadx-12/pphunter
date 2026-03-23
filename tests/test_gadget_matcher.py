"""Tests for gadget_matcher.py."""

import pytest
from pphunter.gadget_matcher import (
    match_gadgets,
    _version_matches,
    GadgetMatch,
)
from pphunter.js_analyzer import LibraryResult


def test_version_matches_wildcard():
    """node_core with * should match any version."""
    assert _version_matches("*", "1.0.0")
    assert _version_matches("*", "999.999.999")
    assert _version_matches("*", "unknown")


def test_version_matches_less_than():
    """Test < comparison."""
    assert _version_matches("<4.17.20", "4.17.11")
    assert _version_matches("<4.17.20", "4.17.19")
    assert not _version_matches("<4.17.20", "4.17.20")
    assert not _version_matches("<4.17.20", "4.17.21")


def test_version_matches_unknown():
    """unknown version should match any range (low confidence)."""
    assert _version_matches("<4.17.20", "unknown")
    assert _version_matches(">=3.0.0", "unknown")


def test_match_gadgets_lodash():
    """Test lodash@4.17.11 matches GADGET-001 (within <4.17.20)."""
    libs = [
        LibraryResult(name="lodash", version="4.17.11", confidence="high", method="url_pattern"),
    ]
    matches = match_gadgets(libs, side="both")
    lodash_matches = [m for m in matches if m.library == "lodash"]
    assert len(lodash_matches) == 1
    assert lodash_matches[0].gadget_id == "GADGET-001"
    assert lodash_matches[0].impact == "XSS"


def test_match_gadgets_lodash_patched():
    """Test lodash@4.17.21 does NOT match (patched version)."""
    libs = [
        LibraryResult(name="lodash", version="4.17.21", confidence="high", method="url_pattern"),
    ]
    matches = match_gadgets(libs, side="both")
    lodash_matches = [m for m in matches if m.library == "lodash"]
    assert len(lodash_matches) == 0


def test_match_gadgets_node_core_always_matches_server():
    """node_core with * always matches when side=server."""
    libs = [
        LibraryResult(name="node_core", version="20.0.0", confidence="medium", method="runtime"),
    ]
    matches = match_gadgets(libs, side="server")
    assert any(m.library == "node_core" for m in matches)


def test_match_gadgets_sorted_by_cvss():
    """Assert results are sorted by CVSS descending."""
    libs = [
        LibraryResult(name="lodash", version="4.17.11", confidence="high", method="url_pattern"),
        LibraryResult(name="ejs", version="3.1.6", confidence="high", method="url_pattern"),
    ]
    matches = match_gadgets(libs, side="both")
    cvss_scores = [m.cvss for m in matches]
    assert cvss_scores == sorted(cvss_scores, reverse=True)


def test_gadget_match_dataclass():
    """Test GadgetMatch dataclass."""
    m = GadgetMatch(
        gadget_id="GADGET-001",
        library="lodash",
        version_matched="4.17.11",
        impact="XSS",
        cvss=7.4,
        cve="CVE-2020-8203",
        payload_template="{...}",
        sink_function="_.zipObjectDeep",
        confidence="high",
    )
    assert m.gadget_id == "GADGET-001"
    assert m.impact == "XSS"
    assert m.cvss == 7.4


def test_match_gadgets_immer():
    """immer@9.0.5 matches GADGET-022 (RCE via produce())."""
    libs = [
        LibraryResult(name="immer", version="9.0.5", confidence="high", method="url_pattern"),
    ]
    matches = match_gadgets(libs, side="both")
    immer_matches = [m for m in matches if m.library == "immer"]
    assert len(immer_matches) == 1
    assert immer_matches[0].gadget_id == "GADGET-022"
    assert immer_matches[0].impact == "RCE"


def test_match_gadgets_dompurify():
    """dompurify@2.3.0 matches GADGET-025 (XSS via PP bypass)."""
    libs = [
        LibraryResult(name="dompurify", version="2.3.0", confidence="high", method="url_pattern"),
    ]
    matches = match_gadgets(libs, side="client")
    dom_matches = [m for m in matches if m.library == "dompurify"]
    assert len(dom_matches) == 1
    assert dom_matches[0].gadget_id == "GADGET-025"
    assert dom_matches[0].impact == "XSS"
