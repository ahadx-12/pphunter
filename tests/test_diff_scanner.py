"""Tests for diff_scanner.py."""

import pytest
from pphunter.diff_scanner import diff_reports, ScanDiff


def make_report(target, date, libraries, cspp, sspp, gadgets, source_maps):
    return {
        "target": target,
        "scan_date": date,
        "libraries": libraries,
        "cspp_findings": cspp,
        "sspp_findings": sspp,
        "gadget_chains": gadgets,
        "source_maps": source_maps,
    }


def test_lodash_version_upgrade():
    """lodash 4.17.11 -> 4.17.21: version change detected, is_regression=False."""
    r_a = make_report(
        "http://example.com", "2026-01-01",
        [{"name": "lodash", "version": "4.17.11", "confidence": "high", "method": "url_pattern"}],
        [], [], [], []
    )
    r_b = make_report(
        "http://example.com", "2026-02-01",
        [{"name": "lodash", "version": "4.17.21", "confidence": "high", "method": "url_pattern"}],
        [], [], [], []
    )
    diff = diff_reports(r_a, r_b)
    assert len(diff.version_changes) == 1
    assert diff.version_changes[0]["name"] == "lodash"
    assert diff.version_changes[0]["is_regression"] is False


def test_lodash_version_downgrade():
    """lodash 4.17.21 -> 4.17.11 (downgrade): regression_detected=True."""
    r_a = make_report(
        "http://example.com", "2026-01-01",
        [{"name": "lodash", "version": "4.17.21", "confidence": "high", "method": "url_pattern"}],
        [], [], [], []
    )
    r_b = make_report(
        "http://example.com", "2026-02-01",
        [{"name": "lodash", "version": "4.17.11", "confidence": "high", "method": "url_pattern"}],
        [], [], [], []
    )
    diff = diff_reports(r_a, r_b)
    assert diff.regression_detected is True
    assert diff.version_changes[0]["is_regression"] is True


def test_new_cspp_finding():
    """New CSPP finding in B: new_critical_findings=True."""
    r_a = make_report(
        "http://example.com", "2026-01-01",
        [{"name": "lodash", "version": "4.17.11", "confidence": "high", "method": "url_pattern"}],
        [{"id": "CSPP-001", "severity": "medium"}],
        [], [], []
    )
    r_b = make_report(
        "http://example.com", "2026-02-01",
        [{"name": "lodash", "version": "4.17.11", "confidence": "high", "method": "url_pattern"}],
        [
            {"id": "CSPP-001", "severity": "medium"},
            {"id": "CSPP-002", "severity": "high"},
        ],
        [], [], []
    )
    diff = diff_reports(r_a, r_b)
    assert len(diff.new_cspp_findings) == 1
    assert diff.new_cspp_findings[0]["id"] == "CSPP-002"
    assert diff.new_critical_findings is True


def test_resolved_source_map():
    """Source map in A not in B: resolved_source_maps has entry."""
    r_a = make_report(
        "http://example.com", "2026-01-01",
        [], [], [], [],
        ["https://example.com/app.js.map"]
    )
    r_b = make_report(
        "http://example.com", "2026-02-01",
        [], [], [], [],
        []
    )
    diff = diff_reports(r_a, r_b)
    assert "https://example.com/app.js.map" in diff.resolved_source_maps


def test_no_changes():
    """Identical reports: no changes, summary='No changes'."""
    r = make_report(
        "http://example.com", "2026-01-01",
        [{"name": "lodash", "version": "4.17.11", "confidence": "high", "method": "url_pattern"}],
        [], [], [], []
    )
    diff = diff_reports(r, r)
    assert diff.new_libraries == []
    assert diff.removed_libraries == []
    assert diff.version_changes == []
    assert diff.summary == "No changes"


def test_scan_diff_dataclass_fields():
    """ScanDiff has all required fields."""
    d = ScanDiff(scan_a_date="2026-01-01", scan_b_date="2026-02-01", target="http://ex.com")
    assert d.scan_a_date == "2026-01-01"
    assert d.scan_b_date == "2026-02-01"
    assert d.target == "http://ex.com"
    assert d.new_libraries == []
    assert d.removed_libraries == []
    assert d.version_changes == []
    assert d.new_cspp_findings == []
    assert d.resolved_cspp_findings == []
    assert d.regression_detected is False
    assert d.new_critical_findings is False
    assert d.summary == ""
