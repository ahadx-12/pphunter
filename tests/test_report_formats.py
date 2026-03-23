"""Tests for report_formats.py."""

import os
import tempfile

import pytest

from pphunter.report_formats import ReportFormatter


# Minimal mock report used across tests
MOCK_REPORT = {
    "pphunter_version": "0.2.0",
    "target": "http://example.com",
    "scan_date": "2026-03-21T00:00:00Z",
    "libraries": [
        {"name": "lodash", "version": "4.17.11", "confidence": "high", "method": "runtime"},
    ],
    "source_maps_exposed": [],
    "cspp_findings": [
        {
            "id": "CSPP-001",
            "confirmed": True,
            "surface_type": "url_hash",
            "surface_location": "http://example.com",
            "payload_used": "__proto__[pphunter_test]=1",
            "polluted_keys": ["pphunter_test"],
            "tier_used": "tier1_canonical",
        },
    ],
    "sspp_findings": [
        {
            "id": "SSPP-001",
            "confirmed": True,
            "technique": "json_spaces",
            "endpoint": "http://example.com/api/users",
            "rce_viable": False,
            "cleanup_sent": True,
        },
    ],
    "gadget_chains": [
        {
            "gadget_id": "LODASH-MERGE-1",
            "library": "lodash",
            "version_matched": "4.17.11",
            "impact": "XSS",
            "cvss": 7.4,
            "cve": "CVE-2020-8203",
            "confidence": "high",
        },
    ],
    "poc_packages": [
        {
            "finding_id": "CSPP-001",
            "finding_type": "cspp",
            "target": "http://example.com",
            "poc_payload": "__proto__[sourceURL]=alert(document.domain)",
            "poc_curl": "curl -s 'http://example.com#__proto__[sourceURL]=alert(document.domain)'",
            "poc_browser_url": "http://example.com#__proto__[sourceURL]=alert(document.domain)",
            "cvss_estimate": 7.4,
            "cvss_vector": "AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
            "severity": "HIGH",
            "description": "XSS via prototype pollution in lodash",
        },
    ],
    "ai_analysis": "This is an AI interpretation.",
    "summary": {
        "total_findings": 3,
        "critical": 0,
        "high": 2,
        "medium": 0,
        "low": 1,
        "libraries_detected": 1,
        "source_maps_exposed": 0,
        "rce_viable_paths": 0,
    },
}


def test_to_json_produces_valid_json():
    """to_json() produces valid JSON string."""
    formatter = ReportFormatter()
    result = formatter.to_json(MOCK_REPORT)
    import json
    parsed = json.loads(result)
    assert parsed["target"] == "http://example.com"
    assert parsed["pphunter_version"] == "0.2.0"


def test_to_markdown_contains_header():
    """Markdown output contains '# PPHunter Report' header."""
    formatter = ReportFormatter()
    md = formatter.to_markdown(MOCK_REPORT)
    assert "# PPHunter Report" in md


def test_to_markdown_contains_summary_table():
    """Markdown output contains a summary table when report has findings."""
    formatter = ReportFormatter()
    md = formatter.to_markdown(MOCK_REPORT)
    assert "| Total Findings |" in md
    assert "| Critical |" in md
    assert "| High |" in md
    assert "| Medium |" in md


def test_to_markdown_contains_findings():
    """Markdown output contains finding details."""
    formatter = ReportFormatter()
    md = formatter.to_markdown(MOCK_REPORT)
    assert "CSPP-001" in md
    assert "url_hash" in md
    assert "LODASH-MERGE-1" in md
    assert "lodash" in md


def test_to_html_contains_doctype():
    """HTML output is a valid HTML document with DOCTYPE and closing tag."""
    formatter = ReportFormatter()
    html = formatter.to_html(MOCK_REPORT)
    assert "<!DOCTYPE html>" in html
    assert "</html>" in html


def test_to_html_contains_finding_id():
    """HTML output contains finding IDs when findings are present."""
    formatter = ReportFormatter()
    html = formatter.to_html(MOCK_REPORT)
    assert "CSPP-001" in html
    assert "SSPP-001" in html


def test_to_html_contains_summary_values():
    """HTML output renders summary values."""
    formatter = ReportFormatter()
    html = formatter.to_html(MOCK_REPORT)
    assert "Total Findings" in html
    assert "3" in html  # total_findings


def test_save_json_writes_file(tmp_path):
    """save() with fmt='json' writes a file with .json extension."""
    formatter = ReportFormatter()
    out_path = tmp_path / "report.json"
    formatter.save(MOCK_REPORT, str(out_path), fmt="json")

    assert out_path.exists()
    content = out_path.read_text()
    import json
    parsed = json.loads(content)
    assert parsed["target"] == "http://example.com"


def test_save_markdown_writes_file(tmp_path):
    """save() with fmt='md' writes a file with .md extension."""
    formatter = ReportFormatter()
    out_path = tmp_path / "report.md"
    formatter.save(MOCK_REPORT, str(out_path), fmt="md")

    assert out_path.exists()
    content = out_path.read_text()
    assert "# PPHunter Report" in content
    assert "CSPP-001" in content


def test_save_html_writes_file(tmp_path):
    """save() with fmt='html' writes a file with .html extension."""
    formatter = ReportFormatter()
    out_path = tmp_path / "report.html"
    formatter.save(MOCK_REPORT, str(out_path), fmt="html")

    assert out_path.exists()
    content = out_path.read_text()
    assert "<!DOCTYPE html>" in content
    assert "CSPP-001" in content


def test_save_unknown_format_raises():
    """save() with an unknown format raises ValueError."""
    formatter = ReportFormatter()
    with pytest.raises(ValueError, match="Unknown format"):
        with tempfile.NamedTemporaryFile(suffix=".xyz") as f:
            formatter.save(MOCK_REPORT, f.name, fmt="xyz")


def test_to_html_no_findings():
    """HTML output renders correctly with no findings."""
    formatter = ReportFormatter()
    empty_report = {**MOCK_REPORT, "cspp_findings": [], "sspp_findings": [], "gadget_chains": []}
    html = formatter.to_html(empty_report)
    assert "<!DOCTYPE html>" in html
    assert "PPHunter Scan Report" in html
