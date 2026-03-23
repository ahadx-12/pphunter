"""Tests for evidence_bundler.py."""

import json
import os
import tempfile
import zipfile
import pytest
from pphunter.evidence_bundler import EvidenceBundler


@pytest.fixture
def mock_report():
    return {
        "pphunter_version": "0.2.0",
        "target": "http://example.com",
        "scan_date": "2026-03-21T00:00:00Z",
        "libraries": [],
        "cspp_findings": [
            {
                "id": "CSPP-001",
                "severity": "high",
                "surface_type": "url_hash",
                "surface_location": "http://example.com/",
                "payload_used": "__proto__[sourceURL]=alert(1)",
                "confirmed": True,
                "polluted_keys": ["sourceURL"],
                "cvss_estimate": 7.4,
                "cvss_vector": "AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
            }
        ],
        "sspp_findings": [
            {
                "id": "SSPP-001",
                "technique": "json_spaces",
                "endpoint": "http://example.com/api/users",
                "confirmed": True,
                "rce_viable": False,
                "cvss_estimate": 5.0,
            }
        ],
        "gadget_chains": [],
        "poc_packages": [],
        "summary": {
            "total_findings": 2,
        },
    }


def test_bundle_creates_zip(tmp_path, mock_report):
    """ZIP created with report.json, report.md, README.txt."""
    bundler = EvidenceBundler(mock_report)
    output = bundler.bundle(str(tmp_path / "disclosure.zip"))

    assert os.path.exists(output)
    with zipfile.ZipFile(output, "r") as zf:
        names = zf.namelist()
        assert "README.txt" in names
        assert "report.json" in names
        assert "report.md" in names
        assert "report.html" in names


def test_evidence_creates_per_finding_dirs(tmp_path, mock_report):
    """evidence/ has subdirectory per finding."""
    bundler = EvidenceBundler(mock_report)
    output = bundler.bundle(str(tmp_path / "disclosure.zip"))

    with zipfile.ZipFile(output, "r") as zf:
        names = zf.namelist()
        assert any("evidence/CSPP-001/" in n for n in names)
        assert any("evidence/SSPP-001/" in n for n in names)


def test_curl_poc_sh_in_evidence(tmp_path, mock_report):
    """curl_poc.sh exists for each finding."""
    bundler = EvidenceBundler(mock_report)
    output = bundler.bundle(str(tmp_path / "disclosure.zip"))

    with zipfile.ZipFile(output, "r") as zf:
        names = zf.namelist()
        assert any(n.endswith("CSPP-001/curl_poc.sh") for n in names)
        assert any(n.endswith("SSPP-001/curl_poc.sh") for n in names)


def test_zip_does_not_contain_auth_credentials(tmp_path, mock_report):
    """ZIP must not contain raw auth credentials."""
    mock_report["auth"] = {"cookie": "secret_session_token"}
    bundler = EvidenceBundler(mock_report)
    output = bundler.bundle(str(tmp_path / "disclosure.zip"))

    with zipfile.ZipFile(output, "r") as zf:
        for name in zf.namelist():
            content = zf.read(name).decode("utf-8", errors="ignore")
            assert "secret_session_token" not in content


def test_readme_contains_safe_defaults_note(tmp_path, mock_report):
    """README.txt mentions safe defaults."""
    bundler = EvidenceBundler(mock_report)
    output = bundler.bundle(str(tmp_path / "disclosure.zip"))

    with zipfile.ZipFile(output, "r") as zf:
        readme = zf.read("README.txt").decode()
        assert "safe defaults" in readme.lower()
        assert "alert(document.domain)" in readme


def test_cspp_has_waf_variants(tmp_path, mock_report):
    """CSPP evidence includes waf_variants.json."""
    bundler = EvidenceBundler(mock_report)
    output = bundler.bundle(str(tmp_path / "disclosure.zip"))

    with zipfile.ZipFile(output, "r") as zf:
        names = zf.namelist()
        waf_path = [n for n in names if "waf_variants.json" in n]
        assert len(waf_path) == 1
        content = json.loads(zf.read(waf_path[0]))
        assert isinstance(content, list)
        assert len(content) > 0
