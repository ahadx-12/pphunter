"""Tests for libintel.py — library vulnerability intelligence."""

import pytest
from pphunter.libintel import (
    check_library_vulnerabilities,
    enrich_libraries,
    _parse_version,
    _version_in_range,
    LibraryVulnerability,
)


class TestParseVersion:
    def test_parses_standard(self):
        assert _parse_version("1.2.3") == (1, 2, 3)

    def test_parses_single_digit(self):
        assert _parse_version("3.0.8") == (3, 0, 8)

    def test_invalid_version(self):
        assert _parse_version("invalid") == (0, 0, 0)


class TestVersionInRange:
    def test_within_range(self):
        assert _version_in_range("2.0.0", "1.0.0", "3.0.0") is True

    def test_below_min(self):
        assert _version_in_range("0.9.0", "1.0.0", None) is False

    def test_at_max_excluded(self):
        assert _version_in_range("3.0.0", "1.0.0", "3.0.0") is False

    def test_at_min_included(self):
        assert _version_in_range("1.0.0", "1.0.0", "3.0.0") is True


class TestCheckVulnerabilities:
    def test_jquery_371_no_vulns(self):
        vulns = check_library_vulnerabilities("jquery", "3.7.1")
        # 3.7.1 is patched for all known PP issues
        assert all(v.severity != "critical" for v in vulns)

    def test_jquery_350_vulnerable_to_xss(self):
        # CVE-2020-11022 affects jquery < 3.5.0
        vulns = check_library_vulnerabilities("jquery", "3.4.0")
        assert any(v.cve_id == "CVE-2020-11022" for v in vulns)

    def test_lodash_41711_vulnerable(self):
        vulns = check_library_vulnerabilities("lodash", "4.17.11")
        assert any(v.cve_id == "CVE-2019-10744" for v in vulns)

    def test_lodash_420_no_cves(self):
        vulns = check_library_vulnerabilities("lodash", "4.20.0")
        # Should not have the old CVEs
        cve_ids = [v.cve_id for v in vulns]
        assert "CVE-2019-10744" not in cve_ids

    def test_unknown_library_returns_empty(self):
        vulns = check_library_vulnerabilities("unknownlib", "1.0.0")
        assert vulns == []

    def test_axios_021_vulnerable(self):
        vulns = check_library_vulnerabilities("axios", "0.21.0")
        assert any("SSRF" in v.vuln_class for v in vulns)

    def test_angular_all_versions_has_pp(self):
        vulns = check_library_vulnerabilities("angular", "15.0.0")
        assert len(vulns) >= 1
        assert any(v.vuln_class == "PROTOTYPE_POLLUTION" for v in vulns)

    def test_recommendation_present(self):
        vulns = check_library_vulnerabilities("lodash", "4.17.11")
        for v in vulns:
            assert len(v.recommendation) > 10


class TestEnrichLibraries:
    def test_enrich_with_vulns(self):
        class MockLib:
            def __init__(self, name, version):
                self.name = name
                self.version = version
        libs = [MockLib("lodash", "4.17.11"), MockLib("jquery", "3.7.1")]
        enriched = enrich_libraries(libs)
        assert len(enriched) == 2
        assert enriched[0].name == "lodash"
        assert len(enriched[0].vulnerabilities) >= 1
        assert "critical" in enriched[0].summary

    def test_enrich_unknown_lib(self):
        class MockLib:
            def __init__(self):
                self.name = "nonexistent"
                self.version = "1.0.0"
        enriched = enrich_libraries([MockLib()])
        assert enriched[0].vulnerabilities == []
        assert "No known vulnerabilities" in enriched[0].summary
