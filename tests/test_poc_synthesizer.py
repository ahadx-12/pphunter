"""Tests for poc_synthesizer.py."""

import pytest
from pphunter.poc_synthesizer import (
    synthesize,
    PoCPackage,
    _cvss_to_severity,
    _fill_template,
    _build_curl,
    _build_browser_url,
)
from pphunter.cspp_detector import CSPPResult
from pphunter.gadget_matcher import GadgetMatch
from pphunter.input_surface import InputSurface
from pphunter.waf_encoder import WAFEncoder


def test_cvss_to_severity():
    """Test CVSS to severity mapping."""
    assert _cvss_to_severity(9.5) == "CRITICAL"
    assert _cvss_to_severity(9.0) == "CRITICAL"
    assert _cvss_to_severity(8.9) == "HIGH"
    assert _cvss_to_severity(7.0) == "HIGH"
    assert _cvss_to_severity(6.9) == "MEDIUM"
    assert _cvss_to_severity(4.0) == "MEDIUM"
    assert _cvss_to_severity(3.9) == "LOW"


def test_fill_template_replaces_placeholders():
    """Test that template placeholders are replaced with safe defaults."""
    template = "{'__proto__': {'sourceURL': '\\u2028\\u2029{XSS_PAYLOAD}'}}"
    gadget = GadgetMatch(
        gadget_id="GADGET-001",
        library="lodash",
        version_matched="4.17.11",
        impact="XSS",
        cvss=7.4,
        cve="CVE-2020-8203",
        payload_template=template,
        sink_function="_.template",
        confidence="high",
    )
    result = _fill_template(template, gadget, "https://example.com")
    assert "{XSS_PAYLOAD}" not in result
    assert "alert(document.domain)" in result
    assert "{CMD}" not in result
    assert "{OOB_HOST}" not in result


def test_build_curl_command():
    """Test curl command generation."""
    curl = _build_curl("https://example.com/api", '{"test": 1}', "POST", "application/json")
    assert "curl -s -X POST" in curl
    assert "https://example.com/api" in curl
    assert "Content-Type: application/json" in curl
    assert '{"test": 1}' in curl


def test_build_browser_url_hash():
    """Test browser URL generation for url_hash surface."""
    surface = InputSurface(
        type="url_hash",
        location="https://example.com",
        param_name="__proto__[x]",
        example_value=None,
        priority=1,
    )
    url = _build_browser_url("https://example.com", surface, "__proto__[x]=1")
    assert url == "https://example.com#__proto__[x]=1"


def test_build_browser_url_param():
    """Test browser URL generation for url_param surface."""
    surface = InputSurface(
        type="url_param",
        location="https://example.com",
        param_name="q",
        example_value=None,
        priority=2,
    )
    url = _build_browser_url("https://example.com", surface, "q=__proto__[x]=1")
    assert url == "https://example.com?q=__proto__[x]=1"


def test_build_browser_url_returns_none_for_json_body():
    """Browser URL should be None for json_body surface."""
    surface = InputSurface(
        type="json_body",
        location="https://example.com/api",
        param_name=None,
        example_value=None,
        priority=1,
    )
    url = _build_browser_url("https://example.com/api", surface, '{"__proto__": {}}')
    assert url is None


def test_synthesize_produces_poc_package():
    """Test that synthesize returns a valid PoCPackage for confirmed findings."""
    encoder = WAFEncoder()

    # Mock CSPP result
    surface = InputSurface(
        type="url_hash",
        location="https://example.com",
        param_name="__proto__[pphunter_test]",
        example_value=None,
        priority=1,
    )
    cspp_result = CSPPResult(
        confirmed=True,
        surface=surface,
        payload_used="__proto__[pphunter_test]=1",
        polluted_keys=["pphunter_test"],
        tier_used="tier1_canonical",
    )

    # Mock gadget match
    gadget = GadgetMatch(
        gadget_id="GADGET-001",
        library="lodash",
        version_matched="4.17.11",
        impact="XSS",
        cvss=7.4,
        cve="CVE-2020-8203",
        payload_template="{'__proto__': {'sourceURL': '\\u2028\\u2029{XSS_PAYLOAD}'}}",
        sink_function="_.template",
        confidence="high",
    )

    packages = synthesize(
        findings=[cspp_result],
        gadgets=[gadget],
        target="https://example.com",
        encoder=encoder,
    )

    assert len(packages) == 1
    pkg = packages[0]
    assert isinstance(pkg, PoCPackage)
    assert pkg.finding_id == "CSPP-001"
    assert pkg.finding_type == "cspp"
    assert pkg.severity == "HIGH"  # CVSS 7.4 → HIGH
    assert "curl" in pkg.poc_curl
    assert "https://example.com" in pkg.poc_curl
    assert pkg.poc_browser_url is not None
    assert "alert(document.domain)" in pkg.poc_payload
    assert len(pkg.waf_encoded_variants) == 6
    assert pkg.cvss_vector == "AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N"


def test_synthesize_skips_unconfirmed_findings():
    """Unconfirmed findings should be skipped."""
    encoder = WAFEncoder()

    surface = InputSurface(
        type="url_hash",
        location="https://example.com",
        param_name="x",
        example_value=None,
        priority=1,
    )
    unconfirmed = CSPPResult(
        confirmed=False,
        surface=surface,
        payload_used="__proto__[x]=1",
        polluted_keys=[],
        tier_used="tier1_canonical",
    )

    gadget = GadgetMatch(
        gadget_id="GADGET-001",
        library="lodash",
        version_matched="4.17.11",
        impact="XSS",
        cvss=7.4,
        cve="CVE-2020-8203",
        payload_template="{'__proto__': {'x': 1}}",
        sink_function="_.template",
        confidence="high",
    )

    packages = synthesize(
        findings=[unconfirmed],
        gadgets=[gadget],
        target="https://example.com",
        encoder=encoder,
    )

    assert len(packages) == 0


def test_poc_package_dataclass():
    """Test PoCPackage dataclass."""
    from pphunter.waf_encoder import EncodedPayload

    pkg = PoCPackage(
        finding_id="CSPP-001",
        finding_type="cspp",
        gadget=GadgetMatch(
            gadget_id="GADGET-001",
            library="lodash",
            version_matched="4.17.11",
            impact="XSS",
            cvss=7.4,
            cve="CVE-2020-8203",
            payload_template="{'__proto__': {'x': 1}}",
            sink_function="_.template",
            confidence="high",
        ),
        target="https://example.com",
        poc_payload="{'__proto__': {'x': 1}}",
        poc_curl="curl -s -X POST 'https://example.com' -d '...'",
        poc_browser_url="https://example.com#__proto__[x]=1",
        waf_encoded_variants=[],
        cvss_estimate=7.4,
        cvss_vector="AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
        severity="HIGH",
        description="XSS via prototype pollution.",
    )
    assert pkg.finding_id == "CSPP-001"
    assert pkg.severity == "HIGH"
    assert pkg.cvss_estimate == 7.4
