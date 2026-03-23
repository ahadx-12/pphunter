"""Tests for pphunter/waf_fingerprinter.py."""

from __future__ import annotations

import httpx
import pytest

from pphunter.waf_fingerprinter import (
    WAFFingerprinter,
    WAFProfile,
    _detect_waf_from_response,
    _detect_framework_from_response,
    _recommend_bypass_category,
    probe_content_type_acceptance,
    WAF_SIGNATURES,
    FRAMEWORK_SIGNATURES,
)


class TestWAFSignatures:
    """Verify WAF signature definitions are complete."""

    def test_all_vendors_have_signatures(self):
        expected_vendors = {
            "cloudflare", "akamai", "aws_waf", "azure_waf",
            "google_cloud_armor", "modsecurity", "imperva", "f5_big_ip"
        }
        assert set(WAF_SIGNATURES.keys()) == expected_vendors

    def test_cloudflare_has_required_fields(self):
        sig = WAF_SIGNATURES["cloudflare"]
        assert "cf-ray" in sig["headers"]
        assert "cloudflare" in sig["server_values"]
        assert "Attention Required" in sig["block_page_patterns"]

    def test_all_vendors_have_block_page_patterns(self):
        for vendor, sig in WAF_SIGNATURES.items():
            assert "block_page_patterns" in sig, f"{vendor} missing block_page_patterns"


class TestFrameworkSignatures:
    """Verify framework signature definitions."""

    def test_all_frameworks_defined(self):
        expected = {"express", "flask", "laravel", "fastapi", "spring_boot", "django", "rails", "gin"}
        assert set(FRAMEWORK_SIGNATURES.keys()) == expected


class TestDetectWAF:
    """Test WAF detection from HTTP responses."""

    def test_cloudflare_detected_from_headers(self):
        class MockResponse:
            status_code = 200
            headers = {
                "cf-ray": "fake-ray-123",
                "cf-cache-status": "MISS",
                "server": "cloudflare",
            }
            text = '{"status": "ok"}'

        waf, confidence, signals = _detect_waf_from_response(MockResponse())
        assert waf == "cloudflare"
        assert confidence == "high"
        assert "header:cf-ray" in signals

    def test_akamai_detected_from_headers(self):
        class MockResponse:
            status_code = 200
            headers = {"x-akamai-request-id": "fake-id", "server": "AkamaiGHost"}
            text = "ok"

        waf, confidence, signals = _detect_waf_from_response(MockResponse())
        assert waf == "akamai"
        assert "header:x-akamai-request-id" in signals

    def test_aws_waf_detected_from_trace_header(self):
        class MockResponse:
            status_code = 200
            headers = {"x-amzn-trace-id": "root=1-abc"}
            text = "ok"

        waf, confidence, signals = _detect_waf_from_response(MockResponse())
        assert waf == "aws_waf"

    def test_no_waf_detected(self):
        class MockResponse:
            status_code = 200
            headers = {"server": "nginx/1.18"}
            text = "Hello"

        waf, confidence, signals = _detect_waf_from_response(MockResponse())
        assert waf is None
        assert confidence == "low"

    def test_modsecurity_block_page(self):
        class MockResponse:
            status_code = 403
            headers = {"x-modsecurity-action": "blocked"}
            text = "ModSecurity Rule 12345"

        waf, confidence, signals = _detect_waf_from_response(MockResponse())
        assert waf == "modsecurity"
        assert confidence == "high"


class TestDetectFramework:
    """Test framework detection from HTTP responses."""

    def test_express_detected_from_x_powered_by(self):
        class MockResponse:
            headers = {"x-powered-by": "Express"}
            text = "Cannot GET /"

        fw, confidence, signals = _detect_framework_from_response(MockResponse())
        assert fw == "express"

    def test_flask_detected_from_server_header(self):
        class MockResponse:
            headers = {"server": "Werkzeug/2.0"}
            text = "werkzeug"

        fw, confidence, signals = _detect_framework_from_response(MockResponse())
        assert fw == "flask"

    def test_django_detected_from_cookie(self):
        class MockResponse:
            headers = {"set-cookie": "csrftoken=abc123; sessionid=xyz"}
            text = "Django"

        fw, confidence, signals = _detect_framework_from_response(MockResponse())
        assert fw == "django"
        assert "cookie:csrftoken" in signals

    def test_fastapi_detected_from_server_header(self):
        class MockResponse:
            headers = {"server": "uvicorn"}
            text = "FastAPI"

        fw, confidence, signals = _detect_framework_from_response(MockResponse())
        assert fw == "fastapi"


class TestRecommendBypassCategory:
    """Test WAF-to-bypass-category mapping."""

    def test_cloudflare_recommends_multipart(self):
        cat = _recommend_bypass_category("cloudflare")
        assert cat == "multipart_boundary"

    def test_aws_waf_recommends_json_structural(self):
        cat = _recommend_bypass_category("aws_waf")
        assert cat == "json_structural"

    def test_modsecurity_recommends_encoding_evasion(self):
        cat = _recommend_bypass_category("modsecurity")
        assert cat == "encoding_evasion"

    def test_unknown_returns_json_structural(self):
        cat = _recommend_bypass_category("nonexistent_waf")
        assert cat == "json_structural"


class TestWAFProfile:
    """Test the WAFProfile dataclass."""

    def test_profile_defaults(self):
        profile = WAFProfile(
            waf_vendor="cloudflare",
            backend_framework="express",
            waf_confidence="high",
            framework_confidence="medium",
        )
        assert profile.waf_vendor == "cloudflare"
        assert profile.recommended_bypass_category == "json_structural"  # dataclass default
        assert profile.content_types_accepted == []

    def test_profile_with_all_fields(self):
        profile = WAFProfile(
            waf_vendor="aws_waf",
            backend_framework="flask",
            waf_confidence="high",
            framework_confidence="high",
            detection_signals=["header:x-amzn-trace-id"],
            recommended_bypass_category="json_structural",
            content_types_accepted=["application/json", "multipart/form-data"],
        )
        assert profile.waf_vendor == "aws_waf"
        assert profile.recommended_bypass_category == "json_structural"
        assert len(profile.content_types_accepted) == 2
