"""Tests for jwt_analyzer.py — JWT misconfiguration detection."""

import pytest
from pphunter.jwt_analyzer import (
    analyze_jwt_from_content,
    scan_session_for_jwt,
    _decode_jwt_part,
    _extract_jwt_tokens,
    _analyze_jwt_payload,
    JWTIssue,
)


# Real JWT tokens for testing (decodes to known payloads)
VALID_TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
NO_EXP_TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.abc123"


class TestDecodeJWT:
    def test_decodes_valid_payload(self):
        parts = VALID_TOKEN.split(".")
        payload = _decode_jwt_part(parts[1])
        assert payload == {"sub": "1234567890", "name": "John Doe", "iat": 1516239022}

    def test_invalid_base64_returns_none(self):
        assert _decode_jwt_part("not_valid!!") is None


class TestExtractJWTTokens:
    def test_finds_token_in_content(self):
        content = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123 xyz"
        tokens = _extract_jwt_tokens(content)
        assert len(tokens) >= 1

    def test_no_tokens_in_plain_text(self):
        tokens = _extract_jwt_tokens("This is just plain text, no JWT tokens here")
        assert tokens == []


class TestAnalyzeJWTPayload:
    def test_detects_missing_exp(self):
        issues = _analyze_jwt_payload(NO_EXP_TOKEN)
        assert any(i.issue == "JWT missing 'exp' claim — token never expires" for i in issues)

    def test_detects_missing_iat(self):
        issues = _analyze_jwt_payload(NO_EXP_TOKEN)
        assert any("iat" in i.issue for i in issues)

    def test_detects_missing_aud(self):
        issues = _analyze_jwt_payload(NO_EXP_TOKEN)
        assert any("aud" in i.issue for i in issues)

    def test_no_exp_token_no_critical(self):
        issues = _analyze_jwt_payload(NO_EXP_TOKEN)
        # With no exp, it should NOT be critical (critical is for algorithm issues)
        severity_counts = {i.severity for i in issues}
        assert "critical" not in severity_counts

    def test_returns_issue_list(self):
        issues = _analyze_jwt_payload(VALID_TOKEN)
        assert isinstance(issues, list)
        for issue in issues:
            assert isinstance(issue, JWTIssue)
            assert len(issue.recommendation) > 5


class TestAnalyzeJwtFromContent:
    def test_token_extraction_from_text(self):
        content = f"Authorization: Bearer {VALID_TOKEN}"
        result = analyze_jwt_from_content(content)
        assert result.tokens_found >= 1
        assert result.tokens_analyzed >= 1

    def test_no_tokens(self):
        result = analyze_jwt_from_content("no tokens here at all")
        assert result.tokens_found == 0
        assert result.issues == []

    def test_summary_format(self):
        result = analyze_jwt_from_content(f"token: {NO_EXP_TOKEN}")
        assert "tokens found" in result.summary


class TestScanSessionForJWT:
    def test_empty_session(self):
        class MockSession:
            requests = []
        result = scan_session_for_jwt(MockSession())
        assert result.tokens_found == 0

    def test_extracts_from_request_body(self):
        class MockSession:
            requests = [
                {
                    "url": "https://example.com/api",
                    "headers": {"Authorization": f"Bearer {VALID_TOKEN}"},
                    "body": None,
                    "response_body": None,
                }
            ]
        result = scan_session_for_jwt(MockSession())
        assert result.tokens_found >= 1
