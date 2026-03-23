"""Tests for waf_encoder.py — all pure function tests, no network."""

import pytest
from pphunter.waf_encoder import (
    WAFEncoder,
    EncodedPayload,
    unicode_escape_encoder,
    utf16le_encoder,
    null_byte_encoder,
    hpp_encoder,
    chunked_encoder,
    content_type_confusion_encoder,
)


def test_encode_all_returns_six():
    """Assert encode_all returns exactly 6 EncodedPayload objects."""
    encoder = WAFEncoder()
    payload = {"__proto__": {"x": 1}}
    results = encoder.encode_all(payload)
    assert len(results) == 6


def test_unicode_escape_contains_u005f():
    """Unicode escape result should contain double-backslash-u005f in body."""
    payload = {"__proto__": {"x": 1}}
    result = unicode_escape_encoder(payload)
    assert result.strategy == "unicode_escape"
    assert result.content_type == "application/json"
    assert isinstance(result.body, str)
    # In the JSON string, backslashes are escaped, so we see \\u005f
    assert "\\u005f" in result.body
    assert result.extra_headers == {}


def test_utf16le_returns_bytes():
    """UTF-16LE result body must be bytes, not str."""
    payload = {"__proto__": {"x": 1}}
    result = utf16le_encoder(payload)
    assert result.strategy == "utf16le"
    assert isinstance(result.body, bytes)
    assert "utf-16-le" in result.content_type


def test_null_byte_contains_u0000():
    """Null byte result should contain \\u0000 in body."""
    payload = {"__proto__": {"x": 1}}
    result = null_byte_encoder(payload)
    assert result.strategy == "null_byte"
    assert isinstance(result.body, str)
    assert "\\u0000" in result.body


def test_hpp_is_url_encoded():
    """HPP result should be URL-encoded string with form content type."""
    payload = {"__proto__": {"x": 1}}
    result = hpp_encoder(payload)
    assert result.strategy == "http_param_pollution"
    assert isinstance(result.body, str)
    assert "application/x-www-form-urlencoded" in result.content_type
    # Should contain bracket notation
    assert "[" in result.body and "]" in result.body


def test_chunked_has_transfer_encoding_header():
    """Chunked result should have Transfer-Encoding in extra_headers."""
    payload = {"__proto__": {"x": 1}}
    result = chunked_encoder(payload)
    assert result.strategy == "chunked_transfer"
    assert "Transfer-Encoding" in result.extra_headers
    assert result.extra_headers["Transfer-Encoding"] == "chunked"
    assert "X-Chunk-Split" in result.extra_headers


def test_content_type_confusion():
    """Content type confusion should send JSON with text/plain content type."""
    payload = {"__proto__": {"x": 1}}
    result = content_type_confusion_encoder(payload)
    assert result.strategy == "content_type_confusion"
    assert result.content_type == "text/plain"
    assert isinstance(result.body, str)


def test_encode_single_strategy():
    """encode() should return result for a single named strategy."""
    encoder = WAFEncoder()
    payload = {"__proto__": {"x": 1}}
    result = encoder.encode(payload, "unicode_escape")
    assert result.strategy == "unicode_escape"


def test_encode_unknown_strategy_raises():
    """encode() with unknown strategy should raise ValueError."""
    encoder = WAFEncoder()
    payload = {"__proto__": {"x": 1}}
    with pytest.raises(ValueError) as exc:
        encoder.encode(payload, "nonexistent")
    assert "nonexistent" in str(exc.value)


def test_encoded_payload_dataclass():
    """Test EncodedPayload dataclass."""
    ep = EncodedPayload(
        strategy="test",
        content_type="application/json",
        body='{"test": 1}',
        extra_headers={"X-Custom": "value"},
        description="Test encoding",
    )
    assert ep.strategy == "test"
    assert ep.body == '{"test": 1}'
    assert ep.extra_headers["X-Custom"] == "value"
