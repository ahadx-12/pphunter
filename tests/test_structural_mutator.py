"""Tests for pphunter/structural_mutator.py — all 12 WAFFLED strategies."""

from __future__ import annotations

import gzip
import json

import pytest

from pphunter.structural_mutator import (
    StructuralMutator,
    MutatedRequest,
    json_null_byte_key,
    json_duplicate_key,
    json_whitespace_flood,
    multipart_boundary_continuation,
    multipart_boundary_semicolon,
    multipart_tab_whitespace,
    content_type_confusion_text,
    gzip_body_encoding,
    hpp_with_ct_switch,
    phantom_version_cookie,
    xml_wrapper,
    chunked_with_delay,
)


class TestPayloadPreservation:
    """Every mutation must preserve the attack payload content exactly."""

    @pytest.fixture
    def payload(self):
        return {"__proto__": {"pphunter_test": "1"}}

    @pytest.fixture
    def mutator(self):
        return StructuralMutator()

    def _payload_in_body(self, mr: MutatedRequest) -> bool:
        body = mr.body if isinstance(mr.body, str) else mr.body.decode("utf-8", errors="replace")
        return "pphunter_test" in body

    def test_json_null_byte_key_preserves_payload(self, payload):
        mr = json_null_byte_key(payload)
        assert self._payload_in_body(mr)

    def test_json_duplicate_key_preserves_payload(self, payload):
        mr = json_duplicate_key(payload)
        assert self._payload_in_body(mr)

    def test_json_whitespace_flood_preserves_payload(self, payload):
        mr = json_whitespace_flood(payload)
        assert self._payload_in_body(mr)

    def test_multipart_boundary_continuation_preserves_payload(self, payload):
        mr = multipart_boundary_continuation(payload)
        assert self._payload_in_body(mr)

    def test_multipart_boundary_semicolon_preserves_payload(self, payload):
        mr = multipart_boundary_semicolon(payload)
        assert self._payload_in_body(mr)

    def test_multipart_tab_whitespace_preserves_payload(self, payload):
        mr = multipart_tab_whitespace(payload)
        assert self._payload_in_body(mr)

    def test_content_type_confusion_text_preserves_payload(self, payload):
        mr = content_type_confusion_text(payload)
        assert self._payload_in_body(mr)

    def test_gzip_body_encoding_preserves_payload(self, payload):
        mr = gzip_body_encoding(payload)
        decompressed = gzip.decompress(mr.body)
        assert b"pphunter_test" in decompressed

    def test_hpp_with_ct_switch_preserves_payload(self, payload):
        mr = hpp_with_ct_switch(payload)
        assert self._payload_in_body(mr)

    def test_phantom_version_cookie_preserves_payload(self, payload):
        # Phantom $Version cookie delivers payload via cookie value, not body
        mr = phantom_version_cookie(payload)
        cookie = mr.headers.get("Cookie", "")
        assert "pphunter_test" in cookie

    def test_xml_wrapper_preserves_payload(self, payload):
        mr = xml_wrapper(payload)
        assert self._payload_in_body(mr)

    def test_chunked_with_delay_preserves_payload(self, payload):
        mr = chunked_with_delay(payload)
        assert self._payload_in_body(mr)


class TestStrategyCount:
    """The mutator must generate all 12 strategies."""

    def test_mutate_returns_12_strategies(self):
        mutator = StructuralMutator()
        payload = {"__proto__": {"x": 1}}
        results = mutator.mutate(payload, "http://target.com/api")
        assert len(results) == 12

    def test_all_12_strategy_ids_present(self):
        mutator = StructuralMutator()
        payload = {"test": "value"}
        results = mutator.mutate(payload, "http://target.com/api")
        strategy_ids = {r.strategy_id for r in results}
        expected = {
            "JSON-01", "JSON-02", "JSON-03",
            "MULTI-01", "MULTI-02", "MULTI-03",
            "STRUCT-01", "STRUCT-02", "STRUCT-03", "STRUCT-04",
            "COOKIE-01", "XML-01",
        }
        assert strategy_ids == expected


class TestJsonDuplicateKey:
    """JSON-02 must produce two __proto__ entries (first benign, last malicious)."""

    def test_two_proto_keys_in_body(self):
        mr = json_duplicate_key({"__proto__": {"x": "1"}})
        body = mr.body if isinstance(mr.body, bytes) else mr.body.encode()
        assert body.count(b'"__proto__"') == 2

    def test_benign_first_malicious_second(self):
        mr = json_duplicate_key({"__proto__": {"attack": "PAYLOAD"}})
        body_str = mr.body.decode() if isinstance(mr.body, bytes) else mr.body
        # The safe key should appear before the attack key
        safe_pos = body_str.find('"safe_key"')
        attack_pos = body_str.find('"attack"')
        assert safe_pos < attack_pos


class TestGzipEncoding:
    """Gzip strategy must produce valid compressed bytes that decompress correctly."""

    def test_body_is_bytes(self):
        payload = {"__proto__": {"test": "1"}}
        mr = gzip_body_encoding(payload)
        assert isinstance(mr.body, bytes)

    def test_decompresses_to_valid_json(self):
        payload = {"__proto__": {"pphunter_test": "1"}}
        mr = gzip_body_encoding(payload)
        decompressed = gzip.decompress(mr.body)
        parsed = json.loads(decompressed)
        assert parsed == payload


class TestMultipartBoundary:
    """Multipart strategies must contain valid boundary markers."""

    def test_boundary_semicolon_has_valid_markers(self):
        payload = {"__proto__": {"x": "1"}}
        mr = multipart_boundary_semicolon(payload)
        ct = mr.headers["Content-Type"]
        boundary = ct.split("boundary=")[1].rstrip(";")
        assert f"--{boundary}".encode() in mr.body
        assert f"--{boundary}--".encode() in mr.body

    def test_boundary_continuation_has_valid_markers(self):
        payload = {"__proto__": {"x": "1"}}
        mr = multipart_boundary_continuation(payload)
        # The combined boundary "fake-boundarytrue-boundary" should appear
        combined_boundary = b"--fake-boundarytrue-boundary"
        assert combined_boundary in mr.body
        assert b"--fake-boundarytrue-boundary--" in mr.body


class TestContentTypeHeader:
    """Each strategy must set appropriate Content-Type header."""

    def test_json_strategies_set_json_ct(self):
        for fn in [json_null_byte_key, json_duplicate_key, json_whitespace_flood]:
            mr = fn({"test": 1})
            assert mr.headers.get("Content-Type") == "application/json"

    def test_text_plain_confusion_sets_text_plain(self):
        mr = content_type_confusion_text({"test": 1})
        assert mr.headers.get("Content-Type") == "text/plain"

    def test_gzip_sets_content_encoding(self):
        mr = gzip_body_encoding({"test": 1})
        assert mr.headers.get("Content-Encoding") == "gzip"
        assert mr.headers.get("Content-Type") == "application/json"

    def test_hpp_sets_form_urlencoded(self):
        mr = hpp_with_ct_switch({"test": 1})
        assert mr.headers.get("Content-Type") == "application/x-www-form-urlencoded"

    def test_xml_wrapper_sets_xml_ct(self):
        mr = xml_wrapper({"test": 1})
        assert mr.headers.get("Content-Type") == "application/xml"


class TestPhantomVersionCookie:
    """Phantom $Version cookie strategy."""

    def test_version_injected(self):
        mr = phantom_version_cookie({"__proto__": {"x": 1}})
        cookie = mr.headers.get("Cookie", "")
        assert "$Version=1" in cookie

    def test_payload_in_quoted_value(self):
        mr = phantom_version_cookie({"__proto__": {"x": 1}})
        cookie = mr.headers.get("Cookie", "")
        assert "pp_data=" in cookie

    def test_existing_cookies_appended(self):
        existing = {"session_id": "abc123", "user": "admin"}
        mr = phantom_version_cookie({"test": 1}, existing_cookies=existing)
        cookie = mr.headers.get("Cookie", "")
        assert "session_id=abc123" in cookie
        assert "user=admin" in cookie


class TestChunkedTransfer:
    """Chunked transfer strategy sets appropriate headers."""

    def test_transfer_encoding_chunked(self):
        mr = chunked_with_delay({"test": 1})
        assert mr.headers.get("Transfer-Encoding") == "chunked"

    def test_chunk_delay_header_present(self):
        mr = chunked_with_delay({"test": 1})
        assert "X-PPHunter-Chunk-Delay-Ms" in mr.headers


class TestMutatorEndpoint:
    """The mutate() method must set the url field on all mutations."""

    def test_url_set_on_all_mutations(self):
        mutator = StructuralMutator()
        results = mutator.mutate({"test": 1}, "http://target.com/api/endpoint")
        for r in results:
            assert r.url == "http://target.com/api/endpoint"


class TestBypassCategories:
    """Each strategy must be tagged with the correct WAFFLED bypass category."""

    def test_all_bypass_categories_defined(self):
        mutator = StructuralMutator()
        results = mutator.mutate({"test": 1}, "http://target.com/api")
        categories = {r.bypass_category for r in results}
        assert "json_structural" in categories
        assert "multipart_boundary" in categories
        assert "content_type_confusion" in categories
        assert "encoding_evasion" in categories
        assert "parameter_pollution" in categories
        assert "cookie_confusion" in categories
        assert "xml_structural" in categories
        assert "protocol_manipulation" in categories


class TestStrategyDescriptions:
    """Each mutation must have a non-empty human-readable description."""

    def test_all_have_descriptions(self):
        mutator = StructuralMutator()
        results = mutator.mutate({"test": 1}, "http://target.com/api")
        for r in results:
            assert r.description, f"{r.strategy_id} missing description"
            assert len(r.description) > 10, f"{r.strategy_id} description too short"
