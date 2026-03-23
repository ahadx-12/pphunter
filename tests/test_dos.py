"""Tests for pphunter/dos.py — DoS module."""

from __future__ import annotations

import pytest

from pphunter.dos import (
    DOS_TECHNIQUES,
    DOSResult,
    run_dos,
    _build_pollution_payload,
    _build_constructor_payload,
)


class TestDOSResultDataclass:
    def test_result_fields(self):
        result = DOSResult(
            technique="eval_injection",
            endpoint="http://test.com/api",
            severity="degradation",
            response_time_ms=8000,
            status_code=200,
            evidence="eval loop injected",
            payload_used={"__proto__": {"evalBomb": "while(true){}"}},
            sustained=False,
            cleanup_payload={"__proto__": {"evalBomb": None}},
            recovery_time_ms=500,
        )
        assert result.technique == "eval_injection"
        assert result.severity == "degradation"
        assert result.sustained is False


class TestPayloadBuilders:
    def test_proto_payload_structure(self):
        payload = _build_pollution_payload("cpuSpin", "infinite_code")
        assert payload == {"__proto__": {"cpuSpin": "infinite_code"}}

    def test_constructor_payload_structure(self):
        payload = _build_constructor_payload("shell", "malicious")
        assert payload == {"constructor": {"prototype": {"shell": "malicious"}}}


class TestTechniqueRegistry:
    def test_all_10_techniques_defined(self):
        names = [t[0] for t in DOS_TECHNIQUES]
        expected = {
            "eval_injection",
            "unhandled_exception",
            "reference_error",
            "type_confusion",
            "memory_exhaustion",
            "infinite_recursion",
            "cpu_spin",
            "json_bomb",
            "redos",
            "pool_exhaust",
        }
        assert set(names) == expected

    def test_all_techniques_are_async_callables(self):
        import asyncio
        for name, fn in DOS_TECHNIQUES:
            assert asyncio.iscoroutinefunction(fn), f"{name} is not async"


class TestDOSResultSorting:
    def test_severity_ordering(self):
        """Results should sort crash > degradation > memory > none."""
        results = [
            DOSResult("t1", "http://x.com", "none", 100, 200, "e", {}, False, {}, 0),
            DOSResult("t2", "http://x.com", "crash", 100, 500, "e", {}, False, {}, 0),
            DOSResult("t3", "http://x.com", "degradation", 100, 200, "e", {}, False, {}, 0),
            DOSResult("t4", "http://x.com", "memory", 100, 200, "e", {}, False, {}, 0),
        ]
        severity_order = {"crash": 0, "degradation": 1, "memory": 2, "none": 3}
        results.sort(key=lambda r: (severity_order.get(r.severity, 3), r.response_time_ms))
        assert results[0].severity == "crash"
        assert results[1].severity == "degradation"
        assert results[2].severity == "memory"
        assert results[3].severity == "none"


class TestSendWithBypass:
    """Test the _send_with_bypass helper works with httpx mocks."""

    @pytest.fixture
    def mock_session(self):
        class MockSession:
            target = "http://test.com"
            json_endpoints = ["http://test.com/api"]
        return MockSession()

    @pytest.mark.asyncio
    async def test_send_with_bypass_uses_normal_when_not_blocked(self):
        """When normal request succeeds (not 403/406), bypass is not used."""
        import httpx

        class FakeResponse:
            status_code = 200
            text = '{"ok": true}'

        class FakeClient:
            async def request(self, **kwargs):
                return FakeResponse()

            async def post(self, **kwargs):
                return FakeResponse()

        from pphunter.dos import _send_with_bypass
        resp, bypass_used = await _send_with_bypass(
            FakeClient(), "POST", "http://test.com/api",
            {"__proto__": {"x": 1}}, timeout=5000
        )
        assert resp.status_code == 200
        assert bypass_used is False
