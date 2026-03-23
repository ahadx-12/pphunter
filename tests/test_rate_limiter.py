"""Tests for rate_limiter.py."""

import asyncio
import time

import pytest

from pphunter.rate_limiter import RateLimiter, RateLimitConfig, STEALTH_USER_AGENTS


def test_rate_limiter_default_construction():
    """RateLimiter can be constructed with default config."""
    limiter = RateLimiter()
    assert limiter.config.requests_per_second == 2.0
    assert limiter.config.jitter_ms == 200
    assert limiter.config.stealth_mode is False
    assert limiter.config.burst_limit == 5


def test_rate_limit_config_defaults():
    """RateLimitConfig has correct defaults."""
    cfg = RateLimitConfig()
    assert cfg.requests_per_second == 2.0
    assert cfg.jitter_ms == 200
    assert cfg.stealth_mode is False
    assert cfg.user_agent_rotation is False
    assert cfg.burst_limit == 5


@pytest.mark.asyncio
async def test_five_requests_at_1rps_takes_at_least_4_seconds():
    """5 requests at 1 req/sec should take at least ~4 seconds (with jitter)."""
    cfg = RateLimitConfig(requests_per_second=1.0, jitter_ms=0, stealth_mode=False)
    limiter = RateLimiter(cfg)

    start = time.monotonic()
    for _ in range(5):
        await limiter.acquire()
        await limiter.release()
    elapsed = time.monotonic() - start

    # At 1 rps with no jitter, 5 requests should take at least 4 seconds
    # (the first request goes immediately, then 4 more at 1/sec each)
    assert elapsed >= 3.8, f"Expected >= 3.8s, got {elapsed:.2f}s"


@pytest.mark.asyncio
async def test_get_stats_returns_correct_count():
    """get_stats() returns correct total_requests count."""
    cfg = RateLimitConfig(requests_per_second=10.0, jitter_ms=0)
    limiter = RateLimiter(cfg)

    for i in range(5):
        await limiter.acquire()
        await limiter.release()

    stats = limiter.get_stats()
    assert stats["total_requests"] == 5
    assert stats["total_wait_ms"] >= 0


@pytest.mark.asyncio
async def test_stealth_mode_reduces_rps():
    """Stealth mode reduces effective RPS to 0.5."""
    cfg = RateLimitConfig(requests_per_second=10.0, stealth_mode=True, jitter_ms=0)
    limiter = RateLimiter(cfg)

    start = time.monotonic()
    for _ in range(3):
        await limiter.acquire()
        await limiter.release()
    elapsed = time.monotonic() - start

    # At 0.5 rps with no jitter, 3 requests should take at least 4 seconds
    assert elapsed >= 3.8, f"Stealth mode should reduce RPS to ~0.5, got {elapsed:.2f}s for 3 requests"

    stats = limiter.get_stats()
    avg_rps = stats["avg_rps"]
    assert avg_rps < 1.0, f"Stealth mode avg_rps should be < 1.0, got {avg_rps}"


def test_get_headers_returns_user_agent():
    """get_headers() always includes a User-Agent."""
    cfg = RateLimitConfig()
    limiter = RateLimiter(cfg)

    headers = limiter.get_headers()
    assert "User-Agent" in headers
    assert headers["User-Agent"] in STEALTH_USER_AGENTS


def test_get_headers_stealth_mode_adds_browser_headers():
    """Stealth mode adds realistic browser headers."""
    cfg = RateLimitConfig(stealth_mode=True)
    limiter = RateLimiter(cfg)

    headers = limiter.get_headers()
    assert "User-Agent" in headers
    assert "Accept" in headers
    assert "Accept-Language" in headers
    assert "Accept-Encoding" in headers
    assert "Sec-Fetch-Dest" in headers


def test_user_agent_rotation_changes_ua():
    """UA rotation cycles through the curated UA list."""
    cfg = RateLimitConfig(user_agent_rotation=True)
    limiter = RateLimiter(cfg)

    uas = set()
    for _ in range(len(STEALTH_USER_AGENTS) + 2):
        h = limiter.get_headers()
        uas.add(h["User-Agent"])

    # Should have observed at least 2 different UAs during rotation
    assert len(uas) >= 2, f"UA rotation should produce different UAs, got: {uas}"


@pytest.mark.asyncio
async def test_reset_stats_clears_counters():
    """reset_stats() zeroes all statistics."""
    cfg = RateLimitConfig(requests_per_second=10.0, jitter_ms=0)
    limiter = RateLimiter(cfg)

    for _ in range(5):
        await limiter.acquire()
        await limiter.release()

    limiter.reset_stats()
    stats = limiter.get_stats()
    assert stats["total_requests"] == 0
    assert stats["total_wait_ms"] == 0


@pytest.mark.asyncio
async def test_jitter_is_applied():
    """Jitter adds random variation to request spacing."""
    cfg = RateLimitConfig(requests_per_second=10.0, jitter_ms=200)
    limiter = RateLimiter(cfg)

    intervals = []
    prev = time.monotonic()
    for _ in range(5):
        await limiter.acquire()
        now = time.monotonic()
        intervals.append(now - prev)
        prev = now
        await limiter.release()

    # With jitter, intervals should vary (not all identical)
    unique_intervals = len(set(round(i, 4) for i in intervals))
    assert unique_intervals > 1, f"Jitter should produce varied intervals: {intervals}"
