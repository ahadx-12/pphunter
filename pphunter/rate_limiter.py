"""PPHunter — Request rate limiting and stealth mode."""

from __future__ import annotations

import asyncio
import random
import time
from dataclasses import dataclass

STEALTH_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
]


@dataclass
class RateLimitConfig:
    """Configuration for request rate limiting and stealth mode."""
    requests_per_second: float = 2.0          # default: 2 req/sec
    jitter_ms: int = 200                     # ± random jitter in ms
    stealth_mode: bool = False                # if True, uses stealth profile
    user_agent_rotation: bool = False        # rotate UA per request
    burst_limit: int = 5                     # max concurrent requests before throttling


class RateLimiter:
    """
    Request rate limiter with configurable delays, jitter, and stealth mode.

    Stealth mode profile:
    - Rate drops to 0.5 req/sec
    - Jitter increases to 500ms-2000ms
    - User-Agent rotates from a curated browser UA list
    - Adds realistic browser headers: Accept, Accept-Language, Accept-Encoding, Sec-Fetch-*
    """

    def __init__(self, config: RateLimitConfig | None = None) -> None:
        self.config = config or RateLimitConfig()
        self._last_request_time: float = 0.0
        self._ua_index: int = 0
        self._lock = asyncio.Lock()
        self._total_requests: int = 0
        self._total_wait_ms: int = 0
        self._concurrent_requests: int = 0

    def _effective_rps(self) -> float:
        """Effective requests per second (stealth mode reduces to 0.5)."""
        if self.config.stealth_mode:
            return 0.5
        return self.config.requests_per_second

    def _effective_jitter(self) -> int:
        """Effective jitter in ms (stealth mode uses 500-2000ms range)."""
        if self.config.stealth_mode:
            return random.randint(500, 2000)
        return self.config.jitter_ms

    def _min_interval_ms(self) -> float:
        """Minimum interval between requests in ms."""
        rps = self._effective_rps()
        if rps <= 0:
            return 10000  # fallback: 0.1 rps
        return 1000.0 / rps

    async def acquire(self) -> None:
        """Call before each request. Sleeps as needed to enforce rate limit."""
        async with self._lock:
            now = time.monotonic()
            min_interval = self._min_interval_ms() / 1000.0
            jitter = self._effective_jitter() / 1000.0
            target_interval = min_interval + random.uniform(0, jitter)

            elapsed = now - self._last_request_time
            wait = max(0, target_interval - elapsed)
            if wait > 0:
                await asyncio.sleep(wait)
                self._total_wait_ms += int(wait * 1000)
            self._last_request_time = time.monotonic()
            self._total_requests += 1
            self._concurrent_requests += 1

    async def release(self) -> None:
        """Call after each request completes."""
        async with self._lock:
            self._concurrent_requests -= 1

    def get_headers(self) -> dict[str, str]:
        """Return current UA and stealth headers."""
        headers: dict[str, str] = {}

        if self.config.stealth_mode:
            headers["Accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
            headers["Accept-Language"] = "en-US,en;q=0.9"
            headers["Accept-Encoding"] = "gzip, deflate, br"
            headers["Sec-Fetch-Dest"] = "document"
            headers["Sec-Fetch-Mode"] = "navigate"
            headers["Sec-Fetch-Site"] = "none"

        if self.config.user_agent_rotation or self.config.stealth_mode:
            ua = STEALTH_USER_AGENTS[self._ua_index % len(STEALTH_USER_AGENTS)]
            self._ua_index += 1
            headers["User-Agent"] = ua
        else:
            headers["User-Agent"] = STEALTH_USER_AGENTS[0]

        return headers

    def reset_stats(self) -> None:
        """Reset all statistics counters."""
        self._total_requests = 0
        self._total_wait_ms = 0
        self._concurrent_requests = 0

    def get_stats(self) -> dict[str, int | float]:
        """Return rate limiter statistics."""
        total_s = self._total_wait_ms / 1000.0
        avg_rps = self._total_requests / total_s if total_s > 0 else 0.0
        return {
            "total_requests": self._total_requests,
            "total_wait_ms": self._total_wait_ms,
            "avg_rps": round(avg_rps, 2),
        }


class NoOpLimiter:
    """
    No-operation rate limiter — satisfies the acquire/release interface
    but never actually throttles requests. Used for blazing-fast Phase 0
    reconnaissance scans where rate limiting is undesirable.
    """

    async def acquire(self) -> None:
        """No-op acquire — never sleeps or blocks."""
        pass

    async def release(self) -> None:
        """No-op release — no state to clean up."""
        pass

    def get_headers(self) -> dict[str, str]:
        """Return empty headers dict (no-op UA injection)."""
        return {}
