"""PPHunter — Scope enforcement guard for all outbound requests."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from dataclasses import dataclass


class ScopeViolationError(Exception):
    """Raised when an outbound request targets a host outside the defined scope."""

    def __init__(self, url: str, scope: list[str]):
        self.url = url
        self.scope = scope
        super().__init__(f"URL {url} is outside scope {scope}")


@dataclass
class ScopeGuard:
    """
    Centralized scope enforcement for all outbound requests.

    Supports:
    - Exact hostname match: `app.example.com`
    - Wildcard subdomain: `*.example.com` matches `api.example.com` but NOT `example.com`
    - IP address: `192.168.1.1`
    - IP+port: `192.168.1.1:8080`
    - CIDR notation: `10.0.0.0/8`
    """

    scope: list[str]

    def is_in_scope(self, url: str) -> bool:
        """Check if a URL is within the allowed scope."""
        try:
            self.assert_in_scope(url)
            return True
        except ScopeViolationError:
            return False

    def assert_in_scope(self, url: str) -> None:
        """Raise ScopeViolationError if the URL is outside scope."""
        if not self._url_passes_scope_check(url):
            raise ScopeViolationError(url, self.scope)

    def filter_urls(self, urls: list[str]) -> list[str]:
        """Return only the URLs that are within scope."""
        return [u for u in urls if self._url_passes_scope_check(u)]

    def _url_passes_scope_check(self, url: str) -> bool:
        """Core scope check logic."""
        try:
            parsed = urlparse(url)
            host = parsed.hostname or ""
            port = parsed.port

            for entry in self.scope:
                if self._entry_matches_host(entry, host, port):
                    return True
            return False
        except Exception:
            return False

    def _entry_matches_host(self, entry: str, host: str, port: int | None) -> bool:
        """Check if a scope entry matches a given host."""
        entry = entry.strip()
        if not entry:
            return False

        # Extract port if present in entry
        entry_port: int | None = None
        if ":" in entry:
            parts = entry.rsplit(":", 1)
            if len(parts) == 2 and parts[1].isdigit():
                entry = parts[0]
                entry_port = int(parts[1])

        # Check for CIDR notation
        if "/" in entry:
            return self._cidr_matches(entry, host)

        # Check for wildcard
        if entry.startswith("*."):
            domain = entry[2:]  # Remove "*."
            # Wildcard matches subdomains (has at least one dot before domain)
            # but NOT the root domain itself
            wildcard_match = host.endswith(f".{domain}") and host != domain
            port_match = entry_port is None or port == entry_port
            return wildcard_match and port_match

        # Exact hostname match — also matches subdomains
        # (e.g., "example.com" scope includes "sub.example.com")
        exact_or_subdomain = host == entry or host.endswith(f".{entry}")
        port_match = entry_port is None or port == entry_port
        return exact_or_subdomain and port_match

    def _cidr_matches(self, cidr: str, host: str) -> bool:
        """Check if a host (an IP address) is within a CIDR block."""
        try:
            # Verify host is an IP address before trying CIDR check
            host_ip = ipaddress.ip_address(host)
            network = ipaddress.ip_network(cidr, strict=False)
            return host_ip in network
        except ValueError:
            # host is not an IP address, CIDR scope entry requires IP — no match
            return False

    def wrap_httpx(self, client) -> "httpx.AsyncClient":
        """
        Return a wrapped httpx.AsyncClient that enforces scope on all requests.

        The wrapped client checks each request URL against the scope guard
        before sending. Raises ScopeViolationError if out-of-scope.
        """
        from httpx import AsyncClient

        original_send = client._send

        async def scoped_send(request, **kwargs):
            self.assert_in_scope(str(request.url))
            return await original_send(request, **kwargs)

        client._send = scoped_send
        return client
