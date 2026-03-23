"""PPHunter — CORS misconfiguration scanner against discovered JSON endpoints."""

from __future__ import annotations

from dataclasses import dataclass
import httpx


CORS_TEST_ORIGINS = [
    "https://evil.com",
    "https://attacker.example.com",
    "null",
]


@dataclass
class CORSFinding:
    endpoint: str
    issue: str
    severity: str
    evidence: str
    vulnerable: bool


@dataclass
class CORSResult:
    endpoint: str
    origin: str
    acao: str | None
    acac: bool
    acam: str | None
    acah: str | None
    vulnerable: bool
    issue: str | None


async def test_cors_on_endpoint(
    endpoint: str,
    client: httpx.AsyncClient,
) -> CORSResult | None:
    """Send a preflight OPTIONS request with a foreign Origin and check CORS headers."""
    for test_origin in CORS_TEST_ORIGINS:
        try:
            resp = await client.options(
                endpoint,
                headers={
                    "Origin": test_origin,
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "Content-Type, Authorization",
                },
                timeout=10.0,
            )
        except httpx.RequestError:
            try:
                resp = await client.get(endpoint, headers={"Origin": test_origin}, timeout=10.0)
            except httpx.RequestError:
                return None

        acao = resp.headers.get("access-control-allow-origin")
        acac = resp.headers.get("access-control-allow-credentials", "").lower() == "true"
        acam = resp.headers.get("access-control-allow-methods")
        acah = resp.headers.get("access-control-allow-headers")

        vulnerable = False
        issue = None

        if acao == test_origin:
            vulnerable = True
            issue = f"ACAO reflects arbitrary Origin: {test_origin}"

        if acao == "*" and acac:
            vulnerable = True
            issue = "ACAO='*' with Access-Control-Allow-Credentials=true (critical)"

        if acao == "*" and any(
            kw in endpoint.lower()
            for kw in ("/api/", "/user", "/auth", "/account", "/profile", "/admin", "/token")
        ):
            vulnerable = True
            issue = "ACAO='*' on sensitive endpoint"

        if vulnerable or issue:
            return CORSResult(
                endpoint=endpoint,
                origin=test_origin,
                acao=acao,
                acac=acac,
                acam=acam,
                acah=acah,
                vulnerable=vulnerable,
                issue=issue,
            )

    return None


async def scan_cors(
    session,
    rate_limiter,
) -> list[CORSFinding]:
    """Scan all discovered JSON endpoints for CORS misconfiguration."""
    findings: list[CORSFinding] = []

    json_endpoints = getattr(session, "json_endpoints", [])
    if not json_endpoints:
        return findings

    async with httpx.AsyncClient(follow_redirects=True) as client:
        for endpoint in json_endpoints:
            await rate_limiter.acquire()
            try:
                result = await test_cors_on_endpoint(endpoint, client)
                if result and result.vulnerable:
                    findings.append(CORSFinding(
                        endpoint=result.endpoint,
                        issue=result.issue,
                        severity="high",
                        evidence=f"Origin={result.origin} -> ACAO={result.acao}, ACAC={result.acac}",
                        vulnerable=True,
                    ))
            except Exception:
                pass
            finally:
                await rate_limiter.release()

    return findings
