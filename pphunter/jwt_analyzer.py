"""PPHunter — JWT misconfiguration detection from captured auth tokens."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass


JWT_ALGORITHMS = {
    "none": "CRITICAL",
    "HS256": "MEDIUM",   # symmetric — if key is weak/empty, forge tokens
    "HS384": "MEDIUM",
    "HS512": "MEDIUM",
    "RS256": "LOW",      # asymmetric — generally safe
    "RS384": "LOW",
    "RS512": "LOW",
    "ES256": "LOW",
    "ES384": "LOW",
    "ES512": "LOW",
    "PS256": "LOW",
    "PS384": "LOW",
    "PS512": "LOW",
    "EdDSA": "LOW",
}


JWT_BLINDING_PATTERNS = [
    r'jwt_decode\s*\(',
    r'parseJwt\s*\(',
    r'getToken\s*\(',
    r'Cookie\.get\s*\(\s*["\']token["\']',
    r'localStorage\.getItem\s*\(\s*["\']access_token["\']',
    r'sessionStorage\.getItem\s*\(\s*["\']jwt["\']',
]


@dataclass
class JWTIssue:
    token_id: str
    issue: str
    severity: str  # "critical" | "high" | "medium" | "low"
    location: str
    recommendation: str


@dataclass
class JWTAnalysisResult:
    tokens_found: int
    tokens_analyzed: int
    issues: list[JWTIssue]
    summary: str


def _decode_jwt_part(part: str) -> dict | None:
    """Decode a JWT part (second = payload), ignoring signature."""
    try:
        # JWT parts are base64url-encoded
        padded = part + "=" * (4 - len(part) % 4)
        decoded = base64.urlsafe_b64decode(padded)
        return json.loads(decoded)
    except Exception:
        return None


def _extract_jwt_tokens(content: str) -> list[tuple[str, str]]:
    """
    Scan raw content for JWT-like tokens.
    Returns list of (token_string, source_location).
    """
    tokens = []
    # Match JWT pattern: header.payload.signature
    jwt_pattern = re.compile(
        r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'
    )
    for match in jwt_pattern.finditer(content):
        token = match.group()
        tokens.append((token, "unknown"))
    return tokens


def _analyze_jwt_payload(token: str) -> list[JWTIssue]:
    """Analyze a JWT token's header and payload for misconfigurations."""
    issues = []

    parts = token.split(".")
    if len(parts) != 3:
        return []

    header_b64, payload_b64, _ = parts

    # Decode header
    header = _decode_jwt_part(header_b64)
    if not header:
        return []

    # Decode payload
    payload = _decode_jwt_part(payload_b64)
    if not payload:
        return []

    alg = header.get("alg", "").upper()
    token_id = token[:30] + "..."

    # Issue 1: "none" algorithm — allows token forgery
    if alg == "NONE" or alg == "":
        issues.append(JWTIssue(
            token_id=token_id,
            issue="JWT uses 'none' algorithm — token can be forged",
            severity="critical",
            location="header.alg",
            recommendation="Use RS256, ES256, or another asymmetric algorithm. Never accept 'none'.",
        ))

    # Issue 2: Symmetric algorithm (HS256/384/512) used for sensitive action
    if alg in ("HS256", "HS384", "HS512"):
        issues.append(JWTIssue(
            token_id=token_id,
            issue=f"JWT uses symmetric algorithm {alg} — risk of key confusion attacks",
            severity="medium",
            location="header.alg",
            recommendation=f"If server expects RS256 but receives {alg}, attacker may forge tokens using the public key as the HMAC secret (algorithm confusion).",
        ))

    # Issue 3: Missing expiration
    if "exp" not in payload:
        issues.append(JWTIssue(
            token_id=token_id,
            issue="JWT missing 'exp' claim — token never expires",
            severity="high",
            location="payload",
            recommendation="Add an 'exp' expiration claim. Reject tokens without one.",
        ))

    # Issue 4: Missing issued-at
    if "iat" not in payload:
        issues.append(JWTIssue(
            token_id=token_id,
            issue="JWT missing 'iat' (issued-at) claim",
            severity="low",
            location="payload",
            recommendation="Add 'iat' claim to track token issuance time.",
        ))

    # Issue 5: Very long expiration (> 7 days)
    if "exp" in payload:
        import time
        try:
            exp = int(payload["exp"])
            iat = int(payload.get("iat", exp - 86400 * 30))
            max_age = exp - iat
            if max_age > 86400 * 7:
                issues.append(JWTIssue(
                    token_id=token_id,
                    issue=f"JWT TTL is {max_age // 86400} days (>{7} days) — excessive token lifetime",
                    severity="medium",
                    location="payload.exp",
                    recommendation="Keep token TTL under 7 days. Use refresh tokens for long-lived sessions.",
                ))
        except (ValueError, TypeError):
            pass

    # Issue 6: Missing issuer/audience
    if "iss" not in payload:
        issues.append(JWTIssue(
            token_id=token_id,
            issue="JWT missing 'iss' (issuer) claim — no issuer validation possible",
            severity="low",
            location="payload",
            recommendation="Add 'iss' claim and validate it server-side.",
        ))
    if "aud" not in payload:
        issues.append(JWTIssue(
            token_id=token_id,
            issue="JWT missing 'aud' (audience) claim — no audience validation possible",
            severity="low",
            location="payload",
            recommendation="Add 'aud' claim to restrict token to specific recipients.",
        ))

    # Issue 7: Sensitive data in payload (PII leak)
    sensitive_fields = {"password", "pwd", "secret", "token", "api_key", "apikey", "private"}
    found_sensitive = [k for k in payload.keys() if k.lower() in sensitive_fields]
    if found_sensitive:
        issues.append(JWTIssue(
            token_id=token_id,
            issue=f"JWT payload contains sensitive fields: {', '.join(found_sensitive)}",
            severity="high",
            location="payload",
            recommendation="Never store sensitive data in JWT payload — it is base64-encoded, not encrypted.",
        ))

    return issues


def analyze_jwt_from_content(content: str) -> JWTAnalysisResult:
    """
    Analyze JWT tokens found in raw content (JS, HTML, API responses).
    """
    tokens = _extract_jwt_tokens(content)
    all_issues = []

    for token, location in tokens:
        issues = _analyze_jwt_payload(token)
        for issue in issues:
            issue.token_id = f"{issue.token_id} [{location}]"
            all_issues.append(issue)

    summary = (
        f"{len(tokens)} tokens found, "
        f"{len(all_issues)} issues detected "
        f"({sum(1 for i in all_issues if i.severity == 'critical')} critical)"
    )

    return JWTAnalysisResult(
        tokens_found=len(tokens),
        tokens_analyzed=len(tokens),
        issues=all_issues,
        summary=summary,
    )


def scan_session_for_jwt(session) -> JWTAnalysisResult:
    """
    Scan a full crawl session for JWT tokens and analyze them.

    Args:
        session: Session object with .requests (list of captured HTTP requests/responses)

    Returns:
        JWTAnalysisResult
    """
    all_issues = []
    tokens_found = 0

    requests = getattr(session, "requests", [])
    for req in requests:
        # Scan URL, headers, and response body for tokens
        content_sources = [
            req.get("url", ""),
            json.dumps(req.get("headers", {})),
            req.get("body") or "",
            req.get("response_body") or "",
        ]
        for source in content_sources:
            result = analyze_jwt_from_content(source)
            tokens_found += result.tokens_found
            all_issues.extend(result.issues)

    return JWTAnalysisResult(
        tokens_found=tokens_found,
        tokens_analyzed=tokens_found,
        issues=all_issues,
        summary=f"{tokens_found} tokens found, {len(all_issues)} issues",
    )
