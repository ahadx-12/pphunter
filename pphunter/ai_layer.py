"""PPHunter — AI interpretation layer using Claude."""

from __future__ import annotations

import os
from typing import Any

try:
    from anthropic import Anthropic
except ImportError:
    Anthropic = None  # type: ignore


class AILayer:
    """
    AI interpretation layer for PPHunter scan results.

    Uses Claude to provide natural language interpretation
    of findings, gadget chains, and overall risk assessment.
    """

    def __init__(self) -> None:
        api_key = os.environ.get("ANTHROPIC_API_KEY")
        self.client = Anthropic(api_key=api_key) if (api_key and Anthropic) else None
        self.available = self.client is not None

    def is_available(self) -> bool:
        """Return True if AI interpretation is available (API key set)."""
        return self.available

    async def interpret(self, report: dict[str, Any]) -> str:
        """
        Interpret a PPHunter scan report using Claude.

        Args:
            report: The full structured report dict from Reporter.to_dict()

        Returns:
            A natural language interpretation of the findings
        """
        if not self.available:
            return "[AI analysis unavailable — set ANTHROPIC_API_KEY to enable]"

        summary = report.get("summary", {})
        cspp_findings = report.get("cspp_findings", [])
        sspp_findings = report.get("sspp_findings", [])
        gadget_chains = report.get("gadget_chains", [])
        libraries = report.get("libraries", [])

        # Build condensed findings summary
        findings_parts: list[str] = []

        if cspp_findings:
            findings_parts.append(
                f"Client-Side Prototype Pollution ({len(cspp_findings)} confirmed): "
                + ", ".join(
                    f"{f['surface_type']}@{f['surface_location']}"
                    for f in cspp_findings[:3]
                )
            )

        if sspp_findings:
            findings_parts.append(
                f"Server-Side Prototype Pollution ({len(sspp_findings)} confirmed): "
                + ", ".join(
                    f"{f['technique']}@{f['endpoint']}"
                    for f in sspp_findings[:3]
                )
            )

        if gadget_chains:
            findings_parts.append(
                f"Gadget Chains ({len(gadget_chains)} matched): "
                + ", ".join(
                    f"{g['gadget_id']}({g['library']}@{g['version_matched']}, CVSS {g['cvss']})"
                    for g in gadget_chains[:3]
                )
            )

        findings_summary = "\n".join(findings_parts) or "No significant findings."

        lib_summary = ", ".join(
            f"{lib['name']}@{lib['version']}"
            for lib in libraries[:5]
        ) or "No libraries detected."

        prompt = f"""You are analyzing a prototype pollution security scan report.

Target: {report.get('target', 'unknown')}
Scan Date: {report.get('scan_date', 'unknown')}

Libraries Detected:
{lib_summary}

Findings:
{findings_summary}

Risk Summary: {summary.get('total_findings', 0)} total findings — {summary.get('critical', 0)} critical, {summary.get('high', 0)} high, {summary.get('medium', 0)} medium, {summary.get('low', 0)} low

Please provide:
1. A brief executive summary of the security posture
2. The most critical risks and their potential impact
3. Recommended next steps for remediation
4. Any additional security considerations

Be concise and actionable. Focus on prototype pollution attack paths."""
        try:
            response = self.client.messages.create(
                model="claude-opus-4-6",
                max_tokens=1024,
                messages=[{"role": "user", "content": prompt}],
            )
            return response.content[0].text
        except Exception as e:
            return f"[AI analysis error: {e}]"
