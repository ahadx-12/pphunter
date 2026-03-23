"""PPHunter — Unified report builder."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from rich.console import Console
from rich.table import Table

from pphunter.crawler import Session
from pphunter.js_analyzer import JSAnalysis
from pphunter.cspp_detector import CSPPResult
from pphunter.sspp_detector import SSPPResult
from pphunter.gadget_matcher import GadgetMatch
from pphunter.poc_synthesizer import PoCPackage


class Reporter:
    """
    Unified report builder for PPHunter scan results.

    Accumulates results from each module and produces
    a structured JSON report + rich terminal summary.
    """

    def __init__(self, target: str, scan_date: str | None = None) -> None:
        self.target = target
        self.scan_date = scan_date or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        self.libraries: list[dict[str, Any]] = []
        self.source_maps_exposed: list[str] = []
        self.cspp_findings: list[dict[str, Any]] = []
        self.sspp_findings: list[dict[str, Any]] = []
        self.gadget_chains: list[dict[str, Any]] = []
        self.poc_packages: list[dict[str, Any]] = []
        self.xss_findings: list[dict[str, Any]] = []
        self.cors_findings: list[dict[str, Any]] = []
        self.jwt_findings: list[dict[str, Any]] = []
        self.library_intel: list[dict[str, Any]] = []
        self.endpoint_classifications: list[dict[str, Any]] = []
        self.ai_analysis: str | None = None
        self._console = Console()

    def add_session(self, session: Session) -> None:
        """Record crawl session data."""
        pass  # Session data already captured in other modules

    def add_js_analysis(self, analysis: JSAnalysis) -> None:
        """Record JS library analysis results."""
        self.libraries = [
            {
                "name": r.name,
                "version": r.version,
                "confidence": r.confidence,
                "method": r.method,
            }
            for r in analysis.libraries
        ]
        self.source_maps_exposed = analysis.source_maps

    def add_cspp_results(self, results: list[CSPPResult]) -> None:
        """Record CSPP detection results."""
        for i, result in enumerate(results):
            if not result.confirmed:
                continue
            self.cspp_findings.append({
                "id": f"CSPP-{i + 1:03d}",
                "confirmed": result.confirmed,
                "surface_type": result.surface.type,
                "surface_location": result.surface.location,
                "payload_used": result.payload_used,
                "polluted_keys": result.polluted_keys,
                "tier_used": result.tier_used,
            })

    def add_sspp_results(self, results: list[SSPPResult]) -> None:
        """Record SSPP detection results."""
        for i, result in enumerate(results):
            if not result.confirmed:
                continue
            self.sspp_findings.append({
                "id": f"SSPP-{i + 1:03d}",
                "confirmed": result.confirmed,
                "technique": result.technique_used,
                "endpoint": result.endpoint,
                "rce_viable": result.rce_viable,
                "cleanup_sent": result.cleanup_sent,
            })

    def add_gadget_matches(self, matches: list[GadgetMatch]) -> None:
        """Record matched gadget chains."""
        self.gadget_chains = [
            {
                "gadget_id": m.gadget_id,
                "library": m.library,
                "version_matched": m.version_matched,
                "impact": m.impact,
                "cvss": m.cvss,
                "cve": m.cve,
                "payload_template": m.payload_template,
                "sink_function": m.sink_function,
                "confidence": m.confidence,
            }
            for m in matches
        ]

    def add_poc_packages(self, packages: list[PoCPackage]) -> None:
        """Record generated PoC packages."""
        self.poc_packages = [
            {
                "finding_id": p.finding_id,
                "finding_type": p.finding_type,
                "target": p.target,
                "poc_payload": p.poc_payload,
                "poc_curl": p.poc_curl,
                "poc_browser_url": p.poc_browser_url,
                "cvss_estimate": p.cvss_estimate,
                "cvss_vector": p.cvss_vector,
                "severity": p.severity,
                "description": p.description,
            }
            for p in packages
        ]

    def add_ai_analysis(self, text: str) -> None:
        """Record AI-generated interpretation of the report."""
        self.ai_analysis = text

    def add_xss_findings(self, findings: list) -> None:
        """Record DOM XSS findings."""
        self.xss_findings = [
            {
                "id": f["id"],
                "sink_type": f["surface"].sink_type if hasattr(f.get("surface"), "sink_type") else str(f.get("surface")),
                "confirmed": f["confirmed"],
                "confirmation_method": f["confirmation_method"],
                "severity": f["severity"],
                "evidence": f["evidence"],
                "payload": f["payload_used"],
            }
            for f in findings
        ]

    def add_cors_findings(self, findings: list) -> None:
        """Record CORS misconfiguration findings."""
        self.cors_findings = [
            {
                "endpoint": f.endpoint,
                "issue": f.issue,
                "severity": f.severity,
                "evidence": f.evidence,
            }
            for f in findings
        ]

    def add_jwt_findings(self, result) -> None:
        """Record JWT misconfiguration findings."""
        self.jwt_findings = [
            {
                "token_id": i.token_id,
                "issue": i.issue,
                "severity": i.severity,
                "location": i.location,
                "recommendation": i.recommendation,
            }
            for i in result.issues
        ]

    def add_library_intel(self, intel_results: list) -> None:
        """Record enriched library vulnerability intelligence."""
        self.library_intel = [
            {
                "name": lib.name,
                "version": lib.version,
                "summary": lib.summary,
                "vulnerabilities": [
                    {
                        "cve_id": v.cve_id,
                        "severity": v.severity,
                        "class": v.vuln_class,
                        "description": v.description,
                        "recommendation": v.recommendation,
                        "cvss": v.cvss,
                    }
                    for v in lib.vulnerabilities
                ],
            }
            for lib in intel_results
        ]

    def add_endpoint_classifications(self, classifications: list) -> None:
        """Record classified endpoint list."""
        self.endpoint_classifications = [
            {
                "url": c.url,
                "is_json_api": c.is_json_api,
                "is_html": c.is_html,
                "is_sensitive": c.is_sensitive,
                "confidence": c.confidence,
                "json_keys": c.json_keys,
                "content_type": c.content_type,
            }
            for c in classifications
        ]

    def _build_summary(self) -> dict[str, Any]:
        """Build the summary section of the report."""
        all_findings = self.cspp_findings + self.sspp_findings + self.gadget_chains
        total = len(all_findings)

        critical = sum(1 for f in all_findings if f.get("cvss", 0) >= 9.0)
        high = sum(1 for f in all_findings if 7.0 <= f.get("cvss", 0) < 9.0)
        medium = sum(1 for f in all_findings if 4.0 <= f.get("cvss", 0) < 7.0)
        low = sum(1 for f in all_findings if f.get("cvss", 0) < 4.0)

        rce_viable = sum(1 for f in self.sspp_findings if f.get("rce_viable", False))

        return {
            "total_findings": total,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "libraries_detected": len(self.libraries),
            "source_maps_exposed": len(self.source_maps_exposed),
            "rce_viable_paths": rce_viable,
        }

    def to_dict(self) -> dict[str, Any]:
        """Return the full structured report as a dict."""
        return {
            "pphunter_version": "0.2.0",
            "target": self.target,
            "scan_date": self.scan_date,
            "libraries": self.libraries,
            "source_maps_exposed": self.source_maps_exposed,
            "cspp_findings": self.cspp_findings,
            "sspp_findings": self.sspp_findings,
            "gadget_chains": self.gadget_chains,
            "poc_packages": self.poc_packages,
            "xss_findings": self.xss_findings,
            "cors_findings": self.cors_findings,
            "jwt_findings": self.jwt_findings,
            "library_intel": self.library_intel,
            "endpoint_classifications": self.endpoint_classifications,
            "ai_analysis": self.ai_analysis,
            "summary": self._build_summary(),
        }

    def to_json(self, path: str) -> None:
        """Write the report to a JSON file."""
        with open(path, "w") as f:
            json.dump(self.to_dict(), f, indent=2)

    def print_summary(self) -> None:
        """Print a rich terminal summary."""
        console = self._console
        summary = self._build_summary()

        console.print()
        console.print(f"[bold]PPHunter Scan Report[/bold] — {self.target}")
        console.print(f"Scan date: {self.scan_date}")
        console.print()

        # Libraries table
        if self.libraries:
            lib_table = Table(title="Detected Libraries")
            lib_table.add_column("Name", style="cyan")
            lib_table.add_column("Version", style="green")
            lib_table.add_column("Confidence", style="yellow")
            lib_table.add_column("Method", style="blue")
            for lib in self.libraries:
                lib_table.add_row(lib["name"], lib["version"], lib["confidence"], lib["method"])
            console.print(lib_table)
            console.print()

        # CSPP findings
        if self.cspp_findings:
            console.print(f"[bold red]Client-Side PP Findings: {len(self.cspp_findings)}[/bold red]")
            for f in self.cspp_findings:
                console.print(f"  [{f['id']}] {f['surface_type']} @ {f['surface_location']}")
                console.print(f"    Payload: {f['payload_used']}")
                console.print(f"    Polluted: {f['polluted_keys']}")
            console.print()

        # SSPP findings
        if self.sspp_findings:
            console.print(f"[bold red]Server-Side PP Findings: {len(self.sspp_findings)}[/bold red]")
            for f in self.sspp_findings:
                rce_marker = " [RCE VIABLE]" if f.get("rce_viable") else ""
                console.print(f"  [{f['id']}] {f['technique']} @ {f['endpoint']}{rce_marker}")
            console.print()

        # Gadget chains
        if self.gadget_chains:
            console.print(f"[bold yellow]Gadget Chains: {len(self.gadget_chains)}[/bold yellow]")
            gadget_table = Table()
            gadget_table.add_column("Gadget ID", style="cyan")
            gadget_table.add_column("Library", style="green")
            gadget_table.add_column("Impact", style="red")
            gadget_table.add_column("CVSS", style="yellow")
            for g in self.gadget_chains:
                gadget_table.add_row(
                    g["gadget_id"],
                    f"{g['library']}@{g['version_matched']}",
                    g["impact"],
                    str(g["cvss"]),
                )
            console.print(gadget_table)
            console.print()

        # DOM XSS findings
        if self.xss_findings:
            console.print(f"[bold red]DOM XSS Findings: {len(self.xss_findings)}[/bold red]")
            for f in self.xss_findings:
                conf = "[CONFIRMED]" if f["confirmed"] else "[UNCONFIRMED]"
                console.print(f"  [{f['id']}] {f['sink_type']} {conf}")
                console.print(f"    Severity: {f['severity']}")
            console.print()

        # CORS findings
        if self.cors_findings:
            console.print(f"[bold yellow]CORS Misconfigurations: {len(self.cors_findings)}[/bold yellow]")
            for f in self.cors_findings:
                console.print(f"  {f['endpoint']}")
                console.print(f"    {f['issue']} [{f['severity']}]")
            console.print()

        # JWT findings
        if self.jwt_findings:
            console.print(f"[bold yellow]JWT Issues: {len(self.jwt_findings)}[/bold yellow]")
            for f in self.jwt_findings[:5]:
                console.print(f"  [{f['severity'].upper()}] {f['issue']}")
            if len(self.jwt_findings) > 5:
                console.print(f"  ... and {len(self.jwt_findings) - 5} more")
            console.print()

        # Library Intel
        if self.library_intel:
            for lib in self.library_intel:
                if lib["vulnerabilities"]:
                    console.print(f"[bold red]{lib['name']}@{lib['version']}: {lib['summary']}[/bold red]")
            console.print()

        # Endpoint Classifications (JSON APIs only, top 10)
        if self.endpoint_classifications:
            json_apis = [e for e in self.endpoint_classifications if e["is_json_api"]]
            if json_apis:
                console.print(f"[bold cyan]JSON API Endpoints: {len(json_apis)}[/bold cyan]")
                for e in json_apis[:10]:
                    sensitive_marker = " [SENSITIVE]" if e["is_sensitive"] else ""
                    console.print(f"  {e['url']}{sensitive_marker}")
                console.print()

        # PoC packages
        if self.poc_packages:
            console.print(f"[bold]PoC Packages: {len(self.poc_packages)}[/bold]")
            for p in self.poc_packages:
                console.print(f"  [{p['finding_id']}] {p['severity']} — {p['description'][:60]}...")
            console.print()

        # AI analysis
        if self.ai_analysis:
            console.print("[bold cyan]AI Interpretation[/bold cyan]")
            console.print(self.ai_analysis)
            console.print()

        # Summary line
        console.print(
            f"Summary: [bold]{summary['total_findings']}[/bold] findings | "
            f"{summary['critical']} critical | "
            f"{summary['high']} high | "
            f"{summary['medium']} medium | "
            f"{summary['libraries_detected']} libraries detected"
        )
