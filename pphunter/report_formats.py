"""PPHunter — Multi-format report output (JSON, Markdown, HTML)."""

from __future__ import annotations

import json
from typing import Any

from pphunter.reporter import Reporter


class ReportFormatter:
    """
    Formats PPHunter scan reports into JSON, Markdown, or HTML.

    All formats are self-contained — the HTML output has inline CSS and JS
    with no external dependencies.
    """

    def to_json(self, report: dict[str, Any]) -> str:
        """Return the report as a JSON string."""
        return json.dumps(report, indent=2)

    def to_markdown(self, report: dict[str, Any]) -> str:
        """Return the report as a formatted Markdown string."""
        lines: list[str] = []
        summary = report.get("summary", {})
        target = report.get("target", "unknown")
        scan_date = report.get("scan_date", "unknown")
        version = report.get("pphunter_version", "0.2.0")

        lines.append("# PPHunter Report")
        lines.append("")
        lines.append(f"**Target:** {target}")
        lines.append(f"**Date:** {scan_date}")
        lines.append(f"**Version:** {version}")
        lines.append("")
        lines.append("---")
        lines.append("")
        lines.append("## Summary")
        lines.append("")
        # Handle both diff reports (summary is str) and scan reports (summary is dict)
        if isinstance(summary, str):
            lines.append(f"{summary}")
        else:
            lines.append("| Metric | Value |")
            lines.append("|--------|-------|")
            lines.append(f"| Total Findings | {summary.get('total_findings', 0)} |")
            lines.append(f"| Critical | {summary.get('critical', 0)} |")
            lines.append(f"| High | {summary.get('high', 0)} |")
            lines.append(f"| Medium | {summary.get('medium', 0)} |")
            lines.append(f"| Low | {summary.get('low', 0)} |")
            lines.append(f"| Libraries Detected | {summary.get('libraries_detected', 0)} |")
            lines.append(f"| RCE Viable Paths | {summary.get('rce_viable_paths', 0)} |")
        lines.append("")

        # Libraries table
        libraries = report.get("libraries", [])
        if libraries:
            lines.append("## Libraries Detected")
            lines.append("")
            lines.append("| Name | Version | Confidence | Method |")
            lines.append("|------|---------|------------|--------|")
            for lib in libraries:
                lines.append(
                    f"| {lib.get('name', '')} | {lib.get('version', '')} | "
                    f"{lib.get('confidence', '')} | {lib.get('method', '')} |"
                )
            lines.append("")

        # CSPP findings
        cspp_findings = report.get("cspp_findings", [])
        if cspp_findings:
            lines.append("## Client-Side Prototype Pollution (CSPP)")
            lines.append("")
            for f in cspp_findings:
                finding_id = f.get("id", "?")
                surface_type = f.get("surface_type", "unknown")
                surface_loc = f.get("surface_location", "?")
                confirmed = "Yes" if f.get("confirmed") else "No"
                payload = f.get("payload_used", "?")
                tier = f.get("tier_used", "?")
                polluted = ", ".join(f.get("polluted_keys", []))

                lines.append(f"### {finding_id} — Client-Side PP ({surface_type})")
                lines.append("")
                lines.append(f"**Surface:** {surface_type} @ {surface_loc}")
                lines.append(f"**Confirmed:** {confirmed}")
                lines.append(f"**Payload:** `{payload}`")
                lines.append(f"**Tier:** {tier}")
                lines.append(f"**Polluted Keys:** {polluted}")
                lines.append("")

        # SSPP findings
        sspp_findings = report.get("sspp_findings", [])
        if sspp_findings:
            lines.append("## Server-Side Prototype Pollution (SSPP)")
            lines.append("")
            for f in sspp_findings:
                finding_id = f.get("id", "?")
                technique = f.get("technique", "?")
                endpoint = f.get("endpoint", "?")
                rce = "**[RCE VIABLE]**" if f.get("rce_viable") else ""
                confirmed = "Yes" if f.get("confirmed") else "No"
                cleanup = "Yes" if f.get("cleanup_sent") else "No"

                lines.append(f"### {finding_id} — {technique} @ {endpoint} {rce}")
                lines.append("")
                lines.append(f"**Technique:** {technique}")
                lines.append(f"**Endpoint:** {endpoint}")
                lines.append(f"**Confirmed:** {confirmed}")
                lines.append(f"**Cleanup Sent:** {cleanup}")
                lines.append("")

        # Gadget chains
        gadget_chains = report.get("gadget_chains", [])
        if gadget_chains:
            lines.append("## Gadget Chains")
            lines.append("")
            lines.append("| Gadget ID | Library | Version | Impact | CVE | CVSS |")
            lines.append("|----------|---------|---------|--------|-----|------|")
            for g in gadget_chains:
                lines.append(
                    f"| {g.get('gadget_id', '')} | {g.get('library', '')} | "
                    f"{g.get('version_matched', '')} | {g.get('impact', '')} | "
                    f"{g.get('cve', 'N/A')} | {g.get('cvss', '')} |"
                )
            lines.append("")

        # PoC packages
        poc_packages = report.get("poc_packages", [])
        if poc_packages:
            lines.append("## PoC Packages")
            lines.append("")
            for p in poc_packages:
                finding_id = p.get("finding_id", "?")
                severity = p.get("severity", "?")
                description = p.get("description", "?")
                poc_curl = p.get("poc_curl", "")

                lines.append(f"### {finding_id} — {severity}")
                lines.append("")
                lines.append(f"{description}")
                lines.append("")
                if poc_curl:
                    lines.append("```bash")
                    lines.append(poc_curl)
                    lines.append("```")
                    lines.append("")

        # AI analysis
        ai_analysis = report.get("ai_analysis")
        if ai_analysis:
            lines.append("## AI Interpretation")
            lines.append("")
            lines.append(ai_analysis)
            lines.append("")

        return "\n".join(lines)

    def to_html(self, report: dict[str, Any]) -> str:
        """Return the report as a self-contained HTML document."""
        summary = report.get("summary", {})
        target = report.get("target", "unknown")
        scan_date = report.get("scan_date", "unknown")

        # Build severity badge style
        def severity_color(severity: str) -> str:
            s = severity.upper()
            if s == "CRITICAL": return "#d32f2f"
            if s == "HIGH": return "#f57c00"
            if s == "MEDIUM": return "#fbc02d"
            if s == "LOW": return "#757575"
            return "#9e9e9e"

        html_chunks: list[str] = []

        # CSS inline
        html_chunks.append("""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PPHunter Report</title>
<style>
* { box-sizing: border-box; margin: 0; padding: 0; }
body { background: #080808; color: #e0e0e0; font-family: 'Segoe UI', system-ui, sans-serif; font-size: 14px; line-height: 1.6; }
.wrap { max-width: 1100px; margin: 0 auto; padding: 24px 16px; }
h1 { font-size: 24px; color: #c8a96e; margin-bottom: 16px; font-weight: 600; }
h2 { font-size: 18px; color: #c8a96e; margin: 32px 0 12px; border-bottom: 1px solid #2a2a2a; padding-bottom: 6px; }
h3 { font-size: 15px; color: #bdbdbd; margin: 16px 0 8px; }
.meta { color: #888; font-size: 12px; margin-bottom: 24px; }
.meta span { margin-right: 16px; }
table { width: 100%; border-collapse: collapse; margin: 12px 0 24px; font-size: 13px; }
th { text-align: left; background: #111; color: #c8a96e; padding: 8px 12px; border-bottom: 1px solid #2a2a2a; }
td { padding: 7px 12px; border-bottom: 1px solid #1a1a1a; }
tr:hover { background: #0d0d0d; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 11px; font-weight: 600; color: #fff; }
.card { background: #111; border: 1px solid #1e1e1e; border-radius: 6px; padding: 16px; margin-bottom: 16px; }
.summary-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(140px, 1fr)); gap: 12px; margin-bottom: 24px; }
.summary-card { background: #111; border: 1px solid #1e1e1e; border-radius: 6px; padding: 14px; text-align: center; }
.summary-card .val { font-size: 28px; font-weight: 700; color: #c8a96e; }
.summary-card .lbl { font-size: 11px; color: #888; text-transform: uppercase; letter-spacing: 0.5px; margin-top: 4px; }
details { background: #0f0f0f; border: 1px solid #1e1e1e; border-radius: 6px; margin-bottom: 8px; }
summary { padding: 12px 16px; cursor: pointer; font-weight: 600; color: #bdbdbd; list-style: none; }
summary::-webkit-details-marker { display: none; }
details[open] summary { border-bottom: 1px solid #1e1e1e; color: #c8a96e; }
.detail-body { padding: 12px 16px; font-size: 13px; }
.code { background: #0a0a0a; border: 1px solid #1e1e1e; border-radius: 4px; padding: 10px 14px; font-family: 'Courier New', monospace; font-size: 12px; overflow-x: auto; margin: 8px 0; white-space: pre-wrap; word-break: break-all; }
.copy-btn { float: right; background: #222; border: 1px solid #333; color: #888; padding: 2px 8px; border-radius: 3px; cursor: pointer; font-size: 11px; }
.copy-btn:hover { background: #333; color: #c8a96e; }
.finding-id { color: #c8a96e; font-weight: 600; }
.rce { color: #ef5350; font-weight: 600; }
.lib-tag { display: inline-block; background: #1e1e1e; border-radius: 3px; padding: 2px 8px; font-size: 12px; margin: 2px; }
</style>
</head>
<body>
<div class="wrap">
""")

        # Header
        html_chunks.append(f"<h1>PPHunter Scan Report</h1>")
        html_chunks.append(f"<div class='meta'>")
        html_chunks.append(f"<span><strong>Target:</strong> {target}</span>")
        html_chunks.append(f"<span><strong>Date:</strong> {scan_date}</span>")
        html_chunks.append(f"</div>")

        # Summary cards (skip for diff reports where summary is a str)
        if isinstance(summary, dict):
            html_chunks.append("<div class='summary-grid'>")
            for label, key in [
                ("Total Findings", "total_findings"),
                ("Critical", "critical"),
                ("High", "high"),
                ("Medium", "medium"),
                ("Low", "low"),
                ("Libraries", "libraries_detected"),
            ]:
                val = summary.get(key, 0)
                html_chunks.append(
                    f"<div class='summary-card'>"
                    f"<div class='val'>{val}</div>"
                    f"<div class='lbl'>{label}</div>"
                    f"</div>"
                )
            html_chunks.append("</div>")

        # Libraries
        libraries = report.get("libraries", [])
        if libraries:
            html_chunks.append("<h2>Libraries Detected</h2>")
            html_chunks.append("<table><tr><th>Name</th><th>Version</th><th>Confidence</th><th>Method</th></tr>")
            for lib in libraries:
                html_chunks.append(
                    f"<tr>"
                    f"<td>{lib.get('name', '')}</td>"
                    f"<td>{lib.get('version', '')}</td>"
                    f"<td>{lib.get('confidence', '')}</td>"
                    f"<td>{lib.get('method', '')}</td>"
                    f"</tr>"
                )
            html_chunks.append("</table>")

        # CSPP findings
        cspp_findings = report.get("cspp_findings", [])
        if cspp_findings:
            html_chunks.append("<h2>Client-Side Prototype Pollution</h2>")
            for f in cspp_findings:
                fid = f.get("id", "?")
                stype = f.get("surface_type", "unknown")
                sloc = f.get("surface_location", "?")
                conf = "Yes" if f.get("confirmed") else "No"
                payload = f.get("payload_used", "?")
                tier = f.get("tier_used", "?")
                polluted = ", ".join(f.get("polluted_keys", []))
                html_chunks.append(f"""
<details>
  <summary><span class="finding-id">{fid}</span> — {stype} @ {sloc}</summary>
  <div class="detail-body">
    <p><strong>Confirmed:</strong> {conf} &nbsp; <strong>Tier:</strong> {tier}</p>
    <p><strong>Polluted Keys:</strong> {polluted}</p>
    <p><strong>Payload:</strong></p>
    <div class="code" id="cspp-{fid}">{payload}</div>
  </div>
</details>""")

        # SSPP findings
        sspp_findings = report.get("sspp_findings", [])
        if sspp_findings:
            html_chunks.append("<h2>Server-Side Prototype Pollution</h2>")
            for f in sspp_findings:
                fid = f.get("id", "?")
                technique = f.get("technique", "?")
                endpoint = f.get("endpoint", "?")
                rce_marker = " <span class='rce'>[RCE VIABLE]</span>" if f.get("rce_viable") else ""
                conf = "Yes" if f.get("confirmed") else "No"
                cleanup = "Yes" if f.get("cleanup_sent") else "No"
                html_chunks.append(f"""
<details>
  <summary><span class="finding-id">{fid}</span> — {technique} @ {endpoint}{rce_marker}</summary>
  <div class="detail-body">
    <p><strong>Technique:</strong> {technique} &nbsp; <strong>Confirmed:</strong> {conf} &nbsp; <strong>Cleanup Sent:</strong> {cleanup}</p>
  </div>
</details>""")

        # Gadget chains
        gadget_chains = report.get("gadget_chains", [])
        if gadget_chains:
            html_chunks.append("<h2>Gadget Chains</h2>")
            html_chunks.append("<table><tr><th>Gadget ID</th><th>Library</th><th>Version</th><th>Impact</th><th>CVE</th><th>CVSS</th></tr>")
            for g in gadget_chains:
                cvss = g.get("cvss", 0)
                color = "#d32f2f" if cvss >= 9 else "#f57c00" if cvss >= 7 else "#fbc02d" if cvss >= 4 else "#757575"
                html_chunks.append(
                    f"<tr>"
                    f"<td>{g.get('gadget_id', '')}</td>"
                    f"<td>{g.get('library', '')}</td>"
                    f"<td>{g.get('version_matched', '')}</td>"
                    f"<td>{g.get('impact', '')}</td>"
                    f"<td>{g.get('cve', 'N/A')}</td>"
                    f"<td style='color:{color};font-weight:700'>{cvss}</td>"
                    f"</tr>"
                )
            html_chunks.append("</table>")

        # PoC packages
        poc_packages = report.get("poc_packages", [])
        if poc_packages:
            html_chunks.append("<h2>PoC Packages</h2>")
            for p in poc_packages:
                fid = p.get("finding_id", "?")
                sev = p.get("severity", "?")
                sev_color = severity_color(sev)
                desc = p.get("description", "")
                curl = p.get("poc_curl", "")
                html_chunks.append(f"""
<div class="card">
  <span class="badge" style="background:{sev_color}">{sev}</span>
  <span class="finding-id">{fid}</span>
  <p style="margin-top:8px;color:#bdbdbd">{desc}</p>
  {f'<div class="code" id="poc-{fid}">{curl}</div>' if curl else ''}
</div>""")

        # AI analysis
        ai_analysis = report.get("ai_analysis")
        if ai_analysis:
            html_chunks.append("<h2>AI Interpretation</h2>")
            html_chunks.append(f"<div class='card' style='white-space:pre-wrap'>{ai_analysis}</div>")

        html_chunks.append("""
<script>
document.querySelectorAll('.copy-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    const id = btn.dataset.target;
    const el = document.getElementById(id);
    if (el) {
      navigator.clipboard.writeText(el.textContent).then(() => {
        btn.textContent = 'Copied!';
        setTimeout(() => btn.textContent = 'Copy', 1500);
      });
    }
  });
});
</script>
</div>
</body>
</html>""")

        return "\n".join(html_chunks)

    def save(self, report: dict[str, Any], path: str, fmt: str = "json") -> None:
        """
        Write the report to a file in the specified format.

        Args:
            report: The report dict
            path: Output file path
            fmt: "json" | "md" | "html"
        """
        if fmt == "json":
            content = self.to_json(report)
        elif fmt == "md":
            content = self.to_markdown(report)
        elif fmt == "html":
            content = self.to_html(report)
        else:
            raise ValueError(f"Unknown format: {fmt}. Use 'json', 'md', or 'html'.")

        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
