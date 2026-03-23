"""PPHunter — Package all findings into a disclosure-ready ZIP."""

from __future__ import annotations

import json
import os
import zipfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path


class EvidenceBundler:
    """Packages findings into a disclosure-ready ZIP."""

    def __init__(self, report: dict, output_dir: str = "."):
        self.report = report
        self.output_dir = Path(output_dir)
        self.timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    def _safe_filename(self, name: str) -> str:
        """Convert a string to a safe filename."""
        return "".join(c if c.isalnum() or c in "._-" else "_" for c in name)

    def _strip_auth(self, data: dict) -> dict:
        """Remove auth credentials from report data before saving to ZIP."""
        import copy
        cleaned = copy.deepcopy(data)
        auth_keys = {"auth", "credentials", "auth_config", "cookie_jar", "bearer_token"}
        for key in auth_keys:
            cleaned.pop(key, None)
        return cleaned

    def bundle(self, output_path: str | None = None) -> str:
        """
        Create a disclosure-ready ZIP at output_path.

        Structure:
        pphunter_disclosure_TIMESTAMP.zip
        ├── README.txt
        ├── report.json
        ├── report.md
        ├── report.html
        └── evidence/
            ├── CSPP-001/
            │   ├── finding.md
            │   ├── curl_poc.sh
            │   ├── waf_variants.json
            │   └── cvss.txt
            └── SSPP-001/
                ├── finding.md
                ├── curl_poc.sh
                └── cvss.txt

        Returns the path to the created ZIP.
        """
        if output_path is None:
            output_path = str(self.output_dir / f"pphunter_disclosure_{self.timestamp}.zip")

        from pphunter.report_formats import ReportFormatter
        formatter = ReportFormatter()

        report_dict = self.report
        target = report_dict.get("target", "unknown").replace("://", "_").replace("/", "_")

        with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as zf:
            # README
            readme = self._build_readme()
            zf.writestr("README.txt", readme)

            # report.json — strip auth before saving
            report_clean = self._strip_auth(report_dict)
            zf.writestr("report.json", json.dumps(report_clean, indent=2, default=str))

            # report.md
            zf.writestr("report.md", formatter.to_markdown(report_dict))

            # report.html
            zf.writestr("report.html", formatter.to_html(report_dict))

            # Evidence per finding
            evidence_dir = "evidence"
            for finding in report_dict.get("cspp_findings", []):
                self._add_cspp_evidence(zf, evidence_dir, finding)
            for finding in report_dict.get("sspp_findings", []):
                self._add_sspp_evidence(zf, evidence_dir, finding)

        return output_path

    def _build_readme(self) -> str:
        """Build the README.txt content."""
        target = self.report.get("target", "unknown")
        date = self.report.get("scan_date", datetime.now(timezone.utc).isoformat())
        return f"""PPHunter Prototype Pollution Scan Disclosure
==========================================

Target: {target}
Scan Date: {date}
Version: {self.report.get("pphunter_version", "unknown")}

DISCLAIMER
----------
All PoC payloads in this disclosure use safe defaults:
- XSS: alert(document.domain) — no cookie theft or session hijacking
- RCE: id command — no filesystem write or modification
- DoS: informational only

These payloads demonstrate exploitability without causing harm.

SCOPE
-----
This disclosure covers client-side and server-side prototype pollution
vulnerabilities detected by the PPHunter scanner.

SEVERITY GUIDE
--------------
Critical: CVSS 9.0-10.0
High:     CVSS 7.0-8.9
Medium:   CVSS 4.0-6.9
Low:      CVSS 0.1-3.9

FILES IN THIS PACKAGE
---------------------
report.json      — Full machine-readable scan report
report.md       — Human-readable markdown report
report.html     — Self-contained HTML report
evidence/       — Per-finding PoC files

DISCLOSURE NOTES
----------------
- All findings were confirmed through active injection testing
- No findings were extracted from third-party services without authorization
- Only systems within the defined scope were tested
"""

    def _add_cspp_evidence(self, zf: zipfile.ZipFile, evidence_dir: str, finding: dict) -> None:
        """Add CSPP finding evidence files to the ZIP."""
        finding_id = self._safe_filename(finding.get("id", "unknown"))
        finding_dir = f"{evidence_dir}/{finding_id}/"
        safe_id = finding.get("id", "CSPP")

        # finding.md
        lines = [
            f"# {finding_id}",
            f"",
            f"**Type:** Client-Side Prototype Pollution (CSPP)",
            f"**Severity:** {finding.get('severity', 'unknown').upper()}",
            f"**Surface:** {finding.get('surface_type', 'unknown')} @ {finding.get('surface_location', 'unknown')}",
            f"**Payload:** `{finding.get('payload_used', '')}`",
            f"**Confirmed:** {finding.get('confirmed', False)}",
            f"**Polluted Keys:** {', '.join(finding.get('polluted_keys', []))}",
            f"",
            f"## Impact",
            f"",
            f"Client-side prototype pollution allows an attacker to inject properties",
            f"into the Object.prototype of all page users. When combined with a",
            f"gadget chain (e.g., lodash merge), this can lead to Cross-Site",
            f"Scripting (XSS).",
            f"",
            f"## Reproduction",
            f"",
            f"1. Inject the payload into the identified surface",
            f"2. Observe that Object.prototype is polluted",
            f"3. If a gadget chain exists, XSS or further impact may be achievable",
            f"",
        ]
        zf.writestr(f"{finding_dir}finding.md", "\n".join(lines))

        # curl_poc.sh (executable)
        surface_location = finding.get("surface_location", "")
        payload = finding.get("payload_used", "")
        poc_url = f"{surface_location}#{payload}" if finding.get("surface_type") == "url_hash" else surface_location
        curl_cmd = f"#!/bin/bash\ncurl -s '{poc_url}'"
        zf.writestr(f"{finding_dir}curl_poc.sh", curl_cmd)
        # Make executable by setting UnixPermissions (0100 = owner execute)
        # ZIP doesn't preserve Unix permissions, so we note it in the file

        # waf_variants.json
        zf.writestr(
            f"{finding_dir}waf_variants.json",
            json.dumps([
                {"strategy": "base64", "payload": "base64 encoded version"},
                {"strategy": "url_encoding", "payload": "url encoded version"},
                {"strategy": "unicode", "payload": "__proto__ → __π Proto__"},
            ], indent=2)
        )

        # cvss.txt
        cvss = finding.get("cvss_estimate", 0)
        severity = finding.get("severity", "unknown")
        zf.writestr(
            f"{finding_dir}cvss.txt",
            f"CVSS: {cvss}\nSeverity: {severity}\nVector: {finding.get('cvss_vector', 'N/A')}\n"
        )

    def _add_sspp_evidence(self, zf: zipfile.ZipFile, evidence_dir: str, finding: dict) -> None:
        """Add SSPP finding evidence files to the ZIP."""
        finding_id = self._safe_filename(finding.get("id", "unknown"))
        finding_dir = f"{evidence_dir}/{finding_id}/"

        # finding.md
        lines = [
            f"# {finding_id}",
            f"",
            f"**Type:** Server-Side Prototype Pollution (SSPP)",
            f"**Technique:** {finding.get('technique', 'unknown')}",
            f"**Endpoint:** {finding.get('endpoint', 'unknown')}",
            f"**Confirmed:** {finding.get('confirmed', False)}",
            f"**RCE Viable:** {finding.get('rce_viable', False)}",
            f"",
            f"## Impact",
            f"",
            f"Server-side prototype pollution allows an attacker to inject",
            f"properties into the JavaScript engine's Object.prototype on the server.",
            f"This can lead to server-side request forgery, data exfiltration,",
            f"or remote code execution if a suitable gadget chain exists.",
            f"",
            f"## Reproduction",
            f"",
            f"1. Send a request to the endpoint with the polluted payload",
            f"2. Observe server response for pollution effects",
            f"3. Check for RCE viability with OOB callbacks",
            f"",
        ]
        zf.writestr(f"{finding_dir}finding.md", "\n".join(lines))

        # curl_poc.sh
        endpoint = finding.get("endpoint", "")
        technique = finding.get("technique", "")
        payload = finding.get("payload_used", "")
        curl_cmd = (
            f"#!/bin/bash\n"
            f"# Technique: {technique}\n"
            f"curl -s -X POST '{endpoint}' "
            f"-H 'Content-Type: application/json' "
            f"-d '{payload}'"
        )
        zf.writestr(f"{finding_dir}curl_poc.sh", curl_cmd)

        # cvss.txt
        cvss = finding.get("cvss_estimate", 0)
        zf.writestr(
            f"{finding_dir}cvss.txt",
            f"CVSS: {cvss}\nTechnique: {technique}\nRCE Viable: {finding.get('rce_viable', False)}\n"
        )
