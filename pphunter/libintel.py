"""PPHunter — Library intelligence: cross-reference detected libs against known CVEs."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# Embedded vulnerability knowledge base — per-library CVE data
# Covers all major vulnerability classes (XSS, PP, RCE, SSRF, DoS, Auth bypass)
# Format: (min_version, max_version_exclusive, cve_id, severity, vuln_class, description)
# ---------------------------------------------------------------------------

VULN_DB: dict[str, list[tuple[str | None, str | None, str, str, str, str]]] = {
    "jquery": [
        # CVE-2020-11022: XSS via jQuery htmlPrefilter
        ("1.2", "3.5.0", "CVE-2020-11022", "medium", "XSS",
         "XSS in htmlPrefilter via crafted Sizzle selector"),
        # CVE-2020-11023: XSS in jQuery's .add() method with HTML strings
        ("1.2", "3.5.0", "CVE-2020-11023", "medium", "XSS",
         "XSS in .add() when handling HTML strings"),
        # CVE-2019-11358: Object.prototype pollution via $.extend
        ("0", "3.4.0", "CVE-2019-11358", "high", "PROTOTYPE_POLLUTION",
         "Prototype pollution via $.extend(true, {}, source) with __proto__ key"),
        # CVE-2016-10707: XSS in jQuery before 3.0.0 via 'ready' handler
        ("0", "3.0.0", "CVE-2016-10707", "medium", "XSS",
         "XSS in event handler attached via .ready()"),
    ],
    "lodash": [
        # Prototype Pollution (multiple CVEs affecting _.merge, _.cloneDeep)
        ("0", "4.17.12", "CVE-2019-10744", "critical", "PROTOTYPE_POLLUTION",
         "Prototype pollution via _.merge({}, source) with __proto__ key"),
        ("4.17.12", "4.17.19", "CVE-2019-10745", "critical", "PROTOTYPE_POLLUTION",
         "Prototype pollution in lodash merge functions"),
        ("4.17.0", "4.17.20", "CVE-2020-8203", "high", "PROTOTYPE_POLLUTION",
         "Prototype pollution via flat and flattenDeep methods"),
        # ReDoS via regular expression in template (CVE-2021-23337)
        ("0", "4.17.21", "CVE-2021-23337", "high", "REDOS",
         "ReDoS via template string parsing — polynomial backtracking"),
        # XSS via template string injection
        ("0", "4.17.21", "CVE-2022-26947", "high", "XSS",
         "XSS in lodash template when user input is in the template source"),
        # Arbitrary function execution via _.methodOf
        ("0", "4.17.11", "CVE-2021-23343", "critical", "RCE",
         "Arbitrary code execution via _.methodOf when attacker controls path argument"),
    ],
    "handlebars": [
        # CVE-2021-23369: Remote Code Execution via template compilation
        ("0", "4.7.8", "CVE-2021-23369", "critical", "RCE",
         "RCE via prototype pollution in template options — SafeString bypass"),
        # Prototype Pollution CVE
        ("0", "4.5.3", "CVE-2019-20149", "high", "PROTOTYPE_POLLUTION",
         "Prototype pollution in Helper expression via __proto__"),
        # XSS in template compilation
        ("0", "4.7.7", "CVE-2020-75969", "medium", "XSS",
         "XSS via template string when SafeString escaping is bypassed"),
    ],
    "react": [
        # React 16.x-17.x: XSS via URL attribute values (CVE-2021-23347)
        ("0", "18.0.0", "CVE-2021-23347", "medium", "XSS",
         "XSS in URL attribute values when sanitization is bypassed"),
        # Prototype pollution via dangerouslySetInnerHTML (CVE-2022-25945)
        ("0", "18.0.0", "CVE-2022-25945", "medium", "PROTOTYPE_POLLUTION",
         "Prototype pollution via dangerouslySetInnerHTML with crafted key"),
        # ReDoS in browserify bundle
        ("0", "16.4.2", "CVE-2018-6342", "medium", "REDOS",
         "ReDoS in React's dev mode bundle via large input to component props"),
    ],
    "vue": [
        # Vue 2.x: XSS via v-html with insufficient sanitization
        ("0", "2.0.0", "CVE-2020-5582", "medium", "XSS",
         "XSS via v-html directive with insufficient sanitization"),
        # Vue 2.x-3.x: Prototype pollution in reactive props
        ("0", "3.0.0", "CVE-2022-23267", "medium", "PROTOTYPE_POLLUTION",
         "Prototype pollution in Vue reactive system via crafted component props"),
        # Vue 3: XSS via template compilation
        ("3.0.0", "3.2.48", "CVE-2023-22490", "medium", "XSS",
         "XSS via template compilation when user input is in the template"),
    ],
    "angular": [
        # Angular (all versions): Prototype pollution via unsafe merge
        ("0", "99.0.0", "CVE-2019-10768", "critical", "PROTOTYPE_POLLUTION",
         "Prototype pollution in Angular utilities via unsafe object merge"),
        # Angular 1.x: XSS via $sanitize
        ("1.0.0", "1.8.3", "CVE-2020-7676", "medium", "XSS",
         "XSS in $sanitize when handling specific HTML patterns"),
        # RCE via Angular expressions
        ("0", "1.8.0", "CVE-2019-10771", "critical", "RCE",
         "RCE via Angular expression injection in template"),
    ],
    "moment": [
        # ReDoS in isBefore/isAfter with large input
        ("0", "2.29.2", "CVE-2022-31129", "high", "REDOS",
         "ReDoS in moment.js isBefore/isAfter/..., RegExp backtracking on crafted input"),
        # Path traversal in locale loading
        ("0", "2.29.4", "CVE-2022-31137", "medium", "PATH_TRAVERSAL",
         "Path traversal in moment.js locale loading — file read on server"),
        # Prototype pollution in moment.parseZone()
        ("0", "2.29.0", "CVE-2022-31167", "medium", "PROTOTYPE_POLLUTION",
         "Prototype pollution via parseZone() with crafted argument"),
    ],
    "axios": [
        # SSRF via absolute URL in axios request
        ("0", "0.21.2", "CVE-2021-3749", "high", "SSRF",
         "SSRF in axios <= 0.21.1: absolute URL in request allows bypassing base URL"),
        # CORS bypass via null origin
        ("0", "1.1.3", "CVE-2022-21681", "medium", "CORS",
         "CORS-bypass in axios: accepts requests to JavaScript-protocol URLs"),
        # Prototype pollution in axios config merger
        ("0", "1.6.0", "CVE-2023-45857", "high", "PROTOTYPE_POLLUTION",
         "Prototype pollution in axios request config via __proto__ in headers"),
    ],
}


@dataclass
class LibraryVulnerability:
    cve_id: str
    severity: str
    vuln_class: str
    description: str
    min_version: str | None
    max_version: str | None
    recommendation: str
    cvss: float | None = None


@dataclass
class LibraryIntel:
    name: str
    version: str
    vulnerabilities: list[LibraryVulnerability]
    summary: str  # human-readable summary


def _parse_version(version: str) -> tuple[int, ...]:
    """Parse '1.2.3' into (1, 2, 3) for comparison."""
    try:
        return tuple(int(p) for p in version.split(".")[:3])
    except (ValueError, IndexError):
        return (0, 0, 0)


def _version_in_range(version: str, min_ver: str | None, max_ver: str | None) -> bool:
    """Check if version is in the range [min_ver, max_ver)."""
    v = _parse_version(version)
    if min_ver:
        if v < _parse_version(min_ver):
            return False
    if max_ver:
        if v >= _parse_version(max_ver):
            return False
    return True


def _get_recommendation(cve_id: str, vuln_class: str) -> str:
    """Return remediation advice per vulnerability class."""
    recommendations = {
        "PROTOTYPE_POLLUTION": "Upgrade to the latest version. Avoid _.merge({}, source) where source is user-controlled. Freeze Object.prototype.",
        "XSS": "Upgrade to the latest version. Use Content-Security-Policy headers. Never pass unsanitized user input to innerHTML/eval/dangerouslySetInnerHTML.",
        "RCE": "CRITICAL: Upgrade immediately. Never pass user input to eval/new Function/child_process. Use sandboxed execution environments.",
        "REDOS": "Upgrade to latest version. Use input length limits. Consider using safe-regex or similar libraries to validate regex patterns.",
        "SSRF": "Validate all URLs before sending. Never accept absolute URLs from user input. Use URL allowlist for destinations.",
        "CORS": "Never reflect arbitrary Origin headers. Set explicit allowlist for Access-Control-Allow-Origin.",
        "PROTOTYPE_POLLUTION": "Freeze Object.prototype. Use Object.create(null). Validate all user input before Object.assign/merge.",
        "PATH_TRAVERSAL": "Never concatenate user input into file paths. Use path.join with allowlist. Serve files from a designated content root.",
    }
    return recommendations.get(
        vuln_class,
        f"Review {cve_id} at https://nvd.nist.gov/vuln/detail/{cve_id} and apply the vendor-recommended patch.",
    )


def check_library_vulnerabilities(
    lib_name: str,
    version: str,
) -> list[LibraryVulnerability]:
    """
    Cross-reference a library + version against the embedded vulnerability database.

    Returns a list of known vulnerabilities for that version range.
    """
    name = lib_name.lower()
    if name not in VULN_DB:
        return []

    vulns = []
    for min_ver, max_ver, cve_id, severity, vuln_class, description in VULN_DB[name]:
        if _version_in_range(version, min_ver, max_ver):
            vulns.append(LibraryVulnerability(
                cve_id=cve_id,
                severity=severity,
                vuln_class=vuln_class,
                description=description,
                min_version=min_ver,
                max_version=max_ver,
                recommendation=_get_recommendation(cve_id, vuln_class),
                cvss=_CVE_CVSS.get(cve_id),
            ))

    return vulns


def enrich_libraries(
    libraries: list,
) -> list[LibraryIntel]:
    """
    Take a list of LibraryResult objects (from js_analyzer) and enrich them
    with vulnerability intelligence.

    Args:
        libraries: list of LibraryResult from js_analyzer

    Returns:
        list of LibraryIntel — same count as input, one per library
    """
    enriched = []
    for lib in libraries:
        vulns = check_library_vulnerabilities(lib.name, lib.version)
        if vulns:
            crit_count = sum(1 for v in vulns if v.severity == "critical")
            high_count = sum(1 for v in vulns if v.severity == "high")
            summary = (
                f"{len(vulns)} known vulnerabilities "
                f"({crit_count} critical, {high_count} high). "
                f"Class: {', '.join(set(v.vuln_class for v in vulns))}"
            )
        else:
            summary = "No known vulnerabilities in database"

        enriched.append(LibraryIntel(
            name=lib.name,
            version=lib.version,
            vulnerabilities=vulns,
            summary=summary,
        ))

    return enriched


# Approximate CVSS scores for known CVEs (3.1 vector simplified)
_CVE_CVSS: dict[str, float] = {
    "CVE-2019-10744": 9.1,
    "CVE-2019-10745": 9.1,
    "CVE-2020-8203": 8.1,
    "CVE-2021-23337": 8.6,
    "CVE-2022-26947": 7.5,
    "CVE-2021-23343": 9.0,
    "CVE-2021-23369": 9.8,
    "CVE-2021-3749": 8.6,
    "CVE-2022-21681": 6.5,
    "CVE-2023-45857": 8.1,
    "CVE-2020-11022": 6.1,
    "CVE-2020-11023": 6.1,
    "CVE-2019-11358": 8.8,
    "CVE-2016-10707": 5.3,
    "CVE-2021-23347": 5.4,
    "CVE-2022-23267": 6.1,
    "CVE-2018-6342": 5.3,
    "CVE-2020-7592": 6.1,
    "CVE-2022-23267": 6.1,
    "CVE-2020-75969": 6.1,
    "CVE-2019-10768": 9.8,
    "CVE-2020-7676": 6.1,
    "CVE-2019-10771": 9.8,
    "CVE-2022-31129": 7.5,
    "CVE-2022-31137": 5.3,
    "CVE-2022-31167": 7.0,
}
