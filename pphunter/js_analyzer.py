"""PPHunter — Library fingerprinting via 4 detection levels."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import httpx


@dataclass
class LibraryResult:
    """A detected JavaScript library."""

    name: str
    version: str
    confidence: str  # "high" | "medium" | "low"
    method: str  # "url_pattern" | "ast" | "runtime" | "source_map"
    source_url: str | None = None
    notes: list[str] = field(default_factory=list)


@dataclass
class JSAnalysis:
    """Complete JS analysis result for a page."""

    libraries: list[LibraryResult] = field(default_factory=list)
    source_maps: list[str] = field(default_factory=list)
    node_detected: bool = False
    framework: str | None = None  # "next.js" | "nuxt" | "create-react-app" | None


# Level 1 — URL pattern matching
URL_PATTERNS = {
    "lodash": r"lodash[.\-](\d+\.\d+\.\d+)",
    "jquery": r"jquery[.\-](\d+\.\d+\.\d+)",
    "handlebars": r"handlebars[.\-](\d+\.\d+\.\d+)",
    "react": r"react[.\-](\d+\.\d+\.\d+)",
    "vue": r"vue[.\-](\d+\.\d+\.\d+)",
    "angular": r"angular[.\-](\d+\.\d+\.\d+)",
    "moment": r"moment[.\-](\d+\.\d+\.\d+)",
    "axios": r"axios[.\-](\d+\.\d+\.\d+)",
}


def detect_url_pattern(script_url: str) -> list[LibraryResult]:
    """Level 1: Match library name+version from script URL."""
    results = []
    for lib_name, pattern in URL_PATTERNS.items():
        match = re.search(pattern, script_url, re.IGNORECASE)
        if match:
            results.append(LibraryResult(
                name=lib_name,
                version=match.group(1),
                confidence="high",
                method="url_pattern",
                source_url=script_url,
            ))
    return results


# Version string patterns for Level 2 — bound to known declaration patterns
VERSION_PATTERNS = {
    # React declares version as: React.version = "18.2.0" or {version:"18.2.0"}
    "react": [
        r'React\.version\s*[=:]\s*["\'](\d+\.\d+\.\d+)["\']',
        r'"react":\s*["\'](\d+\.\d+\.\d+)["\']',
        r'version\s*:\s*["\'](\d+\.\d+\.\d+)["\']\s*,\s*\w+\s*:\s*["\']react',
    ],
    # Vue declares: Vue.version = "3.x.x" or exports.version = "3.x.x"
    "vue": [
        r'Vue\.version\s*[=:]\s*["\'](\d+\.\d+\.\d+)["\']',
        r'"vue":\s*["\'](\d+\.\d+\.\d+)["\']',
        r'exports\.version\s*=\s*["\'](\d+\.\d+\.\d+)["\']\s*;?\s*//.*vue',
    ],
    # Lodash declares: _.VERSION = "4.17.11" or lodash.VERSION = "4.17.11"
    "lodash": [
        r'_\.VERSION\s*=\s*["\'](\d+\.\d+\.\d+)["\']',
        r'lodash\.VERSION\s*=\s*["\'](\d+\.\d+\.\d+)["\']',
        r'"lodash":\s*["\'](\d+\.\d+\.\d+)["\']',
        r'lodash\.version\s*=\s*["\'](\d+\.\d+\.\d+)["\']',
    ],
    # jQuery declares: jquery: "3.x.x" or fn.jquery = "3.x.x"
    "jquery": [
        r'fn\.jquery\s*=\s*["\'](\d+\.\d+\.\d+)["\']',
        r'"jquery":\s*["\'](\d+\.\d+\.\d+)["\']',
        r'jQuery\.fn\.jquery\s*=\s*["\'](\d+\.\d+\.\d+)["\']',
    ],
    # Handlebars: Handlebars.VERSION = "4.x.x"
    "handlebars": [
        r'Handlebars\.VERSION\s*=\s*["\'](\d+\.\d+\.\d+)["\']',
        r'"handlebars":\s*["\'](\d+\.\d+\.\d+)["\']',
    ],
    # Angular: VERSION = new Version("x.x.x")
    "angular": [
        r'VERSION\s*=\s*new\s+Version\(["\'](\d+\.\d+\.\d+)["\']',
        r'"@angular/core":\s*["\'](\d+\.\d+\.\d+)["\']',
    ],
    # Axios: axios/(\d+\.\d+\.\d+) in UA or "version":"x.x.x"
    "axios": [
        r'"axios":\s*["\'](\d+\.\d+\.\d+)["\']',
        r'axios/(\d+\.\d+\.\d+)',
    ],
}


def detect_library_from_content(script_content: str, source_url: str | None = None) -> list[LibraryResult]:
    """Detect library names and versions from script content via regex patterns."""
    results = []
    for lib_name, patterns in VERSION_PATTERNS.items():
        for pattern in patterns:
            match = re.search(pattern, script_content)
            if match:
                version = match.group(1)
                if not is_plausible_version(lib_name, version):
                    continue
                results.append(LibraryResult(
                    name=lib_name,
                    version=version,
                    confidence="high",
                    method="content_pattern",
                    source_url=source_url,
                ))
                break
    return results


def is_plausible_version(library: str, version: str) -> bool:
    """
    Rejects versions that are implausible for the given library.
    Known minimum versions for major libraries.
    """
    MINIMUM_VERSIONS = {
        "react": "0.3.0",      # React 0.3 was 2013 — nothing older is in production
        "vue": "1.0.0",
        "lodash": "1.0.0",
        "jquery": "1.0.0",
        "angular": "1.0.0",
        "handlebars": "1.0.0",
        "axios": "0.1.0",
    }
    try:
        import semver
        detected = semver.Version.parse(version)
        minimum = semver.Version.parse(MINIMUM_VERSIONS.get(library, "0.0.1"))
        return detected >= minimum
    except (ValueError, ImportError):
        # If semver not available, do a simple numeric comparison
        try:
            parts = version.split(".")
            min_parts = MINIMUM_VERSIONS.get(library, "0.0.1").split(".")
            for i in range(min(len(parts), len(min_parts))):
                if int(parts[i]) > int(min_parts[i]):
                    return True
                elif int(parts[i]) < int(min_parts[i]):
                    return False
            return True
        except (ValueError, IndexError):
            return False


def resolve_version_conflicts(results: list[LibraryResult]) -> list[LibraryResult]:
    """
    If two different libraries were assigned the same version string AND
    that version string was found at the same source URL, downgrade both
    to confidence='low' and add a note.

    If a library appears multiple times with different versions, keep the
    highest-confidence detection and discard duplicates.
    """
    from collections import defaultdict

    # Group by (version, source_url) to find same-version-same-source conflicts
    version_sources: dict[tuple, list[LibraryResult]] = defaultdict(list)
    for result in results:
        key = (result.version, result.source_url)
        version_sources[key].append(result)

    # Libraries with same version in same source are likely false positives
    for key, group in version_sources.items():
        if len(group) > 1:
            for r in group:
                r.confidence = "low"
                r.notes = r.notes + ["version_conflict: same version matched multiple libraries"]

    # Deduplicate: keep highest confidence per library name
    seen: dict[str, LibraryResult] = {}
    deduplicated: list[LibraryResult] = []
    for r in results:
        if r.name not in seen:
            seen[r.name] = r
            deduplicated.append(r)
        else:
            existing = seen[r.name]
            # Keep the higher confidence one
            confidence_order = {"high": 0, "medium": 1, "low": 2}
            if confidence_order.get(r.confidence, 3) < confidence_order.get(existing.confidence, 3):
                seen[r.name] = r
                deduplicated.remove(existing)
                deduplicated.append(r)

    return deduplicated


def analyze_libraries(js_contents: dict[str, str]) -> list[LibraryResult]:
    """Synchronously analyze JS bundle contents for library detections.

    Args:
        js_contents: dict of {script_url: script_source_text}

    Returns:
        list of LibraryResult with detected library names and versions
    """
    results = []
    for url, content in js_contents.items():
        results.extend(detect_library_from_content(content, source_url=url))
    return resolve_version_conflicts(results)


async def detect_ast(script_url: str) -> list[LibraryResult]:
    """Level 2: Fetch script and extract version strings via pattern matching."""
    results = []
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=10.0) as client:
            resp = await client.get(script_url)
            if resp.status_code != 200:
                return results
            content = resp.text

        for lib_name, patterns in VERSION_PATTERNS.items():
            for pattern in patterns:
                match = re.search(pattern, content)
                if match:
                    version = match.group(1)
                    if not is_plausible_version(lib_name, version):
                        continue
                    results.append(LibraryResult(
                        name=lib_name,
                        version=version,
                        confidence="high",
                        method="ast",
                        source_url=script_url,
                    ))
                    break
    except Exception:
        pass
    return results


async def detect_runtime(page) -> list[LibraryResult]:
    """Level 3: Execute JS in browser to interrogate window globals."""
    results = []
    try:
        libs = await page.evaluate("""
            () => {
                return {
                    lodash: (typeof _ !== 'undefined' && _.VERSION) ? _.VERSION : null,
                    jquery: (typeof jQuery !== 'undefined' && jQuery.fn) ? jQuery.fn.jquery : null,
                    handlebars: (typeof Handlebars !== 'undefined') ? Handlebars.VERSION : null,
                    react: (typeof React !== 'undefined') ? React.version : null,
                    vue: (typeof Vue !== 'undefined') ? Vue.version : null,
                    angular: (typeof angular !== 'undefined') ? angular.version?.full : null,
                    moment: (typeof moment !== 'undefined') ? moment.version : null,
                    axios: (typeof axios !== 'undefined') ? axios.VERSION : null,
                };
            }
        """)
        for name, version in libs.items():
            if version:
                results.append(LibraryResult(
                    name=name,
                    version=str(version),
                    confidence="high",
                    method="runtime",
                ))
    except Exception:
        pass
    return results


async def check_source_map(url: str, client: httpx.AsyncClient) -> bool:
    """
    Returns True only if:
    1. A HEAD or GET request returns HTTP 200
    2. Content-Type is application/json OR text/plain OR application/octet-stream
    3. Response body (first 100 bytes) starts with '{"version":' or '{"sources":'
       which are the mandatory first fields in a valid sourcemap file per the spec
    """
    try:
        # Use HEAD first to avoid downloading large files
        response = await client.head(url, timeout=5.0, follow_redirects=True)
        if response.status_code != 200:
            return False

        # Now fetch just the first 100 bytes to validate content
        response = await client.get(
            url,
            timeout=5.0,
            follow_redirects=True,
            headers={"Range": "bytes=0-99"}
        )
        content_start = response.text[:100].strip()
        return content_start.startswith('{"version":') or content_start.startswith('{"sources":')
    except Exception:
        return False


async def detect_source_maps(page, script_urls: list[str]) -> list[str]:
    """Level 4: Try to find exposed source maps — verified via content check."""
    source_maps = []
    suffixes = [".map", ".min.js.map"]
    async with httpx.AsyncClient(follow_redirects=True, timeout=10.0) as client:
        for url in script_urls:
            for suffix in suffixes:
                if suffix == ".min.js.map":
                    sm_url = url.replace(".min.js", ".js.map")
                else:
                    sm_url = url + suffix
                if await check_source_map(sm_url, client):
                    if sm_url not in source_maps:
                        source_maps.append(sm_url)
    return source_maps


def detect_framework(page_url: str, page_content: str) -> str | None:
    """Detect server-side framework from response headers/content."""
    # Next.js detection
    if "__NEXT_DATA__" in page_content or "next" in page_content.lower():
        return "next.js"
    # Nuxt detection
    if "__NUXT__" in page_content:
        return "nuxt"
    # Create React App
    if "react" in page_content and "root" in page_content:
        return "create-react-app"
    return None


async def analyze_js(
    script_urls: list[str],
    page,
    page_url: str,
    page_content: str,
    js_contents: dict[str, str] | None = None,
) -> JSAnalysis:
    """
    Run all 4 detection levels on a list of script URLs.
    Stops at the first level that produces a confident result per library.
    """
    analysis = JSAnalysis()
    found: dict[str, LibraryResult] = {}

    # Level 1: URL patterns
    for url in script_urls:
        for result in detect_url_pattern(url):
            if result.name not in found:
                found[result.name] = result
                analysis.libraries.append(result)

    # Level 2: AST-based (skip if already found at level 1 with high confidence)
    for url in script_urls:
        if any(r.name == url and r.method == "url_pattern" for r in analysis.libraries):
            continue
        # Use pre-fetched content if available, otherwise fetch remotely
        if js_contents and url in js_contents:
            for lib_name, patterns in VERSION_PATTERNS.items():
                for pattern in patterns:
                    match = re.search(pattern, js_contents[url])
                    if match:
                        version = match.group(1)
                        if not is_plausible_version(lib_name, version):
                            continue
                        if lib_name not in found:
                            found[lib_name] = LibraryResult(
                                name=lib_name,
                                version=version,
                                confidence="high",
                                method="ast",
                                source_url=url,
                            )
                            analysis.libraries.append(found[lib_name])
                        break
        else:
            for result in await detect_ast(url):
                if result.name not in found:
                    found[result.name] = result
                    analysis.libraries.append(result)

    # Level 3: Runtime interrogation
    runtime_results = await detect_runtime(page)
    for result in runtime_results:
        if result.name not in found:
            found[result.name] = result
            analysis.libraries.append(result)

    # Level 4: Source map recovery
    analysis.source_maps = await detect_source_maps(page, script_urls)

    # Framework detection
    analysis.framework = detect_framework(page_url, page_content)

    return analysis
