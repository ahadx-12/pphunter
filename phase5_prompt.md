# PPHunter — Phase 5 Agent Prompt (Updated)

---

## CONTEXT

Phase 1: 22 tests — crawler, JS analyzer, CSPP, gadget matching
Phase 2: 47 tests — SSPP, OOB, WAF encoder, PoC synthesizer, reporter
Phase 3: 55 tests — Lab, postMessage, GraphQL recon, AI layer, integration tests
Phase 4: 86 tests — auth, rate limiter, FP checker, report formats, smoke mode, API audit

**Real-world test results from live authorized target (minimax.io):**

Three issues observed that must be fixed BEFORE any Phase 5 modules are built:

1. Version regex false positives — React 1.6.2 and Vue 1.6.2 both matched the same `1.6.2`
   string from a shared webpack bundle chunk. The regex matched a version string in the wrong
   context.

2. Source map false positives — 143 source maps flagged from Cloudflare `?dpl=` query tokens
   containing `.map` as a substring. None were real source maps. The detector was pattern-matching
   URLs without verifying the file actually exists.

3. SPA/CDN blocking — Crawler captured 0 scripts because the target served a CDN edge response
   (app shell) rather than the actual SPA content. Headless Chromium was detected and served
   minimal HTML. 0 JSON endpoints found as a result.

These are fixed in Step 0 before any new module is written.

---

## STEP 0 — FIX REAL-WORLD BUGS (before anything else)

### 0a. Fix version regex false positives

**Root cause:** The Level 1 URL pattern regexes and Level 2/3 string extraction patterns are
matching version strings by proximity to a library name, not by binding to that library's
specific version declaration syntax.

**The problem in detail:**
Modern webpack bundles concatenate multiple library chunks. A string like:
```
"react-dom":"1.6.2","vue":"1.6.2"
```
...can cause both React and Vue detectors to match `1.6.2` if the regex looks for
`(react|vue).*?(\d+\.\d+\.\d+)` with a greedy match.

**Fix 1 — Tighten Level 2 string extraction patterns:**

Replace loose proximity patterns with declaration-bound patterns that require the version
string to appear in a known declaration context for that specific library:

```python
# OLD — too loose, matches version anywhere near library name
LIBRARY_VERSION_PATTERNS = {
    "react": r"react[^\"]*?[\"'](\d+\.\d+\.\d+)[\"']",
    "vue": r"vue[^\"]*?[\"'](\d+\.\d+\.\d+)[\"']",
}

# NEW — bound to known declaration patterns
LIBRARY_VERSION_PATTERNS = {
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
    # Lodash declares: _.VERSION = "4.17.11"
    "lodash": [
        r'_\.VERSION\s*=\s*["\'](\d+\.\d+\.\d+)["\']',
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
```

Each library now has a list of patterns. Try each in order and return the first match.

**Fix 2 — Conflict resolver:**

After running all library detections, check for version conflicts:

```python
def resolve_version_conflicts(results: list[LibraryResult]) -> list[LibraryResult]:
    """
    If two different libraries were assigned the same version string AND
    that version string was found at the same byte offset in the same bundle,
    downgrade both to confidence='low' and add a note.

    If a library appears multiple times with different versions, keep the
    highest-confidence detection and discard duplicates.
    """
    from collections import defaultdict
    version_sources = defaultdict(list)

    for result in results:
        key = (result.version, result.source_url if hasattr(result, 'source_url') else None)
        version_sources[key].append(result)

    resolved = []
    for key, group in version_sources.items():
        if len(group) > 1:
            # Same version from same source — likely a false positive
            for r in group:
                r.confidence = "low"
                r.notes = r.notes + ["version_conflict: same version matched multiple libraries"]
        resolved.extend(group)

    return resolved
```

Add `source_url: str | None = None` and `notes: list[str] = field(default_factory=list)`
to the `LibraryResult` dataclass.

**Fix 3 — Minimum version sanity check:**

Reject any detected version that fails a sanity check:
```python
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
        detected = semver.Version.parse(version)
        minimum = semver.Version.parse(MINIMUM_VERSIONS.get(library, "0.0.1"))
        return detected >= minimum
    except ValueError:
        return False
```

**Update tests:**
Add to `test_js_analyzer.py`:
- Assert React and Vue detection on the same bundle string `'"react":"1.6.2","vue":"1.6.2"'`
  does NOT produce two HIGH confidence results with the same version
- Assert conflict resolver marks them low confidence
- Assert `is_plausible_version("react", "0.0.1")` returns False
- Assert `is_plausible_version("react", "18.2.0")` returns True

---

### 0b. Fix source map false positives

**Root cause:** `js_analyzer.py` was appending `.map` to script URLs and flagging them as source
map exposures without verifying the file actually exists and is a valid source map.

**The fix — verify before flagging:**

```python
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
```

Replace the current source map detection with this verified check. A URL is only added to
`session.source_maps` if `check_source_map()` returns True.

**Expected result on re-scan:** 143 → 0 false positives. Real source maps (which start with
valid JSON containing `"version"` and `"sources"` keys) will still be detected.

**Update tests:**
Add to `test_js_analyzer.py`:
- Mock an httpx response: HEAD returns 200, GET returns `{"version":3,"sources":["app.js"]}` →
  assert source map is flagged
- Mock: HEAD returns 404 → assert NOT flagged
- Mock: HEAD returns 200 but body starts with `<!DOCTYPE html>` → assert NOT flagged
- Mock: URL contains `?dpl=abc123.map` pattern → HEAD returns 403 → assert NOT flagged

---

### 0c. Fix SPA/CDN blocking — headless browser stealth

**Root cause:** Cloudflare Bot Management (and similar) detects headless Chromium and serves
a minimal challenge page or app shell instead of the real SPA. The crawler received the CDN
edge response, not the application.

**The fix — realistic browser fingerprinting in Playwright launch options:**

```python
# In crawler.py, replace:
browser = await p.chromium.launch(headless=True)

# With:
browser = await p.chromium.launch(
    headless=True,
    args=[
        "--disable-blink-features=AutomationControlled",
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--disable-web-security",
        "--disable-features=VizDisplayCompositor",
        "--user-agent=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    ]
)

context = await browser.new_context(
    viewport={"width": 1920, "height": 1080},
    user_agent="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
               "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    locale="en-US",
    timezone_id="America/New_York",
    extra_http_headers={
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,"
                  "image/webp,image/apng,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1",
        "Upgrade-Insecure-Requests": "1",
    }
)

# Inject automation detection bypass script before any navigation
await context.add_init_script("""
    Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
    Object.defineProperty(navigator, 'plugins', { get: () => [1, 2, 3] });
    Object.defineProperty(navigator, 'languages', { get: () => ['en-US', 'en'] });
    window.chrome = { runtime: {} };
""")

page = await context.new_page()
```

**Additional stealth: wait for SPA hydration:**

After initial page load, many SPAs need time to hydrate (React/Vue/Angular mounting).
The crawler currently waits for `networkidle` but some SPAs never reach true networkidle
due to polling or websockets.

Replace the wait strategy with a smarter approach:

```python
async def wait_for_spa_ready(page: Page, timeout: int = 15000) -> None:
    """
    Waits for the SPA to be ready using multiple signals:
    1. DOMContentLoaded
    2. Initial JS bundle execution complete (no more script tags being added)
    3. At least one XHR/fetch request has completed (indicates API calls made)
    4. Falls back to a 3-second timeout if none of the above trigger
    """
    try:
        # Wait for network to settle — but with a shorter timeout than default
        await page.wait_for_load_state("networkidle", timeout=timeout)
    except TimeoutError:
        # If networkidle never fires (polling apps, websockets), wait 3s then proceed
        await page.wait_for_timeout(3000)

    # Additional wait for React/Vue hydration
    try:
        await page.wait_for_function(
            """() => {
                // Check if React has mounted (React 18 hydration marker)
                const root = document.getElementById('root') || document.getElementById('app');
                if (root && root._reactFiber) return true;
                // Check if Vue has mounted
                if (root && root.__vue_app__) return true;
                // Fall through after DOMContentLoaded
                return document.readyState === 'complete';
            }""",
            timeout=5000
        )
    except TimeoutError:
        pass  # Proceed anyway — not all SPAs expose these markers
```

**Note on CDN/WAF blocking:**
The stealth launch options above bypass basic headless detection. However, enterprise-grade
WAF products (Cloudflare Enterprise, Akamai Bot Manager) use behavioral analysis and TLS
fingerprinting that Playwright cannot fully bypass. When the target profiler detects a WAF,
add a note to the report: "Advanced WAF detected — manual browser session recommended for
complete surface enumeration. Use --auth cookie with a manually captured session."

**Update tests:**
Add to `test_crawler.py`:
- Assert browser launch args include `--disable-blink-features=AutomationControlled`
- Assert `add_init_script` was called (mock the context and verify the call)
- Assert `wait_for_spa_ready` handles `TimeoutError` from `networkidle` gracefully
  (mock `wait_for_load_state` to raise TimeoutError, assert crawl still completes)

---

### 0d. Run full test suite after bug fixes

After all three fixes:
```bash
pytest tests/ integration_tests/ -v --asyncio-mode=auto
```
Must still show 86 passed. If any test broke due to the crawler changes, fix it before
proceeding. Do not move to Phase 5 new modules until 86 is stable.

---

## STEP 1 — scope_guard.py

[Same as original Phase 5 prompt — no changes]

A centralized enforcement layer that wraps every outbound request and blocks anything
targeting a host not in the defined scope list.

```python
class ScopeGuard:
    def __init__(self, scope: list[str])
    def is_in_scope(self, url: str) -> bool
    def assert_in_scope(self, url: str) -> None
    def filter_urls(self, urls: list[str]) -> list[str]
    def wrap_httpx(self, client: httpx.AsyncClient) -> httpx.AsyncClient
```

Supports: exact hostname, `*.wildcard` subdomain, IP address, IP+port, CIDR notation.
Uses Python stdlib `ipaddress` — no new dependencies.

```python
class ScopeViolationError(Exception):
    def __init__(self, url: str, scope: list[str])
```

Integrate into crawler.py (replace manual host comparison) and all httpx call sites.

**Tests** (`tests/test_scope_guard.py`):
- Exact match: `app.example.com` scope → `app.example.com` in, `evil.com` out
- Wildcard: `*.example.com` → `api.example.com` in, `example.com` out (no root match)
- CIDR: `10.0.0.0/8` → `10.0.0.5` in, `192.168.1.1` out
- `assert_in_scope()` raises `ScopeViolationError` on out-of-scope URL
- `wrap_httpx()` raises `ScopeViolationError` when out-of-scope request attempted

---

## STEP 2 — session_store.py

Save and resume scan sessions. Real targets take time and scans get interrupted.

```python
class SessionStore:
    def __init__(self, store_dir: str = "~/.pphunter/sessions")
    def save(self, session_id: str, data: dict) -> str
    def load(self, session_id: str) -> dict | None
    def list_sessions(self) -> list[dict]
    def delete(self, session_id: str) -> bool
    def checkpoint(self, session_id: str, module: str, data: dict) -> None
    def get_last_checkpoint(self, session_id: str) -> dict | None
```

Auth credentials are NEVER written to disk. Raw HTTP response bodies are excluded.
Use temp directory in all tests — never write to `~/.pphunter` during testing.

**CLI flags:** `--session-id`, `--list-sessions`, `--delete-session`

**Tests** (`tests/test_session_store.py`):
- Save/load roundtrip, assert fields match
- Assert auth credentials not in saved file
- Checkpoint save/load, assert module name matches
- List and delete operations

---

## STEP 3 — target_profiler.py

Pre-scan fingerprinting that configures the scan strategy before the crawler runs.

```python
@dataclass
class TargetProfile:
    target_type: str           # "spa" | "ssr" | "api" | "static" | "unknown"
    framework: str | None
    has_graphql: bool
    likely_node_backend: bool
    waf_detected: bool
    waf_type: str | None       # "cloudflare" | "akamai" | "aws_waf" | "generic" | None
    recommended_rate: float
    recommended_stealth: bool
    json_api_present: bool
    auth_required: bool
    notes: list[str]
```

Detection signals:
- SPA: `<div id="root">` or `<div id="app">` in response body
- Framework: `__NEXT_DATA__`, `x-powered-by` header, `__nuxt` global
- WAF: `cf-ray` header (Cloudflare), `x-amzn-requestid` (AWS), 403 on first request
- GraphQL: probe `POST /graphql` with `{"query":"{__typename}"}` — 200 with `{"data":` = found
- Rate limiting: 5 rapid requests, check for 429 or response time increase > 3x

**WAF note in report:** When WAF detected, add to profile notes:
`"WAF detected — stealth mode enabled. If 0 scripts captured, use --auth cookie with manually captured session."`

This note directly addresses the live test finding.

**Tests** (`tests/test_target_profiler.py`):
- Lab: assert `json_api_present=True`, `has_graphql=True`, `auth_required=False`
- Mock Cloudflare response (cf-ray header): assert `waf_detected=True, waf_type="cloudflare"`
- Mock Next.js response (__NEXT_DATA__ in body): assert `framework="next.js"`

---

## STEP 4 — Expanded gadget database (9 → 25 entries)

Add 16 new entries covering current npm ecosystem. Run `validate_gadget_db.py` after.

New entries:
```
GADGET-010: flat <5.0.0 — path traversal PP — RCE — CVSS 9.0 — server
GADGET-011: qs <6.7.3 — CVE-2022-24999 — DoS — CVSS 7.5 — server
GADGET-012: express <4.18.2 — indirect via qs — DoS — CVSS 7.5 — server
GADGET-013: mongoose <6.4.6 — CVE-2022-24901 — PP via query — CVSS 7.3 — server
GADGET-014: node-fetch <2.6.7 — CVE-2022-0235 — PP via redirect — CVSS 8.8 — server
GADGET-015: joi <17.6.0 — PP via object key validation — CVSS 6.5 — both
GADGET-016: ajv <8.11.0 — PP via JSON schema — CVSS 7.5 — both
GADGET-017: merge <2.1.1 — CVE-2018-16490 — PP via deep merge — CVSS 9.8 — both
GADGET-018: deep-extend <0.6.0 — CVE-2018-3750 — CVSS 9.8 — both
GADGET-019: mixin-deep <1.3.2 — CVE-2019-10746 — CVSS 9.8 — both
GADGET-020: set-value <3.0.1 — CVE-2019-10747 — CVSS 9.8 — both
GADGET-021: object-path <0.11.6 — CVE-2021-23434 — CVSS 8.6 — both
GADGET-022: immer <9.0.6 — CVE-2021-23436 — RCE via produce() — CVSS 9.8 — both
GADGET-023: nunjucks <3.2.3 — PP via template context — RCE — CVSS 9.8 — server
GADGET-024: angular <1.9.5 — CVE-2022-25844 — XSS — CVSS 7.5 — client
GADGET-025: dompurify <2.4.0 — PP bypass leads to XSS — CVSS 8.2 — client
```

Validate: `python scripts/validate_gadget_db.py` → `OK — 25 gadgets validated`

Add 2 new test cases to `test_gadget_matcher.py`:
- `immer@9.0.5` matches GADGET-022
- `dompurify@2.3.0` matches GADGET-025, impact=XSS

---

## STEP 5 — diff_scanner.py

Compare two scan reports. Surfaces new PP surfaces, library regressions, new gadget chains.

```python
@dataclass
class ScanDiff:
    scan_a_date: str
    scan_b_date: str
    target: str
    new_libraries: list[dict]
    removed_libraries: list[dict]
    version_changes: list[dict]      # [{name, version_a, version_b, is_regression}]
    new_cspp_findings: list[dict]
    resolved_cspp_findings: list[dict]
    new_sspp_findings: list[dict]
    resolved_sspp_findings: list[dict]
    new_gadgets: list[dict]
    resolved_gadgets: list[dict]
    new_source_maps: list[str]
    resolved_source_maps: list[str]
    regression_detected: bool
    new_critical_findings: bool
    summary: str

def diff_reports(report_a: dict, report_b: dict) -> ScanDiff
```

Version regression: `is_regression=True` when version in B is lower than A (downgrade),
or B version has a gadget match and A version did not.

**CLI:** `python -m pphunter --diff old.json new.json --output diff.md`

**Tests** (`tests/test_diff_scanner.py`):
- lodash 4.17.11 → 4.17.21: version change detected, is_regression=False
- lodash 4.17.21 → 4.17.11 (downgrade): regression_detected=True
- New CSPP finding in B: new_critical_findings=True
- Source map in A not in B: resolved_source_maps has entry

---

## STEP 6 — evidence_bundler.py

Packages all findings into a disclosure-ready ZIP.

```
pphunter_disclosure_TIMESTAMP.zip
├── README.txt
├── report.json
├── report.md
├── report.html
└── evidence/
    ├── CSPP-001/
    │   ├── finding.md
    │   ├── curl_poc.sh       (executable)
    │   ├── waf_variants.json
    │   └── cvss.txt
    └── SSPP-001/
        ├── finding.md
        ├── curl_poc.sh
        └── cvss.txt
```

README.txt notes that all PoC payloads use safe defaults (alert(document.domain), id command).

**CLI:** `--bundle` flag added to full scan command.

**Tests** (`tests/test_evidence_bundler.py`):
- ZIP created, contains report.json, report.md, README.txt
- evidence/ has subdirectory per finding
- curl_poc.sh is executable
- ZIP does not contain auth credentials

---

## STEP 7 — integration test: test_lab_field.py

Full engagement workflow simulation:
1. Profile target
2. Crawl with cookie auth
3. Save session checkpoint, simulate resume
4. Run full detection chain
5. False positive verification on all CSPP findings
6. Bundle evidence
7. Diff report against itself (0 changes expected)

This is the mandatory positive for Phase 5 — same requirement level as CSPP positive (P1),
SSPP positive (P2), and full chain positive (P3).

---

## BUILD DISCIPLINE — PHASE 5

```
Step 0a: Fix version regex false positives
         Add conflict resolver and sanity check to js_analyzer.py
         Add tests to test_js_analyzer.py
         → pytest tests/ integration_tests/ -v → still 86 passed

Step 0b: Fix source map false positives
         Add check_source_map() with HEAD + content validation
         Add tests to test_js_analyzer.py
         → pytest tests/ integration_tests/ -v → still 86 passed

Step 0c: Fix SPA/CDN blocking
         Add stealth launch args to crawler.py
         Add wait_for_spa_ready() replacing networkidle wait
         Add tests to test_crawler.py
         → pytest tests/ integration_tests/ -v → still 86 passed

Step 0d: Confirm 86 still pass before proceeding

Step 1:  scope_guard.py → test_scope_guard.py → integrate into crawler + httpx
         → pytest → 86 + scope tests pass

Step 2:  session_store.py → test_session_store.py → must pass

Step 3:  target_profiler.py → test_target_profiler.py → wire into cli.py

Step 4:  Expand gadget_db.json → validate → update test_gadget_matcher.py

Step 5:  diff_scanner.py → test_diff_scanner.py → wire --diff into cli.py

Step 6:  evidence_bundler.py → test_evidence_bundler.py → wire --bundle into cli.py

Step 7:  integration_tests/test_lab_field.py → mandatory positive

Step 8:  Full suite: pytest tests/ integration_tests/ -v --asyncio-mode=auto → 0 failures

Step 9:  CLI end-to-end against Lab:
         python -m pphunter \
           --target http://127.0.0.1:{LAB_PORT} \
           --scope 127.0.0.1 \
           --modules all --graphql --format all --bundle \
           --output /tmp/pphunter_p5_report.json
         Verify: ZIP created, evidence/ has per-finding dirs

         python -m pphunter \
           --diff /tmp/pphunter_p4_report.json /tmp/pphunter_p5_report.json \
           --output /tmp/pphunter_diff.md
         Verify: diff file created

Step 10: Report final output
```

---

## WHAT DONE LOOKS LIKE

Phase 5 is complete when:

1. `pytest tests/ integration_tests/ -v --asyncio-mode=auto` → 0 failures (86 + all Phase 5)
2. Re-running against minimax.io (or equivalent CDN-protected SPA) produces:
   - 0 source map false positives (verified check working)
   - No cross-library version string conflicts (conflict resolver working)
   - Scripts captured > 0 (stealth browser working) — or clear WAF note if still blocked
3. `validate_gadget_db.py` → `OK — 25 gadgets validated`
4. `test_lab_field.py` → full engagement workflow passes
5. CLI `--bundle` → ZIP with evidence directories per finding
6. CLI `--diff` → diff report produced

When all 6 conditions are met, output:
- Full `pytest tests/ integration_tests/ -v` output
- Total test count across all phases
- Confirm which of the 3 real-world bugs are fixed and how they were verified

---

## CONSTRAINTS

All Phase 1-4 constraints carry forward plus:
- `check_source_map()` makes at most 2 requests per candidate URL (HEAD + partial GET)
  and has a 5-second timeout — it must not slow the scan significantly
- Stealth browser args apply to ALL scans — not just when WAF is detected
- `ScopeGuard` is the single source of scope truth — no other module does host comparison
- `SessionStore` never writes auth credentials to disk
- The disclosure ZIP never contains raw HTTP response bodies
- CIDR support uses only Python stdlib `ipaddress`
- `diff_scanner.py` makes zero network calls

Begin with Step 0a.
