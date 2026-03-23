# PPHunter — Phase 4 Agent Prompt

---

## CONTEXT

Phase 1: 22 tests — crawler, JS analyzer, CSPP detection, gadget matching.
Phase 2: 47 tests — SSPP detection, OOB handler, WAF encoder, PoC synthesizer, reporter.
Phase 3: 55 tests — Lab, postMessage surface, GraphQL recon, AI layer, integration tests.

**Known issues from Phase 3 fixes to resolve before anything else:**

1. **API drift** — `g.cvss_score` was used in test code but the dataclass field is `g.cvss`. Field names
   drifted between spec and implementation. Phase 4 starts with an API audit.

2. **Crawler does not store JS source text** — `detect_postmessage_surfaces` had to be fixed to scan
   `index.html` directly because the crawler doesn't fetch and store JS source content as text.
   `js_analyzer` and `graphql_recon` are each independently re-fetching content. This is wasteful
   and breaks the architecture — the crawler is supposed to be the single data collection layer.

3. **`synthesize()` call signature had undocumented required args** — the PoC synthesizer API
   diverged from the prompt spec during Phase 2. The full_chain test required manual correction.

All three are fixed in the API audit step before any new module is built.

---

## PHASE 4 MISSION

Build and test:

1. **API audit** — lock down all dataclass field names and function signatures across all modules
2. `auth.py` — authentication support (cookie injection, Bearer token, form-based login)
3. `rate_limiter.py` — configurable request rate limiting and stealth mode
4. `false_positive_checker.py` — second-pass CSPP confirmation to eliminate noise
5. `report_formats.py` — Markdown and HTML report output (in addition to existing JSON)
6. Updated `crawler.py` — fetch and store JS source text so all modules share one copy
7. Updated `cli.py` — `--auth`, `--rate`, `--stealth`, `--format`, `--smoke` flags
8. Updated `lab/app.py` — add authenticated routes to test auth module

All 55 Phase 1-3 tests must still pass at the end.

---

## PHASE 4 PROJECT STRUCTURE

```
pphunter/
├── pphunter/
│   ├── auth.py                    # NEW
│   ├── rate_limiter.py            # NEW
│   ├── false_positive_checker.py  # NEW
│   ├── report_formats.py          # NEW
│   └── crawler.py                 # UPDATE — add js_contents to Session
├── lab/
│   └── app.py                     # UPDATE — add authenticated routes
├── tests/
│   ├── test_auth.py               # NEW
│   ├── test_rate_limiter.py       # NEW
│   └── test_false_positive.py     # NEW
└── integration_tests/
    └── test_lab_auth.py           # NEW
```

---

## STEP 0 — API AUDIT (do this before writing any new code)

### 0a. Audit all dataclass field names

Run this audit across every dataclass in the codebase. For each one, confirm the field name used
in the dataclass definition matches every usage site (tests, integration tests, cli.py, reporter.py).

Dataclasses to audit:
- `Session` (crawler.py)
- `LibraryResult`, `JSAnalysis` (js_analyzer.py)
- `InputSurface` (input_surface.py)
- `CSPPResult` (cspp_detector.py)
- `SSPPResult` (sspp_detector.py)
- `OOBCallback` (oob_handler.py)
- `EncodedPayload` (waf_encoder.py)
- `GadgetMatch` (gadget_matcher.py)
- `PoCPackage` (poc_synthesizer.py)
- `GraphQLOperation`, `GraphQLReconResult` (graphql_recon.py)

For each dataclass, output a table:
```
Field name in definition | Used as in tests | Match?
```

Fix any mismatches. Run `pytest tests/ integration_tests/ -v` — must still show 55 passed.

### 0b. Audit function signatures

Check that these functions match their call sites exactly:

- `crawl(target, scope, timeout)` — confirm arg names and defaults match all call sites
- `match_gadgets(libraries, side, pollution_confirmed)` — confirm arg order
- `synthesize(findings, gadgets, target, encoder)` — confirm all required args are documented
- `detect_sspp(session, oob, techniques, timeout)` — confirm defaults
- `detect_cspp(page, surface, payloads, baseline)` — confirm arg types

Document any discrepancies found and fix them. After fixes, run `pytest tests/ integration_tests/ -v`
— must still show 55 passed.

### 0c. Fix crawler JS content storage

Update the `Session` dataclass to include:

```python
@dataclass
class Session:
    target: str
    scope: list[str]
    scripts: list[str]
    requests: list[dict]
    proto_baseline: dict
    url_params: list[str]
    json_endpoints: list[str]
    js_contents: dict[str, str]   # NEW — {script_url: source_text}
    html_contents: dict[str, str] # NEW — {page_url: html_text}
```

In `crawler.py`, after intercepting each script URL, fetch its content with `httpx` and store it
in `session.js_contents`. Also store the main page HTML in `session.html_contents`.

Update `js_analyzer.py`, `graphql_recon.py`, and `postmessage_surface` detection to consume
`session.js_contents` and `session.html_contents` instead of re-fetching independently.

After this change, run `pytest tests/ integration_tests/ -v` — must still show 55 passed.
The integration tests will now exercise the unified content fetching path.

---

## STEP 1 — auth.py

Real SaaS targets require authentication. Without it the crawler only sees the public surface.
The auth module injects credentials before the crawl begins.

**Three auth modes:**

### Mode 1 — Cookie injection
Inject pre-captured session cookies directly into the Playwright browser context before navigation.
Use case: you've logged in manually, exported cookies, paste them into PPHunter.

```python
@dataclass
class CookieAuth:
    cookies: list[dict]   # [{name, value, domain, path}]
    mode: str = "cookie"
```

### Mode 2 — Bearer token injection
Inject an Authorization header into all requests matching the scope.

```python
@dataclass
class BearerAuth:
    token: str
    header_name: str = "Authorization"
    header_value_prefix: str = "Bearer"
    mode: str = "bearer"
```

### Mode 3 — Form-based login
Navigate to a login page, fill in credentials, submit, detect successful auth by checking
for redirect away from the login page or by checking for a known post-login element.

```python
@dataclass
class FormAuth:
    login_url: str
    username_selector: str    # CSS selector for username field
    password_selector: str    # CSS selector for password field
    submit_selector: str      # CSS selector for submit button
    username: str
    password: str
    success_url_contains: str | None = None  # if set, confirm this appears in URL after login
    success_selector: str | None = None      # if set, confirm this element exists after login
    mode: str = "form"
```

**Auth module interface:**

```python
AuthConfig = CookieAuth | BearerAuth | FormAuth

async def apply_auth(page: Page, context: BrowserContext, auth: AuthConfig) -> bool:
    """
    Applies authentication to the Playwright browser context.
    Returns True if auth was successfully applied, False if it failed.
    """
    ...

async def verify_auth(page: Page, auth: AuthConfig) -> bool:
    """
    Verifies authentication is still active after applying.
    For cookie/bearer: checks that a scope-matching request returns non-401.
    For form: checks success_url_contains or success_selector.
    """
    ...
```

**Integration with crawler:**
`crawl()` accepts an optional `auth: AuthConfig | None = None` parameter.
If provided, `apply_auth()` is called before the first navigation.

**Auth config from CLI:**
```bash
# Cookie mode (paste cookie string)
--auth cookie --auth-value "session=abc123; csrf=xyz"

# Bearer mode
--auth bearer --auth-value "eyJhbGc..."

# Form mode
--auth form \
  --auth-login-url https://app.example.com/login \
  --auth-username-selector "input[name=email]" \
  --auth-password-selector "input[name=password]" \
  --auth-submit-selector "button[type=submit]" \
  --auth-username user@example.com \
  --auth-password hunter2
```

**Add to Lab for testing:**

Add these routes to `lab/app.py`:

```python
# Simple session store
sessions = {}

async def handle_login(request):
    """POST /auth/login — accepts {username, password}, sets session cookie"""
    body = await request.json()
    if body.get("username") == "testuser" and body.get("password") == "testpass":
        session_id = "lab_session_abc123"
        sessions[session_id] = {"user": "testuser", "role": "admin"}
        response = web.Response(
            text=json.dumps({"status": "ok", "user": "testuser"}),
            content_type="application/json"
        )
        response.set_cookie("session", session_id)
        return response
    return web.Response(
        text=json.dumps({"error": "invalid credentials"}),
        content_type="application/json",
        status=401
    )

async def handle_protected(request):
    """GET /api/protected — requires valid session cookie"""
    session_id = request.cookies.get("session")
    if not session_id or session_id not in sessions:
        return web.Response(
            text=json.dumps({"error": "unauthorized"}),
            content_type="application/json",
            status=401
        )
    return web.Response(
        text=json.dumps({"secret": "admin_data", "users": sessions}),
        content_type="application/json"
    )
```

Register routes: `POST /auth/login`, `GET /api/protected`.

**Test for auth.py** (`tests/test_auth.py`):
- Cookie mode: inject `session=lab_session_abc123` cookie into browser context,
  assert `GET /api/protected` returns 200
- Bearer mode: inject `Authorization: Bearer lab_token_xyz` header,
  assert it appears in requests to scope-matching URLs
- Form mode: start Lab, call `apply_auth()` with Lab login URL and credentials,
  assert `verify_auth()` returns True
- Assert `apply_auth()` returns False when wrong credentials provided to form mode

**Integration test** (`integration_tests/test_lab_auth.py`):
- Start Lab
- Apply form auth with username=testuser, password=testpass
- Run crawler with auth applied
- Assert `/api/protected` appears in session.json_endpoints (was authenticated)
- Assert session.requests contains at least one request to `/api/protected` with status 200

---

## STEP 2 — rate_limiter.py

Without rate limiting PPHunter will get blocked or flagged on real targets.
The rate limiter wraps all outbound requests with configurable delays and optional jitter.

```python
@dataclass
class RateLimitConfig:
    requests_per_second: float = 2.0    # default: 2 req/sec
    jitter_ms: int = 200                # ± random jitter in ms
    stealth_mode: bool = False          # if True, uses stealth profile (see below)
    user_agent_rotation: bool = False   # rotate UA per request
    burst_limit: int = 5                # max concurrent requests before throttling

class RateLimiter:
    def __init__(self, config: RateLimitConfig)
    async def acquire(self) -> None      # call before each request, sleeps as needed
    async def release(self) -> None      # call after each request
    def get_headers(self) -> dict        # returns current UA and any stealth headers
    def reset_stats(self) -> None
    def get_stats(self) -> dict          # {total_requests, total_wait_ms, avg_rps}
```

**Stealth mode profile** (when `stealth_mode=True`):
- Rate drops to 0.5 req/sec
- Jitter increases to 500ms-2000ms (random in range)
- User-Agent rotates from a curated list of real browser UA strings
- Adds realistic browser headers: `Accept`, `Accept-Language`, `Accept-Encoding`, `Sec-Fetch-*`
- Never sends requests in round-number intervals (e.g. exactly 1000ms — looks automated)

**Curated UA list (minimum 5 entries):**
```python
STEALTH_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
]
```

**Integration with crawler:**
`crawl()` accepts optional `rate_limit: RateLimitConfig | None = None`.
If provided, the rate limiter wraps all httpx fetches (for JS content) and adds delays between
Playwright navigations.

**CLI flags:**
```bash
--rate 2.0          # requests per second (default 2.0)
--stealth           # enables stealth mode (0.5 rps, jitter, UA rotation)
```

**Test for rate_limiter.py** (`tests/test_rate_limiter.py`):
- Assert that 5 requests with `requests_per_second=1.0` take at least 4 seconds
- Assert that `get_stats()` returns correct total_requests count
- Assert stealth mode reduces rps below 1.0
- Assert `get_headers()` returns different User-Agent strings on rotation
- These tests do not require network — mock the timing with `asyncio.sleep` measurement

---

## STEP 3 — false_positive_checker.py

The current CSPP detector uses a single injection and heap diff. This produces false positives
when the target app happens to set a property with the same name as the canary key, or when
timing issues cause a race between page load and injection.

The false positive checker runs a second-pass confirmation using a different canary key and
verifies the pollution is actually user-controlled.

```python
@dataclass
class FPCheckResult:
    original_result: CSPPResult
    confirmed: bool             # True if second-pass also confirmed pollution
    second_canary_key: str      # the key used in second pass
    second_canary_found: bool   # True if second key appeared on Object.prototype
    is_false_positive: bool     # True if original confirmed but second pass failed
    confidence: str             # "high" | "medium" | "low"
```

```python
async def verify_cspp_result(
    page: Page,
    result: CSPPResult,
    baseline: dict
) -> FPCheckResult:
```

**Protocol:**
1. Take a confirmed `CSPPResult` as input.
2. Generate a second unique canary key: `f"pphunter_fp_{uuid4().hex[:8]}"` — different from `pphunter_test`.
3. Replace the canary key in `result.payload_used` with the new key.
4. Reload the page, inject the modified payload via the same surface.
5. Snapshot heap. Check if the new canary key appears.
6. If yes → `confirmed=True`, `is_false_positive=False`, `confidence="high"`.
7. If no → `confirmed=False`, `is_false_positive=True`, `confidence="low"` — mark original as FP.
8. Also check: does the original canary key `pphunter_test` appear on the baseline
   (before any injection)? If yes → the target app uses this property name natively → false positive.
   Set `confidence="low"` on the original finding.

**Integration with cspp_detector:**
After `detect_cspp()` returns confirmed results, automatically run `verify_cspp_result()` on each.
Filter out false positives before results are passed to gadget_matcher. Log a warning for any FP.

**Test for false_positive_checker.py** (`tests/test_false_positive.py`):
- True positive: Lab's vulnerable page — second pass should also confirm. Assert `is_false_positive=False`.
- Simulated false positive: create a page that sets `window.Object.prototype.pphunter_test = 'native'`
  on load (before any injection). The baseline check should catch this and flag as FP.
  Assert `is_false_positive=True`.
- Assert `confidence="high"` for a confirmed two-pass result.
- Assert `confidence="low"` for a baseline-contaminated result.

---

## STEP 4 — report_formats.py

Add Markdown and HTML report output alongside the existing JSON.

```python
class ReportFormatter:
    def to_markdown(self, report: dict) -> str
    def to_html(self, report: dict) -> str
    def to_json(self, report: dict) -> str   # wraps existing JSON serialization
    def save(self, report: dict, path: str, fmt: str = "json") -> None
        # fmt: "json" | "md" | "html"
```

### Markdown format

Structure:
```markdown
# PPHunter Report

**Target:** https://app.example.com
**Date:** 2026-03-21
**Version:** 0.2.0

---

## Summary

| Metric | Value |
|--------|-------|
| Total Findings | 3 |
| Critical | 1 |
| High | 2 |
| Libraries Detected | 2 |

---

## Findings

### CSPP-001 — Client-Side Prototype Pollution (HIGH)

**Surface:** URL hash fragment
**Confirmed:** Yes
**Payload:** `#__proto__[pphunter_test]=1`
**Tier:** tier1_canonical

#### Gadget Chains

| Library | Version | Impact | CVE | CVSS |
|---------|---------|--------|-----|------|
| lodash | 4.17.11 | XSS | CVE-2020-8203 | 7.4 |

#### Proof of Concept

```
curl -s 'https://app.example.com/#__proto__[sourceURL]=\u2028\u2029alert(document.domain)'
```

**WAF-Encoded Variants:** 6 available (see JSON report)

---

## Libraries Detected

| Name | Version | Confidence | Method |
|------|---------|------------|--------|
| lodash | 4.17.11 | high | runtime |

---

## GraphQL Recon

**Endpoint:** /graphql
**Introspection:** Disabled
**Operations Found:** 3

| Operation | Type | High Value |
|-----------|------|------------|
| GetUser | query | No |
| UpdateUser | mutation | Yes — ID argument |
```

### HTML format

A self-contained single HTML file with:
- Inline CSS (dark theme matching FaustHack — `#080808` bg, `#111111` cards, `#c8a96e` accent)
- No external dependencies — everything inline
- Collapsible finding sections (pure CSS using `<details>/<summary>`)
- A summary table at the top
- Copy-to-clipboard button for each curl PoC (pure JS, no libraries)
- Severity color coding: CRITICAL=red, HIGH=orange, MEDIUM=yellow, LOW=gray

The HTML report must be a valid standalone file — opening it in a browser with no network
connection should render fully.

**CLI flag:**
```bash
--format json       # default
--format md
--format html
--format all        # writes report.json, report.md, report.html
```

**Test for report_formats.py** (add to existing tests):
- Assert Markdown output contains `# PPHunter Report` header
- Assert Markdown output contains a findings table when findings are present
- Assert HTML output is a valid HTML document (contains `<!DOCTYPE html>` and `</html>`)
- Assert HTML output contains the finding ID when findings are present
- Assert `save()` writes a file that exists on disk with correct extension
- These tests use a mock report dict — no network, no browser

---

## STEP 5 — SMOKE MODE

Add `--smoke` flag to CLI. Smoke mode runs only passive checks — no injection, no payload sending.
It is safe to run against any target without authorization concerns.

**What smoke mode does:**
- Runs crawler (passive — just observes what the browser loads normally)
- Runs js_analyzer (reads what was loaded — no extra fetches beyond what browser already did)
- Runs graphql_recon (reads bundle content — no extra requests)
- Runs gadget_matcher (looks up loaded library versions against gadget_db — no requests)
- Does NOT run: cspp_detector, sspp_detector, poc_synthesizer, oob_handler, waf_encoder

**Output in smoke mode:**
A report showing:
- Libraries detected and any known-vulnerable versions
- GraphQL operations found in bundles
- Source maps exposed
- Gadget chains that would be viable IF pollution were confirmed
- Message: "Smoke mode — no injection performed. Run without --smoke to confirm exploitability."

**Use case:** Initial reconnaissance pass. Safe for use during scope confirmation before active testing.

**Add to cli.py:**
```python
if args.smoke:
    # Skip all injection modules
    modules_to_run = ["crawler", "js_analyzer", "graphql_recon", "gadget_matcher"]
```

**Test:** Add one test asserting that with `--smoke`, `cspp_detector` is not called.
Use a mock/spy on `detect_cspp` and assert it was never invoked.

---

## STEP 6 — INTEGRATION TEST UPDATES

Update `test_lab_full_chain.py` to exercise Phase 4 modules:

```python
# Add to existing full chain test:

# Auth: apply cookie auth before crawl
auth = CookieAuth(cookies=[{"name": "session", "value": "lab_session_abc123", "domain": "127.0.0.1", "path": "/"}])
# Assert /api/protected appears in session after crawl

# False positive check: run FP checker on each CSPP result
# Assert all Lab CSPP findings survive FP check (they are true positives)

# Rate limiter: run with RateLimitConfig(requests_per_second=10.0) (fast for tests)
# Assert rate_limiter.get_stats()["total_requests"] > 0

# Report formats: generate all three formats
# Assert markdown output contains findings table
# Assert HTML output is valid document
# Assert JSON output is identical to existing report
```

---

## BUILD DISCIPLINE — PHASE 4

```
Step 0a: API audit — document all dataclass field names, fix mismatches
         → pytest tests/ integration_tests/ -v → still 55 passed
Step 0b: Function signature audit — fix any discrepancies
         → pytest tests/ integration_tests/ -v → still 55 passed
Step 0c: Fix crawler — add js_contents, html_contents to Session
         Update js_analyzer, graphql_recon, postmessage to use session data
         → pytest tests/ integration_tests/ -v → still 55 passed
Step 1:  Add auth routes to lab/app.py
         Build auth.py → tests/test_auth.py → must pass
         Build integration_tests/test_lab_auth.py → must pass
Step 2:  Build rate_limiter.py → tests/test_rate_limiter.py → must pass
Step 3:  Build false_positive_checker.py → tests/test_false_positive.py → must pass
         Update cspp_detector.py to run FP check automatically
         → pytest tests/ integration_tests/ -v → all still pass
Step 4:  Build report_formats.py → format tests → must pass
         Update reporter.py to use ReportFormatter
         Update cli.py — add --format flag
Step 5:  Add --smoke mode to cli.py
         Add smoke mode test
Step 6:  Update test_lab_full_chain.py to include Phase 4 modules
         → run integration_tests/test_lab_full_chain.py → mandatory positive
Step 7:  Run full suite:
         pytest tests/ integration_tests/ -v --asyncio-mode=auto → 0 failures
Step 8:  CLI end-to-end against Lab with all flags:
         python -m pphunter \
           --target http://127.0.0.1:{LAB_PORT} \
           --scope 127.0.0.1 \
           --modules all \
           --graphql \
           --format all \
           --output /tmp/pphunter_p4_report
         Verify: report.json, report.md, report.html all created
         Verify: report.json has auth findings, FP check results, rate limiter stats
Step 9:  Smoke mode test:
         python -m pphunter \
           --target http://127.0.0.1:{LAB_PORT} \
           --scope 127.0.0.1 \
           --smoke \
           --output /tmp/pphunter_smoke_report.json
         Verify: no cspp_findings or sspp_findings in report
         Verify: libraries_detected >= 2 (passive detection still works)
Step 10: Report final output
```

---

## WHAT DONE LOOKS LIKE

Phase 4 is complete when:

1. `pytest tests/ integration_tests/ -v --asyncio-mode=auto` → 0 failures (55 + all Phase 4 tests)
2. API audit completed — all dataclass field names and function signatures documented and consistent
3. `test_lab_auth.py` → crawler accesses `/api/protected` after form auth applied
4. `test_false_positive.py` → true positive survives FP check, simulated FP is correctly flagged
5. CLI `--format all` → produces `report.json`, `report.md`, `report.html`
6. CLI `--smoke` → produces report with libraries detected, no injection performed
7. `test_lab_full_chain.py` → still passes with Phase 4 modules integrated

When all 7 conditions are met, output:
- Full `pytest tests/ integration_tests/ -v` output
- Total test count across all phases
- Content of the generated `report.md` from the Lab run
- Any limitations or known issues

---

## CONSTRAINTS

All Phase 1-3 constraints carry forward plus:
- Auth credentials (passwords, tokens) are never written to the JSON report or logs
- Rate limiter `requests_per_second` minimum is 0.1 — no lower — prevents accidental DoS
- Smoke mode never calls `detect_cspp()`, `detect_sspp()`, or `poc_synthesizer` — enforced by test
- HTML report is fully self-contained — no CDN links, no external fonts, no external scripts
- FP checker uses a UUID-based canary key — never reuses `pphunter_test` for the second pass
- Form auth credentials are accepted via CLI args only — never hardcoded, never in config files

Begin with Step 0a.
