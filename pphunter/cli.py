"""PPHunter — CLI entry point wiring all modules."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from urllib.parse import urlparse

from rich.console import Console

from pphunter import crawler, js_analyzer, input_surface, cspp_detector, gadget_matcher
from pphunter import sspp_detector, oob_handler, waf_encoder, poc_synthesizer, reporter
from pphunter import ai_layer, graphql_recon, auth, rate_limiter, report_formats
from pphunter import cors_scanner, jwt_analyzer, dom_xss_detector, libintel, endpoint_classifier
from pphunter import dos, sustain


console = Console()
logging.basicConfig(level=logging.WARNING, format="%(message)s")
logger = logging.getLogger(__name__)


def _build_auth_config(args: argparse.Namespace):
    """Build an AuthConfig from CLI --auth flags."""
    from pphunter.auth import CookieAuth, BearerAuth, FormAuth

    mode = args.auth
    if mode == "cookie":
        cookies = []
        cookie_str = args.auth_value or ""
        for part in cookie_str.split(";"):
            part = part.strip()
            if "=" in part:
                name, value = part.split("=", 1)
                cookies.append({"name": name.strip(), "value": value.strip(), "domain": "127.0.0.1", "path": "/"})
        return CookieAuth(cookies=cookies)

    elif mode == "bearer":
        return BearerAuth(token=args.auth_value or "")

    elif mode == "form":
        return FormAuth(
            login_url=args.auth_login_url or "",
            username_selector=args.auth_username_selector or "",
            password_selector=args.auth_password_selector or "",
            submit_selector=args.auth_submit_selector or "",
            username=args.auth_username or "",
            password=args.auth_password or "",
        )
    return None


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="pphunter",
        description="PPHunter — Prototype Pollution Intelligence Scanner",
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="Target URL to scan (required for scan mode)",
    )
    parser.add_argument(
        "--scope", nargs="+",
        help="Allowed scope (hostnames, CIDR blocks, or URL prefixes). "
             "If omitted, inferred from the target's registered domain.",
    )
    parser.add_argument(
        "--modules", default="all",
        help="Modules to run: cspp, sspp, gadgets, xss, poc, or all (default: all)",
    )
    parser.add_argument(
        "--diff", nargs=2,
        metavar=("OLD_REPORT", "NEW_REPORT"),
        help="Compare two scan reports",
    )
    parser.add_argument(
        "--output",
        help="Output base path (default: ./pphunter_report_TIMESTAMP)",
    )
    parser.add_argument(
        "--timeout", type=int, default=30000,
        help="Navigation timeout in milliseconds (default: 30000)",
    )
    parser.add_argument(
        "--oob", action="store_true",
        help="Enable OOB DNS callback using local mock",
    )
    parser.add_argument(
        "--oob-server",
        help="Interactsh server URL for production OOB (e.g. https://oast.pro)",
    )
    parser.add_argument(
        "--oob-token",
        help="Interactsh authentication token",
    )
    parser.add_argument(
        "--graphql", action="store_true",
        help="Enable GraphQL schema reconstruction (auto-runs when GraphQL detected)",
    )
    parser.add_argument(
        "--dos", action="store_true",
        help="Run DoS exploitation module (prototype pollution-based DoS techniques). "
             "ONLY use against targets you have explicit authorization to stress test.",
    )
    parser.add_argument(
        "--sustain", action="store_true",
        help="AGGRESSIVE: Auto-detect backend, run ALL applicable attack vectors "
             "(WAF bypass, SSPP, DoS suite, JSON bomb, ReDoS), escalate to parallel "
             "assault until target is crashed or sustained. "
             "ONLY use against targets you have explicit authorization to stress test.",
    )
    parser.add_argument(
        "--sustain-workers", type=int, default=10,
        help="Number of parallel workers for Phase 2 parallel assault (default: 10)",
    )
    parser.add_argument(
        "--sustain-duration", type=int, default=30,
        help="Duration in seconds for parallel assault phases (default: 30)",
    )
    parser.add_argument(
        "--analyze", action="store_true",
        help="Enable AI interpretation of findings (requires ANTHROPIC_API_KEY)",
    )
    parser.add_argument(
        "--format", default="all",
        help="Report output format: json, md, html, or all (default: all)",
    )
    parser.add_argument(
        "--rate", type=float, default=2.0,
        help="Requests per second for rate limiting (default: 2.0, min: 0.1)",
    )
    parser.add_argument(
        "--stealth", action="store_true",
        help="Enable stealth mode (0.5 rps, jitter, UA rotation)",
    )
    parser.add_argument(
        "--smoke", action="store_true",
        help="Smoke mode: passive checks only, no injection",
    )
    parser.add_argument(
        "--no-bundle", action="store_true",
        help="Disable disclosure ZIP bundling (default: bundle is created)",
    )
    parser.add_argument(
        "--wayback", action="store_true",
        help="Query Wayback Machine for historical endpoints (default: False)",
    )
    # Session management flags
    parser.add_argument(
        "--session-id",
        help="Session ID for save/resume",
    )
    parser.add_argument(
        "--list-sessions", action="store_true",
        help="List all saved sessions",
    )
    parser.add_argument(
        "--delete-session",
        help="Delete a saved session by ID",
    )
    # Auth flags
    parser.add_argument(
        "--auth", choices=["cookie", "bearer", "form"],
        help="Authentication mode",
    )
    parser.add_argument(
        "--auth-value",
        help="Auth value: cookie string for cookie mode, or Bearer token",
    )
    parser.add_argument(
        "--auth-login-url",
        help="Login URL for form-based auth",
    )
    parser.add_argument(
        "--auth-username-selector",
        help="CSS selector for username field in form auth",
    )
    parser.add_argument(
        "--auth-password-selector",
        help="CSS selector for password field in form auth",
    )
    parser.add_argument(
        "--auth-submit-selector",
        help="CSS selector for submit button in form auth",
    )
    parser.add_argument(
        "--auth-username",
        help="Username for form-based auth",
    )
    parser.add_argument(
        "--auth-password",
        help="Password for form-based auth",
    )
    return parser


async def run_scan(args: argparse.Namespace) -> reporter.Reporter:
    """Run the full PPHunter scan pipeline (Phase 6: discover → detect → confirm → report)."""
    rep = reporter.Reporter(args.target)

    # Stage 1 Step 0: Target profiling
    console.print("[cyan]Profiling target...[/cyan]")
    from pphunter.target_profiler import profile_target
    profile = await profile_target(args.target, timeout=args.timeout)

    if profile.waf_detected:
        console.print(f"[yellow]  WAF detected: {profile.waf_type} — stealth mode active[/yellow]")
    if profile.notes:
        for note in profile.notes:
            console.print(f"  [dim]{note}[/dim]")

    # Apply recommended rate from profile if not explicitly set
    recommended_rate = getattr(args, "rate", None) or profile.recommended_rate

    # Build auth config if --auth provided
    auth_config = None
    if getattr(args, "auth", None):
        auth_config = _build_auth_config(args)

    # Build rate limiter config
    from pphunter.rate_limiter import RateLimitConfig, RateLimiter
    rate_cfg = RateLimitConfig(
        requests_per_second=recommended_rate or 2.0,
        stealth_mode=getattr(args, "stealth", False) or profile.recommended_stealth,
    )
    rate_limiter = RateLimiter(rate_cfg)

    smoke_mode = getattr(args, "smoke", False)
    if smoke_mode:
        console.print("[yellow]Smoke mode — no injection performed[/yellow]")

    # Stage 1 Step 1: Endpoint enumeration
    console.print("[cyan]Enumerating endpoints...[/cyan]")
    from pphunter.endpoint_enumerator import enumerate_endpoints
    # We don't have js_contents yet — will run after crawl

    # Stage 1 Step 2: Crawl
    console.print("[cyan]Crawling target...[/cyan]")
    session = await crawler.crawl(
        target=args.target,
        scope=args.scope,
        timeout=args.timeout,
        auth=auth_config,
    )
    rep.add_session(session)

    cspp_results: list[cspp_detector.CSPPResult] = []
    lib_results: list[js_analyzer.LibraryResult] = []
    gadget_matches: list = []
    sink_occurrences: list = []
    proto_accesses: list = []
    ws_surfaces: list = []
    confirmations: list = []

    # Stage 1 Step 3 + 4 + 5: JS Analysis, DOM sink scan, property hooks (in browser)
    if args.modules in ("all", "cspp", "gadgets", "xss"):
        from playwright.async_api import async_playwright

        console.print("[cyan]Analyzing JavaScript libraries...[/cyan]")
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            page = await browser.new_page()

            await page.goto(args.target, wait_until="networkidle", timeout=args.timeout)
            page_content = await page.content()

            analysis = await js_analyzer.analyze_js(
                script_urls=session.scripts,
                page=page,
                page_url=session.target,
                page_content=page_content,
                js_contents=session.js_contents,
            )

            rep.add_js_analysis(analysis)
            lib_results = analysis.libraries

            # Library Intelligence: cross-reference detected libs against CVE database
            intel_results = libintel.enrich_libraries(lib_results)
            rep.add_library_intel(intel_results)
            vuln_libs = [lib for lib in intel_results if lib.vulnerabilities]
            if vuln_libs:
                for lib in vuln_libs:
                    console.print(f"[red]  {lib.name}@{lib.version}: {lib.summary}[/red]")

            # Stage 1 Step 4: DOM sink scanner
            from pphunter.dom_sink_scanner import scan_js_for_sinks
            sink_occurrences = scan_js_for_sinks(session.js_contents)
            if sink_occurrences:
                sink_types = set(s.sink_type for s in sink_occurrences)
                console.print(f"[cyan]  DOM sinks found: {', '.join(sink_types)}[/cyan]")

            # Stage 1 Step 5: Property access hooks (before any user interaction)
            from pphunter.property_access_hooker import inject_hooks, collect_accesses, remove_hooks
            await inject_hooks(page)

            # Navigate to trigger runtime property accesses
            await page.goto(args.target, wait_until="networkidle", timeout=args.timeout)
            proto_accesses = await collect_accesses(page)
            await remove_hooks(page)

            if proto_accesses:
                accessed_keys = set(a.key for a in proto_accesses)
                console.print(f"[cyan]  Prototype accesses: {', '.join(accessed_keys)}[/cyan]")

            # Stage 2 Step 1: Enumerate input surfaces (now including postMessage)
            from pphunter.input_surface import enumerate_surfaces, detect_postmessage_surfaces
            surfaces = input_surface.enumerate_surfaces(
                target=args.target,
                url_params=session.url_params,
                json_endpoints=session.json_endpoints,
                observed_hashes=["__proto__[pphunter_test]"],
            )
            pm_surfaces = detect_postmessage_surfaces(args.target, session.js_contents)
            all_surfaces = surfaces + pm_surfaces

            # Stage 2 Step 2: CSPP Detection (skipped in smoke mode)
            if args.modules in ("all", "cspp", "xss") and not smoke_mode:
                console.print("[cyan]Running client-side PP detection...[/cyan]")
                for surf in all_surfaces:
                    if surf.type in ("url_hash", "postmessage"):
                        results = await cspp_detector.detect_cspp(
                            page=page,
                            surface=surf,
                            payloads=["1"],
                            baseline=session.proto_baseline,
                        )
                        cspp_results.extend(results)

                rep.add_cspp_results(cspp_results)

                # Stage 2 Step 4: WebSocket surface detection
                from pphunter.websocket_surface import detect_websocket_surfaces, inject_ws_pp
                ws_detected = await detect_websocket_surfaces(page)
                for ws_surf in ws_detected:
                    ws_result = await inject_ws_pp(page, ws_surf.url)
                    if ws_result.pp_vulnerable:
                        ws_surfaces.append(ws_result)
                        console.print(f"[cyan]  WS PP CONFIRMED: {ws_surf.url}[/cyan]")

            await browser.close()

    # Stage 1 Step 3b: Endpoint enumeration (after crawl has js_contents)
    discovered_endpoints = await enumerate_endpoints(
        target=args.target,
        js_contents=session.js_contents,
        rate_limiter=rate_limiter,
        use_wayback=getattr(args, "wayback", False),
    )
    if discovered_endpoints:
        console.print(f"[cyan]  {len(discovered_endpoints)} endpoints discovered[/cyan]")

    # Stage 1b: Classify endpoints to focus testing energy on actual API surfaces
    endpoint_classifications = await endpoint_classifier.classify_endpoints(
        session=session,
        rate_limiter=rate_limiter,
    )
    rep.add_endpoint_classifications(endpoint_classifications)
    json_apis = [c for c in endpoint_classifications if c.is_json_api]
    if json_apis:
        console.print(f"[cyan]  {len(json_apis)} JSON API endpoints identified[/cyan]")

    # Stage 2 Step 3: SSPP Detection — skipped in smoke mode
    sspp_results: list = []
    if args.modules in ("all", "sspp") and session.json_endpoints and not smoke_mode:
        console.print("[cyan]Running server-side PP detection...[/cyan]")

        oob: oob_handler.OOBHandler | None = None
        if args.oob:
            console.print("[yellow]Starting OOB handler...[/yellow]")
            oob = oob_handler.OOBHandler()
            await oob.start()

        sspp_results = await sspp_detector.detect_sspp(
            session=session,
            oob=oob,
            techniques=["json_spaces", "charset", "status_code"],
            timeout=args.timeout,
        )

        rep.add_sspp_results(sspp_results)

        if oob:
            await oob.stop()

    # Stage 2b: CORS misconfiguration scanning (passive, against discovered JSON endpoints)
    if args.modules in ("all", "sspp") and session.json_endpoints:
        console.print("[cyan]Scanning for CORS misconfigurations...[/cyan]")
        cors_results = await cors_scanner.scan_cors(session, rate_limiter)
        rep.add_cors_findings(cors_results)
        if cors_results:
            for cf in cors_results:
                console.print(f"  [yellow]CORS: {cf.endpoint} — {cf.issue}[/yellow]")

    # Stage 2c: JWT misconfiguration analysis (passive, against captured traffic)
    jwt_result = jwt_analyzer.scan_session_for_jwt(session)
    rep.add_jwt_findings(jwt_result)
    if jwt_result.issues:
        console.print(f"[yellow]  JWT issues found: {len(jwt_result.issues)}[/yellow]")

    # Stage 2d: DoS exploitation (prototype pollution-based DoS)
    # ONLY runs when --dos flag is explicitly set
    dos_results: list = []
    if getattr(args, "dos", False) and session.json_endpoints:
        console.print("[red][[ DoS MODULE ]][/red]")
        console.print("[red]WARNING: DoS techniques will actively exploit PP vulnerabilities.[/red]")
        console.print("[red]Only continue if you have explicit authorization to stress test this target.[/red]")
        console.print("[cyan]Running DoS techniques against discovered endpoints...[/cyan]")
        dos_results = await dos.run_dos(session, timeout=args.timeout)
        if dos_results:
            for dr in dos_results:
                severity_marker = {
                    "crash": "[red]CRASH[/red]",
                    "degradation": "[yellow]DEGRADATION[/yellow]",
                    "memory": "[yellow]MEMORY[/yellow]",
                    "none": "[green]no effect[/green]",
                }.get(dr.severity, dr.severity)
                console.print(
                    f"  {severity_marker} — {dr.technique} @ {dr.endpoint} "
                    f"(response_time={dr.response_time_ms}ms, status={dr.status_code})"
                )
                if dr.sustained:
                    console.print(f"    [red]SUSTAINED — cleanup may have failed[/red]")
        else:
            console.print("  No DoS effects observed.")

    # Stage 2 Step 3b: GraphQL schema reconstruction (auto when detected)
    graphql_result = None
    run_graphql = getattr(args, "graphql", False) or profile.has_graphql
    if run_graphql and session.scripts:
        console.print("[cyan]Reconstructing GraphQL schema...[/cyan]")
        graphql_result = await graphql_recon.reconstruct_schema(session, session.js_contents)
        console.print(f"  GraphQL operations found: {len(graphql_result.operations)}")
        console.print(f"  High-value mutations: {len(graphql_result.high_value_operations)}")

    # Stage 3: Confirmation (skipped in smoke mode)
    if not smoke_mode and (cspp_results or sspp_results):
        # Gadget matching (needed for confirmation)
        if lib_results:
            gadget_matches = gadget_matcher.match_gadgets(lib_results, side="both")
            rep.add_gadget_matches(gadget_matches)

        if cspp_results and gadget_matches:
            from playwright.async_api import async_playwright
            from pphunter.gadget_confirmer import confirm_gadget
            from pphunter.confirmation_evidence import ConfirmationEvidence

            console.print("[cyan]Confirming gadgets...[/cyan]")
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                page = await browser.new_page()
                await page.goto(args.target, wait_until="networkidle", timeout=args.timeout)

                for cspp_r in cspp_results:
                    if not cspp_r.confirmed:
                        continue
                    for gadget in gadget_matches:
                        conf = await confirm_gadget(
                            page=page,
                            cspp_result=cspp_r,
                            gadget=gadget,
                            sink_occurrences=sink_occurrences,
                            proto_accesses=proto_accesses,
                        )
                        confirmations.append(conf)
                        if conf.confirmed:
                            console.print(
                                f"  [green]GADGET CONFIRMED: {gadget.gadget_id} via {conf.confirmation_method}[/green]"
                            )

                # Stage 3 Step 2: Sanitizer bypass
                from pphunter.sanitizer_bypass import check_sanitizer_bypass
                bypass_results = await check_sanitizer_bypass(page, session.js_contents)
                for br in bypass_results:
                    if br.bypass_confirmed:
                        console.print(f"  [green]SANITIZER BYPASS: {br.library} {br.cve or br.bypass_method}[/green]")

                # Stage 3 Step 3: DOM-based XSS detection
                if args.modules in ("all", "cspp", "xss"):
                    console.print("[cyan]Running DOM XSS detection...[/cyan]")
                    xss_analysis = await dom_xss_detector.detect_dom_xss(
                        page=page,
                        js_contents=session.js_contents,
                        session=session,
                        smoke_mode=smoke_mode,
                    )
                    if xss_analysis.surfaces:
                        console.print(f"  XSS surfaces found: {len(xss_analysis.surfaces)}")
                    if xss_analysis.confirmed_findings:
                        for xss_f in xss_analysis.confirmed_findings:
                            console.print(f"  [red]XSS CONFIRMED: {xss_f.id} via {xss_f.confirmation_method} (CVSS {xss_f.severity})[/red]")
                    rep.add_xss_findings(xss_analysis.confirmed_findings)

                await browser.close()

    # Stage 4: Gadget matching (final)
    if lib_results and not gadget_matches:
        gadget_matches = gadget_matcher.match_gadgets(lib_results, side="both")
        rep.add_gadget_matches(gadget_matches)

    # Stage 4 Step 2: PoC synthesis (skipped in smoke mode)
    if args.modules in ("all", "poc") and gadget_matches and not smoke_mode:
        console.print("[cyan]Synthesizing PoC packages...[/cyan]")
        encoder = waf_encoder.WAFEncoder()

        # Convert CSPP dicts back to CSPPResult objects
        all_results: list = []
        for cspp_r in rep.cspp_findings:
            surface = input_surface.InputSurface(
                type=cspp_r.get("surface_type", "unknown"),
                location=cspp_r.get("surface_location", args.target),
                param_name=None,
                example_value=None,
                priority=1,
            )
            all_results.append(cspp_detector.CSPPResult(
                confirmed=cspp_r["confirmed"],
                surface=surface,
                payload_used=cspp_r["payload_used"],
                polluted_keys=cspp_r["polluted_keys"],
                tier_used=cspp_r["tier_used"],
            ))

        poc_packages = poc_synthesizer.synthesize(
            findings=all_results,
            gadgets=gadget_matches,
            target=args.target,
            encoder=encoder,
        )
        rep.add_poc_packages(poc_packages)

    # Stage 4 Step 4: AI interpretation (optional)
    if getattr(args, "analyze", False):
        ai = ai_layer.AILayer()
        report_dict = rep.to_dict()
        ai_text = await ai.interpret(report_dict)
        rep.add_ai_analysis(ai_text)

    return rep


def _infer_scope(target: str) -> list[str]:
    """Infer allowed scope from target's registered domain using tldextract."""
    try:
        import tldextract
        parsed = urlparse(target)
        hostname = parsed.netloc or target
        # Remove port if present
        hostname = hostname.split(":")[0]
        ext = tldextract.extract(hostname)
        # Use registered domain as scope
        if ext.registered_domain:
            return [ext.registered_domain]
        return [hostname]
    except Exception:
        return []


def main() -> None:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args()

    # Validate rate limit
    if args.rate and args.rate < 0.1:
        console.print("[bold red]Error:[/bold red] --rate minimum is 0.1")
        sys.exit(1)

    # Infer scope from target if not provided
    if not getattr(args, "scope", None) and getattr(args, "target", None):
        inferred = _infer_scope(args.target)
        if inferred:
            args.scope = inferred
            console.print(f"[cyan]Inferred scope: {inferred}[/cyan]")

    # Handle --diff mode
    if getattr(args, "diff", False):
        from pphunter.diff_scanner import diff_reports
        import json

        old_file = args.diff[0]
        new_file = args.diff[1]
        with open(old_file) as f:
            report_a = json.load(f)
        with open(new_file) as f:
            report_b = json.load(f)

        diff = diff_reports(report_a, report_b)

        formatter = report_formats.ReportFormatter()
        output_path = args.output or "diff.md"
        if output_path.endswith(".json"):
            import json as json_mod
            console.print(json_mod.dumps(asdict(diff), indent=2, default=str))
        elif output_path.endswith(".html"):
            console.print(formatter.to_html(asdict(diff)))
        else:
            # Markdown summary
            lines = [
                f"# PPHunter Scan Diff",
                f"",
                f"**Target:** {diff.target}",
                f"**Scan A:** {diff.scan_a_date}",
                f"**Scan B:** {diff.scan_b_date}",
                f"",
                f"## Summary",
                f"",
                f"{diff.summary}",
                f"",
            ]
            if diff.version_changes:
                lines.append("## Version Changes")
                for vc in diff.version_changes:
                    reg = " (REGRESSION)" if vc["is_regression"] else ""
                    lines.append(f"- {vc['name']}: {vc['version_a']} → {vc['version_b']}{reg}")
                lines.append("")
            if diff.new_cspp_findings:
                lines.append(f"## New CSPP Findings ({len(diff.new_cspp_findings)})")
                for f in diff.new_cspp_findings:
                    lines.append(f"- {f.get('id', '?')}")
                lines.append("")
            if diff.resolved_cspp_findings:
                lines.append(f"## Resolved CSPP Findings ({len(diff.resolved_cspp_findings)})")
                for f in diff.resolved_cspp_findings:
                    lines.append(f"- {f.get('id', '?')}")
                lines.append("")
            console.print("\n".join(lines))

        if args.output:
            formatter.save(asdict(diff), args.output, fmt="md")
            console.print(f"\n[green]Diff saved to {args.output}[/green]")
        return

    # Handle session management flags (no scan needed)
    if getattr(args, "list_sessions", False):
        from pphunter.session_store import SessionStore
        store = SessionStore()
        sessions = store.list_sessions()
        if not sessions:
            console.print("[yellow]No saved sessions found.[/yellow]")
        else:
            for s in sessions:
                console.print(f"  {s['session_id']} | {s['target']} | {s['saved_at']}")
        return

    if getattr(args, "delete_session", None):
        from pphunter.session_store import SessionStore
        store = SessionStore()
        deleted = store.delete(args.delete_session)
        if deleted:
            console.print(f"[green]Deleted session: {args.delete_session}[/green]")
        else:
            console.print(f"[yellow]Session not found: {args.delete_session}[/yellow]")
        return

    try:
        # ── SUSTAIN MODE ────────────────────────────────────────────────────
        if getattr(args, "sustain", False):
            console.print("[bold red]!!![/bold red] [red]SUSTAIN MODE — aggressive stress testing[/red]")
            console.print("[bold red]!!![/bold red] [yellow]Only use against targets you have explicit[/yellow]")
            console.print("[yellow]authorization to stress test.[/yellow]\n")

            sustain_config = {
                "phase2_workers": getattr(args, "sustain_workers", 10),
                "phase2_duration": getattr(args, "sustain_duration", 30),
                "phase3_workers": getattr(args, "sustain_workers", 10) * 2,
                "phase3_duration": getattr(args, "sustain_duration", 30) * 2,
                "phase4_workers": getattr(args, "sustain_workers", 10) * 2 + 5,
                "phase4_duration": getattr(args, "sustain_duration", 30) * 2,
            }
            result = asyncio.run(sustain.run_sustain(args.target, **sustain_config))

            # Print sustain result summary
            console.print(f"\n[bold]Sustain Result:[/bold]")
            console.print(f"  Backend     : {result.backend_detected or 'UNKNOWN'}")
            console.print(f"  WAF         : {result.waf_detected or 'NONE'}")
            console.print(f"  JSON EPs    : {result.json_endpoints_found}")
            console.print(f"  Best Tech   : {result.best_technique} ({result.best_severity})")
            console.print(f"  Effective   : {result.techniques_effective}")
            console.print(f"  Sustained   : {result.sustained_crash}")
            console.print(f"  Phase       : {result.phase_crashed or 'none'}")
            console.print(f"  Server Now  : {result.server_status_after}")
            console.print(f"  Duration    : {result.crash_duration_seconds:.1f}s")

            # Save sustain result
            if args.output:
                import json
                path = args.output
                with open(path, "w") as f:
                    json.dump({
                        "target": result.target,
                        "backend": result.backend_detected,
                        "waf": result.waf_detected,
                        "json_endpoints": result.json_endpoints_found,
                        "best_technique": result.best_technique,
                        "best_severity": result.best_severity,
                        "effective_techniques": result.techniques_effective,
                        "sustained_crash": result.sustained_crash,
                        "sustained_technique": result.sustained_technique,
                        "phase_crashed": result.phase_crashed,
                        "server_status": result.server_status_after,
                        "duration_s": result.crash_duration_seconds,
                    }, f, indent=2)
                console.print(f"\n[green]Result saved to {path}[/green]")
            return

        # ── NORMAL SCAN MODE ────────────────────────────────────────────────
        rep = asyncio.run(run_scan(args))
        rep.print_summary()

        # Handle --session-id: save session after scan
        session_id = getattr(args, "session_id", None)
        if session_id:
            from pphunter.session_store import SessionStore
            store = SessionStore()
            store.save(session_id, rep.to_dict())
            console.print(f"[green]Session saved: {session_id}[/green]")

        if args.output:
            formatter = report_formats.ReportFormatter()
            fmt = (args.format or "all").lower()
            base = args.output
        else:
            # Default output path with timestamp
            timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            base = f"./pphunter_report_{timestamp}"
            formatter = report_formats.ReportFormatter()
            fmt = (args.format or "all").lower()

        if fmt == "all":
            for ext in ["json", "md", "html"]:
                path = f"{base}.{ext}"
                formatter.save(rep.to_dict(), path, fmt=ext)
                console.print(f"  [green]Saved {path}[/green]")
        else:
            formatter.save(rep.to_dict(), base, fmt=fmt)
            console.print(f"\n[green]Report saved to {base}[/green]")

        # Handle --bundle: create disclosure ZIP (default: True unless --no-bundle passed)
        if getattr(args, "no_bundle", False):
            pass  # bundle disabled explicitly
        else:
            from pphunter.evidence_bundler import EvidenceBundler
            bundler = EvidenceBundler(rep.to_dict())
            zip_path = bundler.bundle()
            console.print(f"[green]Disclosure bundle created: {zip_path}[/green]")

    except Exception as e:
        console.print(f"[bold red]Error:[/bold red] {e}")
        logger.exception(e)
        sys.exit(1)


if __name__ == "__main__":
    main()
