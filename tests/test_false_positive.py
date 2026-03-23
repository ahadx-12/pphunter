"""Tests for false_positive_checker.py."""

import sys
import os

import pytest
from playwright.async_api import async_playwright

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from pphunter.false_positive_checker import verify_cspp_result, FPCheckResult
from pphunter.cspp_detector import CSPPResult, _heap_snapshot
from pphunter.input_surface import InputSurface


# Simple vulnerable page that merges hash into Object.prototype
VULNERABLE_HTML = """<!DOCTYPE html>
<html>
<head><title>Test</title></head>
<body>
<script>
(function() {
    const hash = location.hash.slice(1);
    if (!hash) return;
    const segments = hash.split('&');
    for (let seg of segments) {
        const eqIdx = seg.indexOf('=');
        if (eqIdx === -1) continue;
        const k = decodeURIComponent(seg.slice(0, eqIdx));
        const v = decodeURIComponent(seg.slice(eqIdx + 1));
        const protoMatch = k.match(/^__proto__\\[([^\\]]+)\\]/);
        if (protoMatch) {
            Object.prototype[protoMatch[1]] = v;
        }
    }
})();
</script>
</body>
</html>
"""

# Page that natively sets pphunter_test on Object.prototype (false positive)
CONTAMINATED_HTML = """<!DOCTYPE html>
<html>
<head><title>Test</title></head>
<body>
<script>
Object.prototype.pphunter_test = 'native_value';
</script>
</body>
</html>
"""


@pytest.mark.asyncio
async def test_true_positive_survives_fp_check(lab_server):
    """
    Lab's vulnerable page should survive the FP check — it is a true positive.
    The second canary key should also appear, confirming the vulnerability.
    """
    from pphunter.cspp_detector import _heap_snapshot

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        page = await browser.new_page()

        await page.goto(lab_server, wait_until="networkidle")

        # Take baseline
        baseline = await _heap_snapshot(page)

        # Build a confirmed-looking result
        surface = InputSurface(
            type="url_hash",
            location=lab_server,
            param_name="__proto__[pphunter_test]",
            example_value=None,
            priority=1,
        )
        result = CSPPResult(
            confirmed=True,
            surface=surface,
            payload_used="__proto__[pphunter_test]=1",
            polluted_keys=["pphunter_test"],
            tier_used="tier1_canonical",
        )

        fp_check = await verify_cspp_result(page, result, baseline)

        assert fp_check.is_false_positive is False, \
            f"Lab page is a true positive — should not be flagged as FP: {fp_check}"
        assert fp_check.confidence == "high", \
            f"True positive with second-pass confirm should have confidence=high: {fp_check}"
        assert fp_check.second_canary_found is True, \
            f"Second canary should appear on vulnerable page: {fp_check}"

        await browser.close()


@pytest.mark.asyncio
async def test_contaminated_baseline_flags_fp():
    """
    A page that natively sets pphunter_test on Object.prototype
    should be flagged as a false positive with confidence=low.
    """
    from pphunter.cspp_detector import _heap_snapshot

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context()
        page = await context.new_page()

        # Serve contaminated HTML via a local file URL or a simple server
        # For simplicity, we inject the HTML via page.set_content
        await page.goto("about:blank")
        await page.set_content(CONTAMINATED_HTML)

        baseline = await _heap_snapshot(page)

        # Verify baseline is contaminated
        assert "pphunter_test" in baseline, \
            "Baseline should contain pphunter_test (native contamination)"

        surface = InputSurface(
            type="url_hash",
            location="about:blank",
            param_name=None,
            example_value=None,
            priority=1,
        )
        result = CSPPResult(
            confirmed=True,
            surface=surface,
            payload_used="__proto__[pphunter_test]=1",
            polluted_keys=["pphunter_test"],
            tier_used="tier1_canonical",
        )

        fp_check = await verify_cspp_result(page, result, baseline)

        assert fp_check.is_false_positive is True, \
            f"Baseline contamination should be flagged as FP: {fp_check}"
        assert fp_check.confidence == "low", \
            f"Baseline contamination should have confidence=low: {fp_check}"
        assert fp_check.second_canary_found is False

        await browser.close()


def test_fp_check_result_dataclass():
    """FPCheckResult dataclass fields are correctly populated."""
    surface = InputSurface(
        type="url_hash",
        location="http://example.com",
        param_name=None,
        example_value=None,
        priority=1,
    )
    original = CSPPResult(
        confirmed=True,
        surface=surface,
        payload_used="__proto__[pphunter_test]=1",
        polluted_keys=["pphunter_test"],
        tier_used="tier1_canonical",
    )

    fp_result = FPCheckResult(
        original_result=original,
        confirmed=True,
        second_canary_key="pphunter_fp_abc12345",
        second_canary_found=True,
        is_false_positive=False,
        confidence="high",
    )

    assert fp_result.original_result == original
    assert fp_result.confirmed is True
    assert fp_result.second_canary_key == "pphunter_fp_abc12345"
    assert fp_result.second_canary_found is True
    assert fp_result.is_false_positive is False
    assert fp_result.confidence == "high"
