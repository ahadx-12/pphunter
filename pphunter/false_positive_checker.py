"""PPHunter — False positive checker for CSPP results."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from playwright.async_api import Page

from pphunter.cspp_detector import CSPPResult, _heap_snapshot, _inject_payload, _diff_keys
from pphunter.input_surface import InputSurface


@dataclass
class FPCheckResult:
    """Result of the false positive verification pass."""
    original_result: CSPPResult
    confirmed: bool
    second_canary_key: str
    second_canary_found: bool
    is_false_positive: bool
    confidence: str  # "high" | "medium" | "low"


def _replace_canary_key(payload: str, new_key: str) -> str:
    """Replace 'pphunter_test' with a new canary key in the payload."""
    return payload.replace("pphunter_test", new_key)


async def verify_cspp_result(
    page: Page,
    result: CSPPResult,
    baseline: dict,
) -> FPCheckResult:
    """
    Run a second-pass verification on a confirmed CSPP result.

    Protocol:
    1. Generate a unique second canary key (UUID-based).
    2. Check if the original canary key was already in the baseline
       (target uses this property name natively → low confidence FP).
    3. Reload page, inject modified payload with second canary.
    4. Check if second canary appears on Object.prototype.
    5. If yes → confirmed true positive, confidence=high.
    6. If no → false positive, confidence=low.

    Args:
        page: Playwright page
        result: The original confirmed CSPP result
        baseline: Object.prototype baseline snapshot

    Returns:
        FPCheckResult with verification outcome
    """
    original_canary = "pphunter_test"
    second_canary = f"pphunter_fp_{uuid.uuid4().hex[:8]}"

    # Step 1: Check if original canary was already in baseline (native app property)
    original_in_baseline = original_canary in baseline
    if original_in_baseline:
        return FPCheckResult(
            original_result=result,
            confirmed=False,
            second_canary_key=second_canary,
            second_canary_found=False,
            is_false_positive=True,
            confidence="low",
        )

    # Step 2: Reload page for a clean state
    await page.reload(wait_until="networkidle")

    # Step 3: Build modified payload with second canary
    modified_payload = _replace_canary_key(result.payload_used, second_canary)

    # Step 4: Inject the modified payload via the same surface
    surface = result.surface
    await _inject_payload(page, surface, modified_payload)

    # Step 5: Wait for network to settle
    await page.wait_for_load_state("networkidle")

    # Step 6: Take post-injection snapshot
    post_snapshot = await _heap_snapshot(page)

    # Step 7: Check if second canary appeared
    new_keys = _diff_keys(baseline, post_snapshot)
    second_found = second_canary in new_keys

    if second_found:
        return FPCheckResult(
            original_result=result,
            confirmed=True,
            second_canary_key=second_canary,
            second_canary_found=True,
            is_false_positive=False,
            confidence="high",
        )
    else:
        return FPCheckResult(
            original_result=result,
            confirmed=False,
            second_canary_key=second_canary,
            second_canary_found=False,
            is_false_positive=True,
            confidence="low",
        )


async def filter_false_positives(
    page: Page,
    results: list[CSPPResult],
    baseline: dict,
) -> list[CSPPResult]:
    """
    Run false positive verification on all confirmed CSPP results.

    Returns only results that survive the FP check (i.e., are true positives).
    Logs a warning for any result flagged as a false positive.

    Args:
        page: Playwright page
        results: List of confirmed CSPP results
        baseline: Object.prototype baseline snapshot

    Returns:
        Filtered list containing only true positive results
    """
    verified_results: list[CSPPResult] = []

    for result in results:
        fp_check = await verify_cspp_result(page, result, baseline)

        if fp_check.is_false_positive:
            # Log the false positive but don't include in final results
            import logging
            logger = logging.getLogger(__name__)
            logger.warning(
                f"CSPP false positive detected: surface={result.surface.type} "
                f"location={result.surface.location} "
                f"confidence={fp_check.confidence}"
            )
            continue

        verified_results.append(result)

    return verified_results
