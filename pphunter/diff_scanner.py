"""PPHunter — Compare two scan reports for changes over time."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ScanDiff:
    """Result of comparing two PPHunter scan reports."""
    scan_a_date: str
    scan_b_date: str
    target: str
    new_libraries: list[dict] = field(default_factory=list)
    removed_libraries: list[dict] = field(default_factory=list)
    version_changes: list[dict] = field(default_factory=list)  # [{name, version_a, version_b, is_regression}]
    new_cspp_findings: list[dict] = field(default_factory=list)
    resolved_cspp_findings: list[dict] = field(default_factory=list)
    new_sspp_findings: list[dict] = field(default_factory=list)
    resolved_sspp_findings: list[dict] = field(default_factory=list)
    new_gadgets: list[dict] = field(default_factory=list)
    resolved_gadgets: list[dict] = field(default_factory=list)
    new_source_maps: list[str] = field(default_factory=list)
    resolved_source_maps: list[str] = field(default_factory=list)
    regression_detected: bool = False
    new_critical_findings: bool = False
    summary: str = ""


def _lib_key(lib: dict) -> tuple:
    return (lib.get("name", ""), lib.get("version", ""))


def _lib_name(lib: dict) -> str:
    return lib.get("name", "")


def _compare_versions(version_a: str, version_b: str) -> tuple[bool, bool]:
    """
    Compare two version strings.
    Returns (is_downgrade, is_higher).
    A downgrade means B version is lower than A.
    """
    try:
        def parse(v: str) -> tuple[int, ...]:
            return tuple(int(x) for x in v.split(".") if x.isdigit())
        a_parts = parse(version_a)
        b_parts = parse(version_b)
        # Pad to same length
        max_len = max(len(a_parts), len(b_parts))
        a_padded = a_parts + (0,) * (max_len - len(a_parts))
        b_padded = b_parts + (0,) * (max_len - len(b_parts))
        if b_padded < a_padded:
            return True, False  # downgrade
        elif b_padded > a_padded:
            return False, True  # higher
        return False, False  # equal
    except (ValueError, TypeError):
        return False, False


def diff_reports(report_a: dict, report_b: dict) -> ScanDiff:
    """
    Compare two PPHunter scan reports.

    Version regression: is_regression=True when version in B is lower than A
    (downgrade), or B version has a gadget match and A version did not.
    """
    diff = ScanDiff(
        scan_a_date=report_a.get("scan_date", ""),
        scan_b_date=report_b.get("scan_date", ""),
        target=report_a.get("target", report_b.get("target", "")),
    )

    libs_a = report_a.get("libraries", [])
    libs_b = report_b.get("libraries", [])

    # Library comparison
    libs_a_by_name = {_lib_name(l): l for l in libs_a}
    libs_b_by_name = {_lib_name(l): l for l in libs_b}

    names_a = set(libs_a_by_name.keys())
    names_b = set(libs_b_by_name.keys())

    diff.new_libraries = [libs_b_by_name[n] for n in (names_b - names_a)]
    diff.removed_libraries = [libs_a_by_name[n] for n in (names_a - names_b)]

    # Version changes
    for name in names_a & names_b:
        lib_a = libs_a_by_name[name]
        lib_b = libs_b_by_name[name]
        v_a = lib_a.get("version", "")
        v_b = lib_b.get("version", "")
        if v_a != v_b:
            is_downgrade, _ = _compare_versions(v_a, v_b)
            diff.version_changes.append({
                "name": name,
                "version_a": v_a,
                "version_b": v_b,
                "is_regression": is_downgrade,
            })
            if is_downgrade:
                diff.regression_detected = True

    # CSPP findings comparison
    cspp_a = {f.get("id", ""): f for f in report_a.get("cspp_findings", [])}
    cspp_b = {f.get("id", ""): f for f in report_b.get("cspp_findings", [])}

    diff.new_cspp_findings = [cspp_b[k] for k in (set(cspp_b.keys()) - set(cspp_a.keys()))]
    diff.resolved_cspp_findings = [cspp_a[k] for k in (set(cspp_a.keys()) - set(cspp_b.keys()))]

    # SSPP findings comparison
    sspp_a = {f.get("id", ""): f for f in report_a.get("sspp_findings", [])}
    sspp_b = {f.get("id", ""): f for f in report_b.get("sspp_findings", [])}

    diff.new_sspp_findings = [sspp_b[k] for k in (set(sspp_b.keys()) - set(sspp_a.keys()))]
    diff.resolved_sspp_findings = [sspp_a[k] for k in (set(sspp_a.keys()) - set(sspp_b.keys()))]

    # Gadget comparison
    gadgets_a = {g.get("gadget_id", ""): g for g in report_a.get("gadget_chains", [])}
    gadgets_b = {g.get("gadget_id", ""): g for g in report_b.get("gadget_chains", [])}

    diff.new_gadgets = [gadgets_b[k] for k in (set(gadgets_b.keys()) - set(gadgets_a.keys()))]
    diff.resolved_gadgets = [gadgets_a[k] for k in (set(gadgets_a.keys()) - set(gadgets_b.keys()))]

    # Source maps comparison
    sm_a = set(report_a.get("source_maps", []))
    sm_b = set(report_b.get("source_maps", []))
    diff.new_source_maps = sorted(sm_b - sm_a)
    diff.resolved_source_maps = sorted(sm_a - sm_b)

    # Check for new critical findings
    critical_severities = {"critical", "high"}
    for finding in diff.new_cspp_findings + diff.new_sspp_findings:
        severity = finding.get("severity", "").lower()
        if severity in critical_severities:
            diff.new_critical_findings = True
            break

    # Build summary
    parts = []
    if diff.new_libraries:
        parts.append(f"{len(diff.new_libraries)} new libraries")
    if diff.removed_libraries:
        parts.append(f"{len(diff.removed_libraries)} removed libraries")
    if diff.version_changes:
        parts.append(f"{len(diff.version_changes)} version changes")
    if diff.new_critical_findings:
        parts.append("NEW CRITICAL FINDINGS")
    if diff.regression_detected:
        parts.append("VERSION REGRESSION DETECTED")
    if diff.new_cspp_findings:
        parts.append(f"{len(diff.new_cspp_findings)} new CSPP findings")
    if diff.resolved_cspp_findings:
        parts.append(f"{len(diff.resolved_cspp_findings)} resolved CSPP findings")

    diff.summary = "; ".join(parts) if parts else "No changes"
    return diff
