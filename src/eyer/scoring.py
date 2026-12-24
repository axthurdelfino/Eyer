"""Risk scoring and CI policy evaluation for Eyer."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from eyer import __version__
from eyer.models import Finding, FindingCategory, ParseResult, RiskReport, Severity

_SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 35,
    Severity.HIGH: 18,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}


def build_risk_report(parse_result: ParseResult, findings: list[Finding]) -> RiskReport:
    """Aggregate findings into a scored RiskReport."""
    sorted_findings = sorted(
        findings,
        key=lambda f: (-f.severity.rank, f.category.value, f.package_name.lower(), f.id),
    )

    sev_counts = Counter(f.severity.value for f in sorted_findings)
    cat_counts = Counter(f.category.value for f in sorted_findings)

    raw_score = sum(_SEVERITY_WEIGHTS[f.severity] for f in sorted_findings)
    if any(f.category == FindingCategory.MALWARE for f in sorted_findings):
        raw_score = max(raw_score, 85)
    risk_score = min(100, raw_score)

    if any(f.severity == Severity.CRITICAL for f in sorted_findings) or risk_score >= 75:
        risk_level = Severity.CRITICAL
    elif any(f.severity == Severity.HIGH for f in sorted_findings) or risk_score >= 45:
        risk_level = Severity.HIGH
    elif any(f.severity == Severity.MEDIUM for f in sorted_findings) or risk_score >= 20:
        risk_level = Severity.MEDIUM
    elif sorted_findings:
        risk_level = Severity.LOW
    else:
        risk_level = Severity.INFO

    return RiskReport(
        project_name=parse_result.project_name,
        project_path=parse_result.project_path,
        scanned_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        tool_version=__version__,
        files_parsed=parse_result.files_parsed,
        total_dependencies=len(parse_result.dependencies),
        risk_score=risk_score,
        risk_level=risk_level,
        summary_by_severity={s.value: sev_counts.get(s.value, 0) for s in Severity},
        summary_by_category={c.value: cat_counts.get(c.value, 0) for c in FindingCategory},
        findings=sorted_findings,
        dependencies=parse_result.dependencies,
    )


def should_fail(report: RiskReport, fail_on: Severity | None) -> bool:
    """Return True if any finding meets or exceeds the `fail_on` severity threshold."""
    if fail_on is None:
        return False
    return any(f.severity.rank >= fail_on.rank for f in report.findings)
