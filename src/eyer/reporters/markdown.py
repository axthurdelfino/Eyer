"""Markdown reporter for Eyer."""

from __future__ import annotations

from eyer.models import RiskReport


def render_markdown_report(report: RiskReport) -> str:
    """Render RiskReport as a GitHub-flavored Markdown document."""
    lines = [
        f"# Eyer Supply Chain Security Report — `{report.project_name}`",
        "",
        f"- **Scanned at:** {report.scanned_at}",
        f"- **Files parsed:** {', '.join(f'`{f}`' for f in report.files_parsed) or 'None'}",
        f"- **Total dependencies:** {report.total_dependencies}",
        f"- **Risk score:** **{report.risk_score}/100** (`{report.risk_level.value}`)",
        "",
        "## Summary by Severity",
        "",
        "| CRITICAL | HIGH | MEDIUM | LOW | INFO |",
        "| :---: | :---: | :---: | :---: | :---: |",
        (
            f"| {report.summary_by_severity.get('CRITICAL', 0)} "
            f"| {report.summary_by_severity.get('HIGH', 0)} "
            f"| {report.summary_by_severity.get('MEDIUM', 0)} "
            f"| {report.summary_by_severity.get('LOW', 0)} "
            f"| {report.summary_by_severity.get('INFO', 0)} |"
        ),
        "",
    ]

    if not report.findings:
        lines.append("No security issues detected.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "## Findings",
            "",
            "| Severity | Category | Package | ID | Details & Recommendation |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )

    for f in report.findings:
        pkg = f"`{f.package_name}@{f.package_version}`" if f.package_version else f"`{f.package_name}`"
        title = f.title.replace("|", "\\|")
        rec = f.recommendation.replace("|", "\\|")
        lines.append(
            f"| **{f.severity.value}** | `{f.category.value}` | {pkg} | `{f.id}` | **{title}**<br>{rec} |"
        )

    return "\n".join(lines) + "\n"
