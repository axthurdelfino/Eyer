"""Rich terminal reporter for Eyer."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from eyer.models import RiskReport, Severity

_SEV_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def print_terminal_report(report: RiskReport, console: Console | None = None) -> None:
    """Render a colorized executive summary and findings table to the terminal."""
    out = console or Console()

    level_style = _SEV_STYLE[report.risk_level]
    summary_text = (
        f"[bold]Project:[/bold] {report.project_name}\n"
        f"[bold]Files Parsed:[/bold] {', '.join(report.files_parsed) or 'none'}\n"
        f"[bold]Dependencies:[/bold] {report.total_dependencies}\n"
        f"[bold]Risk Score:[/bold] [{level_style}] {report.risk_score}/100 ({report.risk_level.value}) [/{level_style}]\n"
        f"[bold]Findings:[/bold] "
        f"CRIT={report.summary_by_severity.get('CRITICAL', 0)} | "
        f"HIGH={report.summary_by_severity.get('HIGH', 0)} | "
        f"MED={report.summary_by_severity.get('MEDIUM', 0)} | "
        f"LOW={report.summary_by_severity.get('LOW', 0)}"
    )
    out.print(Panel(summary_text, title="[bold]Eyer Supply Chain Security Report[/bold]", expand=False))

    if not report.findings:
        out.print("[bold green]No security issues detected.[/bold green]")
        return

    table = Table(show_header=True, header_style="bold", show_lines=True, expand=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Category", max_width=14)
    table.add_column("Package", max_width=22)
    table.add_column("Details & Recommendation", ratio=3)

    for f in report.findings:
        pkg_label = f"{f.package_name}@{f.package_version}" if f.package_version else f.package_name
        style = _SEV_STYLE[f.severity]
        details = f"[bold]{f.id}[/bold] — {f.title}\n[dim]{f.recommendation}[/dim]"
        table.add_row(
            f"[{style}]{f.severity.value}[/{style}]",
            f.category.value,
            pkg_label,
            details,
        )

    out.print(table)
