"""Eyer CLI entry point."""

from __future__ import annotations

import asyncio
from enum import Enum
from pathlib import Path

import typer
from rich.console import Console

from eyer import __version__
from eyer.analyzers.dep_confusion import analyze_dependency_confusion
from eyer.analyzers.heuristics import inspect_registry_metadata
from eyer.analyzers.osv import analyze_osv
from eyer.analyzers.typosquatting import analyze_typosquatting
from eyer.cache import LocalCache
from eyer.model import Severity
from eyer.parsers import discover_and_parse
from eyer.reporters import print_terminal_report, render_json_report, render_markdown_report
from eyer.sbom import write_cyclonedx_sbom
from eyer.scoring import build_risk_report, should_fail

app = typer.Typer(
    name="eyer",
    help="Eyer — Supply Chain Security Analyzer CLI (SBOM, CVEs, Malware, Typosquatting & Dependency Confusion).",
    no_args_is_help=True,
)
console = Console()


class OutputFormat(str, Enum):
    TERMINAL = "terminal"
    JSON = "json"
    MARKDOWN = "markdown"


@app.command()
def version() -> None:
    """Show Eyer version."""
    console.print(f"eyer {__version__}")


@app.command()
def sbom(
    path: Path = typer.Argument(Path("."), help="Directory or manifest/lockfile to inspect."),
    output: Path = typer.Option(Path("sbom.cdx.json"), "-o", "--output", help="Output CycloneDX JSON path."),
) -> None:
    """Generate a CycloneDX 1.5 JSON SBOM for a project."""
    if not path.exists():
        console.print(f"[red]Error:[/red] Path '{path}' does not exist.")
        raise typer.Exit(code=2)

    parse_result = discover_and_parse(path)
    write_cyclonedx_sbom(parse_result, output)
    console.print(
        f"[green]SBOM generated:[/green] {output} "
        f"({len(parse_result.dependencies)} components from {len(parse_result.files_parsed)} files)"
    )


@app.command()
def scan(
    path: Path = typer.Argument(Path("."), help="Directory or manifest/lockfile to scan."),
    fmt: OutputFormat = typer.Option(OutputFormat.TERMINAL, "--format", "-f", help="Report output format."),
    output: Path | None = typer.Option(None, "-o", "--output", help="Write report to file."),
    sbom_path: Path | None = typer.Option(None, "--sbom", help="Also export CycloneDX SBOM to this path."),
    fail_on: Severity | None = typer.Option(
        None,
        "--fail-on",
        case_sensitive=False,
        help="Exit with code 1 if any finding meets/exceeds this severity (LOW, MEDIUM, HIGH, CRITICAL).",
    ),
    offline: bool = typer.Option(False, "--offline", help="Skip network queries (use local static checks + cache)."),
    no_cache: bool = typer.Option(False, "--no-cache", help="Disable local SQLite response cache."),
    internal_prefix: list[str] = typer.Option(
        [],
        "--internal-prefix",
        help="Internal package prefix to check for dependency confusion (repeatable).",
    ),
) -> None:
    """Scan a project's dependencies for supply chain security risks."""
    if not path.exists():
        console.print(f"[red]Error:[/red] Path '{path}' does not exist.")
        raise typer.Exit(code=2)

    parse_result = discover_and_parse(path)

    if sbom_path is not None:
        write_cyclonedx_sbom(parse_result, sbom_path)

    cache = None if no_cache else LocalCache()

    async def _run_async_checks():
        osv_task = analyze_osv(parse_result.dependencies, cache=cache, offline=offline)
        meta_task = inspect_registry_metadata(
            parse_result.dependencies,
            internal_prefixes=internal_prefix,
            cache=cache,
            offline=offline,
        )
        return await asyncio.gather(osv_task, meta_task)

    osv_findings, (meta_findings, public_hits) = asyncio.run(_run_async_checks())
    typo_findings = analyze_typosquatting(parse_result.dependencies)
    dep_conf_findings = analyze_dependency_confusion(
        parse_result.dependencies,
        parse_result.config_signals,
        internal_prefixes=internal_prefix,
        public_registry_hits=public_hits,
    )

    all_findings = [*osv_findings, *meta_findings, *typo_findings, *dep_conf_findings]
    report = build_risk_report(parse_result, all_findings)

    match fmt:
        case OutputFormat.JSON:
            rendered = render_json_report(report)
            if output:
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(rendered, encoding="utf-8")
            else:
                typer.echo(rendered, nl=False)
        case OutputFormat.MARKDOWN:
            rendered = render_markdown_report(report)
            if output:
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(rendered, encoding="utf-8")
            else:
                typer.echo(rendered, nl=False)
        case OutputFormat.TERMINAL:
            print_terminal_report(report, console=console)
            if output:
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(render_markdown_report(report), encoding="utf-8")

    if should_fail(report, fail_on):
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
