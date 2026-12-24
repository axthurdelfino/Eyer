"""End-to-end CLI tests for Eyer."""

import json
from pathlib import Path

from typer.testing import CliRunner

from eyer.cli import app

runner = CliRunner()
FIXTURES = Path(__file__).parent / "fixtures" / "risky_project"


def test_cli_sbom(tmp_path: Path) -> None:
    out = tmp_path / "out.cdx.json"
    result = runner.invoke(app, ["sbom", str(FIXTURES), "-o", str(out)])
    assert result.exit_code == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["bomFormat"] == "CycloneDX"
    assert len(data["components"]) >= 6


def test_cli_scan_offline_json_and_fail_on(tmp_path: Path) -> None:
    report_path = tmp_path / "report.json"
    sbom_path = tmp_path / "sbom.cdx.json"
    result = runner.invoke(
        app,
        [
            "scan",
            str(FIXTURES),
            "--offline",
            "--no-cache",
            "--format",
            "json",
            "-o",
            str(report_path),
            "--sbom",
            str(sbom_path),
            "--fail-on",
            "HIGH",
        ],
    )
    assert result.exit_code == 1
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["risk_score"] > 0
    assert report["summary_by_category"]["TYPOSQUATTING"] >= 2
    assert report["summary_by_category"]["DEPENDENCY_CONFUSION"] >= 2
    assert sbom_path.exists()


def test_cli_scan_offline_markdown() -> None:
    result = runner.invoke(
        app,
        ["scan", str(FIXTURES), "--offline", "--no-cache", "--format", "markdown"],
    )
    assert result.exit_code == 0
    assert "# Eyer Supply Chain Security Report" in result.stdout
    assert "TYPOSQUATTING" in result.stdout
