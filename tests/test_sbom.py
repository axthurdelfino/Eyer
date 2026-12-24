"""Tests for CycloneDX 1.5 SBOM generation."""

import json
from pathlib import Path

from eyer.parsers import discover_and_parse
from eyer.sbom import generate_cyclonedx_sbom, write_cyclonedx_sbom

FIXTURES = Path(__file__).parent / "fixtures" / "risky_project"


def test_generate_cyclonedx_sbom(tmp_path: Path) -> None:
    parsed = discover_and_parse(FIXTURES)
    sbom = generate_cyclonedx_sbom(parsed)

    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["metadata"]["component"]["name"] == "risky_project"

    purls = {c["purl"] for c in sbom["components"]}
    assert "pkg:pypi/requests@2.25.0" in purls
    assert "pkg:npm/lodash@4.17.20" in purls

    # Dependency graph includes root and expre5s -> lodash edge
    graph = {entry["ref"]: entry["dependsOn"] for entry in sbom["dependencies"]}
    assert "pkg:npm/lodash@4.17.20" in graph["pkg:npm/expre5s@1.0.0"]

    out_file = tmp_path / "sbom.cdx.json"
    write_cyclonedx_sbom(parsed, out_file)
    loaded = json.loads(out_file.read_text(encoding="utf-8"))
    assert loaded["bomFormat"] == "CycloneDX"
