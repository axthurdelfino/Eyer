"""CycloneDX 1.5 JSON SBOM generator."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from eyer import __version__
from eyer.models import ParseResult


def generate_cyclonedx_sbom(parse_result: ParseResult) -> dict[str, Any]:
    """Build a CycloneDX 1.5 JSON-compatible dictionary from parsed dependencies."""
    timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    root_ref = f"project:{parse_result.project_name}"

    # Map (ecosystem, normalized_name) -> bom-ref (purl) for dependency graph edges
    ref_lookup: dict[tuple[str, str], str] = {
        (dep.ecosystem.value, dep.normalized_name): dep.purl
        for dep in parse_result.dependencies
    }

    components: list[dict[str, Any]] = []
    dep_graph: list[dict[str, Any]] = []
    direct_refs: list[str] = []

    for dep in parse_result.dependencies:
        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": dep.purl,
            "name": dep.name,
            "purl": dep.purl,
            "properties": [
                {"name": "eyer:ecosystem", "value": dep.ecosystem.value},
                {"name": "eyer:direct", "value": str(dep.is_direct).lower()},
                {"name": "eyer:source", "value": dep.source_file},
            ],
        }
        if dep.version:
            component["version"] = dep.version
        if dep.hashes:
            component["hashes"] = [
                {"alg": alg, "content": content}
                for alg, content in sorted(dep.hashes.items())
            ]
        components.append(component)

        if dep.is_direct:
            direct_refs.append(dep.purl)

        child_refs = [
            ref_lookup[(dep.ecosystem.value, child)]
            for child in dep.dependencies
            if (dep.ecosystem.value, child) in ref_lookup
        ]
        dep_graph.append({"ref": dep.purl, "dependsOn": sorted(set(child_refs))})

    dep_graph.insert(0, {"ref": root_ref, "dependsOn": sorted(set(direct_refs))})

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "eyer",
                        "version": __version__,
                        "description": "Eyer Supply Chain Security Analyzer",
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": parse_result.project_name,
            },
        },
        "components": components,
        "dependencies": dep_graph,
    }


def write_cyclonedx_sbom(parse_result: ParseResult, output_path: Path) -> dict[str, Any]:
    """Generate and write a CycloneDX 1.5 JSON SBOM to `output_path`."""
    sbom = generate_cyclonedx_sbom(parse_result)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    return sbom
