"""Dependency confusion detector (configs, version anomalies, and internal prefixes)."""

from __future__ import annotations

import re

from eyer.model import ConfigSignal, Dependency, Finding, FindingCategory, Severity

_MAJOR_VERSION_RE = re.compile(r"^\s*(?:==|~=|>=|\^|~)?\s*(\d+)\.")


def _extract_major_version(version_or_spec: str | None) -> int | None:
    if not version_or_spec:
        return None
    m = _MAJOR_VERSION_RE.match(version_or_spec)
    return int(m.group(1)) if m else None


def analyze_dependency_confusion(
    dependencies: list[Dependency],
    config_signals: list[ConfigSignal],
    *,
    internal_prefixes: list[str] | None = None,
    public_registry_hits: dict[str, bool] | None = None,
) -> list[Finding]:
    """Detect indicators of dependency confusion attacks and unsafe registry configs."""
    findings: list[Finding] = []
    prefixes = [p.lower() for p in (internal_prefixes or []) if p]
    pub_hits = public_registry_hits or {}

    # 1. Inspect manifest/config signals
    for sig in config_signals:
        match sig.signal_type:
            case "extra_index_url":
                findings.append(
                    Finding(
                        id=f"DEPCONF-EXTRA-INDEX-{sig.line_number or 0}",
                        title="Unsafe '--extra-index-url' configuration detected",
                        category=FindingCategory.DEPENDENCY_CONFUSION,
                        severity=Severity.HIGH,
                        package_name="(pip-config)",
                        description=(
                            f"'{sig.source_file}' uses '--extra-index-url {sig.value}'. "
                            "Pip queries both public PyPI and the extra index and installs whichever has "
                            "the highest version, enabling dependency confusion attacks."
                        ),
                        recommendation=(
                            "Use a single private proxy registry with '--index-url' (e.g. Artifactory/DevPI) "
                            "or pin exact package versions with '--require-hashes'."
                        ),
                        metadata={"url": sig.value, "source_file": sig.source_file, "line": sig.line_number},
                    )
                )
            case "trusted_host":
                findings.append(
                    Finding(
                        id=f"DEPCONF-TRUSTED-HOST-{sig.line_number or 0}",
                        title=f"TLS verification disabled via '--trusted-host {sig.value}'",
                        category=FindingCategory.DEPENDENCY_CONFUSION,
                        severity=Severity.MEDIUM,
                        package_name="(pip-config)",
                        description=(
                            f"'{sig.source_file}' trusts '{sig.value}' without TLS certificate validation, "
                            "exposing package downloads to MITM tampering."
                        ),
                        recommendation="Remove '--trusted-host' and configure valid HTTPS certificates.",
                        metadata={"host": sig.value, "source_file": sig.source_file},
                    )
                )
            case "poetry_source_secondary" | "poetry_source_supplemental":
                findings.append(
                    Finding(
                        id=f"DEPCONF-POETRY-SOURCE-{sig.signal_type}",
                        title=f"Poetry {sig.signal_type.split('_')[-1]} source configured",
                        category=FindingCategory.DEPENDENCY_CONFUSION,
                        severity=Severity.MEDIUM,
                        package_name="(poetry-config)",
                        description=(
                            f"'{sig.source_file}' defines a supplemental/secondary source ({sig.value}). "
                            "Ensure internal packages are pinned explicitly to this source to prevent PyPI shadowing."
                        ),
                        recommendation="Use 'priority = \"explicit\"' and bind internal packages explicitly to the private source.",
                        metadata={"url": sig.value, "source_file": sig.source_file},
                    )
                )
            case "npmrc_registry" if not sig.value.startswith("@"):
                findings.append(
                    Finding(
                        id=f"DEPCONF-NPMRC-{sig.line_number or 0}",
                        title="Unscoped custom npm registry in .npmrc",
                        category=FindingCategory.DEPENDENCY_CONFUSION,
                        severity=Severity.LOW,
                        package_name="(npm-config)",
                        description=(
                            f"'{sig.source_file}' configures an unscoped registry ({sig.value}). "
                            "Prefer scoped registries (@org:registry=...) for private packages."
                        ),
                        recommendation="Scope all internal npm packages under '@your-org/' and bind that scope in .npmrc.",
                        metadata={"value": sig.value, "source_file": sig.source_file},
                    )
                )

    # 2. Inspect individual dependencies for version anomalies and internal prefix collisions
    for dep in dependencies:
        major = _extract_major_version(dep.version or dep.version_spec)
        if major is not None and major >= 99:
            findings.append(
                Finding(
                    id=f"DEPCONF-HIGHVER-{dep.normalized_name}",
                    title=f"Suspiciously high major version ({dep.version or dep.version_spec}) on '{dep.name}'",
                    category=FindingCategory.DEPENDENCY_CONFUSION,
                    severity=Severity.HIGH,
                    package_name=dep.name,
                    package_version=dep.version,
                    ecosystem=dep.ecosystem,
                    purl=dep.purl,
                    description=(
                        f"Package '{dep.name}' resolves to major version {major}. "
                        "Artificially inflated versions (e.g. 99.x, 999.x) are a hallmark of dependency confusion takeovers."
                    ),
                    recommendation=f"Audit the origin and publisher of '{dep.name}' immediately.",
                    metadata={"major_version": major},
                )
            )

        if prefixes and any(dep.normalized_name.startswith(p) for p in prefixes):
            match pub_hits.get(dep.purl):
                case True:
                    findings.append(
                        Finding(
                            id=f"DEPCONF-PUBLIC-COLLISION-{dep.normalized_name}",
                            title=f"Internal-prefixed package '{dep.name}' exists on public {dep.ecosystem.value}!",
                            category=FindingCategory.DEPENDENCY_CONFUSION,
                            severity=Severity.CRITICAL,
                            package_name=dep.name,
                            package_version=dep.version,
                            ecosystem=dep.ecosystem,
                            purl=dep.purl,
                            description=(
                                f"Package '{dep.name}' matches an internal prefix and was found on the public "
                                f"{dep.ecosystem.value} registry. This is a strong indicator of active or possible "
                                "dependency confusion."
                            ),
                            recommendation=(
                                f"Verify if your organization owns '{dep.name}' on public {dep.ecosystem.value}. "
                                "If not, isolate your package manager to your private registry immediately."
                            ),
                            metadata={"public_collision": True},
                        )
                    )
                case False:
                    findings.append(
                        Finding(
                            id=f"DEPCONF-UNCLAIMED-{dep.normalized_name}",
                            title=f"Unclaimed internal package name '{dep.name}' on public {dep.ecosystem.value}",
                            category=FindingCategory.DEPENDENCY_CONFUSION,
                            severity=Severity.MEDIUM,
                            package_name=dep.name,
                            package_version=dep.version,
                            ecosystem=dep.ecosystem,
                            purl=dep.purl,
                            description=(
                                f"Internal package '{dep.name}' is not claimed on public {dep.ecosystem.value}. "
                                "An attacker could register this name publicly to attempt dependency confusion."
                            ),
                            recommendation=(
                                "Ensure builds only pull from an isolated private registry, or reserve a placeholder "
                                "namespace/scope."
                            ),
                            metadata={"public_collision": False},
                        )
                    )

    return findings
