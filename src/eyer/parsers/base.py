"""Base utilities and auto-discovery for manifest/lockfile parsers."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import quote

from eyer.model import ConfigSignal, Dependency, Ecosystem, ParseResult

IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
}

_PEP503_RE = re.compile(r"[-_.]+")


def normalize_name(name: str, ecosystem: Ecosystem) -> str:
    """Normalize package names according to ecosystem conventions."""
    cleaned = name.strip().lower()
    if ecosystem == Ecosystem.PYPI:
        return _PEP503_RE.sub("-", cleaned)
    return cleaned


def build_purl(name: str, version: str | None, ecosystem: Ecosystem) -> str:
    """Build a canonical Package URL (PURL)."""
    norm = normalize_name(name, ecosystem)
    match ecosystem:
        case Ecosystem.PYPI:
            base = f"pkg:pypi/{quote(norm, safe='-_')}"
        case Ecosystem.NPM:
            if norm.startswith("@") and "/" in norm:
                scope, pkg = norm.split("/", 1)
                base = f"pkg:npm/{quote(scope, safe='')}/{quote(pkg, safe='-_')}"
            else:
                base = f"pkg:npm/{quote(norm, safe='-_')}"
        case _:
            base = f"pkg:{ecosystem.value.lower()}/{quote(norm, safe='-_')}"

    if version:
        return f"{base}@{quote(version, safe='.+_-')}"
    return base


def _merge_dependencies(deps: list[Dependency]) -> list[Dependency]:
    """Deduplicate dependencies across manifests and lockfiles.

    Prefers pinned versions and lockfile metadata (hashes, transitive graph)
    while preserving `is_direct=True` if declared in any manifest.
    """
    merged: dict[tuple[Ecosystem, str], Dependency] = {}

    for dep in deps:
        key = (dep.ecosystem, dep.normalized_name)
        existing = merged.get(key)
        if existing is None:
            merged[key] = dep
            continue

        # Prefer entry with exact pinned version and/or hashes
        existing_score = (1 if existing.version else 0) + (1 if existing.hashes else 0)
        new_score = (1 if dep.version else 0) + (1 if dep.hashes else 0)

        if new_score > existing_score:
            winner, loser = dep, existing
        else:
            winner, loser = existing, dep

        merged[key] = winner.model_copy(
            update={
                "is_direct": winner.is_direct or loser.is_direct,
                "version_spec": winner.version_spec or loser.version_spec,
                "hashes": {**loser.hashes, **winner.hashes},
                "dependencies": sorted(set(winner.dependencies) | set(loser.dependencies)),
            }
        )

    return sorted(merged.values(), key=lambda d: (d.ecosystem.value, d.normalized_name))


def discover_and_parse(target: Path) -> ParseResult:
    """Discover supported manifests/lockfiles under `target` and parse them."""
    from eyer.parsers.node_parsers import (
        parse_npmrc,
        parse_package_json,
        parse_package_lock_json,
    )
    from eyer.parsers.python_parsers import (
        parse_poetry_lock,
        parse_pyproject_toml,
        parse_requirements_txt,
        parse_uv_lock,
    )

    target = target.resolve()
    project_name = target.stem if target.is_file() else target.name

    files: list[Path] = []
    if target.is_file():
        files = [target]
    elif target.is_dir():
        for path in sorted(target.rglob("*")):
            if any(part in IGNORED_DIRS for part in path.parts):
                continue
            if path.is_file():
                files.append(path)

    all_deps: list[Dependency] = []
    all_signals: list[ConfigSignal] = []
    files_parsed: list[str] = []

    for file_path in files:
        fname = file_path.name
        deps: list[Dependency] = []
        signals: list[ConfigSignal] = []
        matched = True

        match fname:
            case name if name == "requirements.txt" or (
                name.startswith("requirements") and name.endswith(".txt")
            ):
                deps, signals = parse_requirements_txt(file_path)
            case "pyproject.toml":
                deps, signals = parse_pyproject_toml(file_path)
            case "poetry.lock":
                deps, signals = parse_poetry_lock(file_path)
            case "uv.lock":
                deps, signals = parse_uv_lock(file_path)
            case "package.json":
                deps, signals = parse_package_json(file_path)
            case "package-lock.json":
                deps, signals = parse_package_lock_json(file_path)
            case ".npmrc":
                signals = parse_npmrc(file_path)
            case _:
                matched = False

        if matched:
            rel = str(file_path.relative_to(target)) if target.is_dir() else file_path.name
            files_parsed.append(rel)
            all_deps.extend(deps)
            all_signals.extend(signals)

    return ParseResult(
        project_name=project_name,
        project_path=str(target),
        dependencies=_merge_dependencies(all_deps),
        config_signals=all_signals,
        files_parsed=files_parsed,
    )
