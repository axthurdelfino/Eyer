"""Parsers for Node.js (npm) manifests, lockfiles, and .npmrc."""

from __future__ import annotations

import json
import re
from pathlib import Path

from eyer.models import ConfigSignal, Dependency, Ecosystem
from eyer.parsers.base import build_purl, normalize_name

_EXACT_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


def parse_package_json(path: Path) -> tuple[list[Dependency], list[ConfigSignal]]:
    """Parse package.json direct dependencies."""
    deps: list[Dependency] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return deps, []

    sections = [
        ("dependencies", False),
        ("devDependencies", True),
        ("optionalDependencies", False),
    ]
    for section, is_dev in sections:
        entries = data.get(section) or {}
        if not isinstance(entries, dict):
            continue
        for name, spec in entries.items():
            if not isinstance(spec, str):
                continue
            exact_ver = spec if _EXACT_SEMVER_RE.match(spec.strip()) else None
            norm = normalize_name(name, Ecosystem.NPM)
            deps.append(
                Dependency(
                    name=name,
                    normalized_name=norm,
                    version=exact_ver,
                    version_spec=spec,
                    ecosystem=Ecosystem.NPM,
                    is_direct=True,
                    is_dev=is_dev,
                    source_file=str(path),
                    purl=build_purl(name, exact_ver, Ecosystem.NPM),
                )
            )

    return deps, []


def _parse_integrity_hash(integrity: str | None) -> dict[str, str]:
    if not integrity or "-" not in integrity:
        return {}
    alg, digest = integrity.split("-", 1)
    alg_map = {"sha512": "SHA-512", "sha256": "SHA-256", "sha1": "SHA-1"}
    key = alg_map.get(alg.lower())
    return {key: digest} if key else {}


def parse_package_lock_json(path: Path) -> tuple[list[Dependency], list[ConfigSignal]]:
    """Parse package-lock.json (v1, v2, and v3)."""
    deps: list[Dependency] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return deps, []

    # Lockfile v2/v3 uses "packages"
    packages = data.get("packages")
    if isinstance(packages, dict):
        root_pkg = packages.get("", {})
        direct_names = set((root_pkg.get("dependencies") or {}).keys()) | set(
            (root_pkg.get("devDependencies") or {}).keys()
        )
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            # Extract package name from "node_modules/foo" or "node_modules/@scope/foo"
            if "node_modules/" in pkg_path:
                name = pkg_path.rsplit("node_modules/", 1)[1]
            else:
                name = meta.get("name")
            version = meta.get("version")
            if not name or not version:
                continue
            norm = normalize_name(name, Ecosystem.NPM)
            child_deps = [
                normalize_name(c, Ecosystem.NPM)
                for c in (meta.get("dependencies") or {}).keys()
            ]
            deps.append(
                Dependency(
                    name=name,
                    normalized_name=norm,
                    version=version,
                    ecosystem=Ecosystem.NPM,
                    is_direct=name in direct_names,
                    is_dev=bool(meta.get("dev", False)),
                    source_file=str(path),
                    purl=build_purl(name, version, Ecosystem.NPM),
                    hashes=_parse_integrity_hash(meta.get("integrity")),
                    dependencies=child_deps,
                )
            )
        return deps, []

    # Fallback: Lockfile v1 uses nested "dependencies"
    def _walk_v1(entries: dict, is_root: bool) -> None:
        for name, meta in entries.items():
            if not isinstance(meta, dict):
                continue
            version = meta.get("version")
            if version:
                norm = normalize_name(name, Ecosystem.NPM)
                child_deps = [
                    normalize_name(c, Ecosystem.NPM)
                    for c in (meta.get("requires") or {}).keys()
                ]
                deps.append(
                    Dependency(
                        name=name,
                        normalized_name=norm,
                        version=version,
                        ecosystem=Ecosystem.NPM,
                        is_direct=is_root,
                        is_dev=bool(meta.get("dev", False)),
                        source_file=str(path),
                        purl=build_purl(name, version, Ecosystem.NPM),
                        hashes=_parse_integrity_hash(meta.get("integrity")),
                        dependencies=child_deps,
                    )
                )
            if isinstance(meta.get("dependencies"), dict):
                _walk_v1(meta["dependencies"], is_root=False)

    if isinstance(data.get("dependencies"), dict):
        _walk_v1(data["dependencies"], is_root=True)

    return deps, []


def parse_npmrc(path: Path) -> list[ConfigSignal]:
    """Parse .npmrc for custom registry configurations."""
    signals: list[ConfigSignal] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if "registry=" in stripped:
            signals.append(
                ConfigSignal(
                    signal_type="npmrc_registry",
                    value=stripped,
                    source_file=str(path),
                    line_number=idx,
                )
            )
    return signals
