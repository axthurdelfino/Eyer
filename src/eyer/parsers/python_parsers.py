"""Parsers for Python dependency manifests and lockfiles."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from eyer.models import ConfigSignal, Dependency, Ecosystem
from eyer.parsers.base import build_purl, normalize_name

_EXACT_VERSION_RE = re.compile(r"==\s*([^\s,;]+)")
_HASH_RE = re.compile(r"--hash=(sha256|sha384|sha512):([a-fA-F0-9]+)")


def _extract_exact_version(specifier: str) -> str | None:
    match = _EXACT_VERSION_RE.search(specifier)
    if match:
        ver = match.group(1).strip()
        if not ver.endswith(".*"):
            return ver
    return None


def parse_requirements_txt(path: Path) -> tuple[list[Dependency], list[ConfigSignal]]:
    """Parse pip requirements.txt files including index-url flags and hashes."""
    deps: list[Dependency] = []
    signals: list[ConfigSignal] = []

    raw_lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    # Join backslash-continued lines
    logical_lines: list[tuple[int, str]] = []
    buffer = ""
    start_line = 1
    for idx, line in enumerate(raw_lines, start=1):
        stripped = line.strip()
        if not buffer:
            start_line = idx
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
        else:
            buffer += stripped
            logical_lines.append((start_line, buffer.strip()))
            buffer = ""
    if buffer:
        logical_lines.append((start_line, buffer.strip()))

    for line_no, line in logical_lines:
        if not line or line.startswith("#"):
            continue

        # Strip inline comments
        if " #" in line:
            line = line.split(" #", 1)[0].strip()

        if line.startswith(("--extra-index-url", "--index-url", "-i ")):
            parts = re.split(r"[\s=]+", line, maxsplit=1)
            flag = parts[0]
            url = parts[1].strip() if len(parts) > 1 else ""
            sig_type = "extra_index_url" if "extra-index-url" in flag else "index_url"
            signals.append(
                ConfigSignal(
                    signal_type=sig_type,
                    value=url,
                    source_file=str(path),
                    line_number=line_no,
                )
            )
            continue

        if line.startswith(("-", "--")):
            # Ignore other pip options like -r, -e, --trusted-host
            if line.startswith("--trusted-host"):
                parts = re.split(r"[\s=]+", line, maxsplit=1)
                signals.append(
                    ConfigSignal(
                        signal_type="trusted_host",
                        value=parts[1].strip() if len(parts) > 1 else "",
                        source_file=str(path),
                        line_number=line_no,
                    )
                )
            continue

        hashes: dict[str, str] = {}
        for alg, digest in _HASH_RE.findall(line):
            hashes[alg.upper().replace("SHA", "SHA-")] = digest
        req_str = _HASH_RE.sub("", line).strip()

        try:
            req = Requirement(req_str)
        except InvalidRequirement:
            continue

        spec = str(req.specifier) or None
        exact_ver = _extract_exact_version(spec) if spec else None
        norm = normalize_name(req.name, Ecosystem.PYPI)
        deps.append(
            Dependency(
                name=req.name,
                normalized_name=norm,
                version=exact_ver,
                version_spec=spec,
                ecosystem=Ecosystem.PYPI,
                is_direct=True,
                source_file=str(path),
                purl=build_purl(req.name, exact_ver, Ecosystem.PYPI),
                hashes=hashes,
            )
        )

    return deps, signals


def parse_pyproject_toml(path: Path) -> tuple[list[Dependency], list[ConfigSignal]]:
    """Parse PEP 621 and Poetry dependencies from pyproject.toml."""
    deps: list[Dependency] = []
    signals: list[ConfigSignal] = []

    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return deps, signals

    def _add_pep508(req_str: str, is_dev: bool = False) -> None:
        try:
            req = Requirement(req_str)
        except InvalidRequirement:
            return
        spec = str(req.specifier) or None
        exact_ver = _extract_exact_version(spec) if spec else None
        norm = normalize_name(req.name, Ecosystem.PYPI)
        deps.append(
            Dependency(
                name=req.name,
                normalized_name=norm,
                version=exact_ver,
                version_spec=spec,
                ecosystem=Ecosystem.PYPI,
                is_direct=True,
                is_dev=is_dev,
                source_file=str(path),
                purl=build_purl(req.name, exact_ver, Ecosystem.PYPI),
            )
        )

    # PEP 621 [project]
    project = data.get("project", {})
    for req_str in project.get("dependencies", []):
        if isinstance(req_str, str):
            _add_pep508(req_str, is_dev=False)

    for group_name, group_deps in project.get("optional-dependencies", {}).items():
        is_dev = group_name.lower() in {"dev", "test", "testing", "lint"}
        for req_str in group_deps:
            if isinstance(req_str, str):
                _add_pep508(req_str, is_dev=is_dev)

    # Poetry [tool.poetry]
    poetry = data.get("tool", {}).get("poetry", {})
    poetry_deps = poetry.get("dependencies", {})
    for name, spec_val in poetry_deps.items():
        if name.lower() == "python":
            continue
        spec = spec_val if isinstance(spec_val, str) else spec_val.get("version") if isinstance(spec_val, dict) else None
        exact_ver = spec.lstrip("=") if isinstance(spec, str) and re.fullmatch(r"=?\d+(\.\d+)*", spec) else None
        norm = normalize_name(name, Ecosystem.PYPI)
        deps.append(
            Dependency(
                name=name,
                normalized_name=norm,
                version=exact_ver,
                version_spec=spec,
                ecosystem=Ecosystem.PYPI,
                is_direct=True,
                source_file=str(path),
                purl=build_purl(name, exact_ver, Ecosystem.PYPI),
            )
        )

    # Poetry secondary/supplemental sources (potential dependency confusion signal)
    for source in poetry.get("source", []):
        if isinstance(source, dict) and source.get("url"):
            priority = source.get("priority", "primary")
            signals.append(
                ConfigSignal(
                    signal_type=f"poetry_source_{priority}",
                    value=source["url"],
                    source_file=str(path),
                )
            )

    return deps, signals


def parse_poetry_lock(path: Path) -> tuple[list[Dependency], list[ConfigSignal]]:
    """Parse poetry.lock for pinned versions, hashes, and dependency graph."""
    deps: list[Dependency] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return deps, []

    for pkg in data.get("package", []):
        name = pkg.get("name")
        version = pkg.get("version")
        if not name or not version:
            continue
        norm = normalize_name(name, Ecosystem.PYPI)
        hashes: dict[str, str] = {}
        for f in pkg.get("files", []):
            h = f.get("hash", "")
            if h.startswith("sha256:"):
                hashes["SHA-256"] = h.split(":", 1)[1]
                break
        child_deps = [
            normalize_name(child, Ecosystem.PYPI)
            for child in (pkg.get("dependencies") or {}).keys()
        ]
        deps.append(
            Dependency(
                name=name,
                normalized_name=norm,
                version=version,
                ecosystem=Ecosystem.PYPI,
                is_direct=False,
                source_file=str(path),
                purl=build_purl(name, version, Ecosystem.PYPI),
                hashes=hashes,
                dependencies=child_deps,
            )
        )

    return deps, []


def parse_uv_lock(path: Path) -> tuple[list[Dependency], list[ConfigSignal]]:
    """Parse uv.lock for pinned versions, hashes, and dependency graph."""
    deps: list[Dependency] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return deps, []

    for pkg in data.get("package", []):
        name = pkg.get("name")
        version = pkg.get("version")
        source = pkg.get("source", {})
        # Skip the local virtual root package
        if not name or not version or (isinstance(source, dict) and "virtual" in source):
            continue
        norm = normalize_name(name, Ecosystem.PYPI)
        hashes: dict[str, str] = {}
        sdist = pkg.get("sdist")
        if isinstance(sdist, dict) and isinstance(sdist.get("hash"), str) and sdist["hash"].startswith("sha256:"):
            hashes["SHA-256"] = sdist["hash"].split(":", 1)[1]
        elif pkg.get("wheels"):
            first_wheel = pkg["wheels"][0]
            if isinstance(first_wheel, dict) and str(first_wheel.get("hash", "")).startswith("sha256:"):
                hashes["SHA-256"] = first_wheel["hash"].split(":", 1)[1]

        child_deps = [
            normalize_name(d["name"], Ecosystem.PYPI)
            for d in pkg.get("dependencies", [])
            if isinstance(d, dict) and d.get("name")
        ]
        deps.append(
            Dependency(
                name=name,
                normalized_name=norm,
                version=version,
                ecosystem=Ecosystem.PYPI,
                is_direct=False,
                source_file=str(path),
                purl=build_purl(name, version, Ecosystem.PYPI),
                hashes=hashes,
                dependencies=child_deps,
            )
        )

    return deps, []
