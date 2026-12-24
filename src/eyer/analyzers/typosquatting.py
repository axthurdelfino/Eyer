"""Typosquatting and combosquatting detector."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from rapidfuzz.distance import DamerauLevenshtein

from eyer.models import Dependency, Ecosystem, Finding, FindingCategory, Severity

_DATA_DIR = Path(__file__).resolve().parent.parent / "data"

_COMMON_PREFIXES = ("python-", "py-", "node-", "js-", "lib-", "official-", "real-")
_COMMON_SUFFIXES = ("-python", "-py", "-js", "-node", "-official", "-lib", "-dev", "-pkg", "-cli", "-utils")

_HOMOGLYPH_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
        "7": "t",
    }
)


@lru_cache(maxsize=4)
def load_popular_packages(ecosystem: Ecosystem) -> frozenset[str]:
    filename = "top_pypi.json" if ecosystem == Ecosystem.PYPI else "top_npm.json"
    path = _DATA_DIR / filename
    if not path.exists():
        return frozenset()
    return frozenset(json.loads(path.read_text(encoding="utf-8")))


def _dehomoglyph(name: str) -> str:
    return name.translate(_HOMOGLYPH_MAP).replace("rn", "m").replace("vv", "w")


def analyze_typosquatting(dependencies: list[Dependency]) -> list[Finding]:
    """Detect potential typosquatting, homoglyph, and combosquatting packages."""
    findings: list[Finding] = []

    for dep in dependencies:
        popular = load_popular_packages(dep.ecosystem)
        name = dep.normalized_name

        # Skip scoped npm packages and exact matches to popular packages
        if name.startswith("@") or name in popular:
            continue

        # 1. Homoglyph check (e.g., req0ests, p1llow, rnodel)
        dehomo = _dehomoglyph(name)
        if dehomo != name and dehomo in popular:
            findings.append(
                Finding(
                    id=f"TYPO-HOMOGLYPH-{name}",
                    title=f"Possible homoglyph typosquatting: '{dep.name}' resembles '{dehomo}'",
                    category=FindingCategory.TYPOSQUATTING,
                    severity=Severity.HIGH,
                    package_name=dep.name,
                    package_version=dep.version,
                    ecosystem=dep.ecosystem,
                    purl=dep.purl,
                    description=(
                        f"Package '{dep.name}' uses visually confusable characters that normalize "
                        f"to popular {dep.ecosystem.value} package '{dehomo}'."
                    ),
                    recommendation=f"Verify whether you intended to install '{dehomo}' instead of '{dep.name}'.",
                    metadata={"target_package": dehomo, "technique": "homoglyph"},
                )
            )
            continue

        # 2. Combosquatting check (common prefix/suffix added to a popular package)
        combo_target: str | None = None
        for prefix in _COMMON_PREFIXES:
            if name.startswith(prefix):
                candidate = name[len(prefix) :]
                if candidate in popular and len(candidate) >= 4:
                    combo_target = candidate
                    break
        if combo_target is None:
            for suffix in _COMMON_SUFFIXES:
                if name.endswith(suffix):
                    candidate = name[: -len(suffix)]
                    if candidate in popular and len(candidate) >= 4:
                        combo_target = candidate
                        break

        if combo_target:
            findings.append(
                Finding(
                    id=f"TYPO-COMBO-{name}",
                    title=f"Possible combosquatting: '{dep.name}' wraps popular package '{combo_target}'",
                    category=FindingCategory.TYPOSQUATTING,
                    severity=Severity.MEDIUM,
                    package_name=dep.name,
                    package_version=dep.version,
                    ecosystem=dep.ecosystem,
                    purl=dep.purl,
                    description=(
                        f"Package '{dep.name}' adds a common prefix/suffix to popular "
                        f"{dep.ecosystem.value} package '{combo_target}'."
                    ),
                    recommendation=f"Confirm '{dep.name}' is an official extension and not a spoof of '{combo_target}'.",
                    metadata={"target_package": combo_target, "technique": "combosquatting"},
                )
            )
            continue

        # 3. Damerau-Levenshtein edit distance check
        if len(name) < 4:
            continue

        best_match: str | None = None
        best_dist = 99
        for pop in popular:
            if abs(len(pop) - len(name)) > 2:
                continue
            dist = DamerauLevenshtein.distance(name, pop)
            if dist < best_dist:
                best_dist = dist
                best_match = pop
                if dist == 1:
                    break

        if best_match and (best_dist == 1 or (best_dist == 2 and len(name) >= 7)):
            sev = Severity.HIGH if best_dist == 1 else Severity.MEDIUM
            findings.append(
                Finding(
                    id=f"TYPO-EDIT-{name}",
                    title=f"Possible typosquatting: '{dep.name}' is very similar to '{best_match}'",
                    category=FindingCategory.TYPOSQUATTING,
                    severity=sev,
                    package_name=dep.name,
                    package_version=dep.version,
                    ecosystem=dep.ecosystem,
                    purl=dep.purl,
                    description=(
                        f"Package '{dep.name}' has a Damerau-Levenshtein edit distance of {best_dist} "
                        f"from popular {dep.ecosystem.value} package '{best_match}'."
                    ),
                    recommendation=f"Double-check spelling; did you mean '{best_match}'?",
                    metadata={
                        "target_package": best_match,
                        "edit_distance": best_dist,
                        "technique": "damerau_levenshtein",
                    },
                )
            )

    return findings
