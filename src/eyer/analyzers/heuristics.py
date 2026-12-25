"""Registry metadata heuristics for identifying suspicious packages."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

import httpx

from eyer.analyzers.typosquatting import load_popular_packages
from eyer.cache import LocalCache
from eyer.model import Dependency, Ecosystem, Finding, FindingCategory, Severity

PYPI_JSON_URL = "https://pypi.org/pypi/{name}/json"
NPM_REGISTRY_URL = "https://registry.npmjs.org/{name}"


def _parse_iso_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        cleaned = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _extract_pypi_signals(dep: Dependency, data: dict[str, Any]) -> dict[str, Any]:
    info = data.get("info") or {}
    releases = data.get("releases") or {}
    upload_dates: list[datetime] = []
    for files in releases.values():
        if not isinstance(files, list):
            continue
        for f in files:
            dt = _parse_iso_datetime(f.get("upload_time_iso_8601") or f.get("upload_time"))
            if dt:
                upload_dates.append(dt)

    first_published = min(upload_dates) if upload_dates else None
    project_urls = info.get("project_urls") or {}
    has_repo = bool(info.get("home_page") or project_urls)
    summary = (info.get("summary") or "").strip()

    return {
        "exists": True,
        "first_published": first_published.isoformat() if first_published else None,
        "release_count": len(releases),
        "has_repo": has_repo,
        "has_summary": bool(summary),
    }


def _extract_npm_signals(dep: Dependency, data: dict[str, Any]) -> dict[str, Any]:
    time_map = data.get("time") or {}
    first_published = _parse_iso_datetime(time_map.get("created"))
    versions = data.get("versions") or {}
    has_repo = bool(data.get("repository") or data.get("homepage"))
    summary = (data.get("description") or "").strip()

    return {
        "exists": True,
        "first_published": first_published.isoformat() if first_published else None,
        "release_count": len(versions),
        "has_repo": has_repo,
        "has_summary": bool(summary),
    }


async def inspect_registry_metadata(
    dependencies: list[Dependency],
    *,
    internal_prefixes: list[str] | None = None,
    cache: LocalCache | None = None,
    offline: bool = False,
    timeout: float = 10.0,
) -> tuple[list[Finding], dict[str, bool]]:
    """Query public PyPI/npm metadata for non-popular packages to flag suspicious signals.

    Returns (suspicious_findings, public_registry_hits_by_purl).
    """
    findings: list[Finding] = []
    public_hits: dict[str, bool] = {}
    prefixes = [p.lower() for p in (internal_prefixes or []) if p]

    # Only inspect non-popular packages or internal-prefixed packages
    targets: list[Dependency] = []
    for dep in dependencies:
        popular = load_popular_packages(dep.ecosystem)
        is_internal = any(dep.normalized_name.startswith(p) for p in prefixes)
        if dep.normalized_name not in popular or is_internal:
            targets.append(dep)

    if not targets:
        return findings, public_hits

    meta_results: dict[str, dict[str, Any]] = {}
    to_fetch: list[Dependency] = []

    for dep in targets:
        cache_key = f"{dep.ecosystem.value}:{dep.normalized_name}"
        cached = cache.get("registry_meta", cache_key) if cache else None
        if cached is not None:
            meta_results[dep.purl] = cached
        elif not offline:
            to_fetch.append(dep)

    if to_fetch and not offline:
        sem = asyncio.Semaphore(8)
        async with httpx.AsyncClient(timeout=timeout) as client:

            async def _fetch(dep: Dependency) -> None:
                async with sem:
                    cache_key = f"{dep.ecosystem.value}:{dep.normalized_name}"
                    if dep.ecosystem == Ecosystem.PYPI:
                        url = PYPI_JSON_URL.format(name=quote(dep.normalized_name))
                    else:
                        url = NPM_REGISTRY_URL.format(name=quote(dep.normalized_name, safe="@/"))

                    try:
                        resp = await client.get(url)
                        match resp.status_code:
                            case 404:
                                signals = {"exists": False}
                            case 200:
                                data = resp.json()
                                signals = (
                                    _extract_pypi_signals(dep, data)
                                    if dep.ecosystem == Ecosystem.PYPI
                                    else _extract_npm_signals(dep, data)
                                )
                            case _:
                                return
                        meta_results[dep.purl] = signals
                        if cache:
                            cache.set("registry_meta", cache_key, signals)
                    except httpx.HTTPError:
                        return

            await asyncio.gather(*(_fetch(d) for d in to_fetch))

    now = datetime.now(timezone.utc)
    recent_cutoff = now - timedelta(days=30)

    for dep in targets:
        signals = meta_results.get(dep.purl)
        if not signals:
            continue
        exists = bool(signals.get("exists"))
        public_hits[dep.purl] = exists
        if not exists:
            continue

        reasons: list[str] = []
        first_pub = _parse_iso_datetime(signals.get("first_published"))
        is_very_new = first_pub is not None and first_pub > recent_cutoff
        release_count = int(signals.get("release_count") or 0)
        has_repo = bool(signals.get("has_repo"))
        has_summary = bool(signals.get("has_summary"))

        if is_very_new:
            reasons.append("published less than 30 days ago")
        if release_count <= 1 and is_very_new:
            reasons.append("only 1 release")
        if not has_repo:
            reasons.append("no source repository or homepage URL")
        if not has_summary:
            reasons.append("empty package description")

        # Require at least 2 combined signals (or brand-new + missing repo) to reduce noise
        if len(reasons) >= 2:
            sev = Severity.MEDIUM if is_very_new and not has_repo else Severity.LOW
            findings.append(
                Finding(
                    id=f"SUSPICIOUS-META-{dep.normalized_name}",
                    title=f"Suspicious registry metadata for '{dep.name}'",
                    category=FindingCategory.SUSPICIOUS,
                    severity=sev,
                    package_name=dep.name,
                    package_version=dep.version,
                    ecosystem=dep.ecosystem,
                    purl=dep.purl,
                    description=(
                        f"Package '{dep.name}' on {dep.ecosystem.value} exhibits suspicious metadata "
                        f"signals: {', '.join(reasons)}."
                    ),
                    recommendation=(
                        f"Manually inspect the source code and maintainer history of '{dep.name}' "
                        "before trusting it in production."
                    ),
                    metadata=signals,
                )
            )

    return findings, public_hits
