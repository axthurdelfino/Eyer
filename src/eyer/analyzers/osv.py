"""OSV.dev analyzer for known CVEs and OpenSSF Malicious Packages (MAL-*)."""

from __future__ import annotations

import asyncio
import re
from typing import Any

import httpx

from eyer.cache import LocalCache
from eyer.model import Dependency, Finding, FindingCategory, Severity

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"

_CVSS_SCORE_RE = re.compile(r"^\d+(?:\.\d+)?$")


def _map_severity(vuln: dict[str, Any], is_malware: bool) -> Severity:
    """Derive a normalized Severity from an OSV vulnerability record."""
    if is_malware:
        return Severity.CRITICAL

    db_sev = str((vuln.get("database_specific") or {}).get("severity", "")).upper()
    match db_sev:
        case "MODERATE":
            return Severity.MEDIUM
        case "CRITICAL" | "HIGH" | "MEDIUM" | "LOW":
            return Severity(db_sev)

    # Fallback: check numeric CVSS scores if present
    for sev_entry in vuln.get("severity", []):
        score_str = str(sev_entry.get("score", "")).strip()
        if _CVSS_SCORE_RE.match(score_str):
            match float(score_str):
                case s if s >= 9.0:
                    return Severity.CRITICAL
                case s if s >= 7.0:
                    return Severity.HIGH
                case s if s >= 4.0:
                    return Severity.MEDIUM
                case _:
                    return Severity.LOW

    return Severity.MEDIUM


def _extract_fixed_versions(vuln: dict[str, Any], pkg_name: str) -> list[str]:
    fixed: list[str] = []
    for affected in vuln.get("affected", []):
        pkg = affected.get("package") or {}
        if pkg.get("name", "").lower() != pkg_name.lower():
            continue
        for r in affected.get("ranges", []):
            for event in r.get("events", []):
                if "fixed" in event:
                    fixed.append(str(event["fixed"]))
    return sorted(set(fixed))


def _vuln_to_finding(dep: Dependency, vuln: dict[str, Any]) -> Finding:
    vuln_id = str(vuln.get("id", "OSV-UNKNOWN"))
    aliases = [str(a) for a in vuln.get("aliases", [])]
    is_malware = vuln_id.startswith("MAL-") or any(a.startswith("MAL-") for a in aliases)
    category = FindingCategory.MALWARE if is_malware else FindingCategory.CVE
    severity = _map_severity(vuln, is_malware=is_malware)

    display_id = next((a for a in aliases if a.startswith("CVE-")), vuln_id)
    summary = vuln.get("summary") or vuln.get("details", "")[:180] or "Known security advisory"
    fixed_versions = _extract_fixed_versions(vuln, dep.name)
    refs = [
        str(r["url"])
        for r in vuln.get("references", [])
        if isinstance(r, dict) and r.get("url")
    ][:5]

    if is_malware:
        title = f"Malicious package detected: {dep.name} ({vuln_id})"
        recommendation = (
            f"Immediately remove '{dep.name}' from your project, rotate any exposed credentials, "
            "and audit build/runtime environments where this package was installed."
        )
    else:
        title = f"{display_id} in {dep.name}@{dep.version or 'unspecified'}"
        if fixed_versions:
            recommendation = f"Upgrade '{dep.name}' to a fixed version: {', '.join(fixed_versions)}."
        else:
            recommendation = f"Review advisory {display_id} and consider upgrading or replacing '{dep.name}'."

    return Finding(
        id=display_id,
        title=title,
        category=category,
        severity=severity,
        package_name=dep.name,
        package_version=dep.version,
        ecosystem=dep.ecosystem,
        purl=dep.purl,
        description=summary.strip(),
        recommendation=recommendation,
        references=refs,
        metadata={
            "osv_id": vuln_id,
            "aliases": aliases,
            "fixed_versions": fixed_versions,
        },
    )


async def analyze_osv(
    dependencies: list[Dependency],
    *,
    cache: LocalCache | None = None,
    offline: bool = False,
    timeout: float = 15.0,
) -> list[Finding]:
    """Query OSV.dev for known CVEs and OpenSSF malicious packages."""
    if not dependencies:
        return []

    findings: list[Finding] = []
    pinned_deps: list[Dependency] = []

    for dep in dependencies:
        if dep.version:
            pinned_deps.append(dep)
        else:
            spec_hint = f" ({dep.version_spec})" if dep.version_spec else ""
            findings.append(
                Finding(
                    id=f"HYGIENE-UNPINNED-{dep.normalized_name}",
                    title=f"Unpinned dependency '{dep.name}'{spec_hint} skipped from CVE lookup",
                    category=FindingCategory.HYGIENE,
                    severity=Severity.INFO,
                    package_name=dep.name,
                    package_version=None,
                    ecosystem=dep.ecosystem,
                    purl=dep.purl,
                    description=(
                        f"Dependency '{dep.name}' has no exact pinned version{spec_hint}. "
                        "Skipping OSV.dev CVE lookup to avoid historical false positives."
                    ),
                    recommendation=(
                        f"Pin '{dep.name}' to an exact version or use a lockfile "
                        "(e.g. uv.lock, poetry.lock, package-lock.json) for accurate CVE detection."
                    ),
                    metadata={"version_spec": dep.version_spec, "source_file": dep.source_file},
                )
            )

    if not pinned_deps:
        return findings

    uncached_deps: list[Dependency] = []
    dep_vuln_ids: dict[str, list[str]] = {}

    # 1. Check cache for dependency -> vuln ID list
    for dep in pinned_deps:
        cache_key = f"{dep.ecosystem.value}:{dep.normalized_name}:{dep.version}"
        cached = cache.get("osv_query", cache_key) if cache else None
        if cached is not None:
            dep_vuln_ids[dep.purl] = cached
        elif not offline:
            uncached_deps.append(dep)

    async with httpx.AsyncClient(timeout=timeout) as client:
        # 2. Batch query uncached pinned dependencies
        if uncached_deps and not offline:
            queries: list[dict[str, Any]] = [
                {
                    "package": {
                        "name": dep.name,
                        "ecosystem": dep.ecosystem.value,
                    },
                    "version": dep.version,
                }
                for dep in uncached_deps
            ]

            try:
                resp = await client.post(OSV_BATCH_URL, json={"queries": queries})
                resp.raise_for_status()
                results = resp.json().get("results", [])
                for dep, res in zip(uncached_deps, results):
                    ids = [v["id"] for v in res.get("vulns", []) if "id" in v]
                    dep_vuln_ids[dep.purl] = ids
                    if cache:
                        cache_key = f"{dep.ecosystem.value}:{dep.normalized_name}:{dep.version}"
                        cache.set("osv_query", cache_key, ids)
            except httpx.HTTPError:
                # Network failure shouldn't abort local static analyzers
                pass

        # 3. Fetch full vulnerability details for all unique IDs
        unique_ids = sorted({vid for vids in dep_vuln_ids.values() for vid in vids})
        vuln_details: dict[str, dict[str, Any]] = {}
        ids_to_fetch: list[str] = []

        for vid in unique_ids:
            cached_vuln = cache.get("osv_vuln", vid) if cache else None
            if cached_vuln is not None:
                vuln_details[vid] = cached_vuln
            elif not offline:
                ids_to_fetch.append(vid)

        if ids_to_fetch and not offline:
            sem = asyncio.Semaphore(10)

            async def _fetch_vuln(vid: str) -> None:
                async with sem:
                    try:
                        r = await client.get(OSV_VULN_URL.format(vuln_id=vid))
                        r.raise_for_status()
                        data = r.json()
                        vuln_details[vid] = data
                        if cache:
                            cache.set("osv_vuln", vid, data)
                    except httpx.HTTPError:
                        vuln_details[vid] = {"id": vid, "summary": f"Vulnerability {vid}"}

            await asyncio.gather(*(_fetch_vuln(vid) for vid in ids_to_fetch))

    # 4. Build findings
    for dep in pinned_deps:
        for vid in dep_vuln_ids.get(dep.purl, []):
            vuln = vuln_details.get(vid, {"id": vid, "summary": f"Vulnerability {vid}"})
            findings.append(_vuln_to_finding(dep, vuln))

    return findings
