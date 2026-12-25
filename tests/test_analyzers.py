"""Tests for OSV, typosquatting, dependency confusion, and registry metadata analyzers."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import respx

from eyer.analyzers.dep_confusion import analyze_dependency_confusion
from eyer.analyzers.heuristics import inspect_registry_metadata
from eyer.analyzers.osv import OSV_BATCH_URL, analyze_osv
from eyer.analyzers.typosquatting import analyze_typosquatting
from eyer.cache import LocalCache
from eyer.model import ConfigSignal, Dependency, Ecosystem, FindingCategory, Severity
from eyer.parsers import build_purl, normalize_name


def _make_dep(name: str, version: str | None, ecosystem: Ecosystem = Ecosystem.PYPI) -> Dependency:
    return Dependency(
        name=name,
        normalized_name=normalize_name(name, ecosystem),
        version=version,
        ecosystem=ecosystem,
        source_file="requirements.txt",
        purl=build_purl(name, version, ecosystem),
    )


def test_typosquatting_detects_edit_homoglyph_and_combo() -> None:
    deps = [
        _make_dep("requests", "2.31.0"),       # legitimate popular
        _make_dep("reqeusts", "1.0.0"),        # edit distance 1 (transposition)
        _make_dep("expre5s", "1.0.0", Ecosystem.NPM),  # homoglyph 5 -> s
        _make_dep("python-urllib3", "0.1.0"),  # combosquatting prefix
    ]
    findings = analyze_typosquatting(deps)
    by_pkg = {f.package_name: f for f in findings}

    assert "requests" not in by_pkg
    assert by_pkg["reqeusts"].severity == Severity.HIGH
    assert by_pkg["reqeusts"].metadata["target_package"] == "requests"
    assert by_pkg["expre5s"].severity == Severity.HIGH
    assert by_pkg["expre5s"].metadata["technique"] == "homoglyph"
    assert by_pkg["python-urllib3"].severity == Severity.MEDIUM
    assert by_pkg["python-urllib3"].metadata["technique"] == "combosquatting"


def test_dependency_confusion_signals() -> None:
    dep = _make_dep("acme-internal-auth", "99.9.9")
    signals = [
        ConfigSignal(
            signal_type="extra_index_url",
            value="https://pypi.internal.acme.corp/simple",
            source_file="requirements.txt",
            line_number=1,
        )
    ]
    findings = analyze_dependency_confusion(
        [dep],
        signals,
        internal_prefixes=["acme-"],
        public_registry_hits={dep.purl: True},
    )
    ids = {f.id for f in findings}
    assert any("EXTRA-INDEX" in i for i in ids)
    assert any("HIGHVER" in i for i in ids)
    assert any("PUBLIC-COLLISION" in i for i in ids)
    assert any(f.severity == Severity.CRITICAL for f in findings)


@respx.mock
def test_osv_detects_cve_and_malware_with_cache(tmp_path: Path) -> None:
    cache = LocalCache(db_path=tmp_path / "cache.db")
    deps = [
        _make_dep("requests", "2.25.0"),
        _make_dep("evil-pkg", "1.0.0"),
    ]

    respx.post(OSV_BATCH_URL).mock(
        return_value=httpx.Response(
            200,
            json={
                "results": [
                    {"vulns": [{"id": "GHSA-1111-2222-3333"}]},
                    {"vulns": [{"id": "MAL-2026-9999"}]},
                ]
            },
        )
    )
    respx.get("https://api.osv.dev/v1/vulns/GHSA-1111-2222-3333").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "GHSA-1111-2222-3333",
                "aliases": ["CVE-2023-32681"],
                "summary": "Unintended leak of Proxy-Authorization header",
                "database_specific": {"severity": "HIGH"},
                "affected": [
                    {
                        "package": {"name": "requests", "ecosystem": "PyPI"},
                        "ranges": [{"events": [{"introduced": "2.3.0"}, {"fixed": "2.31.0"}]}],
                    }
                ],
                "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2023-32681"}],
            },
        )
    )
    respx.get("https://api.osv.dev/v1/vulns/MAL-2026-9999").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "MAL-2026-9999",
                "summary": "Malicious code exfiltrating environment variables",
                "references": [],
            },
        )
    )

    findings = asyncio.run(analyze_osv(deps, cache=cache, offline=False))
    assert len(findings) == 2

    cve = next(f for f in findings if f.category == FindingCategory.CVE)
    assert cve.id == "CVE-2023-32681"
    assert cve.severity == Severity.HIGH
    assert "2.31.0" in cve.recommendation

    mal = next(f for f in findings if f.category == FindingCategory.MALWARE)
    assert mal.severity == Severity.CRITICAL
    assert mal.package_name == "evil-pkg"

    # Second run offline must hit the local SQLite cache and return the same findings
    cached_findings = asyncio.run(analyze_osv(deps, cache=cache, offline=True))
    assert len(cached_findings) == 2


@respx.mock
def test_registry_metadata_flags_new_empty_package(tmp_path: Path) -> None:
    cache = LocalCache(db_path=tmp_path / "cache.db")
    dep = _make_dep("brand-new-shady-pkg", "0.0.1")
    recent_iso = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()

    respx.get("https://pypi.org/pypi/brand-new-shady-pkg/json").mock(
        return_value=httpx.Response(
            200,
            json={
                "info": {"summary": "", "home_page": "", "project_urls": {}},
                "releases": {"0.0.1": [{"upload_time_iso_8601": recent_iso}]},
            },
        )
    )

    findings, hits = asyncio.run(inspect_registry_metadata([dep], cache=cache, offline=False))
    assert hits[dep.purl] is True
    assert len(findings) == 1
    assert findings[0].category == FindingCategory.SUSPICIOUS
    assert findings[0].severity == Severity.MEDIUM


@respx.mock
def test_osv_skips_unpinned_dependencies() -> None:
    unpinned = _make_dep("requests", None).model_copy(update={"version_spec": ">=2.28.0"})
    route = respx.post(OSV_BATCH_URL).mock(return_value=httpx.Response(200, json={"results": []}))

    findings = asyncio.run(analyze_osv([unpinned], cache=None, offline=False))
    assert not route.called
    assert len(findings) == 1
    assert findings[0].category == FindingCategory.HYGIENE
    assert findings[0].severity == Severity.INFO
    assert findings[0].id == "HYGIENE-UNPINNED-requests"
