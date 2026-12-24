"""Tests for manifest and lockfile parsers."""

from pathlib import Path

from eyer.models import Ecosystem
from eyer.parsers import build_purl, discover_and_parse, normalize_name

FIXTURES = Path(__file__).parent / "fixtures" / "risky_project"


def test_normalize_and_purl() -> None:
    assert normalize_name("Flask_Cors", Ecosystem.PYPI) == "flask-cors"
    assert build_purl("Flask_Cors", "4.0.0", Ecosystem.PYPI) == "pkg:pypi/flask-cors@4.0.0"
    assert build_purl("@scope/my-pkg", "1.2.3", Ecosystem.NPM) == "pkg:npm/%40scope/my-pkg@1.2.3"


def test_discover_and_parse_risky_project() -> None:
    result = discover_and_parse(FIXTURES)
    assert result.project_name == "risky_project"
    assert "requirements.txt" in result.files_parsed
    assert "package.json" in result.files_parsed
    assert "package-lock.json" in result.files_parsed

    by_key = {(d.ecosystem, d.normalized_name): d for d in result.dependencies}

    req = by_key[(Ecosystem.PYPI, "requests")]
    assert req.version == "2.25.0"
    assert req.is_direct is True
    assert "SHA-256" in req.hashes

    lodash = by_key[(Ecosystem.NPM, "lodash")]
    assert lodash.version == "4.17.20"
    assert "SHA-512" in lodash.hashes
    assert lodash.is_direct is True

    expre5s = by_key[(Ecosystem.NPM, "expre5s")]
    assert "lodash" in expre5s.dependencies

    assert any(s.signal_type == "extra_index_url" for s in result.config_signals)
