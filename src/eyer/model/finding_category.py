"""FindingCategory enum model."""

from __future__ import annotations

from enum import Enum


class FindingCategory(str, Enum):
    CVE = "CVE"
    MALWARE = "MALWARE"
    TYPOSQUATTING = "TYPOSQUATTING"
    DEPENDENCY_CONFUSION = "DEPENDENCY_CONFUSION"
    SUSPICIOUS = "SUSPICIOUS"
    HYGIENE = "HYGIENE"
