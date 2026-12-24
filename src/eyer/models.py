"""Core data models for Eyer."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Ecosystem(str, Enum):
    PYPI = "PyPI"
    NPM = "npm"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]


class FindingCategory(str, Enum):
    CVE = "CVE"
    MALWARE = "MALWARE"
    TYPOSQUATTING = "TYPOSQUATTING"
    DEPENDENCY_CONFUSION = "DEPENDENCY_CONFUSION"
    SUSPICIOUS = "SUSPICIOUS"


class Dependency(BaseModel):
    name: str
    normalized_name: str
    version: str | None = None
    version_spec: str | None = None
    ecosystem: Ecosystem
    is_direct: bool = True
    is_dev: bool = False
    source_file: str
    purl: str
    hashes: dict[str, str] = Field(default_factory=dict)
    dependencies: list[str] = Field(default_factory=list)


class ConfigSignal(BaseModel):
    signal_type: str
    value: str
    source_file: str
    line_number: int | None = None


class ParseResult(BaseModel):
    project_name: str
    project_path: str
    dependencies: list[Dependency] = Field(default_factory=list)
    config_signals: list[ConfigSignal] = Field(default_factory=list)
    files_parsed: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    id: str
    title: str
    category: FindingCategory
    severity: Severity
    package_name: str
    package_version: str | None = None
    ecosystem: Ecosystem | None = None
    purl: str | None = None
    description: str
    recommendation: str
    references: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class RiskReport(BaseModel):
    project_name: str
    project_path: str
    scanned_at: str
    tool_version: str
    files_parsed: list[str] = Field(default_factory=list)
    total_dependencies: int = 0
    risk_score: int = 0
    risk_level: Severity = Severity.INFO
    summary_by_severity: dict[str, int] = Field(default_factory=dict)
    summary_by_category: dict[str, int] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    dependencies: list[Dependency] = Field(default_factory=list)
