"""RiskReport data model."""

from __future__ import annotations

from pydantic import BaseModel, Field

from eyer.model.dependency import Dependency
from eyer.model.finding import Finding
from eyer.model.severity import Severity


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
