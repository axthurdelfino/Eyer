"""Finding data model."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from eyer.model.ecosystem import Ecosystem
from eyer.model.finding_category import FindingCategory
from eyer.model.severity import Severity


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
