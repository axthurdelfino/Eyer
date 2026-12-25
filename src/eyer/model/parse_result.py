"""ParseResult data model."""

from __future__ import annotations

from pydantic import BaseModel, Field

from eyer.model.config_signal import ConfigSignal
from eyer.model.dependency import Dependency


class ParseResult(BaseModel):
    project_name: str
    project_path: str
    dependencies: list[Dependency] = Field(default_factory=list)
    config_signals: list[ConfigSignal] = Field(default_factory=list)
    files_parsed: list[str] = Field(default_factory=list)
