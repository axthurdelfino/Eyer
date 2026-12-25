"""Dependency data model."""

from __future__ import annotations

from pydantic import BaseModel, Field

from eyer.model.ecosystem import Ecosystem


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
