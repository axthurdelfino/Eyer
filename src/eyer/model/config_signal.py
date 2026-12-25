"""ConfigSignal data model."""

from __future__ import annotations

from pydantic import BaseModel


class ConfigSignal(BaseModel):
    signal_type: str
    value: str
    source_file: str
    line_number: int | None = None
