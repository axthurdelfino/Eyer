"""Ecosystem enum model."""

from __future__ import annotations

from enum import Enum


class Ecosystem(str, Enum):
    PYPI = "PyPI"
    NPM = "npm"
