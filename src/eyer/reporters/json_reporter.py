"""JSON reporter for Eyer."""

from __future__ import annotations

from eyer.models import RiskReport


def render_json_report(report: RiskReport) -> str:
    """Serialize RiskReport to formatted JSON."""
    return report.model_dump_json(indent=2) + "\n"
