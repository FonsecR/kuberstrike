"""Structured JSON exporter."""

from __future__ import annotations

from kuberstrike.models import ClusterAuditReport


def to_json(report: ClusterAuditReport) -> str:
    return report.model_dump_json(indent=2)
