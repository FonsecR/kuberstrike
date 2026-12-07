"""Typed models for KuberStrike findings, attack graph nodes/edges, and reports."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
SEVERITY_ORDER: dict[Severity, int] = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


class GraphNode(BaseModel):
    id: str
    label: str
    node_type: Literal["exposed", "workload", "service_account", "role", "secret", "node", "cluster_admin", "network_target"]
    namespace: str = ""
    risk: Severity = "LOW"
    details: str = ""


class GraphEdge(BaseModel):
    source: str
    target: str
    label: str
    risk: Severity = "MEDIUM"


class AttackPathFinding(BaseModel):
    rule_id: str
    title: str
    category: Literal["RBAC Escalation", "Container Escape", "Lateral Movement"]
    severity: Severity
    cvss: float
    cwe: str = "CWE-269"
    namespace: str
    workload_name: str
    exposed: bool = False
    path_nodes: list[str] = Field(default_factory=list)
    path_summary: str
    description: str
    impact: str
    verification_cmd: str
    remediation: str
    yaml_patch: str
    source_file: str | None = None


class ClusterAuditReport(BaseModel):
    tool: str = "kuberstrike"
    version: str = "1.0.0"
    generated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    cluster_name: str
    source: str
    partial_visibility: bool = False
    warnings: list[str] = Field(default_factory=list)
    workloads_scanned: int = 0
    namespaces_scanned: list[str] = Field(default_factory=list)
    risk_score: int = Field(default=0, ge=0, le=100)
    findings: list[AttackPathFinding] = Field(default_factory=list)
    graph_nodes: list[GraphNode] = Field(default_factory=list)
    graph_edges: list[GraphEdge] = Field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            counts[f.severity] += 1
        return counts
