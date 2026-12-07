"""SARIF 2.1.0 exporter for GitHub Code Scanning and CI/CD pipelines."""

from __future__ import annotations

import json
from typing import Any

from kuberstrike.models import ClusterAuditReport

SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def to_sarif(report: ClusterAuditReport) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules:
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f"{f.remediation}\n\nPatch YAML:\n{f.yaml_patch}"},
                "properties": {
                    "security-severity": f"{f.cvss:.1f}",
                    "tags": ["security", "kubernetes", f.category.lower().replace(" ", "-"), f.cwe],
                },
            }
        results.append({
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL[f.severity],
            "message": {
                "text": f"[{f.severity}] {f.namespace}/{f.workload_name}: {f.path_summary}. Verify: {f.verification_cmd}"
            },
            "locations": [
                {
                    "physicalLocation": {"artifactLocation": {"uri": f.source_file or report.source}},
                    "logicalLocations": [
                        {"name": f.workload_name, "fullyQualifiedName": f"{f.namespace}/{f.workload_name}", "kind": "kubernetes-workload"}
                    ],
                }
            ],
            "properties": {"severity": f.severity, "cvss": f.cvss, "path": f.path_nodes},
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "KuberStrike",
                        "version": report.version,
                        "informationUri": "https://github.com/FonsecR/kuberstrike",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2)
