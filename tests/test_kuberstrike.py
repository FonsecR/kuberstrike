import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from kuberstrike.cli import app
from kuberstrike.connectors import ManifestParseError, load_manifests
from kuberstrike.engine import analyze_cluster

LAB_MANIFESTS = Path(__file__).parent.parent / "lab" / "manifests"
runner = CliRunner()


def test_lab_manifests_detects_all_3_chains_and_zero_false_positives():
    snap = load_manifests(LAB_MANIFESTS)
    report = analyze_cluster(snap)

    by_workload: dict[str, set[str]] = {}
    for f in report.findings:
        by_workload.setdefault(f.workload_name, set()).add(f.rule_id)

    # Hardened control workload produces zero findings
    assert "hardened-gateway" not in by_workload
    assert "postgres-db" not in by_workload

    # Chain 1: RBAC Escalation + Secrets access on exposed checkout-api
    assert "KS-RBAC-002" in by_workload["checkout-api"]
    assert "KS-RBAC-004" in by_workload["checkout-api"]

    # Chain 2: Container Escape on telemetry-worker
    assert "KS-ESC-001" in by_workload["telemetry-worker"]
    assert "KS-ESC-002" in by_workload["telemetry-worker"]
    assert "KS-ESC-004" in by_workload["telemetry-worker"]

    # Chain 3: Lateral Movement on exposed storefront-web
    assert "KS-NET-001" in by_workload["storefront-web"]
    assert report.risk_score >= 85


def test_automount_false_prevents_rbac_false_positive(tmp_path):
    manifest = tmp_path / "safe.yaml"
    manifest.write_text(
        """
apiVersion: v1
kind: ServiceAccount
metadata:
  name: admin-sa
  namespace: default
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: super-role
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: bind-super
subjects:
  - kind: ServiceAccount
    name: admin-sa
    namespace: default
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: super-role
---
apiVersion: v1
kind: Pod
metadata:
  name: safe-pod
  namespace: default
spec:
  serviceAccountName: admin-sa
  containers:
    - name: app
      image: alpine:3.20
""",
        encoding="utf-8",
    )
    report = analyze_cluster(load_manifests(manifest))
    assert report.findings == []


def test_rolebinding_respects_namespace_boundary(tmp_path):
    manifest = tmp_path / "ns_bound.yaml"
    manifest.write_text(
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: secret-reader
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: local-reader
  namespace: dev
subjects:
  - kind: ServiceAccount
    name: dev-sa
    namespace: dev
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: secret-reader
---
apiVersion: v1
kind: Pod
metadata:
  name: dev-pod
  namespace: dev
spec:
  serviceAccountName: dev-sa
  containers:
    - name: app
      image: alpine:3.20
""",
        encoding="utf-8",
    )
    report = analyze_cluster(load_manifests(manifest))
    assert len(report.findings) == 1
    assert report.findings[0].severity == "HIGH"  # namespace-scoped, not cluster-wide CRITICAL
    assert "-n dev" in report.findings[0].verification_cmd


def test_invalid_path_raises():
    with pytest.raises(ManifestParseError):
        load_manifests(Path("C:/nonexistent/path/k8s.yaml"))


def test_cli_end_to_end_html_json_sarif_yaml(tmp_path):
    html_out = tmp_path / "graph.html"
    json_out = tmp_path / "out.json"
    sarif_out = tmp_path / "out.sarif"
    yaml_out = tmp_path / "out.yaml"

    res = runner.invoke(app, [
        "scan", "manifests", str(LAB_MANIFESTS),
        "--format", "json",
        "--graph-html", str(html_out),
        "--json-out", str(json_out),
        "--sarif-out", str(sarif_out),
        "--export-yaml", str(yaml_out),
        "--fail-on", "CRITICAL",
    ])
    assert res.exit_code == 2

    assert "<svg id=\"graph\"" in html_out.read_text(encoding="utf-8")
    jdata = json.loads(json_out.read_text(encoding="utf-8"))
    assert jdata["workloads_scanned"] == 5
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "KuberStrike"
    ydata = yaml.safe_load(yaml_out.read_text(encoding="utf-8"))
    assert len(ydata["findings"]) == len(jdata["findings"])
