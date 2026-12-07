"""NetworkX directed attack graph builder, path finder, and ClusterAuditReport orchestrator."""

from __future__ import annotations

import logging

import networkx as nx

from kuberstrike import __version__
from kuberstrike.engine.network_analyzer import has_egress_network_policy, resolve_exposures
from kuberstrike.engine.rbac_analyzer import evaluate_role_capabilities
from kuberstrike.engine.security_context import analyze_container_escape
from kuberstrike.models import (
    AttackPathFinding,
    ClusterAuditReport,
    ClusterSnapshot,
    GraphEdge,
    GraphNode,
    RoleModel,
    SEVERITY_ORDER,
    Severity,
    WorkloadModel,
)

logger = logging.getLogger("kuberstrike.engine.graph_engine")


def _sa_token_mounted(w: WorkloadModel, sa_automount_map: dict[tuple[str, str], bool | None]) -> bool:
    # K8s rule: mounted by default unless explicitly False on PodSpec OR ServiceAccount
    if w.automount_sa_token is False:
        return False
    sa_val = sa_automount_map.get((w.namespace, w.service_account))
    if sa_val is False and w.automount_sa_token is not True:
        return False
    return True


def analyze_cluster(snapshot: ClusterSnapshot) -> ClusterAuditReport:
    """Build NetworkX attack graph, identify all escalation & lateral movement chains, and score cluster risk."""
    resolve_exposures(snapshot)
    graph = nx.MultiDiGraph()
    nodes_meta: dict[str, GraphNode] = {}
    edges_list: list[GraphEdge] = []
    findings: list[AttackPathFinding] = []

    def add_node(node: GraphNode) -> None:
        if node.id not in nodes_meta or SEVERITY_ORDER[node.risk] < SEVERITY_ORDER[nodes_meta[node.id].risk]:
            nodes_meta[node.id] = node
            graph.add_node(node.id, **node.model_dump())

    def add_edge(src: str, dst: str, label: str, risk: Severity = "MEDIUM") -> None:
        graph.add_edge(src, dst, label=label, risk=risk)
        edges_list.append(GraphEdge(source=src, target=dst, label=label, risk=risk))

    # Index ServiceAccounts and Roles
    sa_automount: dict[tuple[str, str], bool | None] = {
        (sa.namespace, sa.name): sa.automount_sa_token for sa in snapshot.service_accounts
    }
    role_index: dict[tuple[str, str | None, str], RoleModel] = {
        (r.kind, r.namespace, r.name): r for r in snapshot.roles
    }

    # Pre-index bindings by subject (ServiceAccount)
    sa_bindings: dict[tuple[str, str], list[tuple[str, RoleModel, bool]]] = {}
    for b in snapshot.bindings:
        cluster_wide = b.kind == "ClusterRoleBinding"
        role_ns = None if b.role_ref_kind == "ClusterRole" else b.namespace
        role = role_index.get((b.role_ref_kind, role_ns, b.role_ref_name))
        if not role:
            continue
        for subj in b.subjects:
            if subj.kind == "ServiceAccount":
                s_ns = subj.namespace or b.namespace or "default"
                sa_bindings.setdefault((s_ns, subj.name), []).append((b.name, role, cluster_wide))

    # Identify internal database / sensitive workloads for lateral movement graph
    data_targets = [
        w for w in snapshot.workloads
        if any(tok in (w.name + " " + w.namespace).lower() for tok in ("db", "postgres", "mysql", "redis", "mongo", "data"))
    ]

    for w in snapshot.workloads:
        w_id = f"workload:{w.namespace}/{w.name}"
        is_exposed = bool(w.exposed_via)
        w_label = f"{w.name} ({'Exposed' if is_exposed else w.namespace})"
        add_node(GraphNode(
            id=w_id,
            label=w_label,
            node_type="exposed" if is_exposed else "workload",
            namespace=w.namespace,
            risk="HIGH" if is_exposed else "LOW",
            details=f"{w.kind} em {w.namespace} | SA: {w.service_account}" + (f" | Exposto: {', '.join(w.exposed_via)}" if is_exposed else ""),
        ))

        # === 1. RBAC ESCALATION PATHS ===
        if _sa_token_mounted(w, sa_automount):
            bindings = sa_bindings.get((w.namespace, w.service_account), [])
            if bindings:
                sa_id = f"sa:{w.namespace}/{w.service_account}"
                add_node(GraphNode(
                    id=sa_id,
                    label=f"SA: {w.service_account}",
                    node_type="service_account",
                    namespace=w.namespace,
                    risk="MEDIUM",
                    details=f"ServiceAccount {w.namespace}/{w.service_account} (token montado automaticamente)",
                ))
                add_edge(w_id, sa_id, "mounts token", "MEDIUM")

                for binding_name, role, cluster_wide in bindings:
                    caps = evaluate_role_capabilities(role, cluster_wide=cluster_wide)
                    if not caps:
                        continue
                    r_id = f"role:{role.kind}/{role.namespace or 'cluster'}/{role.name}"
                    add_node(GraphNode(
                        id=r_id,
                        label=f"{role.kind}: {role.name}",
                        node_type="role",
                        namespace=role.namespace or "cluster",
                        risk="HIGH",
                        details=f"Vinculada via {binding_name}",
                    ))
                    add_edge(sa_id, r_id, f"bound via {binding_name}", "HIGH")

                    for cap in caps:
                        t_id = f"target:{cap.target_type}:{cap.target_label}"
                        add_node(GraphNode(
                            id=t_id,
                            label=cap.target_label,
                            node_type="secret" if cap.target_type == "secret" else "cluster_admin",
                            namespace="cluster" if cluster_wide else w.namespace,
                            risk=cap.severity,
                            details=cap.impact,
                        ))
                        add_edge(r_id, t_id, cap.edge_label, cap.severity)
                        # Elevate workload node risk
                        add_node(GraphNode(
                            id=w_id,
                            label=w_label,
                            node_type="exposed" if is_exposed else "workload",
                            namespace=w.namespace,
                            risk=cap.severity,
                            details=nodes_meta[w_id].details,
                        ))

                        # Check if matching secrets exist in scope for richer path label
                        extra_target = cap.target_label
                        if cap.target_type == "secret":
                            scoped_secrets = [
                                s.name for s in snapshot.secrets
                                if cluster_wide or s.namespace == w.namespace
                            ]
                            if scoped_secrets:
                                extra_target = f"Secret: {scoped_secrets[0]}" + (f" (+{len(scoped_secrets)-1})" if len(scoped_secrets) > 1 else "")

                        path_nodes = [w_label, f"SA: {w.service_account}", f"{role.kind}: {role.name}", extra_target]
                        verify_ns = "" if cluster_wide else f" -n {w.namespace}"
                        verify_cmd = (
                            f"kubectl auth can-i {cap.verify_verb} {cap.verify_resource}"
                            f"{verify_ns} --as=system:serviceaccount:{w.namespace}:{w.service_account}"
                        )
                        yaml_patch = (
                            f"apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: {w.service_account}\n"
                            f"  namespace: {w.namespace}\nautomountServiceAccountToken: false\n---\n"
                            f"# Revise também {role.kind}/{role.name} removendo '{cap.edge_label}'"
                        )

                        findings.append(AttackPathFinding(
                            rule_id=cap.rule_id,
                            title=cap.title,
                            category="RBAC Escalation",
                            severity=cap.severity,
                            cvss=cap.cvss,
                            cwe="CWE-269",
                            namespace=w.namespace,
                            workload_name=w.name,
                            exposed=is_exposed,
                            path_nodes=path_nodes,
                            path_summary=" ==> ".join(f"[{n}]" for n in path_nodes),
                            description=cap.description,
                            impact=cap.impact,
                            verification_cmd=verify_cmd,
                            remediation=cap.remediation,
                            yaml_patch=yaml_patch,
                            source_file=w.source_file,
                        ))

        # === 2. CONTAINER ESCAPE TO NODE ===
        escapes = analyze_container_escape(w)
        if escapes:
            node_id = f"node:{w.node_name or 'worker-node'}"
            node_label = f"Node: {w.node_name or 'Host Node'}"
            add_node(GraphNode(
                id=node_id,
                label=node_label,
                node_type="node",
                namespace="cluster",
                risk="CRITICAL",
                details="Comprometimento do Node hospedeiro (acesso a todos os pods e kubelet)",
            ))
            for esc in escapes:
                add_edge(w_id, node_id, esc.edge_label, esc.severity)
                add_node(GraphNode(
                    id=w_id,
                    label=w_label,
                    node_type="exposed" if is_exposed else "workload",
                    namespace=w.namespace,
                    risk=esc.severity,
                    details=nodes_meta[w_id].details,
                ))
                path_nodes = [w_label, esc.edge_label, node_label]
                verify_cmd = (
                    f"kubectl get {w.kind.lower()} {w.name} -n {w.namespace} "
                    "-o jsonpath='{.spec.template.spec.containers[*].securityContext}'"
                )
                findings.append(AttackPathFinding(
                    rule_id=esc.rule_id,
                    title=esc.title,
                    category="Container Escape",
                    severity=esc.severity,
                    cvss=esc.cvss,
                    cwe=esc.cwe,
                    namespace=w.namespace,
                    workload_name=w.name,
                    exposed=is_exposed,
                    path_nodes=path_nodes,
                    path_summary=" ==> ".join(f"[{n}]" for n in path_nodes),
                    description=esc.description,
                    impact=esc.impact,
                    verification_cmd=verify_cmd,
                    remediation=esc.remediation,
                    yaml_patch=esc.yaml_patch,
                    source_file=w.source_file,
                ))

        # === 3. LATERAL MOVEMENT (EXPOSED WORKLOAD WITHOUT EGRESS NETWORKPOLICY) ===
        if is_exposed and not has_egress_network_policy(w, snapshot.network_policies):
            targets = [t for t in data_targets if t.name != w.name]
            target_label = (
                f"{targets[0].namespace}/{targets[0].name} + Cloud IMDS (169.254.169.254)"
                if targets
                else "Internal Cluster Services + Cloud IMDS (169.254.169.254)"
            )
            net_id = f"net:{w.namespace}:{w.name}:egress"
            add_node(GraphNode(
                id=net_id,
                label=targets[0].name if targets else "Cloud IMDS / Internal DB",
                node_type="network_target",
                namespace=targets[0].namespace if targets else "cluster",
                risk="HIGH",
                details=f"Alcançável sem restrição de Egress a partir de {w.namespace}/{w.name}",
            ))
            add_edge(w_id, net_id, "no Egress NetworkPolicy", "HIGH")

            path_nodes = [w_label, "No Egress NetworkPolicy", target_label]
            findings.append(AttackPathFinding(
                rule_id="KS-NET-001",
                title="Unrestricted Egress from Exposed Workload (Lateral Movement & IMDS)",
                category="Lateral Movement",
                severity="HIGH",
                cvss=7.8,
                cwe="CWE-284",
                namespace=w.namespace,
                workload_name=w.name,
                exposed=True,
                path_nodes=path_nodes,
                path_summary=" ==> ".join(f"[{n}]" for n in path_nodes),
                description=f"O workload exposto '{w.name}' ({', '.join(w.exposed_via)}) não possui NetworkPolicy de Egress no namespace '{w.namespace}'.",
                impact="Permite movimentação lateral irrestrita para bancos de dados internos e consultas ao endpoint de metadados cloud (169.254.169.254).",
                verification_cmd=f"kubectl get networkpolicy -n {w.namespace}",
                remediation="Aplicar NetworkPolicy default-deny de Egress permitindo apenas DNS (53/UDP) e destinos estritamente necessários, bloqueando 169.254.169.254/32.",
                yaml_patch=(
                    f"apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: {w.name}-egress-restrict\n"
                    f"  namespace: {w.namespace}\nspec:\n  podSelector:\n    matchLabels:\n"
                    + "".join(f"      {k}: {v}\n" for k, v in (w.labels or {"app": w.name}).items())
                    + "  policyTypes: [Egress]\n  egress:\n  - to:\n    - ipBlock:\n        cidr: 0.0.0.0/0\n"
                    "        except: [169.254.169.254/32, 10.0.0.0/8]"
                ),
                source_file=w.source_file,
            ))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], -f.cvss, f.namespace, f.workload_name))
    namespaces = sorted({w.namespace for w in snapshot.workloads})

    # Cluster risk score 0–100
    crit = sum(1 for f in findings if f.severity == "CRITICAL")
    high = sum(1 for f in findings if f.severity == "HIGH")
    med = sum(1 for f in findings if f.severity == "MEDIUM")
    risk_score = min(100, crit * 25 + high * 12 + med * 5) if findings else 0

    logger.info(
        "Cluster analysis complete",
        extra={"structured": {"workloads": len(snapshot.workloads), "findings": len(findings), "nodes": graph.number_of_nodes()}},
    )

    return ClusterAuditReport(
        version=__version__,
        cluster_name=snapshot.cluster_name,
        source=snapshot.source,
        partial_visibility=snapshot.partial_visibility,
        warnings=snapshot.warnings,
        workloads_scanned=len(snapshot.workloads),
        namespaces_scanned=namespaces,
        risk_score=risk_score,
        findings=findings,
        graph_nodes=list(nodes_meta.values()),
        graph_edges=edges_list,
    )
