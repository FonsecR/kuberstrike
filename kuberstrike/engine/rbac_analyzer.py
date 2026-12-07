"""RBAC permission evaluation for Kubernetes Roles and ClusterRoles."""

from __future__ import annotations

from dataclasses import dataclass

from kuberstrike.models import RBACRuleModel, RoleModel, Severity


@dataclass(frozen=True)
class RBACCapability:
    rule_id: str
    title: str
    severity: Severity
    cvss: float
    target_label: str
    target_type: str  # "cluster_admin" | "secret"
    edge_label: str
    verify_verb: str
    verify_resource: str
    description: str
    impact: str
    remediation: str


def _matches(items: list[str], target: str) -> bool:
    return "*" in items or target in items


def evaluate_role_capabilities(role: RoleModel, cluster_wide: bool) -> list[RBACCapability]:
    """Identify high-impact RBAC privileges granted by a Role/ClusterRole."""
    found: list[RBACCapability] = []
    seen_ids: set[str] = set()
    scope_text = "em todo o cluster" if cluster_wide else f"no namespace '{role.namespace}'"

    def add(cap: RBACCapability) -> None:
        if cap.rule_id not in seen_ids:
            seen_ids.add(cap.rule_id)
            found.append(cap)

    for rule in role.rules:
        verbs = [v.lower() for v in rule.verbs]
        resources = [r.lower() for r in rule.resources]
        groups = [g.lower() for g in rule.api_groups]

        # 1. Wildcard admin (* on *)
        if "*" in verbs and "*" in resources:
            add(RBACCapability(
                rule_id="KS-RBAC-001",
                title="Wildcard Cluster/Namespace Admin (* on *)",
                severity="CRITICAL" if cluster_wide else "HIGH",
                cvss=9.8 if cluster_wide else 8.6,
                target_label="Cluster-Admin" if cluster_wide else f"Namespace-Admin ({role.namespace})",
                target_type="cluster_admin",
                edge_label="verbs:* resources:*",
                verify_verb="*",
                verify_resource="*",
                description=f"A role '{role.name}' concede todos os verbos em todos os recursos {scope_text}.",
                impact="Controle administrativo total sobre workloads, secrets e RBAC.",
                remediation="Substituir wildcards (*) por verbos e recursos mínimos necessários (Least Privilege).",
            ))
            continue

        # 2. RBAC Escalation (bind / escalate / create clusterrolebindings)
        if any(_matches(groups, g) for g in ("rbac.authorization.k8s.io", "*")):
            if any(v in verbs for v in ("bind", "escalate", "*")) or (
                _matches(verbs, "create") and any(_matches(resources, r) for r in ("clusterrolebindings", "rolebindings"))
            ):
                add(RBACCapability(
                    rule_id="KS-RBAC-002",
                    title="RBAC Privilege Escalation (bind / escalate / rolebindings)",
                    severity="CRITICAL",
                    cvss=9.6,
                    target_label="Cluster-Admin",
                    target_type="cluster_admin",
                    edge_label="rbac:bind/escalate",
                    verify_verb="create",
                    verify_resource="clusterrolebindings",
                    description=f"A role '{role.name}' permite criar ou alterar bindings/roles RBAC {scope_text}.",
                    impact="A ServiceAccount pode se vincular à ClusterRole 'cluster-admin' e assumir domínio do cluster.",
                    remediation="Revogar verbos bind/escalate e escrita em RoleBindings/ClusterRoleBindings de workloads.",
                ))

        # 3. Impersonate
        if _matches(verbs, "impersonate") and any(_matches(resources, r) for r in ("users", "groups", "serviceaccounts")):
            add(RBACCapability(
                rule_id="KS-RBAC-003",
                title="Identity Impersonation (impersonate users/groups/serviceaccounts)",
                severity="CRITICAL",
                cvss=9.5,
                target_label="Cluster-Admin",
                target_type="cluster_admin",
                edge_label="rbac:impersonate",
                verify_verb="impersonate",
                verify_resource="users",
                description=f"A role '{role.name}' permite personificar outros usuários, grupos (ex.: system:masters) ou ServiceAccounts.",
                impact="Escalonamento imediato para qualquer identidade privilegiada do cluster.",
                remediation="Remover o verbo 'impersonate' ou restringir estritamente via resourceNames.",
            ))

        # 4. Secrets Read (get / list / watch)
        if _matches(resources, "secrets") and any(v in verbs for v in ("get", "list", "watch", "*")):
            add(RBACCapability(
                rule_id="KS-RBAC-004",
                title="Sensitive Secret Access (get/list secrets)",
                severity="CRITICAL" if cluster_wide else "HIGH",
                cvss=9.1 if cluster_wide else 8.2,
                target_label="Cluster Secrets" if cluster_wide else f"Secrets ({role.namespace})",
                target_type="secret",
                edge_label="secrets:get/list",
                verify_verb="list",
                verify_resource="secrets",
                description=f"A role '{role.name}' permite leitura/listagem de Secrets {scope_text}, expondo credenciais e tokens de outras ServiceAccounts.",
                impact="Vazamento de credenciais de banco de dados, chaves de API e tokens privilegiados.",
                remediation="Restringir acesso a Secrets via resourceNames específicos ou migrar para External Secrets / CSI Driver.",
            ))

        # 5. Pod Create / Exec
        if _matches(resources, "pods") and _matches(verbs, "create"):
            add(RBACCapability(
                rule_id="KS-RBAC-005",
                title="Arbitrary Pod Creation (pods:create — SA Token / Node Escalation)",
                severity="CRITICAL" if cluster_wide else "HIGH",
                cvss=9.0 if cluster_wide else 8.4,
                target_label="Cluster-Admin" if cluster_wide else f"Privileged Pod ({role.namespace})",
                target_type="cluster_admin",
                edge_label="pods:create",
                verify_verb="create",
                verify_resource="pods",
                description=f"A role '{role.name}' permite criar novos Pods {scope_text}, podendo associar ServiceAccounts privilegiadas ou montar hostPath.",
                impact="Escalonamento lateral ou para o Node via criação de pod fora de controle GitOps.",
                remediation="Remover pods:create de workloads de aplicação e aplicar Pod Security Standards (Restricted).",
            ))
        elif _matches(resources, "pods/exec") and _matches(verbs, "create"):
            add(RBACCapability(
                rule_id="KS-RBAC-006",
                title="Remote Execution in Pods (pods/exec)",
                severity="HIGH",
                cvss=8.5,
                target_label=f"Pod Exec ({'Cluster' if cluster_wide else role.namespace})",
                target_type="cluster_admin",
                edge_label="pods/exec:create",
                verify_verb="create",
                verify_resource="pods/exec",
                description=f"A role '{role.name}' permite executar comandos dentro de outros containers {scope_text}.",
                impact="Movimentação lateral para outros workloads e leitura de tokens montados em memória.",
                remediation="Revogar permissão pods/exec de ServiceAccounts automatizadas.",
            ))

    return found
