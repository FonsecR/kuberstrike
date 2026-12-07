"""Read-only live Kubernetes cluster connector via official client (kubeconfig / in-cluster)."""

from __future__ import annotations

import logging
from typing import Any, Callable

from kubernetes import client, config
from kubernetes.client.exceptions import ApiException

from kuberstrike.models import (
    BindingSubject,
    ClusterSnapshot,
    ContainerSpecModel,
    IngressModel,
    NetworkPolicyModel,
    RBACRuleModel,
    RoleBindingModel,
    RoleModel,
    SecretMetaModel,
    ServiceAccountModel,
    ServiceExposureModel,
    VolumeHostPath,
    WorkloadModel,
)

logger = logging.getLogger("kuberstrike.connectors.live_cluster")


class LiveClusterConnector:
    def __init__(
        self,
        kubeconfig: str | None = None,
        context: str | None = None,
        exclude_namespaces: set[str] | None = None,
        timeout: int = 15,
    ) -> None:
        self.exclude_namespaces = exclude_namespaces if exclude_namespaces is not None else {"kube-system", "kube-public", "kube-node-lease"}
        self.timeout = timeout
        if kubeconfig:
            config.load_kube_config(config_file=kubeconfig, context=context)
        else:
            try:
                config.load_kube_config(context=context)
            except config.ConfigException:
                config.load_incluster_config()

        self.core = client.CoreV1Api()
        self.rbac = client.RbacAuthorizationV1Api()
        self.net = client.NetworkingV1Api()
        self.cluster_name = context or "live-cluster"
        self.warnings: list[str] = []
        self.partial_visibility = False

    def _paginated(self, fn: Callable[..., Any], label: str) -> list[Any]:
        items: list[Any] = []
        token: str | None = None
        while True:
            try:
                resp = fn(limit=250, _continue=token, _request_timeout=self.timeout)
            except ApiException as exc:
                if exc.status in (401, 403):
                    self.partial_visibility = True
                    msg = f"Acesso negado (HTTP {exc.status}) ao listar {label}; continuando com visibilidade parcial."
                    self.warnings.append(msg)
                    logger.warning(msg)
                    return items
                raise
            items.extend(resp.items or [])
            token = resp.metadata._continue if resp.metadata else None
            if not token:
                break
        return items

    def collect(self) -> ClusterSnapshot:
        snap = ClusterSnapshot(cluster_name=self.cluster_name, source=f"live-cluster ({self.cluster_name})")

        for pod in self._paginated(self.core.list_pod_for_all_namespaces, "Pods"):
            ns = pod.metadata.namespace or "default"
            if ns in self.exclude_namespaces:
                continue
            spec = pod.spec
            pod_sec = spec.security_context
            containers: list[ContainerSpecModel] = []
            for c in list(spec.containers or []) + list(spec.init_containers or []):
                sc = c.security_context
                caps = sc.capabilities if sc else None
                containers.append(ContainerSpecModel(
                    name=c.name,
                    image=c.image or "",
                    privileged=bool(sc and sc.privileged),
                    allow_privilege_escalation=sc.allow_privilege_escalation if sc else None,
                    run_as_non_root=(sc.run_as_non_root if sc and sc.run_as_non_root is not None else (pod_sec.run_as_non_root if pod_sec else None)),
                    run_as_user=(sc.run_as_user if sc and sc.run_as_user is not None else (pod_sec.run_as_user if pod_sec else None)),
                    read_only_root_filesystem=sc.read_only_root_filesystem if sc else None,
                    capabilities_add=[x.upper() for x in (caps.add or [])] if caps else [],
                    capabilities_drop=[x.upper() for x in (caps.drop or [])] if caps else [],
                ))
            host_paths = [
                VolumeHostPath(name=v.name, path=v.host_path.path)
                for v in (spec.volumes or [])
                if v.host_path and v.host_path.path
            ]
            snap.workloads.append(WorkloadModel(
                name=pod.metadata.name,
                namespace=ns,
                kind="Pod",
                labels=dict(pod.metadata.labels or {}),
                service_account=spec.service_account_name or "default",
                automount_sa_token=spec.automount_service_account_token,
                host_pid=bool(spec.host_pid),
                host_network=bool(spec.host_network),
                host_ipc=bool(spec.host_ipc),
                node_name=spec.node_name,
                containers=containers,
                host_paths=host_paths,
            ))

        for sa in self._paginated(self.core.list_service_account_for_all_namespaces, "ServiceAccounts"):
            ns = sa.metadata.namespace or "default"
            if ns in self.exclude_namespaces:
                continue
            snap.service_accounts.append(ServiceAccountModel(
                name=sa.metadata.name, namespace=ns, automount_sa_token=sa.automount_service_account_token
            ))

        for role in self._paginated(self.rbac.list_role_for_all_namespaces, "Roles"):
            ns = role.metadata.namespace or "default"
            if ns in self.exclude_namespaces:
                continue
            snap.roles.append(RoleModel(
                name=role.metadata.name,
                namespace=ns,
                kind="Role",
                rules=[
                    RBACRuleModel(
                        api_groups=list(r.api_groups or [""]),
                        resources=list(r.resources or []),
                        verbs=list(r.verbs or []),
                        resource_names=list(r.resource_names or []),
                    )
                    for r in (role.rules or [])
                ],
            ))

        for cr in self._paginated(self.rbac.list_cluster_role, "ClusterRoles"):
            snap.roles.append(RoleModel(
                name=cr.metadata.name,
                namespace=None,
                kind="ClusterRole",
                rules=[
                    RBACRuleModel(
                        api_groups=list(r.api_groups or [""]),
                        resources=list(r.resources or []),
                        verbs=list(r.verbs or []),
                        resource_names=list(r.resource_names or []),
                    )
                    for r in (cr.rules or [])
                ],
            ))

        for rb in self._paginated(self.rbac.list_role_binding_for_all_namespaces, "RoleBindings"):
            ns = rb.metadata.namespace or "default"
            if ns in self.exclude_namespaces:
                continue
            snap.bindings.append(RoleBindingModel(
                name=rb.metadata.name,
                namespace=ns,
                kind="RoleBinding",
                role_ref_kind=rb.role_ref.kind,
                role_ref_name=rb.role_ref.name,
                subjects=[
                    BindingSubject(kind=s.kind, name=s.name, namespace=s.namespace or ns)
                    for s in (rb.subjects or [])
                ],
            ))

        for crb in self._paginated(self.rbac.list_cluster_role_binding, "ClusterRoleBindings"):
            snap.bindings.append(RoleBindingModel(
                name=crb.metadata.name,
                namespace=None,
                kind="ClusterRoleBinding",
                role_ref_kind=crb.role_ref.kind,
                role_ref_name=crb.role_ref.name,
                subjects=[
                    BindingSubject(kind=s.kind, name=s.name, namespace=s.namespace)
                    for s in (crb.subjects or [])
                ],
            ))

        for sec in self._paginated(self.core.list_secret_for_all_namespaces, "Secrets (metadata)"):
            ns = sec.metadata.namespace or "default"
            if ns in self.exclude_namespaces:
                continue
            snap.secrets.append(SecretMetaModel(name=sec.metadata.name, namespace=ns, secret_type=sec.type or "Opaque"))

        for npol in self._paginated(self.net.list_network_policy_for_all_namespaces, "NetworkPolicies"):
            ns = npol.metadata.namespace or "default"
            if ns in self.exclude_namespaces:
                continue
            ptypes = list(npol.spec.policy_types or [])
            snap.network_policies.append(NetworkPolicyModel(
                name=npol.metadata.name,
                namespace=ns,
                pod_selector=dict((npol.spec.pod_selector.match_labels or {}) if npol.spec.pod_selector else {}),
                policy_types=ptypes,
                has_egress_rules="Egress" in ptypes or bool(npol.spec.egress),
                has_ingress_rules="Ingress" in ptypes or bool(npol.spec.ingress),
            ))

        for svc in self._paginated(self.core.list_service_for_all_namespaces, "Services"):
            ns = svc.metadata.namespace or "default"
            if ns in self.exclude_namespaces:
                continue
            snap.services.append(ServiceExposureModel(
                name=svc.metadata.name,
                namespace=ns,
                service_type=svc.spec.type or "ClusterIP",
                selector=dict(svc.spec.selector or {}),
            ))

        for ing in self._paginated(self.net.list_ingress_for_all_namespaces, "Ingresses"):
            ns = ing.metadata.namespace or "default"
            if ns in self.exclude_namespaces:
                continue
            backends: list[str] = []
            hosts: list[str] = []
            for rule in (ing.spec.rules or []):
                if rule.host:
                    hosts.append(rule.host)
                if rule.http:
                    for p in (rule.http.paths or []):
                        if p.backend and p.backend.service and p.backend.service.name:
                            backends.append(p.backend.service.name)
            snap.ingresses.append(IngressModel(name=ing.metadata.name, namespace=ns, backend_services=backends, hosts=hosts))

        snap.partial_visibility = self.partial_visibility
        snap.warnings = self.warnings
        return snap
