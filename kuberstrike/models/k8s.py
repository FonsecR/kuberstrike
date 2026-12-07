"""Typed Pydantic v2 models for Kubernetes workloads, RBAC, secrets metadata, and network policies."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class ContainerSpecModel(BaseModel):
    name: str
    image: str = ""
    privileged: bool = False
    allow_privilege_escalation: bool | None = None
    run_as_non_root: bool | None = None
    run_as_user: int | None = None
    read_only_root_filesystem: bool | None = None
    capabilities_add: list[str] = Field(default_factory=list)
    capabilities_drop: list[str] = Field(default_factory=list)


class VolumeHostPath(BaseModel):
    name: str
    path: str


class WorkloadModel(BaseModel):
    name: str
    namespace: str = "default"
    kind: str = "Pod"
    labels: dict[str, str] = Field(default_factory=dict)
    service_account: str = "default"
    automount_sa_token: bool | None = None
    host_pid: bool = False
    host_network: bool = False
    host_ipc: bool = False
    node_name: str | None = None
    containers: list[ContainerSpecModel] = Field(default_factory=list)
    host_paths: list[VolumeHostPath] = Field(default_factory=list)
    exposed_via: list[str] = Field(default_factory=list)
    source_file: str | None = None


class ServiceAccountModel(BaseModel):
    name: str
    namespace: str = "default"
    automount_sa_token: bool | None = None


class RBACRuleModel(BaseModel):
    api_groups: list[str] = Field(default_factory=lambda: [""])
    resources: list[str] = Field(default_factory=list)
    verbs: list[str] = Field(default_factory=list)
    resource_names: list[str] = Field(default_factory=list)


class RoleModel(BaseModel):
    name: str
    namespace: str | None = None  # None for ClusterRole
    kind: Literal["Role", "ClusterRole"] = "Role"
    rules: list[RBACRuleModel] = Field(default_factory=list)


class BindingSubject(BaseModel):
    kind: str
    name: str
    namespace: str | None = None


class RoleBindingModel(BaseModel):
    name: str
    namespace: str | None = None  # None for ClusterRoleBinding
    kind: Literal["RoleBinding", "ClusterRoleBinding"] = "RoleBinding"
    role_ref_kind: Literal["Role", "ClusterRole"] = "Role"
    role_ref_name: str
    subjects: list[BindingSubject] = Field(default_factory=list)


class SecretMetaModel(BaseModel):
    """Metadata only — Secret.data values are NEVER stored or logged."""

    name: str
    namespace: str = "default"
    secret_type: str = "Opaque"


class NetworkPolicyModel(BaseModel):
    name: str
    namespace: str = "default"
    pod_selector: dict[str, str] = Field(default_factory=dict)
    policy_types: list[str] = Field(default_factory=list)
    has_egress_rules: bool = False
    has_ingress_rules: bool = False


class ServiceExposureModel(BaseModel):
    name: str
    namespace: str = "default"
    service_type: str = "ClusterIP"
    selector: dict[str, str] = Field(default_factory=dict)


class IngressModel(BaseModel):
    name: str
    namespace: str = "default"
    backend_services: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)


class ClusterSnapshot(BaseModel):
    cluster_name: str = "offline-manifests"
    source: str = "manifests"
    partial_visibility: bool = False
    warnings: list[str] = Field(default_factory=list)
    workloads: list[WorkloadModel] = Field(default_factory=list)
    service_accounts: list[ServiceAccountModel] = Field(default_factory=list)
    roles: list[RoleModel] = Field(default_factory=list)
    bindings: list[RoleBindingModel] = Field(default_factory=list)
    secrets: list[SecretMetaModel] = Field(default_factory=list)
    network_policies: list[NetworkPolicyModel] = Field(default_factory=list)
    services: list[ServiceExposureModel] = Field(default_factory=list)
    ingresses: list[IngressModel] = Field(default_factory=list)
