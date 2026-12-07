"""Shift-Left recursive Kubernetes YAML/GitOps manifest parser (yaml.safe_load_all strictly)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml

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

logger = logging.getLogger("kuberstrike.connectors.manifest_parser")

MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB per YAML file
MAX_FILES = 2000
WORKLOAD_KINDS = frozenset({"Pod", "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "CronJob"})


class ManifestParseError(ValueError):
    """Raised when the target manifest path is invalid or unsafe."""


def _parse_containers(pod_spec: dict[str, Any]) -> list[ContainerSpecModel]:
    containers: list[ContainerSpecModel] = []
    pod_sec = pod_spec.get("securityContext") or {}
    raw_list = list(pod_spec.get("containers") or []) + list(pod_spec.get("initContainers") or [])
    for c in raw_list:
        if not isinstance(c, dict):
            continue
        sc = c.get("securityContext") or {}
        caps = sc.get("capabilities") or {}
        containers.append(ContainerSpecModel(
            name=str(c.get("name") or "container"),
            image=str(c.get("image") or ""),
            privileged=bool(sc.get("privileged", False)),
            allow_privilege_escalation=sc.get("allowPrivilegeEscalation"),
            run_as_non_root=sc.get("runAsNonRoot", pod_sec.get("runAsNonRoot")),
            run_as_user=sc.get("runAsUser", pod_sec.get("runAsUser")),
            read_only_root_filesystem=sc.get("readOnlyRootFilesystem"),
            capabilities_add=[str(x).upper() for x in (caps.get("add") or [])],
            capabilities_drop=[str(x).upper() for x in (caps.get("drop") or [])],
        ))
    return containers


def _parse_host_paths(pod_spec: dict[str, Any]) -> list[VolumeHostPath]:
    paths: list[VolumeHostPath] = []
    for vol in pod_spec.get("volumes") or []:
        if not isinstance(vol, dict):
            continue
        hp = vol.get("hostPath")
        if isinstance(hp, dict) and hp.get("path"):
            paths.append(VolumeHostPath(name=str(vol.get("name") or "vol"), path=str(hp["path"])))
    return paths


def _extract_pod_template(doc: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    kind = doc.get("kind", "")
    spec = doc.get("spec") or {}
    meta = doc.get("metadata") or {}
    if kind == "Pod":
        return spec, dict(meta.get("labels") or {})
    if kind == "CronJob":
        jt = ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
        return (jt.get("spec") or {}), dict((jt.get("metadata") or {}).get("labels") or {})
    tmpl = spec.get("template") or {}
    return (tmpl.get("spec") or {}), dict((tmpl.get("metadata") or {}).get("labels") or {})


def _ingest_document(doc: dict[str, Any], snap: ClusterSnapshot, rel_file: str, excluded_ns: set[str]) -> None:
    kind = doc.get("kind")
    meta = doc.get("metadata") or {}
    if not isinstance(kind, str) or not isinstance(meta, dict):
        return
    name = str(meta.get("name") or "")
    ns = str(meta.get("namespace") or "default")
    if not name:
        return
    if kind not in ("ClusterRole", "ClusterRoleBinding") and ns in excluded_ns:
        return

    if kind in WORKLOAD_KINDS:
        pod_spec, labels = _extract_pod_template(doc)
        sa = str(pod_spec.get("serviceAccountName") or pod_spec.get("serviceAccount") or "default")
        snap.workloads.append(WorkloadModel(
            name=name,
            namespace=ns,
            kind=kind,
            labels=labels,
            service_account=sa,
            automount_sa_token=pod_spec.get("automountServiceAccountToken"),
            host_pid=bool(pod_spec.get("hostPID", False)),
            host_network=bool(pod_spec.get("hostNetwork", False)),
            host_ipc=bool(pod_spec.get("hostIPC", False)),
            node_name=pod_spec.get("nodeName"),
            containers=_parse_containers(pod_spec),
            host_paths=_parse_host_paths(pod_spec),
            source_file=rel_file,
        ))
    elif kind == "ServiceAccount":
        snap.service_accounts.append(ServiceAccountModel(
            name=name,
            namespace=ns,
            automount_sa_token=doc.get("automountServiceAccountToken"),
        ))
    elif kind in ("Role", "ClusterRole"):
        rules = [
            RBACRuleModel(
                api_groups=[str(g) for g in (r.get("apiGroups") or [""])],
                resources=[str(x) for x in (r.get("resources") or [])],
                verbs=[str(v) for v in (r.get("verbs") or [])],
                resource_names=[str(rn) for rn in (r.get("resourceNames") or [])],
            )
            for r in (doc.get("rules") or [])
            if isinstance(r, dict)
        ]
        snap.roles.append(RoleModel(
            name=name,
            namespace=None if kind == "ClusterRole" else ns,
            kind=kind,  # type: ignore[arg-type]
            rules=rules,
        ))
    elif kind in ("RoleBinding", "ClusterRoleBinding"):
        ref = doc.get("roleRef") or {}
        ref_kind = ref.get("kind", "Role")
        ref_name = str(ref.get("name") or "")
        if ref_kind not in ("Role", "ClusterRole") or not ref_name:
            return
        subjects = [
            BindingSubject(
                kind=str(s.get("kind") or ""),
                name=str(s.get("name") or ""),
                namespace=s.get("namespace") or (None if kind == "ClusterRoleBinding" else ns),
            )
            for s in (doc.get("subjects") or [])
            if isinstance(s, dict) and s.get("name")
        ]
        snap.bindings.append(RoleBindingModel(
            name=name,
            namespace=None if kind == "ClusterRoleBinding" else ns,
            kind=kind,  # type: ignore[arg-type]
            role_ref_kind=ref_kind,
            role_ref_name=ref_name,
            subjects=subjects,
        ))
    elif kind == "Secret":
        # Security by design: metadata only, never read `data` / `stringData`
        snap.secrets.append(SecretMetaModel(name=name, namespace=ns, secret_type=str(doc.get("type") or "Opaque")))
    elif kind == "NetworkPolicy":
        spec = doc.get("spec") or {}
        selector = ((spec.get("podSelector") or {}).get("matchLabels")) or {}
        ptypes = [str(p) for p in (spec.get("policyTypes") or [])]
        snap.network_policies.append(NetworkPolicyModel(
            name=name,
            namespace=ns,
            pod_selector={str(k): str(v) for k, v in selector.items()},
            policy_types=ptypes,
            has_egress_rules="Egress" in ptypes or ("egress" in spec),
            has_ingress_rules="Ingress" in ptypes or ("ingress" in spec),
        ))
    elif kind == "Service":
        spec = doc.get("spec") or {}
        sel = spec.get("selector") or {}
        snap.services.append(ServiceExposureModel(
            name=name,
            namespace=ns,
            service_type=str(spec.get("type") or "ClusterIP"),
            selector={str(k): str(v) for k, v in sel.items()},
        ))
    elif kind == "Ingress":
        spec = doc.get("spec") or {}
        backends: list[str] = []
        hosts: list[str] = []
        for rule in spec.get("rules") or []:
            if isinstance(rule, dict):
                if rule.get("host"):
                    hosts.append(str(rule["host"]))
                for p in ((rule.get("http") or {}).get("paths") or []):
                    svc = (((p.get("backend") or {}).get("service") or {}).get("name")) or ((p.get("backend") or {}).get("serviceName"))
                    if svc and str(svc) not in backends:
                        backends.append(str(svc))
        snap.ingresses.append(IngressModel(name=name, namespace=ns, backend_services=backends, hosts=hosts))


def load_manifests(path: str | Path, exclude_namespaces: set[str] | None = None) -> ClusterSnapshot:
    """Recursively load Kubernetes YAML manifests from a file or directory safely."""
    root = Path(path).resolve()
    if not root.exists():
        raise ManifestParseError(f"Caminho não encontrado: {path}")

    excluded = exclude_namespaces or set()
    files: list[Path] = []
    if root.is_file():
        files = [root]
    elif root.is_dir():
        for candidate in sorted(root.rglob("*")):
            if candidate.suffix.lower() not in (".yaml", ".yml"):
                continue
            if not candidate.is_file():
                continue
            resolved = candidate.resolve()
            # Prevent symlink traversal outside root
            if root not in resolved.parents and resolved != root:
                logger.warning("Skipping symlink outside root", extra={"structured": {"path": str(candidate)}})
                continue
            files.append(resolved)
            if len(files) >= MAX_FILES:
                break
    else:
        raise ManifestParseError(f"Caminho inválido: {path}")

    snap = ClusterSnapshot(cluster_name=root.name, source=f"manifests ({root.name})")
    for fpath in files:
        if fpath.stat().st_size > MAX_FILE_BYTES:
            snap.warnings.append(f"Arquivo ignorado por exceder limite de tamanho: {fpath.name}")
            continue
        rel = str(fpath.relative_to(root)) if root.is_dir() else fpath.name
        try:
            text = fpath.read_text(encoding="utf-8")
            for doc in yaml.safe_load_all(text):
                if isinstance(doc, dict):
                    _ingest_document(doc, snap, rel, excluded)
        except yaml.YAMLError as exc:
            msg = f"YAML ignorado ({rel}): {exc}"
            snap.warnings.append(msg)
            logger.warning(msg)

    return snap
