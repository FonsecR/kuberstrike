"""Exposure (Ingress/Service) and NetworkPolicy lateral movement analyzer."""

from __future__ import annotations

from kuberstrike.models import ClusterSnapshot, NetworkPolicyModel, WorkloadModel


def _selector_matches(selector: dict[str, str], labels: dict[str, str]) -> bool:
    if not selector:
        return True
    return all(labels.get(k) == v for k, v in selector.items())


def resolve_exposures(snapshot: ClusterSnapshot) -> None:
    """Populate `workload.exposed_via` from Services (LoadBalancer/NodePort) and Ingresses."""
    ingress_by_svc: dict[tuple[str, str], list[str]] = {}
    for ing in snapshot.ingresses:
        for svc_name in ing.backend_services:
            ingress_by_svc.setdefault((ing.namespace, svc_name), []).append(
                f"Ingress/{ing.name}" + (f" ({ing.hosts[0]})" if ing.hosts else "")
            )

    for w in snapshot.workloads:
        exposures: list[str] = []
        for svc in snapshot.services:
            if svc.namespace != w.namespace or not svc.selector:
                continue
            if not _selector_matches(svc.selector, w.labels):
                continue
            if svc.service_type in ("LoadBalancer", "NodePort"):
                exposures.append(f"Service/{svc.name} ({svc.service_type})")
            for ing_label in ingress_by_svc.get((svc.namespace, svc.name), []):
                exposures.append(ing_label)
        w.exposed_via = list(dict.fromkeys(exposures))


def has_egress_network_policy(w: WorkloadModel, policies: list[NetworkPolicyModel]) -> bool:
    for npol in policies:
        if npol.namespace != w.namespace:
            continue
        if not npol.has_egress_rules:
            continue
        if _selector_matches(npol.pod_selector, w.labels):
            return True
    return False
