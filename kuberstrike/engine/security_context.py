"""Container securityContext and hostPath escape risk analyzer."""

from __future__ import annotations

from dataclasses import dataclass

from kuberstrike.models import Severity, WorkloadModel

DANGEROUS_CAPS = frozenset({
    "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH",
    "NET_ADMIN", "NET_RAW", "ALL", "SYS_RAWIO",
})

SENSITIVE_HOST_PATHS = (
    "/",
    "/var/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/var/run/crio/crio.sock",
    "/etc",
    "/proc",
    "/root",
    "/var/lib/kubelet",
)


@dataclass(frozen=True)
class EscapeRisk:
    rule_id: str
    title: str
    severity: Severity
    cvss: float
    cwe: str
    edge_label: str
    description: str
    impact: str
    remediation: str
    yaml_patch: str


def _is_sensitive_host_path(path: str) -> bool:
    norm = path.rstrip("/") or "/"
    for bad in SENSITIVE_HOST_PATHS:
        if bad == "/" and norm == "/":
            return True
        if bad != "/" and (norm == bad or norm.startswith(bad + "/")):
            return True
    return False


def analyze_container_escape(w: WorkloadModel) -> list[EscapeRisk]:
    risks: list[EscapeRisk] = []

    priv_containers = [c.name for c in w.containers if c.privileged]
    if priv_containers:
        risks.append(EscapeRisk(
            rule_id="KS-ESC-001",
            title=f"Privileged Container ({', '.join(priv_containers)})",
            severity="CRITICAL",
            cvss=9.6,
            cwe="CWE-250",
            edge_label="privileged: true",
            description=f"O workload '{w.name}' executa container(s) com securityContext.privileged=true, desabilitando o isolamento de kernel/devices.",
            impact="Qualquer comprometimento na aplicação permite acesso direto aos dispositivos e filesystem do Node hospedeiro.",
            remediation="Definir privileged: false, allowPrivilegeEscalation: false, runAsNonRoot: true e drop ALL capabilities.",
            yaml_patch=(
                f"spec:\n  template:\n    spec:\n      containers:\n      - name: {priv_containers[0]}\n"
                "        securityContext:\n          privileged: false\n"
                "          allowPrivilegeEscalation: false\n          runAsNonRoot: true\n"
                "          readOnlyRootFilesystem: true\n          capabilities:\n            drop: [\"ALL\"]"
            ),
        ))

    sensitive_mounts = [hp.path for hp in w.host_paths if _is_sensitive_host_path(hp.path)]
    if sensitive_mounts:
        risks.append(EscapeRisk(
            rule_id="KS-ESC-002",
            title=f"Sensitive hostPath Mount ({', '.join(sensitive_mounts)})",
            severity="CRITICAL",
            cvss=9.3,
            cwe="CWE-732",
            edge_label=f"hostPath: {sensitive_mounts[0]}",
            description=f"O workload '{w.name}' monta diretórios críticos do Node ({', '.join(sensitive_mounts)}) diretamente no container.",
            impact="Acesso ao socket de runtime (Docker/containerd) ou filesystem raiz do Node permite comprometimento completo do nó.",
            remediation="Remover volumes hostPath sensíveis; utilizar emptyDir, ConfigMap ou PersistentVolumeClaims isolados.",
            yaml_patch=(
                "spec:\n  template:\n    spec:\n      volumes:\n      - name: work-data\n"
                "        emptyDir: {}  # substituir hostPath sensível"
            ),
        ))

    bad_caps = sorted({cap for c in w.containers for cap in c.capabilities_add if cap in DANGEROUS_CAPS})
    if bad_caps and not priv_containers:
        risks.append(EscapeRisk(
            rule_id="KS-ESC-003",
            title=f"Dangerous Linux Capabilities ({', '.join(bad_caps)})",
            severity="HIGH",
            cvss=8.6,
            cwe="CWE-250",
            edge_label=f"caps: {','.join(bad_caps)}",
            description=f"O workload '{w.name}' adiciona capabilities Linux perigosas ({', '.join(bad_caps)}).",
            impact="Capabilities como SYS_ADMIN ou SYS_PTRACE permitem quebra de namespace e inspeção de processos privilegiados.",
            remediation="Remover capabilities elevadas e aplicar capabilities.drop: [\"ALL\"].",
            yaml_patch=(
                "securityContext:\n  allowPrivilegeEscalation: false\n"
                "  capabilities:\n    drop: [\"ALL\"]"
            ),
        ))

    if w.host_pid or w.host_network or w.host_ipc:
        flags = [name for name, on in (("hostPID", w.host_pid), ("hostNetwork", w.host_network), ("hostIPC", w.host_ipc)) if on]
        risks.append(EscapeRisk(
            rule_id="KS-ESC-004",
            title=f"Host Namespace Sharing ({', '.join(flags)})",
            severity="HIGH",
            cvss=8.2,
            cwe="CWE-269",
            edge_label="+".join(flags),
            description=f"O workload '{w.name}' compartilha namespaces do host ({', '.join(flags)}) com o Node.",
            impact="Expõe processos, sockets locais ou tráfego de rede de outros pods e serviços do Node.",
            remediation="Definir hostPID: false, hostNetwork: false e hostIPC: false.",
            yaml_patch="spec:\n  template:\n    spec:\n      hostPID: false\n      hostNetwork: false\n      hostIPC: false",
        ))

    return risks
