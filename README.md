<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=rect&color=0:080b12,50:0284c7,100:ff2e63&height=140&text=KuberStrike&fontSize=46&fontColor=ffffff&fontAlign=50&fontAlignY=50" />
</p>

<p align="center">
  <b>Kubernetes Attack Path &amp; Lateral Movement Auditor.</b><br>
  Live Cluster (kubeconfig) · Shift-Left YAML/GitOps · Grafo NetworkX · HTML Interativo · SARIF 2.1.0 · Patches YAML.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/vers%C3%A3o-1.0.0-0284c7?style=flat-square" />
  <img src="https://img.shields.io/badge/python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/Kubernetes-RBAC%20%7C%20Escape%20%7C%20NetPol-326CE5?style=flat-square&logo=kubernetes&logoColor=white" />
  <img src="https://img.shields.io/badge/output-HTML%20Graph%20%7C%20SARIF%202.1.0-ff2e63?style=flat-square" />
  <img src="https://img.shields.io/badge/licen%C3%A7a-MIT-3ddc97?style=flat-square" />
</p>

<p align="center">
  <img src="docs/demo.gif" width="840" alt="Demonstração real do KuberStrike: Rich Attack Trees + Grafo HTML Interativo" /><br>
  <sub>Execução real: <code>kuberstrike scan manifests lab/manifests</code> → Rich Attack Paths → Grafo HTML interativo (<a href="docs/demo.mp4">MP4 720p</a> · <a href="docs/cluster-graph.html">HTML interativo</a>)</sub>
</p>

---

## 🎯 Problema Corporativo Resolvido

Ferramentas de compliance isoladas checam flags separadas, mas **não conectam os pontos** entre exposição externa (`Ingress`/`LoadBalancer`), `ServiceAccounts` com token montado automaticamente, `ClusterRoles` excessivas, containers privilegiados e ausência de `NetworkPolicies`.

O **KuberStrike** constrói um grafo direcionado (**NetworkX**) ligando `Exposição -> Workload -> ServiceAccount -> RoleBinding -> Role/ClusterRole -> Permissões Críticas / Secrets / Node / Cluster-Admin`, entrega **comandos de verificação read-only (`kubectl auth can-i`)** e gera o **Manifesto Corrigido (Patch YAML)** para cada caminho encontrado.

---

## 🏗️ Arquitetura

```mermaid
flowchart LR
  subgraph Connectors
    A["LiveClusterConnector (kubeconfig / 403-safe)"]
    B["ManifestParser (YAML/GitOps safe_load_all)"]
  end
  subgraph Core["Attack Path Engine (NetworkX)"]
    C["RBAC Analyzer (bind/escalate/impersonate/secrets)"]
    D["SecurityContext & hostPath Escape"]
    E["Exposure & NetworkPolicy Lateral Movement"]
  end
  subgraph Reporters
    F["Rich Console (Table + Attack Trees)"]
    G["Interactive HTML Graph (Offline SVG/JS)"]
    H["JSON / SARIF 2.1.0 / pentest-reporter YAML"]
  end
  A --> C & D & E
  B --> C & D & E
  C & D & E --> F & G & H
```

---

## 🕸️ Grafo de Ataque Interativo (`--graph-html`)

Exporta um único arquivo HTML **100% autocontido (sem CDN)** onde você clica e arrasta os nós do cluster para explorar caminhos de escalação, comandos de verificação e patches YAML:

<p align="center">
  <img src="docs/graph-preview.png" width="840" alt="Grafo interativo de caminhos de ataque Kubernetes" />
</p>

---

## 🚀 Instalação

```bash
git clone https://github.com/FonsecR/kuberstrike.git
cd kuberstrike
python -m venv .venv
source .venv/bin/activate  # Windows: .\.venv\Scripts\activate
pip install .
```

### Docker
```bash
docker build -t kuberstrike .
docker run --rm -v "$(pwd)/lab/manifests:/manifests:ro" kuberstrike scan manifests /manifests
```

---

## ⚡ Uso via CLI

### 1. Shift-Left (Diretório de Manifestos YAML / GitOps)
```bash
# Auditoria + Grafo HTML interativo + SARIF 2.1.0 para CI/CD
kuberstrike scan manifests lab/manifests \
  --graph-html cluster-graph.html \
  --sarif-out kuberstrike.sarif \
  --json-out kuberstrike.json \
  --fail-on CRITICAL

# Exportar achados diretamente para o FonsecR/pentest-reporter
kuberstrike scan manifests lab/manifests --export-yaml k8s-findings.yaml
pentest-reporter k8s-findings.yaml --theme light --open
```

### 2. Cluster Live (Kind / Minikube / EKS / AKS / GKE)
```bash
kuberstrike scan live --context kind-kuberstrike-lab --graph-html cluster-graph.html
```

### 3. Listar todas as regras
```bash
kuberstrike rules
```

---

## 🧪 Laboratório Reproduzível (Kind + Multi-Namespace)

O diretório `lab/manifests/` modela 4 namespaces (`dmz-frontend`, `app-api`, `batch-worker`, `prod-data`) com **1 workload endurecido de controle** (`hardened-gateway`, zero falsos positivos) e **3 cadeias reais**:

1. **RBAC Escalation & Secrets:** `checkout-api` (exposto via `Ingress`) → `SA: ci-deployer` → `ClusterRole: workload-deployer-role` → `Cluster-Admin` + `Secret: prod-db-credentials`
2. **Container Escape → Node:** `telemetry-worker` (`privileged: true` + `hostPID: true` + `hostPath: /var/run/docker.sock`) → `Node: kuberstrike-worker-01`
3. **Lateral Movement:** `storefront-web` (exposto via `LoadBalancer`, sem `NetworkPolicy` de Egress) → `prod-data/postgres-db` + Cloud IMDS (`169.254.169.254`)

```bash
# Linux / macOS
bash lab/setup_kind.sh

# Windows PowerShell
.\lab\setup_kind.ps1
```

---

## ✅ Testes Automatizados

```bash
pip install -e ".[dev]"
pytest -v
```

## ⚠️ Aviso

Ferramenta de **auditoria defensiva e análise de postura Kubernetes** (somente leitura) para clusters e manifestos próprios ou autorizados. Nunca lê valores reais de `Secret.data`.

---

<p align="center">Feito por <a href="https://github.com/FonsecR">Renato Fonseca</a> · Cloud Native Security &amp; AppSec</p>
