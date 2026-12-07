"""Typer CLI for KuberStrike."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Literal, Optional

import typer
from rich.console import Console
from rich.table import Table

from kuberstrike import __version__
from kuberstrike.connectors import LiveClusterConnector, ManifestParseError, load_manifests
from kuberstrike.engine import analyze_cluster
from kuberstrike.logging_config import configure_logging
from kuberstrike.models import ClusterAuditReport, SEVERITY_ORDER
from kuberstrike.reporters import (
    render_console_report,
    to_interactive_html,
    to_json,
    to_pentest_reporter_yaml,
    to_sarif,
)

app = typer.Typer(
    name="kuberstrike",
    help="Kubernetes Attack Path & Lateral Movement Auditor (Live Cluster + Shift-Left YAML/GitOps).",
    add_completion=False,
)
scan_app = typer.Typer(help="Executa auditoria em cluster Live (kubeconfig) ou diretórios de manifestos YAML.")
app.add_typer(scan_app, name="scan")


def _emit_outputs(
    report: ClusterAuditReport,
    fmt: Literal["console", "json", "sarif"],
    graph_html: Optional[Path],
    json_out: Optional[Path],
    sarif_out: Optional[Path],
    yaml_out: Optional[Path],
    fail_on: Optional[str],
) -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    if fmt == "json":
        sys.stdout.write(to_json(report) + "\n")
    elif fmt == "sarif":
        sys.stdout.write(to_sarif(report) + "\n")
    else:
        render_console_report(report)

    err_con = Console(stderr=True)
    if graph_html:
        graph_html.parent.mkdir(parents=True, exist_ok=True)
        graph_html.write_text(to_interactive_html(report), encoding="utf-8")
        err_con.print(f"[cyan][+][/cyan] Interactive HTML graph saved to {graph_html.resolve()}")
    if json_out:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(to_json(report), encoding="utf-8")
        err_con.print(f"[cyan][+][/cyan] JSON report saved to {json_out.resolve()}")
    if sarif_out:
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        sarif_out.write_text(to_sarif(report), encoding="utf-8")
        err_con.print(f"[cyan][+][/cyan] SARIF 2.1.0 saved to {sarif_out.resolve()}")
    if yaml_out:
        yaml_out.parent.mkdir(parents=True, exist_ok=True)
        yaml_out.write_text(to_pentest_reporter_yaml(report), encoding="utf-8")
        err_con.print(f"[cyan][+][/cyan] pentest-reporter YAML saved to {yaml_out.resolve()}")

    if fail_on:
        sev = fail_on.upper()
        if sev not in SEVERITY_ORDER:
            err_con.print(f"[red][x][/red] Severidade inválida: {fail_on}")
            raise typer.Exit(code=1)
        if any(SEVERITY_ORDER[f.severity] <= SEVERITY_ORDER[sev] for f in report.findings):  # type: ignore[index]
            raise typer.Exit(code=2)


@scan_app.command("manifests")
def scan_manifests(
    path: Path = typer.Argument(..., help="Arquivo YAML ou diretório GitOps com manifestos Kubernetes"),
    exclude_ns: str = typer.Option("kube-system,kube-public,kube-node-lease", "--exclude-namespaces", help="Namespaces ignorados (separados por vírgula)"),
    fmt: Literal["console", "json", "sarif"] = typer.Option("console", "--format", "-f", help="Formato em stdout"),
    graph_html: Optional[Path] = typer.Option(None, "--graph-html", help="Exporta grafo de ataque interativo em HTML"),
    json_out: Optional[Path] = typer.Option(None, "--json-out", help="Exporta JSON estruturado"),
    sarif_out: Optional[Path] = typer.Option(None, "--sarif-out", help="Exporta SARIF 2.1.0"),
    yaml_out: Optional[Path] = typer.Option(None, "--export-yaml", help="Exporta YAML para o FonsecR/pentest-reporter"),
    fail_on: Optional[str] = typer.Option(None, "--fail-on", help="Sai com código 2 se houver achado >= SEV"),
    log_level: str = typer.Option("WARNING", "--log-level", help="Nível de log"),
    log_format: Literal["text", "json"] = typer.Option("text", "--log-format", help="Formato de log em stderr"),
) -> None:
    """Shift-Left: analisa manifestos YAML/GitOps antes do deploy."""
    configure_logging(level=log_level, log_format=log_format)
    err_con = Console(stderr=True)
    excluded = {ns.strip() for ns in exclude_ns.split(",") if ns.strip()}
    try:
        snapshot = load_manifests(path, exclude_namespaces=excluded)
        report = analyze_cluster(snapshot)
    except ManifestParseError as exc:
        err_con.print(f"[bold red][x] Manifest error:[/bold red] {exc}")
        raise typer.Exit(code=1) from None

    _emit_outputs(report, fmt, graph_html, json_out, sarif_out, yaml_out, fail_on)


@scan_app.command("live")
def scan_live(
    kubeconfig: Optional[str] = typer.Option(None, "--kubeconfig", help="Caminho para arquivo kubeconfig"),
    context: Optional[str] = typer.Option(None, "--context", help="Contexto Kubernetes alvo (ex.: kind-kuberstrike-lab)"),
    exclude_ns: str = typer.Option("kube-system,kube-public,kube-node-lease", "--exclude-namespaces", help="Namespaces ignorados"),
    fmt: Literal["console", "json", "sarif"] = typer.Option("console", "--format", "-f", help="Formato em stdout"),
    graph_html: Optional[Path] = typer.Option(None, "--graph-html", help="Exporta grafo de ataque interativo em HTML"),
    json_out: Optional[Path] = typer.Option(None, "--json-out", help="Exporta JSON estruturado"),
    sarif_out: Optional[Path] = typer.Option(None, "--sarif-out", help="Exporta SARIF 2.1.0"),
    yaml_out: Optional[Path] = typer.Option(None, "--export-yaml", help="Exporta YAML para o FonsecR/pentest-reporter"),
    fail_on: Optional[str] = typer.Option(None, "--fail-on", help="Sai com código 2 se houver achado >= SEV"),
    log_level: str = typer.Option("WARNING", "--log-level", help="Nível de log"),
    log_format: Literal["text", "json"] = typer.Option("text", "--log-format", help="Formato de log em stderr"),
) -> None:
    """Conecta via kubeconfig (somente leitura) a um cluster Kubernetes ativo."""
    configure_logging(level=log_level, log_format=log_format)
    err_con = Console(stderr=True)
    excluded = {ns.strip() for ns in exclude_ns.split(",") if ns.strip()}
    try:
        with err_con.status("[cyan]Enumerating Kubernetes cluster (read-only)...[/cyan]", spinner="dots"):
            connector = LiveClusterConnector(kubeconfig=kubeconfig, context=context, exclude_namespaces=excluded)
            snapshot = connector.collect()
            report = analyze_cluster(snapshot)
    except Exception as exc:
        err_con.print(f"[bold red][x] Live cluster scan failed:[/bold red] {exc}")
        raise typer.Exit(code=1) from None

    _emit_outputs(report, fmt, graph_html, json_out, sarif_out, yaml_out, fail_on)


@app.command("rules")
def list_rules() -> None:
    """Lista as regras de detecção do motor KuberStrike."""
    con = Console()
    tbl = Table(title="KuberStrike Detection Catalog (11 Attack Path Rules)", header_style="bold cyan")
    tbl.add_column("Rule ID", style="bold", no_wrap=True)
    tbl.add_column("Category", no_wrap=True)
    tbl.add_column("Severity", no_wrap=True)
    tbl.add_column("Description")
    rows = [
        ("KS-RBAC-001", "RBAC Escalation", "CRITICAL", "Wildcard Cluster/Namespace Admin (* on *)"),
        ("KS-RBAC-002", "RBAC Escalation", "CRITICAL", "RBAC bind/escalate/create RoleBindings or ClusterRoleBindings"),
        ("KS-RBAC-003", "RBAC Escalation", "CRITICAL", "Identity impersonation (users/groups/serviceaccounts)"),
        ("KS-RBAC-004", "RBAC Escalation", "CRITICAL/HIGH", "Read/List access to cluster or namespace Secrets"),
        ("KS-RBAC-005", "RBAC Escalation", "CRITICAL/HIGH", "Arbitrary Pod creation (pods:create)"),
        ("KS-RBAC-006", "RBAC Escalation", "HIGH", "Remote execution in Pods (pods/exec)"),
        ("KS-ESC-001", "Container Escape", "CRITICAL", "Privileged container (securityContext.privileged=true)"),
        ("KS-ESC-002", "Container Escape", "CRITICAL", "Sensitive hostPath mount (/, /var/run/docker.sock, /etc, /root)"),
        ("KS-ESC-003", "Container Escape", "HIGH", "Dangerous Linux capabilities (SYS_ADMIN, SYS_PTRACE, ALL, ...)"),
        ("KS-ESC-004", "Container Escape", "HIGH", "Host namespace sharing (hostPID / hostNetwork / hostIPC)"),
        ("KS-NET-001", "Lateral Movement", "HIGH", "Exposed workload without Egress NetworkPolicy (DB & Cloud IMDS)"),
    ]
    for r in rows:
        tbl.add_row(*r)
    con.print(tbl)


@app.command("version")
def version_cmd() -> None:
    typer.echo(f"kuberstrike {__version__}")


if __name__ == "__main__":
    app()
