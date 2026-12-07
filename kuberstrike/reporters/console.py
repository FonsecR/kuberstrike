"""Rich executive terminal UI for KuberStrike."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from kuberstrike.models import ClusterAuditReport

SEV_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold black on dark_orange",
    "MEDIUM": "bold black on yellow",
    "LOW": "bold black on green",
}

SEV_COLOR = {
    "CRITICAL": "bold red",
    "HIGH": "bold dark_orange",
    "MEDIUM": "bold yellow",
    "LOW": "bold green",
}


def render_console_report(report: ClusterAuditReport, console: Console | None = None) -> None:
    con = console or Console()
    counts = report.severity_counts
    risk_color = "bold red" if report.risk_score >= 75 else ("bold dark_orange" if report.risk_score >= 45 else "bold green")

    header = Text()
    header.append("KuberStrike ", style="bold cyan")
    header.append(f"v{report.version}  ", style="dim")
    header.append("Kubernetes Attack Path & Lateral Movement Auditor\n", style="white")
    header.append(
        f"Cluster: {report.cluster_name}  |  Namespaces: {len(report.namespaces_scanned)}  |  "
        f"Workloads: {report.workloads_scanned}  |  Risk Score: ",
        style="white",
    )
    header.append(f"{report.risk_score}/100\n", style=risk_color)
    header.append("CRITICAL: ", style="bold red")
    header.append(f"{counts['CRITICAL']}   ", style="bold white")
    header.append("HIGH: ", style="bold dark_orange")
    header.append(f"{counts['HIGH']}   ", style="bold white")
    header.append("MEDIUM: ", style="bold yellow")
    header.append(f"{counts['MEDIUM']}   ", style="bold white")
    header.append("LOW: ", style="bold green")
    header.append(f"{counts['LOW']}", style="bold white")
    if report.partial_visibility:
        header.append("\n[!] Partial visibility: some cluster resources returned HTTP 403.", style="bold yellow")

    con.print(Panel(header, border_style="cyan", expand=False))

    if not report.findings:
        con.print("\n[bold green][✓] No Kubernetes attack paths or lateral movement gaps detected.[/bold green]\n")
        return

    tbl = Table(title="Kubernetes Attack Paths & Exposure Summary", show_lines=True, header_style="bold cyan")
    tbl.add_column("Severity", justify="center", no_wrap=True)
    tbl.add_column("Rule ID", style="bold", no_wrap=True)
    tbl.add_column("Category", no_wrap=True)
    tbl.add_column("Workload", style="bold white")
    tbl.add_column("Attack Path")

    for f in report.findings:
        exp = " [bold red](EXPOSED)[/bold red]" if f.exposed else ""
        tbl.add_row(
            Text(f" {f.severity} ", style=SEV_STYLE[f.severity]),
            f.rule_id,
            f.category,
            f"{f.namespace}/{f.workload_name}{exp}",
            f"{f.title}\n[yellow]{f.path_summary}[/yellow]",
        )
    con.print(tbl)

    con.print()
    tree = Tree("[bold red]Discovered Attack Chains, Audit Verification & Remediation[/bold red]")
    for f in report.findings:
        branch = tree.add(
            f"[{SEV_COLOR[f.severity]}]{f.severity}[/{SEV_COLOR[f.severity]}] "
            f"[bold white]{f.namespace}/{f.workload_name}[/bold white] [dim]({f.rule_id} · {f.category})[/dim]"
        )
        node = branch
        for step in f.path_nodes:
            node = node.add(f"[bold magenta]{step}[/bold magenta]")
        node.add(f"[cyan]Verify (read-only):[/cyan] {f.verification_cmd}")
        node.add(f"[green]Fix:[/green] {f.remediation}")
    con.print(tree)
