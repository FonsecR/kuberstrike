"""Self-contained interactive HTML Attack Path Graph (zero external CDN, draggable nodes, inspector)."""

from __future__ import annotations

import json

from kuberstrike.models import ClusterAuditReport


def _safe_json_for_script(obj: object) -> str:
    return json.dumps(obj, ensure_ascii=False).replace("</", "<\\/")


def to_interactive_html(report: ClusterAuditReport) -> str:
    nodes_data = [n.model_dump() for n in report.graph_nodes]
    edges_data = [e.model_dump() for e in report.graph_edges]
    findings_data = [f.model_dump() for f in report.findings]
    meta = {
        "cluster_name": report.cluster_name,
        "source": report.source,
        "risk_score": report.risk_score,
        "workloads_scanned": report.workloads_scanned,
        "counts": report.severity_counts,
    }

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>KuberStrike — Attack Path Graph ({report.cluster_name})</title>
<style>
  :root {{
    --bg: #080b12; --panel: #101624; --line: #1f2a40; --text: #e2e8f0; --muted: #94a3b8;
    --mono: "JetBrains Mono", "Fira Code", Consolas, monospace;
    --sans: "Inter", "Segoe UI", system-ui, sans-serif;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; background: var(--bg); color: var(--text); font: 14px/1.5 var(--sans); height: 100vh; display: flex; flex-direction: column; overflow: hidden; }}
  header {{ display: flex; align-items: center; justify-content: space-between; padding: 12px 20px; background: var(--panel); border-bottom: 1px solid var(--line); gap: 16px; flex-wrap: wrap; }}
  .brand {{ font: 700 18px var(--sans); color: #fff; display: flex; align-items: center; gap: 10px; }}
  .brand span {{ color: #38bdf8; font: 600 12px var(--mono); border: 1px solid #1e3a5f; padding: 3px 8px; border-radius: 4px; background: rgba(56,189,248,.1); }}
  .stats {{ display: flex; gap: 12px; font: 600 12px var(--mono); align-items: center; }}
  .badge {{ padding: 4px 9px; border-radius: 4px; }}
  .b-crit {{ background: rgba(255,46,99,.18); color: #ff4d79; border: 1px solid rgba(255,46,99,.4); }}
  .b-high {{ background: rgba(255,140,66,.18); color: #ff9c59; border: 1px solid rgba(255,140,66,.4); }}
  .b-score {{ background: rgba(123,44,191,.2); color: #d8b4fe; border: 1px solid rgba(168,85,247,.4); }}
  .main {{ flex: 1; display: grid; grid-template-columns: 1fr 400px; min-height: 0; }}
  .canvas-wrap {{ position: relative; background: radial-gradient(circle at 30% 20%, rgba(56,189,248,.07), transparent 45%), var(--bg); overflow: hidden; }}
  svg {{ width: 100%; height: 100%; cursor: grab; display: block; }}
  svg:active {{ cursor: grabbing; }}
  .legend {{ position: absolute; left: 16px; bottom: 16px; background: rgba(16,22,36,.92); border: 1px solid var(--line); border-radius: 8px; padding: 10px 14px; display: flex; gap: 12px; flex-wrap: wrap; font: 11.5px var(--mono); }}
  .legend span {{ display: inline-flex; align-items: center; gap: 6px; }}
  .dot {{ width: 10px; height: 10px; border-radius: 50%; display: inline-block; }}
  aside {{ background: var(--panel); border-left: 1px solid var(--line); padding: 18px; overflow-y: auto; }}
  aside h2 {{ font-size: 15px; margin: 0 0 12px; color: #fff; font-family: var(--mono); text-transform: uppercase; letter-spacing: .08em; }}
  .card {{ background: #0c111d; border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px; margin-bottom: 12px; cursor: pointer; transition: border-color .15s; }}
  .card:hover {{ border-color: #38bdf8; }}
  .card .title {{ font-weight: 600; color: #fff; margin: 6px 0 4px; font-size: 13.5px; }}
  .card .path {{ font: 11.5px var(--mono); color: #fbbf24; word-break: break-word; }}
  pre {{ background: #05080f; border: 1px solid var(--line); border-radius: 6px; padding: 10px; font: 11.5px/1.5 var(--mono); color: #86efac; overflow-x: auto; white-space: pre-wrap; margin: 8px 0 0; }}
  .lbl {{ font: 600 10.5px var(--mono); text-transform: uppercase; color: var(--muted); letter-spacing: .1em; margin-top: 10px; }}
  @media (max-width: 960px) {{ .main {{ grid-template-columns: 1fr; grid-template-rows: 55% 45%; }} aside {{ border-left: 0; border-top: 1px solid var(--line); }} }}
</style>
</head>
<body>
<header>
  <div class="brand">KuberStrike <span>Attack Path Graph</span></div>
  <div class="stats" id="stats"></div>
</header>
<div class="main">
  <div class="canvas-wrap">
    <svg id="graph" viewBox="0 0 1000 660">
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="26" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/>
        </marker>
        <marker id="arrow-crit" viewBox="0 0 10 10" refX="26" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#ff2e63"/>
        </marker>
      </defs>
      <g id="edges"></g>
      <g id="nodes"></g>
    </svg>
    <div class="legend">
      <span><i class="dot" style="background:#ff2e63"></i>Cluster-Admin / Node</span>
      <span><i class="dot" style="background:#f97316"></i>Exposed Pod</span>
      <span><i class="dot" style="background:#38bdf8"></i>Workload</span>
      <span><i class="dot" style="background:#eab308"></i>ServiceAccount</span>
      <span><i class="dot" style="background:#a855f7"></i>RBAC Role</span>
      <span><i class="dot" style="background:#10b981"></i>Secret / Target</span>
    </div>
  </div>
  <aside>
    <h2>Inspector &amp; Remediação</h2>
    <div id="inspector"></div>
  </aside>
</div>
<script>
const META = {_safe_json_for_script(meta)};
const NODES = {_safe_json_for_script(nodes_data)};
const EDGES = {_safe_json_for_script(edges_data)};
const FINDINGS = {_safe_json_for_script(findings_data)};

const COLORS = {{
  exposed: "#f97316", workload: "#38bdf8", service_account: "#eab308",
  role: "#a855f7", secret: "#10b981", node: "#ff2e63",
  cluster_admin: "#ff2e63", network_target: "#ef4444"
}};
const COL_X = {{
  exposed: 130, workload: 150, service_account: 370,
  role: 600, secret: 850, node: 850, cluster_admin: 850, network_target: 850
}};

document.getElementById("stats").innerHTML =
  `<span class="badge b-score">Risk ${{META.risk_score}}/100</span>` +
  `<span class="badge b-crit">CRITICAL: ${{META.counts.CRITICAL}}</span>` +
  `<span class="badge b-high">HIGH: ${{META.counts.HIGH}}</span>` +
  `<span style="color:#94a3b8">Workloads: ${{META.workloads_scanned}}</span>`;

// Layered deterministic layout (draggable)
const byCol = {{}};
NODES.forEach(n => {{
  const cx = COL_X[n.node_type] || 500;
  (byCol[cx] = byCol[cx] || []).push(n);
}});
Object.entries(byCol).forEach(([cx, list]) => {{
  const step = 580 / (list.length + 1);
  list.forEach((n, i) => {{ n.x = Number(cx); n.y = 40 + step * (i + 1); }});
}});
const nodeById = Object.fromEntries(NODES.map(n => [n.id, n]));

const svg = document.getElementById("graph");
const edgesG = document.getElementById("edges");
const nodesG = document.getElementById("nodes");

function esc(s) {{ return String(s).replace(/[&<>"]/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}}[c])); }}

function draw() {{
  edgesG.innerHTML = "";
  EDGES.forEach(e => {{
    const s = nodeById[e.source], t = nodeById[e.target];
    if (!s || !t) return;
    const isCrit = e.risk === "CRITICAL";
    const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
    line.setAttribute("x1", s.x); line.setAttribute("y1", s.y);
    line.setAttribute("x2", t.x); line.setAttribute("y2", t.y);
    line.setAttribute("stroke", isCrit ? "#ff2e63" : "#475569");
    line.setAttribute("stroke-width", isCrit ? "2.4" : "1.8");
    line.setAttribute("marker-end", isCrit ? "url(#arrow-crit)" : "url(#arrow)");
    edgesG.appendChild(line);

    const txt = document.createElementNS("http://www.w3.org/2000/svg", "text");
    txt.setAttribute("x", (s.x + t.x) / 2); txt.setAttribute("y", (s.y + t.y) / 2 - 6);
    txt.setAttribute("text-anchor", "middle"); txt.setAttribute("fill", "#94a3b8");
    txt.setAttribute("font-size", "10.5"); txt.setAttribute("font-family", "monospace");
    txt.textContent = e.label;
    edgesG.appendChild(txt);
  }});

  nodesG.innerHTML = "";
  NODES.forEach(n => {{
    const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
    g.setAttribute("transform", `translate(${{n.x}},${{n.y}})`);
    g.style.cursor = "pointer";

    const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    circle.setAttribute("r", 20);
    circle.setAttribute("fill", COLORS[n.node_type] || "#38bdf8");
    circle.setAttribute("fill-opacity", "0.22");
    circle.setAttribute("stroke", COLORS[n.node_type] || "#38bdf8");
    circle.setAttribute("stroke-width", "2.5");
    g.appendChild(circle);

    const lbl = document.createElementNS("http://www.w3.org/2000/svg", "text");
    lbl.setAttribute("y", 34); lbl.setAttribute("text-anchor", "middle");
    lbl.setAttribute("fill", "#f1f5f9"); lbl.setAttribute("font-size", "11.5");
    lbl.setAttribute("font-weight", "600");
    lbl.textContent = n.label;
    g.appendChild(lbl);

    let dragging = false;
    g.addEventListener("mousedown", ev => {{
      dragging = true; ev.stopPropagation();
      const onMove = mv => {{
        if (!dragging) return;
        const pt = svg.createSVGPoint(); pt.x = mv.clientX; pt.y = mv.clientY;
        const loc = pt.matrixTransform(svg.getScreenCTM().inverse());
        n.x = Math.max(40, Math.min(960, loc.x));
        n.y = Math.max(30, Math.min(620, loc.y));
        draw();
      }};
      const onUp = () => {{ dragging = false; window.removeEventListener("mousemove", onMove); window.removeEventListener("mouseup", onUp); }};
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", onUp);
      showNode(n);
    }});
    nodesG.appendChild(g);
  }});
}}

function renderFindings(list) {{
  const box = document.getElementById("inspector");
  if (!list.length) {{
    box.innerHTML = `<p style="color:#94a3b8">Clique em qualquer nó do grafo para inspecionar detalhes, comando de verificação e patch YAML.</p>`;
    return;
  }}
  box.innerHTML = list.map(f => `
    <div class="card">
      <span class="badge ${{f.severity === 'CRITICAL' ? 'b-crit' : 'b-high'}}">${{esc(f.severity)}} · ${{esc(f.rule_id)}}</span>
      <div class="title">${{esc(f.title)}}</div>
      <div class="path">${{esc(f.path_summary)}}</div>
      <div class="lbl">Verificação (read-only)</div>
      <pre>${{esc(f.verification_cmd)}}</pre>
      <div class="lbl">Manifesto Corrigido (Patch)</div>
      <pre>${{esc(f.yaml_patch)}}</pre>
    </div>
  `).join("");
}}

function showNode(n) {{
  const matched = FINDINGS.filter(f => f.path_nodes.some(p => p.includes(n.label.replace("SA: ","")) || n.label.includes(f.workload_name)));
  renderFindings(matched.length ? matched : FINDINGS);
}}

draw();
renderFindings(FINDINGS);
</script>
</body>
</html>
"""
