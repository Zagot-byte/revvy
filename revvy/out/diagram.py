#!/usr/bin/env python3
"""Generate DOT/SVG/Mermaid call-graph diagrams.

Structure comes ONLY from callgraph.json, noise.json, clusters.json.
The model only supplies labels (applied names, cluster labels).
See docs/7-output.md diagrams section.
"""
from __future__ import annotations
import json
import subprocess
import tempfile
from pathlib import Path

# Node status → colour (SVG fill / DOT color)
STATUS_COLORS = {
    "verified":   "#4caf50",  # green
    "partial":    "#ff9800",  # orange
    "unverified": "#f44336",  # red
    "auto":       "#2196f3",  # blue
    "error":      "#212121",  # black
    "library":    "#9e9e9e",  # grey
    "noise":      "#bdbdbd",  # lighter grey
    "unreached":  "#ffffff",  # white (dashed)
    "cut":        "#ffffff",
}


def build_dot(store, clusters_json: list, config: dict) -> str:
    """Build a DOT graph string from callgraph + notes + clusters."""
    funcs = {f["addr"]: f for f in store.functions()}
    callgraph = store.callgraph()
    noise = store.noise()

    # Group callgraph edges: collapse multiple call sites into one edge with count
    edges: dict[tuple, int] = {}
    for edge in callgraph:
        frm = edge.get("from", "")
        to = edge.get("to", "")
        kind = edge.get("kind", "call")
        if frm and to:
            key = (frm, to, kind)
            edges[key] = edges.get(key, 0) + 1

    # Build cluster membership
    addr_to_cluster: dict[str, str] = {}
    for cl in clusters_json:
        for m in cl.get("members", []):
            addr_to_cluster[m] = cl["id"]

    lines = ['digraph callgraph {',
             '  graph [rankdir=TB fontname=sans fontsize=10 bgcolor=transparent];',
             '  node  [fontname=monospace fontsize=9 shape=box style="filled,rounded"];',
             '  edge  [fontsize=8];', '']

    # Subgraphs for clusters
    for cl in clusters_json:
        cid = _dot_id(cl["id"])
        label = cl.get("label") or cl["id"]
        lines.append(f'  subgraph cluster_{cid} {{')
        lines.append(f'    label="{_esc(label)}";')
        lines.append(f'    style=dashed; color=gray;')
        for m in cl.get("members", []):
            fn = funcs.get(m, {})
            lines.append(f'    {_node_line(m, fn, store, noise)};')
        lines.append('  }')
        lines.append('')

    # Nodes not in any cluster
    in_cluster = {m for cl in clusters_json for m in cl.get("members", [])}
    for addr, fn in funcs.items():
        if addr not in in_cluster:
            lines.append(f'  {_node_line(addr, fn, store, noise)};')

    lines.append('')

    # Edges
    for (frm, to, kind), count in edges.items():
        style = 'solid' if kind == 'call' else 'dashed' if kind == 'ref' else 'dotted'
        label = f' [label="×{count}"]' if count > 1 else ''
        style_attr = f'style={style}'
        if kind == "ref":
            style_attr += ' color="#888888"'
        lines.append(f'  {_dot_id(frm)} -> {_dot_id(to)} [{style_attr}{label}];')

    lines.append('}')
    return '\n'.join(lines)


def _node_line(addr: str, fn: dict, store, noise: dict) -> str:
    note = store.note(addr)
    n = noise.get(addr, {})

    name = addr
    if note and note.get("name"):
        name = note["name"]
    elif fn.get("name", "").startswith("FUN_"):
        name = fn.get("name", addr)
    else:
        name = fn.get("name", addr)

    if n:
        color = STATUS_COLORS["noise"]
        label = f"{_esc(name)}\\n{addr}"
        return f'  n{_dot_id(addr)} [label="{label}" fillcolor="{color}" fontcolor="#555"]'

    status = note.get("status", "unreached") if note else "unreached"
    color = STATUS_COLORS.get(status, STATUS_COLORS["unreached"])
    label = f"{_esc(name)}\\n{addr}"
    extra = ""
    if status in ("unreached", "cut"):
        extra = ' style="dashed,filled,rounded"'
    return f'  n{_dot_id(addr)} [label="{label}" fillcolor="{color}"{extra}]'


def render_svg(dot_text: str, out_path: str, engine: str = "auto") -> bool:
    """Render DOT to SVG using graphviz. Returns True on success."""
    # Count nodes to pick engine
    n_nodes = dot_text.count(" -> ")
    if engine == "auto":
        engine = "sfdp" if n_nodes > 400 else "dot"

    with tempfile.NamedTemporaryFile(mode='w', suffix='.dot', delete=False) as f:
        f.write(dot_text)
        tmp_dot = f.name

    try:
        cmd = [engine, "-Tsvg", "-o", out_path, tmp_dot]
        result = subprocess.run(cmd, capture_output=True, timeout=120)
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    finally:
        import os
        try:
            os.unlink(tmp_dot)
        except Exception:
            pass


def build_mermaid_overview(clusters_json: list, store, max_nodes: int = 50) -> str:
    """Build a Mermaid graph with one node per cluster."""
    funcs = {f["addr"]: f for f in store.functions()}
    callgraph = store.callgraph()

    lines = ["```mermaid", "graph TD"]

    # Cluster nodes
    for cl in clusters_json:
        cid = _mmd_id(cl["id"])
        label = cl.get("label") or cl["id"]
        count = len(cl.get("members", []))
        lines.append(f'  {cid}["{_esc(label)}\\n({count} funcs)"]')

    # Build cluster membership for edge lookup
    addr_to_cluster = {m: cl["id"] for cl in clusters_json for m in cl.get("members", [])}

    # Aggregate edges between clusters
    cluster_edges: set[tuple] = set()
    for edge in callgraph:
        frm_cl = addr_to_cluster.get(edge.get("from", ""))
        to_cl = addr_to_cluster.get(edge.get("to", ""))
        if frm_cl and to_cl and frm_cl != to_cl:
            cluster_edges.add((frm_cl, to_cl))

    for frm, to in sorted(cluster_edges):
        lines.append(f"  {_mmd_id(frm)} --> {_mmd_id(to)}")

    lines.append("```")
    return '\n'.join(lines)


def _dot_id(addr: str) -> str:
    return "n" + addr.lstrip("0x").lower()


def _mmd_id(s: str) -> str:
    return "c" + "".join(c if c.isalnum() else "_" for c in s)


def _esc(s: str) -> str:
    return s.replace('"', '\\"').replace('<', '').replace('>', '')
