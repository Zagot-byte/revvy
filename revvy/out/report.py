#!/usr/bin/env python3
"""Generate report.md and report.json.

See docs/7-output.md report structure section.
"""
from __future__ import annotations
import json
from datetime import datetime, timezone
from pathlib import Path


def build_report(store, clusters_json: list, overview_json: dict,
                 work_dir: str, config: dict) -> tuple[str, dict]:
    """
    Build report.md text and report.json dict.
    Returns (markdown_text, report_dict).
    """
    meta = store.meta()
    funcs_index = store.functions()
    frontier = store.frontier()
    noise = store.noise()

    binary = meta.get("binary", {})
    if isinstance(binary, dict):
        name = binary.get("name", "unknown")
        sha256 = binary.get("sha256", "")[:16]
    else:
        name = str(binary)
        sha256 = ""

    fmt = meta.get("format", {})
    arch = fmt.get("machine", "?")
    bits = fmt.get("bits", "?")
    kind = fmt.get("kind", "?").upper()
    stripped = "stripped" if fmt.get("stripped") else "not stripped"
    static = "static" if fmt.get("static") else "dynamically linked"
    tools = meta.get("tools", {})

    md = []
    report = {}

    # Header
    md.append(f"# {name} — revvy report")
    md.append("")
    md.append(f"| SHA256 | Format | Arch | Stripped | Linking |")
    md.append(f"|--------|--------|------|----------|---------|")
    md.append(f"| `{sha256}…` | {kind} {bits}-bit | {arch} | {stripped} | {static} |")
    md.append("")

    # TL;DR
    purpose = overview_json.get("purpose", "")
    md.append("## TL;DR")
    md.append(purpose or "_Overview not available._")
    md.append("")

    # How it runs
    flow = overview_json.get("flow", "")
    md.append("## How it runs")
    md.append(flow or "_Flow not available._")
    md.append("")

    # Parts (clusters)
    if clusters_json:
        md.append("## Parts")
        md.append("")
        for cl in clusters_json:
            label = cl.get("label") or cl["id"]
            summary = cl.get("summary", "")
            count = len(cl.get("members", []))
            md.append(f"### {label} ({count} functions)")
            if summary:
                md.append(summary)
            md.append("")
            # Member table
            md.append("| Address | Name | Status | Tags |")
            md.append("|---------|------|--------|------|")
            for maddr in cl.get("members", []):
                note = store.note(maddr)
                fn = store.function(maddr)
                fname = (note.get("name") if note else None) or (fn.get("name") if fn else maddr)
                status = note.get("status", "?") if note else "pending"
                tags = ", ".join(note.get("tags", [])) if note else ""
                md.append(f"| `{maddr}` | `{fname}` | {status} | {tags} |")
            md.append("")

    # Functions (bottom-up → reversed for top-down reading)
    order = frontier.get("order", [])
    analysed = []
    for addr in reversed(order):
        note = store.note(addr)
        fn = store.function(addr)
        if not fn:
            continue
        fname = (note.get("name") if note else None) or fn.get("name", addr)
        status = note.get("status", "pending") if note else "pending"
        analysed.append((addr, fname, status, note, fn))

    if analysed:
        md.append("## Functions")
        md.append("")
        md.append("| Address | Name | Status | Tags | Summary |")
        md.append("|---------|------|--------|------|---------|")
        for addr, fname, status, note, fn in analysed:
            tags = ", ".join(note.get("tags", [])) if note else ""
            summary1 = ""
            if note:
                s = note.get("summary", "")
                summary1 = s[:60] + ("…" if len(s) > 60 else "")
            md.append(f"| `{addr}` | `{fname}` | {status} | {tags} | {summary1} |")
        md.append("")

        # Detailed function sections
        for addr, fname, status, note, fn in analysed:
            md.append(f"### `{fname}` @{addr}")
            if note:
                md.append(note.get("summary", ""))
                md.append("")
                claims = note.get("claims", [])
                if claims:
                    md.append("**Claims:**")
                    for claim in claims:
                        ev_parts = []
                        for ev in claim.get("evidence", []):
                            kind_e = ev.get("kind", "")
                            if kind_e == "call":
                                ev_parts.append(f"call `{ev.get('callee','')}` @{ev.get('at','')}")
                            elif kind_e == "string":
                                ev_parts.append(f'string `"{ev.get("value","")[:30]}"`')
                            elif kind_e == "const":
                                ev_parts.append(f"const `{ev.get('value','')}` @{ev.get('at','')}")
                            elif kind_e == "import":
                                ev_parts.append(f"import `{ev.get('name','')}`")
                            else:
                                ev_parts.append(f"{kind_e}")
                        ev_str = " · ".join(ev_parts)
                        md.append(f"- {claim['text']} ({ev_str})")
                    md.append("")

                if note.get("params") or note.get("locals"):
                    renames = []
                    for old, new in (note.get("params") or {}).items():
                        renames.append(f"`{old}` → `{new}`")
                    for old, new in (note.get("locals") or {}).items():
                        renames.append(f"`{old}` → `{new}`")
                    if renames:
                        md.append("**Renames:** " + ", ".join(renames))
                        md.append("")

                bad = note.get("unverified_claims", [])
                if bad:
                    md.append("<details><summary>Unverified claims</summary>")
                    md.append("")
                    for c in bad:
                        md.append(f"- {c.get('text','')} — {c.get('reason','')}")
                    md.append("")
                    md.append("</details>")
                    md.append("")

    # Not analysed
    unreached = frontier.get("unreached", [])
    cut = frontier.get("cut", [])
    if unreached or cut:
        md.append("## Not analysed")
        md.append("")
        if unreached:
            md.append(f"**Unreachable** ({len(unreached)}): "
                      + ", ".join(f"`{a}`" for a in unreached[:10])
                      + (" …" if len(unreached) > 10 else ""))
        if cut:
            md.append(f"**Cap reached** ({len(cut)}): "
                      + ", ".join(f"`{a}`" for a in cut[:10])
                      + (" …" if len(cut) > 10 else ""))
        md.append("")

    # Run info
    run_info = meta.get("run", {})
    md.append("## Run")
    md.append("")
    md.append(f"- revvy {meta.get('revvy_version','?')}")
    md.append(f"- Ghidra {tools.get('ghidra','?')}, r2 {tools.get('r2','?')}")
    prov = run_info.get("provider", meta.get("llm_provider", "?"))
    model = run_info.get("model", meta.get("llm_model", "?"))
    md.append(f"- Provider: {prov}, model: {model}")
    md.append(f"- Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    md.append("")

    # Build report.json
    report = {
        "meta": meta,
        "overview": overview_json,
        "clusters": clusters_json,
        "functions": [
            {
                "addr": addr, "name": fname, "status": status,
                "summary": (note.get("summary","") if note else ""),
                "claims": (note.get("claims",[]) if note else []),
                "calls": (store.function(addr) or {}).get("callees", []),
                "tags": (note.get("tags",[]) if note else []),
            }
            for addr, fname, status, note, fn in analysed
        ],
        "not_analysed": {"unreached": unreached, "cut": cut},
        "diagram_spec": {
            "nodes": [{"addr": f["addr"], "name": f["name"]} for f in funcs_index],
            "edges": store.callgraph(),
        }
    }

    return "\n".join(md), report
