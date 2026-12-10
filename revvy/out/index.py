#!/usr/bin/env python3
"""Output index: write report.md, diagram, rewritten C, and index.json.

Called at the end of the pipeline to materialise all output files.
See docs/7-output.md output section.
"""
from __future__ import annotations
import json
import os
import shutil
from pathlib import Path


def write_outputs(out_dir: str, store, clusters: list, overview: dict,
                  config: dict, work_dir: str) -> list[str]:
    """
    Write all output files. Returns list of written file paths.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written: list[str] = []

    # ── report.md ────────────────────────────────────────────────────────────
    try:
        from revvy.out.report import build_report
        md_text, report_dict = build_report(store, clusters, overview, work_dir, config)
        report_md = out / "report.md"
        report_md.write_text(md_text, encoding="utf-8")
        written.append(str(report_md))
        report_json = out / "report.json"
        _atomic_json(report_json, report_dict)
        written.append(str(report_json))
    except Exception as e:
        _warn(f"report: {e}")

    # ── call-graph diagram ────────────────────────────────────────────────────
    try:
        from revvy.out.diagram import build_dot, render_svg, build_mermaid_overview
        dot_src = build_dot(store, clusters, config)
        dot_file = out / "callgraph.dot"
        dot_file.write_text(dot_src, encoding="utf-8")
        written.append(str(dot_file))

        svg_engine = config.get("output", {}).get("svg_engine", "auto")
        if svg_engine != "mermaid" and shutil.which("dot"):
            svg_path = out / "callgraph.svg"
            if render_svg(dot_src, str(svg_path)):
                written.append(str(svg_path))
        else:
            mmd = build_mermaid_overview(clusters, store)
            mmd_file = out / "callgraph.mmd"
            mmd_file.write_text(mmd, encoding="utf-8")
            written.append(str(mmd_file))
    except Exception as e:
        _warn(f"diagram: {e}")

    # ── rewritten C ──────────────────────────────────────────────────────────
    if config.get("output", {}).get("rewrite", True):
        try:
            rewrite_dir = out / "rewrite"
            rewrite_dir.mkdir(exist_ok=True)
            funcs = store.functions()
            noise = store.noise()
            from revvy.names.swap import swap_names
            for fn in funcs:
                addr = fn["addr"]
                if addr in noise:
                    continue
                full = store.function(addr)
                if not full:
                    continue
                decomp = full.get("decomp", "")
                if not decomp:
                    continue
                renamed = swap_names(decomp, store)
                note = store.note(addr)
                name = (note.get("name_guess") if note else None) or fn.get("name", addr)
                fname_safe = "".join(c if c.isalnum() or c in "_-" else "_" for c in name)
                c_file = rewrite_dir / f"{addr}_{fname_safe}.c"
                c_file.write_text(renamed, encoding="utf-8")
            written.append(str(rewrite_dir))
        except Exception as e:
            _warn(f"rewrite: {e}")

    # ── index.json ───────────────────────────────────────────────────────────
    try:
        meta = store.meta()
        funcs = store.functions()
        noise = store.noise()
        notes_summary = []
        for fn in funcs:
            addr = fn["addr"]
            if addr in noise:
                continue
            note = store.note(addr)
            if note:
                notes_summary.append({
                    "addr": addr,
                    "name": note.get("name_guess") or fn.get("name", addr),
                    "status": note.get("status", "?"),
                    "summary": (note.get("summary", ""))[:120],
                    "tags": note.get("tags", []),
                })

        index = {
            "revvy_version": meta.get("revvy_version", "0.1.0"),
            "binary": meta.get("binary", {}),
            "overview": {
                "purpose": overview.get("purpose", ""),
                "summary": overview.get("summary", "")[:300],
            },
            "stats": {
                "functions_total": len(funcs),
                "functions_noise": len(noise),
                "functions_analysed": len(notes_summary),
                "verified": sum(1 for n in notes_summary if n["status"] == "verified"),
                "partial": sum(1 for n in notes_summary if n["status"] == "partial"),
                "unverified": sum(1 for n in notes_summary if n["status"] == "unverified"),
                "error": sum(1 for n in notes_summary if n["status"] == "error"),
            },
            "functions": notes_summary,
            "files": [str(Path(p).relative_to(out)) for p in written if Path(p).exists()],
        }
        idx_file = out / "index.json"
        _atomic_json(idx_file, index)
        written.append(str(idx_file))
    except Exception as e:
        _warn(f"index: {e}")

    return written


def _atomic_json(path: Path, obj):
    import tempfile
    with tempfile.NamedTemporaryFile(
        mode="w", dir=path.parent, delete=False, suffix=".tmp", encoding="utf-8"
    ) as f:
        json.dump(obj, f, indent=2)
        tmp = f.name
    os.replace(tmp, path)


def _warn(msg: str):
    import sys
    print(f"revvy: output warning: {msg}", file=sys.stderr)
