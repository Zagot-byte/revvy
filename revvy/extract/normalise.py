#!/usr/bin/env python3
"""Merge r2 triage + ghidra_raw → canonical fact store.

Reads ghidra_raw/ and triage.json, writes the canonical files:
  meta.json, functions.json, callgraph.json, strings.json,
  imports.json, exports.json, fn/<addr>.json
"""
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path


def _hex_norm(v) -> str:
    """Normalise an address value to 0x<lowercase hex>."""
    if isinstance(v, int):
        return hex(v)
    if isinstance(v, str):
        s = v.strip()
        if s.lower().startswith("0x"):
            s = s[2:]
        s = s.lstrip("0") or "0"
        return "0x" + s.lower()
    return "0x0"


def _rebase(addr_str: str, r2_baddr: int, ghidra_base: int) -> str:
    """Convert r2 virtual address to Ghidra canonical address."""
    try:
        v = int(addr_str, 16) if isinstance(addr_str, str) else int(addr_str)
        canon = v - r2_baddr + ghidra_base
        return hex(canon)
    except (ValueError, TypeError):
        return addr_str


def _atomic_write_json(path: Path, obj):
    """Write JSON atomically."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", dir=path.parent, delete=False, suffix=".tmp", encoding="utf-8"
    ) as f:
        json.dump(obj, f)
        tmp = f.name
    os.replace(tmp, path)


def normalise(work_dir: str, config: dict, triage: dict | None = None) -> dict:
    """
    Merge r2 triage.json + ghidra_raw/ → canonical fact store files.
    Returns {"ok": True} or {"error": ...}.
    """
    work = Path(work_dir)
    ghidra_raw = work / "ghidra_raw"
    fn_dir = work / "fn"
    fn_dir.mkdir(parents=True, exist_ok=True)

    # --- Load ghidra program.json ---
    prog_path = ghidra_raw / "program.json"
    if not prog_path.exists():
        return {"error": "ghidra_raw/program.json missing; run ghidra_run first"}
    prog = json.loads(prog_path.read_text())
    image_base = int(prog.get("image_base", "0x0"), 16)

    # --- Load r2 triage ---
    if triage is None:
        triage_path = work / "triage.json"
        triage = json.loads(triage_path.read_text()) if triage_path.exists() else {}

    r2_baddr_str = triage.get("baddr", "0x0")
    try:
        r2_baddr = int(r2_baddr_str, 16)
    except (ValueError, TypeError):
        r2_baddr = 0

    r2_bin = triage.get("bin", {})

    # --- Write meta.json ---
    meta = {
        "revvy_version": "0.1.0",
        "image_base": prog.get("image_base", "0x0"),
        "language": prog.get("language", ""),
        "compiler": prog.get("compiler", r2_bin.get("compiler", "")),
        "binary": {
            "arch": r2_bin.get("arch", ""),
            "bits": r2_bin.get("bits", 0),
            "os": r2_bin.get("os", ""),
            "pic": r2_bin.get("pic", False),
            "stripped": r2_bin.get("stripped", True),
            "static": r2_bin.get("static", False),
        },
        "security": {
            "canary": r2_bin.get("canary", False),
            "nx": r2_bin.get("nx", False),
        },
        "tools": {
            "ghidra": prog.get("ghidra_version", ""),
            "r2": triage.get("r2_version", ""),
        },
        "degraded": None,
        "warnings": [],
    }
    _atomic_write_json(work / "meta.json", meta)

    # --- Parse functions.jsonl ---
    funcs_jsonl = ghidra_raw / "functions.jsonl"
    if not funcs_jsonl.exists():
        return {"error": "ghidra_raw/functions.jsonl missing"}

    # First pass: build address lookup and callgraph
    functions_index = []  # lightweight entries for functions.json
    callgraph = []        # all edges
    func_map = {}         # addr → full dict (held in memory for cross-linking)

    with open(funcs_jsonl, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                fn = json.loads(line)
            except json.JSONDecodeError:
                continue
            if "error" in fn and "decomp" not in fn:
                # minimal error record
                continue

            addr = _hex_norm(fn.get("addr", "0x0"))
            fn["addr"] = addr  # normalise in place

            # Normalise call targets
            for call in fn.get("calls", []):
                if call.get("target"):
                    call["target"] = _hex_norm(call["target"])

            functions_index.append({
                "addr": addr,
                "name": fn.get("name", f"FUN_{addr}"),
                "name_source": fn.get("name_source", "DEFAULT"),
                "size": fn.get("size", 0),
                "n_instructions": fn.get("n_instructions", 0),
                "is_thunk": fn.get("is_thunk", False),
                "is_library": fn.get("is_library", False),
                "is_external": fn.get("is_external", False),
                "has_decomp": bool(fn.get("decomp")),
            })
            func_map[addr] = fn

            # Collect callgraph edges from this function
            for call in fn.get("calls", []):
                edge = {
                    "from": addr,
                    "to": call.get("target"),  # may be None for indirect
                    "at": _hex_norm(call.get("at", "0x0")),
                    "kind": call.get("kind", "call"),
                }
                callgraph.append(edge)

    # Build name → addr and import lookup
    name_to_addr = {f["name"]: f["addr"] for f in functions_index}

    # --- Enrich imports with thunk addresses ---
    ghidra_imports_path = ghidra_raw / "imports.json"
    ghidra_imports = []
    if ghidra_imports_path.exists():
        ghidra_imports = json.loads(ghidra_imports_path.read_text())

    # Build import name → canonical entry
    import_map = {}
    final_imports = []
    for imp in ghidra_imports:
        name = imp.get("name", "")
        entry = {
            "name": name,
            "lib": imp.get("lib", ""),
            "addr": _hex_norm(imp.get("addr", "0x0")),
            "thunks": [_hex_norm(t) for t in imp.get("thunks", [])],
        }
        import_map[name] = entry
        final_imports.append(entry)

    # Also pull r2 imports that may have PLT addresses
    for r2imp in triage.get("imports", []):
        n = r2imp.get("name", "")
        plt_raw = r2imp.get("plt", "")
        if n and n not in import_map:
            plt_canon = _rebase(plt_raw, r2_baddr, image_base) if plt_raw else ""
            entry = {
                "name": n,
                "lib": r2imp.get("lib", ""),
                "addr": plt_canon,
                "thunks": [plt_canon] if plt_canon else [],
            }
            import_map[n] = entry
            final_imports.append(entry)
        elif n and plt_raw:
            plt_canon = _rebase(plt_raw, r2_baddr, image_base)
            existing = import_map[n]
            if plt_canon and plt_canon not in existing["thunks"]:
                existing["thunks"].append(plt_canon)

    _atomic_write_json(work / "imports.json", final_imports)

    # --- Exports ---
    ghidra_exports_path = ghidra_raw / "exports.json"
    ghidra_exports = []
    if ghidra_exports_path.exists():
        ghidra_exports = json.loads(ghidra_exports_path.read_text())
    # Merge r2 exports
    r2_export_names = {e["name"] for e in ghidra_exports}
    for r2exp in triage.get("exports", []):
        if r2exp.get("name") not in r2_export_names:
            ghidra_exports.append({
                "name": r2exp.get("name", ""),
                "addr": _rebase(r2exp.get("vaddr", "0x0"), r2_baddr, image_base),
                "kind": r2exp.get("type", "FUNC"),
            })
    _atomic_write_json(work / "exports.json", ghidra_exports)

    # --- Strings ---
    ghidra_strings_path = ghidra_raw / "strings.json"
    strings = []
    if ghidra_strings_path.exists():
        raw_strings = json.loads(ghidra_strings_path.read_text())
        for s in raw_strings:
            strings.append({
                "addr": _hex_norm(s.get("addr", "0x0")),
                "value": s.get("value", ""),
                "encoding": s.get("encoding", "ascii"),
                "xrefs": [_hex_norm(x) for x in s.get("xrefs", [])],
            })
    # Merge r2 strings not already present (by addr)
    existing_str_addrs = {s["addr"] for s in strings}
    for r2s in triage.get("strings", []):
        canon = _rebase(r2s.get("vaddr", "0x0"), r2_baddr, image_base)
        if canon not in existing_str_addrs:
            strings.append({
                "addr": canon,
                "value": r2s.get("value", ""),
                "encoding": r2s.get("type", "ascii"),
                "xrefs": [],
            })
            existing_str_addrs.add(canon)
    _atomic_write_json(work / "strings.json", strings)

    # --- Build string addr lookup ---
    str_by_addr = {s["addr"]: s for s in strings}

    # --- Write functions.json ---
    _atomic_write_json(work / "functions.json", functions_index)

    # --- Write callgraph.json ---
    _atomic_write_json(work / "callgraph.json", callgraph)

    # --- Build reverse callgraph (xrefs: who calls each function) ---
    xref_map: dict[str, list[dict]] = {}
    for edge in callgraph:
        to = edge.get("to")
        if to:
            xref_map.setdefault(to, []).append({
                "at": edge["at"],
                "from": edge["from"],
                "kind": edge.get("kind", "call"),
            })

    # --- Write fn/<addr>.json ---
    for addr, fn in func_map.items():
        # Enrich callees
        callees = []
        for call in fn.get("calls", []):
            tgt = call.get("target")
            tgt_name = call.get("target_name", "")
            external = False

            if tgt and tgt in name_to_addr:
                pass  # internal
            elif tgt_name in import_map:
                external = True
                tgt = import_map[tgt_name].get("addr", tgt)

            callee_note = None  # filled later by agent
            callees.append({
                "at": call.get("at"),
                "to": tgt,
                "name": tgt_name,
                "kind": call.get("kind", "call"),
                "external": external,
            })

        # Enrich strings referenced by this function
        fn_strings = []
        for sr in fn.get("string_refs", []):
            str_addr = _hex_norm(sr.get("str_addr", "0x0"))
            at = _hex_norm(sr.get("at", "0x0"))
            value = str_by_addr.get(str_addr, {}).get("value", "")
            fn_strings.append({"at": at, "addr": str_addr, "value": value})

        # imports_used: import names called directly
        imports_used = sorted({
            c["name"] for c in callees if c["external"] and c["name"]
        })

        full = dict(fn)
        full["callees"] = callees
        full["xrefs"] = xref_map.get(addr, [])
        full["strings"] = fn_strings
        full["imports_used"] = imports_used

        _atomic_write_json(fn_dir / f"{addr}.json", full)

    return {"ok": True, "functions": len(functions_index)}


def main():
    if len(sys.argv) < 2:
        print("Usage: python -m revvy.extract.normalise <work_dir>", file=sys.stderr)
        sys.exit(2)
    result = normalise(sys.argv[1], {})
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
