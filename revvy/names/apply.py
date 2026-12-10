#!/usr/bin/env python3
"""Ghidra write-back (option B): apply verified names via GhidraApply.java.

Finds all notes with status=verified or status=partial and name_guess set,
writes a JSON rename map, then runs analyzeHeadless with GhidraApply.java.
See docs/7-output.md Ghidra write-back section.
"""
from __future__ import annotations
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_NAME = "GhidraApply.java"


def build_rename_map(store) -> dict[str, str]:
    """
    Return {canonical_addr: new_name} for all verified/partial notes.
    Only includes entries where name_guess != existing Ghidra name.
    """
    rename_map: dict[str, str] = {}
    funcs = {f["addr"]: f for f in store.functions()}

    for addr in funcs:
        note = store.note(addr)
        if not note:
            continue
        status = note.get("status", "")
        if status not in ("verified", "partial"):
            continue
        new_name = note.get("name_guess", "").strip()
        if not new_name:
            continue
        fn = funcs[addr]
        existing = fn.get("name", "")
        if new_name == existing:
            continue  # Already named
        # Skip auto-generated FUN_ names from model (they're just confusing)
        if new_name.startswith("FUN_") or new_name.startswith("fun_"):
            continue
        rename_map[addr] = new_name

    return rename_map


def _find_ghidra(config: dict) -> str | None:
    """Find analyzeHeadless binary (same logic as ghidra_run.py)."""
    import shutil
    configured = config.get("extract", {}).get("ghidra_dir", "")
    env_dir = os.environ.get("GHIDRA_INSTALL_DIR", "")

    candidates = []
    if configured:
        candidates.append(Path(configured))
    if env_dir:
        candidates.append(Path(env_dir))

    for base in candidates:
        ah = base / "support" / "analyzeHeadless"
        if ah.exists():
            return str(ah)

    if shutil.which("analyzeHeadless"):
        return "analyzeHeadless"

    for pattern in ["/opt/ghidra", "/opt/ghidra*", "/usr/share/ghidra*"]:
        from glob import glob
        for p in sorted(glob(pattern), reverse=True):
            ah = Path(p) / "support" / "analyzeHeadless"
            if ah.exists():
                return str(ah)

    return None


def apply_names(store, work_dir: str, config: dict) -> dict:
    """
    Write verified names back into the Ghidra project.
    Returns {"ok": bool, "renamed": int, "skipped": int, "error": str|None}.
    """
    rename_map = build_rename_map(store)

    if not rename_map:
        return {"ok": True, "renamed": 0, "skipped": 0, "error": None}

    work = Path(work_dir)
    ghidra_project = work / "ghidra_project"
    if not ghidra_project.exists():
        return {
            "ok": False,
            "renamed": 0,
            "skipped": len(rename_map),
            "error": "No ghidra_project/ directory; run extraction first",
        }

    # Write rename map JSON for the script to consume
    renames_path = work / "renames.json"
    with open(renames_path, "w") as f:
        json.dump(rename_map, f, indent=2)

    # Find the apply script
    script_dir = Path(__file__).parent.parent / "extract" / "java"
    apply_script = script_dir / SCRIPT_NAME
    if not apply_script.exists():
        return {
            "ok": False,
            "renamed": 0,
            "skipped": len(rename_map),
            "error": f"GhidraApply.java not found at {apply_script}",
        }

    analyze_headless = _find_ghidra(config)
    if not analyze_headless:
        return {
            "ok": False,
            "renamed": 0,
            "skipped": len(rename_map),
            "error": "Ghidra not found; set [extract] ghidra_dir in config",
        }

    # Read binary name from meta
    meta = store.meta()
    binary_name = meta.get("binary", {})
    if isinstance(binary_name, dict):
        binary_name = binary_name.get("name", "unknown")

    timeout = config.get("extract", {}).get("analysis_timeout_s", 1800)
    env = dict(os.environ)
    env["JAVA_TOOL_OPTIONS"] = "-Djava.awt.headless=true"

    cmd = [
        analyze_headless,
        str(ghidra_project),
        binary_name,
        "-noanalysis",
        "-process", "*",
        "-scriptPath", str(script_dir),
        "-postScript", SCRIPT_NAME,
        str(renames_path),
        str(work),
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        if result.returncode != 0:
            return {
                "ok": False,
                "renamed": 0,
                "skipped": len(rename_map),
                "error": f"GhidraApply failed (rc={result.returncode}): {result.stderr[:500]}",
            }
    except subprocess.TimeoutExpired:
        return {"ok": False, "renamed": 0, "skipped": len(rename_map), "error": "Ghidra apply timed out"}
    except Exception as e:
        return {"ok": False, "renamed": 0, "skipped": len(rename_map), "error": str(e)}

    # Check for apply_done.json written by the script
    done_path = work / "apply_done.json"
    if done_path.exists():
        try:
            done = json.loads(done_path.read_text())
            return {
                "ok": done.get("ok", False),
                "renamed": done.get("renamed", 0),
                "skipped": done.get("skipped", 0),
                "error": done.get("error"),
            }
        except Exception:
            pass

    return {"ok": True, "renamed": len(rename_map), "skipped": 0, "error": None}


def main():
    if len(sys.argv) < 2:
        print("Usage: python -m revvy.names.apply <work_dir>", file=sys.stderr)
        sys.exit(2)
    from revvy.facts.store import FileStore
    store = FileStore(sys.argv[1])
    result = apply_names(store, sys.argv[1], {})
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
