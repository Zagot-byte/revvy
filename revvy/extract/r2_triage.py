#!/usr/bin/env python3
"""r2 triage: fast header-level metadata extraction (no deep analysis).

Runs r2 JSON commands once against a binary and writes triage.json.
No -aaa — analysis is Ghidra's job.
"""
import json
import os
import subprocess
import sys
from pathlib import Path


def _run_r2(binary_path: str, r2_bin: str) -> str:
    """Run r2 with all triage commands, return raw stdout."""
    cmd = [
        r2_bin, "-2", "-q",
        "-e", "bin.relocs.apply=true",
        "-e", "scr.color=0",
        "-c", "ij; iSj; iij; iEj; iej; izj; iIj",
        binary_path,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    # r2 may exit non-zero but still produce valid output
    return result.stdout


def _run_r2_entropy(binary_path: str, r2_bin: str) -> list[float]:
    """Run iSj entropy separately — returns list of entropy values by section index."""
    cmd = [r2_bin, "-2", "-q", "-e", "scr.color=0", "-c", "iSj entropy", binary_path]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        # output may be an array or nothing
        for line in result.stdout.strip().splitlines():
            try:
                obj = json.loads(line)
                if isinstance(obj, list):
                    return [float(s.get("entropy", 0.0)) for s in obj]
            except (json.JSONDecodeError, TypeError, ValueError):
                continue
    except Exception:
        pass
    return []


def _get_r2_version(r2_bin: str) -> str:
    try:
        r = subprocess.run([r2_bin, "-v"], capture_output=True, text=True, timeout=10)
        first = r.stdout.strip().split("\n")[0]
        # "radare2 6.2.2 ..."
        parts = first.split()
        return parts[1] if len(parts) >= 2 else first
    except Exception:
        return "unknown"


def _hex(v) -> str:
    """Format an integer as 0x... hex string."""
    if isinstance(v, int):
        return hex(v)
    return str(v)


def _parse_r2_output(stdout: str) -> dict:
    """
    Parse r2 multi-line JSON output.
    r2 -c 'ij; iSj; iij; iEj; iej; izj; iIj' emits one JSON object/array per command.
    Some commands emit {} even when empty; we accumulate all parseable JSON objects.
    """
    parsed = []
    buf = ""
    depth = 0
    for ch in stdout:
        if ch in "{[":
            depth += 1
        if depth > 0:
            buf += ch
        if ch in "]}":
            depth -= 1
            if depth == 0 and buf.strip():
                try:
                    parsed.append(json.loads(buf))
                except json.JSONDecodeError:
                    pass
                buf = ""

    result = {
        "bin": {},
        "sections": [],
        "imports": [],
        "exports": [],
        "entries": [],
        "strings": [],
        "libs": [],
        "baddr": "0x0",
    }

    for obj in parsed:
        if isinstance(obj, dict):
            # ij → {bin: {...}}
            if "bin" in obj and isinstance(obj["bin"], dict):
                b = obj["bin"]
                result["bin"] = {
                    "arch": b.get("arch", ""),
                    "bits": b.get("bits", 0),
                    "os": b.get("os", ""),
                    "class": b.get("class", ""),
                    "pic": b.get("pic", False),
                    "stripped": b.get("stripped", False),
                    "static": b.get("static", False),
                    "canary": b.get("canary", False),
                    "nx": b.get("nx", False),
                    "lang": b.get("lang", ""),
                    "compiler": b.get("compiler", ""),
                }
                result["libs"] = b.get("libs", [])
                baddr = b.get("baddr", 0)
                result["baddr"] = _hex(baddr) if isinstance(baddr, int) else str(baddr)
            # iIj → {core: {...}, bin: {...}}  (alternative bin info)
            elif "core" in obj and "bin" in obj and not result["bin"]:
                b = obj["bin"]
                result["bin"] = {
                    "arch": b.get("arch", ""),
                    "bits": b.get("bits", 0),
                    "os": b.get("os", ""),
                    "class": b.get("class", ""),
                    "pic": b.get("pic", False),
                    "stripped": b.get("stripped", False),
                    "static": b.get("static", False),
                    "canary": b.get("canary", False),
                    "nx": b.get("nx", False),
                    "lang": b.get("lang", ""),
                    "compiler": b.get("compiler", ""),
                }

        elif isinstance(obj, list):
            if not obj:
                continue
            first = obj[0]
            if not isinstance(first, dict):
                continue

            keys = set(first.keys())

            # iSj → [{name, vaddr, size, perm, ...}]
            # Identified by having name + perm + vaddr + size but NOT is_imported/bind
            if "name" in keys and "perm" in keys and "vaddr" in keys and "size" in keys \
                    and "is_imported" not in keys and "bind" not in keys:
                result["sections"] = [
                    {
                        "name": s.get("name", ""),
                        "vaddr": _hex(s["vaddr"]) if isinstance(s.get("vaddr"), int) else str(s.get("vaddr", "0x0")),
                        "size": s.get("size", s.get("vsize", 0)),
                        "perm": s.get("perm", ""),
                        "entropy": round(float(s.get("entropy", 0.0)), 2),
                    }
                    for s in obj
                ]

            # iij → [{name, plt, bind, ...}] — imports have 'bind' or explicit 'plt' key
            elif "name" in keys and ("bind" in keys or "plt" in keys) and "is_imported" not in keys:
                result["imports"] = [
                    {
                        "name": i.get("name", ""),
                        "lib": i.get("lib", ""),
                        "plt": _hex(i["plt"]) if isinstance(i.get("plt"), int) else str(i.get("plt", "")),
                    }
                    for i in obj
                    if i.get("type") in ("FUNC", "OBJECT", None, "")
                       or i.get("bind") in ("GLOBAL", "WEAK", "")
                ]

            # iEj → [{name, vaddr, is_imported, ...}] — exports have 'is_imported' key
            elif "name" in keys and "vaddr" in keys and "is_imported" in keys:
                result["exports"] = [
                    {
                        "name": e.get("realname") or e.get("name", ""),
                        "vaddr": _hex(e["vaddr"]) if isinstance(e.get("vaddr"), int) else str(e.get("vaddr", "0x0")),
                        "type": e.get("type", "FUNC"),
                    }
                    for e in obj
                    if not e.get("is_imported") and e.get("type") == "FUNC"
                ]

            # iej → [{vaddr, baddr, paddr, ...}] — entries have 'baddr' key
            elif "vaddr" in keys and "baddr" in keys:
                result["entries"] = [
                    {
                        "vaddr": _hex(e["vaddr"]) if isinstance(e.get("vaddr"), int) else str(e.get("vaddr", "0x0")),
                        "type": e.get("type", "program"),
                    }
                    for e in obj
                ]

            # izj → [{vaddr, string, section, ...}] — strings have 'string' key
            elif "string" in keys or ("vaddr" in keys and "section" in keys and "length" in keys):
                result["strings"] = [
                    {
                        "vaddr": _hex(s["vaddr"]) if isinstance(s.get("vaddr"), int) else str(s.get("vaddr", "0x0")),
                        "value": s.get("string", s.get("value", "")),
                        "section": s.get("section", ""),
                        "type": s.get("type", "ascii"),
                    }
                    for s in obj
                    if s.get("string") or s.get("value")
                ]

    return result


def triage(binary_path: str, config: dict, work_dir: str | None = None) -> dict:
    """
    Run r2 triage on binary_path. If work_dir is given, write triage.json there.
    Returns the triage dict. On failure returns {"error": ...}.
    """
    r2_bin = config.get("extract", {}).get("r2_bin", "r2")

    try:
        r2_ver = _get_r2_version(r2_bin)
        stdout = _run_r2(binary_path, r2_bin)
        entropy_list = _run_r2_entropy(binary_path, r2_bin)
    except FileNotFoundError:
        return {"error": f"r2 not found: {r2_bin}"}
    except subprocess.TimeoutExpired:
        return {"error": "r2 triage timeout"}
    except Exception as e:
        return {"error": f"r2 triage failed: {e}"}

    if not stdout.strip():
        return {"error": "r2 produced no output"}

    result = _parse_r2_output(stdout)
    result["r2_version"] = r2_ver
    # Backfill entropy from second pass
    if entropy_list and result.get("sections"):
        for i, sec in enumerate(result["sections"]):
            if i < len(entropy_list) and sec.get("entropy", 0.0) == 0.0:
                sec["entropy"] = round(entropy_list[i], 2)

    if work_dir:
        out = Path(work_dir) / "triage.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(out, json.dumps(result, indent=2))

    return result


def _atomic_write(path: Path, content: str) -> None:
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False, suffix=".tmp") as f:
        f.write(content)
        tmp = f.name
    os.replace(tmp, path)


def main():
    if len(sys.argv) < 2:
        print("Usage: python -m revvy.extract.r2_triage <binary> [<work_dir>]", file=sys.stderr)
        sys.exit(2)
    result = triage(sys.argv[1], {}, sys.argv[2] if len(sys.argv) > 2 else None)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
