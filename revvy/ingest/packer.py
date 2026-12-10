#!/usr/bin/env python3
"""Packer detection and UPX unpacking.

Runs after r2 triage; needs sections + entropy from triage.json.
The binary is NEVER executed — upx -d is a static decompressor.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

KNOWN_PACKER_SECTIONS: frozenset[str] = frozenset({
    "UPX0", "UPX1", "UPX!", ".aspack", ".MPRESS1", ".petite",
    ".nsp0", "PEC2", ".packed", ".themida", ".vmp0", ".vmp1",
})


def detect(binary_path: str, triage: dict) -> dict:
    """
    Detect if binary is packed. Returns:
      {"packed": bool, "packer": str|None, "confidence": str, "reason": str}
    """
    sections = triage.get("sections", [])
    imports = triage.get("imports", [])

    # 1. Known packer section names
    for sec in sections:
        name = sec.get("name", "").strip("\x00")
        if name in KNOWN_PACKER_SECTIONS:
            packer = "upx" if name in ("UPX0", "UPX1", "UPX!") else name.lstrip(".")
            return {
                "packed": True,
                "packer": packer,
                "confidence": "high",
                "reason": f"section name {name!r}",
            }

    # 2. High entropy on executable section + few imports
    n_imports = len(imports)
    for sec in sections:
        if "x" not in sec.get("perm", ""):
            continue
        entropy = sec.get("entropy", 0.0)
        if entropy >= 7.2 and n_imports < 10:
            return {
                "packed": True,
                "packer": "unknown",
                "confidence": "medium",
                "reason": (
                    f"executable section {sec.get('name', '?')!r} entropy={entropy:.2f} "
                    f"with only {n_imports} imports"
                ),
            }

    # 3. UPX magic string in first 1 KB after headers
    try:
        with open(binary_path, "rb") as f:
            header = f.read(4096)
        if b"UPX!" in header[64:1024]:
            return {
                "packed": True,
                "packer": "upx",
                "confidence": "high",
                "reason": "UPX! magic in first 1 KB",
            }
    except OSError:
        pass

    return {"packed": False, "packer": None, "confidence": "high", "reason": "no packer indicators"}


def try_unpack_upx(binary_path: str, work_dir: str, config: dict) -> dict:
    """
    Attempt UPX decompression. Operates on a copy; never modifies the original.
    Returns {"unpacked": path_or_None, "error": str_or_None}.
    """
    upx_bin = config.get("ingest", {}).get("upx_bin", "upx")
    if not shutil.which(upx_bin):
        return {"unpacked": None, "error": f"upx not found: {upx_bin}"}

    work = Path(work_dir)
    out_path = work / "unpacked.bin"

    # Copy binary to a temp location first
    with tempfile.NamedTemporaryFile(dir=work, delete=False, suffix=".upx_input") as tf:
        tmp_in = tf.name
        shutil.copy2(binary_path, tmp_in)

    try:
        result = subprocess.run(
            [upx_bin, "-d", "-o", str(out_path), tmp_in],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if result.returncode == 0 and out_path.exists():
            return {"unpacked": str(out_path), "error": None}
        else:
            return {
                "unpacked": None,
                "error": f"upx -d failed (rc={result.returncode}): {result.stderr[:200]}",
            }
    except subprocess.TimeoutExpired:
        return {"unpacked": None, "error": "upx -d timed out"}
    except Exception as e:
        return {"unpacked": None, "error": f"upx -d error: {e}"}
    finally:
        try:
            os.unlink(tmp_in)
        except OSError:
            pass


def process(binary_path: str, triage: dict, work_dir: str, config: dict) -> dict:
    """
    Full packer processing: detect, optionally unpack.
    Returns {packed, packer, unpacked, warnings}.
    If unpacked, the returned 'unpacked' path is what should be used for Ghidra.
    """
    info = detect(binary_path, triage)
    result = {
        "packed": info["packed"],
        "packer": info.get("packer"),
        "reason": info.get("reason", ""),
        "unpacked": None,
        "warnings": [],
    }

    if not info["packed"]:
        return result

    unpack_enabled = config.get("ingest", {}).get("unpack_packers", True)
    packer = info.get("packer", "unknown")

    if unpack_enabled and packer == "upx":
        unpack_result = try_unpack_upx(binary_path, work_dir, config)
        if unpack_result["unpacked"]:
            result["unpacked"] = unpack_result["unpacked"]
        else:
            result["warnings"].append(
                f"UPX unpack failed: {unpack_result['error']}. "
                "Analysis covers the unpacking stub only."
            )
    elif info["packed"]:
        result["warnings"].append(
            f"Binary packed with {packer!r}; revvy does not auto-unpack this format. "
            "Analysis covers the unpacking stub only."
        )

    return result


def main():
    if len(sys.argv) < 3:
        print("Usage: python -m revvy.ingest.packer <binary> <triage.json>", file=sys.stderr)
        sys.exit(2)
    triage = json.loads(Path(sys.argv[2]).read_text())
    result = detect(sys.argv[1], triage)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
