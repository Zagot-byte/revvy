#!/usr/bin/env python3
"""Driver: wires pipeline stages."""
import json
import sys
from pathlib import Path
from revvy.ingest.gate import identify
from revvy.facts.store import FileStore

def run(binary_path: str, out_dir: str, config: dict):
    """Minimal pipeline: gate → store setup."""
    binary_path = Path(binary_path)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Magic gate
    data = binary_path.read_bytes()
    fmt = identify(data[:4096])

    print(f"[gate] {binary_path.name}: {fmt}")

    # 2. Create fact store
    fn_dir = out_dir / "fn"
    fn_dir.mkdir(exist_ok=True)

    # 3. Write a minimal meta.json
    meta = {
        "binary": str(binary_path),
        "format": fmt,
        "revvy_version": "0.1.0"
    }

    (out_dir / "meta.json").write_text(json.dumps(meta, indent=2))

    # 4. Stub functions.json and callgraph.json
    (out_dir / "functions.json").write_text("[]")
    (out_dir / "callgraph.json").write_text("[]")

    print(f"[setup] created fact store at {out_dir}")

    return 0

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python -m revvy.driver <binary> [<out_dir>]", file=sys.stderr)
        sys.exit(2)

    binary = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else "revvy-out"

    sys.exit(run(binary, out, {}))
