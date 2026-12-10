#!/usr/bin/env python3
"""r2 triage: fast header-level metadata extraction (no deep analysis)."""
import json
import subprocess
import sys
from pathlib import Path

def triage(binary_path: str, config: dict) -> dict:
    """
    Run r2 JSON commands to get triage facts.
    Returns parsed {r2_version, baddr, bin, sections, imports, exports, entries, strings, libs}.
    See docs/3-facts.md for schema.
    """
    r2_bin = config.get("extract", {}).get("r2_bin", "r2")

    try:
        # Run r2 with JSON commands, no analysis (no -aaa)
        cmd = [
            r2_bin, "-2", "-q",
            "-e", "bin.relocs.apply=true",
            "-e", "scr.color=0",
            "-c", "ij; iSj; iij; iEj; iej; izj; iIj",
            binary_path
        ]

        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode != 0:
            return {"error": f"r2 failed: {result.stderr[:200]}"}

        # Parse each line of output as JSON
        lines = result.stdout.strip().split("\n")
        parsed = {}

        for line in lines:
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                # Determine which command produced this
                if "version" in obj:
                    parsed["r2_version"] = obj.get("version")
                elif "bin" in obj:
                    parsed.update(obj)  # ij output has everything
                elif "sections" in obj:
                    parsed["sections"] = obj["sections"]
                elif "functions" in obj:
                    parsed["imports"] = obj.get("symbols", [])
                # Add more as needed
            except json.JSONDecodeError:
                pass

        # Fallback structure if incomplete
        if not parsed:
            parsed = {"error": "No valid JSON from r2"}

        return parsed

    except FileNotFoundError:
        return {"error": f"r2 not found at {r2_bin}"}
    except subprocess.TimeoutExpired:
        return {"error": "r2 triage timeout"}
    except Exception as e:
        return {"error": f"r2 triage error: {e}"}

def main():
    """CLI stub."""
    if len(sys.argv) < 2:
        print("Usage: revvy triage <binary>", file=sys.stderr)
        sys.exit(2)

    result = triage(sys.argv[1], {})
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
