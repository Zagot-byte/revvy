#!/usr/bin/env python3
"""Invoke Ghidra analyzeHeadless to dump binary facts via GhidraDump.java."""
import json
import os
import subprocess
import sys
from pathlib import Path


def _find_ghidra(config: dict) -> Path | None:
    """Discover Ghidra install dir. Returns Path to ghidra root or None."""
    # 1. Explicit config
    cfg_dir = config.get("extract", {}).get("ghidra_dir", "")
    if cfg_dir:
        p = Path(cfg_dir)
        if _is_ghidra(p):
            return p

    # 2. Env var
    env_dir = os.environ.get("GHIDRA_INSTALL_DIR", "")
    if env_dir:
        p = Path(env_dir)
        if _is_ghidra(p):
            return p

    # 3. analyzeHeadless on PATH
    try:
        r = subprocess.run(["which", "analyzeHeadless"], capture_output=True, text=True)
        if r.returncode == 0:
            # symlink → resolve → parent parent
            script = Path(r.stdout.strip()).resolve()
            candidate = script.parent.parent
            if _is_ghidra(candidate):
                return candidate
    except Exception:
        pass

    # 4. Common install locations
    candidates = [
        Path("/opt/ghidra"),
        *sorted(Path("/opt").glob("ghidra*"), reverse=True),
        *sorted(Path("/usr/share").glob("ghidra*"), reverse=True),
        *sorted(Path.home().glob(".local/share/revvy/tools/ghidra_*"), reverse=True),
        *sorted(Path("/opt/homebrew/Caskroom/ghidra").glob("*/*"), reverse=True),
    ]
    for p in candidates:
        if _is_ghidra(p):
            return p

    return None


def _is_ghidra(p: Path) -> bool:
    return (p / "support" / "analyzeHeadless").exists()


def run(binary_path: str, work_dir: str, config: dict) -> dict:
    """
    Run Ghidra headless analysis on binary_path, dump facts to work_dir/ghidra_raw/.
    Returns {"ghidra_raw": str_path} on success or {"error": str}.
    """
    binary_path = Path(binary_path).resolve()
    work_dir = Path(work_dir)

    ghidra_root = _find_ghidra(config)
    if ghidra_root is None:
        return {"error": "Ghidra not found. Set GHIDRA_INSTALL_DIR or install via install.sh"}

    analyze_headless = ghidra_root / "support" / "analyzeHeadless"

    # Dirs
    ghidra_proj = work_dir / "ghidra"
    ghidra_raw = work_dir / "ghidra_raw"
    ghidra_proj.mkdir(parents=True, exist_ok=True)
    ghidra_raw.mkdir(parents=True, exist_ok=True)

    # Path to our Java scripts
    pkg_dir = Path(__file__).parent
    script_path = pkg_dir / "java"

    timeout_s = config.get("extract", {}).get("analysis_timeout_s", 1800)
    jvm_max_mem = config.get("extract", {}).get("jvm_max_mem", "")

    env = dict(os.environ)
    env["JAVA_TOOL_OPTIONS"] = "-Djava.awt.headless=true"
    if jvm_max_mem:
        env["MAXMEM"] = jvm_max_mem

    cmd = [
        str(analyze_headless),
        str(ghidra_proj), "revvy",
        "-import", str(binary_path),
        "-overwrite",
        "-scriptPath", str(script_path),
        "-postScript", "GhidraDump.java", str(ghidra_raw),
        "-analysisTimeoutPerFile", str(timeout_s),
        "-log", str(ghidra_proj / "analyze.log"),
        "-scriptlog", str(ghidra_proj / "script.log"),
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_s + 60,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return {"error": f"Ghidra analysis timed out after {timeout_s}s"}
    except Exception as e:
        return {"error": f"Ghidra failed to launch: {e}"}

    # Check completion marker
    done_path = ghidra_raw / "done.json"
    if not done_path.exists():
        # Try to extract a useful error message
        log_path = ghidra_proj / "script.log"
        hint = ""
        if log_path.exists():
            lines = log_path.read_text(errors="replace").strip().splitlines()
            hint = " | ".join(lines[-5:]) if lines else ""
        return {
            "error": f"GhidraDump did not write done.json. returncode={result.returncode}. {hint}"
        }

    try:
        done = json.loads(done_path.read_text())
        if not done.get("ok"):
            return {"error": f"GhidraDump reported failure: {done}"}
    except Exception as e:
        return {"error": f"done.json parse error: {e}"}

    return {"ghidra_raw": str(ghidra_raw), "functions": done.get("functions", 0)}


def main():
    if len(sys.argv) < 3:
        print("Usage: python -m revvy.extract.ghidra_run <binary> <work_dir>", file=sys.stderr)
        sys.exit(2)
    result = run(sys.argv[1], sys.argv[2], {})
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
