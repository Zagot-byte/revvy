#!/usr/bin/env python3
"""revvy doctor: check environment, tools, and provider connectivity.

Outputs a human-readable checklist. See docs/2-usage.md doctor section.
"""
from __future__ import annotations
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


def _check(label: str, ok: bool, detail: str = "") -> dict:
    return {"name": label, "label": label, "ok": ok, "detail": detail}


def check_python() -> dict:
    v = sys.version_info
    ok = v >= (3, 12)
    return _check(f"Python ≥3.12", ok, f"found {v.major}.{v.minor}.{v.micro}")


def check_r2(config: dict) -> dict:
    r2 = config.get("extract", {}).get("r2_bin", "r2")
    if not shutil.which(r2):
        return _check("radare2", False, f"{r2!r} not found in PATH")
    try:
        r = subprocess.run([r2, "-v"], capture_output=True, text=True, timeout=10)
        ver = r.stdout.strip().split("\n")[0]
        return _check("radare2", True, ver)
    except Exception as e:
        return _check("radare2", False, str(e))


def check_ghidra(config: dict) -> dict:
    from glob import glob
    import shutil as sh

    configured = config.get("extract", {}).get("ghidra_dir", "")
    env_dir = os.environ.get("GHIDRA_INSTALL_DIR", "")

    candidates = []
    if configured:
        candidates.append(Path(configured))
    if env_dir:
        candidates.append(Path(env_dir))
    if sh.which("analyzeHeadless"):
        return _check("Ghidra analyzeHeadless", True, "found on PATH")

    for base in candidates:
        ah = base / "support" / "analyzeHeadless"
        if ah.exists():
            return _check("Ghidra analyzeHeadless", True, str(ah))

    for pattern in ["/opt/ghidra", "/opt/ghidra*", "/usr/share/ghidra*"]:
        for p in sorted(glob(pattern), reverse=True):
            ah = Path(p) / "support" / "analyzeHeadless"
            if ah.exists():
                return _check("Ghidra analyzeHeadless", True, str(ah))

    return _check("Ghidra analyzeHeadless", False,
                  "not found; set [extract] ghidra_dir or GHIDRA_INSTALL_DIR")


def check_java() -> dict:
    if not shutil.which("java"):
        return _check("Java", False, "java not found in PATH")
    try:
        r = subprocess.run(["java", "-version"], capture_output=True, text=True, timeout=10)
        ver = (r.stderr or r.stdout).strip().split("\n")[0]
        return _check("Java", True, ver)
    except Exception as e:
        return _check("Java", False, str(e))


def check_upx(config: dict) -> dict:
    upx = config.get("ingest", {}).get("upx_bin", "upx")
    found = bool(shutil.which(upx))
    return _check("UPX (optional)", found,
                  "found" if found else "not found (packed binaries won't be unpacked)")


def check_graphviz() -> dict:
    found = bool(shutil.which("dot"))
    return _check("Graphviz dot (optional)", found,
                  "found" if found else "not found (SVG diagrams will use Mermaid)")


def check_ollama(config: dict) -> dict:
    if config.get("llm", {}).get("provider") != "ollama":
        return _check("Ollama (not configured)", True, "skipped")
    host = config.get("llm", {}).get("ollama", {}).get("host", "http://localhost:11434")
    try:
        import urllib.request
        req = urllib.request.Request(f"{host}/api/tags", headers={"User-Agent": "revvy/doctor"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read())
        models = [m["name"] for m in data.get("models", [])]
        model = config.get("llm", {}).get("model", "")
        model_found = any(m.startswith(model) for m in models) if model else True
        ok = model_found
        detail = f"{len(models)} model(s) available"
        if model and not model_found:
            detail += f"; {model!r} NOT found — run: ollama pull {model}"
        return _check("Ollama", ok, detail)
    except Exception as e:
        return _check("Ollama", False, f"cannot reach {host}: {e}")


def check_anthropic_api(config: dict) -> dict:
    if config.get("llm", {}).get("provider") != "anthropic":
        return _check("Anthropic API (not configured)", True, "skipped")
    env_key = config.get("llm", {}).get("anthropic", {}).get("api_key_env", "ANTHROPIC_API_KEY")
    key = os.environ.get(env_key, "")
    if not key:
        return _check("Anthropic API key", False, f"${env_key} not set")
    return _check("Anthropic API key", True, f"${env_key} is set")


def check_openai_api(config: dict) -> dict:
    provider = config.get("llm", {}).get("provider", "")
    if provider not in ("openai", "openai_compat"):
        return _check("OpenAI-compat API (not configured)", True, "skipped")
    env_key = config.get("llm", {}).get("openai", {}).get("api_key_env", "OPENAI_API_KEY")
    key = os.environ.get(env_key, "")
    if not key:
        return _check("OpenAI API key", False, f"${env_key} not set")
    return _check("OpenAI API key", True, f"${env_key} is set")


def run_checks(config: dict) -> list[dict]:
    checks = [
        check_python(),
        check_r2(config),
        check_ghidra(config),
        check_java(),
        check_upx(config),
        check_graphviz(),
        check_ollama(config),
        check_anthropic_api(config),
        check_openai_api(config),
    ]
    return checks


def print_report(checks: list[dict], *, color: bool = True) -> None:
    ok_sym   = "\033[32m✓\033[0m" if color else "OK "
    fail_sym = "\033[31m✗\033[0m" if color else "ERR"
    skip_sym = "\033[90m·\033[0m" if color else "   "

    for c in checks:
        if "skipped" in c["detail"]:
            sym = skip_sym
        elif c["ok"]:
            sym = ok_sym
        else:
            sym = fail_sym
        label = c["label"].ljust(35)
        print(f"  {sym} {label} {c['detail']}")

    n_fail = sum(1 for c in checks if not c["ok"] and "skipped" not in c["detail"])
    if n_fail == 0:
        print("\n  All checks passed.")
    else:
        print(f"\n  {n_fail} check(s) failed — see above.")


def main():
    from revvy.config.load import load
    config = load()
    checks = run_checks(config)
    use_color = sys.stdout.isatty()
    print("revvy doctor\n")
    print_report(checks, color=use_color)
    if any(not c["ok"] and "skipped" not in c["detail"] for c in checks):
        sys.exit(1)


if __name__ == "__main__":
    main()
