#!/usr/bin/env python3
"""Noise filter: mark functions not worth model time.

Writes noise.json: {addr: {"skip": reason, "detail": str}}.
See docs/4-agent.md for rule definitions.
"""
import fnmatch
import json
import os
import re
import sys
import tempfile
from pathlib import Path

# ── Rule data ────────────────────────────────────────────────────────────────

CRT_NAMES: frozenset[str] = frozenset({
    "_start", "_init", "_fini", "frame_dummy", "register_tm_clones",
    "deregister_tm_clones", "__do_global_dtors_aux", "__libc_csu_init",
    "__libc_csu_fini", "_dl_relocate_static_pie", "__stack_chk_fail",
    "__stack_chk_fail_local", "__fortify_fail", "mainCRTStartup",
    "WinMainCRTStartup", "_DllMainCRTStartup", "pre_c_init",
    "__tmainCRTStartup",
})

CRT_PREFIXES: tuple[str, ...] = (
    "__x86.get_pc_thunk.",
    "__scrt_",
    "_RTC_",
    "__mingw_",
    "_GLOBAL__sub_I_",
    "__security_init_cookie",
    "__security_check_cookie",
    "__report_gsfailure",
    "__chkstk",
    "_alloca_probe",
)

PLT_SECTIONS: frozenset[str] = frozenset({
    ".plt", ".plt.sec", ".plt.got", "__stubs", "__auth_stubs",
})

LIBRARY_PREFIXES: tuple[str, ...] = (
    "std::", "__gnu_cxx::", "__cxxabiv1::", "boost::",
    "core::", "alloc::", "__std::",
)


# ── Skip-rule evaluation ──────────────────────────────────────────────────────

def _in_plt_section(fn: dict, sections: list[dict]) -> bool:
    """Check if function's entry address falls in a PLT section."""
    try:
        addr = int(fn.get("addr", "0x0"), 16)
    except (ValueError, TypeError):
        return False
    for sec in sections:
        if sec.get("name", "") not in PLT_SECTIONS:
            continue
        try:
            start = int(sec.get("vaddr", "0x0"), 16)
            size = int(sec.get("size", 0))
            if start <= addr < start + size:
                return True
        except (ValueError, TypeError):
            continue
    return False


def _is_crt(name: str) -> bool:
    if name in CRT_NAMES:
        return True
    for pfx in CRT_PREFIXES:
        if name.startswith(pfx):
            return True
    return False


def _is_library_name(name: str) -> bool:
    for pfx in LIBRARY_PREFIXES:
        if name.startswith(pfx):
            return True
    return False


def skip_reason(fn: dict, sections: list[dict]) -> tuple[str, str] | None:
    """
    Return (reason, detail) if the function should be skipped, else None.
    Rules applied in first-match order per docs/4-agent.md.
    """
    name = fn.get("name", "")
    addr = fn.get("addr", "")

    # 1. External
    if fn.get("is_external"):
        return ("external", f"external symbol {name}")

    # 2. PLT / thunk
    if fn.get("is_thunk"):
        tgt = fn.get("thunk_target") or ""
        return ("plt", f"thunk → {tgt}")
    if _in_plt_section(fn, sections):
        return ("plt", f"in PLT section")
    if name.endswith("@plt"):
        return ("plt", f"PLT stub {name}")

    # 3. CRT / boilerplate
    if _is_crt(name):
        return ("crt", f"CRT/runtime boilerplate: {name}")

    # 4. Library (FID match or namespace)
    if fn.get("is_library"):
        match = fn.get("library_match") or ""
        return ("library", f"library FID match: {match or name}")
    if _is_library_name(name):
        return ("library", f"library namespace: {name}")

    # 5. Tiny import wrapper (≤3 instructions, no calls, no strings)
    if (fn.get("n_instructions", 0) <= 3
            and not fn.get("calls")
            and not fn.get("string_refs")):
        return ("tiny-import", f"≤3 instructions, no calls or strings")

    return None


# ── Public API ────────────────────────────────────────────────────────────────

def apply_noise_rules(
    functions: list[dict],
    sections: list[dict],
) -> dict[str, dict]:
    """
    Apply all skip rules to functions.
    Returns {addr: {"skip": reason, "detail": str}}.
    """
    noise: dict[str, dict] = {}
    for fn in functions:
        result = skip_reason(fn, sections)
        if result:
            reason, detail = result
            noise[fn["addr"]] = {"skip": reason, "detail": detail}
    return noise


def compute_and_write(work_dir: str, config: dict) -> dict[str, dict]:
    """
    Load functions.json and triage.json from work_dir, compute noise.json, write it.
    Returns the noise dict.
    """
    work = Path(work_dir)

    funcs_path = work / "functions.json"
    if not funcs_path.exists():
        return {}
    functions = json.loads(funcs_path.read_text())

    # Load fn/<addr>.json to get call/string info for tiny-import rule
    fn_dir = work / "fn"
    if fn_dir.exists():
        enriched = []
        for fn in functions:
            addr = fn.get("addr", "")
            fn_path = fn_dir / f"{addr}.json"
            if fn_path.exists():
                full = json.loads(fn_path.read_text())
                # merge lightweight index fields into full dict
                enriched.append(full)
            else:
                enriched.append(fn)
        functions = enriched

    # Sections from triage
    triage_path = work / "triage.json"
    sections = []
    if triage_path.exists():
        triage = json.loads(triage_path.read_text())
        sections = triage.get("sections", [])

    noise = apply_noise_rules(functions, sections)

    # Atomic write
    out = work / "noise.json"
    with tempfile.NamedTemporaryFile(
        mode="w", dir=work, delete=False, suffix=".tmp", encoding="utf-8"
    ) as f:
        json.dump(noise, f, indent=2)
        tmp = f.name
    os.replace(tmp, out)

    return noise


def main():
    if len(sys.argv) < 2:
        print("Usage: python -m revvy.facts.noise <work_dir>", file=sys.stderr)
        sys.exit(2)
    noise = compute_and_write(sys.argv[1], {})
    print(json.dumps(noise, indent=2))


if __name__ == "__main__":
    main()
