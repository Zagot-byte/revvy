#!/usr/bin/env python3
"""revvy CLI — entry point for all commands.

Usage: revvy <command> [options]

Commands:
  run      Analyse a binary or archive
  doctor   Check tool availability
  config   Config management (init / show / set)
  show     Print facts or notes from a work dir
  replay   Re-run episodes against recorded LLM responses
  apply    Apply verified names to a Ghidra project
  stage    Re-run a single pipeline stage
  clean    Remove work dirs

See docs/2-usage.md for the full reference.
"""
from __future__ import annotations
import argparse
import json
import os
import sys
from pathlib import Path


def main(argv: list | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]

    parser = argparse.ArgumentParser(
        prog="revvy",
        description="Local-model reverse-engineering agent",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Run 'revvy <command> --help' for command-specific options.",
    )
    parser.add_argument("--version", action="version", version="revvy 0.1.0")

    subs = parser.add_subparsers(dest="cmd", metavar="command")

    # ── run ───────────────────────────────────────────────────────────────────
    p_run = subs.add_parser("run", help="Analyse a binary or archive")
    p_run.add_argument("binary", help="Path to ELF/PE/Mach-O binary or archive")
    p_run.add_argument("--model", metavar="MODEL", help="Model name (overrides config)")
    p_run.add_argument("--provider", metavar="PROVIDER",
                       choices=["ollama", "openai", "openai_compat", "anthropic", "replay"],
                       help="LLM provider (overrides config)")
    p_run.add_argument("--ctx", type=int, metavar="N", help="Context size in tokens")
    p_run.add_argument("--ghidra", metavar="DIR", help="Ghidra installation directory")
    p_run.add_argument("--out", metavar="DIR", help="Output directory (default: ./revvy-out/<sha256>)")
    p_run.add_argument("--detail", choices=["low", "normal", "high"],
                       help="Analysis detail level (default: normal)")
    p_run.add_argument("--max-functions", type=int, metavar="N",
                       help="Max functions to analyse (default: 500)")
    p_run.add_argument("--hint", metavar="TEXT", help="Free-text hint to include in brief")
    p_run.add_argument("--no-ghidra", action="store_true",
                       help="Skip Ghidra, use r2-only mode")
    p_run.add_argument("--no-apply", action="store_true",
                       help="Skip writing names back to Ghidra project")
    p_run.add_argument("--no-rewrite", action="store_true",
                       help="Skip writing rewrite/ C files")
    p_run.add_argument("--config", metavar="FILE", help="Path to config.toml")
    p_run.add_argument("--json-events", action="store_true",
                       help="Print machine-readable JSON events on stdout")
    p_run.add_argument("--remote-consent", action="store_true",
                       help="Pre-accept remote provider consent prompt")

    # ── doctor ────────────────────────────────────────────────────────────────
    p_doc = subs.add_parser("doctor", help="Check tool availability and configuration")
    p_doc.add_argument("--config", metavar="FILE", help="Path to config.toml")
    p_doc.add_argument("--json", action="store_true", dest="json_out",
                       help="Output as JSON")

    # ── config ────────────────────────────────────────────────────────────────
    p_cfg = subs.add_parser("config", help="Config management")
    cfg_subs = p_cfg.add_subparsers(dest="cfg_cmd")
    cfg_subs.add_parser("init", help="Create a default config file")
    cfg_subs.add_parser("show", help="Print merged config")
    p_cfg_set = cfg_subs.add_parser("set", help="Set a config key")
    p_cfg_set.add_argument("key", help="Key in section.key form (e.g. llm.model)")
    p_cfg_set.add_argument("value", help="Value to set")

    # ── show ──────────────────────────────────────────────────────────────────
    p_show = subs.add_parser("show", help="Print facts or notes from a work dir")
    p_show.add_argument("work_dir", help="Work directory (revvy-out/<sha256>)")
    p_show.add_argument("--addr", metavar="ADDR", help="Show specific function")
    p_show.add_argument("--notes", action="store_true", help="Show all notes")
    p_show.add_argument("--json", action="store_true", dest="json_out")

    # ── replay ────────────────────────────────────────────────────────────────
    p_rep = subs.add_parser("replay",
                             help="Re-run episodes against recorded LLM responses")
    p_rep.add_argument("work_dir", help="Work directory containing trail.jsonl")
    p_rep.add_argument("--config", metavar="FILE")

    # ── apply ─────────────────────────────────────────────────────────────────
    p_app = subs.add_parser("apply",
                             help="Apply verified names to a Ghidra project")
    p_app.add_argument("work_dir", help="Work directory")
    p_app.add_argument("--config", metavar="FILE")
    p_app.add_argument("--dry-run", action="store_true",
                       help="Print what would be renamed without changing Ghidra")

    # ── stage ─────────────────────────────────────────────────────────────────
    p_stage = subs.add_parser("stage", help="Re-run a single pipeline stage")
    p_stage.add_argument("stage_name",
                         choices=["gate", "ingest", "r2", "ghidra", "normalise",
                                  "frontier", "episodes", "overview", "output"])
    p_stage.add_argument("work_dir_or_binary", help="Work dir or binary path")
    p_stage.add_argument("--config", metavar="FILE")

    # ── clean ─────────────────────────────────────────────────────────────────
    p_clean = subs.add_parser("clean", help="Remove work directories")
    p_clean.add_argument("--all", action="store_true", dest="clean_all",
                          help="Remove all work dirs in output directory")
    p_clean.add_argument("--older-than", metavar="DAYS", type=int,
                          help="Only remove dirs older than N days")
    p_clean.add_argument("--config", metavar="FILE")

    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return 0

    return _dispatch(args)


def _dispatch(args) -> int:
    from revvy.config.load import load

    cfg_file = getattr(args, "config", None)

    if args.cmd == "run":
        return _cmd_run(args, cfg_file)
    elif args.cmd == "doctor":
        return _cmd_doctor(args, cfg_file)
    elif args.cmd == "config":
        return _cmd_config(args, cfg_file)
    elif args.cmd == "show":
        return _cmd_show(args, cfg_file)
    elif args.cmd == "replay":
        return _cmd_replay(args, cfg_file)
    elif args.cmd == "apply":
        return _cmd_apply(args, cfg_file)
    elif args.cmd == "stage":
        return _cmd_stage(args, cfg_file)
    elif args.cmd == "clean":
        return _cmd_clean(args, cfg_file)
    return 0


# ── run ───────────────────────────────────────────────────────────────────────

def _cmd_run(args, cfg_file) -> int:
    from revvy.config.load import load
    from revvy.ui.progress import Progress
    from revvy.trail.log import Trail

    # Collect CLI overrides
    flags = {}
    if getattr(args, "model", None):
        flags["llm.model"] = args.model
    if getattr(args, "provider", None):
        flags["llm.provider"] = args.provider
    if getattr(args, "ctx", None):
        flags["llm.ctx"] = args.ctx
    if getattr(args, "ghidra", None):
        flags["extract.ghidra_dir"] = args.ghidra
    if getattr(args, "out", None):
        flags["output.dir"] = args.out
    if getattr(args, "detail", None):
        flags["agent.detail"] = args.detail
    if getattr(args, "max_functions", None):
        flags["agent.max_functions"] = args.max_functions
    if getattr(args, "hint", None):
        flags["agent.hint"] = args.hint
    if getattr(args, "no_ghidra", False):
        flags["extract.ghidra_dir"] = ""
    if getattr(args, "no_apply", False):
        flags["output.apply_ghidra"] = False
    if getattr(args, "no_rewrite", False):
        flags["output.rewrite"] = False
    if getattr(args, "json_events", False):
        flags["ui.json_events"] = True

    config = load(cli_flags=flags, config_file=cfg_file)

    # Remote consent check
    if config.get("llm", {}).get("provider", "ollama") not in ("ollama",):
        consent = config.get("privacy", {}).get("remote", "ask")
        if consent == "ask" and not getattr(args, "remote_consent", False):
            yn = input(
                "revvy: This run will send code to a remote provider. Continue? [y/N] "
            ).strip().lower()
            if yn not in ("y", "yes"):
                print("revvy: aborted.", file=sys.stderr)
                return 1

    binary = args.binary
    if not Path(binary).exists():
        print(f"revvy: file not found: {binary!r}", file=sys.stderr)
        return 1

    # Setup trail and progress
    import hashlib, time
    sha = _sha256(binary)
    out_dir = Path(config.get("output", {}).get("dir", "./revvy-out")) / sha
    out_dir.mkdir(parents=True, exist_ok=True)
    trail = Trail(str(out_dir))
    progress = Progress(json_events=bool(config.get("ui", {}).get("json_events", False)))

    from revvy.driver import run as _run
    return _run(binary, config, progress, trail)


# ── doctor ────────────────────────────────────────────────────────────────────

def _cmd_doctor(args, cfg_file) -> int:
    from revvy.config.load import load
    from revvy.doctor.check import run_checks

    config = load(config_file=cfg_file)
    checks = run_checks(config)

    if getattr(args, "json_out", False):
        print(json.dumps(checks, indent=2))
        return 0 if all(c["ok"] for c in checks) else 1

    print("revvy doctor\n")
    all_ok = True
    for c in checks:
        icon = "✓" if c["ok"] else "✗"
        status = "ok" if c["ok"] else "FAIL"
        print(f"  {icon}  {c['name']:30s}  {status:<6s}  {c['detail']}")
        if c.get("fix"):
            print(f"           → {c['fix']}")
        if not c["ok"]:
            all_ok = False

    print()
    if all_ok:
        print("All checks passed.")
    else:
        print("Some checks failed. See → above for fixes.")
    return 0 if all_ok else 1


# ── config ────────────────────────────────────────────────────────────────────

def _cmd_config(args, cfg_file) -> int:
    from revvy.config.load import load, _user_config_path, _defaults_path
    import tomllib

    cfg_cmd = getattr(args, "cfg_cmd", None)
    if not cfg_cmd:
        print("revvy config: use 'init', 'show', or 'set'", file=sys.stderr)
        return 1

    if cfg_cmd == "init":
        dst = _user_config_path()
        if dst.exists():
            print(f"Config already exists at {dst}", file=sys.stderr)
            return 1
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(_defaults_path().read_text())
        print(f"Created {dst}")
        return 0

    if cfg_cmd == "show":
        config = load(config_file=cfg_file)
        # Print as TOML-ish
        for section, val in config.items():
            if isinstance(val, dict):
                print(f"\n[{section}]")
                for k, v in val.items():
                    if not isinstance(v, dict):
                        print(f"{k} = {json.dumps(v)}")
            else:
                print(f"{section} = {json.dumps(val)}")
        return 0

    if cfg_cmd == "set":
        dst = _user_config_path()
        if not dst.exists():
            print("No config file. Run 'revvy config init' first.", file=sys.stderr)
            return 1
        # Simple key=value line replacement
        key = args.key  # e.g. llm.model
        value = args.value
        parts = key.split(".", 1)
        text = dst.read_text()
        # Naive approach: find section then key
        if len(parts) == 2:
            section, k = parts
            # Try to replace existing
            import re
            pattern = re.compile(
                r'(?ms)(\[' + re.escape(section) + r'\][^\[]*?)' +
                r'(^' + re.escape(k) + r'\s*=\s*)([^\n]+)',
            )
            if pattern.search(text):
                text = pattern.sub(r'\g<1>\g<2>' + json.dumps(value), text)
                dst.write_text(text)
                print(f"Set {key} = {value!r} in {dst}")
            else:
                print(f"Key '{key}' not found in {dst}. Edit it manually.", file=sys.stderr)
                return 1
        return 0

    return 1


# ── show ──────────────────────────────────────────────────────────────────────

def _cmd_show(args, cfg_file) -> int:
    from revvy.facts.store import FileStore
    store = FileStore(args.work_dir)

    if getattr(args, "addr", None):
        fn = store.function(args.addr)
        note = store.note(args.addr)
        if getattr(args, "json_out", False):
            print(json.dumps({"fn": fn, "note": note}, indent=2))
        else:
            if fn:
                print(f"Function: {fn.get('name', args.addr)} @{args.addr}")
                print(f"  Size: {fn.get('size','?')} bytes, {fn.get('n_instructions','?')} instructions")
            if note:
                print(f"  Status: {note.get('status','?')}")
                print(f"  Summary: {note.get('summary','')}")
                for c in note.get("claims", []):
                    print(f"  · {c.get('text','')}")
        return 0

    if getattr(args, "notes", False):
        frontier = store.frontier()
        order = frontier.get("order", [])
        rows = []
        for addr in order:
            note = store.note(addr)
            fn = store.function(addr)
            fname = (note.get("name") if note else None) or (fn.get("name", addr) if fn else addr)
            status = note.get("status", "?") if note else "pending"
            rows.append({"addr": addr, "name": fname, "status": status})
        if getattr(args, "json_out", False):
            print(json.dumps(rows, indent=2))
        else:
            for r in rows:
                print(f"  {r['addr']}  {r['name']:<40s}  {r['status']}")
        return 0

    # Default: show meta
    meta = store.meta()
    if getattr(args, "json_out", False):
        print(json.dumps(meta, indent=2))
    else:
        binary = meta.get("binary", {})
        name = binary.get("name", "?") if isinstance(binary, dict) else str(binary)
        fmt = meta.get("format", {})
        print(f"Binary: {name}")
        print(f"Format: {fmt.get('kind','?')} {fmt.get('bits','?')}-bit {fmt.get('machine','?')}")
        funcs = store.functions()
        print(f"Functions: {len(funcs)}")
    return 0


# ── replay ────────────────────────────────────────────────────────────────────

def _cmd_replay(args, cfg_file) -> int:
    from revvy.config.load import load
    config = load(config_file=cfg_file)
    # Set provider to replay and trail path
    trail_path = str(Path(args.work_dir) / "trail.jsonl")
    config.setdefault("llm", {})["provider"] = "replay"
    config["llm"].setdefault("replay", {})["trail"] = trail_path
    config["output"]["apply_ghidra"] = False

    from revvy.ui.progress import Progress
    from revvy.trail.log import Trail
    meta_path = Path(args.work_dir) / "meta.json"
    if not meta_path.exists():
        print(f"revvy: {args.work_dir} is not a valid work dir", file=sys.stderr)
        return 1
    meta = json.loads(meta_path.read_text())
    binary_path = meta.get("binary", {}).get("path", "")
    if not binary_path or not Path(binary_path).exists():
        print(f"revvy: original binary not found: {binary_path!r}", file=sys.stderr)
        return 1

    replay_trail = Trail(args.work_dir + ".replay")
    progress = Progress(json_events=bool(config.get("ui", {}).get("json_events", False)))
    from revvy.driver import run as _run
    return _run(binary_path, config, progress, replay_trail)


# ── apply ─────────────────────────────────────────────────────────────────────

def _cmd_apply(args, cfg_file) -> int:
    from revvy.config.load import load
    from revvy.facts.store import FileStore

    config = load(config_file=cfg_file)
    store = FileStore(args.work_dir)

    if getattr(args, "dry_run", False):
        from revvy.names.apply import build_rename_map
        renames = build_rename_map(store)
        print(f"Would rename {len(renames)} functions:")
        for addr, name in sorted(renames.items()):
            fn = store.function(addr) or {}
            print(f"  {addr}  {fn.get('name', addr)!r}  →  {name!r}")
        return 0

    from revvy.names.apply import apply_names
    from revvy.trail.log import Trail
    trail = Trail(args.work_dir)
    result = apply_names(store, args.work_dir, config)
    if result.get("ok"):
        print(f"Applied: {result['renamed']} renamed, {result['skipped']} skipped")
        return 0
    else:
        print(f"Apply error: {result.get('error', '?')}", file=sys.stderr)
        return 1


# ── stage ─────────────────────────────────────────────────────────────────────

def _cmd_stage(args, cfg_file) -> int:
    print(f"revvy stage {args.stage_name}: re-run individual stages not yet implemented", file=sys.stderr)
    return 1


# ── clean ─────────────────────────────────────────────────────────────────────

def _cmd_clean(args, cfg_file) -> int:
    from revvy.config.load import load
    import time, shutil

    config = load(config_file=cfg_file)
    out_base = Path(config.get("output", {}).get("dir", "./revvy-out"))
    if not out_base.exists():
        print(f"Nothing to clean in {out_base}")
        return 0

    older_than = getattr(args, "older_than", None)
    cutoff = time.time() - (older_than * 86400) if older_than else None

    removed = 0
    for d in out_base.iterdir():
        if not d.is_dir():
            continue
        if cutoff and d.stat().st_mtime > cutoff:
            continue
        if getattr(args, "clean_all", False) or not cutoff:
            shutil.rmtree(d)
            removed += 1
            print(f"removed {d}")

    print(f"Removed {removed} work directories.")
    return 0


# ── utilities ─────────────────────────────────────────────────────────────────

def _sha256(path: str) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


if __name__ == "__main__":
    sys.exit(main())
