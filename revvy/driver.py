#!/usr/bin/env python3
"""Main pipeline driver.

Stages:
  gate → ingest → r2_triage → ghidra_dump → normalise →
  frontier → episodes (bottom-up) → overview → output

Each stage is stamped; re-run skips stages whose inputs haven't changed.
See docs/1-architecture.md pipeline section.
"""
from __future__ import annotations
import hashlib
import json
import os
import sys
import time
import traceback
from pathlib import Path

__version__ = "0.1.0"


def run(binary_path: str, config: dict, progress, trail) -> int:
    """
    Run the full revvy pipeline on binary_path.
    Returns exit code (0=ok, 1=gate failed, 2=provider error, 3=partial,
                        4=output error, 5=extract error, 130=interrupted).
    """
    from revvy.ingest.gate import identify
    from revvy.facts.store import FileStore

    t0 = time.time()
    binary = Path(binary_path).resolve()

    # ── Stage: gate ──────────────────────────────────────────────────────────
    progress.stage("gate")
    try:
        fmt = identify(binary.read_bytes()[:4096])
    except Exception as e:
        progress.error(f"gate: {e}")
        trail.error("gate", type(e).__name__, str(e), traceback.format_exc())
        return 1

    if not fmt or fmt.get("kind") not in ("elf", "pe", "macho") or fmt.get("error"):
        progress.error(f"not a supported binary: {binary.name!r} (got {fmt!r})")
        return 1

    progress.stage_done("gate", f"{binary.name}: {fmt.get('kind')} {fmt.get('bits')}-bit {fmt.get('machine')}")

    # ── Setup work dir ────────────────────────────────────────────────────────
    sha = _sha256(str(binary))
    out_base = config.get("output", {}).get("dir", "./revvy-out")
    work_dir = Path(out_base) / sha
    work_dir.mkdir(parents=True, exist_ok=True)
    store = FileStore(str(work_dir))

    # Write meta
    meta = {
        "revvy_version": __version__,
        "binary": {
            "name": binary.name,
            "path": str(binary),
            "sha256": sha,
        },
        "format": fmt,
        "tools": {},
        "run": {
            "provider": config.get("llm", {}).get("provider", "?"),
            "model": config.get("llm", {}).get("model", "?"),
            "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    }

    # Persist meta
    (work_dir / "meta.json").write_text(json.dumps(meta, indent=2))
    trail.run_start(__version__, sys.argv, config, {})

    # ── Stage: ingest (unpack if archive) ─────────────────────────────────────
    progress.stage("ingest")
    binary_to_analyse = str(binary)
    try:
        from revvy.ingest.unpack import unpack_archive as unpack
        arc_kind = None
        try:
            with open(str(binary), "rb") as _f:
                _magic = _f.read(8)
            if _magic[:2] == b'PK' or _magic[:6] in (b'7z\xbc\xaf\x27\x1c',) or _magic[:5] == b'ustar':
                arc_kind = "archive"
        except Exception:
            pass
        if arc_kind:
            unpacked = unpack(str(binary), str(work_dir / "unpacked"), config)
            # Find biggest ELF/PE in the unpacked dir
            candidate = _find_binary(work_dir / "unpacked")
            if candidate:
                binary_to_analyse = candidate
                fmt2 = identify(Path(candidate).read_bytes()[:4096])
                meta["format"] = fmt2
                (work_dir / "meta.json").write_text(json.dumps(meta, indent=2))
                progress.stage_done("ingest", f"unpacked → {Path(candidate).name}")
            else:
                progress.warn("ingest: no binary found in archive — trying archive itself")
                progress.stage_done("ingest", "no binary in archive")
        else:
            progress.stage_done("ingest", "not an archive")
    except Exception as e:
        trail.error("ingest", type(e).__name__, str(e), traceback.format_exc())
        progress.warn(f"ingest: {e} — continuing with original file")
        progress.stage_done("ingest", "error (continuing)")

    # ── Stage: r2 triage ─────────────────────────────────────────────────────
    progress.stage("r2")
    stamp_r2 = _stamp(work_dir, "r2")
    if not stamp_r2.is_stale(binary_to_analyse):
        progress.stage_skip("r2")
    else:
        try:
            from revvy.extract.r2_triage import triage as _r2_triage
            r2_data = _r2_triage(binary_to_analyse, config, str(work_dir))
            # r2 triage writes triage.json itself
            stamp_r2.write(binary_to_analyse)
            tools_ver = r2_data.get("r2_version", "?")
            meta.setdefault("tools", {})["r2"] = tools_ver
            (work_dir / "meta.json").write_text(json.dumps(meta, indent=2))
            n_imp = len(r2_data.get("imports", []))
            n_str = len(r2_data.get("strings", []))
            progress.stage_done("r2", f"{n_imp} imports, {n_str} strings")
        except Exception as e:
            trail.error("r2", type(e).__name__, str(e), traceback.format_exc())
            progress.warn(f"r2: {e}")
            if not (work_dir / "r2.json").exists():
                (work_dir / "r2.json").write_text("{}")
            progress.stage_done("r2", "error (degraded)")

    # ── Stage: ghidra ─────────────────────────────────────────────────────────
    progress.stage("ghidra")
    stamp_gh = _stamp(work_dir, "ghidra")
    ghidra_done = work_dir / "ghidra_raw" / "done.json"
    if not stamp_gh.is_stale(binary_to_analyse) and ghidra_done.exists():
        progress.stage_skip("ghidra")
    else:
        ghidra_dir = config.get("extract", {}).get("ghidra_dir", "") or os.environ.get("GHIDRA_DIR", "")
        if ghidra_dir:
            try:
                from revvy.extract.ghidra_run import run as _ghidra_run
                gh_result = _ghidra_run(binary_to_analyse, str(work_dir), config)
                if gh_result.get("error"):
                    raise RuntimeError(gh_result["error"])
                stamp_gh.write(binary_to_analyse)
                meta.setdefault("tools", {})["ghidra"] = gh_result.get("ghidra_version", "?")
                (work_dir / "meta.json").write_text(json.dumps(meta, indent=2))
                progress.stage_done("ghidra", f"{gh_result.get('functions', 0)} functions decompiled")
            except Exception as e:
                trail.error("ghidra", type(e).__name__, str(e), traceback.format_exc())
                progress.warn(f"ghidra: {e} — will use r2-only mode")
                progress.stage_done("ghidra", "error (r2-only mode)")
        else:
            progress.stage_skip("ghidra", "GHIDRA_DIR not set — r2-only mode")

    # ── Stage: normalise ──────────────────────────────────────────────────────
    progress.stage("normalise")
    stamp_n = _stamp(work_dir, "normalise")
    r2_mtime = (work_dir / "r2.json").stat().st_mtime if (work_dir / "r2.json").exists() else 0
    gh_mtime = ghidra_done.stat().st_mtime if ghidra_done.exists() else 0
    if not stamp_n.is_stale_mtime(max(r2_mtime, gh_mtime)):
        progress.stage_skip("normalise")
    else:
        try:
            from revvy.extract.normalise import normalise
            n_result = normalise(str(work_dir), config) or {}
            if n_result.get("error"):
                raise RuntimeError(n_result["error"])
            stamp_n.write_mtime(max(r2_mtime, gh_mtime))
            fn_count = len(store.functions())
            progress.stage_done("normalise", f"{fn_count} functions")
        except Exception as e:
            trail.error("normalise", type(e).__name__, str(e), traceback.format_exc())
            progress.error(f"normalise: {e}")
            return 5

    # ── Stage: noise + packer ─────────────────────────────────────────────────
    try:
        from revvy.facts.noise import compute_and_write as _build_noise
        _build_noise(str(work_dir), config)
    except Exception as e:
        trail.error("noise", type(e).__name__, str(e))
        (work_dir / "noise.json").write_text("{}")

    # ── Stage: frontier ───────────────────────────────────────────────────────
    progress.stage("frontier")
    try:
        from revvy.agent.frontier import build_frontier
        frontier = build_frontier(store, config)
        (work_dir / "frontier.json").write_text(json.dumps(frontier, indent=2))
        progress.stage_done("frontier", f"{len(frontier.get('order',[]))} to analyse")
    except Exception as e:
        trail.error("frontier", type(e).__name__, str(e), traceback.format_exc())
        progress.error(f"frontier: {e}")
        return 5

    # ── Stage: provider init ──────────────────────────────────────────────────
    try:
        from revvy.llm.factory import make_provider
        provider = make_provider(config)
        # Detect ctx_max
        ctx = _resolve_ctx(provider, config)
    except Exception as e:
        trail.error("provider", type(e).__name__, str(e))
        progress.error(f"provider: {e}")
        return 2

    from revvy.agent.budget import Budget
    detail = config.get("agent", {}).get("detail", "normal")
    budget = Budget(ctx, detail, config)

    # ── Stage: episodes ───────────────────────────────────────────────────────
    progress.stage("episodes")
    frontier = json.loads((work_dir / "frontier.json").read_text())
    order = frontier.get("order", [])
    progress.set_fn_total(len(order))

    auto_notes_enabled = config.get("agent", {}).get("auto_notes", True)
    exits_with = 0

    for addr in order:
        fn = store.function(addr)
        if not fn:
            continue
        fname = fn.get("name", addr)
        progress.fn_start(addr, fname)
        try:
            # Try auto note first
            note = None
            if auto_notes_enabled:
                from revvy.agent.autonote import try_autonote
                note = try_autonote(addr, store)
                if note:
                    store.put_note(addr, note)

            if not note:
                from revvy.agent.episode import run_episode
                note = run_episode(addr, store, provider, budget, config, trail)

            status = note.get("status", "?")
            if status == "error":
                exits_with = max(exits_with, 3)

            progress.fn_done(addr, fname, status)
        except KeyboardInterrupt:
            progress.warn("interrupted — partial results saved")
            trail.run_end({"interrupted": True}, 130)
            return 130
        except Exception as e:
            trail.error(f"episode {addr}", type(e).__name__, str(e), traceback.format_exc())
            progress.fn_done(addr, fname, "error")
            exits_with = max(exits_with, 3)

    progress.episodes_summary()
    progress.stage_done("episodes")

    # ── Stage: overview ───────────────────────────────────────────────────────
    progress.stage("overview")
    try:
        from revvy.out.clusters import build_clusters, label_clusters
        clusters = build_clusters(store, config)
        clusters = label_clusters(clusters, store, provider, budget, trail)
        (work_dir / "clusters.json").write_text(json.dumps(clusters, indent=2))
        from revvy.out.overview import run_overview
        overview = run_overview(store, provider, budget, clusters, config, trail)
        (work_dir / "overview.json").write_text(json.dumps(overview, indent=2))
        progress.stage_done("overview", overview.get("purpose", "")[:60])
    except Exception as e:
        trail.error("overview", type(e).__name__, str(e), traceback.format_exc())
        progress.warn(f"overview: {e}")
        clusters = []
        overview = {}
        progress.stage_done("overview", "error")

    # ── Stage: output ─────────────────────────────────────────────────────────
    progress.stage("output")
    try:
        from revvy.out.index import write_outputs
        out_final = str(work_dir)
        written = write_outputs(out_final, store, clusters, overview, config, str(work_dir))

        # Apply to Ghidra project
        if config.get("output", {}).get("apply_ghidra", True):
            ghidra_dir = config.get("extract", {}).get("ghidra_dir", "") or os.environ.get("GHIDRA_DIR", "")
            if ghidra_dir:
                from revvy.names.apply import apply_names
                ar = apply_names(store, str(work_dir), config)

        progress.stage_done("output", f"{len(written)} files")
        progress.final(str(work_dir), written)
    except Exception as e:
        trail.error("output", type(e).__name__, str(e), traceback.format_exc())
        progress.error(f"output: {e}")
        return 4

    elapsed = time.time() - t0
    trail.run_end({"elapsed_s": round(elapsed, 1)}, exits_with)
    return exits_with


# ── helpers ──────────────────────────────────────────────────────────────────

def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _find_binary(directory: Path) -> str | None:
    """Find the most likely binary in unpacked directory."""
    if not directory.exists():
        return None
    candidates = []
    for p in directory.rglob("*"):
        if p.is_file() and not p.is_symlink():
            try:
                magic = p.read_bytes()[:4]
                if magic[:4] == b'\x7fELF' or magic[:2] == b'MZ':
                    candidates.append(p)
            except Exception:
                pass
    if not candidates:
        return None
    return str(max(candidates, key=lambda p: p.stat().st_size))


def _resolve_ctx(provider, config: dict) -> int:
    cfg_ctx = config.get("llm", {}).get("ctx", 0)
    if cfg_ctx > 0:
        return cfg_ctx
    # Try to detect from provider
    if hasattr(provider, "get_ctx"):
        try:
            return provider.get_ctx()
        except Exception:
            pass
    return 12288  # safe default for 6GB VRAM models


class _Stamp:
    def __init__(self, path: Path):
        self._path = path

    def is_stale(self, input_path: str) -> bool:
        if not self._path.exists():
            return True
        try:
            stamp = json.loads(self._path.read_text())
            sha = _sha256(input_path)
            return stamp.get("sha256") != sha
        except Exception:
            return True

    def write(self, input_path: str):
        sha = _sha256(input_path)
        self._path.write_text(json.dumps({"sha256": sha, "t": time.time()}))

    def is_stale_mtime(self, mtime: float) -> bool:
        if not self._path.exists():
            return True
        try:
            stamp = json.loads(self._path.read_text())
            return float(stamp.get("mtime", 0)) < mtime
        except Exception:
            return True

    def write_mtime(self, mtime: float):
        self._path.write_text(json.dumps({"mtime": mtime, "t": time.time()}))


def _stamp(work_dir: Path, name: str) -> "_Stamp":
    stamps_dir = work_dir / "stamps"
    stamps_dir.mkdir(exist_ok=True)
    return _Stamp(stamps_dir / f"{name}.json")
