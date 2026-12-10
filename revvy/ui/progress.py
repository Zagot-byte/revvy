#!/usr/bin/env python3
"""Progress UX: single-line status updates to stderr.

Format: [stage] item: message  (colour-coded when tty)
See docs/2-usage.md progress UX.
"""
from __future__ import annotations
import os
import sys
import time

_COLOR = None


def _use_color() -> bool:
    global _COLOR
    if _COLOR is None:
        cfg = os.environ.get("REVVY_UI_COLOR", "auto").lower()
        if cfg == "always":
            _COLOR = True
        elif cfg == "never":
            _COLOR = False
        else:
            _COLOR = sys.stderr.isatty()
    return _COLOR


def _c(code: str, text: str) -> str:
    if not _use_color():
        return text
    return f"\033[{code}m{text}\033[0m"


_STAGE_COLORS = {
    "gate": "36", "ingest": "36",
    "r2": "34", "ghidra": "34", "normalise": "34",
    "noise": "90", "frontier": "33",
    "agent": "35", "episodes": "35", "verify": "33",
    "names": "32", "output": "32", "overview": "32",
    "done": "32", "error": "31", "warn": "33",
}


class Progress:
    def __init__(self, json_events: bool = False, out=None):
        self.json_events = json_events
        self._out = out or sys.stderr
        self._start = time.time()
        self._fn_total = 0
        self._fn_done = 0
        self._fn_counts: dict[str, int] = {}

    # ── Low-level emit ────────────────────────────────────────────────────────

    def emit(self, stage: str, item: str, msg: str, level: str = "info") -> None:
        if self.json_events:
            import json as _json
            print(_json.dumps({
                "t": round(time.time() - self._start, 2),
                "stage": stage, "item": item, "msg": msg, "level": level,
            }), file=self._out, flush=True)
            return
        col = _STAGE_COLORS.get(level if level != "info" else stage, "0")
        s = _c(col, f"[{stage}]")
        item_s = (" " + _c("1", item)) if item else ""
        sep = ": " if item or msg else ""
        print(f"{s}{item_s}{sep}{msg}", file=self._out, flush=True)

    # ── Pipeline stage helpers ────────────────────────────────────────────────

    def stage(self, name: str) -> None:
        self.emit(name, "", "…")

    def stage_done(self, name: str, detail: str = "") -> None:
        self.emit(name, "", detail or "done")

    def stage_skip(self, name: str, reason: str = "cached") -> None:
        self.emit(name, "", f"skip ({reason})", level="done")

    # ── Episode helpers ───────────────────────────────────────────────────────

    def set_fn_total(self, n: int) -> None:
        self._fn_total = n

    def fn_start(self, addr: str, name: str) -> None:
        pct = ""
        if self._fn_total > 0:
            pct = f" [{self._fn_done}/{self._fn_total}]"
        self.emit("agent", f"{name or addr}", f"analysing{pct}")

    def fn_done(self, addr: str, name: str, status: str) -> None:
        self._fn_done += 1
        self._fn_counts[status] = self._fn_counts.get(status, 0) + 1
        level = "done" if status == "verified" else ("warn" if status in ("partial", "unverified") else "error")
        self.emit("agent", f"{name or addr}", status, level=level)

    def episodes_summary(self) -> None:
        parts = [f"{v} {k}" for k, v in sorted(self._fn_counts.items())]
        self.emit("episodes", "", " | ".join(parts) or "no functions")

    # ── Misc ──────────────────────────────────────────────────────────────────

    def warn(self, msg: str, item: str = "") -> None:
        self.emit("warn", item, msg, level="warn")

    def error(self, msg: str, item: str = "") -> None:
        self.emit("error", item, msg, level="error")

    def done(self, msg: str) -> None:
        elapsed = round(time.time() - self._start, 1)
        self.emit("done", "", f"{msg} ({elapsed}s)")

    def final(self, out_dir: str, written: list) -> None:
        elapsed = round(time.time() - self._start, 1)
        n = len([p for p in written if p])
        self.emit("done", "", f"outputs in {out_dir}  ({n} files, {elapsed}s)")
