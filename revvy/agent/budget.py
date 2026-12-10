#!/usr/bin/env python3
"""Token budget calculation for episodes.

All budgets are fractions of ctx (the configured context size).
Nothing is hard-coded to one device — everything scales from ctx.
See docs/4-agent.md budget section.
"""
from __future__ import annotations
import json
import os
from pathlib import Path

# Absolute caps (prevent huge prompts on giant-context providers)
_CAPS = {
    "system": 2000,
    "tools": 1500,
    "brief": 1500,
    "decomp": 16000,
    "callees": 6000,
    "strings": 2000,
}

DETAIL_LIMITS = {
    "low":    {"summary_words": 40, "claims_max": 4, "evidence_max": 2, "locals_top": 5,
               "turn_out_tokens": 256, "submit_out_tokens": 600, "overview_out_tokens": 2000},
    "normal": {"summary_words": 60, "claims_max": 5, "evidence_max": 2, "locals_top": 8,
               "turn_out_tokens": 256, "submit_out_tokens": 800, "overview_out_tokens": 3000},
    "high":   {"summary_words": 120, "claims_max": 8, "evidence_max": 3, "locals_top": 12,
               "turn_out_tokens": 512, "submit_out_tokens": 1600, "overview_out_tokens": 6000},
}


class Budget:
    """Computed budgets for one run."""

    def __init__(self, ctx: int, detail: str = "normal", config: dict | None = None):
        cfg = (config or {}).get("budget", {})
        self.ctx = ctx
        self.detail = detail
        lim = DETAIL_LIMITS.get(detail, DETAIL_LIMITS["normal"])

        # Input part budgets (tokens)
        self.system_max   = min(int(ctx * 0.06), _CAPS["system"])
        self.tools_max    = min(int(ctx * 0.04), _CAPS["tools"])
        self.brief_max    = min(int(ctx * cfg.get("brief_frac", 0.03)), _CAPS["brief"])
        self.decomp_max   = min(int(ctx * cfg.get("decomp_frac", 0.33)), _CAPS["decomp"])
        self.callees_max  = min(int(ctx * cfg.get("callees_frac", 0.12)), _CAPS["callees"])
        self.strings_max  = min(int(ctx * cfg.get("strings_frac", 0.04)), _CAPS["strings"])
        self.hard_stop    = int(ctx * cfg.get("hard_stop_frac", 0.85))

        # Per-tool result cap
        self.tool_result_max = min(int(ctx * 0.25), 4000)

        # Output limits from detail
        self.summary_words     = lim["summary_words"]
        self.claims_max        = lim["claims_max"]
        self.evidence_max      = lim["evidence_max"]
        self.locals_top        = lim["locals_top"]
        self.turn_out_tokens   = lim["turn_out_tokens"]
        self.submit_out_tokens = lim["submit_out_tokens"]
        self.overview_out_tokens = lim["overview_out_tokens"]

        # chars_per_token (recalibrated from trail)
        self.chars_per_token = _load_calib()

    def estimate(self, text: str) -> int:
        """Estimate token count from character count."""
        return max(1, int(len(text) / self.chars_per_token))

    def truncate(self, text: str, max_tokens: int, suffix: str = "") -> str:
        """Truncate text to max_tokens estimate."""
        max_chars = int(max_tokens * self.chars_per_token)
        if len(text) <= max_chars:
            return text
        return text[:max_chars - len(suffix)] + suffix

    def recalibrate(self, prompt_chars: int, prompt_tokens: int):
        """Update chars_per_token from real usage."""
        if prompt_tokens > 0:
            new_cpt = prompt_chars / prompt_tokens
            # EMA alpha=0.2
            self.chars_per_token = 0.8 * self.chars_per_token + 0.2 * new_cpt
            _save_calib(self.chars_per_token)

    def as_dict(self) -> dict:
        return {
            "ctx": self.ctx, "detail": self.detail,
            "system_max": self.system_max, "tools_max": self.tools_max,
            "brief_max": self.brief_max, "decomp_max": self.decomp_max,
            "callees_max": self.callees_max, "strings_max": self.strings_max,
            "hard_stop": self.hard_stop, "tool_result_max": self.tool_result_max,
            "summary_words": self.summary_words, "claims_max": self.claims_max,
            "submit_out_tokens": self.submit_out_tokens,
        }


def _calib_path() -> Path:
    cache = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
    return cache / "revvy" / "calib.json"


def _load_calib() -> float:
    try:
        data = json.loads(_calib_path().read_text())
        return float(data.get("chars_per_token", 3.5))
    except Exception:
        return 3.5


def _save_calib(cpt: float):
    try:
        path = _calib_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"chars_per_token": round(cpt, 4)}))
    except Exception:
        pass
