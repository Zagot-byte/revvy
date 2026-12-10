#!/usr/bin/env python3
"""Append-only JSONL audit trail. See docs/7-output.md trail section."""
from __future__ import annotations
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path


class Trail:
    """Thread-safe append-only JSONL log."""

    def __init__(self, work_dir: str):
        self._path = Path(work_dir) / "trail.jsonl"
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._seq = 0

    def _write(self, event: dict):
        self._seq += 1
        event["t"] = datetime.now(timezone.utc).isoformat()
        event["seq"] = self._seq
        with open(self._path, "a") as f:
            f.write(json.dumps(event) + "\n")
            f.flush()

    def run_start(self, revvy_version: str, argv: list, config: dict, tools: dict):
        # Redact API keys from config
        safe_cfg = _redact(config)
        self._write({"ev": "run_start", "revvy": revvy_version,
                     "argv": argv, "config": safe_cfg, "tools": tools})

    def stage(self, name: str, status: str, duration: float = 0.0, detail: str = ""):
        self._write({"ev": "stage", "name": name, "status": status,
                     "duration": round(duration, 2), "detail": detail})

    def episode_start(self, addr: str, packet_chars: int, packet_est_tokens: int,
                      parts_truncated: list[str]):
        self._write({"ev": "episode_start", "addr": addr,
                     "packet_chars": packet_chars, "packet_est_tokens": packet_est_tokens,
                     "parts_truncated": parts_truncated})

    def llm_request(self, addr: str, purpose: str, provider: str, model: str,
                    request_hash: str, n_messages: int, tools_offered: list[str],
                    think: bool, max_tokens: int):
        self._write({"ev": "llm_request", "addr": addr, "purpose": purpose,
                     "provider": provider, "model": model, "request_hash": request_hash,
                     "n_messages": n_messages, "tools_offered": tools_offered,
                     "think": think, "max_tokens": max_tokens})

    def llm_response(self, request_hash: str, content: str, tool_calls: list,
                     thinking: str, usage: dict, finish: str, duration: float):
        self._write({"ev": "llm_response", "request_hash": request_hash,
                     "content": content[:2000],
                     "tool_calls": tool_calls,
                     "thinking": thinking[:8192] if thinking else "",
                     "usage": usage, "finish": finish,
                     "duration": round(duration, 2)})

    def tool_call(self, addr: str, tool: str, args: dict, result: str, error: str = ""):
        result_hash = _sha256_short(result)
        self._write({"ev": "tool_call", "addr": addr, "tool": tool, "args": args,
                     "result": result[:16384], "result_sha256": result_hash,
                     "est_tokens": max(1, len(result) // 4),
                     "error": error})

    def verify(self, addr: str, claim_verdicts: list, names_rejected: list,
               prose_flags: list, status: str):
        self._write({"ev": "verify", "addr": addr,
                     "claim_verdicts": claim_verdicts,
                     "names_rejected": names_rejected,
                     "prose_flags": prose_flags,
                     "status": status})

    def note(self, addr: str, status: str, applied_name: str | None):
        self._write({"ev": "note", "addr": addr, "status": status,
                     "applied_name": applied_name})

    def apply(self, renamed: int, skipped: int, collisions: list):
        self._write({"ev": "apply", "renamed": renamed,
                     "skipped": skipped, "collisions": collisions})

    def error(self, where: str, exc_type: str, message: str, traceback: str = ""):
        self._write({"ev": "error", "where": where, "exc_type": exc_type,
                     "message": message, "traceback": traceback[:4000]})

    def emit(self, kind: str, data: dict):
        self._write({"ev": kind, **data})

    def run_end(self, totals: dict, exit_code: int):
        self._write({"ev": "run_end", "totals": totals, "exit_code": exit_code})


def load_responses(trail_path: str) -> dict[str, dict]:
    """Load llm_response events from trail, keyed by request_hash."""
    responses = {}
    try:
        with open(trail_path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                    if ev.get("ev") == "llm_response":
                        h = ev.get("request_hash", "")
                        if h:
                            responses[h] = ev
                except json.JSONDecodeError:
                    pass
    except FileNotFoundError:
        pass
    return responses


def _redact(obj, _keys=frozenset({"api_key", "api_key_env", "password", "token",
                                   "Authorization", "x-api-key", "api-key"})):
    if isinstance(obj, dict):
        return {k: "***" if k.lower() in {x.lower() for x in _keys}
                else _redact(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact(i) for i in obj]
    return obj


def _sha256_short(text: str) -> str:
    import hashlib
    return hashlib.sha256(text.encode()).hexdigest()[:16]
