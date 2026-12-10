#!/usr/bin/env python3
"""Deterministic auto notes for trivial functions (no model needed).

See docs/4-agent.md auto notes section.
"""
from __future__ import annotations


def try_autonote(addr: str, store) -> dict | None:
    """
    Attempt to write a deterministic note without the model.
    Returns a note dict if applicable, None if the model is needed.
    """
    fn = store.function(addr)
    if not fn:
        return None

    n_ins = fn.get("n_instructions", 999)
    calls = fn.get("callees", [])
    direct_calls = [c for c in calls if c.get("kind") == "direct"]
    strings = fn.get("strings", [])
    consts = [c for c in fn.get("consts", []) if int(c.get("value","0x0") or "0", 16) > 0x10]

    # Wrapper: ≤ 12 instructions, exactly 1 direct call, no strings, no non-stack consts
    if (n_ins <= 12 and len(direct_calls) == 1
            and not strings and not consts):
        callee = direct_calls[0]
        callee_name = callee.get("name", "")
        callee_note = store.note(callee.get("to", "")) if callee.get("to") else None
        if callee_name and callee_note and callee_note.get("status") in ("verified","partial","auto"):
            name_guess = f"{callee_name}_wrapper"[:40]
        else:
            name_guess = ""

        summary = (f"Wrapper: calls {callee_name or 'unknown'} (args passed through)."
                   if callee_name else "Wrapper function.")
        return {
            "addr": addr,
            "status": "auto",
            "name": name_guess or None,
            "name_guess": name_guess,
            "summary": summary,
            "claims": [{
                "text": f"Calls {callee_name or 'callee'} directly",
                "evidence": [{"kind": "call", "callee": callee_name, "at": callee.get("at","")}],
                "ok": True, "reason": None
            }],
            "unverified_claims": [],
            "params": {}, "locals": {},
            "tags": ["wrapper"],
            "summary_flags": [],
            "model": {"provider": "auto", "model": "auto"},
            "episode": {"turns": 0, "tool_calls": 0, "duration_s": 0.0},
        }

    # Getter/setter of a single global: ≤ 8 instructions, 1 data ref, no calls
    data_refs = fn.get("data_refs", [])
    if n_ins <= 8 and len(data_refs) == 1 and not direct_calls:
        dat_addr = data_refs[0].get("addr", "")
        label = data_refs[0].get("label", dat_addr)
        summary = f"Returns or stores value at {label}."
        return {
            "addr": addr,
            "status": "auto",
            "name": None, "name_guess": "",
            "summary": summary,
            "claims": [{
                "text": f"Accesses global {label}",
                "evidence": [{"kind": "data", "addr": dat_addr}],
                "ok": True, "reason": None
            }],
            "unverified_claims": [],
            "params": {}, "locals": {},
            "tags": ["wrapper"],
            "summary_flags": [],
            "model": {"provider": "auto", "model": "auto"},
            "episode": {"turns": 0, "tool_calls": 0, "duration_s": 0.0},
        }

    return None
