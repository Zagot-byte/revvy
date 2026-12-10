#!/usr/bin/env python3
"""Per-function agent episode loop.

One episode = one fresh conversation that analyses ONE function.
See docs/4-agent.md agent episode section.
"""
from __future__ import annotations
import hashlib
import json
import time
import traceback
from pathlib import Path

from revvy.agent.budget import Budget
from revvy.agent.packet import build_packet
from revvy.verify.evidence import verify_note, verify_names
from revvy.verify.prose import scan as prose_scan
from revvy.trail.log import Trail


NOTE_SCHEMA = {
    "type": "object",
    "required": ["name_guess", "summary", "claims"],
    "properties": {
        "name_guess": {"type": "string"},
        "summary": {"type": "string"},
        "claims": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["text", "evidence"],
                "properties": {
                    "text": {"type": "string"},
                    "evidence": {"type": "array"}
                }
            }
        },
        "params": {"type": "object"},
        "locals": {"type": "object"},
        "tags": {"type": "array"}
    }
}

VALID_TAGS = {
    "file-io", "network", "crypto", "encoding", "parsing", "string", "memory",
    "process", "thread", "ipc", "registry", "ui", "error-handling", "init",
    "cleanup", "math", "anti-debug", "anti-analysis", "persistence", "logging",
    "config", "cli", "dispatcher", "wrapper", "unknown",
}


def run_episode(addr: str, store, provider, budget: Budget,
                config: dict, trail: Trail) -> dict:
    """
    Run one episode for the function at addr.
    Returns the final note dict (status verified/partial/unverified/error).
    """
    t_start = time.time()
    max_tool_calls = config.get("agent", {}).get("max_tool_calls", 8)
    repair_turns = config.get("agent", {}).get("repair_turns", 1)
    think = config.get("llm", {}).get("think_episode", False)

    fn = store.function(addr)
    if not fn:
        return _error_note(addr, "function not in fact store")

    # Load prompt files
    system_text = _load_prompt("system.md", budget)
    brief_text = _load_brief(store, config, budget)

    # Build seed packet
    packet = build_packet(addr, store, budget, config)

    # Import tools registry (may not exist yet — degrade gracefully)
    try:
        from revvy.tools import registry as _reg
        tool_schemas = _reg.schemas()
        tool_runner = _reg.run
    except ImportError:
        tool_schemas = []
        tool_runner = lambda store, call: "ERROR: tools not available"

    from revvy.llm.base import Message
    messages = [
        Message(role="system", content=system_text),
        Message(role="user", content=brief_text + "\n─────\n" + packet),
    ]

    trail.episode_start(addr, len(packet), budget.estimate(packet), [])

    tool_calls_used = 0
    note_raw = None

    while True:
        # Check if we should force submit
        est_tokens = sum(budget.estimate(m.content) for m in messages)
        if tool_calls_used >= max_tool_calls or est_tokens >= budget.hard_stop:
            # Force structured submit
            submit_prompt = _load_prompt("submit_now.md", budget)
            messages.append(Message(role="user", content=submit_prompt))
            req_hash = _request_hash(messages, provider.name if hasattr(provider, 'name') else "?")
            trail.llm_request(addr, "force_submit",
                              getattr(provider, 'name', '?'),
                              getattr(provider, 'model', '?'),
                              req_hash, len(messages), [], think,
                              budget.submit_out_tokens)
            t0 = time.time()
            try:
                reply = provider.chat(
                    messages,
                    schema=NOTE_SCHEMA,
                    think=think,
                    max_tokens=budget.submit_out_tokens,
                    ctx=budget.ctx,
                )
            except Exception as e:
                trail.error(f"episode {addr}", type(e).__name__, str(e), traceback.format_exc())
                return _error_note(addr, str(e))
            trail.llm_response(req_hash, reply.content, [], getattr(reply,'thinking',''),
                               _usage_dict(reply.usage), reply.finish, time.time()-t0)
            note_raw = _parse_note(reply)
            break

        # Normal turn
        req_hash = _request_hash(messages, getattr(provider, 'name', '?'))
        trail.llm_request(addr, "episode",
                          getattr(provider, 'name', '?'),
                          getattr(provider, 'model', '?'),
                          req_hash, len(messages), [s["function"]["name"] for s in tool_schemas],
                          think, budget.turn_out_tokens)
        t0 = time.time()
        try:
            reply = provider.chat(
                messages,
                tools=tool_schemas if tool_schemas else None,
                think=think,
                max_tokens=budget.turn_out_tokens,
                ctx=budget.ctx,
            )
        except Exception as e:
            trail.error(f"episode {addr}", type(e).__name__, str(e), traceback.format_exc())
            return _error_note(addr, str(e))

        trail.llm_response(req_hash, reply.content,
                           [{"name": tc.name, "args": tc.args} for tc in reply.tool_calls],
                           getattr(reply,'thinking',''), _usage_dict(reply.usage),
                           reply.finish, time.time()-t0)

        # Recalibrate budget
        if reply.usage.prompt_tokens > 0:
            budget.recalibrate(
                sum(len(m.content) for m in messages),
                reply.usage.prompt_tokens
            )

        if reply.finish == "length":
            # Output cut off — force a shorter submit
            shorter = _load_prompt("shorter.md", budget).format(
                max_claims=max(2, budget.claims_max - 2),
                max_words=max(20, budget.summary_words - 20),
            )
            messages.append(Message(role="assistant", content=reply.content))
            messages.append(Message(role="user", content=shorter))
            tool_calls_used += 1
            continue

        if reply.tool_calls:
            messages.append(Message(role="assistant", content="", tool_calls=reply.tool_calls))
            for tc in reply.tool_calls:
                if tc.name == "submit_note":
                    note_raw = tc.args
                    break
                result = tool_runner(store, {"name": tc.name, "args": tc.args})
                trail.tool_call(addr, tc.name, tc.args, result)
                from revvy.llm.base import Message as Msg
                messages.append(Msg(role="tool", content=result,
                                    tool_call_id=tc.id, name=tc.name))
                tool_calls_used += 1
            if note_raw:
                break
            continue

        # Model wrote plain text — try to parse as JSON note
        if reply.content.strip().startswith("{"):
            try:
                note_raw = json.loads(reply.content.strip())
                break
            except json.JSONDecodeError:
                pass
        # Nudge
        nudge = _load_prompt("nudge.md", budget)
        messages.append(Message(role="assistant", content=reply.content))
        messages.append(Message(role="user", content=nudge))
        tool_calls_used += 1

    if note_raw is None:
        return _error_note(addr, "no note produced")

    # Verify
    fn_data = store.function(addr)
    result = _verify_and_repair(
        note_raw, fn_data, store, budget, provider, messages,
        think, repair_turns, trail, addr
    )

    # Build final note
    duration = time.time() - t_start
    note = _build_note(addr, fn_data, result, note_raw, budget,
                       getattr(provider, 'name', '?'),
                       getattr(provider, 'model', '?'),
                       tool_calls_used, duration, len(messages))

    trail.note(addr, note["status"], note.get("name"))
    store.put_note(addr, note)
    return note


def _verify_and_repair(note_raw, fn_data, store, budget, provider,
                       messages, think, repair_turns, trail, addr):
    """Run verify → repair loop up to repair_turns times."""
    from revvy.llm.base import Message

    for attempt in range(repair_turns + 1):
        result = verify_note(note_raw, fn_data, store)
        params, locals_, name_failures = verify_names(note_raw, fn_data)
        prose_flags = prose_scan(note_raw.get("summary", ""), fn_data, store)

        all_failures = result["failures"] + name_failures
        trail.verify(addr, [c.get("ok") for c in result["good_claims"] + result["bad_claims"]],
                     name_failures, prose_flags, result["status"])

        if not all_failures and not prose_flags:
            result["accepted_params"] = params
            result["accepted_locals"] = locals_
            result["prose_flags"] = []
            return result

        if attempt >= repair_turns:
            result["accepted_params"] = params
            result["accepted_locals"] = locals_
            result["prose_flags"] = prose_flags
            return result

        # Build repair message
        repair_tpl = _load_prompt("repair.md", budget)
        failure_lines = "\n".join(f"- {f}" for f in all_failures[:6])
        if prose_flags:
            failure_lines += "\n" + "\n".join(f"- summary: {f}" for f in prose_flags[:3])
        repair_msg = repair_tpl.format(failures=failure_lines)
        messages.append(Message(role="user", content=repair_msg))

        # Structured re-submit
        req_hash = _request_hash(messages, getattr(provider, 'name', '?'))
        try:
            reply = provider.chat(messages, schema=NOTE_SCHEMA, think=think,
                                  max_tokens=budget.submit_out_tokens, ctx=budget.ctx)
        except Exception:
            break
        note_raw = _parse_note(reply) or note_raw
        messages.append(Message(role="assistant", content=reply.content))

    return result


def _build_note(addr, fn_data, result, raw, budget, provider_name, model_name,
                tool_calls_used, duration, n_messages):
    status = result["status"]
    # Apply name only if verified/partial
    name_guess = raw.get("name_guess", "")
    fn_name = fn_data.get("name", "")
    name_source = fn_data.get("name_source", "DEFAULT")
    apply_name = (status in ("verified", "partial")
                  and name_source == "DEFAULT"
                  and name_guess
                  and not name_guess.startswith("FUN_"))

    # Clean tags
    raw_tags = raw.get("tags", [])
    clean_tags = [t for t in raw_tags if t in VALID_TAGS][:4]

    return {
        "addr": addr,
        "status": status,
        "name": name_guess if apply_name else None,
        "name_guess": name_guess,
        "summary": raw.get("summary", ""),
        "claims": result.get("good_claims", []),
        "unverified_claims": result.get("bad_claims", []),
        "params": result.get("accepted_params", {}),
        "locals": result.get("accepted_locals", {}),
        "rejected_names": {},
        "tags": clean_tags,
        "summary_flags": result.get("prose_flags", []),
        "model": {"provider": provider_name, "model": model_name},
        "episode": {
            "turns": n_messages,
            "tool_calls": tool_calls_used,
            "duration_s": round(duration, 1),
        }
    }


def _parse_note(reply) -> dict | None:
    """Extract note dict from a reply."""
    if reply.tool_calls:
        for tc in reply.tool_calls:
            if tc.name == "submit_note":
                return tc.args
    if reply.content.strip().startswith("{"):
        try:
            return json.loads(reply.content.strip())
        except json.JSONDecodeError:
            pass
    return None


def _error_note(addr: str, error: str) -> dict:
    return {"addr": addr, "status": "error", "error": error,
            "summary": "", "claims": [], "unverified_claims": [],
            "params": {}, "locals": {}, "tags": [], "name": None, "name_guess": ""}


def _load_prompt(filename: str, budget: Budget) -> str:
    from pathlib import Path
    p = Path(__file__).parent / "prompts" / filename
    if p.exists():
        return p.read_text()
    return f"[prompt {filename} not found]"


def _load_brief(store, config, budget: Budget) -> str:
    meta = store.meta()
    fmt = meta.get("format", {})
    imports = store.imports()
    import_names = [i.get("name", "") for i in imports[:20]]
    strings = store.strings()
    # Top strings by length, unique
    top_strings = sorted(set(s.get("value","") for s in strings if s.get("value","")),
                         key=len, reverse=True)[:10]
    hint = config.get("agent", {}).get("hint", "")

    name = meta.get("binary", {}).get("name", "unknown") if isinstance(meta.get("binary"), dict) else "unknown"
    arch = fmt.get("machine", "?")
    bits = fmt.get("bits", "?")
    kind = fmt.get("kind", "?").upper()
    stripped = "stripped" if fmt.get("stripped") else "not stripped"
    static = "static" if fmt.get("static") else "dynamically linked"

    fncount = len(store.functions())
    ncount = len(store.noise())
    analysed = fncount - ncount

    lines = [
        f"BINARY: {name} — {kind} {bits}-bit {arch}, {stripped}, {static}.",
        f"SIZE: {fncount} functions; {analysed} analysed by you; others are library/runtime code.",
    ]
    if import_names:
        lines.append("IMPORTS: " + " ".join(import_names))
    if top_strings:
        strs_text = " ".join(f'"{s[:40]}"' for s in top_strings[:5])
        lines.append(f"NOTABLE STRINGS: {strs_text}")
    if hint:
        lines.append(f"HINT: {hint}")

    text = "\n".join(lines)
    return budget.truncate(text, budget.brief_max)


def _request_hash(messages, provider: str) -> str:
    content = provider + "|" + "|".join(m.content[:200] for m in messages[-4:])
    return hashlib.sha256(content.encode()).hexdigest()[:16]


def _usage_dict(usage) -> dict:
    return {
        "prompt_tokens": getattr(usage, "prompt_tokens", 0),
        "output_tokens": getattr(usage, "output_tokens", 0),
        "cached_tokens": getattr(usage, "cached_tokens", 0),
    }
