#!/usr/bin/env python3
"""Overview pass: ask the LLM to summarise the binary after all episodes.

Produces overview.json: {summary, purpose, capabilities, notable_functions}.
See docs/7-output.md overview section.
"""
from __future__ import annotations
import json
import time
from pathlib import Path

from revvy.agent.budget import Budget


def run_overview(store, provider, budget: Budget, clusters: list[dict],
                 config: dict, trail) -> dict:
    """
    Run the overview model call. Returns overview dict.
    On failure returns a minimal dict with an error key.
    """
    t_start = time.time()
    meta = store.meta()
    funcs_index = store.functions()
    noise = store.noise()

    binary = meta.get("binary", {})
    if isinstance(binary, dict):
        name = binary.get("name", "unknown")
    else:
        name = str(binary)

    # Gather verified notes for context
    notes_rows = []
    for fn in funcs_index:
        addr = fn["addr"]
        if addr in noise:
            continue
        note = store.note(addr)
        if not note:
            continue
        status = note.get("status", "?")
        if status not in ("verified", "partial"):
            continue
        fn_name = note.get("name_guess") or fn.get("name", addr)
        summary = note.get("summary", "")[:120]
        tags = ",".join(note.get("tags", []))
        notes_rows.append(f"{addr} {fn_name} [{status}] {summary} ({tags})")

    # Cluster context
    cluster_rows = []
    for cl in clusters[:20]:
        label = cl.get("label") or cl.get("id", "?")
        n = len(cl.get("members", []))
        summary = cl.get("summary", "")[:100]
        cluster_rows.append(f"- {label} ({n} functions): {summary}")

    # Build prompt
    overview_tpl = _load_overview_prompt()
    entry_row = next((r for r in notes_rows if " main " in r or " entry " in r), "")
    context = {
        "brief": (f"BINARY: {name} · {len(funcs_index)} functions, "
                  f"{len(notes_rows)} analysed, {len(clusters)} parts\nNOTES:\n"
                  + ("\n".join(notes_rows[:80]) or "(none)")),
        "entry_note": entry_row or "(no note for entry)",
        "clusters": "\n".join(cluster_rows) or "(none)",
        "hint": "",
    }
    prompt = overview_tpl
    for key, val in context.items():
        prompt = prompt.replace("{" + key + "}", val)

    think = config.get("llm", {}).get("think_overview", True)

    try:
        from revvy.llm.base import Message
        reply = provider.chat(
            [Message(role="user", content=prompt)],
            think=think,
            max_tokens=min(1024, budget.ctx // 4),
            ctx=budget.ctx,
        )
        raw = reply.content.strip()
    except Exception as e:
        trail.emit("overview_error", {"error": str(e)})
        return {
            "summary": f"Overview failed: {e}",
            "purpose": "",
            "capabilities": [],
            "notable_functions": [],
            "elapsed_s": round(time.time() - t_start, 1),
            "error": str(e),
        }

    # Parse JSON block if present
    overview = _parse_overview_json(raw)
    overview["elapsed_s"] = round(time.time() - t_start, 1)

    trail.emit("overview_done", {
        "binary": name,
        "elapsed_s": overview["elapsed_s"],
    })

    return overview


def _load_overview_prompt() -> str:
    prompt_file = Path(__file__).parent.parent / "agent" / "prompts" / "overview.md"
    if prompt_file.exists():
        return prompt_file.read_text()
    return (
        "Binary: {binary}\n"
        "Functions analysed: {n_analysed}/{n_functions}\n"
        "Clusters: {n_clusters}\n\n"
        "Function notes:\n{notes}\n\n"
        "Cluster groups:\n{clusters}\n\n"
        "Write a JSON object with keys:\n"
        "- summary (2-4 sentences: what does this binary do?)\n"
        "- purpose (one line: the binary's overall purpose)\n"
        "- capabilities (list of strings: key capabilities observed)\n"
        "- notable_functions (list of {{addr, name, reason}} for the 5 most important)\n"
        "Return ONLY the JSON object, no prose."
    )


def _parse_overview_json(text: str) -> dict:
    """Extract JSON from model output, with fallback to plain text summary."""
    # Try to find a JSON block
    import re
    m = re.search(r'\{[\s\S]*\}', text)
    if m:
        try:
            obj = json.loads(m.group(0))
            return {
                "summary": str(obj.get("summary", "")),
                "purpose": str(obj.get("purpose", "")),
                "capabilities": list(obj.get("capabilities", [])),
                "notable_functions": list(obj.get("notable_functions", [])),
            }
        except (json.JSONDecodeError, ValueError):
            pass

    # Fallback: treat full text as summary
    return {
        "summary": text[:500],
        "purpose": "",
        "capabilities": [],
        "notable_functions": [],
    }
