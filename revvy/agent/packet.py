#!/usr/bin/env python3
"""Build the seed packet for one episode.

The seed packet is the function-specific part of the first user message.
Pre-loading known facts means the model rarely needs extra tool calls.
See docs/4-agent.md seed packet section.
"""
from __future__ import annotations
from revvy.agent.budget import Budget


def build_packet(addr: str, store, budget: Budget, config: dict) -> str:
    """
    Build the TASK + SEED PACKET text for function at addr.
    Returns a string ready to be the user message after the brief.
    """
    fn = store.function(addr)
    if not fn:
        return f"TASK: Explain function @{addr}\n\nERROR: function not found in fact store."

    name = fn.get("name", f"FUN_{addr}")
    size = fn.get("size", 0)
    n_ins = fn.get("n_instructions", 0)
    noise = store.noise()
    frontier = store.frontier()
    depth = frontier.get("depth", {}).get(addr, "?")
    scc_id = frontier.get("scc", {}).get(addr)

    # Who calls this function
    xrefs = fn.get("xrefs", [])
    caller_summary = ""
    if xrefs:
        callers = []
        for x in xrefs[:3]:
            caller_addr = x.get("from", "")
            caller_fn = store.function(caller_addr) if caller_addr else None
            caller_name = caller_fn.get("name", caller_addr) if caller_fn else caller_addr
            callers.append(f"{caller_name} @{caller_addr} (at {x.get('at','')})")
        caller_summary = "Called by: " + "; ".join(callers)
        if len(xrefs) > 3:
            caller_summary += f" (+{len(xrefs)-3} more)"

    lines = [
        f"TASK: Explain function {name} @{addr} (size {size} bytes, {n_ins} instructions)."
    ]
    if caller_summary:
        lines.append(caller_summary)
    if depth != "?":
        lines.append(f"Depth {depth} from entry.")
    lines.append("")

    # ── Decompiled C ──
    decomp = fn.get("decomp", "")
    if decomp:
        # Apply name swap
        from revvy.names.swap import swap_names
        decomp_swapped = swap_names(decomp, store)
        budget_decomp = budget.decomp_max
        pages = _paginate(decomp_swapped, budget_decomp, budget)
        total_pages = len(pages)
        page1 = pages[0] if pages else ""
        lines.append(f"DECOMPILED C (page 1/{total_pages}):")
        lines.append(page1)
        if total_pages > 1:
            lines.append(f"… page 1/{total_pages} — call get_function(page=2) for more")
    else:
        lines.append("DECOMPILED C: not available — use get_disassembly")
        # Include disassembly as fallback
        disasm = fn.get("disasm", [])
        if disasm:
            disasm_lines = [f"{ins[0]}  {ins[1]}  {ins[2]}" for ins in disasm[:60]]
            disasm_text = "\n".join(disasm_lines)
            disasm_text = budget.truncate(disasm_text, budget.decomp_max, "\n… [truncated]")
            lines.append(f"DISASSEMBLY (first {min(60,len(disasm))} instructions):")
            lines.append(disasm_text)
    lines.append("")

    # ── Callees ──
    callees = fn.get("callees", [])
    if callees:
        lines.append(f"CALLS ({len(callees)} sites):")
        callees_text_lines = []
        budget_used = 0
        for c in callees:
            at = c.get("at", "")
            target = c.get("to", c.get("target", ""))
            if c.get("kind") == "indirect":
                line = f"{at}  ?  indirect  {c.get('operand','')}"
            else:
                callee_name = c.get("name", target or "?")
                # Check if callee is noise/library/import
                note = store.note(target) if target else None
                if note:
                    status = note.get("status", "pending")
                    if status in ("verified", "partial", "auto"):
                        summary1 = note.get("summary", "")[:60]
                        line = f"{at}  {callee_name}  {target}  note: {status} \"{summary1}\""
                    else:
                        line = f"{at}  {callee_name}  {target}  pending"
                elif target and noise.get(target):
                    skip = noise[target].get("skip", "")
                    if skip in ("plt", "external", "tiny-import"):
                        line = f"{at}  {callee_name}  import"
                    else:
                        line = f"{at}  {callee_name}  {skip}"
                elif scc_id and frontier.get("scc", {}).get(target) == scc_id:
                    line = f"{at}  {callee_name}  {target}  pending (recursion) — use get_function if needed"
                else:
                    line = f"{at}  {callee_name}  {target or '?'}"

            tok_est = budget.estimate(line)
            if budget_used + tok_est > budget.callees_max:
                callees_text_lines.append(f"… [{len(callees) - len(callees_text_lines)} more — use get_callees]")
                break
            callees_text_lines.append(line)
            budget_used += tok_est

        lines.append("\n".join(callees_text_lines))
        lines.append("")

    # ── Strings ──
    strings = fn.get("strings", [])
    if strings:
        lines.append(f"STRINGS ({len(strings)} referenced):")
        str_lines = []
        budget_used = 0
        for s in strings:
            val = s.get("value", "")[:200]
            at = s.get("at", "")
            str_addr = s.get("addr", s.get("str_addr", ""))
            line = f"{at}  {str_addr}  \"{val}\""
            tok_est = budget.estimate(line)
            if budget_used + tok_est > budget.strings_max:
                str_lines.append(f"… [{len(strings)-len(str_lines)} more — use get_strings]")
                break
            str_lines.append(line)
            budget_used += tok_est
        lines.append("\n".join(str_lines))
        lines.append("")

    # ── Constants ──
    consts = fn.get("consts", [])
    if consts:
        const_items = [f"{c.get('value','')}@{c.get('at','')}" for c in consts[:12]]
        lines.append("CONSTANTS: " + "  ".join(const_items))
        lines.append("")

    # ── Variables ──
    vars_ = fn.get("vars", [])
    if vars_:
        var_items = [f"{v['name']} {v.get('type','')}" for v in vars_[:20]]
        lines.append("VARIABLES: " + " · ".join(var_items))
        lines.append("")

    # ── Renaming instructions ──
    locals_setting = config.get("agent", {}).get("locals", "top")
    if locals_setting == "none":
        pass
    elif locals_setting == "all":
        lines.append("Rename all locals to meaningful names.")
    else:  # top
        n = budget.locals_top
        lines.append(f"Rename up to {n} locals (most important first).")

    lines.append("When done, call submit_note.")

    return "\n".join(lines)


def _paginate(text: str, tokens_per_page: int, budget: Budget) -> list[str]:
    """Split text into pages of approx tokens_per_page each."""
    max_chars = int(tokens_per_page * budget.chars_per_token)
    if len(text) <= max_chars:
        return [text]
    pages = []
    while text:
        pages.append(text[:max_chars])
        text = text[max_chars:]
    return pages
