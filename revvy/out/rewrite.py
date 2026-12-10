#!/usr/bin/env python3
"""Write renamed C files to rewrite/.

Each file: <addr>_<name>.c with a summary comment header.
See docs/7-output.md rewrite section.
"""
from __future__ import annotations
import re
from pathlib import Path


def write_rewrite(out_dir: str, store, config: dict) -> int:
    """Write rewrite/<addr>_<name>.c for each analysed function. Returns count."""
    rw_dir = Path(out_dir) / "rewrite"
    rw_dir.mkdir(parents=True, exist_ok=True)

    frontier = store.frontier()
    order = frontier.get("order", [])
    noise = store.noise()
    count = 0

    for addr in order:
        if addr in noise:
            continue
        fn = store.function(addr)
        if not fn:
            continue
        note = store.note(addr)
        if not note:
            continue
        status = note.get("status", "")
        if status not in ("verified", "partial", "auto"):
            continue

        # Choose file name
        applied_name = note.get("name") or fn.get("name", addr)
        safe_name = _safe_ident(applied_name)
        filename = f"{addr}_{safe_name}.c"

        # Apply name swaps to decompiled C
        decomp = fn.get("decomp", "")
        if decomp:
            from revvy.names.swap import swap_names
            decomp = swap_names(decomp, store)
            # Also apply local variable renames
            params = note.get("params", {})
            locals_ = note.get("locals", {})
            for old, new in {**params, **locals_}.items():
                decomp = _rename_var(decomp, old, new)

        # Build header comment
        summary = note.get("summary", "")
        claims = note.get("claims", [])
        claim_lines = "\n".join(
            f" * - {c.get('text', '')}"
            for c in claims[:6]
        )
        tags = ", ".join(note.get("tags", []))
        disasm_note = "" if decomp else " * (decompilation not available)\n"

        header = f"""\
/* {applied_name} @ {addr}
 * Status : {status}
 * Tags   : {tags or "(none)"}
 *
 * {summary}
 *
{claim_lines}
{disasm_note} */
"""

        body = decomp or _disasm_fallback(fn)
        content = header + "\n" + body + "\n"

        path = rw_dir / filename
        path.write_text(content)
        count += 1

    return count


def _rename_var(text: str, old: str, new: str) -> str:
    """Word-boundary replace old var name with new."""
    if not old or not new or old == new:
        return text
    return re.sub(r'\b' + re.escape(old) + r'\b', new, text)


def _safe_ident(name: str) -> str:
    """Make a filesystem-safe version of an identifier."""
    s = re.sub(r'[^a-zA-Z0-9_]', '_', name)
    return s[:40] or "unknown"


def _disasm_fallback(fn: dict) -> str:
    """Format disassembly as C comment when no decomp available."""
    disasm = fn.get("disasm", [])
    if not disasm:
        return "/* no disassembly available */"
    lines = ["/* disassembly:"]
    for ins in disasm:
        if ins:
            lines.append(f" * {ins[0]}  {ins[1]}  {ins[2] if len(ins)>2 else ''}")
    lines.append(" */")
    return "\n".join(lines)
