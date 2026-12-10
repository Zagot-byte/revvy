"""get_summary tool: verified note of another function."""
from revvy.tools.resolve import resolve

SCHEMA = {
    "name": "get_summary",
    "description": "What another function does (its verified note).",
    "parameters": {
        "type": "object",
        "properties": {"target": {"type": "string"}},
        "required": ["target"],
    },
}


def run(store, args: dict) -> str:
    target = args.get("target", "")
    addr = resolve(store, target)

    # Try import lookup (no addr for pure imports)
    if addr is None:
        for imp in store.imports():
            if imp.get("name") == target:
                lib = imp.get("lib", "")
                return f"NOTE {target} [library import{(' ' + lib) if lib else ''}]\nStandard library function."
        return f"ERROR: unknown target {target!r}"

    fn = store.function(addr)
    if not fn:
        return f"ERROR: no data for function {addr}"

    name = fn.get("name", addr)
    note = store.note(addr)

    if note is None:
        # Check frontier state
        frontier = store.frontier()
        state = frontier.get("state", {}).get(addr)
        scc = frontier.get("scc", {})
        if addr in scc:
            return f"NO NOTE: {name} is pending (recursion) — use get_function."
        if state == "pending":
            return f"NO NOTE: {name} is pending."
        noise = store.noise()
        if addr in noise:
            reason = noise[addr].get("skip", "noise")
            return f"NO NOTE: {name} is {reason} (skipped)."
        return f"NO NOTE: {name} has not been analysed yet."

    status = note.get("status", "unknown")
    summary = note.get("summary", "")
    tags = note.get("tags", [])
    claims = note.get("claims", [])

    tag_str = ", ".join(tags) if tags else ""
    header = f"NOTE {name} @{addr} [{status}]{' tags: ' + tag_str if tag_str else ''}"

    lines = [header, summary]
    for claim in claims[:5]:  # Show up to 5 claims
        text = claim.get("text", "")
        ev = claim.get("evidence", [])
        ev_str = "; ".join(
            _fmt_evidence(e) for e in ev[:2]
        )
        lines.append(f"- {text}" + (f"  ({ev_str})" if ev_str else ""))

    return "\n".join(lines)


def _fmt_evidence(e: dict) -> str:
    kind = e.get("kind", "")
    if kind == "call":
        return f"call {e.get('callee', '?')} @{e.get('at', '?')}"
    elif kind == "string":
        v = e.get("value", "")[:40]
        return f'string "{v}"'
    elif kind == "import":
        return f"import {e.get('name', '?')}"
    elif kind == "const":
        return f"const {e.get('value', '?')} @{e.get('at', '?')}"
    elif kind == "note":
        return f"note {e.get('callee', '?')}"
    return kind
