"""get_callees tool: call sites in a function with target status."""
from revvy.tools.resolve import resolve

SCHEMA = {
    "name": "get_callees",
    "description": "All call sites in a function and what they call.",
    "parameters": {
        "type": "object",
        "properties": {"target": {"type": "string"}},
        "required": ["target"],
    },
}


def run(store, args: dict) -> str:
    target = args.get("target", "")
    addr = resolve(store, target)
    if addr is None:
        return f"ERROR: unknown target {target!r}"

    fn = store.function(addr)
    if not fn:
        return f"ERROR: no data for function {addr}"

    name = fn.get("name", addr)
    callees = fn.get("callees", [])
    noise = store.noise()

    lines = [f"CALLEES of {name} @{addr} ({len(callees)} sites)"]

    # Also check callgraph for indirect calls
    indirect = [
        e for e in store.callgraph()
        if e.get("from") == addr and e.get("kind") == "indirect"
    ]

    for c in callees:
        at = c.get("at", "?")
        to = c.get("to")
        cname = c.get("name", to or "?")
        external = c.get("external", False)

        if external:
            status = f"import"
            # Find lib from imports
            for imp in store.imports():
                if imp.get("name") == cname:
                    lib = imp.get("lib", "")
                    if lib:
                        status = f"import {lib}"
                    break
        elif to and to in noise:
            reason = noise[to].get("skip", "noise")
            status = f"noise ({reason})"
        elif to:
            note = store.note(to)
            if note:
                s = note.get("status", "unknown")
                if s in ("verified", "partial", "auto"):
                    summary = note.get("summary", "")[:60]
                    status = f'{s}: "{summary}"'
                elif s == "unverified":
                    status = "unverified (no trusted summary)"
                else:
                    status = s
            else:
                # Check if it's in the frontier
                frontier = store.frontier()
                state = frontier.get("state", {}).get(to)
                scc = frontier.get("scc", {})
                if state == "pending":
                    if to in scc:
                        status = "pending (recursion) — use get_function if needed"
                    else:
                        status = "pending"
                elif state == "done":
                    status = "done (no note)"
                else:
                    status = f"{to}"
        else:
            status = "unknown"

        lines.append(f"{at:<16}  {cname:<20}  {status}")

    for e in indirect:
        at = e.get("at", "?")
        operand = e.get("operand", "?")
        lines.append(f"{at:<16}  {'?':<20}  indirect  {operand}")

    return "\n".join(lines)
