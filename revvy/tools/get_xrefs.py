"""get_xrefs tool: callers and references to a function."""
from revvy.tools.resolve import resolve

SCHEMA = {
    "name": "get_xrefs",
    "description": "Callers and references to a function.",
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
    xrefs = fn.get("xrefs", [])

    # Also check callgraph for callers
    cg_callers = [
        e for e in store.callgraph()
        if e.get("to") == addr
    ]

    # Merge, deduplicate by 'at'
    seen = set()
    all_xrefs = []
    for x in xrefs:
        key = x.get("at")
        if key and key not in seen:
            seen.add(key)
            all_xrefs.append(x)
    for e in cg_callers:
        key = e.get("at")
        if key and key not in seen:
            seen.add(key)
            all_xrefs.append({
                "at": e.get("at"),
                "from": e.get("from"),
                "kind": e.get("kind", "call"),
            })

    lines = [f"XREFS to {name} @{addr} ({len(all_xrefs)})"]

    funcs_by_addr = {f.get("addr"): f for f in store.functions()}

    for x in all_xrefs:
        at = x.get("at", "?")
        frm = x.get("from", "")
        kind = x.get("kind", "call")
        caller_fn = funcs_by_addr.get(frm, {})
        caller_name = caller_fn.get("name", frm or "?")
        lines.append(f"{at:<16}  {kind:<6}  from {caller_name} @{frm}")

    return "\n".join(lines)
