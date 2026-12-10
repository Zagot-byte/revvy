"""get_disassembly tool: disassembly of a function or address range."""
from revvy.tools.resolve import resolve

SCHEMA = {
    "name": "get_disassembly",
    "description": "Disassembly of a function, or of an address range inside it.",
    "parameters": {
        "type": "object",
        "properties": {
            "target": {"type": "string"},
            "start": {"type": "string", "description": "optional start address"},
            "count": {"type": "integer", "minimum": 1, "maximum": 200, "default": 80},
        },
        "required": ["target"],
    },
}


def run(store, args: dict) -> str:
    target = args.get("target", "")
    start = args.get("start")
    count = min(200, max(1, int(args.get("count", 80))))

    addr = resolve(store, target)
    if addr is None:
        return f"ERROR: unknown target {target!r}"

    fn = store.function(addr)
    if not fn:
        return f"ERROR: no data for function {addr}"

    name = fn.get("name", addr)
    disasm = fn.get("disasm", [])

    if not disasm:
        return f"DISASM {name} @{addr}\nNo disassembly available."

    # Filter by start address if provided
    if start:
        start_addr = resolve(store, start) or start
        disasm = [row for row in disasm if row[0] >= start_addr]

    disasm = disasm[:count]

    # Build callee name lookup for annotation
    callees = {c.get("at"): c for c in fn.get("callees", [])}

    lines = [f"DISASM {name} @{addr} ({len(disasm)} insns)"]
    for row in disasm:
        # row is [addr, mnemonic, operands] or similar
        if isinstance(row, list):
            iaddr = row[0] if len(row) > 0 else ""
            mnem = row[1] if len(row) > 1 else ""
            ops = row[2] if len(row) > 2 else ""
        elif isinstance(row, dict):
            iaddr = row.get("addr", row.get("offset", ""))
            mnem = row.get("disasm", row.get("mnemonic", ""))
            ops = row.get("opcode", row.get("operands", ""))
        else:
            continue

        line = f"{iaddr:<14}  {mnem:<8}  {ops}"

        # Annotate calls
        if iaddr in callees:
            callee = callees[iaddr]
            cname = callee.get("name", callee.get("to", "?"))
            line += f"  → {cname}"
        elif mnem.upper() in ("CALL", "BL", "BLX", "CALLQ"):
            line += "  ← call"

        lines.append(line)

    return "\n".join(lines)
