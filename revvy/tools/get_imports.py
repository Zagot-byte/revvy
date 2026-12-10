"""get_imports tool: binary imports list."""

SCHEMA = {
    "name": "get_imports",
    "description": "Imported functions of the binary.",
    "parameters": {
        "type": "object",
        "properties": {
            "filter": {"type": "string", "description": "substring filter"},
        },
    },
}


def run(store, args: dict) -> str:
    filt = args.get("filter", "").lower()
    imports = store.imports()

    if filt:
        imports = [i for i in imports if filt in i.get("name", "").lower()]

    if not imports:
        return f"IMPORTS (0){' matching ' + repr(filt) if filt else ''}"

    # Build callee usage index
    usage: dict[str, list[str]] = {}
    for fn in store.functions():
        fname = fn.get("name", fn.get("addr", ""))
        for c in fn.get("callees", []):
            if c.get("external"):
                cname = c.get("name", "")
                usage.setdefault(cname, []).append(fname)

    lines = [f"IMPORTS ({len(imports)})"]
    for imp in imports:
        name = imp.get("name", "?")
        lib = imp.get("lib", "")
        callers = usage.get(name, [])[:5]
        used_by = ", ".join(callers) if callers else "—"
        lines.append(f"{name:<30}  {lib:<20}  used_by: {used_by}")

    return "\n".join(lines)
