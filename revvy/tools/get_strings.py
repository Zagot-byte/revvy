"""get_strings tool: strings referenced by a function."""
from revvy.tools.resolve import resolve

SCHEMA = {
    "name": "get_strings",
    "description": "Strings referenced by a function.",
    "parameters": {
        "type": "object",
        "properties": {"target": {"type": "string"}},
        "required": ["target"],
    },
}

_MAX_STR_LEN = 200


def run(store, args: dict) -> str:
    target = args.get("target", "")
    addr = resolve(store, target)
    if addr is None:
        return f"ERROR: unknown target {target!r}"

    fn = store.function(addr)
    if not fn:
        return f"ERROR: no data for function {addr}"

    name = fn.get("name", addr)
    str_refs = fn.get("strings", fn.get("string_refs", []))

    lines = [f"STRINGS used by {name} @{addr} ({len(str_refs)})"]

    for ref in str_refs:
        at = ref.get("at", "?")
        str_addr = ref.get("addr", ref.get("str_addr", "?"))
        value = ref.get("value", "")

        # Truncate long strings
        display = value
        if len(display) > _MAX_STR_LEN:
            display = display[:_MAX_STR_LEN] + f"…(+{len(value) - _MAX_STR_LEN} chars)"

        # Escape newlines/tabs for readability
        display = display.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")

        lines.append(f'{at:<16}  {str_addr:<18}  "{display}"')

    return "\n".join(lines)
