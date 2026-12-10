"""get_function tool: decompiled C of a function."""
from revvy.tools.resolve import resolve, canon_addr

SCHEMA = {
    "name": "get_function",
    "description": "Decompiled C code of a function. Use page for long functions.",
    "parameters": {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "address or name"},
            "page": {"type": "integer", "minimum": 1, "default": 1},
        },
        "required": ["target"],
    },
}

_CHARS_PER_PAGE = 14000  # ~4000 tokens at 3.5 chars/token


def run(store, args: dict) -> str:
    target = args.get("target", "")
    page = max(1, int(args.get("page", 1)))

    addr = resolve(store, target)
    if addr is None:
        known = [f.get("name", f.get("addr", "")) for f in store.functions()[:10]]
        return f"ERROR: unknown target {target!r}. Known functions (first 10): {', '.join(known)}"

    fn = store.function(addr)
    if not fn:
        return f"ERROR: no data for function {addr}"

    name = fn.get("name", addr)
    size = fn.get("size", 0)
    decomp = fn.get("decomp")

    if decomp is None:
        err = fn.get("decomp_error", "unknown error")
        return f"FUNCTION {name} @{addr} size {size}\nNO DECOMPILATION ({err}). Use get_disassembly."

    # Paginate
    pages = [decomp[i : i + _CHARS_PER_PAGE] for i in range(0, max(1, len(decomp)), _CHARS_PER_PAGE)]
    total_pages = len(pages)
    if page > total_pages:
        page = total_pages

    chunk = pages[page - 1]
    truncated = page < total_pages

    header = f"FUNCTION {name} @{addr} size {size} · page {page}/{total_pages}"
    body = chunk
    if truncated:
        body += f"\n… [truncated: use page={page + 1} for more]"

    return f"{header}\n{body}"
