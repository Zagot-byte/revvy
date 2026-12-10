"""Tool registry: maps names to (schema, handler). Import this to call tools."""

_REGISTRY: dict = {}  # name -> (schema, handler)


def register(schema: dict, handler) -> None:
    """Register a tool."""
    _REGISTRY[schema["name"]] = (schema, handler)


def schemas() -> list[dict]:
    """Return OpenAI-style tool schemas for all registered tools."""
    return [
        {"type": "function", "function": schema}
        for schema, _ in _REGISTRY.values()
    ]


def raw_schemas() -> list[dict]:
    """Return raw schema dicts (without 'type'/'function' wrapper)."""
    return [schema for schema, _ in _REGISTRY.values()]


def run(store, tool_call: dict) -> str:
    """
    Execute a tool call. Returns text result or ERROR: ...
    tool_call: {"name": str, "args": dict}
    """
    name = tool_call.get("name", "")
    args = tool_call.get("args", {})

    if name not in _REGISTRY:
        known = list(_REGISTRY.keys())
        return f"ERROR: unknown tool '{name}'. Available: {', '.join(known)}"

    schema, handler = _REGISTRY[name]

    # Validate required args
    required = schema.get("parameters", {}).get("required", [])
    missing = [r for r in required if r not in args]
    if missing:
        return f"ERROR: missing required argument(s): {', '.join(missing)}"

    try:
        return handler(store, args)
    except Exception as e:
        return f"ERROR: {type(e).__name__}: {e}"


# --- Register all tools ---

from revvy.tools import get_function, get_disassembly, get_callees
from revvy.tools import get_xrefs, get_strings, get_summary
from revvy.tools import get_imports, get_data

register(get_function.SCHEMA, get_function.run)
register(get_disassembly.SCHEMA, get_disassembly.run)
register(get_callees.SCHEMA, get_callees.run)
register(get_xrefs.SCHEMA, get_xrefs.run)
register(get_strings.SCHEMA, get_strings.run)
register(get_summary.SCHEMA, get_summary.run)
register(get_imports.SCHEMA, get_imports.run)
register(get_data.SCHEMA, get_data.run)
