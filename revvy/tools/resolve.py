"""Address/name resolution for tools."""
import re


def canon_addr(addr: str) -> str:
    """Canonicalize to 0x + lowercase hex, no padding."""
    s = str(addr).strip()
    if s.lower().startswith("0x"):
        s = s[2:]
    s = s.lstrip("0") or "0"
    return "0x" + s.lower()


def resolve(store, target: str) -> str | None:
    """
    Resolve target to canonical addr. Accepts:
      0x101a20, 00101a20, 101a20     — hex address
      FUN_00101a20, sub_101a20       — Ghidra/IDA style
      parse_config                   — verified/applied name
      strcmp                         — import name
    Returns canonical addr string or None.
    """
    if not target:
        return None
    target = target.strip()

    # 1. Looks like a hex address
    if re.match(r"^(0x)?[0-9a-fA-F]+$", target):
        return canon_addr(target)

    # 2. FUN_xxxx or sub_xxxx style
    m = re.match(r"^(?:FUN|sub|loc|fcn)_([0-9a-fA-F]+)$", target, re.IGNORECASE)
    if m:
        return canon_addr(m.group(1))

    # 3. Name lookup (applied/verified names and function names)
    nm = store.name_map()
    if target in nm:
        return nm[target]

    # 4. Import name lookup
    for imp in store.imports():
        if imp.get("name") == target:
            # Return the thunk address if available, else None
            thunks = imp.get("thunks", [])
            if thunks:
                return canon_addr(thunks[0])
            return None

    return None
