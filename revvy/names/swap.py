#!/usr/bin/env python3
"""Name swap: substitute verified names into decompiled C text.

For every FUN_<hex> token whose address has an applied name in the
notes, substitute the name. First occurrence in a message also shows
the original in brackets: read_line [FUN_00101300].

See docs/7-output.md naming section A.
"""
from __future__ import annotations
import re

_FUN_RE = re.compile(r'\bFUN_([0-9a-fA-F]+)\b')


def swap_names(text: str, store) -> str:
    """Replace FUN_xxxx tokens with verified names from store."""
    if not text:
        return text

    name_map = store.name_map()  # {name: addr}
    # Build reverse: addr -> name
    addr_to_name: dict[str, str] = {}
    for name, addr in name_map.items():
        addr_to_name[_norm(addr)] = name

    seen: set[str] = set()

    def replace(m: re.Match) -> str:
        hex_part = m.group(1).lstrip("0") or "0"
        addr = "0x" + hex_part.lower()
        norm = _norm(addr)
        new_name = addr_to_name.get(norm)
        if not new_name:
            return m.group(0)
        original = m.group(0)
        if norm not in seen:
            seen.add(norm)
            return f"{new_name} [{original}]"
        return new_name

    return _FUN_RE.sub(replace, text)


def _norm(addr: str) -> str:
    s = str(addr).lower().lstrip("0x").lstrip("0") or "0"
    return "0x" + s
