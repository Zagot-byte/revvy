#!/usr/bin/env python3
"""Prose grounding: scan free text for ungrounded addresses/strings/names."""
from __future__ import annotations
import re


def scan(text: str, fn_data: dict, store) -> list[str]:
    """
    Scan text for tokens that look like facts but can't be verified.
    Returns list of warning strings.
    """
    warnings = []
    if not text:
        return warnings

    # Collect known facts
    fn_addr = fn_data.get("addr", "")
    fn_name = fn_data.get("name", "")
    callee_names = {c.get("name", "").lower() for c in fn_data.get("callees", [])}
    callee_names.discard("")
    import_names = {i.lower() for i in fn_data.get("imports_used", [])}
    string_values = {s.get("value", "").lower() for s in fn_data.get("strings", [])}
    var_names = {v["name"].lower() for v in fn_data.get("vars", [])}
    body_addrs: set[str] = set()
    for ins in fn_data.get("disasm", []):
        if ins:
            body_addrs.add(_canon(ins[0]))

    # Scan hex addresses
    hex_pattern = re.compile(r'\b0x[0-9a-fA-F]{4,}\b')
    for m in hex_pattern.finditer(text):
        addr = _canon(m.group())
        if addr and addr != _canon(fn_addr) and addr not in body_addrs:
            # Check it's not in call sites
            call_ats = {_canon(c["at"]) for c in fn_data.get("callees", [])}
            xref_ats = {_canon(x["at"]) for x in fn_data.get("xrefs", [])}
            data_ats = {_canon(d.get("addr", "")) for d in fn_data.get("data_refs", [])}
            if addr not in call_ats and addr not in xref_ats and addr not in data_ats:
                warnings.append(f"mentions address {m.group()} which is not in this function")

    # Scan quoted strings
    quoted_pattern = re.compile(r'"([^"]{3,})"')
    for m in quoted_pattern.finditer(text):
        val = m.group(1).lower()
        if not any(val in sv or sv in val for sv in string_values if sv):
            warnings.append(f"mentions string \"{m.group(1)[:40]}\" not referenced by this function")

    # Scan function-call-like patterns: word( that look like function names
    call_pattern = re.compile(r'\b([a-z_][a-z0-9_]{2,})\s*\(')
    skip = {"if", "for", "while", "switch", "return", "sizeof", "typeof", "printf", "fprintf"}
    for m in call_pattern.finditer(text):
        name = m.group(1).lower()
        if name in skip:
            continue
        if (name not in callee_names and name not in import_names
                and name != fn_name.lower() and name not in var_names):
            warnings.append(f"mentions {m.group(1)}() which is not a callee of this function")

    return warnings


def _canon(addr: str) -> str:
    if not addr:
        return ""
    s = str(addr).strip().lower().lstrip("0x").lstrip("0")
    if not s:
        s = "0"
    return "0x" + s
