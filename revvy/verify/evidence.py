#!/usr/bin/env python3
"""Evidence verification: resolve each claim's evidence against facts.

See docs/6-prompts-verify.md for the full rules.
"""
from __future__ import annotations
import re


def verify_note(raw_note: dict, fn_data: dict, store) -> dict:
    """
    Verify a raw note against facts for the function at fn_data["addr"].
    Returns VerifyResult dict with per-claim verdicts and failures list.

    fn_data = fn/<addr>.json content.
    """
    failures = []
    good_claims = []
    bad_claims = []

    addr = fn_data.get("addr", "")
    # Build lookup sets from fn_data
    call_sites = {_canon(c["at"]): c for c in fn_data.get("callees", [])}
    call_to_names = {}  # target_name -> list of call sites
    for c in fn_data.get("callees", []):
        name = c.get("name", "") or c.get("target_name", "") or ""
        if name:
            call_to_names.setdefault(name.lower(), []).append(_canon(c["at"]))

    string_refs = {_canon(s["at"]): s for s in fn_data.get("strings", [])}
    string_values = {s["value"]: s for s in fn_data.get("strings", [])}
    # Also index by str_addr
    string_by_addr = {}
    for s in fn_data.get("strings", []):
        string_by_addr[_canon(s.get("addr", s.get("str_addr", "")))] = s

    consts = {_canon(c["at"]): c for c in fn_data.get("consts", [])}
    const_values = {}
    for c in fn_data.get("consts", []):
        const_values.setdefault(_normalise_int(c.get("value", "")), []).append(_canon(c["at"]))

    disasm_addrs = {_canon(ins[0]) for ins in fn_data.get("disasm", []) if ins}
    # Body addresses (from body ranges)
    body_addrs = set()
    for rng in fn_data.get("body", []):
        body_addrs.add(_canon(rng[0]))
    body_addrs |= disasm_addrs

    xref_ats = {_canon(x["at"]): x for x in fn_data.get("xrefs", [])}
    data_refs = {_canon(d["addr"]): d for d in fn_data.get("data_refs", [])}
    imports_used = set(fn_data.get("imports_used", []))
    var_names = {v["name"] for v in fn_data.get("vars", [])}

    # Get notes for callees from store
    callee_note_cache: dict[str, dict | None] = {}

    def _get_callee_note(callee_ref: str) -> dict | None:
        if callee_ref in callee_note_cache:
            return callee_note_cache[callee_ref]
        # Try resolving as addr or name
        try:
            resolved = store.resolve(callee_ref)
            if resolved:
                note = store.note(resolved)
                callee_note_cache[callee_ref] = note
                return note
        except Exception:
            pass
        callee_note_cache[callee_ref] = None
        return None

    for idx, claim in enumerate(raw_note.get("claims", [])):
        claim_text = claim.get("text", "")
        evidence_list = claim.get("evidence", [])
        item_failures = []

        for ev in evidence_list:
            kind = ev.get("kind", "")
            fail_msg = _check_evidence(
                kind, ev, addr,
                call_sites, call_to_names,
                string_refs, string_values, string_by_addr,
                consts, const_values,
                body_addrs, xref_ats, data_refs,
                imports_used, fn_data, store, _get_callee_note
            )
            if fail_msg:
                item_failures.append(fail_msg)

        if item_failures:
            bad_claims.append({
                **claim, "ok": False,
                "reason": "; ".join(item_failures)
            })
            failures.append(
                f"claim {idx + 1} \"{claim_text[:80]}\": "
                + "; ".join(item_failures)
            )
        else:
            good_claims.append({**claim, "ok": True, "reason": None})

    # Determine status
    if not good_claims and not bad_claims:
        status = "unverified"
    elif not bad_claims:
        status = "verified"
    elif good_claims:
        status = "partial"
    else:
        status = "unverified"

    return {
        "status": status,
        "good_claims": good_claims,
        "bad_claims": bad_claims,
        "failures": failures,
    }


def verify_names(raw_note: dict, fn_data: dict) -> tuple[dict, dict, list[str]]:
    """
    Verify name_guess, params, locals.
    Returns (accepted_params, accepted_locals, name_failures).
    """
    failures = []
    var_names_by_kind: dict[str, str] = {}
    for v in fn_data.get("vars", []):
        var_names_by_kind[v["name"]] = v.get("kind", "")

    # Validate name_guess
    name_guess = raw_note.get("name_guess", "")
    if name_guess:
        if not re.match(r'^[a-z_][a-z0-9_]{1,40}$', name_guess):
            failures.append(f"name_guess '{name_guess}' is not valid snake_case (max 40 chars)")
            name_guess = ""
        elif re.match(r'^(FUN_|sub_)', name_guess):
            failures.append(f"name_guess '{name_guess}' looks auto-generated, not a meaningful name")
            name_guess = ""

    # Validate params
    accepted_params = {}
    for old_name, new_name in raw_note.get("params", {}).items():
        if var_names_by_kind.get(old_name) == "param":
            if _valid_var_name(new_name):
                accepted_params[old_name] = new_name
            else:
                failures.append(f"params: '{new_name}' is not a valid C identifier")
        else:
            failures.append(
                f"params: '{old_name}' is not a parameter of this function. "
                f"Params: {[k for k,v in var_names_by_kind.items() if v=='param']}"
            )

    # Validate locals
    accepted_locals = {}
    rejected_locals = []
    for old_name, new_name in raw_note.get("locals", {}).items():
        if var_names_by_kind.get(old_name) == "local":
            if _valid_var_name(new_name):
                accepted_locals[old_name] = new_name
            else:
                failures.append(f"locals: '{new_name}' is not a valid C identifier")
        else:
            rejected_locals.append(old_name)

    if rejected_locals:
        all_locals = [k for k, v in var_names_by_kind.items() if v == "local"]
        failures.append(
            f"locals: {rejected_locals} are not local variables of this function. "
            f"Locals: {all_locals}"
        )

    return accepted_params, accepted_locals, failures


# ── helpers ─────────────────────────────────────────────────────────────────

def _check_evidence(
    kind, ev, fn_addr,
    call_sites, call_to_names,
    string_refs, string_values, string_by_addr,
    consts, const_values,
    body_addrs, xref_ats, data_refs,
    imports_used, fn_data, store, get_callee_note
) -> str | None:
    """Return failure message, or None if the evidence passes."""
    if kind == "call":
        return _check_call(ev, call_sites, call_to_names, fn_data)
    elif kind == "string":
        return _check_string(ev, string_refs, string_values, string_by_addr)
    elif kind == "import":
        return _check_import(ev, imports_used)
    elif kind == "const":
        return _check_const(ev, consts, const_values)
    elif kind == "line":
        return _check_line(ev, body_addrs)
    elif kind == "data":
        return _check_data(ev, data_refs)
    elif kind == "note":
        return _check_note(ev, fn_data, store, get_callee_note)
    elif kind == "xref":
        return _check_xref(ev, xref_ats)
    else:
        return f"unknown evidence kind '{kind}'"


def _check_call(ev, call_sites, call_to_names, fn_data) -> str | None:
    at = _canon(ev.get("at", ""))
    callee = ev.get("callee", "")

    if at:
        if at not in call_sites:
            known = sorted(call_sites.keys())[:5]
            return (f"call site {at} not in function. "
                    f"Call sites: {known}...")
        # Callee name must match (loosely)
        site = call_sites[at]
        site_name = (site.get("name", "") or site.get("target_name", "") or "").lower()
        if callee and callee.lower() not in ("?", "indirect"):
            if callee.lower() != site_name and not site_name.endswith(callee.lower()):
                return (f"call at {at} goes to '{site_name}', not '{callee}'")
    elif callee and callee.lower() not in ("?", "indirect"):
        # No at given: must appear exactly once
        matches = call_to_names.get(callee.lower(), [])
        if not matches:
            known = sorted(call_to_names.keys())[:5]
            return f"'{callee}' is not called by this function. Callees: {known}"
        if len(matches) > 1:
            return (f"'{callee}' is called at multiple sites {matches[:3]}. "
                    "Provide 'at' to disambiguate.")
    else:
        return "call evidence needs 'callee' or 'at'"
    return None


def _check_string(ev, string_refs, string_values, string_by_addr) -> str | None:
    value = ev.get("value", "")
    addr = _canon(ev.get("addr", ""))

    if addr:
        if addr not in string_by_addr:
            return f"string address {addr} not referenced by this function"
        if value:
            actual = string_by_addr[addr].get("value", "")
            if value.lower() not in actual.lower():
                return f"string at {addr} is \"{actual[:40]}\", not \"{value[:40]}\""
    elif value:
        # Substring match
        found = any(value.lower() in s.lower() for s in string_values)
        if not found:
            known = list(string_values.keys())[:3]
            return (f"string \"{value[:40]}\" not referenced by this function. "
                    f"Strings: {known}")
    else:
        return "string evidence needs 'value' or 'addr'"
    return None


def _check_import(ev, imports_used) -> str | None:
    name = ev.get("name", "")
    if not name:
        return "import evidence needs 'name'"
    if name not in imports_used and name.lower() not in {i.lower() for i in imports_used}:
        return (f"import '{name}' not used by this function. "
                f"Imports used: {sorted(imports_used)[:5]}")
    return None


def _check_const(ev, consts, const_values) -> str | None:
    at = _canon(ev.get("at", ""))
    value = ev.get("value", "")

    if at:
        if at not in consts:
            known = sorted(consts.keys())[:5]
            return f"constant at {at} not found. Known const sites: {known}"
        if value:
            actual = _normalise_int(consts[at].get("value", ""))
            norm = _normalise_int(value)
            if norm and actual and norm != actual:
                return f"constant at {at} is {consts[at].get('value')}, not {value}"
    elif value:
        norm = _normalise_int(value)
        if norm not in const_values:
            return f"constant value {value} not found in this function"
    else:
        return "const evidence needs 'at' or 'value'"
    return None


def _check_line(ev, body_addrs) -> str | None:
    at = _canon(ev.get("at", ""))
    if not at:
        return "line evidence needs 'at'"
    if at not in body_addrs:
        return f"address {at} is not inside this function's body"
    return None


def _check_data(ev, data_refs) -> str | None:
    addr = _canon(ev.get("addr", ""))
    if not addr:
        return "data evidence needs 'addr'"
    if addr not in data_refs:
        return f"data reference to {addr} not found in this function"
    return None


def _check_note(ev, fn_data, store, get_callee_note) -> str | None:
    callee = ev.get("callee", "")
    if not callee:
        return "note evidence needs 'callee'"
    # Must be a direct callee
    callee_addrs = {c.get("name", "").lower(): c for c in fn_data.get("callees", [])}
    if callee.lower() not in callee_addrs:
        known = list(callee_addrs.keys())[:5]
        return f"'{callee}' is not a direct callee. Callees: {known}"
    note = get_callee_note(callee)
    if note is None:
        return f"callee '{callee}' has no note yet"
    if note.get("status") not in ("verified", "partial", "auto"):
        return f"callee '{callee}' note status is '{note.get('status')}' (not trusted)"
    return None


def _check_xref(ev, xref_ats) -> str | None:
    at = _canon(ev.get("at", ""))
    if not at:
        return "xref evidence needs 'at'"
    if at not in xref_ats:
        known = sorted(xref_ats.keys())[:5]
        return f"xref at {at} not found. Known xrefs: {known}"
    return None


def _canon(addr: str) -> str:
    if not addr:
        return ""
    s = str(addr).strip().lower()
    s = s.lstrip("0x")
    # Remove FUN_ or LAB_ prefix
    for prefix in ("fun_", "lab_", "dat_"):
        if s.startswith(prefix):
            s = s[len(prefix):]
    s = s.lstrip("0")
    if not s:
        s = "0"
    return "0x" + s


def _normalise_int(val: str) -> str | None:
    """Normalise a hex/decimal integer string to decimal string for comparison."""
    if not val:
        return None
    val = val.strip().lower()
    try:
        if val.startswith("0x"):
            return str(int(val, 16))
        return str(int(val))
    except ValueError:
        return None


def _valid_var_name(name: str) -> bool:
    return bool(name) and bool(re.match(r'^[a-zA-Z_][a-zA-Z0-9_]{0,31}$', name))
