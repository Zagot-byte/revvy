#!/usr/bin/env python3
"""Frontier: reachability, Tarjan SCC condensation, bottom-up ordering, caps.

See docs/4-agent.md frontier section.
"""
from __future__ import annotations
import json
import sys
from collections import defaultdict


# ── Tarjan SCC ────────────────────────────────────────────────────────────────

def tarjan_scc(adj: dict[str, list[str]]) -> list[list[str]]:
    """Return SCCs in reverse topological order (leaves first)."""
    index_counter = [0]
    stack: list[str] = []
    lowlinks: dict[str, int] = {}
    index: dict[str, int] = {}
    on_stack: set[str] = set()
    sccs: list[list[str]] = []

    def strongconnect(v: str):
        index[v] = index_counter[0]
        lowlinks[v] = index_counter[0]
        index_counter[0] += 1
        stack.append(v)
        on_stack.add(v)

        for w in adj.get(v, []):
            if w not in index:
                strongconnect(w)
                lowlinks[v] = min(lowlinks[v], lowlinks[w])
            elif w in on_stack:
                lowlinks[v] = min(lowlinks[v], index[w])

        if lowlinks[v] == index[v]:
            scc: list[str] = []
            while True:
                w = stack.pop()
                on_stack.discard(w)
                scc.append(w)
                if w == v:
                    break
            sccs.append(scc)

    # Avoid Python recursion limit on deep graphs
    import sys as _sys
    old_limit = _sys.getrecursionlimit()
    _sys.setrecursionlimit(max(old_limit, 10000))
    try:
        for v in list(adj.keys()):
            if v not in index:
                strongconnect(v)
    finally:
        _sys.setrecursionlimit(old_limit)

    return sccs  # already in reverse-topo order (leaves first)


def condensation_dag(sccs: list[list[str]], adj: dict[str, list[str]]) -> tuple[dict, dict]:
    """
    Build the SCC condensation DAG.
    Returns (scc_of: addr→scc_id, dag: scc_id→[scc_id]) where scc_id = index into sccs.
    """
    scc_of: dict[str, int] = {}
    for i, scc in enumerate(sccs):
        for v in scc:
            scc_of[v] = i

    dag: dict[int, set[int]] = defaultdict(set)
    for v in adj:
        sv = scc_of.get(v)
        if sv is None:
            continue
        for w in adj.get(v, []):
            sw = scc_of.get(w)
            if sw is not None and sw != sv:
                dag[sv].add(sw)

    return scc_of, {k: list(v) for k, v in dag.items()}


# ── Roots discovery ───────────────────────────────────────────────────────────

def find_roots(funcs: dict, store) -> list[tuple[str, str]]:
    """
    Return [(addr, reason)] for entry points.
    Priority: 'main' name, entry section addresses, exported symbols, largest function.
    """
    exports = {e.get("addr", ""): e.get("name", "") for e in store.exports()}
    entries = {e.get("vaddr", "") for e in (store.meta().get("entries") or [])}

    roots: list[tuple[str, str]] = []
    seen: set[str] = set()

    for addr, fn in funcs.items():
        name = fn.get("name", "")
        if name in ("main", "_main", "WinMain") and addr not in seen:
            roots.append((addr, "main"))
            seen.add(addr)

    for addr, fn in funcs.items():
        if addr in entries and addr not in seen:
            roots.append((addr, "entry"))
            seen.add(addr)

    for addr, fn in funcs.items():
        if addr in exports and addr not in seen:
            roots.append((addr, f"export:{exports[addr]}"))
            seen.add(addr)

    # Fallback: largest function by instruction count
    if not roots:
        best = max(funcs.values(), key=lambda f: f.get("n_instructions", 0), default=None)
        if best:
            addr = best["addr"]
            if addr not in seen:
                roots.append((addr, "largest"))

    return roots


# ── BFS reachability ──────────────────────────────────────────────────────────

def bfs_reachable(start: list[str], adj: dict[str, list[str]]) -> dict[str, int]:
    """Return {addr: depth} for all reachable nodes."""
    visited: dict[str, int] = {}
    queue = [(s, 0) for s in start]
    while queue:
        node, depth = queue.pop(0)
        if node in visited:
            continue
        visited[node] = depth
        for nxt in adj.get(node, []):
            if nxt not in visited:
                queue.append((nxt, depth + 1))
    return visited


# ── Build frontier ────────────────────────────────────────────────────────────

def build_frontier(store, config: dict) -> dict:
    """
    Build the analysis frontier.
    Returns {roots, order, unreached, cut, state, sccs, entries}.
    See docs/4-agent.md.
    """
    all_funcs = store.functions()
    funcs = {f["addr"]: f for f in all_funcs}
    noise = store.noise()
    callgraph = store.callgraph()

    # Build adjacency (noise excluded)
    adj: dict[str, list[str]] = defaultdict(list)
    for edge in callgraph:
        frm = edge.get("from", "")
        to = edge.get("to", "")
        if frm and to and frm in funcs and to in funcs:
            if frm not in noise and to not in noise:
                adj[frm].append(to)
    # Ensure every non-noise func appears in adj (even if no outgoing edges)
    for addr in funcs:
        if addr not in noise:
            adj.setdefault(addr, [])

    # Tarjan SCC → condensation
    sccs = tarjan_scc(adj)
    scc_of, dag = condensation_dag(sccs, adj)

    # Roots
    root_pairs = find_roots(funcs, store)
    root_addrs = [addr for addr, _ in root_pairs]

    # Reachability from roots
    scc_root_ids = {scc_of[r] for r in root_addrs if r in scc_of}
    scc_adj: dict[int, list[int]] = {k: list(v) for k, v in dag.items()}
    for sid in range(len(sccs)):
        scc_adj.setdefault(sid, [])
    scc_reach = bfs_reachable(list(scc_root_ids), scc_adj)
    reachable_sccs = set(scc_reach.keys())

    # Bottom-up order: SCCs are already in reverse-topo (leaves first) from Tarjan
    # Flatten SCCs in that order, skip noise, skip unreachable if scope=reachable
    scope = config.get("agent", {}).get("scope", "reachable")
    order: list[str] = []
    unreached: list[str] = []
    scc_records: list[dict] = []

    for i, scc in enumerate(sccs):
        members = [a for a in scc if a not in noise and a in funcs]
        if not members:
            continue
        is_reached = i in reachable_sccs
        is_cycle = len(members) > 1

        scc_records.append({
            "id": i,
            "members": members,
            "is_cycle": is_cycle,
            "reached": is_reached,
        })

        if scope == "reachable" and not is_reached:
            unreached.extend(members)
        else:
            # Within an SCC, order by size ascending (smaller = more likely leaf-like)
            members_sorted = sorted(members, key=lambda a: funcs[a].get("size", 0))
            order.extend(members_sorted)

    # Also put unreached non-noise funcs that aren't in any SCC edge
    for addr in funcs:
        if addr in noise:
            continue
        if addr not in scc_of:
            unreached.append(addr)

    # Apply cap
    max_functions = config.get("agent", {}).get("max_functions", 500)
    cut: list[str] = []
    if len(order) > max_functions:
        cut = order[max_functions:]
        order = order[:max_functions]

    return {
        "roots": [{"addr": a, "why": w} for a, w in root_pairs],
        "order": order,
        "unreached": unreached,
        "cut": cut,
        "entries": root_addrs,
        "sccs": scc_records,
        "state": {addr: "pending" for addr in order},
    }


def main():
    if len(sys.argv) < 2:
        print("Usage: python -m revvy.agent.frontier <work_dir>", file=sys.stderr)
        sys.exit(2)
    from revvy.facts.store import FileStore
    store = FileStore(sys.argv[1])
    result = build_frontier(store, {})
    print(json.dumps({
        "roots": result["roots"],
        "order_len": len(result["order"]),
        "unreached": len(result["unreached"]),
        "cut": len(result["cut"]),
        "sccs": len(result["sccs"]),
    }, indent=2))


if __name__ == "__main__":
    main()
