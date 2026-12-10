#!/usr/bin/env python3
"""Frontier: reachability, ordering, caps."""
import json
import sys
from pathlib import Path

def build_frontier(store, config: dict) -> dict:
    """
    Build the frontier: roots, reachability, bottom-up order, caps.
    Returns {roots, order, unreached, cut, state}.
    See docs/4-agent.md.
    """
    funcs = {f["addr"]: f for f in store.functions()}
    callgraph = store.callgraph()

    # Roots: main, entry, exports
    roots = set()
    for f in funcs.values():
        if f["name"] in ("main", "entry"):
            roots.add(f["addr"])

    # BFS reachability
    reachable = set()
    pending = list(roots)
    while pending:
        addr = pending.pop(0)
        if addr in reachable:
            continue
        reachable.add(addr)

        # Follow call edges from this function
        for edge in callgraph:
            if edge.get("from") == addr and edge.get("to"):
                if edge["to"] not in reachable:
                    pending.append(edge["to"])

    # Order: bottom-up (simple version: reverse BFS)
    order = sorted(reachable, key=lambda a: (funcs[a].get("size", 0), a), reverse=True)

    # Unreached
    unreached = [f["addr"] for f in funcs.values() if f["addr"] not in reachable]

    # Cap
    max_functions = config.get("agent", {}).get("max_functions", 500)
    cut = []
    if len(order) > max_functions:
        cut = order[max_functions:]
        order = order[:max_functions]

    return {
        "roots": [{"addr": r, "why": "root"} for r in roots],
        "order": order,
        "unreached": unreached,
        "cut": cut,
        "state": {addr: "pending" for addr in order}
    }

def main():
    """CLI stub."""
    print("agent.frontier — not yet CLI", file=sys.stderr)
    sys.exit(2)

if __name__ == "__main__":
    main()
