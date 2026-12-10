#!/usr/bin/env python3
"""Cluster functions into logical groups via dominator tree.

Groups are built purely from callgraph structure — the model only
names the clusters after the fact.
See docs/7-output.md cluster algorithm section.
"""
from __future__ import annotations
from collections import defaultdict


def build_clusters(store, config: dict) -> list[dict]:
    """
    Build clusters from callgraph structure.
    Returns list of cluster dicts: {id, root, members, label, summary}.
    """
    funcs = {f["addr"]: f for f in store.functions()}
    callgraph = store.callgraph()
    noise = store.noise()
    frontier = store.frontier()
    order = frontier.get("order", [])
    entries = frontier.get("entries", [])

    if not funcs or not order:
        return []

    # Build adj and reverse-adj
    children: dict[str, list[str]] = defaultdict(list)
    for edge in callgraph:
        frm = edge.get("from", "")
        to = edge.get("to", "")
        if frm and to and frm in funcs and to in funcs:
            if to not in noise:
                children[frm].append(to)

    # Dominator tree via simple iterative algorithm (Cooper et al.)
    # on the sub-graph of analysed (non-noise) functions in BFS order
    analysed = [a for a in order if a not in noise]
    if not analysed:
        return []

    # Find entry points (sources in BFS order = sinks in reverse BFS)
    entry_set = set(entries) or {analysed[-1]}  # last in bottom-up order = first reached

    dom = _idom(analysed, children, entry_set)

    # Build dominator tree children
    dtree: dict[str, list[str]] = defaultdict(list)
    for node, idom_node in dom.items():
        if idom_node and idom_node != node:
            dtree[idom_node].append(node)

    # Cluster: each entry point + its dominated subtree
    clusters = []
    seen = set()

    for entry in entry_set:
        if entry not in funcs:
            continue
        members = _subtree(entry, dtree, max_size=100)
        members = [m for m in members if m not in seen]
        if not members:
            continue
        seen.update(members)
        fn = funcs[entry]
        name = fn.get("name", entry)
        clusters.append({
            "id": f"cluster_{entry}",
            "root": entry,
            "members": members,
            "label": None,
            "summary": "",
        })

    # Everything else goes into an "other" cluster
    leftovers = [a for a in analysed if a not in seen]
    if leftovers:
        clusters.append({
            "id": "cluster_other",
            "root": "",
            "members": leftovers,
            "label": "Other",
            "summary": "",
        })

    # Prune clusters smaller than 1
    clusters = [c for c in clusters if len(c["members"]) >= 1]
    return clusters


def label_clusters(clusters: list[dict], store, provider, budget, trail) -> list[dict]:
    """
    Ask the LLM to label each cluster.
    Uses the overview model (think=True, cluster prompt).
    """
    try:
        from revvy.agent.episode import _load_prompt
        cluster_tpl = _load_prompt("cluster.md", budget)
    except Exception:
        cluster_tpl = "Label this cluster in {words} words:\n{member_notes}"

    labelled = []
    for cl in clusters:
        members = cl["members"]
        # Build member list with names and statuses
        rows = []
        for addr in members[:30]:
            fn = store.function(addr) or {}
            note = store.note(addr)
            fname = (note.get("name") if note else None) or fn.get("name", addr)
            status = note.get("status", "?") if note else "?"
            summ = (note.get("summary", "")[:60] if note else "")
            rows.append(f"{addr} {fname} ({status}) {summ}")

        prompt = (cluster_tpl.replace("{member_notes}", "\n".join(rows))
                  .replace("{words}", "2-6"))

        try:
            from revvy.llm.base import Message
            reply = provider.chat(
                [Message(role="user", content=prompt)],
                think=False,
                max_tokens=80,
                ctx=budget.ctx,
            )
            label_text = reply.content.strip().split("\n")[0][:60]
            cl["label"] = label_text
        except Exception:
            cl["label"] = cl["id"]

        labelled.append(cl)

    return labelled


def _idom(nodes: list[str], succ: dict, entry_set: set) -> dict:
    """Compute immediate dominator for each node (iterative bit-vector)."""
    index = {n: i for i, n in enumerate(nodes)}
    n = len(nodes)

    # Build predecessor lists (from successors)
    pred: dict[int, list[int]] = defaultdict(list)
    for src, dsts in succ.items():
        si = index.get(src)
        if si is None:
            continue
        for dst in dsts:
            di = index.get(dst)
            if di is not None:
                pred[di].append(si)

    # Dominator sets as frozensets; init
    dom_sets: list[set[int]] = [set() for _ in range(n)]
    all_nodes = set(range(n))

    # Entries: dom = {self}
    entry_idxs = {index[e] for e in entry_set if e in index}
    for ei in entry_idxs:
        dom_sets[ei] = {ei}

    # Non-entries: dom = all
    for i in range(n):
        if i not in entry_idxs:
            dom_sets[i] = set(all_nodes)

    changed = True
    while changed:
        changed = False
        for i, node in enumerate(nodes):
            if i in entry_idxs:
                continue
            preds = pred[i]
            if preds:
                new_dom = set(all_nodes)
                for p in preds:
                    new_dom &= dom_sets[p]
                new_dom.add(i)
            else:
                new_dom = {i}
            if new_dom != dom_sets[i]:
                dom_sets[i] = new_dom
                changed = True

    # Compute immediate dominator: closest strict dominator
    idom = {}
    for i, node in enumerate(nodes):
        strict = dom_sets[i] - {i}
        if not strict:
            idom[node] = None
            continue
        # idom is the element of strict with the largest index in `nodes`
        # (closest ancestor in sorted order)
        idom_i = max(strict)
        idom[node] = nodes[idom_i]

    return idom


def _subtree(root: str, dtree: dict, max_size: int) -> list[str]:
    """BFS subtree of root in dominator tree."""
    result = [root]
    queue = [root]
    seen = {root}
    while queue and len(result) < max_size:
        node = queue.pop(0)
        for child in dtree.get(node, []):
            if child not in seen:
                seen.add(child)
                result.append(child)
                queue.append(child)
    return result
