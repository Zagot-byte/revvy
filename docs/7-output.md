# Output: naming, report, diagrams, trail

## Naming

Goal: readable code for the user to rewrite from, and better context for the model during the run.

### A — Name swap during the run (`names/swap.py`)

Pure text substitution, no Ghidra call.

- `names.json` holds the applied names: `{"0x101300": {"name": "read_line", "from": "FUN_00101300", "status": "verified"}}`.
  Updated after every verified/partial note.
- Before a packet or tool result is rendered, every `FUN_<hex>` token whose address has an
  applied name is replaced by that name. First occurrence in a message also shows the original:
  `read_line [FUN_00101300]`.
- Token-boundary regex `\bFUN_([0-9a-f]+)\b` (case-insensitive hex); never touches strings
  inside quotes (decomp string literals) — the tokenizer skips `"…"` spans.
- Only **function** names are swapped. Param/local renames are per-function and only take effect
  in Ghidra (B).
- Evidence the model cites may use either name; verification resolves both (6-prompts-verify).

### B — Ghidra write-back (`names/apply.py` + `extract/java/GhidraApply.java`)

Runs after all episodes (skipped with `--no-apply` or in r2-only mode):

```
analyzeHeadless <work>/ghidra revvy -process <binary-name> -noanalysis \
  -scriptPath <pkg>/extract/java \
  -postScript GhidraApply.java <work>/apply.json \
  -postScript GhidraDump.java  <work>/ghidra_renamed --decomp-only
```

`apply.json` (built by `apply.py` from notes):

```json
[{"addr": "0x101a20", "name": "parse_config",
  "params": {"param_1": "path"}, "locals": {"local_28": "line_buf"},
  "comment": "revvy [verified]: Reads the config file …\n- Opens the file given as the first argument (call fopen @0x101a5c)\n…",
  "tags": ["file-io", "config"]}]
```

`GhidraApply.java` rules:

- Function rename only if the current name source is `DEFAULT` (`FUN_…`). Names from symbols,
  imports, DWARF/PDB, or the user (`USER_DEFINED`) are **never** overwritten.
- New names are set with source `ANALYSIS`, so they are distinguishable from user edits.
- Name collision → suffix `_2`, `_3`; final names are written back into `names.json`.
- Params/locals: via the decompiler's high function (`HighFunctionDBUtil.updateDBVariable`) so the
  renames persist; a variable that no longer exists (decompiler output changed) is skipped and logged.
- Plate comment on the function = summary + claims with evidence, prefixed `revvy [status]:`.
- Tags → Ghidra function tags (`revvy:file-io`, …) for filtering in the GUI.
- Unverified notes: plate comment only (`revvy [unverified]: …`), no rename.
- All changes in one transaction per function; failures logged, never abort the script.

### Renamed C (`out/rewrite.py`)

From `ghidra_renamed/functions.jsonl` (decomp after write-back, so params/locals are renamed by
Ghidra itself), writes `rewrite/<addr>_<name>.c`:

```c
/*
 * parse_config @0x101a20  [verified]  tags: file-io, config
 * Reads the config file named by path and fills the global settings struct.
 *  - Opens the file given as the first argument   (call fopen @0x101a5c)
 *  - Uses XOR key 0x5a                            (const @0x101a77)
 * Called by: main @0x101149
 * Calls: fopen, read_line, xor_decrypt, fclose, <indirect @0x101a90>
 */
undefined8 parse_config(char *path, int flags)
{ … }
```

Plus `rewrite/ALL.c`: every analysed function in **bottom-up order** (callees before callers), and
`rewrite/README.md`: a table of files + statuses. Ghidra's C is not compilable as-is; it's a
reference for rewriting.

## Clusters (`out/clusters.py`)

Deterministic subsystem grouping, no model:

1. Pick the cluster root: `main` if known, else the first root.
2. Dominator tree of the reachable (non-noise-collapsed) graph from that root (Cooper–Harvey–Kennedy iterative algorithm).
3. Each immediate dominator-child of the root with subtree size ≥ 3 → one cluster (its subtree).
4. Children with subtree < 3 → merged into `misc`.
5. Functions dominated only by the root but called from ≥ 2 clusters → `shared` (helpers).
6. Other roots (exports, init arrays, callbacks) with their own subtrees → their own clusters.
7. Clusters > 60 functions are split recursively by the same rule one level down.

`clusters.json`: `[{"id": "c1", "root": "0x101a20", "members": [...], "label": null, "summary": null}]`.

## Overview (`out/overview.py`)

Two model steps, both with thinking per config (`think_overview`, default on), both verified.

1. **Cluster labels** — one call per cluster with `cluster.md`: member one-liners (verified/partial/auto
   only; capped to the budget, biggest members first). Output schema:
   `{"label": str (≤4 words), "summary": str, "claims": [{text, evidence:[{kind:"note",callee}]}]}`.
   Verification: every `note` evidence must be a member of that cluster with a trusted note.
2. **Overview** — one call with `overview.md`: run brief + entry note + cluster labels/summaries.
   Output schema: `{"purpose": str, "flow": str, "parts": [{"cluster": id, "line": str}], "claims": [...]}`.
   Evidence kinds `note` and `cluster`. Prose grounding applies.

Budget: input ≤ 0.6 × ctx; if clusters don't fit, the largest clusters by member count go in and
the rest are listed by label only.

## Diagrams (`out/diagram.py`)

Structure comes **only** from `callgraph.json`, `noise.json`, `clusters.json`. The model only
supplies labels (applied names, cluster labels).

### DOT → SVG

- `callgraph.dot`: every reachable function. Nodes `name\naddr`; subgraph per cluster with its label.
- Node colour by status: verified (green), partial (yellow), unverified (red), auto (blue),
  library/import (grey, small), cut by cap / unreached (white, dashed border), error (black).
- Edges: `call` solid, `ref` dashed (labelled "ref"), `indirect` dotted to a `?` node.
  Multiple call sites between the same pair collapse to one edge labelled `×N`.
- Imports collapsed by default into one grey node per library (`libc.so.6 (14)`).
- Rendered with `dot -Tsvg`; above 400 nodes `sfdp -Tsvg -Goverlap=prism` (`output.svg_engine`).
- `clusters/<id>.svg`: one per cluster, members + edges in/out of the cluster.

### Mermaid (inside report.md)

- **Overview diagram**: one node per cluster (label + member count) + entry, edges = aggregated
  call edges between clusters. Always ≤ `mermaid_max_nodes`.
- **Per-cluster diagram**: members, if ≤ `mermaid_max_nodes`; else link to the SVG only.
- IDs sanitised (`n_101a20`), labels escaped.

## `report.md` structure (`out/report.py`)

```
# crackme — revvy report
| sha256 | format | arch | size | stripped | packer | compiler | security |

## TL;DR                       overview.purpose (+ evidence footnotes)
## How it runs                 overview.flow; entry function's call sites in address order
## Parts                       per cluster: label, summary, Mermaid diagram, member table
## Call graph                  Mermaid overview + link to callgraph.svg
## Functions                   index table: addr | name | status | tags | one-liner
### parse_config @0x101a20     per function (bottom-up order reversed → top-down reading order):
                               summary · claims with evidence (call @addr, "string", const @addr) ·
                               callers · callees · strings · params/locals renamed ·
                               link to rewrite/0x101a20_parse_config.c
## Not analysed                unreached · cut by cap · errors (with reasons)
## Unverified claims           all rejected claims + why (collapsible <details>)
## Run                         provider, model, ctx, budgets, tokens in/out/cached, time,
                               tool calls, repairs, caps hit, revvy + tool versions, warnings
```

`report.json`: the same content as data (`{meta, overview, clusters, functions: [...], not_analysed, run}`)
— matches the output contract in the original proposal (functions with call sites + evidence,
overview, diagram spec of nodes/edges).

## Multi-binary `index.md` (`out/index.py`)

For archives: table of binaries (name, format, purpose line, link to report), rejected files with
reasons, duplicates, and a dependency diagram: edges where one binary's imported library name
(ELF `DT_NEEDED`, PE import DLL, Mach-O `LC_LOAD_DYLIB`) matches another binary in the archive.

## Audit trail (`trail/log.py`)

`trail.jsonl` per binary, append-only, one JSON object per line, flushed per event.

| `ev` | Fields |
|---|---|
| `run_start` | revvy version, argv, config (secrets masked), tool versions, budget |
| `stage` | name, status (`start`/`ok`/`skip`/`fail`), duration, detail |
| `episode_start` | addr, packet chars, packet est tokens, parts truncated |
| `llm_request` | addr/purpose, provider, model, request hash, message count, tools offered, think, max_tokens |
| `llm_response` | request hash, content, tool_calls, thinking (truncated 8 KiB), usage, finish, duration |
| `tool_call` | addr, tool, args, result (truncated 16 KiB) + result sha256 + est tokens, error |
| `verify` | addr, per-claim verdicts + reasons, names rejected, prose flags, status |
| `note` | addr, status, applied name |
| `apply` | renamed / skipped counts, collisions |
| `error` | where, exception type, message, traceback |
| `run_end` | totals, exit code |

- Every event has `t` (ISO time) and `seq`.
- Request hash = sha256 of the normalised request (model + messages + tools + schema), used by
  the replay provider to match responses.
- API keys never appear (redacted at the HTTP layer).

### `revvy replay <outdir>`

Rebuilds notes by feeding recorded `llm_response`s through the replay provider (no model call),
re-running verification with the current code. Uses: test verification changes against real
runs, regenerate reports after output changes, deterministic tests.
