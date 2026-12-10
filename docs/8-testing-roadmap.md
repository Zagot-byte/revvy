# Testing and roadmap

## Test samples (`tests/samples/`)

Built from C sources in the repo by `tests/samples/build.sh` (gcc/clang; mingw if available for PE).
Sources are tiny and purpose-built so expected facts are known exactly.

| Sample | Exercises |
|---|---|
| `hello` | Minimal ELF; `_start → ref → main`; noise filtering |
| `crackme` | `strcmp` password check, strings, a XOR loop with a known constant |
| `callbacks` | `qsort` comparator, `pthread_create` routine, signal handler → `ref` edges |
| `recursion` | Self-recursion + mutual recursion (SCC handling) |
| `wrappers` | Trivial wrappers / getters → auto notes |
| `bigfunc` | One huge function → decomp paging, budget truncation |
| `indirect` | Function-pointer table dispatch → `indirect` call sites |
| `static` | Statically linked → library detection (FID) |
| `lib.so` + `uses_lib` | Shared library roots = exports; archive index dependency edge |
| `upx_hello` | UPX-packed → unpack path (if `upx` installed) |
| `hello.exe` | PE (mingw), CRT noise rules for Windows |
| each `*-stripped` | Same, stripped |
| `bundle.zip` | Archive with 2 binaries + a text file + a nested tar + a zip-slip entry |

Each sample has `expected.json`: function names (unstripped build), call edges with call sites
(from the unstripped build + `objdump`), strings, roots, noise verdicts.

## Test layers

Stdlib `unittest`, run with `uv run python -m unittest`.

| Layer | What | Needs |
|---|---|---|
| Unit | gate, unpack safety, noise rules, frontier (SCC/order/cap/ready set), budget math, packet rendering, tool handlers, jsonschema validator, evidence/names/prose verification, name swap, clusters, diagram DOT text, report rendering | nothing external (JSON fixtures) |
| Prompts | Every prompt renders within its cap with worst-case vars; no unknown placeholders | nothing |
| Providers | Each adapter against recorded HTTP fixtures (request shape + response parsing, tool-call round trip, structured output, errors/retries) | nothing |
| Extraction | r2 triage + Ghidra dump on samples vs `expected.json`; address normalisation across PIE/non-PIE | r2, Ghidra (skipped if missing) |
| Replay e2e | Full pipeline on samples with the `replay` provider and recorded trails → report snapshot | Ghidra |
| Live e2e | Full run with a real provider on `crackme` + `callbacks`; asserts structure, not wording | provider (opt-in: `REVVY_LIVE=1`) |

## Acceptance criteria for v1

On the sample set, with any configured provider:

1. Pipeline completes unattended on a binary and on `bundle.zip`; exit 0.
2. Every call edge in `expected.json` is present in `callgraph.json` with the correct call site.
3. `main` is reached from the entry on all ELF/PE samples (via `ref` edges where needed).
4. Zero claims in any `verified`/`partial` note fail re-verification (`revvy replay`).
5. `crackme`: the report states the password-check flow with `strcmp` call-site evidence and the
   XOR constant.
6. Diagram nodes/edges equal the call graph exactly (set comparison).
7. Ghidra project opens with applied names; no `USER_DEFINED`/symbol names were overwritten.
8. Killing the run mid-episodes and re-running resumes without redoing finished notes.
9. Zip-slip entry and bomb limits are rejected with clear messages.
10. Works with Ollama, an OpenAI-compatible server, and Anthropic (live e2e, opt-in).

## Build order

1. `ingest` (gate + unpack) and `extract` (r2 triage, GhidraDump, normalise) → fact store on samples.
2. `noise`, `frontier`, `autonote` — verified against `expected.json`, no model.
3. `tools`, `budget`, `packet` — render packets for samples and eyeball them.
4. `llm` adapters (Ollama first) + `replay`.
5. `episode` + `verify`.
6. `names` (A, B), `clusters`, `overview`, `diagram`, `report`, `rewrite`, `index`.
7. `cli`, `config`, `doctor`, `install.sh`, progress UX.

Each step is tested on real samples before the next starts.

## Roadmap (deferred, noted for later)

### Live Ghidra mode (option C) — work alongside the agent

Goal: the user works in the Ghidra GUI while revvy runs; agent renames/comments appear live and the
user's own renames flow back into the agent's context.

Constraint: a non-shared Ghidra project can be open in only one process (project lock), so a
headless process cannot co-edit the project the GUI has open. Design:

- `revvy-bridge.java`: a GhidraScript the user runs **inside the GUI**. Starts a localhost-only
  HTTP JSON server (`com.sun.net.httpserver`, token-authenticated) exposing the same reads as the
  fact store (function, callees, xrefs, strings, vars, decompile) plus writes (rename function/
  variable, set comment, set tag), each write in its own transaction.
- `facts/live_store.py`: `LiveGhidraStore` implementing the `FactStore` interface (1-architecture)
  over that server. Decomp is fetched fresh each time, so user renames show up in later packets.
- Agent-applied changes use source `ANALYSIS` and a `revvy:` tag so the user can filter or revert them.
- User renames (`USER_DEFINED`) are treated as facts and never overwritten.
- Fallback when the bridge isn't running: today's A + B.

### Other deferred features

- **Attach to an existing Ghidra project** (`--ghidra-project DIR:NAME[:program]`): reuse the user's
  analysis and names; headless `-process` (GUI must be closed) or via the live bridge.
- **Mid-run steering**: a control file or socket to re-prioritise functions / add hints while running.
- **Firmware**: binwalk carving into candidates.
- **Managed code**: .NET (ilspycmd) / Java (CFR) / Python bytecode backends behind the same fact store.
- **Dynamic hints**: optional, sandboxed tracing to resolve indirect calls (never on by default).
- **Type recovery**: struct inference passed back to Ghidra.
- **HTML report** with an interactive, clickable graph.
- **Cross-run memory**: reuse notes for functions with identical bytes/hash across binaries (library
  versions, malware families).
