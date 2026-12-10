# Architecture

## Pipeline

```
revvy <input> [--hint "..."]
 │
 ├─ ingest     unpack archive (if any) → candidate files → magic gate → binaries[]   ([3-facts](3-facts.md))
 │
 │  for each binary (extraction may run in parallel, LLM work is scheduled):
 ├─ triage     r2: meta, sections, entropy, imports, exports, entrypoints          ([3-facts](3-facts.md))
 ├─ unpack     if packed and a deterministic unpacker exists (upx -d) → re-triage  ([3-facts](3-facts.md))
 ├─ extract    Ghidra headless (once): functions, decomp, disasm, call sites,
 │             refs, strings, vars, library-ID                                      ([3-facts](3-facts.md))
 ├─ normalise  merge r2 + Ghidra into canonical addresses → fact store             ([3-facts](3-facts.md))
 ├─ noise      mark skip reasons (plt / thunk / crt / library / tiny-import)        ([4-agent](4-agent.md))
 ├─ frontier   roots → reachable set → SCC condensation → bottom-up order          ([4-agent](4-agent.md))
 ├─ auto       trivial wrappers get deterministic auto notes (no model)            ([4-agent](4-agent.md))
 ├─ episodes   per function: seed packet → model ⇄ tools → submit → verify → note  ([5-tools-llm](5-tools-llm.md)–[6-prompts-verify](6-prompts-verify.md))
 ├─ names      verified names swapped into later packets (A, continuous)           ([7-output](7-output.md))
 ├─ clusters   deterministic subsystem grouping (dominator tree)                   ([7-output](7-output.md))
 ├─ overview   model labels clusters + writes app-level explanation, verified      ([7-output](7-output.md))
 ├─ diagram    DOT/SVG/Mermaid from the call graph only                            ([7-output](7-output.md))
 ├─ apply      Ghidra headless: apply verified names/comments, re-dump renamed C   ([7-output](7-output.md))
 ├─ report     report.md, report.json, rewrite/                                    ([7-output](7-output.md))
 └─ index      multi-binary index.md (archives only)                               ([7-output](7-output.md))
```

Every arrow is a file on disk. Any stage can be re-run alone; a stage is skipped when its
outputs exist and its inputs' hashes are unchanged (stage stamps, see [3-facts](3-facts.md)).

## Control split

| Owned by the harness (code) | Owned by the model |
|---|---|
| File-type detection, unpacking | Meaning of one function |
| All extraction, the call graph, call sites | Name guesses for function / params / locals |
| Which function is next, caps, budgets | Which extra tool to call within its episode |
| Which facts go into the seed packet | Cluster labels, overview prose |
| Verification of every citation | — |
| Diagram structure | — |

The agent loop is real (the model decides tool calls), but scoped **per function**, so context
never accumulates across the run. See [4-agent](4-agent.md).

## Package layout

Python package `revvy/`. One file, one job. Each module with a `main()` is runnable standalone.

```
revvy/
  cli.py                    argparse + dispatch only
  driver.py                 runs the stage sequence for one input; no logic of its own
  stamp.py                  stage stamps: skip a stage whose inputs are unchanged

  config/
    load.py                 merge defaults < files < env < flags → Config
    defaults.toml           every key with its default (the single source of defaults)
    wizard.py               `revvy config init` interactive setup

  doctor/
    check.py                tool presence + versions + provider reachability
    bench.py                measure model prompt/gen tokens per second

  ingest/
    unpack.py               archives → files (zip/tar/gz/xz/bz2/7z), safety limits
    gate.py                 magic bytes → ELF / PE / Mach-O / reject
    packer.py               packer detection (entropy, section names) + `upx -d`

  extract/
    r2_triage.py            r2 json commands → triage.json
    ghidra_run.py           invoke analyzeHeadless with GhidraDump.java
    java/GhidraDump.java    GhidraScript: dump all facts as JSON
    java/GhidraApply.java   GhidraScript: apply verified names + comments
    normalise.py            rebase r2 addresses, merge, write the fact store

  facts/
    store.py                read API over the work dir (backend interface)
    noise.py                skip rules
    graph.py                call graph helpers (succ/pred, SCC, dominators)

  agent/
    frontier.py             roots, reachability, order, caps, ready-set
    autonote.py             deterministic notes for trivial functions
    budget.py               token estimation + per-part caps from context size
    packet.py               build the seed packet for one function
    episode.py              the per-function tool loop
    prompts/                prompt files (see [6-prompts-verify](6-prompts-verify.md))

  tools/
    registry.py             tool name → schema + handler
    get_function.py  get_disassembly.py  get_callees.py  get_xrefs.py
    get_strings.py   get_imports.py      get_summary.py  get_data.py
    submit_note.py          (schema only; handled by episode.py)

  llm/
    base.py                 Provider interface + normalised message types
    http.py                 urllib POST with timeout / retry / backoff
    jsonschema.py           tiny JSON-schema validator (subset we use)
    ollama.py  openai_compat.py  anthropic.py  replay.py
    factory.py              config → Provider instance

  verify/
    evidence.py             resolve each claim's evidence against facts
    names.py                validate proposed function/param/local names
    prose.py                scan free text for ungrounded tokens

  names/
    swap.py                 (A) substitute verified names into decomp text
    apply.py                (B) run GhidraApply + re-dump renamed decomp

  out/
    clusters.py  overview.py  diagram.py  report.py  rewrite.py  index.py

  trail/
    log.py                  append events to trail.jsonl

  ui/
    progress.py             terminal progress lines, ETA, colours (TTY-aware)

install.sh                  installs tools + venv (see [2-usage](2-usage.md))
pyproject.toml              no dependencies; entry point `revvy = revvy.cli:main`
tests/                      see [8-testing-roadmap](8-testing-roadmap.md)
docs/                       this
```

## Backend seam (for future live Ghidra mode)

`facts/store.py` defines the only read interface the tools and the agent use:

```python
class FactStore(Protocol):
    def meta(self) -> dict
    def functions(self) -> list[dict]
    def function(self, addr: str) -> dict          # full fn/<addr>.json
    def callgraph(self) -> list[dict]
    def strings(self) -> list[dict]
    def imports(self) -> list[dict]
    def note(self, addr: str) -> dict | None
    def put_note(self, addr: str, note: dict) -> None
```

v1 ships one implementation, `FileStore` (reads the work dir). A future `LiveGhidraStore`
(see [8-testing-roadmap](8-testing-roadmap.md)) implements the same interface over a socket into a running Ghidra GUI.
Nothing above `facts/` may read work-dir files directly.

## Concurrency

- Extraction of multiple binaries: up to `extract.jobs` in parallel (each Ghidra JVM is memory-heavy).
- Episodes: up to `llm.parallel` at once, drawn from the frontier's **ready set** (functions
  whose callees are all done or are in the same SCC). Default 1 for local providers, 4 for remote.
- Writes are atomic: write `*.tmp`, then `os.replace`.

## Data flow contract

Stages communicate only through files defined in [3-facts](3-facts.md). The canonical key for
everything is `addr` (string, `0x` + lowercase hex, no padding).
