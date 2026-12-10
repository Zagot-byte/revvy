# revvy — Design Docs

**revvy** is a CLI agent that takes a binary (or an archive of binaries), drives
reverse-engineering tools (Ghidra, radare2, …), and has an LLM — local or remote — explain what
every function does, with evidence, plus call-graph diagrams.

Status: **design locked 2026-12-11, no code yet.** These docs are the source of truth; any change
in behaviour changes the doc first.

## Docs

| Doc | Defines |
|---|---|
| [1-architecture](1-architecture.md) | Pipeline, control split, package layout (one file = one job), backend seam, concurrency |
| [2-usage](2-usage.md) | CLI commands + every flag + exit codes + progress UX · config file + all keys · `install.sh` + `revvy doctor` |
| [3-facts](3-facts.md) | Archive unpacking + magic gate + packers · r2 triage + Ghidra headless dump · output dir layout + every JSON schema |
| [4-agent](4-agent.md) | Noise rules, roots, reachability, bottom-up order, caps · per-function episode loop + seed packet · token budgets + memory |
| [5-tools-llm](5-tools-llm.md) | Every model tool (schema, args, return format) · provider interface: Ollama / OpenAI-compatible / Anthropic / replay |
| [6-prompts-verify](6-prompts-verify.md) | Prompt files, caps, drafts · evidence rules, note status, prose grounding |
| [7-output](7-output.md) | Naming (swap + Ghidra write-back + renamed C) · clusters, overview, diagrams, report.md · audit trail + replay |
| [8-testing-roadmap](8-testing-roadmap.md) | Test samples, test layers, acceptance criteria, build order · deferred features |

## Goal

`revvy <input>` takes a single executable **or an archive containing executables**, runs fully
unattended ("full mode"), and produces per binary:

- `report.md` — what the binary does overall, what each subsystem does, and a per-function
  breakdown where every claim carries evidence pointing back into the binary.
- `callgraph.svg` + per-subsystem SVGs + Mermaid diagrams inside the Markdown.
- `rewrite/` — renamed, commented decompiled C per function, to rewrite the program from.
- `ghidra/` — a Ghidra project with the agent's verified names and comments applied.

Archives with several binaries also get an `index.md` tying them together.

## Ground rules

1. **Unix philosophy.** One file = one job. Each stage module exposes `main()` and runs standalone
   (`python -m revvy.<pkg>.<mod>`) with JSON in and JSON out. The `revvy` driver only wires stages.
2. **Python stdlib only.** Python ≥ 3.12 standard library. External programs (`file`, `r2`,
   `analyzeHeadless`, `dot`, `7z`, `upx`) are called via `subprocess` with argument lists, never `shell=True`.
3. **Always a venv.** Runs via `uv run`. Nothing is ever installed into the system Python.
4. **Generalised.** No assumptions about GPU, model, provider, OS, or install paths. Budgets scale
   from the configured/detected context size; tool paths are discovered or configured.
5. **Deterministic where possible.** If code can determine it, code determines it. The model only
   interprets (what a function *means*).
6. **Resumable.** All state is files. Re-running on the same input continues where it stopped.
7. **The binary is never executed.**

## Main risk: hallucination

| Mechanism | Where |
|---|---|
| Facts come only from deterministic tools | 3-facts |
| File-type detection is never the model's job | 3-facts |
| Graph structure (nodes, edges, call sites) never comes from the model | 4-agent, 7-output |
| Every claim cites evidence; a checker resolves each citation | 6-prompts-verify |
| Free prose is scanned for addresses/strings/names that don't exist | 6-prompts-verify |
| Only verified names are applied to Ghidra or shown to later episodes | 7-output |
| No running "story so far" memory that could carry an early error forward | 4-agent |
| Every tool call and model reply is logged and replayable | 7-output |

## Non-goals (v1)

Vulnerability findings · dynamic analysis · firmware carving (binwalk) · mid-run steering ·
live co-editing in the Ghidra GUI / attaching to existing Ghidra projects (see roadmap) · native
Windows (use WSL).

## Glossary

| Term | Meaning |
|---|---|
| **input** | What the user passes: a binary or an archive |
| **binary** | One executable/library that passed the magic gate |
| **work dir** | Per-binary output directory holding facts, notes, logs, outputs |
| **facts** | Deterministic tool output stored in the work dir |
| **addr** | Canonical address: `0x` + lowercase hex, no padding, in Ghidra's address space |
| **noise** | Functions not worth model time: PLT stubs, thunks, CRT boilerplate, library code |
| **root** | Reachability start: entry, `main`, exports, init arrays, TLS callbacks |
| **frontier** | Harness's global state: what's pending/done and in which order |
| **episode** | One fresh, short model conversation analysing exactly one function |
| **seed packet** | Facts pre-loaded into an episode so the model rarely needs a tool call |
| **note** | Verified model output for one function (`notes/<addr>.json`) |
| **claim** | One statement in a note + its evidence pointers |
| **evidence** | Pointer to a fact: call site, string, import, constant, code line, data, callee note, xref |
| **auto note** | Note produced by code without the model (trivial wrappers) |
| **cluster** | Deterministic group of functions (subsystem) for diagrams and overview |
| **provider** | LLM backend: `ollama`, `openai` (compatible), `anthropic`, `replay` |
| **trail** | Append-only JSONL audit log of everything that happened |
