# revvy build status

## ✓ Done (2026-12-11)

- **Design spec** locked in `docs/` (9 docs, 2,215 lines)
- **Project structure**: `revvy/` package with layout matching docs/1-architecture.md
- **venv**: `uv venv .venv`, entry point `uv run revvy`
- **Ingest module** (`revvy/ingest/`):
  - `gate.py` — ELF/PE/Mach-O detection from magic bytes ✓ tested
  - `unpack.py` — zip/tar/gzip unpacking with safety guards (skeleton)
- **Facts module** (`revvy/facts/`):
  - `store.py` — FactStore interface + FileStore backend ✓
- **Agent module** (`revvy/agent/`):
  - `frontier.py` — reachability + ordering (skeleton)
- **Test binary**: `tests/samples/hello` (ELF, with main/xor_byte/print_msg functions)
- **Driver** (`revvy/driver.py`): minimal wiring of gate → store (tested)

## Next steps (follow docs/8-testing-roadmap.md build order)

### Step 1 (extract)
- Complete `extract/r2_triage.py` → actually parse r2 JSON output
- Write `extract/ghidra_run.py` — invoke analyzeHeadless with GhidraDump.java
- Write `extract/normalise.py` — merge r2 + Ghidra → canonical fact store
- **Goal**: `driver.py run tests/samples/hello` produces complete facts

### Step 2 (noise & frontier)
- Complete `facts/noise.py` — PLT/CRT/library skip rules
- Complete `agent/frontier.py` — SCC handling, bottom-up order
- Build `agent/autonote.py` — auto notes for trivial wrappers
- **Test**: expected.json matching for samples

### Step 3 (tools & packet)
- Build all 9 tools in `tools/` (get_function, get_disassembly, …)
- Build `tools/registry.py`
- Build `agent/budget.py` and `agent/packet.py`
- **Test**: render packets, visually inspect

### Step 4 (LLM)
- Implement `llm/base.py` interface
- Build `llm/ollama.py` adapter
- Add `llm/replay.py` for deterministic testing
- **Test**: mock LLM calls

### Step 5–7
- Complete agent/episode, verify, naming, output, CLI, config, install.sh

## Commands ready now

```bash
cd /home/zagot/rev-agent
source .venv/bin/activate
uv run python -m revvy.driver tests/samples/hello
```

## Docs are the contract

- Do not deviate from the schemas in docs/
- Every change to behavior changes the doc first
- All test samples' expected.json are ground truth
