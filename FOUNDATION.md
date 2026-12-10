# revvy foundation — ready to build

## Status: ✓ COMPLETE

Commit: `a6e9e5d`  
Tests: ELF magic gate ✓, FileStore ✓, driver ✓

```
revvy$ git log --oneline
a6e9e5d docs: design spec locked (9 docs, 2215 lines)

revvy$ uv run python -m revvy.driver tests/samples/hello revvy-out-foundation
[gate] hello: {'kind': 'elf', 'bits': 64, 'endian': 'le', 'machine': 'x86_64', 'type': 'DYN', ...}
[setup] created fact store at revvy-out-foundation
```

## What exists

### Design (2,215 lines, 9 docs)
```
docs/README.md              — index + glossary
docs/1-architecture.md      — pipeline, layout, control split
docs/2-usage.md             — CLI, config, install.sh, doctor
docs/3-facts.md             — ingest, extraction, fact store schemas
docs/4-agent.md             — frontier, episode, budget, memory
docs/5-tools-llm.md         — 9 tools, provider interface
docs/6-prompts-verify.md    — prompts, verification rules
docs/7-output.md            — naming, clusters, overview, diagrams, report
docs/8-testing-roadmap.md   — test samples, build order, acceptance criteria
```

**Contract**: Docs are authoritative. Code follows docs. Never deviate without updating doc first.

### Code (630 lines Python)

**Working ✓**:
- `revvy/ingest/gate.py` — ELF/PE/Mach-O magic detection ✓
- `revvy/facts/store.py` — FactStore interface + FileStore ✓
- `revvy/driver.py` — minimal pipeline wiring ✓

**Stubs (ready to fill)**:
- `revvy/ingest/unpack.py` — archive unpacking
- `revvy/extract/r2_triage.py` — r2 JSON parsing
- `revvy/extract/ghidra_run.py` — Ghidra headless wrapper
- `revvy/extract/java/GhidraDump.java` — Ghidra facts dump script
- `revvy/facts/noise.py` — skip rules
- `revvy/agent/frontier.py` — SCC + order + caps
- All remaining modules

### Test setup
- `tests/samples/hello` (ELF 64-bit x86-64, unstripped, with main/xor_byte/print_msg)
- `TEST_SAMPLES.md` — DIY samples + public sources + verification checklist

### Docs
- `BUILD_STATUS.md` — next steps, build order
- `MASCOT.txt` — revvy mascot (cute big-headed robot analyzing code)
- `README.md` — project blurb
- `.gitignore` — Python boilerplate

## Build order (from docs/8-testing-roadmap.md)

```
1. extract     → r2_triage.py, ghidra_run.py, normalise.py
   goal: produce fact store from tests/samples/hello

2. noise & frontier → facts/noise.py, agent/frontier.py, agent/autonote.py
   test: facts match expected.json

3. tools & packet → all 9 tools, budget.py, packet.py
   test: render packets on samples

4. llm → llm/base.py, llm/ollama.py, llm/replay.py
   test: mock LLM calls

5. episode & verify → agent/episode.py, verify/evidence.py
   test: noted claims are verified

6. naming, output → names/swap.py, names/apply.py, out/*.py
   test: Ghidra names applied, report renders

7. cli, uux → cli.py, config/, doctor/, install.sh, ui/
```

## Ready?

```bash
cd /home/zagot/rev-agent
uv run python -m revvy.driver tests/samples/hello
```

Next: **extract module** (step 1). Start with r2_triage.py parsing the r2 JSON output.
