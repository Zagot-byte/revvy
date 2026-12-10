# Agent: frontier, episode, budget, memory

## Noise filter and frontier

### `facts/noise.py`

Input: `functions.json`, `fn/*`, `meta.json`. Output: `noise.json`:

```json
{"0x101030": {"skip": "plt", "detail": "thunk to strcmp"},
 "0x101060": {"skip": "crt", "detail": "register_tm_clones"}}
```

Rules, applied in order (first match wins). The lists live in `noise.py` as data, one rule per line.

| Reason | Rule |
|---|---|
| `external` | `is_external` |
| `plt` / `thunk` | `is_thunk`, or lies in `.plt`, `.plt.sec`, `.plt.got`, `__stubs`, `__auth_stubs`, or is a PE import thunk (`jmp [IAT]` only) |
| `crt` | name in CRT list: `_start`, `_init`, `_fini`, `frame_dummy`, `register_tm_clones`, `deregister_tm_clones`, `__do_global_dtors_aux`, `__libc_csu_init`, `__libc_csu_fini`, `_dl_relocate_static_pie`, `__x86.get_pc_thunk.*`, `mainCRTStartup`, `WinMainCRTStartup`, `_DllMainCRTStartup`, `__scrt_*`, `__security_init_cookie`, `__security_check_cookie`, `__report_gsfailure`, `_RTC_*`, `__chkstk`, `_alloca_probe`, `pre_c_init`, `__tmainCRTStartup`, `__mingw_*`, `_GLOBAL__sub_I_*` (static init — kept if body calls non-library code) |
| `stack-protect` | `__stack_chk_fail`, `__stack_chk_fail_local`, `__fortify_fail` |
| `library` | `is_library` (Function ID match), or demangled namespace in `std::`, `__gnu_cxx::`, `__cxxabiv1::`, `boost::` (configurable), or Rust `core::`/`alloc::`/`std::` |
| `tiny-import` | ≤ 3 instructions, no calls, no strings (e.g. `ret`-only padding) |

Notes:

- Skipped functions still exist in the call graph and diagrams (rendered grey); they just get
  no model time. Library functions keep their Function ID / import names, which are facts.
- **Static binaries**: libc may be 90 % of functions; FID usually catches it. If FID matches
  < 20 % in a static binary, report warns "library code may be analysed as app code".
- Pass-through crt: `_start` is skipped but still a **root** (its `ref` edges lead to `main`).

### `agent/frontier.py`

Input: call graph, noise, meta, config. Output: `frontier.json`.

#### Roots

Union of, in priority order:

1. `main` / `wmain` / `WinMain` / `wWinMain` / `DllMain` if named (symbols or Ghidra's own recovery).
2. Program entry point(s) (ELF `e_entry`, PE `AddressOfEntryPoint`, Mach-O `LC_MAIN`).
3. Exports (shared libraries / DLLs: every exported function is a root).
4. TLS callbacks (PE), `.init_array` / `.ctors` entries, `__mod_init_func` (Mach-O).
5. `--scope all`: every non-noise function with no callers is appended after the reachable set.

#### Reachability

BFS from roots over edges of kind `call` **and** `ref` (so `_start → ref → main` connects,
callbacks are reached). `indirect` edges have no target and don't extend reachability; their call
sites are shown to the model as "unresolved indirect call at X".

Traversal goes **through** noise nodes (a thunk's target is reached) but noise nodes are never
analysed. Unreachable non-noise functions → `unreached` list (reported as "not visited").

#### Order: bottom-up via SCCs

1. Restrict graph to reachable, non-noise nodes (edges through noise collapsed: `A → thunk → B` becomes `A → B`).
2. Tarjan SCC → condensation DAG.
3. Reverse topological order of the DAG (leaves first). Tie-break: smaller function first, then lower address.
4. Inside an SCC (recursion / mutual recursion): order by size ascending. Members can't rely on
   each other's notes; the seed packet marks same-SCC callees as "pending (recursive) — use
   get_function if needed".

#### Cap (`max_functions`)

If the analysable set exceeds the cap, keep the `max_functions` nodes with the smallest BFS depth
from roots (ties: larger function first, since bigger ≈ more meaningful), then order those
bottom-up. Cut nodes → `cut` list; they appear in diagrams as "not analysed (cap)", and when they
are a callee in a packet the model sees only their extracted facts (name, imports used, strings).

#### Auto notes

Before scheduling, `agent/autonote.py` writes notes without the model for:

- **Wrappers**: ≤ 12 instructions, exactly one direct call, no strings, no consts other than
  stack adjust → summary `"Wrapper: calls <callee> (args passed through)"`, status `auto`, name
  `<callee>_wrapper` only if callee is named (import or verified).
- **Getter/setter of one global**: ≤ 8 instructions, single data ref, no calls → `"Returns/stores DAT_x"`.

Auto notes are scheduled at their bottom-up position (so a wrapper of a not-yet-named function is
produced after that function is named).

#### Ready set (parallelism)

A function is **ready** when every analysable callee outside its own SCC has a note (any status).
The scheduler pulls the first `parallel` ready functions in order.

#### `frontier.json`

```json
{
  "roots": [{"addr": "0x101149", "why": "main"}, {"addr": "0x101040", "why": "entry"}],
  "order": ["0x101300", "0x101a20", "…"],
  "scc": {"0x101b90": 3, "0x101c44": 3},
  "auto": ["0x101290"],
  "unreached": ["0x101f00"],
  "cut": [],
  "depth": {"0x101149": 0, "0x101a20": 1},
  "state": {"0x101300": "done", "0x101a20": "pending"}
}
```

`state` is rewritten after every episode (atomic) — this is what makes runs resumable.

## Agent episode

One episode = one fresh conversation that analyses **one** function and ends with a verified note.
Nothing from earlier episodes is in the conversation except what the seed packet pulls from notes.

### Inputs

- `addr` of the function (from the frontier's ready set)
- `FactStore`, `Provider`, `Budget` ([4-agent](4-agent.md)), config
- run brief (built once per binary, identical in every episode → prompt-cache friendly)

### Message layout

```
[system]  prompts/system.md              (rules, evidence kinds, one worked example)
          + tool schemas (native) or prompts/tools_prompted.md (fallback)
[user]    RUN BRIEF                      (identical across episodes; see [4-agent](4-agent.md))
          ─────
          TASK + SEED PACKET             (function-specific)
[assistant ⇄ tool]*                      (0..max_tool_calls)
[user]    SUBMIT (forced, if needed)
[assistant] note JSON
[user]    REPAIR (0..repair_turns, only if verification failed)
[assistant] note JSON
```

Brief and task are in one user message but the brief comes first, so the shared prefix
(system + tools + brief) is cacheable by Ollama/llama.cpp prefix reuse and Anthropic prompt caching.

### Seed packet (`agent/packet.py`)

Built by code, within the per-part budgets ([4-agent](4-agent.md)). Sections, in this order:

```
TASK: Explain function FUN_00101a20 @0x101a20 (size 368, 94 instructions).
Called by: main @0x101149 (at 0x101207). Depth 1 from entry.

DECOMPILED C (page 1/1):
/*0x101a20*/ undefined8 FUN_00101a20(char *param_1,int param_2)
…

CALLS (5):
0x101a5c fopen            import
0x101a80 read_line        verified: Reads one line from a FILE into a buffer, stripping the newline.
0x101a90 ?                indirect [RAX + 0x18]
0x101aa4 FUN_00101b90     pending (recursion) — use get_function if needed
0x101b10 fclose           import

STRINGS (2):
0x101a31 "Enter password: "
0x101a6c "r"

CONSTANTS: 0x5a@0x101a77 0x400@0x101a50

VARIABLES: param_1 char* · param_2 int · local_28 undefined8 · iVar3 int · …

Rename up to 8 locals (most important first).
When done, call submit_note.
```

Rules:

- Callee lines use the **one-line** summary (first sentence of the note's summary, ≤ 25 words).
  Full notes are available via `get_summary`.
- Callee states: `import`, `library: <name>`, `verified: …`, `partial: …`, `auto: …`,
  `unverified (no trusted summary)`, `pending (recursion)`, `not analysed (cap)`.
- Decomp is name-swapped ([7-output](7-output.md) A): `FUN_00101300(...)` appears as `read_line(...)`.
- If decomp exceeds its budget: include page 1 and state `page 1/N — get_function(page=2) for more`.
  If decomp is missing: include disassembly within the same budget instead.
- Sections over budget are truncated with an explicit `… [+N more — use <tool>]` line.
- `--locals none` removes the rename line; `all` says "Rename all locals".

### Loop (`agent/episode.py`)

```
messages = [system, user(brief + packet)]
tool_calls = 0
loop:
    if tool_calls >= max_tool_calls or est_prompt_tokens(messages) >= hard_stop:
        messages += user(SUBMIT_NOW)            → structured submit turn (below); break
    reply = provider.chat(messages, tools=registry.schemas(), think=think_episode,
                          max_tokens=turn_out_tokens, ctx=ctx)
    log(reply)
    if reply.tool_calls:
        for call in reply.tool_calls:           # providers may batch several
            if call.name == "submit_note": note_raw = call.args; goto verify
            result = registry.run(call) (validated, truncated to tool cap)
            messages += tool(result); tool_calls += 1
        continue
    if reply.content parses as a note (prompted protocol / plain JSON): note_raw = it; goto verify
    # model wrote prose without calling anything
    messages += user(NUDGE: "Call a tool or call submit_note.") ; tool_calls += 1
structured submit turn:
    reply = provider.chat(messages, schema=NOTE_SCHEMA (or forced tool), max_tokens=note_out_tokens)
    note_raw = parse(reply)
verify:
    result = verify(note_raw)  ([6-prompts-verify](6-prompts-verify.md))
    if result has failed claims/names and repairs_left:
        messages += user(REPAIR listing each failure precisely); goto structured submit turn
    write note (status from result)
```

- `est_prompt_tokens` = last reply's real `usage.prompt_tokens` + estimated tokens of messages
  appended since ([4-agent](4-agent.md)).
- `length` finish on a submit (output cut off) → one retry with "Be shorter: max N claims".
- Provider error after retries → note `{status: "error", error: "..."}`, frontier marks done,
  run continues. Report lists errored functions; `revvy run` on the same input retries them.

### `submit_note` schema (NOTE_SCHEMA)

```json
{
  "type": "object",
  "required": ["name_guess", "summary", "claims"],
  "properties": {
    "name_guess": {"type": "string", "pattern": "^[a-z_][a-z0-9_]{1,40}$",
                   "description": "snake_case, ≤4 words"},
    "summary":    {"type": "string", "maxLength": 600,
                   "description": "≤ summary_words words, only what the claims support"},
    "claims": {"type": "array", "minItems": 1, "maxItems": 8,
      "items": {"type": "object", "required": ["text", "evidence"],
        "properties": {
          "text": {"type": "string", "maxLength": 200},
          "evidence": {"type": "array", "minItems": 1, "maxItems": 3,
            "items": {"type": "object", "required": ["kind"],
              "properties": {
                "kind":   {"enum": ["call", "string", "import", "const", "line", "data", "note", "xref"]},
                "at":     {"type": "string"},
                "callee": {"type": "string"},
                "value":  {"type": "string"},
                "addr":   {"type": "string"},
                "name":   {"type": "string"}}}}}}},
    "params": {"type": "object", "additionalProperties": {"type": "string"}},
    "locals": {"type": "object", "additionalProperties": {"type": "string"}},
    "tags":   {"type": "array", "maxItems": 4, "items": {"enum": ["…closed tag set from 07…"]}}
  }
}
```

`maxItems` for claims and `summary` length are lowered per `detail` ([4-agent](4-agent.md)).
Field meaning of each evidence kind is in [6-prompts-verify](6-prompts-verify.md).

### Repair message format

```
Your note has problems. Fix ONLY these and resubmit with submit_note:
- claim 2 "Sends the key over the network": evidence call send at 0x101ad0 — there is no call at 0x101ad0. Calls in this function: 0x101a5c fopen, 0x101a80 read_line, 0x101b10 fclose.
- locals: "iVar9" is not a variable of this function. Variables: param_1, param_2, local_28, iVar3.
Drop any claim you cannot support with evidence from this function.
```

Failures always name the correct alternatives, so the small model can fix them instead of guessing again.

### Function-name decision

- Function has a meaningful existing name (`name_source` ≠ `DEFAULT`, e.g. symbols present) → the
  model still writes a note, but `name_guess` is recorded only, never applied ([7-output](7-output.md)).
- Otherwise the name is applied only if note status is `verified` or `partial` ([6-prompts-verify](6-prompts-verify.md)).

## Budget and memory

Nothing here is tuned to one machine. Every number derives from **ctx** (resolved per [5-tools-llm](5-tools-llm.md)) and the
**detail** level. `agent/budget.py` computes the budget once per run and logs it in the trail and
report.

### Why budgets matter

On local hardware output tokens are the slow part. Measured example (laptop, 14B model partly on
CPU): prompt ~485 tok/s, output ~5.4 tok/s, so one output token costs about as much time as ~90
prompt tokens. Hence: (1) pre-load facts so the model rarely spends turns asking, (2) keep model
output short, (3) never let context grow across functions. On fast/remote providers the same design
is cheap, and `detail=high` relaxes the output limits.

### Input budget (fractions of ctx, from `[budget]`)

| Part | Rule | @8k | @12k | @32k | @128k* |
|---|---|---|---|---|---|
| System prompt (+ example) | fixed text, ≤ 700 (test-enforced) | 700 | 700 | 700 | 700 |
| Tool schemas | fixed text, ≤ 500 (test-enforced) | 500 | 500 | 500 | 500 |
| Run brief | 0.03 × ctx | 245 | 368 | 983 | cap 1500 |
| Decomp (seed) | 0.33 × ctx | 2703 | 4055 | 10813 | cap 16000 |
| Callees + summaries | 0.12 × ctx | 983 | 1474 | 3932 | cap 6000 |
| Strings + consts + vars | 0.04 × ctx | 327 | 491 | 1310 | cap 2000 |
| Tool-result headroom | rest up to hard stop | ~1500 | ~2850 | ~9400 | — |
| **Hard stop** (force submit) | 0.85 × ctx | 6963 | 10445 | 27852 | — |
| Output reserve | ≥ 0.15 × ctx | | | | |

\* Absolute caps (built-in) stop a 200k context from producing 60k-token packets: more
context than this does not improve a one-function analysis and only costs time/money.

The system prompt and tool schemas are **fixed text** with absolute ceilings checked by a test
([6-prompts-verify](6-prompts-verify.md)); the variable parts scale with ctx. Below `budget.min_ctx` (8192) revvy refuses to run.

Per-tool-result cap: `min(0.25 × ctx, 4000)` tokens, and never more than the remaining headroom.

### Output budget (`detail`)

| | low | normal | high |
|---|---|---|---|
| summary words | 40 | 60 | 120 |
| claims max | 4 | 5 | 8 |
| evidence per claim max | 2 | 2 | 3 |
| locals (when `top`) | 5 | 8 | 12 |
| tool-call turn `max_tokens` | 256 | 256 | 512 |
| submit turn `max_tokens` | 600 | 800 | 1600 |
| overview `max_tokens` (thinking incl.) | 2000 | 3000 | 6000 |

Default `normal` for local providers; the wizard suggests `high` for remote ones.

### Token estimation

No tokenizer library. `estimate(text) = ceil(len(text) / chars_per_token)`.

- Start at `budget.chars_per_token` (3.5; code-heavy text is ~3.0–3.5).
- After each reply, recalibrate from the provider's real `prompt_tokens` vs the characters sent
  (EMA, α = 0.2), persisted per provider+model in `~/.cache/revvy/calib.json`.
- Packing uses the estimate × 1.1 safety margin; hard-stop decisions use real usage counts when
  available.

### Time / cost estimate

`doctor --bench` stores prompt tok/s (P) and output tok/s (G). Typical episode profile (refined
from the trail over time): prompt ≈ 0.5 × ctx tokens of new (uncached) input, output ≈ 350 tokens.

`ETA ≈ n_functions × (new_prompt / P + output / G) / parallel`

Shown at frontier time and updated live ([2-usage](2-usage.md)).

### Memory model

| Kind | What | Lifetime | Who writes |
|---|---|---|---|
| Working memory | The episode's messages | Discarded after the episode | harness + model |
| Long-term memory | `notes/<addr>.json` — **verified** content only | Disk, whole run, resumable | harness after verification |
| Run brief | Binary facts + hint | Rebuilt per binary, same in every episode | code only |
| Naming memory | `names.json` (verified names) | Disk | harness ([7-output](7-output.md)) |
| Running narrative | **None** | — | — |

Why no running narrative: a "story so far" that the model rewrites each step lets one early wrong
guess colour every later analysis. Context flows only **bottom-up through verified notes**, and the
overview is built from those notes at the end ([7-output](7-output.md)).

How long-term memory reaches the model:

1. Seed packet: one-line summaries of direct callees (always).
2. `get_summary(target)`: full note of any function, on demand.
3. Name swap: verified names appear in decomp text ([7-output](7-output.md) A).

### Run brief (built by code)

```
BINARY: crackme — ELF 64-bit x86-64, PIE, stripped, dynamically linked (libc.so.6), gcc.
SECURITY: canary, NX, full RELRO.
SIZE: 212 functions; 81 analysed by you; others are library/runtime code.
IMPORTS ([6-prompts-verify](6-prompts-verify.md)): fopen fclose fgets printf puts strcmp strlen malloc free socket connect send recv exit
NOTABLE STRINGS (top 10 by length, unique): "Enter password: " "Access granted" …
HINT: focus on networking code            ← only if --hint
```

Capped at `brief_frac`; imports first, strings fill the remainder.

### Prompt-cache friendliness

- System prompt, tool schemas, and run brief are byte-identical across all episodes of a binary
  → local prefix reuse and remote prompt caching hit on every episode after the first.
- Anything episode-specific goes **after** the brief.
- No timestamps or counters inside cached prefixes.
