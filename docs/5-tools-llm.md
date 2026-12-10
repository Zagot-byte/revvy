# Tools and LLM providers

## Model tools

Tools the model may call **inside an episode**. All are read-only lookups over the `FactStore`
([1-architecture](1-architecture.md)). They never launch Ghidra/r2. One file per tool in `revvy/tools/`; `registry.py` maps
names to `(schema, handler)`.

### Conventions

- **Args** are validated against the JSON schema before the handler runs. Invalid → error result.
- **`target`** args accept a canonical addr (`0x101a20`), a Ghidra-style addr (`00101a20`,
  `FUN_00101a20`), a current name (`parse_config`), or an import name (`strcmp`). Resolution is in
  `facts/store.py: resolve(target) -> addr | None`.
- **Return format is compact plain text**, not JSON — it costs fewer tokens and small models read
  it better. Every result starts with a one-line header. Results are truncated to the tool's token
  cap ([4-agent](4-agent.md)) with a trailing `… [truncated: N more lines; use page=2]`.
- **Errors** are returned as text starting with `ERROR:` and count toward `max_tool_calls`:
  `ERROR: unknown target "foo". Known callees: parse_config, xor_decrypt, strcmp.`
- **Scope rule**: tools may look at any function in the binary (needed for context), but evidence
  in a note is only accepted for facts belonging to the function under analysis ([6-prompts-verify](6-prompts-verify.md)).
- Names shown in results already have verified names swapped in ([7-output](7-output.md) A), with the original in
  brackets the first time: `parse_config [FUN_00101a20]`.

### Tool list

| Tool | Purpose |
|---|---|
| `get_function` | Decompiled C of a function (paged) |
| `get_disassembly` | Disassembly of a function or address range (paged) |
| `get_callees` | Call sites in a function, with targets |
| `get_xrefs` | Who calls / references a function |
| `get_strings` | Strings referenced by a function |
| `get_summary` | The note of another function (usually a callee) |
| `get_imports` | Imports of the binary, optionally filtered |
| `get_data` | Bytes / typed value at a data address (globals, tables, keys) |
| `submit_note` | Ends the episode with the result (schema in [4-agent](4-agent.md)) |

### Schemas

Schemas are given to providers in OpenAI-style JSON-schema form; adapters translate ([5-tools-llm](5-tools-llm.md)).

#### `get_function`

```json
{"name": "get_function",
 "description": "Decompiled C code of a function. Use page for long functions.",
 "parameters": {"type": "object", "properties": {
    "target": {"type": "string", "description": "address or name"},
    "page":   {"type": "integer", "minimum": 1, "default": 1}},
  "required": ["target"]}}
```

Returns:

```
FUNCTION parse_config [FUN_00101a20] @0x101a20 size 368 · page 1/1
undefined8 parse_config(char *param_1,int param_2)
{
  …
}
```

Each line keeps its C text; lines that start a new statement with a known address are prefixed
with that address in a margin only when `page` > 1 or the function is paged (so the model can cite
code addresses): `/*0x101a4c*/ iVar3 = fopen(param_1,"r");`. Packet decomp uses the same format.
If decomp failed: `NO DECOMPILATION (timeout). Use get_disassembly.`

#### `get_disassembly`

```json
{"name": "get_disassembly",
 "description": "Disassembly of a function, or of an address range inside it.",
 "parameters": {"type": "object", "properties": {
    "target": {"type": "string"},
    "start":  {"type": "string", "description": "optional start address"},
    "count":  {"type": "integer", "minimum": 1, "maximum": 200, "default": 80}},
  "required": ["target"]}}
```

Returns `ADDR  MNEMONIC  OPERANDS` lines, call targets annotated: `0x101a5c CALL socket`.

#### `get_callees`

```json
{"name": "get_callees", "description": "All call sites in a function and what they call.",
 "parameters": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}}
```

```
CALLEES of parse_config @0x101a20 (5 sites)
0x101a5c  fopen            import libc.so.6
0x101a80  read_line        0x101300  note: verified "Reads one line from a FILE into a buffer"
0x101a90  ?                indirect  [RAX + 0x18]
0x101aa4  xor_decrypt      0x101b90  pending (same recursion group)
0x101b10  fclose           import libc.so.6
```

#### `get_xrefs`

```json
{"name": "get_xrefs", "description": "Callers and references to a function.",
 "parameters": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}}
```

```
XREFS to parse_config @0x101a20 (2)
0x101207  call  from main @0x101149
0x1012f0  ref   from init_table @0x1012a0   (address taken)
```

#### `get_strings`

```json
{"name": "get_strings", "description": "Strings referenced by a function.",
 "parameters": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}}
```

```
STRINGS used by parse_config @0x101a20 (2)
0x101a31  0x102004  "Enter password: "
0x101a6c  0x102015  "r"
```

Strings longer than 200 chars are cut with `…(+N chars)`.

#### `get_summary`

```json
{"name": "get_summary", "description": "What another function does (its verified note).",
 "parameters": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}}
```

```
NOTE read_line @0x101300 [verified] tags: file-io, string
Reads one line from a FILE into a caller buffer, stripping the newline.
- Calls fgets at 0x101320
- Strips '\n' (const 0xa at 0x10133c)
```

No note yet → `NO NOTE: read_line is pending (recursion) — use get_function.` / `… is library: strlen (libc)`.

#### `get_imports`

```json
{"name": "get_imports", "description": "Imported functions of the binary.",
 "parameters": {"type": "object", "properties": {"filter": {"type": "string", "description": "substring"}}}}
```

`IMPORTS ([6-prompts-verify](6-prompts-verify.md))` then `name  lib  used_by: f1, f2` lines.

#### `get_data`

```json
{"name": "get_data", "description": "Read a global/data value at an address (tables, keys, configs).",
 "parameters": {"type": "object", "properties": {
    "addr":  {"type": "string"},
    "count": {"type": "integer", "minimum": 1, "maximum": 256, "default": 64}},
  "required": ["addr"]}}
```

Returns Ghidra's data type + label if defined, then a hexdump (16 bytes/line) with ASCII column.
Only addresses inside loaded, initialised memory blocks; else `ERROR: not in initialised memory`.
Requires `GhidraDump` to have exported initialised data blocks — stored as `data/<block>.bin` +
`data/blocks.json` (see [3-facts](3-facts.md) layout; blocks > 16 MiB are skipped and noted).

#### `submit_note`

Ends the episode. Schema and handling in [4-agent](4-agent.md). Not executed as a lookup.

### Adding a tool

1. New file `revvy/tools/<name>.py` with `SCHEMA` (dict) and `run(store, args, ctx) -> str`.
2. One line in `registry.py`.
3. A section here + a unit test in `tests/tools/`.
4. If the tool introduces a new kind of fact the model may cite, add an evidence kind in [6-prompts-verify](6-prompts-verify.md).

## LLM providers

One interface, several adapters. Only files in `revvy/llm/` talk to a model. All HTTP via
`urllib.request` (stdlib); no SDKs.

### Interface (`llm/base.py`)

```python
@dataclass
class ToolCall:   id: str; name: str; args: dict

@dataclass
class Message:
    role: Literal["system", "user", "assistant", "tool"]
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)   # assistant only
    tool_call_id: str | None = None                             # tool only
    name: str | None = None                                     # tool only

@dataclass
class Usage:      prompt_tokens: int; output_tokens: int; cached_tokens: int = 0

@dataclass
class Reply:
    content: str
    tool_calls: list[ToolCall]
    usage: Usage
    finish: Literal["stop", "tool_calls", "length", "error"]
    thinking: str = ""            # kept for the trail only, never fed back
    raw: dict | None = None       # provider response, for the trail

class Provider(Protocol):
    name: str
    remote: bool
    def capabilities(self) -> Caps                      # tools, structured, thinking, ctx_max
    def chat(self, messages: list[Message], *,
             tools: list[dict] | None = None,           # OpenAI-style schemas ([5-tools-llm](5-tools-llm.md))
             schema: dict | None = None,                # JSON schema for constrained output
             think: bool = False,
             max_tokens: int,
             ctx: int) -> Reply
```

`Caps = {tools: bool, structured: bool, thinking: bool, ctx_max: int | None, parallel_default: int}`.

The episode code is provider-agnostic: it only sees `Message`, `Reply`, `ToolCall`.

### `llm/http.py`

- `post_json(url, body, headers, timeout) -> dict`.
- Retries `llm.retries` times on: connection errors, timeouts, HTTP 408/409/429/500/502/503/504/529.
  Backoff 2s·2ⁿ + jitter; honour `Retry-After`.
- 401/403 → `ProviderAuthError` (exit 5). 400 → `ProviderRequestError` with body excerpt (bug in us).
- Redacts `Authorization`, `x-api-key`, `api-key` headers in anything logged.

### Adapters

#### `ollama.py`

- Endpoint: `POST {host}/api/chat`, `stream: false`.
- Request: `model`, `messages` (tool results as `role: "tool"` with `tool_name`), `tools`,
  `think` (bool), `format` (JSON schema when `schema` given), `keep_alive`,
  `options: {num_ctx: ctx, num_predict: max_tokens, temperature, seed}`.
  **`num_ctx` is always sent** — Ollama otherwise uses a small default regardless of the model.
- Usage: `prompt_eval_count`, `eval_count`. Thinking text in `message.thinking`.
- Capabilities: `POST /api/show {model}` → `capabilities` (`tools`, `thinking`, `completion`)
  and `model_info["<arch>.context_length"]` → `ctx_max`.
- Tools + `format` in the same request are not combined; the episode never needs both ([4-agent](4-agent.md)).
- `remote` = host not local.

#### `openai_compat.py`

Covers OpenAI, llama.cpp `llama-server`, LM Studio, vLLM, OpenRouter, Groq, Together, … .

- Endpoint: `POST {base_url}/chat/completions`.
- Request: `model`, `messages` (tool results: `role: "tool"`, `tool_call_id`), `tools`
  (`{"type":"function","function":schema}`), `max_tokens`, `temperature`, `seed`.
- Structured: `response_format: {"type":"json_schema","json_schema":{"name":"note","schema":…,"strict":true}}`.
  If the server rejects it (400 mentioning response_format) → cache `structured=false` for the
  session and fall back to prompted JSON (below).
- Thinking: no portable switch. If config `llm.openai.reasoning_effort` is set, send it; else ignore `think`.
- Usage: `usage.prompt_tokens`, `usage.completion_tokens`, `usage.prompt_tokens_details.cached_tokens`.
- `ctx_max`: unknown in general → `llm.ctx` must be set, or try `GET {base_url}/models` fields
  (`context_length`, `max_model_len`, llama.cpp `/props` `n_ctx`); else default 8192 + warning.

#### `anthropic.py`

- Endpoint: `POST {base_url}/v1/messages`; headers `x-api-key`, `anthropic-version`, `content-type`.
- `system` is a top-level field (not a message). Assistant tool calls are `tool_use` content
  blocks; tool results are a **user** message with `tool_result` blocks (`tool_use_id`).
  Adapter converts to/from the neutral `Message` form.
- Tools: `{"name", "description", "input_schema"}`.
- Structured output: done by **forcing a tool** — `tools: [submit_note]`,
  `tool_choice: {"type":"tool","name":"submit_note"}`; the tool's `input` is the JSON.
- Thinking: provider-specific request field; adapter maps `think=True` to the API's extended
  thinking option for models that support it (verify exact field names against current API docs
  at implementation time). Thinking blocks are logged, not fed back except as the API requires
  within the same turn sequence.
- Prompt caching: mark the system prompt + tool schemas with a cache breakpoint — they are
  identical across all episodes of a run.
- Usage: `usage.input_tokens`, `usage.output_tokens`, `usage.cache_read_input_tokens`.
- `ctx_max`: from a small built-in table by model family, overridable by `llm.ctx`.

#### `replay.py`

Reads a `trail.jsonl` ([7-output](7-output.md)). For each `chat()` call, returns the next recorded `llm_response`
whose request hash matches; mismatch → error naming the first differing message. Used by
`revvy replay` and by tests (deterministic, no model needed).

### Capability fallbacks

| Missing capability | Fallback |
|---|---|
| Native tool calling | **Prompted tool protocol**: tool schemas are rendered into the system prompt; the model replies with exactly one block `<tool>{"name": "...", "args": {...}}</tool>` or `<submit>{...note...}</submit>`. Parser takes the first block; malformed → one repair message. |
| Structured output | Instruct "reply with only JSON", strip code fences, parse first `{…}` balanced object, validate with `llm/jsonschema.py`; invalid → one repair turn listing the validation errors. |
| Thinking | `think` ignored. |
| Known context size | `llm.ctx` required; else 8192 with a doctor warning. |

### Context size resolution (`--ctx` / `llm.ctx`)

1. Explicit flag/config > 0 → use it (capped at `ctx_max` if known, with a warning).
2. Else `ctx_max` from the provider. For **local** providers, use `min(ctx_max, 16384)` by
   default because large KV caches cost memory and speed on local hardware; `doctor --bench`
   reports the trade-off and the user can raise it. For remote providers use `min(ctx_max, 65536)`
   (more is pointless for one function and costs money).
3. Below `budget.min_ctx` → config error (exit 2).

### Token accounting

- Every `Reply.usage` is logged and fed to `agent/budget.py`, which recalibrates
  `chars_per_token` per provider+model (EMA of `prompt_chars / prompt_tokens`), persisted in
  `~/.cache/revvy/calib.json`.
- Run totals (prompt, output, cached tokens; wall time) appear in the report. For remote providers
  the report shows token counts, not prices (prices change; we don't hard-code them).
