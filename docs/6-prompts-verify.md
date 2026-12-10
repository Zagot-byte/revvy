# Prompts and verification

## Prompts

All prompt text lives in `revvy/agent/prompts/*.md`, never inline in code. Each file starts with
a front-matter line declaring its cap:

```
<!-- cap_tokens: 700 · used_by: episode.py · vars: {summary_words} {claims_max} -->
```

`tests/test_prompts.py` renders every prompt with worst-case variables and fails if the estimate
(chars / 3.0, pessimistic) exceeds the cap. Prompts use `{name}` placeholders filled with
`str.format_map`; unknown placeholders are a test failure.

Style rules for all prompts (they're read by small models):

- Short imperative sentences. No politeness, no motivation paragraphs.
- Rules as a numbered list, most important first.
- Exactly one worked example where output format matters.
- Name things exactly as the packet/tools name them (`CALLS`, `STRINGS`, `submit_note`).

### Files

| File | Cap | Used for |
|---|---|---|
| `system.md` | 700 | Episode system prompt (native tools) |
| `tools_prompted.md` | 500 | Appended to system when native tools are unavailable ([5-tools-llm](5-tools-llm.md)) |
| `brief.md` | brief budget | Run brief template ([4-agent](4-agent.md)) |
| `task.md` | — (packet budget) | Seed packet template ([4-agent](4-agent.md)) |
| `submit_now.md` | 60 | Forced submit message |
| `nudge.md` | 30 | Model replied with prose, no tool/submit |
| `repair.md` | 80 + list | Verification failures (list generated) |
| `shorter.md` | 40 | Output was cut off (`length`) |
| `cluster.md` | 600 | Cluster labelling ([7-output](7-output.md)) |
| `overview.md` | 700 | App-level overview ([7-output](7-output.md)) |

### Draft: `system.md`

```
You explain ONE function of a compiled binary. You are given its decompiled C, the functions it
calls, and the strings it uses. Facts come only from what you are shown or what tools return.

Rules:
1. Every claim needs evidence from THIS function: a call site, a string, an import, a constant,
   a code line, a data address, or a callee's note.
2. Never guess what an unknown function does. If a callee has no note, say "calls FUN_x (unknown)"
   or look at it with get_function.
3. Prefer submitting quickly. Call a tool only if the answer is not already shown.
4. name_guess: snake_case, max 4 words, describes what the function does.
5. summary: max {summary_words} words, only what your claims support.
6. Rename params and up to {locals_n} locals by what they hold. Only use variable names that
   appear in VARIABLES.
7. If the code is unclear, make fewer claims. A short true note beats a long guess.

Evidence kinds:
- call:   {"kind":"call","callee":"fopen","at":"0x401a5c"}
- string: {"kind":"string","value":"Enter password: "}
- import: {"kind":"import","name":"socket"}
- const:  {"kind":"const","at":"0x401a77","value":"0x5a"}
- line:   {"kind":"line","at":"0x401a4c"}          (address shown at the start of a code line)
- data:   {"kind":"data","addr":"0x404010"}
- note:   {"kind":"note","callee":"read_line"}      (rely on a callee's verified note)
- xref:   {"kind":"xref","at":"0x401207"}           (who calls this function)

Example submit_note:
{"name_guess":"check_password",
 "summary":"Prompts for a password, reads a line and compares it with a fixed string.",
 "claims":[
  {"text":"Prints the prompt \"Enter password: \"","evidence":[{"kind":"string","value":"Enter password: "},{"kind":"call","callee":"printf","at":"0x401a40"}]},
  {"text":"Reads one line of input","evidence":[{"kind":"note","callee":"read_line"}]},
  {"text":"Compares input with a constant string","evidence":[{"kind":"call","callee":"strcmp","at":"0x401a90"}]}],
 "params":{},"locals":{"local_48":"input_buf","iVar1":"cmp_result"},
 "tags":["cli","string"]}
```

### Draft: `submit_now.md`

```
Stop using tools. Call submit_note now with what you have. Fewer claims is fine.
```

### Draft: `nudge.md`

```
Call a tool, or call submit_note. Do not reply with plain text.
```

### Draft: `repair.md`

```
Your note has problems. Fix ONLY these and resubmit with submit_note:
{failures}
Drop any claim you cannot support with evidence from this function.
```

### Draft: `tools_prompted.md`

```
To use a tool, reply with exactly one block and nothing else:
<tool>{"name":"get_function","args":{"target":"0x401a20"}}</tool>
To finish, reply with exactly:
<submit>{ …note JSON… }</submit>

Tools:
{tool_list}      ← rendered compactly: name(args) — description
```

### Draft: `cluster.md`

```
These functions form one part of a program. Their verified notes are below.
Give this part a short label (max 4 words) and explain what it does in max {words} words.
Each claim must cite one or more of the functions listed, as {"kind":"note","callee":"<name>"}.
Do not mention functions that are not listed.

FUNCTIONS:
{member_notes}      ← "name @addr [status]: one-line summary · tags"
```

### Draft: `overview.md`

```
Explain what this program does as a whole, for a reverse engineer.
You get: the binary's facts, the entry function's note, and the program's parts (clusters) with
their labels and summaries.
Write: 1) one-sentence purpose, 2) how execution flows from the entry, 3) one line per part.
Every claim must cite a part or function: {"kind":"note","callee":"<name>"} or {"kind":"cluster","id":"<id>"}.
Say "unclear" rather than guessing.

{brief}
ENTRY: {entry_note}
PARTS:
{clusters}
{hint}
```

Prompt wording is expected to change during development; the **caps, placeholders, and output
schemas** in these docs are the contract.

## Verification

Deterministic checks of everything the model submits, before anything is stored, shown to later
episodes, or applied to Ghidra. Three files, one job each:

- `verify/evidence.py` — each claim's evidence against the facts
- `verify/names.py` — `name_guess`, `params`, `locals`
- `verify/prose.py` — ungrounded tokens in `summary` and claim text

Input: raw note + the function's `fn/<addr>.json` + `FactStore`. Output: `VerifyResult` with
per-claim verdicts and a list of human-readable failures (used verbatim in the repair message).

### Address matching

Addresses from the model are normalised first: accept `0x401a5c`, `401a5c`, `00401a5c`,
`0x00401a5c`; lowercase; strip leading zeros. Ghidra-style labels (`FUN_00401a5c`, `LAB_…`) are
converted to their address.

### Evidence kinds

Every rule checks facts **of the function under analysis** (F).

| kind | Fields | Passes when |
|---|---|---|
| `call` | `callee`, `at` | F has a callee entry with that `at`, and `callee` resolves (name, verified name, import name, or address) to that entry's target. `at` missing → passes if `callee` is called **exactly once** in F; if called several times the failure lists the sites. Indirect sites: `callee: "?"` or `"indirect"` matches an indirect entry at `at`. |
| `string` | `value` and/or `addr` | A string referenced by F matches: `addr` equal, or `value` is a substring of the referenced string (case-sensitive, ≥ 3 chars, whitespace-normalised, escapes like `\n` decoded). |
| `import` | `name` | `name` is an import **and** F calls it (directly or via a thunk). |
| `const` | `at`, `value` | F's `consts` has an entry at `at` whose value equals `value` (hex/decimal equivalent, sign-extended variants accepted). `at` missing → passes if the value occurs exactly once in F. |
| `line` | `at` | `at` is an instruction address inside F's body. (Weak evidence: it proves the code exists, not the claim's meaning; claims with **only** `line` evidence are marked `weak`, still counted as verified.) |
| `data` | `addr` | F has a data reference to `addr` (or to a containing data item). |
| `note` | `callee` | `callee` resolves to a direct callee of F that has a note with status `verified`, `partial`, or `auto`. |
| `xref` | `at` | F has a caller/reference entry at `at`. |
| `cluster` | `id` | (overview only) cluster exists. |

A claim **passes** if all its evidence items pass. Unknown kinds or missing required fields → that
item fails with a schema message.

### Names (`verify/names.py`)

| Field | Rules |
|---|---|
| `name_guess` | `^[a-z_][a-z0-9_]{1,40}$`; not a C keyword; not identical to an import name (avoid `strcmp` collisions); not `FUN_*`/`sub_*`. Collisions with another applied name get `_2`, `_3` suffixes at apply time ([7-output](7-output.md)), not here. |
| `params` keys | Must be in F's `vars` with `kind: param` |
| `locals` keys | Must be in F's `vars` with `kind: local`; count ≤ locals limit (extras dropped, not failed) |
| values | Valid C identifier, ≤ 32 chars, not a keyword, unique within F, not equal to another function's applied name |

Invalid entries are dropped into `rejected_names` with a reason; they trigger a repair turn only if
**every** proposed rename was invalid (a cheap signal the model misread VARIABLES).

### Prose grounding (`verify/prose.py`)

`summary` and each claim `text` are scanned for tokens that look like facts:

- hex numbers `0x[0-9a-f]+` → must be an address/const that exists in F (or its callees' call sites)
- double-quoted text → must match a string referenced by F (substring rule above)
- identifier-like names followed by `(` or matching `FUN_…` / `snake_case_with_underscores` →
  must be F's callees, imports, F's variables, or F itself

Unmatched tokens → `summary_flags` on the note (`"mentions send() which F does not call"`), and in
the claims' case → the claim fails. Summary flags trigger a repair turn; if still flagged after
repairs, the summary is replaced by the concatenation of the verified claims' text (so nothing
ungrounded survives in the summary).

### Note status

| Status | Condition |
|---|---|
| `verified` | ≥ 1 claim, all claims pass, no summary flags |
| `partial` | ≥ 1 claim passes; failing claims moved to `unverified_claims` after repairs exhausted |
| `unverified` | No claim passes after repairs |
| `auto` | Written by `autonote.py` (evidence generated by code, always valid) |
| `error` | Provider failure; no content |

Effects:

| Status | Shown to later episodes | Name applied ([7-output](7-output.md)) | In report |
|---|---|---|---|
| verified | yes | yes | normal |
| partial | yes (verified claims only) | yes | normal + "unverified claims" collapsible |
| unverified | as "unverified (no trusted summary)" | no | flagged, claims listed under "unverified" |
| auto | yes | wrapper names only (if callee named) | marked "auto" |
| error | as unknown | no | listed in errors |

### What verification does NOT prove

It proves every cited fact exists and belongs to the function. It cannot prove the model's
**interpretation** (e.g. "this loop is RC4") is right. The report therefore always shows evidence
next to each claim so a human can check the interpretation in seconds, and `weak` claims are
visibly marked.
