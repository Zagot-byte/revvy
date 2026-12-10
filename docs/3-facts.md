# Facts: ingest, extraction, fact store

## Ingest: archives, magic gate, packers

Input may be a binary or an archive. **Nothing from the input is ever executed.** Extracted
content is untrusted data.

### `ingest/unpack.py`

Input: path. Output: `ingest.json` in the run root + extracted files under `<out>/_input/<sha8>/`.

Detection is by magic bytes, never by extension:

| Format | Magic | Method |
|---|---|---|
| zip / jar / apk | `PK\x03\x04` | `zipfile` (ZipCrypto passwords supported); AES-encrypted → `7z` if present else reject with message |
| tar | `ustar` at 257 | `tarfile` with `filter="data"` |
| gzip | `1f 8b` | `gzip`; if result is tar → tar path |
| xz | `fd 37 7a 58 5a 00` | `lzma` |
| bzip2 | `BZh` | `bz2` |
| 7z | `37 7a bc af 27 1c` | `7z x` (subprocess) if available |
| rar | `Rar!\x1a\x07` | `7z x` if available |
| anything else | — | treated as a single candidate file |

Safety (all enforced, all configurable in `[ingest]`):

- **Path traversal**: reject members with absolute paths, `..` components, or symlinks/hardlinks
  pointing outside the extraction dir (zip-slip). Symlinks are not followed at all.
- **Bomb guards**: stop when total extracted bytes > `max_total_bytes`, file count > `max_files`,
  or any member's ratio > `max_ratio`.
- **Nesting**: archives inside archives are unpacked up to `max_depth` (default 2).
- Device files, FIFOs, setuid bits are dropped; extracted files get mode `0644`.
- Passwords: `--password`, then `REVVY_ARCHIVE_PASSWORD`, then common sample-share passwords
  `infected`, `malware` are tried **only** if the archive is encrypted.

Every extracted file becomes a **candidate** for the gate.

### `ingest/gate.py`

Input: candidate path. Output: `{path, sha256, size, verdict, format, reason}`.

Reads the first 4 KiB and decides deterministically:

| Verdict | Rule |
|---|---|
| `elf` | `7f 45 4c 46`; also read class (32/64), endianness, `e_machine`, `e_type` (EXEC/DYN/REL) |
| `pe` | `MZ` + valid `e_lfanew` → `PE\0\0`; read machine, characteristics (DLL?), subsystem, CLR header presence |
| `macho` | `fe ed fa ce/cf`, `ce/cf fa ed fe`; fat: `ca fe ba be` (+ guard against Java class: nfat_arch < 20) |
| `reject` | anything else, with reason (`text`, `image`, `empty`, `unknown magic`) |

`file -b` output is recorded alongside as a cross-check (mismatch → warning, our own parser wins).

Special cases:

- **.NET PE** (CLR header present): warn "managed code — Ghidra output will be poor; a .NET
  decompiler is better". Still analysed (native stubs), flagged in report.
- **Fat Mach-O**: analyse each slice as its own binary (`name@arm64`, `name@x86_64`), unless
  `--only` filters.
- **ELF REL (`.o`) / core dumps**: object files analysed; core dumps rejected.
- **Duplicates** (same sha256 in an archive): analysed once; index lists all paths.

### `ingest/packer.py`

Runs after r2 triage (needs sections + entropy). Packed if any of:

- Section names match known packers: `UPX0/UPX1/UPX!`, `.aspack`, `.MPRESS1`, `.petite`, `.nsp0`, `PEC2`, …
- An executable section's entropy ≥ 7.2 and the import count is very small (< 10).
- UPX magic `UPX!` within the first 1 KiB after headers.

If packed and `ingest.unpack_packers` and the packer is UPX and `upx` exists:
`upx -d -o <work>/unpacked.bin <copy>` (operates on a copy; static unpack, does not execute the
target). On success, the unpacked file replaces the binary for all later stages and the report
records both hashes. Any other packer → warning in report: "packed with X; analysis covers the
unpacking stub only".

### `ingest.json` (run root)

```json
{
  "input": "sample.zip",
  "input_sha256": "…",
  "candidates": [
    {"path": "bin/crackme", "sha256": "…", "size": 14200, "verdict": "elf",
     "format": {"kind": "elf", "bits": 64, "endian": "le", "machine": "x86_64", "type": "DYN"},
     "file_cmd": "ELF 64-bit LSB pie executable, x86-64, …", "out_dir": "crackme-3fa1c2e9"},
    {"path": "README.txt", "verdict": "reject", "reason": "text"}
  ],
  "warnings": []
}
```

Exit 3 if zero candidates pass the gate.

## Extraction

Two deterministic extractors, each run **once per binary**. Their output is the only source of
truth about the binary. Tools the model calls later read files; they never launch Ghidra/r2.

### Order

```
r2_triage.py  (fast, seconds)   → work/triage.json
packer.py     (may replace binary, then re-triage)
ghidra_run.py (slow, minutes)   → work/ghidra_raw/*.json  + ghidra/ project
normalise.py                    → fact store files ([3-facts](3-facts.md))
```

### 1. `extract/r2_triage.py`

One r2 process, commands joined, each producing one line of JSON:

```
r2 -2 -q -e bin.relocs.apply=true -e scr.color=0 \
   -c 'ij; iSj entropy; iij; iEj; iej; izj; iIj' <binary>
```

(`-2` silences stderr, `-q` quits after commands. **No `aaa`** — analysis is Ghidra's job; r2 is
only for header-level triage. Exact command spellings are verified against the installed r2
version by `doctor` and pinned in `r2_triage.py`; r2 has renamed commands across majors.)

Parsed into `triage.json`:

```json
{
  "r2_version": "6.2.2",
  "baddr": "0x0",
  "bin": {"arch": "x86", "bits": 64, "os": "linux", "class": "ELF64", "pic": true,
          "stripped": true, "static": false, "canary": true, "nx": true, "lang": "c",
          "compiler": "GCC: (GNU) 14.2.1"},
  "sections": [{"name": ".text", "vaddr": "0x1040", "size": 2210, "perm": "r-x", "entropy": 6.08}],
  "imports":  [{"name": "strcmp", "lib": "libc.so.6", "plt": "0x1030"}],
  "exports":  [{"name": "main", "vaddr": "0x1149", "type": "FUNC"}],
  "entries":  [{"vaddr": "0x1040", "type": "program"}],
  "strings":  [{"vaddr": "0x2004", "value": "Enter password: ", "section": ".rodata", "type": "ascii"}],
  "libs":     ["libc.so.6"]
}
```

Failure of r2 is **non-fatal** if Ghidra succeeds (triage fields then come from Ghidra only).

### 2. `extract/ghidra_run.py`

Locates Ghidra ([2-usage](2-usage.md) discovery), then:

```
<ghidra>/support/analyzeHeadless <work>/ghidra revvy \
    -import <binary> -overwrite \
    -scriptPath <pkg>/extract/java \
    -postScript GhidraDump.java <work>/ghidra_raw \
    -analysisTimeoutPerFile <analysis_timeout_s> \
    [-max-cpu N] \
    -log <work>/ghidra/analyze.log -scriptlog <work>/ghidra/script.log
```

- JVM memory: env `MAXMEM=<jvm_max_mem>` if set.
- The Ghidra project is **kept** at `<work>/ghidra/revvy.gpr` so the user can open it and so
  write-back ([7-output](7-output.md)) can `-process` it later.
- Fat Mach-O slice selection: `-loader MachoLoader` + slice option, per slice ([3-facts](3-facts.md)).
- Exit/timeout handling: non-zero exit or missing `ghidra_raw/done.json` → extraction failed;
  the binary falls back to **r2-only degraded mode** (below) and the report says so.

#### `GhidraDump.java` (GhidraScript)

Runs after auto-analysis (including Function ID / library identification, demanglers, DWARF/PDB if present).
Writes JSON with **Gson** (bundled with Ghidra). Script args: `<out_dir>`.

Output files in `ghidra_raw/`:

| File | Content |
|---|---|
| `program.json` | name, language id, compiler spec, image base, endianness, pointer size, executable format, md5/sha256 as Ghidra saw them, Ghidra version |
| `functions.jsonl` | one line per function (below) |
| `strings.json` | all defined string data: addr, value, encoding, refs-to (instruction addrs) |
| `imports.json` | external symbols: name, library, thunk addrs pointing to them |
| `exports.json` | exported / entry-point symbols |
| `done.json` | `{"ok": true, "functions": N, "elapsed_s": X}` written last (completion marker) |

Per function (one `functions.jsonl` line):

```json
{
  "addr": "0x101a20",
  "name": "FUN_00101a20",
  "name_source": "DEFAULT",            // DEFAULT | ANALYSIS | IMPORTED | USER_DEFINED
  "signature": "undefined8 FUN_00101a20(char * param_1, int param_2)",
  "body": [["0x101a20", "0x101b8f"]],  // address ranges
  "size": 368,
  "n_instructions": 94,
  "is_thunk": false, "thunk_target": null,
  "is_external": false,
  "is_library": false, "library_match": null,   // Function ID match name if any
  "calling_convention": "__stdcall",
  "decomp": "…C text…",                // null on failure
  "decomp_error": null,                // "timeout" | message
  "decomp_lines": [[1, "0x101a20"], [7, "0x101a4c"]],  // C line → min address of tokens on that line
  "disasm": [["0x101a20", "ENDBR64", ""], ["0x101a24", "PUSH", "RBP"]],
  "calls": [
    {"at": "0x101a5c", "kind": "direct",   "target": "0x101030", "target_name": "socket"},
    {"at": "0x101a90", "kind": "indirect", "target": null, "operand": "qword ptr [RAX + 0x18]"}
  ],
  "refs_to_functions": [{"at": "0x101a77", "target": "0x101c44"}],   // address-taken → callback edges
  "string_refs": [{"at": "0x101a31", "str_addr": "0x102004"}],
  "data_refs":   [{"at": "0x101a40", "addr": "0x104010", "label": "DAT_00104010"}],
  "consts":      [{"at": "0x101a77", "value": "0x5a"}],             // scalar operands ≥ 0x10, deduped per at
  "callers":     [{"at": "0x1011f3", "from": "0x1011b0"}],
  "vars": [
    {"name": "param_1", "kind": "param", "type": "char *", "storage": "RDI", "index": 0},
    {"name": "local_28", "kind": "local", "type": "undefined8", "storage": "Stack[-0x28]"},
    {"name": "iVar3", "kind": "local", "type": "int", "storage": "EAX:4"}
  ]
}
```

Implementation notes for the script:

- Iterate `currentProgram.getFunctionManager().getFunctions(true)` (internal) + externals separately.
- Calls: for each instruction in `func.getBody()`, if `getFlowType().isCall()`: `getFlows()` →
  targets; computed flows → `kind: "indirect"`. Resolve thunks via `getThunkedFunction(true)`
  to record `target_name` of the real target, but keep `target` = the called address.
- Address-taken: `getReferencesFrom()` of non-flow types whose `toAddress` is a function entry.
- Strings: references to `Data` with `hasStringValue()`; follow one pointer hop (data pointer → string).
- Decompile with `DecompInterface` (`toggleCCode(true)`, `toggleSyntaxTree(true)`,
  `setSimplificationStyle("decompile")`), timeout `decomp_timeout_s`. Line→address map from
  `PrettyPrinter` lines' `ClangToken.getMinAddress()`.
- `vars` from `HighFunction.getLocalSymbolMap().getSymbols()` (names exactly as shown in decomp).
- Library detection: function has a Function ID bookmark/match, or `name_source` is `IMPORTED`
  from a known library signature; recorded as `is_library` + `library_match`.
- Big binaries: stream `functions.jsonl` (one line flushed per function), never build it in memory.
- Each per-function failure is recorded on that function and does not stop the script.

### 3. `extract/normalise.py`

Merges r2 triage + Ghidra raw into the fact store ([3-facts](3-facts.md)).

#### Canonical addresses

- Canonical address space = **Ghidra's** (its image base). Format: `0x` + lowercase hex, no padding.
- r2 addresses are rebased: `canon = r2_addr - r2_baddr + ghidra_image_base`. (PIE ELFs commonly
  load at `0x0`/`0x400000` in one tool and `0x100000` in the other; this must never leak.)
- Sanity check: every r2 entry point and export must land on a Ghidra function entry after
  rebasing; > 10% misses → warning in report + r2-sourced addresses dropped.

#### Merge rules

| Field | Source of truth | Cross-check |
|---|---|---|
| functions, calls, decomp, vars | Ghidra | — |
| sections, entropy, security flags | r2 | Ghidra memory blocks |
| imports, exports, entries | Ghidra | r2 (union; disagreements logged) |
| strings | Ghidra defined strings ∪ r2 `izj` | r2-only strings get `xrefs: []` |
| compiler, lang | r2 | Ghidra compiler spec |

### r2-only degraded mode

When Ghidra is missing or failed: run `r2 -c 'aaa; aflj; agCj; …'` to get functions, call graph
(`axffj` per function for call sites), disassembly (`pdfj`), strings. If the `r2ghidra` plugin
is installed, `pdgj` provides decompilation; otherwise `decomp` is `null` and the seed packet uses
disassembly. Same fact-store schema; `meta.json.degraded = "r2-only"`. Naming write-back ([7-output](7-output.md) B) is
skipped in this mode.

## Fact store (output dir layout + schemas)

No database. Plain JSON / JSONL files, readable with `cat`, `jq`, `grep`. All writes atomic
(`*.tmp` + `os.replace`). All addresses canonical ([3-facts](3-facts.md)).

### Layout

```
revvy-out/
  ingest.json                     run-level: what was in the input ([3-facts](3-facts.md))
  index.md                        archives with >1 binary ([7-output](7-output.md))
  _input/<sha8>/…                 extracted archive members (untrusted)
  <name>-<sha8>/                  ← one work dir per binary
    meta.json
    triage.json                   r2 raw triage ([3-facts](3-facts.md))
    ghidra/                       Ghidra project (revvy.gpr, revvy.rep/) + logs
    ghidra_raw/                   GhidraDump output ([3-facts](3-facts.md))
    functions.json                index of all functions
    callgraph.json                every edge with its call site
    strings.json
    imports.json
    exports.json
    fn/<addr>.json                full per-function facts
    data/blocks.json + <block>.bin  initialised memory blocks for get_data (≤16 MiB each)
    noise.json                    skip decisions ([4-agent](4-agent.md))
    frontier.json                 roots, order, caps, state ([4-agent](4-agent.md))
    notes/<addr>.json             verified notes ([6-prompts-verify](6-prompts-verify.md))
    clusters.json                 ([7-output](7-output.md))
    overview.json                 ([7-output](7-output.md))
    names.json                    applied names map ([7-output](7-output.md))
    stamps/<stage>.json           stage stamps
    trail.jsonl                   audit log ([7-output](7-output.md))
    report.md  report.json  callgraph.dot  callgraph.svg  clusters/<id>.svg
    rewrite/<addr>_<name>.c       renamed decompiled C ([7-output](7-output.md))
```

### `meta.json`

```json
{
  "revvy_version": "0.1.0",
  "binary": {"name": "crackme", "path": "bin/crackme", "sha256": "…", "size": 14200,
             "unpacked_from": null},
  "format": {"kind": "elf", "bits": 64, "endian": "le", "machine": "x86_64", "type": "DYN",
             "pic": true, "stripped": true, "static": false, "managed": false},
  "image_base": "0x100000",
  "language": "x86:LE:64:default", "compiler": "gcc",
  "security": {"canary": true, "nx": true, "relro": "full", "pie": true},
  "packer": null,
  "tools": {"ghidra": "12.2", "r2": "6.2.2"},
  "degraded": null,
  "warnings": []
}
```

### `functions.json`

Small index, loaded fully into memory by the harness.

```json
[{"addr": "0x101a20", "name": "FUN_00101a20", "name_source": "DEFAULT", "size": 368,
  "n_instructions": 94, "is_thunk": false, "is_library": false, "is_external": false,
  "has_decomp": true}]
```

### `callgraph.json`

One entry per call site (not per pair). This is the only source for diagrams and reachability.

```json
[{"from": "0x101a20", "to": "0x101030", "at": "0x101a5c", "kind": "call"},
 {"from": "0x101a20", "to": null,       "at": "0x101a90", "kind": "indirect"},
 {"from": "0x1011b0", "to": "0x101a20", "at": "0x101207", "kind": "ref"}]
```

`kind`: `call` direct call · `indirect` unresolved computed call · `ref` function address taken
(callback; e.g. `main` passed to `__libc_start_main`, thread routines, signal handlers).

### `strings.json` / `imports.json` / `exports.json`

```json
[{"addr": "0x102004", "value": "Enter password: ", "encoding": "ascii", "xrefs": ["0x101a31"]}]
[{"name": "strcmp", "lib": "libc.so.6", "addr": "EXTERNAL:0x0", "thunks": ["0x101030"]}]
[{"name": "main", "addr": "0x101149", "kind": "func"}]
```

### `fn/<addr>.json`

Exactly the per-function object from `functions.jsonl` ([3-facts](3-facts.md)) after normalisation, plus:

```json
{
  "callees": [{"at": "0x101a5c", "to": "0x101030", "name": "socket", "kind": "call", "external": true}],
  "xrefs":   [{"at": "0x101207", "from": "0x1011b0", "kind": "call"}],
  "strings": [{"at": "0x101a31", "addr": "0x102004", "value": "Enter password: "}],
  "imports_used": ["socket", "connect", "strcmp"]
}
```

`callees`/`strings` are the per-function views used by tools and the seed packet.

### `notes/<addr>.json` — the note contract

Written only by the episode after verification ([6-prompts-verify](6-prompts-verify.md)), or by `autonote.py`.

```json
{
  "addr": "0x101a20",
  "status": "verified",             // verified | partial | unverified | auto | error
  "name": "parse_config",           // applied name, null if not applied
  "name_guess": "parse_config",     // what the model proposed
  "summary": "Reads the config file named by param_1 and fills a global settings struct.",
  "claims": [
    {"text": "Opens the file given as the first argument",
     "evidence": [{"kind": "call", "callee": "fopen", "at": "0x101a5c"}],
     "ok": true, "reason": null},
    {"text": "Uses XOR key 0x5a",
     "evidence": [{"kind": "const", "at": "0x101a77", "value": "0x5a"}],
     "ok": true, "reason": null}
  ],
  "unverified_claims": [ {"text": "…", "evidence": […], "reason": "call site 0x101aff not in function"} ],
  "params": {"param_1": "path", "param_2": "flags"},
  "locals": {"local_28": "line_buf", "iVar3": "rc"},
  "rejected_names": {"iVar9": "not a variable of this function"},
  "tags": ["file-io", "crypto"],
  "model": {"provider": "ollama", "model": "qwen3:14b"},
  "episode": {"turns": 2, "tool_calls": 1, "prompt_tokens": 6120, "output_tokens": 288,
              "duration_s": 41.2, "repair": false, "forced_submit": false},
  "summary_flags": []               // prose grounding warnings ([6-prompts-verify](6-prompts-verify.md))
}
```

Allowed `tags` (closed set, so they can be filtered/coloured): `file-io`, `network`, `crypto`,
`encoding`, `parsing`, `string`, `memory`, `process`, `thread`, `ipc`, `registry`, `ui`,
`error-handling`, `init`, `cleanup`, `math`, `anti-debug`, `anti-analysis`, `persistence`,
`logging`, `config`, `cli`, `dispatcher`, `wrapper`, `unknown`.

### Stage stamps

`stamps/<stage>.json` = `{"stage", "inputs": {path: sha256}, "config_hash", "finished_at"}`.
A stage is skipped if its stamp exists and all listed input hashes and the relevant config slice
hash match. `--fresh` deletes stamps (not the Ghidra project unless `extract` must re-run).
