# Usage: CLI, config, install

## CLI

Binary name: **`revvy`** (installed as a shim in `~/.local/bin/revvy` that runs `uv run` inside the project venv).

### Commands

| Command | Does |
|---|---|
| `revvy <input> [flags]` | Shorthand for `revvy run` |
| `revvy run <input> [flags]` | Full pipeline on a binary or archive |
| `revvy doctor [--bench]` | Check tools, versions, config, provider; `--bench` measures model speed |
| `revvy config init` | Interactive setup wizard (provider, model, paths) → writes config |
| `revvy config show` | Print the effective merged config (secrets masked) and where each value came from |
| `revvy show <outdir> [addr\|name]` | Pretty-print a run summary, or one function's facts + note |
| `revvy replay <outdir>` | Re-run verify → output stages from the trail without calling a model |
| `revvy apply <outdir>` | Only the Ghidra write-back step ([7-output](7-output.md)) |
| `revvy stage <name> <outdir> [args]` | Run one stage standalone (unix-style composition, debugging) |
| `revvy clean <outdir> [--keep-notes]` | Delete derived files |

### `run` flags

| Flag | Default | Meaning |
|---|---|---|
| `-o, --out DIR` | `./revvy-out` | Parent output dir. Each binary gets `<DIR>/<name>-<sha8>/` |
| `--hint TEXT` | none | Focus hint added to the run brief (e.g. "focus on networking") |
| `--provider NAME` | config | `ollama` \| `openai` \| `anthropic` \| `replay` |
| `--model ID` | config | Model id for the provider |
| `--ctx N` | auto | Context size in tokens; auto = detected from provider, else config |
| `--scope reachable\|all` | `reachable` | `all` also analyses unreachable, non-noise functions after the reachable ones |
| `--max-functions N` | `500` | Cap on model-analysed functions per binary (see [4-agent](4-agent.md) for what gets cut) |
| `--max-tool-calls N` | `8` | Cap on tool calls per episode |
| `--locals top\|all\|none` | `top` | Local-variable renaming: top 8 / all / off (params are always renamed) |
| `--detail low\|normal\|high` | `normal` | Output-length limits for notes (see [4-agent](4-agent.md)); `high` suits fast/remote models |
| `--think-episode / --no-think-episode` | off | Reasoning mode for per-function episodes |
| `--think-overview / --no-think-overview` | on | Reasoning mode for cluster labels + overview |
| `--parallel N` | provider default | Concurrent episodes |
| `--jobs N` | `1` | Concurrent Ghidra extractions (archives) |
| `--only GLOB` | all | Archives: analyse only members matching glob |
| `--password PW` | none | Archive password (also `REVVY_ARCHIVE_PASSWORD`) |
| `--no-unpack-packers` | unpack on | Don't run `upx -d` on packed binaries |
| `--no-apply` | apply on | Skip Ghidra write-back |
| `--fresh` | resume | Ignore existing notes/stamps and redo everything |
| `--yes` | ask | Non-interactive: accept prompts (remote-provider privacy prompt, overwrite) |
| `--quiet` / `-v` / `-vv` | normal | Verbosity |
| `--json-events` | off | Emit progress as JSON lines on stdout (for wrapping in other tools) |
| `--config FILE` | discovered | Use this config file |

All `run` flags map to config keys ([2-usage](2-usage.md)); flags win.

### Streams

- **stderr**: human progress (TTY: colours + updating status line; non-TTY: plain lines).
- **stdout**: final result paths, one per line (`report.md` per binary, then `index.md`),
  or JSON events with `--json-events`. Scripts can do `revvy x.bin | head -1 | xargs glow`.

### Progress UX

```
revvy 0.1 · provider ollama · model qwen3:14b · ctx 12288 (detected)
input  sample.zip → 3 files → 2 binaries (1 rejected: README.txt is text)

[1/2] crackme  ELF x86-64 PIE stripped · sha 3fa1c2e9
  triage    ok  0.3s   sections 27 · imports 14 · entropy 6.1 (not packed)
  extract   ok  41.2s  ghidra 12.2 · 212 functions
  noise     ok         131 skipped (plt 14 · crt 9 · library 103 · thunk 5)
  frontier  ok         81 to analyse · 6 auto · 0 cut by cap · 4 unreachable
  ── episodes (75)                                       ETA 1h 32m
  [ 37/75] 0x1a20 FUN_00101a20 → parse_config   ✓ 4/4 claims  2 tools  41s  ctx 6.1k/12.3k
  [ 38/75] 0x1b90 FUN_00101b90 → xor_decrypt    ~ 3/4 claims  1 tool   38s  ctx 4.9k/12.3k
  [ 39/75] 0x1c44 FUN_00101c44                  ✗ unverified  retry    52s
  …
  overview  ok  3m10s  5 clusters
  apply     ok  22.0s  79 functions renamed · 140 params · 301 locals
  report    ok         revvy-out/crackme-3fa1c2e9/report.md
```

Status glyphs: `✓` verified, `~` partial, `✗` unverified, `=` auto note, `!` error.
ETA = remaining episodes × moving average of the last 10 episode durations.

Ctrl-C: finish writing the current note atomically, flush trail, print the resume command, exit 130.

### Interactive prompts (suppressed by `--yes`)

1. Remote provider first use on this input: *"Decompiled code of sample.zip will be sent to
   anthropic (api.anthropic.com). Continue? [y/N]"* — governed by `privacy.remote`.
2. Output dir exists with notes from a **different** model/provider: *"Resume with mixed models? [y/N]"*.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success (warnings allowed: caps hit, some unverified claims) |
| 1 | Unexpected internal error (traceback in trail) |
| 2 | Usage / config error |
| 3 | Input rejected: nothing analysable (not ELF/PE/Mach-O, empty archive, bomb limits) |
| 4 | Required external tool missing (message names it and points to `install.sh`) |
| 5 | Provider unreachable / auth failure |
| 6 | Partial: at least one binary failed extraction while others succeeded |
| 130 | Interrupted (resumable) |

## Config

Format: **TOML** (read with stdlib `tomllib`). Every key has a default in
`revvy/config/defaults.toml`, which is the single source of defaults.

### Precedence (low → high)

1. `revvy/config/defaults.toml` (shipped)
2. User config: `$XDG_CONFIG_HOME/revvy/config.toml` (default `~/.config/revvy/config.toml`;
   macOS also checks `~/Library/Application Support/revvy/config.toml`)
3. Project config: `./revvy.toml` in the current directory
4. `--config FILE` (replaces 2 and 3)
5. Environment variables `REVVY_<SECTION>_<KEY>` (e.g. `REVVY_LLM_MODEL`)
6. CLI flags

`revvy config show` prints each effective value and which layer it came from.

### Secrets

API keys are **never** stored in config files. Config names the env var that holds the key:
`api_key_env = "ANTHROPIC_API_KEY"`. Keys are never written to the trail or any output
(the HTTP layer redacts auth headers before logging).

### Full key reference

```toml
[llm]
provider        = "ollama"        # ollama | openai | anthropic | replay
model           = ""              # required; wizard fills it
ctx             = 0               # 0 = auto-detect (see [5-tools-llm](5-tools-llm.md)); else explicit context tokens
parallel        = 0               # 0 = provider default (local 1, remote 4)
timeout_s       = 600             # per HTTP request
retries         = 3               # on 429 / 5xx / timeout, exponential backoff 2s,4s,8s (+jitter)
temperature     = 0.2             # low: we want consistency
seed            = 0               # 0 = unset; set for reproducible local runs where supported
think_episode   = false
think_overview  = true
tools_native    = "auto"          # auto | true | false   (false → prompted tool protocol, see [5-tools-llm](5-tools-llm.md))
structured      = "auto"          # auto | true | false   (JSON-schema constrained output)

[llm.ollama]
host            = "http://localhost:11434"
keep_alive      = "30m"           # keep model loaded between episodes

[llm.openai]                      # any OpenAI-compatible server
base_url        = "https://api.openai.com/v1"   # or http://localhost:8080/v1 (llama.cpp), :1234/v1 (LM Studio), vLLM, OpenRouter …
api_key_env     = "OPENAI_API_KEY"              # empty string = no auth header (local servers)
extra_headers   = {}

[llm.anthropic]
base_url        = "https://api.anthropic.com"
api_key_env     = "ANTHROPIC_API_KEY"
version         = "2023-06-01"    # anthropic-version header
max_tokens      = 4096

[llm.replay]
trail           = ""              # path to a trail.jsonl to replay responses from

[budget]                          # see [4-agent](4-agent.md); fractions of ctx
min_ctx         = 8192            # refuse to run below this
brief_frac      = 0.03            # system prompt (≤700) and tool schemas (≤500) are fixed text
decomp_frac     = 0.33
callees_frac    = 0.12
strings_frac    = 0.04
hard_stop_frac  = 0.85            # force submit when prompt tokens exceed this
out_tokens      = 0               # 0 = derive from detail level
chars_per_token = 3.5             # initial estimate; recalibrated from provider usage

[agent]
max_functions   = 500
max_tool_calls  = 8
scope           = "reachable"     # reachable | all
locals          = "top"           # top | all | none
locals_top_n    = 8
detail          = "normal"        # low | normal | high
hint            = ""
auto_notes      = true            # deterministic notes for trivial wrappers
repair_turns    = 1               # verification repair attempts per episode

[extract]
ghidra_dir      = ""              # "" = discover (GHIDRA_INSTALL_DIR, PATH, common dirs)
r2_bin          = "r2"
jobs            = 1
analysis_timeout_s = 1800         # Ghidra per-file analysis timeout
decomp_timeout_s   = 60           # per-function decompile timeout
max_cpu         = 0               # 0 = Ghidra default
jvm_max_mem     = ""              # e.g. "4G"; "" = Ghidra default

[ingest]
max_depth       = 2               # nested archive depth
max_files       = 10000
max_total_bytes = 2147483648      # 2 GiB extracted
max_ratio       = 200             # compression ratio bomb guard
unpack_packers  = true
seven_zip_bin   = "7z"
upx_bin         = "upx"

[output]
dir             = "./revvy-out"
mermaid_max_nodes = 50
svg_engine      = "auto"          # auto | dot | sfdp  (auto: sfdp above 400 nodes)
rewrite         = true
apply_ghidra    = true

[privacy]
remote          = "ask"           # ask | allow | deny — sending code to non-localhost providers

[ui]
color           = "auto"          # auto | always | never
json_events     = false
```

A provider counts as **remote** if its host is not `localhost`, `127.0.0.0/8`, `::1`, or a
Unix socket. `privacy.remote = "deny"` makes remote providers a config error (exit 2).

### Example configs

Local Ollama:

```toml
[llm]
provider = "ollama"
model = "qwen3:14b"
```

llama.cpp / LM Studio (OpenAI-compatible, no key):

```toml
[llm]
provider = "openai"
model = "local-model"
[llm.openai]
base_url = "http://localhost:8080/v1"
api_key_env = ""
```

Anthropic:

```toml
[llm]
provider = "anthropic"
model = "claude-sonnet-5-5"
parallel = 4
[agent]
detail = "high"
[privacy]
remote = "allow"
```

### `revvy config init` wizard

1. Detect running providers: probe Ollama `GET /api/tags`, `localhost:8080/v1/models`,
   `localhost:1234/v1/models`; check `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` presence.
2. Offer the detected options + "other OpenAI-compatible URL".
3. List models from the chosen provider; user picks.
4. Detect Ghidra / r2 paths (same discovery as `doctor`).
5. Optional `--bench` run; show estimated minutes per 100 functions.
6. Write `~/.config/revvy/config.toml` (asks before overwriting; shows a diff).

## Install

`install.sh` at the repo root. POSIX `sh` + `bash`-compatible, idempotent, safe to re-run.

### Principles

- **Never** installs Python packages into the system interpreter. The project venv is created
  with `uv venv` and everything Python runs via `uv run`.
- Uses `sudo` **only** for the OS package manager, and only after showing the exact command and
  asking (unless `--yes`).
- Ghidra (no distro packages everywhere) installs **user-level** into
  `${XDG_DATA_HOME:-~/.local/share}/revvy/tools/ghidra_<ver>/`. No sudo.
- Every download is verified by SHA-256 before use; mismatch = abort.
- Prints a status table before and after. Exits non-zero if a **required** tool is still missing.

### Supported platforms

| OS | Package manager |
|---|---|
| Arch / Manjaro / EndeavourOS | `pacman` (AUR not used) |
| Debian / Ubuntu / Mint / Kali | `apt` |
| Fedora / RHEL / Rocky | `dnf` |
| openSUSE | `zypper` |
| macOS | `brew` (installed only if user agrees) |
| Windows | Not native — run inside WSL2 (detected; prints guidance) |

Detection: `/etc/os-release` `ID` / `ID_LIKE`, else `uname -s`.

### Tools

| Tool | Required | Min version | Install source |
|---|---|---|---|
| `uv` | yes | 0.4 | pkg manager if available, else official installer (shown + asked) |
| Python | yes | 3.12 | provided by `uv python install` into uv's own store (not system) |
| `file` | yes | any | pkg manager |
| JDK | yes (for Ghidra) | as Ghidra requires (`application.java.min`, 25 for Ghidra 12.2) | pkg manager (`jdk-openjdk`, `openjdk-25-jdk`, `java-25-openjdk-devel`, `brew openjdk`) |
| Ghidra | yes | 11.0 | GitHub release zip → user dir |
| radare2 | yes | 5.8 | pkg manager; if too old/missing: `git clone` + `sys/user.sh` (user-level, no sudo) |
| graphviz (`dot`, `sfdp`) | yes | 2.40 | pkg manager |
| `7z` | optional | any | pkg manager (`7zip`/`p7zip`) — 7z/rar archives, AES zips |
| `upx` | optional | any | pkg manager — unpack UPX-packed binaries |
| Ollama | optional | any | **not installed by us**; `doctor` tells the user how if they choose it |

### Ghidra install procedure

1. `GET https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest` (or
   `--ghidra-version X.Y`).
2. Pick the `ghidra_*_PUBLIC_*.zip` asset. Read the SHA-256 from the release body
   (Ghidra publishes it there). If absent, abort unless `--insecure-skip-sha` (documented as unsafe).
3. Download to a fresh temp dir, verify hash, `unzip` into the tools dir.
4. Read `Ghidra/application.properties` → `application.java.min`; check `java -version` meets it.
5. Record path in user config `[extract] ghidra_dir`.

Existing Ghidra is reused if found (discovery order): `$GHIDRA_INSTALL_DIR`, config value,
`analyzeHeadless` on `PATH` (resolve symlink → `../`), `/opt/ghidra*`, `/usr/share/ghidra`,
`/opt/homebrew/Caskroom/ghidra/*/`, `~/.local/share/revvy/tools/ghidra_*`. A found Ghidra
qualifies if `support/analyzeHeadless` exists and version ≥ 11.0.

### Project setup

```sh
uv python install 3.12          # only if no suitable python available to uv
uv venv .venv
uv sync                         # no deps; installs the revvy package itself (editable)
ln -sf "$PWD/bin/revvy-shim" ~/.local/bin/revvy
revvy doctor
revvy config init               # unless a config already exists or --no-wizard
```

`bin/revvy-shim`: `exec uv run --project "<repo>" revvy "$@"`. Warn if `~/.local/bin` is not on `PATH`
and print the line to add for the user's shell (bash/zsh/fish).

### Flags

| Flag | Meaning |
|---|---|
| `--yes` | Assume yes to all prompts |
| `--check` | Only print the status table; change nothing (same as `revvy doctor` without venv) |
| `--no-ghidra` | Skip Ghidra (r2-only degraded mode; see [3-facts](3-facts.md)) |
| `--ghidra-dir DIR` | Use this Ghidra install |
| `--ghidra-version X.Y` | Pin a Ghidra release |
| `--with-optional` | Also install 7z + upx |
| `--prefix DIR` | Tools dir instead of `~/.local/share/revvy/tools` |
| `--no-wizard` | Don't run `revvy config init` |
| `--uninstall` | Remove venv, shim, user-level tools installed by us (asks; never touches pkg-manager packages) |

### `revvy doctor`

Prints a table and exits 0 only if all required checks pass:

```
check            status  detail
uv               ok      0.9.2
python (venv)    ok      3.14.0
file             ok      5.46
java             ok      27.0.1 (ghidra needs ≥25)
ghidra           ok      12.2  /opt/ghidra
radare2          ok      6.2.2
graphviz         ok      dot 14.0
7z               ok      (optional)
upx              ok      (optional)
config           ok      ~/.config/revvy/config.toml
provider         ok      ollama @ localhost:11434 · model qwen3:14b present · tools ✓ thinking ✓
context          ok      40960 max, using 12288 (config)   ← warns if < budget.min_ctx
```

`--bench`: one fixed ~6k-token prompt, 200 output tokens; prints prompt tok/s, gen tok/s, and
"≈ N min per 100 functions" (from the typical-episode profile in [4-agent](4-agent.md)). Result cached in
`~/.cache/revvy/bench.json` keyed by provider+model; used for ETAs.
