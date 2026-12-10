Binary RE Agent — Design Spec
Dec 10, 2026
Goal and scope
Build a CLI agent that takes a single binary file (ELF/PE/Mach-O) and produces: a plain-English explanation of what it does, a per-function breakdown of every call, and a diagram of the call graph.
• Input: one binary file only, given directly as a path. No zip/archive handling, no multi-binary bundles, no firmware image unpacking in v1.
• Not in scope for v1: vulnerability/security findings (dropped from an earlier draft) — focus is purely on output quality and accuracy of the explanation.
• Hard requirement throughout: nothing the model says should be unverifiable against the actual binary. Hallucination is the main risk being designed against, not vuln detection.
Pipeline overview
Unix-philosophy: small composable scripts, not a rigid multi-stage pipeline. Conceptually it is one continuous agent loop, not fixed stages.
1.  Magic-byte check — deterministic file-type detection (file/python-magic). Confirms ELF/PE/Mach-O before anything else runs; bails cleanly with a clear message on anything else. Not model-driven — this is free, instant ground truth that also determines which disassembler flags to use.
2.  Extraction tools — Ghidra headless / radare2 wrapped as callable tools the agent can invoke on demand (see Toolchain).
3.  Agent loop — starts at the entry point, walks the call graph by calling tools, prints progress live in the CLI, and keeps going until the reachable call graph is exhausted or a safety cap is hit.
4.  Final output — structured report: per-function summaries with evidence, an overall explanation, and a diagram spec rendered via Graphviz/Mermaid.
Toolchain
Tool
Role
file / python-magic
Magic-byte format detection (deterministic gate)
Ghidra headless (analyzeHeadless)
Primary decompilation — full pseudocode, call graph, xrefs
radare2 / r2pipe
Fast scriptable metadata, xrefs, call-site addresses
binwalk
Firmware unpacking — out of scope for v1, noted for later
Graphviz / Mermaid
Diagram rendering from extracted call graph data
Ghidra/r2 are wrapped as callable tools exposed to the agent loop, not run as one upfront batch extraction:
• get_function(name_or_addr) — full decompiled pseudocode for one function
• get_callees(name_or_addr) — call list for a function, with call-site addresses (not just graph edges)
• get_strings(name_or_addr) — strings/constants referenced by a function
• get_xrefs(name_or_addr) — who calls this function
Noise filtering happens before these are exposed: PLT stubs, imported thunks, and compiler-injected boilerplate (__stack_chk_fail, _start, frame_dummy, register_tm_clones, etc.) are stripped so the agent spends its budget on real application logic.
Agent loop design
Starts at the binary's entry point. Each iteration: observe current state (visited vs pending functions), reason about which function to inspect next (or whether to stop), act by calling one tool (get_function/get_callees/get_strings/get_xrefs), update state and print a live progress line to the CLI, then check whether the reachable call graph is exhausted.
• Termination: default is — all functions reachable from the entry point have been visited. A safety cap (max tool calls, e.g. 500) guards against runaway loops on very large binaries.
• Interactivity: CLI takes an upfront prompt (binary path, optional hint like “focus on networking code”) and shows live progress per function visited; not yet decided whether it accepts mid-loop steering input.
• Open: whether unreachable/dead-code functions get visited too, or are skipped as noise.
Anti-hallucination approach
The core rule: the model should never state a fact it cannot point to in something a tool actually returned. Every tool call is a discrete, loggable, grounded fact retrieval — nothing in the binary is summarized or inferred before the model asks for it.
• Deterministic gate first: file-type detection (ELF/PE/Mach-O) is never left to the model's judgment, even from strings/filename. It's free, instant, and Ghidra/r2 need the real format to disassemble correctly in the first place. The model's inference is reserved for genuinely ambiguous things (likely purpose of the binary, CLI tool vs daemon vs library), not mechanically determinable facts.
• No pre-digested context: the agent only sees what it explicitly asked a tool for — a function's pseudocode, its callees, its strings, its xrefs. It can't see too much at once and blend or invent connections between functions it hasn't actually inspected.
• Full audit trail: because every fact comes from a tool call, the whole run can be replayed/audited after the fact — what was looked at, in what order, and what was returned.
Output contract
Final structured report, emitted once the loop terminates:
{
  functions: [
    { name, addr, calls: [{ callee, at_addr }], summary, evidence: [...] }
  ],
  overview: ...,
  diagram_spec: { nodes: [...], edges: [...] }
}
• Per-function: name, address, every call site (callee + the address it's called from, not just a graph edge), a plain-English summary, and evidence pointers back to what was actually seen.
• Overview: the app-level explanation, built only from the function-level summaries.
• Diagram spec: nodes/edges come straight from the extracted call graph (Ghidra/r2), never from the model's text — the model only supplies labels/clusters. This guarantees the diagram can't hallucinate structure even if the prose somewhere does.
Open decisions
Decision
Status
Safety cap (max tool calls / functions visited)
Not set — default suggested: 500
Dead/unreachable functions (no path from entry point)
Not decided — visit anyway, or skip as noise
Mid-loop CLI steering vs upfront-prompt-only
Not decided
Exact noise-filter rule set (regex list for PLT/compiler stubs)
Not finalized
Tool surface additions (e.g. get_disassembly for poor decompiles)
Not decided — current set: get_function, get_callees, get_strings, get_xrefs
