# Architecture review after R4.18.11

**26 December 2026 · Decision for the next development cycle.** Product code remains at `9f878e83ccd95ac6b2f139299a14a8db25cac58b`. The [roadmap](../ROADMAP.md#where-we-are) schedules the work. This record describes measured behavior and future acceptance criteria separately.

## Product decision

Focus on one task. An agent or analyst selects an unfamiliar x86-64 function, explains a value or a memory effect, and gives a second person enough evidence to check it offline. The second person should be able to reopen the same snapshot at the cited instructions, see what depended on an assumption and inspect the first unresolved dependency.

Keep the Rust decoder integration, native LLIL, SSA, call summaries and project journal. Retain the independent engine, `unsafe_code = "forbid"`, Apache-2.0, and opt-in MCP and components. The [analysis crate](../crates/revium-analysis/Cargo.toml) uses `iced-x86` and `object`. The [project store](../crates/revium-project/Cargo.toml) uses bundled SQLite. The Rust commitment applies to the analysis engine. Keep external analyzers on the evaluation side.

Prioritize an accurate answer about part of a large function even when the whole function remains open. Retain `Flow::Ready` and `Flow::Partial` for structural status. Track the confidence of each claim separately through observed instructions, derived facts, ABI assumptions, imported assertions and analyst decisions. An unknown input should stop conclusions that depend on it. Independent effects can still be useful. Defer a new IR, full iterative reanalysis, additional architectures, a general-purpose AI service and a new writable agent interface.

## Development measurements

I replayed the pinned Windows x86-64 R4.18.11 CLI on the existing stripped GCC 15.2.0 `-O2` ELF64 images. All 841 discovered entries matched their prior local batch records after excluding cache and per-entry timing. There were 414 Ready, 427 Partial and zero errors, cancellations or timeouts. The [published reconciliation](52-r41811.md) also compares isolated, cached and reordered runs. Agreement establishes repeatability. Correctness needs an independent check.

The [per-function audit](../evaluation/reviews/r41811-function-scope.tsv) covers the 822 sized text symbols in the progression slice. Every selected start was discovered. The other 19 discoveries are outside this selection. Keep both totals separate from the [historical 840-entry GCC 13.3.0 comparison](45-full-comparison.md).

| Symbol size | Ready | All | Ready share |
|---|---:|---:|---:|
| 1–64 bytes | 143 | 159 | 89.9% |
| 65–128 | 123 | 191 | 64.4% |
| 129–256 | 111 | 248 | 44.8% |
| 257–512 | 27 | 130 | 20.8% |
| 513–1,024 | 2 | 59 | 3.4% |
| Above 1,024 | 0 | 35 | 0.0% |
| **All** | **406** | **822** | **49.4%** |

The Ready functions account for **44,927 of 240,088 bytes of summed symbol sizes (18.7%)**. This weights the function result by size. It cannot measure individual instructions, execution frequency or semantic correctness. Of 406 Ready flows, 67 resolved directly and 339 through the ABI strategy. **311** contain an `unverified_internal_abi` occurrence. Those calls need review even if the surrounding SSA is closed.

### What an agent actually sees

[Partial rendering](../crates/revium-analysis/src/semantics/flow/partial.rs) sorts the expanded graph by start address and caps the output at 256 rows including notices. Lower-address callees can consume the entire display. The [MCP adapter](../crates/revium-view/src/lib.rs) projects those same rows. Pagination cannot recover a row omitted during projection.

| Check on the same 416 Partial functions | Default `explain` | Existing `explain --local` |
|---|---:|---:|
| Entry header is the first row | 305 | 405 |
| Entry header occurs within 25 rows | 350 | 416 |
| Any modeled step owned by the selected function | 408 | 416 |
| Listing explicitly truncated | 78 | 46 |
| A non-truncation row cites the ABI stop address | 350 | 355 |
| Total partial rows | 50,707 | 43,134 |

Both modes agree on the set of instruction addresses attributed to each root across **822/822**. The serialized Ready flow objects agree on **406/406**. The ABI stop reason and address agree on **416/416** Partial functions. Mode changes can still affect the graph, other diagnostics and callers outside this sample. Local traversal alone still leaves 61 ABI stops without a citing row.

I also used fresh temporary projects and live stdio MCP for `deflateSetDictionary` (minigzip `0x4046c0`) and `luaH_getstr` (Lua `0x426450`). Each case returned 254 partial records across three pages. The only record at the requested entry was the truncation notice. The instruction listing and `get_evidence` still returned the entry instruction and its file span. All partial texts and primary addresses agreed with batch. This checks the interface. No agent answered or graded a task.

The [desktop partial panel](../crates/revium-cli/src/desktop/program.rs) summarizes block coverage and offers the lowest opaque VA across the traces. That can refer to another function. This is a source observation. Test the selected entry and the destination of the first-unknown action separately in the UI.

### A C99 file can hide assumptions

I compared three Ready outputs with the matching Lua 5.4.7 source archive used by the [build protocol](../evaluation/r410/README.md). All passed MinGW GCC 16.2.0 syntax checking. `math_exp` also produced an unused-variable warning. No analyzed program or generated C was executed.

| Selected function | Independent reference | Observed output and consequence |
|---|---|---|
| `lua_warning` at `0x405ba0` | `lapi.c` line 1335 has three arguments and a void return. | A tail jump is rendered as a zero-parameter, 64-bit-returning C99 function. The C-like view marks the internal call unverified. Forwarded registers and the source signature remain uncertain in the stripped image. |
| `lua_pushnumber` at `0x404210` | `lapi.c` line 505 returns void. | C99 returns the updated pointer as an integer. A live exit register alone cannot establish a source return contract. |
| `math_exp` at `0x418a90` | `lmathlib.c` line 190 passes the result of the number check to the exponential function, then pushes that result. | The emitted C99 discards the first result and calls `exp_ov()` with no input. The later dependency into the push survives. The earlier dependency is missing. |

Keep C99 as a compilation target. Record missing inputs, synthetic declarations, placeholders, externally modeled effects and unverified returns when exporting. Until those claims are resolved, a user must be able to see that the source is a reconstruction. Score syntax, object compilation, ABI fidelity and behavioral agreement independently. Check returns, writes, call order and argument values with independent truth vectors on owned fixtures. Where the reference cannot resolve a claim, retain an unscored outcome.

## First assignment

**R4.18.12 · Make the selected function visible in every bounded partial listing.** The smallest useful change is a rendering and evidence selection change. The larger graph remains available for navigation. Preserve the existing flow and summary choices. The [direct builder](../crates/revium-analysis/src/semantics/flow/builder.rs) explicitly guards local-only graphs, so switching every computation to local mode would change the analysis contract.

1. Before Rust edits, freeze default and local controls on both ABIs. Include a caller above several large lower-address callees, a back edge below the entry, split cold code, a shared block, a missing entry, a budget stop without a known VA and a verified import whose runtime destination remains unknown. Keep the eight observed failures as named regressions. Use fresh synthetic cases for independent scoring.
2. Select the root block and its instructions first using recorded ownership. Reserve room for applicable stop sites and an explicit truncation notice. Keep callee context distinguishable and navigable. Preserve the `first`, `summary` and `abi` diagnostics separately. A verified import slot and an unresolved runtime address can coexist. Never substitute the root address for a missing stop or count a notice as instruction evidence.
3. Reuse one selection policy across the report, CLI, batch, desktop and prepared view. Preserve byte attribution, deterministic ordering, cancellation and the 256-row cap. Verify parent IDs including across page boundaries. Keep the current immutable grant, scope, revision and expiry checks. A view must never expand into an unauthorized root.
4. Require 416/416 visible entry headers within the first 25 partial rows, 416/416 with at least one owned step on this set, and a resolvable citation for every applicable known ABI stop, including the 61 cases missed by local display. Score missing sites and unresolved edges separately. Reject a synthetic claim of certainty when a gap prevents a proof. Preserve all 406 Ready flows and the 416 ABI diagnostics. Reconcile all 841 entries across isolated, batch, cache and order variants under the new contract.
5. Require negative tests for stale or cross-snapshot evidence, forged ownership, old caches, unsaved edits and truncation. A changed persisted report requires an analysis version bump and a fresh-vs-reused comparison. Preserve existing projects, journals and previously granted views. Run prior frozen controls unchanged and explain any version-only failures separately.

**Ownership for the next implementation session.** The controls author owns only fresh fixtures, the independent scorer and baseline. One implementation owner handles selection and report validation in `revium-analysis`. The other owns projections in `revium-view` and `revium-cli`, including desktop and MCP. Freeze field meanings and ownership before edits. A separate reviewer challenges evidence, limits and compatibility. The architect runs final integration and records failures and host gaps under the [collaboration rules](../CODEX.md#agent-collaboration). No implementation branch or worker was started in this review.

### Reuse decision for function scope

The six [review questions](32-open-source-reuse.md#before-each-feature) apply to the first assignment. Later implementation work needs its own feature review.

| Question | Decision on 26 December 2026 |
|---|---|
| Need and contrary case | Preserve the selected function when lower-address callees consume the display. Keep legitimate shared and cold blocks even when their addresses precede the entry. |
| Existing work | [Kuna's pinned walk](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-analysis/src/listing/walk.rs#L1-L15) separates program discovery and function traversal. [Ghidra's pinned interface](https://github.com/NationalSecurityAgency/ghidra/blob/f1a091f8f06510be8fd8c8173d24d64bdb7e7463/Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/DecompInterface.java#L726-L797) issues a request for a specific function entry. Neither source establishes performance on this case. |
| Options | Keeping the current order preserves the omission. A graph library supplies traversal but lacks Revium's ownership and evidence rules. Porting another walk duplicates [existing structure support](../crates/revium-analysis/src/structure.rs). Implement the selection rule locally over existing facts. |
| Maintenance | The analysis owner maintains the rule using existing safe Rust dependencies. No foreign code, specs, data, new runtime, network or build step is needed. Keep external Apache-2.0 notices under the [reuse register](10-source-review.md). |
| Validation and reversal | Check the paired rows, contrary controls, interactive selection, latency, peak memory and grant boundaries. Roll back the selection policy if ownership or citations regress. Invalidate incompatible caches while retaining snapshots and edits. |
| Decision | Adopt the function-focused projection for the next contract. Reopen traversal changes only if independent controls show that the underlying graph lacks required facts. Architecture review by Codex. Implementation and independent review remain open. |

## Agent trials

[Kuna](https://github.com/Noelo-Lab/kuna#cli) emphasizes CLI and searchable project output. [Ghidra](https://github.com/NationalSecurityAgency/ghidra) supports interactive and automated workflows. [ReVa](https://github.com/cyberkaida/reverse-engineering-assistant) offers a Ghidra MCP workflow. Test these as distinct access patterns. Preserve the [MCP-only protocol](07-evaluation.md#mcp-only-agent-trials). Kuna's absence from that track is an unavailable integration.

The first development pilot uses **12 questions**, three per row below. Use permitted development and fresh owned controls, both ABIs, stripped inputs and source truth kept outside the agent environment. Freeze the concrete instances, reference answers and valid alternative citations independently before the first trial. The table specifies the task design. The pilot has not run.

| Task | Three questions to instantiate | Required evidence |
|---|---|---|
| Locate | Identify the selected entry. Find a referenced string. Identify its caller. | Input identity, function entry, instruction address and file span or a justified unmapped case. |
| Explain a value | Trace a branch decision. Follow a forwarded argument. Identify the producer of a floating-point input. | Definitions, relevant path, consumption site and any unverified call assumption. |
| Explain a change | Identify a field write. Distinguish a stack spill from a pointer escape. Check whether an intervening call invalidates the value. | Base, displacement, width, order, possible aliases and evidence for the conclusion. |
| Challenge a claim | Check a proposed void return. Challenge a guessed argument count. Identify the first unresolved dependency in a large partial function. | An accurate qualification or counterexample linked to the relevant evidence. Unsupported guesses fail. |

Run each question three times per configuration with a fresh context, fixed model and reasoning settings, randomized order and matched time and token limits. Declare the action allowance and accessible inputs in advance. Record 36 attempts per available configuration, preserving the 12 paired task identities. Report variability by task. Use the standalone CLI with a controlled output directory and read-only search in one track. Use the five granted [MCP tools](../crates/revium-view/src/query.rs) alone in the other. Keep model access inside approved data boundaries. Measure setup and preparation, including how much prior knowledge is needed to select a view.

Grade a correct, independently checked answer with valid evidence as a success. Count every scheduled attempt, including failures, unsupported tasks, timeouts and abstentions. On deliberately ambiguous cases the answer key can require a specific explanation of uncertainty. Record confident errors, verification effort, time to a checked answer, bytes, calls, tokens and total cost per verified success. Keep native behavior tests separate. This small pilot directs engineering and cannot establish a competitive win.

**Decision after the pilot.** If agents miss facts already present, test a compact function summary with evidence links and bounded follow-up queries against a searchable offline export over the same facts. If facts are absent, prioritize the corresponding analysis work. If reviewers cannot reproduce answers, prioritize stable citations. Add a new interface only when a measured failure requires it. Preserve corrections as reviewable proposals and require an explicit analyst decision before changing a project.

### Example of a reviewable answer

For the stripped Lua build, an agent asked whether the routine at `0x404210` returns a pointer should identify the write at `0x404225` and the return instruction at `0x404229`. It can report that the routine updates a field at offset `0x10` and leaves the updated value in RAX. A caller consuming that value would provide additional evidence. The local instructions alone leave the source return declaration unknown.

The recipient should be able to follow that answer to the exact image digest, function, project revision, instruction spans and assumptions. Reopening it with a different image must fail or request a new review. The agent should be able to start with the short explanation and fetch the related instructions only as needed. This is the intended experience to test across CLI, MCP and desktop.

## Where to invest next

- **Stack objects.** 310 of 416 Partial functions stop at an opaque effect in the ABI attempt. At 123 of these sites the disassembler shows an RSP-based memory operand, including 61 `lea` and 45 `mov`. Only 80 of the 123 have an explicit `UnknownStack` match in the partial report. Classify the other 43 before assuming a cause. A partial root has a median of five unresolved sites attributed to it. Begin with fixed-offset stack addresses, lifetime and escape tracking. Verify aliases, mixed widths, branch joins, loops and side effects independently. Treat the 123 as investigation leads.
- **Cost.** The [WSL2 handoff](52-r41811.md) measured Lua at 20.49 seconds raw, 90.48 seconds for cold project analysis and 313 ms warm. Profile repeated [parent validation](../crates/revium-cli/src/cache_exec_batch.rs) before sharing any validation context. Preserve independent verification of each result. Measure first usable output at the client separately from the worker's first internal result.
- **Competitive claims.** In the [older three-way study](45-full-comparison.md), Revium linked 319 of 840 entries, Kuna returned 840 entry bodies and Ghidra 828. Keep the different output tests explicit. Re-run on identical binaries and settings before ranking tools. [DecBench](https://github.com/Noelo-Lab/decbench) measures reconstruction along several axes. Keep its Union score separate from behavior checks and agent success. Retain the local-only run after R4.19, with no submission.

### Research question for large functions

After the stack experiment, ask whether Revium can explain a selected value across several basic blocks inside a Partial function. Use the existing block traces and SSA as the comparison. Choose one effect such as a store, identify the instructions its value and execution depend on, and test the explanation independently. A missing definition, an unknown write that could overlap, or a missing path must withhold the affected conclusion. An unrelated opaque instruction is the positive control only when independence is established. Keep the whole function Partial.

Use the 35 functions larger than 1,024 bytes to locate realistic task shapes. Freeze separate owned controls with known answers and compare against the current partial listing under the same time and memory limits. Count correctly explained effects, unsupported effects, confident mistakes, source links and reviewer time. Reject a change that turns an ambiguous effect into a definite answer. This is a research question for the next open slot. It adds no R4 release dependency.

### How to decide whether Revium leads

Use three independent comparisons on held-out program families. For the engine compare recovered behavior, errors and unsupported cases, stratified by function size, format and compiler. For people compare blinded time to a correct explanation and the effort to check it. For agents compare verified success at fixed budgets, then cost and verification time at matched success. Preserve distribution tails and counterexamples. Decide practical thresholds before scoring. Publish a scoped advantage only after independent replication. If a tool wins on the desktop and loses on the CLI, preserve both results.

## Reproduction and limits

Use the [development recipe](../evaluation/r410/README.md) and [input notices](../evaluation/bench/CORPUS-NOTICES.txt). Identity is by SHA-256. Archive only the derived [audit table](../evaluation/reviews/r41811-function-scope.tsv) with this review.

| Local artifact | SHA-256 |
|---|---|
| `target/r41811-baseline-revium.exe` | `bc1cdc8036989053e1e76864aeac3b7fbf79501ccb66a90aa1ea90c4c79b79c1` |
| `target/r410/lua` | `890b4bdd0f2b5606b63a38cf25b518fc0786a0f8fea9b7f243c83361de195851` |
| `target/r410/minigzip` | `0563abb018a16142f86d976bc5d5196a0d5bb52a06b266c556594609f7053973` |
| `target/r410/lua.nm` | `3112eb0e67e2bf10a7fe4371e9e2586d16f99537f1574c0219e26951b45e407a` |
| `target/r410/minigzip.nm` | `3aac936d33eb930213450782ebe69b11189518644dbb32126ee4f3d058fb0ee0` |

1. Run `revium IMAGE decompile-all --json --partial` on both stripped images. Use the matching unstripped GNU nm tables only for scoring. Select sized `t` and `T` symbols excluding names containing `.cold`, `_start` and `_dl_relocate_static_pie` (the latter two by exact name). Require unique image and entry pairs.
2. For each selected VA compare `revium IMAGE explain --start VA --json` with the same query plus `--local`. Compare Ready flow objects and Partial ABI diagnostics separately. Compare sets of instruction VAs whose owners include the root. A row number is one-based, zero means absent and a blank means inapplicable. Exclude the truncation notice from ABI citations. Count only `modeled_step` for the owned-step test. An ABI row indicates address presence alone.
3. Match ABI opaque sites to GNU objdump 2.47.20260726 Intel output with `-d --no-show-raw-insn -M intel`. Mark operands containing `[rsp` and record the matching unresolved-site classification or `no_match`. For the three Lua examples compare `pseudocode --start VA --c-valid` with the source, then run `gcc -x c -std=c99 -fsyntax-only -Wall -Wextra -` on the emitted text.
4. For the two MCP cases import into fresh projects, use `prepare VIEW --start VA --c-like`, preview and verify the digest, then grant that view locally over stdio. Walk `get_listing` with `limit=100` through the last cursor for `partial_pseudocode` and `instruction`. Resolve the entry with `get_evidence`.

These are known ELF development inputs. The review did not rerun the full build matrix, GUI trials, PE comparison, external SDK trial, other hosts, competing engines, DecBench or any sealed set.
