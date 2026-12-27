# Revium roadmap

**Design baseline — 13 December 2026. Implementation authorized after R0.** This is a plan for one developer assisted by agents. The critical path is independent program comprehension on a single input. A version comparison, external analyzer or model must never be a prerequisite.

## Where we are

**27 December 2026 · [R4.18.18](docs/62-r41818.md) published on `prod` (`442/822` Ready / `0` lost, `0` Ready `TC/LO`, `unverified_internal_abi` occurrences `2,048 → 1,756` (`-292`), `verified_summary` `138 → 269` (`+131`), `10/10` controls). [R4.18.19](#memory-ssa-and-alias-analysis) is next.** Complete the remaining five milestones through R4.18.23 before the independent R4.19 evaluation. Keep one native Rust engine for x86-64 ELF64 and PE32+. An analyst must be able to reopen and check a conclusion offline with AI, MCP and plugins disabled.

The stack pilot gained 15 Ready functions and lost none on the [822-function development set](#targets-before-r5). All 15 gains still contain an unverified internal ABI call. Only 2 of 94 functions over 512 bytes are Ready. The next work must reduce analysis time, improve the evidence behind calls and make parts of large functions useful even when the whole function stays Partial.

Each row is one milestone. The second column maps the earlier R4.18 draft and proposals through .28 to the new schedule. A plus sign groups related work. An arrow marks a required sequence within a milestone. The [sources](#engine-research-sources) column lists the lead reference first.

| Milestone | Earlier scope | Planned work | Sources | Decision to make |
|---|---|---|---|---|
| [R4.18.16](#r41816--performance-desktop-and-agent-experience) | 16A → 16B | Performance, desktop and agent experience | Rizin, LLVM | Can we speed up analysis and reach the right instruction directly while preserving evidence and cancellation? |
| [R4.18.17](#llil-and-trace) | 17 + 25 | Unified LLIL and extended instruction semantics | Ghidra, LLVM | Which instruction families can LLIL and Trace share without losing verified effects? |
| [R4.18.18](#calls-and-abi-recovery) | 18 + 26 | Interprocedural analysis and ABI recovery | angr, Ghidra, LLVM | Which arguments, returns and memory effects can we verify across calls? |
| [R4.18.19](#memory-ssa-and-alias-analysis) | 19 | Memory SSA and alias analysis | LLVM, angr, Ghidra | Which definitions survive a write, join, loop or call? |
| [R4.18.20](#value-ranges-and-control-flow-recovery) | 24 → 23 | Abstract interpretation, value ranges and control-flow recovery | LLVM, Ghidra, angr, Rizin | Which branch targets, loop exits and shared blocks can we establish from bounded values? |
| [R4.18.21](#iterative-analysis) | 21 | Incremental and iterative analysis | LLVM, Ghidra, angr | Does updating dependent facts match a fresh analysis at lower cost? |
| [R4.18.22](#regional-decompilation) | 20 → 27 | Regional and whole-function reconstruction | angr, Ghidra, LLVM | Which effects can we explain locally, and when do regions account for a complete large function? |
| [R4.18.23](#pseudocode-and-c99-quality) | 22 + 28 | Decompiler output quality and final optimization | LLVM, Ghidra, angr | Can reviewers verify clearer pseudocode and C99 within the time and memory budgets? |

After R4.18.23, archive the first unseen [R4.19](#r419--real-world-validation) run. Run [DecBench](#decbench-baseline) locally after R4 and complete the [pre-R5 review](#targets-before-r5). Package the validated subset in [R5](#r5--package-the-validated-subset), then compare time to verified answers on matched tasks in [R5.5](#r55--competitive-benchmarking).

Keep one implementation milestone active and one bounded research question. Preserve the separate R4.19 and R5.5 sets until their respective evaluations. Repeat agent pilots are optional and require [explicit user approval](CODEX.md#collaboration-guardrails). See [STATE.md](STATE.md) for the handoff.

## Product milestones

Each stage builds a usable capability and a falsifiable acceptance test. E0–E5 refer to the [evaluation protocol](docs/07-evaluation.md). P cases exercise the platform. C cases exercise the separate comparison module.

| Stage | Status or estimate | Deliverable | Exit evidence |
|---|---|---|---|
| R4.15.1–3 · [Before type recovery](#before-type-recovery) | [Reviewed](docs/33-pre-r416.md) | Review the engine and memory evidence | Matched SLEIGH trials and a 64-selection replay |
| R4.15.4 · Memory semantics | [Published](docs/34-r4154.md) | Distinguish reads, writes and updates and align field hints | Recheck the nine missing observations and preserve proof boundaries |
| R4.15.5 · Data flow foundations | [Published](docs/35-r4155.md) | Track base identity, copies, alias uncertainty and analysis stops | Validate joins, reassignment and contradictory uses |
| R4.15.6 · SLEIGH semantic evaluation | [Published (deferred)](docs/36-r4156.md) | Check Wazabin effects, cost and integration options | Compare independent answers and source links before an adoption decision |
| R4.16 · Type recovery | [Published](docs/37-r416.md) | Infer structures, arrays, pointers and function signatures | Compare with withheld types and preserve analyst edits |
| R4.17 · Interprocedural analysis | [Published](docs/38-r417.md) | Propagate arguments, returns and side effects across functions alongside layered pure-Rust LLIL + non-fatal `OpaqueEffect` | Validate summaries, differential oracle vectors and stop propagation at unknown effects |
| R4.18 · Decompiler optimization | [Published](docs/39-r418.md) | Simplify expressions, structure SESE paths, preserve analyst names/types, and bridge R4.17 summaries + verified x86-64 ops into `Flow`/`Program` | Check behavior, source links, contrary guards and temp counts before and after each pass |
| R4.18.1–R4.18.3 · [Foundation work](#foundation-work) | Published | Discovery, symbols and large projects | Retain recall, evidence, cache integrity and recovery |
| R4.18.4–R4.18.10 · [Decompiler quality](#foundation-work) | Published | Diagnose stops, model real compiler idioms, recover local stack SSA and emit C99 | Independent effect and value checks, source links, failure cases and object compilation |
| R4.18.11 · [Batch analysis](#batch-analysis) | [Published](docs/52-r41811.md) | Analyze many entries from one immutable input with shared summaries | 841 entries reconciled with isolated analysis on the GCC 15.2 development images |
| R4.18.12–R4.18.13 · [Function scope and isolation](#foundation-work) | Published | Focus partial analysis on the selected function ([docs/54-r41812.md](docs/54-r41812.md)) and isolate workers with OS sandboxes, fuzzing, and the [LLIL/Trace audit](docs/56-llil-trace-audit.md) ([docs/57-r41813.md](docs/57-r41813.md)) | Root evidence preserved (`416/416`), live 9/9 OS isolation probes on Windows & WSL2, 10/10 blind controls, `macos-arm64` explicitly tracked untested |
| R4.18.14–R4.18.15 · [Native Rust engine](#native-rust-engine) | Published | Shared LLIL scalar double stores and [call evidence](docs/58-r41814.md), followed by [fixed-offset stack Memory SSA](docs/59-r41815.md) | 10/10 controls at each milestone on Windows, 421/822 Ready and a recorded CLI/MCP pilot |
| R4.18.16 · [Performance, desktop and agents](#r41816--performance-desktop-and-agent-experience) | [Published](docs/60-r41816.md) | Shared outer caches & `BatchVerifyContext` (`lua_full` `105.3 s → 17.5–19.1 s`, `0/841` diffs), Desktop `RouteIndex` & cancel/resume fixes, compact CLI/MCP summary & exact VA/ID lookups (`K3` in `3` calls / `6.7 KB`) | `10/10` controls (`40/40` `--self-test`), `626/626` Win & `505/505` WSL2 tests, `0` regressions; `macos-arm64` untested, optional 72-attempt pilot deferred |
| R4.18.17 · [Unified LLIL and semantics](#llil-and-trace) | [Published](docs/61-r41817.md) | 14 new `LlilKind` int/mem/flag/SSE variants, single-pass `llil_project.rs`, independent safe-Rust `KnownBits` (`simplify.rs`), narrow-write `InsertLane64` 64-bit preservation, `movsxd` 4-byte width fix, `semantics/verify.rs` split (`ANALYSIS_VERSION = 24`) | `10/10` controls (`40/40` `--self-test`, `26/26` C99 truth harnesses, live MCP), `442/822` Ready (`+21` net / `0` lost), `632 → 0` `TC/LO` (`0` Ready, `0` Total), `648/648` Win & `527/527` WSL2 tests, `0` regressions; `macos-arm64` untested |
| R4.18.18 · [Calls and ABI recovery](#calls-and-abi-recovery) | [Published](docs/62-r41818.md) | Extended `CallSummary` (GPR+XMM, `ReturnKind`, byte-range `ModRefSummary`, iterative Tarjan SCC fail-closed, bounded RO indirect targets, caller-local output trials, `SummaryContextKey`/`deps_digest`), `abi_calls` promotion cap `64 → 256`, SysV independent & Win64 coupled int/FP slots, verified tail forwarding (`ANALYSIS_VERSION = 25`) | `10/10` controls (`44/44` `--self-test`, `--full-corpus`, `24/24` C99 truth harnesses, live MCP), `442/822` Ready (`0` lost), `0` Ready `TC/LO`, `unverified_internal_abi` `2,048 → 1,756` (`-292`), `verified_summary` `138 → 269` (`+131`), `691/691` Win & `570/570` WSL2 tests, `0` regressions; `macos-arm64` untested |
| R4.18.19–R4.18.23 · [Engine depth and output quality](#where-we-are) | Planned | Expand Memory SSA & alias analysis, recover control flow from value ranges, then refine and reconstruct functions before final output and performance work | Independently checked effects, incremental parity, regional and whole-function results and [pre-R5 measurements](#targets-before-r5) |
| R4.19 · Real-world validation | Planned | Evaluate previously unseen programs and review readiness for R5 | Publish separate regression and first-run results with documented gaps |
| R5 · Independent public preview | 7–12 weeks | Integrated desktop, packaged builds, recovery, accessible navigation and published coverage | E5. P10 plus all earlier gates, clean-machine trial and reviewed release controls |
| R5.5 · Competitive benchmarking | Planned after R5 | Compare the packaged preview with established tools on matched analyst tasks | Reproducible results by task, independently checked claims and a ranked list of gaps for R6 |
| R6 · [Broaden the engine](#r6-engine-priorities) | Re-estimate after R5.5 | Evaluate AArch64, Mach-O, broader heap analysis, debug information and additional providers | One new axis at a time with its own declared coverage, owner, corpus and regressions |
| R7 · Sustainable 1.0 | Evidence-driven | Durable projects, maintained SDK and mature analysis on explicitly supported combinations | Two release candidates, two upgrade rehearsals, a second release operator, recurring independent users and a maintained external integration |

<details>
<summary>Earlier milestones, original estimates and open acceptance checks (R0–R4.15)</summary>

**R1 status.** The user deferred macOS arm64 testing because no Mac is available. R0 and R1 are complete for the available development hosts. The original three-host target remains open for macOS. [R1 evidence and limits](docs/15-r1.md) record the distinction. The local [R2 implementation](docs/16-r2.md) exercises E2 and P04–P06 on two synthetic examples, with an additional GCC comparison before and after stripping private symbols. [R4.10](docs/26-r410.md) adds two independent whole-program builds. Interactive user evaluation remains open.

| Stage | Original estimate or status | Deliverable | Exit evidence |
|---|---:|---|---|
| R0 · Specify the platform | 2–4 weeks | Single-program task sheets, target matrix, corpus and evidence contracts | E0. Freeze expected results, unsupported cases and baseline methods. Record access gaps |
| R1 · Load and navigate | 5–9 weeks | Rust workspace, offline CLI, ELF64 x86-64 mapping, names, strings, byte-backed listing, durable project | E1. P01–P03. Replay, interruption and recovery tests on declared hosts |
| R2 · Understand structure | 8–14 weeks | Function candidates, basic blocks, direct references, data, graph, annotations, PE32+ x86-64 and an early desktop slice | E2. P04–P06. Complete a stripped and a symbol-rich task with no optional providers |
| R3 · Explain behavior | 10–18 weeks | Native instruction effects, SSA, data flow, scoped type recovery and pseudocode for a declared subset | E3. P07–P08. Reference agreement, source mappings and conservative handling of unsupported effects |
| R4 · Extend and automate | 6–10 weeks | Local MCP, portable component host, SDK, two providers and CLI parity | E4. P09. Two real clients, an external author trial and enforced budgets |
| R4.5 · Broaden native analysis | Pulled forward from R6 | Function discovery, loop-carried values and local stack widths in the workbench | Repeat E2 and E3 controls on both formats, compare two optimization levels and replay P09 |
| R4.6 · Follow values across blocks | Additional engine checkpoint | Multi-block loop SSA, stack joins, PE exports and ABI input evidence | E2 and E3 controls on both formats, GCC and Rust checks, desktop navigation, MCP replay and release measurements |
| R4.7 · Analysis engine depth | Additional engine checkpoint | Direct leaf calls, nested loops and multiple latches, invariant stack reads, word semantics, switch cases, signature and field hints, desktop data dependencies | Verify value flow on ELF and PE, reject uncertain inputs, replay CLI and desktop links, retain MCP citations |
| R4.8 · Decompiler and analysis quality | [Development checks complete](docs/24-r48.md) | C-like presentation, simplification, broader compiler controls, benchmarks, incremental work and desktop navigation | Compare raw SSA against simplified forms, measure held-out coverage, prove cold and incremental results agree |
| R4.9 · Semantic coverage and validation | [Development checks complete](docs/25-r49.md) | Extend arithmetic, conditions and bounded reads, then test decompiler output on unseen programs | Preserve the R4.8 baseline, verify new results independently and explain remaining partial cases |
| R4.10 · Analysis engine maturity | [Development checks complete](docs/26-r410.md) | Assess complete programs, improve native analysis and show coverage in the desktop | Compare with R4.9 on reproducible builds, retain verified results and define the subset ready for packaging |
| R4.11 · Function and call analysis | [Development checks complete](docs/27-r411.md) | Work on one function and inspect bounded direct call chains | Preserve partial regions, verify argument, clobber and return evidence across calls |
| R4.12 · Instructions and memory | [Development checks complete](docs/28-r412.md) | Broaden word, pointer, stack, array and field coverage | Differential values and negative alias, width and lifetime controls |
| R4.13 · Decompiler quality | [Development checks complete](docs/29-r413.md) | Infer types and structure more branches and loops | Independently evaluate rendered paths and test source navigation |
| R4.14 · Stack frames and ABI | [Development checks complete](docs/30-r414.md) | Track register saves, restores and frame lifetimes | Verify balanced paths and reject conflicting frame states on both x86-64 ABIs |
| R4.15 · 64-bit semantics | [Development checks complete](docs/31-r415.md) | Track wide values, encoded addresses and memory accesses | Check boundary values, address provenance and ambiguous aliases |

**Original planning estimate.** The R0–R5 baseline before the R4.5–R4.19 additions totaled 38–67 focused developer-weeks, or roughly 48–84 with 25% contingency. Assume about 25 engineering hours per week plus reviews and maintenance. Track these engine checkpoints separately and re-estimate the remaining work before packaging. These estimates remain provisional. They exclude optional modules, external review queues, participant recruitment delays and hardware procurement. Re-estimate after each gate. Broad decompiler coverage is a multi-year undertaking.

</details>

## Native Rust engine

Maintain one native analysis engine in safe Rust with `unsafe_code = "forbid"`. Keep Rust libraries such as `object` for file access and `iced-x86` for decoding. Revium owns instruction semantics, data flow, type recovery, decompilation and evidence verification. Adopt only [reviewed Rust ports](CODEX.md#research-checkouts-and-rust-ports) of isolated algorithms. Keep external analyzers, LLVM libraries and the SLEIGH runtime outside the product. No analysis, build or project operation may depend on an external research checkout.

**Target pipeline.** Link decoded instructions to verified input bytes (`Span`) and control-flow edges. Express machine effects once in low-level intermediate language (LLIL). Build register SSA and Memory SSA over the graph. Use [value ranges](#value-ranges-and-control-flow-recovery) to refine control flow. Revisit dependent values, types and call summaries through [selective reanalysis](#iterative-analysis). Reconstruct [regions and whole functions](#regional-decompilation) for pseudocode and C99. CLI, desktop and MCP must expose the same evidence and uncertainties. Preserve access to the underlying instructions and SSA.

### Engine research sources

**26 December 2026 · Source review.** The eight milestones use [pinned research checkouts](CODEX.md#research-checkouts-and-rust-ports) outside Revium. Follow the source links in each task. LLVM supplies analysis and optimization algorithms, angr supplies data-flow and structuring methods, Ghidra supplies instruction and decompiler references, and Rizin supplies behavioral comparisons for discovery and navigation.

Use the existing [feature review](docs/32-open-source-reuse.md#before-each-feature) in each milestone. Record which upstream ideas to use, which isolated functions merit a Rust port and which existing Revium rules to keep. The first direct port candidate is Ghidra's `CircleRange` integer membership and intersection in [R4.18.20](#value-ranges-and-control-flow-recovery). Keep Ghidra's p-code object model and pass manager out of Revium. Consider small LLVM and angr translations individually. Implement Rizin-inspired behavior independently.

Compare candidates with the current engine on the same inputs and budgets. Use external output only as a secondary comparison. Resolve discrepancies with [independent controls](#independent-semantic-validation). Report verified gains, wrong answers, abstentions, lost spans and resource costs. Retain the existing path when a candidate fails these checks. Keep the [eight pre-R5 targets](#targets-before-r5) and the two unseen evaluation sets unchanged.

### LLIL and Trace

**R4.18.13 · Published.** The [LLIL and Trace audit](docs/56-llil-trace-audit.md) compared [Trace](crates/revium-analysis/src/semantics/mod.rs) with [LLIL](crates/revium-analysis/src/semantics/llil/lift.rs) and froze controls for the first migration. Distinguish missing rules from context differences and deliberate stops. Trace can stop where LLIL continues with unknown effects.

The Windows R4.18.11 replay used the [pinned inputs](docs/53-architecture-review.md#reproduction-and-limits) and 406 Ready roots in the [development audit](evaluation/reviews/r41811-function-scope.tsv). Compare `explain --local` raw steps with `calls --summaries` LLIL operations using `--start VA --json`. Restrict both to root-owned instructions. Match by image, root, instruction VA, file offset and length.

| Observation | Instruction spans | Distinct roots |
|---|---:|---:|
| Matched in both views | 11,170 | 406 |
| Trace concrete, LLIL opaque | 142 | 68 |
| Trace opaque, LLIL concrete | 394 | 167 |
| Present only in LLIL | 1,239 | 165 |
| Present only in Trace | 0 | 0 |

Count spans once per root. A concrete entry here means the recorded variant is different from `Opaque` (Trace) or `OpaqueEffect` (LLIL). The two disagreement rows are subsets of the matched row and overlap on 26 roots. Establish correctness independently, including when both views agree.

**R4.18.14 · Published.** In the original `lua_pushnumber` example (root `0x404210`), Trace recognized the scalar double store at `0x404220` while LLIL reported `OpaqueEffect(Unsupported)`. [R4.18.14](docs/58-r41814.md) adopted the shared `movsd [mem], xmm` rule and separated call and return assumptions from observed effects in C99.

**R4.18.17 · Published ([docs/61-r41817.md](docs/61-r41817.md)).** Repeated the span comparison across all 822 scoped functions (`421` Ready / `401` Partial: `632` `TC/LO` spans, `122/401` missing-semantics vs `279/401` context-dependent Partial first-stops), unified integer/memory/flag/SSE lifting via 14 new `LlilKind` variants and single-pass `llil_project.rs`, added independent safe-Rust `KnownBits` (no LLVM `nsw`/`nuw`/poison), fixed narrow-write upper-bit truncation (`Op::InsertLane64`) and `movsxd` 4-byte display/read width, and bumped `ANALYSIS_VERSION = 24`. Verified `10/10` blind controls (`40/40` `--self-test`, `26/26` C99 truth harnesses, live MCP), `442/822` Ready (`+21` net / `0` lost), and `632 → 0` `TC/LO` (`0` Ready, `0` Total) on Windows (`648/648`) and WSL2 (`527/527`, `--allow-no-extensions`).

*Archived R4.18.17 design notes:* Repeat the span comparison on the current engine. Rank instruction families by how often missing effects block a verified answer, including Partial functions. Check the integer and memory forms in the original audit against current losses. Keep a separate count for context-dependent stops that a shared opcode rule cannot resolve.

Use the shared scalar store as the first example. Cover integer arithmetic and bit operations, flag producers and conditional consumers, SIMD/SSE data movement, indexed and mixed-width memory operands, stack operations and common compiler idioms. Check each idiom against the effects of its constituent instructions. Keep unsupported forms explicit.

**Ghidra reference only.** Consult the [x86-64 SLEIGH entry point](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Processors/x86/data/languages/x86-64.slaspec#L1-L7) and the relevant instruction definitions, starting with [arithmetic shifts](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Processors/x86/data/languages/ia.sinc#L4679-L4699) as a check on count masking and flags. Compare zero, one and masked counts, including undefined flags. Write the shared LLIL rule and Trace projection in Revium. Keep `iced-x86` and the existing [SLEIGH evaluation decision](docs/36-r4156.md). Do not import processor definitions or generated tables.

**LLVM bit tracking.** Compare Revium's [low-word zero mask](crates/revium-analysis/src/semantics/flow/optimize/simplify.rs) with [KnownBits](https://github.com/llvm/llvm-project/blob/a71ad242381024b422620c5c14473050b785d049/llvm/include/llvm/Support/KnownBits.h#L24-L52) and its [width conversions](https://github.com/llvm/llvm-project/blob/a71ad242381024b422620c5c14473050b785d049/llvm/include/llvm/Support/KnownBits.h#L165-L186). Specify known-zero, known-one and unknown bits at each machine width for both LLIL and Trace. Test a narrow write that preserves upper bits against a 32-bit register write that clears them. Never infer LLVM's [no-wrap or poison semantics](https://github.com/llvm/llvm-project/blob/a71ad242381024b422620c5c14473050b785d049/llvm/docs/UndefinedBehavior.md?plain=1#L215-L249) from machine arithmetic. Pass only validated facts to R4.18.20.

Migrate one family at a time. Compare the candidate LLIL effect and its `Trace`/`Step` projection with the existing path and [independent controls](#independent-semantic-validation) on ELF64 and PE32+. Test width, flags, alias barriers and source spans. Retire a duplicate rule only after explaining every changed conclusion and preserving verified facts and conservative stops. Retain the accepted path on failure. Trace should ultimately present LLIL effects with local context.

### Independent semantic validation

For each engine milestone, freeze expected results and contrary cases on owned fixtures before changing a rule. Compare new instruction effects with independently established state transitions. Reuse the [offline differential controls](docs/36-r4156.md) where they cover the operation. For optimizations, compare observable behavior before and after the transformation. Cover partial register writes, widths, defined flags, control flow, call clobbers and ordered memory effects. Preserve unknowns where evidence is insufficient.

Score machine effects, SSA, printed output, C99 compilation and behavior separately. Check source links and reject tampered evidence. Repeat cold, warm and fresh analysis. When analysis contracts change, bump `ANALYSIS_VERSION`, invalidate incompatible cached results and verify that saved projects retain analyst decisions without reusing stale conclusions.

### Calls and ABI recovery

**R4.18.18 · Published ([docs/62-r41818.md](docs/62-r41818.md)).** Extended `CallSummary` (`ANALYSIS_VERSION = 25`) with GPR+XMM inputs/clobbers/preservation, `ReturnKind`, checked byte-range `ModRefSummary` (`unknown_mem_ref`/`unknown_mem_mod`/`reads_caller_stack`), iterative Tarjan SCC fail-closed recursion, bounded RO indirect target resolution (multi-target clobber union & preserved-reg intersection in `summaries/report.rs`; single-target RO only in `abi_calls`), caller-local Ghidra-inspired output-trial refinement, `SummaryContextKey`/`deps_digest` invalidation, `abi_calls` promotion cap `64 → 256`, SysV independent & Win64 coupled int/FP slots, and verified tail forwarding. Verified `10/10` controls (`44/44` `--self-test`, `--full-corpus`: `442/822` Ready / `0` lost, `0` Ready `TC/LO`, `unverified_internal_abi` occurrences `2,048 → 1,756` (`-292`, `-14.3%`), `verified_summary` `138 → 269` (`+131`), `24/24` C99 linked truth harnesses, live MCP) on Windows (`691/691`) and WSL2 (`570/570`, `--allow-no-extensions`).

*Archived R4.18.18 design notes:* On the R4.18.15 development replay, 326 of 421 scoped Ready C99 outputs contained `unverified_internal_abi`. Track the affected functions and individual call sites. Begin with the 15 newly Ready cases. Follow a value into a verified callee, through a return or write, and back to the caller's first use. Preserve distinct evidence for observed registers, ABI assumptions, imported declarations and source-level types.

Build reusable summaries of verified inputs, returned values, clobbers and memory effects. Propagate supported value and type constraints across function boundaries. Recover indirect call targets only when the evidence bounds the target set. Check each possible callee and retain unknown effects for unresolved alternatives. Bound propagation through loops and mutually recursive functions. Invalidate summaries when their dependencies change. Feed the verified effects into [Memory SSA](#memory-ssa-and-alias-analysis) and [incremental analysis](#iterative-analysis).

**Ghidra design reference.** Compare [input and output trials](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Features/Decompiler/src/decompile/cpp/fspec.cc#L5497-L5610) with the [SysV](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Processors/x86/data/languages/x86-64-gcc.cspec#L34-L113) and [Win64](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Processors/x86/data/languages/x86-64-win.cspec#L44-L100) compiler specifications. Implement candidate selection over Revium call evidence. Pair a verified return consumed by the caller with a void callee that happens to leave a live register. An ABI slot alone cannot establish a parameter or return type.

**Call summaries.** Use angr's [source and destination effects](https://github.com/angr/angr/blob/e4b092d92c5181d3393f85340e8149f77e718842/angr/analyses/reaching_definitions/function_handler.py#L50-L64) and [observation points](https://github.com/angr/angr/blob/e4b092d92c5181d3393f85340e8149f77e718842/angr/analyses/reaching_definitions/reaching_definitions.py#L80-L103) to trace an argument through a callee and back to its first use. Adapt LLVM's [Mod/Ref questions](https://github.com/llvm/llvm-project/blob/a71ad242381024b422620c5c14473050b785d049/llvm/docs/AliasAnalysis.md?plain=1#L132-L145) to record which byte ranges a call may read or write. Test two callers with different argument bindings. Include an unresolved target that can change the selected object. A missing effect record proves nothing about preservation.

Test SysV and Win64, mixed integer and floating-point arguments, tail forwarding, register clobbers and writes through arguments. Include direct calls, recursive groups, changing indirect targets, calls inside loops and ambiguous void returns. Compare summaries with independent behavior controls and direct analysis. Report assumptions resolved, retained and introduced. Reject any unsupported promotion to a verified signature.

### Memory SSA and alias analysis

**R4.18.15 · Published.** The [stack pilot](docs/59-r41815.md) versions fixed-offset writes, tracks per-object escapes and merges reaching definitions at joins. Retain the tests for overlapping widths, uncertain indexing, back edges and unknown calls.

**R4.18.19 · Extend the memory model.** Start with the remaining stack aliases and object lifetimes, then model disjoint globals and loop-carried definitions. Use verified call effects from R4.18.18. A possible overlapping write must invalidate each dependent conclusion. Keep unrelated definitions only when disjointness is proven.

**Ghidra design reference.** Study [indexed stack access guards](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Features/Decompiler/src/decompile/cpp/heritage.cc#L903-L935) and [stack pointer tracking](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Features/Decompiler/src/decompile/cpp/heritage.cc#L971-L1103) in `Heritage`. Use Revium's own stack objects and Memory SSA to test a bounded store that misses the selected slot against one that may overlap it. Retain a reaching definition only when the access bounds and separation are proven. Evaluate frame balance independently of alias precision.

On the 401 scoped Partial functions, the R4.18.15 ABI attempt stopped at 263 opaque effects. At 50 of those sites the instruction was a `mov` with an RSP-based memory operand. Another 37 functions stopped on a loop memory access with an unverified call. Reclassify first and secondary blockers on the current build before selecting each change. Test partial overlaps, aliasing paths, reused slots, escaped pointers and loop convergence. Measure verified reads and writes independently of whole-function gains.

**Loop and alias checks.** Start with those 37 cases. Study LLVM's [MemorySSA walker](https://github.com/llvm/llvm-project/blob/a71ad242381024b422620c5c14473050b785d049/llvm/docs/MemorySSA.md?plain=1#L201-L253) and [alias results](https://github.com/llvm/llvm-project/blob/a71ad242381024b422620c5c14473050b785d049/llvm/docs/AliasAnalysis.md?plain=1#L105-L130) alongside angr's [stack stores](https://github.com/angr/angr/blob/e4b092d92c5181d3393f85340e8149f77e718842/angr/analyses/variable_recovery/engine_base.py#L624-L657) and [field offsets and widths](https://github.com/angr/angr/blob/e4b092d92c5181d3393f85340e8149f77e718842/angr/analyses/variable_recovery/engine_base.py#L1472-L1495). Trace each read back past disjoint writes using R4.18.18 call summaries. Pair a proven disjoint call with one that may write a single overlapping byte on the next iteration. Keep the [loop barrier](crates/revium-analysis/src/semantics/flow/abi_calls/resolve.rs) wherever interference remains possible. Report resolved reads, new first stops and Ready gains separately.

**Frame merges in large functions.** On 26 December 2026, the Windows replay of the [94 scoped functions over 512 bytes](evaluation/reviews/r41811-function-scope.tsv) returned 2 Ready and 92 Partial in both R4.18.14 and R4.18.15. With the same explicit starts and `decompile-all --json --partial`, the first ABI diagnostic was `unbalanced caller frame at merge` for 1 function in R4.18.14 and 12 in R4.18.15. A different first stop can expose a later problem. The counts alone cannot establish the cause.

Test two cases separately. In one, stack positions and saved registers agree at the join but pointer histories differ. In the other, incoming paths have genuinely unbalanced frames. Track pointer escape and object lifetime separately from frame balance. Preserve uncertainty on affected objects and reject incompatible frame merges. Recheck subsequent blockers even when the initial diagnostic disappears.

### Value ranges and control-flow recovery

**R4.18.20 · Establish value ranges first.** Use bounded abstract interpretation over LLIL and SSA. Track signed and unsigned register ranges, known bits and pointer origins. Refine facts on each branch, join them at merges and bound iteration in loops. Account for truncation, wraparound and sign extension. Widen conservatively when a bound cannot be justified. Recheck the result against taken and untaken paths on owned fixtures.

**First bounded Rust port trial.** Evaluate the [CircleRange representation](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Features/Decompiler/src/decompile/cpp/rangeutil.hh#L25-L88), [integer membership](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Features/Decompiler/src/decompile/cpp/rangeutil.cc#L331-L352) and [intersection](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Features/Decompiler/src/decompile/cpp/rangeutil.cc#L542-L664) in isolation. After the license and provenance review, test the translation against an independent set model. For each 8-bit test range, enumerate all 256 values. Include empty and full sets, wraparound, different strides and signed boundaries. Check wider widths at their limits. When the intersection splits, preserve both pieces or a conservative superset. Never drop a feasible value. Keep the solver and SSA integration native to Revium.

**One value model.** Combine the validated R4.18.17 bit facts with the range trial. Review LLVM's [ConstantRange conversions](https://github.com/llvm/llvm-project/blob/a71ad242381024b422620c5c14473050b785d049/llvm/lib/IR/ConstantRange.cpp#L61-L98) as a second candidate for a bounded Rust port. Retain stride and known bits even when a conversion loses precision. For `(x & 7) << 2`, check all eight possible offsets from 0 through 28 in steps of four. A wider interval is safe only if the consumer keeps its uncertainty explicit.

**Recover control flow from those facts.** Use proven bounds and memory definitions to resolve indirect branches, jump tables and switch cases, including defaults. Record the supporting instructions and table bytes for each recovered edge. Check block ownership, shared tails, nested loops, multiple exits and irreducible control flow. Preserve unresolved successors and shared blocks when the target set or ownership remains uncertain.

**Selective jump-table reuse.** Inspect [guard analysis](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Features/Decompiler/src/decompile/cpp/jumptable.cc#L1075-L1141) and [selector bounds](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Features/Decompiler/src/decompile/cpp/jumptable.cc#L1196-L1238). Consider porting an isolated range predicate only after the range trial passes. Treat inferred bounds as candidates. A byte-wide selector alone cannot establish a 256-case switch. Verify each edge with Revium's [table evidence](crates/revium-analysis/src/structure/jump_table.rs) and [switch checks](crates/revium-analysis/src/semantics/flow/switch_lower.rs).

**Discovery and ownership.** Compare angr's [bounded jump-table scan](https://github.com/angr/angr/blob/e4b092d92c5181d3393f85340e8149f77e718842/angr/analyses/cfg/indirect_jump_resolvers/jumptable.py#L2206-L2226) with a proven selector bound. Test an adjacent pointer that looks like another table entry. Use Rizin's [function entry checks](https://github.com/rizinorg/rizin/blob/0fd23b76efce24597c5ff3df7b4463b6d2847e95/librz/core/canalysis.c#L1472-L1517), [containing functions](https://github.com/rizinorg/rizin/blob/0fd23b76efce24597c5ff3df7b4463b6d2847e95/librz/arch/function.c#L7-L32) and [block ownership](https://github.com/rizinorg/rizin/blob/0fd23b76efce24597c5ff3df7b4463b6d2847e95/librz/arch/function.c#L331-L351) when checking shared tails, overlapping functions and side entries. Implement the ownership tests independently. Keep alternative owners and unresolved targets visible.

Compare recovered edges and missing edges against independent expectations. Include out-of-range indices, missing targets, aliased table writes, conflicting paths and exhausted budgets. A speculative edge cannot justify a structured branch, an exhaustive target set or a Ready function. Pass changes in reachability to [R4.18.21](#iterative-analysis) before composing regions.

### Regional decompilation

**R4.18.22 · Deliver cross-block explanations first.** Use the [paired tasks](docs/53-architecture-review.md#research-question-for-large-functions) to follow a selected value or store through its definitions and execution conditions across basic blocks. Start with large Partial functions. Expose the region, source spans and unresolved boundaries consistently through CLI, desktop and MCP.

**Evidence for an analyst or agent.** Extend the [existing backward slice](crates/revium-analysis/src/semantics/flow/dependencies.rs) using angr's [dependency graph](https://github.com/angr/angr/blob/e4b092d92c5181d3393f85340e8149f77e718842/angr/analyses/reaching_definitions/dep_graph.py#L33-L91) and LLVM's [MemoryPhi semantics](https://github.com/llvm/llvm-project/blob/a71ad242381024b422620c5c14473050b785d049/llvm/docs/MemorySSA.md?plain=1#L66-L87) as references. Follow a return or store across three functions. Show the contributing instructions, controlling branches, possible writers and first unresolved dependency in a compact response. Test an intervening unknown write and a missing predecessor. Count verified answers, calls and returned bytes separately from Ready status.

Compare against the existing partial listing under equal budgets. Withhold the conclusion if a missing path, definition or possible write could change it. Include an unrelated opaque operation as a positive control only where independence is proven. Preserve `Flow::Partial` and the `--c-valid` restrictions. Measure verified effects, abstentions, confident errors, evidence links and reviewer time separately from whole-function success.

**Then reconstruct whole functions.** Combine verified regions only after reconciling their entries, exits, shared blocks, loop back edges and intervening calls. Check every reachable path for consistent control flow, reaching values, ordered memory effects and returns. Test missing and duplicated effects and conflicting definitions at region boundaries. Leave incomplete functions Partial even when several regions are useful.

**Selective structuring ports.** Review the [loop](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Features/Decompiler/src/decompile/cpp/blockaction.cc#L1526-L1582) and [switch](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Features/Decompiler/src/decompile/cpp/blockaction.cc#L1657-L1731) rules in `CollapseStructure`. Evaluate one isolated shape predicate at a time on Revium's graph. Compare a single-entry loop with one that has an additional entry into its body. Test switches with shared exits and extra incoming edges. Require complete edge and effect accounting before simplifying. If a pattern fails, preserve the original graph and any independently verified regional answers.

**Compare structuring choices.** Study angr's [region checks](https://github.com/angr/angr/blob/e4b092d92c5181d3393f85340e8149f77e718842/angr/analyses/decompiler/region_identifier.py#L1006-L1037) and [SAILR ordering](https://github.com/angr/angr/blob/e4b092d92c5181d3393f85340e8149f77e718842/angr/analyses/decompiler/structuring/sailr.py#L13-L111) alongside the Ghidra rules. Evaluate an isolated ordering heuristic on the same verified graph. A simpler rendering must preserve every branch and effect. Include a multiple-exit loop where an explicit jump remains necessary. Measure blinded time to a correct answer.

Apply the existing whole-function Ready and C99 eligibility checks to the reconstructed graph. Independently compare behavior on owned fixtures and recheck byte links. Report regional answers, new and lost Ready functions and verified whole-function behavior separately for the [over-256, over-512 and over-1,024-byte groups](#targets-before-r5).

## First decisions and delivery order

### R0 — Design work before implementation

1. Write the [P01–P10 cases](docs/09-review-cases.md) as blind tasks and answer sheets. Start with one owned media-player example and an unrelated small library. Identify observable facts, ambiguous interpretations and the evidence that would settle each.
2. Specify a corpus matrix with rich and stripped symbols, valid and malformed inputs, and a held-out family. Keep source truth separate from the input available to the analyst. Identify reference workflows and record missing environments.
3. Decide coordinate, coverage, identity and revision contracts on paper. Walk a selection from file offset to reference to saved annotation. Test the design with comparison disabled and no network or external engine.
4. Estimate maintenance, distribution and licensing costs. Record the first implementation brief in [STATE.md](STATE.md). See the [R0 record](docs/13-r0.md) for the paper baseline.

### R1–R2 — Make the engine useful early

Begin with a bounded reader and CLI on developer-owned fixtures. Make file-backed and zero-filled ranges distinguishable before any graph work. Enable stable queries, staged publication, migration recovery and interruption diagnostics. Keep the decoder replaceable. Test the same ELF artifact on Windows x86-64, Linux x86-64 and macOS arm64.

Add PE32+ to expose assumptions in the mapping model. Demonstrate symbol-independent navigation, conflict-preserving annotations and round-trip export on a small declared subset. Prototype a dense keyboard-driven listing by R2 so analysts can challenge the underlying model early. A successful compile cannot establish packaged host support.

The [R2.5 hardening pass](docs/17-r25.md) measured the original and indexed graph on the same branch-heavy fixture. The larger case is still bounded by the R2 worker limits.

### R3–R5 — Connect semantics, automation and desktop

The [local R3 gate](docs/19-r3-gate.md) passed E3 for the declared x86-64 arithmetic and field examples on Windows and Ubuntu under WSL2. P07 and P08 cover byte evidence, conflicting type claims, branch joins, typed pseudocode and explicit stops. The [first checkpoint](docs/18-r3.md) records the earlier block-local baseline.

Keep the listing available as semantics expand. Loops, general memory effects, calling conventions and broader compiler coverage need independent controls. The current evidence supports a development subset only.

The [R4 development record](docs/20-r4.md) covers two component providers, local MCP, a shared CLI query API and desktop review. The P09 fixture checks passed with Node and Python clients. E4 still needs an independent external developer trial from the public SDK. A separate agent produced the field provider from the SDK text. Record external feedback and measured costs before widening [the contract](docs/05-extensions.md).

[R4.5](docs/21-r45.md) brings a narrow part of the R6 engine work forward. A compiler changed a basic sum into two paths feeding one loop. Retain both paths in SSA and check the result against the original formula. Browse disconnected functions without changing a prepared view. Keep broad memory recovery, general cycles and additional architectures on the R6 track.

[R4.6](docs/22-r46.md) extends E3 to one natural loop and separately to stack values shared across acyclic branches. The minimum evidence includes the zero-iteration path, a clobber on just one path, representative compiled arithmetic and verified input links. Treat hidden arguments and alternate calling conventions as unresolved. Larger held-out program families remain necessary before broad accuracy claims.

### R4.7 — Analysis engine depth

The [R4.7 record](docs/23-r47.md) closes this checkpoint on bounded development controls. Call depth is one. Nested loops and multiple latches use explicit edges in the workbench. The next checkpoint evaluates the same value graph through a simplified projection.

- Propagate 32-bit values through a direct call to a pure register-only leaf and back. Show evidence for likely integer inputs and observed exit registers. Keep unknown callees and recursive calls partial.
- Verify nested natural loops and multiple latches. Carry an invariant stack word into a loop only when no iteration can invalidate it. Reject ambiguous cycles, aliasing and stale definitions.
- Expand x86-64 word operations. Recognize a chain of comparisons as a switch only when the selector, cases and default are proven. Group read-only displacements from a stable input as possible pointer fields. Keep inferred layouts separate from human edits.
- Connect backward data dependencies to source selections in the workbench. Exercise both formats, replay prepared views and test contrary examples.

### R4.8 — Decompiler and analysis quality

- Add C-like pseudocode alongside raw SSA. Remove redundant temporaries and propagate constants with evidence retained. Compare each rewrite to an independent value reference and preserve side effects.
- Freeze independent C, C++ and Rust program families before measuring. Separate unsupported, incorrect and correct results by compiler and optimization level. Record cold and warm latency, memory, and analysis coverage.
- Trial incremental analysis and bounded caching keyed by immutable inputs and analysis versions. Exercise invalidation and compare every reused result against a fresh run.
- Refine desktop layout, keyboard navigation and movement between representations. Verify common workflows with users before release claims.

| R4.8 phase | Deliverable | Check |
| --- | --- | --- |
| 0 | Independent arithmetic families and baseline | Freeze inputs and scoring rules before inspecting outputs |
| 1 | IR and SSA integrity | Reject forged definitions, stale uses and incorrect evidence |
| 2 | Constant and copy propagation | Compare values and preserve source links and effects |
| 3 | C-like projection | Retain original SSA and explicit fallback |
| 4 | Types and names | Distinguish word, address and condition while preserving ABI uncertainty |
| 5 | Incremental reuse | Bound the cache and compare hits with fresh reports |
| 6 | Desktop workflow | Navigate between linked code, evidence and assembly |
| 7 | Integration | Repeat host, project and SDK checks and document gaps |

**Development result.** [R4.8](docs/24-r48.md) completed phases 0–7 on the declared controls. The initial held-out baseline scored 8/24. The revised engine matched 12/24 on the same inputs and returned partial results on the other 12. Desktop reuse covers a recently visited root in an immutable snapshot. Fresh program families, representative interactive workloads and user trials remain necessary before release claims.

### R4.9 — Semantic coverage and validation

**Development scope.** The [R4.8 compiler results](docs/24-r48.md#compiler-results) leave six functions partial at two optimization levels each. Use all 24 rows as regression controls. Measure generalization separately on new, independently authored programs.

| Order | Work | Acceptance evidence |
| --- | --- | --- |
| 1 | Freeze new C, C++ and Rust examples, expected values and scoring rules before inspecting outputs. Keep the R4.8 corpus unchanged. | Report the first blind run separately from every later tuning run. Count duplicate machine code explicitly. |
| 2 | Extend condition tracking for branches and conditional moves. | Check both outcomes, boundary values and invalidated flags. Preserve explicit control flow when a condition is unknown. |
| 3 | Model variable rotates, wide multiplication and unsigned division where operand widths and exceptional cases are understood. | Compare SSA and printed expressions with independent arithmetic. Cover masked counts, high words, zero divisors and quotient overflow. |
| 4 | Evaluate indexed byte reads from immutable data. | Require a proven range and unambiguous source bytes. Out-of-range, writable or unresolved inputs remain partial. |
| 5 | Carry new results and partial explanations through the workbench, CLI and prepared MCP views. | Verify linked assembly and byte navigation on ELF and PE, project replay, cached versus fresh results and both SDK clients. |

**Exit criteria.** Retain all 12 previously correct rows and increase verified coverage without a known wrong result. Publish separate counts for correct, incorrect, partial and unscored cases for each corpus. Record every remaining blocker and compare release latency and memory with R4.8 under matched conditions. Reassess R5 readiness after reviewing the evidence.

**Development result.** The [R4.9 record](docs/25-r49.md) covers all five steps. Verified SSA rows rose from 12 to 24 on the older collection and from 4 to 12 on the newer one. The new functions became known after the baseline run. Twelve rows remain partial and the independent printed-expression checker leaves eight additional rows unscored. The two timing runs disagree on direction. Keep the supported subset explicit when planning R5.

### R4.10 — Analysis engine maturity

**Development checks complete.** The [R4.10 record](docs/26-r410.md) covers all eight phases. Stripped ELF discovery matched 510/695 Lua starts and 142/142 minigzip starts. Just 11 of 64 sampled starts produced linked pseudocode. All prior verified compiler rows survived. Independent checks added two SSA matches and four printed matches.

| Phase | Focus | Evidence to collect |
| --- | --- | --- |
| 1 | Independent program selection | Choose permitted open-source applications and libraries. Record licenses, revisions, build recipes and hashes. Freeze tasks, scoring rules and a held-out set before inspecting results. Capture the R4.9 baseline. |
| 2 | Instruction semantics and register widths | Compare partial writes, extensions, condition reuse and arithmetic edge cases against independent values. Preserve an explicit reason when evidence runs out. |
| 3 | Function discovery and data flow across calls | Compare stripped builds with reference symbols and debug information. Report missed and spurious function starts. Trace arguments and returns across supported calls. |
| 4 | Stack, pointers, arrays and structures | Test stack lifetimes, overlapping accesses, indexed reads and possible field layouts. Keep inferred types distinct from user decisions and link each inference to its evidence. |
| 5 | Decompiler readability and control flow | Improve branch and loop presentation. Check the displayed expressions separately from SSA, including previously unscored cases. Preserve explicit edges for uncertain shapes. |
| 6 | Performance on larger inputs | Measure first useful output, navigation latency, peak memory and cache reuse on matched release builds. Record timeouts and compare fresh and reused results. |
| 7 | Desktop navigation and coverage | Search for a function, follow a call, inspect the first unsupported instruction and return to the original selection. Show which parts of the selected region are modeled and why analysis stopped. |
| 8 | Regression and integration checks | Replay CLI, saved projects, desktop, MCP clients and plugin examples on available hosts. Repeat the offline workflow with optional features disabled. Record untested hosts separately. |

**R4.10 handoff.** Retain both [programs and regression checks](evaluation/r410/README.md) through R4.19. Keep partial results visible as coverage grows. Review remaining gaps before packaging the offline workflow and reserve separate program families for R5.5. The [preview acceptance checks](docs/07-evaluation.md) remain open.

### R4.11 — Function and call analysis

Target the largest R4.10 gap. Of the 53 partial selections, 23 exhausted transitive traversal and nine required a single arithmetic leaf. Preserve the existing graph for exploration. Add a function-local path that follows continuations without recursively walking callees. Preserve unresolved edges and distinguish a separately inspected callee from a proven caller result.

- Show source addresses, arguments, changed registers, return evidence and the continuation. Link them to a desktop call browser and keep the original selection reachable.
- Prove a bounded sequence of direct register-only arithmetic leaves on ELF and PE. Reject recursion, ambiguous ownership, missing continuations and memory effects. Keep incomplete results explicit.
- Check source-linked output independently on both ABIs. Repeat the 64 program selections, both compiler collections, desktop and client checks. Preserve known verified rows and report local work separately from complete output.

**Development result.** The [R4.11 record](docs/27-r411.md) verifies 2–4 distinct direct leaves, preserves all 38 verified SSA and 32 printed rows, and independently checks the two-call fixture on both ABIs. The local walk reduces listing size in 14/64 selections. Whole-program linked output remains 11/64. The remaining targets are open.

### R4.12 — Instructions and memory

Prioritize common unsupported loads and stores using R4.11 observations. Test partial register writes, signed and unsigned extensions, flags, stack lifetime and overlapping accesses. Add bounded pointer arithmetic and indexed array reads only where the extent and source are proven. Keep inferred field layouts editable and distinct from analyst decisions. Reject ambiguous aliases and widths.

**Development result.** The [R4.12 record](docs/28-r412.md) covers signed loads, low register writes, bounded indexed word reads and disjoint field copies. CLI and desktop distinguish decoded accesses from verified flow. The matched controls reached 42/48 SSA, 34/48 printed with the historical checker and 36/48 with independent table checks. Linked projections reached 12/64. Register saves and 64-bit pointer effects still limit complete analysis.

### R4.13 — Decompiler quality

Recover typed values and readable control flow where data flow, entry and exit edges justify it. Extend the independent printed checker alongside the renderer. Keep explicit labels on uncertain paths. Synchronize pseudocode, assembly, names and types. Evaluate on independent new programs before making general claims.

**Development result.** [R4.13](docs/29-r413.md) links signed comparisons, guarded arithmetic, early returns and pre-test loops to instruction evidence. The desktop highlights variable definitions and uses. SSA reached 48/48. The historical printed grammar verified 36/48 and focused readers verified the remaining 12. Linked program coverage stayed at 12/64.

### R4.14 — Stack frames and ABI

Start with register saves, the first opaque instruction in 20 of the 64 [R4.12 selections](docs/28-r412.md). Track entry-relative stack offsets, saved registers and frame setup and teardown under System V AMD64 and Windows x64. Account for alignment, the System V red zone and Windows shadow space. Show the instructions behind each inferred slot and restore in Memory.

**Exit evidence.** Check leaf and non-leaf frames, multiple returns and omitted frame pointers on both ABIs. A mismatched restore, an unknown stack adjustment or conflicting incoming offsets must invalidate affected facts. Record the next blocker for each newly understood prologue.

**Development result.** The [R4.14 study](docs/30-r414.md) tracks stack movement and restore provenance under both calling conventions. Local modeling passed the initial push on 19 of 20 affected selections. One conflicting join stays unknown. The next blockers were 15 moves and four tests. The compiler checks held at 48/48 with focused readers. Program coverage stayed at 12/64.

### R4.15 — 64-bit semantics

Extend SSA to common 64-bit arithmetic, comparisons, flag consumers, loads and stores. Keep integer width, pointer origin and known extent distinct. Show the base, displacement, index, scale and access width in the workbench where the instruction supplies them.

**Exit evidence.** Compare independent results at signed and unsigned boundaries, including truncation, wraparound and mixed-width writes. Check changed bases, overlapping stores and out-of-range indices. An uncertain address must remain symbolic and prevent unjustified value forwarding.

**Development result.** The [R4.15 study](docs/31-r415.md) accounted for 12 register moves and four tests among the 19 prior blockers. One load needs a closed flow and two segment-relative loads remain unresolved. Local modeling rose from 938 to 1,782 of 5,007 instructions. Linked output stayed at 12/64. The address display makes unresolved operands inspectable.

### Before type recovery

Keep one independent engine. Follow the [feature research rule](CODEX.md#open-source-research-before-every-feature) throughout the roadmap. The [reuse survey](docs/32-open-source-reuse.md) provides examples and candidates. Keep R4.19 and R5.5 inputs sealed.

| Review | Question | Exit evidence |
|---|---|---|
| R4.15.1 · Engine audit | Where can R0–R4.15 reuse upstream work without losing evidence? | Map current boundaries to source, identify a contrary case per decision and prioritize reuse, local adaptation or deferral. |
| R4.15.2 · SLEIGH feasibility | Can Wazabin or Icicle consume the same pinned x86-64 definitions in a standalone Rust trial? | Separate build, decode, operand display and p-code emission on matched passive inputs. Include a negative control, check provenance and record integration costs. Recommend a next experiment or deferral. |
| R4.15.3 · Memory evidence | Which missing effects constrain type recovery? | Reconcile the 64 existing local selections against published rows. Separate opaque, deferred, skipped and modeled sites, distinguish address arithmetic from reads and writes, and record what remains uncertain. |

**Local result.** The [engine audit and experiments](docs/33-pre-r416.md) support keeping the native engine. The [standalone SLEIGH trial](evaluation/r4152/README.md) showed definition and input-length constraints. The [memory replay](evaluation/r4153/README.md) found that 21 of 29 selections with an explicit memory operand at the first opaque site stop earlier in the expanded checks. Keep type evidence separate from observations awaiting validation.

#### R4.15.4 — Memory semantics

Recover missing comparison reads and addition reads or updates on bounded single operands. Align 32-bit field copy destinations with 64-bit field hints. Check the [controls](evaluation/r4154/README.md) on both ABIs, the CLI, JSON and desktop. Reject false access claims for address calculations. Preserve the existing linked set and distinguish decoded observations from validated effects.

**Development result.** The [paired run](evaluation/r4154/results.json) recovered all nine missing first observations. New rows cover 96 distinct instruction sites across the two images. All remain unverified. The same 12 of 64 selections produced linked output. A validated 32-bit field copy now shows both source and destination.

#### R4.15.5 — Data flow foundations

Track a base through width-preserving register copies and compatible joins. Stop dependent inference on partial writes, reassignment, unknown aliases or conflicting paths. Expose the first reason for stopping and distinguish deferred effects from skipped lines. Verify clean and incremental answers on matching and conflicting paths, then recount the same 64 roots.

**Development result.** The [paired replay](evaluation/r4155/results.json) retained 35 entry register origins, including three reached through copies, and explained 1,383 stops across 1,418 memory rows. All 64 selections preserved the previous explanations and pseudocode. The linked set stayed at 12/64. Fresh and cached results agree on the two-branch examples.

#### R4.15.6 — SLEIGH semantic evaluation

Test the pinned Wazabin candidate outside the product on passive arithmetic and memory controls. Check values, flags, register lanes, memory effects and source spans independently, including truncated and unsupported inputs. Measure cold and warm time, memory and packaging cost against the native path on matched hosts. Record whether to adopt, defer or reject. Keep the single-engine constraint.

**Evaluation result (decision: defer).** The [outside-the-product study](docs/36-r4156.md) and [frozen 40-case controls](evaluation/r4156/results.json) matched across Windows x86-64 and Ubuntu/WSL2 x86-64 in both cold-forward and warm-reverse runs (macOS arm64 untested). Native Revium modeled 14/32 positive cases in isolation (1 deferred, 17 opaque) and passed 8/8 negative controls at 4.7–6.5 MiB RSS. Wazabin passed 8/8 negative controls on both pinned trees and 30/32 strict (`icicle_ghidra`) or 25/32 strict (`open_sleigh`), rising to 32/32 (54/54 vectors) under a diagnostic check handling `CALLOTHER:undef` and coalescing the 6–8 redundant RMW loads emitted by SLEIGH flag macros. Adoption is **deferred** for R4.16–R4.18 because of the 1-to-1 `Step` IR impedance mismatch, non-deterministic `bincode` spec serialization, `cc`/`psm`/`stacker` build dependencies, and the fact that 37/52 incomplete program selections stop before opaque instructions. The [current engine decision](#native-rust-engine) limits future SLEIGH use to independent offline evaluation.

### R4.16 — Type recovery

Combine access widths, offsets, strides and ABI evidence into candidate structures, arrays, pointers and function signatures. Present supporting sites and conflicting interpretations together. Let analysts accept, edit and undo a proposed type while retaining the original observations.

**Exit evidence.** Infer types on stripped fixtures before consulting their source declarations and debug information. Report correct, conflicting and unknown fields and parameters separately. Verify that reanalysis, reopening and undo preserve analyst decisions and their provenance.

**Development result.** The [R4.16 record](docs/37-r416.md) and [blind stripped-fixture run](evaluation/r416/results.json) recovered 20/20 ABI parameters, 26/26 fields, 2/2 strides, 20/20 layout alternatives (`struct`/`array` ambiguity preserved without invented bounds), 10/10 conflicts, and 20/20 excluded controls across ELF64 and PE32+ with zero wrong or invented items. Reversible v4 project persistence (`SetTypeDecision`/`ResetTypeDecision`/`Undo`, v3→v4 `upgrade` copy, `revium.edits/3`, cross-snapshot isolation), Desktop **Types** (**T**), CLI `types`, and opt-in `prepare --types` bounded MCP projections are complete locally.

### R4.17 — Interprocedural analysis

Extend the bounded direct calls from R4.11 with reusable summaries of arguments, return values, changed registers and memory effects. Invalidate dependent summaries when their inputs change. Let the analyst follow a value from the caller through a callee and back to its first use.

**Path B architectural pairing (approved 22 December 2026).** Alongside or immediately ahead of R4.17 call summaries, introduce a layered pure-Rust low-level IR (LLIL) fed by `iced-x86` with non-fatal `OpaqueEffect` barriers (recording unknown register/memory clobbers without truncating the rest of the basic block) while preserving exact `Span` byte attribution. Use the out-of-tree Wazabin + SLEIGH harness from [R4.15.6](docs/36-r4156.md) as an offline differential oracle to validate the native `iced-x86` → LLIL lifter without adding SLEIGH to the product runtime.

**Exit evidence.** Compare summarized and directly analyzed results on shared callees, nested calls and writes through arguments. Test recursion, unresolved targets, competing aliases and exhausted analysis budgets. Unknown effects must block dependent conclusions. Compare incremental reanalysis with a clean run.

**Development result.** The [R4.17 record](docs/38-r417.md) and [blind stripped-fixture run](evaluation/r417/results.json) on macOS arm64 (`rustc 1.100.1`) scored **62/62** across 24 stripped ELF64/PE32+ controls (22/22 verified summaries, 6/6 summary reuse + distinct provenance, 2/2 nested composition, 4/4 proven argument pointer writes, 2/2 competing alias barriers, 2/2 callee-saved preservations, 8/8 negative controls, 8/8 LLIL non-fatal continuations, 8/8 LLIL opaque barriers; zero wrong/extra/missed) and **40/40** (**32/32** positive / **54/54** concrete vectors + **8/8** negative controls) on the R4.15.6 SLEIGH differential oracle with zero new dependencies. Cross-host Windows/WSL2 verification and Linux x86-64 64-selection / 48-compiler replay remain open before publication.

### R4.18 — Decompiler optimization

Simplify expressions, eliminate redundant temporaries and improve branch and loop presentation while preserving evaluation order. Keep the original SSA available beside simplified pseudocode. Retain links to every contributing instruction and preserve analyst names and types.

**Exit evidence.** Evaluate each pass independently against the same inputs before and after transformation. Check return values, memory effects, conditional execution and source navigation. Compare readability with blinded review tasks. Track temporary counts and rendering cost separately from reviewer judgments.

**Development result.** The [R4.18 record](docs/39-r418.md) and [blind stripped-fixture run](evaluation/r418/results.json) on macOS arm64 (`rustc 1.100.1`) scored **24/24 Ready** (0 partial, up from 20/24 baseline), **148/148** concrete semantic equivalence vectors, **24/24** 100% instruction span coverage, **6/6** expression simplifications, **4/4** contrary guards (nonzero high bit, shift overflow, guarded `div32`), **14/14** structured control-flow checks (negated ordering ops, sequential diamonds, branch inside loop), **8/8** reversible analyst overlay checks, **2/2** shared-callee `CallSummary` bridge checks, and **2/2** real-world x86-64 op lifts with zero wrong, extra, or missed items and zero new dependencies (`ANALYSIS_VERSION = 12`). Matched 20 baseline-ready fixtures dropped from 44 to 42 temporary declarations while total render time improved from 164.0 ms to 159.3 ms. Cross-host Windows/WSL2 verification and Linux x86-64 replay of the 64 Lua/minigzip selections and 48 compiler controls remain open before publication.

### Foundation work

Use the same permitted development inputs for before-and-after measurements. Keep the [original task definitions](docs/13-tasks.md) and [evaluation criteria](docs/07-evaluation.md) so each improvement can be tested against an earlier result.

| Task | What changes for the user | Evidence required to close it |
|---|---|---|
| **R4.18.1 · Function discovery** (R2) — [Published](docs/40-r4181.md) | Page through a stable catalog beyond 512 candidates. Expand selected regions on demand within explicit budgets. | Check every page against independent starts on stripped Lua and minigzip. Report recall, extras, truncation and peak memory. Test missing metadata, duplicate starts and cancellation. |
| **R4.18.2 · Symbols and references** (R2) — [Published](docs/41-r4182.md) | Follow imports, relocations and cross-references in both directions. Show where a name came from. Begin with scoped ELF/DWARF and PE/PDB examples. | Compare stripped and symbol-rich pairs against independently labeled edges. Reject mismatched debug files, preserve conflicting names and retain unresolved destinations. |
| **R4.18.3 · Large files and projects** (R1) — [Published](docs/43-r4183.md) | Read large inputs in bounded ranges and reuse validated analysis after reopening. | Measure cold open, warm reopen and peak memory. Compare incremental and clean results. Change the input, recipe and schema independently. Interrupt writes and verify that committed edits survive. |
| **R4.18.4 · Analysis diagnostics and regression** — [Published](docs/44-r4184.md) | Repeat the full sweep. Preserve the first failure, summary attempt and ABI attempt with sites and reasons when available. | Keep historical 64 and both compiler collections. Compare per-address gains and losses. Automate P01–P08 and repeatable P09 checks. Detect seeded wrong answers, broken links, stale caches and budget overruns. Keep human and MCP-only trials separate. |
| **R4.18.5 · Function boundaries and CFG** — [Published](docs/46-r4185.md) | Separate returning calls, proven non-returning calls, tail calls, cold fragments and ambiguous exits. Preserve uncertain edges. | Test stack balance, ownership and continuation addresses against independent intervals. Include a returning lookalike, uncertain import and missing unwind data. Recheck neighboring functions on both ABIs. |
| **After R4.18.5 · [Iterative analysis](#iterative-analysis)** — [Evaluated: Narrow](docs/47-r4186.md#companion-research-slot--iterative-analysis) | Can new call, type or storage evidence refine earlier SSA conclusions safely? | Isolated branch study verified gains (`0` lost links) and guardrails at `+57%–76%` cold overhead; narrowed to `SummaryStore` → `type_recovery` in R4.18.8 and shared store in R4.18.11. |
| **R4.18.6 · Instruction semantics** — [Published](docs/47-r4186.md) | Prioritize observed TEST, MOV, variable shift and flag gaps. Add scoped SSE and floating-point argument and return flow. | Verify widths, flags, clobbers, addresses and floating-point edge cases independently. Unknown effects still block dependent claims. |
| **R4.18.7 · Complex control flow** — [Published](docs/48-r4187.md) | Handle calls inside loops, indirect transfers and larger regions. Offer source-linked partial pseudocode where safe. | Verify joins, zero iterations, aliases, unresolved targets and bounded cancellation. Score partial regions separately from whole-function results. |
| **R4.18.8 · Data, strings, globals and type recovery** — [Published](docs/49-r4188.md) | Trace pointers to strings, globals and structures (including negative field offsets). Distinguish observed use from imported API signatures, and integrate the narrowed `SummaryStore` → `type_recovery` / multi-call origin slice. | Check address provenance, readable extent, return types, conflicting hints and analyst edits. Test integer lookalikes and unterminated strings. |
| **R4.18.9 · Local stack SSA (`mem2reg`) and real-world compiler idioms** — [Published](docs/50-r4189.md) | Promote proven non-escaped `[rbp-off]` / `[rsp+off]` stack locals (including inside loops for `-O0` and `-O2` spills) to SSA. Model visible proven `fs:[0x28]` stack-canary guards, 16-byte `pxor`/`movdqu` zero-init, biased / `-no-pie` jump tables, and missing observed 16-bit/`cmov`/`setcc`/`comisd` ops. | Verify `-O0` and `-O2` loop stack promotion with strict escape/alias rejection, explicit non-hidden canary checks, jump-table bounds, and zero false-`Ready` regressions. |
| **R4.18.10 · Decompiler readability, structuring and valid C99 emission** — [Published](docs/51-r41810.md) | Simplify temporaries, casts, explicit jumps, compound `&&`/`\|\|` conditions, and `for`/`while`/`do-while`/`switch` regions with original SSA available. Add optional compilable C99 emission (`--c-valid`) with generated declarations and inferred signatures. | Check return values, side effects, evaluation order, source links, and independent C99 compilation checks. Use blinded comprehension tasks and track time to a correct answer separately from text size. |
| **R4.18.11 · [Batch analysis](#batch-analysis)** — [Published](docs/52-r41811.md) | Load an image once, share validated immutable `SummaryStore` safely, and request multiple function analyses through the CLI (`decompile-all`). | Reconcile every requested address with an isolated run, including failures, under matched analysis settings, and record the full development sweep snapshot. |
| **R4.18.12 · Selected function first** — [Published](docs/54-r41812.md) | Prioritize the requested function in a partial listing. Preserve the larger graph for navigation. See the [assignment and controls](docs/53-architecture-review.md#first-assignment). | All 416 current partial roots visible in the first 25 listing rows (`416/416` owned steps, `416/416` ABI stop citations). Preserved all 406 Ready flows, `8/8` named omissions, `0/841` batch diffs, both ABIs, cache replay (`ANALYSIS_VERSION = 21`), CLI, desktop and live MCP (`10/10` synthetic blind). |
| **R4.18.13 · Worker isolation** (R1) — [Published](docs/57-r41813.md) | Applied OS host isolation (Windows AppContainer + Job Objects + Handle List; Linux Landlock + Seccomp-BPF + `rlimit` + FD audit; `revium sandbox-check --json` 9/9 live probes), closed supervisor `Image::parse` bypasses, added parser CPU-amplification caps and deterministic fuzzers, and completed the [LLIL and Trace audit](docs/56-llil-trace-audit.md) + frozen `movsd` controls. | Verified `10/10` blind controls (`30/30` `--self-test`), `9/9` live isolation probes on Windows & WSL2, `565/565` Win & `459/459` WSL2 tests, 0 regressions; `macos-arm64` explicitly tracked untested. |
| **R4.18.14 · Instruction effects, calls and C99** — [Published](docs/58-r41814.md) | **A.** Adopted shared `LlilKind::FloatStore` for `movsd [mem], xmm` (`EvalState.xmm`, `sse.rs` projection, conservative `CallSummary`). **B.** Fixed `math_exp` FP return→arg chain, SysV 8-FP & Win64 positional coupling, and exposed `ReturnEvidence`/`CallEvidence`/`CValidSyntheticDecl` across C99 (`--c-valid`) and `revium.view/1` MCP (`ANALYSIS_VERSION = 22`). | Verified `10/10` (`36/36` `--self-test`, real `gcc -std=c99 -c -Wall -Wextra` 0 warnings, linked C99 runtime harnesses, all 3 Lua counterexamples resolved/qualified, `414/414` Ready C99 `.o` compile, `578/578` Win & `472/472` WSL2 tests, 0 regressions). |
| **R4.18.15 · Stack objects** — [Published](docs/59-r41815.md) | Fixed-offset interval Memory SSA (`stack_ssa.rs`, `Report.stack_memory`), per-object escape lattice (`Op::{StackAddr, StoreImm64, StackLoadBarrier}`), `MemoryPhi` joins & `PartialOverlap` barriers, C99/`revium.view/1`/CLI/Desktop `Objects` tab (`ANALYSIS_VERSION = 23`), plus repeat 72-attempt pilot ranking losses (`K3` pagination #1 at `66.7%`). | Verified `10/10` (`40/40` `--self-test`, linked C99 harnesses, live MCP), `598/598` Win & `491/491` WSL2 tests, scoped Lua+minigzip `406 → 421` (`+15/0` lost, `429/429` C99 `.o`), 72-attempt pilot `32/36` CLI & `31/36` MCP (`0` confident errors). |
| **[R4.18.16 · Performance, desktop and agent experience](#r41816--performance-desktop-and-agent-experience)** — [Published](docs/60-r41816.md) | **16A:** Shared outer caches (`stack_ssa` Pass 1 short-circuit, `root_entries`, `BatchVerifyContext`), `lua_full` `5.5–6.0×` faster (`0/841` diffs), cold project verify `30.8×` faster. **16B:** Desktop `RouteIndex` (`0.234 ms/frame`) & cancel/resume fixes, compact `revium.summary/1` + MCP `describe_view.summary` (`K3` in `3` calls / `6,704 B`), exact VA/ID lookup, 3-digest distinction, PE32+ DLL names, clean-room `RangeIndex` & `lookup`. | Verified `10/10` (`40/40` `--self-test`, `--full-corpus`), `626/626` Win & `505/505` WSL2 tests, `0/841` diffs, `0` prior regressions; `macos-arm64` untested & optional 72-attempt pilot deferred. |
| **[R4.18.17 · LLIL and instruction semantics](#llil-and-trace)** | Share effects between LLIL and Trace one instruction family at a time. | Verify effects independently on both formats before removing duplicated rules. |
| **[R4.18.18 · Interprocedural analysis and ABI recovery](#calls-and-abi-recovery)** | Follow arguments, returns and writes through direct, indirect and recursive calls. | Verify summaries against direct analysis and independent behavior checks. Preserve ambiguity on contrary cases. |
| **[R4.18.19 · Memory SSA and alias analysis](#memory-ssa-and-alias-analysis)** | Refine frame merges, stack aliases, globals and loop-carried state. | Recover verified definitions and invalidate affected facts on every possible interfering path. |
| **[R4.18.20 · Value ranges and control flow](#value-ranges-and-control-flow-recovery)** | Bound values before recovering branch targets, switches, loops and shared blocks. | Validate ranges and graph edges independently. Preserve unresolved paths and ambiguous ownership. |
| **[R4.18.21 · Incremental and iterative analysis](#iterative-analysis)** | Update only facts that depend on changed evidence. | Match a clean analysis across traversal orders, edits and cache states within bounded iterations. |
| **[R4.18.22 · Regional and whole-function reconstruction](#regional-decompilation)** | Explain a selected effect in a large Partial function, then combine compatible regions. | Require independent evidence for local answers and separate checks for whole-function completion and behavior. |
| **[R4.18.23 · Output quality and final optimization](#pseudocode-and-c99-quality)** | Improve naming, types, pseudocode and C99, then reduce remaining time and memory costs. | Check behavior, readability, diagnostics, source links and resource use. Report all eight [development targets](#targets-before-r5). |

**One delivery cycle per milestone.** Agree on the shared interfaces and freeze the baseline, blind controls and scoring rules before implementation. Keep the [open-source review](docs/32-open-source-reuse.md#before-each-feature), positive and negative cases, acceptance results and rollback path for each feature. Parallel work needs independent file ownership and agreed interfaces. Run an independent [adversarial review](CODEX.md#standard-4-phase-milestone-workflow) of the integrated changes for failure cases and regressions. Close the milestone only after every part passes its own checks and the combined result passes review.

**Measurement discipline.** Repeat the [full reference protocol](evaluation/bench/README.md) after each engine change. Pair the 822 scoped functions by image and VA and check batch parity separately on all 841 entries. Stratify by image and symbol size. For large functions, record first and secondary blockers, gains and losses. Report errors, timeouts, unresolved calls and lost links even when totals improve. Check [independent semantics](#independent-semantic-validation), cold and warm replay, timing, peak memory and consistency across affected CLI, desktop and MCP views. A cleared stop counts as a whole-function gain only if the function becomes Ready. Keep warm navigation p95 within 75 ms and cancellation acknowledgement within 100 ms as pilot targets.

**Before R5.** Review the [development targets](#targets-before-r5), external SDK author trial, cross-host replays and release controls. Check the desktop and MCP limits for chunked projects above 64 MiB before advertising large-file parity.

#### R4.18.16 — Performance, desktop and agent experience

16A and 16B are checkpoints within one milestone. Freeze the 16A timings and verified results before changing navigation or evidence retrieval in 16B. Repeat the paired checks on the integrated build so engine and client costs remain distinguishable.

##### R4.18.16A — Analysis performance

**First task.** Reproduce the Windows slowdown with the pinned [R4.18.14](docs/58-r41814.md) and [R4.18.15](docs/59-r41815.md) executables and [GCC 15.2 images](docs/53-architecture-review.md#reproduction-and-limits). Sort the [scoped entries](evaluation/reviews/r41811-function-scope.tsv) by VA within each image. Select every sixteenth Lua entry starting at index zero and all scoped minigzip entries. Pass the same explicit addresses to `decompile-all --starts ... --json --partial`. Time the complete client request including output.

| Development sample | R4.18.14 median | R4.18.15 median |
|---|---:|---:|
| Lua, 43 functions | 2.034 s | 7.082 s |
| minigzip, 136 functions | 0.564 s | 1.068 s |

These observations use four runs per version with alternating order. Other compilation activity overlapped part of the sample. Repeat on a quiet host, then check both full images. Record the build, machine, cache state, variance, memory and time to the first usable result. Separate worker startup, analysis, verification, serialization and client costs.

Profile `compute_pure_call_inputs`, per-target `SummaryStore` construction, Memory SSA iterations and source replay. Treat repeated summary work as a hypothesis. Compare shared and isolated analysis, cold project import and warm reopen. Accept a speedup only when it repeats and preserves the 841-entry comparison by image and VA, including failures, evidence, invalidation and cancellation. Retain independent source verification.

**Repeated analysis.** Use LLVM's [pass manager analysis model](https://github.com/llvm/llvm-project/blob/a71ad242381024b422620c5c14473050b785d049/llvm/docs/NewPassManager.md?plain=1#L182-L237) to check whether a per-function request repeats an image-wide scan. Count summary builds, facts read and bytes verified as the batch grows. If reuse helps, change one input or analysis setting and prove that stale results cannot survive. Compare against fresh isolated runs before carrying the timings into 16B.

##### R4.18.16B — Navigation and evidence

- **Desktop.** Index visible graph routes and compare with a full scan including crossing routes. Measure frame time and navigation under load. Exercise cancellation and resumption without losing selection, history, draft edits or snapshot identity.
- **CLI and MCP.** Present a compact read-only summary for the selected function with distinct analysis stops, assumptions and direct links to instructions and file spans. Support exact VA and record ID lookup alongside text search. Distinguish the image digest from the view and snapshot IDs. Preserve PE import module names and grant boundaries. Mark truncated results and verify that each citation reopens the intended bytes in the same snapshot.
- **Rizin navigation comparison.** Review [block lookup](https://github.com/rizinorg/rizin/blob/0fd23b76efce24597c5ff3df7b4463b6d2847e95/librz/arch/block.c#L87-L122), [incoming and outgoing references](https://github.com/rizinorg/rizin/blob/0fd23b76efce24597c5ff3df7b4463b6d2847e95/librz/arch/xrefs.c#L177-L209) and [function JSON](https://github.com/rizinorg/rizin/blob/0fd23b76efce24597c5ff3df7b4463b6d2847e95/librz/core/cmd/cmd_analysis.c#L3988-L4007). Extend Revium's [range index](crates/revium-analysis/src/functions/intervals.rs) only if needed. Distinguish exact entry, containing functions and reference direction. Compare overlapping ranges, duplicate owners and end boundaries with a full scan. On K3, record query count, bytes returned and citation accuracy.
- **Checks.** On the [K3 development task](evaluation/r41812/pilot_questions.json), reach the ABI diagnostic at `0x404760` for root `0x4046c0` and reopen its instruction without paging through unrelated records. The [R4.18.15 pilot](evaluation/r41815/pilot_results.json) timed out on all six K3 attempts. Even excluding K3, MCP calls per verified answer rose from 9.7 to 25.4 between R4.18.12 and R4.18.15. Check the other tasks too. Measure persistent sessions separately from repeated process startup. Keep scripted replay separate from agent scores.

#### Iterative analysis

**What shipped.** The [R4.18.6 study](docs/47-r4186.md#companion-research-slot--iterative-analysis) measured 57–76% more cold wall time for feedback on 12 small synthetic controls. [R4.18.8](docs/49-r4188.md) narrowed the change to verified summaries and bounded origin propagation in type recovery. [R4.18.11](docs/52-r41811.md) added shared summaries for batch analysis. Keep the batch equivalence check independent of new feedback.

**R4.18.21 · Incremental and iterative analysis.** Start with one verified callee effect that can refine an existing caller argument. Record dependencies among LLIL effects, register SSA, Memory SSA, value ranges, reachable edges, call summaries, recovered types and storage. When evidence changes, revisit only affected facts using a bounded worklist. Preserve analyst decisions and their provenance. A type hint alone cannot establish arity or a return value. Conflicts and exhausted budgets leave affected claims unknown.

**Ghidra scheduling reference.** Review [pass ordering and repeated groups](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Features/Decompiler/src/decompile/cpp/coreaction.cc#L5835-L5884) and [bounded restarts](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Features/Decompiler/src/decompile/cpp/action.cc#L553-L582). Use them to choose which producer and consumer to revisit first. Keep Revium's dependency tracking, invalidation and cache keys. Compare a single changed callee with a recursive group that exhausts its budget. Record the work avoided and any facts that remain unresolved.

**Selective invalidation.** Compare LLVM's [transitive invalidation](https://github.com/llvm/llvm-project/blob/a71ad242381024b422620c5c14473050b785d049/llvm/docs/NewPassManager.md?plain=1#L339-L391) with angr's [memoized dependency traversal](https://github.com/angr/angr/blob/e4b092d92c5181d3393f85340e8149f77e718842/angr/analyses/reaching_definitions/dep_graph.py#L81-L134). Track which definitions and callers consume each summary. Change one callee shared by two callers while leaving an unrelated function untouched. Check both callers against a clean run and verify that reused evidence belongs to the current analysis inputs.

Compare feedback on and off. Remove a summary, introduce a possible alias, change a branch bound and clobber a register in separate controls. Require invalidation of dependent conclusions, no changes on a stable pass, and agreement with a fresh run across traversal orders, analyst edits and cold and warm caches. Report facts revisited, iterations, recovered and lost links, time and peak memory. Expand only after verified gains justify the measured cost on the development sweep.

#### Pseudocode and C99 quality

**R4.18.23 · Review the reconstruction.** Improve variable names, recovered types, expression layout and control flow. Eliminate redundant temporaries only when evaluation order, widths, side effects and source links survive. Keep analyst names and types reversible across reanalysis. Let reviewers switch from a simplified expression to its original SSA and byte spans. Keep inferred prototypes, uncertain returns and synthetic declarations visible.

**Ghidra output reference.** Compare [extension simplification](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Features/Decompiler/src/decompile/cpp/ruleaction.cc#L5024-L5085) with [cast rendering](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Features/Decompiler/src/decompile/cpp/printc.cc#L805-L829). Keep semantic rewrites separate from display choices. Test a redundant extension against a truncation that loses nonzero high bits. Verify the original SSA, evidence links and emitted C99 behavior even when the printed expressions look equivalent.

**Optimization and naming.** Review LLVM's [InstCombine rules for guarded division](https://github.com/llvm/llvm-project/blob/a71ad242381024b422620c5c14473050b785d049/llvm/lib/Transforms/InstCombine/InstCombineSelect.cpp#L466-L491) and angr's [variable recovery and naming stages](https://github.com/angr/angr/blob/e4b092d92c5181d3393f85340e8149f77e718842/angr/analyses/decompiler/clinic.py#L1462-L1514). Test a divisor that can be zero on the skipped path. Reject a rewrite that makes division unconditional. Label inferred names and field types separately from analyst choices. Check overlapping storage and verify that renaming changes no machine effect or source link.

All 429 Ready outputs in the 841-entry R4.18.15 sweep compiled to C99 objects. The Windows replay with `gcc -std=c99 -c -Wall -Wextra` flagged 19 outputs, including 18 with built-in declaration mismatches and one with an unused parameter. Resolve the causes and preserve the warnings as regression cases. Independently test arguments, return values, call order and writes on owned harnesses. Score compilation, behavioral agreement, type recovery and blinded readability separately.

**Final optimization and handoff.** Profile the integrated engine and clients against the [16A measurements](#r41816a--analysis-performance) and the immediate predecessor on matched inputs. Remove repeated work and reduce peak memory where the profile justifies it. Recheck cancellation, first useful output, cold and warm latency, batch parity, behavior and navigation in CLI, desktop and MCP. Report the contribution of each optimization separately from presentation changes.

**Port review.** List each adopted, rejected or deferred candidate with its measured effect and source record. Verify adopted ports on a clean host without the research tree. Confirm that Rizin comparisons led only to independent implementations. Recheck attribution, license files and relevant notices in deliverables before distribution. Carry open issues into the R5 scope decision.

Record the [eight pre-R5 targets](#targets-before-r5), remaining blockers and regressions against R4.18.15. Mark agent targets as unmeasured unless a repeat pilot was explicitly approved and run on this candidate. Hand the measured build and its limitations to [R4.19](#r419--real-world-validation) without using the unseen inputs for development.

#### DecBench baseline

Once the R4 milestones are complete (before R5, per user decision on 24 December 2026), freeze the Revium build, authorized dataset, scorer revision, time limits and failure normalization settings. Run [DecBench](docs/44-r4184.md#competitive-context) locally once before packaging R5. Record the exact commands and per-case outcomes in the evaluation report. Keep the R5.5 unseen set sealed.

Report unoptimized, optimized and inlined cases separately. For each group, show the total, eligible C outputs, unsupported cases, failures and timeouts. Report control flow, type and recompiled byte matches alongside Union with their denominators. If no output qualifies, document the blocker and mark the score unavailable. Compare with Kuna only under matching inputs and scoring settings. Keep this baseline local with no leaderboard submission.

#### Batch analysis

[R4.18.11](docs/52-r41811.md) shipped `revium program.elf decompile-all --json` with explicit starts or discovery. The GCC 15.2 run matched 841 isolated entries across order, sharing and cache modes. Continue to compare the same inputs and settings by image and VA, including errors, timeouts, cancellations and source links. Keep type feedback separate. The historical GCC 13.3 set still requires its own 840-entry replay.

Profile cold project validation independently from raw analysis and warm hits. Keep source verification on every admitted result. Measure time to the first **consumable** result at the client as well as the internal completion timestamp. The batch JSON envelope is written after entry collection.

### R4.19 — Real-world validation

Freeze a new set of permitted programs, selection rules, reference answers and resource limits before the first run. Include ELF64 and PE32+ builds across optimization levels. Seek GCC, Clang, MSVC and Rust builds and document unavailable combinations. Exclude all development inputs, pilot tasks and the separate unseen R5.5 set.

**Exit evidence.** Preserve the first run before tuning. Report function discovery precision and recall, verified behavior, linked output, partial and unscored cases, timeouts, latency and peak memory by input family. Exercise the same tasks through the CLI and desktop, including source navigation, annotation and reopening. Recheck provider and MCP projections. Document remaining blockers. Compare the first run with the [development targets](#targets-before-r5) by task and failure cause, keeping the populations separate. Recommend a supported R5 scope or further engine work. After R4.19, run the [local DecBench baseline](#decbench-baseline) before packaging.

### Targets before R5

**R4.18.15 baseline · 26 December 2026.** Use these eight targets for the pre-R5 decision. Score coverage on the fixed [822 sized GCC 15.2 functions](evaluation/reviews/r41811-function-scope.tsv) using the [pinned stripped images](docs/53-architecture-review.md#reproduction-and-limits). Match image and entry VA. Use the audit for membership and sizes, then recompute statuses for each candidate. The [841 discovered entries](docs/59-r41815.md) remain a separate batch comparison.

| Measure | R4.18.15 baseline | Target before R5 | Threshold on this set |
|---|---:|---:|---:|
| Ready functions | 421/822 (51.2%) | ≥70% | 576/822 |
| Ready functions over 256 bytes | 32/224 (14.3%) | ≥40% | 90/224 |
| Ready functions over 512 bytes | 2/94 (2.1%) | ≥25% | 24/94 |
| Share of symbol bytes in Ready functions | 47,070/240,088 (19.6%) | ≥40% | 96,036/240,088 bytes |
| Verified CLI agent answers | 32/36 (88.9%) | ≥95% | 35/36 |
| Verified MCP agent answers | 31/36 (86.1%) | ≥95% | 35/36 |
| MCP tool calls per verified answer | 946/31 (30.5) | ≤12 | ≤420 calls for 35 successes or ≤432 for 36 |
| Known incorrect results presented as verified | 0 observed on checked controls | 0 | Zero tolerated |

**Coverage.** Compare unrounded ratios. Keep missing, failed and timed-out functions in the denominator. Size groups overlap. Weight each Ready function by its full symbol size and divide by the sum of all selected symbol sizes. Report the over-1,024-byte group separately (0/35 at baseline). Ready describes structural completion. Report unverified calls, lost evidence, verified regional effects and behavior separately. Never raise coverage by weakening an uncertainty barrier.

**Agents.** Use the [frozen 12-question protocol](evaluation/r41812/pilot_design.md) and [R4.18.15 ledger](evaluation/r41815/pilot_results.json). Score CLI and MCP independently, with three repetitions per question and a 120-second cap. A success needs a correct conclusion or required uncertainty plus reproducible citations. Include all attempts, including K3, failures, abstentions and timeouts. Divide all MCP tool calls by verified MCP successes. With no successes the cost target is unmet. Report confident errors, latency and missing token data separately.

**Review.** A repeat pilot is optional and needs [explicit user approval](CODEX.md#collaboration-guardrails). If it has not run on the candidate, mark those targets unmeasured and retain the dated baseline. Do not substitute scripted checks. Record each miss, its user impact and the corrective work or narrower scope proposed. Known wrong results presented as verified [block the affected release](#stop-and-correction-rules). Keep the first unseen R4.19 results, local DecBench run and R5 host acceptance distinct. Meeting the development targets alone cannot establish release readiness or competitive superiority.

**Historical GCC 13.3 goals.** The following table applies only to the [original 840 entries](docs/45-full-comparison.md). The matching hash-pinned images are still needed for a replay. Keep these goals separate from the current 822-function targets and all release claims.

| Measurement | R4.18.3 baseline | First goal | Historical pre-R5 goal |
|---|---:|---:|---:|
| Linked outputs across all reference starts | 319/840 (38.0%) | ≥50% | ≥70% |
| Linked outputs over 256 bytes | 15/212 (7.1%) | ≥20% | ≥45% |
| Historical linked sample | 47/64 | ≥53/64 | ≥58/64 |
| Discovery on these two images | 840/840, four unknown extras | Retain | Retain |
| Known wrong results presented as verified | 0 observed on checked controls | 0 | 0 |

Retain the [bridge](docs/42-r418-bridge.md) and both frozen compiler collections. The [R4.18.10 replay](docs/51-r41810.md) recorded 46/48 correct SSA rows and 36/48 correct printed rows, with two unsupported cases and ten further printed rows unscored. Preserve individual verified rows. Report new behavior checks, readability and unseen results independently.

### R5 — Package the validated subset

Use the [pre-R5 review](#targets-before-r5), [R4.19 evidence](#r419--real-world-validation) and [local DecBench results](#decbench-baseline) to select the validated subset. Return unsupported core tasks to engine work before advertising them. The public preview requires all prior gates and operation with all optional modules disabled. Complete clean-install, privacy, migration and [host isolation](docs/06-security.md) checks on every advertised target. Publish precise combinations of host, input, architecture and analysis capability.

### R5.5 — Competitive benchmarking

**Planned after the R5 preview and before R6.** Where can an analyst reach a correct, independently verifiable answer faster with Revium? Use the [evaluation protocol](docs/07-evaluation.md#controls-and-fairness) to compare the packaged preview with working installations. Keep native, assisted and version-comparison results separate.

| Track | Comparators and tasks | Measures |
| --- | --- | --- |
| Native analysis | Ghidra, Kuna and Rizin, plus IDA Pro and Binary Ninja where licensing permits. Locate functions, reconstruct a calculation and check it against the bytes. | Function precision and recall, semantic correctness, unsupported coverage, independently rated pseudocode readability |
| Performance and desktop | Open the same small and large programs, navigate to a caller, annotate, reopen and repeat the task. Compare equivalent CLI or desktop workflows. | Time to first useful result and analysis completion, CPU time, peak memory across processes, p95 navigation latency and time to a verified answer |
| MCP-only agents | Revium MCP, Ghidra with ReVa and compatible REA configurations. Pin the exact [REA project](docs/01-strategy.md) and backend. | Verified answers, confident errors, citations, verification time, calls, tokens and cost per success including failures |
| CLI and project files | Revium CLI and Kuna's [documented project export](https://github.com/Noelo-Lab/kuna#cli), plus Ghidra headless where equivalent access is possible. | Same task outcomes and budgets. Include import, export, file reads, search and review. Report parity limits and keep this track separate from MCP. |
| Version comparison | When the optional module is ready, use [C01–C10](docs/12-comparison.md) with Ghidra Version Tracking and applicable ReVa workflows. | Match precision, incorrect transfers, review effort and time saved across builds |

**External calibration.** Include a pinned [Kuna](https://github.com/Noelo-Lab/kuna) CLI comparison on matching authorized inputs. Repeat the [post-R4 DecBench baseline](#decbench-baseline) under matched conditions. Record any protocol changes as a separate series. Do not equate a Union score with Revium linked output or an analyst task. Keep the engine independent. No upload or external submission is part of this plan.

**Primary MCP measure.** Keep the [matched MCP-only protocol](docs/07-evaluation.md#mcp-only-agent-trials). Divide independently verified correct answers with valid evidence by all scheduled attempts, including timeouts, failures and abstentions. Use the same agent, files and host with only the declared MCP tools. List unavailable integrations separately. Apply the same success definition to the separate CLI track under its own access policy. Report both tracks without pooling them.

**Other outcomes.** Publish every track alongside the primary outcome. Include measured regressions, setup effort, responsiveness, model cost, human verification effort and rates of confidently wrong answers. Keep native engine measurements visible when a bridge fails or a model compensates for missing analysis.

**Before running.** Install and verify the selected tools and their MCP integrations from official distributions on matched test hosts, subject to license availability. Freeze the tasks, reference answers, practical improvement thresholds and allowed accuracy trade-offs. Reserve unseen, redistributable programs alongside the known regression sets. Pin tool versions, plugins, hardware, operating system, input hashes, symbol availability, cache state and time limits. For assisted runs also match the model, reasoning settings, prompts and token budget. Record any difference that prevents a direct comparison.

**Evidence and claims.** Repeat runs, vary tool order and use experienced analysts for human tasks. Report sample sizes, uncertainty, failures, timeouts and unavailable comparisons. Test Rust-related performance hypotheses directly. A difference between two complete products cannot establish that language choice caused it.

**Exit to R6.** Release the benchmark scripts, permitted fixtures or build recipes, sanitized measurements and a results page under the applicable licenses. Link a concise comparison table from the README. Require an independent rerun before claiming an advantage and name the task, versions and conditions in each claim. Include losses and inconclusive findings. Rank R6 priorities by the impact of observed gaps. No overall win is required to complete R5.5.

### R6 engine priorities

Use the R5.5 results to prioritize the next expansion. Keep one experiment active at a time. R4 now owns the first extensions to shared LLIL rules, verified call effects, stack and global Memory SSA, value ranges, control-flow recovery, selective reanalysis, regional and whole-function reconstruction, output quality and optimization. Revisit their limits using measured failures.

- Evaluate AArch64 and Mach-O independently, with separate corpora and explicit coverage for each architecture and format.
- Extend alias analysis to heap objects and broader cross-function lifetimes. Validate allocation identity, escapes, invalidation and cost before widening scope.
- Rank richer debug and type information and additional providers against analyst and agent task failures. Preserve the independent offline Rust engine.

## Modules with independent schedules

| Track | Earliest dependency | Deliverable and decision |
|---|---|---|
| V · Version comparison | R2 snapshots and annotations | V1 pairs and explains candidates. V2 adds claim checks and reversible transfer. V3 adds optional desktop and MCP surfaces. Use [C01–C10 and module gates](docs/12-comparison.md) |
| I · Interoperability | R2 scoped records | Trial data-only symbol and comment exchange with explicit conversion losses. Preserve the original project and native workflow |
| D · Runtime context | R3 address and provenance contracts | First evaluate offline profiles from owned programs. A future debugging workspace needs a distinct lifecycle, consent model, threat review and host tests |
| F · Additional domains | R4 provider conformance | Trial managed-code metadata, additional containers or embedded targets according to recurring tasks. Promote maintained providers individually |

With one developer these are scheduling options. Start V1 at the first available module slot after R2 and publish its cost separately if it enters the preview window. Preserve the module's roadmap even if its release comes later. A missed module target cannot block a core release unless it exposes a shared defect.

## Stop and correction rules

- Lost history, unauthorized disclosure, corrupted input mappings or known incorrect results presented as verified block the affected release.
- On performance misses profile a realistic task before adding architectural complexity. Keep fast navigation available while expensive passes run.
- If users struggle on one input, prioritize the failing step. If version matching performs poorly, revise the matcher or limit its scope. Neither outcome turns the core into a wrapper for another tool.
- Maintain one active implementation milestone and one bounded research question. Update the [state](STATE.md) with results, uncertainty and remaining gates.
