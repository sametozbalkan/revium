# Revium roadmap

**Design baseline — 13 December 2026. Implementation authorized after R0.** This is a plan for one developer assisted by agents. The critical path is independent program comprehension on a single input. A version comparison, external analyzer or model must never be a prerequisite.

## Where we are

**26 December 2026 · [R4.18.15](docs/59-r41815.md) completed locally on `r4.18.15` (unpushed; [R4.18.14](docs/58-r41814.md) latest on `origin/prod`). R4.18.16 is next.** The next decision is whether an analyst or an agent can explain the selected function, cite the instructions and identify exactly what remains uncertain. Keep one independent Rust engine for x86-64 ELF64 and PE32+. A saved conclusion must be reviewable offline with AI, MCP and plugins disabled.

The [architecture review](docs/53-architecture-review.md) measured **414 Ready and 427 Partial across 841 discovered entries**. On the **822** sized non-CRT, non-cold reference functions, only **29/224** above 256 bytes and **2/94** above 512 bytes were Ready. **311/406** Ready functions used at least one unverified internal ABI call. Eight partial listings omitted every modeled step of the requested function. These are different quality problems with separate acceptance tests.

| Order | Decision and deliverable | Exit evidence |
|---|---|---|
| Now · development baseline | Freeze [12 analyst questions](docs/53-architecture-review.md#agent-trials) and separate CLI and MCP runs against R4.18.11. Keep the R4.19 and R5.5 sets sealed. | Independent answer keys and permitted evidence, budgets, raw failures and a reproducible baseline. |
| 1 · R4.18.12 | Start graph work with the selected function. Put its entry, relevant effects and analysis stops before callee context in all partial listings. | The root survives truncation, all previous Ready flows survive, and the same evidence opens through CLI, desktop and MCP. |
| 2 · R4.18.13 | Implement worker isolation and recovery. Use the research slot to [classify LLIL and Trace differences](#llil-and-trace). | Verify limits and denied access by host. Freeze independent instruction controls before changing semantics. |
| 3 · R4.18.14 | **A.** Pilot shared LLIL semantics for scalar double stores. **B.** Separate machine effects, ABI assumptions and source signatures in calls and C99. | Decide whether to migrate the first instruction family. Resolve or explicitly qualify the three Lua counterexamples on independently checked evidence. |
| 4 · R4.18.15 | Pilot [Memory SSA and alias analysis](#memory-ssa-and-alias-analysis) for fixed stack objects. Repeat the agent pilot and rank losses by cause. | Preserve alias and lifetime barriers. Require a measured gain on independent effects or verified tasks to retain the change. |
| 5 · R4.18.16 | Finish desktop graph performance and review the agent workflow. Use the research slot for [regional decompilation](#regional-decompilation). | Measure navigation, cancellation and resumption under load. Score explanations of partial functions separately. |
| 6 · [R4.19](#r419--real-world-validation) and [DecBench](#decbench-baseline) | Archive the first unseen run, then run DecBench locally after R4 and before R5. | State exactly which combinations are ready to package. |
| 7 · [R5](#r5--package-the-validated-subset) and [R5.5](#r55--competitive-benchmarking) | Package the supported subset and compare matched analyst and agent tasks. | Report verified answers, errors, evidence, time and cost separately for each workflow. |

Keep one implementation milestone active and one bounded research question. Repeat the pilot on known inputs as a development check. Preserve the [historical GCC 13.3 comparison](docs/45-full-comparison.md) as a separate series. The missing hash-pinned binaries still prevent a matched update. See [STATE.md](STATE.md) for the handoff.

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
| R4.18.14–R4.18.16 · [Native Rust engine](#native-rust-engine) and [desktop](#foundation-work) | In progress (R4.18.14 [Published](docs/58-r41814.md), R4.18.15 [Local complete](docs/59-r41815.md)) | Adopted shared LLIL `movsd` store pilot and call/C99 assumption separation (R4.18.14), fixed-offset Stack Memory SSA pilot (R4.18.15); next: interactive graph & review (R4.18.16) | Independent behavior controls (`10/10`, `40/40` `--self-test`, `+15/0` lost Lua+minigzip, 0 unintended regressions) and optional approval-gated agent trials |
| R4.19 · Real-world validation | Planned | Evaluate previously unseen programs and review readiness for R5 | Publish separate regression and first-run results with documented gaps |
| R5 · Independent public preview | 7–12 weeks | Integrated desktop, packaged builds, recovery, accessible navigation and published coverage | E5. P10 plus all earlier gates, clean-machine trial and reviewed release controls |
| R5.5 · Competitive benchmarking | Planned after R5 | Compare the packaged preview with established tools on matched analyst tasks | Reproducible results by task, independently checked claims and a ranked list of gaps for R6 |
| R6 · [Broaden the engine](#r6-engine-priorities) | Re-estimate after R5.5 | Extend shared instruction semantics, Memory SSA, selective feedback and regional output. Evaluate AArch64, Mach-O, debug information and providers separately. | One new axis at a time with its own declared coverage, owner, corpus and regressions |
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

Build the analysis engine from scratch in safe Rust with `unsafe_code = "forbid"`. Keep Rust libraries such as `object` for file access and `iced-x86` for decoding. Revium owns instruction semantics, data flow, type recovery and decompilation. Keep Ghidra, Kuna and SLEIGH outside the product as optional offline comparisons. Follow the [reuse review](CODEX.md#open-source-research-before-every-feature) for each feature.

**Target pipeline.** Link decoded instructions to verified input bytes (`Span`) and control-flow edges. Express machine effects once in low-level intermediate language (LLIL). Build register SSA and Memory SSA over the graph. Refine values, types and call summaries through [selective reanalysis](#iterative-analysis). Structure a high-level representation for pseudocode and C99. CLI, desktop and MCP must expose the same evidence and uncertainties. Preserve access to the underlying instructions and SSA.

### LLIL and Trace

**R4.18.13 · Measure before migration.** Keep product semantics unchanged during worker isolation. In the research slot, compare [Trace](crates/revium-analysis/src/semantics/mod.rs) with [LLIL](crates/revium-analysis/src/semantics/llil/lift.rs). Classify missing rules, differences in available context and deliberate stops separately. A Trace can stop where LLIL continues with unknown effects. Check which downstream conclusions remain justified.

The Windows R4.18.11 replay used the [pinned inputs](docs/53-architecture-review.md#reproduction-and-limits) and 406 Ready roots in the [development audit](evaluation/reviews/r41811-function-scope.tsv). Compare `explain --local` raw steps with `calls --summaries` LLIL operations using `--start VA --json`. Restrict both to root-owned instructions. Match by image, root, instruction VA, file offset and length.

| Observation | Instruction spans | Distinct roots |
|---|---:|---:|
| Matched in both views | 11,170 | 406 |
| Trace concrete, LLIL opaque | 142 | 68 |
| Trace opaque, LLIL concrete | 394 | 167 |
| Present only in LLIL | 1,239 | 165 |
| Present only in Trace | 0 | 0 |

Count spans once per root. A concrete entry here means the recorded variant is different from `Opaque` (Trace) or `OpaqueEffect` (LLIL). The two disagreement rows are subsets of the matched row and overlap on 26 roots. Establish correctness independently, including when both views agree.

**R4.18.14 A · One shared rule.** Start with the scalar double store form of `movsd`. In `lua_pushnumber` (root `0x404210`), the store at `0x404220` appears as `FloatFieldStore` in Trace and `OpaqueEffect(Unsupported)` in LLIL. Compare a candidate LLIL effect and its `Trace`/`Step` projection alongside the existing path. Check destination address, eight-byte width, source bits, unaffected state and byte attribution. Include loads, register forms, different widths and uncertain addresses as controls.

Retire duplicate lifting for this form only after the [independent checks](#independent-semantic-validation) pass on ELF64 and PE32+, all changed conclusions are explained and existing verified facts and conservative stops are preserved. If a check fails, record the discrepancy and retain the existing rule. Proceed to **R4.18.14 B** on the accepted path. Review [calls and C99](docs/53-architecture-review.md#a-c99-file-can-hide-assumptions) without waiting for every instruction family to migrate. The long-term role of Trace is to present LLIL effects with local context.

### Independent semantic validation

Start in R4.18.13. Freeze expected results and contrary cases on owned fixtures before changing a rule. Compare new instruction effects with independently established state transitions. Reuse the [offline differential controls](docs/36-r4156.md) where they cover the operation. For optimizations, compare observable behavior before and after the transformation. Cover partial register writes, widths, defined flags, control flow, call clobbers and ordered memory effects. Preserve unknowns where evidence is insufficient.

Score machine effects, SSA, printed output, C99 compilation and behavior separately. Check source links and reject tampered evidence. Repeat cold, warm and fresh analysis. When analysis contracts change, bump `ANALYSIS_VERSION`, invalidate incompatible cached results and verify that saved projects retain analyst decisions without reusing stale conclusions.

### Memory SSA and alias analysis

**R4.18.15 · Fixed stack objects.** Start with known offsets, widths and lifetimes. Version writes, link reads to reaching definitions and merge versions at control-flow joins. Test loops and overlapping ranges. An escape, unknown index or call must invalidate affected facts unless independence is proven. Require a verified improvement over the existing stack model with no new false claims before expanding scope.

### Regional decompilation

**R4.18.16 · Research only.** Use [paired tasks](docs/53-architecture-review.md#research-question-for-large-functions) to follow one store across basic blocks in a Partial function. Show the definitions and conditions required for that effect. Withhold the conclusion if a missing path, definition or possible write could change it. Preserve `Flow::Partial` and existing `--c-valid` restrictions. Score verified effects, abstentions, confident errors, evidence links and reviewer time separately from whole-function success.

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
| **R4.18.15 · Stack objects** — [Local complete](docs/59-r41815.md) | Fixed-offset interval Memory SSA (`stack_ssa.rs`, `Report.stack_memory`), per-object escape lattice (`Op::{StackAddr, StoreImm64, StackLoadBarrier}`), `MemoryPhi` joins & `PartialOverlap` barriers, C99/`revium.view/1`/CLI/Desktop `Objects` tab (`ANALYSIS_VERSION = 23`), plus repeat 72-attempt pilot ranking losses (`K3` pagination #1 at `66.7%`). | Verified `10/10` (`40/40` `--self-test`, linked C99 harnesses, live MCP), `598/598` Win & `491/491` WSL2 tests, scoped Lua+minigzip `406 → 421` (`+15/0` lost, `429/429` C99 `.o`), 72-attempt pilot `32/36` CLI & `31/36` MCP (`0` confident errors). |
| **R4.18.16 · Interactive graph and review** (remainder of the original R4.18.12) | Index visible routes, keep navigation usable during background work, and allow cancellation and resumption. Add compact read-only MCP function summary + VA/ID filtering targeting `K3` losses. Reopen a cited answer at its evidence. Study [regional decompilation](#regional-decompilation) separately. | Compare with a full scan including crossing routes. Measure frame time and visible latency. Preserve selection, history, unsaved edits and snapshot identity. Repeat the agent trial **only if explicitly approved by the user** ([CODEX.md](CODEX.md#collaboration-guardrails)). |
| **After R4 · [DecBench baseline](#decbench-baseline)** | Run the first local evaluation after R4.19 and before R5 packaging. | Save reproducible scores and failures by optimization group (`-O0`, `-O2`, inlined). Keep the development sweep separate. |

**Measurement discipline.** Repeat the [full reference protocol](evaluation/bench/README.md) after each engine change. Stratify by image and symbol size. Report errors, timeouts, unresolved calls and lost links even when totals improve. Diagnostic stop reasons suggest experiments. Removing one stop does not guarantee an entire function will close. Keep warm navigation p95 within 75 ms and cancellation acknowledgement within 100 ms as pilot targets.

**Before R5.** Start the [development agent pilot](docs/53-architecture-review.md#agent-trials) against R4.18.11 and repeat on candidate builds. Keep the R5.5 tasks sealed. Preserve the external SDK author trial, cross-host replays and all release controls. Check the desktop and MCP limits for chunked projects above 64 MiB before advertising large-file parity.

**Research during R4.18.16.** Compare [explanations across blocks](#regional-decompilation) with the current partial listing. The study adds no R4.19 release dependency.

#### Iterative analysis

**What shipped.** The [R4.18.6 study](docs/47-r4186.md#companion-research-slot--iterative-analysis) measured 57–76% more cold wall time for feedback on 12 small synthetic controls. [R4.18.8](docs/49-r4188.md) narrowed the change to verified summaries and bounded origin propagation in type recovery. [R4.18.11](docs/52-r41811.md) added shared summaries for batch analysis. Keep the batch equivalence check independent of new feedback.

**R6 · Selective reanalysis.** Start with one verified callee effect that can refine an existing caller argument. Record dependencies among register and memory definitions, calls, types and storage. When evidence changes, revisit only affected facts using a bounded worklist. Preserve analyst decisions and their provenance. A type hint alone cannot establish arity or a return value. Conflicts and exhausted budgets leave affected claims unknown.

Compare feedback on and off. Remove a summary, introduce a possible alias and clobber a register in separate controls. Require invalidation of dependent conclusions, no changes on a stable pass, and agreement with a fresh run across traversal orders. Report facts revisited, iterations, recovered and lost links, time and peak memory. Expand only after verified gains justify the measured cost on the development sweep.

#### DecBench baseline

Once the R4 milestones are complete (before R5, per user decision on 24 December 2026), freeze the Revium build, authorized dataset, scorer revision, time limits and failure normalization settings. Run [DecBench](docs/44-r4184.md#competitive-context) locally once before packaging R5. Record the exact commands and per-case outcomes in the evaluation report. Keep the R5.5 unseen set sealed.

Report unoptimized, optimized and inlined cases separately. For each group, show the total, eligible C outputs, unsupported cases, failures and timeouts. Report control flow, type and recompiled byte matches alongside Union with their denominators. If no output qualifies, document the blocker and mark the score unavailable. Compare with Kuna only under matching inputs and scoring settings. Keep this baseline local with no leaderboard submission.

#### Batch analysis

[R4.18.11](docs/52-r41811.md) shipped `revium program.elf decompile-all --json` with explicit starts or discovery. The GCC 15.2 run matched 841 isolated entries across order, sharing and cache modes. Continue to compare the same inputs and settings by image and VA, including errors, timeouts, cancellations and source links. Keep type feedback separate. The historical GCC 13.3 set still requires its own 840-entry replay.

Profile cold project validation independently from raw analysis and warm hits. Keep source verification on every admitted result. Measure time to the first **consumable** result at the client as well as the internal completion timestamp. The batch JSON envelope is written after entry collection.

### R4.19 — Real-world validation

Freeze a new set of permitted programs, selection rules, reference answers and resource limits before the first run. Include ELF64 and PE32+ builds across optimization levels. Seek GCC, Clang, MSVC and Rust builds and document unavailable combinations. Exclude all development inputs, pilot tasks and the separate unseen R5.5 set.

**Exit evidence.** Preserve the first run before tuning. Report function discovery precision and recall, verified behavior, linked output, partial and unscored cases, timeouts, latency and peak memory by input family. Exercise the same tasks through the CLI and desktop, including source navigation, annotation and reopening. Recheck provider and MCP projections. Publish the remaining blockers and recommend a supported R5 scope or further engine work.

### Targets before R5

The [GCC 15.2 review](docs/53-architecture-review.md#development-measurements) is the current working baseline. Track Ready rates above 256, 512 and 1,024 bytes, the share of total symbol sizes in Ready functions, call assumptions, correctly explained partial effects and independently verified behavior. Reject gains that introduce unsupported certainty or break evidence links. A documented correction to an unsound conclusion must have its own regression case.

The following **historical development goals apply only to the original GCC 13.3 inputs**. Keep them separate from the current 822-function slice, all 841 discoveries, agent trials and release requirements.

| Measurement | R4.18.3 baseline | First goal | Before R5 |
|---|---:|---:|---:|
| Linked outputs across all reference starts | 319/840 (38.0%) | ≥50% | ≥70% |
| Linked outputs over 256 bytes | 15/212 (7.1%) | ≥20% | ≥45% |
| Historical linked sample | 47/64 | ≥53/64 | ≥58/64 |
| Discovery on these two images | 840/840, four unknown extras | Retain | Retain |
| Known wrong results presented as verified | 0 observed on checked controls | 0 | 0 |

Retain the [bridge](docs/42-r418-bridge.md) and both frozen compiler collections. The [R4.18.10 replay](docs/51-r41810.md) recorded 46/48 correct SSA rows and 36/48 correct printed rows, with two unsupported cases and ten further printed rows unscored. Preserve individual verified rows. Report new behavior checks, readability and unseen results independently.

### R5 — Package the validated subset

R5 packages the validated subset. The public preview requires all prior gates and operation with all optional modules disabled. Complete clean-install, privacy, migration and [host isolation](docs/06-security.md) checks on every advertised target. Publish precise combinations of host, input, architecture and analysis capability.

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

After R5.5, use measured losses to rank the next change within this dependency order. Keep one experiment active at a time.

1. Extend [shared LLIL effects](#llil-and-trace) one instruction family at a time. Retire each duplicate rule only after its own checks pass.
2. Extend [Memory SSA](#memory-ssa-and-alias-analysis) from stack objects to disjoint globals, then bounded heap objects and verified effects across calls. Validate lifetime, alias and escape assumptions at each step.
3. Introduce [selective iterative analysis](#iterative-analysis) for verified dependencies. Keep full reanalysis as the reference.
4. If the [regional study](#regional-decompilation) succeeds, structure verified regions in the high-level representation with explicit unknown boundaries. Recheck analyst and agent answers on unseen tasks.

Evaluate new architectures, formats, debug information and providers independently. Keep the R4.19 and R5.5 inputs sealed until their respective evaluations.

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
