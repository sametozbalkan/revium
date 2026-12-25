# Revium roadmap

**Design baseline — 13 December 2026. Implementation authorized after R0.** This is a plan for one developer assisted by agents. The critical path is independent program comprehension on a single input. A version comparison, external analyzer or model must never be a prerequisite.

## Where we are

**26 December 2026 · [R4.18.10](docs/51-r41810.md) complete on `r4.18.10` (verified on Windows & WSL2; `454/454` `gcc -std=c99 -c` Ready compilation); R4.18.11 next.** The immediate priority is a stronger independent Rust decompiler for x86-64 ELF64 and PE32+. The longer-term product is one offline workbench where analysts and agents can follow the same evidence, inspect uncertainty and preserve decisions. The native workflow must remain usable with MCP, extensions and AI disabled.

The [development tracker](evaluation/bench/README.md) separates **840/840** known starts discovered, **319/840** address-linked outputs, **47/64** linked historical selections and **32/32** verified C/C++ SSA controls (with all 48 C/C++/Rust controls replayed on Ubuntu/WSL2 at **46/48** SSA, `0` incorrect). Only **15/212** functions over 256 bytes produced linked output. Of all 319 linked results, 234 include an unverified internal ABI call. [R4.18.4](docs/44-r4184.md) adds production per-strategy `FlowDiagnostics` (`first`/`summary`/`abi` reasons and exact sites), per-address snapshot diffing, and automated P01–P09 + 8 seeded negative checks (`9/9` passed). [R4.18.5](docs/46-r4185.md) adds provenance-tracked function boundaries, cycle-safe noreturn proofs, hardware traps, tail calls, and `.cold` split CFG handling (`10/10` blind controls on Windows and WSL2). The [three-way development study](docs/45-full-comparison.md) found 509 partial Revium rows with separate outputs from both Kuna and Ghidra. Re-running the hash-pinned GCC 13.3.0 840-entry sweep with production diagnostics remains pending cached binaries.

| Order | Work | Decision at the end |
|---|---|---|
| Completed · R4.16–R4.18.10 | Native types, LLIL, call summaries, optimization, discovery, references, the [coverage bridge](docs/42-r418-bridge.md), bounded projects, production diagnostics + P01–P09 regression automation, [function boundaries and CFG](docs/46-r4185.md), [instruction semantics + SSE/FP](docs/47-r4186.md), [complex control flow](docs/48-r4187.md) + module normalization (`12ce8ef`), [data, strings, globals & type recovery](docs/49-r4188.md), [local stack SSA (`mem2reg`) & compiler idioms](docs/50-r4189.md), and [readability, structuring & valid C99 emission (`--c-valid`)](docs/51-r41810.md) | Which results survive the full sweep and regression gates? |
| 1 · [R4.18.11](#batch-analysis) | Batch analysis (`decompile-all`) with shared immutable `SummaryStore` + full sweep reconciliation | Do batched runs match isolated single-entry results at fraction of wall time? |
| 2 · [R4.18.12–R4.18.13](#foundation-work) | Graph and desktop interaction, worker isolation and recovery | Which hosts and workflows meet the preview gates? |
| 3 · [R4.19](#r419--real-world-validation) and [DecBench baseline](#decbench-baseline) | Preserve the first run on unseen programs before tuning, then run one local DecBench pass once R4 work completes | What subset is ready to package? |
| 4 · [R5](#r5--package-the-validated-subset) and [R5.5](#r55--competitive-benchmarking) | Package the preview, then compare matched tasks | Where do people and MCP-only agents reach verified answers faster? |

Keep one implementation milestone active at a time. Following the 25 December 2026 837-function GCC 15.2.0 diagnostic sweep (`304 → 384/837` linked, `453/453` partial linked; top remaining gaps: `fs:[0x28]` stack canaries, `-O0`/`-O2` local stack mutations, 16-byte zero-init, biased jump tables), the remaining R4 queue is reordered into R4.18.8–R4.18.13 (moving graph and isolation to R4.18.12 and R4.18.13). Regression automation applies throughout. Earlier handoffs use the original numbering. See [STATE.md](STATE.md) for the current handoff.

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
| R4.18.4–R4.18.10 · [Decompiler quality](#foundation-work) | R4.18.10 complete on `r4.18.10`; R4.18.11 next | Close observed analysis gaps, promote non-escaped local stack SSA (`mem2reg`), handle real-world compiler idioms, and emit clean valid C99 | Track all starts, verify values and effects, test negative cases and review readability |
| R4.18.11 · [Batch analysis](#batch-analysis) | Planned | Analyze many entries from one immutable input with shared `SummaryStore` | Match isolated runs per address and measure time, memory and cancellation |
| R4.18.12–R4.18.13 · [Workbench and isolation](#foundation-work) | Planned | Responsive interaction and host restrictions | Test navigation, recovery and denied access on each advertised host |
| R4.19 · Real-world validation | Planned | Evaluate previously unseen programs and review readiness for R5 | Publish separate regression and first-run results with documented gaps |
| R5 · Independent public preview | 7–12 weeks | Integrated desktop, packaged builds, recovery, accessible navigation and published coverage | E5. P10 plus all earlier gates, clean-machine trial and reviewed release controls |
| R5.5 · Competitive benchmarking | Planned after R5 | Compare the packaged preview with established tools on matched analyst tasks | Reproducible results by task, independently checked claims and a ranked list of gaps for R6 |
| R6 · Broaden the engine | Re-estimate after R5.5 | More semantic coverage, AArch64, Mach-O, richer debug and type information, additional providers | One new axis at a time with its own declared coverage, owner, corpus and regressions |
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

**Evaluation result (decision: defer).** The [outside-the-product study](docs/36-r4156.md) and [frozen 40-case controls](evaluation/r4156/results.json) matched across Windows x86-64 and Ubuntu/WSL2 x86-64 in both cold-forward and warm-reverse runs (macOS arm64 untested). Native Revium modeled 14/32 positive cases in isolation (1 deferred, 17 opaque) and passed 8/8 negative controls at 4.7–6.5 MiB RSS. Wazabin passed 8/8 negative controls on both pinned trees and 30/32 strict (`icicle_ghidra`) or 25/32 strict (`open_sleigh`), rising to 32/32 (54/54 vectors) under a diagnostic check handling `CALLOTHER:undef` and coalescing the 6–8 redundant RMW loads emitted by SLEIGH flag macros. Adoption is **deferred** for R4.16–R4.18 because of the 1-to-1 `Step` IR impedance mismatch, non-deterministic `bincode` spec serialization, `cc`/`psm`/`stacker` build dependencies, and the fact that 37/52 incomplete program selections stop before opaque instructions. Reopen under the documented post-R4.18 coverage, R6 multi-arch, or multi-op IR triggers.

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
| **R4.18.10 · Decompiler readability, structuring and valid C99 emission** — [Complete on `r4.18.10`](docs/51-r41810.md) | Simplify temporaries, casts, explicit jumps, compound `&&`/`||` conditions, and `for`/`while`/`do-while`/`switch` regions with original SSA available. Add optional compilable C99 emission (`--c-valid`) with complete declarations and clean signatures. | Check return values, side effects, evaluation order, source links, and independent C99 compilation checks. Use blinded comprehension tasks and track time to a correct answer separately from text size. |
| **R4.18.11 · [Batch analysis](#batch-analysis)** | Load an image once, share validated immutable `SummaryStore` safely, and request multiple function analyses through the CLI (`decompile-all`). | Reconcile every requested address with an isolated run, including failures, under matched analysis settings, and record the full development sweep snapshot. |
| **R4.18.12 · Graph and desktop** (R2.5) | Index visible routes, keep navigation usable during background work and allow cancellation and resumption. | Compare visible edges with a full scan, including routes crossing the viewport. Measure frame time, navigation and cancellation under load. Preserve selection, history and unsaved edits. |
| **R4.18.13 · Worker isolation** (R1) | Apply host restrictions and resource budgets to input processing. Exercise parsers continuously with malformed fixtures. | Verify denied file and network access, memory and time limits, child cleanup and recovery on each claimed host. Preserve minimized failing cases. Track untested hosts explicitly. |
| **After R4 · [DecBench baseline](#decbench-baseline)** | Run the first local DecBench evaluation once R4.18.8–R4.18.13 (and R4.19) complete, before packaging R5. | Save reproducible scores and failures by optimization group (`-O0`, `-O2`, inlined). Keep the development sweep separate. |

**Measurement discipline.** Repeat the [full reference protocol](evaluation/bench/README.md) after each engine change. Stratify by image and symbol size. Report errors, timeouts, unresolved calls and lost links even when totals improve. Diagnostic stop reasons suggest experiments. Removing one stop does not guarantee an entire function will close. Keep warm navigation p95 within 75 ms and cancellation acknowledgement within 100 ms as pilot targets.

**Before R5.** Run a small MCP-only pilot on development inputs with independent answer checks, byte citations, timeouts, cost and confident-error counts. Compare with the native workflow separately. Keep the R5.5 tasks sealed. Preserve the external SDK author trial, cross-host replays and all release controls. Check the desktop and MCP limits for chunked projects above 64 MiB before advertising large-file parity.

#### Iterative analysis

After the boundary checks in R4.18.5, use the research slot alongside R4.18.6 to evaluate [feedback between analysis passes](docs/45-full-comparison.md#3-ssa-calls-types-and-storage-interact). Keep the existing LLIL and SSA. Start with a verified callee summary that refines a caller's existing argument slot. Revisit only dependent SSA, call, type and storage facts when the evidence changes. Preserve provenance and analyst decisions. A type hint alone cannot establish arity or prove a return value.

Compare feedback enabled and disabled on identical inputs. Check that a stable pass makes no further changes and that removing a summary, introducing an alias or clobbering a register invalidates the affected conclusions. Bound iterations and work. Leave unresolved facts unknown on conflict or exhaustion. Measure verified gains, lost links, iteration counts, time and peak memory on targeted controls and the full development sweep. Adopt only if the evidence improves without regressions and incremental results match fresh analysis.

#### DecBench baseline

Once the R4 milestones are complete (before R5, per user decision on 24 December 2026), freeze the Revium build, authorized dataset, scorer revision, time limits and failure normalization settings. Run [DecBench](docs/44-r4184.md#competitive-context) locally once before packaging R5. Record the exact commands and per-case outcomes in the evaluation report. Keep the R5.5 unseen set sealed.

Report unoptimized, optimized and inlined cases separately. For each group, show the total, eligible C outputs, unsupported cases, failures and timeouts. Report control flow, type and recompiled byte matches alongside Union with their denominators. If no output qualifies, document the blocker and mark the score unavailable. Compare with Kuna only under matching inputs and scoring settings. Keep this baseline local with no leaderboard submission.

#### Batch analysis

Schedule R4.18.11 after readability/valid-C99 emission (R4.18.10) and before desktop integration (R4.18.12). The proposed CLI form is `revium program.elf decompile-all --json`. Support explicit starts for the frozen sweep and a separate run over automatically discovered entries. Load the image once, share validated immutable inputs and reuse cached results only under matching identities. Keep each function's analysis settings identical to the single-entry path. Evaluate cross-function feedback separately so [batch performance](docs/45-full-comparison.md#4-a-batch-has-its-own-semantics) is measurable in isolation.

Compare all 840 results by image and VA with isolated calls in forward and reverse order, cold and warm, including a cache-bypassed run. Require identical semantic results, text, source links, provenance and partial reasons after excluding timing metadata. Keep one outcome per requested entry, including errors, timeouts and cancellations. Check that one failed function cannot contaminate the next. Exercise bounded output, cancellation and worker cleanup. Record time to first result, total wall time, peak memory and cache hits before deciding whether to use this path in the tracker, desktop or MCP.

### R4.19 — Real-world validation

Freeze a new set of permitted programs, selection rules, reference answers and resource limits before the first run. Include ELF64 and PE32+ builds across optimization levels. Seek GCC, Clang, MSVC and Rust builds and document unavailable combinations. Keep the R4.5–R4.18.13 development inputs and a separate unseen R5.5 comparison set out of this sample.

**Exit evidence.** Preserve the first run before tuning. Report function discovery precision and recall, verified behavior, linked output, partial and unscored cases, timeouts, latency and peak memory by input family. Exercise the same tasks through the CLI and desktop, including source navigation, annotation and reopening. Recheck provider and MCP projections. Publish the remaining blockers and recommend a supported R5 scope or further engine work.

### Targets before R5

Use these **provisional development goals** to choose investments. Reassess after each milestone. They are neither release guarantees nor claims about unseen binaries.

| Measurement | R4.18.3 baseline | First goal | Before R5 |
|---|---:|---:|---:|
| Linked outputs across all reference starts | 319/840 (38.0%) | ≥50% | ≥70% |
| Linked outputs over 256 bytes | 15/212 (7.1%) | ≥20% | ≥45% |
| Historical linked sample | 47/64 | ≥53/64 | ≥58/64 |
| Discovery on these two images | 840/840, four unknown extras | Retain | Retain |
| Known wrong results presented as verified | 0 observed on checked controls | 0 | 0 |

The [bridge](docs/42-r418-bridge.md) cleared the earlier 39/64 target. Retain the 46/48 SSA floor **and all previously verified rows** across the two frozen compiler collections. The new tracker measured 32 C/C++ rows, with 25 printed matches and seven unscored. Replay the other 16 Rust rows before claiming full preservation. Report printed checks, semantic correctness, comprehension and unseen results independently. Never relax proof requirements to meet a coverage target.

### R5 — Package the validated subset

R5 packages the validated subset. The public preview requires all prior gates and operation with all optional modules disabled. Complete clean-install, privacy, migration and [host isolation](docs/06-security.md) checks on every advertised target. Publish precise combinations of host, input, architecture and analysis capability.

### R5.5 — Competitive benchmarking

**Planned after the R5 preview and before R6.** Where can an analyst reach a correct, independently verifiable answer faster with Revium? Use the [evaluation protocol](docs/07-evaluation.md#controls-and-fairness) to compare the packaged preview with working installations. Keep native, assisted and version-comparison results separate.

| Track | Comparators and tasks | Measures |
| --- | --- | --- |
| Native analysis | Ghidra, Kuna and Rizin, plus IDA Pro and Binary Ninja where licensing permits. Locate functions, reconstruct a calculation and check it against the bytes. | Function precision and recall, semantic correctness, unsupported coverage, independently rated pseudocode readability |
| Performance and desktop | Open the same small and large programs, navigate to a caller, annotate, reopen and repeat the task. Compare equivalent CLI or desktop workflows. | Time to first useful result and analysis completion, CPU time, peak memory across processes, p95 navigation latency and time to a verified answer |
| Assisted analysis | Revium MCP, ReVa with Ghidra and REA with its declared backend. Ask the same questions and verify each answer against the input. Pin the exact [REA project](docs/01-strategy.md) and configuration. | Correct completions, confident errors, citation accuracy, verification time, tool calls, tokens and cost per verified answer including failed attempts |
| Version comparison | When the optional module is ready, use [C01–C10](docs/12-comparison.md) with Ghidra Version Tracking and applicable ReVa workflows. | Match precision, incorrect transfers, review effort and time saved across builds |

**External calibration.** Include a pinned [Kuna](https://github.com/Noelo-Lab/kuna) CLI comparison on matching authorized inputs. Repeat the [post-R4 DecBench baseline](#decbench-baseline) under matched conditions. Record any protocol changes as a separate series. Do not equate a Union score with Revium linked output or an analyst task. Keep the engine independent. No upload or external submission is part of this plan.

**Primary measure.** For each tool, report the share of all assigned MCP-only attempts that produce a correct, independently verified answer with valid evidence. Run the same agent on the same files and host. Allow interaction only through the declared MCP tools, with no shell, filesystem shortcuts, GUI intervention or human hints. Include timeouts, failures and abstentions in the denominator. Publish setup failures and unavailable integrations separately. See the [matched protocol](docs/07-evaluation.md#mcp-only-agent-trials).

**Other outcomes.** Publish every track alongside the primary outcome. Include measured regressions, setup effort, responsiveness, model cost, human verification effort and rates of confidently wrong answers. Keep native engine measurements visible when a bridge fails or a model compensates for missing analysis.

**Before running.** Install and verify the selected tools and their MCP integrations from official distributions on matched test hosts, subject to license availability. Freeze the tasks, reference answers, practical improvement thresholds and allowed accuracy trade-offs. Reserve unseen, redistributable programs alongside the known regression sets. Pin tool versions, plugins, hardware, operating system, input hashes, symbol availability, cache state and time limits. For assisted runs also match the model, reasoning settings, prompts and token budget. Record any difference that prevents a direct comparison.

**Evidence and claims.** Repeat runs, vary tool order and use experienced analysts for human tasks. Report sample sizes, uncertainty, failures, timeouts and unavailable comparisons. Test Rust-related performance hypotheses directly. A difference between two complete products cannot establish that language choice caused it.

**Exit to R6.** Release the benchmark scripts, permitted fixtures or build recipes, sanitized measurements and a results page under the applicable licenses. Link a concise comparison table from the README. Require an independent rerun before claiming an advantage and name the task, versions and conditions in each claim. Include losses and inconclusive findings. Rank R6 priorities by the impact of observed gaps. No overall win is required to complete R5.5.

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
