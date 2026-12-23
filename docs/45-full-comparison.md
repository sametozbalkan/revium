# Three decompilers on the 840 development starts

## Decision before capture · 23 December 2026

1. **Question.** Which known entries produce their own output in both comparison tools while Revium stops? The [Revium baseline](44-r4184.md) covers 840 starts. The existing Ghidra comparison covers just 64 requested addresses. An enclosing body, an empty response or a failed command cannot establish a separate result at a reference entry.
2. **Sources.** Review [Kuna v1.1023](https://github.com/Noelo-Lab/kuna/releases/tag/v1.1023), especially the [batch driver](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-cli/src/decompile_all.rs#L1403-L1489) and [mode policy](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-decomp/src/p0_knowledge/modes.rs). Reuse the [existing Ghidra export](../evaluation/bench/ghidra_export.java) on the installed 12.2 release. Ghidra captures the catalog before any function creation. A successful batch exit alone cannot establish per-function coverage.
3. **Choice.** The historical selection cannot describe large functions. An embedded library or port would change the tool under comparison. Use standalone tools and an independent Python adapter for the frozen inputs. No engine dependency, plugin, service, project migration, MCP or desktop changes.
4. **Provenance.** The upstream [Kuna notice](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/NOTICE) documents Ghidra derivation and third-party material. Both projects use Apache-2.0 with additional notices. Keep executables, source trees and specifications outside Revium. Use only the permitted [Lua and zlib development inputs](../evaluation/r410/README.md). Preserve attribution for output excerpts. The report must work offline without installed engines.
5. **Protocol.** Freeze existing executable and reference digests. Isolate stripped images from debug siblings. Probe all 698 + 142 addresses in ascending order per image without supplying source names or lengths. Preserve discovery before supplying addresses, exact output, parent-only output, warnings and failures separately. Use 30 seconds per decompile request with bounded batches. Compare image plus VA, never a generated name. Check full identities, negative cases, repeatability, sample reconciliation and the offline view. Treat tool text as data.
6. **Decision.** Codex accepted this local comparison for development prioritization. Retain the historical dashboard and avoid performance ratios or correctness claims across different workflows. A release comparison needs matched tasks and independent verification. If tools become unavailable, preserve the measured records and mark later repetitions unavailable.

## What the measurements establish

[Offline comparison](../evaluation/bench/report.html) · [Per-address results](../evaluation/bench/comparison.json) · [Reproduction](../evaluation/bench/README.md#three-way-comparison)

**The largest measured gap is producing usable output after finding a start.** Revium found all reference entries. It stopped at 521. Both external tools returned a separate body at 509 of those addresses. In the other 12 cases Kuna returned an entry and Ghidra returned an enclosing body. None of these outcomes alone is a semantic verdict.

| Group | Starts | Revium linked | Kuna at entry | Ghidra at entry | Revium partial and both peers at entry |
|---|---:|---:|---:|---:|---:|
| Lua 5.4.7 | 698 | 254 | 698 | 689 | 435 |
| minigzip with zlib 1.3.1 | 142 | 65 | 142 | 139 | 74 |
| All | 840 | 319 | 840 | 828 | 509 |
| Original sample | 64 | 47 | 64 | 57 | 10 |
| Over 256 bytes | 212 | 15 | 212 | 211 | 196 |
| Over 512 bytes | 91 | 1 | 91 | 90 | 89 |
| Ending in the measured guard call | 132 | 0 | 132 | 130 | 130 |

The bottom four groups overlap. Each engine saw the same stripped file bytes and requested starts. Revium's stronger output test also requires checked printed addresses. There were no Ready-but-unlinked Revium rows, so the numeric difference here comes from partial results. Among the 319 linked bodies, 234 contain an internal call using unverified ABI assumptions. Correctness, completeness and readability still require separate review.

### Discovery and body ownership

| Catalog before requests | Reference starts matched | Extra starts inside reference intervals | Other extra starts |
|---|---:|---:|---:|
| Revium | 840 | 0 | 4 |
| Kuna | 838 | 0 | 118 |
| Ghidra including thunks | 551 | 0 | 227 |
| Ghidra excluding thunks, historical convention | 550 | 0 | 10 |

All-start discovery includes import and linker entries. Extras outside the known intervals are unclassified. A count of zero in-body extras cannot prove perfect precision. Kuna missed `genlink.cold` and `luaC_barrierback_.cold` automatically and supplied both on request. Ghidra's initial catalog had one matching thunk. The script created 277 functions on demand and obtained 12 parent bodies. Nine of those 12 are cold fragments. Three are `codearith`, `read_numeral` and `str_len`. The historical 64/64 Ghidra result includes seven enclosing bodies. The exact-entry criterion yields 57/64 on that same sample.

Kuna reported at least one mapped address on every row. Eleven rows have a mapping outside the reference symbol interval, including ten parent functions with split cold code and `main.cold`. A symbol interval alone cannot establish all valid blocks. Keep split bodies and neighboring-entry errors as separate review cases. Ghidra's exporter does not check a comparable mapping contract.

### Runtime and reproducibility

On macOS arm64, the pinned [Kuna release asset](https://github.com/Noelo-Lab/kuna/releases/tag/v1.1023) matched the release SHA-256 for macOS arm64, `90e28f31e281e7322a396e280ba745419739a5a19a33b64bcfa594d2f2958e14`. The unpacked CLI hash, input hashes, Revium CLI hash, JDK, versions and measurements are in the JSON. Kuna 1.1023 is a later release than the [DecBench observation](44-r4184.md#competitive-context). No DecBench score was measured here.

| Workflow | Sum of measured wall times | Highest reported RSS |
|---|---:|---:|
| Revium R4.18.3, two catalogs and one pseudocode process per VA | 10.72 s | 10.0 MiB |
| Kuna 1.1023, two catalogs and one address-selected batch per image | 4.78 s | 167.6 MiB |
| Ghidra 12.2, two fresh headless imports with analysis and decompilation | 26.37 s | 1,154.6 MiB |

Timing includes startup and different amounts of work. Revium links come from the separately measured [snapshot 04](../evaluation/bench/history/04_r4.18.3-full.json). The comparison rechecked its display outcomes and captured the text. The snapshot's explain calls, the supplementary Kuna control and scoring are outside these times. The host time wrapper reports process RSS, not simultaneous tree memory. The order was fixed, file caches were uncontrolled and the system had other work. These are workflow observations. The data cannot rank algorithm speed, attribute results to Rust or justify a memory multiplier.

A second complete capture reproduced all three catalogs, 840 row objects including rendered strings and the summary. The exploratory Kuna and Ghidra run also matched all 1,680 external output strings. The report preserves the first integrated timing run. Commands read only the permitted files. No analyzed binary was executed. No Ghidra plugin was installed.

## Kuna architecture at the measured revision

The links below refer to the exact [source revision](https://github.com/Noelo-Lab/kuna/tree/0c40f261a2bded047370847429a86d0673647ba2) associated with v1.1023. These are source observations. Only the default address batch and the stackguard control below were measured. A source path's existence alone does not show that it fired on a given address.

### 1. Separate preparation of the image from local decompilation

[Kuna's workspace](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/Cargo.toml) separates base types and numeric operations, SLEIGH translation, the native decompiler, program preparation and the CLI. The [origin notice](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/NOTICE) identifies the Ghidra-derived engine, compiler and processor specifications. The [analysis layer](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-analysis/src/lib.rs#L1-L55) supplies work normally done during import. It reads objects, builds facts about symbols, relocations, import slots, strings and types, and stages facts for the engine. This allows a standalone CLI to decompile a file without an installed Ghidra service.

The [listing walk](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-analysis/src/listing/walk.rs#L1-L20) uses a program-level queue of functions and a separate instruction queue. A direct callee can seed discovery without becoming part of the caller's local instruction walk. The [local driver](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-decomp/src/infra/decompile_drive.rs#L997-L1093) then works on function-specific flow. For Revium this suggests a narrow experiment. Keep the useful catalog and wide navigation graph. Measure caller-owned blocks, instructions and exits independently of transitive listing size before applying SSA limits.

### 2. A call's continuation and a function's extent are separate decisions

Kuna has three sources of non-return information. The [loader](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-analysis/src/loader/noreturn.rs) recognizes named targets. A [listing consumer](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-analysis/src/analyzers/noreturn_disc/mod.rs#L78-L155) uses repeated evidence of absent fall-through, with a three-site threshold. [Propagation](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-analysis/src/analyzers/noreturn_propagate/mod.rs#L40-L71) examines exits and known terminal callees. A return path, unresolved transfer or jump to a possibly returning neighbor can invalidate the inference. The current [pass roster](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-analysis/src/passes.rs#L704-L724) registers the latter two despite older loader comments describing deferred work.

The [flow engine](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-decomp/src/p2_lift/flow.rs#L3377-L3406) can terminate the path after a call using prototype or call-site facts. A separate [entry check](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-decomp/src/p2_lift/kuna_funcboundflow.rs#L55-L128) prevents fall-through into another known entry and accounts for an instruction that is itself an unconditional return. This matters when a callee's behavior is uncertain. An adjacent known entry is evidence about ownership. By itself it does not prove the callee never returns.

Revium's [ABI walk](../crates/revium-analysis/src/semantics/flow/abi_calls.rs#L342-L353) currently queues a return continuation for the relevant direct calls. The [diagnostic study](44-r4184.md#why-the-next-task-is-diagnostic) found 127 frame failures at an exit in another symbol. Compare the ownership decision before widening the frame model. Treat an imported name, a repeated heuristic and an independently checked all-exits fact as different evidence classes.

### 3. SSA, calls, types and storage interact

The [phase inventory](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/docs/phases.md) separates ten responsibilities. P0 holds configuration and assertions. P1 and P2 cover image facts and flow. P3 through P6 cover definitions, calls, type facts and storage. P7 through P9 cover regions, structured control and printing. The [actual scheduler](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-decomp/src/infra/universalaction.rs#L549-L665) nests repeating action groups. It revisits heritage, parameters, return information, dead definitions, stack-related facts, types, pointer expressions and branches. The [outer schedule](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-decomp/src/infra/universalaction.rs#L793-L893) has an explicit restart bound and later merges and restructuring. Folder numbers do not specify a single linear pass.

[Heritage](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-decomp/src/p3_dataflow/heritage.rs#L1-L23) creates SSA over p-code operations and storage values with guards around calls and memory effects, phi placement and dominance-based renaming. [Structure synthesis](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-decomp/src/p5_types/kuna_structsynth.rs#L1-L30) groups accesses by base and displacement and feeds types back into pointer rewriting. A generated structure is a hypothesis about layout. Preserve conflicting evidence and distinguish measured offset/width from a proposed field name.

Revium currently [tries three builders](../crates/revium-analysis/src/semantics/flow.rs#L94-L109) and returns the first reason if none succeeds. Record each attempt first. Then try a bounded local re-analysis only when evidence changes, with explicit invalidation for aliases and clobbered values. Test that the next iteration is stable and a fresh analysis agrees. A replacement of the whole IR is not justified by output counts.

### 4. A batch has its own semantics

For files under 500 KiB, [auto mode](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/docs/modes.md) selects aggressive settings with C type spelling. Both binaries qualify. The [batch driver](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-cli/src/decompile_all.rs#L1569-L1583) distinguishes a whole-image run from an explicit list of addresses. The latter does not automatically activate callee-first ordering merely because the list covers every reference. Our comparison did not force that option. [Prototype sharing](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-decomp/src/p4_calls/kuna_protoorder.rs#L32-L66) distinguishes using a callee's type as evidence for an existing slot from imposing a declaration that can change apparent argument count.

This offers two independent Revium experiments. First, load one immutable input once for multiple requested functions and compare every output with independent CLI processes. Second, measure type propagation across already-established argument positions. Keep the second change out of the first performance trial.

### 5. Rendering can remove evidence a reviewer needs

Kuna's [stackguard transformation](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-decomp/src/p7_regions/kuna_stackguard.rs#L448-L580) recognizes a compiler-generated check via data flow and simplifies the branch before printing. The [later schedule](https://github.com/Noelo-Lab/kuna/blob/0c40f261a2bded047370847429a86d0673647ba2/decompiler/crates/kuna-decomp/src/infra/universalaction.rs#L875-L894) performs additional structural transformations. This goes beyond choosing a shorter text spelling.

In a controlled second batch, only `--option stackguard off` changed. It affects analysis presentation and does not change executable bytes. On these pinned ELFs, 132 reference intervals end in the direct relative call encoding for the resolved guard import. The normal Kuna text showed the import name in 0/132, the control in 130/132. The remaining two were `luaL_error` and `luaL_argerror`. Ghidra showed the name in 132/132 including two enclosing bodies. All 132 Revium rows were partial. These counts describe text and reference intervals. They do not establish that one change would recover 132 functions. In the report select `lua_isnumber` and use **Show guard**. Retain raw flow and a reversible simplification in Revium.

## Source checks and proposed priorities

These spot checks used the [pinned source archives](../evaluation/r410/build.py) separately after capture. They are not a semantic score for the 840.

| Case | Source and observed difference | Next test |
|---|---|---|
| Lua `lua_isnumber`, `0x403500` | The earlier frame probe reached a return in the next symbol. Both peers printed an independent body. The Kuna control exposes the guard path. | R4.18.5. Keep a returning control and unknown import beside a resolved terminal case. Test adjacent entries and shared return blocks. |
| Lua `math_exp`, `0x417d20` | `lmathlib.c:190` passes the exponential result into `lua_pushnumber`. Revium prints `exp(...)` but loses the result at the next call. Ghidra also omits that dependency. Kuna shows it but prints the number before the state, opposite to `lapi.c:505`. | R4.18.6. Check XMM and integer argument lanes together. Verify the value dependency and distinguish ABI evidence from source ordering. |
| Lua `luaV_execute`, `0x42aac0` | The 15,811-byte interpreter in `lvm.c:1151` gets extensive output from both peers. Revium reports a local listing. This message does not identify every failing attempt. | R4.18.7. Verify smaller regions, switch targets, loop calls and partial output with unresolved edges preserved. |
| zlib `zlibVersion`, `0x40f330` | `zutil.c:27` and `zlib.h:40` identify the version string. Both peers show the string. Revium prints its numeric address 4260008 (`0x4100a8`). | R4.18.8. Resolve a supported pointer to bounded read-only data. Keep an equal-valued arithmetic constant as a negative case. |
| Lua `lua_warning`, `0x405a00` | `lapi.c:1335` has three parameters and a void return. None recovers the complete signature. Revium prints a 64-bit return, Kuna one argument and Ghidra a parameterless thunk. | Check tail-call argument preservation and keep unknown arity and return type visible. |

**First investment.** Keep R4.18.4 diagnostics ahead of R4.18.5 boundary work. For the 509 shared gaps, 330 report local listing only, 63 a straight-line leaf restriction, 60 an opaque effect, 42 a region limit, 13 a call count limit and one a non-returning leaf. These are first messages. Measure how the last ABI stop moves on every previously partial row. Track caller ownership, linked output and independently verified semantics separately. Keep the 319 issued outputs under review too.
