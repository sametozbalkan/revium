# R4.18.7 — Larger Regions, Jump Tables, Loop Calls & Safe Partial Pseudocode

Deterministic, offline Python 3 stdlib fixture generator and blind scorer for
milestone **R4.18.7**.

All fixtures are passive, synthetic, non-executed ELF64 SysV and PE32+ Win64
binaries generated into `target/r4187-fixtures/` (gitignored). Ground-truth
expectations live in [reference.json](reference.json).

## Mandatory 6-Question Pre-Feature Open-Source Reuse Review

Per [docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md#before-each-feature)
and [docs/45-full-comparison.md](../../docs/45-full-comparison.md):

1. **What user problem is measured?**
   In the [three-decompiler sweep](../../docs/45-full-comparison.md#what-the-measurements-establish)
   over 840 development starts, Revium stopped at 521 functions while both
   Ghidra 12.2 and Kuna 1.1023 emitted separate bodies for 509 of them —
   especially larger functions (`luaV_execute` at `0x42aac0`), switch dispatch
   tables, loops containing calls, and partial functions that currently fall
   back to a bare local listing without source-linked block context or explicit
   unresolved-edge barriers. R4.18.7 raises safe region ceilings, proves
   read-only jump tables, supports verified/ABI calls inside sound loops, and
   exposes strictly separated source-linked partial pseudocode — while keeping
   all unproven indirect transfers, loop clobbers, aliases, and budget stops
   fail-closed as `Flow::Partial`.

2. **What already exists?**
   - Revium already uses `iced-x86 1.22.0` for x86-64 decoding, `object 0.41.0`
     for ELF/PE parsing, `Structure` with `edges`/`boundaries`/`gaps`,
     `Flow::Ready` vs `Flow::Partial`, `ExpansionBudget` (`--max-lines` /
     `--max-seen` on `structure`), and SQLite schema **v5** (11 `analysis_cache`
     columns) at `ANALYSIS_VERSION = 16`.
   - Reviewed upstream references in
     [docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md) and
     [docs/45-full-comparison.md](../../docs/45-full-comparison.md): Kuna
     v1.1023 (`decompile_drive.rs`, `kuna_funcboundflow.rs`, `heritage.rs`,
     all Apache-2.0 with Ghidra NOTICE requirements), Ghidra's switch/jump-table
     bound validation, and LLVM/angr aliasing cautions. No external engine,
     decompiler, or compiler is imported, linked, or executed.

3. **What should we own?**
   Extend Revium's native `Structure` / `Flow` / SSA / renderer pipeline
   directly with dynamic bitset dominators, read-only jump-table recovery with
   strict provenance checks, loop-sound call clobber propagation, and an
   additive `partial_pseudocode` sibling structure on `Report`. Importing Kuna
   or Ghidra would break Revium's single owned Rust evidence model, `unsafe_code
   = "forbid"` guarantee, strict `Flow::Ready` vs `Flow::Partial` separation,
   and exact per-instruction source-span linkage.

4. **Can we ship and maintain it?**
   Zero new Cargo dependencies, `unsafe_code = "forbid"`, offline Python 3
   stdlib only for fixtures and blind scoring. All analyzed binaries and CLI
   text are treated as untrusted data. SQLite schema remains **v5** (exact same
   11 `analysis_cache` columns). `ANALYSIS_VERSION` bumps from `16` to `17` so
   cached R4.18.6 reports miss cleanly and recompute. Optional `--max-blocks` /
   `--max-insns` flags participate in `flags_hash` so budget-limited runs never
   pollute default cached results. Runs identically on Windows, Linux, and macOS.

5. **How would we know it helped?**
   All 10 control groups in `evaluation/r4187/` score the exact same passive
   ELF64/PE32+ binaries before (`target/r4186-baseline-revium.exe`) and after
   R4.18.7, backed by 17 seeded-fault detectors in `score.py --self-test`.
   `whole_function_ready` and `partial_with_linked_pseudocode` are reported as
   strictly separate, disjoint top-level counts. A change is rejected if any
   negative loop/alias/indirect-transfer control turns `Ready`, if writable /
   unbounded / signed / bad-target jump tables enter `graph.jump_tables`, if
   `partial_pseudocode` appears on `Ready`, if CLI `--partial` or `--c-like` on
   `Partial` leaks `"C-like pseudocode"` or `"uint32_t sub_"`, if any origin
   span VA is missing from `graph.lines`, if stale `analysis_version = 16` hits
   cache, if `--max-blocks` pollutes default cache, or if MCP parity diverges.

6. **What was decided?**
   Accepted: freeze the R4.18.7 wire contract and 10 control groups below
   before implementation begins. Zero new dependencies; `unsafe_code = "forbid"`.

## Frozen R4.18.7 Wire Contract

1. **Cache & version:**
   - SQLite schema stays **v5** with the exact same 11 `analysis_cache` columns.
   - `EXPECTED_ANALYSIS_VERSION = 17`, `STALE_ANALYSIS_VERSION = 16`.
2. **Raised region bounds & CLI budgets:**
   - Default flow ceilings raised from `(128 blocks, 512 insns)` to
     `(512 blocks, 2048 insns)` using dynamic bitset dominators (no `u128` panic
     above 128 blocks).
   - `explain` accepts optional `--max-blocks <1..=512>` and
     `--max-insns <1..=2048>`; these flags are included in `flags_hash`.
   - `structure` retains `--max-lines` and `--max-seen`.
3. **Jump tables on `Structure` & `Flow::Ready`:**
   - Additive `Structure.jump_tables: Vec<JumpTable>` (`skip_serializing_if = "Vec::is_empty"`),
     each `{ "branch_va", "table_va", "entry_size", "case_count", "default_va", "targets", "provenance" }`
     with provenance in `"ro_pic_rel32"`, `"ro_rva32"`, `"ro_abs64"`.
   - Verified targets appear as `Edge { from: branch_va, to: Some(target), kind: "Jump" }`.
   - `Exit::Switch { selector, default, cases, table, source }` appears in
     `flow.Ready.nodes` and renders `switch (...)` with `case` / `default:` arms.
   - Unproven/writable/unbounded/signed-bound/invalid-target tables and
     unresolved indirect calls stay `Flow::Partial` with `Edge.to == null`,
     `ambiguous_exit` boundary, and zero `graph.jump_tables` entries.
4. **Calls inside loops:**
   - Verified direct leaf / `CallSummary` calls and ABI (PLT/IAT) calls inside
     natural loops (including multi-call loops and zero-iteration bypass loops
     with exit joins) resolve `Flow::Ready` when loop-soundness invariants hold.
   - Negative loop controls (volatile `rcx` across call, Win64 volatile `xmm5`,
     stack-pointer drift, aliased field/stack read across escaping ABI call)
     stay `Flow::Partial`.
5. **Safe source-linked partial pseudocode (strictly separate from `Flow::Ready`):**
   - `Flow::Ready(Program)` and `Flow::Partial(String)` retain their exact
     existing JSON shapes.
   - Additive `Report.partial_pseudocode: Option<PartialPseudocode>` (omitted /
     `None` on `Flow::Ready`, populated on `Flow::Partial`) with
     `entry`, `total_blocks`, `modeled_blocks`, `total_instructions`,
     `modeled_instructions`, `unresolved_sites`, and `rows`.
   - `PartialBarrierKind` (`snake_case`): `opaque_instruction`,
     `unresolved_indirect_jump`, `unresolved_indirect_call`, `ambiguous_exit`,
     `decode_gap`, `region_budget`, `cancelled`, `analysis_stop`.
   - `PartialRowKind` (`snake_case`): `block_header`, `modeled_step`, `barrier`,
     `edge`.
   - CLI `pseudocode --partial` prints `"Partial analysis"` → `"Partial block listing"`
     and source-linked rows (`0x...  <text>`); never prints `"C-like pseudocode"`
     or `"uint32_t sub_"`. Without `--partial`, `pseudocode --c-like` on a
     `Partial` function keeps the existing `"Partial analysis"` summary.
   - MCP `get_listing`: `representation="pseudocode"` stays `Flow::Ready`-only
     (`UNSUPPORTED` on `Partial`); `representation="partial_pseudocode"` returns
     `kind: "partial_pseudocode"` records with `parents: ["insn:{va}", ...]`
     matching CLI `pseudocode --partial` rows.

## Control Groups (10)

| # | Group | Coverage |
|---|---|---|
| 1 | `loop_verified_calls_and_joins` | ELF64 & PE32+ single verified leaf call in loop, multi-call loop, and zero-trip bypass join. |
| 2 | `loop_abi_calls_and_callee_saves` | ELF64 PLT & PE32+ IAT `step_fn` calls inside loops with callee-saved `rbx`/`r12` accumulators. |
| 3 | `loop_call_clobber_and_alias_negatives` | Volatile `rcx` loop, Win64 `xmm5` loop, `sub rsp, 8` drift loop, escaping field & stack alias loops (all `Partial`). |
| 4 | `ro_jump_table_switch_elf_and_pe` | ELF64 `ro_pic_rel32`, ELF64 `ro_abs64`, and PE32+ `ro_rva32` jump tables resolving `jump_tables`, `Ready`, and `Exit::Switch`. |
| 5 | `indirect_transfer_negatives` | Writable `.data` JT, unbounded JT, signed `jg` JT, bad `.rodata` target JT, `call rax`, and `call [rdi+8]` (all `Partial`). |
| 6 | `larger_regions_beyond_128_blocks` | ELF64 & PE32+ 178-block functions above old `(128, 512)` cap resolving `Ready` with zero panic. |
| 7 | `region_budget_and_cancellation` | 541-block fail-closed `region_budget`, 10-block `--max-blocks 4` cache isolation, and `structure --max-lines 8`. |
| 8 | `partial_pseudocode_source_linked` | `cpuid`, `call rax`, writable `.data` JT, and `>512`-block `region_budget` barriers, valid `origins`, and CLI `--partial` / `--c-like` checks. |
| 9 | `separate_partial_vs_ready_scoring` | Mixed ELF64 with 2 `Ready` + 2 `Partial` functions verifying disjoint `whole_function_ready` vs `partial_with_linked_pseudocode` counts. |
| 10 | `cache_version_17_and_mcp_parity` | SQLite v5 version `17`, stale `16` miss, warm == `--no-cache`, and live stdio MCP parity for both `Ready` and `Partial`. |

## Separate Scoring Policy

`score.py` always emits `whole_function_ready` and
`partial_with_linked_pseudocode` as separate, non-overlapping top-level summary
fields alongside `passed_groups / total_groups`. Partial linked listings never
inflate `whole_function_ready`.

## Reproduction Commands

### Windows (PowerShell)

```powershell
python evaluation/r4187/fixtures.py --out-dir target/r4187-fixtures --write-reference
python evaluation/r4187/score.py --self-test
python evaluation/r4187/score.py --revium target/r4186-baseline-revium.exe --output evaluation/r4187/baseline_results.json
python evaluation/r4187/score.py --revium target/release/revium.exe --output evaluation/r4187/results.json
```

### Linux / macOS

```sh
python3 evaluation/r4187/fixtures.py --out-dir target/r4187-fixtures --write-reference
python3 evaluation/r4187/score.py --self-test
python3 evaluation/r4187/score.py --revium target/r4186-baseline-revium --output evaluation/r4187/baseline_results.json
python3 evaluation/r4187/score.py --revium target/release/revium --output evaluation/r4187/results.json
```
