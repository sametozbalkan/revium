# R4.18 · Decompiler optimization, structuring, analyst overlays, and LLIL/summary bridge evaluation

Frozen before implementing any R4.18 Rust engine code. All 24 fixtures (12 archetypes × System V AMD64 ELF64 and Windows x64 PE32+) are passive, completely stripped binaries with zero symbols or debug sections. Withheld ground-truth expectations live strictly in [reference.json](reference.json) and are consulted only by [score.py](score.py) after saving analyzer predictions.

## Pre-feature open-source reuse review (R4.18)

Recorded before editing Rust engine code, following [CODEX.md](../../CODEX.md#open-source-research-before-every-feature) and [docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md#before-each-feature).

| Question | R4.18 optimization, structuring, overlays & LLIL/summary bridge |
|---|---|
| **What user problem is measured?** | Analysts reading Revium's C-like pseudocode currently hit redundant masks (`((arg1 & 0xffu) & 0xffu)`), double bitwise complements (`~(~x)`), chained valid shifts (`(x << 2u) << 3u`), unsimplified negated guards (`if (!((int32_t)arg1 < (int32_t)arg2))`), explicit `block_.../goto/phi` fallbacks on sequential diamonds and branches inside loops, missing analyst rename/type overlays in pseudocode, `Flow::Partial` on shared direct leaf calls (`summarized_call_in_pseudocode`), and `Flow::Partial` on common real-world Lua/minigzip ops (`cmp dword [arg1+0x18], 0x1c4f`, `sar`, `movsxd`, non-entry `endbr64`). Contrary cases: nonzero high bits before `movzx` MUST keep `& 0xffu` (`arg1 = 0x1234` → `0x34`, never `0x134`); chained shifts totaling ≥ 32 (`<< 20u << 16u`) MUST yield `0`, never `<< 4u`; conditional `div32` MUST stay guarded against division by zero. |
| **What already exists?** | Locally: `revium-analysis/src/semantics/flow/{reduce.rs, c_like.rs, c_like/expr.rs, c_like/paths.rs}`, R4.16 `types.rs` + v4 project `SetTypeDecision`/`Rename`/`Undo`, and R4.17 `CallSummary` + layered pure-Rust LLIL (`llil.rs`, which already decodes `sar` and `movsxd`). Upstream design references ([docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md)): (1) Ghidra `ruleaction.cc` (`f1a091f8`, Apache-2.0, lines 209–220) high-bit guard for zero-extension simplification; (2) LLVM `InstCombineSelect.cpp` (`a71ad242`, Apache-2.0 with LLVM exception, lines 476–485) documenting why trapping division/side effects cannot be hoisted across a selection guard; (3) structured control-flow / SESE region recovery principles (dominator/postdominator single-entry/single-exit regions as used in Ghidra/angr, retaining explicit `goto`/`phi` on uncertain shapes). |
| **What should we own?** | Keep all simplification, structuring, overlay projection, and LLIL/summary bridging inside Revium's own pure-Rust `revium-analysis` and `revium-cli` layers. Adapt the bounded Ghidra high-bit guard and LLVM trap/division movement guard directly over `flow/reduce.rs` while keeping `Program` SSA immutable. Extend `flow/c_like/paths.rs` with bounded SESE structuring for sequential diamonds and branches inside natural loops (keeping `explicit` `block_.../goto/phi` whenever shape or dominance is uncertain). Bridge R4.17 `CallSummary` + LLIL ops (`cmp [mem], imm`, `sar`, `movsxd`, non-entry `endbr64`) into `Flow`/`Program` instead of pulling in external decompilers or solvers. |
| **Can we ship and maintain it?** | **Zero new dependencies**, zero `unsafe` code, fully offline, deterministic output across System V AMD64 ELF64 and Windows x64 PE32+ (macOS arm64 host tested; Windows/Linux replay deferred to cross-host gate). Existing Apache-2.0 / Apache-2.0-with-LLVM-exception references are consulted strictly as design principles (no upstream code copied). Old v4 project journals stay fully compatible because analyst names/types are applied as a read-time overlay. |
| **How would we know it helped?** | Freeze 24 stripped ELF64/PE32+ fixtures ([fixtures.py](fixtures.py)), withheld [reference.json](reference.json), blind [score.py](score.py) (8/8 self-tests), and R4.17 baseline run ([baseline_results.json](baseline_results.json)) before changing any Rust code. Independently grade `expression_simplification`, `contrary_guards`, `structured_control_flow`, `analyst_overlay`, `call_summary_bridge`, `real_world_ops`, `span_coverage`, and `semantic_equivalence`, while tracking `total_temp_declarations` and `total_render_ms` separately from semantic correctness. Reject any pass that breaks a contrary guard, drops SSA immutability, loses a source span, or fabricates a VA. |
| **What was decided?** | **Accepted (native pure-Rust passes over immutable SSA + SESE structuring + read-time analyst overlays + R4.17 `CallSummary`/LLIL bridge; zero new dependencies).** Reopen only if measured real-world replay shows unresolved irreducible control flow or semantic mismatches requiring a separate IR design. |

## Fixture matrix (12 archetypes × ELF64 & PE32+ = 24 stripped binaries)

| # | Archetype | Category | What it tests | Contrary case / invariant |
|---:|---|---|---|---|
| 1 | `redundant_copies_and_constants` | `expression_simplification` | Copy chain, `+0`, `*1`, and foldable constant add (`10 + 5`) | 100% instruction span coverage; no `+ 0u`, `* 1u`, or `10u + 5u` |
| 2 | `zero_ext_proven_zero_high` | `expression_simplification` | `and eax, 0xff; movzx eax, al; add eax, 3` (Ghidra `ruleaction.cc` positive case) | Redundant double `& 0xffu` eliminated while preserving all instruction spans |
| 3 | `zero_ext_nonzero_high_contrary` | `contrary_guards` | `or eax, 0x100; movzx eax, al` (Ghidra `ruleaction.cc` guard) | Mask `& 0xffu` MUST remain; `arg1 = 0x1234` → `0x34`, never `0x134` |
| 4 | `bitmask_and_shift_combines` | `expression_simplification` | `and 0xff; and 0x3f; not; not; shl 2; shl 3` | Narrowed mask `0x3fu`, no double `~(~`, combined shift `<< 5u` |
| 5 | `shift_overflow_contrary` | `contrary_guards` | `shl eax, 20; shl eax, 16; add eax, arg2` | Total shift `36 >= 32` MUST evaluate to `arg2`, never `(arg1 << 4) + arg2` |
| 6 | `side_effect_trap_guard_contrary` | `contrary_guards` | Zero-divisor check guarding `div r10d` (LLVM `InstCombineSelect.cpp`) | `div32` MUST stay inside guard; `arg2 = 0` returns `0` without trapping |
| 7 | `negated_branch_conditions` | `structured_control_flow` | Single-arm `cmp; jl done; add eax, 10` | Clean comparison operator (`>=` or `<`) instead of `if (!(...))`; signed boundary vectors |
| 8 | `sequential_diamonds` | `structured_control_flow` | Two sequential `if/else` diamonds (7 basic blocks) | Structured without `goto` or `phi()`, exact semantics, 100% spans |
| 9 | `branch_inside_loop` | `structured_control_flow` | Countdown loop containing an inner parity `if/else` diamond (7 basic blocks) | Structured loop + inner `if/else` without `goto` or `phi()`, 100% spans |
| 10 | `analyst_names_and_types_overlay` | `analyst_overlay` | Stripped `[arg1+0] + [arg1+4]` imported into temp project | `rename sum_pair` + `set-type field:<arg1>:+0x4 "uint32_t count"` appear, survive reopen, and `undo` restores default |
| 11 | `summarized_call_in_pseudocode` | `call_summary_bridge` | Caller calling the same leaf `helper` twice (`arg1`, then `arg2`) | Bridges R4.17 `CallSummary` into `Flow::Ready` calling `sub_<helper>` twice; 100% caller spans |
| 12 | `real_world_ops_lifted` | `real_world_ops` | Entry + jump-target `endbr64`, `cmp dword [arg1+0x18], 0x1c4f`, `sar eax, 1`, `movsxd rax, eax` | Lifts Lua/minigzip blockers to `Flow::Ready` 64-bit signed-result pseudocode |

## Reproduce

```sh
export PATH="$HOME/.cargo/bin:$PATH"
python3 evaluation/r418/fixtures.py target/r418-fixtures
python3 evaluation/r418/score.py --self-test
python3 evaluation/r418/score.py --cli target/release/revium --fixtures target/r418-fixtures --out evaluation/r418/baseline_results.json
```
