# R4.18.15 Frozen Blind Controls

Controls for **R4.18.15 — Stack objects (Memory SSA pilot) & repeat agent pilot**.

## Files
- `fixtures.py` — Pure Python 3 stdlib deterministic generator producing 10 passive, non-executed ELF64 (SysV) and PE32+ (Win64) fixtures under `target/r41815-fixtures/` and ground truth in `reference.json`.
- `reference.json` — Frozen fixture hashes, function VAs, stack-offset ground truth, and real-world `lua`/`minigzip` target offsets.
- `score.py` — Pure Python 3 stdlib blind scorer evaluating 10 control groups (`g1`–`g10`), including C99 `-std=c99 -Wall -Wextra` compilation, linked runtime truth harnesses, SQLite `v5` poisoned `v22` cache invalidation, and live stdio MCP `revium.view/1` checks.
- `baseline_results.json` — Pre-R4.18.15 baseline captured against `target/r41814-baseline-revium.exe`.

## Fixtures (`target/r41815-fixtures/`)
| Pair | Functions | Purpose |
| --- | --- | --- |
| `g1_disjoint_escape.{elf,pe}` | `fn_uncompress_style`, `fn_disjoint_spill_and_outparam`, `fn_disjoint_spill_rbp`, `fn_store_imm64_neg` | External PLT/IAT `ext_fill` escape, disjoint lower spill vs higher escaped slot, `[rbp-off]` frame-pointer variant, sign-extended `StoreImm64 -5` (`0xfffffffffffffffb`). |
| `g2_overlap_mixed.{elf,pe}` | `fn_partial_overlap_read`, `fn_adjacent_escaped_struct` | 8B→4B+4B partial overlap rejection; 8B+1B adjacent escaped struct with disjoint lower spill. |
| `g3_joins_and_loops.{elf,pe}` | `fn_diamond_clean_phi`, `fn_diamond_dirty_phi`, `fn_loop_disjoint_and_escaped`, `fn_loop_clean_counter` | Clean vs clobbered `MemoryPhi` joins, loop-carried disjoint survival, clean loop stack counter. |
| `g4_negatives.{elf,pe}` | `fn_indexed_stack_write`, `fn_sp_copy_escape`, `fn_dynamic_sp_unbalanced` | Full invalidation on `unknown_index`, `escape_sp_copy` (`escaped_all=true`), and unbalanced `unknown_sp`. |
| `g5_indirect_and_pure.{elf,pe}` | `pure_add7`, `fn_indirect_store_no_escape`, `fn_indirect_store_after_escape`, `fn_pure_verified_callee` | Indirect store without/with prior stack escape; pure `VerifiedSummary` leaf preserving local stack objects. |

## Control Groups (`score.py`)
1. `g1_disjoint_escape_elf_pe` — Disjoint survival, escape invalidation, `rbp`-frame variant, `StoreImm64 -5` readiness.
2. `g2_overlap_and_mixed_width` — `partial_overlap` barrier & use status; adjacent 8B+1B escaped struct.
3. `g3_diamond_and_loop_memory_ssa` — Clean/dirty `MemoryPhi`, loop disjoint+escaped, clean loop counter.
4. `g4_unknown_index_and_sp_copy_negatives` — Full invalidation on indexed writes, SP copies, unbalanced frames.
5. `g5_indirect_store_and_verified_call` — Indirect stores (no-escape vs post-escape) and pure verified leaf calls.
6. `g6_c99_compilation_and_linked_truth` — `gcc`/`clang -std=c99 -Wall -Wextra` (0 errors, 0 warnings) plus linked runtime harnesses for `fn_uncompress_style`, `fn_disjoint_spill_and_outparam` (`spill + out_val`), and `fn_store_imm64_neg` (`x + 0xfffffffffffffffb`).
7. `g7_real_world_lua_minigzip` — `minigzip` `0x40fec0` (`uncompress`), `lua` `0x421dc0` (`str_len`), `0x40a8b0` (`luaK_int`), `0x426450` (`luaH_getstr`), `0x407070` (`luaL_checknumber`).
8. `g8_cli_partial_memory_batch_parity` — Parity across `explain --json`, `memory --json`, `pseudocode --partial` (`Stack objects:`), `pseudocode --c-valid --json`, and `decompile-all --json` (`stack_summary`).
9. `g9_cache_version_tamper_and_overlay` — `ANALYSIS_VERSION == 23`, SQLite `v5` poisoned `v22` cache invalidation, determinism, `AnalystOverlay` non-collision with `stack_obj_*`.
10. `g10_mcp_view_parity` — Live stdio MCP `revium.view/1` checks for `stack_object`, `memory_ssa`, `memory_barrier`, parent ordering, `<= 128` caps, and `get_evidence` (`--allow-no-extensions` skips cleanly).

## Reproducing
```powershell
python evaluation/r41815/fixtures.py --write-reference
python evaluation/r41815/score.py --self-test
python evaluation/r41815/score.py --revium target/r41814-baseline-revium.exe --out evaluation/r41815/baseline_results.json
```

## Self-Test & Pre-R4.18.15 Baseline
- `--self-test`: **40/40** negative-detector checks passed.
- Baseline (`target/r41814-baseline-revium.exe`, `gcc.exe`, `win32`): **0/10** groups passed.
  - All 10 synthetic ELF64/PE32+ fixtures parse cleanly (`info`, `functions`, `explain`) with zero errors.
  - Notable pre-R4.18.15 soundness bug captured by fixtures: `g2_overlap_mixed.{elf,pe}::fn_partial_overlap_read` is `Ready` on baseline while emitting a 4-byte `Reload` at offset `-12` from an 8-byte `Store64` at `-16`.
  - Remaining failures are expected missing R4.18.15 contract surface (`analysis_version` 22 vs 23, missing `stack_memory`, missing `stack_object`/`memory_ssa`/`memory_barrier` view records, `minigzip` `0x40fec0` still `Partial`).
