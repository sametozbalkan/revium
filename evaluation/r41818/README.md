# R4.18.18 Frozen Blind Controls

Controls for **R4.18.18 — Interprocedural analysis and ABI recovery** (`ROADMAP.md#calls-and-abi-recovery`).

## Passive Analysis Invariant
All 14 synthetic ELF64 (SysV AMD64) and PE32+ (Win64) fixture binaries under `target/r41818-fixtures/` are hand-assembled directly from pure Python 3 stdlib byte sequences and are **never executed**. Only Revium's emitted `--c-valid` C99 source text is compiled with host `gcc`/`clang -std=c99 -Wall -Wextra -O2` and linked against generated C truth-vector harnesses inside a temporary directory.

## Files
- `fixtures.py` — Pure Python 3 stdlib deterministic generator emitting 14 passive ELF64/PE32+ fixtures and withheld ground truth in `reference.json`.
- `reference.json` — Frozen fixture hashes, function VAs/ends, exact `(va, file, len)` instruction/call spans, truth vectors, and full-corpus R4.18.17 baseline metrics.
- `score.py` — Pure Python 3 stdlib blind scorer evaluating 10 control groups (`g1`–`g10`), 44 `--self-test` negative/mutation detectors, SQLite `v5` poisoned `v24` cache invalidation, live stdio MCP parity, and compiled C99 linked truth-vector execution.
- `baseline_results.json` — Pre-R4.18.18 baseline captured against `target/r41817-baseline-revium.exe`.

## Synthetic Fixture Pairs (`target/r41818-fixtures/`)
| Pair | Purpose |
| --- | --- |
| `g1_abi_mixed_args.{elf,pe}` | Mixed integer + FP (`double`) arguments and returns (SysV `rdi`+`xmm0` vs Win64 `rcx`+`xmm1`), callee-saved preservation (`rbx`/`r12` on SysV, `rbx`/`rsi`/`rdi` on Win64), negative control for dead/unused ABI slot. |
| `g2_void_vs_return_clobber.{elf,pe}` | Ghidra-style trial semantics: consumed `rax` return vs `void` callees leaving live scratch `rax`/`xmm0`, plus volatile caller-saved scratch clobber (`r10`/`r11`/`rcx`) invalidating pre-call values. |
| `g3_tail_and_multicaller.{elf,pe}` | Tail-call forwarding (`jmp callee`), multi-caller distinct constant (`5, 10`) and register bindings sharing one callee, and diamond reuse with distinct per-site provenance. |
| `g4_modref_byte_ranges.{elf,pe}` | Mod/Ref byte-range writes (`[rdi+4]` SysV / `[rcx+8]` Win64, `[arg1+12]`), disjoint offset survival (`[rbx+0]`), updated offset observation, and opaque external PLT/IAT barrier negative control. |
| `g5_indirect_targets.{elf,pe}` | Bounded single RO pointer and 2-target RO table (`[fn_inc1, fn_inc2]`) with conservative clobber join (`r10`), vs writable `.data` global, register arg, and mixed RO table containing an opaque callee. |
| `g6_loops_and_sccs.{elf,pe}` | Verified direct call inside a counted loop, modifying call inside a loop (`[arg1+0]`), direct self-recursion (`fn_self_rec`), and 2-function mutually recursive SCC (`fn_even` <-> `fn_odd`). |
| `g7_value_trace_evidence.{elf,pe}` | Caller -> callee -> return/pointer-write -> caller's first-use chain, mixed verified internal + imported external call evidence separation, and opaque internal callee negative control. |

## Control Groups (`score.py`)
1. `g1_abi_mixed_args` — Mixed int/FP summaries & `call_evidence` on both ABIs, callee-saved preservation, zero fabricated unused ABI slot inputs.
2. `g2_void_vs_return_clobber` — Verified consumed return vs `void` scratch `rax`/`xmm0` (no fabricated return/consumer), pre-call volatile scratch invalidation.
3. `g3_tail_and_multicaller` — Tail forwarding to verified target, multi-caller reuse with distinct bindings, diamond reuse with distinct per-site provenance.
4. `g4_modref_byte_ranges` — Proven byte-range write effects, `unknown_memory_effects == false` for verified calls, opaque external call retains `memory_barrier == true` and `unknown_memory_effects == true`.
5. `g5_indirect_targets` — Bounded 1-target and 2-target RO indirect calls verified with conservative joined clobbers; RW global, register arg, and mixed-opaque tables stay unverified barriers.
6. `g6_loops_and_sccs` — Verified loop call, modifying loop call retaining proven write effect, self-recursion and mutual recursion terminating cleanly with `status == "Recursive"`, empty `preserved_regs`, and `UnknownBarrier`.
7. `g7_value_trace_evidence` — End-to-end caller -> callee -> write -> first-use verification, strict separation of `verified_summary` vs `import_name` declarations, opaque internal callee stays unverified.
8. `g8_assumptions_and_full_corpus` — `summary --local --json` assumption accounting (`unverified_internal_abi_calls` resolved for verified callers, retained for opaque callers, `imported_calls` tracked). With `--full-corpus`, gates `target/r410/{lua,minigzip}` over the 822 functions in `evaluation/reviews/r41811-function-scope.tsv`: `>= 442` Ready (`0` lost vs R4.18.17), `0` Ready `TC/LO`, and measurable reduction below R4.18.17's `341` Ready functions / `2048` emitted C99 `text` occurrences of `unverified_internal_abi` (`lua`: `312` / `1942`, `minigzip`: `29` / `106`).
9. `g9_version_cache_and_mcp` — `ANALYSIS_VERSION >= 25`, cold/warm determinism, stale `v24` `analysis_cache` invalidation preserving analyst note & rename, and live stdio MCP `describe_view` / `list_entities` / `get_listing` parity (honors `--allow-no-extensions`).
10. `g10_c99_runtime_truth_harnesses` — Compiles emitted `--c-valid` C99 with `gcc -std=c99 -Wall -Wextra -O2` (`0` errors, `0` warnings) and links/executes 24 independent truth-vector harnesses (12 functions × ELF64 & PE32+) checking exact runtime return values and output buffer memory bytes.

## Reproducing
```powershell
python evaluation/r41818/fixtures.py --out target/r41818-fixtures --reference evaluation/r41818/reference.json
python evaluation/r41818/score.py --self-test
python evaluation/r41818/score.py --revium target/r41817-baseline-revium.exe --fixtures target/r41818-fixtures --out evaluation/r41818/baseline_results.json
```
