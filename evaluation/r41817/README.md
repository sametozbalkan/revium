# R4.18.17 Frozen Blind Controls

Controls for **R4.18.17 — Unified LLIL and extended instruction semantics** (`ROADMAP.md#llil-and-trace` & `#independent-semantic-validation`).

## Passive Analysis Invariant
All 14 synthetic ELF64 (SysV AMD64) and PE32+ (Win64) fixture binaries under `target/r41817-fixtures/` are hand-assembled directly from Python byte sequences and are **never executed**. Only Revium's emitted `--c-valid` C99 source text is compiled with host `gcc`/`clang -std=c99 -Wall -Wextra` and linked against generated C truth-vector harnesses inside a temporary directory.

## Files
- `fixtures.py` — Pure Python 3 stdlib deterministic generator emitting 14 passive ELF64/PE32+ fixtures and withheld ground truth in `reference.json`.
- `reference.json` — Frozen fixture hashes, function VAs/ends, exact `(va, file, len)` instruction spans, IEEE-754/table truth vectors, and full-corpus R4.18.16 baseline targets.
- `score.py` — Pure Python 3 stdlib blind scorer evaluating 10 control groups (`g1`–`g10`), 40 `--self-test` negative/mutation detectors, SQLite `v5` poisoned `v23` cache invalidation, live stdio MCP parity, and C99 linked truth-vector execution.
- `baseline_results.json` — Pre-R4.18.17 baseline captured against `target/r41816-baseline-revium.exe`.

## Synthetic Fixture Pairs (`target/r41817-fixtures/`)
| Pair | Purpose |
| --- | --- |
| `g1_int_mem_alu.{elf,pe}` | `test byte [mem], imm`, `add/sub/xor r64, [mem]`, `add r32, [mem]`, `cdqe`, `mul r64`, `shr word [mem], imm`; negatives: `lock add`, `fs: add`, RO `.rodata` write. |
| `g2_shifts_rotates.{elf,pe}` | `shr r32, 1`, `shl r64, 1`, `sar r64, cl`, `shr r32, cl`, `ror r64, imm`, `rol r32, imm`, `count == 0` identity; negatives: `shr eax, 2; jo`, `rol rax, 3; je`, `ror rax, 5; js`. |
| `g3_knownbits_width.{elf,pe}` | Redundant low-32 mask elision (`mov eax, arg1; mov ecx, -1; and rax, rcx`), `and`/`or` bit facts, wrapping `add eax, 1`, narrow writes (`al`/`ax`/`ah`), `or eax, 0x100; movzx eax, al`. |
| `g4_sse_scalar.{elf,pe}` | `movsd` load/rodata/reg-reg/store, `pxor + movups` zero-fill, `addsd`/`subsd`/`mulsd`/`divsd`, `cvtsi2sd`, `cvttsd2si`, `comisd`/`ucomisd`; negatives: `vmovsd`, non-zero `movups`, RO `.rodata` `movsd` store, unclosed `[rsp+0x10]` `movsd`. |
| `g5_movsxd_mixed_mem.{elf,pe}` | `movsxd rax, [base+idx*4+0x10]` (`pqdownheap` shape), `movzx` byte/word, static RO table load, `lea [idx*8+0x10]`, `imul`; negatives: writable `.data` table load, partial overlapping alias. |
| `g6_flags_cmov_setcc.{elf,pe}` | `sete`/`setne`/`setg`/`seta`/`setbe`, `cmovne32` (zero-ext upper 32 even when false), `cmovns`/`cmove`/`cmova`/`cmovs`, narrow `cmp r8, [mem]` / `cmp [mem], r8`, `test ah, 0x08`; negatives: `cmovcc`/`setcc`/`jcc` after `cpuid`. |
| `g7_nop_stack_stops.{elf,pe}` | Multi-byte `nop` (`0f 1f 40 00`), `xchg ax, ax` (`66 90`); negatives: unclosed `[rsp+0x18]` stop with no post-`Opaque` leak, non-FP `rbp` reuse, unverified call barrier. |

## Control Groups (`score.py`)
1. `g1_unified_int_mem_alu` — Both Trace & LLIL concrete with exact `(va, file, len)` spans and `Flow::Ready`; negatives fail closed.
2. `g2_shifts_rotates` — Widths, count masking (`32`/`33`/`64`/`65`), `0`-count identity; undefined `OF`/`ZF`/`SF` branches stay `Partial`.
3. `g3_knownbits_width` — Raw `--ssa` preserves `&` while `--c-like` elides redundant low-32 mask; narrow writes preserve high bits; `or 0x100; movzx al` retains `& 0xff`.
4. `g4_sse_scalar` — Both Trace & LLIL concrete for scalar SSE ops; `vmovsd`, non-zero `movups`, RO store, and unclosed `[rsp]` fail closed.
5. `g5_movsxd_mixed_mem` — Zero `sign_extend_read_le64` display text, `IndexedLoad` `bits: 32`, `memory --json` `bits: 32, signed: true`; RW table never labeled `StaticTableWord`.
6. `g6_flags_cmov_setcc` — Both Trace & LLIL concrete for `setcc`, `cmovcc`, narrow `cmp`, `test ah`; unknown-flag consumers stay `Partial`.
7. `g7_nop_stack_stops` — NOP idioms `Ready`; unclosed `[rsp+0x18]` stops at `Opaque(UnknownStack)` with zero leak; non-FP `rbp` fabricates zero stack slots; call barrier clears `ZeroFillField16`.
8. `g8_llil_trace_consistency_and_corpus` — Zero `trace_only`, zero `TC/LO`, 100% exact `(va, file, len)` span parity across `g1`–`g7`. With `--full-corpus`, also gates `target/r410/{lua,minigzip}`: `>= 421` Ready (`0` lost), `0` `sign_extend_read_le64` in `minigzip:pqdownheap@0x40dcf0`, Ready `TC/LO <= 25` (from `141`), Total `TC/LO <= 120` (from `632`).
9. `g9_version_cache_and_mcp` — `ANALYSIS_VERSION >= 24`, stale `v23` `analysis_cache` invalidation with analyst note/rename preserved, cold/warm determinism, and live stdio MCP `describe_view` / `list_entities` / `get_listing` parity (honors `--allow-no-extensions`).
10. `g10_determinism_ssa_and_c99_truth` — Bit-exact repeated JSON runs, raw `--ssa` immutability, and compiled C99 `-std=c99 -Wall -Wextra` linked truth-vector execution across `g1`–`g6` (ELF64 & PE32+) including 4-byte `movsxd` guard (`0xdeadbeef`), `0x1122334455667788` narrow-write preservation, wrapping `0x7fffffff + 1`, `cmovne32` false zero-ext, and IEEE-754 `-0.0`/`qNaN`/subnormal bit-exact vectors.

## Reproducing
```powershell
python evaluation/r41817/fixtures.py --out target/r41817-fixtures --reference evaluation/r41817/reference.json
python evaluation/r41817/score.py --self-test
python evaluation/r41817/score.py --revium target/r41816-baseline-revium.exe --fixtures target/r41817-fixtures --out evaluation/r41817/baseline_results.json
```
