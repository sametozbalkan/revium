# R4.18.9 — Local Stack SSA (`mem2reg`) & Real-World Compiler Idioms

Deterministic, offline Python 3 stdlib fixture generator and blind scorer for
milestone **R4.18.9**.

All fixtures are passive, synthetic, non-executed ELF64 SysV and PE32+ Win64
binaries generated into `target/r4189-fixtures/` (gitignored). Ground-truth
expectations live in [reference.json](reference.json).

## Wire Contract & Versioning Assertions

1. **Versioning & storage:**
   - `ANALYSIS_VERSION = 19` (`STALE_ANALYSIS_VERSION = 18`).
   - SQLite schema stays **v5** with the exact same 11 `analysis_cache` columns.
   - Stale `analysis_version = 18` cache entries MUST report `cache=miss` and recompute.
2. **Local stack SSA (`mem2reg`) & fail-closed discipline:**
   - Acyclic/diamond `[rbp-off]` / `[rsp+off]` and natural-loop stack slots lift to `Flow::Ready` with valid instruction source spans (every `assign.source.va` present in `graph.lines`, `len > 0`).
   - Loop-carried stack SSA preserves natural back-edges, loop-header `phis`, and zero-iteration exit edges to `Return`.
   - Escaped stack slots (`lea rdi, [rbp-4]; call ext_helper`), overlapping partial-width writes (64-bit `[rbp-8]` + 32-bit `[rbp-4]`), and dynamic/indexed stack accesses (`[rbp+rcx*4-0x10]`) MUST fail closed as `Flow::Partial` and never emit stale pre-escape constants.
3. **Visible, proven GCC `-fstack-protector` stack canary:**
   - Standard `fs:[0x28]` + `[rbp-8]` (`sub`) and omitted-FP `fs:[0x28]` + `[rsp+0x18]` (`xor`) sequences ending in `jne __stack_chk_fail@plt` lift to `Flow::Ready`.
   - Both the TLS `fs:[0x28]` / canary reference AND the `__stack_chk_fail` / noreturn branch MUST stay visibly present in both `flow.Ready` SSA and C-like pseudocode (never silently stripped).
   - Wrong TLS offsets (`fs:[0x30]`) and escaped canary slots MUST stay `Flow::Partial`. Returning non-`__stack_chk_fail` mismatch targets MUST NOT collapse/hide the mismatch path.
4. **16-byte SIMD zero-init idioms:**
   - `pxor xmm0, xmm0` + `movdqu [rdi], xmm0` and `movdqa [rbp-0x10], xmm0` lift to `Flow::Ready` with explicit zero-init evidence and linked spans.
   - Non-zero `xmm0` stores (`addsd; movdqu`), unsupported packed SIMD (`paddd`), and zero-stores into read-only `.rodata` MUST stay `Flow::Partial`.
5. **Biased & `-no-pie` RO jump tables:**
   - Biased `-no-pie` `abs64` (`sub edi, 10; cmp edi, 3; ja default; jmp [rax*8 + abs_ro_tbl]`) emits `Exit::Switch` keyed at **10, 11, 12, 13** (not `0..3`).
   - Biased PIC `rel32` (`sub edi, 5; cmp edi, 2; ja default; lea rcx, [rip + tbl]; movsxd rax, [rcx+rdi*4]; add rax, rcx; jmp rax`) emits `Exit::Switch` keyed at **5, 6, 7** (not `0..2`).
   - Writable `.data` absolute tables and signed-only `jg` bounds MUST stay `Flow::Partial` with no `graph.jump_tables`.
6. **Observed scalar compiler idioms:**
   - `setcc` with proven upper-bits (`sete; movzx`, `xor eax, eax; setne`), `cmov*` (`cmovns`, `cmovg`/`cmove`), 16-bit `cmp di`/`test di`, and `comisd`/`comiss` + `ja` lift to `Flow::Ready` (with `If` branch preserved for FP compares).
   - Naked `setne al` on live `eax` (`0x12345600`) must either stay `Partial` or preserve the upper-24-bit constant; `cmovg` after flag-clobbering variable shift (`shr edi, cl`) MUST stay `Partial`.
7. **Strict `Ready` vs. `partial_pseudocode` & CLI↔MCP parity:**
   - `Flow::Ready` reports MUST NOT populate `partial_pseudocode`.
   - `Flow::Partial` reports return `UNSUPPORTED` for MCP `get_listing(representation="pseudocode")` and match CLI `pseudocode --partial` for `representation="partial_pseudocode"` with valid `insn:` parents in `graph.lines`.
   - MCP `pseudocode` on the combined Ready fixture visibly preserves both the canary (`fs:[0x28]` + `__stack_chk_fail`) and shifted switch cases (`case 10:`..`case 13:`).

## Control Groups (10)

| # | Group | Coverage |
|---|---|---|
| 1 | `stack_ssa_acyclic_and_diamond` | ELF64 `-O0` `[rbp-off]` diamond (`42, 7, 10`) and PE32+ `[rsp+off]` spill/reload (`5`). |
| 2 | `stack_ssa_loops` | ELF64 `-O0` natural loop (`acc`, `i`, zero-trip exit) and `-O2` `[rsp+8]` spill across verified pure call. |
| 3 | `stack_ssa_fail_closed_negatives` | Escaped stack slot (`lea rdi, [rbp-4]`), overlapping 64/32-bit write, dynamic indexed `[rbp+rcx*4-0x10]`. |
| 4 | `stack_canary_visible_proven` | GCC `-fstack-protector` (`[rbp-8]` `sub` and `-O2` `[rsp+0x18]` `xor`) keeping canary & `__stack_chk_fail` visible. |
| 5 | `stack_canary_negatives` | `fs:[0x30]` wrong TLS offset, escaped canary slot, and returning non-`__stack_chk_fail` mismatch target. |
| 6 | `simd_zero_init_and_negatives` | `pxor`+`movdqu [rdi]` and `movdqa [rbp-0x10]` positives + `addsd`, `paddd`, RO `.rodata` store negatives. |
| 7 | `biased_nopie_ro_jump_tables` | `-no-pie` `abs64` (keys `10..13`), PIC `rel32` (keys `5..7`) + writable `.data` and signed `jg` negatives. |
| 8 | `scalar_compiler_idioms` | `sete; movzx`, `xor; setne`, `cmovns`, `cmovg`/`cmove`, 16-bit `cmp`/`test`, `comisd`/`comiss` + live-eax & clobbered-flag negatives. |
| 9 | `combined_real_world_and_tamper` | Combined ELF64 (canary+zero-init+loop+cmov) & PE32+ (`[rsp+off]` loop+comisd+cmov) + Partial sibling + SQLite v5 / `ANALYSIS_VERSION = 19` / stale `18` miss. |
| 10 | `cli_mcp_parity_and_separation` | `prepare` + live stdio MCP `get_listing` on Ready (canary + `mem2reg` + biased switch) and Partial (escaped stack), `ANALYSIS_VERSION = 19`, `--allow-no-extensions` fallback. |

## Self-Test & Pre-R4.18.9 Baseline

- **Self-test (`score.py --self-test`):** **26 / 26** seeded-fault detectors pass (covering forged `Ready`, leaked stale constants, broken spans, missing loop back-edge/phis, stripped canary/check branch, wrong TLS offset, collapsed returning mismatch, missing SIMD zero-init evidence, SIMD negatives, unshifted switch keys `0..3`/`0..2`, writable/signed jump tables, naked `setne` upper-bit corruption, clobbered `cmov` flags, wrong `ANALYSIS_VERSION = 18`, `partial_pseudocode` on `Ready`, MCP `pseudocode` on `Partial`, missing canary/shifted cases in MCP, and MCP `partial_pseudocode` row/parent mismatch).
- **Pre-R4.18.9 baseline (`target/r4188-baseline-revium.exe` → [baseline_results.json](baseline_results.json)):** **2 / 10** groups passed:
  - `[FAIL]` `stack_ssa_acyclic_and_diamond` (ELF `-O0` diamond `Partial` at `0x402008`)
  - `[FAIL]` `stack_ssa_loops` (both `-O0` and `-O2` loops `Partial`)
  - `[PASS]` `stack_ssa_fail_closed_negatives` (all 3 fail closed as `Partial`)
  - `[FAIL]` `stack_canary_visible_proven` (both canary variants `Partial`)
  - `[PASS]` `stack_canary_negatives` (fail closed as `Partial`)
  - `[FAIL]` `simd_zero_init_and_negatives` (both `movdqu`/`movdqa` zero-inits `Partial`)
  - `[FAIL]` `biased_nopie_ro_jump_tables` (`abs64` emitted unshifted keys `[0, 1, 2, 3]` instead of `[10, 11, 12, 13]`; `pic_rel32` `Partial` at `0x402045`)
  - `[FAIL]` `scalar_compiler_idioms` (`cmovns`, `cmovg_cmove`, `cmp16_test16`, `comisd_ja`, `comiss_ja` `Partial`)
  - `[FAIL]` `combined_real_world_and_tamper` (both combined Ready functions `Partial`; `analysis_versions=[18]`, stale v18 hit)
  - `[FAIL]` `cli_mcp_parity_and_separation` (`analysis_versions=[18]`, Ready canary/switch `Partial`)

## Reproduction Commands

### Windows (PowerShell)

```powershell
python evaluation/r4189/fixtures.py --out-dir target/r4189-fixtures --write-reference
python evaluation/r4189/score.py --self-test
python evaluation/r4189/score.py --revium target/r4188-baseline-revium.exe --out evaluation/r4189/baseline_results.json
python evaluation/r4189/score.py --revium target/release/revium.exe --out evaluation/r4189/results.json
```

### Linux / macOS

```sh
python3 evaluation/r4189/fixtures.py --out-dir target/r4189-fixtures --write-reference
python3 evaluation/r4189/score.py --self-test
python3 evaluation/r4189/score.py --revium target/r4188-baseline-revium --out evaluation/r4189/baseline_results.json
python3 evaluation/r4189/score.py --revium target/release/revium --out evaluation/r4189/results.json
```
