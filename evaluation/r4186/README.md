# R4.18.6 — Instruction Semantics Control Suite

Deterministic, offline Python 3 stdlib fixture generator and blind scorer for
milestone **R4.18.6** (*Instruction semantics*).

All fixtures are passive, synthetic, non-executed ELF64 SysV and PE32+ Win64
binaries generated into `target/r4186-fixtures/` (gitignored). Ground-truth
expectations live in [reference.json](reference.json).

## Mandatory 6-Question Pre-Feature Open-Source Reuse Review

Per [docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md#before-each-feature):

1. **What user problem is measured?**
   In R4.18.5 sweeps and historical C/C++/Rust controls, common x86-64 integer
   and scalar FP patterns still stop `Flow` as `Partial` or risk imprecise
   semantics: narrow `test` (8/16-bit reg/imm/mem) and `sets`/`js` flag
   consumers, `movzx`/`movsx` extensions and bounded `.rodata` indexed byte
   tables (`rust_grid_choice` shape), variable shifts (`shl`/`shr`/`sar`/
   `rol`/`ror` by `cl`) requiring explicit count masking and `flags_unknown`
   barriers, `bt` (only `CF` defined, `ZF` undefined), scalar SSE arithmetic /
   `.rodata` `f64` constants / `cvtt*` truncations / IEEE-754 unordered-aware
   `ucomi*` comparisons, and SysV/Win64 FP argument, return, and XMM clobber
   handling. Unknown effects (AVX, x87, packed SSE, MXCSR, `fs:[0x28]` stack
   canaries) must continue to fail closed as `Partial`.
   GUI, CLI, and MCP must expose the same C-like output, types, and spans.

2. **What already exists?**
   - Revium already uses `iced-x86 1.22.0` for x86-64 decoding, `object 0.41.0`
     for ELF/PE parsing, `Slot(0..=15)` for GPRs, `Slot(16)` for `ZF`,
     `Slot(17..=141)` for red-zone stack slots, `Slot(142)` for `FIELD_WRITE`,
     and `ANALYSIS_VERSION = 15` with SQLite schema v5 (11 columns in
     `analysis_cache`).
   - Reviewed upstream references in
     [docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md): Ghidra
     x86-64 SLEIGH/cspec (explicit count masking, `ucomi*` unordered `PF`
     condition, ABI FP slots), LLVM `InstCombine` (IEEE-754 `NaN` propagation
     for `fsub x, x`), and Wazabin/Icicle SLEIGH comparisons. No external
     decompiler, lifter, or compiler is imported or executed.

3. **What should we own?**
   Extend Revium's native `iced-x86` → IR → SSA → C-like pipeline directly
   rather than adopting SLEIGH or an external lifter at this stage. SLEIGH
   requires translating p-code back into Revium spans, ABI contracts, and
   `Flow` fail-closed rules, and adds build/provenance/data-review cost without
   fixing Revium's ABI or flag-barrier contract. Extending the native IR keeps
   every byte span, provenance tag, and unknown barrier under one owned Rust
   model.

4. **Can we ship and maintain it?**
   Zero new Cargo dependencies; offline Python 3 stdlib only for fixtures and
   blind scoring. All binary inputs and CLI outputs are treated as untrusted
   data. Project SQLite schema remains **v5** (unchanged 11 `analysis_cache`
   columns). `ANALYSIS_VERSION` bumps from `15` to `16` so cached R4.18.5
   reports cleanly miss and recompute. Works identically on Windows and
   Linux/macOS with zero unsafe code or external runtime requirements.

5. **How would we know it helped?**
   All 10 control groups in `evaluation/r4186/` score the exact same passive
   ELF64/PE32+ binaries before (`target/r4185-baseline-revium.exe`) and after
   R4.18.6, paired with `>= 12` seeded-fault detectors in `score.py --self-test`.
   A change is rejected if it turns any negative control into `Ready`, folds
   `subsd xmm0, xmm0` to `0.0`, emits bare C casts for `cvtt*`, drops
   unordered-`NaN` checks on `ucomisd jb/jbe/je`, drops shift count masking,
   loses span links back to `graph.lines`, serves stale `analysis_version = 15`
   cache hits, or breaks CLI/MCP parity.

6. **What was decided?**
   Accepted: freeze the R4.18.6 wire contract and 10 control groups below
   before implementation begins. Defer any SLEIGH dependency decision until
   post-R4.18.6 sweeps show whether remaining instruction gaps justify it.

## Frozen R4.18.6 Wire Contract

1. **Cache & version (`analysis_cache`):**
   - SQLite schema stays **v5** with the exact same 11 columns:
     `input_sha256`, `debug_sha256`, `recipe_hash`, `analysis_version`,
     `schema_version`, `query_kind`, `scope`, `flags_hash`, `payload`,
     `payload_sha256`, `last_used`.
   - `ANALYSIS_VERSION = 16` (bumped from `15`).
   - Any cached row with `analysis_version = 15` MUST report `cache=miss` and
     recompute under version `16`.

2. **Scalar FP types (`Type` enum in `flow` JSON):**
   - Existing variants preserved: `"Word32"`, `"Bool"`, `"Address64"`, `"Wide64"`.
   - New variants: `"Float32"`, `"Float64"`.

3. **Contiguous XMM slot numbering (`Slot(u8)`):**
   - Existing slots unchanged:
     - `0..=15`: GPRs (`rax`, `rcx`, `rdx`, `rbx`, `rsp`, `rbp`, `rsi`, `rdi`,
       `r8`, `r9`, `r10`, `r11`, `r12`, `r13`, `r14`, `r15`).
     - `16`: `ZF` (`condition`).
     - `17..=141`: red-zone stack slots (`offset` in `-128..=-4`, `145 + offset`).
     - `142`: `FIELD_WRITE` (terminal symbolic store sink).
   - New contiguous XMM slots (`16` slots, `COUNT = 159`):
     - `143..=158`: `xmm0..=xmm15` (`xmm_slot(n) = Slot(143 + n)` for `n in 0..16`).

4. **IEEE-754 floating-point predicate enum (`FloatPred`, `serde(rename_all = "snake_case")`):**
   - `"gt"` (`ja`: ordered `a > b`, `!CF && !ZF`)
   - `"ge"` (`jae`: ordered `a >= b`, `!CF`)
   - `"lt_or_unordered"` (`jb`: `CF`, `a < b || isnan(a) || isnan(b)`, i.e. `!(a >= b)`)
   - `"le_or_unordered"` (`jbe`: `CF || ZF`, `a <= b || isnan(a) || isnan(b)`, i.e. `!(a > b)`)
   - `"eq_or_unordered"` (`je`: `ZF`, `a == b || isnan(a) || isnan(b)`)
   - `"ne_or_ordered"` (`jne`: `!ZF`, `a != b && !isnan(a) && !isnan(b)`)
   - `"unordered"` (`jp`: `PF`, `isnan(a) || isnan(b)`)
   - `"ordered"` (`jnp`: `!PF`, `!isnan(a) && !isnan(b)`)

5. **Variable shifts & `flags_unknown` barrier:**
   - 32-bit variable shifts/rotates (`shl`/`shr`/`sar` `eax, cl`) MUST render
     explicit count masking `& 31u` (or `& 0x1fu`) in C-like output.
   - 64-bit variable shifts/rotates (`shl`/`shr`/`sar`/`rol`/`ror` `rax, cl`)
     MUST render explicit count masking `& 63u` / `& 63ull` (or `& 0x3fu` /
     `& 0x3full`) in C-like output.
   - Flag barrier: `shl`/`shr`/`sar` by `cl` leaves flags undefined when the
     masked count is zero; `shl eax, cl; je` and `sar rax, cl; js` MUST stay
     `Partial` (`flags_unknown`).
   - `bt` flag semantics: `CF` is defined to the tested bit (`bt edi, 5; setc al`
     and `bt rdi, rsi; jb` may resolve `Ready`); `ZF`/`OF`/`SF`/`AF`/`PF` are
     undefined (`bt edi, 5; je` MUST stay `Partial`).

6. **IEEE-754 soundness & explicit conversions:**
   - `subsd xmm0, xmm0` MUST NOT constant-fold to `0.0` (`NaN - NaN = NaN`).
   - `cvttsd2si` / `cvttss2si` (32-bit and 64-bit) MUST render with an explicit
     truncation helper (e.g. `cvttsd2si32(...)`, `cvttsd2si64(...)`,
     `cvttss2si32(...)`, or `trunc_f64_to_i32(...)`), never a bare C cast
     `(int32_t)x` / `(int64_t)x`.
   - `ucomisd`/`ucomiss` `jb`, `jbe`, and `je` MUST render unordered-aware
     predicates (e.g. `!(a >= b)`, `!(a > b)`, `is_unordered`/`isnan`, or
     `|| ...`), never bare `<`, `<=`, or `==`.
   - Compiler NaN-safe equality (`ucomisd; jne; jp`) must preserve both ordered
     and unordered rejection semantics.

7. **`Op::AbiCall` FP fields (`#[serde(default)]` backwards compatible):**
   - Existing fields preserved: `target`, `args`, `arg_count`, `wide_args`,
     `wide_return`, `clobbered_mask`, `provenance`, `import_name`, `tail`,
     `noreturn`.
   - New FP fields:
     - `fp_args: u8` — bit `i` set when positional argument `i` is passed in an
       XMM register (supports mixed Win64 slots `0..=3`, e.g. `rcx`, `xmm1`,
       `r8`, `xmm3`).
     - `fp_return: Option<Type>` — `"Float32"` or `"Float64"` when return value
       is in `xmm0` (`skip_serializing_if = "Option::is_none"`).
     - `xmm_clobbered_mask: u16` — bit `n` set when `xmm{n}` is invalidated
       across the call (SysV clobbers `0xffff`; Win64 clobbers volatile
       `xmm0..=xmm5` = `0x003f` and preserves callee-saved `xmm6..=xmm15` unless
       overwritten without save/restore).

8. **Unknown effects fail closed & MCP parity:**
   - AVX (`vaddsd`), x87 (`fld`), packed SSE (`addpd`), MXCSR (`stmxcsr`), and
     segment-register stack canary (`fs:[0x28]`) MUST stay `Partial` without
     fabricated pseudocode.
   - Every `Assign.source` span in `flow.Ready` MUST have `len > 0` and match a
     real instruction VA in `graph.lines`.
   - Live stdio `revium mcp` (`prepare` → `preview` → `mcp` →
     `get_listing(representation="pseudocode")`) MUST match CLI
     `pseudocode --c-like` row-for-row (skippable only with
     `--allow-no-extensions`).

## Control Groups (10)

| # | Group | Coverage |
|---|---|---|
| 1 | `test_and_narrow_flags` | ELF64 & PE32+ narrow `test` (8/16/32/64-bit reg/imm/mem, `js`, `sets al`, signed/unsigned flag consumers). |
| 2 | `mov_extensions_and_bounded_table` | ELF64 & PE32+ `movzx`/`movsx` (8/16→32/64 reg & mem), red-zone & stack `u32` store/load, bounded 16-byte `.rodata` indexed table read (`rust_grid_choice` shape), plus negative unbounded indexed `.rodata` load (must stay `Partial`). |
| 3 | `variable_shifts_and_flag_barrier` | ELF64 `shl/shr/sar eax, cl` (`& 31u`) and `shl/shr/sar/rol/ror rax, cl` (`& 63u`/`& 63ull`), plus negative `shl eax, cl; je` and `sar rax, cl; js` (must stay `Partial`). |
| 4 | `bt_and_flag_consumers` | ELF64 `bt edi, 5; setc al`, `bt rdi, rsi; jb`, multi-consumer `cmp rdi, 10; ja; je`, plus negative `bt edi, 5; je` (must stay `Partial`, `ZF` undefined). |
| 5 | `sse_scalar_arith_and_constants` | ELF64 & PE32+ `f64` `.rodata` constant load, `f64`/`f32` scalar `add/sub/mul/div`, `f64` field read/write, plus soundness control `subsd xmm0, xmm0` (must NOT fold to `0.0`). |
| 6 | `sse_conversions` | ELF64 & PE32+ `cvtsi2sd` (32/64), `cvtsi2ss`, `cvttsd2si` (32/64), `cvttss2si`, `cvtss2sd`, `cvtsd2ss` with exact `Float32`/`Float64` types and explicit `cvtt*` truncation helpers. |
| 7 | `ieee754_ucomi_unordered_nan` | ELF64 `ucomisd` with `ja`, `jae`, `jb`, `jbe`, `je`, `jne`, `jp`, `jnp`, compiler NaN-safe equality (`ucomisd; jne; jp`), and `ucomiss` `jb` with unordered-aware C-like predicates. |
| 8 | `abi_fp_args_returns_and_clobbers` | ELF64 SysV (`exp@plt`, `sink_double@plt`, negative `xmm6` clobber) and PE32+ Win64 (mixed positional int/FP args in slots 0..3, callee-saved `xmm6` save/restore, negative volatile `xmm5` live across call, negative unsaved `xmm6` clobber). |
| 9 | `unknown_effects_block_claims` | ELF64 fail-closed negative controls: AVX (`vaddsd`), x87 (`fld`), packed SSE (`addpd`), `stmxcsr`, and `fs:[0x28]` stack canary (all must remain `Partial`). |
| 10 | `cache_version_16_and_mcp_parity` | SQLite v5 `analysis_cache` version `16`, stale `15` → `miss`, warm reopen == `--no-cache`, and live stdio MCP parity (`prepare` → `preview` → `mcp`). |

## Reproduction Commands

### Windows (PowerShell)

```powershell
python evaluation/r4186/fixtures.py --out-dir target/r4186-fixtures --write-reference
python evaluation/r4186/score.py --self-test
python evaluation/r4186/score.py --revium target/r4185-baseline-revium.exe --output evaluation/r4186/baseline_results.json
python evaluation/r4186/score.py --revium target/release/revium.exe --output evaluation/r4186/results.json
```

### Linux / macOS

```sh
python3 evaluation/r4186/fixtures.py --out-dir target/r4186-fixtures --write-reference
python3 evaluation/r4186/score.py --self-test
python3 evaluation/r4186/score.py --revium target/r4185-baseline-revium --output evaluation/r4186/baseline_results.json
python3 evaluation/r4186/score.py --revium target/release/revium --output evaluation/r4186/results.json
```
