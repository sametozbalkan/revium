# R4.15.6 · SLEIGH semantic evaluation controls

Research only. Keep all upstream repositories, compiled specifications, and build outputs outside the Revium workspace. This evaluation extends the [R4.15.2 feasibility controls](../r4152/README.md) from decode/display/op-count checks to full semantic verification of values, flags, register lanes, memory effects, source spans, negative controls, and cold/warm/packaging costs against Revium's native x86-64 path.

## Pre-feature open-source reuse review

Recorded before running any Wazabin measurement, following [CODEX.md](../../CODEX.md#open-source-research-before-every-feature) and [docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md#before-each-feature):

| Question | R4.15.6 record |
|---|---|
| **What user problem is measured?** | On the 64 held-out Lua/minigzip selections (R4.15–R4.15.5), 12/64 produce complete linked output and 52/64 stop partially, including 15 expanded stops at opaque instruction effects (e.g. `cmp [rdi+0x40], 0`, `add [rbx+8], rcx`, `mov r9d, [rdi+0x14b4]`, `mov [rsp+8], rdx`, `mov rax, fs:[0x28]`, plus context-dependent blockers such as `lea edi, [rbp+rbp]` and mid-block `endbr64` — note that in isolated single-instruction tests `lea edi, [rbp+rbp]` lifts to `ScaledAdd` and `endbr64` at `i == 0` lifts to `EntryMarker`). Contrary case: an invalid encoding (`lock mov`, `lea rax, rax`), truncated prefix (`0x48`), or partial register/flag subtlety (`cmove32` when `ZF=0`, `mov ah, bl`, `ud2`, `syscall`) must never be silently mis-modeled as a valid effect or NOP. |
| **What already exists?** | Revium natively uses `iced-x86 1.22` + handwritten Rust semantics (`revium-analysis`). Primary upstream candidate: `wazabin/sleigh` (`ad1a84a932bf2fb32053be3c60a119077fe0d02e`, MIT) paired with two pinned Ghidra-derived x86-64 SLEIGH trees: `Garfield1002/open_sleigh` (`d8ae24cb1cb0d1b185424870ef74b1c88efc99b0`, tree `b12809716530edd0a6593a00c10e1fa22a05280d`) and `icicle-emu/ghidra` (`50230050fa58bd40d5a96cab9c167fc55bc92a76`, tree `b3682c90b75b736843db32799969a9b2321f9ff4`). Earlier R4.15.2 verified decode/display/op-count on 8+1 inputs only; semantic equivalence, upstream issue `#14` (decode succeeding before operand/emit failure), and cold/warm/memory/packaging costs remained unmeasured. |
| **What should we own?** | Compare keeping Revium's native `iced-x86` lifter, adopting Wazabin directly as a library dependency, adapting a bounded p-code translation layer, or implementing targeted native instruction families. Keep one independent Revium engine and evidence model. |
| **Can we ship and maintain it?** | `wazabin-sleigh` is MIT, `open_sleigh` / Ghidra `.slaspec`/`.sinc` are Apache-2.0 with mandatory `NOTICE` attribution. `wazabin-sleigh` pulls `pest` → `pest_stack_guard` → `stacker` → `psm` → `cc` (C/assembly build step) and requires shipping or compiling multi-megabyte SLEIGH tables offline. Measure exact dependency/binary/spec footprint and host parity on Windows x86-64 and Ubuntu/WSL2 x86-64 (macOS arm64 remains deferred). |
| **How would we know it helped?** | Freeze 40 passive x86-64 cases (32 positive across 54 concrete input vectors + 8 negative/truncated/illegal/opaque controls) and Revium's native baseline **before** running Wazabin. Independently evaluate flat p-code on both pinned definition trees in forward and reverse order. Compare semantic accuracy, lane/flag fidelity, negative-control rejection, cold compile vs. warm precompiled deserialize time, warm per-instruction latency, peak RSS, and artifact sizes. Reject adoption if semantic regressions, silent illegal-instruction acceptance, or unacceptable build/packaging/IR-translation costs outweigh the coverage gain. |
| **What was decided?** | **Deferred.** Recorded in [docs/36-r4156.md](../../docs/36-r4156.md) after matched Windows x86-64 (`rustc 1.99.0`) and Ubuntu/WSL2 x86-64 (`rustc 1.93.1`) runs (macOS arm64 untested). Keep Revium's single native engine for R4.16–R4.18; reopen Wazabin (`icicle_ghidra` tree first) under the documented coverage, multi-arch (R6), or multi-op IR triggers. No dependency or product source file was changed. |

## Frozen 40-case control suite

Generated deterministically by [build_controls.py](build_controls.py) into [controls.json](controls.json) (64-bit mode: `longMode=1`, `addrsize=2`, `opsize=1`, `VA=0x1000`, little-endian):

- **R4.15.2 continuity (8 cases):** `copy64`, `add32`, `sub64`, `compare32`, `load64`, `store32`, `address64`, `negative32`.
- **Register lanes & extensions (6 cases):** `mov8_low` (`mov al, bl`), `mov8_high` (`mov ah, bl`), `mov16` (`mov ax, bx`), `movzx32_8`, `movsx64_32`, `xor32_self`.
- **Shifts, multiply, flags & CMOV (6 cases):** `shl32_cl` (including `CL=33` mask and `CL=32` count-zero check), `sar64_imm`, `imul64` (exact 128-bit `CF`/`OF`), `cmove64`, `cmove32` (checks `ZF=0` upper-32 zeroing), `test32`.
- **Memory ALU, stack, CET & addressing (6 cases):** `cmp_mem32`, `add_mem32`, `push_rbx`, `endbr64`, `rip_load32`, `fs_load64`.
- **Real Lua/minigzip blocker pack (6 cases):** `cmp_mem64_imm8`, `add_mem64`, `load32_r9d_disp32` (REX.R + `disp32`), `lea32_rbp` (32-bit LEA zero-extend), `store64_rsp_sib`, `branch_ja` (`CBRANCH`).
- **Negative, truncated, illegal & opaque controls (8 cases):** `neg_prefix_only` (`48`), `neg_truncated_disp` (`48 8b 47`), `neg_truncated_imm` (`48 81 c0 01 02`), `neg_invalid_ud2` (`0f 0b`), `neg_invalid_lock_mov` (`f0 48 89 d8`), `neg_invalid_lea_reg` (`48 8d c0`), `neg_syscall` (`0f 05`), `neg_cpuid` (`0f a2`).

Architecturally undefined flags (such as `OF` on multi-bit `sar`/`shl`, or `SF`/`ZF` on `imul`) are encoded as `null` in `controls.json` so neither engine is scored against undefined hardware bits.

## Reproduce outside Revium

1. Clone the three pinned upstream trees outside the repository (`core.autocrlf=false`):
   - `waz`: `wazabin/sleigh` at `ad1a84a932bf2fb32053be3c60a119077fe0d02e`
   - `spec`: `Garfield1002/open_sleigh` at `d8ae24cb1cb0d1b185424870ef74b1c88efc99b0` (`HEAD:src/x86` = `b12809716530edd0a6593a00c10e1fa22a05280d`)
   - `ig`: `icicle-emu/ghidra` at `50230050fa58bd40d5a96cab9c167fc55bc92a76` (`HEAD:Ghidra/Processors/x86/data/languages` = `b3682c90b75b736843db32799969a9b2321f9ff4`)
2. Build and run [native_eval.rs](native_eval.rs) (with [native_Cargo.toml.in](native_Cargo.toml.in)) against [controls.json](controls.json) to reproduce [native_baseline.json](native_baseline.json).
3. Build and run [wazabin_eval.rs](wazabin_eval.rs) (with [wazabin_Cargo.toml.in](wazabin_Cargo.toml.in)) against both pinned definition trees in forward and reverse case order, and measure cold compile vs. warm precompiled deserialize, peak RSS, and binary/spec sizes on Windows x86-64 (`rustc 1.99.0`) and Ubuntu/WSL2 x86-64 (`rustc 1.93.1`). macOS arm64 remains untested.
4. Run [summarize.py](summarize.py) to verify cross-host, cold/warm, and case-order parity and emit [results.json](results.json).
