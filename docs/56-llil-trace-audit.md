# 56 · LLIL vs. Trace Audit (R4.18.13 Research Slot)

Companion research artifact for milestone **R4.18.13** (*Worker isolation*), fulfilling `ROADMAP.md#llil-and-trace` and `#independent-semantic-validation`. No product source files or `ANALYSIS_VERSION` semantics were changed by this audit.

Machine-readable companions:
- [llil_trace_summary.json](../evaluation/r41813/llil_trace_summary.json) — compact deterministic summary of counts, SHA-256s, categories, R4.18.11 ↔ R4.18.12 zero-diff check, and `movsd` inventory.
- [movsd_controls.json](../evaluation/r41813/movsd_controls.json) — frozen R4.18.14 A independent semantic validation matrix (`schema: "revium.movsd_controls/1"`).

## 1. Pinned Binaries & Zero-Diff Verification

All counts were collected across the **406 `Flow::Ready` roots** in the R4.18.11/R4.18.12 progression slice (`evaluation/reviews/r41811-function-scope.tsv`) against pinned ELF64 SysV binaries in `target/r410/`:

| Artifact | Path | SHA-256 |
| --- | --- | --- |
| R4.18.12 baseline CLI | `target/r41812-baseline-revium.exe` | `193698315d93cc7ca80fb665f8ef54ab62265189894e360b0ecdf77df2284936` |
| R4.18.11 baseline CLI | `target/r41811-baseline-revium.exe` | `bc1cdc8036989053e1e76864aeac3b7fbf79501ccb66a90aa1ea90c4c79b79c1` |
| Lua 5.4 ELF64 corpus | `target/r410/lua` | `890b4bdd0f2b5606b63a38cf25b518fc0786a0f8fea9b7f243c83361de195851` |
| minigzip ELF64 corpus | `target/r410/minigzip` | `0563abb018a16142f86d976bc5d5196a0d5bb52a06b266c556594609f7053973` |

Cross-version comparison (`r41811-baseline-revium.exe` vs `r41812-baseline-revium.exe`) confirmed **0 differences** across all 406 Ready roots and every metric bucket (`matched_both`, `both_concrete`, `both_opaque`, `trace_concrete_llil_opaque`, `trace_opaque_llil_concrete`, `llil_only`, `trace_only`).

## 2. Headline Summary Table

| Metric | Spans | Distinct Roots | Notes |
| --- | ---: | ---: | --- |
| Ready roots audited | — | 406 | 100% `Flow::Ready` in both baselines |
| Matched (`in_trace && in_llil`) | 11,170 | 406 | `trace_non_owned_filtered = 0`, `llil_non_owned_filtered = 0` |
| Both concrete | 10,627 | — | Audit checks in Section 6 |
| Both opaque | 7 | 5 | 3 `notrack jmp [idx*8+tbl]` (`Prefix`), 4 `sub r32, [rbp/rsp...]` |
| Trace concrete / LLIL opaque | 142 | 68 | 21 `(mnemonic, shape, trace_op, llil_op)` groups (100 int/mem + 42 SSE/FP) |
| Trace opaque / LLIL concrete | 394 | 167 | 51 groups; strict 3-bucket split in Section 4 |
| LLIL-only | 1,239 | 165 | 100% post-`Opaque` block continuation (382 blocks) |
| Trace-only | 0 | 0 | Trace never models beyond LLIL coverage |
| Root overlap (TC/LO ∩ TO/LC) | — | 26 | Roots containing both divergence directions |

## 3. Trace Concrete / LLIL Opaque (142 Spans, 68 Roots, 21 Groups)

Every span in this class is emitted by LLIL as `OpaqueEffect(Unsupported)`. Split by family: **100 integer/memory** spans and **42 SSE/FP** spans.

| # | Spans (Roots) | Mnemonic & Shape | Trace Op | Family | Representative Site |
| ---: | ---: | --- | --- | --- | --- |
| 1 | 24 (22) | `add r64, [r64+disp]` | `FieldBinOpReg` | int/mem | `lua:index2value@0x402caf` |
| 2 | 23 (22) | `cdqe` | `SignExtend32To64` | int/mem | `lua:index2value@0x402c9a` |
| 3 | 22 (21) | `add r64, [r64]` | `FieldBinOpReg` | int/mem | `lua:index2value@0x402c4f` |
| 4 | 20 (14) | `test byte [r64+disp], imm` | `TestFieldImm` | int/mem | `lua:auxsetstr@0x402d74` |
| 5 | 10 (10) | `movsd xmm, [disp]` | `FloatConst64` | SSE/FP | `lua:lua_version@0x402f14` |
| 6 | 10 (4) | `movups [r64+disp], xmm` | `ZeroFillField16` | SSE/FP | `lua:luaF_newproto@0x41238d` |
| 7 | 8 (5) | `pxor xmm, xmm` | `FloatZero64` | SSE/FP | `lua:luaB_collectgarbage@0x40972f` |
| 8 | 3 (3) | `mulsd xmm, [disp]` | `FloatBinConst64` | SSE/FP | `lua:luaB_collectgarbage@0x40973e` |
| 9 | 3 (3) | `sub r64, [r64+disp]` | `FieldBinOpReg` | int/mem | `lua:rethook@0x41039b` |
| 10 | 2 (2) | `add r32, [r64+disp]` | `FieldBinOpReg` | int/mem | `lua:rethook@0x4103ce` |
| 11 | 2 (2) | `comisd xmm, [disp]` | `FloatCmpConst64` | SSE/FP | `lua:math_ceil@0x418fba` |
| 12 | 2 (2) | `comisd xmm, xmm` | `FloatCmp64` | SSE/FP | `lua:math_ceil@0x418fcc` |
| 13 | 2 (1) | `cvtsi2sd xmm, r32` | `FloatFromInt` | SSE/FP | `lua:luaB_collectgarbage@0x40973a` |
| 14 | 2 (2) | `cvttsd2si r64, xmm` | `FloatTruncToInt` | SSE/FP | `lua:math_ceil@0x418fe8` |
| 15 | 2 (2) | `mul r64` | `Mul64` | int/mem | `minigzip:gzfread@0x407ba4` |
| 16 | 2 (2) | `sub r64, [r64]` | `FieldBinOpReg` | int/mem | `lua:lua_absindex@0x402f3c` |
| 17 | 1 (1) | `addsd xmm, xmm` | `FloatBin64` | SSE/FP | `lua:luaB_collectgarbage@0x40974b` |
| 18 | 1 (1) | `movsd [r64-disp], xmm` | `FloatFieldStore` | SSE/FP | `lua:lua_pushnumber@0x404220` |
| 19 | 1 (1) | `movsd xmm, [r64]` | `FloatFieldLoad` | SSE/FP | `lua:tostringbuff@0x41a89f` |
| 20 | 1 (1) | `shr word [r64+disp], imm` | `FieldRmw` | int/mem | `minigzip:_tr_flush_bits@0x40f3c5` |
| 21 | 1 (1) | `sub r32, [r64+disp]` | `FieldBinOpReg` | int/mem | `minigzip:inflateMark@0x40d6a1` |

### `movsd` Deep Dive

- **In the 406 Ready roots:** **12** `movsd` spans across 12 distinct roots (all in `lua`; `minigzip` has 0 `movsd` in the whole binary):
  - **10** RIP-relative constant loads (`FloatConst64`, `movsd xmm, [disp]`) — `lua_version`, `luaopen_coroutine`, `luaopen_debug`, `luaopen_io`, `math_ceil`, `math_floor`, `luaopen_os`, `luaopen_string`, `luaopen_table`, `luaopen_utf8`.
  - **1** register-indirect load (`FloatFieldLoad`, `movsd xmm0, [rdi]`) — `tostringbuff@0x41a89f` (`f2 0f 10 07`).
  - **1** struct-field store (`FloatFieldStore`, `movsd [rax-10h], xmm0`) — `lua_pushnumber@0x404220` (`f2 0f 11 40 f0`).
- **Full `target/r410/lua` disassembly inventory (`objdump -d -M intel`):** **293** total `movsd` instructions:
  - **91 stores**: **54** `[rsp+disp]`, **10** `[rsp]`, **27** non-`rsp` base/displacement.
  - **202 loads**: **55** `[rsp+disp]`, **12** `[rsp]`, **53** `[rip+disp]`, **82** other base/displacement.
  - **0** register-to-register `movsd xmm, xmm` occurrences in `lua`.
  - **0** `movsd` instructions in `target/r410/minigzip`.

## 4. Trace Opaque / LLIL Concrete (394 Spans, 167 Roots, 51 Groups)

Trace stops break down strictly into three semantic buckets:

| Bucket | Spans | Explanation & Examples |
| --- | ---: | --- |
| **(a) Missing Trace NOP / `push imm` rules** | 6 | **4** NOP rules (`xchg ax,ax` × 3 in `lua_xmove`, `luaK_finish`, `pqdownheap`; `nop` × 1 in `gctm`) + **2** `push imm` boundary stops (`push 0x2f` in `finishbinexpneg@0x40bd09`, `push 0x431d58` in `newlabelentry@0x41cab7`). |
| **(b) Block-entry flag context diffs** | 5 | Conditional branches where Trace lacks block-entry flag context: `je` × 2 (`pqdownheap@0x40dd55`, `0x40dd5f`, `Opaque(UnknownFlags)`), `jg` (`luaL_tolstring@0x4079af`), `ja` (`funcnamefromcall@0x40e705`), `js` (`inflatePrime@0x40acf2`). |
| **(c) Deliberate frame/stack stops** | 383 | Trace stops conservatively when frame/stack provenance is unclosed or non-canonical: `add rsp, imm` (83), `mov [rsp+disp], r64` (70), `mov r64, [rsp+disp]` (60), `pop r64` (29), `mov [rsp+disp], r32` (20), `mov r32, [rsp+disp]` (19), plus **69** `-O2` non-frame-pointer `[rbp...]` rejections where GCC reused `rbp` as a general pointer/index register (e.g. `lua:auxsetstr@0x402d30`, `lua:setallfields@0x41c4ae`, `minigzip:deflateResetKeep@0x404a7a`). |

By Trace stop reason: `Opaque(UnknownStack)` accounts for **253** spans (111 roots), `Opaque(Unsupported)` for **139** spans (98 roots), and `Opaque(UnknownFlags)` for **2** spans (1 root).

## 5. LLIL-Only Spans (1,239 Spans, 165 Roots, 382 Blocks)

**100%** of the `1,239` LLIL-only spans are post-`Opaque` block continuation — instructions located after a Trace terminator inside the same basic block:

- `after_trace_terminator:Opaque(UnknownStack)`: **738** spans (112 roots, **249** blocks).
- `after_trace_terminator:Opaque(Unsupported)`: **501** spans (96 roots, **133** blocks).

Of those 1,239 spans, **1,228** are concrete LLIL micro-ops (top: `Pop` 277, `Call` 171, `Move` 127, `BinOp` 121, `Return` 116) and **11** are `OpaqueEffect`.

## 6. `both_concrete` Audit & Observed Display Bug

Across the **10,627** `both_concrete` spans:
- **1,207** frame-vs-raw differences (Trace abstracts `push rbp` / `sub rsp, imm` as `Frame::{Save, Allocate}`, LLIL emits raw `Push` / `BinOp`).
- **846** cases where LLIL models EFLAGS writes and Trace omits them (top: `Xor32` 335, `ShiftLeft64` 90, `AddImm64` 61, `Sub32` 55, `AndImmediate` 54).
- **325** `xor r32, r32` self-zero pairs.
- **165** shift operations (`shl`/`shr`/`sar`) modeled concretely in both.
- **39** `lea r32, [r+imm]` abstracted as `AddImmediate` by Trace.
- **4** `StaticTableWord` vs `Load` pairs (`mov r32, [idx*4+tbl]`).
- **2** width-mismatch loads (`movsxd` 32-to-64 sign extension):
  - `minigzip:pqdownheap@0x40dd23`: `movsxd r10, [rdi+rax*4+0xbc0]` (Trace `IndexedLoad` `bits=64`, LLIL `Load` `bits=32`).
  - `minigzip:pqdownheap@0x40dd40`: `movsxd r15, [rdi+rbx*4+0xbc0]` (Trace `IndexedLoad` `bits=64`, LLIL `Load` `bits=32`).

> **Observed display bug (not modified in R4.18.13):** In `crates/revium-analysis/src/semantics/mem_ops.rs:1013`, `Code::Movsxd_r64_rm32` constructs `Op::IndexedLoad { bits: 64, signed: true, .. }`, which `crates/revium-analysis/src/semantics/display.rs:351-368` renders via `sign_extend_read_le{bits}(...)` as `sign_extend_read_le64(...)` — implying an 8-byte read instead of a 4-byte read sign-extended to 64 bits. Recorded here as a follow-up defect without altering R4.18.13 product semantics or `ANALYSIS_VERSION`.

## 7. Downstream Soundness Boundary

| Downstream Use | Justified? | Boundary |
| --- | --- | --- |
| Flag/dataflow inspection on `both_concrete` | Mostly, with caveats | Treat `movsxd` `IndexedLoad` display width carefully (`bits=64` vs 4-byte memory read); rely on LLIL `flags` metadata for `Xor32`/shift/ALU flag-kill. |
| Replacing Trace frame stops with LLIL `[rsp]/[rbp]` directly | **No (unsound)** | 383 spans stop deliberately on unclosed frame state or `-O2` non-FP `rbp` reuse. Consuming post-stop LLIL `Load`/`Store` as stack locals would fabricate frame semantics where Trace correctly stopped. |
| Treating LLIL-only post-terminator spans as verified full-function flow | **No (unsound)** | All 1,239 LLIL-only spans occur after an `Opaque` Trace terminator; any dataflow crossing that barrier inherits unknown clobbers unless LLIL proves independence. |
| Using `Trace` for `movsd` / SSE / `add r64, [mem]` / `cdqe` / `test [mem]` | Yes, but validate | 142 spans are concrete in Trace while `OpaqueEffect(Unsupported)` in LLIL — independent concrete validation (starting with `movsd` in R4.18.14 A) is required before lifting them into LLIL or widening downstream consumers. |

## 8. Frozen R4.18.14 A `movsd` Controls & Evaluator Gap

Prior independent semantic evaluation (`evaluation/r4156/controls.json`) contains **0/40** floating-point / SSE cases (integer, lane, flag, memory ALU, and negative controls only). In addition, `crates/revium-analysis/src/semantics/llil/eval.rs` defines `EvalState` with `[u64; 16]` GPRs, `Flags`, `fs_base`/`gs_base`, and byte-addressed `mem`, with **no XMM register bank** (`[u128; 16]` or `[[u64; 2]; 16]`). R4.18.14 A must extend `EvalState` with 128-bit XMM state (preserving upper 64 bits on reg-reg `movsd` and zeroing upper 64 bits on memory-load `movsd`).

[evaluation/r41813/movsd_controls.json](../evaluation/r41813/movsd_controls.json) freezes the R4.18.14 A matrix:
- **IEEE-754 bit-exact vectors (8):** `+0.0`, `-0.0`, `+Inf`, `-Inf`, `qNaN`, `sNaN`, subnormal `2^-1074`, and `-1.5`.
- **Upper-64 canary:** `0xdeadbeefcafebabe` preloaded in every `xmm` high 64-bit lane to catch accidental clobber or missing zero-extension.
- **Positive stores (9):** exact `lua_pushnumber@0x404220` bytes (`f2 0f 11 40 f0`), `[rdi]`, Win64 `[rcx]`, `[rdi+0x18]`, `[r8+0x100]`, `[rsp+0x08]`, `[rsp-0x10]`, `[rbp-0x10]`, and Win64 nonvolatile `xmm6..15` read (`xmm15`→`[rcx]`).
- **Sibling/boundary controls (6):** `movsd xmm0, [rdi]` (zeroes upper 64), `movsd xmm0, [rip+disp]` (`.rodata` load, zeroes upper 64), `movsd xmm0, xmm1` (preserves upper 64), `movss [rdi], xmm0` (4-byte store), `movapd [rdi], xmm0` (16-byte aligned store), `movupd [rdi], xmm0` (16-byte unaligned store).
- **Contrary/negative controls (9):** dynamic index `[rdi+rsi*8]`, RO `.rodata` write, partial-width integer alias overlap, unclosed-frame `[rsp+8]` store, truncated encodings (`f2 0f 11`, `f2 0f 11 40`), and disallowed prefixes/encodings (`lock movsd`, `fs: movsd`, `vmovsd`).
