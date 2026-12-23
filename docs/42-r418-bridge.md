# R4.18 Option 2 — Decompiler Coverage Bridge

**Date:** 23 December 2026  
**Branch:** `r4.18-coverage-bridge` (branched from `r4.18.2` / `03c77ad`)  
**Host:** macOS arm64 (`rustc 1.100.1`, `aarch64-apple-darwin`)  
**Dependencies:** Zero new Cargo dependencies (`Cargo.toml` and `Cargo.lock` untouched; `unsafe_code = "forbid"`)  
**Schema / Version:** `ANALYSIS_VERSION` bumped `12 → 13`

## Motivation & Architectural Summary

Through R4.18, Revium's `Flow`/`Program` linked pseudocode coverage on the 64 stripped Linux x86-64 GCC 13.3.0 `-O2` Lua 5.4.7 + minigzip selections had remained at **`12/64`** (`7/32` Lua, `5/32` minigzip) despite R4.17's machine-verified `CallSummary` layer and R4.18.2's ELF PLT/GOT + PE IAT import resolution. Option 2 bridges those already-verified layers into `Flow`/`Program` using five small, single-responsibility modules while maintaining Revium's zero-wrong-results and exact `Span` attribution invariants:

- [mem_ops.rs](../crates/revium-analysis/src/semantics/mem_ops.rs): wide struct offsets (`≤ 65536` with exact upper extent check), negative signed offsets, pointer-chased/multi-write fields, indexed loads/stores/compares, field RMW (`add`/`sub`/`xor`/`shr` with exact shift-count masking), RIP-relative 64-bit globals (`ReadRip64 { va }`), strictly read-only non-executable `.rodata` scaled table reads (`StaticTableWord`), 64-bit stack spills/reloads/RMW (`[-128, -8]` with Win64 no-red-zone enforcement), and R4.18.2-verified indirect import call/tail slots (`ImportCallSlot`/`ImportTailSlot`).
- [int_bridge.rs](../crates/revium-analysis/src/semantics/int_bridge.rs): `cdqe`, `setcc` (64-bit upper-56-bit preserving `SetByte` / `SetByteCmp64`), `sbb` borrow mask (`BorrowMask64`, properly marking `flags_unknown` and feeding `SelectNonZero64` for adjacent `cmove`/`cmovne`), `cmovcc`, `js`/`jns`/`jg`/`jle`/`jo`, non-zero-count 64-bit shift/arith flag branches, general `shr r64, imm`/`cl`, 64-bit `mul`/`imul`/`div` (clobbering `RDX`), narrow comparisons, and `CmpPred`-typed relational comparisons (`Eq`, `SignedLt`, `SignedLe`, `UnsignedLt`, `UnsignedLe`, `SubSignNeg`) without ever mutating an already-consumed comparison in place.
- [abi_frame.rs](../crates/revium-analysis/src/semantics/flow/abi_frame.rs): caller-only ABI frame analyzer tracking `rsp` deltas across CFG merges, callee-saved `push`/`pop` pairs (SysV AMD64 vs Win64), `sub`/`add rsp, imm`, outgoing `push` stack arguments, scratch cleanup pops (`PopScratch`, guarded never to cross an active callee-saved slot), Win64 no-red-zone enforcement (`disp >= 0`), and strict stack-escape detection (`lea [rsp+..]`, `mov reg, rsp/esp`, `push rsp`, `xchg`, ALU reads of `rsp`/`esp`).
- [abi_calls.rs](../crates/revium-analysis/src/semantics/flow/abi_calls.rs): fallback caller-only ABI call bridge (invoked only after `Program::build` and strict `summary_bridge::build_with_summaries` return `Err`) with:
  - Explicit `CallProvenance` (`verified_summary`, `external_abi_import`, `unverified_internal_abi`) rendered in both JSON and C-like comments.
  - Positional argument preservation (`0..=highest_def` with explicit `/* clobbered_arg */` placeholders and `...` for unknown-arity forwarding — never compacting arguments leftward).
  - Authoritative sibling tail-call recognition via `.eh_frame` FDEs / PE `.pdata` / symbol entries (never arbitrary intra-function `endbr64` landing pads), plus full frame-balance and reachability checks.
  - Typed `FlagOrigin` propagation for chained `inherited_jcc` blocks (materializing a fresh typed predicate matching each branch's exact `ConditionCode`).
  - Strict `stack.invalidate_all()` on both non-verified calls and arbitrary memory writes whenever `frame.stack_escaped` is true.
- [mem_validate.rs](../crates/revium-analysis/src/semantics/flow/mem_validate.rs): `Program::validate()` checks for `AbiCall`, memory-op base/width/offset/scale bounds, `Type::Address64` rejection on `Indexed*` ops, and generalized `Word32`/`Wide64` loop recurrence validation.

## Four-Agent Workflow & Adversarial Review Findings

1. **Helium #1 (Audit):** Audited all 52 incomplete Lua 5.4.7 + minigzip functions from `target/r410/paired_r417_r418.json`, producing the cumulative yield map and soundness guardrails.
2. **Helium #2 (Frozen Controls & Blind Scorer):** Created and froze [evaluation/r418_bridge/README.md](../evaluation/r418_bridge/README.md), 18 deterministic stripped ELF64/PE32+ passive binaries (`fixtures.py`, Groups A–D), withheld `reference.json`, 7-detector `--self-test` blind `score.py`, and pre-bridge `baseline_results.json` (`7/18`: `0/11` positive Ready, `7/7` negative Sound).
3. **Helium #4 (Skeptical Adversarial Reviewer — run ahead of Helium #3):** Uncovered **10 must-fix soundness bugs (M1–M10)** and **4 should-fix gaps (S1–S4)**, including real wrong-pseudocode bugs on `int_ops_and_flags.elf`, `indexed_and_rodata_table.elf`, `elf_rip_global_plt.elf`, `minigzip:pqdownheap`, `compress`, `adler32`, `lua_warning`, and `gzseek`. All 14 findings were fixed and locked with regression unit tests in [bridge418.rs](../crates/revium-analysis/src/semantics/flow/tests/bridge418.rs):
   - **M1 & M2:** Replaced stale `inherited_jcc` predicate reuse and in-place mutation with `CmpPred`, `FlagOrigin`, `SubSignLtZero{32,64}`, `SetByteCmp64`, `SelectCmp64`, `CmpBranch`, and `sbb` `flags_unknown` + `SelectNonZero64`.
   - **M3:** Preserved positional arguments `0..=highest_def` in `build_abi_call_expr`, `c_like.rs`, `expr.rs`, and `display.rs` (eliminating argument compaction on `compress`, `adler32`, `elf_rip_global_plt`, `lua_warning`, `gzseek`).
   - **M4:** Fixed hardcoded `uint32_t` + `self.word()` in `c_like.rs` `loop_plan()` and propagated wide loop phis in `inputs.rs`.
   - **M5:** Marked `RDX` (`Slot(2)`) clobbered / `remainder_unknown` after `Mul64` and `Div64` across `semantics/mod.rs`, `abi_calls.rs`, and `flow.rs`.
   - **M6:** Replaced arbitrary `endbr64` sibling tail-jump matching with authoritative `.eh_frame`/`.pdata`/symbol function entries + reachability checks (eliminating intra-function landing-pad misclassification while cleanly recovering `str_match`, `gzopen`, and `gzopen64`).
   - **M7:** Lowered `PopCleanup` to `FrameOp::PopScratch(reg)` (clobbering `reg` and invalidating stack slots) and prevented popping across active callee-saved slots in `abi_frame.rs`.
   - **M8:** Fixed all 7 partial-register, high-byte (`AH`/`BH`/`CH`/`DH`), shift-count masking, 64-bit `SetByte` preservation, `IndexedEqualImm`/`IndexedEqualReg` width/masking, and shift-by-0 branch bugs.
   - **M9:** Added `Store64`/`StackRmw64` to `check_loop_write`, invalidated escaped stack slots on every memory write, rejected Win64 red-zone negative `[rsp-k]`, and broadened `stack_escaped` detection.
   - **M10 & S1–S4:** Hardened `Program::validate()` (`MulOverflow64`, `Div64`, field/indexed widths & bases, `FrameOp::PopScratch`), shared `llil_reads_rsp`, replaced BSS `ReadRip64` `file: 0` span with `ReadRip64 { va }`, protected paired ops in `can_rewrite_operands`, and required strictly read-only non-executable `.rodata` for `StaticTableWord`.
4. **Helium #3 (Integration, Desktop, Project & MCP Tests):** Added 6 self-contained pure-Rust integration tests in [bridge_r418.rs](../crates/revium-cli/tests/bridge_r418.rs) (ELF64 PLT/GOT + tail-call, PE32+ Win64 IAT + volatile clobber control, IPA-RA `VerifiedSummary` vs `UnverifiedInternalAbi` + positional args, zero-call positive & negative controls, SQLite `ANALYSIS_VERSION = 13` project import/reopen/overlay/verify, and live stdio MCP `prepare` + JSON-RPC query) plus a Desktop decompiler projection test in [decompiler.rs](../crates/revium-cli/src/desktop/decompiler.rs).

## Measured Verification Results

### 1. Real-World Stripped Linux x86-64 Paired Replay (`target/r410`)

Matched paired comparison on the 64 stripped Linux x86-64 GCC 13.3.0 `-O2` functions (`lua-5.4.7` and `zlib-1.3.1` `minigzip`):

| Target | R4.17 / R4.18 Baseline | R4.18 Bridge | Gain | Regressions | Median Latency | p95 Latency |
|---|---:|---:|---:|---:|---:|---:|
| **Lua 5.4.7** (32 selections) | 7 / 32 (21.9%) | **21 / 32 (65.6%)** | +14 | 0 | 7.10 ms | 14.56 ms |
| **minigzip** (32 selections) | 5 / 32 (15.6%) | **26 / 32 (81.3%)** | +21 | 0 | 6.47 ms | 10.57 ms |
| **Combined** (64 selections) | **12 / 64 (18.8%)** | **47 / 64 (73.4%)** | **+35** | **0** | **6.62 ms** | — |

- Exceeds the `≥39/64` pre-R5 linked-pseudocode target (`47/64`).
- **Determinism:** 47/47 Ready functions produced byte-identical JSON across repeated runs and valid `C-like pseudocode`.
- **Explicit call provenance across the 47 Ready functions:** `5` `verified_summary`, `14` `external_abi_import`, `35` `unverified_internal_abi`.
- **Remaining 17 Partial functions (honest fail-closed boundaries):** 8 `.cold` fragments (null traps / cold splits), 3 SSE/x87/indirect-zfree functions (`tostringbuff`, `math_sqrt`, `inflateEnd`), and 6 large/canary/indirect-call functions (`luaV_objlen`, `fieldsel`, `db_debug`, `luaD_hook`, `file_compress`, `gz_read`).

### 2. Blind Scorers, Compiler Controls & Workspace Test Suites

| Suite | Result | Notes |
|---|---|---|
| `evaluation/r418_bridge/score.py` | **18/18 PASS** (`7/7` `--self-test`) | `11/11` positive Ready, `7/7` negative Sound ([results.json](../evaluation/r418_bridge/results.json)) |
| R4.8 Linux x86-64 GCC/G++ controls (16 C/C++) | **16/16 SSA correct** (`0` wrong) | C-like `13/16` correct (`0` wrong, 3 historical narrow-grammar unscored) |
| R4.9 Linux x86-64 GCC/G++ controls (16 C/C++) | **16/16 SSA correct** (`0` wrong) | C-like `12/16` correct (`0` wrong, 4 historical narrow-grammar unscored) |
| R4.9 Python harness tests (`unittest`) | **18/18 PASS** | 0.002 s |
| R4.16 blind type-recovery controls | **20/20 PASS** | 0 wrong, 0 missed |
| R4.17 blind interprocedural controls | **24/24 PASS** (`62/62` checks) | 0 wrong, 0 missed |
| R4.18 blind decompiler-opt controls | **24/24 Ready** (`148/148` semantic) | 0 wrong, 0 missed |
| R4.18.1 function discovery | **10/10** + Lua `698/698` + minigzip `142/142` | 100% recall, 0 spurious |
| R4.18.2 symbols & xrefs | **7/7** + Lua & minigzip stripped/debug/mismatch | All passed |
| `cargo fmt --all -- --check` | **PASS** | Clean |
| `cargo clippy --locked --all-targets -- -D warnings` (default & `--all-features`) | **PASS** | 0 warnings |
| `cargo test --locked --all-features --no-fail-fast` | **372 passed**, 0 failed, 1 ignored | Includes 9 new `bridge418` unit tests, 6 `bridge_r418` CLI/Project/MCP tests, 1 Desktop test |
| `cargo test --locked --release --no-fail-fast` | **PASS** | 0 failures across all crates |

## Open / Unverified

- Cross-host re-verification on Windows x86-64 and Ubuntu/WSL2 x86-64 (Linux x86-64 binaries were analyzed on macOS arm64; native Windows/Linux host test runs remain open).
- Rust compiler controls (`grid.rs`/`orbit.rs`) on Linux x86-64 (the 32 C/C++ GCC/G++ controls in `target/r410/controls/` were replayed here).
- Unseen R4.19 and R5.5 corpora remain sealed.
