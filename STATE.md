# Revium state

**Last updated — 24 December 2026, Europe/Istanbul.**
**Implementation authorized on 13 December 2026 following R0.**
**Phase — R1 complete on Windows and Ubuntu/WSL2. R2.5 complete on the declared fixtures. R3 complete for the declared E3 subset. R4 through R4.18.4 (`docs/44-r4184.md`), Option 2 — Decompiler Coverage Bridge (`eb58284`), and the persistent Revium vs Ghidra 12.2 / Kuna 1.1023 tracker (`fe24854`, `76250ac`) are published on `origin/prod`. R4.18.5 — Function boundaries and CFG (`docs/46-r4185.md`, `ANALYSIS_VERSION = 15`) is implemented and locally verified on branch `r4.18.5` (`10/10` blind R4.18.5 groups on Windows with live stdio MCP parity & WSL2, `10/10` `--self-test`, `399/399` Windows all-features tests, Ubuntu/WSL2 release + `46/48` C/C++/Rust compiler controls, `0` regressions across R4.16–R4.18.3, and only the 2 intentional R4.18.5 deltas on frozen R4.18.4); awaiting user authorization to merge/push to `prod`. The external SDK author trial is pending. R5 has not started.**

## R4.18.5 — Function boundaries and CFG (locally verified on `r4.18.5`)

On 24 December 2026, after publishing R4.18.4 (`da8425f`), R4.18.5 was implemented on branch `r4.18.5` with four independent **Gemini Helium (High)** agents, zero new Cargo dependencies, `unsafe_code = "forbid"`, and `ANALYSIS_VERSION` bumped `14 → 15`. Full record: [docs/46-r4185.md](docs/46-r4185.md).

- **Four-agent contributions:**
  1. **Helium #1A & #1B (CFG/Boundary Audit & OSS Reuse Review):** Audited `structure.rs`, `functions/`, `semantics/flow/`, and corpus evidence (`132/132` `__stack_chk_fail@plt` functions partial, `127/144` frame checks exiting in another symbol, `10` `.cold` fragments, `235` tail-call sites) and delivered the mandatory 6-question OSS reuse review ([evaluation/r4185/README.md](evaluation/r4185/README.md)).
  2. **Helium #2 (Frozen Controls & Blind Scorer):** Created and froze [evaluation/r4185/](evaluation/r4185/README.md) (`fixtures.py`, 16 passive ELF64/PE32+ binaries across 10 control groups, withheld `reference.json`, 10-detector `--self-test` blind `score.py`, and pre-R4.18.5 `baseline_results.json` scoring `0/10` on `r4184-baseline-revium.exe`) in `b5193e0` before editing Rust code.
  3. **Helium #3 (Unit & Tamper Tests):** Authored `crates/revium-analysis/src/semantics/flow/tests/boundaries4185.rs` (12 tests covering `ud2`, PE-only `int 0x29`, `int3`/`hlt`, local body-proven noreturn vs mixed/cycles, `Structure.boundaries` tamper rejection, forged `Exit::NoReturn`/`Exit::Trap`, PE DLL allowlist, and C-like/SSA origin links) and immediately caught the `!has_calls` `verify_call_listing` tamper bypass (`M1`).
  4. **Helium #4 (Skeptical Adversarial Reviewer):** Uncovered 5 Must-Fix bugs (`M1` `!has_calls` `verify_call_listing` skip + unvalidated `line.owners` + blindly trusted `ColdFragment` in `abi_calls.rs`, `M2` `noreturn.rs` missing `entry_unwind` guard on `Next`/`ConditionalBranch`, `M3` `is_cold_symbol` absorbing unrelated `.cold` symbols on unnamed owners, `M4` `classify_cold_fragment` missing `saw_unknown`/`got_stub_import`/`(va, sp)`, `M5` per-`va` instead of per-`(owner, va)` edge suppression) and 8 Should-Fix hardenings (`S1`–`S8`) — all fixed and re-verified.
- **Delivered engine surface:**
  - `crates/revium-analysis/src/functions/boundaries.rs`: `BoundaryIndex` (ELF `.eh_frame` / PE `.pdata` with O(log N) `prefix_max_hi` lookup, defined symbols/exports, verified PLT/GOT/IAT imports with PE standard OS/CRT DLL gating, verified sibling entry & `.cold` fragment classification).
  - `crates/revium-analysis/src/functions/noreturn.rs`: bounded, cycle-safe inductive `ReturnabilityProver` (reverse reachability from terminal traps/noreturn exits; rejects recursion cycles, infinite loops, lookalikes, and unverified names) + `is_hardware_trap` (`ud2`, PE `int 0x29`) + `is_ambiguous_stop` (`int3`, `hlt`).
  - `crates/revium-analysis/src/structure.rs` & `semantics/`: `Kind::Trap`, `Structure.boundaries` (`BoundaryKind`, `BoundaryNote`), `Op::Trap`, `Op::AbiCall.noreturn`, `Exit::NoReturn`, `Exit::Trap`, unconditional `verify_call_listing` in `Report::verify_sources_with`, `AbiFramePlan` exemption for proven noreturn/trap exits (strict balance retained on `ret` and returning tail calls), structured C-like & SSA rendering, `ANALYSIS_VERSION = 15`.
- **Verification on Windows x86-64 (`rustc 1.99.0`) & Ubuntu/WSL2 x86-64 (`rustc 1.93.1`, `gcc 15.2.0`):**
  - Windows: `cargo fmt --all -- --check` and strict Clippy (default & `--all-features`) passed (0 warnings); **399** all-features tests passed (0 failed, 1 ignored); `evaluation/r4185/score.py`: `10/10` `--self-test`, **`10/10`** control groups passed ([results.json](evaluation/r4185/results.json), including live stdio MCP parity); `evaluation/bench` **21/21**, `evaluation/r49` **18/18**; prior scorers R4.16 **20/20**, R4.17 **24/24** (`62/62`), R4.18 **24/24** (`148/148`), R4.18 Bridge **18/18** — 0 regressions; frozen R4.18.4 **7/9** (only the 2 exact intentional R4.18.5 deltas: `__stack_chk_fail@plt` -> `Ready` and `ANALYSIS_VERSION` `14 → 15`).
  - Ubuntu/WSL2: release `cargo test` passed (0 failed); `evaluation/r4185/score.py --allow-no-extensions`: **`10/10`** passed; prior scorers R4.18.1 **10/10**, R4.18.2 **7/7**, R4.18.3 **8/8**; full **48-row C/C++/Rust compiler replay**: **46/48 SSA correct, 0 incorrect** (`22/24` R4.8, `24/24` R4.9) and **36/48 printed C-like correct, 0 incorrect, 10 unscored**.
- **Open / unverified for R4.18.5.** Repeating the hash-pinned GCC 13.3.0 840-entry sweep (`target/r410/{lua,minigzip}` not cached on this host); macOS arm64 re-verification; Node MCP client check; chunked >64 MiB desktop/MCP parity; external SDK author trial; host restrictions (R4.18.11).
- **Next task (pending merge/push authorization for `r4.18.5`).** Merge `r4.18.5` to `prod`, then proceed to [R4.18.6 — Instruction semantics](ROADMAP.md#foundation-work) (prioritizing observed `TEST`, `MOV`, variable shift, flag gaps, and scoped SSE/FP flow — targeting the `237` opaque-effect stops in the development corpus — alongside the bounded [Iterative analysis](ROADMAP.md#iterative-analysis) research slot).

## R4.18.4 — Analysis diagnostics and regression (published on `prod`)

On 23 December 2026 the user prioritized the independent Rust decompiler first and a shared analyst and agent workbench long term. On 24 December 2026 the user authorized completing R4.18.4 with parallel **Gemini Helium (High)** agents and deferred the first local DecBench run until after R4 completes (before R5).

- **Development baseline & three-way comparison (published on `prod`).** [Measurement and source review](docs/44-r4184.md), [three-way comparison](docs/45-full-comparison.md), [protocol](evaluation/bench/README.md), [snapshot 04](evaluation/bench/history/04_r4.18.3-full.json), [frozen comparison](evaluation/bench/comparison.json) and [offline report](evaluation/bench/report.html). On macOS arm64 (R4.18.3 CLI): `840/840` discovered, `319/840` linked (Lua `254/698`, minigzip `65/142`), `521` partial, `15/212` over 256 B linked, `47/64` historical sample linked, `32/32` GCC/G++ SSA controls; three-way comparison showed `509/521` Revium partial rows have separate bodies in both Kuna 1.1023 (`840`) and Ghidra 12.2 (`828 + 12`).
- **Four-agent R4.18.4 implementation (`r4.18.4`, zero new Cargo deps, `unsafe_code = "forbid"`, `ANALYSIS_VERSION = 14`):**
  1. **Helium #1 (Error-Site & P01–P09 Audit):** Mapped every failure return path in `flow.rs`, `calls.rs`, `cycle.rs`, `summary_bridge.rs`, `abi_calls.rs`, and `abi_frame.rs` (all 8 frame-balance failure branches), plus `Report::verify_sources_with`, `View::validate`, and P01–P09 criteria.
  2. **Helium #2 (Frozen Controls & Blind Scorer):** Froze [evaluation/r4184/](evaluation/r4184/README.md) (`fixtures.py`, withheld `reference.json`, 8-detector `--self-test` blind `score.py`, pre-R4.18.4 `baseline_results.json` scoring `5/9`) in `3fdde4f` before editing Rust code, including the returning control beside a known non-returning `__stack_chk_fail@plt` call spilling into a neighbor function.
  3. **Helium #3 (Bench Per-Address Diff & Diagnostic Rollups):** Added deterministic `diff_sweeps` ([diff_snapshots.py](evaluation/bench/diff_snapshots.py), [full_corpus.py](evaluation/bench/full_corpus.py)), optional structured `diagnostics` capture & `diagnostics_summary` (backward-compatible with `04_r4.18.3-full.json`), `classify_diagnostic_sites` (same-symbol / other-symbol / outside-reference / missing-site), HTML diff rendering in [render_report.py](evaluation/bench/render_report.py), and 5 new tests (`21/21` passing).
  4. **Helium #4 (Skeptical Adversarial Reviewer):** Verified zero Must-Fix bugs and zero `Flow::Ready`/`Flow::Partial` parity drift in the Rust engine; caught `M1`–`M2` false-pass gaps in `score.py` and `S1`–`S10` hardenings (`Program::validate` instruction/block/exit sites, `lift_caller_block` exact `line.va`, `render.rs` `first.site`, `validate_snapshot` rejecting explicit `diagnostics: null`, tightened P04/P05/P07/Group 2 checks, positive `--self-test` controls, and `AbiCalls`/tamper unit tests) — all fixed and re-verified.
- **Verification on Windows x86-64 (`rustc 1.99.0`) & Ubuntu/WSL2 x86-64 (`rustc 1.93.1`, `gcc 15.2.0`):**
  - Windows: `cargo fmt --all -- --check` and strict Clippy (default & `--all-features`) passed (0 warnings); **387** all-feature debug tests passed (0 failed, 1 ignored); **290** default release tests passed (0 failed); `evaluation/r4184/score.py`: `8/8` `--self-test`, **`9/9`** control groups passed ([results.json](evaluation/r4184/results.json), including live stdio MCP pagination, byte citations, out-of-scope denial, and CLI/MCP pseudocode parity); `evaluation/bench` **21/21** passed; `evaluation/r49` **18/18** passed; prior scorers R4.16 **20/20**, R4.17 **24/24** (`62/62`), R4.18 **24/24** (`148/148`), R4.18 Bridge **18/18** — 0 regressions.
  - Ubuntu/WSL2: default release tests passed (0 failed; `--features extensions` skipped because `wasmtime 51.0.1` requires `rustc 1.97+`); `evaluation/r4184/score.py --allow-no-extensions`: **`9/9`** passed; prior scorers R4.18.1 **10/10**, R4.18.2 **7/7**, R4.18.3 **8/8** passed; full **48-row C/C++/Rust compiler replay** (`evaluation/r49/run.py` + `check_c.py`): **46/48 SSA correct, 0 incorrect** (`22/24` R4.8, `24/24` R4.9) and **36/48 printed C-like correct, 0 incorrect, 10 unscored** (`2` unsupported are `Rust O1/O2 rust_grid_choice` failing at `0x101c` `mov eax,[rax+rdi*4]` with `"invalid indexed memory access"` — verified identical on R4.18.3 baseline and R4.18.4 under `rustc 1.93.1`).
- **DecBench plan · 24 December 2026.** Per user direction, run the first local [DecBench baseline](ROADMAP.md#decbench-baseline) once the R4 milestones are complete (before R5), not earlier. Keep it local and repeat at R5.5.
- **Open / unverified for R4.18.4.** Production 840-entry sweep on the hash-pinned GCC 13.3.0 `target/r410` binaries (not present on this Windows/WSL2 host, which has GCC 15.2.0) to record snapshot 05 and confirm the provisional `237` / `144` (`127` other-symbol, `83` `__stack_chk_fail@plt`) / `76` / `29` / `15` counts; macOS arm64 re-verification; Node MCP client check; chunked >64 MiB desktop/MCP parity; external SDK author trial; host restrictions (R4.18.11).
- **Next task (authorized after `/compact`).** Branch `r4.18.5` off `prod` and implement [R4.18.5 — Function boundaries and CFG](ROADMAP.md#foundation-work) (separating returning calls, proven non-returning calls like `__stack_chk_fail@plt`, tail calls, cold fragments, and ambiguous exits while preserving uncertain edges, starting with the R4.18.5 pre-feature OSS reuse review and frozen controls before editing Rust code).

## R4.18.3 — Large files and projects (published on `prod`)

On 23 December 2026 the user authorized publishing `evaluation/bench/` (`fe24854`) and implementing [R4.18.3 — Large files and projects](ROADMAP.md#foundation-work) on branch `r4.18.3` with four independent **Gemini Helium (High)** agents (macOS arm64, `rustc 1.100.1`, zero new Cargo dependencies, `unsafe_code = "forbid"`, SQLite schema `v4 → v5`). Full record: [docs/43-r4183.md](docs/43-r4183.md).

- **Four-agent contributions:**
  1. **Helium #1 (Audit):** Delivered the 6-question OSS reuse review (zero new deps, `memmap2` rejected under `unsafe_code = "forbid"`) and exact file-by-file gap map.
  2. **Helium #2 (Frozen Controls & Blind Scorer):** Created and froze [evaluation/r4183/](evaluation/r4183/README.md) (`fixtures.py`, withheld `reference.json`, 7-detector `--self-test` blind `score.py`, pre-R4.18.3 `baseline_results.json` scoring `2/8`) in `78e89ef` before any Rust code was edited.
  3. **Helium #4 (Skeptical Adversarial Reviewer):** Found 5 Must-Fix bugs (`M1` blocking pipe I/O bypassing `DEADLINE`, `M2` early-return child leak in `invoke_ranged`, `M3` persisting `Report` before `verify_sources_with`, `M4` unbounded ranged requests / zero-len reads / SHA-256 loops, `M5` non-final chunk length enforcement in `verify_artifact_in_tx`) + 6 Should-Fix hardenings (`S1`–`S6`) — all fixed before final testing.
  4. **Helium #3 (Integration & Cache Tests):** Added 4 unit tests in `crates/revium-project/src/cache_tests.rs` and 4 end-to-end CLI/MCP tests in `crates/revium-cli/tests/large_files_r4183.rs`.
- **Verification on macOS arm64 (`rustc 1.100.1`):**
  - `evaluation/r4183/score.py`: `7/7` `--self-test`, **`8/8`** control groups passed ([results.json](evaluation/r4183/results.json)): `72 MiB` ELF64 & PE32+ raw queries at `3.17–5.44 MiB` RSS (`~138 ms`), chunked `v5` import (`72` chunks) at `10.1 MiB` RSS (`~620 ms`), `>512 MiB` rejected in `3.9 ms` (`2.72 MiB` RSS), `v4 → v5` copy-only upgrade, all 5 independent cache invalidation axes + corrupt payload recovery (`cache=corrupt`), crash-safe edits + atomic no-clobber, and `lua` warm reopen `cache=hit` (`12.5 ms → 4.8 ms`, byte-identical to `--no-cache`).
  - Zero regressions across all workspace tests and prior R4.18–R4.18.2 / Bridge suites; `evaluation/bench/report.html` refreshed with `03_r4.18.3.json`.
- **Follow-up.** The revised R4.18.4 sequence above supersedes the original ordering.

## R4.18 Option 2 — Decompiler Coverage Bridge & Ghidra Benchmark (published on `prod`)

On 23 December 2026 the user authorized fast-forwarding `r4.18.2` (`03c77ad`) into local `prod` and implementing **Option 2 — Decompiler Coverage Bridge** on branch `r4.18-coverage-bridge` with four independent **Gemini Helium (High)** agents (macOS arm64, `rustc 1.100.1`, zero new Cargo dependencies, `unsafe_code = "forbid"`, `ANALYSIS_VERSION` bumped `12 → 13`). Full record: [docs/42-r418-bridge.md](docs/42-r418-bridge.md).

- **Four-agent contributions:**
  1. **Helium #1 (Audit):** Audited all 52 incomplete Lua 5.4.7 + minigzip functions from `target/r410/paired_r417_r418.json` and designed the modular architecture and soundness guardrails.
  2. **Helium #2 (Frozen Controls & Blind Scorer):** Created and froze [evaluation/r418_bridge/README.md](evaluation/r418_bridge/README.md), 18 deterministic stripped ELF64/PE32+ fixtures (`fixtures.py`), withheld `reference.json`, 7-detector `--self-test` blind `score.py`, and pre-bridge `baseline_results.json` (`7/18`: `0/11` positive Ready, `7/7` negative Sound).
  3. **Helium #4 (Skeptical Adversarial Reviewer — run ahead of Helium #3):** Uncovered 10 must-fix soundness bugs (`M1–M10`: stale `inherited_jcc` predicate reuse, unrewritten `IndexedEqualReg`/`FieldEqualReg` & multi-consumer `cmp` mutation, `AbiCall` argument compaction, 32-bit truncation of `Wide64` loop phis in `c_like.rs`, `Mul64`/`Div64` missing `RDX` clobber, arbitrary `endbr64` sibling tail-call matching, `PopCleanup` missing scratch clobber and callee-save crossing, 7 partial-register/high-byte/shift-by-0 bugs, Win64 red-zone & escaped-stack write invalidation, and `Program::validate()` gaps) plus 4 should-fix gaps (`S1–S4`) — all fixed and locked by regression unit tests in `crates/revium-analysis/src/semantics/flow/tests/bridge418.rs`.
  4. **Helium #3 (Integration, Desktop, Project & MCP Tests):** Added 6 self-contained pure-Rust integration tests in `crates/revium-cli/tests/bridge_r418.rs` (ELF64 PLT/GOT + tail-call, PE32+ Win64 IAT + volatile clobber control, IPA-RA `VerifiedSummary` vs `UnverifiedInternalAbi` + positional args, zero-call positive & negative controls, SQLite `ANALYSIS_VERSION = 13` project persistence/overlay/replay, live stdio MCP `prepare` + JSON-RPC query) and 1 Desktop decompiler projection test in `crates/revium-cli/src/desktop/decompiler.rs`.
- **Final local verification (macOS arm64, `rustc 1.100.1`):**
  - `cargo fmt --all -- --check`: passed.
  - `cargo clippy --locked --all-targets -- -D warnings` & `--all-features`: passed (0 warnings).
  - `cargo test --locked --all-features --no-fail-fast`: **372 passed**, 0 failed, 1 ignored; `cargo test --locked --release --no-fail-fast`: **passed** (0 failed).
  - `evaluation/r418_bridge/score.py`: `7/7` `--self-test` detectors passed; **`18/18`** controls passed (`11/11` positive Ready, `7/7` negative Sound; [results.json](evaluation/r418_bridge/results.json)).
  - **Real-world stripped Linux x86-64 binaries (`target/r410`, GCC 13.3.0 `-O2`):** **`47/64` Ready (73.4%)** — up from **`12/64` (18.8%)** (`+35` functions, `0` regressions, surpassing the `≥39/64` pre-R5 target): **Lua 5.4.7 `21/32`** (was `7/32`, median `7.10 ms`) and **minigzip `26/32`** (was `5/32`, median `6.47 ms`), 47/47 byte-identical deterministic JSON across repeats (`5` `verified_summary`, `14` `external_abi_import`, `35` `unverified_internal_abi`).
  - **Compiler controls & regressions (0 wrong, 0 regressions):** R4.8 **`16/16`** SSA (`13/16` C-like), R4.9 **`16/16`** SSA (`12/16` C-like) on Linux x86-64 GCC/G++ controls + `18/18` R4.9 Python unit tests; R4.16 **`20/20`**; R4.17 **`24/24`** (`62/62`); R4.18 **`24/24`** (`148/148` semantic equivalence); R4.18.1 **`10/10`** + Lua `698/698` + minigzip `142/142`; R4.18.2 **`7/7`** + Lua & minigzip stripped/debug/mismatch.
- **Open / unverified:** Cross-host native verification on Windows x86-64 and Ubuntu/WSL2 x86-64, Rust compiler controls (`grid.rs`/`orbit.rs`), Node MCP client check, and sealed R4.19 / R5.5 corpora.
- **Persistent development-corpus Revium vs Ghidra 12.2 tracker (`evaluation/bench/`):**
  - Pinned one-time Ghidra 12.2 (OpenJDK 25) baseline ([ghidra_12.2.json](evaluation/bench/baselines/ghidra_12.2.json)) alongside repeatable Revium snapshots (`01_r4.17.json`, `02_r4.18-bridge.json`) and a 100% offline white-theme comparison dashboard ([report.html](evaluation/bench/report.html)).
  - Measured on stripped Linux x86-64 GCC 13.3.0 `-O2` (`lua-5.4.7` + `minigzip`): discovery **`840/840` (100.0%, `0` spurious)** vs Ghidra **`550/840` (65.5%, `0` spurious)**; linked decompilation **`47/64` (73.4%, `0` warnings, 100% span-linked)** vs Ghidra **`64/64`** (`25` auto-discovered, `32` created on-demand at `--start VA`, `7` `.cold` merged into parent, `16/64` with `/* WARNING: */` comments); end-to-end wall time **`1.06 s`** (`18.1 ms` discovery alone) vs **`20.47 s`** (~19× faster); peak RSS **`5.09 MiB`** vs **`1,196.64 MiB`** (~235× leaner).
- **Next task (authorized):** Branch `r4.18.3` off `prod` and implement [R4.18.3 — Large files and projects](ROADMAP.md#foundation-work).

## R4.18.2 local verification

On 23 December 2026 the user authorized merging/publishing R4.18.1 (`8823a63`) to `prod` and implementing [R4.18.2 — Symbols and references](ROADMAP.md#foundation-work) on branch `r4.18.2` with four independent **Gemini Helium (High)** agents on macOS arm64 (`rustc 1.100.1`), adding zero new Cargo dependencies (`unsafe_code = "forbid"`).

The [6-question reuse review, 7 synthetic ELF64/PE32+/DWARF v5/MSF v7 PDB control groups (14 files), withheld reference, blind scorer, and pre-R4.18.2 baseline](evaluation/r4182/README.md) were frozen in `16331d3` before editing any Rust code. Four independent **Gemini Helium (High)** agents contributed:
1. **Helium #1:** R4.18.2 OSS reuse review (`object 0.41.0` + `iced-x86 1.22.0`, zero new deps) and real-binary byte audit confirming GCC 13 `.plt.sec` thunks emit `endbr64; jmp [rip+disp32]` (without `bnd`) and `lua.debug`/`minigzip.debug` use DWARF v5 + 20-byte GNU Build-IDs.
2. **Helium #2:** Deterministic 7-group fixture generator (`evaluation/r4182/fixtures.py`), withheld `reference.json`, 6-detector blind `score.py`, and baseline (`baseline_results.json`).
3. **Helium #3:** Desktop **Symbols & Xrefs** panel (`desktop/symbols.rs`, **S** hotkey, Evidence provenance lines, 3 GUI tests) and end-to-end CLI/project/MCP tests (`tests/symbols_r4182.rs`, 4 integration tests).
4. **Helium #4:** Skeptical adversarial review uncovering 5 must-fix issues (DWARF abbrev attribute budget + CU cache, LEB128 10th-byte overflow rejection, updating `bundle.xrefs` on analyst labels in CLI/MCP, preventing double edge / double `unresolved_count` on unrelocated indirect slots, and cumulative byte budget in `View::project_symbols`) plus should-fix hardenings — all resolved and covered by regression unit tests.

**Verification on macOS arm64 (`rustc 1.100.1`):**
- `cargo fmt --all -- --check` and strict Clippy (default and `--all-features`) passed with zero warnings.
- **355** all-feature debug tests passed (0 failed, 1 ignored) and **261** default release tests passed (0 failed), including live stdio MCP `prepare --symbols` pagination and analyst-label conflict preservation in `tests/symbols_r4182.rs`.
- **R4.18.2 blind scorer** ([results.json](evaluation/r4182/results.json), [record](docs/41-r4182.md)): `6/6` `--self-test` detectors passed, **7/7** synthetic groups passed (ELF PLT/GOT, Build-ID + DWARF v5 conflict + mismatch rejection, debuglink CRC32, corrupt reloc isolation, PE IAT + basereloc + export, PE CodeView RSDS + MSF v7 PDB GUID/Age match/mismatch + conflict, corrupt import isolation).
- **Real-world stripped + debug binaries (`target/r410`):**
  - **Lua 5.4.7:** `81` relocations (`76` `.rela.plt`/`.plt.sec` thunks + `5` `.rela.dyn`), `78` imports, `libm.so.6` + `libc.so.6`, `_start` → `__libc_start_main` import xref (`10.67 ms`, `5.09 MiB` RSS); `--debug lua.debug` `matched_build_id` (`765` symtab + `577` DWARF v5 subprograms, `3` conflicts, `14.81 ms`, `7.81 MiB` RSS); `--debug minigzip.debug` `rejected_mismatch` (0 debug symbols).
  - **minigzip:** `35` relocations (`30` `.rela.plt`/`.plt.sec` thunks + `5` `.rela.dyn`), `32` imports, `libc.so.6`, `_start` → `__libc_start_main` import xref (`10.71 ms`, `4.81 MiB` RSS); `--debug minigzip.debug` `matched_build_id` (`192` symtab + `116` DWARF v5 subprograms, `3` conflicts, `9.15 ms`, `5.70 MiB` RSS); `--debug lua.debug` `rejected_mismatch` (0 debug symbols).
- **Regressions:** R4.18.1 (**10/10**, Lua `698/698`, minigzip `142/142`) and R4.18 (**24/24** Ready, `148/148` semantic equivalence) passed with zero regressions.

**Open / unverified for R4.18.2:** Cross-host re-verification on Windows x86-64 and Ubuntu/WSL2 x86-64, Node MCP client check, and unseen R4.19 binaries.

**Next task (authorized after `/compact`).** Optionally merge and push `r4.18.2` to `prod` once explicitly confirmed, then proceed with **Option 2 — Decompiler coverage bridge**: connect R4.18.2's resolved PLT/IAT external calls and broader pointer-chasing / 64-bit stack spill / general call-effect modeling into `Flow`/`Program` (keeping exact `Span` attribution, zero wrong results, and zero regressions on 48/48 compiler controls + R4.16–R4.18.2 suites) to lift real-world Lua/minigzip linked pseudocode from `12/64` toward the `≥39/64` R5 target, before returning to [R4.18.3–R4.18.6](ROADMAP.md#foundation-work).

## R4.18.1 publication

On 23 December 2026 the user authorized Option A — implementing [R4.18.1 — Function discovery](ROADMAP.md#foundation-work) on branch `r4.18.1` off `prod` (`ec86c99`) with four independent **Gemini Helium (High)** agents on macOS arm64 (`rustc 1.100.1`), keeping all new modules small and single-responsibility (46–529 lines per file) and adding zero new Cargo dependencies (`unsafe_code = "forbid"`), and subsequently authorized merging and publishing `r4.18.1` to `prod` and proceeding to R4.18.2.

The [6-question reuse review, 10 deterministic ELF64/PE32+ fixtures, withheld reference, blind scorer, and pre-R4.18.1 baseline](evaluation/r4181/README.md) were frozen in `5229dd0` before editing any Rust code. Four independent **Gemini Helium (High)** agents contributed:
1. **Helium #1:** R4.18.1 OSS reuse refresh (`gimli 0.33.0` CFI, Rizin `block.c` LGPL-3.0-only design-only reference) and architecture audit (spotting the second 512 cap in `visit_symbols`, `MAX_EXPORTS = 512`, dropped FDE lengths, and `block.last` end-byte semantics).
2. **Helium #2:** Deterministic 10-fixture ELF64/PE32+ control suite (`evaluation/r4181/fixtures.py`), withheld `reference.json`, 6-detector blind `score.py`, and pre-R4.18.1 baseline (`baseline_results.json`).
3. **Helium #3:** Desktop paging state (`desktop/functions/paging.rs`), cancellation UI with request-ID stale-reply protection (`desktop/functions.rs`), and end-to-end CLI/project/MCP tests (`tests/discovery_r4181.rs`).
4. **Helium #4:** Skeptical adversarial review uncovering 3 must-fix bugs (Desktop stuck on a 1-row server-filtered catalog after clearing `evidence_filter`, worst-case escaped-name/reply budget overflow on 16,384-candidate or 4,096-record catalog views, and multi-byte UTF-8 `.truncate()` panic risk in `View::project_catalog`) plus 5 should-fix hardenings (accurate `next_after` when view-capped, tighter `duplicate_starts` on repeated calls/rejected symbols, snapshot check on `Reply::Index`, post-walk cancellation, and prefix matching in `matches_evidence`) — all resolved and covered by regression tests.

**Verification on macOS arm64 (`rustc 1.100.1`):**
- `cargo fmt --all -- --check` and strict Clippy (default and `--all-features`) passed with zero warnings.
- **344** all-feature debug tests passed (0 failed, 1 ignored) and **254** default release tests passed (0 failed), including worker `< 100 ms` cancellation reaping and live stdio MCP catalog pagination in `tests/discovery_r4181.rs`.
- **R4.18.1 blind scorer** ([results.json](evaluation/r4181/results.json), [record](docs/40-r4181.md)): `6/6` `--self-test` detectors passed, **10/10** synthetic controls + all multi-page concatenations (`50`/`128`/`256`/`512`), `--after` edge cases, `--evidence`, `--no-calls`, duplicates, missing/corrupt metadata, and `structure` budget checks passed (**0 failing checks**).
- **Real-world stripped binaries (`target/r410`):**
  - **Lua 5.4.7:** `510/698` (`73.07%`, `truncated=true`) → **`698/698` (`100.0%` recall, `0` missed, `0` spurious, `2` unknown frame starts, `truncated=false`, `700/700` `unwind_end`, `8.58 ms`, `5.03 MiB` RSS)**; `--limit 100` (7 pages) and `--limit 256` (3 pages) concatenate identically to the full catalog.
  - **minigzip:** **`142/142` (`100.0%` recall, `0` missed, `0` spurious, `2` unknown frame starts, `truncated=false`, `144/144` `unwind_end`, `8.08 ms`, `4.50 MiB` RSS)**; `--limit 100` (2 pages) and `--limit 256` (1 page) concatenate identically.
- **Regressions:** R4.18 **24/24** Ready (**148/148** semantic equivalence) and R4.17 **24/24** (**62/62** checks) passed with zero regressions.

**Open / unverified for R4.18.1:** Cross-host re-verification on Windows x86-64 and Ubuntu/WSL2 x86-64, Node MCP client check, and unseen R4.19 binaries.

**Next task (authorized).** Branch `r4.18.2` from `prod` and implement [R4.18.2 — Symbols and references](ROADMAP.md#foundation-work) (ELF PLT/GOT & PE IAT imports, relocations, bidirectional cross-references, symbol provenance with conflict preservation, and identity-checked ELF Build-ID / PE CodeView debug matching).

## R4.18 publication

On 23 December 2026 the user authorized executing [R4.18 — Decompiler optimization](ROADMAP.md#r418--decompiler-optimization) on branch `r4.18` off `prod` (`09b30c5`) with four independent **Gemini Helium (High)** agents on macOS arm64 (`rustc 1.100.1`), keeping all new modules small and single-responsibility (87–560 lines per file) and bridging R4.17 `CallSummary` + verified real-world x86-64 ops into `Flow`/`Program`, and subsequently authorized merging and publishing `r4.18` to `prod` before running a Linux x86-64 Docker replay on the 64 Lua 5.4.7 / minigzip selections and 48 compiler controls.

The [24 stripped ELF64/PE32+ controls, withheld reference, blind scorer, and R4.17 baseline](evaluation/r418/README.md) were frozen in `295bb6b` before editing any Rust engine code. Four independent **Gemini Helium (High)** agents contributed:
1. **Helium #1:** R4.18 compatibility and architecture audit (`r48`/`r49` `check_c.py` grammars, `paths413.rs`/`decompiler.rs`/`leaves.rs` invariants, modular layout, 8 soundness traps).
2. **Helium #2:** Deterministic 24-binary stripped fixture generator (`evaluation/r418/fixtures.py`), withheld `reference.json`, 8-control blind `score.py` with independent concrete C-like evaluator, and pre-R4.18 baseline (`baseline_results.json`).
3. **Helium #3:** Desktop Decompiler panel (`desktop/decompiler.rs`: reactive `AnalystOverlay` keyed by `log.revision`, side-by-side / narrow-stacked immutable SSA toggle, `OptimizeMetrics` toolbar badge, 3 GUI unit tests) and end-to-end CLI/project/MCP tests (`tests/decompiler_r418.rs`).
4. **Helium #4:** Skeptical adversarial review uncovering 4 must-fix bugs (loop call-clobber back-edge soundness in `summary_bridge.rs` + `Program::validate`, fail-open callee LLIL check in `summary_bridge.rs`, duplicate/reserved-SSA overlay identifier collisions in `c_like.rs`/`overlay.rs`, and 32-bit truncation of 64-bit `CallResult` args via `wide_args`) and 4 should-fix hardenings (explicit `rsp_delta == Some(0)`, `structure.rs` loop-header stop guard, consistent `self.var_name(b)`, copy-chain type check) — all resolved and covered by regression unit tests.

Zero new external crate dependencies were added (`Cargo.toml` and `Cargo.lock` untouched; `unsafe_code = "forbid"`). Shared `ANALYSIS_VERSION` bumped from `11` to `12`.

**Verification on macOS arm64 (`rustc 1.100.1`):**
- `cargo fmt --all -- --check` and strict Clippy (default and `--all-features`) passed with zero warnings.
- **326** all-feature debug tests passed (0 failed, 1 ignored timing test) and **244** default release tests passed (0 failed), including live stdio MCP JSON-RPC checks in `tests/decompiler_r418.rs`.
- **24/24** stripped R4.18 blind controls ([results.json](evaluation/r418/results.json), [record](docs/39-r418.md)) scored **24/24 Ready** (0 partial, up from 20/24 baseline), **148/148** semantic equivalence vectors, **24/24** 100% instruction span coverage, **6/6** expression simplifications, **4/4** contrary guards, **14/14** structured control-flow checks, **8/8** analyst overlay checks, **2/2** call-summary bridge checks, and **2/2** real-world op lifts with zero wrong, extra, or missed items (matched 20 baseline-ready temp declarations `44 → 42`; render time `164.0 ms → 159.3 ms`).
- **24/24** R4.17 blind controls (**62/62** checks), **20/20** R4.16 blind controls, and **18/18** R4.9 Python unit tests passed with zero regressions.

**Open / unverified for R4.18:** Cross-host re-verification on Windows x86-64 and Ubuntu/WSL2 x86-64, Linux x86-64 replay of the 64 Lua 5.4.7 / minigzip selections and 48 compiler controls (running next via Docker), Node MCP client check, MCP-only agent grading, and unseen R4.19 binaries.

**Next task when authorized.** Either (a) run the Linux x86-64 Docker/WSL2 replay on the 64 Lua/minigzip selections + 48 compiler controls (and optionally a development-corpus pilot comparison with Ghidra/Rizin while keeping R4.19/R5.5 sealed), (b) publish `r4.18` to `prod`, and/or (c) proceed to [R4.18.1 — Function discovery](ROADMAP.md#foundation-work).

## R4.17 publication

On 23 December 2026 the user authorized implementing [R4.17](ROADMAP.md#r417--interprocedural-analysis) under Path B on branch `r4.17` off `prod` (`2bb6ea6`) with four independent **Gemini Helium (High)** agents on macOS arm64 (`rustc 1.100.1`, `aarch64-apple-darwin`, installed via `rustup`), and subsequently chose Option 2 — publishing `b296d82` and this handoff to `r4.17` and `prod` before compacting context and proceeding into R4.18 (deferring a Ghidra/Rizin head-to-head pilot until the new LLIL + `CallSummary` layer is bridged into the decompiler and R4.18 raises linked real-world coverage).

The [24 stripped ELF64/PE32+ controls, withheld reference, blind scorer, and R4.16 baseline](evaluation/r417/README.md) were frozen in `f49bd81` before implementing any R4.17 engine code. Four independent **Gemini Helium (High)** agents contributed:
1. **Helium #1:** R4.17 open-source reuse refresh (`angr`, `Ghidra`, `rev.ng`/`Salsa`, Binary Ninja `LLIL_UNDEF`/`LLIL_UNIMPL`, angr/PyVEX `Dirty`, BAP `special`, out-of-tree Wazabin+`icicle_ghidra` oracle) and architectural boundary audit (spotting the `base_flow.rs` call memory-barrier hazard and `overview.rs` `Address64` return-width bug).
2. **Helium #2:** Deterministic 24-binary stripped fixture generator (`evaluation/r417/fixtures.py`), withheld `reference.json`, and 6-control blind `score.py`.
3. **Helium #3:** Desktop **Calls** summary/provenance/LLIL panel (`desktop/calls.rs`, responsive `260 × 480` layout, region-switch invalidation, 4 desktop unit tests) and end-to-end CLI/project/MCP integration tests (`tests/calls_r417.rs`).
4. **Helium #4:** Skeptical post-implementation adversarial review uncovering 10 must-fix soundness bugs (`save_stack` push depth tracking, unproven-store `save_stack` invalidation, 32-bit `sub esp`, `written_any` must-write join, multi-path `rax_writer` join, depth-dependent `BudgetExhausted` store poisoning, inverted local stack-store bounds, `pop rax` clearing `rax_writers`, `MemCompare` index tracking, narrow `shl` overflow guard) and 6 should-fix hardenings (`CallSummary` dynamic masks, `call_provenance` 4096-byte text cap, unmodeled control-flow `fatal_control` + `LEA` segment override, `--summaries` conflicting with `--local`, self-xor `eax` resume check, signed hex offsets) — all resolved and covered by regression unit tests.

Zero new external crate dependencies were added (`Cargo.toml` and `Cargo.lock` untouched; `unsafe_code = "forbid"`). Shared `ANALYSIS_VERSION` bumped from `10` to `11`.

**Verification on macOS arm64 (`rustc 1.100.1`):**
- `cargo fmt --all -- --check` and strict Clippy (default and `--all-features`) passed with zero warnings.
- **317** all-feature debug tests passed (0 failed, 1 ignored timing test) and **239** default release tests passed (0 failed), including live MCP stdio JSON-RPC pagination and citation checks in `tests/calls_r417.rs`.
- **40/40** frozen [R4.15.6 SLEIGH differential oracle controls](evaluation/r4156/controls.json) passed in pure Rust (`32/32` positive strict / `54/54` concrete vectors with single-load RMW + `8/8` negative/opaque controls, up from `14/32` in the R4.15.6 native baseline).
- **24/24** stripped R4.17 blind controls ([results.json](evaluation/r417/results.json), [record](docs/38-r417.md)) scored **62/62** with zero wrong, extra, or missed items: 22/22 verified summaries, 6/6 summary reuse + distinct per-site provenance, 2/2 nested composition, 4/4 proven argument pointer writes, 2/2 competing alias barriers, 2/2 callee-saved `rbx` preservations, 8/8 negative controls, 8/8 LLIL non-fatal continuations, and 8/8 LLIL opaque barriers.
- **20/20** stripped R4.16 regression controls scored identically to R4.16 (zero regressions), and 18/18 R4.9 Python harness unit tests passed.

**Open / unverified for R4.17:** Cross-host verification on Windows x86-64 and Ubuntu/WSL2 x86-64, Linux x86-64 replay on the 64 Lua/minigzip selections and 48 compiler controls, Node MCP client check, MCP-only agent grading, and unseen R4.19 binaries.

**Next task (authorized after `/compact`).** Branch `r4.18` from `prod` and begin [R4.18 — Decompiler optimization](ROADMAP.md#r418--decompiler-optimization) under Option 2: (1) refresh the R4.18 open-source reuse review and freeze passive R4.18 controls (expression simplification, redundant temporary elimination, branch/loop presentation, plus bridging R4.17 layered LLIL + `CallSummary` into the `Flow`/`Program` decompiler pipeline so real-world linked output moves off `12/64` toward the `≥39/64` target without losing source spans or analyst names/types); (2) implement the bridge and simplification passes in small, focused submodules (~250–500 lines per file per user preference); (3) verify across CLI, Desktop, and bounded MCP views, replay the 64 Lua/minigzip selections and 48 compiler controls on Linux x86-64 (via Docker or WSL2), and keep the Ghidra/Rizin comparison deferred until post-R4.18 coverage is measured.

## R4.16 publication

On 22 December 2026 the user approved Path B, implementing [R4.16](ROADMAP.md#r416--type-recovery) on `r4.16` off `prod` (`68af442`), and subsequently authorized publishing `569190f` and this handoff to `r4.16` and `prod` before compacting context and starting R4.17.

The [20 stripped ELF64/PE32+ controls, withheld reference, blind scorer, and R4.15.6 baseline](evaluation/r416/README.md) were frozen in `900114c` before implementing R4.16. Independent **Gemini Helium (High)** agents contributed the persistence/view/desktop audit, the Desktop **Types** panel (`desktop/types.rs`), the CLI/MCP/upgrade integration tests (`tests/types_r416.rs`), and a skeptical post-implementation review whose three must-fix findings (conjunctive `verified_flow`, separating pointer base operands from field-value signedness, and guarding `type_target` on region switches) were resolved and covered by regression tests. Zero new external crate dependencies were added.

Blind scoring ([results.json](evaluation/r416/results.json), [record](docs/37-r416.md)) matched identically on Windows x86-64 (`rustc 1.99.0`) and Ubuntu/WSL2 x86-64 (`rustc 1.93.1`): **20/20** ABI parameters, **26/26** fields, **2/2** strides, **20/20** layout alternatives, **10/10** conflicts, and **20/20** excluded controls with zero wrong or extra invented items. Windows passed `rustfmt`, strict Clippy (default and `--all-features`), **305** all-feature debug tests, **232** default release tests, and live Python MCP stdio parity checks (`18` records across `4` pages on ELF64 and PE32+ `--types` views). Ubuntu/WSL2 passed **232** default release tests and **299** desktop debug tests (`--features extensions` skipped on WSL2 because `wasmtime 51.0.1` requires `rustc 1.97.0`). Node MCP client check, macOS arm64, MCP-only agent grading, and unseen R4.19 binaries remain open.

**Next task (authorized after `/compact`).** Branch `r4.17` from `prod` and begin [R4.17](ROADMAP.md#r417--interprocedural-analysis) under Path B: (1) refresh the R4.17 open-source reuse review and freeze passive interprocedural + layered LLIL controls (shared callees, nested calls, writes through arguments, recursion, unresolved targets, competing aliases, exhausted budgets, plus non-fatal `OpaqueEffect` continuation and Wazabin/SLEIGH offline differential verification of the native `iced-x86` → LLIL lifter); (2) implement the layered pure-Rust LLIL + non-fatal `OpaqueEffect` foundation and reusable interprocedural call summaries with invalidation; (3) expose caller↔callee provenance in CLI, Desktop, and bounded MCP views and re-measure on the 64 Lua/minigzip selections and 48 compiler controls.

## R4.15.6 publication (decision: defer)

On 22 December 2026 the user authorized publishing R4.15.5 (`11659b1` on `r4.15.5` and `prod`) and running [R4.15.6](ROADMAP.md#r4156--sleigh-semantic-evaluation) on `codex/r4.15.6` with independent **Gemini Helium (High)** audits. The user subsequently approved **Path B** (publishing `2e1cfe6` and this handoff to `r4.15.6` and `prod`, proceeding directly into [R4.16](ROADMAP.md#r416--type-recovery), and pairing R4.17 with a layered pure-Rust LLIL + non-fatal `OpaqueEffect` pass validated offline against the Wazabin/SLEIGH differential oracle).

The [40-case controls and native baseline](evaluation/r4156/README.md) were frozen in `577e048` before compiling or running Wazabin. Three independent Helium High passes audited Revium's native `semantics/` lifter, verified all x86-64 encodings and architectural edge cases, and reviewed the isolated p-code evaluator, benchmark framing and `defer` decision. No Revium product crate, `Cargo.toml`, `Cargo.lock` or project format was changed.

Matched outside-the-product runs on Windows x86-64 (`rustc 1.99.0`) and Ubuntu/WSL2 x86-64 (`rustc 1.93.1`) verified 100% cross-host, cold/warm and forward/reverse semantic and `SpecFingerprint` parity ([results.json](evaluation/r4156/results.json), [study](docs/36-r4156.md)). Native Revium modeled 14/32 positive cases in isolation (1 deferred, 17 opaque) and passed 8/8 negative controls (4.70–6.49 MiB RSS, 1.19–1.60 ms cold parse+explain). Wazabin passed 8/8 negative controls on both pinned trees and scored 30/32 strict (`icicle_ghidra`: 51/54 vectors; 13–17 ms warm load, 22.65–24.79 MiB warm RSS, 1.33 MiB spec) and 25/32 strict (`open_sleigh`: 39/54 vectors; 53–66 ms warm load, 78.90–81.59 MiB warm RSS, 5.16 MiB spec), reaching 32/32 (54/54 vectors) under the separate diagnostic check handling `CALLOTHER:undef` and pre-write RMW load coalescing (6–8 raw `LOAD`s per RMW instruction). Both trees exhibited non-deterministic `bincode` spec serialization and require `cc`/`psm`/`stacker` via `pest_stack_guard`. **Decision: Defer** adoption and keep Revium's single native engine for R4.16–R4.18; reopen under the coverage, R6 multi-arch or multi-op IR triggers in [docs/36-r4156.md](docs/36-r4156.md). macOS arm64 remains untested.

**Next task when authorized.** Publish R4.15.6 if desired, then begin [R4.16](ROADMAP.md#r416--type-recovery) on a clean branch from `prod` by recording the R4.16 open-source review refresh and freezing stripped type fixtures plus withheld source/debug references before implementing type recovery.

## R4.15.5 publication

On 22 December 2026 the user authorized publishing R4.15.4 and implementing R4.15.5. GitHub returned `ac9f513` for both `prod` and `r4.15.4`. The user subsequently authorized publication of `70cb375` and handoff `11659b1` to `r4.15.5` and `prod`.

The [research and controls](evaluation/r4155/README.md) began in `de6ff29`. Sol High implemented the comparison while Helium High worked on the desktop panel. Codex integrated and checked both, implemented the register and alias analysis, added bounded loop revisits, simplified the narrow layout and verified the two hosts. Engine `3c36d08`, CLI and desktop `baff910`, [results and guide](docs/35-r4155.md) `b25a9f1`.

The [paired run](evaluation/r4155/results.json) retained 35 entry origins including three copied bases. A further 1,383 memory rows have a stop reason. The same 12/64 selections produced linked output. Both versions passed 48/48 compiler SSA checks. Each host passed 290 all-feature and 222 default release tests plus the renderer timing check. All four saved examples matched across hosts and both MCP clients agreed. MCP-only task success, clean installs and macOS remain open.

## R4.15.4 publication

On 22 December 2026 the user approved [R4.15.4–6](ROADMAP.md#before-type-recovery) and implementation through R4.15.4. The user subsequently authorized publication of `1a3f6a8` and this handoff to `r4.15.4` and `prod`, including the earlier planning and research commits.

The [controls](evaluation/r4154/README.md) were frozen in `3a2f4ab`. Sol High built the paired replay while Helium High worked on Memory. Codex implemented the engine and fixtures, reviewed both contributions, fixed the narrow layout, checked the destination hint and verified the integrated result. Engine `cbf1cb5`, desktop and CLI `cf77308`, [paired results and guide](docs/34-r4154.md) `7d9efed`.

All nine missing first observations are now visible. The 96 distinct new sites remain unverified. The linked set stayed at 12/64 and the compiler SSA result stayed at 48/48. Both hosts passed 279 all-feature and 214 default release tests each. Both new projects matched across hosts. Both MCP clients agreed on both prepared views. Agent task success, clean installations and macOS remain open.

The subsequent [R4.15.5 study](docs/35-r4155.md) uses this version as its baseline.

## Pre-R4.16 reviews

On 22 December 2026 the user approved the [three reviews](ROADMAP.md#before-type-recovery) and [research before each feature](CODEX.md#open-source-research-before-every-feature). The [initial survey](docs/32-open-source-reuse.md) and [follow-up](docs/33-pre-r416.md) record independent Helium High and Sol High work, source pins, checks and decisions. No Revium runtime or dependency changes. The reviews accompanied R4.15.4.

The [isolated trial](evaluation/r4152/README.md) matched on Windows and Ubuntu/WSL2 in both case orders. Preserve the specification mismatch and incomplete-prefix control. Neither component was adopted. The [Linux replay](evaluation/r4153/README.md) reproduced 12/64 linked selections. Of 29 first opaque memory sites, nine were absent from Memory. In 21 of those 29 selections, an earlier expanded check stopped the analysis. No semantic equivalence claim, new held-out evaluation, macOS check or full product retest.

R4.15 was published at `b2e0107` on `prod` and `r4.15`. The [roadmap update](ROADMAP.md#where-we-are) at `1f3f42a` and the research at `3de9526` are included in this branch. The six foundation tasks follow R4.18. The projected coverage ranges discussed in chat remain estimates.

## Current mandate

The objective is an independent, general-purpose reverse engineering platform. The [roadmap](ROADMAP.md) puts native structural analysis, an interactive workbench and a verified semantic subset before the public preview. The original 38–67 focused developer-week estimate predates R4.5 through R4.19. No delivery date is committed.

| Decision | Status |
|---|---|
| Rust-centered, open-source, modular, cross-platform, mandatory MCP and plugin support | User requirements |
| One program on a clean host, offline and independent of external RE suites or models | Primary acceptance workflow |
| Version comparison | Major optional module with [V1–V3](docs/12-comparison.md), eligible after R2. No core dependency |
| Initial scope | Bounded ELF64 and PE32+ x86-64 inputs on Windows x86-64, Linux x86-64 and macOS arm64 hosts. Host support and input coverage are separate |
| Later tracks | AArch64, Mach-O, richer native semantics, third-party providers and separately reviewed runtime context |
| Still open | Name clearance, exact libraries, target coverage, long-term UI stack, isolation, user evidence, budget and hardware access |

## Evidence and completed work

- [README.md](README.md) indexes the architecture, workbench, analysis, security, extensions, evaluation, stewardship and research documents. [CODEX.md](CODEX.md) records the authorized team workflow.
- Prior research inspected selected files from nine public repositories. [Source findings](docs/10-source-review.md) retain pinned links. [Fifteen public issue reports](docs/11-user-needs.md) informed acceptance scenarios. That initial review did not benchmark third-party programs or reproduce reported defects.
- The [case catalog](docs/09-review-cases.md) defines ten P cases for the platform and ten C cases for comparison. P01–P03 passed on both available development hosts. [E0–E5](docs/07-evaluation.md) define the acceptance gates. A cross-host backup trial passed. No user study has run.
- Codex owns architecture, critical implementation and integration. For R4.9 through R4.15 the user chose Helium High and Sol High with a short Sol XHigh review if needed. See [CODEX.md](CODEX.md) for scope and limits.

## R1 handoff

Read the [R1 record](docs/15-r1.md) for the exact checks and [README](README.md) for usage. The Rust workspace contains core, analysis, project and CLI crates. Reader subprocesses, a SQLite project, committed snapshots, notes, history, verification, deterministic replay and backups are implemented for trusted fixtures.

Ember contributed project integration tests. Neon reviewed recovery and concurrency. Codex integrated the work and verified the implementation.

Windows 11 x86-64 and Ubuntu 26.04 x86-64 under WSL2 passed 29 tests per profile in debug and release. Windows formatting and Clippy passed. The cross-host round trip retained both annotations. A subprocess boundary is present, with no OS sandbox. No packaged distribution, live sample execution, standalone Linux certification or Mac run is claimed.

## Repository handoff

The initial source branch is `prod` at [sametozbalkan/revium](https://github.com/sametozbalkan/revium). The project adopted [Apache-2.0](LICENSE) on 14 December 2026. All workspace packages inherit this license. The README uses the selected turquoise monogram. Private inputs, local project copies and compiled outputs remain outside Git.

## R2 handoff

At the R2 handoff, `prod` contained the Apache-2.0 change at `dc043be`. The [R2 record](docs/16-r2.md) contains runnable examples, evidence and boundaries. No GPT sub-agents were used. Ember contributed a fixture draft and journal tests. Neon reviewed persistence and failure cases.

- Two synthetic x86-64 programs, symbol-rich ELF and stripped PE, exercise E2 and P04–P06. Each yields two function candidates, five blocks, nine resolved links and one explicit unknown. Incremental display edits preserve the immutable analysis.
- The optional `desktop` feature provides an egui workbench with synchronized listing, graph, references, byte evidence, search, keyboard history and editing. CLI and GUI share the worker. Existing v1 projects need an explicit verified v2 copy for the edit journal. JSON history exchange is limited to one snapshot's display events.
- A verified Windows → Ubuntu/WSL2 → Windows round trip passed in both formats. Native Windows and WSLg frames were inspected. WSLg logged graphics driver warnings. Hardware acceleration, standalone Linux, macOS, packaged distribution, large-image coverage and user studies remain unverified.
- Windows and Ubuntu each passed 43 desktop debug and 42 CLI release tests. An independent GCC shared object retained the same structure after removal of private symbols. The public display names now deduplicate matching ELF tables.

## R2.5 handoff

Local R2.5 adds bidirectional indexes and viewport-aware graph rendering. The [measurement record](docs/17-r25.md) covers 2,047 blocks and the observed trade-off. The user authorized R2.5 followed by R3, with analysis first and GUI integration alongside it.

## R3 handoff

Branch `r3` builds on the [block-local checkpoint](docs/18-r3.md) at `38e97e8`. The [R3 acceptance record](docs/19-r3-gate.md) covers P07, P08 and the type provenance case. The engine checks a closed acyclic region, propagates typed values through joins and shows links back to bytes. The CLI and desktop expose structured pseudocode, joined SSA, partial results and reversible type choices. Use a verified v3 copy for type edits to older projects.

Windows and Ubuntu under WSL2 each passed 72 desktop debug and 69 CLI release tests. Windows formatting and Clippy passed with and without the desktop. WSLg produced a frame with driver warnings. Ember contributed arithmetic and journal test designs. Neon reviewed edge cases. No user study, native Mac test or broad decompiler evaluation has run.

**Publication.** On 14 December 2026 the user authorized pushing all work through R3, including the `r2`, `r2.5` and `r3` branches and a fast-forward of `prod` to R3. The R3 implementation commit is `5d9b89e`.

## R4 handoff

Local `r4` starts from `05fe3c1`. The [implementation and measurements](docs/20-r4.md) cover immutable projections, opt-in Wasmtime components, the [experimental SDK](sdk/README.md), a desktop review window, a CLI query loop and five read-only MCP tools. Build with `cargo build --locked --features desktop,extensions`. Existing projects require no migration. The R4 implementation commit is `81fc0c9`.

P09 passed for the four owned ELF and PE fixtures. The Node and Python clients each verified 106 records in 36 pages on Windows. The two development hosts passed 81 all-feature debug tests and 74 default release tests each. Windows also passed four release extension integration tests. WSLg still emitted driver diagnostics. Apple Silicon remains deferred. Neon supplied boundary cases. Ember independently implemented the field guest from clarified SDK text.

## R4.5 handoff

Local `r4.5` starts from R4 commit `81fc0c9`. The [engine record](docs/21-r45.md) covers ELF and PE candidate discovery, the Functions tab, one conditional self-edge with verified word recurrences, structured output for a simple post-test loop and single-block stack store and reload tracking. Use `functions` or `workbench --functions` for discovery. The desktop and CLI share source-linked pseudocode. Previously approved R4 views retain their original scope.

Windows and Ubuntu/WSL2 each passed 96 all-feature debug tests and 88 default release tests. The GCC 15.2.0 series controls reached 9/9 and 15/15 modeled instructions. The latter preserves explicit edges. Windows Node and Python clients each checked 90 records across four projections. Windows and WSLg rendered the loop. WSLg still reported driver diagnostics. Ember contributed arithmetic checks and stack tracking. Neon reviewed negative cases. No project migration or dependency change was needed.

**Publication and pause.** On 14 December 2026 the user requested a push and paused development after R4.5. The publication covers the `r4` and `r4.5` branches and a fast-forward of `prod` through R4.5 implementation commit `9008398`.

## R4.6 handoff

Branch `r4.6` starts from `6c3af09`. The [R4.6 record](docs/22-r46.md) covers one natural loop across blocks, separate acyclic stack forwarding, x86-64 word operations, named PE code exports, input hints, readable pseudocode and links back to the underlying instructions. Run the [countdown walkthrough](README.md#follow-a-loop). ABI hints assume the usual platform convention. They cannot recover a full signature. Stack operations in cyclic regions remain partial.

Windows and Ubuntu/WSL2 each passed 117 all-feature debug tests and 108 default release tests. Windows also passed 113 desktop-only and 112 extensions-only tests. GCC and Rust controls matched the committed test sequences and cross-host pseudocode. On Windows both MCP clients each verified 134 records across 46 pages. WSLg rendered with driver diagnostics. The performance numbers in the record cover warm in-process work. No dependency or schema change was required.

Two parallel Ember tasks supplied initial PE export discovery and input hint code with fixture tests. Neon reviewed the loop and stack model. The integration added path-sensitive validation, filtered unused merge inputs, checked complete export name mappings and tested navigation through simulated egui pointer events.

**Publication.** On 14 December 2026 the user authorized publication of R4.6. Branches `r4.6` and `prod` include implementation commit `6b5e9f2` and this handoff. R5 remains unstarted.

## R4.7 handoff

Branch `r4.7` starts at `f412e3d`. The [R4.7 walkthrough and measurements](docs/23-r47.md) cover one direct register-only leaf, nested loops and multiple latches, invariant stack reads, word operations, constant-return switch cases, signature and pointer hints and a backward data query. Start with the [leaf example](README.md#trace-a-result-across-a-call). The CLI flag is `pseudocode --dependencies VA`. The desktop shortcut is **D**. A verified shape can still have unknown input types or termination.

Three parallel Ember assignments supplied the first cycle, case and dependency implementations. Neon independently reviewed call, memory and cycle hazards. Integration tightened shape checks, kept call-site and leaf-return evidence, added bounded dominance masks and verified register versions on every back edge.

Windows and Ubuntu/WSL2 both passed the locked 138-test all-feature debug and 128-test default release suites. Windows also passed 134 desktop-only and 132 extensions-only tests, formatting and strict Clippy. GCC 15.2 controls at two optimization levels matched across hosts and stripping. The Node and Python clients each verified 402 records over 138 pages from twelve freshly prepared views. Native Windows and WSLg rendered the data-flow view. WSLg emitted graphics driver diagnostics. No dependency, schema or grant change.

**Publication and pause.** On 14 December 2026 the user authorized publishing R4.7 to GitHub. Both `r4.7` and `prod` include implementation commit `e1a41de` and this handoff. The user paused work at that handoff and later authorized R4.8.

## R4.8 development result

The [R4.8 record](docs/24-r48.md) covers the eight phases on branch `r4.8` from `e6f7875`. The engine validates definition order and return observations, models additional low-word and byte operations, and reduces verified expressions with source evidence. CLI, desktop and prepared views expose the optional C-like projection. The desktop links it to assembly and reuses checked reports for recent regions.

Sol XHigh supplied the independent corpus and scorer. Sol High implemented bounded report reuse. Helium High contributed syntax highlighting and negative tests. Codex integrated and reviewed the changes, implemented lifting, verification, reduction, projection, navigation and the second scorer, and fixed incomplete listing checks in both SDK clients.

The retained R4.7 executable matched 8/24 compiler rows. After the changes, 12 matched and 12 remained partial. Each scoreable form passed 4,332 input checks. Local instruction coverage rose from 96/130 to 106/130. The revised results reuse known inputs. Windows and Ubuntu/WSL2 each passed 160 all-feature debug and 142 default release tests. Both MCP clients verified 416 records each across 12 prepared views. Windows and WSLg rendered the desktop. WSLg still emitted driver diagnostics.

**Publication and pause.** On 20 December 2026 GitHub confirmed R4.8 commit `c58a7ca` on both `r4.8` and `prod`. The user requested a roadmap entry for R4.9 and a pause before implementation.

## R4.9 development result

The user resumed development on 20 December 2026. Local branch `codex/r4.9` starts at published commit `b8da0fa`. The [R4.9 record](docs/25-r49.md) describes unsigned condition tracking, variable rotations, wide products, guarded quotients, bounded static byte reads and navigation to partial results.

Helium High authored a separate collection and the desktop changes for syntax and partial navigation. Sol High supplied the measurement runner and typed printed-expression checker. Sol XHigh reviewed loader assumptions, register widths, division and predicate display. Codex implemented and integrated the engine, the independent SSA visitor, proof checks, source replay, fixtures and linked desktop layout.

The first blind run matched four of 24 new rows on R4.8. Matched release comparisons then showed 24/24 SSA matches on the older collection and 12/24 on the new one. Twelve rows stayed partial. The printed checker matched 28 rows and left eight additional rows unscored. Neither checker reported an incorrect row. Windows and Ubuntu/WSL2 each passed 171 all-feature debug and 149 default release tests. Six cross-host text comparisons passed, as did both MCP clients with 110 records each. The Python harness passed 16 tests.

**Publication.** On 20 December 2026 the user authorized publishing R4.9. The `r4.9` and `prod` branches include the completed development record at `3cc9211` and this handoff.

## R4.10 handoff

The [R4.10 record](docs/26-r410.md) covers the eight approved phases. On 21 December 2026 the user authorized publication. The `r4.10` and `prod` branches include the completed development record at `b63fbc4` and this handoff. The [R5.5 comparison](ROADMAP.md#r55--competitive-benchmarking) remains planned. No competitor speed or correctness claims have been established.

- Sol High implemented ELF unwind discovery. Two Helium High tasks contributed function navigation and partial block coverage. Codex integrated and reviewed these changes, implemented bounded local fallback, narrow field and register semantics, immediate rotates, structured return paths, scoring, validation and documentation.
- [Frozen tasks](evaluation/r410/README.md) at `9fd66b3` compared the R4.9 baseline with `fe4c0d4`. [Recorded results](evaluation/r410/results) and cache version 3 are in `f0f8e6c`. Lua matched 510/695 reference starts and minigzip matched 142/142. Two linker entries per program remain unclassified. All 23 failed selections became partial listings. Only 11/64 selections rendered linked C-like text. The Lua status read was checked against source, DWARF and machine bytes.
- On R4.8 and R4.9 controls respectively, verified SSA rows were 24/24 and 14/24. Printed matches were 20/24 and 12/24. Ten rows stayed partial, six additional printed cases remained unscored and no checked case disagreed. Preserve the first held-out run. Use fresh independent families for R5.5.
- Windows and Ubuntu/WSL2 each passed 194 debug all-feature tests, 158 default release tests and the separate reuse measurement. Eighteen Python tests passed. Both desktops rendered. Ten projects replayed on both hosts. Node and Python each checked 180 records over 62 pages on Windows with both example providers.

## R4.11 handoff

On 21 December 2026 the user approved R4.11–R4.13 before R5 and authorized implementation through R4.11. R4.11 builds on published R4.10 at `6f562bd`. The [roadmap](ROADMAP.md#r411--function-and-call-analysis) is in `b565d17`, the engine in `dd923da` and the CLI and desktop in `065e570`. The user authorized publishing the R4.11 record at `4bd9f23` and this handoff to `r4.11` and `prod` on 21 December 2026.

Sol High implemented ordered call chains. Two Helium High tasks contributed the call browser and printed checker. Codex integrated them with local traversal, ABI hints, register observations, source verification, desktop navigation and [matched checks](evaluation/r411/README.md). The [report](docs/27-r411.md) records a fixed release binary after replacing a preliminary measurement with a different digest.

Both hosts passed 206 all-feature and 166 default release tests plus the selected timing check. Twelve projects replayed on each. Each Windows MCP client verified 244 records over 84 pages. The two-call fixture matched 1,162 input pairs per ABI. All 38 SSA and 32 printed compiler rows survived. Local listings shrank on 14/64 selections. Full linked projections stayed at 11/64. Keep the targets of 39/64 linked and 46/48 SSA visible as goals for the combined increments.

## R4.12 handoff

On 21 December 2026 both remote branches `r4.11` and `prod` were verified at `a0cd86f`. The [acceptance controls](evaluation/r412/README.md) began at `31a366c`, followed by engine `e5c2f57` and CLI and desktop `f0f1166`. The matched evaluation is in `2d6974d`. The user authorized publishing the R4.12 record at `1f334d5` and this handoff to `r4.12` and `prod` on 21 December 2026.

Sol High contributed table reads and wide copies. Helium High contributed the Memory panel and a printed expression checker. The checker job timed out before its final report. Codex reviewed and completed the checker, integrated the engine and desktop, verified the saved outputs and repeated the [matched study](docs/28-r412.md). The frozen release and per-selection results reproduced byte for byte locally.

Windows and Ubuntu/WSL2 each passed 224 all-feature tests, 179 default release tests and the separate timing check. Sixteen projects verified and replayed on each host. Both Windows MCP clients checked 320 records across 112 pages each. Compiler results reached 42/48 correct SSA and 34/48 correct printed rows under the existing grammar. Two further printed rows passed the independent table checker. Source-linked projections reached 12/64. Most memory observations remain local.

## Planning pause after R4.12

On 21 December 2026 the user added [R4.14–R4.19](ROADMAP.md#r414--stack-frames-and-abi) to the plan and requested a pause. R4.12 at `579e91c` was the latest published milestone at that point.

## R4.13 handoff

The user subsequently authorized implementation through R4.13. The [controls](evaluation/r413/README.md) were frozen in `3f2b075`. The [development record](docs/29-r413.md) covers engine `27cf0de`, desktop `60efb1c` and evaluation `659a977`. Sol High resumed the guard tests after interruption. Helium High covered desktop navigation and the independent byte-table reader. Integration and final checks ran locally. On 21 December 2026 the user authorized publishing the R4.13 record at `32c4490` and this handoff to `r4.13` and `prod`.

Windows and Ubuntu under WSL2 each passed 242 all-feature tests, 189 default release tests, the region timing check and 20 saved-project replays. The two Windows MCP clients each verified 444 records across 154 pages. The matched runs reached 48/48 SSA, 36/48 with the historical printed grammar and 48/48 including additional checks. R4.12 scored 38/48 under the same combined checks. Linked selections stayed at 12/64. The [program target](ROADMAP.md#targets-before-r5) is still 39/64.

## R4.14 handoff

On 22 December 2026 the [R4.14 development record](docs/30-r414.md) closed the [acceptance controls](evaluation/r414/README.md) frozen in `7625d5f`. Sol High supplied passive fixtures and contrary cases. Helium High reviewed frame assumptions and implemented the Memory tab. The integrated engine is in `d0d498a`, CLI and desktop in `a1c1c04` and the matched evaluation in `00490df`. On 22 December 2026 the user authorized publishing the R4.14 record at `0c2b6b2` and this handoff to `r4.14` and `prod`.

Windows and Ubuntu under WSL2 each passed 260 all-feature tests, 201 default release tests, the separate timing check and 24 project replays. Each Windows MCP client checked 550 records over 190 pages. The 48 compiler rows retained verified SSA and printed results with the focused readers. Local modeling reached 938/5,007 instructions. The initial push was modeled in 19/20 affected selections. A conflicting join remains unknown. Complete source-linked output stayed at 12/64. A balanced frame alone does not establish a complete value projection.

## R4.15 handoff

On 22 December 2026 the [R4.15 development record](docs/31-r415.md) closed the [controls](evaluation/r415/README.md) frozen in `9494737`. Sol High built the passive fixtures and independent SSA controls. Helium High implemented the address display in parallel. Codex integrated the lifter, validation, rendering and evidence checks, fixed partial memory classification and narrow layouts, and verified both hosts. Engine `3d9b360`, CLI and desktop `20520a0`, matched run `844d9c2`, documentation `1c02acc`. On 22 December 2026 the user authorized publishing the R4.15 record at `010d476` and this handoff to `r4.15` and `prod`.

Windows and Ubuntu under WSL2 each passed 274 all-feature tests, 210 default release tests, the separate timing check and 30 project replays. Both Windows SDK clients checked 626 records over 216 pages with matching view hashes. The eight scored wide projections passed 1,352 printed checks. Two indexed reads stayed symbolic. Across the prior blockers 16 of 19 now count locally. One field load remains deferred and two FS-relative loads remain opaque. Local coverage reached 1,782/5,007 and expanded coverage reached 2,321/7,943. The compiler checks held at 48/48 with focused readers. Linked output remains 12/64.

On 22 December 2026 the user approved the [six foundation tasks](ROADMAP.md#foundation-work) between R4.18 and R4.19. The [short roadmap](ROADMAP.md#where-we-are) keeps the order visible. A read-only check of the R4.15 inputs found frame records for all 185 Lua starts absent from the bounded catalog. The effect of pagination remains unmeasured. This was a planning change only.

**After R4.15.6.** Begin [R4.16](ROADMAP.md#r416--type-recovery) by freezing stripped type fixtures and a separate source and debug reference. Score candidate fields and parameters before consulting that reference. Preserve alternative interpretations and test analyst decisions across reanalysis, reopening and undo. Keep the R4.19 programs separate from R5.5. The user prioritized [verified task success through MCP alone](docs/07-evaluation.md#mcp-only-agent-trials) alongside native accuracy, desktop usability, performance and cost. Install and verify reference tools on matched hosts during R5.5. No competitive comparison has run.

Reassess R5 scope, effort and the advertised host matrix before packaging. Keep the [external author trial](sdk/README.md#external-author-trial) open until an independent developer participates with user authorization. Compare component worker costs separately from desktop reuse. Production isolation, live permission controls, accessibility, clean installs, macOS arm64 and broader user evaluation remain open. Preserve the optional comparison track.
