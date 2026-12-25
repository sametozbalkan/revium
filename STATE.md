# Revium state

**Last updated — 25 December 2026, Europe/Istanbul.**
**Implementation authorized on 13 December 2026 following R0.**

## Current position

| Dimension | Status |
|---|---|
| **Published (`origin/prod`)** | `ad130a4` — **R4.18.5 — Function boundaries and CFG** ([docs/46-r4185.md](docs/46-r4185.md)); `ANALYSIS_VERSION = 15`, SQLite schema `v5`, [Apache-2.0](LICENSE), `unsafe_code = "forbid"`, zero new Cargo dependencies since R4.15.6. |
| **Active local branch (`r4.18.6`)** | Clean branch off `prod` (prior interrupted R4.18.6 attempt cleared); starting **R4.18.6 — Instruction semantics** and the bounded **Iterative analysis** research slot from Phase 1 under the new 4-phase operating model. |
| **Operating model** | Updated 25 December 2026 in [CODEX.md#agent-collaboration](CODEX.md#agent-collaboration): Architect / Integrator + `Gemini Helium (High)` workers + `Gemini Neon (High)` adversarial review in a 4-phase workflow. |
| **Deferred / unstarted** | First local [DecBench baseline](ROADMAP.md#decbench-baseline) deferred until after R4 completes (before R5). External SDK author trial pending. **R5 has not started.** |

## Active work (`r4.18.6` — Instruction semantics & Iterative analysis research)

- **Clean slate (25 Dec 2026):** Prior interrupted `r4.18.6` artifacts were cleared per user direction so R4.18.6 begins cleanly from `prod` (`ANALYSIS_VERSION = 15`, SQLite schema `v5`) under the 4-phase workflow in [CODEX.md#agent-collaboration](CODEX.md#agent-collaboration).
- **Planned scope:** Prioritize observed `TEST`, `MOV`, variable shift, and flag gaps plus scoped SSE/FP argument and return flow (targeting the `237` opaque-effect stops in the development corpus), paired with an isolated bounded [Iterative analysis](ROADMAP.md#iterative-analysis) research experiment (`workspace: "branch"`).

## Latest published milestone — R4.18.5 (`origin/prod` `ad130a4`)

Implemented on `r4.18.5` off `da8425f` (`022dee5`, published `ad130a4`; full record: [docs/46-r4185.md](docs/46-r4185.md)) with zero new Cargo dependencies, `unsafe_code = "forbid"`, and `ANALYSIS_VERSION` `14 → 15`.

- **Engine surface:** Provenance-tracked `BoundaryIndex` (`functions/boundaries.rs`: ELF `.eh_frame` / PE `.pdata` O(log N) lookup, verified PLT/GOT/IAT imports with PE standard OS/CRT DLL allowlist, sibling tail calls, `.cold` split classification); cycle-safe inductive `ReturnabilityProver` + `is_hardware_trap` (`ud2`, PE `int 0x29`) / `is_ambiguous_stop` (`int3`, `hlt`) (`functions/noreturn.rs`); `Kind::Trap`, `Structure.boundaries`, unconditional `verify_call_listing` in `Report::verify_sources_with`; `Op::Trap`, `Op::AbiCall.noreturn`, `Exit::NoReturn`, `Exit::Trap`, `AbiFramePlan` exemption for proven noreturn/trap exits (strict balance kept on `ret` and returning tail calls), and C-like/SSA span-linked rendering.
- **Verified evidence (24 Dec 2026):**
  - **Windows x86-64 (`rustc 1.99.0`):** `cargo fmt --check` and strict Clippy (default & `--all-features`) passed; **399/399** all-features tests passed (1 ignored); [evaluation/r4185/results.json](evaluation/r4185/results.json) **`10/10`** control groups (`10/10` `--self-test`, live stdio MCP parity, up from `0/10` baseline); `evaluation/bench` **21/21**; `evaluation/r49` **18/18**; prior scorers R4.16 **20/20**, R4.17 **24/24** (`62/62`), R4.18 **24/24** (`148/148`), R4.18 Bridge **18/18** — 0 regressions; frozen R4.18.4 **7/9** (only the 2 exact intentional R4.18.5 deltas: `__stack_chk_fail@plt` → `Ready` and `ANALYSIS_VERSION` `14 → 15`).
  - **Ubuntu/WSL2 x86-64 (`rustc 1.93.1`, `gcc 15.2.0`):** Release `cargo test` passed (`--features extensions` skipped due to `wasmtime 51.0.1` requiring `rustc 1.97+`); R4.18.5 **`10/10`** (`--allow-no-extensions`); R4.18.1 **10/10**, R4.18.2 **7/7**, R4.18.3 **8/8**; **48-row C/C++/Rust compiler replay**: **46/48 SSA correct, 0 incorrect** (`22/24` R4.8, `24/24` R4.9; 2 unsupported are pre-existing `Rust O1/O2 rust_grid_choice`) and **36/48 printed C-like correct, 0 incorrect, 10 unscored**.

## Open / unverified items & standing decisions

- **Standing user decisions:** Rust-centered, [Apache-2.0](LICENSE), `unsafe_code = "forbid"`, offline-first independent analysis core (no external RE suite or AI required), MCP & plugins first-class, zero new unapproved Cargo dependencies, independent Rust decompiler prioritized first (23 Dec 2026), [optional comparison module](docs/12-comparison.md) (`V1–V3` / `C01–C10`) kept separate, [DecBench baseline](ROADMAP.md#decbench-baseline) deferred until after R4 completes before R5 (24 Dec 2026), [R4.19](ROADMAP.md#r419--real-world-validation) & [R5.5](ROADMAP.md#r55--competitive-benchmarking) corpora kept sealed, no push or publication without explicit user authorization.
- **Open verification gates:**
  - **Hash-pinned GCC 13.3.0 840-entry sweep (`target/r410/{lua,minigzip}`):** Cached binaries are absent on this Windows/WSL2 host (GCC 15.2.0); re-running to record snapshot 05 and measure R4.18.4/R4.18.5 gains on the `132` `__stack_chk_fail@plt` / `.cold` / tail-call rows remains pending.
  - **Cross-host coverage:** macOS arm64 re-verification (R4.18.4–R4.18.5 and original R1–R4 three-host target); standalone Linux (non-WSL) verification.
  - **Clients, scale & extensions:** Node MCP client parity check (R4.16–R4.18.5 verified with Python live stdio MCP); chunked `>64 MiB` desktop/MCP parity; independent [external SDK author trial](sdk/README.md#external-author-trial) (E4).
  - **Hardening & preview gates:** Host isolation and OS sandbox enforcement ([R4.18.11](ROADMAP.md#foundation-work)), continuous malformed-input fuzzing, clean installs, accessibility, interactive user studies, and [MCP-only agent grading](docs/07-evaluation.md#mcp-only-agent-trials) (R5.5).
  - **Long-term open items:** Project name clearance, long-term UI stack & library evolution, hardware access, and R6 expansion (AArch64, Mach-O, third-party providers, separate runtime context).

## Completed milestone ledger (`R0` – `R4.18.5`)

Full handoff narratives, measurements, and evidence live in `docs/` and Git history (`prod`).

| Milestone | Record | Status / commit | Headline verified evidence |
|---|---|---|---|
| **R0** · Platform spec | [docs/13-r0.md](docs/13-r0.md) | Complete (13 Dec) | Paper baseline, [P01–P10 / C01–C10](docs/09-review-cases.md), [E0–E5](docs/07-evaluation.md), [source review](docs/10-source-review.md), [user needs](docs/11-user-needs.md). |
| **R1** · Load & navigate | [docs/15-r1.md](docs/15-r1.md) | Published (`prod`) | Rust workspace, SQLite project, subprocess reader, replay/backup; 29/29 tests on Windows & WSL2; Apache-2.0 (`dc043be`). |
| **R2** · Structure & desktop | [docs/16-r2.md](docs/16-r2.md) | Published (`r2`) | ELF64 + PE32+ CFG, xrefs, egui workbench, v2 edit journal; P04–P06; 43 debug / 42 release tests per host; Win↔WSL2 round trip. |
| **R2.5** · Graph indexing | [docs/17-r25.md](docs/17-r25.md) | Published (`r2.5`) | Bidirectional indexes & viewport-aware graph rendering measured on 2,047 blocks. |
| **R3** · Explain behavior | [docs/18-r3.md](docs/18-r3.md), [docs/19-r3-gate.md](docs/19-r3-gate.md) | Published (`5d9b89e`) | Acyclic SSA, joins, typed pseudocode, v3 type edits; E3/P07–P08 on Win & WSL2; 72 debug / 69 release tests. |
| **R4** · Extend & automate | [docs/20-r4.md](docs/20-r4.md) | Published (`81fc0c9`) | Immutable views, Wasmtime component host, [SDK](sdk/README.md), 5 read-only MCP tools; P09 Node & Python (106 records/36 pages); 81/74 tests. |
| **R4.5** · Loops & discovery | [docs/21-r45.md](docs/21-r45.md) | Published (`9008398`) | ELF/PE candidate discovery, post-test loop SSA, single-block stack tracking; 96/88 tests; 90 MCP records. |
| **R4.6** · Cross-block values | [docs/22-r46.md](docs/22-r46.md) | Published (`6b5e9f2`) | Multi-block natural loop, acyclic stack forwarding, PE exports, ABI hints; 117/108 tests; 134 MCP records. |
| **R4.7** · Analysis depth | [docs/23-r47.md](docs/23-r47.md) | Published (`e1a41de`) | Direct register-only leaf calls, nested loops, invariant stack reads, switch cases, backward deps; 138/128 tests; 402 MCP records. |
| **R4.8** · C-like & reuse | [docs/24-r48.md](docs/24-r48.md) | Published (`c58a7ca`) | C-like projection alongside SSA, simplification, bounded report reuse; 12/24 compiler rows (up from 8/24), 4,332 checks; 160/142 tests. |
| **R4.9** · Semantic coverage | [docs/25-r49.md](docs/25-r49.md) | Published (`3cc9211`) | Unsigned conditions, variable rotates, wide mul/div, static byte reads; 24/24 R4.8 + 12/24 R4.9 SSA, 0 wrong; 171/149 tests. |
| **R4.10** · Whole-program | [docs/26-r410.md](docs/26-r410.md) | Published (`b63fbc4`) | ELF unwind discovery (Lua 510/695, minigzip 142/142), 11/64 linked, 24/24 + 14/24 SSA; 194/158 tests. |
| **R4.11** · Call chains | [docs/27-r411.md](docs/27-r411.md) | Published (`4bd9f23`) | Ordered direct leaf chains (2–4 leaves), local walk & call browser; 38/48 SSA, 11/64 linked; 206/166 tests. |
| **R4.12** · Widths & memory | [docs/28-r412.md](docs/28-r412.md) | Published (`1f334d5`) | Signed loads, low-reg writes, bounded table reads, field copies, Memory panel; 42/48 SSA, 12/64 linked; 224/179 tests. |
| **R4.13** · Structuring | [docs/29-r413.md](docs/29-r413.md) | Published (`32c4490`) | Signed comparisons, early returns, pre-test loops, def/use links; 48/48 SSA & focused printed, 12/64 linked; 242/189 tests. |
| **R4.14** · Stack frames | [docs/30-r414.md](docs/30-r414.md) | Published (`0c2b6b2`) | SysV & Win64 save/restore lifetimes; 19/20 prologue pushes modeled, 938/5,007 local insts, 48/48 SSA; 260/201 tests. |
| **R4.15** · 64-bit semantics | [docs/31-r415.md](docs/31-r415.md) | Published (`010d476`) | 64-bit arithmetic/addresses/loads/stores; 1,782/5,007 local insts, 48/48 SSA, 12/64 linked; 274/210 tests. |
| **R4.15.1–3** · Pre-R4.16 audits | [docs/32-open-source-reuse.md](docs/32-open-source-reuse.md), [docs/33-pre-r416.md](docs/33-pre-r416.md) | Reviewed (`1a3f6a8`) | Engine reuse survey, standalone SLEIGH trial ([r4152](evaluation/r4152/README.md)), 64-selection memory replay ([r4153](evaluation/r4153/README.md)); kept single native engine. |
| **R4.15.4** · Memory semantics | [docs/34-r4154.md](docs/34-r4154.md) | Published (`ac9f513`) | Recovered 9/9 missing first memory observations (96 sites), aligned 32-bit field copies; 48/48 SSA; 279/214 tests. |
| **R4.15.5** · Data-flow stops | [docs/35-r4155.md](docs/35-r4155.md) | Published (`11659b1`) | Base copy/join tracking, alias uncertainty, 1,383 explained memory stops; 48/48 SSA; 290/222 tests. |
| **R4.15.6** · SLEIGH evaluation | [docs/36-r4156.md](docs/36-r4156.md) | Published — Deferred (`2e1cfe6`) | Out-of-tree Wazabin vs. native 40-case study; **deferred** SLEIGH adoption, approved Path B native LLIL + offline oracle. |
| **R4.16** · Type recovery | [docs/37-r416.md](docs/37-r416.md) | Published (`569190f`) | 20/20 ABI params, 26/26 fields, 10/10 conflicts, 20/20 exclusions (0 wrong); v4 type edits, Desktop **Types**, MCP `--types`; 305/232 tests. |
| **R4.17** · Interprocedural & LLIL | [docs/38-r417.md](docs/38-r417.md) | Published (`b296d82`) | Layered pure-Rust LLIL + non-fatal `OpaqueEffect` + `CallSummary` (`ANALYSIS_VERSION = 11`); 62/62 blind controls, 40/40 SLEIGH oracle; 317/239 tests. |
| **R4.18** · Optimization | [docs/39-r418.md](docs/39-r418.md) | Published (`ec86c99`) | Simplification, SESE structuring, reactive `AnalystOverlay`, summary bridge (`ANALYSIS_VERSION = 12`); 24/24 Ready, 148/148 vectors; 326/244 tests. |
| **R4.18.1** · Function discovery | [docs/40-r4181.md](docs/40-r4181.md) | Published (`8823a63`) | Paged catalog >512 + cancellation; 10/10 blind, Lua **698/698** (100%), minigzip **142/142** (100%), 0 spurious; 344/254 tests. |
| **R4.18.2** · Symbols & xrefs | [docs/41-r4182.md](docs/41-r4182.md) | Published (`03c77ad`) | ELF PLT/GOT, PE IAT/basereloc, Build-ID/DWARF v5 & CodeView/PDB matching, bidirectional xrefs; 7/7 blind; 355/261 tests. |
| **R4.18 Bridge** · Coverage bridge | [docs/42-r418-bridge.md](docs/42-r418-bridge.md) | Published (`eb58284`) | Connected PLT/IAT/ABI/summary flow (`ANALYSIS_VERSION = 13`); 18/18 blind; stripped Lua+minigzip **`47/64`** (73.4%, up from `12/64`); 372 tests. |
| **Bench tracker** · 3-way study | [docs/45-full-comparison.md](docs/45-full-comparison.md), [evaluation/bench](evaluation/bench/README.md) | Published (`fe24854`, `76250ac`) | Offline Revium vs. Ghidra 12.2 vs. Kuna 1.1023 tracker: 840/840 discovery, 319/840 linked (15/212 >256 B), 509 partial gap breakdown. |
| **R4.18.3** · Large files & cache | [docs/43-r4183.md](docs/43-r4183.md) | Published (`2c12d67`) | Bounded ranged I/O, chunked SQLite `v5`, 5-axis validated cache, crash-safe writes; 8/8 blind (72 MiB @ 3–10 MiB RSS, >512 MiB rejected). |
| **R4.18.4** · Diagnostics & reg. | [docs/44-r4184.md](docs/44-r4184.md) | Published (`da8425f`) | Per-strategy `FlowDiagnostics` (`ANALYSIS_VERSION = 14`), per-address bench diffing, P01–P09 automation; 9/9 blind (Win & WSL2); 387 tests. |
| **R4.18.5** · Boundaries & CFG | [docs/46-r4185.md](docs/46-r4185.md) | Published (`ad130a4`) | `BoundaryIndex`, `ReturnabilityProver`, `Kind::Trap`, tail calls, `.cold` splits (`ANALYSIS_VERSION = 15`); 10/10 blind (Win & WSL2); 399 tests. |

## Smallest useful next task

Start [R4.18.6 — Instruction semantics](ROADMAP.md#foundation-work) (and the companion bounded [Iterative analysis](ROADMAP.md#iterative-analysis) research slot) from scratch on a clean `r4.18.6` branch off `prod` under [CODEX.md#agent-collaboration](CODEX.md#agent-collaboration):

1. **Phase 1 (`Gemini Helium (High)`, parallel):** (a) Codebase/corpus gap audit + mandatory 6-question OSS reuse review; (b) independent frozen passive ELF64/PE32+ control fixtures, withheld `reference.json`, `--self-test` blind `score.py`, and pinned R4.18.5 baseline committed before editing Rust code; (c) isolated [Iterative analysis](ROADMAP.md#iterative-analysis) research prototype in a separate branch workspace (`workspace: "branch"`).
2. **Phase 2 (Architect / Integrator):** Freeze the R4.18.6 internal contract (`ANALYSIS_VERSION = 16`, fail-closed invariants, wire schema, and disjoint file-ownership matrix) and land a minimal compiling interface skeleton if needed.
3. **Phase 3 (`Gemini Helium (High)` parallel coders) → Phase 4 (`Gemini Neon (High)` adversarial review → owning coder fixes → Architect final gate):** Implement, review, and verify across Windows x86-64 + Ubuntu/WSL2 (`cargo fmt`, strict Clippy, full tests, blind R4.18.6 scorer, 48-row compiler replay, and R4.16–R4.18.5 regression gates) before updating `STATE.md`.
