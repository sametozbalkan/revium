# Revium state

**Last updated — 14 December 2026, Europe/Istanbul.**
**Implementation authorized on 13 December 2026 following R0.**
**Phase — R1 complete on Windows and Ubuntu/WSL2. macOS arm64 acceptance explicitly deferred by the user. R2.5 complete on the declared fixtures. Local R3 complete for the declared E3 subset.**

## Current mandate

The objective is an independent, general-purpose reverse engineering platform. The new [roadmap](ROADMAP.md) puts native structural analysis, an interactive workbench and a verified semantic subset before the public preview. The provisional 38–67 focused developer-weeks cover R0–R5 only. No delivery date is committed.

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
- Prior research inspected selected files from nine public repositories. [Source findings](docs/10-source-review.md) retain pinned links. [Fifteen public issue reports](docs/11-user-needs.md) informed acceptance scenarios. No third-party program was benchmarked or reported defect reproduced.
- The [case catalog](docs/09-review-cases.md) defines ten P cases for the platform and ten C cases for comparison. P01–P03 passed on both available development hosts. [E0–E5](docs/07-evaluation.md) define the acceptance gates. A cross-host backup trial passed. No user study has run.
- Team plan for one developer with AI assistance is Codex for technical direction, critical implementation and integration, OpenCode Muse Ember 1.1 Free at Max for bounded implementation and tests, and agy Gemini 4 Neon at High for selective implementation and independent review. Do not launch GPT sub-agents. The user explicitly excluded them for token cost.

## R1 handoff

Read the [R1 record](docs/15-r1.md) for the exact checks and [README](README.md) for usage. The Rust workspace contains core, analysis, project and CLI crates. Reader subprocesses, a SQLite project, committed snapshots, notes, history, verification, deterministic replay and backups are implemented for trusted fixtures.

Ember contributed project integration tests. Neon reviewed recovery and concurrency. Codex integrated the work and verified the implementation.

Windows 11 x86-64 and Ubuntu 26.04 x86-64 under WSL2 passed 29 tests per profile in debug and release. Windows formatting and Clippy passed. The cross-host round trip retained both annotations. A subprocess boundary is present, with no OS sandbox. No packaged distribution, live sample execution, standalone Linux certification or Mac run is claimed.

## Repository handoff

The initial source branch is `prod` at [sametozbalkan/revium](https://github.com/sametozbalkan/revium). The project adopted [Apache-2.0](LICENSE) on 14 December 2026. All workspace packages inherit this license. The README uses the selected turquoise monogram. Private inputs, local project copies and compiled outputs remain outside Git.

## R2 handoff

The user authorized publication of **only** the Apache-2.0 change. Public `prod` is at `dc043be`. Keep `r2`, `r2.5` and `r3` local unless instructed otherwise. The [R2 record](docs/16-r2.md) contains runnable examples, evidence and boundaries. No GPT sub-agents were used. Ember contributed a fixture draft and journal tests. Neon reviewed persistence and failure cases.

- Two synthetic x86-64 programs, symbol-rich ELF and stripped PE, exercise E2 and P04–P06. Each yields two function candidates, five blocks, nine resolved links and one explicit unknown. Incremental display edits preserve the immutable analysis.
- The optional `desktop` feature provides an egui workbench with synchronized listing, graph, references, byte evidence, search, keyboard history and editing. CLI and GUI share the worker. Existing v1 projects need an explicit verified v2 copy for the edit journal. JSON history exchange is limited to one snapshot's display events.
- A verified Windows → Ubuntu/WSL2 → Windows round trip passed in both formats. Native Windows and WSLg frames were inspected. WSLg logged graphics driver warnings. Hardware acceleration, standalone Linux, macOS, packaged distribution, large-image coverage and user studies remain unverified.
- Windows and Ubuntu each passed 43 desktop debug and 42 CLI release tests. An independent GCC shared object retained the same structure after removal of private symbols. The public display names now deduplicate matching ELF tables.

## R2.5 handoff

Local R2.5 adds bidirectional indexes and viewport-aware graph rendering. The [measurement record](docs/17-r25.md) covers 2,047 blocks and the observed trade-off. The user authorized R2.5 followed by R3, with analysis first and GUI integration alongside it.

## R3 handoff

Branch `r3` builds on the [block-local checkpoint](docs/18-r3.md) at `38e97e8`. The [R3 acceptance record](docs/19-r3-gate.md) covers P07, P08 and the type provenance case. The engine checks a closed acyclic region, propagates typed values through joins and shows links back to bytes. The CLI and desktop expose structured pseudocode, joined SSA, partial results and reversible type choices. Use a verified v3 copy for type edits to older projects.

Windows and Ubuntu under WSL2 each passed 72 desktop debug and 69 CLI release tests. Windows formatting and Clippy passed with and without the desktop. WSLg produced a frame with driver warnings. Ember contributed arithmetic and journal test designs. Neon reviewed edge cases. No user study, native Mac test or broad decompiler evaluation has run.

**Next milestone.** R4 covers [plugins and MCP](docs/05-extensions.md) with the E4 and P09 acceptance criteria. Work has not started. Keep the development branches local. Only the previously authorized license change went to `prod` after the initial publication. Preserve the optional comparison track and reproduce the outstanding R1 host checks when an Apple Silicon Mac becomes available.
