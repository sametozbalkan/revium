# Revium state

**Last updated — 14 December 2026, Europe/Istanbul.**
**Implementation authorized on 13 December 2026 following R0.**
**Phase — R1 complete on Windows and Ubuntu/WSL2. macOS arm64 acceptance explicitly deferred by the user. R2 has not started.**

## Current mandate

The objective is an independent, general-purpose reverse engineering platform. The new [roadmap](ROADMAP.md) puts native structural analysis, an interactive workbench and a verified semantic subset before the public preview. The provisional 38–67 focused developer-weeks cover R0–R5 only. No delivery date is committed.

| Decision | Status |
|---|---|
| Rust-centered, open-source, modular, cross-platform, mandatory MCP and plugin support | User requirements |
| One program on a clean host, offline and independent of external RE suites or models | Primary acceptance workflow |
| Version comparison | Major optional module with [V1–V3](docs/12-comparison.md), eligible after R2. No core dependency |
| Initial scope | Proposed ELF64 and PE32+ x86-64 inputs on Windows x86-64, Linux x86-64 and macOS arm64 hosts. Host support and input coverage are separate |
| Later tracks | AArch64, Mach-O, richer native semantics, third-party providers and separately reviewed runtime context |
| Still open | Name clearance, exact libraries, target coverage, UI stack, isolation, user evidence, budget and hardware access |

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

**Next milestone.** R2 structural analysis and the first interactive workbench. Keep comparison optional. When a native Apple Silicon host becomes available, reproduce the outstanding R1 host checks using the recorded commands.
