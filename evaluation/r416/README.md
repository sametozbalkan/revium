# R4.16 · Type recovery controls and blind scoring

Frozen before implementing R4.16 type recovery. All 20 fixtures (10 archetypes × System V AMD64 ELF64 and Windows x64 PE32+) are passive, completely stripped binaries with zero symbols or debug sections. Withheld ground-truth expectations live strictly in [reference.json](reference.json) and are consulted only by [score.py](score.py) after saving analyzer predictions.

## Pre-feature open-source reuse review (R4.16 refresh)

Refreshed on 22 December 2026 from [docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md#r416-candidate-design) and [docs/33-pre-r416.md](../../docs/33-pre-r416.md#decision-for-type-recovery), following [CODEX.md](../../CODEX.md#open-source-research-before-every-feature):

| Question | R4.16 decision record |
|---|---|
| **What user problem is measured?** | Analysts need candidate structures, arrays, pointers, and function signatures with exact supporting sites, competing interpretations, and reversible accept/edit/undo decisions across CLI, desktop, and bounded MCP views. Current Revium exposes flat `FieldHint` / `InputHint` strings only when closed SSA exists, drops copied bases (`mov r8, rdi`), omits `WriteField32` from `Op::field()`, and persists only 4-byte file-backed `u32`/`i32` choices. Contrary cases: two 32-bit reads at `+0` and `+4` must not force a single struct vs. array winner; overlapping widths (`+0:32` vs `+2:16`), conflicting base joins, and mixed signed/unsigned uses must stay explicitly flagged; skipped ABI slots must not be renumbered; stale decisions must never transfer to changed snapshots. |
| **What already exists?** | Locally: `revium-analysis` SSA `Program::{input_hints, field_hints, type_evidence}`, `Report::memory_accesses()`, R4.15.5 `Report::base_flow()`, `address_parts()`, and `revium-project` v3 SQLite journal. Upstream design references (inspected in [docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md)): Ghidra `coreaction.cc` / `typeop.cc` / `x86-64-gcc.cspec` (`f1a091f8`, Apache-2.0) for operation-specific transfer rules and locked analyst types; angr `engine_base.py` / `typehoon.py` / `clinic.py` (`e4b092d9`, BSD-2-Clause; solver family also linked to Trail of Bits `binary_type_inference` GPL-3.0/patent notes). |
| **What should we own?** | Implement native, pure-Rust type recovery (`crates/revium-analysis/src/semantics/types.rs`) over Revium's existing SSA, `MemoryAccess`, `BaseFlow`, and `address_parts`, plus v4 reversible `TypeDecision` journal records in `revium-project`. Do not port or depend on Ghidra C++ or angr/Typehoon solvers (avoids IR mismatch, license/patent questions, and runtime dependencies). Keep one independent engine. |
| **Can we ship and maintain it?** | Zero new external crate dependencies, zero `unsafe` code (`unsafe_code = "forbid"`), fully offline, works on Windows x86-64 and Ubuntu/WSL2 x86-64 (macOS arm64 deferred). Explicit v3 → v4 project `upgrade` copy preserves existing v1/v2/v3 projects untouched. |
| **How would we know it helped?** | Freeze 20 stripped ELF64/PE32+ fixtures ([fixtures.py](fixtures.py)) and withheld [reference.json](reference.json) first. Score the R4.15.6 baseline ([baseline_results.json](baseline_results.json)) before coding, then score R4.16 with the same [score.py](score.py). Report correct, wrong, conflicting, unknown, and extra-invented items separately for fields, layouts, parameters, conflicts, and excluded sites. Verify reopen, reanalysis, undo, stale-snapshot isolation, and CLI/desktop/MCP consistency. |
| **What was decided?** | **Accepted (native pure-Rust implementation over existing Revium evidence; zero new dependencies).** Reopen only if future interprocedural/multi-op LLIL work requires a richer constraint lattice (reassessed in R4.17–R4.19). |

## Fixture matrix (10 archetypes × ELF64 & PE32+ = 20 stripped binaries)

| Archetype | What it tests | Counterexample / invariant |
|---|---|---|
| `fixed_struct_copy` | Mixed-width fields (`+0:32`, `+4:16`, `+6:8 signed`, `+8:64`) accessed through a proven base copy (`r8 <- arg1`) | Fields survive a proven copy without inventing extra parameters |
| `overlap_conflict` | 32-bit read at `+0` and 16-bit read at `+2` on `arg1` | Must flag `overlapping_field` conflict; never silently emit one clean layout |
| `changed_base_conflict` | Diamond join where `r8` receives `arg1` on arm 1 and `arg2` on arm 2 before `[r8+0x18]` | Access must be excluded with `Conflicting incoming bases`, not assigned to `arg1` or `arg2` |
| `ambiguous_struct_or_array` | Two 32-bit reads at `+0` and `+4` on `arg1` | Must keep both `struct` and `array(stride=4, count=unknown)` alternatives; no invented bound |
| `strided_array` | Indexed 64-bit read `[arg1 + arg2*8 + 0x18]` | Must propose strided `array` (`stride=8`, `offset=0x18`, `bounds_known=false`) |
| `skipped_param_abi` | Uses only ABI slots #2 and #3 (`rsi`/`rdx` ELF, `rdx`/`r8` PE) | Slot #1 must remain absent (never renumbered) |
| `scratch_no_param` | Self-XOR clears registers and returns constant `42` | Zero parameters invented |
| `signed_unsigned_conflict` | Both `movsx` (signed) and `movzx` (unsigned) 16-bit reads at `[arg1+4]` | Preserves both per-site interpretations and flags `signedness_conflict` |
| `field_read_write_copy` | 32-bit field read at `[arg1+0]` and 32-bit field write at `[arg1+4]` | Recovers both read and write directions (covers `WriteField32` alignment) |
| `pointer_return_and_fields` | 64-bit read at `[arg1+8]`, add `arg2`, 64-bit write at `[arg1+16]`, return `rax` | Recovers `ptr64?` + `word64` parameters, return `rax word64`, and both 64-bit fields |

## Reproduce

```sh
python evaluation/r416/fixtures.py target/r416-fixtures
python evaluation/r416/score.py --self-test
python evaluation/r416/score.py --cli target/release/revium --fixtures target/r416-fixtures --out evaluation/r416/results.json
```
