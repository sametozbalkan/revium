# R4.18.11 — Batch Analysis (`decompile-all`) & Shared `SummaryStore`

Deterministic, offline Python 3 stdlib fixture generator and independent blind
scorer for milestone **R4.18.11**.

All fixtures are passive, owned, synthetic, non-executed ELF64 SysV and PE32+
Win64 binaries generated into `target/r41811-fixtures/` (gitignored). Frozen
ground-truth expectations live in [reference.json](reference.json).

## Frozen Wire Contract (`revium.decompile_all/1`)

### CLI Invocations

- Raw binary:
  `revium <binary> decompile-all --json [--starts <va,...> | --starts-file <path>] [--mode c-like|c-valid|ssa|explain] [--partial] [--max-blocks <N>] [--max-insns <N>] [--max-entries <N>] [--max-output-bytes <N>] [--timeout-ms <N>] [--no-shared-summaries]`
- Saved project:
  `revium <project.revium> inspect [--no-cache] decompile-all --json [same flags]`

Notes:
- `--starts`: comma-separated hex or decimal VAs (preserves exact requested order, including duplicates/invalid VAs).
- `--starts-file`: UTF-8 text file with one or comma-separated VAs per line (`#` comments and blank lines ignored).
- Without `--starts` / `--starts-file`, `selection` is `"discovered"` (ascending VA order matching `functions --json`).
- Default `--mode` is `"c-like"`. Valid modes: `"c-like"`, `"c-valid"`, `"ssa"`, `"explain"`.
- `--partial` is valid with `--mode c-like` and conflicts with `c-valid`, `ssa`, `explain`.

### JSON Schema & Parity Rules

- `schema`: `"revium.decompile_all/1"`
- `analysis_version`: integer `>= 20`, matching isolated `pseudocode --c-valid --json`'s `analysis_version`.
- Semantic fields compared for **exact equality** across forward/reverse order, cold/warm/`--no-cache`, shared/`--no-shared-summaries`, and isolated single-entry runs:
  `va`, `status`, `text`, `rows`, `partial_reason`, `partial_text`, `partial_rows`, `diagnostics`, `data_refs`, `error`.
- Telemetry fields (`metrics.*`, `entry.elapsed_ms`, `entry.cache`, `settings.cache_used`, `settings.shared_summaries`) are excluded from semantic parity diffs and validated separately for types, non-negativity, and consistency.
- `--mode c-valid` fails closed on `Flow::Partial` (`status == "partial"`, `text == null`); when `gcc` or `clang` is on `PATH`, `score.py` runs `-x c -std=c99 -fsyntax-only -` on Ready `text`.

## Fixtures (`fixtures.py`)

| Fixture | Format | Purpose |
|---|---|---|
| `g1_elf_explicit.elf` | ELF64 | 4 Ready (`arith`, `branch`, `loop`, `rodata_ref` with 2 `data_refs`) + 2 Partial (`cpuid`, indirect `call rax`) |
| `g8_elf_mutated.elf` | ELF64 | Same VAs/layout as `g1_elf_explicit.elf` with mutated immediate (`5 → 99`) for cache invalidation |
| `g2_pe_explicit.exe` + `g2_starts.txt` | PE32+ | Win64 Ready (`leaf_add`, `caller`, `branch`, `rodata` with 2 `data_refs`) + Partial (`cpuid`) |
| `g4_shared_summaries.elf` | ELF64 | 7 `summary_bridge` callers (incl. 2-level nested call), shared `push rbx` leaf, and opaque callee negative |
| `g4_shared_summaries.exe` | PE32+ | 4 `summary_bridge` Win64 callers, shared `push rbx` leaf, and opaque callee negative |
| `g10_stress_28.elf` | ELF64 | 28 functions: 3 shared leaves, 18 `summary_bridge` callers, 4 standalone Ready, 3 Partial |

## Control Groups (10)

| # | Group | Coverage |
|---|---|---|
| 1 | `explicit_elf_parity` | ELF64 explicit `--starts`, `--mode c-like --partial` vs isolated `pseudocode` & `explain --json` |
| 2 | `explicit_pe_starts_file` | PE32+ `--starts-file` (comments, blank lines, hex+dec, comma-separated) vs isolated runs |
| 3 | `forward_reverse_order_parity` | Forward vs exact reverse order parity across ELF64 + PE32+ (incl. Ready, Partial, error VAs) |
| 4 | `shared_summary_store_reuse` | Shared (`summary_hits > 0`) vs `--no-shared-summaries` (`summary_hits == 0`), reverse order, opaque negative |
| 5 | `multi_mode_parity` | `--mode c-valid` (incl. `gcc -std=c99 -fsyntax-only` & fail-closed Partial), `--mode ssa`, `--mode explain` |
| 6 | `error_non_contamination` | Mixed Ready/unmapped/non-exec/Partial/duplicate list (7 outcomes) + 6 rejected invalid CLI invocations |
| 7 | `auto_discovered_batch` | `selection == "discovered"` ascending VAs matching `functions --json` on ELF64 + PE32+ |
| 8 | `project_cache_lifecycle` | Cold/warm/`--no-cache` accounting, `edit ... rename` overlay reflection, cross-binary mutation invalidation |
| 9 | `budgets_and_truncation` | `--max-blocks`/`--max-insns` parity & non-pollution, `--max-entries`, `--max-output-bytes` truncation |
| 10 | `stress_batch_telemetry` | 28-function ELF64 parity vs isolated runs, `summary_hits > 0`, and timing telemetry invariants |

## Self-Test & Pre-R4.18.11 Baseline

- **Self-test (`score.py --self-test`):** **32 / 32** deterministic mutation/tamper detectors pass.
- **Pre-R4.18.11 baseline (`target/r41810-baseline-revium.exe` → [baseline_results.json](baseline_results.json)):** **0 / 10** groups passed (`decompile-all` not yet implemented).

## Reproduction Commands

```powershell
python evaluation/r41811/fixtures.py --out-dir target/r41811-fixtures --write-reference
python evaluation/r41811/score.py --self-test
python evaluation/r41811/score.py --revium target/r41810-baseline-revium.exe --out evaluation/r41811/baseline_results.json
python evaluation/r41811/score.py --revium target/release/revium.exe --out evaluation/r41811/results.json
```
