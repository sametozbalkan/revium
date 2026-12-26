# R4.18.16 Frozen Blind Controls

Controls for **R4.18.16 — 16A Analysis Performance & 16B Navigation & Evidence**.

## Files
- `fixtures.py` — Pure Python 3 stdlib deterministic generator producing 14 passive, non-executed ELF64 (SysV) and PE32+ (Win64) binaries under `target/r41816-fixtures/` and withheld ground truth in `reference.json`.
- `reference.json` — Frozen fixture hashes, 1-byte mutation offsets, function VAs/ends, instruction byte spans, PE/ELF import metadata, and real-world `K3`/`C3` references.
- `score.py` — Pure Python 3 stdlib blind scorer evaluating 10 control groups (`g1`–`g10`), 40 `--self-test` mutation detectors, live stdio MCP `revium.view/1` checks, SQLite `v5` cache integrity, and alternating paired timing.
- `baseline_results.json` — Pre-R4.18.16 baseline captured against `target/r41815-baseline-revium.exe`.

## Fixtures (`target/r41816-fixtures/`)
| Fixture | Purpose |
| --- | --- |
| `p1_batch_parity.{elf,pe}` | Multi-function call graph with pure leaf, shared helper, escaped stack frame (`stack_memory`), and `cpuid` partial diagnostic. |
| `p2_cache_invalidation.{elf,pe}` + `_mutated.{elf,pe}` | Exact-size twins differing by 1 byte (`+7` → `+9` in `leaf_add_k`) to test input-byte cache/summary invalidation. |
| `p3_cancel_budget.{elf,pe}` | 12-stage branchy call graph sized to exercise `--max-blocks 1`, `--max-insns 1`, and `--timeout-ms 1`. |
| `p4_k3_like_partial.{elf,pe}` | Three unrelated lower-VA callees plus a higher-VA root stopping at explicit `cpuid` (`0fa2`), mirroring `K3`. |
| `p5_pe_imports_and_c3.pe` / `p5_elf_unresolved.elf` | PE32+ `TESTDLL.dll!ext_target`, `AUXDLL.dll!aux_helper`, and indirect `call r8`; ELF64 negative control (no PE DLL name fabricated). |
| `p6_intervals_and_xrefs.{elf,pe}` | Cold shared multi-owner fragment below callers, leaf target with interior VA, 16-byte padded exclusive `end_va`, and incoming/outgoing xrefs. |

## Control Groups (`score.py`)
1. `g1_16a_semantic_parity` — Parity across shared summaries, `--no-shared-summaries`, reversed `--starts`, isolated `explain --json`, and cold/warm `.revium` cache.
2. `g2_16a_cache_invalidation` — 1-byte twin invalidation, `--max-blocks` flag sensitivity, SQLite `v5` poisoned `v22` row rejection, and analyst note/edit preservation.
3. `g3_16a_cancel_and_budget` — Fail-closed status and zero corrupt SQLite rows under `--max-blocks 1`, `--max-insns 1`, and `--timeout-ms 1`.
4. `g4_16a_paired_timing_harness` — Alternating paired timing (`--baseline`, optional `--baseline-r41814`), provenance (`exe_sha256`, cache state, order), 16A `metrics` breakdown, `worker_startup_ms`, and semantic parity (`lua_43`/`minigzip_136` added under `--full-corpus`).
5. `g5_16b_compact_summary_cli_mcp` — `summary --json` (`revium.summary/1`) and MCP `describe_view.summary` + `get_evidence` reopening exact stop-instruction file-span bytes in `<= 3` calls / `< 20,000` bytes (`K3` `0x4046c0 → 0x404760` added under `--full-corpus`).
6. `g6_16b_lookup_and_boundaries` — MCP `list_entities` exact `va`/`id` lookup, nonexistent empty results, `INVALID_ARGUMENTS`, cross-snapshot `OUT_OF_SCOPE`, grant rejection, HMAC `INVALID_CURSOR`, and `truncated: true` + `next_cursor`.
7. `g7_16b_digest_distinction` — Distinct 64-hex `image_digest`, `snapshot_id`, and `view_id` across `preview` and `describe_view`; `--c-valid` changes `view_id` while keeping `image_digest` and `snapshot_id` unchanged.
8. `g8_16b_pe_import_module_names` — `TESTDLL.dll`/`AUXDLL.dll` preservation across `symbols --json`, `summary --json`, and MCP `describe_view`, plus `call r8` retention and ELF negative control.
9. `g9_16b_range_interval_xref_boundaries` — `lookup --va ... --json` (`revium.lookup/1`) exact entry vs interior vs padded exclusive half-open `end`, shared fragment incoming xrefs, and owner outgoing xrefs.
10. `g10_16b_desktop_route_index_verification` — Headless cancellation check plus attestation for authoritative Rust unit tests (`desktop::routes`, `desktop::functions::tests::cancel_`; optionally executed via `--run-desktop-tests`).

## Reproducing
```powershell
python evaluation/r41816/fixtures.py --out target/r41816-fixtures --reference evaluation/r41816/reference.json
python evaluation/r41816/score.py --self-test
python evaluation/r41816/score.py --revium target/r41815-baseline-revium.exe --baseline target/r41815-baseline-revium.exe --out evaluation/r41816/baseline_results.json
```

## Self-Test & Pre-R4.18.16 Baseline
- `--self-test`: **40/40** negative-detector checks passed.
- Baseline (`target/r41815-baseline-revium.exe`, `win32`): **3/10** groups passed (`g1`, `g2`, `g10`).
  - `g3`: `--timeout-ms 1` completed fast enough on tiny synthetic `p3` to emit `status='ready'` (`--max-blocks 1` and `--max-insns 1` passed).
  - `g4`: Missing new 16A `metrics` fields (`analysis_ms`, `verification_ms`, `serialization_ms`, `summary_builds`, `facts_read`, `bytes_verified`) and `worker_startup_ms`. Note wall median ~451–462 ms vs internal `total_wall_ms: 2`, highlighting worker startup overhead on small fixtures.
  - `g5`–`g9`: Cleanly failed on missing R4.18.16 surface (`summary`, `lookup`, `list_entities` `va`/`id`, `describe_view.summary`, and `image_digest`/`snapshot_id`/`view_id` labels).
