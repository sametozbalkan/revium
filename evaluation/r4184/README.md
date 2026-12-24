# R4.18.4 — Analysis Diagnostics & P01–P09 Regression Suite

Deterministic, offline Python 3 stdlib fixture generator and blind scorer for
milestone **R4.18.4** (*Analysis diagnostics and regression*, see
[docs/44-r4184.md](../../docs/44-r4184.md) and
[docs/09-review-cases.md](../../docs/09-review-cases.md)).

All fixtures are passive, synthetic, non-executed ELF64 and PE32+ x86-64 binaries
generated into `target/r4184-fixtures/` (gitignored).

## Pre-Feature Open-Source Reuse Review (6 Questions)

Per [docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md) and
[docs/44-r4184.md](../../docs/44-r4184.md):

1. **Need.** Preserve each attempted strategy's failure reason and optional
   instruction address (`first`, `summary`, `abi`) on `explain --json` without
   changing `Flow` outcomes, and automate P01–P08 + repeatable P09 checks with
   seeded-fault detectors covering semantic answers, source links, stale cache
   invalidation, corrupt cache recovery, budgets, and diagnostic retention.
2. **Prior work.** Reviewed pinned source references noted in
   [docs/44-r4184.md](../../docs/44-r4184.md): DecBench aggregation
   (BSD-2-Clause, keeping measurable and perfect outcomes separate) and Kuna
   project export (Apache-2.0, reporting per-function failures). Neither tool is
   run locally or imported.
3. **Alternatives.** Inferring secondary blockers from `Flow::Partial`'s first
   message hides later failures (e.g., `local listing only` masking opaque
   instructions or frame checks). Pulling in an external benchmark harness or
   second decompiler would change the contract and violate offline self-containment.
4. **Ownership.** Zero new Cargo dependencies (`unsafe_code = "forbid"` in the
   Rust workspace). The evaluation suite uses offline Python 3 stdlib only,
   invoking only the local `revium` CLI executable. All CLI outputs and inputs
   are treated as untrusted data. No project schema migration is introduced
   (SQLite remains v5; `ANALYSIS_VERSION` bumps from `13` to `14`).
5. **Tests.** Frozen expectations live in [reference.json](reference.json),
   covering 9 control groups and 8 seeded-fault `--self-test` detectors.
   Pre-R4.18.4 baseline runs confirm P01–P09 groups validate existing shipped
   behavior while diagnostic groups and `ANALYSIS_VERSION == 14` discriminate
   against the baseline.
6. **Decision.** Accepted for R4.18.4. Keep human and MCP-only agent trials
   separate from repeatable P09 parity checks.

## Frozen `FlowDiagnostics` JSON Contract (`explain --json`)

`Report` adds an optional `diagnostics` field while leaving `flow`
(`{"Ready": ...}` / `{"Partial": "<first_reason>"}`) unchanged:

```json
"diagnostics": {
  "resolved_by": "direct" | "summary_bridge" | "abi_calls",
  "first":   { "reason": "...", "site": 4198400 },
  "summary": { "reason": "...", "site": 4198400 },
  "abi":     { "reason": "...", "site": 4198400 }
}
```

- `resolved_by` is omitted when `Flow::Partial`.
- `first` is omitted when `Direct` succeeded.
- `summary` is omitted when `Direct` or `SummaryBridge` succeeded.
- `abi` is omitted when any strategy succeeded.
- `site` is omitted when no exact instruction address is available (never fabricated).
- `ANALYSIS_VERSION` is bumped from `13` to `14` so cached R4.18.3 reports miss cleanly.

## Control Groups (9)

| # | Group | Coverage |
|---|---|---|
| 1 | `diag_masked_opaque` | Stripped ELF64 queried with `--local`: `first` stops on `"local listing only, callees not expanded"` (`site: None`), while `abi.site == opaque_va` exposes the masked `cpuid`. |
| 2 | `diag_nonreturn_and_returning_pair` | Stripped ELF64 with `.rela.plt`/`.plt.sec` thunks: `caller_nonret` falls through `__stack_chk_fail@plt` into `neighbor_fn` (`Partial`, `abi.site == neighbor_ret_va`); returning `caller_returning` control resolves `Ready` via `abi_calls` with linked C-like spans. |
| 3 | `diag_unresolved_and_direct` | Stripped ELF64 `indirect_jmp_fn` (`Partial`, `abi.site == jmp_va`, `summary.site: None` on `"no direct calls to summarize"`) and `direct_ready_fn` (`Ready` via `direct`, `first`/`summary`/`abi` omitted). |
| 4 | `p01_p02_coordinates_and_names` | P01 file vs virtual coordinates + zero-filled `.bss` (no fabricated file byte); P02 duplicate leaf symbol disambiguation + stripped byte-backed listing. |
| 5 | `p03_p06_project_durability_and_edits` | P03/P06 `import`, `note`, `rename`, `verify`, `replay`, `export`/`backup` (with no-clobber checks), `undo`, and clean re-import semantic digest parity. |
| 6 | `p04_p05_structure_and_pe` | P04 ELF64 bidirectional xrefs and explicit unresolved branch gap; P05 stripped PE32+ x86-64 `functions`/`structure`/`explain` navigation. |
| 7 | `p07_p08_semantics_and_types` | P07 closed 32-bit field read + concrete vectors + valid C-like byte links + reversible `set-type`/`reset-type-decision`/`undo`; P08 arithmetic next to `cpuid` stays `Partial` with exact VA and listing intact. |
| 8 | `p09_mcp_parity` | Repeatable stdio MCP parity check (NOT an AI agent trial): `prepare` → `preview` → `mcp` JSON-RPC `initialize`, `tools/list`, paginated `tools/call`, evidence citations, `OUT_OF_SCOPE` denial, plus standalone native CLI check. When a binary is built without `--features extensions`, reports `mcp_mode: "extensions_disabled"` honestly. |
| 9 | `cache_and_budget_controls` | SQLite v5 `analysis_cache`: cold `miss` (`analysis_version == 14`), warm `hit` matching `--no-cache` (`bypass`), mutated stale version `13` triggers `miss`, bit-flipped payload triggers `corrupt` with clean recovery & edits intact, and corrupt huge-`PT_LOAD` ELF rejected within time/RSS budgets. |

## Seeded-Fault `--self-test` Detectors (8)

1. `seeded_wrong_semantic_answer`
2. `seeded_broken_source_link`
3. `seeded_stale_cache_hit`
4. `seeded_corrupt_cache_accepted`
5. `seeded_budget_overrun`
6. `seeded_dropped_secondary_diagnostic`
7. `seeded_fabricated_or_wrong_site`
8. `seeded_flow_parity_drift`

## Reproduction Commands

### Windows (PowerShell)

```powershell
python evaluation/r4184/fixtures.py --out-dir target/r4184-fixtures --write-reference
python evaluation/r4184/score.py --self-test
python evaluation/r4184/score.py --revium target/r4183-baseline-revium.exe --output evaluation/r4184/baseline_results.json
python evaluation/r4184/score.py --revium target/release/revium.exe --output evaluation/r4184/results.json
```

### Linux / macOS

```sh
python3 evaluation/r4184/fixtures.py --out-dir target/r4184-fixtures --write-reference
python3 evaluation/r4184/score.py --self-test
python3 evaluation/r4184/score.py --revium target/r4183-baseline-revium --output evaluation/r4184/baseline_results.json
python3 evaluation/r4184/score.py --revium target/release/revium --output evaluation/r4184/results.json
```
