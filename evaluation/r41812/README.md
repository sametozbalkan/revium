# R4.18.12 — Selected Function First

Deterministic, offline Python 3 stdlib fixture generator, independent blind scorer,
and frozen 12-question development agent pilot design for milestone **R4.18.12**.

All synthetic fixtures are passive, owned, non-executed ELF64 SysV and PE32+ Win64
binaries generated into `target/r41812-fixtures/` (gitignored). Frozen ground-truth
metadata lives in [reference.json](reference.json).

## Frozen Wire Contract Summary

- **`ANALYSIS_VERSION`:** `21` (bumped from `20`). SQLite project schema remains `v5`; old `v20` `analysis_cache` rows miss cleanly while preserving snapshots, journals, analyst edits, and previously granted `revium.view/1` views.
- **`PartialPseudocode` (`explain --json` -> `partial_pseudocode`):**
  - Preserves `entry`, `total_blocks`, `modeled_blocks`, `total_instructions`, `modeled_instructions`, `unresolved_sites`, `rows`.
  - Adds `truncated: bool`.
  - Hard cap: `len(rows) <= 256`.
  - `PartialRow`: `{ indent, text, origins, kind, scope }` where:
    - `kind`: `"block_header" | "modeled_step" | "barrier" | "edge" | "notice"`
    - `scope`: `"root" | "shared" | "callee" | "notice"`
  - Every `kind == "notice"` row MUST have `scope == "notice"` and `origins == []` (CLI column uses `"-"`).
  - Non-`"notice"` rows carry valid non-empty `origins` and ownership-derived `scope`.
  - Headers: `block_<hex>:` (root), `block_<hex>: /* shared */` (shared), `block_<hex>: /* callee */` (callee).
  - `UnresolvedSite.va` is `int | null` (never substitutes `root` VA when stop VA is unknown).
  - Tiered selection: **Tier 0** entry block first (row 0), **Tier 1** remaining root/shared blocks by `start`, **Tier 2** callee context by `start`, plus **pinned stop reservation** for every applicable known-VA stop in `diagnostics.{first, summary, abi}`.
- **CLI & `decompile-all --json --partial`:** `BatchRow` preserves `notice` rows (`origins == []`, `kind == "notice"`, `scope == "notice"`). Default and `--local` agree on Ready flows, `diagnostics.{first, summary, abi}`, root-owned VA sets, entry header visibility (top 25), ≥ 1 root-owned `modeled_step`, and known ABI stop citations.
- **`revium-view` & Live Stdio MCP (`revium.view/1`):** Non-`"notice"` rows project as `kind == "partial_pseudocode"` with cross-page valid `parents` (`insn:<va>`); `"notice"` rows project separately as `kind == "partial_notice"` (`va == ""`, `parents == []`); diagnostics project as `kind == "diagnostic"`; `view.coverage` notes truncation when `pp.truncated` is true.

## 10 Synthetic Offline Control Groups

| # | Group | Coverage |
|---|---|---|
| 1 | `root_above_large_callees` | ELF64 + PE32+ higher-VA root above 3×100-insn lower-VA callees (>256 rows), default & `--local`, CLI `"-"` notice |
| 2 | `below_entry_loop_and_cold_split` | Lower-VA loop back-edge + lower-VA and higher-VA split `.cold` fragments owned by root |
| 3 | `shared_block_ownership` | Shared tail block owned by both root and callee (must remain owned/visible, distinguishable) |
| 4 | `missing_entry_fail_closed` | Unmapped, non-exec, mid-instruction, and absent-entry fail-closed + batch non-contamination |
| 5 | `budget_stop_no_fake_va` | `--max-blocks 1 --max-insns 2` stop without synthetic root VA + cache non-pollution |
| 6 | `import_slot_unresolved_runtime` | Verified PLT/GOT (ELF64) / IAT (PE32+) import slot coexisting with unresolved `call r8` |
| 7 | `known_abi_stop_citation` | Known ABI stop matching R4.18.11 `--local` gap class + starved variant above 3×100-insn callees |
| 8 | `ready_batch_cache_reconciliation` | Ready preservation, `c-valid` syntax check, fwd/rev batch parity, cold/warm/bypass cache, stale `v20` invalidation, rename overlay, binary mutation |
| 9 | `negative_tamper_and_snapshot_isolation` | Cross-snapshot tamper rejection, forged parent rejection, notice-as-evidence isolation |
| 10 | `mcp_pagination_parents_scope` | Live stdio MCP (`limit=100`, ≥3 pages), cross-page `parents` resolution, `partial_notice` / `diagnostic` separation, `OUT_OF_SCOPE` / `INVALID_CURSOR` probes |

## Optional Guarded Real-Corpus Check (`--real-corpus` / `--full-corpus`)

Verifies exact pinned SHA-256s for `target/r410/{lua,minigzip}` and `.nm` tables (skips cleanly if absent). Checks the **8 named R4.18.11 root omissions** (`varinfo`, `luaU_dump`, `luaH_getstr`, `luaV_tonumber_`, `luaV_tointeger`, `deflateSetDictionary`, `gz_init`, `_tr_flush_block`) and with `--full-corpus` audits all **822** progression-slice entries (**406 Ready**, **416 Partial**).

## 6-Question OSS Reuse Reference

See [docs/53-architecture-review.md#reuse-decision-for-function-scope](../../docs/53-architecture-review.md#reuse-decision-for-function-scope) (no foreign runtime/code copied; pure local Rust rule over existing `Structure::blocks`, `Line::owners`, and `Block::owners`; Apache-2.0 safe dependencies retained).

## 12-Question Development Agent Pilot

- Protocol & grading rules: [pilot_design.md](pilot_design.md)
- Agent-visible questions (zero answers): [pilot_questions.json](pilot_questions.json)
- Withheld answer key (keep outside agent environment): [pilot_answer_key.json](pilot_answer_key.json)

## Reproduction Commands

```powershell
python evaluation/r41812/fixtures.py --out-dir target/r41812-fixtures --write-reference
python evaluation/r41812/score.py --self-test
python evaluation/r41812/score.py --cli target/r41811-baseline-revium.exe --output evaluation/r41812/baseline_results.json
python evaluation/r41812/score.py --cli target/r41811-baseline-revium.exe --real-corpus
python evaluation/r41812/score.py --cli target/release/revium.exe --output evaluation/r41812/results.json
```
