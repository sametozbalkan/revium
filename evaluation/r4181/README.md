# R4.18.1 · Scalable function catalog, interval containment & budgeted region expansion evaluation

Frozen **before** any R4.18.1 Rust engine code is edited. All 10 synthetic fixtures are passive, valid, non-executed x86-64 binaries generated deterministically by [fixtures.py](fixtures.py) into gitignored `target/r4181-fixtures/`. Withheld ground truth lives in [reference.json](reference.json) and is consulted only by [score.py](score.py) after saving analyzer predictions.

## Pre-feature open-source reuse review (R4.18.1)

Recorded before editing Rust engine code, following [CODEX.md](../../CODEX.md#open-source-research-before-every-feature) and [docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md#before-each-feature).

| Question | R4.18.1 paged catalog, interval containment & budgeted expansion |
|---|---|
| **What user problem is measured?** | Revium's `functions` catalog currently enforces a hidden cap of **512** entries (`MAX_CANDIDATES = 512`, `MAX_EXPORTS = 512`, and a second 512 cap inside `visit_symbols`), truncating real-world binaries such as stripped `lua` (646 reference `nm` text symbols) and larger PE32+ binaries with >512 `.pdata` ranges or exports. It also lacks cursor pagination (`--limit`/`--after`), total count (`total`), `next_after`, `duplicate_starts`, and ELF `unwind_end` (symmetric with PE `runtime_end`). Separately, `structure` has hard-coded `2048`/`8192` budgets with no caller-tunable `--local`, `--max-lines`, or `--max-seen` flags. Contrary cases: duplicate FDE rows sharing a start VA must deduplicate cleanly (preserving max `unwind_end` and incrementing `duplicate_starts`); corrupt `PT_GNU_EH_FRAME` or PE Export Directories must be rejected all-or-nothing without leaking partial rows; tight `--max-lines` must fall back to `local_only: true` when the caller fits and fail closed with non-zero exit when even the caller exceeds budget. |
| **What already exists?** | Locally: `crates/revium-analysis/src/functions.rs` (`Catalog`, `Candidate`, PE `runtime_ranges`, PE `pe_exports`), `crates/revium-analysis/src/functions/elf_unwind.rs` (validated `PT_GNU_EH_FRAME` reader up to 16,384 rows, currently discarding FDE length after validation), `crates/revium-analysis/src/structure.rs` (`Structure`, `local_only`, hard-coded 2048/8192 budgets), `evaluation/r410/measure.py`. Upstream design references ([docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md)): (1) `gimli 0.33.0` rev `033ef8dd5748236aa5bcecc868207a40e4e3f597` (`src/read/cfi.rs` CFI frame entries & initial addresses, Apache-2.0/MIT — already transitively present, not added to `revium-analysis`); (2) Rizin rev `0fd23b76efce24597c5ff3df7b4463b6d2847e95` (`librz/arch/block.c`, LGPL-3.0-only, **design reference only — no code copied**) separating exact-start lookup from interval containment; (3) existing direct crates `object 0.41.0` and `iced-x86 1.22.0`. |
| **What should we own?** | Keep the paged catalog, `unwind_end` propagation, `duplicate_starts` accounting, exact-start vs interval-containment lookup, and budgeted cancellable `structure` expansion inside Revium's own pure-Rust `revium-analysis` and `revium-cli` crates. No third-party parser or solver is needed because Revium's existing `elf_unwind.rs` already validates `PT_GNU_EH_FRAME` CIE/FDE records up to 16,384 rows and `pe_exports` / `runtime_ranges` already validate PE tables all-or-nothing. |
| **Can we ship and maintain it?** | **Zero new Cargo dependencies**, zero `unsafe` code, fully offline, deterministic output across ELF64 and PE32+ on macOS/Linux/Windows. Rizin was consulted strictly for its conceptual separation of exact-start vs interval containment (zero code copied). Additive JSON fields (`total`, `next_after`, `duplicate_starts`, `unwind_end`) preserve full backward compatibility with `evaluation/r410/measure.py`. |
| **How would we know it helped?** | Freeze 10 synthetic ELF64/PE32+ fixtures ([fixtures.py](fixtures.py)), withheld [reference.json](reference.json), blind [score.py](score.py) (with 6+ seeded-bug self-tests), real-world page-by-page scoring on stripped `target/r410/lua` and `target/r410/minigzip` against `.nm`, and pre-R4.18.1 [baseline_results.json](baseline_results.json). Verify exact scale past 512, lossless multi-page concatenation (`--limit` 50/128/256/512), `--after` boundary behavior, `--evidence` / `--no-calls` filters, duplicate merge semantics, all-or-nothing corrupt-table rejection, clean `structure` budget fallback / fail-closed behavior, elapsed ms, and peak RSS. |
| **What was decided?** | **Accepted (native pure-Rust paged catalog + `unwind_end` + interval containment + budgeted expansion; zero new Cargo dependencies).** Reopen only if real-world corpora exceed the 16,384 hard catalog cap or reveal CFI encodings outside `elf_unwind.rs`'s validated subset. |

## Fixture matrix (10 passive x86-64 binaries)

| # | Fixture | Format | Purpose |
|---:|---|---|---|
| 1 | `elf_large_600_unwind` | ELF64 (stripped, no SHDR) | 600 distinct functions in `PT_GNU_EH_FRAME` + `.eh_frame` (16-byte stubs, entry = func 0). Proves catalog scales > 512, `truncated == false`, `unwind_end` populated, lossless pagination across `--limit` 50/128/256/512. |
| 2 | `elf_large_600_symtab` | ELF64 (`.symtab` + `.strtab`) | 600 `STT_FUNC` symbols, no `PT_GNU_EH_FRAME`. Proves the hidden 512 cap in `visit_symbols` is lifted and all 600 starts/names paginate cleanly. |
| 3 | `pe_large_600_pdata_exports` | PE32+ | 600 `.pdata` `IMAGE_RUNTIME_FUNCTION_ENTRY` records and 600 named exports. Proves both `.pdata` and `MAX_EXPORTS` scale past 512 without discarding exports. |
| 4 | `elf_duplicate_and_multi_source` | ELF64 | Entry + 2 direct call sites to the same callee + `.symtab` + `PT_GNU_EH_FRAME` with 2 FDE rows sharing a start VA (lengths 8 and 16) plus multi-source overlap. Proves idempotent merge, `duplicate_starts >= 1`, deduplicated `calls`, and `unwind_end` = max end. |
| 5 | `elf_missing_metadata` | ELF64 (stripped, no `.eh_frame`/SHDR) | Entry calling 3 direct callees. Proves 4 starts discovered, missing-symbols diagnostic emitted, `truncated == false`. |
| 6 | `elf_corrupt_unwind` | ELF64 | Entry + 2 direct callees + valid `.symtab` (including detached fn) + corrupt `PT_GNU_EH_FRAME` (version 2) claiming a fake unwind-only VA. Proves all-or-nothing rejection (zero partial unwind rows, fake VA absent, diagnostic emitted). |
| 7 | `pe_missing_metadata` | PE32+ (no `.pdata`/exports) | Entry calling 3 direct callees. Proves 4 starts discovered, diagnostic emitted, `truncated == false`. |
| 8 | `pe_corrupt_exports` | PE32+ | Entry + valid `.pdata` (5 functions) + corrupt Export Directory (out-of-range ordinal after an earlier valid-looking export pointing to a detached stub). Proves all-or-nothing export discard (zero export labels leaked, detached stub absent, `.pdata` + entry preserved, diagnostic emitted). |
| 9 | `elf_budget_expansion` | ELF64 | Entry (8 insns) calling 3 callees (20 insns each; 68 total). Tests `--max-lines 16` (`local_only: true`, 8 lines), `--max-lines 4` (non-zero exit with `"budget"` in stderr), `--local` (`local_only: true`), and `--max-lines 256` (`local_only: false`, 68 lines across 4 functions). |
| 10 | `pe_budget_expansion` | PE32+ | PE32+ counterpart of #9 with identical 4 budget checks. |

## Real-world page-by-page checks (`--real-world target/r410`)

Uses stripped `target/r410/lua` and `target/r410/minigzip` paired with `target/r410/lua.nm` and `target/r410/minigzip.nm` (same `nm` filter as [measure.py](../r410/measure.py): `len(fields) == 4 and fields[2] in ("t", "T") and int(fields[1], 16) > 0`).

- Verifies full unpaged `functions --json` AND paginated concatenation at `--limit 100` and `--limit 256`:
  - concatenated page rows == full catalog rows (exact VA set parity)
  - zero duplicates across pages
  - strictly ascending numeric VAs across and within pages
  - `next_after` matches last VA on non-final pages and is `null` on final page
  - `total` equals full unpaged row count
- Reports `found`, `reference`, `matches`, `misses`, `recall` (`matches / reference`), `extras` split into `spurious` (strictly inside a reference interval `a < x < a + size`) vs `unknown`, `truncated`, `unwind_end_count` (`unwind_end != null`), `duplicate_starts`, `elapsed_ms`, and `peak_rss_kb`.

## Rejection criteria

Reject any R4.18.1 candidate change that:
- drops, duplicates, or misorders a start VA across pagination boundaries;
- reports `truncated: true` below the 16,384 hard cap;
- leaks any row or label from a corrupt `PT_GNU_EH_FRAME` or PE Export Directory;
- silently truncates `structure` without setting `local_only: true` + diagnostic (when caller fits) or failing closed with non-zero exit + `"budget"` on stderr (when caller exceeds `--max-lines`);
- breaks `evaluation/r410/measure.py` compatibility on existing JSON fields (`rows`, `rejected`, `truncated`, `diagnostics`).

## Reproduce

```sh
python3 evaluation/r4181/fixtures.py --out-dir target/r4181-fixtures --write-reference
python3 evaluation/r4181/score.py --self-test
python3 evaluation/r4181/score.py \
  --cli ./target/release/revium \
  --fixtures-dir target/r4181-fixtures \
  --reference evaluation/r4181/reference.json \
  --real-world target/r410 \
  --out evaluation/r4181/baseline_results.json
```
