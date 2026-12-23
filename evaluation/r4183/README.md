# R4.18.3 · Large files, chunked v5 storage, persistent cache & crash-safe edits evaluation

Frozen **before** any R4.18.3 Rust engine code is edited. All synthetic large (72 MiB) and compact binaries plus the legacy SQLite v4/v99 projects are generated deterministically on the fly by [fixtures.py](fixtures.py) into gitignored `target/r4183-fixtures/` — no multi-megabyte fixture binaries are committed to git. Withheld expected metadata and SHA-256 digests live in [reference.json](reference.json) and are consulted only by [score.py](score.py).

## Pre-feature open-source reuse review (R4.18.3)

Recorded before editing Rust engine code, following [CODEX.md](../../CODEX.md#open-source-research-before-every-feature) and [docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md#before-each-feature).

| Question | R4.18.3 bounded large-file I/O, chunked SQLite v5 & validated persistent analysis cache |
|---|---|
| **What user problem is measured?** | Revium currently caps inputs and SQLite artifact blobs at **64 MiB** (`MAX_BYTES = 64 * 1024 * 1024`, `MAX_ARTIFACT = 64 * 1024 * 1024`), reads full inputs eagerly via `read_bounded`, has no persistent cross-process analysis cache (`analysis_cache`), and requires a full cold decode on every reopen. Analysts working on >64 MiB ELF64/PE32+ binaries cannot open or import them, and repeated queries on real binaries like `lua` recompute from scratch. Contrary cases: corrupt/truncated large ELF headers, huge `e_shnum` tables, and binaries exceeding the 512 MiB hard ceiling must fail closed cleanly with bounded RSS; mutating input bytes, `recipe_hash`, `analysis_version`, `schema_version`, or cache `payload` must never serve stale or corrupt output; interrupted writes must preserve committed R1 notes and R2/R4 edits; legacy v4 projects must upgrade only via non-mutating copy; `export` and `backup` must never clobber existing files. |
| **What already exists?** | Locally: `crates/revium-project` (`rusqlite` with `STRICT` tables, `PRAGMA synchronous=EXTRA`, `persist_noclobber`, `PRAGMA user_version = 4`, `artifact`/`snapshot`/`event`/`edit`), `crates/revium-cli/src/input.rs` (`read_bounded`), `crates/revium-analysis` (`MAX_BYTES`, `ANALYSIS_VERSION`, `object 0.41.0`, `iced-x86 1.22.0`), `sha2` already in workspace dependencies. Standard library positioned reads: `std::os::unix::fs::FileExt::read_at` (`pread`) and `std::os::windows::fs::FileExt::seek_read` avoid mapping or copying entire large binaries into RAM. SQLite transactions and `SAVEPOINT` provide atomic crash-safe staging inside the existing database engine. |
| **What should we own?** | Own a safe, zero-dependency `ByteSource` abstraction backed by positioned `FileExt` reads, streaming SHA-256 hashing over bounded chunks, chunked `large_artifact` + `artifact_chunk` tables in SQLite schema `v5` (preserving backward compatibility with v1–v4 projects via copy-only `upgrade`), a content-addressed `analysis_cache` table keyed by `(input_sha256, debug_sha256, recipe_hash, analysis_version, schema_version, query_kind, scope, flags_hash)` with `payload_sha256` verification, and crash-safe `SAVEPOINT` + `persist_noclobber` publication. |
| **Can we ship and maintain it?** | **Zero new Cargo dependencies**, zero `unsafe` code (no raw `mmap` UB from concurrent file truncation), fully offline, deterministic across macOS/Linux/Windows. Existing `rusqlite`, `sha2`, `tempfile`, and `std` `FileExt` primitives carry zero licensing or supply-chain risk and preserve Revium's single independent engine. |
| **How would we know it helped?** | Freeze 8 control groups ([fixtures.py](fixtures.py), [reference.json](reference.json), blind [score.py](score.py) with 7 seeded-fault self-tests) and record the pre-R4.18.3 [baseline_results.json](baseline_results.json). Verify 72 MiB ELF64 and PE32+ open/query/import under peak RSS budgets, fail-closed rejection of >512 MiB and corrupt bounds, copy-only v4→v5 upgrade and v99 rejection, independent invalidation across all 5 axes, corrupt payload detection (`cache=corrupt`), byte-equality between warm reopen and `--no-cache`, zero lost edits under simulated crash artifacts, no-clobber guarantees, and real-world cold/warm/no-cache timings on `target/r410/lua`. |
| **What was decided?** | **Accepted (zero new Cargo deps; safe `ByteSource` + positioned `FileExt` reads; streaming SHA-256; chunked `large_artifact` + `artifact_chunk` in SQLite schema v5; persistent `analysis_cache` with `payload_sha256`; crash-safe `SAVEPOINT` + `persist_noclobber`).** Reopen only if real-world corpora require >512 MiB inputs or external out-of-DB blob stores. |

## Frozen CLI & SQLite v5 contract

- **Large-file queries & import (72 MiB):**
  - `revium <file> info`
  - `revium <file> functions --json`
  - `revium <file> explain --start <va> --json`
  - `revium <file> pseudocode --start <va> --c-like`
  - `revium <file> import <proj>`
- **Project inspect cache flags:**
  - `revium --stats <proj> inspect [--snapshot <id>] [--no-cache] <query>`
  - `--stats` prints a line on `stderr` containing one of: `cache=hit`, `cache=miss`, `cache=corrupt`, or `cache=bypass`.
- **SQLite schema `v5`:**
  - `PRAGMA user_version` == `5`.
  - Table `analysis_cache` with columns: `(input_sha256, debug_sha256, recipe_hash, analysis_version, schema_version, query_kind, scope, flags_hash, payload, payload_sha256, last_used)`.
  - Chunked storage tables (`large_artifact`, `artifact_chunk`) for >64 MiB imported binaries.

## Control groups (8 groups)

| # | Group | What is verified |
|---:|---|---|
| 1 | `large_elf_sparse` | Valid `72 MiB` ELF64 (`add_const` at `0x401000`, `xor_mix` at `0x401020`, `~71 MiB` zero-filled `.rodata`). Tests `info`, `functions --json`, `explain --start 0x401000 --json`, `pseudocode --start 0x401000 --c-like`, `import <proj>`, warm reopen, and modified-input variant (`0x2a` → `0x37`) invalidation. |
| 2 | `large_pe_sparse` | Valid `72 MiB` PE32+ (`win_add_const` at `0x140001000`, `win_xor_mix` at `0x140001020`, `.pdata`/`.xdata`, `~71 MiB` `.rdata`). Tests `info`, `functions --json`, `explain --start 0x140001000 --json`, `pseudocode --start 0x140001000 --c-like`, and `import <proj>`. |
| 3 | `compact_elf_cache` | Compact valid ELF64 (~20 KiB, 2 functions + `.eh_frame` + `.symtab`) + modified variant (`0x2a` → `0x55`). Tests cold `cache=miss`, warm reopen `cache=hit`, byte-identical `--no-cache` (`cache=bypass`), and overlay zero-decode (`rename`, `note`, `set-type` preserved without stale cache). |
| 4 | `corrupt_large_bounds` | Negative controls: (a) truncated ELF claiming an 80 MiB `PT_LOAD` past EOF, (b) ELF claiming `e_shnum = 0xFFFF` past EOF, (c) sparse `512 MiB + 4 KiB` ELF exceeding the 512 MiB ceiling. All must exit non-zero within bounded RSS. |
| 5 | `legacy_v4_upgrade` | Genuine SQLite v4 project upgrades cleanly to v5 via `upgrade` copy without mutating the source v4 file (exact SHA-256 preserved, note & rename preserved); unsupported future `user_version = 99` project is rejected untouched. |
| 6 | `invalidation_matrix` | Tests all 5 independent invalidation axes on a v5 project's `analysis_cache`: (a) input change, (b) `recipe_hash` mutation, (c) `analysis_version` mutation, (d) `schema_version` mutation, and (e) bit-flipped `payload` (`cache=corrupt` detected, evicted/recomputed cleanly, committed notes & edits untouched). |
| 7 | `crash_safe_edits` | (a) Stray `.revium-stage-*` temp file + corrupt/truncated `analysis_cache` row alongside committed R1 note and R2 edits (`show`, `verify`, `export` preserve all committed state); (b) uncommitted SQLite transaction rolled back while committed state survives; (c) `export` and `backup` refuse to clobber existing destination files. |
| 8 | `real_world_warm_reopen` | When `target/r410/lua` (and `minigzip`) exist, imports `lua` into a temp v5 project and compares cold `inspect functions --json` + `inspect explain --start 0x40a2d0 --json` vs warm reopen (new process, asserting `cache=hit`) vs `--no-cache` (asserting `cache=bypass` and byte-identical stdout), reporting wall ms and peak RSS MiB. |

## Reproduce

```sh
python3 evaluation/r4183/fixtures.py --out-dir target/r4183-fixtures --write-reference
python3 evaluation/r4183/score.py --self-test
python3 evaluation/r4183/score.py \
  --revium ./target/release/revium \
  --output evaluation/r4183/baseline_results.json
```

`score.py` also accepts `--fixtures-dir` (default `target/r4183-fixtures`), `--reference` (default `evaluation/r4183/reference.json`), and `--real-world` (default `target/r410`). If the fixtures directory does not yet exist, `score.py` generates them automatically via `fixtures.py`.
