# R4.18.8 — Data/String Provenance, Globals, Negative-Offset Types, Imported Signatures & Narrowed Iterative Analysis

Deterministic, offline Python 3 stdlib fixture generator and blind scorer for
milestone **R4.18.8**.

All fixtures are passive, synthetic, non-executed ELF64 SysV and PE32+ Win64
binaries generated into `target/r4188-fixtures/` (gitignored). Ground-truth
expectations live in [reference.json](reference.json).

## Mandatory 6-Question Pre-Feature Open-Source Reuse Review

**Date:** 25 December 2026  
Per [CODEX.md](../../CODEX.md#open-source-research-before-every-feature) and
[docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md#before-each-feature):

1. **What user problem is measured?**
   Prior to R4.18.8, Revium's type recovery (`ANALYSIS_VERSION = 17`,
   `TypeReport` in `crates/revium-analysis/src/semantics/types.rs`) leaves four
   high-value analysis gaps visible in real ELF64/PE32+ binaries:
   - **(a) C-string and data provenance:** RIP-relative references to
     read-only `.rodata`/`.rdata` strings are not carried as typed,
     byte-span-verified `DataRef`/`StringProposal` facts, so integer
     lookalikes, unterminated buffers, and mutable `.data` strings cannot be
     distinguished cleanly from genuine null-terminated read-only C literals.
   - **(b) Global, pointer, and negative-offset field recovery:** Global
     loads/stores across `.rodata`, `.data`, and `.bss` (`ZeroFill`) lack
     backing-aware `GlobalProposal` records, and negative struct offsets
     (e.g., container-of headers `[rdi-0x10]`, `[rdi-0x8]`) were truncated
     through unsigned `u32` offsets and printed as `fffffff8` in `revium-view`
     instead of `-0x8`.
   - **(c) Imported API signatures vs. observed uses:** Direct PLT/IAT calls
     to well-known library symbols (e.g., `puts`, `strlen`) lack a separate
     imported-signature layer that detects argument contradictions
     (`imported_vs_observed_mismatch`) without silently overwriting observed
     evidence.
   - **(d) Narrowed iterative propagation:** `SummaryStore` callee memory
     effects are not yet fed back into `type_recovery` across multi-call
     preserved-base sites (`rdi -> rbx`), while stopping cleanly at unverified
     or opaque call barriers.

2. **What already exists (pinned upstream revisions)?**
   - **Revium (in-tree):** `object 0.41.0` (ELF64/PE32+ segment, section,
     symbol, relocation, and `.bss` `ZeroFill` backing parsing),
     `iced-x86 1.22.0` (x86-64 RIP-relative and displacement decoding),
     `SummaryStore` / `ANALYSIS_VERSION = 17`, `TypeReport` with
     `analyst_decisions`, and SQLite schema **v5** (11 `analysis_cache`
     columns).
   - **Ghidra** (`NationalSecurityAgency/ghidra` @
     [`f1a091f8`](https://github.com/NationalSecurityAgency/ghidra/blob/f1a091f8f06510be8fd8c8173d24d64bdb7e7463/Ghidra/Features/Decompiler/src/decompile/cpp/coreaction.cc#L5480-L5519),
     Apache-2.0): operation-specific transfer rules that separate address
     operands from loaded values (`typeop.cc#L489-L502`), locked analyst
     prototypes, and explicit `fspec.hh` unknown-summary boundaries. Bound to
     Ghidra's C++ P-code IR and mutable database.
   - **angr** (`angr/angr` @
     [`e4b092d9`](https://github.com/angr/angr/blob/e4b092d92c5181d3393f85340e8149f77e718842/angr/analyses/variable_recovery/engine_base.py#L1472-L1495),
     BSD-2-Clause): bounded offset/width constraints and call-site refinement
     protecting known prototypes (`clinic.py#L6588-L6605`). Tied to Python/angr
     CFG and Typehoon solver state.
   - **Kuna** (`Noelo-Lab/kuna` @ `0c40f261`, Apache-2.0 with Ghidra
     NOTICE): Rust decompiler workspace confirming the value of separating
     data/string metadata and summary passes; depends on its own IR and
     decompiler driver.
   - **RetDec** (`avast/retdec` @ `94505857`, MIT): classic C++
     library-signature/type-info separation; external toolchain unsuitable as
     a runtime dependency.
   - No external engine, decompiler, or compiler is linked, bundled, or run.

3. **What should we own?**
   Extend Revium's own pure-Rust `Report` / `TypeReport` / `SummaryStore` /
   `revium-view` pipeline using existing `object 0.41.0` and `iced-x86 1.22.0`
   crates:
   - **(a)** Bounded, segment-backing-checked C-string decoding into
     `Report.data_refs` and `TypeReport.strings` (requiring `ro_file` +
     `read_only` + null terminator inside the RO mapping).
   - **(b)** `GlobalProposal` over `.rodata`/`.data`/`.bss`, signed `i64` field
     offsets with negative overlap detection and clean `-0x8` / `+0x8` view
     formatting.
   - **(c)** Explicit `ImportedCallSignature` records with
     `provenance: "imported"` and non-destructive
     `imported_vs_observed_mismatch` conflicts.
   - **(d)** Bounded fixed-point `SummaryStore` → `type_recovery` propagation
     that stops fail-closed at unverified/opaque call barriers.

4. **Can we ship and maintain it?**
   **Zero new Cargo dependencies**; pure Rust with `unsafe_code = "forbid"`;
   offline Python 3 stdlib only for fixtures and blind scoring. All binaries
   and CLI outputs are treated as untrusted data. SQLite schema stays **v5**
   (exact same 11 `analysis_cache` columns). `ANALYSIS_VERSION` bumps from
   `17` to `18` so cached R4.18.7 reports miss cleanly and recompute. Cross-
   platform on Windows, Linux, and macOS.

5. **How would we know it helped?**
   All 10 control groups in `evaluation/r4188/` score the exact same passive
   ELF64/PE32+ binaries before (`target/r4187-baseline-revium.exe`) and after
   R4.18.8, backed by **22** independent seeded-fault detectors in
   `score.py --self-test`. Any change is rejected if:
   - integer lookalikes, unterminated bytes, or writable `.data` strings are
     emitted as `ro_string` / `TypeReport.strings`,
   - a write into RO `.rodata` turns `Ready`,
   - negative offsets (`-0x10`, `-0x8`) are dropped, fail overlap detection, or
     format as two's-complement `fffffff8` in CLI or MCP views,
   - an imported signature silently overwrites an observed integer argument
     instead of emitting `imported_vs_observed_mismatch`,
   - an unknown import gets a fabricated signature,
   - summary propagation crosses an unverified/opaque call barrier or fails to
     converge within 3 iterations,
   - analyst decisions erase observed evidence or fail undo/reopen persistence,
   - `data_refs[].span` disagrees with raw fixture bytes (including trailing
     `\0` for `ro_string`),
   - `ANALYSIS_VERSION != 18`, SQLite schema != `5`, or CLI↔MCP parity breaks.

6. **What was decided?**
   Accepted: freeze the R4.18.8 wire contract and 10 blind control groups below
   before implementation begins. Zero new dependencies; `unsafe_code = "forbid"`.

## Frozen R4.18.8 Wire Contract

1. **Versioning & storage:**
   - `ANALYSIS_VERSION = 18` (`STALE_ANALYSIS_VERSION = 17`).
   - SQLite schema stays **v5** with the exact same 11 `analysis_cache` columns.
2. **`Report.data_refs: Vec<DataRef>`** (`#[serde(default, skip_serializing_if = "Vec::is_empty")]`):
   - Fields: `site`, `target_va`, `kind` (`"ro_string"` | `"ro_data"` |
     `"rw_global"` | `"bss_global"`), `backing` (`"ro_file"` | `"rw_file"` |
     `"zero_fill"`), `read_only`, `span`, `string_value`, `byte_len`,
     `terminated`, `access` (`"address"` | `"read"` | `"write"`), `bits`.
   - Every `span` MUST match raw fixture file bytes exactly (including the
     trailing `\0` byte for `ro_string`).
   - **Length convention:** `byte_len` is the string payload length
     **excluding** the trailing `\0` byte (e.g., `"1.3.1"` has `byte_len = 5`),
     while `span.len == byte_len + 1` **includes** the trailing `\0` byte
     (`span.len = 6`).
3. **`TypeReport.layouts[].fields[]`:**
   - `offset: i64` (supports negative offsets such as `-8`, `-16`).
   - `provenance: String` (`"observed"` | `"summary"`).
   - `via_call_sites: Vec<u64>`.
   - Overlapping negative offsets (e.g., `[-8, -4)` and `[-6, -4)`) MUST emit
     `overlapping_field` conflict.
4. **`TypeReport.strings: Vec<StringProposal>`:**
   - `{ target_va, file_offset, backing, read_only, terminated, byte_len, value, proposed_type ("const char *"), provenance ("observed"), referring_sites }`.
5. **`TypeReport.globals: Vec<GlobalProposal>`:**
   - `{ target_va, file_offset, backing, read_only, proposed_type, bits, actions, referring_sites, provenance ("observed"), value_preview, conflicts }`.
6. **`TypeReport.imported_signatures: Vec<ImportedCallSignature>`:**
   - `{ call_site, target_va, import_name, library, provenance ("imported"), abi, parameters, return_type, variadic, observed_args, conflicts }`.
   - Contradicting observed call arguments emit
     `conflicts[].kind == "imported_vs_observed_mismatch"` while retaining the
     observed argument evidence untouched.
   - Unknown imports emit NO guessed signature.
7. **`TypeReport.summary_propagation: Option<SummaryPropagationStats>`:**
   - `{ iterations, converged, summaries_applied, propagated_fields, preserved_origins_across_calls }`.
   - `iterations <= 3`, `converged == true` on multi-call verified chains.
   - Unverified/opaque call barriers MUST NOT leak callee fields.
8. **`revium-view` (`prepare --types`) record kinds:**
   - `"type_string"`, `"type_global"`, `"imported_sig"`, `"type_field"`
     (clean `-0x8` / `+0x8` formatting, NEVER two's-complement `fffffff8`),
     `"type_conflict"`.

## Control Groups (10)

| # | Group | Coverage |
|---|---|---|
| 1 | `ro_string_literal_provenance` | ELF64 & PE32+ RO string literal return (`"1.3.1"`, `"revium-pe"`) and frame-balanced `puts@plt` call arg (`"hello-world"`). |
| 2 | `integer_lookalikes_and_negatives` | `mov eax/rax, <ro_str_va>`, unterminated RO bytes at segment end, and writable `.data` strings (ELF64 & PE32+). |
| 3 | `global_loads_and_stores` | RO u32 load, RW `.data` load+add+store, `.bss` `ZeroFill` u64 load+add+store, PE `.data` u64 RW, and RO write negative (`Partial`). |
| 4 | `negative_field_offsets` | `[rdi-0x10]` u64, `[rdi-0x8]` u32 write+cmp, `[rdi+0]` u32, PE `[rcx-0x10]`, and negative overlap conflict (`-8` u32 vs `-6` u16). |
| 5 | `imported_api_signatures` | Aligned `strlen`/`puts`, conflicting integer arg to `puts` (ELF64 & PE32+), and unknown `custom_ext_fn@plt` no-guess negative. |
| 6 | `summary_propagation_multicall` | Caller `rdi -> rbx` (ELF64) / `rcx -> rbx` (PE32+) across two verified leaves + local `[rbx+16]`, plus opaque `cpuid` call barrier negative. |
| 7 | `analyst_decisions_and_persistence` | Real SQLite v5 project: `set-type` on `field:rdi:-0x8` and `param:rdi`, reopen separation, C-like overlay, and `undo` reset. |
| 8 | `cli_view_mcp_parity` | Combined ELF64 `prepare --types` + live stdio MCP (`2025-11-25`) checking all 5 record kinds, `-0x8` formatting, evidence, and CLI↔MCP pseudocode parity. |
| 9 | `tamper_cache_and_versioning` | `ANALYSIS_VERSION == 18`, SQLite v5 11-col `analysis_cache`, stale v17 miss, cold/warm parity, and exact `data_refs[].span` byte verification. |
| 10 | `multi_function_isolation` | Single ELF64 and PE32+ binaries isolating 5 functions (RO string, integer lookalike, RW global, neg field, `puts`) with valid pseudocode `origins`. |

## Reproduction Commands

### Windows (PowerShell)

```powershell
python evaluation/r4188/fixtures.py --out-dir target/r4188-fixtures --write-reference
python evaluation/r4188/score.py --self-test
python evaluation/r4188/score.py --cli target/r4187-baseline-revium.exe --out evaluation/r4188/baseline_results.json
python evaluation/r4188/score.py --cli target/release/revium.exe --out evaluation/r4188/results.json
```

### Linux / macOS

```sh
python3 evaluation/r4188/fixtures.py --out-dir target/r4188-fixtures --write-reference
python3 evaluation/r4188/score.py --self-test
python3 evaluation/r4188/score.py --cli target/r4187-baseline-revium --out evaluation/r4188/baseline_results.json
python3 evaluation/r4188/score.py --cli target/release/revium --out evaluation/r4188/results.json
```
