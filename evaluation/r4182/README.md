# R4.18.2 · Symbols, imports, relocations, debug identities & bidirectional xrefs evaluation

Frozen **before** any R4.18.2 Rust engine code is edited. All 7 synthetic fixture groups are passive, valid, non-executed x86-64 binaries generated deterministically by [fixtures.py](fixtures.py) into gitignored `target/r4182-fixtures/`. Withheld ground truth lives in [reference.json](reference.json) and is consulted only by [score.py](score.py) after capturing analyzer predictions.

## Pre-feature open-source reuse review (R4.18.2)

Recorded before editing Rust engine code, following [CODEX.md](../../CODEX.md#open-source-research-before-every-feature) and [docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md#before-each-feature).

| Question | R4.18.2 symbols, imports, relocations, opt-in debug twins & bidirectional xrefs |
|---|---|
| **What user problem is measured?** | Analysts inspecting stripped ELF64 and PE32+ binaries currently cannot see `DT_NEEDED` libraries, dynamic imports (PLT/GOT or IAT by name and ordinal), relocations (`.rela.plt`, `.rela.dyn`, `IMAGE_DIRECTORY_ENTRY_BASERELOC`), exact binary-to-debug identity (ELF Build-ID, `.gnu_debuglink` CRC32, PE CodeView `RSDS` GUID+Age), opt-in verified debug symbols (`.symtab`, DWARF v5 subprograms, MSF v7.00 PDB `S_PUB32`), conflicting names across sources, or bidirectional incoming/outgoing xrefs (`--va`) with preserved unresolved indirect calls. Contrary cases: mismatched debug twins (wrong Build-ID, wrong CRC32, wrong PDB GUID or Age) must be rejected (`rejected_mismatch`) with zero leaked symbols; embedded PDB/debuglink paths must **never** be opened automatically; conflicting names across sources must be recorded in `conflicts` rather than silently overwritten; corrupt relocation/import tables must be rejected all-or-nothing without harming valid symbols. |
| **What already exists?** | Directly in `revium-analysis`: `object 0.41.0` (ELF64 & PE32+ parsing, section headers, symbol tables, PE directories) and `iced-x86 1.22.0` (already used for x86-64 instruction decoding and now reused for `.plt.sec`/`.plt` CET thunk decoding `endbr64; jmp [rip+disp32]`). Transitively present in `Cargo.lock` (NOT added to `revium-analysis`): `gimli 0.33.0`. Upstream candidates `ms-pdb` and `pdb` are deferred in favor of a tiny bounded native MSF v7.00 + DWARF v5 reader covering Revium's verified read-only subset. |
| **What should we own?** | Keep the symbol/import/relocation aggregator, strict identity verification (`matched_build_id`, `matched_crc32`, `matched_pdb_guid_age`, `rejected_mismatch`, `rejected_invalid`), conflict-preserving ledger, PLT thunk resolver, opt-in `--debug <PATH>` gate (strict no-auto-path rule), and bidirectional xref projection inside Revium's pure-Rust `revium-analysis` and `revium-cli` crates. |
| **Can we ship and maintain it?** | **Zero new Cargo dependencies**, zero `unsafe` code, strictly offline, deterministic JSON output across ELF64 and PE32+ on macOS/Linux/Windows. No embedded debug paths or symbol servers are ever accessed automatically. |
| **How would we know it helped?** | Freeze 7 synthetic fixture groups ([fixtures.py](fixtures.py)), withheld [reference.json](reference.json), blind [score.py](score.py) with 6 seeded-bug self-tests, real-world stripped + debug + cross-mismatch verification on `target/r410/lua` and `target/r410/minigzip`, and pre-R4.18.2 [baseline_results.json](baseline_results.json). Verify exact import/reloc/PLT/IAT resolution, bidirectional `--va` edges, strict identity match/mismatch, conflict preservation, unresolved call retention, corrupt-table isolation, elapsed ms, and peak RSS. |
| **What was decided?** | **Accepted (native pure-Rust using existing `object 0.41.0` + `iced-x86 1.22.0`; `gimli 0.33.0`, `ms-pdb`, and `pdb` deferred; zero new Cargo dependencies; strict no-auto-path debug loading rule).** Reopen only if real-world corpora require compressed DWARF sections, split DWARF, or non-MSF7 PDB features outside the bounded reader. |

## Frozen CLI & JSON contract

```sh
revium <file> xrefs --json [--start <VA>] [--local] [--va <VA>] [--debug <PATH>]
```

Schema verified by [score.py](score.py):

- Top-level: `root` (`u64`), `local` (`bool`), `symbols` (`SymbolReport`), `xrefs` (`XrefReport`).
- `symbols`: `format` (`"ELF64" | "PE32+"`), `debug_identity`, `debug_status` (`"none" | "matched_build_id" | "matched_crc32" | "matched_pdb_guid_age" | "rejected_mismatch" | "rejected_invalid"`), `needed_libraries`, `symbols`, `conflicts`, `imports`, `relocations`, `truncated`, `diagnostics`.
- `xrefs`: `edges`, `resolved_imports`, `resolved_relocs`, `unresolved_count`, `filter_va`, `incoming`, `outgoing`.

## Synthetic fixture matrix (7 groups, passive non-executed x86-64)

| # | Group | Files | Purpose |
|---:|---|---|---|
| 1 | `elf_plt_got_imports` | `elf_plt_got_imports` | Stripped ELF64 with `.dynsym`, `.dynstr`, `.dynamic` (`DT_NEEDED` `libc.so.6`, `libm.so.6`), `.rela.plt` (`free`, `calloc`, `sqrt`), `.rela.dyn` (`__libc_start_main` `GLOB_DAT`, `stdout` `COPY`), 3 gcc-13 CET `.plt.sec` thunks (`endbr64; jmp [rip+disp32]`, no `bnd`), `mov rax, [rip+disp]` to `stdout`, unresolved `call rax`, and bidirectional `--va`. |
| 2 | `elf_buildid_pair` | `elf_pair_stripped`, `elf_pair_rich`, `elf_pair_wrong_buildid` | 20-byte GNU Build-ID note (type 3). Rich twin adds `.symtab` (`entry_fn`, `symtab_primary_fn`, `helper_fn`) and minimal **DWARF v5** `.debug_info`/`.debug_abbrev`/`.debug_str` with `DW_TAG_subprogram` entries deliberately conflicting at `symtab_primary_fn` (`"dwarf_alias_fn"`). Wrong twin flips 1 bit in Build-ID. |
| 3 | `elf_debuglink_pair` | `elf_crc_stripped`, `elf_crc_debug`, `elf_crc_bad` | No Build-ID. `.gnu_debuglink` embeds `"elf_crc_debug\0"` (4-byte aligned) + LE `zlib.crc32`. Bad twin modifies 1 NOP byte in `.text` so CRC32 mismatches while remaining a valid ELF64. |
| 4 | `elf_corrupt_reloc` | `elf_corrupt_reloc` | Valid `.symtab` (`good_sym`) + corrupt `.rela.plt` (`r_sym = 9999` out-of-bounds). Must donate 0 relocs/imports, keep `good_sym`, and emit a diagnostic. |
| 5 | `pe_imports_relocs_exports` | `pe_imports_relocs_exports.exe` | Valid PE32+ with `IMAGE_DIRECTORY_ENTRY_IMPORT` (`KERNEL32.dll`: `HeapAlloc`, `HeapFree`, ordinal `#42`; `ucrtbase.dll`: `malloc`), writable `.data` IAT, `IMAGE_DIRECTORY_ENTRY_BASERELOC` (2 `IMAGE_REL_BASED_DIR64` entries), 2 exports (`pe_entry_export`, `pe_helper_export`), direct call, IAT calls, unresolved `call rax`, and bidirectional `--va`. |
| 6 | `pe_codeview_pdb_pair` | `pe_pdb_main.exe`, `pe_pdb_match.pdb`, `pe_pdb_wrong_guid.pdb`, `pe_pdb_wrong_age.pdb` | CodeView `RSDS` record (Microsoft mixed-endian GUID `01020304-0506-0708-090a-0b0c0d0e0f10`, `age = 2`, embedded path `"C:\\never_auto_open\\secret.pdb"`) + export `"exported_alias"`. Minimal **MSF v7.00** PDB with PDBI (stream 1), DBI (stream 3, `SymRecordStream = 4`), SymRec (stream 4, two `S_PUB32` records including conflicting `"pdb_conflict_name"`). Wrong twins flip 1 bit in GUID or set `age = 3`. |
| 7 | `pe_corrupt_imports` | `pe_corrupt_imports.exe` | Valid export (`surviving_export`) + out-of-image `IMAGE_DIRECTORY_ENTRY_IMPORT` RVA. Must donate 0 imports, keep `surviving_export`, and emit a diagnostic. |

## Real-world verification rules (`--real-world target/r410`)

- **`lua` (stripped)**: 76 `.rela.plt` + 5 `.rela.dyn` = 81 relocations, `DT_NEEDED` `libm.so.6` & `libc.so.6`, `_start` -> `__libc_start_main` `import_call` xref; `--debug lua.debug` returns `matched_build_id` with `>= 650` `elf_debug_symtab` symbols and `> 0` `elf_dwarf_subprogram` symbols; cross-mismatch `--debug minigzip.debug` returns `rejected_mismatch` with 0 debug symbols.
- **`minigzip` (stripped)**: 30 `.rela.plt` + 5 `.rela.dyn` = 35 relocations, `DT_NEEDED` `libc.so.6`, `_start` -> `__libc_start_main` `import_call` xref; `--debug minigzip.debug` returns `matched_build_id` with `>= 140` `elf_debug_symtab` symbols and `> 0` `elf_dwarf_subprogram` symbols; cross-mismatch `--debug lua.debug` returns `rejected_mismatch` with 0 debug symbols.

## Rejection criteria

Reject any R4.18.2 candidate change that:
- drops an import, relocation, PLT/IAT target, or unresolved indirect call edge;
- auto-opens any embedded debuglink or PDB path without explicit `--debug <PATH>`;
- accepts a mismatched Build-ID, CRC32, PDB GUID, or PDB Age, or leaks any symbol from a rejected debug file;
- silently overwrites conflicting symbol names across sources without recording them in `conflicts`;
- leaks partial rows from a corrupt relocation/import table or drops valid surviving symbols;
- omits incoming or outgoing edges for `--va` bidirectional xref queries.

## Reproduce

```sh
python3 evaluation/r4182/fixtures.py --out-dir target/r4182-fixtures --write-reference
python3 evaluation/r4182/score.py --self-test
python3 evaluation/r4182/score.py \
  --cli ./target/release/revium \
  --fixtures-dir target/r4182-fixtures \
  --reference evaluation/r4182/reference.json \
  --real-world target/r410 \
  --out evaluation/r4182/baseline_results.json
```
