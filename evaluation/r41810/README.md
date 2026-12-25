# R4.18.10 — Decompiler Readability, Structuring & Valid C99 Emission (`--c-valid`)

Deterministic, offline Python 3 stdlib fixture generator and blind scorer for
milestone **R4.18.10**.

All fixtures are passive, synthetic, non-executed ELF64 SysV and PE32+ Win64
binaries generated into `target/r41810-fixtures/` (gitignored). Ground-truth
expectations live in [reference.json](reference.json).

## Frozen Wire Contract

1. **CLI `--c-like` (existing flag, improved readability & structuring):**
   - `revium <bin> pseudocode --start <va> --c-like`
   - Preserves existing header (`C-like pseudocode ...`) and `<va-origins>  <indent><text>` format.
   - Raw `--ssa` (`revium <bin> pseudocode --start <va> --ssa`) stays intact alongside `--c-like`.
2. **CLI `--c-valid` (new flag on `pseudocode`, conflicts with `--ssa`, `--c-like`, `--partial`, `--dependencies`):**
   - Plain mode: `revium <bin> pseudocode --start <va> --c-valid`
     - On `Flow::Ready`: prints self-contained, compilable C99 to stdout (exit code 0).
     - On `Flow::Partial`: fails closed — prints NO C99 function body and exits non-zero.
   - JSON mode: `revium <bin> pseudocode --start <va> --c-valid --json`
     - Exits 0 on both `Ready` and `Partial`, emitting:
       - `root`: u64 VA
       - `analysis_version`: u32 (`>= 20`)
       - `status`: `"ready"` or `"partial"`
       - `signature`: C99 function signature string or `null` when partial
       - `source`: full compilable C99 string or `null` when partial
       - `rows`: array of `{"depth": int, "origins": [u64, ...], "text": string}` (`[]` when partial)
       - `helpers`: array of emitted helper names (`[]` when partial)
       - `callees`: array of `{"name": string, "va": u64}` (`[]` when partial)
       - `partial`: `null` when ready, or diagnostic reason string when partial
3. **MCP / `revium-view` parity:**
   - `revium <proj> prepare <dest> --start <va> --c-valid`
   - Live stdio MCP `get_listing(representation="c_valid", limit=100)` (`limit <= 100`) returns `c_valid` records with non-empty `insn:<va>` `parents` on `Flow::Ready` and fails closed with `UNSUPPORTED` on `Flow::Partial`.
   - `--allow-no-extensions` skips live MCP checks when built without `--features extensions`.

## Compiler Check Policy

- When `gcc` or `clang` is present on `PATH`, `score.py` compiles every emitted `--c-valid` source with `-x c -std=c99 -fsyntax-only -Wall -Wextra -` and `-c` to a temp object file, and compiles + links + executes a minimal C99 test harness for pure integer, branch, loop, switch, struct, and floating-point functions against concrete truth vectors in [reference.json](reference.json).
- When no C compiler is available on `PATH`, `score.py` runs strict pure-Python C99 lexical/structural/declaration/signature checks and honestly records `"compiler_check": "skipped_no_cc"`.

## Control Groups (10)

| # | Group | Coverage |
|---|---|---|
| 1 | `compound_and_short_circuit` | ELF64 (2- & 3-guard) and PE32+ `&&` folding + negative side-effect store (`0x4d`) guard that must not fold across side effects. |
| 2 | `compound_or_and_nan_safety` | ELF64 and PE32+ `||` folding + IEEE-754 `ucomisd`/`ja` and `comisd`/`jbe` NaN-safety guards. |
| 3 | `canonical_loop_structuring` | Canonical counted `for` (register & `-O0` `mem2reg`), pre-test `while`, post-test `do-while`, and PE32+ counted `for`; rejects redundant `while (1)`+`break` and infinite `for (;;)`. |
| 4 | `temp_copy_cast_simplification` | Multi-step arithmetic, bitmask blend, and copy-chain temp/cast budgets + raw `--ssa` immutability. |
| 5 | `clean_switch_and_ifelse` | Dense biased `-no-pie` `abs64` & PIC `rel32` switches and ELF64/PE32+ 4-way `if-else-if` chains (accepts clean `else if` or clean `switch`) with zero spurious `goto`s. |
| 6 | `valid_c99_emission` | `--c-valid` (plain + `--json`) across arithmetic+loop, struct R/W, `.rodata` global read, jump-table switch, scalar `double`, ELF64 `fs:[0x28]` canary, and PE32+ loop. |
| 7 | `callees_phis_and_overlay_sanitization` | Direct verified callee forward decls, ELF64/PE32+ diamond `mem2reg` Phi declarations, and `AnalystOverlay` C99 keyword/hyphen sanitization (`"register"`, `"bad-name"`) without mutating stored journal entries. |
| 8 | `c_valid_fail_closed_negatives` | `Flow::Partial` fail-closed (`cpuid`, indirect `call rax`, RO `.rodata` write, ELF64/PE32+ escaped stack) + `--c-valid` flag conflicts (`--ssa`, `--c-like`, `--partial`, `--dependencies`). |
| 9 | `span_provenance_and_determinism` | 100% modeled CFG instruction `Span` preservation (no dropped or forged VAs) and byte-for-byte determinism across `--c-like`, `--ssa`, and `--c-valid --json`. |
| 10 | `mcp_parity_and_version_gate` | `prepare --c-valid` + live stdio MCP `get_listing(representation="c_valid", limit=100)` Ready parity & Partial `UNSUPPORTED`, plus `analysis_version >= 20` gate. |

## Self-Test & Pre-R4.18.10 Baseline

- **Self-test (`score.py --self-test`):** **31 / 31** deterministic seeded-fault detectors pass (covering missing `&&`/`||` folding, side-effect fold violation, IEEE-754 NaN negation flip, `while (1)`/`break`, infinite `for (;;)`, missing `while`/`do-while`, excessive temp decls/casts, corrupted raw `--ssa`, switch/if-else spurious `goto`, prose/VA leaks, missing local/helper/callee/Phi decls, bad signature, JSON/plain mismatch, unsanitized C99 keyword/hyphen identifiers, `Partial` plain exit-0/leak, `Partial` JSON non-null fields, dropped/forged span VAs, non-determinism, MCP `Partial` not `UNSUPPORTED`, MCP `Ready` missing `parents`, and `analysis_version < 20`).
- **Pre-R4.18.10 baseline (`target/r4189-baseline-revium.exe` → [baseline_results.json](baseline_results.json), `cc=gcc.EXE`):** **1 / 10** groups passed:
  - `[FAIL]` `compound_and_short_circuit` (missing `&&` folding in ELF64/PE32+, no `--c-valid`; side-effect guard retained `0x4du`)
  - `[FAIL]` `compound_or_and_nan_safety` (missing `||` folding in ELF64/PE32+, no `--c-valid`)
  - `[FAIL]` `canonical_loop_structuring` (`for` emitted `while`/`for (;;)`, `do-while` emitted `for (;;)`, no `--c-valid`)
  - `[PASS]` `temp_copy_cast_simplification` (0 temp decls, 0 casts on straight-line chains; raw `--ssa` intact)
  - `[FAIL]` `clean_switch_and_ifelse` (`abs64`/`rel32` switches emitted spurious `goto`s; no `--c-valid`)
  - `[FAIL]` `valid_c99_emission` (`--c-valid` flag not yet implemented)
  - `[FAIL]` `callees_phis_and_overlay_sanitization` (`--c-valid` flag not yet implemented)
  - `[FAIL]` `c_valid_fail_closed_negatives` (`--c-valid` flag not yet implemented)
  - `[FAIL]` `span_provenance_and_determinism` (`--c-valid` flag not yet implemented)
  - `[FAIL]` `mcp_parity_and_version_gate` (`analysis_versions=[19] < 20`, no `--c-valid` or `prepare --c-valid`)

## Reproduction Commands

### Windows (PowerShell)

```powershell
python evaluation/r41810/fixtures.py --out-dir target/r41810-fixtures --write-reference
python evaluation/r41810/score.py --self-test
python evaluation/r41810/score.py --revium target/r4189-baseline-revium.exe --out evaluation/r41810/baseline_results.json
python evaluation/r41810/score.py --revium target/release/revium.exe --out evaluation/r41810/results.json
```

### Linux / macOS

```sh
python3 evaluation/r41810/fixtures.py --out-dir target/r41810-fixtures --write-reference
python3 evaluation/r41810/score.py --self-test
python3 evaluation/r41810/score.py --revium target/r4189-baseline-revium --out evaluation/r41810/baseline_results.json
python3 evaluation/r41810/score.py --revium target/release/revium --out evaluation/r41810/results.json
```
