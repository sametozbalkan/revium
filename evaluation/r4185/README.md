# R4.18.5 — Function Boundaries & CFG Control Suite

Deterministic, offline Python 3 stdlib fixture generator and blind scorer for
milestone **R4.18.5** (*Function boundaries and CFG*).

All fixtures are passive, synthetic, non-executed ELF64 SysV and PE32+ Win64
binaries generated into `target/r4185-fixtures/` (gitignored). Ground-truth
expectations live in [reference.json](reference.json).

## Mandatory 6-Question Pre-Feature Open-Source Reuse Review

Per [docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md):

1. **Need.** Stop CFG construction from spilling across verified noreturn
   imports, proven-noreturn local callees, architectural traps (`ud2`,
   `int 0x29`), verified tail calls, and `.eh_frame`/`.pdata`-backed sibling
   boundaries, while faithfully absorbing split `.cold` fragments and failing
   closed (`Partial` + preserved uncertain edge + `ambiguous_exit`) whenever
   callee termination or unwind ownership cannot be proven.
2. **Prior work.** Reviewed standard binary-analysis noreturn/boundary designs
   (narrow standard-ABI verified-import noreturn sets, bottom-up fixed-point
   body proofs over reducible/acyclic exit paths, compiler `.eh_frame`/`.pdata`
   interval authority, and GCC/LLVM `.cold` split-fragment handling) without
   importing or executing any external binary-analysis framework or compiler.
3. **Alternatives considered and rejected.**
   - *Name-substring heuristics* (e.g. matching `*exit*`, `*abort*`, `*die*`,
     `*error*` on local symbols): rejected — false-positives on returning
     lookalikes (tested in Group 3).
   - *Application-local name hardcoding*: rejected — non-general and unsound.
   - *Optimistic cycle assumptions* (treating pure self-loops or mutual
     recursion without `ret` as proven noreturn): rejected — violates
     evidence-backed proof (tested in Group 5).
   - *Hallucinating boundaries when unwind data is missing*: rejected — must
     stay `Partial` and preserve uncertain `Kind::Next` edges (tested in
     Group 8).
4. **Ownership & zero new dependencies.** Zero new Cargo dependencies; offline
   Python 3 stdlib only for fixture generation and blind scoring. All binary
   inputs and CLI outputs are treated as untrusted data. Project SQLite schema
   remains v5 (same 11 `analysis_cache` columns as R4.18.4);
   `ANALYSIS_VERSION` bumps from `14` to `15`.
5. **Interaction with R4.18.4 & tests.** R4.18.4 Group 2
   (`diag_nonreturn_and_returning_pair`) previously asserted that calling
   `__stack_chk_fail@plt` fell through into `neighbor_fn` as `Partial` with
   `abi.site == neighbor_ret_va`. Under R4.18.5, verified standard-ABI noreturn
   imports stop at the call site without spilling into neighbors and resolve
   `Ready` with `Exit::NoReturn`; bumping `ANALYSIS_VERSION` `14 -> 15` ensures
   cached R4.18.4 reports invalidate cleanly on first query. The 10 control
   groups and 8+ seeded-fault `--self-test` detectors below freeze the R4.18.5
   contract.
6. **Decision.** Accepted: adopt narrow verified-import standard-ABI noreturn
   allowlist + bounded cycle-safe inductive body-based noreturn proof +
   verified `.eh_frame`/`.pdata` boundary separation + `.cold` fragment
   detection, with fail-closed `ambiguous_exit` preservation on uncertainty.

## Frozen R4.18.5 Wire Contract

1. `structure --json` and `explain --json` (`graph.*`):
   - `lines`: map of string decimal VA -> `{va, file, bytes, text, owners}`.
   - `edges`: list of `{"from": int, "to": int|null, "kind": "Call"|"Jump"|"Taken"|"Next"|"Data"|"Trap"|"Unknown"}`.
   - `boundaries`: map of string decimal VA -> `{"kind": "<snake_case>", "target": int|null, "provenance": str}` where `kind` is one of:
     `"no_return_import"`, `"no_return_proven_body"`, `"tail_call_import"`, `"tail_call_sibling"`, `"cold_fragment"`, `"trap"`, `"ambiguous_exit"`.
2. `explain --json` (`flow` & `diagnostics`):
   - `flow`: `{"Ready": {"nodes": [...]}}` or `{"Partial": "<reason>"}`.
   - `node["exit"]`: `"NoReturn"`, `"Trap"`, `{"Return": ...}`, `{"Next": int}`, `{"If": {"condition": ..., "yes": int, "no": int}}`.
   - `assign["expr"]`: `{"AbiCall": {..., "tail": bool, "noreturn": bool}}` (`tail` / `noreturn` may be omitted when `false`).
   - `diagnostics`: `FlowDiagnostics` (`resolved_by`, `first`, `summary`, `abi`).
3. `analysis_cache`: SQLite v5, same 11 columns as R4.18.4, `ANALYSIS_VERSION = 15`.
4. `revium mcp`: live stdio parity checked with `--features extensions` (explicitly skippable only when `--allow-no-extensions` is passed).

## Control Groups (10)

| # | Group | Coverage |
|---|---|---|
| 1 | `elf_noreturn_import_and_neighbors` | Stripped ELF64 with `.eh_frame` + PLT/GOT (`__stack_chk_fail`, `abort`): `caller_canary` and `caller_unbalanced_abort` resolve `Ready` with `no_return_import` and `Exit::NoReturn`, with 0-byte neighbor gaps kept strictly separate. |
| 2 | `pe_noreturn_import_and_traps` | PE32+ Win64 with `.pdata` + IAT (`KERNEL32.dll!ExitProcess`) + `int 0x29` fastfail trap, plus ELF64 `ud2` trap: verified noreturn & trap exits without fallthrough or neighbor theft. |
| 3 | `returning_lookalikes` | ELF64 local defined symbols literally named `exit`, `abort`, `error`, `die`, `__stack_chk_fail` plus dynamic `helper_ret@plt`; PE32+ `KERNEL32.dll!TerminateProcess`. None may be marked noreturn; callers keep `Kind::Next` and resolve `Ready` with post-call code present. |
| 4 | `uncertain_imports_and_ambiguous_exits` | Unknown PLT/IAT imports with valid `.eh_frame`/`.pdata` plus `jmp rax`, `int3`, `hlt`. All stay `Partial`, preserve uncertain edges, record `ambiguous_exit` on unknown imports without stealing neighbor lines; neighbors independently resolve `Ready`. |
| 5 | `local_proven_noreturn_vs_mixed_and_cycles` | Stripped ELF64: `local_die` (calls `abort@plt`) proves `no_return_proven_body` without spilling into `neighbor_local`; `local_maybe_die` preserves continuation; pure mutual recursion (`mutual_a`/`mutual_b`) and `infinite_loop` stay unknown (never falsely proven noreturn). |
| 6 | `tail_calls_and_unbalanced_reject` | ELF64 & PE32+: balanced PLT/IAT `tail_call_import`, balanced verified `tail_call_sibling` (sibling not owned by caller), unbalanced returning sibling tail stays `Partial`, unbalanced noreturn PLT/IAT tail resolves `Ready` with `no_return_import` and `Exit::NoReturn`. |
| 7 | `cold_fragments_named_and_stripped` | Named and stripped ELF64 twins with separate-FDE `.cold` teardown, loopback, and abort fragments. Hot parents resolve `Ready`, absorb cold blocks, record `cold_fragment`, and never misclassify them as `tail_call_sibling`. |
| 8 | `missing_unwind_data` | Stripped ELF64 without `.eh_frame` and PE32+ without `.pdata`: local branches stay `Ready` (no hallucinated boundaries), verified noreturn imports still stop cleanly without spilling, and uncertain imports stay `Partial` preserving `Kind::Next`. |
| 9 | `packed_neighbors_both_abis` | Tightly packed (0-byte gap) multi-function SysV ELF64 (`rbx`/`r12`) and Win64 PE32+ (`rbx`/`rsi`/`rdi` + 32B shadow space): every function resolves `Ready` with strict interval ownership (zero cross-function line theft). |
| 10 | `cache_version_and_mcp_parity` | SQLite v5 `analysis_cache` records `analysis_version == 15`, warm reopen hits match `--no-cache`, stale version `14` misses cleanly, and live stdio MCP parity (`prepare` -> `preview` -> `mcp`). |

## Reproduction Commands

### Windows (PowerShell)

```powershell
python evaluation/r4185/fixtures.py --out-dir target/r4185-fixtures --write-reference
python evaluation/r4185/score.py --self-test
python evaluation/r4185/score.py --revium target/r4184-baseline-revium.exe --output evaluation/r4185/baseline_results.json
python evaluation/r4185/score.py --revium target/release/revium.exe --output evaluation/r4185/results.json
```

### Linux / macOS

```sh
python3 evaluation/r4185/fixtures.py --out-dir target/r4185-fixtures --write-reference
python3 evaluation/r4185/score.py --self-test
python3 evaluation/r4185/score.py --revium target/r4184-baseline-revium --output evaluation/r4185/baseline_results.json
python3 evaluation/r4185/score.py --revium target/release/revium --output evaluation/r4185/results.json
```
