# R4.18 Coverage Bridge · Decompiler Coverage Bridge Evaluation

Frozen **before** any Option 2 ("Decompiler Coverage Bridge") Rust engine code is modified on branch `r4.18-coverage-bridge`. All 18 fixtures are deterministic, passive, stripped ELF64 and PE32+ x86-64 binaries generated directly from Python 3 standard library code by [fixtures.py](fixtures.py) into gitignored `target/r418-bridge-fixtures/`. They are never executed. Withheld ground-truth expectations live in [reference.json](reference.json) and are graded independently by [score.py](score.py).

## Pre-feature open-source reuse review (R4.18 Coverage Bridge)

Recorded before editing any Rust engine code, following [docs/32-open-source-reuse.md](../../docs/32-open-source-reuse.md#before-each-feature).

| Question | R4.18 Option 2 Decompiler Coverage Bridge |
|---|---|
| **What user problem is measured?** | Analysts opening real stripped ELF64/PE32+ binaries (e.g., Lua, minigzip) still hit `Flow::Partial` on common patterns: pointer-chasing multi-field stores (`lua_setallocf`), wide struct offsets (> 4096 bytes), `cdqe`/scaled-index/`.rodata` table loads, integer flag/branch/mul/div idioms, PLT/GOT & PE32+ IAT external ABI calls and tail calls (`l_alloc`/`zcfree`/`warnfon`), IPA-RA volatile preservation across small internal checker callees (`deflateTune`), callee-saved frames across unverified callees, 64-bit stack spills / pushed stack args, and SysV red-zone spills. Equally important, soundness must never regress: volatile registers read after external/unverified ABI calls, escaping stack slots, unresolved indirect calls, stack canaries (`fs:[0x28]`), null traps (`mov [0], rcx; ud2`), and aliasing stores must never be unsoundly folded or falsely marked `Ready`. |
| **What already exists?** | Locally: `revium-analysis` already provides `iced-x86 1.22.0` decoding, `object 0.41.0` parsing, R4.17 `CallSummary`, R4.18 `flow` SSA/reduction/SESE structuring, and R4.18.2 symbol/import/relocation/PLT/IAT resolution (`xrefs --json`). Upstream design principles referenced (no code copied): (1) System V AMD64 & Microsoft x64 ABI volatile vs callee-saved register contracts; (2) Ghidra Decompiler p-code/action separation of call provenance, side effects, and conservative aliasing barriers across unknown stores/calls; (3) LLVM/GCC IPA-RA principle of preserving caller-live volatile registers *only* when a machine-verified summary proves the callee does not clobber them. |
| **What should we own?** | Keep the memory-ordered SSA/flow bridge, wide-offset & indexed-load lifting, PLT/GOT & IAT ABI call/tail-call bridging with explicit `CallProvenance`, machine-verified IPA-RA `CallSummary` integration, stack-spill/red-zone slot tracking with escape invalidation, and conservative aliasing barriers inside Revium's own pure-Rust `revium-analysis` and `revium-cli` crates. |
| **Can we ship and maintain it?** | **Zero new Cargo dependencies**, zero `unsafe` code, strictly offline, deterministic JSON and pseudocode output across ELF64 (System V AMD64) and PE32+ (Windows x64). |
| **How would we know it helped?** | Freeze 18 passive control fixtures across Groups A–D ([fixtures.py](fixtures.py)), withheld [reference.json](reference.json), blind [score.py](score.py) with 7 seeded-bug mutation detectors (`--self-test`), and pre-bridge [baseline_results.json](baseline_results.json). Positive controls (Groups A–C, 11 binaries / 12 entries) must transition from `Partial` to `Ready` with exact instruction spans, preserved write order, explicit `CallProvenance`, and cited import names. Negative controls (Group D, 7 binaries) must remain `Partial` or prove no stale stack forwarding / no aliasing CSE. |
| **What was decided?** | **Accepted (native pure-Rust coverage bridge over existing `iced-x86 1.22.0`, `object 0.41.0`, R4.17 `CallSummary`, and R4.18.2 import/relocation tables; zero new dependencies).** Reopen only if measured real-world replay uncovers unsupported instruction classes or soundness violations requiring a separate IR revision. |

## Frozen CLI & JSON contract

[score.py](score.py) queries both machine-readable JSON and rendered pseudocode for every entry VA:

```sh
revium <fixture> explain --start <VA> --json
revium <fixture> pseudocode --start <VA> --c-like
```

### Flow & Span attribution
- Top-level `explain --json` field `flow`:
  - `{"Ready": {"nodes": [...]}}` when the region lifts soundly.
  - `{"Partial": "<reason>"}` when analysis conservatively stops.
- Every instruction modeled inside `flow.Ready.nodes[].body[]` carries `source: {"va": <u64>, "file": <u64>, "len": <usize>}`, and terminal instructions (`Return`, tail call) carry `end: {"va": <u64>, "file": <u64>, "len": <usize>}`.

### Call & `CallProvenance` contract
Call and tail-call expressions inside `flow.Ready.nodes[].body[].expr` or `flow.Ready.nodes[].exit` may use `CallResult`, `AbiCall`, `TailCall`, `AbiTailCall`, `ExternalCall`, or `ExternalTailCall`.

- **Provenance field**: `provenance` or `call_provenance` (string or single-key enum object), normalized as:
  - `ExternalAbiImport` → `external_abi_import` (PLT/GOT or PE32+ IAT import whose body is external/unknown)
  - `VerifiedSummary` → `verified_summary` (internal direct call with a machine-verified `CallSummary` proving preserved registers/memory)
  - `UnverifiedInternalAbi` → `unverified_internal_abi` (internal direct call whose body cannot be verified; caller relies on ABI callee-saved contract)
- **Import name**: `import_name`, `symbol`, `target_name`, or `name` on the call JSON object **and/or** rendered identifier in `pseudocode --c-like` (e.g., `free(...)`, `realloc(...)`, `strcmp(...)`, `fputs(...)`, `GetTickCount(...)`, `puts(...)`). Note: omitting the import name from JSON while emitting it in pseudocode yields a warning rather than an error; omitting it from both fails.

## Control matrix (18 passive x86-64 binaries)

| # | Fixture | Group | Format / ABI | Expected | What it tests |
|---:|---|:-:|---|---|---|
| 1 | `ptr_chase_multi_write.elf` | A | ELF64 / SysV | `Ready` | `endbr64; mov rax, [rdi+0x18]; mov [rax+8], rdx; mov [rax], rsi; ret` — both writes preserved in order with exact spans (`lua_setallocf`) |
| 2 | `wide_struct_offsets.elf` | A | ELF64 / SysV | `Ready` | Struct offsets `0x1730`, `0x1734`, `0x1bec`, `0x1bf0` (> 4096) with `movsxd`, `cmp`, `sub dword`, `shr word` |
| 3 | `indexed_and_rodata_table.elf` | A | ELF64 / SysV | `Ready` | `cdqe`, scaled index `[rdi+rax*8+0x10]`, masked `.rodata` table `[rax*4+0x402000]`, `sar rdx, 1; jne loop` |
| 4 | `int_ops_and_flags.elf` | A | ELF64 / SysV | `Ready` | `xchg ax, ax`, `nop`, `setb`, `sete`, `sbb`, `cmovne`, `cmovle`, `js`/`jg`/`jle`, `mul; jo`, `div`, `shr rax, 0x20` |
| 5 | `elf_plt_call_and_tail.elf` | B | ELF64 / SysV | `Ready` | Branch calling `free@plt` and tail-jumping `realloc@plt` (`l_alloc`/`zcfree`); both `external_abi_import` + exact spans |
| 6 | `elf_rip_global_plt.elf` | B | ELF64 / SysV | `Ready` | RIP-relative global `stderr`, `cmp byte [rdi], 0`, `strcmp@plt`, `fputs@plt` (`warnfon`) |
| 7 | `pe_iat_abi_call.pe` | B | PE32+ / Win64 | `Ready` | Preserves Win64 callee-saved `rbx`/`rsi`/`rdi` across `KERNEL32.dll!GetTickCount` IAT call (`external_abi_import`) |
| 8 | `ipara_verified_callee.elf` | C | ELF64 / SysV | `Ready` | Volatile `r10d`/`r9d` preserved across small checker callee via `verified_summary` (`deflateTune`) |
| 9 | `callee_saved_across_unverified.elf` | C | ELF64 / SysV | `Ready` | Callee-saved `rbx` across `unverified_internal_abi` + `puts@plt` `external_abi_import` (`math_exp`/`io_output`) |
| 10 | `stack_spill_64_and_push_args.elf` | C | ELF64 / SysV | `Ready` | Primary (`gzdirect` 64-bit `[rsp+8]` spill) + secondary `push_args_fn` (`deflateInit_` pushed args) |
| 11 | `redzone_spills_and_mem_xor.elf` | C | ELF64 / SysV | `Ready` | SysV red-zone 64-bit spills `[rsp-8]`/`[rsp-0x10]`, `xor eax, [rdi]`, `shr rdx, cl` (`adler32`/`crc32`) |
| 12 | `neg_clobbered_volatile_after_abi.elf` | D | ELF64 / SysV | `Partial` | Reads SysV volatile `r10d` after `ext@plt` |
| 13 | `neg_win64_volatile_clobber.pe` | D | PE32+ / Win64 | `Partial` | Reads Win64 volatile `r8d` after `GetTickCount` IAT call |
| 14 | `neg_escaping_stack_slot.elf` | D | ELF64 / SysV | `Partial` or fresh reload | `lea rdi, [rsp+8]` escapes to `ext@plt`; must not forward stale pre-call `rdi` |
| 15 | `neg_indirect_call.elf` | D | ELF64 / SysV | `Partial` | Unresolved `call [rbx+0x48]; jmp rax` |
| 16 | `neg_stack_canary.elf` | D | ELF64 / SysV | `Partial` | Reads stack canary `fs:[0x28]` |
| 17 | `neg_null_trap.elf` | D | ELF64 / SysV | `Partial` | Null store `mov [0], rcx; ud2` |
| 18 | `neg_alias_store_no_stale_load.elf` | D | ELF64 / SysV | `Partial` or no CSE | Potential `rdi`/`rsi` alias across store; if `Ready`, must keep two distinct loads of `[rdi]` |

## Self-test mutation detectors (`score.py --self-test`)

1. `positive_stays_partial` — catches a positive control regressing to `Partial`.
2. `negative_turns_ready` — catches a strict negative control turning `Ready` (volatile register read after ABI call).
3. `wrong_call_provenance` — catches an `external_abi_import` mislabeled as `VerifiedSummary`.
4. `missing_import_name` — catches missing/replaced import names (`free`/`realloc`) across both JSON and pseudocode.
5. `broken_span_attribution` — catches a missing required instruction `source.va` span.
6. `unsound_aliasing_cse` — catches two loads across an aliasing store folded into one load (`Add32([Def(0), Def(0)])` / `value0 + value0`).
7. `stale_escaping_stack_forward` — catches stale pre-call `rdi` forwarded across an escaping stack slot.

## Rejection criteria

Reject any Coverage Bridge change that:
- leaves any positive control in Groups A–C `Partial`, drops required `source.va` spans, or reorders memory writes;
- mislabels call provenance (e.g., marking an external import or opaque callee `VerifiedSummary`) or drops import names;
- turns any strict negative control in Group D (`neg_clobbered_volatile_after_abi`, `neg_win64_volatile_clobber`, `neg_indirect_call`, `neg_stack_canary`, `neg_null_trap`) into `Ready`;
- forwards stale pre-call register values through an escaping stack slot (`neg_escaping_stack_slot`);
- folds/CSEs two memory loads across a potentially aliasing store (`neg_alias_store_no_stale_load`).

## Reproduce

```sh
python3 evaluation/r418_bridge/fixtures.py --out-dir target/r418-bridge-fixtures --write-reference
python3 evaluation/r418_bridge/score.py --self-test
python3 evaluation/r418_bridge/score.py \
  --fixtures target/r418-bridge-fixtures \
  --bin target/release/revium \
  --reference evaluation/r418_bridge/reference.json \
  --out evaluation/r418_bridge/baseline_results.json
```
