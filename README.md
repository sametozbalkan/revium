<h1 align="center">
  <img src="docs/assets/revium.png" alt="Revium" width="220">
</h1>

<p align="center">
  <strong>An independent, proof-bearing reverse engineering workbench built in safe Rust.</strong><br>
  Inspect x86-64 ELF64 and PE32+ binaries offline, trace every decompiled statement back to its bytes, and keep observed facts separate from inferences and analyst edits.
</p>

<p align="center">
  <a href="#why-revium">Why Revium</a> ·
  <a href="#revium-vs-kuna-vs-ghidra">Revium vs. Kuna vs. Ghidra</a> ·
  <a href="#what-revium-does-today">Capabilities</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="docs/03-architecture.md">Architecture</a>
</p>

<p align="center">
  <code>Rust 2024</code> ·
  <code>#![forbid(unsafe_code)]</code> ·
  <code>Apache-2.0</code> ·
  <code>Offline-first</code> ·
  <code>ANALYSIS_VERSION = 25</code> ·
  <code>SQLite v5</code>
</p>

---

Revium is an independent x86-64 reverse engineering engine, CLI, durable project store, optional native desktop workbench, and read-only MCP server written from scratch in safe Rust. No Ghidra backend, no SLEIGH runtime, no JVM, no account, and no AI provider are required.

> [!IMPORTANT]
> **Development preview (`R4.18.18`).** Analyze only binaries you own or have permission to study. Input processing runs in OS-isolated workers on Windows (AppContainer, Job Objects, handle allowlist) and Linux (Landlock, seccomp-BPF, `rlimit`, FD audit) with a live `revium sandbox-check` self-test; `macos-arm64` remains untested and fails closed by default. See [docs/57-r41813.md](docs/57-r41813.md) and [docs/06-security.md](docs/06-security.md). Projects and backups store the input artifact bytes locally.

## Why Revium

Revium lets an analyst or a local agent follow an interpretation back to the input, inspect its assumptions and preserve decisions in a project.

- **Source-linked analysis.** Review supporting instruction addresses and file spans. Request a bounded block listing for incomplete functions with `--partial`. A Ready result can still depend on an unverified call. [Three Lua examples](docs/53-architecture-review.md#development-measurements) show why compilable C99 needs separate checks for signatures and behavior.
- **Evidence and decisions.** Inspect observations, verified call summaries, imported API signatures and reversible analyst edits separately. Conflicts between imported signatures and observed arguments remain visible.
- **Independent Rust analysis engine.** The workspace forbids unsafe Rust in its own crates. Analysis uses `iced-x86` and `object`. The separate project store uses bundled SQLite. See the [large-input measurements](docs/43-r4183.md) for memory budgets and limitations.
- **Offline projects and optional integrations.** Reopen SQLite projects, review edits and undo changes. Enable the desktop workbench, read-only MCP server or WebAssembly component host as needed.

## Revium vs. Kuna vs. Ghidra

We track Revium openly against **Ghidra 12.2** and **Kuna v1.1023** on the same stripped x86-64 ELF64 builds of **Lua 5.4.7** and **minigzip / zlib 1.3.1** (no source names or debug info supplied; full methodology, hashes, and per-address diffs in [docs/45-full-comparison.md](docs/45-full-comparison.md) and [evaluation/bench/README.md](evaluation/bench/README.md)).

### Three-way snapshot (840 stripped reference starts · 23 Dec 2026)

| Dimension | Revium (`R4.18.3` baseline) | Kuna `v1.1023` | Ghidra `12.2` |
| --- | --- | --- | --- |
| **Engine** | Pure safe Rust (`forbid(unsafe_code)`) | Rust port (Ghidra-derived engine/SLEIGH) | Java + C++ Decompiler (SLEIGH) |
| **Auto-discovered reference starts** *(before on-demand requests)* | **840 / 840** (`100%`) | 838 / 840 (`99.8%`) | 551 / 840 (`65.6%`) |
| **Extra starts inside reference symbol intervals** | **0** | **0** | **0** |
| **Extra unclassified starts** | **4** | 118 | 227 *(10 excl. thunks)* |
| **Outputs at requested entries** *(coverage only)* | 319 / 840 *(see progression below)* | **840 / 840** | 828 / 840 *(+12 enclosing)* |
| **Measured workflow peak RSS** *(macOS arm64 study)* | **10.0 MiB** | 167.6 MiB | 1,154.6 MiB |
| **Workflow wall time** *(study setup)* | 10.72 s *(840 isolated CLI spawns)* | 4.78 s *(batch)* | 26.37 s *(headless import + decompile)* |
| **Byte-span verification and tamper rejection** | Built-in | Not assessed | Not assessed |
| **Source-linked partial listings** | Added in R4.18.7 after this snapshot | Not assessed | Not assessed |
| **Agent workflow** | Read-only MCP and CLI | [CLI and project files](https://github.com/Noelo-Lab/kuna#cli) | Headless analysis or [ReVa](https://github.com/cyberkaida/reverse-engineering-assistant) for MCP |

> [!NOTE]
> The table records coverage and workflow measurements from the GCC 13.3.0 study. The three tools used different output checks and workflows. The later [R4.18.11 WSL2 run](docs/52-r41811.md) on GCC 15.2.0 inputs took 20.66 s for raw batch analysis, 91.95 s for cold project analysis and 416 ms for a fully cached project. All 841 entries agreed with isolated runs. Behavioral accuracy and agent task success need independent evaluation.

### Revium progression track (`R4.18.3 → R4.18.18`)

The development runs below use stripped GCC 15.2.0 builds of Lua 5.4.7 and minigzip with zlib 1.3.1. Selection rules and hosts vary by milestone. Compare matched rows within each run. The 48-row C/C++/Rust compiler suite is a separate control.

| Milestone | Linked `Ready` (Lua + minigzip) | Partial w/ linked pseudocode | Compiler oracle (48 rows) | Key engine milestone |
| --- | --- | --- | --- | --- |
| `R4.18.3` | 304 / 837 (`36.3%`) | 0 | 46/48 SSA, **0 wrong** | Bounded ranged I/O, chunked SQLite `v5`, validated cache |
| `R4.18.5` | 345 / 837 (`41.2%`) | 0 | 46/48 SSA, **0 wrong** | Provenance boundaries, noreturn proofs, traps, tail calls, `.cold` splits |
| `R4.18.6` | 378 / 837 (`45.2%`) | 0 | 46/48 SSA, **0 wrong** | Narrow/mem `TEST`, 64-bit `movzx`/`movsx`, var-shifts, `BT`, scalar SSE/FP & XMM ABI |
| `R4.18.7` | 384 / 837 (`45.9%`) | **453 / 453 (`100%`)** | 46/48 SSA, **0 wrong** | Dynamic dominators `(512/2048)`, RO jump tables, loop calls, `PartialPseudocode` |
| `R4.18.8` | 387 / 824\* (`47.0%`, +7 net / 0 lost) | **437 / 437 (`100%`)** | 46/48 SSA, **0 wrong** | RO string/global provenance (`115` global `data_refs`), RW/`.bss` globals, negative offsets, imported API conflicts, `SummaryStore → type_recovery` |
| `R4.18.9` | 406 / 822\* (`49.4%`, +21 net / 0 lost; `>256 B`: `21 → 29/224`, jump tables `7 → 31`) | **416 / 416 (`100%`)** | 46/48 SSA · 36/48 C-like · **0 wrong** | Local stack SSA (`mem2reg` across diamonds & `-O0`/`-O2` loops), visible non-folding ELF64 `fs:[0x28]` stack canaries, 16-byte SIMD zero-init, biased/`-no-pie` CET `notrack`/8-bit RO jump tables, `comisd`/`comiss` + 32-bit `cmov*` + 16-bit `cmp` |
| `R4.18.10` | **408 / 824**\* (**`49.5%`**, **0 lost**, **`408/408` (`100%`) compiled with `gcc -std=c99 -c`**) | **416 / 416 (`100%`)** | **46/48 SSA · 36/48 C-like · `46/46` (`100%`) `gcc -std=c99 -c` · 0 wrong** | Compound `&&`/`\|\|` (side-effect & NaN-safe), canonical `for`/`while`/`do-while` (incl. `mem2reg`), `goto`-free `switch`/`else if`, cross-block `.rodata` write guard, standalone compilable C99 (`--c-valid [--json]` + MCP `get_listing("c_valid")`) |
| `R4.18.11` | **414 / 841** auto-discovered (`406/822` non-`.cold` `nm`, **`0/841` diffs vs isolated**, `20.66 s` raw batch @ `32.2 MiB` RSS, **`416 ms` warm** `841/841` hits) | **427 / 427 (`100%`)** | Prior SSA baseline 46/48. Both [R4.18.10 and R4.18.11 controls](docs/52-r41811.md) passed 10/10. | Single-load `BatchContext`, hardened order-independent shared `SummaryStore` + `ReturnabilityProver`, `decompile-all --json` (`c-like`/`c-valid`/`ssa`/`explain`), parameterized worker framing, single-savepoint SQLite `v5` cache (`4,096` entries) |
| `R4.18.12` | **414 / 841** auto-discovered (`406/822` non-`.cold` `nm`, **`0/841` diffs** across batch/cache/order modes) | **427 / 427 (`100%`)**, **`416/416`** top-25 root entry + owned step + ABI stop citations (`8/8` omitted roots resolved) | Prior SSA baseline 46/48. [R4.18.12 controls](docs/54-r41812.md) passed `10/10` (`34/34` `--self-test`, live stdio MCP) and R4.18.10 passed `10/10`. | Root-first `PartialPseudocode` selection & pinned stop reservation (`Notice`/`PartialRowScope`, `ANALYSIS_VERSION = 21`), ownership/gap/block tamper verification, `revium-view` `partial_notice`/`diagnostic` records + 20k/byte reservation, desktop root-first `BLOCK COVERAGE` & draft guard |
| `R4.18.13` | **414 / 841** *(zero semantic changes; `ANALYSIS_VERSION = 21` unchanged)* | **427 / 427 (`100%`)** | [R4.18.13 controls](docs/57-r41813.md) passed **`10/10`** (`30/30` `--self-test`) on Windows & WSL2 (`--allow-no-extensions`); R4.18.12 `10/10`, R4.18.10 `10/10`, 0 regressions | OS-isolated workers (Windows AppContainer + Job Objects + Handle List; Linux Landlock + Seccomp-BPF + `rlimit` + FD audit; `revium sandbox-check --json` 9/9 live probes), supervisor bypass closure, bounded parsers + deterministic fuzzers, and [LLIL vs. Trace audit](docs/56-llil-trace-audit.md) + frozen `movsd` controls |
| `R4.18.14` | **414 / 841** (**`414/414` (`100%`) compiled to `.o` with `gcc -std=c99 -c -Wall -Wextra`, 0 errors**; all 3 Lua counterexamples resolved/qualified with 0 warnings) | **427 / 427 (`100%`)** | [R4.18.14 controls](docs/58-r41814.md) passed **`10/10`** (`36/36` `--self-test`, live stdio MCP, linked C99 runtime harnesses) on Windows & WSL2 (`--allow-no-extensions`); R4.18.13/12/10 `10/10`, 0 regressions | Shared LLIL `FloatStore` (`movsd [mem], xmm`, `EvalState.xmm`, `sse.rs` projection, conservative `CallSummary`), `math_exp` FP return→arg chain, SysV 8-FP & Win64 positional coupling, `ReturnEvidence`/`CallEvidence`/`CValidSyntheticDecl` C99 + MCP disclosure (`ANALYSIS_VERSION = 22`) |
| `R4.18.15` | **429 / 841** auto-discovered (**421 / 822** scoped, **`51.2%`**, **+15 net / 0 lost**; `>256 B`: `29 → 32/224`; **`429/429` (`100%`) compiled to `.o` with `gcc -std=c99 -c -Wall -Wextra`, 0 errors**) | **412 / 412 (`100%`)**; `351` entries w/ `stack_summary` (`395` surviving, `594` escaped) | [R4.18.15 controls](docs/59-r41815.md) passed **`10/10`** (`40/40` `--self-test`, live stdio MCP, linked C99 runtime harnesses) on Windows (`598/598`) & WSL2 (`491/491`, `--allow-no-extensions`); 72-attempt pilot `32/36` CLI & `31/36` MCP (`0` confident errors) | Fixed-offset interval Stack Memory SSA (`stack_ssa.rs`, `Report.stack_memory` on `Ready` & `Partial`), per-object escape lattice (`Op::{StackAddr, StoreImm64, StackLoadBarrier}`), `MemoryPhi` joins & `PartialOverlap` barriers, `revium.view/1` stack records, Desktop `Objects` tab (`ANALYSIS_VERSION = 23`) |
| `R4.18.16` | **429 / 841** (`0/841` semantic diffs vs R4.18.15; `lua_full` **`105.3 s → 17.5–19.1 s`**, **`5.5–6.0×` faster**; cold `minigzip` project verify **`30.8×` faster**) | **412 / 412 (`100%`)**; `K3` (`0x4046c0 → 0x404760`) reached in **`3` MCP calls / `6,704 B`** | [R4.18.16 controls](docs/60-r41816.md) passed **`10/10`** (`40/40` `--self-test`, `--full-corpus`) on Windows (`626/626`) & WSL2 (`505/505`, `--allow-no-extensions`); prior regressions `0`; optional 72-attempt pilot deferred | **16A:** Shared outer caches (`stack_ssa` short-circuit, `root_entries`, `BatchVerifyContext`) + timing metrics. **16B:** Desktop `RouteIndex` (`0.234 ms/frame`) & cancel/resume fixes, compact `summary`/`lookup`/`symbols --json`, MCP `describe_view.summary` + exact VA/ID lookup, 3-digest distinction, PE32+ DLL names (`ANALYSIS_VERSION = 23`) |
| `R4.18.17` | **442 / 822** scoped (**`53.8%`**, **+21 net / 0 lost**); `TC/LO` **`632 → 0`** (`0` Ready, `0` Total); `0` `pqdownheap` `sign_extend_read_le64` | **380 / 380 (`100%`)** scoped Partial linked; `0` post-`Opaque` LLIL leaks | [R4.18.17 controls](docs/61-r41817.md) passed **`10/10`** (`40/40` `--self-test`, `--full-corpus`, **`26/26`** C99 linked truth harnesses, live MCP) on Windows (`648/648`) & WSL2 (`527/527`, `--allow-no-extensions`); `0` unintended regressions | Unified LLIL (`+14` int/mem/flag/SSE variants) & single-pass `llil_project.rs`, independent safe-Rust `KnownBits` (`simplify.rs`, zero LLVM UB assumptions), narrow-write `Op::InsertLane64` 64-bit preservation, `movsxd` 4-byte read width fix, `semantics/verify.rs` split (`ANALYSIS_VERSION = 24`) |
| **`R4.18.18`** *(current)* | **442 / 822** scoped (`0` lost, `0` Ready `TC/LO`); `unverified_internal_abi` **`2,048 → 1,756`** (`-292`, `-14.3%`) across `341 → 334` Ready fns; `verified_summary` **`138 → 269`** (`+131`) | **380 / 380 (`100%`)** scoped Partial linked | [R4.18.18 controls](docs/62-r41818.md) passed **`10/10`** (`44/44` `--self-test`, `--full-corpus`, **`24/24`** C99 linked truth harnesses, live MCP) on Windows (`691/691`) & WSL2 (`570/570`, `--allow-no-extensions`); `0` unintended regressions | Interprocedural summaries & ABI recovery: GPR+XMM `CallSummary`, checked byte-range `ModRefSummary`, iterative Tarjan SCC fail-closed, bounded RO indirect calls, caller-local output trials, SysV independent & Win64 coupled int/FP slots, verified tail forwarding, `SummaryContextKey`/`deps_digest` invalidation (`ANALYSIS_VERSION = 25`) |

\* The R4.18.8 paired run evaluated 824 non-`.cold`/non-CRT functions (`380 → 387/824`, +7 net / 0 lost); R4.18.9 evaluated 822 (`385 → 406/822`, +21 net / 0 lost); R4.18.10 evaluated 824 (`408 → 408/824`, 0 lost, `0` errors) and verified `408/408` (`100%`) `--c-valid` real `gcc -std=c99 -c` object compilation; R4.18.11 reconciled all `841` auto-discovered functions (`minigzip` 144 + `lua` 697) across auto-discovered, forward, reverse, `--no-shared-summaries`, `.revium` project cold/warm/`--no-cache`, and isolated single-entry runs with `0/841` semantic diffs (`ANALYSIS_VERSION = 20` unchanged).

**Next milestone.** [R4.18.19](ROADMAP.md#memory-ssa-and-alias-analysis) extends Memory SSA and alias analysis using R4.18.18 call summaries. The [remaining five planned milestones](ROADMAP.md#where-we-are) run through R4.18.23 before unseen validation and the [pre-R5 review](ROADMAP.md#targets-before-r5).

## What Revium does today

- **Binary & symbol foundations (`R4.18.1`–`R4.18.3`):** ELF64 and PE32+ parsing with strict file-backed vs. zero-fill (`.bss`) vs. ambiguous mapping checks; paged function discovery beyond 512 entries (`698/698` Lua, `142/142` minigzip); PLT/GOT/IAT imports, relocations, identity-checked DWARF/PDB twins, and bidirectional xrefs; bounded ranged I/O and chunked SQLite `v5` projects.
- **Control flow & instruction semantics (`R4.18.5`–`R4.18.7`):** Provenance-tracked function boundaries, inductive noreturn proofs, hardware traps (`ud2`, `int 0x29`), tail calls, `.cold` splits; 32/64-bit integer/flag/shift/table semantics and scalar SSE/FP (`xmm0..15`, IEEE-754 `ucomi*`, SysV & Win64 XMM ABIs); dynamic bitset dominators up to 512 blocks / 2048 instructions; bounded read-only jump tables (`ro_pic_rel32`, `ro_rva32`, `ro_abs64`) lowering to `switch`; loop-call fixed-point clobber/escape analysis; and strictly separated source-linked `PartialPseudocode`.
- **Data, strings, globals & type recovery (`R4.18.8`):** Single-segment, file-range-disjoint read-only C-string decoding (`const char *`, rejecting integer lookalikes, unterminated tails, writable `.data`, and `.bss`); RO vs. writable `.data` vs. `.bss` global loads and stores (RO writes fail closed); signed negative structure field offsets (`[rdi - 0x10]`, `[rdi - 0x8]`) with signed overlap/stride recovery and signed analyst overlays (`field:rdi:-0x8`); offline imported C/POSIX/WinCRT API signature checking with non-destructive `imported_vs_observed_mismatch` conflicts; and narrowed `SummaryStore → type_recovery` multi-call origin propagation.
- **Local stack SSA & real-world compiler idioms (`R4.18.9`):** Uniform-width, non-escaped `[rbp-off]` / `[rsp+off]` stack SSA (`mem2reg`) across acyclic diamonds and natural loops (`-O0` locals and `-O2` spills across verified calls); visible, non-folding ELF64 `fs:[0x28]` stack-canary guards linked to `__stack_chk_fail@plt`; proven-zero 16-byte SIMD stores (`pxor` + `movdqu`/`movdqa`/`movups`/`movaps`, blocking RO `.rodata` targets); biased & `-no-pie` CET `notrack`/8-bit RO jump tables emitting exact shifted switch keys; and `comisd`/`comiss` + 32-bit `cmov*` + 16-bit `cmp` scalar coverage.
- **Readability, structuring & compilable C99 (`R4.18.10`):** Short-circuit `&&`/`||` condition folding (preserving evaluation order, side effects, and IEEE-754 NaN semantics); canonical counted `for`, `while`, and `do-while` loop structuring (including `-O0` `mem2reg` stack locals); `goto`-free `switch` and `else if`; cross-block `.rodata` write protection; and standalone compilable C99 emission (`pseudocode --c-valid [--json]`, `prepare --c-valid`, MCP `get_listing("c_valid")`) with UB-free `memcpy` helpers, positional ABI signatures, hoisted local/Phi declarations, non-destructive `AnalystOverlay` C99 sanitization, and fail-closed `Flow::Partial` rejection.
- **Single-load batch analysis & shared `SummaryStore` (`R4.18.11`):** `decompile-all --json` (`revium.decompile_all/1`) across explicit (`--starts` / `--starts-file`) or auto-discovered starts in all 4 modes (`c-like` with optional `--partial`, fail-closed `c-valid`, `ssa`, `explain`), sharing immutable image indexes and an order-independent, budget-keyed `SummaryStore` + `ReturnabilityProver` cache with atomic per-entry fault/timeout/cancel isolation and batched single-savepoint SQLite `v5` caching (`841/841` warm Lua+minigzip hits in `416 ms`, `0/841` diffs vs isolated runs).
- **Selected-function-first partial listings & ownership verification (`R4.18.12`):** Shared root-first block selection (`Tier 0` entry → `Tier 1` root/shared incl. lower-VA back-edges and `.cold` splits → `Tier 2` callee context) with `PartialRowKind::Notice` / `PartialRowScope`, `UnresolvedSite.va: Option<u64>`, pinned known-VA `diagnostics.{first,summary,abi}` citations inside the 256-row cap (`416/416` partial roots visible in the top 25 rows with owned steps and ABI stop citations), hardened CFG ownership/gap/block/function verification, `revium-view` `partial_notice` & `diagnostic` records with 20k/byte reservation, and desktop root-first `BLOCK COVERAGE` + root-scoped `"First unknown"` with unsaved-draft protection.
- **Fixed-offset Stack Memory SSA & per-object escape analysis (`R4.18.15`):** Interval-based Stack Memory SSA (`Report.stack_memory` on both `Ready` and `Partial`, deterministically verified on tamper replay) with per-object escape tracking (`Op::{StackAddr, StoreImm64, StackLoadBarrier}`), `MemoryPhi` joins across diamonds/loops, `PartialOverlap` barriers, C99/`revium.view/1`/CLI/batch parity, and the Desktop `Memory → Objects` tab.
- **Surfaces:** Offline CLI (`--json` + human views), optional `egui` native desktop workbench (`--features desktop`), and digest-granted read-only MCP server + WebAssembly component provider host (`--features extensions`).

![Memory shows an indexed 64-bit read with exact base, index, scale, and displacement while keeping an unproven target explicitly unresolved.](docs/assets/r415-stride.png)

## Quick start

Requires stable Rust with Cargo and a C toolchain for bundled SQLite (`--features extensions` requires Rust 1.97+ for Wasmtime). Verified on Windows x86-64 and Ubuntu/WSL2 x86-64.

```sh
cargo build --locked --workspace
cargo run --locked --example make_fixture -- target/player.elf
cargo run --locked --bin revium -- target/player.elf info
```

### Decompile, inspect types, and trace bytes

```sh
# Generate a synthetic ELF64 fixture and inspect C-like pseudocode, SSA, and types
cargo run --locked --example make_fixture -- target/range.elf --range
cargo run --locked --bin revium -- target/range.elf pseudocode --c-like
cargo run --locked --bin revium -- target/range.elf pseudocode --c-valid
cargo run --locked --bin revium -- target/range.elf pseudocode --ssa
cargo run --locked --bin revium -- target/range.elf types --json

# Inspect partial functions honestly with source-linked block listings
cargo run --locked --bin revium -- <binary> pseudocode --start 0x401000 --partial

# Batch decompile an entire binary or explicit start list in one load
cargo run --locked --bin revium -- target/range.elf decompile-all --json --mode c-like --partial
cargo run --locked --bin revium -- target/range.elf decompile-all --json --mode c-valid

# Inspect exact file-backed vs. zero-fill (.bss) address mappings
cargo run --locked --bin revium -- target/player.elf map 0x40010f
cargo run --locked --bin revium -- target/player.elf map 0x400110
```

### Durable projects, reversible edits, and replay

Import a binary once into a portable SQLite `v5` project. Cached analysis is keyed on input digest, flags, schema, and `ANALYSIS_VERSION`; analyst decisions (`set-type`, notes, labels) live in a reversible edit journal (`undo`) applied over cached outputs.

```sh
cargo run --locked --bin revium -- target/range.elf import target/range.revium
cargo run --locked --bin revium -- target/range.revium inspect types --json
cargo run --locked --bin revium -- target/range.revium inspect pseudocode --c-like
cargo run --locked --bin revium -- target/range.revium verify
cargo run --locked --bin revium -- target/range.revium replay

# Optional native desktop workbench (requires OpenGL session)
cargo run --locked --features desktop --bin revium -- target/range.revium workbench --c-like
```

### Reviewable views & read-only MCP server

Prepare a bounded view with `--c-like`, `--types`, `--calls`, `--symbols` or another supported projection. In a C-like view of a Partial function, request `get_listing` with `representation="partial_pseudocode"`. Review the view and its SHA-256 digest before granting access over stdio MCP (`2025-11-25`).

```sh
cargo build --locked --features desktop,extensions
target/debug/revium target/range.revium prepare target/range.view --types
target/debug/revium target/range.view preview
target/debug/revium target/range.view mcp --grant <sha256-from-preview> --ttl 60
```

![Local review shows provider proposals and their source records alongside the approved projection digest.](docs/assets/r4-review.png)

See [docs/20-r4.md](docs/20-r4.md) for MCP tool details (`describe_view`, `list_entities`, `get_evidence`, `get_listing`, `list_references`) and [sdk/README.md](sdk/README.md) to author a WebAssembly component provider.

## Workspace architecture

| Crate | Responsibility |
| --- | --- |
| [revium-core](crates/revium-core) | File offsets, virtual addresses, checked half-open ranges, and ambiguity resolution |
| [revium-analysis](crates/revium-analysis) | ELF64/PE32+ parsing, discovery, symbols/DWARF/PDB/xrefs, LLIL, SSA, jump tables, loop calls, data/string/global provenance, type recovery, and C-like emission |
| [revium-project](crates/revium-project) | Snapshot identity, chunked SQLite `v5` storage, validated `analysis_cache`, reversible edit journal, backups, and crash recovery |
| [revium-view](crates/revium-view) | Bounded immutable projections (`revium.view/1`), parent-cited evidence, grant validation, and paginated queries |
| [revium-cli](crates/revium-cli) | CLI, optional `egui` desktop workbench, read-only stdio MCP server, and supervised worker/component execution |

## Roadmap

Full details, exit gates, and milestone records live in [ROADMAP.md](ROADMAP.md) and [STATE.md](STATE.md).

| Stage | Status | Focus |
| --- | --- | --- |
| **R0–R4.18.11** | [Published](docs/52-r41811.md) | Native x86-64 ELF64 and PE32+ analysis, SQLite projects, source-linked SSA, C-like and C99 output, batch processing, desktop and read-only MCP |
| **R4.18.12–R4.18.16** | [Published](docs/60-r41816.md) | Selected-function listings, worker isolation, shared LLIL stores, call evidence, stack Memory SSA, 16A performance & 16B navigation/compact evidence |
| **R4.18.17–R4.18.19** | **Next** | Shared LLIL and Trace semantics, interprocedural analysis, ABI recovery, Memory SSA and aliases |
| **R4.18.20–R4.18.23** | Planned | Value ranges and control flow, incremental reanalysis, regional and whole-function reconstruction, pseudocode, C99 and final optimization |
| **R4.19 & DecBench** | Planned | First unseen validation followed by local DecBench (`-O0`, `-O2`, inlined) |
| **R5 & R5.5** | Planned | Packaged public preview, clean-host acceptance, native comparisons and separate CLI and MCP agent trials |
| **R6–R7** | Longer term | AArch64, Mach-O, broader heap analysis, richer debug and type information, sustainable 1.0 |

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo test --workspace --locked --all-features --no-fail-fast
```

Each engine milestone carries an independent, offline blind control suite under `evaluation/` (e.g., `python evaluation/r41810/score.py --self-test` and `--revium target/release/revium`).

For bug reports or ideas, [open an issue](https://github.com/sametozbalkan/revium/issues) with your OS, Rust version, minimal synthetic reproducer, expected behavior, and actual output. Never upload private binaries or credentials.

<details>
<summary><strong>Design records and evaluation docs</strong></summary>

- [Product strategy](docs/01-strategy.md), [architecture](docs/03-architecture.md), and [security boundaries](docs/06-security.md)
- [Evaluation protocol (E0–E5)](docs/07-evaluation.md) and [review cases (P01–P10)](docs/09-review-cases.md)
- [Three-way comparison (Revium vs. Kuna vs. Ghidra)](docs/45-full-comparison.md) and [open-source reuse register](docs/32-open-source-reuse.md)
- [Current handoff state](STATE.md) and [project stewardship](docs/08-stewardship.md)

</details>

## License

Revium is licensed under the [Apache License, Version 2.0](LICENSE). Third-party components retain their own licenses. See [docs/08-stewardship.md](docs/08-stewardship.md).
