<h1 align="center">
  <img src="docs/assets/revium.png" alt="Revium" width="220">
</h1>

<p align="center">
  <strong>An independent reverse engineering workbench, built in Rust.</strong><br>
  Inspect a binary, trace an address back to its bytes, and save what you learned.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#a-project-you-can-replay">Project workflow</a> ·
  <a href="docs/03-architecture.md">Architecture</a> ·
  <a href="ROADMAP.md">Roadmap</a> ·
  <a href="docs/20-r4.md">MCP and plugins</a> ·
  <a href="docs/35-r4155.md">Memory guide</a>
</p>

Follow a string to the instruction that uses it, find its caller, and save what you learn. Revium reads owned x86-64 ELF64 and PE32+ files offline. The CLI and optional desktop share a Rust reader and a portable SQLite project. Neither requires an account, an external suite or a model provider.

**R4.18.3 engine · R4.18.4 evaluation in progress.** [Compare Revium, Kuna and Ghidra on 840 reference starts](evaluation/bench/README.md) or [read the architecture review](docs/45-full-comparison.md). [Follow a register through two branches](docs/35-r4155.md) and see where conflicting inputs stop the analysis. [Inspect an in-place update](docs/34-r4154.md) or [trace a 64-bit result](docs/31-r415.md). Memory distinguishes reads, writes and instructions that do both. You can inspect how the processor forms an address even when the pointer target remains unknown. The experimental [component SDK](sdk/README.md) and [read-only MCP server](docs/20-r4.md) are optional.

![Memory shows an indexed 64-bit read. Its base, index, scale and displacement are known. The pointer target is unknown.](docs/assets/r415-stride.png)

> [!IMPORTANT]
> Use trusted local files you own or have permission to study. The reader runs in a separate process with time and I/O limits, but has no OS sandbox. Projects and backups contain the **entire input file**.

## Quick start

From the root of this checkout, use stable Rust with Cargo and a C toolchain for bundled SQLite. The [R1 checks](docs/15-r1.md) ran on Windows 11 with MSVC and on Ubuntu under WSL2. Cargo may need network access to fetch dependencies on the first build.

```sh
cargo build --locked --workspace
cargo run --locked --example make_fixture -- target/player.elf
cargo run --locked --bin revium -- target/player.elf info
```

The example creates a 728-byte data fixture. It refuses to overwrite an existing file, so skip the generation step when repeating the walkthrough.

### Inspect an indexed read

```sh
cargo run --locked --example make_fixture -- target/stride.elf --stride
cargo run --locked --bin revium -- target/stride.elf memory --json
cargo run --locked --bin revium -- target/stride.elf import target/stride.revium
cargo run --locked --features desktop --bin revium -- target/stride.revium workbench --memory
```

Select `0x2000` in **Memory**. The instruction reads eight bytes at `rdi + rsi * 8 + 0x18`. The file gives no bound for the index. Revium shows the address and keeps the result unresolved. Compare it with [Ledger](docs/31-r415.md#follow-a-load-and-a-store), where a read and a write use separate offsets on the same base.

### Follow a stack slot

```sh
cargo run --locked --example make_fixture -- target/frame.elf --frame
cargo run --locked --bin revium -- target/frame.elf memory --local
cargo run --locked --bin revium -- target/frame.elf import target/frame.revium
cargo run --locked --features desktop --bin revium -- target/frame.revium workbench --memory
```

In **Memory → Frame**, select **Saves**. Follow the saved `rbp` at `0x2000` to its restore at `0x2012`. Switch to **Accesses** to inspect the four-byte word at offset −12 from the entry stack pointer. Try the [Windows call example](docs/30-r414.md#inspect-a-call) to see how the caller reserves space.

### Trace a result

```sh
cargo run --locked --example make_fixture -- target/range.elf --range
cargo run --locked --bin revium -- target/range.elf pseudocode --c-like
cargo run --locked --bin revium -- target/range.elf import target/range.revium
cargo run --locked --features desktop --bin revium -- target/range.revium workbench --c-like
```

Select `value2` to highlight each occurrence. Use **Next** to step through the returns. Select `0x2002` in Assembly to inspect the signed comparison. The [walkthrough and measurements](docs/29-r413.md) explain the limits of the inferred types and control flow.

### Inspect memory

```sh
cargo run --locked --example make_fixture -- target/lanes.exe --lanes-pe
cargo run --locked --bin revium -- target/lanes.exe memory --local
cargo run --locked --bin revium -- target/lanes.exe import target/lanes.revium
cargo run --locked --features desktop --bin revium -- target/lanes.revium workbench --memory
```

The file is a passive test input. Press **M** to switch between Memory and Listing. Compare the halfword reads at offsets 2 and 4. One zero-extends the value and the other preserves its sign. Select a row and save a field annotation in Evidence. For an example with a file-backed array, see the [table walkthrough](docs/28-r412.md#try-a-fixed-table).

### Follow a call

```sh
cargo run --locked --example make_fixture -- target/relay.elf --relay
cargo run --locked --bin revium -- target/relay.elf calls
cargo run --locked --bin revium -- target/relay.elf pseudocode --c-like
cargo run --locked --bin revium -- target/relay.elf import target/relay.revium
cargo run --locked --features desktop --bin revium -- target/relay.revium workbench --calls
```

Select the second call. The first leaf wrote the value it consumes at `0x2010`. Click that address to open the listing, or press **C** for both calls in one expression. **K** returns to Calls. The [R4.11 guide](docs/27-r411.md) also shows how to inspect a partially understood caller.

The [whole-program measurements](docs/26-r410.md#whole-program-results) separate finding a function from understanding it. For example, Revium found all 142 reference starts in one stripped minigzip build. Just five of 32 sampled starts produced source-linked C-like output.

### Follow a conditional value

Which input survives the comparison? Open the first **×3** menu to see the instructions that select the smaller word. Follow the second menu to see how the rotate count reaches the return.

```sh
cargo run --locked --example make_fixture -- target/blend.elf --blend
cargo run --locked --bin revium -- target/blend.elf pseudocode --c-like
cargo run --locked --bin revium -- target/blend.elf import target/blend.revium
cargo run --locked --features desktop --bin revium -- target/blend.revium workbench --c-like
```

The [R4.9 guide](docs/25-r49.md) includes a byte-table example and separate results for the SSA and printed expressions.

### Trace a result across a call

Where did the last addition get its input? Find the multiplication in the helper. Open **×3** and choose `0x2011` to inspect the XOR and its bytes. Select the return at `0x200b` and press **D** to trace its inputs. **C** returns to the C-like view and **P** opens conventional pseudocode.

```sh
cargo run --locked --example make_fixture -- target/leaf.elf --leaf
cargo run --locked --bin revium -- target/leaf.elf pseudocode --c-like
cargo run --locked --bin revium -- target/leaf.elf pseudocode --dependencies 0x200b
cargo run --locked --bin revium -- target/leaf.elf import target/leaf.revium
cargo run --locked --features desktop --bin revium -- target/leaf.revium workbench --c-like
```

The names and types are inferences. Use `pseudocode --ssa` for the original assignments. The [R4.8 measurements](docs/24-r48.md#compiler-results) include unsupported functions and the limits of this projection. The [R4.7 guide](docs/23-r47.md) explains which calls qualify, how to read the signature hint, and why some regions keep explicit branches or stop at local effects.

### Follow a loop

The example multiplies a running value by 37 and adds the remaining count. Start with a count of zero and the first test goes straight to the return. Follow the second input link to the test, then choose **Joined SSA** to inspect the incoming values. Press **F** to browse function candidates.

```sh
cargo run --locked --example make_fixture -- target/countdown.elf --countdown
cargo run --locked --bin revium -- target/countdown.elf functions
cargo run --locked --bin revium -- target/countdown.elf pseudocode
cargo run --locked --bin revium -- target/countdown.elf import target/countdown.revium
cargo run --locked --features desktop --bin revium -- target/countdown.revium workbench --pseudocode
```

Revium shows possible integer inputs under an assumed calling convention. The [R4.6 guide](docs/22-r46.md) explains how to check that assumption, compare compiler outputs and follow a stored word across two branches.

### Follow a calculation

This example adds two equal words or subtracts unequal ones, then applies XOR. Compare the two assignments inside the branches with the single merge in **Joined SSA**. Select an address to see the bytes that support it.

```sh
cargo run --locked --example make_fixture -- target/choice.elf --diamond
cargo run --locked --bin revium -- target/choice.elf pseudocode --ssa
cargo run --locked --bin revium -- target/choice.elf import target/choice.revium
cargo run --locked --features desktop --bin revium -- target/choice.revium workbench --pseudocode
```

Use **P** for pseudocode, **B** for local effects and **G** for the graph. The desktop needs a graphical session with OpenGL support.

### Try the workbench

Generate a second, symbol-rich example, import it once and open its graph. On later runs repeat just the last command.

```sh
cargo run --locked --example make_fixture -- target/preview.elf --preview-elf
cargo run --locked --bin revium -- target/preview.elf import target/preview.revium
cargo run --locked --features desktop --bin revium -- target/preview.revium workbench --graph
```

Select `Preview` and press **X** twice to reach its caller. **G** switches between the graph and listing. The [R2 walkthrough](docs/16-r2.md) repeats the exercise without symbols, explains the unknown branch and shows how to exchange display edits. For a v1 or v2 database, use `revium old.revium upgrade new.revium` to create a verified v3 copy with type history.

### What does a read mean?

Select **u32 40** in the outline and press **B**. The Behavior view links the expression to a specific instruction and the four observed bytes. The unit remains unknown. Use the same project from a terminal to compare the two representations.

```sh
cargo run --locked --bin revium -- target/preview.revium inspect explain
cargo run --locked --bin revium -- target/preview.revium inspect explain --effects
```

Save an `i32` or `u32` interpretation in Evidence. **Reset** clears your choice and retains sourced proposals. The [R3 guide](docs/19-r3-gate.md) covers conflicts, undo, reference tests and limits.

### Which byte lives at `0x400110`?

The sample has a single loadable segment. It occupies 32 bytes in memory, but only 16 of them come from the file.

![The first 16 bytes map from file offset 0x100 to virtual address 0x400100. The next 16 are zero-filled. The segment ends before 0x400120.](docs/assets/load-map.svg)

```sh
cargo run --quiet --locked --bin revium -- target/player.elf map 0x40010f
cargo run --quiet --locked --bin revium -- target/player.elf map 0x400110
cargo run --quiet --locked --bin revium -- target/player.elf map 0x400120
```

```text
VA 0x40010f -> file 0x10f
VA 0x400110 -> zero-fill (no file byte)
VA 0x400120 -> unmapped
```

The distinction matters. Reading file offset `0x110` would take you into unrelated metadata. Revium also reports ambiguous mappings when multiple segments claim the same address.

<details>
<summary><strong>Find a symbol or inspect a stripped example</strong></summary>

The name `draw` occurs in two namespaces. Try the shorter name first, then narrow the query.

```sh
cargo run --quiet --locked --bin revium -- target/player.elf symbols draw
cargo run --quiet --locked --bin revium -- target/player.elf symbols ui::draw
```

The second fixture has no symbol table. A listing still works at a known instruction boundary and includes the file offset and bytes for each row.

```sh
cargo run --locked --example make_fixture -- target/arithmetic.elf --stripped
cargo run --quiet --locked --bin revium -- target/arithmetic.elf listing 0x2000
```

</details>

## A project you can replay

Import the sample once. The remaining commands use the copy inside the project and work even if the input moves.

```sh
cargo run --quiet --locked --bin revium -- target/player.elf import target/player.revium
cargo run --quiet --locked --bin revium -- target/player.revium show
cargo run --quiet --locked --bin revium -- target/player.revium inspect symbols draw
cargo run --quiet --locked --bin revium -- target/player.revium verify
cargo run --quiet --locked --bin revium -- target/player.revium replay
```

**Verify** checks stored bytes, references, and recorded identities. **Replay** recomputes the load map and compares its identity with the saved snapshot. Notes attach to a specific snapshot, so a new import cannot silently inherit an old observation.

The [project guide](docs/15-r1.md) covers notes, historical views, verified backups, recovery, and limits. Run `cargo run --bin revium -- --help` for the complete command list.

## Review a view before sharing it

The optional `extensions` feature uses Rust 1.97 or later. Tests used 1.99. Run these commands on the preview project from [Try the workbench](#try-the-workbench). Choose a fresh output path. The two providers classify function origins and field reads.

```sh
cargo build --locked --features desktop,extensions
target/debug/revium target/preview.revium prepare target/preview.view --provider sdk/origins.json --provider sdk/fields.json
target/debug/revium target/preview.view preview --desktop
```

![Local review shows provider proposals and their source records alongside the approved projection digest.](docs/assets/r4-review.png)

Add `--c-like` to `prepare` to share the simplified pseudocode. Review the new file and grant its own digest. Select a proposal to follow its source. The window is local. Filters affect the display only. Inspect every row before granting access. The [R4 walkthrough](docs/20-r4.md) explains how to launch the stdio server, query the same view in the CLI and reproduce the two client checks. See the [SDK](sdk/README.md) to write a provider. Omit both `--provider` flags to produce a native-only view.

## Inside the workspace

| Crate | Responsibility |
| --- | --- |
| [revium-core](crates/revium-core) | File offsets, virtual addresses, checked ranges, and ambiguity |
| [revium-analysis](crates/revium-analysis) | ELF and PE projections, symbols, strings, listings, references, SSA and source-linked pseudocode |
| [revium-project](crates/revium-project) | Snapshot identity, transactional imports, annotations, and recovery |
| [revium-view](crates/revium-view) | Pinned records, source citations, grant checks and bounded queries |
| [revium-cli](crates/revium-cli) | CLI, native workbench, MCP adapter and supervised analysis and component workers |

## Where Revium is heading

| Milestone | Scope |
| --- | --- |
| **R1 · Available for development** | Offline inspection, persistent projects, and replay. The test suite covers Windows x86-64 and Ubuntu x86-64 under WSL2. macOS arm64 is unverified. |
| **R2 · Local development** | Bounded candidates, references, blocks, PE32+ input, edit history and the [desktop prototype](docs/16-r2.md) |
| **R2.5 · Local development** | [Graph indexes and viewport rendering](docs/17-r25.md) |
| **R3 · Local development** | [Verified arithmetic subset](docs/19-r3-gate.md), cross-block joins, pseudocode and reversible type choices |
| **R4 · Development** | [Local MCP and components](docs/20-r4.md). External developer trial remains open |
| **R4.5 · Local development** | [Function discovery, loop values and stack reads](docs/21-r45.md) across CLI, desktop and prepared views |
| **R4.6 · Local development** | [Multi-block loops, stack values across branches, PE exports and input hints](docs/22-r46.md) |
| **R4.7 · Local development** | [Direct leaf calls, nested loops, switch recognition, field hints and data flow](docs/23-r47.md) |
| **R4.8 · Development** | [Linked C-like pseudocode, verified report reuse and compiler comparisons](docs/24-r48.md) |
| **R4.9 · Development** | [Unsigned predicates, rotates, guarded arithmetic, static tables and independent compiler checks](docs/25-r49.md) |
| **R4.10 · Development** | [Stripped ELF navigation, narrow loads, guarded loops and block coverage](docs/26-r410.md) |
| **R4.11 · Development** | [Local function traversal, direct call chains and register evidence](docs/27-r411.md) |
| **R4.12 · Development** | [Register widths, indexed tables, field copies and memory evidence](docs/28-r412.md) |
| **R4.13 · Development** | [Signed comparisons, early returns, loops and variable navigation](docs/29-r413.md) |
| **R4.14 · Development** | [Stack frames, register saves and calling conventions](docs/30-r414.md) |
| **R4.15 · Development** | [64-bit arithmetic, memory operations and symbolic addresses](docs/31-r415.md) |
| **R4.15.1–3 · Research** | [Engine review, SLEIGH trials and memory evidence](docs/33-pre-r416.md) · [Open-source survey](docs/32-open-source-reuse.md) |
| **R4.15.4 · Development** | [Memory updates, comparison reads and field copy destinations](docs/34-r4154.md) |
| **R4.15.5 · Development** | [Follow register copies, branch joins and analysis stops](docs/35-r4155.md) |
| **R4.15.6 · Research** | [Evaluate SLEIGH semantics outside the product (deferred)](docs/36-r4156.md) |
| **R4.16 · Development** | [Structure, array, pointer and signature recovery with reversible decisions](docs/37-r416.md) |
| **R4.17 · Development** | [Interprocedural call summaries, provenance, and layered pure-Rust LLIL](docs/38-r417.md) |
| **R4.18 · Development** | [Decompiler optimization, SESE structuring, analyst overlays, and LLIL/summary bridge](docs/39-r418.md) |
| **R4.18.1 · Development** | [Paged function discovery beyond 512 candidates, interval containment, budgeted expansion, and cancellation](docs/40-r4181.md) |
| **R4.18.2 · Development** | [ELF/PE imports, relocations, symbol provenance, identity-checked DWARF/PDB twins, and bidirectional xrefs](docs/41-r4182.md) |
| **R4.18.3 · Published** | [Bounded input, chunked projects and validated cache](docs/43-r4183.md) |
| **R4.18.4 · In progress** | [Full reference sweep, diagnostics and regression checks](docs/44-r4184.md) |
| **R4.18.5–R4.18.11 · Planned** | [Function boundaries, iterative analysis research, instruction semantics, DecBench baseline, control flow, data, readability, batch analysis, desktop and isolation](ROADMAP.md#foundation-work) |
| **R4.19 · Planned** | [Validation on unseen programs and R5 readiness review](ROADMAP.md#r419--real-world-validation) |
| **R5 · Planned** | Packaged preview and host acceptance |
| **R5.5 · Planned** | [Competitive benchmarking](ROADMAP.md#r55--competitive-benchmarking) of verified MCP-only task success alongside analysis quality, desktop usability and resource use |
| **R6–R7 · Longer term** | Additional architectures, wider semantic coverage, stable project formats, and a maintained SDK |

[Version comparison](docs/12-comparison.md) has its own track. One program will always be enough to start an analysis.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked --all-targets
cargo test --workspace --locked --all-targets --features desktop
cargo test --workspace --locked --all-targets --all-features
```

The suite includes a deliberate interruption during a database write. It checks whether the previous snapshot and its notes survive, then compares the retry with a clean import. See the [acceptance cases](docs/09-review-cases.md) and [evaluation method](docs/07-evaluation.md).

For feedback, [open an issue](https://github.com/sametozbalkan/revium/issues) with your OS, Rust version, reproducible steps, expected result, and actual output. Prefer a synthetic example. Keep private binaries, project files, and credentials out of public reports.

<details>
<summary><strong>More design and research notes</strong></summary>

- [Product strategy](docs/01-strategy.md) and [competitive source review](docs/10-source-review.md)
- [User needs](docs/11-user-needs.md) and [initial task design](docs/13-r0.md)
- [Security boundaries](docs/06-security.md) and [reader limits](docs/14-reader.md)
- [Stewardship](docs/08-stewardship.md) and [current project state](STATE.md)

</details>

## License

Revium is licensed under the [Apache License, Version 2.0](LICENSE). Third-party components retain their own licenses. See [project stewardship](docs/08-stewardship.md).
