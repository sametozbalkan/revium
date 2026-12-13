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
  <a href="docs/15-r1.md">Test results</a>
</p>

Revium is growing into a general-purpose platform for understanding compiled software. **Today it is an offline CLI for little-endian x86-64 ELF files.** It reads the input without executing it and can store the original bytes, a load map, and your notes in a portable SQLite project.

The current build runs without a separate analysis suite, an account, or a model provider. The desktop workbench, decompiler, plugin SDK, and MCP server are on the [roadmap](ROADMAP.md).

> [!IMPORTANT]
> Use trusted local files you own or have permission to study. The reader runs in a separate process with time and I/O limits, but has no OS sandbox. Projects and backups contain the **entire input file**.

## Quick start

You need stable Rust with Cargo and a C toolchain for bundled SQLite. The [R1 checks](docs/15-r1.md) ran on Windows 11 with MSVC and on Ubuntu under WSL2. Cargo may need network access to fetch dependencies on the first build.

```sh
git clone --branch prod https://github.com/sametozbalkan/revium.git
cd revium
cargo build --locked --workspace
cargo run --locked --example make_fixture -- target/player.elf
cargo run --locked --bin revium -- target/player.elf info
```

The example creates a 728-byte data fixture. It refuses to overwrite an existing file, so skip the generation step when repeating the walkthrough.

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

## Inside the workspace

| Crate | Responsibility |
| --- | --- |
| [revium-core](crates/revium-core) | File offsets, virtual addresses, checked ranges, and ambiguity |
| [revium-analysis](crates/revium-analysis) | ELF metadata, symbols, ASCII candidates, and bounded linear disassembly |
| [revium-project](crates/revium-project) | Snapshot identity, transactional imports, annotations, and recovery |
| [revium-cli](crates/revium-cli) | Commands, reader subprocess, output, and resource limits |

## Where Revium is heading

| Milestone | Scope |
| --- | --- |
| **R1 · Available for development** | Offline inspection, persistent projects, and replay. The test suite covers Windows x86-64 and Ubuntu x86-64 under WSL2. macOS arm64 is unverified. |
| **R2 · Next** | Function discovery, cross-references, control-flow graphs, PE32+ input, and the first [desktop workbench](docs/02-workbench.md) |
| **R3–R5 · Planned** | [Native semantics and decompilation](docs/04-analysis.md), [plugins and MCP](docs/05-extensions.md), and a packaged preview |
| **R6–R7 · Longer term** | Additional architectures, wider semantic coverage, stable project formats, and a maintained SDK |

[Version comparison](docs/12-comparison.md) has its own track. One program will always be enough to start an analysis.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked --all-targets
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
