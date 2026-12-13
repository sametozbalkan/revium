# R1 · First reader increment

**Historical baseline · first development build.** This describes the initial reader before project storage and process separation. See [R1 closeout](15-r1.md) for current behavior. See the [R0 baseline](13-r0.md) for the independent expectations and [README](../README.md) for the local example.

## Scope

- `revium-core` distinguishes file offsets, link-time virtual addresses and file-backed versus virtual-only data. Overlapping matches are ambiguous. Arithmetic is checked at mapping construction.
- `revium-analysis` reads little-endian ELF64 x86-64 executable or shared images with load segments. SHA-256 identifies exact bytes. A digest alone is not a project revision or analysis manifest.
- `revium-cli` reads a regular file through one handle, checks length and modification metadata, and runs one query. These checks do not provide filesystem isolation or a guarantee against concurrent writes. Reopen on another invocation.
- The CLI accepts `info`, `map`, `map ... --from-file`, `symbols`, `strings` and `listing`. Use `--help` on each command. Numeric coordinates are decimal or 0x-prefixed hexadecimal. String runs refer to file bytes, including metadata. Symbol search uses raw names and simple double-colon leaf matching. It has no demangler. A listing assumes the starting instruction boundary and never implies function recovery.

Input is limited to 64 MiB and 1,024 program headers. Symbol lookup supports section-backed objects and functions, visits up to 100,000 entries, caps names at 4,096 bytes and rejects more than 256 matches. ASCII runs are previewed with limits. Linear decoding is capped at 64 instructions and stops at a mapping boundary. Diagnostics reject unsupported or incomplete queries. No ELF file is launched.

## Observed evidence

Host was Windows 11 Pro x86-64, Rust and Cargo 1.99.0 MSVC. The test-only A0 generator produced 728 bytes with SHA-256 `333af69abf0bf1409072eddc235667eccd1ed79a8dcedbdf5b457a5587ffdd23`. PowerShell Get-FileHash independently agreed. GNU readelf 2.47.20260726 confirmed one read-only load segment and two defined objects.

| Check | Observed |
|---|---|
| P01 release CLI | 0x400100 → file 0x100 and 0x40010f → file 0x10f. 0x400110 and 0x40011f → zero-fill. 0x400120 and reverse file lookup 0x111 → unmapped |
| P02 subset | draw returned both player::draw and ui::draw. The qualified query returned one. Missing section tables left byte navigation usable in a synthetic variant |
| Negative controls | CLI rejected Markdown and a listing on the read-only data segment. Automated tests covered truncation, invalid extents, overlap and incomplete instruction bytes |
| Toolchain | 15 automated tests passed. Formatting, Clippy with warnings denied and the optimized build passed using local dependencies |

```text
cargo fmt --all -- --check
cargo test --workspace --all-targets --offline --locked
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
cargo build --workspace --release --offline --locked
readelf -l -s target/player.elf
```

## Dependency record and remaining gates

Cargo metadata identifies object 0.41.0, sha2 0.10.9, clap 4.6.9 and anyhow 1.0.104 as MIT or Apache-2.0, and iced-x86 1.22.0 as MIT. Cargo.lock pins resolved packages. These are package declarations only. Redistribution requires separate review of dependencies, notices and project licensing.

At this first checkpoint the reader ran in-process on trusted fixtures. Persistence, recovery and cross-host evidence followed in the [R1 record](15-r1.md). The OS sandbox remains future work.
