# Pre-R4.16 feasibility controls

Research only. Keep upstream sources and build products outside the product tree. Compare Wazabin core and the Icicle SLEIGH crates against the same definitions from the [reuse survey](../../docs/32-open-source-reuse.md#instruction-semantics). Use x86-64 mode, 64-bit addresses, default 32-bit operands and a fresh context per row. Do not execute any sample.

Expect fixed lengths and the indicated operations for register copy, integer add, subtract, comparison, a fixed-offset load and store, indexed address calculation and a signed displacement. Check operand direction and widths. Record decode, display and nonempty p-code separately. Include a lone instruction prefix as an incomplete control. Reject any claimed instruction longer than the supplied input. Repeat offline with reversed case order.

These controls concern API feasibility. No p-code interpreter, decompiler benchmark or product integration is implied. Stop short of adoption if data provenance, semantic equivalence, resource limits or host coverage remain open.

## Reproduce outside Revium

Use Git with HTTPS and Rust 1.99.0. In an empty research directory outside this repository, copy [trial.rs](trial.rs), [Cargo.toml.in](Cargo.toml.in) as `Cargo.toml`, and [Cargo.lock.in](Cargo.lock.in) as `Cargo.lock`. The templates keep the experiment out of the product workspace. Obtain these four separate checkouts, with automatic line-ending conversion disabled. Use the recorded revisions rather than branch heads.

| Directory | Repository revision | Purpose |
|---|---|---|
| `waz` | [wazabin/sleigh](https://github.com/wazabin/sleigh/tree/ad1a84a932bf2fb32053be3c60a119077fe0d02e) | Core only |
| `ic` | [icicle-emu/icicle-emu](https://github.com/icicle-emu/icicle-emu/tree/ee87d6c09ea525b8fb3a18d1524dc0604bbe243a) | SLEIGH compiler and runtime without the emulator |
| `spec` | [Garfield1002/open_sleigh](https://github.com/Garfield1002/open_sleigh/tree/d8ae24cb1cb0d1b185424870ef74b1c88efc99b0) | Wazabin's submodule revision, checked out as a sibling |
| `ig` | [icicle-emu/ghidra](https://github.com/icicle-emu/ghidra/tree/50230050fa58bd40d5a96cab9c167fc55bc92a76) | The [Icicle build pin](https://github.com/icicle-emu/icicle-emu/blob/ee87d6c09ea525b8fb3a18d1524dc0604bbe243a/Dockerfile#L3-L4). A sparse checkout of `Ghidra/Processors/x86/data/languages` suffices |

Confirm each HEAD with `git rev-parse HEAD` and check for local changes. The x86 tree IDs from `git -C spec rev-parse HEAD:src/x86` and `git -C ig rev-parse HEAD:Ghidra/Processors/x86/data/languages` were `b12809716530edd0a6593a00c10e1fa22a05280d` and `b3682c90b75b736843db32799969a9b2321f9ff4`. Review the licenses and notices in each source tree. The trial distributes no upstream source, definitions or generated tables.

Fetch the locked registry packages once. In the research directory run the following commands individually. The last two currently return **2** after printing the Wazabin rows because the Icicle compiler rejects the first definition set. Inspect the diagnostic before interpreting that status.

```sh
cargo fetch --locked
cargo build --release --offline --locked
cargo run --release --offline --locked -- --icicle-spec
cargo run --release --offline --locked -- --icicle-spec --reverse
cargo run --release --offline --locked
cargo run --release --offline --locked -- --reverse
```

Compare stdout by candidate and case with [Icicle definitions](icicle-forward.txt) and [Wazabin definitions](stock-forward.txt). Rows contain the candidate, case, decoded length, assembly text or diagnostic, and emitted operation count. A length mismatch is rejected before display or lift. An error or empty emission cannot earn credit. A zero process exit only means both compilers returned. Check the rows individually.

For the eight full inputs, expect a 64-bit RBX to RAX copy, a 32-bit EAX plus EBX, a 64-bit RAX minus RBX, a comparison of EAX with EBX, an eight-byte load from RDI+8, a four-byte EAX store to RDI+4, address calculation RDI+8×RSI+24 and a four-byte load from RDI−4. Lengths in order are 3, 2, 3, 2, 4, 3, 5 and 3 bytes. The single byte 0x48 is incomplete. Decimal and hexadecimal displays can agree. P-code counts are diagnostics and carry no correctness score.

The [review findings](../../docs/33-pre-r416.md#r4152--processor-descriptions) separate the two definition sets, the contrary case and the remaining evidence needed.
