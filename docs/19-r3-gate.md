# R3 · Follow a value through a branch

**14 December 2026 · local development branch `r3`.** [E3](07-evaluation.md) passed for the [P07 and P08](09-review-cases.md) examples below. The engine follows 32-bit calculations through a small closed region and links each displayed step to bytes. The evidence covers owned fixtures on two development hosts. Broader compiler coverage, packaged host support and user evaluation remain open.

The acyclic and memory limits below describe R3. [R4.5](21-r45.md) adds a restricted loop and tracked stack words.

## Read the same calculation three ways

Use fresh names for the generated files. Run from the repository root. The CLI and desktop share the analysis report. Neither executes the input.

```sh
cargo run --locked --example make_fixture -- target/branch.elf --diamond
cargo run --locked --bin revium -- target/branch.elf pseudocode
cargo run --locked --bin revium -- target/branch.elf pseudocode --ssa
cargo run --locked --bin revium -- target/branch.elf explain --json
cargo run --locked --bin revium -- target/branch.elf import target/branch.revium
cargo run --locked --bin revium -- target/branch.revium inspect pseudocode
cargo run --locked --features desktop --bin revium -- target/branch.revium workbench --pseudocode
```

Use `--diamond-pe` in place of `--diamond` with a fresh path to repeat the example in PE32+. For raw queries, `--start VA` selects a root other than the entry point.

![Two branches assign the same output variable. Each address leads back to the instruction and its bytes.](assets/r3-pseudocode.png)

1. Press **P** for Pseudocode. In the ELF example the comparison at `0x2002` decides whether to add or subtract. Both paths feed XOR at `0x200c`.
2. Select **Joined SSA**. The merge function, written as `phi`, picks the value from the predecessor that reached the join. Its two links point to the incoming paths. Select an address to inspect its evidence.
3. Press **B** to compare local SSA with register effects. These inputs start fresh at each block. Press **G** to inspect the edges. A partial result offers **Local effects** and **Listing**.
4. In a terminal, `explain --effects` prints local register operations. The JSON form includes the graph, local traces and either a checked program or the reason propagation stopped.

## P07 · Keep the evidence when interpretations disagree

Generate an example with a four-byte field. These commands assume a fresh v3 project. Replace `SNAPSHOT` with the ID from `show`. The numbers following it are the expected edit revisions.

```sh
cargo run --locked --example make_fixture -- target/field.elf --preview-elf
cargo run --locked --bin revium -- target/field.elf import target/field.revium
cargo run --locked --bin revium -- target/field.revium show
cargo run --locked --bin revium -- target/field.revium edit SNAPSHOT 0 0x400108 propose "SDK notes" i32
cargo run --locked --bin revium -- target/field.revium edit SNAPSHOT 1 0x400108 choose u32
cargo run --locked --bin revium -- target/field.revium inspect explain --json
cargo run --locked --bin revium -- target/field.revium show
cargo run --locked --features desktop --bin revium -- target/field.revium workbench --explain
```

Select **u32 LE 40**. The instruction reads a little-endian word. The file contains `28 00 00 00` at offset `0x108` in ELF and `0x408` in PE. Signedness, unit and runtime value remain unknown. The example source label “SDK notes” is synthetic.

![Evidence shows the four bytes, the inferred width, a human choice and a conflicting sourced proposal.](assets/r3-types.png)

**Reset** removes the current human choice and keeps the proposal. **Ctrl+Z** undoes the most recent active human edit. CLI equivalents use `edit SNAPSHOT REV VA reset-type` and `edit SNAPSHOT REV VA undo`. Check the latest revision before each edit.

The [integration test](../crates/revium-cli/tests/project.rs) exports a proposal from a separate copy, imports it with `apply`, adds a conflicting choice and recomputes the analysis. The report matches the pre-edit JSON. Both claims survive and undo leaves the external proposal visible. This exercises the [provenance case](11-user-needs.md). A source label records attribution without authenticating its author.

New databases use v3. Older snapshots remain readable. v2 retains ordinary display edits. Run `revium old.revium upgrade new.revium` to create a verified v3 copy before recording type claims. The source stays intact. Histories containing type edits use `revium.edits/2`. Others retain `revium.edits/1`. [Project tests](../crates/revium-project/src/tests.rs) cover upgrade, backup, revision checks and history preservation.

## What the engine can assert

- The [frontend](../crates/revium-analysis/src/semantics/mod.rs) extends the [local baseline](18-r3.md) with 32-bit register equality and direct equality or inequality branches. A branch needs a known comparison in the same block. Arithmetic invalidates that flag. At the root only, an ENDBR64 marker keeps its span in the integer projection.
- [Cross-block SSA](../crates/revium-analysis/src/semantics/flow.rs) requires one candidate, at most 128 blocks and 512 decoded instructions, resolved direct control edges and no cycles. It checks edge kinds, dominance, definitions and the final value from every predecessor. Values are 32-bit words, booleans or 64-bit addresses. Word arithmetic wraps. A merge preserves the known width, including when one path leaves an input unchanged.
- The [renderer](../crates/revium-analysis/src/semantics/flow/presentation.rs) folds a four-block conditional with two arms and a shared return block. Other accepted shapes retain explicit edges and merges. An exit comment reports the known register projection. It implies no calling convention or function signature.
- Calls, stores, indirect control flow, ambiguous code and unsupported effects constrain analysis. A local barrier keeps prior steps and counts skipped instructions. A failed region keeps the listing and local traces. No general loop recovery, alias model, full flags, stack semantics or whole-program decompiler is claimed.
- The desktop checks the worker's instruction and data spans against the saved bytes, verifies the instruction partition and compares the derived program with the local traces. The worker remains subject to the [R2 limits](16-r2.md). Run only on trusted, authorized inputs.

## P08 · Fixed coverage and agreement

Counts use decoded instructions as the denominator. The numerator includes modeled control steps and entry markers. Barriers and skipped instructions stay in the denominator. The table measures the selected regions only.

| Owned region | Modeled / decoded | Evidence |
| --- | ---: | --- |
| A1 sum | 3 / 3 | 65,801 input pairs at the local baseline |
| Preview ELF and PE | 4 / 7 each | Four-byte observation. Three unknown effects in each |
| Addition, opaque operation, addition, return | 1 / 4 | One barrier, two skipped |
| Wide graph | 1 / 2,047 | Local return only. Cross-block budget exceeded |
| Two-arm calculation, ELF and PE | 8 / 8 each | Four blocks, one merge. 66,244 pairs per format per stage |
| C word control, both optimization levels | 5 / 5 each | Includes the root marker |
| Rust word control, both optimization levels | 4 / 4 each | Same instruction sequence at both levels |

The [arithmetic tests](../crates/revium-analysis/src/semantics/flow/tests.rs) use a wider signed calculation reduced modulo 2³². For equal words, add them. Otherwise subtract the second from the first. XOR the result with the second. The schedule combines 65,536 ordered byte pairs, 196 boundary pairs and 512 deterministic generated pairs. Counts include repeated inputs. Register effects, local SSA, joined SSA and the structured plan used for display each agreed with the reference on both formats. The test evaluates the plan directly. It does not compile or run the printed pseudocode.

Negative controls cover missing or swapped merge inputs, stale definitions, uses from a sibling, overwritten flags, cycles, partial writes and damaged source evidence. The compiler controls use the separate expression `(a - b) XOR b`. For each captured instruction sequence, local effects, local SSA and joined SSA agreed on 66,049 pairs drawn from 0 through 255 and the maximum unsigned word. These checks found no mismatches in the declared sample. Full input-space equivalence remains unproven.

## Reproduce the compiler controls

The owned [C](../crates/revium-analysis/tests/support/word.c) and [Rust](../crates/revium-analysis/tests/support/word.rs) sources produced shared objects on Ubuntu using GCC 15.2 and rustc 1.93.1. Use a fresh output directory. Compiler and linker changes may move the symbol or change the emitted instructions.

```sh
src=crates/revium-analysis/tests/support
dest=target/r3-controls
mkdir -p "$dest"
for lev in 1 2
do
  cc -O"$lev" -g -Wall -Werror -fPIC -shared "$src/word.c" -o "$dest/c$lev.so"
  rustc --edition 2024 --crate-type lib --emit=obj -C opt-level="$lev" -C debuginfo=1 -C relocation-model=pic "$src/word.rs" -o "$dest/r$lev.o"
  cc -shared "$dest/r$lev.o" -o "$dest/r$lev.so"
  for lang in r c
  do
    f="$dest/$lang$lev"
    strip --strip-all -o "$f-s.so" "$f.so"
    nm -D "$f.so" | grep preview_mix
    va=$(nm -D "$f.so" | awk '/preview_mix/ {print "0x" $1}')
    for file in "$f.so" "$f-s.so"
    do
      cargo run --locked --bin revium -- "$file" pseudocode --start "$va"
      cargo run --locked --bin revium -- "$file" explain --start "$va" --json > "$file.json"
    done
  done
done
sha256sum "$dest"/*.so
```

The first C run stopped at the entry marker. After modeling the marker explicitly, both host CLIs agreed on pseudocode and full JSON for each file. For each original and stripped pair the listing lines, traces and flow matched. Dynamic exports can survive stripping. These runs used explicit start addresses. The eight paths had six distinct SHA-256 digests.

| Build | Start | Original SHA-256 | Stripped SHA-256 |
| --- | --- | --- | --- |
| C O1 | `0x10f9` | `2183798765abfbd013c1756fff1db59dd5b7bc6c53c748c44c4c4d9fae166e1c` | `f9566c068332ce9f24358d7322c7f92c9ddda218ede16278bd57fd201982e3a9` |
| C O2 | `0x1100` | `772ce2927b6460e84eeb06d9112839a6b34c5e8628de6994cba2b8ad3aa1b435` | `a2ba46d7947c7c5c45d828099c6eee43f2cbd291fdf4ea323fe3bfd8380a7147` |
| Rust O1 and O2 | `0x1100` | `ee6c15aaa74940b93cc014afcaf75b511a3f9b1d5f768f21181814d5d184cd93` | `6a751aa97c0f20af3c7c6559890ea61062f1c5944460e35f99b0e36d7552670f` |

## Verification record

Windows 11 x86-64 and Ubuntu 26.04 x86-64 under WSL2 each passed 72 desktop debug and 69 CLI release tests. Both produced native frames. WSLg reported EGL and Mesa driver errors, so acceleration remains unverified. The two example projects produced matching `show`, `verify`, `replay` and `inspect explain --json` output across hosts. Apple Silicon testing remains deferred by the user.

Windows also passed formatting, both Clippy configurations and the desktop build. Use the following checks from the workspace root.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo clippy --workspace --locked --all-targets --features desktop -- -D warnings
cargo test --workspace --locked --all-targets --features desktop
cargo test --workspace --locked --all-targets --release
cargo build --workspace --locked --features desktop
```

Ember contributed reference calculations and journal test cases. Neon reviewed failure cases for control flow and source evidence. The integrator adapted the tests and checked the binaries, projects and desktop frames. User studies, competitor comparisons and the broader performance targets in the evaluation protocol remain open.
