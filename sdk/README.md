# Revium provider SDK 0.1

A provider is a local WebAssembly component. Supply UTF-8 component WAT or compiled component bytes. The host creates a fresh instance with no imports. The sole required export is `classify: func(rows: list<u32>) -> list<u32>`. Return one tag per input in order. The host owns all names, IDs, citations and text. It binds each nonzero tag to the record at the same position. Zero means abstain. No IDs, paths, strings, original bytes or ambient services cross the boundary.

Each invocation covers at most 4,096 rows. Provide one fixed 64 KiB memory page, bounded scratch space for the canonical ABI and no start-time side effects. For a hand-written component, lower the input as a byte address and element count. Lift the result from a pointer to two little-endian i32 values holding the address and element count. The host makes one call, then drops the instance. Empty lists are valid. Return zero for unknown inputs.

| Input capability | Class | Output tag | Meaning |
| --- | ---: | ---: | --- |
| origins | 1 | 11 | symbol-backed candidate |
| origins | 2 | 12 | inferred candidate |
| fields | 3 | 21 | observed four-byte read |
| fields | 4 | 22 | unresolved read |

For a WAT implementation, the **exported core** function takes exactly two i32 parameters (input byte address, element count) and returns one i32 address of a descriptor. Reserve bytes 0 through 7 for this result. Store the output data address at 0 and the count at 4. Return 0. Provide a four-parameter canonical realloc returning a four-byte aligned input address at or above 16. The single input allocation and in-place mapping fit on one page. In the component lift use nested references such as `(memory (core memory $i "memory"))` and `(realloc (core func $i "alloc"))`.

A provider receives only one capability. For example, a fields provider given [3, 4, 3] should return [21, 22, 21]. An unsupported tag or length rejects the whole result. No other class may produce a nonzero tag.

## Build and test a provider

Use Rust 1.99 for the tested host build. Run from the repository root. The [WIT world](provider.wit) generates the host bindings at build time. The [origins component](origins.wat) is the template. A second [field component](fields.wat) exercises the same interface with different authority.

```sh
cargo build --locked --features extensions
target/debug/revium sdk/origins.json provider-test sdk/origins.batch.json
target/debug/revium sdk/fields.json provider-test sdk/fields.batch.json
cargo test --locked -p revium-cli --features extensions --test extensions
```

The expected arrays are `[11,12,11]` and `[21,22,21]`. The CLI uses the same loader, worker and validator for the harness and application.

1. Pick a fresh name and copy [the manifest template](origins.json). Keep the JSON manifest and component together with the same basename. The host tries `.wasm` first and tries `.wat` only if the binary is absent. Use ordinary local files. The manifest cannot supply a path.
2. Choose a unique lowercase ID of 1–48 ASCII letters, digits, dots or hyphens. State the license. Use version `0.1.0`, world `revium:analysis/provider@0.1.0`, one capability, `deterministic: true` and a row limit from 1 to 4096. This version has no optional imports.
3. Hash the exact component file and set `sha256` to its lowercase hex digest. In PowerShell use `(Get-FileHash sdk/origins.wat).Hash.ToLowerInvariant()`. On Linux use `sha256sum sdk/origins.wat`. Line endings matter. Review both files before use.
4. Try an empty list, a mixed list, the maximum size and an out-of-capability class. The last call must fail before guest execution. The [negative suite](../crates/revium-cli/tests/extensions.rs) also rejects invalid tags, wrong result counts, imports, excess memory, traps and unbounded loops.
5. Pass the manifest to `prepare --provider` as described in the [R4 guide](../docs/20-r4.md). Each accepted proposal cites a native record. The host counts matching labels per producer. Omit the manifest on the next preparation to disable it. Existing prepared files remain unchanged.

For [R4.8](../docs/24-r48.md), add `--c-like` to `prepare` to change the native pseudocode in the reviewed projection. The component contract stays at 0.1. Review the new digest before use. Both example clients request seven listing rows per page and compare all pages with the local view.

## External author trial

An independent contributor should start from this document, [the world](provider.wit) and the origins template, without reading the field implementation. Build a fields provider under a fresh ID. Run the harness and project example. Report the host, compiler, time to first correct result, unclear steps, outputs and a failing boundary case. Share only owned synthetic data. A maintainer should repeat the check and record any unassisted fixes or assistance needed before closing E4.
