# R4.15.5 · Base identity controls

**22 December 2026, before implementation.** The [previous study](../r4154/README.md) identified decoded operands but did not establish whether a register still holds an entry value. Analysts need the contributing moves or the reason the chain stopped, including in a saved project.

## Source review and decision

* Ghidra at [f1a091f, copy](https://github.com/NationalSecurityAgency/ghidra/blob/f1a091f8f06510be8fd8c8173d24d64bdb7e7463/Ghidra/Features/Decompiler/src/decompile/cpp/typeop.cc#L383-L395) and [multi-input propagation](https://github.com/NationalSecurityAgency/ghidra/blob/f1a091f8f06510be8fd8c8173d24d64bdb7e7463/Ghidra/Features/Decompiler/src/decompile/cpp/typeop.cc#L1949-L1963) separates operations. Type propagation can accept a proposed type where proving equality of all incoming register origins needs a stricter rule. Use the distinction. A port of its Apache-2.0 C++ code would require its own IR conventions and maintenance.
* Reuse the locked MIT iced-x86 1.22.0 [register families](https://github.com/icedland/iced/blob/cae65b1e90451f22c65f580d4acc752c8a486754/src/rust/iced-x86/src/register.rs#L550) and [reads and writes](https://github.com/icedland/iced/blob/cae65b1e90451f22c65f580d4acc752c8a486754/src/rust/iced-x86/src/info/mod.rs#L333-L386). Inspect actual destination width as well. A 32-bit destination clears upper bits. Access metadata alone cannot prove identity across branches or disjoint runtime objects.
* Keep the existing egui [wrapping layout](https://github.com/emilk/egui/blob/44cdd653e2317d300fb8a6c9c36b03f23991e803/crates/egui/src/ui.rs#L2686) and source navigation. Check small panels. An address link can wrap independently of its label.
* Implement a separate bounded forward analysis on the existing graph. Keep local observations, the SSA proof and saved data intact. No new dependency, copied source, generated definitions, attribution change or network requirement. Remove the derived view to revert. Cycles, incomplete ownership, unresolved aliases and unmodeled transfers must fail conservatively. Revisit loop precision only with specific controls.

## Acceptance

* Add a top-level `base_flow` map in memory JSON, keyed by decimal site, with one entry per access. Fields are `status` (Modeled, Deferred, Opaque or Skipped), `origin` (lowercase entry register or null), `copies` (sorted contributing instruction addresses), `stop` (first blocking reason or null) and `stop_site` (address or null). Report a stopped result or an origin, never both. Use the pre-instruction state. Show the same evidence in text and desktop, without promoting a value, pointer, field or verified effect.
* Test straight and chained 64-bit copies, compatible diamonds and differing inputs on ELF and PE. Check partial and full overwrites, ambiguous writes, calls, loops, skipped and deferred cases. Keep a move's value when the original register is subsequently overwritten. Require the first blocker to survive a later write.
* Verify file, project, fresh and cached region answers on matching and conflicting paths. Preserve source links and clear stale results on switching. Replay the 64 original roots with the frozen R4.15.4 CLI and candidate. Keep previous JSON, explanations, source-linked outputs, stop counts, both compiler collections and 64-bit checks stable. Report new evidence separately. An unchanged binary as candidate must fail.

## Loop decision before the second experiment

On 22 December the first acyclic pass stopped at 860 of 1,418 rows due to cycles or unavailable paths. A cycle alone can hide an unchanged register. Review of the [Rust compiler dataflow guide](https://rustc-dev-guide.rust-lang.org/mir/dataflow.html) and Revium's [existing frame worklist](../../crates/revium-analysis/src/semantics/frames.rs) at `ac9f513` supports revisiting blocks until incoming facts stabilize. Keep this local and bounded. Using compiler internals would tie offline builds to a compiler revision. No source is copied. Require a preserved register on an unchanged back edge, revoke a provisional origin on a late clobber or alias, and discard provisional answers if the work limit is reached. Retain explicit reasons for all stops.

## Reproduce the comparison

Run from the root on Linux. Use the [original program images](../r410/README.md), Python with assertions enabled and two separate, immutable default release CLI binaries built with `cargo build --release --locked -p revium-cli`. Set `BASE` to the R4.15.4 executable and `CANDIDATE` to the new one. The [record](results.json) includes both hashes. Use fresh output paths.

```sh
set -eu
mkdir -p target/r4155
python3 -B evaluation/r4155/compare.py "$BASE" "$CANDIDATE" > target/r4155/paired.json
cmp evaluation/r4155/results.json target/r4155/paired.json
```

The [checker](compare.py) pins the frozen Linux binary and inputs. Rebuilding in another environment may produce different hashes. It rejects the baseline as its own candidate. It compares local and expanded explanations, all three pseudocode projections and every previous Memory field. It checks the new printed lines against JSON and independently counts the local statuses from trace steps. Additional byte checks for the three copied origins were added after inspection and replayed against both binaries. They are regression checks on known examples.

For the compiler and program regressions, repeat the [previous regression checks](../r4154/README.md#regression-checks) with the same prepared fixtures. Replace `base4154` and `final4154` with fresh `base4155` and `final4155` labels and change the output directory `target/r4154` to `target/r4155`. Keep the R4.12 and R4.15 readers unchanged. Do not rerun the old R4.15.4 memory comparison with this pair.

```sh
cargo test --locked -p revium-analysis --lib base_flow
cargo test --locked -p revium-cli --test project base_flow
cargo test --locked -p revium-cli --features desktop --bin revium desktop::memory
cargo test --locked -p revium-cli --features desktop --bin revium cached_joins
```

See the [walkthrough and results](../../docs/35-r4155.md) for the desktop examples, status definitions and limits.
