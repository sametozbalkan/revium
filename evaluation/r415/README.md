# R4.15 acceptance controls

Freeze before coding. Compare against published R4.14 at `323388f` with both compiler sets, unchanged vectors, focused printed readers, all 64 selections, frame examples and the truncation control. Record the next blocker for the 12 register moves, one memory move, two segment-relative moves and four wide tests. Count local modeling separately from linked results.

* Check both calling conventions using passive arithmetic and memory fixtures. Cover zero, extrema, sign boundaries, truncation, wrap, register copies, mixed-width writes, signed and unsigned decisions and flag invalidation. Compare SSA and printed text against independent reference calculations.
* Keep 64-bit values separate from addresses. Check base changes, overlap, indexed and segment-relative addressing and invalid extents. Never substitute a possible pointer target or silently forward a store to an uncertain read. Verify instruction links and address components in Memory.
* Check saved project replay, desktop navigation and cache freshness, both providers and MCP clients. Preserve earlier negative controls and keep R4.19 and R5.5 material unseen.

## Reproduce the matched run

Prepare the [compiler inputs](../r49/README.md) and [program images](../r410/README.md) on Linux. Set `BASE` to a separate default release executable built from `323388f` and `CANDIDATE` to the R4.15 release executable. Use the same toolchain and a fresh output directory for each measurement. Run from the repository root with Python assertions enabled. The examples are data only.

```sh
set -eu
mkdir -p target/r415 target/r414 target/r413
for demo in tally tally-pe ledger ledger-pe stride stride-pe; do
    cargo run --locked --example make_fixture -- "target/r415/$demo.bin" "--$demo"
done
for demo in frame frame-pe frame-call frame-call-pe; do
    if [ ! -f "target/r414/$demo.bin" ]; then
        cargo run --locked --example make_fixture -- "target/r414/$demo.bin" "--$demo"
    fi
done
for demo in range range-pe countdown countdown-pe; do
    if [ ! -f "target/r413/$demo.bin" ]; then
        cargo run --locked --example make_fixture -- "target/r413/$demo.bin" "--$demo"
    fi
done
for label in base415 final415; do
    cli="$BASE"
    if [ "$label" = final415 ]; then cli="$CANDIDATE"; fi
    for corpus in r48 r49; do
        folder="target/r49/$label-$corpus"
        python3 -B evaluation/r49/run.py --revium "$cli" --label "$label-$corpus" --corpus "$corpus"
        python3 -B evaluation/r49/check_c.py --revium "$cli" --report "$folder/report.json" --output "$folder/printed.json"
    done
    for image in lua minigzip control; do
        python3 -B evaluation/r410/measure.py "$cli" "$image" "target/r410/$label-$image.json"
    done
done
python3 -B evaluation/r410/check.py evaluation/r410/results base415 final415
python3 -B evaluation/r412/compare.py "$BASE" target/r415/original.json
python3 -B evaluation/r412/compare.py "$CANDIDATE" target/r415/final415.json target/r415/original.json
python3 -B evaluation/r413/paths.py "$CANDIDATE" target/r49/final415-r48 target/r49/final415-r49 target/r413 > target/r415/final415-paths.json
python3 -B evaluation/r415/compare_words.py "$BASE" "$CANDIDATE" final415 target/r415/study.json
cargo test --locked -p revium-analysis --lib wide415
cargo test --locked -p revium-cli --features desktop --bin revium desktop::memory
```

The [comparison](compare_words.py) pairs selections by image, entry and symbol. It checks every previously modeled local address, the expanded counts and linked status per selection, catalog identity, the truncation control and all four R4.14 frame examples. For partial flow the local counter defers both new 64-bit field operations, just as it defers 32-bit fields. A later first opaque instruction by address can coexist with an earlier deferred load.

The [printed reader](words.py) accepts a small grammar. It checks return and store dependencies, exact source address sets and encoded address fields. It derives unsigned and mixed-width variants from passive Tally bytes in a temporary directory. The signed comparison uses a sign-bit transform in the reader and signed integer conversion in the reference. Each scored projection has a negative mutation. Indexed reads have a separate symbolic outcome with no value score. Compare these checks with the [Rust SSA tests](../../crates/revium-analysis/src/semantics/flow/tests/wide415.rs).

The [recorded run](results.json) includes the executable and input hashes, separate historical and focused reader results, the 19 blocker transitions and the ten new projections. Timings include host contention. See the [development report](../../docs/31-r415.md) for scope and limitations.
