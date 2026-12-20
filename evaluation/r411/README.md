# R4.11 checks

Use the exact [R4.10 inputs](../r410/README.md) including the debug twins. These are known controls. Set `BASE` to a locked default release CLI built from `6f562bd` and `CANDIDATE` to a separate R4.11 release CLI. Copy both out of the Cargo output directories before running tests with different profiles. Run from the checkout on Linux with normal Python assertion mode. Use new output paths on every run. The commands below assume fresh labels.

```sh
set -eu
mkdir -p target/r411
cargo run --locked --example make_fixture -- target/r411/relay.bin --relay
cargo run --locked --example make_fixture -- target/r411/relay-pe.bin --relay-pe
python3 -B evaluation/r411/chain.py --self-test
python3 -B evaluation/r411/chain.py "$CANDIDATE" target/r411/relay.bin target/r411/relay-pe.bin
for image in lua minigzip; do
  python3 -B evaluation/r410/measure.py "$BASE" "$image" "target/r410/replay410-$image.json"
  python3 -B evaluation/r410/measure.py "$CANDIDATE" "$image" "target/r410/final411-$image.json"
done
python3 -B evaluation/r411/regions.py "$CANDIDATE" target/r411/regions.json "$BASE"
python3 -B evaluation/r411/latency.py "$CANDIDATE" target/r411/latency.json
```

- [chain.py](chain.py) reads the printed C-like expressions through the typed R4.9 parser and checks both call and resume pairs against graph edges, ownership and instruction traces. The reference computes `((a + 3) * b + 9) mod 2^32` for 900 existing pairs, six additional wrap cases and 256 seeded pairs. Each format exercises the same formula. The command exits nonzero on partial or incorrect output. Running it on the baseline should report two partial results. [Candidate observations](results/chain.json) cover the two-call case. Rust tests separately exercise up to four leaves.
- [regions.py](regions.py) checks the original input hashes and ordered selections, compares R4.10 replay with the archived rows, rejects losses of modeled counts or linked output, then reconstructs the expected local address set by dropping call and data edges from the expanded candidate graph. It verifies source bytes, owners, targets, next addresses and absence of claimed results across unexpanded calls. [Per-selection results](results/regions.json) include repeated observations of shared code. A smaller address set is a scope difference.
- [latency.py](latency.py) uses two deliberately selected queries. It records 30 launches per scope in alternating order. Each [sample](results/latency.json) contains wall milliseconds, GNU time peak RSS KiB, JSON bytes and instruction count. The OS cache is uncontrolled.
- Repeat the [compiler evaluation](../r49/README.md) using labels `base411-r48`, `base411-r49`, `final411-r48` and `final411-r49`, with printed results in `printed.json`. Run `python3 -B evaluation/r410/check.py evaluation/r410/results base411 final411`. The last four lines compare the compiler rows. The earlier lines check the archived R4.10 study.

Never execute an input file. Keep downloaded source archives, compiler products, projects and views outside tracked files.
