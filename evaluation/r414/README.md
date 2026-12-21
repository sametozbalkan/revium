# R4.14 acceptance controls

Freeze before implementation. Use the published R4.13 release at `34eee74` as the baseline. Keep input identities, 64 selected roots, both 24-row compiler collections and their independent printed readers fixed.

* On System V AMD64 and Windows x64 check entry-relative offsets, matched saves and restores, omitted and explicit frame pointers, leaf and non-leaf cases, call alignment, outgoing shadow space, the red zone and multiple exits. Force conflicting merges, unsupported stack writes, partial overlaps and wrong restores. Never infer preserved values from a mnemonic alone.
* Require the Memory view and CLI to show the instruction behind each frame observation. Keep ABI assumptions and local frame evidence distinct from verified SSA. Verify project replay and cache invalidation. Exercise both SDK providers and clients.
* For each selection whose first opaque instruction is a push, record frame progress, the next unsupported effect and whether output actually links. Keep SSA coverage, frame evidence and interpreter correctness separate. Retain all previously correct projections. Do not touch the R4.19 or R5.5 samples.

## Replay on Linux

Use the [R4.10 program setup](../r410/README.md) and [compiler setup](../r49/README.md). Keep two separately named default release CLIs. Set `BASE` to the archived R4.13 executable and `CANDIDATE` to the R4.14 build. Use absolute executable paths, an empty measurement directory, assertions enabled and the candidate checkout for both runs. Inputs are passive files.

```sh
set -eu
mkdir -p target/r414 target/r413
for demo in frame frame-pe frame-call frame-call-pe; do
    cargo run --locked --example make_fixture -- "target/r414/$demo.bin" "--$demo"
done
for demo in range range-pe countdown countdown-pe; do
    if [ ! -f "target/r413/$demo.bin" ]; then
        cargo run --locked --example make_fixture -- "target/r413/$demo.bin" "--$demo"
    fi
done
for label in base414 final414; do
    cli="$BASE"
    if [ "$label" = final414 ]; then cli="$CANDIDATE"; fi
    for corpus in r48 r49; do
        folder="target/r49/$label-$corpus"
        python3 -B evaluation/r49/run.py --revium "$cli" --label "$label-$corpus" --corpus "$corpus"
        python3 -B evaluation/r49/check_c.py --revium "$cli" --report "$folder/report.json" --output "$folder/printed.json"
    done
    for image in lua minigzip control; do
        python3 -B evaluation/r410/measure.py "$cli" "$image" "target/r410/$label-$image.json"
    done
done
python3 -B evaluation/r410/check.py evaluation/r410/results base414 final414
python3 -B evaluation/r412/compare.py "$BASE" target/r414/original.json
python3 -B evaluation/r412/compare.py "$CANDIDATE" target/r414/final414.json target/r414/original.json
python3 -B evaluation/r413/paths.py "$CANDIDATE" target/r49/final414-r48 target/r49/final414-r49 target/r413 > target/r414/final414-paths.json
python3 -B evaluation/r414/frames.py "$BASE" "$CANDIDATE" final414 target/r414/study.json
cargo test --locked -p revium-analysis --lib frames414
cargo test --locked -p revium-cli --features desktop --bin revium desktop::memory
```

[frames.py](frames.py) joins the two sets of measurements and reuses the R4.13 readers. For the four fixture variants it checks exact changes in depth, the identity of the save, root-local versus expanded frame evidence, the printed statements and the full set of source sites. Rust tests independently evaluate word results and perturb paths, input registers and memory lifetimes. Review [the measurements](results.json) with the [interpretation](../../docs/30-r414.md).

The first blocker is defined by increasing address in the bounded local listing. A lower-address jump target can precede the query root in this ordering. The next opaque instruction can be on a different path. A locally understood save does not imply that a restore is reachable or that the entire function is modeled. The `balanced` flag applies only to the explicitly tracked frame obligations. Keep unknown joins and incomplete regions visible. The process timing and memory samples include startup and host contention.
