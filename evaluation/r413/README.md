# R4.13 acceptance controls

Freeze before changing rendering. Match the archived R4.12 CLI on both unchanged compiler collections and the 64 R4.10 program selections. Keep the historical printed grammar, independent table checks and new checks separate. Reject any loss of previously correct rows. Record failures, unsupported and unscored cases.

* Compare source coverage, explicit labels and jumps before and after structuring. Require branch targets, merge inputs and loop updates to agree with the original flow. Reject ambiguous patterns. Exercise positive and contrary cases. Never infer readability solely from fewer lines.
* Test register widths and signedness at sign boundaries on both ABIs. Keep casts, pointer evidence, uncertain types and unsupported conditions explicit. Preserve expression order and the links behind a simplified result.
* Independently check printed output for c_parcel_per_unit, rust_grid_choice and orbit_phase at both existing optimization levels. Use the frozen reference formulas and every vector. Compare real text and source sites. Never run an input or evaluate text as code.
* Check desktop navigation in both directions, use highlighting, saved names, known types and cache freshness. Check saved project replay, both provider projections and MCP clients. Keep new R4.19 and R5.5 sets unseen.

## Replay

Use a clean output tree on Linux. Keep separately named default release CLIs for R4.12 (`579e91c`) and R4.13 (`60efb1c`) outside Cargo's mutable output directory. Set `BASE` and `CANDIDATE` to their absolute paths. Follow the [R4.10 setup](../r410/README.md) for the permitted programs and references, and the [R4.9 setup](../r49/README.md) for the compilers. Run from the candidate checkout with Python assertions enabled. The commands create new files and refuse to replace measurements.

```sh
set -eu
mkdir -p target/r413
for demo in range range-pe countdown countdown-pe; do
    cargo run --locked --example make_fixture -- "target/r413/$demo.bin" "--$demo"
done
python3 -B evaluation/r412/compare.py "$BASE" target/r413/original.json
python3 -B evaluation/r412/compare.py "$CANDIDATE" target/r413/final.json target/r413/original.json
for label in base413 final413; do
    cli="$BASE"
    if [ "$label" = final413 ]; then cli="$CANDIDATE"; fi
    for image in lua minigzip control; do
        python3 -B evaluation/r410/measure.py "$cli" "$image" "target/r410/$label-$image.json"
    done
    for corpus in r48 r49; do
        folder="target/r49/$label-$corpus"
        python3 -B evaluation/r49/run.py --revium "$cli" --label "$label-$corpus" --corpus "$corpus"
        python3 -B evaluation/r49/check_c.py --revium "$cli" --report "$folder/report.json" --output "$folder/printed.json"
    done
done
python3 -B evaluation/r410/check.py evaluation/r410/results base413 final413
python3 -B -m unittest discover -s evaluation/r49
python3 -B evaluation/r412/check_tables.py --self-test
python3 -B evaluation/r413/grid.py --self-test
python3 -B evaluation/r413/paths.py --self-test
python3 -B evaluation/r413/paths.py "$CANDIDATE" target/r49/final413-r48 target/r49/final413-r49 target/r413 > target/r413/paths.json
python3 -B evaluation/r413/study.py "$BASE" "$CANDIDATE" target/r413/results.json
```

## How to read the results

* [study.py](study.py) joins measurements using the [R4.12 collector](../r412/results.py). It requires matched sources, scorers and program selections and checks each newly covered row. Read the [recorded results](results.json) alongside the [development report](../../docs/29-r413.md). The historical R4.10 comparison printed by `check.py` is separate from this run.
* [grid.py](grid.py) reads the four-byte Rust table from the ELF file under strict mapping and relocation constraints. The [palette checker](../r412/check_tables.py) covers the other table. Apply both to both releases. Their two rows each were outside the historical grammar.
* [paths.py](paths.py) interprets a restricted statement grammar with bounded nesting and a step limit. It shares the existing printed expression parser and frozen formulas. It checks source membership and the complete address set, rejects duplicate origins within a row and uses no SSA result as an oracle. Test both signed extremes, zero trips and multiple updates on the two passive examples for both calling conventions. No fixture is executed.
* A row counts once per symbol and optimization level. The focused checks can add only rows the historical checker did not score as correct. An unsupported flow, unrecognized label or repeated origin remains visible. The trials cover the listed vectors and supported syntax only. Keep the [MCP-only benchmark](../../docs/07-evaluation.md#mcp-only-agent-trials) separate.
