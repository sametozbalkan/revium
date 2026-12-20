# R4.12 controls

Freeze these expectations before extending the lifter. Compare the preserved R4.11 release with the candidate on both compiler collections and the two known complete ELF programs. Classify the first unsupported instruction in each root-local listing. Do not change source formulas, vectors or sampling. Keep explicit partial results, unscored syntax and application coverage separate from synthetic controls.

* For an indexed read, require a unique read-only, non-executable, file-backed extent, a proven base, an unsigned masked index and matching scale. Compare every element of a 16-word table. Reject larger indices, wrong scale, alias, relocation and truncated data. Check a second read added to a prior word. Keep the four-byte table regression.
* Check sign and zero extension of the low 8 and 16 bits against independent arithmetic, including the sign bit and all ones. Preserve untouched bits on supported partial writes. Reject unsupported high aliases, partial pointer bases, changed flags and unknown widths. Test both System V and Windows registers.
* Exercise same-slot stack replacement, lifetime after a stack pointer write, overlapping and disjoint lanes, and symbolic reads with conflicting stores. Keep uncertain aliases explicit. Preserve signedness, width and source offsets independently of analyst labels.
* Require CLI and saved-project agreement. Check desktop links, annotations, cache replay, both optional providers and MCP clients. Keep the historical compiler scores and independently report any newly checked expressions.

## Replay on Linux

Use the [R4.10 program inputs](../r410/README.md) with their debug twins and the [compiler environment](../r49/README.md). Use the same toolchain for both locked, default release builds. Set `BASE` to a preserved R4.11 CLI from `a0cd86f` and `CANDIDATE` to a separate R4.12 CLI. Run the following from the R4.12 root. The output names must be fresh. Keep normal Python assertions enabled. No input binary runs.

```sh
set -eu
mkdir -p target/r412
python3 -B evaluation/r412/compare.py "$BASE" target/r412/original.json
python3 -B evaluation/r412/compare.py "$CANDIDATE" target/r412/final.json target/r412/original.json
for label in base412 final412; do
    cli="$BASE"
    if [ "$label" = final412 ]; then cli="$CANDIDATE"; fi
    for image in lua minigzip control; do
        python3 -B evaluation/r410/measure.py "$cli" "$image" "target/r410/$label-$image.json"
    done
    for corpus in r48 r49; do
        folder="target/r49/$label-$corpus"
        python3 -B evaluation/r49/run.py --revium "$cli" --label "$label-$corpus" --corpus "$corpus"
        python3 -B evaluation/r49/check_c.py --revium "$cli" --report "$folder/report.json" --output "$folder/printed.json"
    done
done
python3 -B evaluation/r410/check.py evaluation/r410/results base412 final412
python3 -B evaluation/r412/check_tables.py --self-test
python3 -B evaluation/r412/results.py "$CANDIDATE" target/r412/results.json
```

The first four lines from `check.py` describe archived R4.10 measurements. Its last four lines compare the compiler collections using current reports. It checks each function digest, the vector count, source and runner identities and every previously correct result. [results.py](results.py) checks expanded coverage and joins the [local rows](compare.py) by program and start. The [recorded output](results.json) includes the selected addresses and first opaque instructions. The catalog and selection arrays contain wall milliseconds and peak KiB from individual CLI launches. Timing samples vary.

### Interpretation

* Local counts omit skipped instructions and operations awaiting a global proof. The first blocker is the opaque instruction at the lowest virtual address in that listing. Execution order is unknown.
* [check_tables.py](check_tables.py) parses the two printed C++ palette projections. It binds the CLI and input digests, checks source sites and reads each 64-byte extent directly from the ELF program headers. It rejects ambiguous file mappings, writable or executable data, unrecognized dynamic tags and indices outside the 16-word extent. It uses the existing expression parser and source formula. It never evaluates printed text as Python or uses the lifter’s table values to compute the answer.
* Keep the original printed score separate. The table checker contributes exactly two additional rows that the historical grammar marked unscored. Its negative controls include a changed result, a partial report, invalid source sites and unsupported expressions. The [R4.12 report](../../docs/28-r412.md) records what the controls can establish.
