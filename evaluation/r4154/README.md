# R4.15.4 memory controls

**22 December 2026, before implementation.** The [audit](../../docs/33-pre-r416.md#r4153--memory-evidence) found nine missing sites. Use the locked MIT-licensed iced-x86 1.22.0 [access classes](https://github.com/icedland/iced/blob/cae65b1e90451f22c65f580d4acc752c8a486754/src/rust/iced-x86/src/enums.rs#L2567-L2584) and existing instruction info. These distinguish read, write, read/write, conditional and address-only operands. Reuse this API instead of adding another decoder or inferring direction from mnemonic text. Keep the present dependency and offline build. Preserve the old output as a matched control. Reject a rule that changes an existing verified value or promotes a decoder row into SSA.

* Compare the frozen R4.15 CLI and candidate on all 64 published roots. Recover the eight missing CMP reads and one ADD read/write in local Memory and the operand map. Keep them unverified without a data target. Preserve existing observations, source addresses, modeled counts, stops and links. Keep skipped and deferred operations separate.
* Test both operand directions, single fixed-width CMP and ADD, negative and indexed offsets, partial flow, register-only instructions, LEA, locked or repeated forms and overlap. Use one row per site. The wire action for a read-modify-write is `ReadWrite`.
* Check both ABI fixtures for a validated 32-bit field copy, disjoint offsets, direction, source sites, 64-bit regression, and rejection of unsafe copies. Verify the desktop, CLI and JSON projections, including clear wording for unverified updates and read/write search. Run both compiler collections and whole-program checks.

## Replay

Use Linux and Python with assertions enabled. Run from the repository root with the [programs](../r410/README.md) and [compiler collections](../r49/README.md) prepared. Use the passive fixtures in the first three loops of the [R4.15 setup](../r415/README.md#reproduce-the-matched-run). Keep the measured binaries outside the build tree. Set `BASE` to the frozen R4.15 default Linux release CLI and `CANDIDATE` to the new one built with `cargo build --locked --release -p revium-cli`. The [record](results.json) includes both hashes. Rebuilding in another environment can change the executable hash. The [paired check](compare.py) refuses a different baseline or input image.

For the memory comparison alone, run the following with fresh output paths.

```sh
set -eu
mkdir -p target/r4154
python3 -B evaluation/r4154/compare.py "$BASE" "$CANDIDATE" > target/r4154/paired.json
cmp evaluation/r4154/results.json target/r4154/paired.json
```

A negative control using the baseline for both arguments must fail. The only permitted change to the three printed pseudocode views is the destination hint on the validated 32-bit copy in Lua. All new observations must have an encoded operand, no target and no verification. The nine original gaps have explicit address and width expectations.

## Regression checks

Run with unused `base4154` and `final4154` labels. The historical and focused readers have different grammars. Keep their scores separate.

```sh
set -eu
for label in base4154 final4154; do
    cli="$BASE"
    if [ "$label" = final4154 ]; then cli="$CANDIDATE"; fi
    for corpus in r48 r49; do
        folder="target/r49/$label-$corpus"
        python3 -B evaluation/r49/run.py --revium "$cli" --label "$label-$corpus" --corpus "$corpus"
        python3 -B evaluation/r49/check_c.py --revium "$cli" --report "$folder/report.json" --output "$folder/printed.json"
    done
    for image in lua minigzip control; do
        python3 -B evaluation/r410/measure.py "$cli" "$image" "target/r410/$label-$image.json"
    done
    python3 -B evaluation/r413/paths.py "$cli" target/r49/$label-r48 target/r49/$label-r49 target/r413 > target/r410/$label-paths.json
done
python3 -B evaluation/r410/check.py evaluation/r410/results base4154 final4154
cmp target/r410/base4154-paths.json target/r410/final4154-paths.json

python3 -B evaluation/r412/compare.py "$BASE" target/r4154/baseline.json
python3 -B evaluation/r412/compare.py "$CANDIDATE" target/r4154/native.json target/r4154/baseline.json
python3 -B - "$BASE" "$CANDIDATE" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, 'evaluation/r415')
import words

reports = []
for exe, label, local in zip(sys.argv[1:], ['base4154', 'final4154'], ['baseline', 'native']):
    cli = Path(exe)
    report = words.study.measure(cli, label, Path(f'target/r4154/{local}.json').resolve())
    assert report['cli'] == words.study.paths.r49.digest(cli)
    for key in ['r48', 'r49']:
        scores = report['compiler'][key]
        print(key, scores['ssa'], scores['combined'])
        assert set(scores['combined'].values()) == {'correct'}
    reports.append((report['compiler'], words.check(cli)))
assert reports[0] == reports[1]
PY
```

See the [development report](../../docs/34-r4154.md) for the scope of the result.
