# Whole-program protocol · R4.10

Freeze before running the pilot. The unit is one complete Linux x86-64 executable. Only read the resulting files. Never run them. Keep archives and binaries in ignored target/r410. Extract sources in an external temporary directory.

* Pilot [Lua 5.4.7](https://www.lua.org/ftp/) interpreter with its library ([MIT](https://www.lua.org/license.html)).
* Held out until the first candidate is built, [zlib 1.3.1](https://zlib.net/fossils/zlib-1.3.1.tar.gz) with its minigzip front end ([zlib](https://zlib.net/zlib_license.html)). Keep the first paired report even after corrections.
* Larger timing control, a stripped copy of the same local R4.9 release CLI used as the baseline.

Download both archives into target/r410 and run build.py from the checkout. Record SHA-256, tool versions and flags. Compare locked default release CLIs built on the same host. No debug or symbol sidecar goes to Revium.

1. Find starts in stripped images. Use defined nonzero-sized text functions (GNU nm, deduplicated by address) from their unstripped twins with debug info. Compare every reference, including those beyond catalog limits. Count extra starts strictly inside these intervals as spurious. Other extras are unknown (including linker stubs). Report matched / (matched + spurious), matched / total, unknown, misses and truncation. Check a newly found named function against debug lines and the stripped bytes independently.
2. Attempt direct analysis independent of discovery at 16 shortest reference starts and up to 16 more ordered by SHA-256 of decimal address, ties by address. Measure modeled / decoded instructions and fully source-linked output / attempts separately. Keep partial, failed, rejected, timeout and unverified outcomes visible. No equivalence credit for successful rendering.
3. Measure three new processes per CLI and image for catalog and first sampled selection, same machine and inputs. Record wall and peak RSS. Limit each command to 20 seconds. Report warm reuse separately. These development observations cannot support release speed claims.
4. Repeat both prior compiler suites separately with unchanged vectors. Require preservation of verified rows, fail closed on contradictions and report unscored printed expressions separately. No competitor or population inference.

## Reproduce the paired run

Use a clean output directory for each experiment. Run from the checkout with GNU time, binutils, GCC, Python 3.12+ and the locked Rust dependencies. Compare default release executables from `8b765f4` and `fe4c0d4` built on the same host. Set `BASE` and `CANDIDATE` to their absolute paths. Use distinct executable names for the timing ledger. The recorded names are `r49-reference` and `revium`.

```sh
set -eu
mkdir -p target/r410
curl -fLsS https://www.lua.org/ftp/lua-5.4.7.tar.gz -o target/r410/lua-5.4.7.tar.gz
curl -fLsS https://zlib.net/fossils/zlib-1.3.1.tar.gz -o target/r410/zlib-1.3.1.tar.gz
python3 -B evaluation/r410/build.py > target/r410/build.json
strip --strip-all "$BASE" -o target/r410/control
pair() {
  python3 -B evaluation/r410/measure.py "$BASE" "$1" "target/r410/${2}49-$1.json"
  python3 -B evaluation/r410/measure.py "$CANDIDATE" "$1" "target/r410/${2}410-$1.json"
}
pair minigzip first
for program in lua minigzip control; do pair "$program" paired; done
python3 -B evaluation/r410/check.py target/r410
python3 -B evaluation/r410/latency.py "$BASE" "$CANDIDATE" target/r410/latency.json
REVIUM_TIMING_IMAGE="$PWD/target/r410/lua" cargo test --locked --release -p revium-cli --features desktop --bin revium measure_region_reuse -- --ignored --nocapture
```

The [first Lua baseline](results/base-lua.json) preceded engine changes. The first held-out comparison is in [R4.9](results/first49-minigzip.json) and [R4.10](results/first410-minigzip.json). These programs are now known regressions. The `paired` files preserve three measurements per operation in [milliseconds, peak RSS KiB] order. For the timing-only control, reference and label counts are placeholders. The [supplement](results/latency.json) alternates 30 launches per version per operation. The third number in each observation is CLI stdout bytes. There are no writes to the analyzed images. The host filesystem cache is uncontrolled.

Use the [compiler harness](../r49/README.md) for both executables with labels `before410-r48`, `before410-r49`, `candidate410-r48` and `candidate410-r49`. Write the projected results to `printed.json` beside each report. Then run `python3 -B evaluation/r410/check.py evaluation/r410/results before410 candidate410` to check input hashes, individual row preservation, held-out repeatability and program counts. Omit the last two arguments to check the archived whole-program results alone.

Only the measurement scripts and observations belong in Git. The [build record](results/build.json) contains tool versions, flags and SHA-256 digests. A different linker, system startup files or compiler may change the addresses. Use the actual unstripped twin for every comparison.
