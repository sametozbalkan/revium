# Revium decompiler development tracker

Open [report.html](report.html) locally to compare Revium, Kuna and Ghidra at all 840 addresses, filter gaps and export CSV. See the [architecture review and results](../../docs/45-full-comparison.md). The report is self-contained. The latest measurements use two known Linux x86-64 GCC 13.3.0 `-O2` executables. Keep R4.19 and R5.5 unseen sets separate.

## Four different questions

| Measurement | R4.18.3 result | Definition |
|---|---|---|
| Discovery | 840/840 matched, four other starts outside the reference intervals | Compare automatic starts against positive-sized text symbols from unstripped twins. |
| [Full sweep](history/04_r4.18.3-full.json) | 319/840 linked, 521 partial | Supply every reference address directly, independently of discovery. Lua 254/698 and minigzip 65/142. |
| Historical sample | 47/64 linked | Per image, 16 shortest plus 16 more chosen by address hash. The other 776 yield 272 linked. The sample is included once in the 840. |
| Compiler controls | 32/32 SSA and 25/32 printed, seven printed unscored | Check C and C++ rows with the [R4.9 evaluators](../r49/README.md). Rust rows are outside this tracker. |

A linked result requires a Ready flow, a C-like header and at least one address-prefixed output line. Every printed address on those lines must occur in the decoded listing. This tests neither full instruction coverage nor semantic equivalence. 234 linked functions include at least one unverified internal ABI call. Unlinked Ready, partial, error and timeout rows remain in the denominator. Each CLI invocation has a 30-second limit. A partial reason is the release CLI's reported reason, which may omit later attempts. See the [diagnostic study](../../docs/44-r4184.md).

## Repeat the measurement

Run from the repository root. Build the two [R4.10 images](../r410/README.md) using the original Linux GCC 13.3.0 and GNU binutils 2.42 environment or restore the matching cache in `target/r410/`. Generate the reference tables from the matching debug twins using GNU nm on the build host, then transfer each stripped image and its table together. The analyzer only reads stripped bytes.

```bash
for name in lua minigzip; do
    nm -nS --defined-only "target/r410/$name.debug" > "target/r410/$name.nm"
done
```

[full_corpus.py](full_corpus.py) pins image digests and hashes the sorted parsed (VA, size, name) reference data. [corpus.py](corpus.py) deduplicates by VA. A different build or historical selection fails the run. Start a separate series for a changed corpus. Never execute the samples.

### Full sweep without compiler controls or Ghidra

Use a fresh output filename. This writes a standalone JSON outside dashboard history.

```bash
cargo build --locked --release -p revium-cli
python3 evaluation/bench/run_revium.py --label local-repeat --full-only target/r410/full-repeat.json
```

### Record a milestone and regenerate the report

Restore the eight matching R4.8/R4.9 GCC/G++ shared objects and their POSIX nm tables under `target/r410/controls/` as listed by [load_control_targets](corpus.py). The [pinned baseline](baselines/ghidra_12.2.json) records control digests. Use the full-only command when controls are unavailable.

```bash
cargo build --locked --release -p revium-cli
python3 evaluation/bench/run_revium.py --label my-milestone --bin target/release/revium
```

Use a distinct label. Order advances automatically. The current run reuses its 64 sample results and probes the other 776. Snapshots in `history/` use exclusive creation. Schema 2 stores one row per image and VA, grouping by reference size, sample membership, image and reported partial reason. Compare individual gained and lost links between runs. Earlier snapshots have no full-sweep result and display a dash. The commit field defaults to checkout HEAD. The CLI digest identifies the measured binary.

### Test or render without cached executables

```bash
python3 -B -m unittest discover -s evaluation/bench -v
python3 evaluation/bench/render_report.py
```

[render_report.py](render_report.py) validates the full reference identities, sample outcomes and rollups before rendering. [run_ghidra.py](run_ghidra.py) and [ghidra_export.java](ghidra_export.java) produced the pinned external baseline. Preserve that record. In that historical capture Ghidra was asked to decompile only the original 64 addresses and compiler controls. Its 64 include 25 automatic discoveries, 32 on-demand creations and seven parent functions.

In the historical panel, timing scopes differ. Revium sums median discovery times and the 64 explain/pseudocode pairs. Its RSS covers discovery. Ghidra headless includes import, automatic analysis and selected decompilation. No extra 776 probes enter that comparison. Use the [matched protocol](../../docs/07-evaluation.md) for competitive claims.

## Three-way comparison

The first panel uses a separate [frozen comparison](comparison.json) and the R4.18.3 release in [snapshot 04](history/04_r4.18.3-full.json). It stays fixed when a new milestone is added. The Revium history panel and historical Ghidra explorer remain independent. Use the top CSV for all three engines. The second CSV contains only the selected Revium sweep.

For reproduction, use the matching CLI binary, pinned images and nm files described above, the official [Kuna 1.1023 release](https://github.com/Noelo-Lab/kuna/releases/tag/v1.1023), Ghidra 12.2 and OpenJDK 25. The original run used macOS arm64. Supply the unpacked CLI and headless launcher paths. Use a fresh output path outside history and baselines.

```bash
python3 -B evaluation/bench/run_comparison.py \
  --bin target/release/revium --kuna "$KUNA" --analyze-headless "$HEADLESS" \
  --output target/r410/comparison-repeat.json
```

[run_comparison.py](run_comparison.py) refuses a different Revium CLI digest. Record repeat tool versions and hashes before comparing, including the actual Ghidra installation. It copies stripped bytes into a temporary directory, performs independent discovery and requests ascending VAs without names, debug files or size hints. Kuna uses a single address-selected `decompile-all --json --no-vars --mode auto` batch per image. Ghidra uses a new headless project per image and may create a missing function. Record enclosing bodies separately. Revium uses one `pseudocode --c-like` process per address, matching status and partial reasons to snapshot 04. Catalog and batch failures abort the capture. Each address must appear once per image.

The supplementary Kuna run changes only `--option stackguard off`. Its timing is excluded. The final-call check is specific to these two hash-pinned ELF images and their executable VA-to-file mapping. It does not establish a general boundary rule. See [source study](../../docs/45-full-comparison.md) for interpretation, [input notices](CORPUS-NOTICES.txt) for attribution and [comparison.js](comparison.js) for display filters. No installed comparator is required to regenerate the HTML from the retained JSON.
