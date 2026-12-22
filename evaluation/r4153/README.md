# R4.15.3 memory evidence audit

Use the original release CLI and existing permitted Lua and minigzip inputs from the [R4.15 protocol](../r415/README.md). Run from the repository root on Linux. The [audit](audit.py) requires the exact recorded CLI and image hashes in [the published baseline](../r415/results.json). It invokes the CLI on the inputs as data. It never executes either sample. The output contains counts only.

```sh
set -eu
out=$(mktemp)
python3 -B evaluation/r4153/audit.py "$CANDIDATE" > "$out"
diff -u evaluation/r4153/results.json "$out"
```

Set `CANDIDATE` to the frozen Linux x86-64 executable whose SHA-256 is `612fbadb95da8313672d63d8532f3d015debff961e4f0f332de452cdad1fa8c8`. Rebuilding the same commit may give another digest. A different executable requires a separate matched study. Never substitute a new digest into this baseline.

Each of the 64 published rows is checked against local explain and memory output, expanded explain and the C-like projection. Counts include repeated sites across overlapping roots unless explicitly marked distinct. The first instruction is chosen by ascending local opaque address. The expanded reason is the first rejected condition. Neither establishes the cause of every missing result.

The [historical scorer](../r412/compare.py) omitted `ScaleRemainder` from the deferred set. This audit checks both definitions against [production](../../crates/revium-analysis/src/semantics/ir.rs). The `remainder` count measures the difference in partial selections. A zero here says nothing about inputs outside the set. The [results](results.json) are for the frozen measurements only. See [interpretation](../../docs/33-pre-r416.md#r4153--memory-evidence).
