# Revium vs External Decompilers — Development-Corpus Engineering Benchmark

This directory tracks Revium's real-world decompiler coverage, function discovery accuracy, analysis latency, memory footprint, and side-by-side C output against pinned external tool baselines (starting with **Ghidra**, extensible to Rizin or other tools via `baselines/<tool>_<version>.json`).

> **Scope note:** This is a **development-corpus engineering tracker** running on the cached Linux x86-64 GCC 13.3.0 `-O2` binaries in `target/r410/` (`lua-5.4.7`, `zlib-1.3.1` `minigzip`, and the 32 R4.8/R4.9 GCC/G++ compiler control functions). The unseen R4.19 and R5.5 evaluation corpora remain strictly sealed.

## Layout

- `baselines/ghidra_<version>.json` — Pinned one-time Ghidra headless baseline (never needs re-running unless upgrading Ghidra or changing the corpus).
- `history/<order>_<label>.json` — Timestamped Revium milestone snapshots (e.g. `01_r4.17.json`, `02_r4.18-bridge.json`, `03_r4.18.3.json`, ...).
- `report.html` — Self-contained, 100% offline white-theme interactive comparison dashboard.
- `corpus.py` — Shared development-corpus manifest, discovery scorer, and timing/RSS harness.
- `ghidra_export.java` — Read-only Ghidra `GhidraScript` run via `analyzeHeadless`.
- `run_ghidra.py` — Captures a pinned Ghidra baseline JSON once.
- `run_revium.py` — Captures a new Revium milestone snapshot and regenerates `report.html`.
- `render_report.py` — Pure stdlib generator that renders `report.html` from `baselines/*.json` and `history/*.json`.

## Usage

### 1. Capture Ghidra baseline (one-time)
```bash
python3 evaluation/bench/run_ghidra.py
```

### 2. Record a Revium snapshot after any milestone or task
```bash
cargo build --release -p revium-cli
python3 evaluation/bench/run_revium.py --order 03 --label r4.18.3 --bin target/release/revium
```
This appends `evaluation/bench/history/03_r4.18.3.json` and automatically refreshes `evaluation/bench/report.html`.

### 3. Re-render the HTML dashboard without re-running benchmarks
```bash
python3 evaluation/bench/render_report.py
```

## Safety & Evaluation Protocol
- Analyzed binaries are **never executed**; both Revium and Ghidra inspect ELF bytes statically.
- All tool versions, commit SHAs, binary SHA-256 digests, raw denominators, misses, spurious starts, fail-closed partial counts, wall-clock latency, and peak RSS (MiB) are recorded verbatim.
