# R4.8.0 held-out arithmetic corpus

The corpus comprises three original, owned families written for this evaluation. The parcel, meter, and grid sources share no bodies with the Revium development fixtures. Freeze each source file, `oracle.py`, and these rules before the first analysis. Keep all 24 combinations of exported function and optimization level in the denominator. Record changes as a new corpus revision.

| Family | Cases | Compiler matrix |
| --- | --- | --- |
| C parcel accounting | Fee, band, repeated fee, per-unit quotient | GCC `-O1`, `-O2` |
| C++ meter readings | Delta, scale, unsigned limit, variable rotation | G++ `-O1`, `-O2` |
| Rust grid coordinates | Axis, bitwise mix, four-way choice, high product word | rustc `-C opt-level=1`, `-C opt-level=2` |

The only target here is Linux x86-64 ELF and the System V register ABI. All exports accept two `u32` words and return a `u32`. The reference formulas use Python integer arithmetic, with explicit modulo and word-width handling. Each function receives the same 361 ordered input pairs, including small values, powers-of-two boundaries, alternating bits, and the largest unsigned words.

## Scoring

Use the exact exported address from `nm` with `explain --start VA --json`. Record `pseudocode --start VA --ssa` for inspection. The independent interpreter reads only the joined SSA in `explain` and binds the two declared arguments to incoming System V slots 7 and 6. Execution is limited to a single straight-line region of at most 64 assignments of whitelisted 32-bit integer operations and one value-bearing return. The interpreter uses unsigned wrapping for each result, earlier definitions only, and immediate shift counts between 0 and 31. There is no memory or branch evaluation.

- **Unsupported** means Revium reports `Partial`. Record the reason and the count of locally modeled instructions.
- **Unscored** means Revium reports `Ready` but the independent interpreter cannot score the program, such as a call, a phi node, an unmodeled operation, or an unconstrained ABI input.
- **Incorrect** means a scoreable program disagrees with the independent formula on any input. Record the first mismatch.
- **Correct** means every vector agrees. This is finite-vector evidence for the compiled specimen.

Retain reasons behind every unsupported and unscored row. A command, toolchain or report-format failure fails the measurement. Use the arithmetic results and instruction coverage separately.

## Reproduce on Linux x86-64

```sh
python3 evaluation/r48/run.py --revium /absolute/path/to/revium --label current
```

The runner requires Python 3, GCC, G++, rustc with Rust 2024 edition support, `nm`, and GNU `/usr/bin/time`. Compiler executable paths can be set with `CC`, `CXX`, and `RUSTC` as needed. Select `--label baseline` and the retained R4.7 executable for the baseline run. The runner records the tool versions, exact options, input digests, structured reports, SSA text, and row results under `target/r48/<label>/`. The runner creates ELF shared objects for static analysis. Their code is never executed or dynamically loaded.

For each row, the first fresh `explain` CLI process supplies the cold-process time. The warmed number is the median of three additional fresh processes on the same input with no cache flush. It measures repeated CLI invocation with startup costs and a potentially warm operating-system file cache. It does not measure reuse inside a persistent worker. Require byte-identical JSON across all four invocations. Peak RSS is GNU `time`'s maximum RSS observed over the four calls, in KiB. Compilation, symbol lookup, pseudocode rendering and Python scoring are outside these measurements. Run comparisons with the same build profile and environment.
