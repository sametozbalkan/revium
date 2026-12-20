# Revium R4.7 baseline on the R4.8.0 corpus

The retained R4.7 debug CLI scored 8 of 24 rows correct and returned 16 unsupported regions. No row was incorrect or unscored. All 2,888 vector checks on the scoreable rows agreed with the independent source formulas. The local analysis modeled 96 of 130 decoded instructions across all rows, including the partial regions. Each cold and repeated JSON pair was byte-identical.

Measurements used WSL2 Linux x86-64, kernel `6.18.58.1-microsoft-standard-WSL2`, Python 3.14.4, GNU binutils 2.46, GCC and G++ 15.2.0, and rustc `1.99.0 (b940084d7 2026-09-28)`. The R4.7 executable reported `revium-cli 0.1.0-dev` and SHA-256 `2303205b63b475fe80268ebce1b1efcaa006eb1363586abed1d39ec1bc3ffe15`.

| Family | Opt level | Correct | Unsupported | Modeled instructions | Cold ms | Repeated ms | Peak RSS KiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| C | 1 | 1 | 3 | 23/28 | 139.07 | 138.63 | 19,536 |
| C | 2 | 1 | 3 | 23/28 | 134.99 | 134.64 | 19,596 |
| C++ | 1 | 1 | 3 | 13/20 | 135.55 | 134.30 | 19,496 |
| C++ | 2 | 1 | 3 | 13/20 | 133.18 | 133.55 | 19,504 |
| Rust | 1 | 2 | 2 | 12/17 | 134.42 | 131.51 | 19,496 |
| Rust | 2 | 2 | 2 | 12/17 | 132.14 | 130.48 | 19,516 |

Time columns are medians across the four functions in each build, using each function's first process time or median repeated process time. Peak RSS is the maximum across each build's measured invocations. These values are single-host debug observations. Rust produced identical ELF bytes at the two optimization levels, so those two rows of evidence use the same machine code.

`c_parcel_fee`, `cpp_meter_delta`, `rust_grid_axis`, and `rust_grid_mix` matched the independent formulas at both levels. Each unsupported function stopped at the same instruction form at both levels.

| Function | First opaque effect in R4.7 |
| --- | --- |
| `c_parcel_band` | `or ah,80h` |
| `c_parcel_repeated_fee` | Short `je` |
| `c_parcel_per_unit` | `div esi` |
| `cpp_meter_scale` | `lea eax,[rdi+1Dh]` |
| `cpp_meter_cap` | `cmovbe eax,edi` |
| `cpp_meter_roll` | `rol eax,cl` |
| `rust_grid_choice` | `movzx eax,byte ptr [rdi+rax]` |
| `rust_grid_product_tile` | `imul rax,rcx` |

The local measurement report is `target/r48/baseline/report.json`. See the [corpus protocol](README.md) for the frozen denominator and the command to reproduce it.
