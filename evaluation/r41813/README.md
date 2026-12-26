# R4.18.13 — Worker Isolation & LLIL/Trace Audit Controls

Deterministic, offline Python 3 stdlib fixture generator, minimized malformed
regression corpus, frozen LLIL/Trace audit artifacts, and independent 10-group
blind scorer for milestone **R4.18.13**.

## Frozen CLI / JSON Contract

- `revium sandbox-check --json` emits `schema = "revium.sandbox_check/1"` with:
  - `host_os`, `host_arch`, `status` (`"enforced" | "unsupported" | "failed"`),
  - `mechanisms` (Windows: AppContainer + Job + Handle List; Linux: Landlock + Seccomp + rlimit),
  - `untested_hosts` (includes `"macos-arm64"`),
  - `all_passed` (bool),
  - `checks` object with 9 live probes (`{ "passed": bool, "detail": str }`):
    `fs_read_denied`, `fs_write_denied`, `net_tcp_denied`, `net_udp_denied`,
    `spawn_denied`, `env_cleared`, `cwd_isolated`, `memory_limit_enforced`,
    `timeout_cleanup_enforced`.
- `--stats` stderr line from workers includes `sandbox=enforced` in normal mode,
  or `sandbox=unsandboxed_dev` when `--allow-unsandboxed-dev` (or
  `REVIUM_ALLOW_UNSANDBOXED_DEV=1`) is explicitly set.
- Dev override prints an explicit `UNSANDBOXED` warning on stderr and never
  reports `sandbox=enforced`.

## 10 Blind Control Groups

| # | Group | Coverage |
| --- | --- | --- |
| 1 | `g1_sandbox_self_test` | Live `sandbox-check --json` contract & all 9 probes |
| 2 | `g2_worker_mode_parity` | Plain, debug, ranged (`>64 MiB` sparse ELF64), batch, and `.revium` project modes under `sandbox=enforced` |
| 3 | `g3_plugin_and_prepare_isolation` | `prepare --types --calls`, valid WAT provider, rejected import-requesting & tampered-digest providers |
| 4 | `g4_project_recovery_after_failure` | Snapshot, note, and rename edit survive malformed/failing worker invocations |
| 5 | `g5_malformed_elf_corpus` | 6 minimized malformed ELF64 files (no panic/crash, < 5s, non-empty stderr) |
| 6 | `g6_malformed_pe_pdb_corpus` | 4 malformed PE32+ files incl. `pe_import_amplification.bin` (< 3s) + corrupt MSF7 PDB |
| 7 | `g7_malformed_view_and_control_escaping` | Bad exchange/view/manifest rejection + ANSI/control-char escaping (no raw ESC byte) |
| 8 | `g8_fail_closed_and_dev_profile` | Default `sandbox=enforced`, `--allow-unsandboxed-dev` warning & parity, secret env canary non-leak |
| 9 | `g9_llil_trace_and_movsd_controls` | Integrity of `llil_trace_summary.json` & frozen R4.18.14 A `movsd_controls.json` |
| 10 | `g10_live_mcp_sandboxed_parity` | Sandboxed `prepare` + live stdio MCP tool parity (`--allow-no-extensions` skips cleanly) |

## Checked-In Artifacts

- `corpus/` — 14 minimized malformed binaries & JSON files (22 B – 2,560 B, all < 4 KiB).
- `llil_trace_summary.json` — compact deterministic summary of the 406 Ready-root audit (`11,170 / 142 / 394 / 1,239 / 0`, `r41811_vs_r41812_diffs == 0`). See [docs/56-llil-trace-audit.md](../../docs/56-llil-trace-audit.md).
- `movsd_controls.json` — frozen R4.18.14 A independent semantic validation matrix (`schema: "revium.movsd_controls/1"`).
- `reference.json` — frozen fixture hashes, VAs, and contract expectations.
- `baseline_results.json` — honest pre-R4.18.13 baseline recorded against `target/r41812-baseline-revium.exe`.

## Reproduction

```powershell
python evaluation/r41813/fixtures.py --out-dir target/r41813-fixtures --write-reference
python evaluation/r41813/score.py --self-test
python evaluation/r41813/score.py --revium target/r41812-baseline-revium.exe --out evaluation/r41813/baseline_results.json
python evaluation/r41813/score.py --revium target/release/revium.exe --out evaluation/r41813/results.json
```
