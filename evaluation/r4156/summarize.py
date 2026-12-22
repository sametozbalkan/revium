#!/usr/bin/env python3
"""Cross-host verifier and summary generator for R4.15.6 measurements."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: summarize.py <scratch_dir> <out_results_json>")

    scratch = Path(sys.argv[1])
    out_path = Path(sys.argv[2])
    repo_r4156 = Path(__file__).parent

    win_native = json.loads((repo_r4156 / "native_baseline.json").read_text(encoding="utf-8"))
    lin_native = json.loads(
        (scratch / "out-linux" / "native_baseline_linux.json").read_text(encoding="utf-8")
    )

    assert win_native["cases"] == lin_native["cases"], "Windows vs Linux native cases diverged!"

    runs: dict[str, dict[str, Any]] = {}
    for host_key, subdir in [("windows_x86_64", "out-win"), ("ubuntu_wsl2_x86_64", "out-linux")]:
        runs[host_key] = {}
        for name in [
            "open_sleigh_cold_fwd",
            "open_sleigh_warm_rev",
            "icicle_ghidra_cold_fwd",
            "icicle_ghidra_warm_rev",
        ]:
            runs[host_key][name] = json.loads(
                (scratch / subdir / f"{name}.json").read_text(encoding="utf-8")
            )

    # Cross-host & cold/warm & forward/reverse semantic parity assertions!
    for spec in ["open_sleigh", "icicle_ghidra"]:
        w_cold = runs["windows_x86_64"][f"{spec}_cold_fwd"]
        w_warm = runs["windows_x86_64"][f"{spec}_warm_rev"]
        l_cold = runs["ubuntu_wsl2_x86_64"][f"{spec}_cold_fwd"]
        l_warm = runs["ubuntu_wsl2_x86_64"][f"{spec}_warm_rev"]

        for label, other in [("win_warm_rev", w_warm), ("linux_cold_fwd", l_cold), ("linux_warm_rev", l_warm)]:
            assert w_cold["fingerprint"] == other["fingerprint"], (
                f"{spec} fingerprint mismatch vs {label}: {w_cold['fingerprint']} != {other['fingerprint']}"
            )
            assert w_cold["cases"] == other["cases"], (
                f"{spec} cases mismatch vs {label}!"
            )

    def compact_run(r: dict[str, Any]) -> dict[str, Any]:
        return {
            "host": r["host"],
            "spec_label": r["spec_label"],
            "mode": r["mode"],
            "order": r["order"],
            "fingerprint": r["fingerprint"],
            "unsized_locals_count": r["unsized_locals_count"],
            "compile_or_load_ms": round(r["compile_or_load_ms"], 2),
            "serialized_spec_bytes": r["serialized_spec_bytes"],
            "positive_strict": f"{r['positive_cases_passed']}/{r['positive_cases_total']}",
            "vectors_strict": f"{r['vectors_passed']}/{r['vectors_total']}",
            "positive_diagnostic": f"{r['positive_cases_diagnostic_passed']}/{r['positive_cases_total']}",
            "vectors_diagnostic": f"{r['vectors_diagnostic_passed']}/{r['vectors_total']}",
            "negative_controls": f"{r['negative_cases_passed']}/{r['negative_cases_total']}",
            "warm_pcode_ops_ns_per_inst": round(r["warm_pcode_ops_ns_per_inst"], 1),
            "warm_streamed_ns_per_inst": round(r["warm_streamed_ns_per_inst"], 1),
        }

    # Per-case comparison matrix across native, open_sleigh, and icicle_ghidra.
    os_cases = {c["id"]: c for c in runs["windows_x86_64"]["open_sleigh_cold_fwd"]["cases"]}
    ig_cases = {c["id"]: c for c in runs["windows_x86_64"]["icicle_ghidra_cold_fwd"]["cases"]}
    comparison = []
    for nc in win_native["cases"]:
        cid = nc["id"]
        oc = os_cases[cid]
        ic = ig_cases[cid]
        comparison.append(
            {
                "id": cid,
                "category": nc["category"],
                "kind": nc["kind"],
                "bytes": nc["bytes"],
                "native_status": nc["status"],
                "native_op": nc["lifted_op"],
                "open_sleigh": {
                    "verdict": oc["verdict"],
                    "diagnostic_passed": oc["diagnostic_case_passed"],
                    "pcode_ops": oc["pcode_op_count"],
                    "callothers": oc["callother_names"],
                    "max_raw_mem_reads": max((v["raw_mem_reads"] for v in oc["vectors"]), default=0),
                },
                "icicle_ghidra": {
                    "verdict": ic["verdict"],
                    "diagnostic_passed": ic["diagnostic_case_passed"],
                    "pcode_ops": ic["pcode_op_count"],
                    "callothers": ic["callother_names"],
                    "max_raw_mem_reads": max((v["raw_mem_reads"] for v in ic["vectors"]), default=0),
                },
            }
        )

    summary = {
        "schema": "revium-r4156-results-v1",
        "pins": {
            "wazabin_sleigh": "ad1a84a932bf2fb32053be3c60a119077fe0d02e",
            "open_sleigh": "d8ae24cb1cb0d1b185424870ef74b1c88efc99b0",
            "open_sleigh_x86_tree": "b12809716530edd0a6593a00c10e1fa22a05280d",
            "icicle_ghidra": "50230050fa58bd40d5a96cab9c167fc55bc92a76",
            "icicle_ghidra_x86_tree": "b3682c90b75b736843db32799969a9b2321f9ff4",
        },
        "cross_host_parity_verified": True,
        "cold_warm_order_parity_verified": True,
        "serialized_bincode_deterministic": False,
        "untested_hosts": ["macos_arm64"],
        "toolchain_note": "Windows ran rustc 1.99.0 while Ubuntu/WSL2 ran rustc 1.93.1; semantic outputs and SpecFingerprints matched identically across hosts, while timing, RSS, and binary size also reflect the compiler version difference.",
        "benchmark_scope_note": "native_eval times full ELF64 Image::parse + explain across 32,500 instructions (500 x 65, including 33 ret terminators and 17 early-opaque stops); wazabin_eval times decode_one + pcode_ops/pcode_ops_streamed across 16,000 instructions (500 x 32) with no ELF parsing, CFG, SSA, or Revium-IR lowering. Compare matched 500-iteration batch times alongside scope rather than raw ns/inst.",
        "native_hosts": {
            "windows_x86_64": {
                "rustc": "1.99.0",
                "modeled": f"{win_native['positive_modeled_count']}/{win_native['positive_count']}",
                "deferred_partial": win_native["positive_deferred_or_partial_count"],
                "opaque": win_native["positive_opaque_count"],
                "negative_rejected": win_native["negative_rejected_count"],
                "negative_opaque": win_native["negative_opaque_count"],
                "cold_first_parse_explain_us": win_native["cold_first_parse_explain_us"],
                "warm_ns_per_inst_full_pipeline": round(win_native["warm_ns_per_instruction"], 1),
                "release_binary_bytes": 1326080,
                "peak_rss_bytes": 6807552,
            },
            "ubuntu_wsl2_x86_64": {
                "rustc": "1.93.1",
                "modeled": f"{lin_native['positive_modeled_count']}/{lin_native['positive_count']}",
                "deferred_partial": lin_native["positive_deferred_or_partial_count"],
                "opaque": lin_native["positive_opaque_count"],
                "negative_rejected": lin_native["negative_rejected_count"],
                "negative_opaque": lin_native["negative_opaque_count"],
                "cold_first_parse_explain_us": lin_native["cold_first_parse_explain_us"],
                "warm_ns_per_inst_full_pipeline": round(lin_native["warm_ns_per_instruction"], 1),
                "release_binary_bytes": 1918632,
                "peak_rss_bytes": 4816 * 1024,
            },
        },
        "wazabin_hosts": {
            "windows_x86_64": {
                "rustc": "1.99.0",
                "release_binary_bytes": 2438656,
                "peak_rss_bytes": {
                    "open_sleigh_cold": 236204032,
                    "open_sleigh_warm": 85557248,
                    "icicle_ghidra_cold": 80826368,
                    "icicle_ghidra_warm": 25989120,
                },
                "runs": {k: compact_run(v) for k, v in runs["windows_x86_64"].items()},
            },
            "ubuntu_wsl2_x86_64": {
                "rustc": "1.93.1",
                "release_binary_bytes": 2844560,
                "peak_rss_bytes": {
                    "open_sleigh_cold": 191268 * 1024,
                    "open_sleigh_warm": 80792 * 1024,
                    "icicle_ghidra_cold": 76844 * 1024,
                    "icicle_ghidra_warm": 23196 * 1024,
                },
                "runs": {k: compact_run(v) for k, v in runs["ubuntu_wsl2_x86_64"].items()},
            },
        },
        "cases": comparison,
    }

    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"VERIFIED cross-host & cold/warm/order parity! Wrote {out_path}")


if __name__ == "__main__":
    main()
