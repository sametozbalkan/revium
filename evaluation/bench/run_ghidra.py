#!/usr/bin/env python3
"""Capture a pinned one-time Ghidra headless baseline on the Revium development corpus."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

from corpus import (
    BASELINES_DIR,
    HERE,
    host_metadata,
    load_control_targets,
    load_real_targets,
    run_timed,
    score_discovery,
)


def find_analyze_headless(override: str | None) -> Path:
    candidates = []
    if override:
        candidates.append(Path(override))
    which = shutil.which("analyzeHeadless")
    if which:
        candidates.append(Path(which))
    candidates.extend(
        [
            Path("/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless"),
            Path("/usr/local/opt/ghidra/libexec/support/analyzeHeadless"),
        ]
    )
    for c in candidates:
        if c.exists() and os.access(c, os.X_OK):
            return c.resolve()
    raise FileNotFoundError(
        "Could not locate Ghidra's `analyzeHeadless`. Install with `brew install ghidra` "
        "or pass `--analyze-headless /path/to/analyzeHeadless`."
    )


def default_java_env() -> dict[str, str]:
    env: dict[str, str] = {}
    if not os.environ.get("JAVA_HOME"):
        for jdk in (
            "/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home",
            "/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home",
            "/usr/local/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home",
            "/usr/local/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home",
        ):
            if Path(jdk).is_dir():
                env["JAVA_HOME"] = jdk
                break
    return env


def java_version_string(env: dict[str, str]) -> str:
    java_bin = (
        str(Path(env["JAVA_HOME"]) / "bin" / "java")
        if "JAVA_HOME" in env
        else (shutil.which("java") or "java")
    )
    try:
        proc = subprocess.run([java_bin, "-version"], capture_output=True, text=True, timeout=15)
        out = (proc.stderr or proc.stdout).strip().splitlines()
        return out[0] if out else "unknown"
    except Exception:
        return "unknown"


def run_ghidra_on_binary(
    headless: Path,
    java_env: dict[str, str],
    binary: Path,
    targets: list[dict],
    *,
    is_et_dyn: bool,
    timeout: int = 300,
) -> tuple[dict, dict]:
    """Run analyzeHeadless on one ELF binary and return (export_json, timing_meta)."""
    with tempfile.TemporaryDirectory(prefix="revium_ghidra_") as tmpdir:
        tmp = Path(tmpdir)
        proj_dir = tmp / "proj"
        proj_dir.mkdir()
        targets_tsv = tmp / "targets.tsv"
        out_json = tmp / "export.json"

        lines = [f"{t['id']}\t{t['va_hex']}\t{t['name']}" for t in targets]
        targets_tsv.write_text("\n".join(lines) + "\n", encoding="utf-8")

        cmd = [
            str(headless),
            str(proj_dir),
            "revium_bench",
            "-import",
            str(binary),
            "-scriptPath",
            str(HERE),
            "-postScript",
            "ghidra_export.java",
            str(targets_tsv),
            str(out_json),
            "et_dyn" if is_et_dyn else "et_exec",
            "-deleteProject",
        ]
        res = run_timed(cmd, timeout=timeout, env=java_env)
        if res["returncode"] != 0 or not out_json.exists():
            tail = (res["stderr"] + "\n" + res["stdout"])[-2000:]
            raise RuntimeError(
                f"analyzeHeadless failed for {binary.name} (rc={res['returncode']}):\n{tail}"
            )
        exported = json.loads(out_json.read_text(encoding="utf-8"))
        timing = {
            "cold_wall_ms": res["wall_ms"],
            "peak_rss_mib": res["peak_rss_mib"],
        }
        return exported, timing


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analyze-headless", help="Path to Ghidra analyzeHeadless binary")
    parser.add_argument("--output", type=Path, help="Override output JSON path")
    parser.add_argument("--timeout", type=int, default=300, help="Per-binary timeout in seconds")
    args = parser.parse_args()

    headless = find_analyze_headless(args.analyze_headless)
    java_env = default_java_env()
    java_ver = java_version_string(java_env)
    print(f"Using analyzeHeadless: {headless}")
    print(f"Java runtime: {java_ver}")

    real_targets = load_real_targets()
    control_targets = load_control_targets()

    ghidra_version = "unknown"
    ghidra_release = "unknown"
    whole_image: dict[str, dict] = {}
    functions: dict[str, dict] = {}

    # 1. Real-world stripped binaries: lua and minigzip
    for name in ("lua", "minigzip"):
        info = real_targets[name]
        print(f"\n[Ghidra] Analyzing {name} ({info['size_bytes']} B, {len(info['selected'])} targets)...", flush=True)
        exported, timing = run_ghidra_on_binary(
            headless,
            java_env,
            info["binary"],
            info["selected"],
            is_et_dyn=False,
            timeout=args.timeout,
        )
        ghidra_version = exported.get("ghidra_version", ghidra_version)
        ghidra_release = exported.get("ghidra_release", ghidra_release)

        disc_non_thunk = set(exported["discovered_non_thunk"])
        disc_all = set(exported["discovered_all"])
        score_non_thunk = score_discovery(disc_non_thunk, info["references"])
        score_all = score_discovery(disc_all, info["references"])

        meta_by_id = {t["id"]: t for t in info["selected"]}
        target_times = []
        ready_count = 0
        auto_ready_count = 0
        warn_funcs = 0
        for row in exported["targets"]:
            meta = meta_by_id[row["id"]]
            if row["decompile_ok"]:
                ready_count += 1
                target_times.append(row["decompile_ms"])
                if row.get("auto_discovered"):
                    auto_ready_count += 1
            if row.get("warning_count", 0) > 0:
                warn_funcs += 1
            functions[row["id"]] = {
                **meta,
                "status": row["status"],
                "ready": bool(row["decompile_ok"]),
                "auto_discovered": bool(row.get("auto_discovered")),
                "created_on_demand": bool(row.get("created_on_demand")),
                "found_exact": bool(row["found_exact"]),
                "containing_va": row.get("containing_va"),
                "tool_name": row.get("ghidra_name"),
                "is_thunk": bool(row.get("is_thunk")),
                "latency_ms": row["decompile_ms"],
                "line_count": row["line_count"],
                "goto_count": row["goto_count"],
                "warning_count": row["warning_count"],
                "error": row.get("error"),
                "code": row.get("c_code") or "",
            }

        whole_image[name] = {
            "sha256": info["sha256"],
            "size_bytes": info["size_bytes"],
            "image_base": exported.get("image_base"),
            "cold_wall_ms": timing["cold_wall_ms"],
            "peak_rss_mib": timing["peak_rss_mib"],
            "discovery": score_non_thunk,
            "discovery_including_thunks": score_all,
            "selected_total": len(info["selected"]),
            "selected_ready": ready_count,
            "selected_auto_ready": auto_ready_count,
            "selected_with_warnings": warn_funcs,
            "decompile_median_ms": round(statistics.median(target_times), 2) if target_times else 0.0,
            "decompile_p95_ms": (
                round(sorted(target_times)[min(len(target_times) - 1, int(0.95 * len(target_times)))], 2)
                if target_times
                else 0.0
            ),
        }
        print(
            f"  -> {name}: discovery {score_non_thunk['matches']}/{score_non_thunk['reference']} "
            f"({score_non_thunk['recall_pct']}%, spurious={score_non_thunk['spurious']}), "
            f"decompiled {ready_count}/{len(info['selected'])} (warnings in {warn_funcs}), "
            f"wall={timing['cold_wall_ms']} ms, rss={timing['peak_rss_mib']} MiB"
        )

    # 2. Compiler control shared objects (32 functions across 8 .so artifacts)
    ctrl_wall_total = 0.0
    ctrl_peak_rss = 0.0
    ctrl_ready = 0
    ctrl_warn = 0
    ctrl_artifacts_meta = []
    for art in control_targets:
        print(f"[Ghidra] Analyzing control {art['artifact_name']}...", flush=True)
        exported, timing = run_ghidra_on_binary(
            headless,
            java_env,
            art["binary"],
            art["functions"],
            is_et_dyn=True,
            timeout=args.timeout,
        )
        ctrl_wall_total += timing["cold_wall_ms"]
        if timing["peak_rss_mib"] is not None:
            ctrl_peak_rss = max(ctrl_peak_rss, timing["peak_rss_mib"])
        ctrl_artifacts_meta.append(
            {
                "artifact": art["artifact_name"],
                "sha256": art["sha256"],
                "cold_wall_ms": timing["cold_wall_ms"],
                "peak_rss_mib": timing["peak_rss_mib"],
            }
        )
        meta_by_id = {f["id"]: f for f in art["functions"]}
        for row in exported["targets"]:
            meta = meta_by_id[row["id"]]
            if row["decompile_ok"]:
                ctrl_ready += 1
            if row.get("warning_count", 0) > 0:
                ctrl_warn += 1
            functions[row["id"]] = {
                **meta,
                "status": row["status"],
                "ready": bool(row["decompile_ok"]),
                "auto_discovered": bool(row.get("auto_discovered")),
                "created_on_demand": bool(row.get("created_on_demand")),
                "found_exact": bool(row["found_exact"]),
                "containing_va": row.get("containing_va"),
                "tool_name": row.get("ghidra_name"),
                "is_thunk": bool(row.get("is_thunk")),
                "latency_ms": row["decompile_ms"],
                "line_count": row["line_count"],
                "goto_count": row["goto_count"],
                "warning_count": row["warning_count"],
                "error": row.get("error"),
                "code": row.get("c_code") or "",
            }

    total_real_ready = whole_image["lua"]["selected_ready"] + whole_image["minigzip"]["selected_ready"]
    total_real = whole_image["lua"]["selected_total"] + whole_image["minigzip"]["selected_total"]
    total_disc_match = whole_image["lua"]["discovery"]["matches"] + whole_image["minigzip"]["discovery"]["matches"]
    total_disc_ref = whole_image["lua"]["discovery"]["reference"] + whole_image["minigzip"]["discovery"]["reference"]
    total_disc_spurious = whole_image["lua"]["discovery"]["spurious"] + whole_image["minigzip"]["discovery"]["spurious"]

    payload = {
        "schema_version": 1,
        "tool": "ghidra",
        "display_name": f"Ghidra {ghidra_version}",
        "version": ghidra_version,
        "release_name": ghidra_release,
        "java_version": java_ver,
        "captured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "host": host_metadata(),
        "summary": {
            "real_ready": total_real_ready,
            "real_auto_ready": (
                whole_image["lua"]["selected_auto_ready"]
                + whole_image["minigzip"]["selected_auto_ready"]
            ),
            "real_total": total_real,
            "real_pct": round(100.0 * total_real_ready / total_real, 1) if total_real else 0.0,
            "lua_ready": whole_image["lua"]["selected_ready"],
            "lua_total": whole_image["lua"]["selected_total"],
            "minigzip_ready": whole_image["minigzip"]["selected_ready"],
            "minigzip_total": whole_image["minigzip"]["selected_total"],
            "controls_ready": ctrl_ready,
            "controls_total": sum(len(a["functions"]) for a in control_targets),
            "controls_with_warnings": ctrl_warn,
            "discovery_matches": total_disc_match,
            "discovery_reference": total_disc_ref,
            "discovery_recall_pct": round(100.0 * total_disc_match / total_disc_ref, 2),
            "discovery_spurious": total_disc_spurious,
            "real_cold_wall_ms_total": round(
                whole_image["lua"]["cold_wall_ms"] + whole_image["minigzip"]["cold_wall_ms"], 2
            ),
            "real_peak_rss_mib_max": max(
                x for x in (whole_image["lua"]["peak_rss_mib"], whole_image["minigzip"]["peak_rss_mib"]) if x is not None
            ),
            "controls_cold_wall_ms_total": round(ctrl_wall_total, 2),
            "controls_peak_rss_mib_max": round(ctrl_peak_rss, 2),
            "real_with_warnings": (
                whole_image["lua"]["selected_with_warnings"]
                + whole_image["minigzip"]["selected_with_warnings"]
            ),
            "has_exact_byte_spans": False,
            "has_call_provenance": False,
            "has_ssa_oracle_verification": False,
        },
        "whole_image": whole_image,
        "controls_artifacts": ctrl_artifacts_meta,
        "functions": functions,
    }

    BASELINES_DIR.mkdir(parents=True, exist_ok=True)
    safe_ver = ghidra_version.replace(" ", "_").replace("/", "_")
    out_path = args.output or (BASELINES_DIR / f"ghidra_{safe_ver}.json")
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved Ghidra baseline -> {out_path}")
    print(json.dumps(payload["summary"], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
