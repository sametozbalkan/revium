#!/usr/bin/env python3
"""Capture a timestamped Revium benchmark snapshot on the development corpus and refresh report.html."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import statistics
import subprocess
import sys
import time

sys.dont_write_bytecode = True

from full_corpus import sweep, validate_snapshot, verify_targets
from corpus import (
    HISTORY_DIR,
    ROOT,
    git_short_sha,
    host_metadata,
    load_control_oracles,
    load_control_targets,
    load_real_targets,
    run_timed,
    score_discovery,
    sha256_file,
)

# Import R4.9 independent semantic SSA + C-like checkers
R49_DIR = str(ROOT / "evaluation" / "r49")
if R49_DIR not in sys.path:
    sys.path.insert(0, R49_DIR)
import check_c as r49_check_c  # type: ignore
import interpret as r49_interpret  # type: ignore

MODELED_RE = re.compile(r"(\d+)\s*/\s*(\d+)\s*modeled|Modeled\s+(\d+)\s*/\s*(\d+)")
SPAN_LINE_RE = re.compile(r"^(0x[\da-f]+(?:,\s*0x[\da-f]+)*)\s+(.*)$")
GOTO_RE = re.compile(r"\bgoto\b")


def collect_provenances(flow_doc: dict) -> list[str]:
    """Extract all explicit CallProvenance tags from a Ready flow JSON."""
    seen: list[str] = []
    ready = flow_doc.get("Ready")
    if not isinstance(ready, dict):
        return seen

    def walk(obj):
        if isinstance(obj, dict):
            if "provenance" in obj and isinstance(obj["provenance"], str):
                seen.append(obj["provenance"])
            for v in obj.values():
                walk(v)
        elif isinstance(obj, list):
            for v in obj:
                walk(v)

    walk(ready)
    return seen


def analyze_revium_function(cli: Path, binary: Path, va_hex: str) -> dict:
    """Run Revium explain + pseudocode --c-like for one target VA."""
    t0 = time.perf_counter()
    exp = subprocess.run(
        [str(cli), str(binary), "explain", "--start", va_hex, "--json"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    explain_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if exp.returncode != 0:
        return {
            "status": "error",
            "ready": False,
            "explain_ms": explain_ms,
            "pseudocode_ms": 0.0,
            "latency_ms": explain_ms,
            "decoded": 0,
            "modeled": 0,
            "line_count": 0,
            "span_lines": 0,
            "all_spans_linked": False,
            "goto_count": 0,
            "call_provenances": [],
            "partial_reason": None,
            "diagnostics": None,
            "error": (exp.stderr or exp.stdout).strip()[:240],
            "code": "",
            "_explain_doc": None,
        }

    doc = json.loads(exp.stdout)
    lines_map = doc.get("graph", {}).get("lines", {})
    decoded = len(lines_map)
    flow = doc.get("flow", {})
    is_ready_flow = "Ready" in flow
    partial_reason = flow.get("Partial") if isinstance(flow.get("Partial"), str) else None
    provenances = collect_provenances(flow) if is_ready_flow else []
    raw_diagnostics = doc.get("diagnostics")
    diagnostics = raw_diagnostics if isinstance(raw_diagnostics, dict) else None

    t1 = time.perf_counter()
    pseudo = subprocess.run(
        [str(cli), str(binary), "pseudocode", "--start", va_hex, "--c-like"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    pseudo_ms = round((time.perf_counter() - t1) * 1000.0, 2)
    if pseudo.returncode != 0:
        return {
            "status": "error",
            "ready": False,
            "explain_ms": explain_ms,
            "pseudocode_ms": pseudo_ms,
            "latency_ms": round(explain_ms + pseudo_ms, 2),
            "decoded": decoded,
            "modeled": 0,
            "line_count": 0,
            "span_lines": 0,
            "all_spans_linked": False,
            "goto_count": 0,
            "call_provenances": provenances,
            "partial_reason": partial_reason,
            "diagnostics": diagnostics,
            "error": (pseudo.stderr or pseudo.stdout).strip()[:240],
            "code": "",
            "_explain_doc": doc,
        }

    code = pseudo.stdout.strip()
    is_c_like = code.startswith("C-like pseudocode")
    m = MODELED_RE.search(code)
    modeled = 0
    if m:
        modeled = int(m.group(1) if m.group(1) is not None else m.group(3))

    non_empty = [ln for ln in code.splitlines() if ln.strip()]
    span_lines = 0
    all_linked = False
    if is_c_like:
        addr_lines = [ln for ln in non_empty if ln.startswith("0x")]
        span_lines = len(addr_lines)
        all_linked = bool(addr_lines)
        for ln in addr_lines:
            sm = SPAN_LINE_RE.match(ln)
            if not sm:
                all_linked = False
                break
            for tok in sm.group(1).split(","):
                if str(int(tok.strip(), 16)) not in lines_map:
                    all_linked = False
                    break
            if not all_linked:
                break
    elif not partial_reason and non_empty:
        partial_reason = non_empty[0]

    return {
        "status": "ready" if (is_ready_flow and is_c_like) else "partial",
        "ready": bool(is_ready_flow and is_c_like),
        "explain_ms": explain_ms,
        "pseudocode_ms": pseudo_ms,
        "latency_ms": round(explain_ms + pseudo_ms, 2),
        "decoded": decoded,
        "modeled": modeled,
        "line_count": len(non_empty),
        "span_lines": span_lines,
        "all_spans_linked": all_linked,
        "goto_count": len(GOTO_RE.findall(code)) if is_c_like else 0,
        "call_provenances": sorted(set(provenances)),
        "call_provenance_counts": dict(Counter(provenances)),
        "partial_reason": partial_reason,
        "diagnostics": diagnostics,
        "error": None,
        "code": code,
        "_explain_doc": doc,
    }


def measure_reference(cli: Path, binary: Path, va_hex: str) -> dict:
    start = time.perf_counter()
    try:
        result = analyze_revium_function(cli, binary, va_hex)
        result.pop("_explain_doc", None)
        return result
    except (subprocess.TimeoutExpired, ValueError) as exc:
        status = "timeout" if isinstance(exc, subprocess.TimeoutExpired) else "error"
        elapsed = round((time.perf_counter() - start) * 1000, 2)
        return dict(status=status, ready=False, error=str(exc)[:240], code="",
                    decoded=0, modeled=0, all_spans_linked=False, call_provenances=[],
                    diagnostics=None, latency_ms=elapsed, explain_ms=None, pseudocode_ms=None)


def next_order_prefix() -> str:
    HISTORY_DIR.mkdir(parents=True, exist_ok=True)
    highest = 0
    for p in HISTORY_DIR.glob("*.json"):
        m = re.match(r"^(\d+)_", p.name)
        if m:
            highest = max(highest, int(m.group(1)))
    return f"{highest + 1:02d}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", required=True, help="Milestone label, e.g. r4.17 or r4.18-bridge")
    parser.add_argument(
        "--bin",
        type=Path,
        default=ROOT / "target" / "release" / "revium",
        help="Path to Revium release CLI binary",
    )
    parser.add_argument("--order", help="Optional numeric prefix (e.g. 01, 02) for chart ordering")
    parser.add_argument("--commit", help="Optional git commit SHA override")
    parser.add_argument("--note", default="", help="Optional milestone summary note")
    parser.add_argument("--repeats", type=int, default=3, help="Repeats for whole-image timing")
    parser.add_argument("--no-render", action="store_true", help="Do not regenerate report.html")
    parser.add_argument("--full-only", type=Path, metavar="FILE",
                        help="Write just the 840 reference results outside snapshot history")
    args = parser.parse_args()
    if args.repeats < 1 or (args.order and not args.order.isdigit()):
        parser.error("Use a positive repeat count and numeric order")

    cli = args.bin.resolve(strict=True)
    order = args.order or next_order_prefix()
    commit = args.commit or git_short_sha()
    cli_sha = sha256_file(cli)
    print(f"Benchmarking Revium [{args.label}] ({cli}, sha256={cli_sha[:12]}..., commit={commit})")

    real_targets = load_real_targets()
    verify_targets(real_targets)

    def run_sweep(sampled=None):
        print("Checking all 840 reference starts...", flush=True)
        full = sweep(real_targets, lambda binary, va: measure_reference(cli, binary, va), sampled)
        if sha256_file(cli) != cli_sha:
            raise RuntimeError("CLI changed during measurement")
        print("Full corpus:", full["summary"]["all"])
        return full

    if args.full_only:
        if args.full_only.resolve().is_relative_to(HISTORY_DIR.resolve()):
            parser.error("Standalone results must be outside history/")
        standalone = dict(label=args.label, commit=commit, binary_sha256=cli_sha, host=host_metadata(),
                          images={k: v["sha256"] for k, v in real_targets.items()},
                          full_corpus=run_sweep(), captured_at=datetime.now(timezone.utc).isoformat())
        with args.full_only.open("x", encoding="utf-8") as f:
            json.dump(standalone, f, indent=2)
            f.write("\n")
        return 0

    safe_label = re.sub(r"[^A-Za-z0-9._-]+", "_", args.label)
    out_path = HISTORY_DIR / f"{order}_{safe_label}.json"
    if out_path.exists():
        parser.error(f"Snapshot already exists: {out_path}")
    control_targets = load_control_targets()
    oracles = load_control_oracles()

    whole_image: dict[str, dict] = {}
    functions: dict[str, dict] = {}
    all_prov_counter: Counter[str] = Counter()

    # 1. Real-world stripped binaries: lua and minigzip
    for name in ("lua", "minigzip"):
        info = real_targets[name]
        print(f"\n[Revium:{args.label}] Whole-image discovery on {name} ({args.repeats}x)...", flush=True)
        walls = []
        rss_vals = []
        cat_stdout = None
        for _ in range(args.repeats):
            res = run_timed([str(cli), str(info["binary"]), "functions", "--json"], timeout=30)
            if res["returncode"] != 0:
                raise RuntimeError(f"revium functions failed on {name}: {res['stderr']}")
            walls.append(res["wall_ms"])
            if res["peak_rss_mib"] is not None:
                rss_vals.append(res["peak_rss_mib"])
            if cat_stdout is not None and cat_stdout != res["stdout"]:
                raise RuntimeError(f"Non-deterministic `functions --json` output on {name}")
            cat_stdout = res["stdout"]

        assert cat_stdout is not None
        cat = json.loads(cat_stdout)
        found_vas = set(map(int, cat["rows"]))
        disc = score_discovery(found_vas, info["references"])

        latencies = []
        ready_count = 0
        linked_count = 0
        decoded_total = 0
        modeled_total = 0

        for target in info["selected"]:
            res = measure_reference(cli, info["binary"], target["va_hex"])
            if res["ready"]:
                ready_count += 1
                if res["all_spans_linked"]:
                    linked_count += 1
            if res["explain_ms"] is not None:
                latencies.append(res["explain_ms"])
            decoded_total += res["decoded"]
            modeled_total += res["modeled"]
            for k, v in res.get("call_provenance_counts", {}).items():
                all_prov_counter[k] += v
            functions[target["id"]] = {**target, **res}

        whole_image[name] = {
            "sha256": info["sha256"],
            "size_bytes": info["size_bytes"],
            "cold_wall_ms": round(statistics.median(walls), 2),
            "wall_samples_ms": walls,
            "peak_rss_mib": round(max(rss_vals), 2) if rss_vals else None,
            "discovery": disc,
            "selected_total": len(info["selected"]),
            "selected_ready": ready_count,
            "selected_linked": linked_count,
            "decoded_total": decoded_total,
            "modeled_total": modeled_total,
            "explain_median_ms": round(statistics.median(latencies), 2) if latencies else 0.0,
            "explain_p95_ms": (
                round(sorted(latencies)[min(len(latencies) - 1, int(0.95 * len(latencies)))], 2)
                if latencies
                else 0.0
            ),
        }
        print(
            f"  -> {name}: discovery {disc['matches']}/{disc['reference']} ({disc['recall_pct']}%, "
            f"spurious={disc['spurious']}), ready={ready_count}/{len(info['selected'])} "
            f"(linked={linked_count}), wall={whole_image[name]['cold_wall_ms']} ms, "
            f"rss={whole_image[name]['peak_rss_mib']} MiB, median explain={whole_image[name]['explain_median_ms']} ms"
        )

    # 2. Compiler control artifacts (32 functions, verified semantically on 361/900 vectors!)
    ssa_counts: Counter[str] = Counter()
    c_counts: Counter[str] = Counter()
    ctrl_ready = 0
    ctrl_total = 0
    ctrl_wall_total = 0.0
    for art in control_targets:
        suite = art["suite"]
        family = art["family"]
        cases_map, vectors = oracles[suite]
        expected_by_name = dict(cases_map[family])

        for fn in art["functions"]:
            ctrl_total += 1
            res = analyze_revium_function(cli, art["binary"], fn["va_hex"])
            exp_doc = res.pop("_explain_doc", None)
            ctrl_wall_total += res["latency_ms"]
            if res["ready"]:
                ctrl_ready += 1

            expected_fn = expected_by_name[fn["name"]]
            if exp_doc is not None:
                ssa = r49_interpret.score(exp_doc, fn["va"], expected_fn, vectors)
                c_res = r49_check_c.check_projection(
                    str(cli),
                    art["binary"],
                    fn["va"],
                    exp_doc,
                    ssa["status"],
                    expected_fn,
                    vectors,
                )
            else:
                ssa = {"status": "error"}
                c_res = {"status": "error"}

            ssa_counts[ssa["status"]] += 1
            c_counts[c_res["status"]] += 1
            functions[fn["id"]] = {
                **fn,
                **res,
                "ssa_status": ssa["status"],
                "ssa_vectors": ssa.get("vectors", 0),
                "c_status": c_res["status"],
                "c_vectors": c_res.get("vectors", 0),
                "c_note": c_res.get("reason"),
            }

    print(
        f"\n[Revium:{args.label}] Compiler controls (32): ready={ctrl_ready}/{ctrl_total}, "
        f"SSA={dict(ssa_counts)}, C-like={dict(c_counts)}"
    )

    total_real_ready = whole_image["lua"]["selected_ready"] + whole_image["minigzip"]["selected_ready"]
    total_real = whole_image["lua"]["selected_total"] + whole_image["minigzip"]["selected_total"]
    total_linked = whole_image["lua"]["selected_linked"] + whole_image["minigzip"]["selected_linked"]
    total_disc_match = whole_image["lua"]["discovery"]["matches"] + whole_image["minigzip"]["discovery"]["matches"]
    total_disc_ref = whole_image["lua"]["discovery"]["reference"] + whole_image["minigzip"]["discovery"]["reference"]
    total_disc_spurious = whole_image["lua"]["discovery"]["spurious"] + whole_image["minigzip"]["discovery"]["spurious"]

    payload = {
        "schema_version": 2,
        "full_corpus": run_sweep(functions),
        "tool": "revium",
        "order": order,
        "label": args.label,
        "commit": commit,
        "note": args.note,
        "binary_path": str(cli.relative_to(ROOT)) if cli.is_relative_to(ROOT) else str(cli),
        "binary_sha256": cli_sha,
        "captured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "host": host_metadata(),
        "summary": {
            "real_ready": total_real_ready,
            "real_total": total_real,
            "real_pct": round(100.0 * total_real_ready / total_real, 1) if total_real else 0.0,
            "real_linked": total_linked,
            "lua_ready": whole_image["lua"]["selected_ready"],
            "lua_total": whole_image["lua"]["selected_total"],
            "minigzip_ready": whole_image["minigzip"]["selected_ready"],
            "minigzip_total": whole_image["minigzip"]["selected_total"],
            "controls_ready": ctrl_ready,
            "controls_total": ctrl_total,
            "controls_ssa_correct": ssa_counts["correct"],
            "controls_ssa_incorrect": ssa_counts["incorrect"],
            "controls_c_correct": c_counts["correct"],
            "controls_c_incorrect": c_counts["incorrect"],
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
            "controls_wall_ms_total": round(ctrl_wall_total, 2),
            "call_provenance_totals": dict(all_prov_counter),
            "has_exact_byte_spans": True,
            "has_call_provenance": True,
            "has_ssa_oracle_verification": True,
        },
        "whole_image": whole_image,
        "functions": functions,
    }

    HISTORY_DIR.mkdir(parents=True, exist_ok=True)
    validate_snapshot(payload)
    with out_path.open("x", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    print(f"\nSaved Revium snapshot -> {out_path}")

    if not args.no_render:
        import render_report

        render_report.generate()
    return 0


if __name__ == "__main__":
    sys.exit(main())
