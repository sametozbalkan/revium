#!/usr/bin/env python3
"""Independent blind scorer for R4.18.1 paged catalog & budgeted expansion.

Supports:
- `--self-test`: proves seeded bugs are caught and fail scoring.
- Synthetic fixture suite (`--cli`, `--fixtures-dir`, `--reference`).
- Real-world page-by-page verification (`--real-world target/r410`).
- Graceful recording of unsupported new flags on pre-R4.18.1 baseline binaries.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Subprocess runner with cross-platform peak RSS measurement
# ---------------------------------------------------------------------------

def _is_macos() -> bool:
    return sys.platform == "darwin"


def run_cli(cli: Path, image: Path, *args: str, timeout: float = 20.0) -> dict[str, Any]:
    start = time.perf_counter()
    if _is_macos():
        cmd = ["/usr/bin/time", "-l", str(cli), str(image), *args]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"ok": False, "rc": -1, "stdout": "", "stderr": "timeout", "elapsed_ms": round((time.perf_counter() - start) * 1000, 3), "peak_rss_kb": None}
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        rss_kb = None
        m = re.search(r"(\d+)\s+maximum resident set size", proc.stderr)
        if m:
            rss_kb = round(int(m.group(1)) / 1024.0, 1)
        stderr_clean = proc.stderr
        return {
            "ok": proc.returncode == 0,
            "rc": proc.returncode,
            "stdout": proc.stdout,
            "stderr": stderr_clean,
            "elapsed_ms": elapsed_ms,
            "peak_rss_kb": rss_kb,
        }
    else:
        with tempfile.NamedTemporaryFile() as rss_file:
            cmd = ["/usr/bin/time", "-o", rss_file.name, "-f", "%M", str(cli), str(image), *args]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return {"ok": False, "rc": -1, "stdout": "", "stderr": "timeout", "elapsed_ms": round((time.perf_counter() - start) * 1000, 3), "peak_rss_kb": None}
            elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
            rss_kb = None
            raw = Path(rss_file.name).read_text(encoding="utf-8", errors="replace").strip().splitlines()
            if raw:
                try:
                    rss_kb = float(raw[-1])
                except ValueError:
                    pass
            return {
                "ok": proc.returncode == 0,
                "rc": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
                "elapsed_ms": elapsed_ms,
                "peak_rss_kb": rss_kb,
            }


def is_unsupported_flag_error(stderr: str) -> bool:
    return "unexpected argument" in stderr or "unrecognized" in stderr


# ---------------------------------------------------------------------------
# Pure grading helpers (shared by live run and --self-test)
# ---------------------------------------------------------------------------

def grade_catalog_pages(
    full_cat: dict[str, Any],
    pages: list[dict[str, Any]],
    limit: int,
) -> dict[str, Any]:
    """Validate lossless, strictly ascending, duplicate-free page concatenation."""
    errors: list[str] = []
    full_rows = full_cat.get("rows", {})
    full_vas = sorted(int(k) for k in full_rows.keys())

    if "total" not in full_cat:
        errors.append("missing additive field 'total' on full catalog")
    elif full_cat["total"] != len(full_vas):
        errors.append(f"full catalog total {full_cat['total']} != len(rows) {len(full_vas)}")

    seen_vas: list[int] = []
    seen_set: set[int] = set()
    prev_va: int | None = None

    for idx, page in enumerate(pages):
        rows = page.get("rows", {})
        vas = [int(k) for k in rows.keys()]
        if vas != sorted(vas):
            errors.append(f"page {idx} VAs not sorted ascending")
        if len(rows) > limit:
            errors.append(f"page {idx} has {len(rows)} rows > limit {limit}")
        if "total" in page and page["total"] != len(full_vas):
            errors.append(f"page {idx} total {page['total']} != full len {len(full_vas)}")
        for va in vas:
            if va in seen_set:
                errors.append(f"duplicate VA {hex(va)} across pages at page {idx}")
            if prev_va is not None and va <= prev_va:
                errors.append(f"unsorted page cursor at page {idx}: {hex(va)} <= {hex(prev_va)}")
            seen_vas.append(va)
            seen_set.add(va)
            prev_va = va
        is_last = idx == len(pages) - 1
        next_after = page.get("next_after", "__MISSING__")
        if next_after == "__MISSING__":
            errors.append(f"page {idx} missing 'next_after'")
        elif is_last:
            if next_after is not None:
                errors.append(f"final page {idx} expected next_after=null, got {next_after}")
        else:
            expected_cursor = vas[-1] if vas else None
            if next_after != expected_cursor:
                errors.append(f"page {idx} next_after={next_after} != last VA {expected_cursor}")

    if seen_vas != full_vas:
        missing = sorted(set(full_vas) - set(seen_vas))
        extra = sorted(set(seen_vas) - set(full_vas))
        errors.append(f"page concat mismatch: missing={len(missing)} extra={len(extra)}")

    return {"passed": not errors, "errors": errors, "page_count": len(pages), "row_count": len(seen_vas)}


def grade_synthetic_catalog(cat: dict[str, Any], spec: dict[str, Any]) -> dict[str, Any]:
    """Grade full unpaged catalog against withheld reference spec."""
    errors: list[str] = []
    rows = cat.get("rows", {})
    found = {int(k) for k in rows.keys()}
    expected = set(spec["expected_starts"])

    if found != expected:
        missing = sorted(expected - found)
        extra = sorted(found - expected)
        errors.append(f"starts mismatch: found={len(found)} expected={len(expected)} missing={missing[:5]} extra={extra[:5]}")

    for forbidden_va in spec.get("forbidden_starts", []):
        if forbidden_va in found:
            errors.append(f"corrupt/forbidden VA leaked: {hex(forbidden_va)}")

    for flag in spec.get("forbidden_flags", []):
        if any(bool(cand.get(flag)) for cand in rows.values()):
            errors.append(f"forbidden flag '{flag}' leaked into catalog row")

    for fname in spec.get("forbidden_names", []):
        if any(fname in cand.get("names", []) for cand in rows.values()):
            errors.append(f"forbidden export name '{fname}' leaked")

    if "expected_names" in spec:
        for va_str, exp_names in spec["expected_names"].items():
            cand = rows.get(va_str)
            if cand is None:
                continue
            got_names = cand.get("names", [])
            if got_names != exp_names:
                errors.append(f"name mismatch at {va_str}: got {got_names}, expected {exp_names}")
                break

    if "expected_truncated" in spec:
        if bool(cat.get("truncated")) != bool(spec["expected_truncated"]):
            errors.append(f"truncated={cat.get('truncated')} != expected {spec['expected_truncated']}")

    if "expected_unwind_ends" in spec:
        for va_str, exp_end in spec["expected_unwind_ends"].items():
            cand = rows.get(va_str)
            if cand is None:
                errors.append(f"missing row {va_str} for unwind_end check")
                break
            got_end = cand.get("unwind_end")
            if got_end != exp_end:
                errors.append(f"unwind_end mismatch at {va_str}: got {got_end}, expected {exp_end}")
                break

    if "expected_runtime_ends" in spec:
        for va_str, exp_end in spec["expected_runtime_ends"].items():
            cand = rows.get(va_str)
            if cand is None:
                continue
            if cand.get("runtime_end") != exp_end:
                errors.append(f"runtime_end mismatch at {va_str}: got {cand.get('runtime_end')}, expected {exp_end}")
                break

    if "expected_calls" in spec:
        for va_str, exp_calls in spec["expected_calls"].items():
            cand = rows.get(va_str)
            if cand is None:
                errors.append(f"missing row {va_str} for calls check")
                continue
            got_calls = cand.get("calls", [])
            if len(got_calls) != len(set(got_calls)):
                errors.append(f"duplicate entries in calls at {va_str}: {got_calls}")
            if sorted(got_calls) != sorted(exp_calls):
                errors.append(f"calls mismatch at {va_str}: got {got_calls}, expected {exp_calls}")

    dup_min = spec.get("expected_duplicate_starts_min", 0)
    if dup_min > 0:
        got_dup = cat.get("duplicate_starts")
        if got_dup is None:
            errors.append("missing additive field 'duplicate_starts'")
        elif got_dup < dup_min:
            errors.append(f"duplicate_starts={got_dup} < expected min {dup_min}")

    diags = cat.get("diagnostics", [])
    for sub in spec.get("expected_diagnostic_substrings", []):
        if not any(sub.lower() in d.lower() for d in diags):
            errors.append(f"missing diagnostic containing {sub!r}; got {diags}")

    return {"passed": not errors, "errors": errors, "found": len(found), "expected": len(expected)}


def grade_structure_budget(
    mode: str,
    res: dict[str, Any],
    doc: dict[str, Any] | None,
    budget_spec: dict[str, Any],
) -> dict[str, Any]:
    """Grade one `structure --json` budget check."""
    errors: list[str] = []
    if mode == "fail":
        if res["ok"]:
            errors.append("expected non-zero exit when local caller exceeds --max-lines")
        if "budget" not in res["stderr"].lower():
            errors.append(f"expected 'budget' in stderr, got {res['stderr'].strip()!r}")
        return {"passed": not errors, "errors": errors}

    if not res["ok"] or doc is None:
        errors.append(f"command failed (rc={res['rc']}): {res['stderr'].strip()[:200]}")
        return {"passed": False, "errors": errors}

    local_only = bool(doc.get("local_only", False))
    lines = doc.get("lines", {})
    line_vas = {int(k) for k in lines.keys()}
    callee_starts = set(budget_spec["callee_starts"])

    if mode in ("fallback", "local"):
        if not local_only:
            errors.append(f"expected local_only=true for mode={mode}, got {local_only}")
        if callee_starts & line_vas:
            errors.append(f"callee lines unexpectedly expanded in mode={mode}")
        if len(line_vas) != budget_spec["caller_lines"]:
            errors.append(f"expected {budget_spec['caller_lines']} caller lines, got {len(line_vas)}")
        if mode == "fallback":
            syms = str(doc.get("symbols", ""))
            if "budget" not in syms.lower() and "local" not in syms.lower():
                errors.append(f"missing budget fallback diagnostic in symbols: {syms!r}")
    elif mode == "full":
        if local_only:
            errors.append("expected local_only=false for full --max-lines budget")
        if not callee_starts.issubset(line_vas):
            errors.append("not all callee starts expanded in full mode")
        if len(line_vas) != budget_spec["total_lines"]:
            errors.append(f"expected {budget_spec['total_lines']} total lines, got {len(line_vas)}")
    return {"passed": not errors, "errors": errors, "lines": len(line_vas), "local_only": local_only}


def fetch_all_pages(cli: Path, image: Path, limit: int) -> tuple[list[dict[str, Any]] | None, str | None, float, float | None]:
    """Fetch every page using `--limit` + `--after`. Returns (pages, error, total_ms, max_rss_kb)."""
    pages: list[dict[str, Any]] = []
    after: int | None = None
    total_ms = 0.0
    max_rss: float | None = None

    for _ in range(1000):  # safety guard
        args = ["functions", "--json", "--limit", str(limit)]
        if after is not None:
            args.extend(["--after", hex(after)])
        res = run_cli(cli, image, *args)
        total_ms += res["elapsed_ms"]
        if res["peak_rss_kb"] is not None:
            max_rss = max(max_rss or 0.0, res["peak_rss_kb"])
        if not res["ok"]:
            kind = "unsupported_flag" if is_unsupported_flag_error(res["stderr"]) else res["stderr"].strip()[:200]
            return None, kind, round(total_ms, 3), max_rss
        doc = json.loads(res["stdout"])
        pages.append(doc)
        nxt = doc.get("next_after")
        if nxt is None:
            return pages, None, round(total_ms, 3), max_rss
        if after is not None and nxt <= after:
            return pages, f"non-advancing next_after cursor: {nxt} <= {after}", round(total_ms, 3), max_rss
        after = int(nxt)
    return pages, "pagination loop limit exceeded", round(total_ms, 3), max_rss


# ---------------------------------------------------------------------------
# Self-test with seeded bugs
# ---------------------------------------------------------------------------

def run_self_test() -> int:
    failures: list[str] = []

    def expect_fail(label: str, result: dict[str, Any]) -> None:
        if result["passed"]:
            failures.append(f"self-test FAILED to catch seeded bug: {label}")

    def expect_pass(label: str, result: dict[str, Any]) -> None:
        if not result["passed"]:
            failures.append(f"self-test unexpected failure on valid case {label}: {result['errors']}")

    base_starts = [0x401000, 0x401010, 0x401020, 0x401030]
    base_cat = {
        "rows": {str(v): {"entry": v == 0x401000, "names": [], "calls": [], "unwind_end": v + 16} for v in base_starts},
        "rejected": 0,
        "truncated": False,
        "diagnostics": [],
        "total": 4,
        "next_after": None,
        "duplicate_starts": 0,
    }
    base_spec = {
        "expected_starts": base_starts,
        "expected_unwind_ends": {str(v): v + 16 for v in base_starts},
        "expected_truncated": False,
    }

    # Sanity pass
    p0 = {"rows": {str(v): base_cat["rows"][str(v)] for v in base_starts[:2]}, "total": 4, "next_after": base_starts[1]}
    p1 = {"rows": {str(v): base_cat["rows"][str(v)] for v in base_starts[2:]}, "total": 4, "next_after": None}
    expect_pass("valid_catalog", grade_synthetic_catalog(base_cat, base_spec))
    expect_pass("valid_pages", grade_catalog_pages(base_cat, [p0, p1], limit=2))

    # 1. Wrong start
    bad_start = copy.deepcopy(base_cat)
    bad_start["rows"]["4198448"] = bad_start["rows"].pop(str(0x401020))
    expect_fail("wrong_start", grade_synthetic_catalog(bad_start, base_spec))

    # 2. Dropped page row
    bad_p1 = {"rows": {str(base_starts[3]): base_cat["rows"][str(base_starts[3])]}, "total": 4, "next_after": None}
    expect_fail("dropped_page_row", grade_catalog_pages(base_cat, [p0, bad_p1], limit=2))

    # 3. Duplicate across pages
    dup_p1 = {
        "rows": {str(v): base_cat["rows"][str(v)] for v in base_starts[1:]},
        "total": 4,
        "next_after": None,
    }
    expect_fail("duplicate_across_pages", grade_catalog_pages(base_cat, [p0, dup_p1], limit=3))

    # 4. Unsorted page cursor
    swap_p0 = {"rows": {str(v): base_cat["rows"][str(v)] for v in base_starts[2:]}, "total": 4, "next_after": base_starts[3]}
    swap_p1 = {"rows": {str(v): base_cat["rows"][str(v)] for v in base_starts[:2]}, "total": 4, "next_after": None}
    expect_fail("unsorted_page_cursor", grade_catalog_pages(base_cat, [swap_p0, swap_p1], limit=2))

    # 5. Corrupt-table leakage
    leak_cat = copy.deepcopy(base_cat)
    leak_cat["rows"][str(0x401050)] = {"entry": False, "elf_unwind": True, "names": ["should_not_leak"], "calls": []}
    leak_spec = dict(base_spec, forbidden_starts=[0x401050], forbidden_flags=["elf_unwind"], forbidden_names=["should_not_leak"])
    expect_fail("corrupt_table_leakage", grade_synthetic_catalog(leak_cat, leak_spec))

    # 6. Silent truncated local expansion (callee missing, local_only=False)
    bspec = {"start": 0x401000, "callee_starts": [0x401020], "caller_lines": 8, "total_lines": 68}
    silent_trunc_doc = {"local_only": False, "lines": {str(0x401000 + i): {} for i in range(8)}, "symbols": ""}
    expect_fail("silent_truncated_local_expansion", grade_structure_budget("fallback", {"ok": True, "rc": 0, "stderr": ""}, silent_trunc_doc, bspec))

    if failures:
        for f in failures:
            print(f, file=sys.stderr)
        return 1
    print("self-test: 6/6 seeded-bug detectors passed (plus 2 valid controls)")
    return 0


# ---------------------------------------------------------------------------
# Real-world scoring against target/r410/*.nm
# ---------------------------------------------------------------------------

def load_nm_references(nm_path: Path) -> dict[int, tuple[int, str]]:
    symbols: dict[int, tuple[int, str]] = {}
    for line in nm_path.read_text(encoding="utf-8").splitlines():
        fields = line.split(maxsplit=3)
        if len(fields) == 4 and fields[2] in ("t", "T") and int(fields[1], 16) > 0:
            symbols[int(fields[0], 16)] = (int(fields[1], 16), fields[3])
    return symbols


def score_real_world(cli: Path, r410_dir: Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for sample in ("lua", "minigzip"):
        binary = r410_dir / sample
        nm_path = r410_dir / f"{sample}.nm"
        if not binary.exists() or not nm_path.exists():
            out[sample] = {"error": f"missing {binary} or {nm_path}"}
            continue
        refs = load_nm_references(nm_path)
        full_res = run_cli(cli, binary, "functions", "--json")
        entry: dict[str, Any] = {
            "reference": len(refs),
            "elapsed_ms": full_res["elapsed_ms"],
            "peak_rss_kb": full_res["peak_rss_kb"],
        }
        if not full_res["ok"]:
            entry["error"] = full_res["stderr"].strip()[:200]
            out[sample] = entry
            continue
        full_cat = json.loads(full_res["stdout"])
        found = {int(k) for k in full_cat["rows"].keys()}
        extras = found - refs.keys()
        spurious = sorted(x for x in extras if any(a < x < a + s for a, (s, _) in refs.items()))
        unwind_end_count = sum(1 for c in full_cat["rows"].values() if c.get("unwind_end") is not None)
        matches = len(found & refs.keys())
        entry.update({
            "found": len(found),
            "total": full_cat.get("total"),
            "truncated": full_cat.get("truncated"),
            "duplicate_starts": full_cat.get("duplicate_starts"),
            "unwind_end_count": unwind_end_count,
            "matches": matches,
            "misses": len(refs.keys() - found),
            "recall": round(matches / len(refs), 4) if refs else 0.0,
            "spurious": len(spurious),
            "spurious_vas": [hex(x) for x in spurious[:10]],
            "unknown": len(extras) - len(spurious),
            "diagnostics": full_cat.get("diagnostics", []),
            "pages": {},
        })
        for limit in (100, 256):
            pages, err, ms, rss = fetch_all_pages(cli, binary, limit)
            if err is not None:
                entry["pages"][str(limit)] = {"passed": False, "error": err, "elapsed_ms": ms, "peak_rss_kb": rss}
            else:
                assert pages is not None
                g = grade_catalog_pages(full_cat, pages, limit)
                g["elapsed_ms"] = ms
                g["peak_rss_kb"] = rss
                entry["pages"][str(limit)] = g
        out[sample] = entry
    return out


# ---------------------------------------------------------------------------
# Synthetic suite scoring
# ---------------------------------------------------------------------------

def score_synthetic(cli: Path, fixtures_dir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    results: dict[str, Any] = {}
    for name, spec in ref["fixtures"].items():
        path = fixtures_dir / name
        full_res = run_cli(cli, path, "functions", "--json")
        item: dict[str, Any] = {
            "kind": spec["kind"],
            "elapsed_ms": full_res["elapsed_ms"],
            "peak_rss_kb": full_res["peak_rss_kb"],
        }
        if not full_res["ok"]:
            item["catalog"] = {"passed": False, "errors": [full_res["stderr"].strip()[:200]]}
            results[name] = item
            continue
        full_cat = json.loads(full_res["stdout"])
        item["catalog"] = grade_synthetic_catalog(full_cat, spec)
        item["found"] = len(full_cat.get("rows", {}))
        item["truncated"] = full_cat.get("truncated")
        item["total"] = full_cat.get("total")
        item["duplicate_starts"] = full_cat.get("duplicate_starts")

        # Pagination checks
        if "page_limits" in spec:
            item["pages"] = {}
            for lim in spec["page_limits"]:
                pages, err, ms, rss = fetch_all_pages(cli, path, lim)
                if err is not None:
                    item["pages"][str(lim)] = {"passed": False, "errors": [err], "elapsed_ms": ms, "peak_rss_kb": rss}
                else:
                    assert pages is not None
                    g = grade_catalog_pages(full_cat, pages, lim)
                    g["elapsed_ms"] = ms
                    g["peak_rss_kb"] = rss
                    item["pages"][str(lim)] = g

            # --after edge cases: midpoint VA and past-end VA
            sorted_vas = sorted(spec["expected_starts"])
            mid_va = sorted_vas[len(sorted_vas) // 2]
            past_va = sorted_vas[-1] + 0x1000
            edge_checks: dict[str, Any] = {}
            for label, va, exp_count in [("midpoint", mid_va, len(sorted_vas) - sorted_vas.index(mid_va) - 1), ("past_end", past_va, 0)]:
                r = run_cli(cli, path, "functions", "--json", "--after", hex(va))
                if not r["ok"]:
                    err = "unsupported_flag" if is_unsupported_flag_error(r["stderr"]) else r["stderr"].strip()[:160]
                    edge_checks[label] = {"passed": False, "error": err}
                else:
                    d = json.loads(r["stdout"])
                    edge_checks[label] = {"passed": len(d.get("rows", {})) == exp_count, "got": len(d.get("rows", {})), "expected": exp_count}
            item["after_edges"] = edge_checks

        # --evidence filter checks
        if "evidence_checks" in spec:
            ev_res: dict[str, Any] = {}
            for ec in spec["evidence_checks"]:
                ev = ec["evidence"]
                r = run_cli(cli, path, "functions", "--json", "--evidence", ev)
                if not r["ok"]:
                    err = "unsupported_flag" if is_unsupported_flag_error(r["stderr"]) else r["stderr"].strip()[:160]
                    ev_res[ev] = {"passed": False, "error": err}
                else:
                    d = json.loads(r["stdout"])
                    got = {int(k) for k in d.get("rows", {}).keys()}
                    exp = set(ec["expected_starts"])
                    ev_res[ev] = {"passed": got == exp, "got": len(got), "expected": len(exp)}
            item["evidence_checks"] = ev_res

        # --no-calls check
        if spec.get("no_calls_removes_only_call_edges"):
            r = run_cli(cli, path, "functions", "--json", "--no-calls")
            if not r["ok"]:
                err = "unsupported_flag" if is_unsupported_flag_error(r["stderr"]) else r["stderr"].strip()[:160]
                item["no_calls_check"] = {"passed": False, "error": err}
            else:
                d = json.loads(r["stdout"])
                has_calls = any(bool(c.get("calls")) for c in d.get("rows", {}).values())
                item["no_calls_check"] = {"passed": not has_calls, "found": len(d.get("rows", {})), "has_calls": has_calls}

        # structure budget checks
        if "budget_checks" in spec:
            bs = spec["budget_checks"]
            start_hex = hex(bs["start"])
            b_out: dict[str, Any] = {}
            cases = [
                ("fallback", ["structure", "--json", "--start", start_hex, "--max-lines", str(bs["fallback_max_lines"])]),
                ("fail", ["structure", "--json", "--start", start_hex, "--max-lines", str(bs["fail_max_lines"])]),
                ("local", ["structure", "--json", "--start", start_hex, "--local"]),
                ("full", ["structure", "--json", "--start", start_hex, "--max-lines", str(bs["full_max_lines"])]),
            ]
            for mode, argv in cases:
                r = run_cli(cli, path, *argv)
                if not r["ok"] and is_unsupported_flag_error(r["stderr"]):
                    b_out[mode] = {"passed": False, "errors": ["unsupported_flag"]}
                else:
                    doc = json.loads(r["stdout"]) if r["ok"] else None
                    b_out[mode] = grade_structure_budget(mode, r, doc, bs)
            item["budget_checks"] = b_out

        results[name] = item
    return results


def summarize(report: dict[str, Any]) -> dict[str, Any]:
    syn = report.get("synthetic", {})
    cat_pass = sum(1 for v in syn.values() if v.get("catalog", {}).get("passed"))
    cat_total = len(syn)
    rw_summary = {}
    for s, v in report.get("real_world", {}).items():
        rw_summary[s] = {
            "found": v.get("found"),
            "reference": v.get("reference"),
            "matches": v.get("matches"),
            "misses": v.get("misses"),
            "recall": v.get("recall"),
            "spurious": v.get("spurious"),
            "unknown": v.get("unknown"),
            "truncated": v.get("truncated"),
            "unwind_end_count": v.get("unwind_end_count"),
            "elapsed_ms": v.get("elapsed_ms"),
            "peak_rss_kb": v.get("peak_rss_kb"),
        }
    return {"synthetic_catalog_passed": f"{cat_pass}/{cat_total}", "real_world": rw_summary}


def main() -> int:
    ap = argparse.ArgumentParser(description="R4.18.1 independent blind scorer.")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--cli", type=Path)
    ap.add_argument("--fixtures-dir", type=Path, default=Path("target/r4181-fixtures"))
    ap.add_argument("--reference", type=Path, default=Path("evaluation/r4181/reference.json"))
    ap.add_argument("--real-world", type=Path)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    if args.cli is None:
        ap.error("--cli is required unless --self-test is passed")

    report: dict[str, Any] = {"cli": str(args.cli)}
    if args.reference.exists() and args.fixtures_dir.exists():
        ref = json.loads(args.reference.read_text(encoding="utf-8"))
        report["synthetic"] = score_synthetic(args.cli, args.fixtures_dir, ref)
    if args.real_world is not None:
        report["real_world"] = score_real_world(args.cli, args.real_world)
    report["summary"] = summarize(report)

    text = json.dumps(report, indent=2) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(f"Wrote report to {args.out}")
    print(json.dumps(report["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
