#!/usr/bin/env python3
"""Independent blind scorer for R4.18.4 analysis diagnostics & P01-P09 regressions.

Pure Python 3 stdlib — zero external packages. Windows & Unix compatible.

Supports:
- `--self-test`: verifies all 8 deterministic seeded-fault detectors.
- `--revium <path>` / `--output <path>`: runs all 9 control groups against the
  supplied Revium CLI binary and writes structured JSON results.
- Automatically invokes `fixtures.py` via `sys.executable` when `--fixtures-dir`
  or `--reference` is missing.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_FIXTURES_DIR = Path("target/r4184-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

EXPECTED_SCHEMA_VERSION = 5
EXPECTED_CACHE_COLUMNS = [
    "input_sha256",
    "debug_sha256",
    "recipe_hash",
    "analysis_version",
    "schema_version",
    "query_kind",
    "scope",
    "flags_hash",
    "payload",
    "payload_sha256",
    "last_used",
]

CACHE_STATUS_RE = re.compile(r"\bcache=(hit|miss|corrupt|bypass)\b")
HEX_VA_RE = re.compile(r"0x[0-9a-fA-F]+")
C_ADD_RE = re.compile(r"\+\s*(0x[0-9a-fA-F]+|\d+)")
CLIKE_ROW_RE = re.compile(r"^(0x[0-9a-fA-F]+(?:\s*,\s*0x[0-9a-fA-F]+)*)\s{2,}(.+)$")


# ---------------------------------------------------------------------------
# Cross-platform subprocess runner with wall time & peak RSS (stdlib only)
# ---------------------------------------------------------------------------

class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.wintypes.DWORD),
        ("PageFaultCount", ctypes.wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _win_peak_rss_mib(handle: Any) -> float | None:
    try:
        pmc = _PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(pmc)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        ok = k32.K32GetProcessMemoryInfo(
            ctypes.c_void_p(int(handle)),
            ctypes.byref(pmc),
            pmc.cb,
        )
        if ok:
            return round(pmc.PeakWorkingSetSize / (1024.0 * 1024.0), 3)
    except Exception:
        return None
    return None


def run_cmd(cli: Path, args: list[str], *, timeout: float = 30.0) -> dict[str, Any]:
    start = time.perf_counter()
    try:
        proc = subprocess.Popen(
            [str(cli), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        return {
            "ok": False, "rc": -1, "stdout": "", "stderr": str(exc),
            "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
            "peak_rss_mib": None, "cache_state": None,
        }

    rss_mib: float | None = None
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        if sys.platform == "win32":
            rss_mib = _win_peak_rss_mib(proc._handle)  # type: ignore[attr-defined]
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout, stderr = proc.communicate()
        return {
            "ok": False, "rc": -1, "stdout": stdout, "stderr": "timeout",
            "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
            "peak_rss_mib": rss_mib, "cache_state": None,
        }

    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
    cm = CACHE_STATUS_RE.search(stderr)
    return {
        "ok": proc.returncode == 0,
        "rc": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "elapsed_ms": elapsed_ms,
        "peak_rss_mib": rss_mib,
        "cache_state": cm.group(1) if cm else None,
    }


def _metric(res: dict[str, Any]) -> dict[str, Any]:
    return {
        "ok": res["ok"],
        "rc": res["rc"],
        "elapsed_ms": res["elapsed_ms"],
        "peak_rss_mib": res["peak_rss_mib"],
        "cache_state": res["cache_state"],
    }


def parse_snapshot_id(stdout: str) -> str | None:
    m = re.search(r"Snapshot\s+([0-9a-f]{64})", stdout)
    return m.group(1) if m else None


def inspect_sqlite_v5(proj: Path) -> dict[str, Any]:
    con = sqlite3.connect(f"{proj.resolve().as_uri()}?mode=ro", uri=True)
    try:
        user_version = con.execute("PRAGMA user_version").fetchone()[0]
        tables = {
            r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        cache_cols: list[str] = []
        cache_versions: list[int] = []
        cache_rows = 0
        if "analysis_cache" in tables:
            cache_cols = [r[1] for r in con.execute("PRAGMA table_info(analysis_cache)").fetchall()]
            cache_rows = con.execute("SELECT COUNT(*) FROM analysis_cache").fetchone()[0]
            if "analysis_version" in cache_cols:
                cache_versions = sorted(
                    {r[0] for r in con.execute("SELECT analysis_version FROM analysis_cache").fetchall()}
                )
        return {
            "user_version": user_version,
            "tables": sorted(tables),
            "analysis_cache_columns": cache_cols,
            "analysis_cache_rows": cache_rows,
            "analysis_versions": cache_versions,
        }
    finally:
        con.close()


# ---------------------------------------------------------------------------
# Pure grading helpers (shared by live checks and all 8 --self-test detectors)
# ---------------------------------------------------------------------------

def grade_semantic_add_vectors(
    *,
    c_like_text: str,
    vectors: list[dict[str, int]],
) -> list[str]:
    """Extract outer constant addend from C-like pseudocode and check concrete 32-bit vectors."""
    errors: list[str] = []
    return_lines = [ln for ln in c_like_text.splitlines() if "return " in ln]
    if not return_lines:
        return_lines = [ln for ln in c_like_text.splitlines() if "eax" in ln]
    found_imm: int | None = None
    for ln in return_lines:
        matches = C_ADD_RE.findall(ln)
        if matches:
            found_imm = int(matches[-1], 0)
            break
    if found_imm is None:
        return ["semantic: could not extract add constant from C-like pseudocode"]
    for vec in vectors:
        got = (vec["rdi_word0"] + found_imm) & 0xFFFF_FFFF
        if got != vec["expected"]:
            errors.append(
                f"semantic: wrong answer for rdi_word0={vec['rdi_word0']} "
                f"(got {got}, expected {vec['expected']}, imm={found_imm})"
            )
    return errors


def grade_clike_source_links(
    *,
    c_like_text: str,
    valid_vas: set[int],
) -> list[str]:
    """Verify every VA prefix printed on C-like output rows maps into the region's lines."""
    errors: list[str] = []
    linked_rows = 0
    for ln in c_like_text.splitlines():
        m = CLIKE_ROW_RE.match(ln.strip())
        if not m:
            continue
        code_part = m.group(2).strip()
        if not code_part or code_part in ("}", "{"):
            continue
        vas = [int(tok, 16) for tok in HEX_VA_RE.findall(m.group(1))]
        if not vas:
            errors.append(f"source_link: unlinked C-like row: {ln!r}")
            continue
        linked_rows += 1
        for va in vas:
            if va not in valid_vas:
                errors.append(f"source_link: VA {va:#x} outside region lines ({code_part!r})")
    if linked_rows == 0:
        errors.append("source_link: zero linked C-like rows found")
    return errors


def grade_stale_cache_invalidation(
    *,
    axis: str,
    cache_state: str | None,
    got_stdout: str,
    expected_stdout: str,
) -> list[str]:
    errors: list[str] = []
    if cache_state != "miss":
        errors.append(f"{axis}: expected cache=miss after invalidation, got cache={cache_state}")
    if got_stdout != expected_stdout:
        errors.append(f"{axis}: output differs from clean --no-cache output")
    return errors


def grade_corrupt_cache_recovery(
    *,
    cache_state: str | None,
    got_stdout: str,
    clean_stdout: str,
    notes_intact: bool,
    edits_intact: bool,
) -> list[str]:
    errors: list[str] = []
    if cache_state != "corrupt":
        errors.append(f"corrupt_payload: expected cache=corrupt, got cache={cache_state}")
    if got_stdout != clean_stdout:
        errors.append("corrupt_payload: output differs from clean --no-cache output")
    if not notes_intact:
        errors.append("corrupt_payload: committed notes lost")
    if not edits_intact:
        errors.append("corrupt_payload: committed edits lost")
    return errors


def grade_budget(
    *,
    label: str,
    elapsed_ms: float,
    max_ms: float,
    peak_rss_mib: float | None = None,
    max_rss_mib: float | None = None,
    record_count: int | None = None,
    max_records: int | None = None,
) -> list[str]:
    errors: list[str] = []
    if elapsed_ms > max_ms:
        errors.append(f"{label}: elapsed {elapsed_ms} ms exceeded budget {max_ms} ms")
    if peak_rss_mib is not None and max_rss_mib is not None and peak_rss_mib > max_rss_mib:
        errors.append(f"{label}: peak RSS {peak_rss_mib} MiB exceeded budget {max_rss_mib} MiB")
    if record_count is not None and max_records is not None and record_count > max_records:
        errors.append(f"{label}: record count {record_count} exceeded budget {max_records}")
    return errors


def grade_flow_diagnostics(
    *,
    report: dict[str, Any],
    expected_flow: str,
    expected_resolved_by: str | None = None,
    require_keys: list[str] | None = None,
    forbid_keys: list[str] | None = None,
    expected_reason_contains: dict[str, str] | None = None,
    expected_sites: dict[str, int | None] | None = None,
) -> list[str]:
    """Validate frozen R4.18.4 Flow & FlowDiagnostics contract."""
    errors: list[str] = []
    flow = report.get("flow", {})
    actual_flow = "Ready" if "Ready" in flow else ("Partial" if "Partial" in flow else "Unknown")
    if actual_flow != expected_flow:
        errors.append(f"flow_parity: expected flow={expected_flow}, got {actual_flow}")

    diag = report.get("diagnostics")
    if not isinstance(diag, dict):
        errors.append("diagnostics: missing 'diagnostics' object on explain --json report")
        return errors

    if expected_flow == "Ready":
        if diag.get("resolved_by") != expected_resolved_by:
            errors.append(
                f"diagnostics: expected resolved_by={expected_resolved_by!r}, "
                f"got {diag.get('resolved_by')!r}"
            )
    else:
        if "resolved_by" in diag and diag["resolved_by"] is not None:
            errors.append(f"diagnostics: resolved_by must be omitted on Partial, got {diag['resolved_by']!r}")

    for k in (require_keys or []):
        entry = diag.get(k)
        if not isinstance(entry, dict) or not entry.get("reason"):
            errors.append(f"diagnostics: missing required secondary diagnostic '{k}'")

    for k in (forbid_keys or []):
        if k in diag and diag[k] is not None:
            errors.append(f"diagnostics: key '{k}' must be omitted, got {diag[k]!r}")

    for k, substr in (expected_reason_contains or {}).items():
        entry = diag.get(k)
        reason = entry.get("reason", "") if isinstance(entry, dict) else ""
        if substr not in reason:
            errors.append(f"diagnostics.{k}.reason expected {substr!r}, got {reason!r}")

    for k, exp_site in (expected_sites or {}).items():
        entry = diag.get(k)
        if not isinstance(entry, dict):
            errors.append(f"diagnostics: missing '{k}' for site check (expected {exp_site!r})")
            continue
        actual_site = entry.get("site")
        if exp_site is None:
            if "site" in entry and actual_site is not None:
                errors.append(f"diagnostics.{k}.site must be omitted/None, got fabricated {actual_site!r}")
        else:
            if actual_site != exp_site:
                expected_hex = hex(exp_site)
                actual_hex = hex(actual_site) if isinstance(actual_site, int) else repr(actual_site)
                errors.append(f"diagnostics.{k}.site expected {expected_hex}, got {actual_hex}")

    return errors


def _summary(passed: bool, errors: list[str], metrics: dict[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"passed": passed and not errors, "errors": errors}
    if metrics:
        out["metrics"] = metrics
    out.update(extra)
    return out


# ---------------------------------------------------------------------------
# 8 deterministic seeded-fault detectors (--self-test)
# ---------------------------------------------------------------------------

def run_self_test() -> int:
    detectors: list[tuple[str, bool, str]] = []

    # 1. Forged return constant in C-like output caught (and valid deref+add passes)
    p1 = grade_semantic_add_vectors(
        c_like_text="0x401000  return (unsigned int)(*(uint32_t*)(rdi_0 + 4) + 40);\n",
        vectors=[{"rdi_word0": 12, "expected": 52}],
    )
    e1 = grade_semantic_add_vectors(
        c_like_text="0x401000  return (unsigned int)(rdi_0 + 41);\n",
        vectors=[{"rdi_word0": 12, "expected": 52}],
    )
    detectors.append(("seeded_wrong_semantic_answer", (not p1) and bool(e1), f"pos={p1} neg={e1}"))

    # 2. Mutated/out-of-region VA in C-like span line caught (and valid links pass)
    p2 = grade_clike_source_links(
        c_like_text="0x401000, 0x401002  return (unsigned int)(rdi_0 + 40);\n",
        valid_vas={0x401000, 0x401002, 0x401005},
    )
    e2 = grade_clike_source_links(
        c_like_text="0x409999  return (unsigned int)(rdi_0 + 40);\n",
        valid_vas={0x401000, 0x401002, 0x401005},
    )
    detectors.append(("seeded_broken_source_link", (not p2) and bool(e2), f"pos={p2} neg={e2}"))

    # 3. Mutated analysis_version returning cache=hit caught (and cache=miss + matching output passes)
    p3 = grade_stale_cache_invalidation(
        axis="analysis_version=13",
        cache_state="miss",
        got_stdout='{"flow":{"Ready":{}},"diagnostics":{"resolved_by":"direct"}}',
        expected_stdout='{"flow":{"Ready":{}},"diagnostics":{"resolved_by":"direct"}}',
    )
    e3 = grade_stale_cache_invalidation(
        axis="analysis_version=13",
        cache_state="hit",
        got_stdout='{"flow":{"Ready":{}}}',
        expected_stdout='{"flow":{"Ready":{}},"diagnostics":{"resolved_by":"direct"}}',
    )
    detectors.append(("seeded_stale_cache_hit", (not p3) and len(e3) >= 2, f"pos={p3} neg={e3}"))

    # 4. Bit-flipped payload returning cache=hit instead of cache=corrupt caught (and clean recovery passes)
    p4 = grade_corrupt_cache_recovery(
        cache_state="corrupt",
        got_stdout="CLEAN",
        clean_stdout="CLEAN",
        notes_intact=True,
        edits_intact=True,
    )
    e4 = grade_corrupt_cache_recovery(
        cache_state="hit",
        got_stdout="CORRUPT",
        clean_stdout="CLEAN",
        notes_intact=True,
        edits_intact=True,
    )
    detectors.append(("seeded_corrupt_cache_accepted", (not p4) and len(e4) >= 2, f"pos={p4} neg={e4}"))

    # 5. Exceeded latency / RSS / record-count budget caught (and within-budget passes)
    p5 = grade_budget(
        label="synthetic_budget",
        elapsed_ms=100.0, max_ms=5000.0,
        peak_rss_mib=12.0, max_rss_mib=128.0,
        record_count=10, max_records=100,
    )
    e5 = grade_budget(
        label="synthetic_budget",
        elapsed_ms=9000.0, max_ms=5000.0,
        peak_rss_mib=256.0, max_rss_mib=128.0,
        record_count=150, max_records=100,
    )
    detectors.append(("seeded_budget_overrun", (not p5) and len(e5) == 3, f"pos={p5} neg={e5}"))

    # 6. Missing secondary diagnostic (`summary` or `abi`) on Partial caught (and complete passes)
    p6 = grade_flow_diagnostics(
        report={
            "flow": {"Partial": "local listing only, callees not expanded"},
            "diagnostics": {
                "first": {"reason": "local listing only, callees not expanded"},
                "summary": {"reason": "opaque effect at 0x401007", "site": 0x401007},
                "abi": {"reason": "opaque effect at 0x401007", "site": 0x401007},
            },
        },
        expected_flow="Partial",
        require_keys=["first", "summary", "abi"],
    )
    e6 = grade_flow_diagnostics(
        report={
            "flow": {"Partial": "local listing only, callees not expanded"},
            "diagnostics": {"first": {"reason": "local listing only, callees not expanded"}},
        },
        expected_flow="Partial",
        require_keys=["first", "summary", "abi"],
    )
    detectors.append(("seeded_dropped_secondary_diagnostic", (not p6) and len(e6) == 2, f"pos={p6} neg={e6}"))

    # 7. Fabricated non-null site when expected None, or wrong abi.site VA caught (and exact sites pass)
    p7 = grade_flow_diagnostics(
        report={
            "flow": {"Partial": "no direct calls"},
            "diagnostics": {
                "first": {"reason": "indirect", "site": 0x401000},
                "summary": {"reason": "no direct calls to summarize"},
                "abi": {"reason": "unresolved caller edge", "site": 0x401000},
            },
        },
        expected_flow="Partial",
        expected_sites={"summary": None, "abi": 0x401000},
    )
    e7a = grade_flow_diagnostics(
        report={
            "flow": {"Partial": "no direct calls"},
            "diagnostics": {
                "first": {"reason": "indirect"},
                "summary": {"reason": "no direct calls to summarize", "site": 0x401000},
                "abi": {"reason": "unresolved caller edge", "site": 0x401099},
            },
        },
        expected_flow="Partial",
        expected_sites={"summary": None, "abi": 0x401000},
    )
    detectors.append(("seeded_fabricated_or_wrong_site", (not p7) and len(e7a) == 2, f"pos={p7} neg={e7a}"))

    # 8. Non-returning control unexpectedly turning Ready or returning control turning Partial caught
    p8 = grade_flow_diagnostics(
        report={
            "flow": {"Ready": {}},
            "diagnostics": {
                "resolved_by": "abi_calls",
                "first": {"reason": "x"},
                "summary": {"reason": "y"},
            },
        },
        expected_flow="Ready",
        expected_resolved_by="abi_calls",
        require_keys=["first", "summary"],
        forbid_keys=["abi"],
    )
    e8a = grade_flow_diagnostics(
        report={"flow": {"Ready": {}}, "diagnostics": {"resolved_by": "abi_calls"}},
        expected_flow="Partial",
    )
    e8b = grade_flow_diagnostics(
        report={"flow": {"Partial": "unbalanced"}, "diagnostics": {"first": {"reason": "x"}}},
        expected_flow="Ready",
        expected_resolved_by="abi_calls",
    )
    detectors.append(("seeded_flow_parity_drift", (not p8) and bool(e8a) and bool(e8b), f"pos={p8} neg={e8a}/{e8b}"))

    all_ok = True
    for name, caught, detail in detectors:
        status = "PASS" if caught else "FAIL"
        if not caught:
            all_ok = False
        print(f"[self-test] {status}  {name}  ({detail})")
    passed = sum(1 for _, c, _ in detectors if c)
    print(f"[self-test] {passed}/{len(detectors)} seeded fault detectors passed")
    return 0 if all_ok else 1


# ---------------------------------------------------------------------------
# Control groups 1..9
# ---------------------------------------------------------------------------

def _load_json(res: dict[str, Any], label: str) -> tuple[dict[str, Any] | None, str | None]:
    if not res["ok"]:
        return None, f"{label}: command failed (rc={res['rc']}): {res['stderr'].strip()[:200]}"
    try:
        return json.loads(res["stdout"]), None
    except json.JSONDecodeError as exc:
        return None, f"{label}: invalid JSON ({exc})"


def eval_group1_diag_masked_opaque(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    spec = ref["groups"]["diag_masked_opaque"]
    path = fdir / spec["file"]
    r = run_cmd(cli, [str(path), "explain", "--local", "--start", hex(spec["caller_va"]), "--json"])
    doc, err = _load_json(r, "explain --local")
    if err or doc is None:
        return _summary(False, [err or "missing report"], {"explain": _metric(r)})
    errors = grade_flow_diagnostics(
        report=doc,
        expected_flow=spec["expected_flow"],
        require_keys=["first", "summary", "abi"],
        expected_reason_contains={"first": spec["expected_first_reason"]},
        expected_sites={"first": spec["expected_first_site"], "abi": spec["expected_abi_site"]},
    )
    return _summary(not errors, errors, {"explain": _metric(r), "diagnostics": doc.get("diagnostics")})


def eval_group2_diag_nonreturn_pair(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    spec = ref["groups"]["diag_nonreturn_and_returning_pair"]
    path = fdir / spec["file"]
    errors: list[str] = []

    r_nr = run_cmd(cli, [str(path), "explain", "--start", hex(spec["caller_nonret_va"]), "--json"])
    doc_nr, err_nr = _load_json(r_nr, "caller_nonret explain")
    if err_nr or doc_nr is None:
        errors.append(err_nr or "caller_nonret missing report")
    else:
        errors += [
            f"nonret: {e}" for e in grade_flow_diagnostics(
                report=doc_nr,
                expected_flow=spec["nonreturn_expected_flow"],
                require_keys=["first", "summary", "abi"],
                expected_sites={
                    "summary": spec["caller_nonret_va"],
                    "abi": spec["nonreturn_expected_abi_site"],
                },
            )
        ]
        first_site = (doc_nr.get("diagnostics") or {}).get("first", {}).get("site")
        if not isinstance(first_site, int):
            errors.append(f"nonret: diagnostics.first.site expected int VA, got {first_site!r}")

    r_ret = run_cmd(cli, [str(path), "explain", "--start", hex(spec["caller_returning_va"]), "--json"])
    doc_ret, err_ret = _load_json(r_ret, "caller_returning explain")
    if err_ret or doc_ret is None:
        errors.append(err_ret or "caller_returning missing report")
    else:
        errors += [
            f"returning: {e}" for e in grade_flow_diagnostics(
                report=doc_ret,
                expected_flow=spec["returning_expected_flow"],
                expected_resolved_by=spec["returning_expected_resolved_by"],
                require_keys=["first", "summary"],
                forbid_keys=["abi"],
                expected_sites={"summary": spec["caller_returning_va"]},
            )
        ]
        ret_first_site = (doc_ret.get("diagnostics") or {}).get("first", {}).get("site")
        if not isinstance(ret_first_site, int):
            errors.append(f"returning: diagnostics.first.site expected int VA, got {ret_first_site!r}")
        r_clike = run_cmd(cli, [str(path), "pseudocode", "--start", hex(spec["caller_returning_va"]), "--c-like"])
        if not r_clike["ok"]:
            errors.append(f"returning: pseudocode --c-like failed: {r_clike['stderr'].strip()[:160]}")
        else:
            valid_vas = {int(k) for k in doc_ret.get("graph", {}).get("lines", {}).keys()}
            errors += [f"returning: {e}" for e in grade_clike_source_links(c_like_text=r_clike["stdout"], valid_vas=valid_vas)]

    return _summary(
        not errors,
        errors,
        {
            "nonret": _metric(r_nr),
            "returning": _metric(r_ret),
            "nonret_diagnostics": doc_nr.get("diagnostics") if doc_nr else None,
            "returning_diagnostics": doc_ret.get("diagnostics") if doc_ret else None,
        },
    )


def eval_group3_diag_unresolved_and_direct(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    spec = ref["groups"]["diag_unresolved_and_direct"]
    path = fdir / spec["file"]
    errors: list[str] = []

    r_ind = run_cmd(cli, [str(path), "explain", "--start", hex(spec["indirect_va"]), "--json"])
    doc_ind, err_ind = _load_json(r_ind, "indirect_jmp_fn explain")
    if err_ind or doc_ind is None:
        errors.append(err_ind or "indirect_jmp_fn missing report")
    else:
        errors += [
            f"indirect: {e}" for e in grade_flow_diagnostics(
                report=doc_ind,
                expected_flow=spec["indirect_expected_flow"],
                require_keys=["first", "summary", "abi"],
                expected_reason_contains={"summary": spec["indirect_expected_summary_reason"]},
                expected_sites={
                    "summary": spec["indirect_expected_summary_site"],
                    "abi": spec["indirect_expected_abi_site"],
                },
            )
        ]

    r_dir = run_cmd(cli, [str(path), "explain", "--start", hex(spec["direct_va"]), "--json"])
    doc_dir, err_dir = _load_json(r_dir, "direct_ready_fn explain")
    if err_dir or doc_dir is None:
        errors.append(err_dir or "direct_ready_fn missing report")
    else:
        errors += [
            f"direct: {e}" for e in grade_flow_diagnostics(
                report=doc_dir,
                expected_flow=spec["direct_expected_flow"],
                expected_resolved_by=spec["direct_expected_resolved_by"],
                forbid_keys=["first", "summary", "abi"],
            )
        ]

    return _summary(
        not errors,
        errors,
        {
            "indirect": _metric(r_ind),
            "direct": _metric(r_dir),
            "indirect_diagnostics": doc_ind.get("diagnostics") if doc_ind else None,
            "direct_diagnostics": doc_dir.get("diagnostics") if doc_dir else None,
        },
    )


def eval_group4_p01_p02(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    spec = ref["groups"]["p01_p02_coordinates_and_names"]
    named = fdir / spec["named_file"]
    stripped = fdir / spec["stripped_file"]
    errors: list[str] = []

    r_info = run_cmd(cli, [str(named), "info"])
    if not r_info["ok"] or "zero-fill" not in r_info["stdout"]:
        errors.append("P01: info missing zero-fill segment report")

    r_f2v = run_cmd(cli, [str(named), "map", hex(spec["code_file_offset"]), "--from-file"])
    if not r_f2v["ok"] or hex(spec["code_va"]) not in r_f2v["stdout"]:
        errors.append(f"P01: map --from-file did not resolve to {hex(spec['code_va'])}")

    r_bss = run_cmd(cli, [str(named), "map", hex(spec["bss_va"])])
    if not r_bss["ok"] or "zero-fill (no file byte)" not in r_bss["stdout"]:
        errors.append(f"P01: .bss VA {hex(spec['bss_va'])} did not report zero-fill (no file byte)")

    r_dup = run_cmd(cli, [str(named), "symbols", spec["duplicate_leaf"]])
    if not r_dup["ok"]:
        errors.append("P02: duplicate leaf symbol search failed")
    else:
        for qname in spec["qualified_names"]:
            if qname not in r_dup["stdout"]:
                errors.append(f"P02: ambiguous search missing {qname!r}")

    r_qual = run_cmd(cli, [str(named), "symbols", spec["qualified_names"][0]])
    if not r_qual["ok"] or spec["qualified_names"][0] not in r_qual["stdout"]:
        errors.append("P02: qualified symbol search failed")
    elif spec["qualified_names"][1] in r_qual["stdout"]:
        errors.append("P02: qualified symbol search unexpectedly returned sibling namespace symbol")

    r_list = run_cmd(cli, [str(stripped), "listing", hex(spec["code_va"]), "--count", "3"])
    if not r_list["ok"] or hex(spec["code_va"]) not in r_list["stdout"]:
        errors.append("P02: stripped twin byte-backed listing failed")

    return _summary(not errors, errors, {"info": _metric(r_info), "bss_map": _metric(r_bss), "stripped_listing": _metric(r_list)})


def eval_group5_p03_p06(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    spec = ref["groups"]["p03_p06_project_durability_and_edits"]
    src = fdir / spec["fixture_file"]
    va_hex = hex(spec["va"])
    errors: list[str] = []

    proj1 = tmp / "p03_p06_a.revium"
    proj2 = tmp / "p03_p06_b.revium"
    r_imp1 = run_cmd(cli, [str(src), "import", str(proj1)])
    snap1 = parse_snapshot_id(r_imp1["stdout"])
    if not r_imp1["ok"] or not snap1:
        return _summary(False, ["P03: initial import failed"], {"import1": _metric(r_imp1)})

    r_note = run_cmd(cli, [str(proj1), "note", snap1, va_hex, "p03-note-keep"])
    r_ren = run_cmd(cli, [str(proj1), "edit", snap1, "0", va_hex, "rename", "p06_label_v1"])
    r_ren2 = run_cmd(cli, [str(proj1), "edit", snap1, "1", va_hex, "rename", "p06_label_v2"])
    if not (r_note["ok"] and r_ren["ok"] and r_ren2["ok"]):
        errors.append("P03/P06: note/rename edits failed")

    r_ver = run_cmd(cli, [str(proj1), "verify"])
    r_rep = run_cmd(cli, [str(proj1), "replay"])
    if not r_ver["ok"] or not r_rep["ok"] or "Replay matched" not in r_rep["stdout"]:
        errors.append("P03/P06: verify or replay failed after display edits")

    exp_path = tmp / "p06_export.json"
    bak_path = tmp / "p06_backup.revium"
    r_exp = run_cmd(cli, [str(proj1), "export", str(exp_path)])
    r_bak = run_cmd(cli, [str(proj1), "backup", str(bak_path)])
    if not (r_exp["ok"] and exp_path.exists() and r_bak["ok"] and bak_path.exists()):
        errors.append("P03/P06: export or backup failed")

    # No-clobber check on existing destination
    sentinel_exp = tmp / "existing_p06_export.json"
    sentinel_bak = tmp / "existing_p06_backup.revium"
    sentinel_exp.write_bytes(b"KEEP-EXP")
    sentinel_bak.write_bytes(b"KEEP-BAK")
    r_ce = run_cmd(cli, [str(proj1), "export", str(sentinel_exp)])
    r_cb = run_cmd(cli, [str(proj1), "backup", str(sentinel_bak)])
    if r_ce["ok"] or sentinel_exp.read_bytes() != b"KEEP-EXP":
        errors.append("P06: export clobbered existing file")
    if r_cb["ok"] or sentinel_bak.read_bytes() != b"KEEP-BAK":
        errors.append("P06: backup clobbered existing file")

    # Undo restores p06_label_v1
    r_undo = run_cmd(cli, [str(proj1), "edit", snap1, "2", va_hex, "undo"])
    r_show = run_cmd(cli, [str(proj1), "show"])
    if not r_undo["ok"] or "p06_label_v1" not in r_show["stdout"] or "p03-note-keep" not in r_show["stdout"]:
        errors.append("P06: undo did not restore prior label while keeping committed note")

    # Clean re-import semantic digest parity
    r_imp2 = run_cmd(cli, [str(src), "import", str(proj2)])
    snap2 = parse_snapshot_id(r_imp2["stdout"])
    if not r_imp2["ok"] or snap2 != snap1:
        errors.append(f"P03: clean re-import snapshot mismatch ({snap1} vs {snap2})")

    return _summary(not errors, errors, {"import1": _metric(r_imp1), "verify": _metric(r_ver), "backup": _metric(r_bak)})


def eval_group6_p04_p05(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    spec = ref["groups"]["p04_p05_structure_and_pe"]
    elf = fdir / spec["elf_file"]
    pe = fdir / spec["pe_file"]
    errors: list[str] = []

    r_st = run_cmd(cli, [str(elf), "structure", "--start", hex(spec["caller_va"]), "--json"])
    st_doc, err = _load_json(r_st, "P04 structure")
    if err or st_doc is None:
        errors.append(err or "P04 structure missing")
    else:
        edges = st_doc.get("edges", [])
        has_call_to_callee = any(
            e.get("kind") == "Call" and e.get("to") == spec["callee_va"] for e in edges
        )
        has_unresolved_gap = (
            any(e.get("to") is None for e in edges)
            or str(spec["gap_va"]) in st_doc.get("gaps", {})
        )
        if not has_call_to_callee:
            errors.append(f"P04: missing Call edge to callee {hex(spec['callee_va'])}")
        if not has_unresolved_gap:
            errors.append("P04: unresolved branch gap missing from structure JSON")

    r_xr = run_cmd(cli, [str(elf), "xrefs", "--start", hex(spec["caller_va"]), "--va", hex(spec["callee_va"]), "--json"])
    xr_doc, err_xr = _load_json(r_xr, "P04 xrefs")
    if err_xr or xr_doc is None:
        errors.append(err_xr or "P04 xrefs missing")
    else:
        xr_node = xr_doc.get("xrefs", xr_doc) if isinstance(xr_doc, dict) else {}
        incoming = xr_node.get("incoming", []) if isinstance(xr_node, dict) else []
        edges = xr_node.get("edges", []) if isinstance(xr_node, dict) else []
        found_call_site = any(
            isinstance(item, dict)
            and (item.get("from") == spec["call_site_va"] or item.get("site") == spec["call_site_va"])
            for item in (*incoming, *edges)
        )
        if not found_call_site:
            errors.append(
                f"P04: structured xrefs did not link caller site {spec['call_site_va']} ({hex(spec['call_site_va'])})"
            )

    r_pe_fn = run_cmd(cli, [str(pe), "functions", "--json"])
    pe_fn, err_pfn = _load_json(r_pe_fn, "P05 pe functions")
    if err_pfn or pe_fn is None:
        errors.append(err_pfn or "P05 pe functions missing")
    elif str(spec["pe_entry_va"]) not in pe_fn.get("rows", {}):
        errors.append(f"P05: stripped PE32+ entry {hex(spec['pe_entry_va'])} missing from functions")

    r_pe_st = run_cmd(cli, [str(pe), "structure", "--start", hex(spec["pe_entry_va"]), "--json"])
    pe_st, err_pst = _load_json(r_pe_st, "P05 pe structure")
    if err_pst or pe_st is None:
        errors.append(err_pst or "P05 pe structure missing")
    else:
        if pe_st.get("root") != spec["pe_entry_va"]:
            errors.append(f"P05: pe structure root={pe_st.get('root')}, expected {spec['pe_entry_va']}")
        if not pe_st.get("blocks"):
            errors.append("P05: pe structure returned no blocks")
        if pe_st.get("gaps"):
            errors.append(f"P05: unexpected gaps in stripped PE32+ leaf: {pe_st.get('gaps')}")

    r_pe_ex = run_cmd(cli, [str(pe), "explain", "--start", hex(spec["pe_entry_va"]), "--json"])
    pe_ex, err_pex = _load_json(r_pe_ex, "P05 pe explain")
    if err_pex or pe_ex is None:
        errors.append(err_pex or "P05 pe explain missing")
    elif "Ready" not in pe_ex.get("flow", {}):
        errors.append("P05: stripped PE32+ leaf explain did not resolve Ready")

    return _summary(not errors, errors, {"elf_structure": _metric(r_st), "elf_xrefs": _metric(r_xr), "pe_explain": _metric(r_pe_ex)})


def eval_group7_p07_p08(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    spec = ref["groups"]["p07_p08_semantics_and_types"]
    path = fdir / spec["file"]
    errors: list[str] = []

    p07_hex = hex(spec["p07_field_va"])
    r_ex = run_cmd(cli, [str(path), "explain", "--start", p07_hex, "--json"])
    ex_doc, err = _load_json(r_ex, "P07 explain")
    if err or ex_doc is None:
        errors.append(err or "P07 explain missing")
    elif "Ready" not in ex_doc.get("flow", {}):
        errors.append("P07: closed 32-bit field read + add did not resolve Ready")

    r_clike = run_cmd(cli, [str(path), "pseudocode", "--start", p07_hex, "--c-like"])
    if not r_clike["ok"]:
        errors.append("P07: pseudocode --c-like failed")
    else:
        errors += grade_semantic_add_vectors(c_like_text=r_clike["stdout"], vectors=spec["p07_vectors"])
        if ex_doc is not None:
            valid_vas = {int(k) for k in ex_doc.get("graph", {}).get("lines", {}).keys()}
            errors += grade_clike_source_links(c_like_text=r_clike["stdout"], valid_vas=valid_vas)

    # Reversible set-type / reset-type-decision / undo on ambiguous layout
    proj = tmp / "p07_types.revium"
    ambig_hex = hex(spec["p07_ambig_va"])
    r_imp = run_cmd(cli, [str(path), "import", str(proj)])
    snap = parse_snapshot_id(r_imp["stdout"])
    if not r_imp["ok"] or not snap:
        errors.append("P07: import failed for type decision test")
    else:
        r_set = run_cmd(cli, [str(proj), "edit", snap, "0", ambig_hex, "set-type", "layout:rdi", "struct"])
        r_t1 = run_cmd(cli, [str(proj), "inspect", "types", "--start", ambig_hex, "--json"])
        t1, e1 = _load_json(r_t1, "P07 types after set-type")
        if not r_set["ok"] or e1 or t1 is None:
            errors.append(e1 or "P07: set-type failed")
        else:
            decs1 = t1.get("analyst_decisions") or []
            if not any(
                isinstance(d, dict) and d.get("target") == "layout:rdi" and d.get("spec") == "struct"
                for d in decs1
            ):
                errors.append(f"P07: analyst_decisions missing layout:rdi=struct after set-type: {decs1!r}")
            if not t1.get("layouts"):
                errors.append("P07: inferred layout lost after set-type")
        r_rst = run_cmd(cli, [str(proj), "edit", snap, "1", ambig_hex, "reset-type-decision", "layout:rdi"])
        r_t2 = run_cmd(cli, [str(proj), "inspect", "types", "--start", ambig_hex, "--json"])
        t2, _ = _load_json(r_t2, "P07 types after reset")
        if not r_rst["ok"] or not t2 or t2.get("analyst_decisions"):
            errors.append("P07: reset-type-decision did not clear analyst_decisions")
        r_undo = run_cmd(cli, [str(proj), "edit", snap, "2", ambig_hex, "undo"])
        r_t3 = run_cmd(cli, [str(proj), "inspect", "types", "--start", ambig_hex, "--json"])
        t3, _ = _load_json(r_t3, "P07 types after undo")
        if not r_undo["ok"] or not t3 or not t1 or t3.get("analyst_decisions") != t1.get("analyst_decisions"):
            errors.append("P07: undo did not restore exact analyst_decisions")

    # P08: arithmetic next to opaque cpuid -> Partial with exact opaque VA, listing available
    p08_hex = hex(spec["p08_va"])
    r_p8 = run_cmd(cli, [str(path), "explain", "--start", p08_hex, "--json"])
    p8_doc, e8 = _load_json(r_p8, "P08 explain")
    if e8 or p8_doc is None:
        errors.append(e8 or "P08 explain missing")
    else:
        partial_msg = p8_doc.get("flow", {}).get("Partial")
        if not isinstance(partial_msg, str):
            errors.append("P08: arithmetic next to cpuid unexpectedly did not stay Partial")
        elif hex(spec["p08_opaque_va"]) not in partial_msg:
            errors.append(f"P08: opaque VA {hex(spec['p08_opaque_va'])} missing from Partial message {partial_msg!r}")

    r_p8_list = run_cmd(cli, [str(path), "listing", p08_hex, "--count", "4"])
    if not r_p8_list["ok"] or hex(spec["p08_opaque_va"]) not in r_p8_list["stdout"]:
        errors.append("P08: listing unavailable for opaque region")

    return _summary(not errors, errors, {"p07_explain": _metric(r_ex), "p08_explain": _metric(r_p8)})


def _mcp_exchange(cli: Path, view_path: Path, grant: str, snap: str) -> tuple[list[str], dict[str, Any]]:
    """Run live stdio MCP JSON-RPC session against a prepared view."""
    errors: list[str] = []
    info: dict[str, Any] = {}
    proc = subprocess.Popen(
        [str(cli), str(view_path), "mcp", "--grant", grant, "--ttl", "60"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.stdin is not None and proc.stdout is not None

    def send(msg: dict[str, Any]) -> None:
        proc.stdin.write(json.dumps(msg) + "\n")  # type: ignore[union-attr]
        proc.stdin.flush()  # type: ignore[union-attr]

    def recv() -> dict[str, Any]:
        line = proc.stdout.readline()  # type: ignore[union-attr]
        if not line:
            raise RuntimeError("MCP server closed stdout unexpectedly")
        return json.loads(line)

    try:
        send({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "revium-r4184-scorer", "version": "1.0"},
            },
        })
        init_res = recv()
        if "result" not in init_res:
            errors.append(f"P09: MCP initialize failed: {init_res}")
            return errors, info
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})

        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools_res = recv()
        tool_names = [t["name"] for t in tools_res.get("result", {}).get("tools", [])]
        info["tools"] = tool_names
        if "describe_view" not in tool_names or "list_entities" not in tool_names:
            errors.append(f"P09: unexpected tools/list: {tool_names}")

        send({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "describe_view", "arguments": {}}})
        desc = recv().get("result", {}).get("structuredContent", {})
        view_id = desc.get("view")
        if desc.get("snapshot") != snap or not view_id:
            errors.append("P09: describe_view snapshot/view mismatch")

        # Paginated read (limit=2)
        send({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "list_entities", "arguments": {"view": view_id, "snapshot": snap, "limit": 2}},
        })
        page1 = recv().get("result", {}).get("structuredContent", {})
        recs1 = page1.get("records", [])
        if not recs1 or len(recs1) > 2:
            errors.append(f"P09: invalid paginated record count: {len(recs1)}")
        first_id = recs1[0]["id"] if recs1 else None
        if page1.get("truncated") and page1.get("next_cursor"):
            send({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {
                    "name": "list_entities",
                    "arguments": {"view": view_id, "snapshot": snap, "limit": 2, "cursor": page1["next_cursor"]},
                },
            })
            page2 = recv().get("result", {}).get("structuredContent", {})
            recs2 = page2.get("records", [])
            info["page2_count"] = len(recs2)
            ids1 = {r.get("id") for r in recs1}
            ids2 = {r.get("id") for r in recs2}
            if not recs2 or not ids1.isdisjoint(ids2):
                errors.append(f"P09: page 2 invalid or overlapped page 1 (p1={ids1}, p2={ids2})")

        # Evidence citation check
        if first_id:
            send({
                "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": {"name": "get_evidence", "arguments": {"view": view_id, "snapshot": snap, "fact": first_id}},
            })
            ev = recv().get("result", {}).get("structuredContent", {})
            if not ev.get("records") or not ev["records"][0].get("va"):
                errors.append("P09: get_evidence missing VA citation")

        # Out-of-scope denied
        send({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "get_evidence", "arguments": {"view": view_id, "snapshot": snap, "fact": "nonexistent:out_of_scope"}},
        })
        oos = recv().get("result", {})
        if not oos.get("isError"):
            errors.append("P09: out-of-scope read was NOT denied")

        # Pseudocode parity check
        send({
            "jsonrpc": "2.0", "id": 8, "method": "tools/call",
            "params": {
                "name": "get_listing",
                "arguments": {"view": view_id, "snapshot": snap, "representation": "pseudocode", "limit": 50},
            },
        })
        pc_page = recv().get("result", {}).get("structuredContent", {})
        pc_recs = pc_page.get("records", [])
        info["pseudocode_records"] = len(pc_recs)
        info["pseudocode_texts"] = [r.get("text", "") for r in pc_recs if isinstance(r, dict)]
        if not pc_recs:
            errors.append("P09: MCP get_listing(pseudocode) returned zero records")
    except Exception as exc:
        errors.append(f"P09: MCP exchange exception: {exc}")
    finally:
        if proc.stdin:
            proc.stdin.close()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    return errors, info


def eval_group8_p09_mcp_parity(
    cli: Path,
    fdir: Path,
    ref: dict[str, Any],
    tmp: Path,
    *,
    allow_no_extensions: bool = False,
) -> dict[str, Any]:
    spec = ref["groups"]["p09_mcp_parity"]
    src = fdir / spec["fixture_file"]
    va_hex = hex(spec["va"])
    errors: list[str] = []

    # Native CLI always works with extensions disabled
    r_info = run_cmd(cli, [str(src), "info"])
    r_pc = run_cmd(cli, [str(src), "pseudocode", "--start", va_hex, "--c-like"])
    if not r_info["ok"] or not r_pc["ok"]:
        errors.append("P09: native CLI failed without extensions")

    r_help = run_cmd(cli, [str(src), "--help"])
    has_extensions = ("prepare" in r_help["stdout"]) and ("mcp" in r_help["stdout"])
    if not has_extensions:
        if not allow_no_extensions:
            errors.append("P09: binary built without --features extensions (pass --allow-no-extensions to allow native-only check)")
        return _summary(
            not errors,
            errors,
            {"native_info": _metric(r_info), "native_pseudocode": _metric(r_pc)},
            mcp_mode="extensions_disabled",
            mcp_skipped_reason="binary built without --features extensions",
        )

    proj = tmp / "p09.revium"
    view_path = tmp / "p09_view.json"
    r_imp = run_cmd(cli, [str(src), "import", str(proj)])
    snap = parse_snapshot_id(r_imp["stdout"])
    if not r_imp["ok"] or not snap:
        return _summary(False, ["P09: import failed"], {"import": _metric(r_imp)}, mcp_mode="live_stdio")

    r_prep = run_cmd(cli, [str(proj), "prepare", str(view_path), "--start", va_hex, "--c-like"])
    if not r_prep["ok"]:
        return _summary(False, [f"P09: prepare failed: {r_prep['stderr'].strip()[:200]}"], mcp_mode="live_stdio")

    r_prev = run_cmd(cli, [str(view_path), "preview"])
    m = re.search(r"SHA-256\s+([0-9a-f]{64})", r_prev["stdout"])
    if not r_prev["ok"] or not m:
        return _summary(False, ["P09: preview failed or missing SHA-256 grant"], mcp_mode="live_stdio")
    grant = m.group(1)

    mcp_errs, mcp_info = _mcp_exchange(cli, view_path, grant, snap)
    errors += mcp_errs
    mcp_pc_lines = [t.strip() for t in mcp_info.get("pseudocode_texts", []) if t.strip()]
    cli_pc_lines = [
        m.group(2).strip()
        for ln in r_pc["stdout"].splitlines()
        if (m := CLIKE_ROW_RE.match(ln.strip())) and m.group(2).strip()
    ]
    if cli_pc_lines and mcp_pc_lines != cli_pc_lines:
        errors.append(
            f"P09: MCP pseudocode lines differ from CLI --c-like (mcp={mcp_pc_lines!r}, cli={cli_pc_lines!r})"
        )
    return _summary(not errors, errors, {"native_info": _metric(r_info), "mcp": mcp_info}, mcp_mode="live_stdio")


def eval_group9_cache_and_budgets(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    spec = ref["groups"]["cache_and_budget_controls"]
    budgets = ref["budgets"]
    src = fdir / spec["fixture_file"]
    va_hex = hex(spec["va"])
    errors: list[str] = []
    metrics: dict[str, Any] = {}

    proj = tmp / "g9_cache.revium"
    r_imp = run_cmd(cli, [str(src), "import", str(proj)])
    snap = parse_snapshot_id(r_imp["stdout"])
    if not r_imp["ok"] or not snap:
        return _summary(False, ["cache: import failed"], {"import": _metric(r_imp)})

    run_cmd(cli, [str(proj), "note", snap, va_hex, "g9-keep-note"])
    run_cmd(cli, [str(proj), "edit", snap, "0", va_hex, "rename", "g9_keep_label"])

    r_cold = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", va_hex, "--json"])
    r_warm = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", va_hex, "--json"])
    r_nc = run_cmd(cli, ["--stats", str(proj), "inspect", "--no-cache", "explain", "--start", va_hex, "--json"])
    metrics["cold"] = _metric(r_cold)
    metrics["warm"] = _metric(r_warm)
    metrics["no_cache"] = _metric(r_nc)

    if r_cold["cache_state"] != "miss":
        errors.append(f"cache: cold expected cache=miss, got cache={r_cold['cache_state']}")
    if r_warm["cache_state"] != "hit":
        errors.append(f"cache: warm expected cache=hit, got cache={r_warm['cache_state']}")
    if r_nc["cache_state"] != "bypass":
        errors.append(f"cache: --no-cache expected cache=bypass, got cache={r_nc['cache_state']}")
    if r_warm["stdout"] != r_nc["stdout"]:
        errors.append("cache: warm stdout differs from --no-cache stdout")

    schema = inspect_sqlite_v5(proj)
    metrics["schema"] = schema
    if schema["user_version"] != spec["expected_schema_version"]:
        errors.append(f"schema: user_version={schema['user_version']}, expected {spec['expected_schema_version']}")
    if schema["analysis_cache_columns"] != EXPECTED_CACHE_COLUMNS:
        errors.append(
            f"schema: analysis_cache columns={schema['analysis_cache_columns']}, "
            f"expected {EXPECTED_CACHE_COLUMNS}"
        )
    if schema["analysis_versions"] != [spec["expected_analysis_version"]]:
        errors.append(
            f"analysis_version: SQLite analysis_cache recorded {schema['analysis_versions']}, "
            f"expected [{spec['expected_analysis_version']}]"
        )

    # Mutate analysis_version -> stale version (13) must miss
    con = sqlite3.connect(str(proj))
    try:
        con.execute("UPDATE analysis_cache SET analysis_version = ?", (spec["stale_analysis_version"],))
        con.commit()
    finally:
        con.close()
    r_stale = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", va_hex, "--json"])
    metrics["stale_version"] = _metric(r_stale)
    errors += grade_stale_cache_invalidation(
        axis=f"analysis_version={spec['stale_analysis_version']}",
        cache_state=r_stale["cache_state"],
        got_stdout=r_stale["stdout"],
        expected_stdout=r_nc["stdout"],
    )

    # Bit-flip payload -> cache=corrupt + clean recomputation
    con = sqlite3.connect(str(proj))
    try:
        rows = con.execute("SELECT rowid, payload FROM analysis_cache").fetchall()
        for rowid, payload in rows:
            buf = bytearray(payload)
            if buf:
                buf[len(buf) // 2] ^= 0xFF
            con.execute("UPDATE analysis_cache SET payload = ? WHERE rowid = ?", (bytes(buf), rowid))
        con.commit()
    finally:
        con.close()
    r_corr = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", va_hex, "--json"])
    r_show = run_cmd(cli, [str(proj), "show"])
    metrics["corrupt_payload"] = _metric(r_corr)
    errors += grade_corrupt_cache_recovery(
        cache_state=r_corr["cache_state"],
        got_stdout=r_corr["stdout"],
        clean_stdout=r_nc["stdout"],
        notes_intact="g9-keep-note" in r_show["stdout"],
        edits_intact="g9_keep_label" in r_show["stdout"],
    )

    # Corrupt huge-PT_LOAD ELF rejected within time & RSS budgets
    corrupt_path = fdir / spec["corrupt_elf"]["file"]
    r_bad = run_cmd(cli, [str(corrupt_path), "info"])
    metrics["corrupt_elf"] = _metric(r_bad)
    if r_bad["ok"]:
        errors.append("corrupt_elf: expected non-zero exit (fail closed), got exit 0")
    errors += grade_budget(
        label="corrupt_elf",
        elapsed_ms=r_bad["elapsed_ms"],
        max_ms=budgets["corrupt_reject_max_ms"],
        peak_rss_mib=r_bad["peak_rss_mib"],
        max_rss_mib=budgets["corrupt_reject_max_rss_mib"],
    )

    return _summary(not errors, errors, metrics)


def ensure_fixtures(fixtures_dir: Path, ref_path: Path) -> dict[str, Any]:
    sentinel = fixtures_dir / "diag_masked_opaque.elf"
    if not ref_path.exists() or not sentinel.exists():
        fx_script = SCRIPT_DIR / "fixtures.py"
        cmd = [sys.executable, str(fx_script), "--out-dir", str(fixtures_dir)]
        if not ref_path.exists():
            cmd += ["--write-reference", "--reference", str(ref_path)]
        subprocess.run(cmd, check=True)
    return json.loads(ref_path.read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind scorer for R4.18.4.")
    parser.add_argument("--revium", type=Path, help="Path to revium CLI binary")
    parser.add_argument("--fixtures-dir", type=Path, default=DEFAULT_FIXTURES_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--output", type=Path, help="Output JSON results path")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument(
        "--allow-no-extensions",
        action="store_true",
        help="Allow Group 8 P09 to pass in native-only mode when binary lacks --features extensions",
    )
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.revium:
        parser.error("--revium is required unless --self-test is set")

    cli = args.revium.resolve()
    ref = ensure_fixtures(args.fixtures_dir, args.reference)

    with tempfile.TemporaryDirectory(prefix="revium-r4184-") as tmp_str:
        tmp = Path(tmp_str)
        groups = {
            "diag_masked_opaque": eval_group1_diag_masked_opaque(cli, args.fixtures_dir, ref),
            "diag_nonreturn_and_returning_pair": eval_group2_diag_nonreturn_pair(cli, args.fixtures_dir, ref),
            "diag_unresolved_and_direct": eval_group3_diag_unresolved_and_direct(cli, args.fixtures_dir, ref),
            "p01_p02_coordinates_and_names": eval_group4_p01_p02(cli, args.fixtures_dir, ref),
            "p03_p06_project_durability_and_edits": eval_group5_p03_p06(cli, args.fixtures_dir, ref, tmp),
            "p04_p05_structure_and_pe": eval_group6_p04_p05(cli, args.fixtures_dir, ref),
            "p07_p08_semantics_and_types": eval_group7_p07_p08(cli, args.fixtures_dir, ref, tmp),
            "p09_mcp_parity": eval_group8_p09_mcp_parity(
                cli, args.fixtures_dir, ref, tmp, allow_no_extensions=args.allow_no_extensions
            ),
            "cache_and_budget_controls": eval_group9_cache_and_budgets(cli, args.fixtures_dir, ref, tmp),
        }

    passed = sum(1 for g in groups.values() if g.get("passed"))
    total = len(groups)
    result = {
        "suite": "r4.18.4",
        "revium": str(args.revium),
        "platform": sys.platform,
        "summary": {
            "passed_groups": passed,
            "total_groups": total,
            "all_passed": passed == total,
        },
        "groups": groups,
    }

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.output}")

    print(f"R4.18.4 score: {passed}/{total} groups passed")
    for name, g in groups.items():
        status = "PASS" if g.get("passed") else "FAIL"
        extra = ""
        if g.get("mcp_mode") == "extensions_disabled":
            extra = " (mcp skipped: extensions disabled)"
        print(f"  [{status}] {name}{extra}")
        for err in g.get("errors", []):
            print(f"         - {err}")

    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
