#!/usr/bin/env python3
"""Independent blind scorer for R4.18.6 instruction semantics.

Pure Python 3 stdlib — zero external packages. Windows & Unix compatible.

Supports:
- `--self-test`: verifies 15 deterministic positive & negative seeded-fault detectors.
- `--revium <path>` / `--output <path>`: evaluates all 10 control groups against
  the supplied Revium CLI binary and writes structured JSON results.
- `--allow-no-extensions`: allows Group 10 MCP check to report skipped when the
  binary was built without `--features extensions`.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_FIXTURES_DIR = Path("target/r4186-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

EXPECTED_SCHEMA_VERSION = 5
EXPECTED_ANALYSIS_VERSION = 16
STALE_ANALYSIS_VERSION = 15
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
XMM_SLOT_BASE = 143
XMM_SLOT_END = 158
VALID_FP_TYPES = {"Float32", "Float64"}

CACHE_STATUS_RE = re.compile(r"\bcache=(hit|miss|corrupt|bypass)\b")
CLIKE_ROW_RE = re.compile(r"^(0x[0-9a-fA-F]+(?:\s*,\s*0x[0-9a-fA-F]+)*)\s{2,}(.+)$")
SHIFT_MASK_32_RE = re.compile(r"&\s*(?:31u?|0x1fu?)\b", re.IGNORECASE)
SHIFT_MASK_64_RE = re.compile(r"&\s*(?:63u(?:ll)?|0x3fu(?:ll)?)\b", re.IGNORECASE)
SUBSD_ZERO_FOLD_RE = re.compile(r"(?:return|=)\s*(?:\(\s*(?:double|float)\s*\)\s*)?0(?:\.0+)?(?:f|u|ull)?\s*;", re.IGNORECASE)
CVTT_HELPER_RE = re.compile(r"\b(?:cvtt(?:sd|ss)2si\w*|trunc(?:_f(?:32|64)_to_i(?:32|64)|(?:32|64))?)\s*\(", re.IGNORECASE)
BARE_INT_CAST_RE = re.compile(r"\(\s*int(?:32|64)_t\s*\)\s*(?:arg|in_xmm|xmm|fp|val|double|float|\w+)\w*")
UNORDERED_TOKEN_RE = re.compile(r"(?:is_?unordered|isnan|unordered|__builtin_isunordered)", re.IGNORECASE)
ORDERED_TOKEN_RE = re.compile(r"(?:is_?ordered|!isnan|ordered|!\s*is_?unordered)", re.IGNORECASE)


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
            "cache_state": None,
        }
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout, stderr = proc.communicate()
        return {
            "ok": False, "rc": -1, "stdout": stdout, "stderr": "timeout",
            "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
            "cache_state": None,
        }
    cm = CACHE_STATUS_RE.search(stderr)
    return {
        "ok": proc.returncode == 0,
        "rc": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
        "cache_state": cm.group(1) if cm else None,
    }


def _metric(res: dict[str, Any]) -> dict[str, Any]:
    return {
        "ok": res["ok"],
        "rc": res["rc"],
        "elapsed_ms": res["elapsed_ms"],
        "cache_state": res["cache_state"],
    }


def _load_json(res: dict[str, Any], label: str) -> tuple[dict[str, Any] | None, str | None]:
    if not res["ok"]:
        return None, f"{label}: command failed (rc={res['rc']}): {res['stderr'].strip()[:200]}"
    try:
        return json.loads(res["stdout"]), None
    except json.JSONDecodeError as exc:
        return None, f"{label}: invalid JSON ({exc})"


def parse_snapshot_id(stdout: str) -> str | None:
    m = re.search(r"Snapshot\s+([0-9a-f]{64})", stdout)
    return m.group(1) if m else None


def parse_clike_rows(stdout: str) -> list[str]:
    return [
        cm.group(2).strip()
        for ln in stdout.splitlines()
        if (cm := CLIKE_ROW_RE.match(ln.strip())) and cm.group(2).strip()
    ]


def inspect_sqlite_v5(proj: Path) -> dict[str, Any]:
    con = sqlite3.connect(f"{proj.resolve().as_uri()}?mode=ro", uri=True)
    try:
        user_version = con.execute("PRAGMA user_version").fetchone()[0]
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        cols: list[str] = []
        versions: list[int] = []
        if "analysis_cache" in tables:
            cols = [r[1] for r in con.execute("PRAGMA table_info(analysis_cache)").fetchall()]
            if "analysis_version" in cols:
                versions = sorted({r[0] for r in con.execute("SELECT analysis_version FROM analysis_cache").fetchall()})
        return {
            "user_version": user_version,
            "tables": sorted(tables),
            "analysis_cache_columns": cols,
            "analysis_versions": versions,
        }
    finally:
        con.close()


def _summary(passed: bool, errors: list[str], metrics: dict[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"passed": passed and not errors, "errors": errors}
    if metrics:
        out["metrics"] = metrics
    out.update(extra)
    return out


# ---------------------------------------------------------------------------
# Pure grading helpers (shared by live checks and all --self-test detectors)
# ---------------------------------------------------------------------------

def flow_status(report: dict[str, Any]) -> str:
    flow = report.get("flow", {})
    if isinstance(flow, dict):
        if "Ready" in flow:
            return "Ready"
        if "Partial" in flow:
            return "Partial"
    return "Unknown"


def ready_nodes(report: dict[str, Any]) -> list[dict[str, Any]]:
    flow = report.get("flow", {})
    ready = flow.get("Ready") if isinstance(flow, dict) else None
    if isinstance(ready, dict) and isinstance(ready.get("nodes"), list):
        return [n for n in ready["nodes"] if isinstance(n, dict)]
    return []


def collect_assigns(report: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for node in ready_nodes(report):
        for a in node.get("body") or []:
            if isinstance(a, dict):
                out.append(a)
    return out


def collect_binding_types(report: dict[str, Any]) -> list[str]:
    tys: list[str] = []
    for node in ready_nodes(report):
        for phi in node.get("phis") or []:
            out = phi.get("output") if isinstance(phi, dict) else None
            if isinstance(out, dict) and isinstance(out.get("ty"), str):
                tys.append(out["ty"])
        for a in node.get("body") or []:
            out = a.get("output") if isinstance(a, dict) else None
            if isinstance(out, dict) and isinstance(out.get("ty"), str):
                tys.append(out["ty"])
    return tys


def collect_binding_slots(report: dict[str, Any]) -> list[int]:
    slots: list[int] = []
    for a in collect_assigns(report):
        out = a.get("output")
        if isinstance(out, dict) and isinstance(out.get("slot"), int):
            slots.append(out["slot"])
    return slots


def collect_abi_calls(report: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for a in collect_assigns(report):
        expr = a.get("expr")
        if isinstance(expr, dict) and isinstance(expr.get("AbiCall"), dict):
            out.append(expr["AbiCall"])
    return out


def line_vas(graph: dict[str, Any]) -> set[int]:
    lines = graph.get("lines")
    if not isinstance(lines, dict):
        return set()
    return {int(k) for k in lines.keys()}


def grade_spans(report: dict[str, Any], *, label: str) -> list[str]:
    errors: list[str] = []
    known = line_vas(report.get("graph", {}))
    for idx, a in enumerate(collect_assigns(report)):
        src = a.get("source")
        if not isinstance(src, dict):
            errors.append(f"{label}: assign[{idx}] missing source span")
            continue
        va = src.get("va")
        ln = src.get("len")
        if not isinstance(va, int) or not isinstance(ln, int) or ln <= 0:
            errors.append(f"{label}: assign[{idx}] invalid source span {src!r}")
        elif va not in known:
            errors.append(f"{label}: assign[{idx}] span VA {hex(va)} missing from graph.lines")
    return errors


def grade_ready_basic(report: dict[str, Any], clike_text: str, *, label: str) -> list[str]:
    errors: list[str] = []
    st = flow_status(report)
    if st != "Ready":
        errors.append(f"{label}: expected Ready, got {st} ({report.get('flow')})")
        return errors
    errors += grade_spans(report, label=label)
    if not clike_text.strip():
        errors.append(f"{label}: empty C-like output for Ready function")
    return errors


def grade_partial_fail_closed(report: dict[str, Any], *, label: str, clike_text: str = "") -> list[str]:
    errors: list[str] = []
    st = flow_status(report)
    if st != "Partial":
        errors.append(f"{label}: negative control MUST stay Partial, got {st}")
    if clike_text.strip() and st == "Ready":
        errors.append(f"{label}: fabricated pseudocode for negative control")
    return errors


def grade_masked_var_shift(
    report: dict[str, Any],
    clike_text: str,
    *,
    bits: int,
    label: str,
) -> list[str]:
    errors = grade_ready_basic(report, clike_text, label=label)
    if flow_status(report) != "Ready":
        return errors
    pat = SHIFT_MASK_32_RE if bits == 32 else SHIFT_MASK_64_RE
    if not pat.search(clike_text):
        expected = "& 31u" if bits == 32 else "& 63u / & 63ull"
        errors.append(f"{label}: missing explicit {bits}-bit shift count mask ({expected}) in {clike_text!r}")
    return errors


def grade_subsd_self_sound(report: dict[str, Any], clike_text: str, *, label: str) -> list[str]:
    errors = grade_ready_basic(report, clike_text, label=label)
    if flow_status(report) != "Ready":
        return errors
    if SUBSD_ZERO_FOLD_RE.search(clike_text):
        errors.append(f"{label}: UNSOUND IEEE-754 fold: subsd xmm0, xmm0 folded to 0.0 in {clike_text!r}")
    if "-" not in clike_text and "sub" not in clike_text.lower():
        errors.append(f"{label}: subsd xmm0, xmm0 lost subtraction semantics in {clike_text!r}")
    return errors


def grade_sse_arith(
    report: dict[str, Any],
    clike_text: str,
    *,
    expected_fp_ty: str,
    label: str,
    require_rodata_val: str | None = None,
) -> list[str]:
    errors = grade_ready_basic(report, clike_text, label=label)
    if flow_status(report) != "Ready":
        return errors
    tys = collect_binding_types(report)
    if expected_fp_ty not in tys:
        errors.append(f"{label}: expected type {expected_fp_ty!r} in flow bindings, got {tys!r}")
    slots = collect_binding_slots(report)
    if slots and not any(XMM_SLOT_BASE <= s <= XMM_SLOT_END for s in slots):
        errors.append(f"{label}: expected contiguous XMM slot in {XMM_SLOT_BASE}..={XMM_SLOT_END}, got {slots!r}")
    if require_rodata_val and require_rodata_val not in clike_text:
        errors.append(f"{label}: expected .rodata constant {require_rodata_val!r} in {clike_text!r}")
    return errors


def grade_sse_conversion(
    report: dict[str, Any],
    clike_text: str,
    *,
    expected_ty: str | None,
    require_cvtt_helper: bool,
    label: str,
) -> list[str]:
    errors = grade_ready_basic(report, clike_text, label=label)
    if flow_status(report) != "Ready":
        return errors
    if expected_ty is not None:
        tys = collect_binding_types(report)
        if expected_ty not in tys:
            errors.append(f"{label}: expected conversion type {expected_ty!r} in bindings, got {tys!r}")
    if require_cvtt_helper:
        if not CVTT_HELPER_RE.search(clike_text):
            errors.append(f"{label}: missing explicit cvtt*/trunc helper in {clike_text!r}")
        # Reject bare `(int32_t)x` / `(int64_t)x` casts used instead of truncation helper
        if BARE_INT_CAST_RE.search(clike_text) and not CVTT_HELPER_RE.search(clike_text):
            errors.append(f"{label}: bare C cast used for cvtt* truncation in {clike_text!r}")
    return errors


def grade_ucomi_predicate(
    report: dict[str, Any],
    clike_text: str,
    *,
    cc: str,
    label: str,
) -> list[str]:
    errors = grade_ready_basic(report, clike_text, label=label)
    if flow_status(report) != "Ready":
        return errors
    txt = clike_text
    if cc == "b":
        # Must be unordered-aware: either !(a >= b) or explicit unordered/isnan check
        has_neg_ge = bool(re.search(r"!\s*\([^)]*>=", txt))
        has_unord = bool(UNORDERED_TOKEN_RE.search(txt))
        if not (has_neg_ge or has_unord):
            errors.append(f"{label}: ucomi jb MUST be unordered-aware (never bare '<'), got {txt!r}")
    elif cc == "be":
        has_neg_gt = bool(re.search(r"!\s*\([^)]*>", txt)) and ">=" not in txt
        has_unord = bool(UNORDERED_TOKEN_RE.search(txt))
        if not (has_neg_gt or has_unord):
            errors.append(f"{label}: ucomi jbe MUST be unordered-aware (never bare '<='), got {txt!r}")
    elif cc == "e":
        has_unord = bool(UNORDERED_TOKEN_RE.search(txt))
        if not has_unord:
            errors.append(f"{label}: ucomi je MUST be unordered-aware (never bare '=='), got {txt!r}")
    elif cc == "a":
        if ">" not in txt or ">=" in txt:
            errors.append(f"{label}: ucomi ja expected ordered '>', got {txt!r}")
    elif cc == "ae":
        if ">=" not in txt:
            errors.append(f"{label}: ucomi jae expected ordered '>=', got {txt!r}")
    elif cc == "ne":
        if "!=" not in txt:
            errors.append(f"{label}: ucomi jne expected '!=', got {txt!r}")
    elif cc == "p":
        if not UNORDERED_TOKEN_RE.search(txt):
            errors.append(f"{label}: ucomi jp expected unordered/isnan predicate, got {txt!r}")
    elif cc == "np":
        if not ORDERED_TOKEN_RE.search(txt):
            errors.append(f"{label}: ucomi jnp expected ordered/!isnan predicate, got {txt!r}")
    elif cc == "nan_safe_eq":
        # Compiler `ucomisd; jne; jp` returns 1 ONLY when ordered AND equal.
        # Reject collapsing into unordered `je` (which has `|| is_unordered` / `|| isnan`).
        if re.search(r"\|\|\s*(?:is_?unordered|isnan|__builtin_isunordered)", txt, re.IGNORECASE):
            errors.append(f"{label}: NaN-safe equality wrongly collapsed to unordered '||' in {txt!r}")
        has_eq_ne = ("==" in txt) or ("!=" in txt)
        has_ord_chk = bool(UNORDERED_TOKEN_RE.search(txt) or ORDERED_TOKEN_RE.search(txt))
        if not (has_eq_ne and has_ord_chk):
            errors.append(f"{label}: NaN-safe equality missing ordered+equal semantics in {txt!r}")
    return errors


def grade_abi_fp_call(
    report: dict[str, Any],
    clike_text: str,
    *,
    abi: str,
    label: str,
    expect_fp_return: bool = False,
    min_arg_count: int = 0,
    expect_fp_args_mask: int | None = None,
) -> list[str]:
    errors = grade_ready_basic(report, clike_text, label=label)
    if flow_status(report) != "Ready":
        return errors
    calls = collect_abi_calls(report)
    if not calls:
        errors.append(f"{label}: expected AbiCall in flow.Ready.nodes")
        return errors
    ac = calls[0]
    if expect_fp_return:
        fp_ret = ac.get("fp_return")
        if fp_ret not in VALID_FP_TYPES:
            errors.append(f"{label}: expected AbiCall.fp_return in {sorted(VALID_FP_TYPES)}, got {fp_ret!r}")
    if min_arg_count and int(ac.get("arg_count", 0)) < min_arg_count:
        errors.append(f"{label}: expected arg_count >= {min_arg_count}, got {ac.get('arg_count')!r}")
    if expect_fp_args_mask is not None:
        got_mask = int(ac.get("fp_args", 0))
        if got_mask != expect_fp_args_mask:
            errors.append(f"{label}: expected AbiCall.fp_args={expect_fp_args_mask:#x}, got {got_mask:#x}")
    xmm_clob = ac.get("xmm_clobbered_mask")
    if isinstance(xmm_clob, int):
        if abi == "sysv" and xmm_clob != 0xFFFF:
            errors.append(f"{label}: SysV expected xmm_clobbered_mask=0xffff, got {xmm_clob:#x}")
        elif abi == "win64" and (xmm_clob & 0x003F) != 0x003F:
            errors.append(f"{label}: Win64 expected volatile xmm0..xmm5 (0x003f) clobbered, got {xmm_clob:#x}")
    return errors


def grade_cache_version(
    *,
    user_version: int,
    columns: list[str],
    analysis_versions: list[int],
    stale_cache_state: str | None,
) -> list[str]:
    errors: list[str] = []
    if user_version != EXPECTED_SCHEMA_VERSION:
        errors.append(f"cache: user_version={user_version}, expected {EXPECTED_SCHEMA_VERSION}")
    if columns != EXPECTED_CACHE_COLUMNS:
        errors.append(f"cache: columns={columns}, expected {EXPECTED_CACHE_COLUMNS}")
    if analysis_versions != [EXPECTED_ANALYSIS_VERSION]:
        errors.append(f"cache: analysis_versions={analysis_versions}, expected [{EXPECTED_ANALYSIS_VERSION}]")
    if stale_cache_state != "miss":
        errors.append(f"cache: stale analysis_version={STALE_ANALYSIS_VERSION} expected miss, got {stale_cache_state}")
    return errors


def grade_mcp_parity(cli_lines: list[str], mcp_lines: list[str]) -> list[str]:
    if not cli_lines:
        return ["mcp: CLI --c-like produced zero parseable pseudocode rows"]
    if not mcp_lines:
        return ["mcp: get_listing(pseudocode) returned zero records"]
    if mcp_lines != cli_lines:
        return [f"mcp: pseudocode lines differ from CLI --c-like (mcp={mcp_lines!r}, cli={cli_lines!r})"]
    return []


# ---------------------------------------------------------------------------
# 15 deterministic seeded-fault detectors (--self-test)
# ---------------------------------------------------------------------------

def _mk_report(
    *,
    flow: dict[str, Any],
    lines: list[int],
) -> dict[str, Any]:
    return {
        "graph": {
            "lines": {str(v): {"va": v, "file": v, "bytes": [0x90], "text": "nop", "owners": []} for v in lines},
            "edges": [],
            "boundaries": {},
        },
        "flow": flow,
        "diagnostics": {},
    }


def _mk_ready_assign(va: int, slot: int, ty: str, expr: dict[str, Any], length: int = 4) -> dict[str, Any]:
    return {
        "output": {"id": 0, "slot": slot, "ty": ty},
        "source": {"va": va, "file": va, "len": length},
        "expr": expr,
    }


def run_self_test() -> int:
    detectors: list[tuple[str, bool, str]] = []

    # 1. Missing/broken narrow test
    pos1 = grade_ready_basic(
        _mk_report(flow={"Ready": {"nodes": [{"body": [_mk_ready_assign(0x100, 16, "Bool", {"TestByte": [0, 0]})]}]}}, lines=[0x100]),
        "if ((arg0 & 0xffu) == 0u) return 0u;", label="ok",
    )
    neg1 = grade_ready_basic(_mk_report(flow={"Partial": "unsupported test"}, lines=[0x100]), "", label="bad")
    detectors.append(("seeded_test_narrow_flags_broken", (not pos1) and bool(neg1), f"pos={pos1} neg={len(neg1)}"))

    # 2. Unbounded table false Ready
    pos2 = grade_partial_fail_closed(_mk_report(flow={"Partial": "unbounded table"}, lines=[0x100]), label="ok")
    neg2 = grade_partial_fail_closed(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), label="bad", clike_text="return tbl[i];")
    detectors.append(("seeded_unbounded_table_false_ready", (not pos2) and bool(neg2), f"pos={pos2} neg={len(neg2)}"))

    # 3. Unmasked variable shift count (32-bit and 64-bit)
    pos3a = grade_masked_var_shift(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), "return (arg0 << (arg1 & 31u));", bits=32, label="ok32")
    neg3a = grade_masked_var_shift(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), "return (arg0 << arg1);", bits=32, label="bad32")
    pos3b = grade_masked_var_shift(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), "return rotate_right64(arg0, arg1 & 63ull);", bits=64, label="ok64")
    neg3b = grade_masked_var_shift(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), "return rotate_right64(arg0, arg1);", bits=64, label="bad64")
    detectors.append(("seeded_unmasked_shift_count", (not pos3a) and bool(neg3a) and (not pos3b) and bool(neg3b), f"neg32={len(neg3a)} neg64={len(neg3b)}"))

    # 4. Variable shift jcc false Ready (flags_unknown barrier)
    pos4 = grade_partial_fail_closed(_mk_report(flow={"Partial": "flags_unknown after variable shift"}, lines=[0x100]), label="ok")
    neg4 = grade_partial_fail_closed(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), label="bad")
    detectors.append(("seeded_var_shift_jcc_false_ready", (not pos4) and bool(neg4), f"pos={pos4} neg={len(neg4)}"))

    # 5. bt; je false Ready (ZF undefined)
    pos5 = grade_partial_fail_closed(_mk_report(flow={"Partial": "ZF undefined after bt"}, lines=[0x100]), label="ok")
    neg5 = grade_partial_fail_closed(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), label="bad")
    detectors.append(("seeded_bt_je_false_ready", (not pos5) and bool(neg5), f"pos={pos5} neg={len(neg5)}"))

    # 6. subsd xmm0, xmm0 folded to 0.0
    pos6 = grade_subsd_self_sound(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), "return (arg0 - arg0);", label="ok")
    neg6 = grade_subsd_self_sound(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), "return 0.0;", label="bad")
    detectors.append(("seeded_subsd_self_folded_to_zero", (not pos6) and len(neg6) >= 1, f"pos={pos6} neg={len(neg6)}"))

    # 7. Bare C cast for cvtt*
    pos7 = grade_sse_conversion(_mk_report(flow={"Ready": {"nodes": [{"body": [_mk_ready_assign(0x100, 0, "Word32", {})]}]}}, lines=[0x100]), "return cvttsd2si32(arg0);", expected_ty="Word32", require_cvtt_helper=True, label="ok")
    neg7 = grade_sse_conversion(_mk_report(flow={"Ready": {"nodes": [{"body": [_mk_ready_assign(0x100, 0, "Word32", {})]}]}}, lines=[0x100]), "return (int32_t)arg0;", expected_ty="Word32", require_cvtt_helper=True, label="bad")
    detectors.append(("seeded_cvtt_bare_c_cast", (not pos7) and bool(neg7), f"pos={pos7} neg={len(neg7)}"))

    # 8. ucomisd jb bare '<'
    pos8 = grade_ucomi_predicate(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), "if (!(arg0 >= arg1)) return 1u;", cc="b", label="ok")
    neg8 = grade_ucomi_predicate(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), "if (arg0 < arg1) return 1u;", cc="b", label="bad")
    detectors.append(("seeded_ucomisd_jb_bare_lt", (not pos8) and bool(neg8), f"pos={pos8} neg={len(neg8)}"))

    # 9. ucomisd jbe bare '<='
    pos9 = grade_ucomi_predicate(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), "if ((arg0 <= arg1) || is_unordered(arg0, arg1)) return 1u;", cc="be", label="ok")
    neg9 = grade_ucomi_predicate(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), "if (arg0 <= arg1) return 1u;", cc="be", label="bad")
    detectors.append(("seeded_ucomisd_jbe_bare_le", (not pos9) and bool(neg9), f"pos={pos9} neg={len(neg9)}"))

    # 10. ucomisd je bare '=='
    pos10 = grade_ucomi_predicate(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), "if ((arg0 == arg1) || isnan(arg0) || isnan(arg1)) return 1u;", cc="e", label="ok")
    neg10 = grade_ucomi_predicate(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), "if (arg0 == arg1) return 1u;", cc="e", label="bad")
    detectors.append(("seeded_ucomisd_je_bare_eq", (not pos10) and bool(neg10), f"pos={pos10} neg={len(neg10)}"))

    # 11. ABI XMM clobber false Ready (SysV xmm6 / Win64 xmm5)
    pos11 = grade_partial_fail_closed(_mk_report(flow={"Partial": "clobbered xmm6 across call"}, lines=[0x100]), label="ok")
    neg11 = grade_partial_fail_closed(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), label="bad")
    detectors.append(("seeded_abi_xmm_clobber_false_ready", (not pos11) and bool(neg11), f"pos={pos11} neg={len(neg11)}"))

    # 12. Unknown effect (AVX/x87/packed/stmxcsr/fs canary) false Ready
    pos12 = grade_partial_fail_closed(_mk_report(flow={"Partial": "unsupported AVX instruction"}, lines=[0x100]), label="ok")
    neg12 = grade_partial_fail_closed(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), label="bad")
    detectors.append(("seeded_unknown_effect_false_ready", (not pos12) and bool(neg12), f"pos={pos12} neg={len(neg12)}"))

    # 13. Stale cache version 15 false hit
    pos13 = grade_cache_version(user_version=5, columns=EXPECTED_CACHE_COLUMNS, analysis_versions=[16], stale_cache_state="miss")
    neg13 = grade_cache_version(user_version=5, columns=EXPECTED_CACHE_COLUMNS, analysis_versions=[15], stale_cache_state="hit")
    detectors.append(("seeded_stale_cache_version_15_hit", (not pos13) and len(neg13) >= 2, f"pos={pos13} neg={len(neg13)}"))

    # 14. MCP/CLI parity mismatch
    pos14 = grade_mcp_parity(["return cvttsd2si32(arg0);"], ["return cvttsd2si32(arg0);"])
    neg14 = grade_mcp_parity(["return cvttsd2si32(arg0);"], ["return (int32_t)arg0;"])
    detectors.append(("seeded_mcp_cli_parity_mismatch", (not pos14) and bool(neg14), f"pos={pos14} neg={len(neg14)}"))

    # 15. Broken span link back to graph.lines
    pos15 = grade_spans(_mk_report(flow={"Ready": {"nodes": [{"body": [_mk_ready_assign(0x100, 143, "Float64", {})]}]}}, lines=[0x100]), label="ok")
    neg15 = grade_spans(_mk_report(flow={"Ready": {"nodes": [{"body": [_mk_ready_assign(0x999, 143, "Float64", {}, length=0)]}]}}, lines=[0x100]), label="bad")
    detectors.append(("seeded_broken_span_link", (not pos15) and bool(neg15), f"pos={pos15} neg={len(neg15)}"))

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
# Live query helpers
# ---------------------------------------------------------------------------

def query_fn(cli: Path, path: Path, va: int) -> tuple[dict[str, Any] | None, str, str | None]:
    r = run_cmd(cli, [str(path), "explain", "--start", hex(va), "--json"])
    doc, err = _load_json(r, f"explain {path.name}@{hex(va)}")
    clike_text = ""
    if doc is not None and flow_status(doc) == "Ready":
        rp = run_cmd(cli, [str(path), "pseudocode", "--start", hex(va), "--c-like"])
        if rp["ok"]:
            clike_text = rp["stdout"]
    return doc, clike_text, err


# ---------------------------------------------------------------------------
# Control groups 1..10
# ---------------------------------------------------------------------------

def eval_group1(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["test_and_narrow_flags"]
    errors: list[str] = []
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            doc, clike, err = query_fn(cli, p, info["va"])
            if err or doc is None:
                errors.append(err or name)
                continue
            errors += grade_ready_basic(doc, clike, label=f"{key}:{name}")
    return _summary(not errors, errors)


def eval_group2(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["mov_extensions_and_bounded_table"]
    errors: list[str] = []
    elf = fdir / s["elf_file"]
    for name, info in s["elf_functions"].items():
        doc, clike, err = query_fn(cli, elf, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        if name == "unbounded_rodata_table":
            errors += grade_partial_fail_closed(doc, label=f"elf:{name}", clike_text=clike)
        else:
            errors += grade_ready_basic(doc, clike, label=f"elf:{name}")
    pe = fdir / s["pe_file"]
    for name, info in s["pe_functions"].items():
        doc, clike, err = query_fn(cli, pe, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        errors += grade_ready_basic(doc, clike, label=f"pe:{name}")
    return _summary(not errors, errors)


def eval_group3(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["variable_shifts_and_flag_barrier"]
    p = fdir / s["file"]
    errors: list[str] = []
    for name, info in s["elf_functions"].items():
        doc, clike, err = query_fn(cli, p, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        if name.endswith("_barrier"):
            errors += grade_partial_fail_closed(doc, label=name, clike_text=clike)
        else:
            bits = 32 if "32_" in name else 64
            errors += grade_masked_var_shift(doc, clike, bits=bits, label=name)
    return _summary(not errors, errors)


def eval_group4(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["bt_and_flag_consumers"]
    p = fdir / s["file"]
    errors: list[str] = []
    for name, info in s["elf_functions"].items():
        doc, clike, err = query_fn(cli, p, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        if name == "bt_imm_je_undef":
            errors += grade_partial_fail_closed(doc, label=name, clike_text=clike)
        else:
            errors += grade_ready_basic(doc, clike, label=name)
    return _summary(not errors, errors)


def eval_group5(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["sse_scalar_arith_and_constants"]
    errors: list[str] = []
    elf = fdir / s["elf_file"]
    for name, info in s["elf_functions"].items():
        doc, clike, err = query_fn(cli, elf, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        if name == "f64_self_sub_nan":
            errors += grade_subsd_self_sound(doc, clike, label=f"elf:{name}")
        else:
            fp_ty = "Float32" if name.startswith("f32_") else "Float64"
            const_hint = "1.5" if name == "f64_rodata_add" else ("2.25" if name == "f64_field_rw" else None)
            errors += grade_sse_arith(doc, clike, expected_fp_ty=fp_ty, label=f"elf:{name}", require_rodata_val=const_hint)
    pe = fdir / s["pe_file"]
    for name, info in s["pe_functions"].items():
        doc, clike, err = query_fn(cli, pe, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        fp_ty = "Float32" if "f32_" in name else "Float64"
        const_hint = "1.5" if name == "pe_f64_rodata_mul" else None
        errors += grade_sse_arith(doc, clike, expected_fp_ty=fp_ty, label=f"pe:{name}", require_rodata_val=const_hint)
    return _summary(not errors, errors)


def eval_group6(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["sse_conversions"]
    errors: list[str] = []
    spec = {
        "i32_to_f64": ("Float64", False),
        "i64_to_f64": ("Float64", False),
        "i32_to_f32": ("Float32", False),
        "f64_to_i32_trunc": ("Word32", True),
        "f64_to_i64_trunc": ("Wide64", True),
        "f32_to_i32_trunc": ("Word32", True),
        "f32_to_f64": ("Float64", False),
        "f64_to_f32": ("Float32", False),
        "pe_i32_to_f64": ("Float64", False),
        "pe_f64_to_i32_trunc": ("Word32", True),
        "pe_f64_to_i64_trunc": ("Wide64", True),
        "pe_f32_to_f64": ("Float64", False),
    }
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            doc, clike, err = query_fn(cli, p, info["va"])
            if err or doc is None:
                errors.append(err or name)
                continue
            exp_ty, req_cvtt = spec[name]
            errors += grade_sse_conversion(doc, clike, expected_ty=exp_ty, require_cvtt_helper=req_cvtt, label=f"{key}:{name}")
    return _summary(not errors, errors)


def eval_group7(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["ieee754_ucomi_unordered_nan"]
    p = fdir / s["file"]
    errors: list[str] = []
    cc_map = {
        "ucomisd_ja": "a",
        "ucomisd_jae": "ae",
        "ucomisd_jb": "b",
        "ucomisd_jbe": "be",
        "ucomisd_je": "e",
        "ucomisd_jne": "ne",
        "ucomisd_jp": "p",
        "ucomisd_jnp": "np",
        "ucomisd_nan_safe_eq": "nan_safe_eq",
        "ucomiss_jb": "b",
    }
    for name, info in s["elf_functions"].items():
        doc, clike, err = query_fn(cli, p, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        errors += grade_ucomi_predicate(doc, clike, cc=cc_map[name], label=name)
    return _summary(not errors, errors)


def eval_group8(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["abi_fp_args_returns_and_clobbers"]
    errors: list[str] = []
    elf = fdir / s["elf_file"]
    for name, info in s["elf_functions"].items():
        doc, clike, err = query_fn(cli, elf, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        if name == "sysv_xmm6_clobber":
            errors += grade_partial_fail_closed(doc, label=f"elf:{name}", clike_text=clike)
        elif name == "sysv_call_exp":
            errors += grade_abi_fp_call(doc, clike, abi="sysv", label=f"elf:{name}", expect_fp_return=True)
        else:
            errors += grade_abi_fp_call(doc, clike, abi="sysv", label=f"elf:{name}", min_arg_count=1, expect_fp_args_mask=0x1)

    pe = fdir / s["pe_file"]
    for name, info in s["pe_functions"].items():
        doc, clike, err = query_fn(cli, pe, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        if name in ("win64_xmm5_clobber", "win64_xmm6_unsaved_clobber"):
            errors += grade_partial_fail_closed(doc, label=f"pe:{name}", clike_text=clike)
        elif name == "win64_mixed_args":
            # slots 0=rcx(int), 1=xmm1(fp), 2=r8(int), 3=xmm3(fp) -> fp_args bitmask 0b1010 (0xa)
            errors += grade_abi_fp_call(doc, clike, abi="win64", label=f"pe:{name}", min_arg_count=4, expect_fp_args_mask=0xA)
        else:
            errors += grade_abi_fp_call(doc, clike, abi="win64", label=f"pe:{name}")
    return _summary(not errors, errors)


def eval_group9(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["unknown_effects_block_claims"]
    p = fdir / s["file"]
    errors: list[str] = []
    for name, info in s["elf_functions"].items():
        doc, clike, err = query_fn(cli, p, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        errors += grade_partial_fail_closed(doc, label=name, clike_text=clike)
    return _summary(not errors, errors)


def _mcp_exchange(cli: Path, view_path: Path, grant: str, snap: str) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    info: dict[str, Any] = {}
    proc = subprocess.Popen(
        [str(cli), str(view_path), "mcp", "--grant", grant, "--ttl", "60"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace",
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
            "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "revium-r4186-scorer", "version": "1.0"}},
        })
        if "result" not in recv():
            return ["mcp: initialize failed"], info
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})

        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        info["tools"] = [t["name"] for t in recv().get("result", {}).get("tools", [])]

        send({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "describe_view", "arguments": {}}})
        desc = recv().get("result", {}).get("structuredContent", {})
        view_id = desc.get("view")
        if desc.get("snapshot") != snap or not view_id:
            errors.append("mcp: describe_view snapshot/view mismatch")

        send({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "get_listing", "arguments": {"view": view_id, "snapshot": snap, "representation": "pseudocode", "limit": 50}},
        })
        pc_res = recv().get("result", {}).get("structuredContent", {})
        recs = pc_res.get("records", [])
        info["pseudocode_texts"] = [r.get("text", "") for r in recs if isinstance(r, dict)]
    except Exception as exc:
        errors.append(f"mcp: exchange exception: {exc}")
    finally:
        if proc.stdin:
            proc.stdin.close()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    return errors, info


def eval_group10(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path, *, allow_no_extensions: bool) -> dict[str, Any]:
    s = ref["groups"]["cache_version_16_and_mcp_parity"]
    src = fdir / s["fixture_file"]
    va_hex = hex(s["va"])
    errors: list[str] = []
    metrics: dict[str, Any] = {}

    proj = tmp / "g10_cache.revium"
    r_imp = run_cmd(cli, [str(src), "import", str(proj)])
    snap = parse_snapshot_id(r_imp["stdout"])
    if not r_imp["ok"] or not snap:
        return _summary(False, ["g10: import failed"], {"import": _metric(r_imp)})

    r_cold = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", va_hex, "--json"])
    r_warm = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", va_hex, "--json"])
    r_nc = run_cmd(cli, ["--stats", str(proj), "inspect", "--no-cache", "explain", "--start", va_hex, "--json"])
    metrics["cold"] = _metric(r_cold)
    metrics["warm"] = _metric(r_warm)
    metrics["no_cache"] = _metric(r_nc)

    if r_cold["cache_state"] != "miss":
        errors.append(f"cache: cold expected miss, got {r_cold['cache_state']}")
    if r_warm["cache_state"] != "hit":
        errors.append(f"cache: warm expected hit, got {r_warm['cache_state']}")
    if r_nc["cache_state"] != "bypass":
        errors.append(f"cache: --no-cache expected bypass, got {r_nc['cache_state']}")
    if r_warm["stdout"] != r_nc["stdout"]:
        errors.append("cache: warm reopen stdout differs from --no-cache")

    schema = inspect_sqlite_v5(proj)
    metrics["schema"] = schema

    con = sqlite3.connect(str(proj))
    try:
        con.execute("UPDATE analysis_cache SET analysis_version = ?", (s["stale_analysis_version"],))
        con.commit()
    finally:
        con.close()
    r_stale = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", va_hex, "--json"])
    metrics["stale"] = _metric(r_stale)
    errors += grade_cache_version(
        user_version=schema["user_version"],
        columns=schema["analysis_cache_columns"],
        analysis_versions=schema["analysis_versions"],
        stale_cache_state=r_stale["cache_state"],
    )

    r_help = run_cmd(cli, [str(src), "--help"])
    has_ext = ("prepare" in r_help["stdout"]) and ("mcp" in r_help["stdout"])
    if not has_ext:
        if not allow_no_extensions:
            errors.append("mcp: binary built without --features extensions (pass --allow-no-extensions to skip)")
        return _summary(not errors, errors, metrics, mcp_mode="extensions_disabled")

    r_pc = run_cmd(cli, [str(src), "pseudocode", "--start", va_hex, "--c-like"])
    view_path = tmp / "g10_view.json"
    r_prep = run_cmd(cli, [str(proj), "prepare", str(view_path), "--start", va_hex, "--c-like"])
    if not r_prep["ok"]:
        errors.append(f"mcp: prepare failed: {r_prep['stderr'].strip()[:200]}")
        return _summary(not errors, errors, metrics, mcp_mode="live_stdio")
    r_prev = run_cmd(cli, [str(view_path), "preview"])
    m = re.search(r"SHA-256\s+([0-9a-f]{64})", r_prev["stdout"])
    if not r_prev["ok"] or not m:
        errors.append("mcp: preview failed or missing SHA-256 grant")
        return _summary(not errors, errors, metrics, mcp_mode="live_stdio")
    mcp_errs, mcp_info = _mcp_exchange(cli, view_path, m.group(1), snap)
    errors += mcp_errs
    metrics["mcp"] = mcp_info
    if r_pc["ok"]:
        cli_lines = parse_clike_rows(r_pc["stdout"])
        mcp_lines = [t.strip() for t in mcp_info.get("pseudocode_texts", []) if t.strip()]
        errors += grade_mcp_parity(cli_lines, mcp_lines)
    else:
        errors.append(f"mcp: CLI --c-like failed (rc={r_pc['rc']})")
    return _summary(not errors, errors, metrics, mcp_mode="live_stdio")


def ensure_fixtures(fixtures_dir: Path, ref_path: Path) -> dict[str, Any]:
    sentinel = fixtures_dir / "g1_test_and_narrow_flags.elf"
    if not ref_path.exists() or not sentinel.exists():
        fx = SCRIPT_DIR / "fixtures.py"
        cmd = [sys.executable, str(fx), "--out-dir", str(fixtures_dir)]
        if not ref_path.exists():
            cmd += ["--write-reference", "--reference", str(ref_path)]
        subprocess.run(cmd, check=True)
    return json.loads(ref_path.read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind scorer for R4.18.6.")
    parser.add_argument("--revium", type=Path, help="Path to revium CLI binary")
    parser.add_argument("--fixtures-dir", type=Path, default=DEFAULT_FIXTURES_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--output", type=Path, help="Output JSON results path")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--allow-no-extensions", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.revium:
        parser.error("--revium is required unless --self-test is set")

    cli = args.revium.resolve()
    ref = ensure_fixtures(args.fixtures_dir, args.reference)

    with tempfile.TemporaryDirectory(prefix="revium-r4186-") as tmp_str:
        tmp = Path(tmp_str)
        groups = {
            "test_and_narrow_flags": eval_group1(cli, args.fixtures_dir, ref),
            "mov_extensions_and_bounded_table": eval_group2(cli, args.fixtures_dir, ref),
            "variable_shifts_and_flag_barrier": eval_group3(cli, args.fixtures_dir, ref),
            "bt_and_flag_consumers": eval_group4(cli, args.fixtures_dir, ref),
            "sse_scalar_arith_and_constants": eval_group5(cli, args.fixtures_dir, ref),
            "sse_conversions": eval_group6(cli, args.fixtures_dir, ref),
            "ieee754_ucomi_unordered_nan": eval_group7(cli, args.fixtures_dir, ref),
            "abi_fp_args_returns_and_clobbers": eval_group8(cli, args.fixtures_dir, ref),
            "unknown_effects_block_claims": eval_group9(cli, args.fixtures_dir, ref),
            "cache_version_16_and_mcp_parity": eval_group10(cli, args.fixtures_dir, ref, tmp, allow_no_extensions=args.allow_no_extensions),
        }

    passed = sum(1 for g in groups.values() if g.get("passed"))
    total = len(groups)
    result = {
        "suite": "r4.18.6",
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

    print(f"R4.18.6 score: {passed}/{total} groups passed")
    for name, g in groups.items():
        status = "PASS" if g.get("passed") else "FAIL"
        extra = " (mcp skipped: extensions disabled)" if g.get("mcp_mode") == "extensions_disabled" else ""
        print(f"  [{status}] {name}{extra}")
        for err in g.get("errors", [])[:5]:
            print(f"         - {err}")
        if len(g.get("errors", [])) > 5:
            print(f"         - ... ({len(g['errors']) - 5} more)")

    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
