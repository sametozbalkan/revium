#!/usr/bin/env python3
"""Independent blind scorer for R4.18.9.

Pure Python 3 stdlib — zero external packages. Windows & Unix compatible.

Supports:
- `--self-test`: verifies 26 deterministic seeded-fault detectors.
- `--cli <path>` (alias `--revium`) / `--out <path>` (alias `--output`):
  evaluates all 10 control groups against the supplied Revium CLI binary and
  writes structured JSON results.
- `--allow-no-extensions`: allows Group 10 MCP check to skip when the binary
  was built without `--features extensions`.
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
DEFAULT_FIXTURES_DIR = Path("target/r4189-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

EXPECTED_SCHEMA_VERSION = 5
EXPECTED_ANALYSIS_VERSION = 19
STALE_ANALYSIS_VERSION = 18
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
ROW_ADDR_RE = re.compile(r"^(0x[0-9a-fA-F]+(?:\s*,\s*0x[0-9a-fA-F]+)*)\s{2,}(.+)$")
INSN_PARENT_RE = re.compile(r"^insn:(?:0x)?([0-9a-fA-F]+)$")
CANARY_TLS_RE = re.compile(
    r"(fs\s*:\s*\[?\s*(?:0x28|28h|40)\b|fs\s*\[\s*(?:0x28|28h|40)\b|stack_?canary|\bcanary\b|tls\s*[\(\[:\s]*\s*(?:0x28|40)\b)",
    re.IGNORECASE,
)
CHK_FAIL_RE = re.compile(r"(__stack_chk_fail|stack_chk_fail|\bnoreturn\b)", re.IGNORECASE)
ZERO_INIT_SSA_RE = re.compile(r"(zerofill|zero_fill|zero_init|zeroinit|memset|\bzero\b|constant128.*?0|\"value\"\s*:\s*0\b)", re.IGNORECASE)
ZERO_INIT_CLIKE_RE = re.compile(r"(memset|zero_init|zero\s*\(|=\s*0\b|0u\b|0x0\b)", re.IGNORECASE)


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


def parse_linked_rows(stdout: str) -> list[str]:
    return [
        cm.group(2).strip()
        for ln in stdout.splitlines()
        if (cm := ROW_ADDR_RE.match(ln.strip())) and cm.group(2).strip()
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
        if "Partial" in flow and isinstance(flow["Partial"], str):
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
    if report.get("partial_pseudocode") is not None:
        errors.append(f"{label}: Ready report MUST NOT populate partial_pseudocode")
    errors += grade_spans(report, label=label)
    if not clike_text.strip():
        errors.append(f"{label}: empty C-like output for Ready function")
    return errors


def grade_constants_in_clike(clike_text: str, expected_constants: list[int], *, label: str) -> list[str]:
    errors: list[str] = []
    low = clike_text.lower()
    for c in expected_constants:
        if re.search(rf"\b{c}u?\b", low) is None and hex(c).lower() not in low:
            errors.append(f"{label}: C-like missing expected constant {c} ({hex(c)})")
    return errors


def grade_partial_fail_closed(
    report: dict[str, Any],
    *,
    label: str,
    clike_text: str = "",
    require_no_jump_tables: bool = False,
    forbidden_stale_const: int | None = None,
) -> list[str]:
    errors: list[str] = []
    st = flow_status(report)
    if st != "Partial":
        errors.append(f"{label}: negative control MUST stay Partial, got {st}")
    if clike_text and ("C-like pseudocode" in clike_text or re.search(r"\breturn\s+", clike_text)):
        errors.append(f"{label}: Partial function leaked C-like pseudocode")
    if forbidden_stale_const is not None and clike_text:
        if re.search(rf"\breturn\s+{forbidden_stale_const}u?\b", clike_text) or f"return {hex(forbidden_stale_const)}" in clike_text.lower():
            errors.append(f"{label}: leaked stale pre-escape constant {forbidden_stale_const}")
    if require_no_jump_tables:
        jts = report.get("graph", {}).get("jump_tables") or []
        if jts:
            errors.append(f"{label}: negative control MUST NOT emit graph.jump_tables, got {jts!r}")
    return errors


def _node_targets(node: dict[str, Any]) -> list[int]:
    ex = node.get("exit")
    if not isinstance(ex, dict):
        return []
    out: list[int] = []
    if "Jump" in ex and isinstance(ex["Jump"], int):
        out.append(ex["Jump"])
    elif "If" in ex and isinstance(ex["If"], dict):
        for k in ("yes", "no"):
            if isinstance(ex["If"].get(k), int):
                out.append(ex["If"][k])
    elif "Switch" in ex and isinstance(ex["Switch"], dict):
        if isinstance(ex["Switch"].get("default"), int):
            out.append(ex["Switch"]["default"])
        for pair in ex["Switch"].get("cases") or []:
            if isinstance(pair, list) and len(pair) == 2 and isinstance(pair[1], int):
                out.append(pair[1])
    return out


def grade_loop_ssa(report: dict[str, Any], clike_text: str, *, label: str) -> list[str]:
    errors = grade_ready_basic(report, clike_text, label=label)
    if flow_status(report) != "Ready":
        return errors
    nodes = ready_nodes(report)
    if not nodes:
        return errors + [f"{label}: flow.Ready.nodes is empty"]

    starts = {n.get("start") for n in nodes if isinstance(n.get("start"), int)}
    has_back_edge = False
    for n in nodes:
        s = n.get("start")
        if not isinstance(s, int):
            continue
        for tgt in _node_targets(n):
            if tgt in starts and tgt <= s:
                has_back_edge = True
                break
    if not has_back_edge:
        errors.append(f"{label}: missing natural loop back-edge in flow.Ready.nodes")

    has_phis = any(bool(n.get("phis")) for n in nodes)
    if not has_phis:
        errors.append(f"{label}: missing SSA phi nodes on loop header")

    # Zero-iteration preservation: at least one conditional branch (If) jumps to a Return node
    ret_starts = {
        n.get("start") for n in nodes
        if isinstance(n.get("start"), int) and isinstance(n.get("exit"), dict) and "Return" in n["exit"]
    }
    has_zero_trip = any(
        isinstance(n.get("exit"), dict)
        and isinstance(n["exit"].get("If"), dict)
        and (n["exit"]["If"].get("yes") in ret_starts or n["exit"]["If"].get("no") in ret_starts)
        for n in nodes
    )
    if not has_zero_trip:
        errors.append(f"{label}: missing zero-iteration exit edge to Return node")
    return errors


def grade_canary_ready(
    report: dict[str, Any],
    clike_text: str,
    *,
    chk_fail_va: int | None = None,
    label: str,
) -> list[str]:
    errors = grade_ready_basic(report, clike_text, label=label)
    if flow_status(report) != "Ready":
        return errors
    flow_json = json.dumps(report.get("flow", {}))
    if not CANARY_TLS_RE.search(flow_json):
        errors.append(f"{label}: stack canary TLS fs:[0x28] reference stripped from flow.Ready SSA")
    if not CANARY_TLS_RE.search(clike_text):
        errors.append(f"{label}: stack canary TLS fs:[0x28] reference missing from C-like pseudocode")

    has_fail_in_ssa = bool(CHK_FAIL_RE.search(flow_json))
    if not has_fail_in_ssa and chk_fail_va is not None:
        has_fail_in_ssa = (str(chk_fail_va) in flow_json) or (hex(chk_fail_va).lower() in flow_json.lower())
    if not has_fail_in_ssa:
        errors.append(f"{label}: __stack_chk_fail / noreturn branch stripped from flow.Ready SSA")

    has_fail_in_clike = bool(CHK_FAIL_RE.search(clike_text))
    if not has_fail_in_clike and chk_fail_va is not None:
        has_fail_in_clike = (f"{chk_fail_va:x}".lower() in clike_text.lower())
    if not has_fail_in_clike:
        errors.append(f"{label}: __stack_chk_fail / noreturn branch missing from C-like pseudocode")
    return errors


def grade_canary_returning_mismatch(
    report: dict[str, Any],
    clike_text: str,
    *,
    mismatch_callee: str,
    mismatch_ret: int,
    label: str,
) -> list[str]:
    st = flow_status(report)
    if st == "Partial":
        return []
    if st != "Ready":
        return [f"{label}: unexpected flow status {st}"]
    errors = grade_ready_basic(report, clike_text, label=label)
    flow_json = json.dumps(report.get("flow", {}))
    if not CANARY_TLS_RE.search(flow_json) or not CANARY_TLS_RE.search(clike_text):
        errors.append(f"{label}: canary fs:[0x28] reference was silently stripped on returning mismatch target")
    if re.search(rf"\b{mismatch_ret}u?\b", flow_json) is None or re.search(rf"\b{mismatch_ret}u?\b", clike_text) is None:
        errors.append(f"{label}: returning mismatch path ({mismatch_callee} / return {mismatch_ret}) was collapsed/hidden")
    if not any(isinstance(n.get("exit"), dict) and "If" in n["exit"] for n in ready_nodes(report)):
        errors.append(f"{label}: mismatch conditional branch was collapsed/hidden")
    return errors


def grade_simd_zero_init(report: dict[str, Any], clike_text: str, *, label: str) -> list[str]:
    errors = grade_ready_basic(report, clike_text, label=label)
    if flow_status(report) != "Ready":
        return errors
    flow_json = json.dumps(report.get("flow", {}))
    if not ZERO_INIT_SSA_RE.search(flow_json):
        errors.append(f"{label}: flow.Ready SSA missing explicit zero-init evidence")
    if not ZERO_INIT_CLIKE_RE.search(clike_text):
        errors.append(f"{label}: C-like pseudocode missing explicit zero-init evidence")
    return errors


def grade_biased_jump_table(
    report: dict[str, Any],
    clike_text: str,
    *,
    expected_keys: list[int],
    expected_targets: list[int],
    expected_entry_size: int,
    label: str,
) -> list[str]:
    errors = grade_ready_basic(report, clike_text, label=label)
    if flow_status(report) != "Ready":
        return errors
    jts = report.get("graph", {}).get("jump_tables") or []
    if not jts:
        errors.append(f"{label}: missing graph.jump_tables metadata")
        return errors
    jt = jts[0]
    if jt.get("entry_size") != expected_entry_size:
        errors.append(f"{label}: jump_tables[0].entry_size={jt.get('entry_size')!r}, expected {expected_entry_size}")
    got_targets = jt.get("targets") or []
    if set(got_targets) != set(expected_targets):
        errors.append(f"{label}: jump_tables[0].targets={got_targets!r}, expected {expected_targets!r}")

    switch_nodes = [
        n["exit"]["Switch"]
        for n in ready_nodes(report)
        if isinstance(n.get("exit"), dict) and isinstance(n["exit"].get("Switch"), dict)
    ]
    if not switch_nodes:
        errors.append(f"{label}: flow.Ready.nodes missing Exit::Switch")
        return errors
    sw = switch_nodes[0]
    cases = sw.get("cases") or []
    got_keys = [pair[0] for pair in cases if isinstance(pair, list) and len(pair) == 2]
    if set(got_keys) != set(expected_keys):
        errors.append(f"{label}: Switch case keys={got_keys!r}, expected shifted keys {expected_keys!r}")
    if "switch (" not in clike_text and "switch(" not in clike_text:
        errors.append(f"{label}: C-like missing 'switch (...)'")
    for k in expected_keys:
        if f"case {k}:" not in clike_text:
            errors.append(f"{label}: C-like missing shifted 'case {k}:'")
    if "default:" not in clike_text:
        errors.append(f"{label}: C-like missing 'default:'")
    return errors


def grade_naked_setne_live_eax(
    report: dict[str, Any],
    clike_text: str,
    *,
    upper_bits_const: int,
    label: str,
) -> list[str]:
    st = flow_status(report)
    if st == "Partial":
        return []
    if st != "Ready":
        return [f"{label}: unexpected flow status {st}"]
    errors = grade_ready_basic(report, clike_text, label=label)
    hex_str = f"{upper_bits_const:x}".lower()
    dec_str = str(upper_bits_const)
    flow_json = json.dumps(report.get("flow", {})).lower()
    low_cli = clike_text.lower()
    if hex_str not in flow_json and dec_str not in flow_json:
        errors.append(f"{label}: flow.Ready dropped live upper-24-bit constant {hex(upper_bits_const)}")
    if hex_str not in low_cli and dec_str not in low_cli:
        errors.append(f"{label}: C-like dropped live upper-24-bit constant {hex(upper_bits_const)}")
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


def grade_mcp_ready_canary_switch(
    cli_lines: list[str],
    mcp_lines: list[str],
    *,
    expected_keys: list[int],
    label: str,
) -> list[str]:
    errors: list[str] = []
    if not cli_lines:
        errors.append(f"{label}: CLI --c-like produced zero parseable pseudocode rows")
    if not mcp_lines:
        errors.append(f"{label}: MCP get_listing(pseudocode) returned zero records")
        return errors
    if cli_lines and mcp_lines != cli_lines:
        errors.append(f"{label}: MCP pseudocode differs from CLI --c-like")
    joined = "\n".join(mcp_lines)
    if not CANARY_TLS_RE.search(joined):
        errors.append(f"{label}: MCP pseudocode missing visible canary fs:[0x28] reference")
    if not CHK_FAIL_RE.search(joined):
        errors.append(f"{label}: MCP pseudocode missing visible __stack_chk_fail branch")
    for k in expected_keys:
        if f"case {k}:" not in joined:
            errors.append(f"{label}: MCP pseudocode missing shifted 'case {k}:'")
    for bad in (0, 1, 2, 3):
        if bad not in expected_keys and f"case {bad}:" in joined:
            errors.append(f"{label}: MCP pseudocode emitted unshifted 'case {bad}:'")
    return errors


def grade_mcp_partial_pseudocode(
    pseudocode_resp: dict[str, Any],
    partial_resp: dict[str, Any],
    cli_partial_lines: list[str],
    known_vas: set[int] | None = None,
) -> list[str]:
    errors: list[str] = []
    if not pseudocode_resp.get("isError"):
        errors.append("mcp_partial: get_listing(representation='pseudocode') MUST return UNSUPPORTED error on Partial")
    else:
        txt = " ".join(c.get("text", "") for c in pseudocode_resp.get("content", []) if isinstance(c, dict))
        if "UNSUPPORTED" not in txt:
            errors.append(f"mcp_partial: expected UNSUPPORTED error text, got {txt!r}")

    sc = partial_resp.get("structuredContent") or {}
    recs = sc.get("records") or []
    if partial_resp.get("isError"):
        errors.append(f"mcp_partial: get_listing(representation='partial_pseudocode') returned error: {partial_resp.get('content')!r}")
        return errors
    if not recs:
        errors.append("mcp_partial: get_listing(representation='partial_pseudocode') returned zero records")
        return errors

    mcp_texts: list[str] = []
    for idx, rec in enumerate(recs):
        if rec.get("kind") != "partial_pseudocode":
            errors.append(f"mcp_partial: record[{idx}].kind={rec.get('kind')!r}, expected 'partial_pseudocode'")
        parents = rec.get("parents") or []
        if not parents:
            errors.append(f"mcp_partial: record[{idx}] missing parents")
        for p in parents:
            m = INSN_PARENT_RE.match(p) if isinstance(p, str) else None
            if not m:
                errors.append(f"mcp_partial: record[{idx}] invalid parent {p!r}")
            elif known_vas is not None and int(m.group(1), 16) not in known_vas:
                errors.append(f"mcp_partial: record[{idx}] parent VA {p!r} missing from graph.lines")
        text = str(rec.get("text", "")).strip()
        if text:
            mcp_texts.append(text)

    if not cli_partial_lines:
        errors.append("mcp_partial: CLI --partial produced zero linked rows")
    elif mcp_texts != cli_partial_lines:
        errors.append(f"mcp_partial: MCP partial_pseudocode differs from CLI --partial")
    return errors


# ---------------------------------------------------------------------------
# 26 deterministic seeded-fault detectors (--self-test)
# ---------------------------------------------------------------------------

def _mk_report(*, flow: dict[str, Any], lines: list[int], **extra: Any) -> dict[str, Any]:
    rep: dict[str, Any] = {
        "graph": {
            "lines": {str(v): {"va": v, "file": v, "bytes": [0x90], "text": "nop", "owners": []} for v in lines},
            "edges": extra.pop("edges", []),
            "boundaries": extra.pop("boundaries", {}),
        },
        "flow": flow,
        "diagnostics": {},
    }
    if "jump_tables" in extra:
        rep["graph"]["jump_tables"] = extra.pop("jump_tables")
    rep.update(extra)
    return rep


def run_self_test() -> int:
    detectors: list[tuple[str, bool, str]] = []

    def check(name: str, ok_errs: list[str], bad_errs: list[str]) -> None:
        caught = (not ok_errs) and bool(bad_errs)
        detectors.append((name, caught, f"ok={len(ok_errs)},neg={len(bad_errs)}"))

    ready_simple = _mk_report(flow={"Ready": {"nodes": [{"start": 0x100, "phis": [], "body": [{"source": {"va": 0x100, "len": 2}}], "exit": {"Return": {"Def": 0}}}]}}, lines=[0x100])
    partial_simple = _mk_report(flow={"Partial": "stop"}, lines=[0x100])

    # 1. Forged Ready on escaped stack slot
    check("seeded_forged_ready_on_escaped_stack",
          grade_partial_fail_closed(partial_simple, label="ok"),
          grade_partial_fail_closed(ready_simple, label="bad"))

    # 2. Escaped stack slot leaks stale constant 42
    check("seeded_escaped_stack_leaks_stale_const",
          grade_partial_fail_closed(partial_simple, label="ok", clike_text="Partial analysis", forbidden_stale_const=42),
          grade_partial_fail_closed(partial_simple, label="bad", clike_text="return 42u;", forbidden_stale_const=42))

    # 3. Overlapping partial-width stack write false Ready
    check("seeded_overlapping_width_false_ready",
          grade_partial_fail_closed(partial_simple, label="ok"),
          grade_partial_fail_closed(ready_simple, label="bad"))

    # 4. Dynamic indexed stack access false Ready
    check("seeded_dynamic_indexed_stack_false_ready",
          grade_partial_fail_closed(partial_simple, label="ok"),
          grade_partial_fail_closed(ready_simple, label="bad"))

    # 5. Broken source span on Ready
    bad_span = _mk_report(flow={"Ready": {"nodes": [{"start": 0x100, "phis": [], "body": [{"source": {"va": 0x999, "len": 0}}], "exit": {"Return": {"Def": 0}}}]}}, lines=[0x100])
    check("seeded_broken_source_span_on_ready",
          grade_ready_basic(ready_simple, "return 1;", label="ok"),
          grade_ready_basic(bad_span, "return 1;", label="bad"))

    # 6. Missing loop back-edge or phi nodes
    ok_loop = _mk_report(flow={"Ready": {"nodes": [
        {"start": 0x100, "phis": [{"id": 1}], "body": [{"source": {"va": 0x100, "len": 2}}], "exit": {"If": {"yes": 0x110, "no": 0x120}}},
        {"start": 0x110, "phis": [], "body": [], "exit": {"Jump": 0x100}},
        {"start": 0x120, "phis": [], "body": [], "exit": {"Return": {"Def": 1}}},
    ]}}, lines=[0x100])
    bad_loop = _mk_report(flow={"Ready": {"nodes": [
        {"start": 0x100, "phis": [], "body": [], "exit": {"If": {"yes": 0x110, "no": 0x120}}},
        {"start": 0x110, "phis": [], "body": [], "exit": {"Jump": 0x120}},
        {"start": 0x120, "phis": [], "body": [], "exit": {"Return": {"Def": 0}}},
    ]}}, lines=[0x100])
    check("seeded_missing_loop_back_edge_or_phi",
          grade_loop_ssa(ok_loop, "while (i < n) {}", label="ok"),
          grade_loop_ssa(bad_loop, "return 0;", label="bad"))

    # 7. Stripped canary TLS fs:[0x28] in C-like
    ok_canary = _mk_report(flow={"Ready": {"nodes": [{"start": 0x100, "phis": [], "body": [{"source": {"va": 0x100, "len": 9}, "expr": "fs:[0x28]"}], "exit": {"Call": "__stack_chk_fail"}}]}}, lines=[0x100])
    check("seeded_stripped_canary_in_clike",
          grade_canary_ready(ok_canary, "c = fs:[0x28]; if (c != fs:[0x28]) __stack_chk_fail();", label="ok"),
          grade_canary_ready(ok_canary, "if (bad) __stack_chk_fail();", label="bad"))

    # 8. Hidden __stack_chk_fail branch
    bad_canary = _mk_report(flow={"Ready": {"nodes": [{"start": 0x100, "phis": [], "body": [{"source": {"va": 0x100, "len": 9}, "expr": "fs:[0x28]"}], "exit": {"Return": {"Def": 0}}}]}}, lines=[0x100])
    check("seeded_hidden_stack_chk_fail_branch",
          grade_canary_ready(ok_canary, "c = fs:[0x28]; __stack_chk_fail();", label="ok"),
          grade_canary_ready(bad_canary, "c = fs:[0x28]; return x;", label="bad"))

    # 9. Wrong TLS offset fs:[0x30] false Ready
    check("seeded_canary_wrong_tls_offset_false_ready",
          grade_partial_fail_closed(partial_simple, label="ok"),
          grade_partial_fail_closed(ready_simple, label="bad"))

    # 10. Escaped canary slot false Ready
    check("seeded_canary_escaped_slot_false_ready",
          grade_partial_fail_closed(partial_simple, label="ok"),
          grade_partial_fail_closed(ready_simple, label="bad"))

    # 11. Returning mismatch target collapsed/hidden
    ok_mis = _mk_report(flow={"Ready": {"nodes": [
        {"start": 0x100, "phis": [], "body": [{"source": {"va": 0x100, "len": 2}, "expr": "fs:[0x28]"}], "exit": {"If": {"yes": 0x110, "no": 0x120}}},
        {"start": 0x120, "phis": [], "body": [{"source": {"va": 0x100, "len": 2}, "expr": {"Constant32": 99}}], "exit": {"Return": {"Def": 1}}},
    ]}}, lines=[0x100])
    check("seeded_canary_returning_mismatch_collapsed",
          grade_canary_returning_mismatch(ok_mis, "if (fs:[0x28] != s) { not_chk_fail(); return 99u; }", mismatch_callee="not_chk_fail", mismatch_ret=99, label="ok"),
          grade_canary_returning_mismatch(ready_simple, "return arg1 + 2u;", mismatch_callee="not_chk_fail", mismatch_ret=99, label="bad"))

    # 12. SIMD zero-init missing evidence
    ok_simd = _mk_report(flow={"Ready": {"nodes": [{"start": 0x100, "phis": [], "body": [{"source": {"va": 0x100, "len": 4}, "expr": "zero_init(rdi, 16)"}], "exit": {"Return": {"Def": 0}}}]}}, lines=[0x100])
    check("seeded_simd_zero_init_missing_evidence",
          grade_simd_zero_init(ok_simd, "memset(arg1, 0, 16); return 1u;", label="ok"),
          grade_simd_zero_init(ready_simple, "store(arg1, xmm0); return 1u;", label="bad"))

    # 13. Non-zero xmm0 store false Ready
    check("seeded_simd_nonzero_store_false_ready",
          grade_partial_fail_closed(partial_simple, label="ok"),
          grade_partial_fail_closed(ready_simple, label="bad"))

    # 14. Packed SIMD paddd false Ready
    check("seeded_simd_paddd_false_ready",
          grade_partial_fail_closed(partial_simple, label="ok"),
          grade_partial_fail_closed(ready_simple, label="bad"))

    # 15. Zero-store to RO .rodata false Ready
    check("seeded_simd_zero_to_rodata_false_ready",
          grade_partial_fail_closed(partial_simple, label="ok"),
          grade_partial_fail_closed(ready_simple, label="bad"))

    # 16. Wrong biased -no-pie switch keys (0..3 instead of 10..13)
    jt_abs = [{"entry_size": 8, "targets": [0x110, 0x118, 0x120, 0x128]}]
    ok_sw10 = _mk_report(flow={"Ready": {"nodes": [{"start": 0x100, "phis": [], "body": [], "exit": {"Switch": {"cases": [[10, 0x110], [11, 0x118], [12, 0x120], [13, 0x128]]}}}]}}, lines=[0x100], jump_tables=jt_abs)
    bad_sw0 = _mk_report(flow={"Ready": {"nodes": [{"start": 0x100, "phis": [], "body": [], "exit": {"Switch": {"cases": [[0, 0x110], [1, 0x118], [2, 0x120], [3, 0x128]]}}}]}}, lines=[0x100], jump_tables=jt_abs)
    sw10_cli = "switch (arg1) { case 10: case 11: case 12: case 13: default: return 0; }"
    sw0_cli = "switch (v0) { case 0: case 1: case 2: case 3: default: return 0; }"
    check("seeded_wrong_switch_keys_unbiased",
          grade_biased_jump_table(ok_sw10, sw10_cli, expected_keys=[10, 11, 12, 13], expected_targets=[0x110, 0x118, 0x120, 0x128], expected_entry_size=8, label="ok"),
          grade_biased_jump_table(bad_sw0, sw0_cli, expected_keys=[10, 11, 12, 13], expected_targets=[0x110, 0x118, 0x120, 0x128], expected_entry_size=8, label="bad"))

    # 17. Wrong biased PIC rel32 switch keys (0..2 instead of 5..7)
    jt_rel = [{"entry_size": 4, "targets": [0x210, 0x218, 0x220]}]
    ok_sw5 = _mk_report(flow={"Ready": {"nodes": [{"start": 0x100, "phis": [], "body": [], "exit": {"Switch": {"cases": [[5, 0x210], [6, 0x218], [7, 0x220]]}}}]}}, lines=[0x100], jump_tables=jt_rel)
    bad_sw5 = _mk_report(flow={"Ready": {"nodes": [{"start": 0x100, "phis": [], "body": [], "exit": {"Switch": {"cases": [[0, 0x210], [1, 0x218], [2, 0x220]]}}}]}}, lines=[0x100], jump_tables=jt_rel)
    check("seeded_wrong_switch_keys_pic_rel32",
          grade_biased_jump_table(ok_sw5, "switch (a) { case 5: case 6: case 7: default: return 0; }", expected_keys=[5, 6, 7], expected_targets=[0x210, 0x218, 0x220], expected_entry_size=4, label="ok"),
          grade_biased_jump_table(bad_sw5, "switch (a) { case 0: case 1: case 2: default: return 0; }", expected_keys=[5, 6, 7], expected_targets=[0x210, 0x218, 0x220], expected_entry_size=4, label="bad"))

    # 18. Writable .data jump table false Ready / emitted jump_tables
    check("seeded_writable_data_jt_false_ready",
          grade_partial_fail_closed(partial_simple, label="ok", require_no_jump_tables=True),
          grade_partial_fail_closed(_mk_report(flow={"Partial": "w"}, lines=[0x100], jump_tables=jt_abs), label="bad", require_no_jump_tables=True))

    # 19. Signed-only jg jump table false Ready
    check("seeded_signed_jg_jt_false_ready",
          grade_partial_fail_closed(partial_simple, label="ok", require_no_jump_tables=True),
          grade_partial_fail_closed(ready_simple, label="bad", require_no_jump_tables=True))

    # 20. Naked setne al corrupts upper 24 bits of live eax
    ok_setne = _mk_report(flow={"Ready": {"nodes": [{"start": 0x100, "phis": [], "body": [{"source": {"va": 0x100, "len": 5}, "expr": 0x12345600}], "exit": {"Return": {"Def": 0}}}]}}, lines=[0x100])
    check("seeded_naked_setne_corrupts_upper_bits",
          grade_naked_setne_live_eax(ok_setne, "return (0x12345600u | (a != b));", upper_bits_const=0x12345600, label="ok"),
          grade_naked_setne_live_eax(ready_simple, "return (a != b) ? 1u : 0u;", upper_bits_const=0x12345600, label="bad"))

    # 21. cmov after clobbered shift flags false Ready
    check("seeded_cmov_clobbered_flags_false_ready",
          grade_partial_fail_closed(partial_simple, label="ok"),
          grade_partial_fail_closed(ready_simple, label="bad"))

    # 22. Wrong ANALYSIS_VERSION (18 instead of 19) / stale 18 cache hit
    check("seeded_wrong_analysis_version_18",
          grade_cache_version(user_version=5, columns=EXPECTED_CACHE_COLUMNS, analysis_versions=[19], stale_cache_state="miss"),
          grade_cache_version(user_version=5, columns=EXPECTED_CACHE_COLUMNS, analysis_versions=[18], stale_cache_state="hit"))

    # 23. partial_pseudocode populated on Flow::Ready
    check("seeded_partial_pseudocode_on_ready",
          grade_ready_basic(ready_simple, "return 1;", label="ok"),
          grade_ready_basic(_mk_report(flow=ready_simple["flow"], lines=[0x100], partial_pseudocode={"rows": []}), "return 1;", label="bad"))

    # 24. MCP get_listing(pseudocode) succeeds on Partial
    ok_err = {"isError": True, "content": [{"type": "text", "text": "UNSUPPORTED"}]}
    bad_err = {"isError": False, "structuredContent": {"records": [{"kind": "pseudocode", "text": "return 0;"}]}}
    ok_pp = {"isError": False, "structuredContent": {"records": [{"kind": "partial_pseudocode", "text": "block_100:", "parents": ["insn:100"]}]}}
    check("seeded_mcp_pseudocode_on_partial_allowed",
          grade_mcp_partial_pseudocode(ok_err, ok_pp, ["block_100:"], {0x100}),
          grade_mcp_partial_pseudocode(bad_err, ok_pp, ["block_100:"], {0x100}))

    # 25. MCP pseudocode missing canary or shifted switch cases
    ok_mcp_pc = ["c = fs:[0x28];", "case 10:", "case 11:", "case 12:", "case 13:", "__stack_chk_fail();"]
    bad_mcp_pc = ["switch (v) {", "case 0:", "case 1:", "case 2:", "case 3:", "return 1;"]
    check("seeded_mcp_missing_canary_or_shifted_cases",
          grade_mcp_ready_canary_switch(ok_mcp_pc, ok_mcp_pc, expected_keys=[10, 11, 12, 13], label="ok"),
          grade_mcp_ready_canary_switch(bad_mcp_pc, bad_mcp_pc, expected_keys=[10, 11, 12, 13], label="bad"))

    # 26. MCP partial_pseudocode row/parent mismatch
    bad_pp_resp = {"isError": False, "structuredContent": {"records": [{"kind": "partial_pseudocode", "text": "wrong:", "parents": ["insn:999"]}]}}
    check("seeded_mcp_partial_row_parent_mismatch",
          grade_mcp_partial_pseudocode(ok_err, ok_pp, ["block_100:"], {0x100}),
          grade_mcp_partial_pseudocode(ok_err, bad_pp_resp, ["block_100:"], {0x100}))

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

def query_fn(cli: Path, path: Path, va: int, *, fetch_partial_cli: bool = False) -> tuple[dict[str, Any] | None, str, str, str | None]:
    r = run_cmd(cli, [str(path), "explain", "--start", hex(va), "--json"])
    doc, err = _load_json(r, f"explain {path.name}@{hex(va)}")
    clike_text = ""
    partial_text = ""
    if doc is not None:
        st = flow_status(doc)
        if st == "Ready":
            rp = run_cmd(cli, [str(path), "pseudocode", "--start", hex(va), "--c-like"])
            if rp["ok"]:
                clike_text = rp["stdout"]
        elif fetch_partial_cli:
            rc = run_cmd(cli, [str(path), "pseudocode", "--start", hex(va), "--c-like"])
            if rc["ok"]:
                clike_text = rc["stdout"]
            rp = run_cmd(cli, [str(path), "pseudocode", "--start", hex(va), "--partial"])
            if rp["ok"]:
                partial_text = rp["stdout"]
    return doc, clike_text, partial_text, err


# ---------------------------------------------------------------------------
# Control groups 1..10
# ---------------------------------------------------------------------------

def eval_group1(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["stack_ssa_acyclic_and_diamond"]
    errors: list[str] = []
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            doc, clike, _, err = query_fn(cli, p, info["va"])
            if err or doc is None:
                errors.append(err or name)
                continue
            errors += grade_ready_basic(doc, clike, label=f"{key}:{name}")
            if flow_status(doc) == "Ready":
                errors += grade_constants_in_clike(clike, info["expected_constants"], label=f"{key}:{name}")
    return _summary(not errors, errors)


def eval_group2(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["stack_ssa_loops"]
    p = fdir / s["elf_file"]
    errors: list[str] = []
    for name, info in s["elf_functions"].items():
        doc, clike, _, err = query_fn(cli, p, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        errors += grade_loop_ssa(doc, clike, label=name)
    return _summary(not errors, errors)


def eval_group3(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["stack_ssa_fail_closed_negatives"]
    p = fdir / s["elf_file"]
    errors: list[str] = []
    for name, info in s["elf_functions"].items():
        doc, clike, _, err = query_fn(cli, p, info["va"], fetch_partial_cli=True)
        if err or doc is None:
            errors.append(err or name)
            continue
        errors += grade_partial_fail_closed(
            doc, label=name, clike_text=clike,
            forbidden_stale_const=info.get("forbidden_stale_const"),
        )
    return _summary(not errors, errors)


def eval_group4(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["stack_canary_visible_proven"]
    p = fdir / s["elf_file"]
    errors: list[str] = []
    for name, info in s["elf_functions"].items():
        doc, clike, _, err = query_fn(cli, p, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        errors += grade_canary_ready(doc, clike, chk_fail_va=info["chk_fail_va"], label=name)
    return _summary(not errors, errors)


def eval_group5(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["stack_canary_negatives"]
    p = fdir / s["elf_file"]
    errors: list[str] = []
    for name, info in s["elf_functions"].items():
        doc, clike, _, err = query_fn(cli, p, info["va"], fetch_partial_cli=True)
        if err or doc is None:
            errors.append(err or name)
            continue
        if info.get("allow_partial_or_visible_mismatch"):
            errors += grade_canary_returning_mismatch(
                doc, clike,
                mismatch_callee=info["mismatch_callee"],
                mismatch_ret=info["mismatch_ret"],
                label=name,
            )
        else:
            errors += grade_partial_fail_closed(doc, label=name, clike_text=clike)
    return _summary(not errors, errors)


def eval_group6(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["simd_zero_init_and_negatives"]
    p = fdir / s["elf_file"]
    errors: list[str] = []
    for name, info in s["positive_functions"].items():
        doc, clike, _, err = query_fn(cli, p, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        errors += grade_simd_zero_init(doc, clike, label=name)
    for name, info in s["negative_functions"].items():
        doc, clike, _, err = query_fn(cli, p, info["va"], fetch_partial_cli=True)
        if err or doc is None:
            errors.append(err or name)
            continue
        errors += grade_partial_fail_closed(doc, label=name, clike_text=clike)
    return _summary(not errors, errors)


def eval_group7(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["biased_nopie_ro_jump_tables"]
    p = fdir / s["elf_file"]
    errors: list[str] = []
    for name, info in s["positive_functions"].items():
        doc, clike, _, err = query_fn(cli, p, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        errors += grade_biased_jump_table(
            doc, clike,
            expected_keys=info["case_keys"],
            expected_targets=info["targets"],
            expected_entry_size=info["entry_size"],
            label=name,
        )
    for name, info in s["negative_functions"].items():
        doc, clike, _, err = query_fn(cli, p, info["va"], fetch_partial_cli=True)
        if err or doc is None:
            errors.append(err or name)
            continue
        errors += grade_partial_fail_closed(doc, label=name, clike_text=clike, require_no_jump_tables=True)
    return _summary(not errors, errors)


def eval_group8(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["scalar_compiler_idioms"]
    p = fdir / s["elf_file"]
    errors: list[str] = []
    for name, info in s["positive_functions"].items():
        doc, clike, _, err = query_fn(cli, p, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        errors += grade_ready_basic(doc, clike, label=name)
        if ("comisd" in name or "comiss" in name) and flow_status(doc) == "Ready":
            if not any(isinstance(n.get("exit"), dict) and "If" in n["exit"] for n in ready_nodes(doc)):
                errors.append(f"{name}: float compare missing conditional branch (If)")
    for name, info in s["negative_functions"].items():
        doc, clike, _, err = query_fn(cli, p, info["va"], fetch_partial_cli=True)
        if err or doc is None:
            errors.append(err or name)
            continue
        if "upper_bits_const" in info:
            errors += grade_naked_setne_live_eax(doc, clike, upper_bits_const=info["upper_bits_const"], label=name)
        else:
            errors += grade_partial_fail_closed(doc, label=name, clike_text=clike)
    return _summary(not errors, errors)


def eval_group9(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    s = ref["groups"]["combined_real_world_and_tamper"]
    elf_p = fdir / s["elf_file"]
    pe_p = fdir / s["pe_file"]
    errors: list[str] = []
    metrics: dict[str, Any] = {}

    doc_e, cli_e, _, err_e = query_fn(cli, elf_p, s["elf_ready"]["va"])
    if err_e or doc_e is None:
        errors.append(err_e or "elf_combined_real_world")
    else:
        errors += grade_canary_ready(doc_e, cli_e, label="elf_combined_real_world")
        errors += grade_loop_ssa(doc_e, cli_e, label="elf_combined_real_world")

    doc_ep, cli_ep, _, err_ep = query_fn(cli, elf_p, s["elf_partial"]["va"], fetch_partial_cli=True)
    if err_ep or doc_ep is None:
        errors.append(err_ep or "elf_combined_partial_escaped")
    else:
        errors += grade_partial_fail_closed(doc_ep, label="elf_combined_partial_escaped", clike_text=cli_ep)
        if flow_status(doc_ep) == "Partial" and not isinstance(doc_ep.get("partial_pseudocode"), dict):
            errors.append("elf_combined_partial_escaped: Partial report missing partial_pseudocode")

    doc_pe, cli_pe, _, err_pe = query_fn(cli, pe_p, s["pe_ready"]["va"])
    if err_pe or doc_pe is None:
        errors.append(err_pe or "pe_combined_real_world")
    else:
        errors += grade_loop_ssa(doc_pe, cli_pe, label="pe_combined_real_world")

    # SQLite v5 cache & ANALYSIS_VERSION == 19 check
    proj = tmp / "g9_cache.revium"
    r_imp = run_cmd(cli, [str(elf_p), "import", str(proj)])
    snap = parse_snapshot_id(r_imp["stdout"])
    if not r_imp["ok"] or not snap:
        errors.append("g9: import failed")
        return _summary(False, errors, metrics)

    va_hex = hex(s["elf_ready"]["va"])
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
    return _summary(not errors, errors, metrics)


def _mcp_exchange_listing(
    cli: Path,
    view_path: Path,
    grant: str,
    snap: str,
    representations: list[str],
) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    responses: dict[str, Any] = {}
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
            "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "revium-r4189-scorer", "version": "1.0"}},
        })
        if "result" not in recv():
            return ["mcp: initialize failed"], responses
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})

        send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "describe_view", "arguments": {}}})
        desc = recv().get("result", {}).get("structuredContent", {})
        view_id = desc.get("view")
        if desc.get("snapshot") != snap or not view_id:
            errors.append("mcp: describe_view snapshot/view mismatch")

        req_id = 3
        for rep in representations:
            send({
                "jsonrpc": "2.0", "id": req_id, "method": "tools/call",
                "params": {"name": "get_listing", "arguments": {"view": view_id, "snapshot": snap, "representation": rep, "limit": 200}},
            })
            responses[rep] = recv().get("result", {})
            req_id += 1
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
    return errors, responses


def _prepare_and_preview(cli: Path, proj: Path, view_path: Path, va_hex: str) -> tuple[str | None, str | None]:
    r_prep = run_cmd(cli, [str(proj), "prepare", str(view_path), "--start", va_hex, "--c-like"])
    if not r_prep["ok"]:
        return None, f"mcp: prepare failed: {r_prep['stderr'].strip()[:200]}"
    r_prev = run_cmd(cli, [str(view_path), "preview"])
    m = re.search(r"SHA-256\s+([0-9a-f]{64})", r_prev["stdout"])
    if not r_prev["ok"] or not m:
        return None, "mcp: preview failed or missing SHA-256 grant"
    return m.group(1), None


def eval_group10(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path, *, allow_no_extensions: bool) -> dict[str, Any]:
    s = ref["groups"]["cli_mcp_parity_and_separation"]
    src = fdir / s["elf_file"]
    ready_hex = hex(s["ready_va"])
    partial_hex = hex(s["partial_va"])
    errors: list[str] = []
    metrics: dict[str, Any] = {}

    proj = tmp / "g10_mcp.revium"
    r_imp = run_cmd(cli, [str(src), "import", str(proj)])
    snap = parse_snapshot_id(r_imp["stdout"])
    if not r_imp["ok"] or not snap:
        return _summary(False, ["g10: import failed"])

    # Verify ANALYSIS_VERSION == 19 in SQLite analysis_cache
    r_ex_r = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", ready_hex, "--json"])
    doc_r, err_r_json = _load_json(r_ex_r, "g10 ready explain")
    if err_r_json:
        errors.append(err_r_json)
    schema = inspect_sqlite_v5(proj)
    metrics["schema"] = schema
    if schema["analysis_versions"] != [EXPECTED_ANALYSIS_VERSION]:
        errors.append(f"g10: analysis_versions={schema['analysis_versions']}, expected [{EXPECTED_ANALYSIS_VERSION}]")

    r_help = run_cmd(cli, [str(src), "--help"])
    has_ext = ("prepare" in r_help["stdout"]) and ("mcp" in r_help["stdout"])
    if not has_ext:
        if not allow_no_extensions:
            errors.append("mcp: binary built without --features extensions (pass --allow-no-extensions to skip)")
        return _summary(not errors, errors, metrics, mcp_mode="extensions_disabled")

    # 1. Ready canary + mem2reg + biased switch parity
    if doc_r is not None:
        if flow_status(doc_r) != "Ready":
            errors.append(f"g10_ready: expected Ready, got {flow_status(doc_r)}")
        if doc_r.get("partial_pseudocode") is not None:
            errors.append("g10_ready: Ready report MUST NOT populate partial_pseudocode")

    r_pc = run_cmd(cli, [str(src), "pseudocode", "--start", ready_hex, "--c-like"])
    ready_view = tmp / "g10_ready_view.json"
    grant_r, err_gr = _prepare_and_preview(cli, proj, ready_view, ready_hex)
    if err_gr or not grant_r:
        errors.append(err_gr or "g10_ready: missing grant")
    else:
        me, resps = _mcp_exchange_listing(cli, ready_view, grant_r, snap, ["pseudocode"])
        errors += me
        recs = (resps.get("pseudocode", {}).get("structuredContent") or {}).get("records") or []
        mcp_lines = [str(r.get("text", "")).strip() for r in recs if isinstance(r, dict) and str(r.get("text", "")).strip()]
        if r_pc["ok"]:
            errors += grade_mcp_ready_canary_switch(
                parse_linked_rows(r_pc["stdout"]),
                mcp_lines,
                expected_keys=s["case_keys"],
                label="g10_ready",
            )
        else:
            errors.append(f"g10_ready: CLI --c-like failed (rc={r_pc['rc']})")

    # 2. Partial escaped-stack parity & strict separation
    doc_p, _, partial_cli, err_p = query_fn(cli, src, s["partial_va"], fetch_partial_cli=True)
    known_vas = line_vas(doc_p.get("graph", {})) if doc_p else None
    if err_p:
        errors.append(err_p)
    elif doc_p is not None and flow_status(doc_p) != "Partial":
        errors.append(f"g10_partial: expected Partial, got {flow_status(doc_p)}")

    partial_view = tmp / "g10_partial_view.json"
    grant_p, err_gp = _prepare_and_preview(cli, proj, partial_view, partial_hex)
    if err_gp or not grant_p:
        errors.append(err_gp or "g10_partial: missing grant")
    else:
        me_p, resps_p = _mcp_exchange_listing(cli, partial_view, grant_p, snap, ["pseudocode", "partial_pseudocode"])
        errors += me_p
        errors += grade_mcp_partial_pseudocode(
            resps_p.get("pseudocode", {}),
            resps_p.get("partial_pseudocode", {}),
            parse_linked_rows(partial_cli),
            known_vas,
        )

    return _summary(not errors, errors, metrics, mcp_mode="live_stdio")


def ensure_fixtures(fixtures_dir: Path, ref_path: Path) -> dict[str, Any]:
    sentinel = fixtures_dir / "g1_stack_ssa_acyclic.elf"
    if not ref_path.exists() or not sentinel.exists():
        fx = SCRIPT_DIR / "fixtures.py"
        cmd = [sys.executable, str(fx), "--out-dir", str(fixtures_dir)]
        if not ref_path.exists():
            cmd += ["--write-reference", "--reference", str(ref_path)]
        subprocess.run(cmd, check=True)
    return json.loads(ref_path.read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind scorer for R4.18.9.")
    parser.add_argument("--cli", "--revium", dest="cli", type=Path, help="Path to revium CLI binary")
    parser.add_argument("--fixtures-dir", type=Path, default=DEFAULT_FIXTURES_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--out", "--output", dest="out", type=Path, help="Output JSON results path")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--allow-no-extensions", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.cli:
        parser.error("--cli (or --revium) is required unless --self-test is set")

    cli = args.cli.resolve()
    ref = ensure_fixtures(args.fixtures_dir, args.reference)

    with tempfile.TemporaryDirectory(prefix="revium-r4189-") as tmp_str:
        tmp = Path(tmp_str)
        groups = {
            "stack_ssa_acyclic_and_diamond": eval_group1(cli, args.fixtures_dir, ref),
            "stack_ssa_loops": eval_group2(cli, args.fixtures_dir, ref),
            "stack_ssa_fail_closed_negatives": eval_group3(cli, args.fixtures_dir, ref),
            "stack_canary_visible_proven": eval_group4(cli, args.fixtures_dir, ref),
            "stack_canary_negatives": eval_group5(cli, args.fixtures_dir, ref),
            "simd_zero_init_and_negatives": eval_group6(cli, args.fixtures_dir, ref),
            "biased_nopie_ro_jump_tables": eval_group7(cli, args.fixtures_dir, ref),
            "scalar_compiler_idioms": eval_group8(cli, args.fixtures_dir, ref),
            "combined_real_world_and_tamper": eval_group9(cli, args.fixtures_dir, ref, tmp),
            "cli_mcp_parity_and_separation": eval_group10(cli, args.fixtures_dir, ref, tmp, allow_no_extensions=args.allow_no_extensions),
        }

    passed = sum(1 for g in groups.values() if g.get("passed"))
    total = len(groups)
    result = {
        "suite": "r4.18.9",
        "cli": str(args.cli),
        "platform": sys.platform,
        "summary": {
            "passed_groups": passed,
            "total_groups": total,
            "all_passed": passed == total,
        },
        "groups": groups,
    }

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.out}")

    print(f"R4.18.9 score: {passed}/{total} groups passed")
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
