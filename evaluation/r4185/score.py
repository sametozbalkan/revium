#!/usr/bin/env python3
"""Independent blind scorer for R4.18.5 function boundaries and CFG.

Pure Python 3 stdlib — zero external packages. Windows & Unix compatible.

Supports:
- `--self-test`: verifies 10 deterministic positive & negative seeded-fault detectors.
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
DEFAULT_FIXTURES_DIR = Path("target/r4185-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

EXPECTED_SCHEMA_VERSION = 5
EXPECTED_ANALYSIS_VERSION = 15
STALE_ANALYSIS_VERSION = 14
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
VALID_BOUNDARY_KINDS = {
    "no_return_import",
    "no_return_proven_body",
    "tail_call_import",
    "tail_call_sibling",
    "cold_fragment",
    "trap",
    "ambiguous_exit",
}
VALID_EDGE_KINDS = {"Call", "Jump", "Taken", "Next", "Data", "Trap", "Unknown"}

CACHE_STATUS_RE = re.compile(r"\bcache=(hit|miss|corrupt|bypass)\b")
CLIKE_ROW_RE = re.compile(r"^(0x[0-9a-fA-F]+(?:\s*,\s*0x[0-9a-fA-F]+)*)\s{2,}(.+)$")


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
# Pure grading helpers (shared by live checks and all 10 --self-test detectors)
# ---------------------------------------------------------------------------

def flow_status(report: dict[str, Any]) -> str:
    flow = report.get("flow", {})
    if isinstance(flow, dict):
        if "Ready" in flow:
            return "Ready"
        if "Partial" in flow:
            return "Partial"
    return "Unknown"


def collect_abi_calls(report: dict[str, Any]) -> list[dict[str, Any]]:
    flow = report.get("flow", {})
    ready = flow.get("Ready") if isinstance(flow, dict) else None
    if not isinstance(ready, dict):
        return []
    out: list[dict[str, Any]] = []
    for node in ready.get("nodes", []) or []:
        for assign in node.get("body", []) or []:
            expr = assign.get("expr")
            if isinstance(expr, dict) and isinstance(expr.get("AbiCall"), dict):
                ac = expr["AbiCall"]
                out.append({
                    "target": ac.get("target"),
                    "tail": bool(ac.get("tail", False)),
                    "noreturn": bool(ac.get("noreturn", False)),
                    "import_name": ac.get("import_name"),
                    "provenance": ac.get("provenance"),
                })
    return out


def collect_node_exits(report: dict[str, Any]) -> list[Any]:
    flow = report.get("flow", {})
    ready = flow.get("Ready") if isinstance(flow, dict) else None
    if not isinstance(ready, dict):
        return []
    return [node.get("exit") for node in ready.get("nodes", []) or []]


def line_vas(graph: dict[str, Any]) -> set[int]:
    return {int(k) for k in (graph.get("lines") or {}).keys()}


def has_edge(graph: dict[str, Any], src: int, dst: int | None, kind: str | None = None) -> bool:
    for e in graph.get("edges") or []:
        if e.get("from") == src and e.get("to") == dst and (kind is None or e.get("kind") == kind):
            return True
    return False


def validate_graph_schema(graph: dict[str, Any], label: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(graph.get("lines"), dict):
        errors.append(f"{label}: missing graph.lines map")
    if not isinstance(graph.get("edges"), list):
        errors.append(f"{label}: missing graph.edges list")
    else:
        for e in graph["edges"]:
            if e.get("kind") not in VALID_EDGE_KINDS:
                errors.append(f"{label}: invalid edge kind {e.get('kind')!r}")
    boundaries = graph.get("boundaries")
    if not isinstance(boundaries, dict):
        errors.append(f"{label}: missing graph.boundaries map")
    else:
        for k, b in boundaries.items():
            if not isinstance(b, dict):
                errors.append(f"{label}: boundary {k} is not an object")
                continue
            if b.get("kind") not in VALID_BOUNDARY_KINDS:
                errors.append(f"{label}: invalid boundary kind {b.get('kind')!r} at {k}")
            if not isinstance(b.get("provenance"), str) or not b.get("provenance"):
                errors.append(f"{label}: boundary {k} missing non-empty provenance")
    return errors


def grade_noreturn_boundary(
    report: dict[str, Any],
    *,
    label: str,
    call_va: int,
    expected_kind: str,
    neighbor_va: int | None = None,
    require_tail: bool = False,
) -> list[str]:
    graph = report.get("graph", {})
    errors = validate_graph_schema(graph, label)
    if flow_status(report) != "Ready":
        errors.append(f"{label}: expected Ready, got {flow_status(report)} ({report.get('flow')})")
    boundaries = graph.get("boundaries") if isinstance(graph.get("boundaries"), dict) else {}
    b = boundaries.get(str(call_va))
    if not isinstance(b, dict) or b.get("kind") != expected_kind:
        errors.append(
            f"{label}: expected boundary {expected_kind!r} at {hex(call_va)}, got {b!r}"
        )
    if "NoReturn" not in collect_node_exits(report):
        errors.append(f"{label}: expected Exit::NoReturn node in flow.Ready.nodes")
    abi_calls = collect_abi_calls(report)
    if not any(c["noreturn"] and (not require_tail or c["tail"]) for c in abi_calls):
        errors.append(f"{label}: expected AbiCall with noreturn=true (require_tail={require_tail}), got {abi_calls!r}")
    if neighbor_va is not None:
        if neighbor_va in line_vas(graph):
            errors.append(f"{label}: leaked neighbor VA {hex(neighbor_va)} into graph.lines")
        if has_edge(graph, call_va, neighbor_va, "Next"):
            errors.append(f"{label}: forbidden Kind::Next fallthrough edge {hex(call_va)} -> {hex(neighbor_va)}")
    return errors


def grade_trap_boundary(
    report: dict[str, Any],
    *,
    label: str,
    trap_va: int,
    fallthrough_va: int,
    neighbor_va: int | None = None,
) -> list[str]:
    graph = report.get("graph", {})
    errors = validate_graph_schema(graph, label)
    if flow_status(report) != "Ready":
        errors.append(f"{label}: expected Ready, got {flow_status(report)}")
    boundaries = graph.get("boundaries") if isinstance(graph.get("boundaries"), dict) else {}
    b = boundaries.get(str(trap_va))
    if not isinstance(b, dict) or b.get("kind") != "trap":
        errors.append(f"{label}: expected boundary 'trap' at {hex(trap_va)}, got {b!r}")
    if "Trap" not in collect_node_exits(report):
        errors.append(f"{label}: expected Exit::Trap node in flow.Ready.nodes")
    if has_edge(graph, trap_va, fallthrough_va, "Next"):
        errors.append(f"{label}: forbidden Kind::Next fallthrough from trap {hex(trap_va)} -> {hex(fallthrough_va)}")
    if neighbor_va is not None and neighbor_va in line_vas(graph):
        errors.append(f"{label}: leaked neighbor VA {hex(neighbor_va)} into graph.lines")
    return errors


def grade_returning_call(
    report: dict[str, Any],
    *,
    label: str,
    call_va: int,
    resume_va: int,
    expect_ready: bool = True,
) -> list[str]:
    graph = report.get("graph", {})
    errors = validate_graph_schema(graph, label)
    if expect_ready and flow_status(report) != "Ready":
        errors.append(f"{label}: expected Ready, got {flow_status(report)}")
    boundaries = graph.get("boundaries") if isinstance(graph.get("boundaries"), dict) else {}
    b = boundaries.get(str(call_va))
    if isinstance(b, dict) and b.get("kind") in ("no_return_import", "no_return_proven_body", "trap"):
        errors.append(f"{label}: false-positive {b.get('kind')!r} boundary at {hex(call_va)}")
    if not has_edge(graph, call_va, resume_va, "Next"):
        errors.append(f"{label}: missing Kind::Next continuation {hex(call_va)} -> {hex(resume_va)}")
    if expect_ready and resume_va not in line_vas(graph):
        errors.append(f"{label}: post-call resume VA {hex(resume_va)} missing from graph.lines")
    if any(c["noreturn"] for c in collect_abi_calls(report)):
        errors.append(f"{label}: returning call falsely tagged noreturn=true in AbiCall")
    return errors


def grade_uncertain_import(
    report: dict[str, Any],
    *,
    label: str,
    call_va: int,
    neighbor_va: int,
    require_no_neighbor_lines: bool = True,
    require_ambiguous_boundary: bool = True,
) -> list[str]:
    graph = report.get("graph", {})
    errors = validate_graph_schema(graph, label)
    if flow_status(report) != "Partial":
        errors.append(f"{label}: expected Partial, got {flow_status(report)}")
    boundaries = graph.get("boundaries") if isinstance(graph.get("boundaries"), dict) else {}
    b = boundaries.get(str(call_va))
    if require_ambiguous_boundary:
        if not isinstance(b, dict) or b.get("kind") != "ambiguous_exit":
            errors.append(f"{label}: expected 'ambiguous_exit' boundary at {hex(call_va)}, got {b!r}")
    else:
        if isinstance(b, dict) and b.get("kind") in ("no_return_import", "no_return_proven_body", "tail_call_sibling"):
            errors.append(f"{label}: hallucinated boundary {b.get('kind')!r} at {hex(call_va)} without unwind")
    has_uncertain = (
        has_edge(graph, call_va, neighbor_va, "Next")
        or has_edge(graph, call_va, None, "Unknown")
        or has_edge(graph, call_va, None, "Jump")
    )
    if not has_uncertain:
        errors.append(f"{label}: dropped uncertain edge from {hex(call_va)} (expected Next({hex(neighbor_va)}) or Unknown/Jump(None))")
    if require_no_neighbor_lines and neighbor_va in line_vas(graph):
        errors.append(f"{label}: leaked neighbor VA {hex(neighbor_va)} into graph.lines")
    return errors


def grade_cycle_not_noreturn(
    report: dict[str, Any],
    *,
    label: str,
    entry_va: int,
) -> list[str]:
    graph = report.get("graph", {})
    errors = validate_graph_schema(graph, label)
    boundaries = graph.get("boundaries") if isinstance(graph.get("boundaries"), dict) else {}
    for k, b in boundaries.items():
        if isinstance(b, dict) and b.get("kind") in ("no_return_proven_body", "no_return_import"):
            errors.append(f"{label}: cycle at {hex(entry_va)} falsely recorded {b.get('kind')!r} at {k}")
    if "NoReturn" in collect_node_exits(report):
        errors.append(f"{label}: cycle at {hex(entry_va)} falsely produced Exit::NoReturn")
    return errors


def grade_tail_call(
    report: dict[str, Any],
    *,
    label: str,
    jmp_va: int,
    expected_kind: str,
    forbidden_target_va: int | None = None,
) -> list[str]:
    graph = report.get("graph", {})
    errors = validate_graph_schema(graph, label)
    if flow_status(report) != "Ready":
        errors.append(f"{label}: expected Ready, got {flow_status(report)} ({report.get('flow')})")
    boundaries = graph.get("boundaries") if isinstance(graph.get("boundaries"), dict) else {}
    b = boundaries.get(str(jmp_va))
    if not isinstance(b, dict) or b.get("kind") != expected_kind:
        errors.append(f"{label}: expected boundary {expected_kind!r} at {hex(jmp_va)}, got {b!r}")
    abi_calls = collect_abi_calls(report)
    if not any(c["tail"] and not c["noreturn"] for c in abi_calls):
        errors.append(f"{label}: expected AbiCall with tail=true, noreturn=false, got {abi_calls!r}")
    if not any(isinstance(ex, dict) and "Return" in ex for ex in collect_node_exits(report)):
        errors.append(f"{label}: expected Exit::Return node for tail call")
    if forbidden_target_va is not None and forbidden_target_va in line_vas(graph):
        errors.append(f"{label}: sibling target {hex(forbidden_target_va)} stolen into caller graph.lines")
    return errors


def grade_unbalanced_tail_rejected(report: dict[str, Any], *, label: str) -> list[str]:
    graph = report.get("graph", {})
    errors = validate_graph_schema(graph, label)
    if flow_status(report) != "Partial":
        errors.append(f"{label}: unbalanced returning tail call unexpectedly resolved {flow_status(report)}")
    else:
        reason = report["flow"].get("Partial", "")
        if "unbalanced" not in str(reason).lower():
            errors.append(f"{label}: expected 'unbalanced' reason in Partial, got {reason!r}")
    return errors


def grade_cold_fragment(
    report: dict[str, Any],
    *,
    label: str,
    branch_va: int,
    cold_va: int,
    cold_abort_call_va: int | None = None,
) -> list[str]:
    graph = report.get("graph", {})
    errors = validate_graph_schema(graph, label)
    if flow_status(report) != "Ready":
        errors.append(f"{label}: expected Ready, got {flow_status(report)} ({report.get('flow')})")
    if cold_va not in line_vas(graph):
        errors.append(f"{label}: cold fragment VA {hex(cold_va)} missing from hot parent graph.lines")
    boundaries = graph.get("boundaries") if isinstance(graph.get("boundaries"), dict) else {}
    has_cold = any(
        isinstance(b, dict)
        and b.get("kind") == "cold_fragment"
        and (k == str(cold_va) or k == str(branch_va) or b.get("target") == cold_va)
        for k, b in boundaries.items()
    )
    if not has_cold:
        errors.append(f"{label}: missing 'cold_fragment' boundary for {hex(cold_va)} (got {boundaries!r})")
    for k, b in boundaries.items():
        if isinstance(b, dict) and b.get("kind") == "tail_call_sibling" and (b.get("target") == cold_va or k == str(branch_va)):
            errors.append(f"{label}: cold fragment {hex(cold_va)} misclassified as tail_call_sibling")
    if cold_abort_call_va is not None:
        ab = boundaries.get(str(cold_abort_call_va))
        if not isinstance(ab, dict) or ab.get("kind") != "no_return_import":
            errors.append(f"{label}: expected 'no_return_import' at cold abort call {hex(cold_abort_call_va)}, got {ab!r}")
    return errors


def grade_interval_ownership(
    report: dict[str, Any],
    *,
    label: str,
    allowed_ranges: list[tuple[int, int]],
) -> list[str]:
    graph = report.get("graph", {})
    errors = validate_graph_schema(graph, label)
    if flow_status(report) != "Ready":
        errors.append(f"{label}: expected Ready, got {flow_status(report)} ({report.get('flow')})")
    for va in sorted(line_vas(graph)):
        if not any(lo <= va < hi for lo, hi in allowed_ranges):
            errors.append(
                f"{label}: line {hex(va)} outside allowed interval(s) "
                f"{[(hex(lo), hex(hi)) for lo, hi in allowed_ranges]}"
            )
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


# ---------------------------------------------------------------------------
# 10 deterministic seeded-fault detectors (--self-test)
# ---------------------------------------------------------------------------

def _mk_report(
    *,
    flow: dict[str, Any],
    lines: list[int],
    edges: list[dict[str, Any]],
    boundaries: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    return {
        "graph": {
            "lines": {str(v): {"va": v, "file": 0, "bytes": [0x90], "text": "nop", "owners": []} for v in lines},
            "edges": edges,
            "boundaries": boundaries,
        },
        "flow": flow,
        "diagnostics": {},
    }


def run_self_test() -> int:
    detectors: list[tuple[str, bool, str]] = []

    # 1. False-positive noreturn on returning lookalike
    pos1 = grade_returning_call(
        _mk_report(
            flow={"Ready": {"nodes": [{"body": [{"expr": {"AbiCall": {"target": 0x100, "tail": False}}}], "exit": {"Return": None}}]}},
            lines=[0x200, 0x205],
            edges=[{"from": 0x200, "to": 0x205, "kind": "Next"}],
            boundaries={},
        ),
        label="ok", call_va=0x200, resume_va=0x205,
    )
    neg1 = grade_returning_call(
        _mk_report(
            flow={"Ready": {"nodes": [{"body": [{"expr": {"AbiCall": {"target": 0x100, "noreturn": True}}}], "exit": "NoReturn"}]}},
            lines=[0x200],
            edges=[],
            boundaries={str(0x200): {"kind": "no_return_import", "target": 0x100, "provenance": "bad"}},
        ),
        label="bad", call_va=0x200, resume_va=0x205,
    )
    detectors.append(("seeded_false_positive_noreturn_lookalike", (not pos1) and len(neg1) >= 3, f"pos={pos1} neg={len(neg1)}"))

    # 2. Dropped uncertain edge on unknown import
    pos2 = grade_uncertain_import(
        _mk_report(
            flow={"Partial": "unknown import"},
            lines=[0x200],
            edges=[{"from": 0x200, "to": 0x205, "kind": "Next"}],
            boundaries={str(0x200): {"kind": "ambiguous_exit", "target": 0x100, "provenance": "unknown_import"}},
        ),
        label="ok", call_va=0x200, neighbor_va=0x205,
    )
    neg2 = grade_uncertain_import(
        _mk_report(
            flow={"Partial": "unknown import"},
            lines=[0x200],
            edges=[],
            boundaries={str(0x200): {"kind": "ambiguous_exit", "target": 0x100, "provenance": "unknown_import"}},
        ),
        label="bad", call_va=0x200, neighbor_va=0x205,
    )
    detectors.append(("seeded_dropped_uncertain_edge", (not pos2) and bool(neg2), f"pos={pos2} neg={neg2}"))

    # 3. Leaked neighbor lines after noreturn import
    pos3 = grade_noreturn_boundary(
        _mk_report(
            flow={"Ready": {"nodes": [{"body": [{"expr": {"AbiCall": {"target": 0x100, "noreturn": True}}}], "exit": "NoReturn"}]}},
            lines=[0x200],
            edges=[{"from": 0x200, "to": 0x100, "kind": "Call"}],
            boundaries={str(0x200): {"kind": "no_return_import", "target": 0x100, "provenance": "sysv:__stack_chk_fail"}},
        ),
        label="ok", call_va=0x200, expected_kind="no_return_import", neighbor_va=0x205,
    )
    neg3 = grade_noreturn_boundary(
        _mk_report(
            flow={"Ready": {"nodes": [{"body": [{"expr": {"AbiCall": {"target": 0x100, "noreturn": True}}}], "exit": "NoReturn"}]}},
            lines=[0x200, 0x205],
            edges=[{"from": 0x200, "to": 0x205, "kind": "Next"}],
            boundaries={str(0x200): {"kind": "no_return_import", "target": 0x100, "provenance": "sysv:__stack_chk_fail"}},
        ),
        label="bad", call_va=0x200, expected_kind="no_return_import", neighbor_va=0x205,
    )
    detectors.append(("seeded_leaked_neighbor_lines", (not pos3) and len(neg3) >= 2, f"pos={pos3} neg={len(neg3)}"))

    # 4. Cold fragment misclassified as sibling tail call
    pos4 = grade_cold_fragment(
        _mk_report(
            flow={"Ready": {"nodes": []}},
            lines=[0x200, 0x300],
            edges=[{"from": 0x200, "to": 0x300, "kind": "Taken"}],
            boundaries={str(0x300): {"kind": "cold_fragment", "target": 0x300, "provenance": "eh_frame_cold"}},
        ),
        label="ok", branch_va=0x200, cold_va=0x300,
    )
    neg4 = grade_cold_fragment(
        _mk_report(
            flow={"Ready": {"nodes": []}},
            lines=[0x200],
            edges=[{"from": 0x200, "to": 0x300, "kind": "Jump"}],
            boundaries={str(0x200): {"kind": "tail_call_sibling", "target": 0x300, "provenance": "bad"}},
        ),
        label="bad", branch_va=0x200, cold_va=0x300,
    )
    detectors.append(("seeded_cold_misclassified_as_tail", (not pos4) and len(neg4) >= 3, f"pos={pos4} neg={len(neg4)}"))

    # 5. Unbalanced returning sibling tail accepted as Ready
    pos5 = grade_unbalanced_tail_rejected(
        _mk_report(flow={"Partial": "unbalanced caller frame at exit"}, lines=[0x200], edges=[], boundaries={}),
        label="ok",
    )
    neg5 = grade_unbalanced_tail_rejected(
        _mk_report(flow={"Ready": {"nodes": []}}, lines=[0x200], edges=[], boundaries={}),
        label="bad",
    )
    detectors.append(("seeded_unbalanced_tail_accepted", (not pos5) and bool(neg5), f"pos={pos5} neg={neg5}"))

    # 6. Pure mutual recursion / self-loop falsely marked noreturn
    pos6 = grade_cycle_not_noreturn(
        _mk_report(flow={"Partial": "irreducible cycle"}, lines=[0x200], edges=[], boundaries={}),
        label="ok", entry_va=0x200,
    )
    neg6 = grade_cycle_not_noreturn(
        _mk_report(
            flow={"Ready": {"nodes": [{"body": [], "exit": "NoReturn"}]}},
            lines=[0x200],
            edges=[],
            boundaries={str(0x200): {"kind": "no_return_proven_body", "target": 0x200, "provenance": "cycle_bug"}},
        ),
        label="bad", entry_va=0x200,
    )
    detectors.append(("seeded_cycle_falsely_noreturn", (not pos6) and len(neg6) >= 2, f"pos={pos6} neg={len(neg6)}"))

    # 7. Missing-unwind hallucinated boundary on unknown import
    pos7 = grade_uncertain_import(
        _mk_report(
            flow={"Partial": "unknown import"},
            lines=[0x200],
            edges=[{"from": 0x200, "to": 0x205, "kind": "Next"}],
            boundaries={},
        ),
        label="ok", call_va=0x200, neighbor_va=0x205,
        require_no_neighbor_lines=False, require_ambiguous_boundary=False,
    )
    neg7 = grade_uncertain_import(
        _mk_report(
            flow={"Ready": {"nodes": []}},
            lines=[0x200],
            edges=[],
            boundaries={str(0x200): {"kind": "no_return_import", "target": 0x100, "provenance": "hallucinated"}},
        ),
        label="bad", call_va=0x200, neighbor_va=0x205,
        require_no_neighbor_lines=False, require_ambiguous_boundary=False,
    )
    detectors.append(("seeded_missing_unwind_hallucinated_boundary", (not pos7) and len(neg7) >= 3, f"pos={pos7} neg={len(neg7)}"))

    # 8. Stale ANALYSIS_VERSION=14 accepted
    pos8 = grade_cache_version(
        user_version=5, columns=EXPECTED_CACHE_COLUMNS, analysis_versions=[15], stale_cache_state="miss",
    )
    neg8 = grade_cache_version(
        user_version=5, columns=EXPECTED_CACHE_COLUMNS, analysis_versions=[14], stale_cache_state="hit",
    )
    detectors.append(("seeded_stale_analysis_version_accepted", (not pos8) and len(neg8) >= 2, f"pos={pos8} neg={len(neg8)}"))

    # 9. Trap instruction fallthrough leaked
    pos9 = grade_trap_boundary(
        _mk_report(
            flow={"Ready": {"nodes": [{"body": [], "exit": "Trap"}]}},
            lines=[0x200],
            edges=[{"from": 0x200, "to": None, "kind": "Trap"}],
            boundaries={str(0x200): {"kind": "trap", "target": None, "provenance": "ud2"}},
        ),
        label="ok", trap_va=0x200, fallthrough_va=0x202, neighbor_va=0x210,
    )
    neg9 = grade_trap_boundary(
        _mk_report(
            flow={"Ready": {"nodes": [{"body": [], "exit": {"Next": 0x202}}]}},
            lines=[0x200, 0x210],
            edges=[{"from": 0x200, "to": 0x202, "kind": "Next"}],
            boundaries={},
        ),
        label="bad", trap_va=0x200, fallthrough_va=0x202, neighbor_va=0x210,
    )
    detectors.append(("seeded_trap_fallthrough_leaked", (not pos9) and len(neg9) >= 4, f"pos={pos9} neg={len(neg9)}"))

    # 10. Packed neighbor cross-function line theft
    pos10 = grade_interval_ownership(
        _mk_report(flow={"Ready": {"nodes": []}}, lines=[0x200, 0x203], edges=[], boundaries={}),
        label="ok", allowed_ranges=[(0x200, 0x210)],
    )
    neg10 = grade_interval_ownership(
        _mk_report(flow={"Ready": {"nodes": []}}, lines=[0x200, 0x210], edges=[], boundaries={}),
        label="bad", allowed_ranges=[(0x200, 0x210)],
    )
    detectors.append(("seeded_packed_cross_function_theft", (not pos10) and bool(neg10), f"pos={pos10} neg={neg10}"))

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

def query_explain(cli: Path, path: Path, va: int) -> tuple[dict[str, Any] | None, str | None, dict[str, Any]]:
    r = run_cmd(cli, [str(path), "explain", "--start", hex(va), "--json"])
    doc, err = _load_json(r, f"explain {path.name}@{hex(va)}")
    return doc, err, r


def check_structure_parity(cli: Path, path: Path, va: int, explain_doc: dict[str, Any], label: str) -> list[str]:
    r = run_cmd(cli, [str(path), "structure", "--start", hex(va), "--json"])
    st, err = _load_json(r, f"structure {path.name}@{hex(va)}")
    if err or st is None:
        return [err or f"{label}: structure failed"]
    errors: list[str] = []
    if "boundaries" not in st:
        errors.append(f"{label}: structure --json missing 'boundaries'")
    elif st.get("boundaries") != explain_doc.get("graph", {}).get("boundaries"):
        errors.append(f"{label}: structure.boundaries != explain.graph.boundaries")
    if set((st.get("lines") or {}).keys()) != set((explain_doc.get("graph", {}).get("lines") or {}).keys()):
        errors.append(f"{label}: structure.lines keys != explain.graph.lines keys")
    rc = run_cmd(cli, [str(path), "calls", "--start", hex(va), "--json"])
    calls_doc, cerr = _load_json(rc, f"calls {path.name}@{hex(va)}")
    if cerr or calls_doc is None:
        errors.append(cerr or f"{label}: calls --json failed")
    else:
        exp_partial = flow_status(explain_doc) == "Partial"
        got_partial = calls_doc.get("partial") is not None
        if exp_partial != got_partial:
            errors.append(f"{label}: calls.partial ({got_partial}) disagrees with explain.flow ({flow_status(explain_doc)})")
    return errors


# ---------------------------------------------------------------------------
# Control groups 1..10
# ---------------------------------------------------------------------------

def eval_group1(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["elf_noreturn_import_and_neighbors"]
    p = fdir / s["file"]
    errors: list[str] = []
    for name, fn_va, call_va, nbr_va in [
        ("caller_canary", s["caller_canary_va"], s["call_chk_va"], s["neighbor_after_canary_va"]),
        ("caller_unbalanced_abort", s["caller_abort_va"], s["call_abort_va"], s["neighbor_after_abort_va"]),
    ]:
        doc, err, _ = query_explain(cli, p, fn_va)
        if err or doc is None:
            errors.append(err or name)
            continue
        errors += grade_noreturn_boundary(doc, label=name, call_va=call_va, expected_kind="no_return_import", neighbor_va=nbr_va)
        errors += check_structure_parity(cli, p, fn_va, doc, name)

    for name, nbr_va, nbr_end in [
        ("neighbor_after_canary", s["neighbor_after_canary_va"], s["neighbor_after_canary_end"]),
        ("neighbor_after_abort", s["neighbor_after_abort_va"], s["neighbor_after_abort_end"]),
    ]:
        doc, err, _ = query_explain(cli, p, nbr_va)
        if err or doc is None:
            errors.append(err or name)
            continue
        errors += grade_interval_ownership(doc, label=name, allowed_ranges=[(nbr_va, nbr_end)])
    return _summary(not errors, errors)


def eval_group2(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["pe_noreturn_import_and_traps"]
    pe = fdir / s["pe_file"]
    elf = fdir / s["elf_file"]
    errors: list[str] = []

    d1, e1, _ = query_explain(cli, pe, s["win_caller_exit_va"])
    if e1 or d1 is None:
        errors.append(e1 or "win_caller_exit")
    else:
        errors += grade_noreturn_boundary(d1, label="win_caller_exit", call_va=s["call_exit_1_va"], expected_kind="no_return_import")
        errors += check_structure_parity(cli, pe, s["win_caller_exit_va"], d1, "win_caller_exit")

    d2, e2, _ = query_explain(cli, pe, s["win_guard_end_va"])
    if e2 or d2 is None:
        errors.append(e2 or "win_guard_end")
    else:
        errors += grade_noreturn_boundary(d2, label="win_guard_end", call_va=s["call_exit_2_va"], expected_kind="no_return_import", neighbor_va=s["win_neighbor_va"])

    d3, e3, _ = query_explain(cli, pe, s["win_fastfail_va"])
    if e3 or d3 is None:
        errors.append(e3 or "win_fastfail")
    else:
        errors += grade_trap_boundary(d3, label="win_fastfail", trap_va=s["int29_va"], fallthrough_va=s["win_ff_ok_va"], neighbor_va=s["win_after_trap_va"])

    d4, e4, _ = query_explain(cli, elf, s["elf_ud2_va"])
    if e4 or d4 is None:
        errors.append(e4 or "elf_ud2_trap")
    else:
        errors += grade_trap_boundary(d4, label="elf_ud2_trap", trap_va=s["ud2_va"], fallthrough_va=s["elf_ud2_ok_va"], neighbor_va=s["elf_after_trap_va"])

    for label, path, lo, hi in [
        ("win_neighbor", pe, s["win_neighbor_va"], s["win_neighbor_end"]),
        ("win_after_trap", pe, s["win_after_trap_va"], s["win_after_trap_end"]),
        ("elf_after_trap", elf, s["elf_after_trap_va"], s["elf_after_trap_end"]),
    ]:
        dn, en, _ = query_explain(cli, path, lo)
        if en or dn is None:
            errors.append(en or label)
        else:
            errors += grade_interval_ownership(dn, label=label, allowed_ranges=[(lo, hi)])
    return _summary(not errors, errors)


def eval_group3(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["returning_lookalikes"]
    elf = fdir / s["elf_file"]
    pe = fdir / s["pe_file"]
    errors: list[str] = []

    for c in s["elf_callers"]:
        doc, err, _ = query_explain(cli, elf, c["caller_va"])
        if err or doc is None:
            errors.append(err or c["name"])
            continue
        errors += grade_returning_call(doc, label=f"elf:{c['name']}", call_va=c["call_va"], resume_va=c["resume_va"], expect_ready=True)

    dpe, epe, _ = query_explain(cli, pe, s["win_caller_terminate_va"])
    if epe or dpe is None:
        errors.append(epe or "pe:TerminateProcess")
    else:
        errors += grade_returning_call(dpe, label="pe:TerminateProcess", call_va=s["win_call_terminate_va"], resume_va=s["win_resume_terminate_va"], expect_ready=True)
    return _summary(not errors, errors)


def eval_group4(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["uncertain_imports_and_ambiguous_exits"]
    elf = fdir / s["elf_file"]
    pe = fdir / s["pe_file"]
    errors: list[str] = []

    d_elf, e_elf, _ = query_explain(cli, elf, s["elf_caller_unknown_va"])
    if e_elf or d_elf is None:
        errors.append(e_elf or "elf_caller_unknown")
    else:
        errors += grade_uncertain_import(d_elf, label="elf_caller_unknown", call_va=s["elf_call_unknown_va"], neighbor_va=s["elf_neighbor_unknown_va"])

    d_pe, e_pe, _ = query_explain(cli, pe, s["pe_caller_unknown_va"])
    if e_pe or d_pe is None:
        errors.append(e_pe or "pe_caller_unknown")
    else:
        errors += grade_uncertain_import(d_pe, label="pe_caller_unknown", call_va=s["pe_call_unknown_va"], neighbor_va=s["pe_neighbor_unknown_va"])

    for label, va, site_va, expect_kinds in [
        ("ambig_indirect_jmp", s["ambig_jmp_va"], s["jmp_rax_va"], {"Jump", "Unknown"}),
        ("ambig_int3", s["ambig_int3_va"], s["int3_va"], {"Unknown"}),
        ("ambig_hlt", s["ambig_hlt_va"], s["hlt_va"], {"Unknown"}),
    ]:
        da, ea, _ = query_explain(cli, elf, va)
        if ea or da is None:
            errors.append(ea or label)
            continue
        graph = da.get("graph", {})
        errors += validate_graph_schema(graph, label)
        if flow_status(da) != "Partial":
            errors.append(f"{label}: expected Partial, got {flow_status(da)}")
        if not any(e.get("from") == site_va and e.get("to") is None and e.get("kind") in expect_kinds for e in graph.get("edges") or []):
            errors.append(f"{label}: expected unresolved edge ({expect_kinds}) from {hex(site_va)}")
        b = (graph.get("boundaries") or {}).get(str(site_va)) if isinstance(graph.get("boundaries"), dict) else None
        if not isinstance(b, dict) or b.get("kind") != "ambiguous_exit":
            errors.append(f"{label}: expected 'ambiguous_exit' boundary at {hex(site_va)}, got {b!r}")

    for label, path, lo, hi in [
        ("elf_neighbor_unknown", elf, s["elf_neighbor_unknown_va"], s["elf_neighbor_unknown_end"]),
        ("pe_neighbor_unknown", pe, s["pe_neighbor_unknown_va"], s["pe_neighbor_unknown_end"]),
    ]:
        dn, en, _ = query_explain(cli, path, lo)
        if en or dn is None:
            errors.append(en or label)
        else:
            errors += grade_interval_ownership(dn, label=label, allowed_ranges=[(lo, hi)])
    return _summary(not errors, errors)


def eval_group5(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["local_proven_noreturn_vs_mixed_and_cycles"]
    p = fdir / s["file"]
    errors: list[str] = []

    d_die, e_die, _ = query_explain(cli, p, s["local_die_va"])
    if e_die or d_die is None:
        errors.append(e_die or "local_die")
    else:
        errors += grade_noreturn_boundary(d_die, label="local_die", call_va=s["local_die_abort_call_va"], expected_kind="no_return_import")

    d_cdie, e_cdie, _ = query_explain(cli, p, s["caller_local_die_va"])
    if e_cdie or d_cdie is None:
        errors.append(e_cdie or "caller_local_die")
    else:
        errors += grade_noreturn_boundary(d_cdie, label="caller_local_die", call_va=s["call_local_die_va"], expected_kind="no_return_proven_body", neighbor_va=s["neighbor_local_va"])

    d_nbr, e_nbr, _ = query_explain(cli, p, s["neighbor_local_va"])
    if e_nbr or d_nbr is None:
        errors.append(e_nbr or "neighbor_local")
    else:
        errors += grade_interval_ownership(d_nbr, label="neighbor_local", allowed_ranges=[(s["neighbor_local_va"], s["neighbor_local_end"])])

    d_cmay, e_cmay, _ = query_explain(cli, p, s["caller_maybe_die_va"])
    if e_cmay or d_cmay is None:
        errors.append(e_cmay or "caller_maybe_die")
    else:
        errors += grade_returning_call(d_cmay, label="caller_maybe_die", call_va=s["call_maybe_die_va"], resume_va=s["resume_maybe_die_va"], expect_ready=True)

    for label, entry_va in [("mutual_a", s["mutual_a_va"]), ("infinite_loop", s["infinite_loop_va"])]:
        dc, ec, _ = query_explain(cli, p, entry_va)
        if ec or dc is None:
            errors.append(ec or label)
        else:
            errors += grade_cycle_not_noreturn(dc, label=label, entry_va=entry_va)

    for label, fn_va, call_va, res_va in [
        ("caller_mutual", s["caller_mutual_va"], s["call_mutual_va"], s["resume_mutual_va"]),
        ("caller_infloop", s["caller_infloop_va"], s["call_infloop_va"], s["resume_infloop_va"]),
    ]:
        dc, ec, _ = query_explain(cli, p, fn_va)
        if ec or dc is None:
            errors.append(ec or label)
        else:
            errors += grade_returning_call(dc, label=label, call_va=call_va, resume_va=res_va, expect_ready=False)
    return _summary(not errors, errors)


def eval_group6(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["tail_calls_and_unbalanced_reject"]
    elf = fdir / s["elf_file"]
    pe = fdir / s["pe_file"]
    errors: list[str] = []

    checks = [
        ("elf_tail_plt", elf, s["elf_tail_plt_va"], lambda d: grade_tail_call(d, label="elf_tail_plt", jmp_va=s["elf_tail_plt_jmp_va"], expected_kind="tail_call_import")),
        ("elf_tail_sibling", elf, s["elf_tail_sib_va"], lambda d: grade_tail_call(d, label="elf_tail_sibling", jmp_va=s["elf_tail_sib_jmp_va"], expected_kind="tail_call_sibling", forbidden_target_va=s["elf_sibling_va"])),
        ("elf_tail_unbal_sibling", elf, s["elf_tail_unbal_sib_va"], lambda d: grade_unbalanced_tail_rejected(d, label="elf_tail_unbal_sibling")),
        ("elf_tail_unbal_noreturn", elf, s["elf_tail_unbal_nr_va"], lambda d: grade_noreturn_boundary(d, label="elf_tail_unbal_noreturn", call_va=s["elf_tail_unbal_nr_jmp_va"], expected_kind="no_return_import", require_tail=True)),
        ("pe_tail_iat", pe, s["pe_tail_iat_va"], lambda d: grade_tail_call(d, label="pe_tail_iat", jmp_va=s["pe_tail_iat_jmp_va"], expected_kind="tail_call_import")),
        ("pe_tail_sibling", pe, s["pe_tail_sib_va"], lambda d: grade_tail_call(d, label="pe_tail_sibling", jmp_va=s["pe_tail_sib_jmp_va"], expected_kind="tail_call_sibling", forbidden_target_va=s["pe_sibling_va"])),
        ("pe_tail_unbal_sibling", pe, s["pe_tail_unbal_sib_va"], lambda d: grade_unbalanced_tail_rejected(d, label="pe_tail_unbal_sibling")),
        ("pe_tail_unbal_noreturn", pe, s["pe_tail_unbal_nr_va"], lambda d: grade_noreturn_boundary(d, label="pe_tail_unbal_noreturn", call_va=s["pe_tail_unbal_nr_jmp_va"], expected_kind="no_return_import", require_tail=True)),
    ]
    for label, path, va, fn in checks:
        doc, err, _ = query_explain(cli, path, va)
        if err or doc is None:
            errors.append(err or label)
        else:
            errors += fn(doc)
    return _summary(not errors, errors)


def eval_group7(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["cold_fragments_named_and_stripped"]
    errors: list[str] = []
    for twin_label, fname in [("named", s["named_file"]), ("stripped", s["stripped_file"])]:
        p = fdir / fname
        for fn_label, hot_va, br_va, cold_va, abort_call in [
            ("hot_teardown", s["hot_teardown_va"], s["hot_teardown_branch_va"], s["cold_teardown_va"], None),
            ("hot_loopback", s["hot_loopback_va"], s["hot_loopback_branch_va"], s["cold_loopback_va"], None),
            ("hot_cold_abort", s["hot_cold_abort_va"], s["hot_cold_abort_branch_va"], s["cold_abort_va"], s["cold_abort_call_va"]),
        ]:
            doc, err, _ = query_explain(cli, p, hot_va)
            if err or doc is None:
                errors.append(err or f"{twin_label}:{fn_label}")
            else:
                errors += grade_cold_fragment(doc, label=f"{twin_label}:{fn_label}", branch_va=br_va, cold_va=cold_va, cold_abort_call_va=abort_call)
    return _summary(not errors, errors)


def eval_group8(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["missing_unwind_data"]
    elf = fdir / s["elf_file"]
    pe = fdir / s["pe_file"]
    errors: list[str] = []

    for label, path, va in [("elf_local_branch", elf, s["elf_local_branch_va"]), ("pe_local_branch", pe, s["pe_local_branch_va"])]:
        doc, err, _ = query_explain(cli, path, va)
        if err or doc is None:
            errors.append(err or label)
            continue
        errors += validate_graph_schema(doc.get("graph", {}), label)
        if flow_status(doc) != "Ready":
            errors.append(f"{label}: expected Ready without unwind, got {flow_status(doc)}")
        bs = doc.get("graph", {}).get("boundaries") if isinstance(doc.get("graph", {}).get("boundaries"), dict) else {}
        for k, b in bs.items():
            if isinstance(b, dict) and b.get("kind") in ("tail_call_sibling", "cold_fragment"):
                errors.append(f"{label}: hallucinated {b.get('kind')!r} at {k} without unwind")

    for label, path, fn_va, call_va, nbr_va in [
        ("elf_noreturn_no_unwind", elf, s["elf_noreturn_va"], s["elf_noreturn_call_va"], s["elf_neighbor_nr_va"]),
        ("pe_noreturn_no_unwind", pe, s["pe_noreturn_va"], s["pe_noreturn_call_va"], s["pe_neighbor_nr_va"]),
    ]:
        doc, err, _ = query_explain(cli, path, fn_va)
        if err or doc is None:
            errors.append(err or label)
        else:
            errors += grade_noreturn_boundary(doc, label=label, call_va=call_va, expected_kind="no_return_import", neighbor_va=nbr_va)

    for label, path, fn_va, call_va, nbr_va in [
        ("elf_unknown_no_unwind", elf, s["elf_unknown_va"], s["elf_unknown_call_va"], s["elf_neighbor_unk_va"]),
        ("pe_unknown_no_unwind", pe, s["pe_unknown_va"], s["pe_unknown_call_va"], s["pe_neighbor_unk_va"]),
    ]:
        doc, err, _ = query_explain(cli, path, fn_va)
        if err or doc is None:
            errors.append(err or label)
        else:
            errors += grade_uncertain_import(
                doc, label=label, call_va=call_va, neighbor_va=nbr_va,
                require_no_neighbor_lines=False, require_ambiguous_boundary=False,
            )
    return _summary(not errors, errors)


def eval_group9(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["packed_neighbors_both_abis"]
    errors: list[str] = []
    for abi, path, fns_key in [
        ("sysv", fdir / s["elf_file"], "elf_functions"),
        ("win64", fdir / s["pe_file"], "pe_functions"),
    ]:
        fns = s[fns_key]
        cold_range = tuple(fns["fn_cold_child"])
        for name, (lo, hi) in fns.items():
            if name == "fn_cold_child":
                continue
            doc, err, _ = query_explain(cli, path, lo)
            if err or doc is None:
                errors.append(err or f"{abi}:{name}")
                continue
            allowed = [(lo, hi)]
            if name == "fn_cold_parent":
                allowed.append(cold_range)
            # Expanded `explain` may legitimately follow the call into the ELF .plt.sec thunk stub.
            if abi == "sysv" and name == "fn_noreturn":
                allowed.append((0x402000, 0x402100))
            errors += grade_interval_ownership(doc, label=f"{abi}:{name}", allowed_ranges=allowed)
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
            "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "revium-r4185-scorer", "version": "1.0"}},
        })
        if "result" not in recv():
            return ["mcp: initialize failed"], info
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})

        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools = [t["name"] for t in recv().get("result", {}).get("tools", [])]
        info["tools"] = tools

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
        if not recs:
            errors.append("mcp: get_listing(pseudocode) returned zero records")
        if "boundaries" in pc_res:
            info["boundaries"] = pc_res["boundaries"]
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
    s = ref["groups"]["cache_version_and_mcp_parity"]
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

    # MCP parity check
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
        cli_lines = [
            cm.group(2).strip()
            for ln in r_pc["stdout"].splitlines()
            if (cm := CLIKE_ROW_RE.match(ln.strip())) and cm.group(2).strip()
        ]
        mcp_lines = [t.strip() for t in mcp_info.get("pseudocode_texts", []) if t.strip()]
        if not cli_lines:
            errors.append("mcp: CLI --c-like produced zero parseable pseudocode rows")
        elif mcp_lines != cli_lines:
            errors.append(f"mcp: pseudocode lines differ from CLI --c-like (mcp={mcp_lines!r}, cli={cli_lines!r})")
    else:
        errors.append(f"mcp: CLI --c-like failed (rc={r_pc['rc']})")
    if "boundaries" in mcp_info and r_nc["ok"]:
        try:
            ex_b = json.loads(r_nc["stdout"]).get("graph", {}).get("boundaries")
            if mcp_info["boundaries"] != ex_b:
                errors.append("mcp: boundaries differ from CLI explain.graph.boundaries")
        except json.JSONDecodeError:
            pass
    return _summary(not errors, errors, metrics, mcp_mode="live_stdio")


def ensure_fixtures(fixtures_dir: Path, ref_path: Path) -> dict[str, Any]:
    sentinel = fixtures_dir / "g1_elf_noreturn_import.elf"
    if not ref_path.exists() or not sentinel.exists():
        fx = SCRIPT_DIR / "fixtures.py"
        cmd = [sys.executable, str(fx), "--out-dir", str(fixtures_dir)]
        if not ref_path.exists():
            cmd += ["--write-reference", "--reference", str(ref_path)]
        subprocess.run(cmd, check=True)
    return json.loads(ref_path.read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind scorer for R4.18.5.")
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

    with tempfile.TemporaryDirectory(prefix="revium-r4185-") as tmp_str:
        tmp = Path(tmp_str)
        groups = {
            "elf_noreturn_import_and_neighbors": eval_group1(cli, args.fixtures_dir, ref),
            "pe_noreturn_import_and_traps": eval_group2(cli, args.fixtures_dir, ref),
            "returning_lookalikes": eval_group3(cli, args.fixtures_dir, ref),
            "uncertain_imports_and_ambiguous_exits": eval_group4(cli, args.fixtures_dir, ref),
            "local_proven_noreturn_vs_mixed_and_cycles": eval_group5(cli, args.fixtures_dir, ref),
            "tail_calls_and_unbalanced_reject": eval_group6(cli, args.fixtures_dir, ref),
            "cold_fragments_named_and_stripped": eval_group7(cli, args.fixtures_dir, ref),
            "missing_unwind_data": eval_group8(cli, args.fixtures_dir, ref),
            "packed_neighbors_both_abis": eval_group9(cli, args.fixtures_dir, ref),
            "cache_version_and_mcp_parity": eval_group10(cli, args.fixtures_dir, ref, tmp, allow_no_extensions=args.allow_no_extensions),
        }

    passed = sum(1 for g in groups.values() if g.get("passed"))
    total = len(groups)
    result = {
        "suite": "r4.18.5",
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

    print(f"R4.18.5 score: {passed}/{total} groups passed")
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
