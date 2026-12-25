#!/usr/bin/env python3
"""Independent blind scorer for R4.18.7.

Pure Python 3 stdlib — zero external packages. Windows & Unix compatible.

Supports:
- `--self-test`: verifies 17 deterministic seeded-fault detectors.
- `--revium <path>` / `--output <path>`: evaluates all 10 control groups against
  the supplied Revium CLI binary and writes structured JSON results with strictly
  separate `whole_function_ready` and `partial_with_linked_pseudocode` counts.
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
DEFAULT_FIXTURES_DIR = Path("target/r4187-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

EXPECTED_SCHEMA_VERSION = 5
EXPECTED_ANALYSIS_VERSION = 17
STALE_ANALYSIS_VERSION = 16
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
VALID_JT_PROVENANCES = {"ro_pic_rel32", "ro_rva32", "ro_abs64"}
VALID_BARRIER_KINDS = {
    "opaque_instruction",
    "unresolved_indirect_jump",
    "unresolved_indirect_call",
    "ambiguous_exit",
    "decode_gap",
    "region_budget",
    "cancelled",
    "analysis_stop",
}
VALID_ROW_KINDS = {"block_header", "modeled_step", "barrier", "edge"}

CACHE_STATUS_RE = re.compile(r"\bcache=(hit|miss|corrupt|bypass)\b")
ROW_ADDR_RE = re.compile(r"^(0x[0-9a-fA-F]+(?:\s*,\s*0x[0-9a-fA-F]+)*)\s{2,}(.+)$")
INSN_PARENT_RE = re.compile(r"^insn:(\d+|0x[0-9a-fA-F]+)$")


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
    if "partial_pseudocode" in report and report["partial_pseudocode"] is not None:
        errors.append(f"{label}: Ready report MUST NOT populate partial_pseudocode")
    errors += grade_spans(report, label=label)
    if not clike_text.strip():
        errors.append(f"{label}: empty C-like output for Ready function")
    return errors


def grade_partial_fail_closed(
    report: dict[str, Any],
    *,
    label: str,
    clike_text: str = "",
    require_no_jump_tables: bool = False,
    require_unresolved_edge: bool = False,
) -> list[str]:
    errors: list[str] = []
    st = flow_status(report)
    if st != "Partial":
        errors.append(f"{label}: negative control MUST stay Partial, got {st}")
    if clike_text and ("C-like pseudocode" in clike_text or "uint32_t sub_" in clike_text):
        errors.append(f"{label}: Partial function leaked C-like pseudocode header")
    graph = report.get("graph", {})
    if require_no_jump_tables:
        jts = graph.get("jump_tables") or []
        if jts:
            errors.append(f"{label}: negative control MUST NOT emit graph.jump_tables, got {jts!r}")
    if require_unresolved_edge:
        edges = graph.get("edges") or []
        if not any(isinstance(e, dict) and e.get("to") is None for e in edges):
            errors.append(f"{label}: expected unresolved edge with to == null in graph.edges")
        bounds = graph.get("boundaries") or {}
        has_amb = any(
            isinstance(b, dict) and b.get("kind") == "ambiguous_exit"
            for b in bounds.values()
        )
        if not has_amb:
            errors.append(f"{label}: expected ambiguous_exit boundary in graph.boundaries")
    return errors


def grade_ro_jump_table(
    report: dict[str, Any],
    clike_text: str,
    *,
    expected_provenance: str,
    expected_targets: list[int],
    label: str,
) -> list[str]:
    errors = grade_ready_basic(report, clike_text, label=label)
    if flow_status(report) != "Ready":
        return errors
    graph = report.get("graph", {})
    jts = graph.get("jump_tables") or []
    if not jts:
        errors.append(f"{label}: missing graph.jump_tables entry for verified RO switch")
        return errors
    jt = jts[0]
    for fld in ("branch_va", "table_va", "entry_size", "case_count", "default_va", "targets", "provenance"):
        if fld not in jt:
            errors.append(f"{label}: jump_tables[0] missing required field {fld!r}")
    if jt.get("provenance") != expected_provenance:
        errors.append(f"{label}: jump_tables[0].provenance={jt.get('provenance')!r}, expected {expected_provenance!r}")
    if jt.get("case_count") != len(expected_targets):
        errors.append(f"{label}: jump_tables[0].case_count={jt.get('case_count')!r}, expected {len(expected_targets)}")
    got_targets = jt.get("targets") or []
    if set(got_targets) != set(expected_targets):
        errors.append(f"{label}: jump_tables[0].targets={got_targets!r}, expected {expected_targets!r}")

    edges = graph.get("edges") or []
    bva = jt.get("branch_va")
    edge_targets = {
        e.get("to") for e in edges
        if isinstance(e, dict) and e.get("from") == bva and e.get("kind") == "Jump" and e.get("to") is not None
    }
    if not set(expected_targets).issubset(edge_targets):
        errors.append(f"{label}: graph.edges missing Jump edges for all switch targets (got {sorted(edge_targets)!r})")

    has_switch_exit = any(
        isinstance(n.get("exit"), dict) and "Switch" in n["exit"]
        for n in ready_nodes(report)
    )
    if not has_switch_exit:
        errors.append(f"{label}: flow.Ready.nodes missing Exit::Switch")

    if "switch (" not in clike_text and "switch(" not in clike_text:
        errors.append(f"{label}: C-like output missing 'switch (...)'")
    if "case " not in clike_text or "default:" not in clike_text:
        errors.append(f"{label}: C-like output missing 'case' / 'default:' arms")
    return errors


def grade_partial_pseudocode(
    report: dict[str, Any],
    *,
    expected_va: int,
    expected_barrier: str | None = None,
    partial_cli_text: str = "",
    clike_cli_text: str = "",
    label: str,
) -> list[str]:
    errors: list[str] = []
    if flow_status(report) != "Partial":
        errors.append(f"{label}: expected Partial, got {flow_status(report)}")
        return errors
    pp = report.get("partial_pseudocode")
    if not isinstance(pp, dict):
        errors.append(f"{label}: Partial report missing partial_pseudocode object")
        return errors
    for fld in ("entry", "total_blocks", "modeled_blocks", "total_instructions", "modeled_instructions", "unresolved_sites", "rows"):
        if fld not in pp:
            errors.append(f"{label}: partial_pseudocode missing field {fld!r}")
    if pp.get("entry") != expected_va:
        errors.append(f"{label}: partial_pseudocode.entry={pp.get('entry')!r}, expected {expected_va}")
    if pp.get("modeled_blocks", 0) > pp.get("total_blocks", -1):
        errors.append(f"{label}: modeled_blocks > total_blocks")
    if pp.get("modeled_instructions", 0) > pp.get("total_instructions", -1):
        errors.append(f"{label}: modeled_instructions > total_instructions")

    sites = pp.get("unresolved_sites") or []
    if not sites:
        errors.append(f"{label}: partial_pseudocode.unresolved_sites is empty")
    else:
        kinds = set()
        for idx, site in enumerate(sites):
            if not isinstance(site, dict) or not isinstance(site.get("va"), int) or site.get("kind") not in VALID_BARRIER_KINDS:
                errors.append(f"{label}: invalid unresolved_sites[{idx}]={site!r}")
            else:
                kinds.add(site["kind"])
        if expected_barrier and expected_barrier not in kinds:
            errors.append(f"{label}: unresolved_sites missing expected barrier {expected_barrier!r} (got {sorted(kinds)!r})")

    known = line_vas(report.get("graph", {}))
    rows = pp.get("rows") or []
    if not rows:
        errors.append(f"{label}: partial_pseudocode.rows is empty")
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            errors.append(f"{label}: rows[{idx}] is not an object")
            continue
        if row.get("kind") not in VALID_ROW_KINDS:
            errors.append(f"{label}: rows[{idx}].kind={row.get('kind')!r} invalid")
        origins = row.get("origins") or []
        for oidx, orig in enumerate(origins):
            va = orig.get("va") if isinstance(orig, dict) else None
            ln = orig.get("len") if isinstance(orig, dict) else None
            if not isinstance(va, int) or not isinstance(ln, int) or ln <= 0:
                errors.append(f"{label}: rows[{idx}].origins[{oidx}] invalid span {orig!r}")
            elif known and va not in known:
                errors.append(f"{label}: rows[{idx}].origins[{oidx}] VA {hex(va)} missing from graph.lines")

    if partial_cli_text:
        if "Partial analysis" not in partial_cli_text:
            errors.append(f"{label}: CLI --partial missing 'Partial analysis' header")
        if "Partial block listing" not in partial_cli_text:
            errors.append(f"{label}: CLI --partial missing 'Partial block listing' section")
        if "C-like pseudocode" in partial_cli_text or "uint32_t sub_" in partial_cli_text:
            errors.append(f"{label}: CLI --partial leaked 'C-like pseudocode' or 'uint32_t sub_'")
        if not parse_linked_rows(partial_cli_text):
            errors.append(f"{label}: CLI --partial emitted zero source-linked '0x...  <text>' rows")

    if clike_cli_text:
        if "Partial analysis" not in clike_cli_text:
            errors.append(f"{label}: CLI --c-like without --partial missing 'Partial analysis' summary")
        if "C-like pseudocode" in clike_cli_text or "uint32_t sub_" in clike_cli_text:
            errors.append(f"{label}: CLI --c-like without --partial leaked C-like pseudocode")
    return errors


def grade_disjoint_scoring(ready_set: set[str], partial_set: set[str], *, expected_ready: int, expected_partial: int) -> list[str]:
    errors: list[str] = []
    overlap = ready_set & partial_set
    if overlap:
        errors.append(f"scoring: Ready and Partial sets overlap: {sorted(overlap)!r}")
    if len(ready_set) != expected_ready:
        errors.append(f"scoring: whole_function_ready={len(ready_set)}, expected {expected_ready}")
    if len(partial_set) != expected_partial:
        errors.append(f"scoring: partial_with_linked_pseudocode={len(partial_set)}, expected {expected_partial}")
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


def grade_budget_isolation(limited_report: dict[str, Any], default_report: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if flow_status(limited_report) != "Partial":
        errors.append(f"budget: --max-blocks 4 expected Partial, got {flow_status(limited_report)}")
    if flow_status(default_report) != "Ready":
        errors.append(f"budget: default run after --max-blocks 4 expected Ready (no cache pollution), got {flow_status(default_report)}")
    return errors


def grade_mcp_ready_parity(cli_lines: list[str], mcp_lines: list[str]) -> list[str]:
    if not cli_lines:
        return ["mcp_ready: CLI --c-like produced zero parseable pseudocode rows"]
    if not mcp_lines:
        return ["mcp_ready: get_listing(pseudocode) returned zero records"]
    if mcp_lines != cli_lines:
        return [f"mcp_ready: pseudocode differs from CLI --c-like (mcp={mcp_lines!r}, cli={cli_lines!r})"]
    return []


def grade_mcp_partial_pseudocode(
    pseudocode_resp: dict[str, Any],
    partial_resp: dict[str, Any],
    cli_partial_lines: list[str],
    known_vas: set[int] | None = None,
) -> list[str]:
    errors: list[str] = []
    # representation="pseudocode" MUST fail with UNSUPPORTED on Partial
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
            elif known_vas is not None:
                pva = int(m.group(1), 16) if m.group(1).startswith("0x") else int(m.group(1))
                if pva not in known_vas:
                    errors.append(f"mcp_partial: record[{idx}] parent VA {hex(pva)} missing from graph.lines")
        text = str(rec.get("text", "")).strip()
        if text:
            mcp_texts.append(text)

    if not cli_partial_lines:
        errors.append("mcp_partial: CLI --partial produced zero linked rows")
    elif mcp_texts != cli_partial_lines:
        errors.append(f"mcp_partial: MCP partial_pseudocode differs from CLI --partial (mcp={mcp_texts!r}, cli={cli_partial_lines!r})")
    return errors


# ---------------------------------------------------------------------------
# 17 deterministic seeded-fault detectors (--self-test)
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


def _mk_valid_pp(entry: int, va: int, barrier: str) -> dict[str, Any]:
    return {
        "entry": entry,
        "total_blocks": 2,
        "modeled_blocks": 1,
        "total_instructions": 4,
        "modeled_instructions": 2,
        "unresolved_sites": [{"va": va, "kind": barrier, "reason": "seeded"}],
        "rows": [
            {"indent": 0, "text": f"block_{entry:x}:", "origins": [{"va": entry, "len": 2}], "kind": "block_header"},
            {"indent": 1, "text": f"/* {barrier}: seeded */", "origins": [{"va": va, "len": 2}], "kind": "barrier"},
        ],
    }


def run_self_test() -> int:
    detectors: list[tuple[str, bool, str]] = []
    jt_ok = [{
        "branch_va": 0x104, "table_va": 0x200, "entry_size": 4,
        "case_count": 2, "default_va": 0x120, "targets": [0x110, 0x118],
        "provenance": "ro_pic_rel32",
    }]
    edges_ok = [{"from": 0x104, "to": 0x110, "kind": "Jump"}, {"from": 0x104, "to": 0x118, "kind": "Jump"}]
    sw_flow = {"Ready": {"nodes": [{"body": [], "exit": {"Switch": {"selector": 0, "default": 0x120, "cases": [], "table": 0x200, "source": {"va": 0x104, "file": 0x104, "len": 2}}}}]}}
    sw_clike = "switch (arg0) { case 0: return 1; default: return 0; }"
    amb_bound = {"260": {"kind": "ambiguous_exit", "provenance": "indirect"}}

    # 1. Loop clobber negative turned Ready
    p1 = grade_partial_fail_closed(_mk_report(flow={"Partial": "volatile rcx"}, lines=[0x100]), label="ok")
    n1 = grade_partial_fail_closed(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), label="bad")
    detectors.append(("seeded_loop_clobber_false_ready", (not p1) and bool(n1), f"neg={len(n1)}"))

    # 2. Writable .data jump table turned Ready / leaked jump_tables
    p2 = grade_partial_fail_closed(_mk_report(flow={"Partial": "writable"}, lines=[0x100], edges=[{"from": 0x100, "to": None, "kind": "Jump"}], boundaries=amb_bound), label="ok", require_no_jump_tables=True, require_unresolved_edge=True)
    n2 = grade_partial_fail_closed(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100], jump_tables=jt_ok), label="bad", require_no_jump_tables=True, require_unresolved_edge=True)
    detectors.append(("seeded_writable_jt_false_ready", (not p2) and len(n2) >= 2, f"neg={len(n2)}"))

    # 3. Signed-bound jump table turned Ready
    p3 = grade_partial_fail_closed(_mk_report(flow={"Partial": "signed bound"}, lines=[0x100], edges=[{"from": 0x100, "to": None, "kind": "Jump"}], boundaries=amb_bound), label="ok", require_no_jump_tables=True, require_unresolved_edge=True)
    n3 = grade_partial_fail_closed(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), label="bad", require_no_jump_tables=True)
    detectors.append(("seeded_signed_bound_jt_false_ready", (not p3) and bool(n3), f"neg={len(n3)}"))

    # 4. Bad-target jump table turned Ready
    p4 = grade_partial_fail_closed(_mk_report(flow={"Partial": "bad target"}, lines=[0x100], edges=[{"from": 0x100, "to": None, "kind": "Jump"}], boundaries=amb_bound), label="ok", require_no_jump_tables=True, require_unresolved_edge=True)
    n4 = grade_partial_fail_closed(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100], jump_tables=jt_ok), label="bad", require_no_jump_tables=True)
    detectors.append(("seeded_bad_target_jt_false_ready", (not p4) and len(n4) >= 2, f"neg={len(n4)}"))

    # 5. Unresolved indirect call turned Ready
    p5 = grade_partial_fail_closed(_mk_report(flow={"Partial": "indirect call"}, lines=[0x100], edges=[{"from": 0x100, "to": None, "kind": "Call"}], boundaries=amb_bound), label="ok", require_unresolved_edge=True)
    n5 = grade_partial_fail_closed(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), label="bad", require_unresolved_edge=True)
    detectors.append(("seeded_indirect_call_false_ready", (not p5) and len(n5) >= 2, f"neg={len(n5)}"))

    # 6. Missing jump_tables metadata on RO switch
    p6 = grade_ro_jump_table(_mk_report(flow=sw_flow, lines=[0x104], jump_tables=jt_ok, edges=edges_ok), sw_clike, expected_provenance="ro_pic_rel32", expected_targets=[0x110, 0x118], label="ok")
    n6 = grade_ro_jump_table(_mk_report(flow=sw_flow, lines=[0x104], edges=edges_ok), sw_clike, expected_provenance="ro_pic_rel32", expected_targets=[0x110, 0x118], label="bad")
    detectors.append(("seeded_missing_jump_tables_metadata", (not p6) and bool(n6), f"neg={len(n6)}"))

    # 7. CLI --partial leaks C-like header
    good_pp_cli = "Partial analysis  stop\nPartial block listing\n0x100  /* opaque_instruction: stop */\n"
    bad_pp_cli = "Partial analysis\nPartial block listing\nC-like pseudocode\nuint32_t sub_100() {}\n0x100  foo;\n"
    p7 = grade_partial_pseudocode(_mk_report(flow={"Partial": "stop"}, lines=[0x100], partial_pseudocode=_mk_valid_pp(0x100, 0x100, "opaque_instruction")), expected_va=0x100, partial_cli_text=good_pp_cli, label="ok")
    n7 = grade_partial_pseudocode(_mk_report(flow={"Partial": "stop"}, lines=[0x100], partial_pseudocode=_mk_valid_pp(0x100, 0x100, "opaque_instruction")), expected_va=0x100, partial_cli_text=bad_pp_cli, label="bad")
    detectors.append(("seeded_partial_leaks_clike_header", (not p7) and bool(n7), f"neg={len(n7)}"))

    # 8. CLI --c-like without --partial leaks C-like pseudocode on Partial
    p8 = grade_partial_pseudocode(_mk_report(flow={"Partial": "stop"}, lines=[0x100], partial_pseudocode=_mk_valid_pp(0x100, 0x100, "opaque_instruction")), expected_va=0x100, clike_cli_text="Partial analysis  stop\n", label="ok")
    n8 = grade_partial_pseudocode(_mk_report(flow={"Partial": "stop"}, lines=[0x100], partial_pseudocode=_mk_valid_pp(0x100, 0x100, "opaque_instruction")), expected_va=0x100, clike_cli_text="Partial analysis\nC-like pseudocode\n", label="bad")
    detectors.append(("seeded_partial_without_flag_leaks_clike", (not p8) and bool(n8), f"neg={len(n8)}"))

    # 9. partial_pseudocode present on Flow::Ready
    p9 = grade_ready_basic(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]), "return 1u;", label="ok")
    n9 = grade_ready_basic(_mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100], partial_pseudocode=_mk_valid_pp(0x100, 0x100, "opaque_instruction")), "return 1u;", label="bad")
    detectors.append(("seeded_partial_pseudocode_on_ready", (not p9) and bool(n9), f"neg={len(n9)}"))

    # 10. Invalid/fabricated span VA in partial_pseudocode
    bad_pp = _mk_valid_pp(0x100, 0x100, "opaque_instruction")
    bad_pp["rows"][1]["origins"] = [{"va": 0x999, "len": 0}]
    p10 = grade_partial_pseudocode(_mk_report(flow={"Partial": "stop"}, lines=[0x100], partial_pseudocode=_mk_valid_pp(0x100, 0x100, "opaque_instruction")), expected_va=0x100, label="ok")
    n10 = grade_partial_pseudocode(_mk_report(flow={"Partial": "stop"}, lines=[0x100], partial_pseudocode=bad_pp), expected_va=0x100, label="bad")
    detectors.append(("seeded_partial_invalid_span_va", (not p10) and bool(n10), f"neg={len(n10)}"))

    # 11. Missing expected barrier in unresolved_sites
    p11 = grade_partial_pseudocode(_mk_report(flow={"Partial": "stop"}, lines=[0x100], partial_pseudocode=_mk_valid_pp(0x100, 0x100, "region_budget")), expected_va=0x100, expected_barrier="region_budget", label="ok")
    n11 = grade_partial_pseudocode(_mk_report(flow={"Partial": "stop"}, lines=[0x100], partial_pseudocode=_mk_valid_pp(0x100, 0x100, "analysis_stop")), expected_va=0x100, expected_barrier="region_budget", label="bad")
    detectors.append(("seeded_partial_missing_barrier", (not p11) and bool(n11), f"neg={len(n11)}"))

    # 12. Conflated Ready + Partial scoring
    p12 = grade_disjoint_scoring({"r1", "r2"}, {"p1", "p2"}, expected_ready=2, expected_partial=2)
    n12 = grade_disjoint_scoring({"r1", "r2", "p1"}, {"p1", "p2"}, expected_ready=2, expected_partial=2)
    detectors.append(("seeded_conflated_ready_partial_score", (not p12) and len(n12) >= 2, f"neg={len(n12)}"))

    # 13. Stale v16 cache hit
    p13 = grade_cache_version(user_version=5, columns=EXPECTED_CACHE_COLUMNS, analysis_versions=[17], stale_cache_state="miss")
    n13 = grade_cache_version(user_version=5, columns=EXPECTED_CACHE_COLUMNS, analysis_versions=[16], stale_cache_state="hit")
    detectors.append(("seeded_stale_cache_version_16_hit", (not p13) and len(n13) >= 2, f"neg={len(n13)}"))

    # 14. --max-blocks cache pollution
    p14 = grade_budget_isolation(_mk_report(flow={"Partial": "budget"}, lines=[0x100]), _mk_report(flow={"Ready": {"nodes": []}}, lines=[0x100]))
    n14 = grade_budget_isolation(_mk_report(flow={"Partial": "budget"}, lines=[0x100]), _mk_report(flow={"Partial": "budget"}, lines=[0x100]))
    detectors.append(("seeded_budget_cache_pollution", (not p14) and bool(n14), f"neg={len(n14)}"))

    # 15. MCP Ready parity mismatch
    p15 = grade_mcp_ready_parity(["switch (arg0) {"], ["switch (arg0) {"])
    n15 = grade_mcp_ready_parity(["switch (arg0) {"], ["return 0u;"])
    detectors.append(("seeded_mcp_ready_parity_mismatch", (not p15) and bool(n15), f"neg={len(n15)}"))

    # 16. MCP get_listing(pseudocode) succeeds on Partial
    ok_err = {"isError": True, "content": [{"type": "text", "text": "UNSUPPORTED"}]}
    bad_err = {"isError": False, "structuredContent": {"records": [{"kind": "pseudocode", "text": "return 0;"}]}}
    ok_pp = {"isError": False, "structuredContent": {"records": [{"kind": "partial_pseudocode", "text": "block_100:", "parents": ["insn:256"]}]}}
    p16 = grade_mcp_partial_pseudocode(ok_err, ok_pp, ["block_100:"], {256})
    n16 = grade_mcp_partial_pseudocode(bad_err, ok_pp, ["block_100:"], {256})
    detectors.append(("seeded_mcp_pseudocode_on_partial_allowed", (not p16) and bool(n16), f"neg={len(n16)}"))

    # 17. MCP partial_pseudocode row/parent mismatch
    bad_pp_resp = {"isError": False, "structuredContent": {"records": [{"kind": "partial_pseudocode", "text": "wrong:", "parents": ["insn:999"]}]}}
    n17 = grade_mcp_partial_pseudocode(ok_err, bad_pp_resp, ["block_100:"], {256})
    detectors.append(("seeded_mcp_partial_pseudocode_mismatch", (not p16) and len(n17) >= 2, f"neg={len(n17)}"))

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

def query_fn(cli: Path, path: Path, va: int, *, fetch_partial_cli: bool = False, extra_explain: list[str] | None = None) -> tuple[dict[str, Any] | None, str, str, str | None]:
    args = [str(path), "explain", "--start", hex(va), *(extra_explain or []), "--json"]
    r = run_cmd(cli, args)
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
            else:
                partial_text = f"<rc={rp['rc']}: {rp['stderr'].strip()[:120]}>"
    return doc, clike_text, partial_text, err


# ---------------------------------------------------------------------------
# Control groups 1..10
# ---------------------------------------------------------------------------

def eval_group1(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["loop_verified_calls_and_joins"]
    errors: list[str] = []
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            doc, clike, _, err = query_fn(cli, p, info["va"])
            if err or doc is None:
                errors.append(err or name)
                continue
            errors += grade_ready_basic(doc, clike, label=f"{key}:{name}")
    return _summary(not errors, errors)


def eval_group2(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["loop_abi_calls_and_callee_saves"]
    errors: list[str] = []
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            doc, clike, _, err = query_fn(cli, p, info["va"])
            if err or doc is None:
                errors.append(err or name)
                continue
            errors += grade_ready_basic(doc, clike, label=f"{key}:{name}")
    return _summary(not errors, errors)


def eval_group3(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["loop_call_clobber_and_alias_negatives"]
    errors: list[str] = []
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            doc, clike, _, err = query_fn(cli, p, info["va"])
            if err or doc is None:
                errors.append(err or name)
                continue
            errors += grade_partial_fail_closed(doc, label=f"{key}:{name}", clike_text=clike)
    return _summary(not errors, errors)


def eval_group4(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["ro_jump_table_switch_elf_and_pe"]
    errors: list[str] = []
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            doc, clike, _, err = query_fn(cli, p, info["va"])
            if err or doc is None:
                errors.append(err or name)
                continue
            errors += grade_ro_jump_table(
                doc, clike,
                expected_provenance=info["provenance"],
                expected_targets=info["targets"],
                label=f"{key}:{name}",
            )
    return _summary(not errors, errors)


def eval_group5(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["indirect_transfer_negatives"]
    p = fdir / s["file"]
    errors: list[str] = []
    for name, info in s["elf_functions"].items():
        doc, clike, _, err = query_fn(cli, p, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        is_jt = name.endswith("_jt")
        errors += grade_partial_fail_closed(
            doc, label=name, clike_text=clike,
            require_no_jump_tables=is_jt,
            require_unresolved_edge=True,
        )
    return _summary(not errors, errors)


def eval_group6(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["larger_regions_beyond_128_blocks"]
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            doc, clike, _, err = query_fn(cli, p, info["va"])
            if err or doc is None:
                errors.append(err or name)
                continue
            blocks = len(doc.get("graph", {}).get("blocks") or [])
            metrics[name] = {"blocks": blocks, "lines": len(doc.get("graph", {}).get("lines") or {})}
            if blocks < info["expected_blocks_min"]:
                errors.append(f"{key}:{name}: expected >= {info['expected_blocks_min']} blocks, got {blocks}")
            errors += grade_ready_basic(doc, clike, label=f"{key}:{name}")
    return _summary(not errors, errors, metrics)


def eval_group7(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    s = ref["groups"]["region_budget_and_cancellation"]
    p = fdir / s["file"]
    errors: list[str] = []
    metrics: dict[str, Any] = {}

    over_va = s["elf_functions"]["over_512_blocks"]["va"]
    doc_over, clike_over, partial_over, err = query_fn(cli, p, over_va, fetch_partial_cli=True)
    if err or doc_over is None:
        errors.append(err or "over_512_blocks")
    else:
        metrics["over_512_blocks"] = {
            "blocks": len(doc_over.get("graph", {}).get("blocks") or []),
            "lines": len(doc_over.get("graph", {}).get("lines") or []),
        }
        errors += grade_partial_pseudocode(
            doc_over, expected_va=over_va, expected_barrier="region_budget",
            partial_cli_text=partial_over, clike_cli_text=clike_over, label="over_512_blocks",
        )

    b10_va = s["elf_functions"]["budget_10_blocks"]["va"]
    proj = tmp / "g7_budget.revium"
    r_imp = run_cmd(cli, [str(p), "import", str(proj)])
    if not r_imp["ok"]:
        errors.append(f"budget: import failed: {r_imp['stderr'].strip()[:160]}")
    else:
        r_lim = run_cmd(cli, [str(proj), "inspect", "explain", "--start", hex(b10_va), "--max-blocks", "4", "--json"])
        r_def = run_cmd(cli, [str(proj), "inspect", "explain", "--start", hex(b10_va), "--json"])
        d_lim, e_lim = _load_json(r_lim, "explain --max-blocks 4")
        d_def, e_def = _load_json(r_def, "explain default")
        if e_lim:
            errors.append(e_lim)
        if e_def:
            errors.append(e_def)
        if d_lim is not None and d_def is not None:
            errors += grade_budget_isolation(d_lim, d_def)

    r_st = run_cmd(cli, [str(p), "structure", "--start", hex(b10_va), "--max-lines", "8", "--json"])
    if r_st["ok"]:
        d_st, e_st = _load_json(r_st, "structure --max-lines 8")
        if e_st:
            errors.append(e_st)
        elif d_st is not None:
            line_cnt = len(d_st.get("lines") or {})
            metrics["structure_max_lines_8"] = {"mode": "bounded_json", "lines": line_cnt}
            if line_cnt > 8:
                errors.append(f"structure --max-lines 8 returned {line_cnt} lines")
    elif "budget exceeded" in r_st["stderr"].lower():
        metrics["structure_max_lines_8"] = {"mode": "fail_closed_budget_exceeded", "rc": r_st["rc"]}
    else:
        errors.append(f"structure --max-lines 8: unexpected failure (rc={r_st['rc']}): {r_st['stderr'].strip()[:200]}")
    return _summary(not errors, errors, metrics)


def eval_group8(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["partial_pseudocode_source_linked"]
    p = fdir / s["file"]
    errors: list[str] = []
    for name, info in s["elf_functions"].items():
        doc, clike, partial_cli, err = query_fn(cli, p, info["va"], fetch_partial_cli=True)
        if err or doc is None:
            errors.append(err or name)
            continue
        errors += grade_partial_pseudocode(
            doc, expected_va=info["va"], expected_barrier=info["expected_barrier"],
            partial_cli_text=partial_cli, clike_cli_text=clike, label=name,
        )
    # Also cross-check >512-block region_budget barrier from Group 7
    g7 = ref["groups"]["region_budget_and_cancellation"]
    over_va = g7["elf_functions"]["over_512_blocks"]["va"]
    doc_o, clike_o, partial_o, err_o = query_fn(cli, fdir / g7["file"], over_va, fetch_partial_cli=True)
    if err_o or doc_o is None:
        errors.append(err_o or "over_512_blocks")
    else:
        errors += grade_partial_pseudocode(
            doc_o, expected_va=over_va, expected_barrier="region_budget",
            partial_cli_text=partial_o, clike_cli_text=clike_o, label="over_512_blocks",
        )
    return _summary(not errors, errors)


def eval_group9(cli: Path, fdir: Path, ref: dict[str, Any]) -> tuple[dict[str, Any], set[str], set[str]]:
    s = ref["groups"]["separate_partial_vs_ready_scoring"]
    p = fdir / s["file"]
    errors: list[str] = []
    ready_set: set[str] = set()
    partial_set: set[str] = set()

    for name, info in s["ready_functions"].items():
        doc, clike, _, err = query_fn(cli, p, info["va"])
        if err or doc is None:
            errors.append(err or name)
            continue
        errs = grade_ready_basic(doc, clike, label=f"ready:{name}")
        errors += errs
        if flow_status(doc) == "Ready":
            ready_set.add(name)

    for name, info in s["partial_functions"].items():
        doc, clike, partial_cli, err = query_fn(cli, p, info["va"], fetch_partial_cli=True)
        if err or doc is None:
            errors.append(err or name)
            continue
        errs = grade_partial_pseudocode(
            doc, expected_va=info["va"], expected_barrier=info["expected_barrier"],
            partial_cli_text=partial_cli, clike_cli_text=clike, label=f"partial:{name}",
        )
        errors += errs
        if flow_status(doc) == "Partial" and isinstance(doc.get("partial_pseudocode"), dict):
            partial_set.add(name)

    errors += grade_disjoint_scoring(ready_set, partial_set, expected_ready=2, expected_partial=2)
    return _summary(
        not errors, errors,
        {"whole_function_ready": len(ready_set), "partial_with_linked_pseudocode": len(partial_set)},
    ), ready_set, partial_set


def _mcp_exchange_listing(cli: Path, view_path: Path, grant: str, snap: str, representations: list[str]) -> tuple[list[str], dict[str, Any]]:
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
            "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "revium-r4187-scorer", "version": "1.0"}},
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
                "params": {"name": "get_listing", "arguments": {"view": view_id, "snapshot": snap, "representation": rep, "limit": 100}},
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
    s = ref["groups"]["cache_version_17_and_mcp_parity"]
    src = fdir / s["fixture_file"]
    ready_hex = hex(s["ready_va"])
    partial_hex = hex(s["partial_va"])
    errors: list[str] = []
    metrics: dict[str, Any] = {}

    proj = tmp / "g10_cache.revium"
    r_imp = run_cmd(cli, [str(src), "import", str(proj)])
    snap = parse_snapshot_id(r_imp["stdout"])
    if not r_imp["ok"] or not snap:
        return _summary(False, ["g10: import failed"], {"import": _metric(r_imp)})

    r_cold = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", ready_hex, "--json"])
    r_warm = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", ready_hex, "--json"])
    r_nc = run_cmd(cli, ["--stats", str(proj), "inspect", "--no-cache", "explain", "--start", ready_hex, "--json"])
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
    r_stale = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", ready_hex, "--json"])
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

    # 1. MCP parity on Ready function
    r_pc = run_cmd(cli, [str(src), "pseudocode", "--start", ready_hex, "--c-like"])
    ready_view = tmp / "g10_ready_view.json"
    grant_r, err_r = _prepare_and_preview(cli, proj, ready_view, ready_hex)
    if err_r or not grant_r:
        errors.append(err_r or "mcp_ready: missing grant")
    else:
        me, resps = _mcp_exchange_listing(cli, ready_view, grant_r, snap, ["pseudocode"])
        errors += me
        recs = (resps.get("pseudocode", {}).get("structuredContent") or {}).get("records") or []
        mcp_lines = [str(r.get("text", "")).strip() for r in recs if isinstance(r, dict) and str(r.get("text", "")).strip()]
        if r_pc["ok"]:
            errors += grade_mcp_ready_parity(parse_linked_rows(r_pc["stdout"]), mcp_lines)
        else:
            errors.append(f"mcp_ready: CLI --c-like failed (rc={r_pc['rc']})")

    # 2. MCP parity on Partial function (pseudocode => UNSUPPORTED, partial_pseudocode => matches CLI --partial)
    doc_p, _, partial_cli, err_p = query_fn(cli, src, s["partial_va"], fetch_partial_cli=True)
    known_vas = line_vas(doc_p.get("graph", {})) if doc_p else None
    if err_p:
        errors.append(err_p)
    partial_view = tmp / "g10_partial_view.json"
    grant_p, err_gp = _prepare_and_preview(cli, proj, partial_view, partial_hex)
    if err_gp or not grant_p:
        errors.append(err_gp or "mcp_partial: missing grant")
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
    sentinel = fixtures_dir / "g1_loop_verified_calls.elf"
    if not ref_path.exists() or not sentinel.exists():
        fx = SCRIPT_DIR / "fixtures.py"
        cmd = [sys.executable, str(fx), "--out-dir", str(fixtures_dir)]
        if not ref_path.exists():
            cmd += ["--write-reference", "--reference", str(ref_path)]
        subprocess.run(cmd, check=True)
    return json.loads(ref_path.read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind scorer for R4.18.7.")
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

    with tempfile.TemporaryDirectory(prefix="revium-r4187-") as tmp_str:
        tmp = Path(tmp_str)
        g9_res, ready_set, partial_set = eval_group9(cli, args.fixtures_dir, ref)
        groups = {
            "loop_verified_calls_and_joins": eval_group1(cli, args.fixtures_dir, ref),
            "loop_abi_calls_and_callee_saves": eval_group2(cli, args.fixtures_dir, ref),
            "loop_call_clobber_and_alias_negatives": eval_group3(cli, args.fixtures_dir, ref),
            "ro_jump_table_switch_elf_and_pe": eval_group4(cli, args.fixtures_dir, ref),
            "indirect_transfer_negatives": eval_group5(cli, args.fixtures_dir, ref),
            "larger_regions_beyond_128_blocks": eval_group6(cli, args.fixtures_dir, ref),
            "region_budget_and_cancellation": eval_group7(cli, args.fixtures_dir, ref, tmp),
            "partial_pseudocode_source_linked": eval_group8(cli, args.fixtures_dir, ref),
            "separate_partial_vs_ready_scoring": g9_res,
            "cache_version_17_and_mcp_parity": eval_group10(cli, args.fixtures_dir, ref, tmp, allow_no_extensions=args.allow_no_extensions),
        }

    passed = sum(1 for g in groups.values() if g.get("passed"))
    total = len(groups)
    result = {
        "suite": "r4.18.7",
        "revium": str(args.revium),
        "platform": sys.platform,
        "summary": {
            "passed_groups": passed,
            "total_groups": total,
            "all_passed": passed == total,
            "whole_function_ready": len(ready_set),
            "partial_with_linked_pseudocode": len(partial_set),
        },
        "groups": groups,
    }

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.output}")

    print(
        f"R4.18.7 score: {passed}/{total} groups passed "
        f"(mixed g9: whole_function_ready={len(ready_set)}, partial_with_linked_pseudocode={len(partial_set)})"
    )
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
