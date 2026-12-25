#!/usr/bin/env python3
"""Independent blind scorer for R4.18.8.

Pure Python 3 stdlib — zero external packages. Windows & Unix compatible.

Supports:
- `--self-test`: verifies 22 deterministic seeded-fault detectors.
- `--cli <path>` (alias `--revium`) / `--out <path>` (alias `--output`):
  evaluates all 10 control groups against the supplied Revium CLI binary and
  writes structured JSON results.
- `--allow-no-extensions`: allows Group 8 MCP check to skip when the binary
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
DEFAULT_FIXTURES_DIR = Path("target/r4188-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

EXPECTED_SCHEMA_VERSION = 5
EXPECTED_ANALYSIS_VERSION = 18
STALE_ANALYSIS_VERSION = 17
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
VALID_DATA_REF_KINDS = {"ro_string", "ro_data", "rw_global", "bss_global"}
VALID_BACKINGS = {"ro_file", "rw_file", "zero_fill"}
VALID_ACCESSES = {"address", "read", "write"}

CACHE_STATUS_RE = re.compile(r"\bcache=(hit|miss|corrupt|bypass)\b")
ROW_ADDR_RE = re.compile(r"^(0x[0-9a-fA-F]+(?:\s*,\s*0x[0-9a-fA-F]+)*)\s{2,}(.+)$")
INSN_PARENT_RE = re.compile(r"^insn:(?:0x)?([0-9a-fA-F]+)$")
TWOS_COMP_RE = re.compile(r"\bfffffff[0-9a-f]\b", re.IGNORECASE)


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


def parse_edit_revision(stdout: str) -> int | None:
    m = re.search(r"Edit revision\s+(\d+)", stdout)
    return int(m.group(1)) if m else None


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


def line_vas(graph: dict[str, Any]) -> set[int]:
    lines = graph.get("lines")
    if not isinstance(lines, dict):
        return set()
    return {int(k) for k in lines.keys()}


def grade_ro_string(
    report: dict[str, Any],
    types: dict[str, Any],
    *,
    expected_va: int,
    expected_value: str,
    expected_byte_len: int,
    clike_text: str | None = None,
    require_ready: bool = False,
    label: str,
) -> list[str]:
    errors: list[str] = []
    if require_ready and flow_status(report) != "Ready":
        errors.append(f"{label}: expected flow Ready, got {flow_status(report)}")
    if clike_text is not None:
        quoted = f'"{expected_value}"'
        if quoted not in clike_text:
            errors.append(f"{label}: pseudocode --c-like missing string literal {quoted}")
    drefs = report.get("data_refs")
    if not isinstance(drefs, list) or not drefs:
        errors.append(f"{label}: Report.data_refs missing or empty")
    else:
        hits = [d for d in drefs if isinstance(d, dict) and d.get("target_va") == expected_va and d.get("kind") == "ro_string"]
        if not hits:
            errors.append(f"{label}: data_refs missing ro_string for {hex(expected_va)}")
        else:
            d = hits[0]
            if d.get("backing") != "ro_file":
                errors.append(f"{label}: data_refs backing={d.get('backing')!r}, expected 'ro_file'")
            if d.get("read_only") is not True:
                errors.append(f"{label}: data_refs read_only={d.get('read_only')!r}, expected True")
            if d.get("terminated") is not True:
                errors.append(f"{label}: data_refs terminated={d.get('terminated')!r}, expected True")
            if d.get("string_value") != expected_value:
                errors.append(f"{label}: data_refs string_value={d.get('string_value')!r}, expected {expected_value!r}")
            if d.get("byte_len") != expected_byte_len:
                errors.append(f"{label}: data_refs byte_len={d.get('byte_len')!r} (excludes trailing NUL), expected {expected_byte_len}")
            span = d.get("span")
            if isinstance(span, dict) and isinstance(span.get("len"), int) and span["len"] != expected_byte_len + 1:
                errors.append(f"{label}: data_refs span.len={span['len']} (includes trailing NUL), expected {expected_byte_len + 1}")

    strings = types.get("strings")
    if not isinstance(strings, list) or not strings:
        errors.append(f"{label}: TypeReport.strings missing or empty")
    else:
        shits = [s for s in strings if isinstance(s, dict) and s.get("target_va") == expected_va]
        if not shits:
            errors.append(f"{label}: TypeReport.strings missing {hex(expected_va)}")
        else:
            s = shits[0]
            if s.get("value") != expected_value:
                errors.append(f"{label}: TypeReport.strings value={s.get('value')!r}, expected {expected_value!r}")
            if s.get("proposed_type") != "const char *":
                errors.append(f"{label}: TypeReport.strings proposed_type={s.get('proposed_type')!r}, expected 'const char *'")
            if s.get("provenance") != "observed":
                errors.append(f"{label}: TypeReport.strings provenance={s.get('provenance')!r}, expected 'observed'")
            if s.get("read_only") is not True or s.get("backing") != "ro_file" or s.get("terminated") is not True:
                errors.append(f"{label}: TypeReport.strings provenance flags invalid: {s!r}")
            if not s.get("referring_sites"):
                errors.append(f"{label}: TypeReport.strings referring_sites is empty")
    return errors


def grade_no_ro_string(
    report: dict[str, Any],
    types: dict[str, Any],
    *,
    forbidden_va: int,
    label: str,
    reason: str,
) -> list[str]:
    errors: list[str] = []
    for d in report.get("data_refs") or []:
        if isinstance(d, dict) and d.get("target_va") == forbidden_va and d.get("kind") == "ro_string":
            errors.append(f"{label}: {reason}: data_refs MUST NOT emit ro_string for {hex(forbidden_va)}")
    for s in types.get("strings") or []:
        if isinstance(s, dict) and s.get("target_va") == forbidden_va:
            errors.append(f"{label}: {reason}: TypeReport.strings MUST NOT contain {hex(forbidden_va)}")
    return errors


def grade_global(
    report: dict[str, Any],
    types: dict[str, Any],
    *,
    expected_va: int,
    expected_backing: str,
    expected_read_only: bool,
    expected_bits: int,
    expected_actions: list[str] | None = None,
    require_ready: bool = False,
    label: str,
) -> list[str]:
    errors: list[str] = []
    if require_ready and flow_status(report) != "Ready":
        errors.append(f"{label}: expected flow Ready, got {flow_status(report)}")
    expected_kind = {
        "ro_file": "ro_data",
        "rw_file": "rw_global",
        "zero_fill": "bss_global",
    }[expected_backing]
    drefs = report.get("data_refs") or []
    hits = [d for d in drefs if isinstance(d, dict) and d.get("target_va") == expected_va]
    if not hits:
        errors.append(f"{label}: data_refs missing entry for global {hex(expected_va)}")
    else:
        if not any(d.get("kind") == expected_kind and d.get("backing") == expected_backing and d.get("read_only") is expected_read_only for d in hits):
            errors.append(f"{label}: data_refs for {hex(expected_va)} expected kind={expected_kind}, backing={expected_backing}, ro={expected_read_only}, got {hits!r}")

    globs = types.get("globals")
    if not isinstance(globs, list) or not globs:
        errors.append(f"{label}: TypeReport.globals missing or empty")
        return errors
    ghits = [g for g in globs if isinstance(g, dict) and g.get("target_va") == expected_va]
    if not ghits:
        errors.append(f"{label}: TypeReport.globals missing {hex(expected_va)}")
        return errors
    g = ghits[0]
    if g.get("backing") != expected_backing:
        errors.append(f"{label}: global backing={g.get('backing')!r}, expected {expected_backing!r}")
    if g.get("read_only") is not expected_read_only:
        errors.append(f"{label}: global read_only={g.get('read_only')!r}, expected {expected_read_only!r}")
    if g.get("bits") != expected_bits:
        errors.append(f"{label}: global bits={g.get('bits')!r}, expected {expected_bits}")
    if g.get("provenance") != "observed":
        errors.append(f"{label}: global provenance={g.get('provenance')!r}, expected 'observed'")
    if expected_actions:
        raw_actions = g.get("actions") or []
        norm_actions = {str(a).lower() for a in raw_actions}
        for act in expected_actions:
            if act.lower() not in norm_actions:
                errors.append(f"{label}: global actions={raw_actions!r} missing expected action {act!r}")
    return errors


def grade_ro_write_partial(report: dict[str, Any], *, label: str) -> list[str]:
    st = flow_status(report)
    if st != "Partial":
        return [f"{label}: write into RO .rodata MUST stay Partial, got {st}"]
    return []


def grade_neg_fields(
    types: dict[str, Any],
    *,
    base_register: str,
    expected_offsets: list[int],
    expected_conflict: str | None = None,
    label: str,
) -> list[str]:
    errors: list[str] = []
    layouts = types.get("layouts") or []
    match = [lay for lay in layouts if isinstance(lay, dict) and lay.get("base_register") == base_register]
    if not match:
        return [f"{label}: TypeReport.layouts missing base_register={base_register!r}"]
    lay = match[0]
    fields = lay.get("fields") or []
    got_offsets = {f.get("offset") for f in fields if isinstance(f, dict) and isinstance(f.get("offset"), int)}
    for off in expected_offsets:
        if off not in got_offsets:
            errors.append(f"{label}: layout[{base_register}] missing offset {off} (got {sorted(got_offsets)!r})")
    for f in fields:
        if isinstance(f, dict) and f.get("provenance") not in ("observed", "summary"):
            errors.append(f"{label}: field offset={f.get('offset')} invalid provenance={f.get('provenance')!r}")
    if expected_conflict:
        all_conflicts = list(lay.get("conflicts") or [])
        for f in fields:
            if isinstance(f, dict):
                all_conflicts.extend(f.get("conflicts") or [])
        if not any(isinstance(c, dict) and c.get("kind") == expected_conflict for c in all_conflicts):
            errors.append(f"{label}: missing conflict kind={expected_conflict!r} (got {all_conflicts!r})")
    return errors


def grade_imported_signature(
    types: dict[str, Any],
    *,
    import_name: str,
    expect_conflict: bool = False,
    must_not_exist: bool = False,
    observed_int: int | None = None,
    label: str,
) -> list[str]:
    errors: list[str] = []
    sigs = types.get("imported_signatures")
    if must_not_exist:
        if isinstance(sigs, list):
            hits = [s for s in sigs if isinstance(s, dict) and s.get("import_name") == import_name]
            if hits:
                errors.append(f"{label}: unknown import {import_name!r} MUST NOT emit guessed signature, got {hits!r}")
        return errors

    if not isinstance(sigs, list) or not sigs:
        return [f"{label}: TypeReport.imported_signatures missing or empty"]
    hits = [s for s in sigs if isinstance(s, dict) and s.get("import_name") == import_name]
    if not hits:
        return [f"{label}: imported_signatures missing {import_name!r}"]
    sig = hits[0]
    if sig.get("provenance") != "imported":
        errors.append(f"{label}: imported signature provenance={sig.get('provenance')!r}, expected 'imported'")
    conflicts = sig.get("conflicts") or []
    has_mismatch = any(isinstance(c, dict) and c.get("kind") == "imported_vs_observed_mismatch" for c in conflicts)
    if expect_conflict:
        if not has_mismatch:
            errors.append(f"{label}: expected conflict 'imported_vs_observed_mismatch' for {import_name!r}, got {conflicts!r}")
        obs = sig.get("observed_args") or []
        if not obs:
            errors.append(f"{label}: missing observed_args on conflicting call to {import_name!r}")
        else:
            first_obs = obs[0]
            obs_text = json.dumps(first_obs).lower()
            if "const char" in obs_text:
                errors.append(f"{label}: observed_args[0] was overwritten to 'const char *': {first_obs!r}")
            if observed_int is not None and str(observed_int) not in obs_text and hex(observed_int) not in obs_text:
                errors.append(f"{label}: observed_args[0] missing observed integer {observed_int}: {first_obs!r}")
    else:
        if has_mismatch:
            errors.append(f"{label}: unexpected mismatch conflict on aligned call to {import_name!r}: {conflicts!r}")
    return errors


def grade_summary_propagation(
    types: dict[str, Any],
    *,
    base_register: str,
    expected_fields: dict[str, dict[str, Any]],
    max_iterations: int = 3,
    label: str,
) -> list[str]:
    errors: list[str] = []
    stats = types.get("summary_propagation")
    if not isinstance(stats, dict):
        errors.append(f"{label}: TypeReport.summary_propagation missing")
    else:
        iters = stats.get("iterations")
        if not isinstance(iters, int) or iters <= 0 or iters > max_iterations:
            errors.append(f"{label}: summary_propagation.iterations={iters!r} out of [1..{max_iterations}]")
        if stats.get("converged") is not True:
            errors.append(f"{label}: summary_propagation.converged={stats.get('converged')!r}, expected True")
        if (stats.get("summaries_applied") or 0) < 1:
            errors.append(f"{label}: summary_propagation.summaries_applied must be >= 1")
        if (stats.get("propagated_fields") or 0) < 1:
            errors.append(f"{label}: summary_propagation.propagated_fields must be >= 1")

    layouts = types.get("layouts") or []
    match = [lay for lay in layouts if isinstance(lay, dict) and lay.get("base_register") == base_register]
    if not match:
        errors.append(f"{label}: missing layout for base_register={base_register!r}")
        return errors
    by_off = {str(f.get("offset")): f for f in (match[0].get("fields") or []) if isinstance(f, dict)}
    for off_str, exp in expected_fields.items():
        if off_str not in by_off:
            errors.append(f"{label}: missing field offset {off_str} (got {sorted(by_off.keys())!r})")
            continue
        f = by_off[off_str]
        if f.get("provenance") != exp["provenance"]:
            errors.append(f"{label}: field {off_str} provenance={f.get('provenance')!r}, expected {exp['provenance']!r}")
        if f.get("bits") != exp["bits"]:
            errors.append(f"{label}: field {off_str} bits={f.get('bits')!r}, expected {exp['bits']!r}")
        if exp["provenance"] == "summary" and not (f.get("via_call_sites") or []):
            errors.append(f"{label}: summary field {off_str} missing via_call_sites")
    return errors


def grade_unverified_barrier_no_leak(
    types: dict[str, Any],
    *,
    base_register: str,
    forbidden_offset: int,
    label: str,
) -> list[str]:
    errors: list[str] = []
    for lay in types.get("layouts") or []:
        if isinstance(lay, dict) and lay.get("base_register") == base_register:
            for f in lay.get("fields") or []:
                if isinstance(f, dict) and f.get("offset") == forbidden_offset:
                    errors.append(f"{label}: unverified call barrier leaked callee field offset {forbidden_offset}: {f!r}")
    return errors


def grade_analyst_decisions(
    before_types: dict[str, Any],
    after_types: dict[str, Any],
    after_undo_types: dict[str, Any],
    *,
    expected_targets: set[str],
    expected_neg_offset: int | None = None,
    after_clike: str | None = None,
    after_undo_clike: str | None = None,
    expected_field_name: str | None = None,
    label: str,
) -> list[str]:
    errors: list[str] = []
    if expected_neg_offset is not None:
        has_neg = any(
            isinstance(f, dict) and f.get("offset") == expected_neg_offset
            for lay in (before_types.get("layouts") or [])
            if isinstance(lay, dict)
            for f in (lay.get("fields") or [])
        )
        if not has_neg:
            errors.append(f"{label}: before_types missing negative field offset {expected_neg_offset}")
    decs = after_types.get("analyst_decisions") or []
    got_targets = {d.get("target") for d in decs if isinstance(d, dict)}
    missing = expected_targets - got_targets
    if missing:
        errors.append(f"{label}: after reopen missing analyst_decisions {sorted(missing)!r}")
    # Observed layouts must still remain intact (not erased by analyst decisions)
    if before_types.get("layouts") and not after_types.get("layouts"):
        errors.append(f"{label}: analyst_decisions erased observed layouts")
    undo_decs = {d.get("target") for d in (after_undo_types.get("analyst_decisions") or []) if isinstance(d, dict)}
    still = expected_targets & undo_decs
    if still:
        errors.append(f"{label}: undo failed to clear analyst_decisions {sorted(still)!r}")
    if expected_field_name:
        if after_clike is None or expected_field_name not in after_clike:
            errors.append(f"{label}: pseudocode --c-like after set-type missing analyst field name {expected_field_name!r}")
        if after_undo_clike is not None and expected_field_name in after_undo_clike:
            errors.append(f"{label}: pseudocode --c-like after undo still contains analyst field name {expected_field_name!r}")
    return errors


def grade_mcp_types_records(records: list[dict[str, Any]], *, expected_kinds: list[str], label: str) -> list[str]:
    errors: list[str] = []
    if not records:
        return [f"{label}: MCP types view returned zero records"]
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for r in records:
        k = str(r.get("kind", ""))
        by_kind.setdefault(k, []).append(r)
        text = str(r.get("text", ""))
        if TWOS_COMP_RE.search(text):
            errors.append(f"{label}: two's-complement formatting leaked in record {r.get('id')!r}: {text!r}")
    for ek in expected_kinds:
        if ek not in by_kind:
            errors.append(f"{label}: MCP types view missing record kind {ek!r} (got {sorted(by_kind.keys())!r})")
    type_fields = by_kind.get("type_field", [])
    if type_fields and not any("-0x8" in str(r.get("text", "")) for r in type_fields):
        errors.append(f"{label}: type_field records missing clean '-0x8' formatting: {[r.get('text') for r in type_fields]!r}")
    return errors


def grade_mcp_pseudocode_parity(cli_lines: list[str], mcp_lines: list[str]) -> list[str]:
    if not cli_lines:
        return ["mcp_parity: CLI --c-like produced zero parseable pseudocode rows"]
    if not mcp_lines:
        return ["mcp_parity: get_listing(pseudocode) returned zero records"]
    if mcp_lines != cli_lines:
        return [f"mcp_parity: pseudocode differs from CLI --c-like (mcp={mcp_lines!r}, cli={cli_lines!r})"]
    return []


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


def grade_data_ref_spans(report: dict[str, Any], raw_bytes: bytes, *, label: str) -> list[str]:
    errors: list[str] = []
    drefs = report.get("data_refs") or []
    if not drefs:
        return [f"{label}: Report.data_refs is empty — cannot verify raw file spans"]
    for idx, d in enumerate(drefs):
        if not isinstance(d, dict):
            errors.append(f"{label}: data_refs[{idx}] is not an object")
            continue
        backing = d.get("backing")
        if backing == "zero_fill":
            continue
        span = d.get("span")
        if not isinstance(span, dict):
            errors.append(f"{label}: data_refs[{idx}] missing span object")
            continue
        foff = span.get("file")
        slen = span.get("len")
        if not isinstance(foff, int) or not isinstance(slen, int) or slen <= 0:
            errors.append(f"{label}: data_refs[{idx}] invalid span {span!r}")
            continue
        if foff < 0 or foff + slen > len(raw_bytes):
            errors.append(f"{label}: data_refs[{idx}] span {span!r} out of bounds (file len={len(raw_bytes)})")
            continue
        chunk = raw_bytes[foff : foff + slen]
        if d.get("kind") == "ro_string":
            exp_val = str(d.get("string_value", ""))
            expected = exp_val.encode("utf-8") + b"\x00"
            if chunk != expected:
                errors.append(f"{label}: data_refs[{idx}] ro_string span bytes={chunk!r} != expected {expected!r}")
    return errors


def grade_isolation_no_leak(
    types: dict[str, Any],
    *,
    forbidden_string_vas: set[int],
    label: str,
) -> list[str]:
    errors: list[str] = []
    for s in types.get("strings") or []:
        if isinstance(s, dict) and s.get("target_va") in forbidden_string_vas:
            errors.append(f"{label}: cross-function string contamination for {hex(s['target_va'])}")
    return errors


# ---------------------------------------------------------------------------
# 19 deterministic seeded-fault detectors (--self-test)
# ---------------------------------------------------------------------------

def run_self_test() -> int:
    detectors: list[tuple[str, bool, str]] = []

    def check(name: str, ok_errs: list[str], bad_errs: list[str]) -> None:
        caught = (not ok_errs) and bool(bad_errs)
        detectors.append((name, caught, f"neg={len(bad_errs)}"))

    good_str_rep = {"flow": {"Ready": {"nodes": []}}, "data_refs": [{"target_va": 0x401000, "kind": "ro_string", "backing": "ro_file", "read_only": True, "terminated": True, "string_value": "1.3.1", "byte_len": 5, "span": {"file": 0, "len": 6}}]}
    good_str_ty = {"strings": [{"target_va": 0x401000, "value": "1.3.1", "proposed_type": "const char *", "provenance": "observed", "read_only": True, "backing": "ro_file", "terminated": True, "referring_sites": [0x402000]}]}

    # 1. Integer lookalike falsely tagged as string
    check("seeded_integer_lookalike_as_string",
          grade_no_ro_string({"data_refs": []}, {"strings": []}, forbidden_va=0x401000, label="ok", reason="lookalike"),
          grade_no_ro_string(good_str_rep, good_str_ty, forbidden_va=0x401000, label="bad", reason="lookalike"))

    # 2. Unterminated bytes falsely tagged as ro_string
    check("seeded_unterminated_as_ro_string",
          grade_no_ro_string({"data_refs": [{"target_va": 0x401010, "kind": "ro_data"}]}, {"strings": []}, forbidden_va=0x401010, label="ok", reason="unterminated"),
          grade_no_ro_string({"data_refs": [{"target_va": 0x401010, "kind": "ro_string"}]}, {"strings": []}, forbidden_va=0x401010, label="bad", reason="unterminated"))

    # 3. Writable .data string falsely tagged as ro_string
    check("seeded_writable_data_as_ro_string",
          grade_no_ro_string({"data_refs": [{"target_va": 0x403000, "kind": "rw_global"}]}, {"strings": []}, forbidden_va=0x403000, label="ok", reason="writable"),
          grade_no_ro_string({"data_refs": [{"target_va": 0x403000, "kind": "ro_string"}]}, {"strings": []}, forbidden_va=0x403000, label="bad", reason="writable"))

    # 4. RO write falsely marked Ready
    check("seeded_ro_write_false_ready",
          grade_ro_write_partial({"flow": {"Partial": "ro write"}}, label="ok"),
          grade_ro_write_partial({"flow": {"Ready": {"nodes": []}}}, label="bad"))

    # 5. Missing .bss ZeroFill backing
    ok_bss_rep = {"data_refs": [{"target_va": 0x403100, "kind": "bss_global", "backing": "zero_fill", "read_only": False}]}
    ok_bss_ty = {"globals": [{"target_va": 0x403100, "backing": "zero_fill", "read_only": False, "bits": 64, "provenance": "observed"}]}
    bad_bss_ty = {"globals": [{"target_va": 0x403100, "backing": "rw_file", "read_only": False, "bits": 64, "provenance": "observed"}]}
    check("seeded_missing_bss_global_backing",
          grade_global(ok_bss_rep, ok_bss_ty, expected_va=0x403100, expected_backing="zero_fill", expected_read_only=False, expected_bits=64, label="ok"),
          grade_global(ok_bss_rep, bad_bss_ty, expected_va=0x403100, expected_backing="zero_fill", expected_read_only=False, expected_bits=64, label="bad"))

    # 6. Missing negative offset -16
    ok_neg_ty = {"layouts": [{"base_register": "rdi", "fields": [{"offset": -16, "provenance": "observed"}, {"offset": -8, "provenance": "observed"}, {"offset": 0, "provenance": "observed"}], "conflicts": []}]}
    bad_neg_ty = {"layouts": [{"base_register": "rdi", "fields": [{"offset": -8, "provenance": "observed"}, {"offset": 0, "provenance": "observed"}], "conflicts": []}]}
    check("seeded_missing_negative_offset_16",
          grade_neg_fields(ok_neg_ty, base_register="rdi", expected_offsets=[-16, -8, 0], label="ok"),
          grade_neg_fields(bad_neg_ty, base_register="rdi", expected_offsets=[-16, -8, 0], label="bad"))

    # 7. Missed negative overlap conflict
    ok_ov = {"layouts": [{"base_register": "rdi", "fields": [{"offset": -8, "provenance": "observed"}, {"offset": -6, "provenance": "observed"}], "conflicts": [{"kind": "overlapping_field"}]}]}
    bad_ov = {"layouts": [{"base_register": "rdi", "fields": [{"offset": -8, "provenance": "observed"}, {"offset": -6, "provenance": "observed"}], "conflicts": []}]}
    check("seeded_missed_negative_overlap_conflict",
          grade_neg_fields(ok_ov, base_register="rdi", expected_offsets=[-8, -6], expected_conflict="overlapping_field", label="ok"),
          grade_neg_fields(bad_ov, base_register="rdi", expected_offsets=[-8, -6], expected_conflict="overlapping_field", label="bad"))

    # 8. Imported signature silently overwriting observed integer without conflict
    ok_imp = {"imported_signatures": [{"import_name": "puts", "provenance": "imported", "observed_args": ["int 42"], "conflicts": [{"kind": "imported_vs_observed_mismatch"}]}]}
    bad_imp = {"imported_signatures": [{"import_name": "puts", "provenance": "imported", "observed_args": ["const char *"], "conflicts": []}]}
    check("seeded_imported_sig_overwrites_observed_int",
          grade_imported_signature(ok_imp, import_name="puts", expect_conflict=True, observed_int=42, label="ok"),
          grade_imported_signature(bad_imp, import_name="puts", expect_conflict=True, observed_int=42, label="bad"))

    # 9. Invented signature for unknown import
    check("seeded_invented_sig_for_unknown_import",
          grade_imported_signature({"imported_signatures": []}, import_name="custom_ext_fn", must_not_exist=True, label="ok"),
          grade_imported_signature({"imported_signatures": [{"import_name": "custom_ext_fn"}]}, import_name="custom_ext_fn", must_not_exist=True, label="bad"))

    # 10. Unverified call leaking summary propagation
    check("seeded_unverified_call_barrier_leak",
          grade_unverified_barrier_no_leak({"layouts": [{"base_register": "rdi", "fields": [{"offset": 16}]}]}, base_register="rdi", forbidden_offset=32, label="ok"),
          grade_unverified_barrier_no_leak({"layouts": [{"base_register": "rdi", "fields": [{"offset": 16}, {"offset": 32}]}]}, base_register="rdi", forbidden_offset=32, label="bad"))

    # 11. Summary propagation iterations > 3
    ok_sum = {"summary_propagation": {"iterations": 2, "converged": True, "summaries_applied": 2, "propagated_fields": 2}, "layouts": [{"base_register": "rdi", "fields": [{"offset": 0, "bits": 32, "provenance": "summary", "via_call_sites": [0x402010]}]}]}
    bad_sum_it = {"summary_propagation": {"iterations": 4, "converged": False, "summaries_applied": 2, "propagated_fields": 2}, "layouts": ok_sum["layouts"]}
    check("seeded_summary_iterations_exceed_3",
          grade_summary_propagation(ok_sum, base_register="rdi", expected_fields={"0": {"provenance": "summary", "bits": 32}}, label="ok"),
          grade_summary_propagation(bad_sum_it, base_register="rdi", expected_fields={"0": {"provenance": "summary", "bits": 32}}, label="bad"))

    # 12. Summary field missing provenance="summary"
    bad_sum_prov = {"summary_propagation": ok_sum["summary_propagation"], "layouts": [{"base_register": "rdi", "fields": [{"offset": 0, "bits": 32, "provenance": "observed", "via_call_sites": []}]}]}
    check("seeded_missing_summary_provenance",
          grade_summary_propagation(ok_sum, base_register="rdi", expected_fields={"0": {"provenance": "summary", "bits": 32}}, label="ok"),
          grade_summary_propagation(bad_sum_prov, base_register="rdi", expected_fields={"0": {"provenance": "summary", "bits": 32}}, label="bad"))

    # 13. Analyst decision erasing observed layouts / missing separation
    bef = {"layouts": [{"base_register": "rdi"}]}
    aft_ok = {"layouts": [{"base_register": "rdi"}], "analyst_decisions": [{"target": "field:rdi:-0x8", "spec": "int32_t refcount"}]}
    aft_bad = {"layouts": [], "analyst_decisions": []}
    check("seeded_analyst_decision_erases_observed",
          grade_analyst_decisions(bef, aft_ok, {"analyst_decisions": []}, expected_targets={"field:rdi:-0x8"}, label="ok"),
          grade_analyst_decisions(bef, aft_bad, {"analyst_decisions": []}, expected_targets={"field:rdi:-0x8"}, label="bad"))

    # 14. Two's-complement fffffff8 in MCP view
    kinds = ["type_string", "type_global", "type_field", "imported_sig", "type_conflict"]
    ok_recs = [{"kind": "type_string", "text": "s"}, {"kind": "type_global", "text": "g"}, {"kind": "type_field", "text": "rdi-0x8 u32"}, {"kind": "imported_sig", "text": "puts"}, {"kind": "type_conflict", "text": "mismatch"}]
    bad_recs = [{"kind": "type_string", "text": "s"}, {"kind": "type_global", "text": "g"}, {"kind": "type_field", "text": "rdi+0xfffffff8 u32"}, {"kind": "imported_sig", "text": "puts"}, {"kind": "type_conflict", "text": "mismatch"}]
    check("seeded_twos_complement_fffffff8_in_mcp",
          grade_mcp_types_records(ok_recs, expected_kinds=kinds, label="ok"),
          grade_mcp_types_records(bad_recs, expected_kinds=kinds, label="bad"))

    # 15. CLI <-> MCP pseudocode mismatch
    check("seeded_cli_mcp_pseudocode_mismatch",
          grade_mcp_pseudocode_parity(["return a;"], ["return a;"]),
          grade_mcp_pseudocode_parity(["return a;"], ["return b;"]))

    # 16. Wrong ANALYSIS_VERSION / stale 17 cache hit
    check("seeded_wrong_analysis_version",
          grade_cache_version(user_version=5, columns=EXPECTED_CACHE_COLUMNS, analysis_versions=[18], stale_cache_state="miss"),
          grade_cache_version(user_version=5, columns=EXPECTED_CACHE_COLUMNS, analysis_versions=[17], stale_cache_state="hit"))

    # 17. Broken data_refs span bytes (missing trailing NUL)
    check("seeded_broken_data_ref_span_bytes",
          grade_data_ref_spans(good_str_rep, b"1.3.1\x00", label="ok"),
          grade_data_ref_spans(good_str_rep, b"1.3.1X", label="bad"))

    # 18. Cross-function string contamination
    check("seeded_cross_function_string_contamination",
          grade_isolation_no_leak({"strings": []}, forbidden_string_vas={0x401000}, label="ok"),
          grade_isolation_no_leak({"strings": [{"target_va": 0x401000}]}, forbidden_string_vas={0x401000}, label="bad"))

    # 19. Missing required MCP type record kind
    missing_kind_recs = [r for r in ok_recs if r["kind"] != "imported_sig"]
    check("seeded_mcp_missing_imported_sig_kind",
          grade_mcp_types_records(ok_recs, expected_kinds=kinds, label="ok"),
          grade_mcp_types_records(missing_kind_recs, expected_kinds=kinds, label="bad"))

    # 20. RO string missing from C-like pseudocode or non-Ready
    check("seeded_ro_string_missing_in_clike",
          grade_ro_string(good_str_rep, good_str_ty, expected_va=0x401000, expected_value="1.3.1", expected_byte_len=5, clike_text='return "1.3.1";', require_ready=True, label="ok"),
          grade_ro_string({"flow": {"Partial": "stop"}, "data_refs": good_str_rep["data_refs"]}, good_str_ty, expected_va=0x401000, expected_value="1.3.1", expected_byte_len=5, clike_text="return 0x401000;", require_ready=True, label="bad"))

    # 21. RW global non-Ready or missing write action
    ok_rw_rep = {"flow": {"Ready": {"nodes": []}}, "data_refs": [{"target_va": 0x403000, "kind": "rw_global", "backing": "rw_file", "read_only": False}]}
    ok_rw_ty = {"globals": [{"target_va": 0x403000, "backing": "rw_file", "read_only": False, "bits": 32, "provenance": "observed", "actions": ["read", "write"]}]}
    bad_rw_ty = {"globals": [{"target_va": 0x403000, "backing": "rw_file", "read_only": False, "bits": 32, "provenance": "observed", "actions": ["read"]}]}
    check("seeded_rw_global_missing_write_or_partial",
          grade_global(ok_rw_rep, ok_rw_ty, expected_va=0x403000, expected_backing="rw_file", expected_read_only=False, expected_bits=32, expected_actions=["read", "write"], require_ready=True, label="ok"),
          grade_global({"flow": {"Partial": "opaque"}, "data_refs": ok_rw_rep["data_refs"]}, bad_rw_ty, expected_va=0x403000, expected_backing="rw_file", expected_read_only=False, expected_bits=32, expected_actions=["read", "write"], require_ready=True, label="bad"))

    # 22. Negative-offset analyst overlay missing in before_types or C-like pseudocode
    bef_neg = {"layouts": [{"base_register": "rdi", "fields": [{"offset": -8}]}]}
    aft_neg = {"layouts": bef_neg["layouts"], "analyst_decisions": [{"target": "field:rdi:-0x8", "spec": "int32_t refcount"}]}
    check("seeded_analyst_neg_overlay_missing_in_clike",
          grade_analyst_decisions(bef_neg, aft_neg, {"analyst_decisions": []}, expected_targets={"field:rdi:-0x8"}, expected_neg_offset=-8, after_clike="rdi->refcount = 1;", after_undo_clike="*(rdi - 8) = 1;", expected_field_name="refcount", label="ok"),
          grade_analyst_decisions({"layouts": [{"base_register": "rdi", "fields": [{"offset": 0}]}]}, aft_neg, {"analyst_decisions": []}, expected_targets={"field:rdi:-0x8"}, expected_neg_offset=-8, after_clike="*(rdi - 8) = 1;", after_undo_clike="rdi->refcount = 1;", expected_field_name="refcount", label="bad"))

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

def query_explain_and_types(cli: Path, path: Path, va: int) -> tuple[dict[str, Any] | None, dict[str, Any] | None, list[str]]:
    errs: list[str] = []
    re_ = run_cmd(cli, [str(path), "explain", "--start", hex(va), "--json"])
    doc, e1 = _load_json(re_, f"explain {path.name}@{hex(va)}")
    if e1:
        errs.append(e1)
    rt = run_cmd(cli, [str(path), "types", "--start", hex(va), "--json"])
    ty, e2 = _load_json(rt, f"types {path.name}@{hex(va)}")
    if e2:
        errs.append(e2)
    return doc, ty, errs


# ---------------------------------------------------------------------------
# Control groups 1..10
# ---------------------------------------------------------------------------

def eval_group1(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["ro_string_literal_provenance"]
    errors: list[str] = []
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            doc, ty, qerrs = query_explain_and_types(cli, p, info["va"])
            errors += qerrs
            rpc = run_cmd(cli, [str(p), "pseudocode", "--start", hex(info["va"]), "--c-like"])
            clike_text = rpc["stdout"] if rpc["ok"] else ""
            if not rpc["ok"]:
                errors.append(f"{key}:{name}: pseudocode --c-like failed (rc={rpc['rc']})")
            if doc is not None and ty is not None:
                errors += grade_ro_string(
                    doc, ty,
                    expected_va=info["target_va"],
                    expected_value=info["expected_string"],
                    expected_byte_len=info["byte_len"],
                    clike_text=clike_text,
                    require_ready=True,
                    label=f"{key}:{name}",
                )
    return _summary(not errors, errors)


def eval_group2(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["integer_lookalikes_and_negatives"]
    errors: list[str] = []
    pe = fdir / s["elf_file"]
    for name, info in s["elf_functions"].items():
        doc, ty, qerrs = query_explain_and_types(cli, pe, info["va"])
        errors += qerrs
        if doc is not None and ty is not None:
            forb = info.get("lookalike_va", info.get("target_va"))
            errors += grade_no_ro_string(doc, ty, forbidden_va=forb, label=name, reason="negative_control")
    pp = fdir / s["pe_file"]
    pinfo = s["pe_functions"]["pe_writable_and_unterminated"]
    doc, ty, qerrs = query_explain_and_types(cli, pp, pinfo["va"])
    errors += qerrs
    if doc is not None and ty is not None:
        errors += grade_no_ro_string(doc, ty, forbidden_va=pinfo["writable_va"], label="pe_writable", reason="writable_.data")
        errors += grade_no_ro_string(doc, ty, forbidden_va=pinfo["unterminated_va"], label="pe_unterminated", reason="unterminated_.rdata")
    return _summary(not errors, errors)


def eval_group3(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["global_loads_and_stores"]
    errors: list[str] = []
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            doc, ty, qerrs = query_explain_and_types(cli, p, info["va"])
            errors += qerrs
            if doc is None or ty is None:
                continue
            if name == "neg_elf_write_to_rodata":
                errors += grade_ro_write_partial(doc, label=name)
            else:
                errors += grade_global(
                    doc, ty,
                    expected_va=info["target_va"],
                    expected_backing=info["backing"],
                    expected_read_only=info["read_only"],
                    expected_bits=info["bits"],
                    expected_actions=info.get("expected_actions"),
                    require_ready=(info.get("expected_flow") == "Ready"),
                    label=f"{key}:{name}",
                )
    return _summary(not errors, errors)


def eval_group4(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["negative_field_offsets"]
    errors: list[str] = []
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            _, ty, qerrs = query_explain_and_types(cli, p, info["va"])
            errors += qerrs
            if ty is not None:
                errors += grade_neg_fields(
                    ty,
                    base_register=info["base_register"],
                    expected_offsets=info["expected_offsets"],
                    expected_conflict=info.get("expected_conflict"),
                    label=f"{key}:{name}",
                )
    return _summary(not errors, errors)


def eval_group5(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["imported_api_signatures"]
    errors: list[str] = []
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            _, ty, qerrs = query_explain_and_types(cli, p, info["va"])
            errors += qerrs
            if ty is not None:
                errors += grade_imported_signature(
                    ty,
                    import_name=info["import_name"],
                    expect_conflict=bool(info.get("expect_conflict")),
                    must_not_exist=bool(info.get("must_not_emit_signature")),
                    observed_int=info.get("observed_int"),
                    label=f"{key}:{name}",
                )
    return _summary(not errors, errors)


def eval_group6(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["summary_propagation_multicall"]
    errors: list[str] = []
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            _, ty, qerrs = query_explain_and_types(cli, p, info["va"])
            errors += qerrs
            if ty is None:
                continue
            if "forbidden_propagated_offset" in info:
                errors += grade_unverified_barrier_no_leak(
                    ty,
                    base_register=info["base_register"],
                    forbidden_offset=info["forbidden_propagated_offset"],
                    label=f"{key}:{name}",
                )
            else:
                errors += grade_summary_propagation(
                    ty,
                    base_register=info["base_register"],
                    expected_fields=info["expected_fields"],
                    max_iterations=info["max_iterations"],
                    label=f"{key}:{name}",
                )
    return _summary(not errors, errors)


def eval_group7(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    s = ref["groups"]["analyst_decisions_and_persistence"]
    src = fdir / s["fixture_file"]
    va_hex = hex(s["va"])
    proj = tmp / "g7_analyst.revium"
    errors: list[str] = []

    r_imp = run_cmd(cli, [str(src), "import", str(proj)])
    snap = parse_snapshot_id(r_imp["stdout"])
    if not r_imp["ok"] or not snap:
        return _summary(False, ["g7: import failed"])

    r_b = run_cmd(cli, [str(proj), "inspect", "types", "--start", va_hex, "--json"])
    before, eb = _load_json(r_b, "g7 types before")
    if eb:
        return _summary(False, [eb])

    r_e1 = run_cmd(cli, [str(proj), "edit", snap, "0", va_hex, "set-type", s["field_target"], s["field_spec"]])
    rev1 = parse_edit_revision(r_e1["stdout"])
    if not r_e1["ok"] or rev1 is None:
        errors.append(f"g7: set-type field failed: {r_e1['stderr'].strip()[:160]}")
        return _summary(False, errors)

    r_e2 = run_cmd(cli, [str(proj), "edit", snap, str(rev1), va_hex, "set-type", s["param_target"], s["param_spec"]])
    rev2 = parse_edit_revision(r_e2["stdout"])
    if not r_e2["ok"] or rev2 is None:
        errors.append(f"g7: set-type param failed: {r_e2['stderr'].strip()[:160]}")
        return _summary(False, errors)

    r_a = run_cmd(cli, [str(proj), "inspect", "types", "--start", va_hex, "--json"])
    after, ea = _load_json(r_a, "g7 types after")
    if ea:
        errors.append(ea)
    r_pc_after = run_cmd(cli, [str(proj), "inspect", "pseudocode", "--start", va_hex, "--c-like"])
    after_clike = r_pc_after["stdout"] if r_pc_after["ok"] else ""
    if not r_pc_after["ok"]:
        errors.append(f"g7: inspect pseudocode --c-like after set-type failed (rc={r_pc_after['rc']})")

    r_u1 = run_cmd(cli, [str(proj), "edit", snap, str(rev2), va_hex, "undo"])
    rev3 = parse_edit_revision(r_u1["stdout"]) if r_u1["ok"] else None
    r_u2 = run_cmd(cli, [str(proj), "edit", snap, str(rev3), va_hex, "undo"]) if rev3 is not None else {"ok": False}
    if not r_u2.get("ok"):
        errors.append("g7: undo failed")

    r_au = run_cmd(cli, [str(proj), "inspect", "types", "--start", va_hex, "--json"])
    after_undo, eau = _load_json(r_au, "g7 types after undo")
    if eau:
        errors.append(eau)
    r_pc_undo = run_cmd(cli, [str(proj), "inspect", "pseudocode", "--start", va_hex, "--c-like"])
    after_undo_clike = r_pc_undo["stdout"] if r_pc_undo["ok"] else ""
    if not r_pc_undo["ok"]:
        errors.append(f"g7: inspect pseudocode --c-like after undo failed (rc={r_pc_undo['rc']})")

    if before is not None and after is not None and after_undo is not None:
        errors += grade_analyst_decisions(
            before, after, after_undo,
            expected_targets={s["field_target"], s["param_target"]},
            expected_neg_offset=-8,
            after_clike=after_clike,
            after_undo_clike=after_undo_clike,
            expected_field_name=s.get("field_name", "refcount"),
            label="g7",
        )
    return _summary(not errors, errors)


def _mcp_exchange(
    cli: Path,
    view_path: Path,
    grant: str,
    snap: str,
    *,
    mode: str,
) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    out: dict[str, Any] = {}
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
            "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "revium-r4188-scorer", "version": "1.0"}},
        })
        if "result" not in recv():
            return ["mcp: initialize failed"], out
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})

        send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "describe_view", "arguments": {}}})
        desc = recv().get("result", {}).get("structuredContent", {})
        view_id = desc.get("view")
        if desc.get("snapshot") != snap or not view_id:
            errors.append("mcp: describe_view snapshot/view mismatch")

        if mode == "types":
            send({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "list_entities", "arguments": {"view": view_id, "snapshot": snap, "limit": 100}},
            })
            resp = recv().get("result", {})
            recs = (resp.get("structuredContent") or {}).get("records") or []
            out["records"] = recs
            # Verify get_evidence works on one of the type records
            target = next((r for r in recs if r.get("kind") == "type_field"), recs[0] if recs else None)
            if target and target.get("id"):
                send({
                    "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "get_evidence", "arguments": {"view": view_id, "snapshot": snap, "fact": target["id"]}},
                })
                ev = recv().get("result", {})
                if ev.get("isError"):
                    errors.append(f"mcp: get_evidence({target['id']}) returned error")
        elif mode == "pseudocode":
            send({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "get_listing", "arguments": {"view": view_id, "snapshot": snap, "representation": "pseudocode", "limit": 100}},
            })
            resp = recv().get("result", {})
            out["records"] = (resp.get("structuredContent") or {}).get("records") or []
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
    return errors, out


def _prepare_and_preview(cli: Path, proj: Path, view_path: Path, args: list[str]) -> tuple[str | None, str | None]:
    r_prep = run_cmd(cli, [str(proj), "prepare", str(view_path), *args])
    if not r_prep["ok"]:
        return None, f"mcp: prepare failed: {r_prep['stderr'].strip()[:200]}"
    r_prev = run_cmd(cli, [str(view_path), "preview"])
    m = re.search(r"SHA-256\s+([0-9a-f]{64})", r_prev["stdout"])
    if not r_prev["ok"] or not m:
        return None, "mcp: preview failed or missing SHA-256 grant"
    return m.group(1), None


def eval_group8(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path, *, allow_no_extensions: bool) -> dict[str, Any]:
    s = ref["groups"]["cli_view_mcp_parity"]
    src = fdir / s["file"]
    errors: list[str] = []

    r_help = run_cmd(cli, [str(src), "--help"])
    has_ext = ("prepare" in r_help["stdout"]) and ("mcp" in r_help["stdout"])
    if not has_ext:
        if not allow_no_extensions:
            errors.append("mcp: binary built without --features extensions (pass --allow-no-extensions to skip)")
        return _summary(not errors, errors, mcp_mode="extensions_disabled")

    proj = tmp / "g8_mcp.revium"
    r_imp = run_cmd(cli, [str(src), "import", str(proj)])
    snap = parse_snapshot_id(r_imp["stdout"])
    if not r_imp["ok"] or not snap:
        return _summary(False, ["g8: import failed"])

    # 1. prepare --types + live stdio MCP
    types_view = tmp / "g8_types_view.json"
    grant_t, err_t = _prepare_and_preview(cli, proj, types_view, ["--start", hex(s["types_va"]), "--types"])
    if err_t or not grant_t:
        errors.append(err_t or "g8: missing types grant")
    else:
        me, out_t = _mcp_exchange(cli, types_view, grant_t, snap, mode="types")
        errors += me
        errors += grade_mcp_types_records(out_t.get("records") or [], expected_kinds=s["expected_record_kinds"], label="g8_types")

    # 2. prepare --c-like + CLI <-> MCP pseudocode parity
    r_pc = run_cmd(cli, [str(src), "pseudocode", "--start", hex(s["ready_va"]), "--c-like"])
    pc_view = tmp / "g8_pc_view.json"
    grant_p, err_p = _prepare_and_preview(cli, proj, pc_view, ["--start", hex(s["ready_va"]), "--c-like"])
    if err_p or not grant_p:
        errors.append(err_p or "g8: missing pseudocode grant")
    else:
        me, out_p = _mcp_exchange(cli, pc_view, grant_p, snap, mode="pseudocode")
        errors += me
        mcp_lines = [str(r.get("text", "")).strip() for r in (out_p.get("records") or []) if isinstance(r, dict) and str(r.get("text", "")).strip()]
        if r_pc["ok"]:
            errors += grade_mcp_pseudocode_parity(parse_linked_rows(r_pc["stdout"]), mcp_lines)
        else:
            errors.append(f"g8: CLI --c-like failed (rc={r_pc['rc']})")

    return _summary(not errors, errors, mcp_mode="live_stdio")


def eval_group9(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    s = ref["groups"]["tamper_cache_and_versioning"]
    src = fdir / s["fixture_file"]
    va_hex = hex(s["va"])
    errors: list[str] = []
    metrics: dict[str, Any] = {}

    proj = tmp / "g9_cache.revium"
    r_imp = run_cmd(cli, [str(src), "import", str(proj)])
    snap = parse_snapshot_id(r_imp["stdout"])
    if not r_imp["ok"] or not snap:
        return _summary(False, ["g9: import failed"])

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

    # Verify raw fixture bytes match every data_refs[].span
    doc, ed = _load_json(r_cold, "g9 explain")
    if ed:
        errors.append(ed)
    elif doc is not None:
        errors += grade_data_ref_spans(doc, src.read_bytes(), label="g9_ro_string_spans")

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


def eval_group10(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["multi_function_isolation"]
    errors: list[str] = []

    for prefix, fname, fn_key, ro_key in [
        ("elf", s["elf_file"], "elf_functions", "elf_ro_string_va"),
        ("pe", s["pe_file"], "pe_functions", "pe_ro_string_va"),
    ]:
        p = fdir / fname
        ro_va = s[ro_key]
        for fn_name, info in s[fn_key].items():
            doc, ty, qerrs = query_explain_and_types(cli, p, info["va"])
            errors += qerrs
            if doc is None or ty is None:
                continue
            if "integer_lookalike" in fn_name or "neg_field" in fn_name or "rw_global" in fn_name:
                errors += grade_isolation_no_leak(ty, forbidden_string_vas={ro_va}, label=f"{prefix}:{fn_name}")
            if "ro_string" in fn_name:
                expected_val = "iso-ok" if prefix == "elf" else "pe-iso"
                errors += grade_ro_string(
                    doc, ty,
                    expected_va=ro_va,
                    expected_value=expected_val,
                    expected_byte_len=len(expected_val),
                    label=f"{prefix}:{fn_name}",
                )
            # Verify pseudocode origins for Ready functions
            if flow_status(doc) == "Ready":
                known = line_vas(doc.get("graph", {}))
                for node in (doc.get("flow", {}).get("Ready") or {}).get("nodes") or []:
                    for a in node.get("body") or []:
                        src_span = a.get("source") if isinstance(a, dict) else None
                        if not isinstance(src_span, dict) or src_span.get("va") not in known:
                            errors.append(f"{prefix}:{fn_name}: invalid instruction origin {src_span!r}")
    return _summary(not errors, errors)


def ensure_fixtures(fixtures_dir: Path, ref_path: Path) -> dict[str, Any]:
    sentinel = fixtures_dir / "g1_ro_strings.elf"
    if not ref_path.exists() or not sentinel.exists():
        fx = SCRIPT_DIR / "fixtures.py"
        cmd = [sys.executable, str(fx), "--out-dir", str(fixtures_dir)]
        if not ref_path.exists():
            cmd += ["--write-reference", "--reference", str(ref_path)]
        subprocess.run(cmd, check=True)
    return json.loads(ref_path.read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind scorer for R4.18.8.")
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

    with tempfile.TemporaryDirectory(prefix="revium-r4188-") as tmp_str:
        tmp = Path(tmp_str)
        groups = {
            "ro_string_literal_provenance": eval_group1(cli, args.fixtures_dir, ref),
            "integer_lookalikes_and_negatives": eval_group2(cli, args.fixtures_dir, ref),
            "global_loads_and_stores": eval_group3(cli, args.fixtures_dir, ref),
            "negative_field_offsets": eval_group4(cli, args.fixtures_dir, ref),
            "imported_api_signatures": eval_group5(cli, args.fixtures_dir, ref),
            "summary_propagation_multicall": eval_group6(cli, args.fixtures_dir, ref),
            "analyst_decisions_and_persistence": eval_group7(cli, args.fixtures_dir, ref, tmp),
            "cli_view_mcp_parity": eval_group8(cli, args.fixtures_dir, ref, tmp, allow_no_extensions=args.allow_no_extensions),
            "tamper_cache_and_versioning": eval_group9(cli, args.fixtures_dir, ref, tmp),
            "multi_function_isolation": eval_group10(cli, args.fixtures_dir, ref),
        }

    passed = sum(1 for g in groups.values() if g.get("passed"))
    total = len(groups)
    result = {
        "suite": "r4.18.8",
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

    print(f"R4.18.8 score: {passed}/{total} groups passed")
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
