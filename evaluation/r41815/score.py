#!/usr/bin/env python3
"""Independent blind scorer for R4.18.15 — "Stack objects (Memory SSA pilot) & repeat agent pilot".

Pure Python 3 stdlib — zero external packages. Windows & Unix compatible.
Uses `gcc` (or `clang`) when present on PATH for real `-std=c99` syntax checking,
object compilation (`-c -Wall -Wextra`, 0 errors / 0 warnings), and linked runtime
truth-vector harnesses (`fn_uncompress_style`, `fn_disjoint_spill_and_outparam`,
and `fn_store_imm64_neg` sign-extension check).

Supports:
- `--self-test`: runs 40 deterministic negative-detector checks.
- `--revium <path>` (alias `--cli`) / `--out <path>` (alias `--output`):
  evaluates all 10 frozen blind control groups.
- `--allow-no-extensions`: records g10 live stdio MCP check as skipped cleanly
  on hosts built without `--features extensions`.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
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
DEFAULT_FIXTURES_DIR = Path("target/r41815-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

EXPECTED_ANALYSIS_VERSION = 23
EXPECTED_SCHEMA_VERSION = 5
EXPECTED_VIEW_SCHEMA = "revium.view/1"

VALID_ABIS = {"sysv_amd64", "win64"}
VALID_OBJECT_STATUS = {
    "local_promoted",
    "local_tracked",
    "escaped",
    "overlapping",
    "barrier_invalidated",
}
VALID_OBJECT_PROVENANCE = {
    "frame_local",
    "disjoint_below_escaped_object",
    "escaped_via_lea",
    "escaped_via_sp_copy",
    "partial_overlap",
    "unknown_index",
    "unknown_sp",
}
VALID_VERSION_KIND = {"live_in", "store", "rmw", "zero_fill", "phi", "clobber"}
VALID_USE_STATUS = {
    "resolved",
    "partial_overlap",
    "clobbered",
    "live_in_uninitialized",
    "unknown_index",
    "unknown_sp",
}
VALID_BARRIER_KIND = {
    "escape_lea",
    "escape_sp_copy",
    "unknown_index",
    "unknown_call",
    "indirect_store",
    "partial_overlap",
    "unknown_sp",
}

REQUIRED_SM_KEYS = (
    "root",
    "abi",
    "frame_balanced",
    "escaped_all",
    "escaped_min_offset",
    "truncated",
    "objects",
    "versions",
    "uses",
    "barriers",
)
REQUIRED_OBJ_KEYS = (
    "id",
    "start",
    "end",
    "width_bits",
    "status",
    "provenance",
    "def_sites",
    "read_sites",
    "escape_sites",
    "barrier_ids",
    "survives_barriers",
)
REQUIRED_VER_KEYS = (
    "id",
    "object_id",
    "block_va",
    "site",
    "kind",
    "width_bits",
    "prev_version",
    "incoming",
    "has_clobber_incoming",
    "barrier_id",
)
REQUIRED_USE_KEYS = (
    "site",
    "block_va",
    "object_id",
    "offset",
    "width_bits",
    "reaching_version",
    "status",
)
REQUIRED_BARRIER_KEYS = (
    "id",
    "site",
    "block_va",
    "kind",
    "detail",
    "invalidated_objects",
    "surviving_objects",
)
REQUIRED_STACK_SUMMARY_KEYS = ("objects", "escaped", "surviving", "barriers", "phis")

SNAPSHOT_RE = re.compile(r"Snapshot\s+([0-9a-f]{64})")
GRANT_RE = re.compile(r"SHA-256\s+([0-9a-f]{64})")
INSN_PARENT_RE = re.compile(r"^insn:(?:0x)?([0-9a-fA-F]+)$")
STACK_OBJ_PARENT_RE = re.compile(r"^stack_obj:")
STACK_OBJ_ID_RE = re.compile(r"^stack_obj_m[0-9a-fA-F]+(?:_\d+)?$")
C_SIG_RE = re.compile(
    r"^\s*(?:static\s+)?(?:const\s+)?(?:void|bool|float|double|uint\d+_t|int\d+_t|uintptr_t|intptr_t|size_t)\s*\*?\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*;?\s*$"
)


def detect_cc() -> str | None:
    for cand in ("gcc", "clang"):
        found = shutil.which(cand)
        if found:
            return found
    return None


def run_cmd(
    cli: Path,
    args: list[str],
    *,
    timeout: float = 45.0,
    env_extra: dict[str, str] | None = None,
) -> dict[str, Any]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    start = time.perf_counter()
    try:
        proc = subprocess.Popen(
            [str(cli), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
    except OSError as exc:
        return {
            "ok": False,
            "rc": -1,
            "stdout": "",
            "stderr": str(exc),
            "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
        }
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout, stderr = proc.communicate()
        return {
            "ok": False,
            "rc": -1,
            "stdout": stdout,
            "stderr": stderr or "timeout",
            "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
        }
    return {
        "ok": proc.returncode == 0,
        "rc": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
    }


def load_json_stdout(res: dict[str, Any], label: str) -> tuple[dict[str, Any] | None, str | None]:
    if not res["ok"]:
        return None, f"{label}: command failed (rc={res['rc']}): {str(res['stderr']).strip()[:220]}"
    try:
        doc = json.loads(res["stdout"])
    except json.JSONDecodeError as exc:
        return None, f"{label}: invalid JSON ({exc})"
    if not isinstance(doc, dict):
        return None, f"{label}: expected JSON object"
    return doc, None


def _summary(
    passed: bool,
    errors: list[str],
    metrics: dict[str, Any] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    out: dict[str, Any] = {"passed": bool(passed) and not errors, "errors": errors}
    if metrics is not None:
        out["metrics"] = metrics
    out.update(extra)
    return out


def _is_no_extensions_error(msg: str) -> bool:
    low = msg.lower()
    return any(
        tok in low
        for tok in ("extensions", "feature", "unrecognized subcommand", "not compiled", "not enabled", "closed stdout")
    )


def import_snapshot(cli: Path, bin_path: Path, proj: Path) -> tuple[str | None, str | None]:
    res = run_cmd(cli, [str(bin_path), "import", str(proj)])
    m = SNAPSHOT_RE.search(res["stdout"])
    if not res["ok"] or not m:
        return None, f"import failed (rc={res['rc']}): {res['stderr'].strip()[:200]}"
    return m.group(1), None


def inspect_sqlite_versions(proj: Path) -> dict[str, Any]:
    con = sqlite3.connect(f"{proj.resolve().as_uri()}?mode=ro", uri=True)
    try:
        user_version = con.execute("PRAGMA user_version").fetchone()[0]
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        versions: list[int] = []
        if "analysis_cache" in tables:
            cols = [r[1] for r in con.execute("PRAGMA table_info(analysis_cache)").fetchall()]
            if "analysis_version" in cols:
                versions = sorted({r[0] for r in con.execute("SELECT analysis_version FROM analysis_cache").fetchall()})
        return {"user_version": user_version, "analysis_versions": versions}
    finally:
        con.close()


# ---------------------------------------------------------------------------
# Pure Validators (shared between live evaluation and 40 --self-test checks)
# ---------------------------------------------------------------------------

def find_obj_at_offset(sm: dict[str, Any], offset: int) -> dict[str, Any] | None:
    objs = sm.get("objects") or []
    exact = [o for o in objs if isinstance(o, dict) and o.get("start") == offset]
    if exact:
        return exact[0]
    covering = [
        o for o in objs
        if isinstance(o, dict)
        and isinstance(o.get("start"), int)
        and isinstance(o.get("end"), int)
        and o["start"] <= offset < o["end"]
    ]
    return covering[0] if covering else None


def find_uses_at_site(sm: dict[str, Any], site: int) -> list[dict[str, Any]]:
    return [u for u in (sm.get("uses") or []) if isinstance(u, dict) and u.get("site") == site]


def validate_stack_memory_schema(
    sm: Any,
    *,
    expected_abi: str | None = None,
    label: str = "stack_memory",
) -> list[str]:
    if not isinstance(sm, dict):
        return [f"{label}: missing or non-object stack_memory"]
    errors: list[str] = []
    for k in REQUIRED_SM_KEYS:
        if k not in sm:
            errors.append(f"{label}: missing required key {k!r}")
    if sm.get("abi") not in VALID_ABIS:
        errors.append(f"{label}: invalid abi {sm.get('abi')!r}")
    elif expected_abi is not None and sm.get("abi") != expected_abi:
        errors.append(f"{label}: expected abi {expected_abi!r}, got {sm.get('abi')!r}")
    for bk in ("frame_balanced", "escaped_all", "truncated"):
        if bk in sm and not isinstance(sm[bk], bool):
            errors.append(f"{label}: {bk} must be bool, got {sm[bk]!r}")
    emo = sm.get("escaped_min_offset")
    if emo is not None and (not isinstance(emo, int) or emo >= 0):
        errors.append(f"{label}: escaped_min_offset must be null or < 0 int, got {emo!r}")

    objs = sm.get("objects")
    if not isinstance(objs, list):
        errors.append(f"{label}: objects must be list")
        objs = []
    obj_ids: set[str] = set()
    for i, obj in enumerate(objs):
        if not isinstance(obj, dict):
            errors.append(f"{label}: objects[{i}] must be object")
            continue
        for ok in REQUIRED_OBJ_KEYS:
            if ok not in obj:
                errors.append(f"{label}: objects[{i}] missing key {ok!r}")
        oid = obj.get("id")
        if not isinstance(oid, str) or not oid.startswith("stack_obj_"):
            errors.append(f"{label}: objects[{i}].id invalid: {oid!r}")
        else:
            if oid in obj_ids:
                errors.append(f"{label}: duplicate object id {oid!r}")
            obj_ids.add(oid)
        st, en = obj.get("start"), obj.get("end")
        if not isinstance(st, int) or st >= 0:
            errors.append(f"{label}: objects[{i}].start must be < 0 int, got {st!r}")
        if not isinstance(en, int) or en > 0:
            errors.append(f"{label}: objects[{i}].end must be <= 0 int, got {en!r}")
        if isinstance(st, int) and isinstance(en, int) and en <= st:
            errors.append(f"{label}: objects[{i}] invalid span [{st}, {en})")
        if not isinstance(obj.get("width_bits"), int) or obj["width_bits"] <= 0:
            errors.append(f"{label}: objects[{i}].width_bits invalid: {obj.get('width_bits')!r}")
        if obj.get("status") not in VALID_OBJECT_STATUS:
            errors.append(f"{label}: objects[{i}].status invalid: {obj.get('status')!r}")
        if obj.get("provenance") not in VALID_OBJECT_PROVENANCE:
            errors.append(f"{label}: objects[{i}].provenance invalid: {obj.get('provenance')!r}")
        if not isinstance(obj.get("survives_barriers"), bool):
            errors.append(f"{label}: objects[{i}].survives_barriers must be bool")

    vers = sm.get("versions")
    if not isinstance(vers, list):
        errors.append(f"{label}: versions must be list")
        vers = []
    for i, v in enumerate(vers):
        if not isinstance(v, dict):
            errors.append(f"{label}: versions[{i}] must be object")
            continue
        for vk in REQUIRED_VER_KEYS:
            if vk not in v:
                errors.append(f"{label}: versions[{i}] missing key {vk!r}")
        if v.get("kind") not in VALID_VERSION_KIND:
            errors.append(f"{label}: versions[{i}].kind invalid: {v.get('kind')!r}")
        if not isinstance(v.get("has_clobber_incoming"), bool):
            errors.append(f"{label}: versions[{i}].has_clobber_incoming must be bool")
        inc = v.get("incoming")
        if not isinstance(inc, list):
            errors.append(f"{label}: versions[{i}].incoming must be list")
        else:
            for j, item in enumerate(inc):
                if not isinstance(item, dict) or "pred_block" not in item or "version" not in item:
                    errors.append(f"{label}: versions[{i}].incoming[{j}] malformed: {item!r}")

    uses = sm.get("uses")
    if not isinstance(uses, list):
        errors.append(f"{label}: uses must be list")
        uses = []
    for i, u in enumerate(uses):
        if not isinstance(u, dict):
            errors.append(f"{label}: uses[{i}] must be object")
            continue
        for uk in REQUIRED_USE_KEYS:
            if uk not in u:
                errors.append(f"{label}: uses[{i}] missing key {uk!r}")
        if u.get("status") not in VALID_USE_STATUS:
            errors.append(f"{label}: uses[{i}].status invalid: {u.get('status')!r}")

    bars = sm.get("barriers")
    if not isinstance(bars, list):
        errors.append(f"{label}: barriers must be list")
        bars = []
    for i, b in enumerate(bars):
        if not isinstance(b, dict):
            errors.append(f"{label}: barriers[{i}] must be object")
            continue
        for bk in REQUIRED_BARRIER_KEYS:
            if bk not in b:
                errors.append(f"{label}: barriers[{i}] missing key {bk!r}")
        if b.get("kind") not in VALID_BARRIER_KIND:
            errors.append(f"{label}: barriers[{i}].kind invalid: {b.get('kind')!r}")
        if not isinstance(b.get("invalidated_objects"), list):
            errors.append(f"{label}: barriers[{i}].invalidated_objects must be list")
        if not isinstance(b.get("surviving_objects"), list):
            errors.append(f"{label}: barriers[{i}].surviving_objects must be list")
    return errors


def validate_object_survives(
    sm: dict[str, Any],
    offset: int,
    *,
    expected_provenance: str | None = None,
    read_site: int | None = None,
    label: str = "obj_survives",
) -> list[str]:
    obj = find_obj_at_offset(sm, offset)
    if obj is None:
        return [f"{label}: no stack object found at offset {offset} ({hex(offset)})"]
    errors: list[str] = []
    if obj.get("survives_barriers") is not True:
        errors.append(f"{label}: object {obj.get('id')} at {offset} expected survives_barriers=True, got {obj.get('survives_barriers')!r}")
    if obj.get("status") not in ("local_promoted", "local_tracked"):
        errors.append(f"{label}: surviving object {obj.get('id')} has unexpected status {obj.get('status')!r}")
    if expected_provenance is not None and obj.get("provenance") != expected_provenance:
        errors.append(f"{label}: object {obj.get('id')} provenance expected {expected_provenance!r}, got {obj.get('provenance')!r}")
    if read_site is not None:
        uses = find_uses_at_site(sm, read_site)
        if not uses:
            errors.append(f"{label}: missing use at read_site {hex(read_site)}")
        elif not any(u.get("status") == "resolved" for u in uses):
            errors.append(f"{label}: read at {hex(read_site)} expected status='resolved', got {[u.get('status') for u in uses]!r}")
    return errors


def validate_object_invalidated(
    sm: dict[str, Any],
    offset: int,
    *,
    require_escaped_status: bool = False,
    expected_provenance: str | None = None,
    read_site: int | None = None,
    label: str = "obj_invalidated",
) -> list[str]:
    obj = find_obj_at_offset(sm, offset)
    if obj is None:
        return [f"{label}: no stack object found at offset {offset} ({hex(offset)})"]
    errors: list[str] = []
    if obj.get("survives_barriers") is True:
        errors.append(f"{label}: object {obj.get('id')} at {offset} falsely survived barriers!")
    if require_escaped_status:
        if obj.get("status") != "escaped":
            errors.append(f"{label}: object {obj.get('id')} expected status='escaped', got {obj.get('status')!r}")
    elif obj.get("status") in ("local_promoted", "local_tracked"):
        errors.append(f"{label}: invalidated object {obj.get('id')} falsely has status {obj.get('status')!r}")
    if expected_provenance is not None and obj.get("provenance") != expected_provenance:
        errors.append(f"{label}: object {obj.get('id')} provenance expected {expected_provenance!r}, got {obj.get('provenance')!r}")
    if read_site is not None:
        uses = find_uses_at_site(sm, read_site)
        if not uses:
            errors.append(f"{label}: missing use at read_site {hex(read_site)}")
        elif any(u.get("status") == "resolved" for u in uses):
            errors.append(f"{label}: post-barrier read at {hex(read_site)} illegally resolved (stale value forwarding!): {uses!r}")
    return errors


def validate_barrier_present(
    sm: dict[str, Any],
    kind: str,
    *,
    site: int | None = None,
    must_invalidate: str | None = None,
    must_survive: str | None = None,
    label: str = "barrier",
) -> list[str]:
    bars = [b for b in (sm.get("barriers") or []) if isinstance(b, dict) and b.get("kind") == kind]
    if site is not None:
        bars = [b for b in bars if b.get("site") == site]
    if not bars:
        return [f"{label}: missing barrier of kind {kind!r}" + (f" at {hex(site)}" if site is not None else "")]
    errors: list[str] = []
    if must_invalidate is not None:
        if not any(must_invalidate in (b.get("invalidated_objects") or []) for b in bars):
            errors.append(f"{label}: barrier {kind!r} did not invalidate {must_invalidate!r}")
    if must_survive is not None:
        if not any(must_survive in (b.get("surviving_objects") or []) for b in bars):
            errors.append(f"{label}: barrier {kind!r} did not preserve {must_survive!r} in surviving_objects")
    return errors


def validate_partial_overlap(
    sm: dict[str, Any],
    read_sites: list[int],
    *,
    label: str = "partial_overlap",
) -> list[str]:
    errors = validate_barrier_present(sm, "partial_overlap", label=label)
    for rs in read_sites:
        uses = find_uses_at_site(sm, rs)
        if not uses:
            errors.append(f"{label}: missing use at partial-overlap read site {hex(rs)}")
            continue
        for u in uses:
            if u.get("status") == "resolved":
                errors.append(f"{label}: partial-overlap read at {hex(rs)} illegally marked 'resolved'!")
            elif u.get("status") != "partial_overlap":
                errors.append(f"{label}: read at {hex(rs)} expected status='partial_overlap', got {u.get('status')!r}")
    return errors


def validate_phi_node(
    sm: dict[str, Any],
    *,
    expect_clobber_incoming: bool,
    block_va: int | None = None,
    label: str = "phi",
) -> list[str]:
    phis = [v for v in (sm.get("versions") or []) if isinstance(v, dict) and v.get("kind") == "phi"]
    if block_va is not None:
        phis = [v for v in phis if v.get("block_va") == block_va]
    if not phis:
        return [f"{label}: missing MemoryPhi version" + (f" at block {hex(block_va)}" if block_va is not None else "")]
    if expect_clobber_incoming:
        if not any(v.get("has_clobber_incoming") is True for v in phis):
            return [f"{label}: expected phi with has_clobber_incoming=True, got {[v.get('has_clobber_incoming') for v in phis]!r}"]
    else:
        if any(v.get("has_clobber_incoming") is True for v in phis):
            return [f"{label}: clean phi illegally marked has_clobber_incoming=True"]
    return []


def validate_full_invalidation(
    sm: dict[str, Any],
    barrier_kind: str,
    *,
    require_escaped_all: bool = False,
    require_unbalanced: bool = False,
    label: str = "full_invalidation",
) -> list[str]:
    errors = validate_barrier_present(sm, barrier_kind, label=label)
    if require_escaped_all and sm.get("escaped_all") is not True:
        errors.append(f"{label}: expected escaped_all=True, got {sm.get('escaped_all')!r}")
    if require_unbalanced and sm.get("frame_balanced") is not False:
        errors.append(f"{label}: expected frame_balanced=False, got {sm.get('frame_balanced')!r}")
    for b in (sm.get("barriers") or []):
        if isinstance(b, dict) and b.get("kind") == barrier_kind:
            if b.get("surviving_objects"):
                errors.append(f"{label}: barrier {barrier_kind!r} illegally left surviving_objects={b.get('surviving_objects')!r}")
    for obj in (sm.get("objects") or []):
        if isinstance(obj, dict) and obj.get("survives_barriers") is True:
            errors.append(f"{label}: object {obj.get('id')} illegally survived {barrier_kind!r}!")
    return errors


def validate_c_valid_r41815_envelope(
    doc: dict[str, Any],
    *,
    expected_version: int = EXPECTED_ANALYSIS_VERSION,
    require_stack_reconstruction: bool = False,
    label: str = "c_valid",
) -> list[str]:
    errors: list[str] = []
    if doc.get("analysis_version") != expected_version:
        errors.append(f"{label}: analysis_version expected {expected_version}, got {doc.get('analysis_version')!r}")
    if doc.get("status") != "ready":
        errors.append(f"{label}: expected status='ready', got {doc.get('status')!r}")
    if "stack_objects" not in doc or not isinstance(doc.get("stack_objects"), list):
        errors.append(f"{label}: missing or non-list additive field 'stack_objects'")
    if "memory_barriers" not in doc or not isinstance(doc.get("memory_barriers"), list):
        errors.append(f"{label}: missing or non-list additive field 'memory_barriers'")
    if require_stack_reconstruction:
        if doc.get("is_reconstruction") is not True:
            errors.append(f"{label}: expected is_reconstruction=True for escaped/barrier stack function")
        assumptions = doc.get("assumptions")
        if not isinstance(assumptions, list) or not any(
            isinstance(a, str) and any(t in a.lower() for t in ("stack", "escape", "barrier", "clobber", "memory"))
            for a in assumptions
        ):
            errors.append(f"{label}: assumptions missing stack/escape/barrier disclosure: {assumptions!r}")
    return errors


def validate_partial_stack_text(text: str, *, label: str = "partial_text") -> list[str]:
    if "Stack objects:" not in text:
        return [f"{label}: --partial output missing 'Stack objects:' summary section"]
    return []


def validate_decompile_all_stack_summary(
    entry: dict[str, Any],
    expected_sm: dict[str, Any] | None = None,
    *,
    label: str = "decompile_all",
) -> list[str]:
    ss = entry.get("stack_summary")
    if not isinstance(ss, dict):
        return [f"{label}: decompile-all entry missing stack_summary object"]
    errors: list[str] = []
    for k in REQUIRED_STACK_SUMMARY_KEYS:
        if k not in ss or not isinstance(ss[k], int):
            errors.append(f"{label}: stack_summary.{k} missing or non-int: {ss.get(k)!r}")
    if expected_sm is not None and not errors:
        objs = expected_sm.get("objects") or []
        exp_objs = len(objs)
        exp_esc = sum(1 for o in objs if isinstance(o, dict) and o.get("status") == "escaped")
        exp_surv = sum(1 for o in objs if isinstance(o, dict) and o.get("survives_barriers") is True)
        exp_bar = len(expected_sm.get("barriers") or [])
        exp_phi = sum(1 for v in (expected_sm.get("versions") or []) if isinstance(v, dict) and v.get("kind") == "phi")
        for key, exp in (("objects", exp_objs), ("escaped", exp_esc), ("surviving", exp_surv), ("barriers", exp_bar), ("phis", exp_phi)):
            if ss[key] != exp:
                errors.append(f"{label}: stack_summary.{key} expected {exp}, got {ss[key]}")
    return errors


def validate_gcc_compile_result(
    rc: int,
    stderr: str,
    *,
    label: str = "gcc",
    forbid_warnings: bool = True,
) -> list[str]:
    errors: list[str] = []
    if rc != 0:
        errors.append(f"{label}: compiler failed (rc={rc}): {stderr.strip()[:260]}")
    if forbid_warnings and re.search(r"\bwarning:", stderr, re.IGNORECASE):
        errors.append(f"{label}: compiler emitted warning(s): {stderr.strip()[:260]}")
    return errors


def validate_view_r41815_records(
    view_doc: dict[str, Any],
    *,
    require_kinds: tuple[str, ...] = ("stack_object", "memory_ssa", "memory_barrier"),
    max_per_kind: int = 128,
    label: str = "view_records",
) -> list[str]:
    errors: list[str] = []
    if view_doc.get("schema") != EXPECTED_VIEW_SCHEMA:
        errors.append(f"{label}: schema expected {EXPECTED_VIEW_SCHEMA!r}, got {view_doc.get('schema')!r}")
    records = [r for r in (view_doc.get("records") or []) if isinstance(r, dict)]
    seen_ids: set[str] = set()
    by_kind: dict[str, list[dict[str, Any]]] = {}

    kind_spec = {
        "stack_object": ("stack_obj:", "obj="),
        "memory_ssa": ("mem_ssa:", "obj="),
        "memory_barrier": ("mem_barrier:", "kind="),
    }

    for idx, rec in enumerate(records):
        rid = str(rec.get("id", ""))
        kind = str(rec.get("kind", ""))
        by_kind.setdefault(kind, []).append(rec)
        if kind in kind_spec:
            id_pref, txt_pref = kind_spec[kind]
            if rec.get("producer") != "native":
                errors.append(f"{label}: {kind}[{idx}].producer expected 'native', got {rec.get('producer')!r}")
            if not rid.startswith(id_pref):
                errors.append(f"{label}: {kind}[{idx}].id {rid!r} must start with {id_pref!r}")
            txt = rec.get("text")
            if not isinstance(txt, str) or not txt.startswith(txt_pref):
                errors.append(f"{label}: {kind}[{idx}].text {txt!r} must start with {txt_pref!r}")
            parents = rec.get("parents")
            if not isinstance(parents, list) or not parents:
                errors.append(f"{label}: {kind}[{idx}] missing non-empty parents list")
            else:
                for p in parents:
                    if not isinstance(p, str):
                        errors.append(f"{label}: {kind}[{idx}] non-string parent {p!r}")
                        continue
                    if not (INSN_PARENT_RE.match(p) or STACK_OBJ_PARENT_RE.match(p)):
                        errors.append(f"{label}: {kind}[{idx}] invalid parent {p!r}")
                    elif p not in seen_ids:
                        errors.append(f"{label}: {kind}[{idx}] parent {p!r} not emitted before child {rid!r}")
        if rid:
            seen_ids.add(rid)

    for rk in require_kinds:
        matching = by_kind.get(rk) or []
        if not matching:
            errors.append(f"{label}: missing required view record kind {rk!r}")
        elif len(matching) > max_per_kind:
            errors.append(f"{label}: view kind {rk!r} exceeded cap {max_per_kind} (got {len(matching)})")
    return errors


def validate_cache_recovery(
    ver_after: dict[str, Any],
    show_stdout: str,
    *,
    note_text: str,
    rename_to: str,
    v22_last_used_before: list[int] | None = None,
    v22_last_used_after: list[int] | None = None,
    explain_matches_nocache: bool = True,
    label: str = "cache_recovery",
) -> list[str]:
    errors: list[str] = []
    if ver_after.get("user_version") != EXPECTED_SCHEMA_VERSION:
        errors.append(f"{label}: user_version expected {EXPECTED_SCHEMA_VERSION}, got {ver_after.get('user_version')!r}")
    vers = ver_after.get("analysis_versions") or []
    if EXPECTED_ANALYSIS_VERSION not in vers:
        errors.append(f"{label}: cache missing analysis_version {EXPECTED_ANALYSIS_VERSION}, got {vers!r}")
    if not explain_matches_nocache:
        errors.append(f"{label}: post-poison explain output did not match --no-cache (poisoned v22 row may have been reused!)")
    if v22_last_used_before is not None and v22_last_used_after is not None:
        if v22_last_used_after != v22_last_used_before:
            errors.append(f"{label}: poisoned v22 row last_used changed ({v22_last_used_before!r} -> {v22_last_used_after!r})!")
    if note_text not in show_stdout:
        errors.append(f"{label}: analyst note {note_text!r} lost after stale cache invalidation")
    if rename_to not in show_stdout:
        errors.append(f"{label}: rename edit {rename_to!r} lost after stale cache invalidation")
    return errors


def validate_overlay_non_collision(
    sm: dict[str, Any],
    show_stdout: str,
    *,
    rename_to: str,
    note_text: str,
    label: str = "overlay",
) -> list[str]:
    errors: list[str] = []
    if rename_to not in show_stdout:
        errors.append(f"{label}: overlay rename {rename_to!r} missing")
    if note_text not in show_stdout:
        errors.append(f"{label}: overlay note {note_text!r} missing")
    for obj in (sm.get("objects") or []):
        if isinstance(obj, dict) and obj.get("id") == rename_to:
            errors.append(f"{label}: stack object id collided with user overlay name {rename_to!r}")
    return errors


def validate_determinism(a: str, b: str, *, label: str = "determinism") -> list[str]:
    return [] if a == b else [f"{label}: non-deterministic output across repeated runs"]


# ---------------------------------------------------------------------------
# Compiler & Linked Runtime C99 Harness
# ---------------------------------------------------------------------------

def compile_c99_checks(cc: str, source: str, tmp: Path, tag: str) -> tuple[list[str], dict[str, bool]]:
    errors: list[str] = []
    stats = {"syntax_ok": False, "object_ok": False, "zero_warnings_ok": False}

    p_syn = subprocess.run(
        [cc, "-x", "c", "-std=c99", "-fsyntax-only", "-Wall", "-Wextra", "-"],
        input=source, text=True, capture_output=True, timeout=20,
    )
    syn_errs = validate_gcc_compile_result(p_syn.returncode, p_syn.stderr, label=f"{tag}.syntax")
    stats["syntax_ok"] = p_syn.returncode == 0
    errors.extend(syn_errs)
    if p_syn.returncode != 0:
        return errors, stats

    obj_path = tmp / f"{tag}.o"
    p_obj = subprocess.run(
        [cc, "-x", "c", "-std=c99", "-c", "-Wall", "-Wextra", "-", "-o", str(obj_path)],
        input=source, text=True, capture_output=True, timeout=20,
    )
    obj_errs = validate_gcc_compile_result(p_obj.returncode, p_obj.stderr, label=f"{tag}.obj")
    stats["object_ok"] = p_obj.returncode == 0 and obj_path.exists()
    stats["zero_warnings_ok"] = (
        not re.search(r"\bwarning:", p_syn.stderr, re.IGNORECASE)
        and not re.search(r"\bwarning:", p_obj.stderr, re.IGNORECASE)
    )
    errors.extend(obj_errs)
    return errors, stats


def _link_and_run_c(cc: str, harness_src: str, tmp: Path, tag: str) -> list[str]:
    exe = tmp / (f"{tag}.exe" if sys.platform == "win32" else tag)
    p = subprocess.run(
        [cc, "-x", "c", "-std=c99", "-O0", "-", "-o", str(exe)],
        input=harness_src, text=True, capture_output=True, timeout=20,
    )
    if p.returncode != 0:
        return [f"{tag}.link: failed: {p.stderr.strip()[:260]}"]
    r = subprocess.run([str(exe)], text=True, capture_output=True, timeout=10)
    if r.returncode != 0:
        return [f"{tag}.run: runtime check failed (rc={r.returncode}): {r.stderr.strip()[:220]}"]
    return []


C_TYPE_KEYWORDS = {
    "int", "long", "short", "char", "signed", "unsigned", "void",
    "float", "double", "const", "volatile", "struct", "union", "enum",
}


def _param_type_only(param: str) -> str:
    """Strip an optional trailing C parameter identifier, returning only the C type."""
    s = param.strip()
    m = re.match(r"^(.*?)(\s*\*\s*|\s+)([A-Za-z_][A-Za-z0-9_]*)$", s)
    if m and m.group(1).strip() and m.group(3) not in C_TYPE_KEYWORDS:
        sep = m.group(2).strip()
        return f"{m.group(1).strip()} {sep}".strip() if sep else m.group(1).strip()
    return s


def _stub_ext_decls(source: str, ext_body_fn: Any) -> str:
    stubs: list[str] = []
    for m in re.finditer(r"extern\s+([A-Za-z0-9_*\s]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\);", source):
        ret_ty = m.group(1).strip()
        fn_name = m.group(2).strip()
        plist = [_param_type_only(p) for p in m.group(3).split(",") if p.strip() and p.strip() != "void"]
        named_args = ", ".join(f"{t} p{i}" for i, t in enumerate(plist)) or "void"
        body = ext_body_fn(ret_ty, fn_name, plist)
        stubs.append(f"{ret_ty} {fn_name}({named_args}) {{ {body} }}")
    return "\n".join(stubs)


def run_uncompress_style_harness(cc: str, source: str, sig: str, tmp: Path, tag: str) -> list[str]:
    m = C_SIG_RE.match(sig.strip())
    if not m:
        return [f"{tag}: cannot parse signature {sig!r}"]
    fn_name = m.group(1)
    plist = [_param_type_only(p) for p in m.group(2).split(",") if p.strip() and p.strip() != "void"]
    call_args = ", ".join(f"({t})0x1234" for t in plist)

    def _body(ret_ty: str, _name: str, _ps: list[str]) -> str:
        assign = "g_called = 1;"
        if _ps:
            assign += " if (p0 != 0) g_ptr_nonzero = 1;"
        ret_stmt = "" if ret_ty == "void" else f" return ({ret_ty})42;"
        return assign + ret_stmt

    stubs = _stub_ext_decls(source, _body)
    harness = f"""
#include <stdint.h>
#include <stdio.h>
static int g_called = 0;
static int g_ptr_nonzero = 0;
{source}
{stubs}
int main(void) {{
    (void){fn_name}({call_args});
    if (!g_called) {{ fprintf(stderr, "ext callee not invoked\\n"); return 1; }}
    return 0;
}}
"""
    return _link_and_run_c(cc, harness, tmp, tag)


def run_disjoint_spill_harness(cc: str, source: str, sig: str, tmp: Path, tag: str) -> list[str]:
    m = C_SIG_RE.match(sig.strip())
    if not m:
        return [f"{tag}: cannot parse signature {sig!r}"]
    fn_name = m.group(1)
    plist = [_param_type_only(p) for p in m.group(2).split(",") if p.strip() and p.strip() != "void"]
    if not plist:
        return [f"{tag}: expected at least 1 parameter in {sig!r}"]

    def _body(ret_ty: str, _name: str, ps: list[str]) -> str:
        write_stmt = ""
        if ps:
            write_stmt = "if (p0 != 0) { *(uint64_t *)(uintptr_t)p0 = g_out_val; } "
        ret_stmt = "" if ret_ty == "void" else f"return ({ret_ty})0;"
        return write_stmt + ret_stmt

    stubs = _stub_ext_decls(source, _body)
    extra_zeros = "".join(f", ({t})0" for t in plist[1:])
    harness = f"""
#include <stdint.h>
#include <stdio.h>
static uint64_t g_out_val = 0;
{source}
{stubs}
int main(void) {{
    uint64_t spills[4] = {{ 0ull, 10ull, 0x12345678ull, 0xffffffff00000001ull }};
    uint64_t outs[4]   = {{ 99ull, 123ull, 0x0000000000000005ull, 0x55ull }};
    for (int i = 0; i < 4; ++i) {{
        g_out_val = outs[i];
        uint64_t got = (uint64_t){fn_name}(({plist[0]})spills[i]{extra_zeros});
        uint64_t exp = spills[i] + outs[i];
        if (got != exp) {{
            fprintf(stderr, "vec %d: got 0x%llx exp 0x%llx (spill=0x%llx out=0x%llx)\\n",
                    i, (unsigned long long)got, (unsigned long long)exp,
                    (unsigned long long)spills[i], (unsigned long long)outs[i]);
            return 1;
        }}
    }}
    return 0;
}}
"""
    return _link_and_run_c(cc, harness, tmp, tag)


def run_store_imm64_neg_harness(cc: str, source: str, sig: str, tmp: Path, tag: str) -> list[str]:
    m = C_SIG_RE.match(sig.strip())
    if not m:
        return [f"{tag}: cannot parse signature {sig!r}"]
    fn_name = m.group(1)
    plist = [_param_type_only(p) for p in m.group(2).split(",") if p.strip() and p.strip() != "void"]
    if not plist:
        return [f"{tag}: expected at least 1 parameter in {sig!r}"]
    extra_zeros = "".join(f", ({t})0" for t in plist[1:])
    harness = f"""
#include <stdint.h>
#include <stdio.h>
{source}
int main(void) {{
    uint64_t xs[4] = {{ 0ull, 5ull, 42ull, 0x100000000ull }};
    for (int i = 0; i < 4; ++i) {{
        uint64_t got = (uint64_t){fn_name}(({plist[0]})xs[i]{extra_zeros});
        uint64_t exp = xs[i] + UINT64_C(0xfffffffffffffffb);
        if (got != exp) {{
            fprintf(stderr, "vec %d: got 0x%016llx exp 0x%016llx (x=0x%llx)\\n",
                    i, (unsigned long long)got, (unsigned long long)exp,
                    (unsigned long long)xs[i]);
            return 1;
        }}
    }}
    return 0;
}}
"""
    return _link_and_run_c(cc, harness, tmp, tag)


# ---------------------------------------------------------------------------
# Live stdio MCP Client (strictly the 5 real MCP tools)
# ---------------------------------------------------------------------------

class McpClient:
    def __init__(self, cli: Path, view_path: Path, grant: str, ttl: int = 60) -> None:
        self.cli = cli
        self.view_path = view_path
        self.grant = grant
        self.ttl = ttl
        self.proc: subprocess.Popen[str] | None = None
        self._id = 0

    def __enter__(self) -> "McpClient":
        self.proc = subprocess.Popen(
            [str(self.cli), str(self.view_path), "mcp", "--grant", self.grant, "--ttl", str(self.ttl)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        init = self.request(
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "revium-r41815-scorer", "version": "1.0"},
            },
        )
        if "result" not in init:
            stderr = self.proc.stderr.read()[:240] if self.proc.stderr else ""
            raise RuntimeError(f"MCP initialize failed: {stderr or init}")
        self.notify("notifications/initialized")
        return self

    def __exit__(self, *_exc: Any) -> None:
        if self.proc is None:
            return
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        assert self.proc is not None and self.proc.stdin is not None
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        assert self.proc is not None and self.proc.stdin is not None and self.proc.stdout is not None
        self._id += 1
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params}) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError("MCP server closed stdout unexpectedly")
        return json.loads(line)

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self.request("tools/call", {"name": name, "arguments": arguments}).get("result", {})


# ---------------------------------------------------------------------------
# 10 Frozen Blind Control Groups
# ---------------------------------------------------------------------------

def _fetch_explain(cli: Path, bpath: Path, va_hex: str, label: str) -> tuple[dict[str, Any] | None, str | None]:
    res = run_cmd(cli, [str(bpath), "explain", "--start", va_hex, "--json"])
    return load_json_stdout(res, label)


def eval_g1_disjoint_escape_elf_pe(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    for tag, fname in (("elf", "g1_disjoint_escape.elf"), ("pe", "g1_disjoint_escape.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]

        # 1. fn_uncompress_style
        ui = fx["functions"]["fn_uncompress_style"]
        doc, err = _fetch_explain(cli, bpath, ui["va_hex"], f"g1.{tag}.uncompress")
        if err or doc is None:
            errors.append(err or f"g1.{tag}.uncompress missing")
        else:
            if "Ready" not in (doc.get("flow") or {}):
                errors.append(f"g1.{tag}.uncompress: expected Flow::Ready, got {doc.get('flow')!r}")
            sm = doc.get("stack_memory")
            se = validate_stack_memory_schema(sm, expected_abi=ui["abi"], label=f"g1.{tag}.uncompress")
            errors.extend(se)
            if not se and isinstance(sm, dict):
                if sm.get("frame_balanced") is not True:
                    errors.append(f"g1.{tag}.uncompress: expected frame_balanced=True")
                if sm.get("escaped_all") is not False:
                    errors.append(f"g1.{tag}.uncompress: expected escaped_all=False")
                errors.extend(validate_object_invalidated(
                    sm, ui["obj_escaped_start"],
                    require_escaped_status=True,
                    expected_provenance="escaped_via_lea",
                    label=f"g1.{tag}.uncompress.obj",
                ))
                obj = find_obj_at_offset(sm, ui["obj_escaped_start"])
                errors.extend(validate_barrier_present(
                    sm, "unknown_call",
                    must_invalidate=obj["id"] if obj else None,
                    label=f"g1.{tag}.uncompress.call_barrier",
                ))

        # 2. fn_disjoint_spill_and_outparam & 3. fn_disjoint_spill_rbp
        for fn_name in ("fn_disjoint_spill_and_outparam", "fn_disjoint_spill_rbp"):
            di = fx["functions"][fn_name]
            doc, err = _fetch_explain(cli, bpath, di["va_hex"], f"g1.{tag}.{fn_name}")
            if err or doc is None:
                errors.append(err or f"g1.{tag}.{fn_name} missing")
                continue
            sm = doc.get("stack_memory")
            se = validate_stack_memory_schema(sm, expected_abi=di["abi"], label=f"g1.{tag}.{fn_name}")
            errors.extend(se)
            if se or not isinstance(sm, dict):
                continue
            if sm.get("escaped_min_offset") != di["obj_high_start"]:
                errors.append(f"g1.{tag}.{fn_name}: escaped_min_offset expected {di['obj_high_start']}, got {sm.get('escaped_min_offset')!r}")
            errors.extend(validate_object_survives(
                sm, di["obj_low_start"],
                expected_provenance="disjoint_below_escaped_object",
                read_site=di["low_read_site"],
                label=f"g1.{tag}.{fn_name}.low",
            ))
            errors.extend(validate_object_invalidated(
                sm, di["obj_high_start"],
                require_escaped_status=True,
                expected_provenance="escaped_via_lea",
                read_site=di["high_read_site"],
                label=f"g1.{tag}.{fn_name}.high",
            ))
            ol = find_obj_at_offset(sm, di["obj_low_start"])
            oh = find_obj_at_offset(sm, di["obj_high_start"])
            errors.extend(validate_barrier_present(
                sm, "unknown_call",
                must_invalidate=oh["id"] if oh else None,
                must_survive=ol["id"] if ol else None,
                label=f"g1.{tag}.{fn_name}.barrier",
            ))

        # 4. fn_store_imm64_neg
        ni = fx["functions"]["fn_store_imm64_neg"]
        doc, err = _fetch_explain(cli, bpath, ni["va_hex"], f"g1.{tag}.imm64_neg")
        if err or doc is None:
            errors.append(err or f"g1.{tag}.imm64_neg missing")
        else:
            if "Ready" not in (doc.get("flow") or {}):
                errors.append(f"g1.{tag}.imm64_neg: expected Flow::Ready, got {doc.get('flow')!r}")
            sm = doc.get("stack_memory")
            se = validate_stack_memory_schema(sm, expected_abi=ni["abi"], label=f"g1.{tag}.imm64_neg")
            errors.extend(se)
            if not se and isinstance(sm, dict):
                errors.extend(validate_object_survives(
                    sm, ni["obj_start"],
                    read_site=ni["read_site"],
                    label=f"g1.{tag}.imm64_neg.obj",
                ))
    return _summary(not errors, errors)


def eval_g2_overlap_and_mixed_width(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    for tag, fname in (("elf", "g2_overlap_mixed.elf"), ("pe", "g2_overlap_mixed.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]

        pi = fx["functions"]["fn_partial_overlap_read"]
        doc, err = _fetch_explain(cli, bpath, pi["va_hex"], f"g2.{tag}.partial_overlap")
        if err or doc is None:
            errors.append(err or f"g2.{tag}.partial_overlap missing")
        else:
            sm = doc.get("stack_memory")
            se = validate_stack_memory_schema(sm, expected_abi=pi["abi"], label=f"g2.{tag}.partial_overlap")
            errors.extend(se)
            if not se and isinstance(sm, dict):
                errors.extend(validate_partial_overlap(
                    sm, [pi["read_lo_site"], pi["read_hi_site"]],
                    label=f"g2.{tag}.partial_overlap",
                ))

        ai = fx["functions"]["fn_adjacent_escaped_struct"]
        doc, err = _fetch_explain(cli, bpath, ai["va_hex"], f"g2.{tag}.adjacent")
        if err or doc is None:
            errors.append(err or f"g2.{tag}.adjacent missing")
        else:
            sm = doc.get("stack_memory")
            se = validate_stack_memory_schema(sm, expected_abi=ai["abi"], label=f"g2.{tag}.adjacent")
            errors.extend(se)
            if not se and isinstance(sm, dict):
                errors.extend(validate_object_survives(
                    sm, ai["obj_low_start"],
                    expected_provenance="disjoint_below_escaped_object",
                    read_site=ai["low_read_site"],
                    label=f"g2.{tag}.adjacent.low",
                ))
                errors.extend(validate_object_invalidated(
                    sm, ai["obj_val_start"],
                    require_escaped_status=True,
                    read_site=ai["val_read_site"],
                    label=f"g2.{tag}.adjacent.val",
                ))
                errors.extend(validate_object_invalidated(
                    sm, ai["obj_tag_start"],
                    require_escaped_status=True,
                    read_site=ai["tag_read_site"],
                    label=f"g2.{tag}.adjacent.tag",
                ))
    return _summary(not errors, errors)


def eval_g3_diamond_and_loop_memory_ssa(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    for tag, fname in (("elf", "g3_joins_and_loops.elf"), ("pe", "g3_joins_and_loops.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]

        # Diamond clean phi
        dci = fx["functions"]["fn_diamond_clean_phi"]
        doc, err = _fetch_explain(cli, bpath, dci["va_hex"], f"g3.{tag}.diamond_clean")
        if err or doc is None:
            errors.append(err or f"g3.{tag}.diamond_clean missing")
        else:
            sm = doc.get("stack_memory")
            se = validate_stack_memory_schema(sm, expected_abi=dci["abi"], label=f"g3.{tag}.diamond_clean")
            errors.extend(se)
            if not se and isinstance(sm, dict):
                errors.extend(validate_phi_node(sm, expect_clobber_incoming=False, label=f"g3.{tag}.diamond_clean.phi"))
                errors.extend(validate_object_survives(sm, dci["obj_start"], read_site=dci["read_site"], label=f"g3.{tag}.diamond_clean.read"))

        # Diamond dirty phi
        ddi = fx["functions"]["fn_diamond_dirty_phi"]
        doc, err = _fetch_explain(cli, bpath, ddi["va_hex"], f"g3.{tag}.diamond_dirty")
        if err or doc is None:
            errors.append(err or f"g3.{tag}.diamond_dirty missing")
        else:
            sm = doc.get("stack_memory")
            se = validate_stack_memory_schema(sm, expected_abi=ddi["abi"], label=f"g3.{tag}.diamond_dirty")
            errors.extend(se)
            if not se and isinstance(sm, dict):
                errors.extend(validate_phi_node(sm, expect_clobber_incoming=True, label=f"g3.{tag}.diamond_dirty.phi"))
                errors.extend(validate_object_invalidated(sm, ddi["obj_start"], read_site=ddi["read_site"], label=f"g3.{tag}.diamond_dirty.read"))

        # Loop disjoint & escaped
        ldi = fx["functions"]["fn_loop_disjoint_and_escaped"]
        doc, err = _fetch_explain(cli, bpath, ldi["va_hex"], f"g3.{tag}.loop_disjoint")
        if err or doc is None:
            errors.append(err or f"g3.{tag}.loop_disjoint missing")
        else:
            sm = doc.get("stack_memory")
            se = validate_stack_memory_schema(sm, expected_abi=ldi["abi"], label=f"g3.{tag}.loop_disjoint")
            errors.extend(se)
            if not se and isinstance(sm, dict):
                errors.extend(validate_object_survives(sm, ldi["obj_low_start"], read_site=ldi["low_read_site"], label=f"g3.{tag}.loop_disjoint.low"))
                errors.extend(validate_object_invalidated(sm, ldi["obj_high_start"], read_site=ldi["high_read_site"], label=f"g3.{tag}.loop_disjoint.high"))

        # Loop clean counter
        lci = fx["functions"]["fn_loop_clean_counter"]
        doc, err = _fetch_explain(cli, bpath, lci["va_hex"], f"g3.{tag}.loop_clean")
        if err or doc is None:
            errors.append(err or f"g3.{tag}.loop_clean missing")
        else:
            sm = doc.get("stack_memory")
            se = validate_stack_memory_schema(sm, expected_abi=lci["abi"], label=f"g3.{tag}.loop_clean")
            errors.extend(se)
            if not se and isinstance(sm, dict):
                errors.extend(validate_phi_node(sm, expect_clobber_incoming=False, label=f"g3.{tag}.loop_clean.phi"))
                errors.extend(validate_object_survives(sm, lci["obj_start"], read_site=lci["read_site"], label=f"g3.{tag}.loop_clean.read"))
    return _summary(not errors, errors)


def eval_g4_unknown_index_and_sp_copy_negatives(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    for tag, fname in (("elf", "g4_negatives.elf"), ("pe", "g4_negatives.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]

        ii = fx["functions"]["fn_indexed_stack_write"]
        doc, err = _fetch_explain(cli, bpath, ii["va_hex"], f"g4.{tag}.indexed")
        if err or doc is None:
            errors.append(err or f"g4.{tag}.indexed missing")
        else:
            sm = doc.get("stack_memory")
            se = validate_stack_memory_schema(sm, expected_abi=ii["abi"], label=f"g4.{tag}.indexed")
            errors.extend(se)
            if not se and isinstance(sm, dict):
                errors.extend(validate_full_invalidation(sm, "unknown_index", label=f"g4.{tag}.indexed"))

        si = fx["functions"]["fn_sp_copy_escape"]
        doc, err = _fetch_explain(cli, bpath, si["va_hex"], f"g4.{tag}.sp_copy")
        if err or doc is None:
            errors.append(err or f"g4.{tag}.sp_copy missing")
        else:
            sm = doc.get("stack_memory")
            se = validate_stack_memory_schema(sm, expected_abi=si["abi"], label=f"g4.{tag}.sp_copy")
            errors.extend(se)
            if not se and isinstance(sm, dict):
                errors.extend(validate_full_invalidation(sm, "escape_sp_copy", require_escaped_all=True, label=f"g4.{tag}.sp_copy"))

        di = fx["functions"]["fn_dynamic_sp_unbalanced"]
        doc, err = _fetch_explain(cli, bpath, di["va_hex"], f"g4.{tag}.dyn_sp")
        if err or doc is None:
            errors.append(err or f"g4.{tag}.dyn_sp missing")
        else:
            sm = doc.get("stack_memory")
            se = validate_stack_memory_schema(sm, expected_abi=di["abi"], label=f"g4.{tag}.dyn_sp")
            errors.extend(se)
            if not se and isinstance(sm, dict):
                errors.extend(validate_full_invalidation(sm, "unknown_sp", require_unbalanced=True, label=f"g4.{tag}.dyn_sp"))
    return _summary(not errors, errors)


def eval_g5_indirect_store_and_verified_call(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    for tag, fname in (("elf", "g5_indirect_and_pure.elf"), ("pe", "g5_indirect_and_pure.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]

        ni = fx["functions"]["fn_indirect_store_no_escape"]
        doc, err = _fetch_explain(cli, bpath, ni["va_hex"], f"g5.{tag}.ind_no_esc")
        if err or doc is None:
            errors.append(err or f"g5.{tag}.ind_no_esc missing")
        else:
            sm = doc.get("stack_memory")
            se = validate_stack_memory_schema(sm, expected_abi=ni["abi"], label=f"g5.{tag}.ind_no_esc")
            errors.extend(se)
            if not se and isinstance(sm, dict):
                errors.extend(validate_object_survives(sm, ni["obj_start"], read_site=ni["read_site"], label=f"g5.{tag}.ind_no_esc"))

        ai = fx["functions"]["fn_indirect_store_after_escape"]
        doc, err = _fetch_explain(cli, bpath, ai["va_hex"], f"g5.{tag}.ind_after_esc")
        if err or doc is None:
            errors.append(err or f"g5.{tag}.ind_after_esc missing")
        else:
            sm = doc.get("stack_memory")
            se = validate_stack_memory_schema(sm, expected_abi=ai["abi"], label=f"g5.{tag}.ind_after_esc")
            errors.extend(se)
            if not se and isinstance(sm, dict):
                errors.extend(validate_object_survives(sm, ai["obj_low_start"], read_site=ai["low_read_site"], label=f"g5.{tag}.ind_after_esc.low"))
                errors.extend(validate_object_invalidated(sm, ai["obj_high_start"], read_site=ai["high_read_site"], label=f"g5.{tag}.ind_after_esc.high"))
                oh = find_obj_at_offset(sm, ai["obj_high_start"])
                ol = find_obj_at_offset(sm, ai["obj_low_start"])
                errors.extend(validate_barrier_present(
                    sm, "indirect_store",
                    must_invalidate=oh["id"] if oh else None,
                    must_survive=ol["id"] if ol else None,
                    label=f"g5.{tag}.ind_after_esc.barrier",
                ))

        pi = fx["functions"]["fn_pure_verified_callee"]
        doc, err = _fetch_explain(cli, bpath, pi["va_hex"], f"g5.{tag}.pure_callee")
        if err or doc is None:
            errors.append(err or f"g5.{tag}.pure_callee missing")
        else:
            sm = doc.get("stack_memory")
            se = validate_stack_memory_schema(sm, expected_abi=pi["abi"], label=f"g5.{tag}.pure_callee")
            errors.extend(se)
            if not se and isinstance(sm, dict):
                errors.extend(validate_object_survives(sm, pi["obj_start"], read_site=pi["read_site"], label=f"g5.{tag}.pure_callee"))
    return _summary(not errors, errors)


def eval_g6_c99_compilation_and_linked_truth(cli: Path, fdir: Path, ref: dict[str, Any], cc: str | None, tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {"compiler": Path(cc).name if cc else "skipped_no_cc"}
    if not cc:
        return _summary(False, ["g6: no C99 compiler (gcc/clang) found on PATH"], metrics)

    g1e = ref["fixtures"]["g1_disjoint_escape.elf"]
    g1p = ref["fixtures"]["g1_disjoint_escape.pe"]
    g5e = ref["fixtures"]["g5_indirect_and_pure.elf"]

    targets = [
        ("elf_uncompress", fdir / g1e["file"], g1e["functions"]["fn_uncompress_style"], True, "uncompress"),
        ("elf_disjoint", fdir / g1e["file"], g1e["functions"]["fn_disjoint_spill_and_outparam"], True, "disjoint"),
        ("elf_imm64_neg", fdir / g1e["file"], g1e["functions"]["fn_store_imm64_neg"], False, "imm64_neg"),
        ("pe_uncompress", fdir / g1p["file"], g1p["functions"]["fn_uncompress_style"], True, "uncompress"),
        ("pe_imm64_neg", fdir / g1p["file"], g1p["functions"]["fn_store_imm64_neg"], False, "imm64_neg"),
        ("elf_pure_callee", fdir / g5e["file"], g5e["functions"]["fn_pure_verified_callee"], False, None),
    ]

    for tag, bpath, info, req_recon, harness in targets:
        rc = run_cmd(cli, [str(bpath), "pseudocode", "--start", info["va_hex"], "--c-valid", "--json"])
        doc, err = load_json_stdout(rc, f"g6.{tag}")
        if err or doc is None:
            errors.append(err or f"g6.{tag} missing")
            continue
        errors.extend(validate_c_valid_r41815_envelope(doc, require_stack_reconstruction=req_recon, label=f"g6.{tag}"))
        src, sig = doc.get("source"), doc.get("signature")
        if not isinstance(src, str) or not isinstance(sig, str):
            errors.append(f"g6.{tag}: missing source/signature")
            continue
        ce, cs = compile_c99_checks(cc, src, tmp, f"g6_{tag}")
        errors.extend(ce)
        metrics[f"{tag}_cc"] = cs
        if not ce and harness == "uncompress":
            errors.extend(run_uncompress_style_harness(cc, src, sig, tmp, f"g6_run_{tag}"))
        elif not ce and harness == "disjoint":
            errors.extend(run_disjoint_spill_harness(cc, src, sig, tmp, f"g6_run_{tag}"))
        elif not ce and harness == "imm64_neg":
            errors.extend(run_store_imm64_neg_harness(cc, src, sig, tmp, f"g6_run_{tag}"))

    return _summary(not errors, errors, metrics)


def eval_g7_real_world_lua_minigzip(cli: Path, ref: dict[str, Any], cc: str | None, tmp: Path) -> dict[str, Any]:
    rw = ref["real_world"]
    lua_path = Path(rw["lua_path"])
    mg_path = Path(rw["minigzip_path"])
    if not lua_path.exists() or not mg_path.exists():
        return _summary(True, [], {"skipped": True, "reason": "target/r410/{lua,minigzip} absent"}, skipped=True)

    errors: list[str] = []
    metrics: dict[str, Any] = {"skipped": False}

    # minigzip 0x40fec0 uncompress
    mg_u = rw["minigzip_uncompress"]
    doc, err = _fetch_explain(cli, mg_path, mg_u["va_hex"], "g7.minigzip.uncompress.explain")
    if err or doc is None:
        errors.append(err or "g7.minigzip.uncompress.explain missing")
    else:
        if "Ready" not in (doc.get("flow") or {}):
            errors.append(f"g7.minigzip.uncompress: expected Flow::Ready, got {doc.get('flow')!r}")
        errors.extend(validate_stack_memory_schema(doc.get("stack_memory"), expected_abi="sysv_amd64", label="g7.minigzip.uncompress"))

    rcv = run_cmd(cli, [str(mg_path), "pseudocode", "--start", mg_u["va_hex"], "--c-valid", "--json"])
    cdoc, cerr = load_json_stdout(rcv, "g7.minigzip.uncompress.cvalid")
    if cerr or cdoc is None:
        errors.append(cerr or "g7.minigzip.uncompress.cvalid missing")
    else:
        errors.extend(validate_c_valid_r41815_envelope(cdoc, require_stack_reconstruction=True, label="g7.minigzip.uncompress.cvalid"))
        if cc and isinstance(cdoc.get("source"), str):
            ce, cs = compile_c99_checks(cc, cdoc["source"], tmp, "g7_minigzip_uncompress")
            errors.extend(ce)
            metrics["minigzip_uncompress_cc"] = cs

    # lua 0x421dc0 str_len: -0x20 survives, -0x18 invalidated
    sl = rw["lua_str_len"]
    doc, err = _fetch_explain(cli, lua_path, sl["va_hex"], "g7.lua.str_len")
    if err or doc is None:
        errors.append(err or "g7.lua.str_len missing")
    else:
        sm = doc.get("stack_memory")
        se = validate_stack_memory_schema(sm, expected_abi="sysv_amd64", label="g7.lua.str_len")
        errors.extend(se)
        if not se and isinstance(sm, dict):
            errors.extend(validate_object_survives(sm, sl["surviving_offset"], label="g7.lua.str_len.low"))
            errors.extend(validate_object_invalidated(sm, sl["invalidated_offset"], label="g7.lua.str_len.high"))

    # lua 0x40a8b0 luaK_int: -0x38, -0x2c survive; -0x28 & -0x20 escaped
    ki = rw["lua_luaK_int"]
    doc, err = _fetch_explain(cli, lua_path, ki["va_hex"], "g7.lua.luaK_int")
    if err or doc is None:
        errors.append(err or "g7.lua.luaK_int missing")
    else:
        sm = doc.get("stack_memory")
        se = validate_stack_memory_schema(sm, expected_abi="sysv_amd64", label="g7.lua.luaK_int")
        errors.extend(se)
        if not se and isinstance(sm, dict):
            for off in ki["surviving_offsets"]:
                errors.extend(validate_object_survives(sm, off, label=f"g7.lua.luaK_int.surv_{hex(off)}"))
            for off in ki["escaped_offsets"]:
                errors.extend(validate_object_invalidated(sm, off, require_escaped_status=True, label=f"g7.lua.luaK_int.esc_{hex(off)}"))

    # lua 0x426450 luaH_getstr: escaped_all == True & surviving_objects == []
    hg = rw["lua_luaH_getstr"]
    doc, err = _fetch_explain(cli, lua_path, hg["va_hex"], "g7.lua.luaH_getstr")
    if err or doc is None:
        errors.append(err or "g7.lua.luaH_getstr missing")
    else:
        sm = doc.get("stack_memory")
        se = validate_stack_memory_schema(sm, expected_abi="sysv_amd64", label="g7.lua.luaH_getstr")
        errors.extend(se)
        if not se and isinstance(sm, dict):
            if sm.get("escaped_all") is not True:
                errors.append(f"g7.lua.luaH_getstr: expected escaped_all=True, got {sm.get('escaped_all')!r}")
            for b in (sm.get("barriers") or []):
                if isinstance(b, dict) and b.get("surviving_objects"):
                    errors.append(f"g7.lua.luaH_getstr: barrier left surviving_objects={b.get('surviving_objects')!r}")
            for o in (sm.get("objects") or []):
                if isinstance(o, dict) and o.get("survives_barriers") is True:
                    errors.append(f"g7.lua.luaH_getstr: object {o.get('id')} falsely survived")

    # lua 0x407070 luaL_checknumber: -0x30 survives, -0x24 escaped
    cn = rw["lua_luaL_checknumber"]
    doc, err = _fetch_explain(cli, lua_path, cn["va_hex"], "g7.lua.luaL_checknumber")
    if err or doc is None:
        errors.append(err or "g7.lua.luaL_checknumber missing")
    else:
        sm = doc.get("stack_memory")
        se = validate_stack_memory_schema(sm, expected_abi="sysv_amd64", label="g7.lua.luaL_checknumber")
        errors.extend(se)
        if not se and isinstance(sm, dict):
            errors.extend(validate_object_survives(sm, cn["surviving_offset"], label="g7.lua.luaL_checknumber.low"))
            errors.extend(validate_object_invalidated(sm, cn["escaped_offset"], require_escaped_status=True, label="g7.lua.luaL_checknumber.high"))

    return _summary(not errors, errors, metrics)


def eval_g8_cli_partial_memory_batch_parity(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    g1e = ref["fixtures"]["g1_disjoint_escape.elf"]
    g4e = ref["fixtures"]["g4_negatives.elf"]
    bpath1 = fdir / g1e["file"]
    di = g1e["functions"]["fn_disjoint_spill_and_outparam"]
    ui = g1e["functions"]["fn_uncompress_style"]

    # explain vs memory JSON parity
    ex_doc, ex_err = _fetch_explain(cli, bpath1, di["va_hex"], "g8.explain")
    rm = run_cmd(cli, [str(bpath1), "memory", "--start", di["va_hex"], "--json"])
    mem_doc, mem_err = load_json_stdout(rm, "g8.memory")
    ex_sm = None
    if ex_err or ex_doc is None:
        errors.append(ex_err or "g8.explain missing")
    else:
        ex_sm = ex_doc.get("stack_memory")
        errors.extend(validate_stack_memory_schema(ex_sm, label="g8.explain.sm"))
    if mem_err or mem_doc is None:
        errors.append(mem_err or "g8.memory missing")
    else:
        mem_sm = mem_doc.get("stack_memory")
        errors.extend(validate_stack_memory_schema(mem_sm, label="g8.memory.sm"))
        if ex_sm is not None and mem_sm != ex_sm:
            errors.append("g8.parity: memory --json stack_memory differs from explain --json stack_memory")

    # pseudocode --partial text includes 'Stack objects:'
    bpath4 = fdir / g4e["file"]
    ii = g4e["functions"]["fn_indexed_stack_write"]
    rp = run_cmd(cli, [str(bpath4), "pseudocode", "--start", ii["va_hex"], "--partial"])
    if not rp["ok"]:
        errors.append(f"g8.partial: command failed rc={rp['rc']}: {rp['stderr'].strip()[:180]}")
    else:
        errors.extend(validate_partial_stack_text(rp["stdout"], label="g8.partial.indexed"))

    # pseudocode --c-valid --json additive fields
    rcv = run_cmd(cli, [str(bpath1), "pseudocode", "--start", ui["va_hex"], "--c-valid", "--json"])
    cvdoc, cverr = load_json_stdout(rcv, "g8.cvalid")
    if cverr or cvdoc is None:
        errors.append(cverr or "g8.cvalid missing")
    else:
        errors.extend(validate_c_valid_r41815_envelope(cvdoc, require_stack_reconstruction=True, label="g8.cvalid"))

    # decompile-all --json stack_summary parity
    rda = run_cmd(cli, [str(bpath1), "decompile-all", "--starts", f"{ui['va_hex']},{di['va_hex']}", "--mode", "c-like", "--json"])
    da_doc, da_err = load_json_stdout(rda, "g8.decompile_all")
    if da_err or da_doc is None:
        errors.append(da_err or "g8.decompile_all missing")
    else:
        entries = da_doc.get("entries") or []
        by_va = {str(e.get("va")).lower(): e for e in entries if isinstance(e, dict) and e.get("va") is not None}
        di_entry = by_va.get(di["va_hex"].lower()) or by_va.get(str(di["va"]))
        if di_entry is None:
            errors.append(f"g8.decompile_all: missing entry for {di['va_hex']}")
        else:
            errors.extend(validate_decompile_all_stack_summary(
                di_entry,
                expected_sm=ex_sm if isinstance(ex_sm, dict) else None,
                label="g8.decompile_all.disjoint",
            ))

    return _summary(not errors, errors)


def eval_g9_cache_version_tamper_and_overlay(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    fx = ref["fixtures"]["g1_disjoint_escape.elf"]
    bpath = fdir / fx["file"]
    fn_info = fx["functions"]["fn_disjoint_spill_and_outparam"]
    fn_va = fn_info["va_hex"]
    note_text = "revium_stack analyst canary note"
    rename_to = "stack_obj_custom_user"

    proj = tmp / "g9_cache.revium"
    snap, imp_err = import_snapshot(cli, bpath, proj)
    if imp_err or not snap:
        return _summary(False, [f"g9.import: {imp_err}"])

    # Cold run
    r_cold = run_cmd(cli, [str(proj), "inspect", "explain", "--start", fn_va, "--json"])
    doc_cold, e_cold = load_json_stdout(r_cold, "g9.cold")
    if e_cold or doc_cold is None:
        errors.append(e_cold or "g9.cold missing")
    elif doc_cold.get("analysis_version") != EXPECTED_ANALYSIS_VERSION:
        # Check via pseudocode --c-valid if explain omits top-level analysis_version
        pass

    # Verify analysis_version via pseudocode --c-valid --json
    r_cv = run_cmd(cli, [str(proj), "inspect", "pseudocode", "--start", fn_va, "--c-valid", "--json"])
    cv_doc, cv_err = load_json_stdout(r_cv, "g9.cvalid_ver")
    if cv_err or cv_doc is None:
        errors.append(cv_err or "g9.cvalid_ver missing")
    elif cv_doc.get("analysis_version") != EXPECTED_ANALYSIS_VERSION:
        errors.append(f"g9: analysis_version expected {EXPECTED_ANALYSIS_VERSION}, got {cv_doc.get('analysis_version')!r}")

    # Cold vs warm vs --no-cache determinism
    r_warm = run_cmd(cli, [str(proj), "inspect", "explain", "--start", fn_va, "--json"])
    r_nc = run_cmd(cli, [str(proj), "inspect", "--no-cache", "explain", "--start", fn_va, "--json"])
    if r_cold["ok"] and r_warm["ok"]:
        errors.extend(validate_determinism(r_cold["stdout"], r_warm["stdout"], label="g9.cold_vs_warm"))
    if r_cold["ok"] and r_nc["ok"]:
        errors.extend(validate_determinism(r_cold["stdout"], r_nc["stdout"], label="g9.cold_vs_nocache"))

    # Add AnalystOverlay note + rename colliding with stack_obj_* prefix
    rn = run_cmd(cli, [str(proj), "note", snap, fn_va, note_text])
    re_ed = run_cmd(cli, [str(proj), "edit", snap, "0", fn_va, "rename", rename_to])
    if not rn["ok"] or not re_ed["ok"]:
        errors.append(f"g9: note/edit failed: {rn['stderr'].strip()[:80]} | {re_ed['stderr'].strip()[:80]}")

    # Poison cache by downgrading rows to v22 with garbage payload
    r_exp_ref = run_cmd(cli, [str(proj), "inspect", "--no-cache", "explain", "--start", fn_va, "--json"])
    doc_exp_ref, e_exp_ref = load_json_stdout(r_exp_ref, "g9.explain_nocache")
    if e_exp_ref or doc_exp_ref is None:
        errors.append(e_exp_ref or "g9.explain_nocache missing")

    run_cmd(cli, [str(proj), "inspect", "explain", "--start", fn_va, "--json"])
    poison_bytes = b"\xde\xad\xbe\xef"
    poison_sha = hashlib.sha256(poison_bytes).hexdigest()
    v22_last_used_before: list[int] = []
    v22_last_used_after: list[int] = []
    try:
        con = sqlite3.connect(str(proj))
        try:
            con.execute(
                "UPDATE analysis_cache SET analysis_version = 22, payload = ?, payload_sha256 = ?",
                (poison_bytes, poison_sha),
            )
            con.commit()
            v22_last_used_before = [
                r[0] for r in con.execute(
                    "SELECT last_used FROM analysis_cache WHERE analysis_version = 22 ORDER BY query_kind, scope, flags_hash"
                ).fetchall()
            ]
        finally:
            con.close()
    except sqlite3.Error as exc:
        errors.append(f"g9: failed to simulate poisoned stale v22 cache: {exc}")

    r_exp_after = run_cmd(cli, [str(proj), "inspect", "explain", "--start", fn_va, "--json"])
    doc_exp_after, e_exp_after = load_json_stdout(r_exp_after, "g9.explain_after_poison")
    explain_matches = (e_exp_after is None) and (doc_exp_after == doc_exp_ref) and (doc_exp_ref is not None)
    if e_exp_after:
        errors.append(e_exp_after)

    try:
        con = sqlite3.connect(f"{proj.resolve().as_uri()}?mode=ro", uri=True)
        try:
            v22_last_used_after = [
                r[0] for r in con.execute(
                    "SELECT last_used FROM analysis_cache WHERE analysis_version = 22 ORDER BY query_kind, scope, flags_hash"
                ).fetchall()
            ]
        finally:
            con.close()
    except sqlite3.Error as exc:
        errors.append(f"g9: failed to read v22 last_used after refresh: {exc}")

    ver_after = inspect_sqlite_versions(proj)
    r_show = run_cmd(cli, [str(proj), "show", "--snapshot", snap])
    errors.extend(validate_cache_recovery(
        ver_after,
        r_show["stdout"],
        note_text=note_text,
        rename_to=rename_to,
        v22_last_used_before=v22_last_used_before,
        v22_last_used_after=v22_last_used_after,
        explain_matches_nocache=explain_matches,
        label="g9.v22_invalidation",
    ))
    if isinstance(doc_exp_after, dict) and isinstance(doc_exp_after.get("stack_memory"), dict):
        errors.extend(validate_overlay_non_collision(
            doc_exp_after["stack_memory"],
            r_show["stdout"],
            rename_to=rename_to,
            note_text=note_text,
            label="g9.overlay",
        ))
    return _summary(not errors, errors, {"sqlite_after": ver_after})


def eval_g10_mcp_view_parity(
    cli: Path,
    fdir: Path,
    ref: dict[str, Any],
    tmp: Path,
    *,
    allow_no_extensions: bool,
) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    fx = ref["fixtures"]["g1_disjoint_escape.elf"]
    fn_info = fx["functions"]["fn_disjoint_spill_and_outparam"]
    fn_va = fn_info["va_hex"]
    bpath = fdir / fx["file"]

    proj = tmp / "g10_stack.revium"
    snap, imp_err = import_snapshot(cli, bpath, proj)
    if imp_err or not snap:
        return _summary(False, [f"g10.import: {imp_err}"])

    view_path = tmp / "g10_stack_cvalid.view.json"
    rp = run_cmd(cli, [str(proj), "prepare", str(view_path), "--start", fn_va, "--c-valid"])
    if not rp["ok"]:
        if allow_no_extensions and _is_no_extensions_error(rp["stderr"]):
            return _summary(True, [], {"skipped": "no_extensions_feature"}, skipped=True)
        return _summary(False, [f"g10.prepare: rc={rp['rc']} {rp['stderr'].strip()[:180]}"])

    vdoc = json.loads(view_path.read_text(encoding="utf-8"))
    req_kinds = ("stack_object", "memory_ssa", "memory_barrier")
    errors.extend(validate_view_r41815_records(vdoc, require_kinds=req_kinds, max_per_kind=128, label="g10.view"))

    r_prev = run_cmd(cli, [str(view_path), "preview"])
    m = GRANT_RE.search(r_prev["stdout"])
    if not r_prev["ok"] or not m:
        return _summary(False, errors + ["g10.preview: missing SHA-256 grant"])
    grant = m.group(1)

    try:
        with McpClient(cli, view_path, grant, ttl=60) as mcp:
            desc = mcp.call_tool("describe_view", {}).get("structuredContent") or {}
            view_id = desc.get("view")
            if not view_id or desc.get("root") != fn_va:
                errors.append(f"g10.describe_view: unexpected root {desc.get('root')!r}")
            for rk in req_kinds:
                matches = [r for r in (vdoc.get("records") or []) if isinstance(r, dict) and r.get("kind") == rk]
                metrics[f"{rk}_count"] = len(matches)
                if matches:
                    rid = matches[0].get("id")
                    ev = mcp.call_tool("get_evidence", {"view": view_id, "snapshot": snap, "fact": rid}).get("structuredContent") or {}
                    if not (ev.get("records") or []):
                        errors.append(f"g10.get_evidence: empty result for {rk} fact {rid!r}")
    except RuntimeError as exc:
        msg = str(exc)
        if allow_no_extensions and _is_no_extensions_error(msg):
            return _summary(True, [], {"skipped": "no_extensions_feature", "reason": msg[:120]}, skipped=True)
        errors.append(f"g10.mcp: {msg}")

    return _summary(not errors, errors, metrics)


# ---------------------------------------------------------------------------
# 40 Deterministic Negative-Detector Self-Tests
# ---------------------------------------------------------------------------

def _mk_ok_sm() -> dict[str, Any]:
    return {
        "root": 0x402120,
        "abi": "sysv_amd64",
        "frame_balanced": True,
        "escaped_all": False,
        "escaped_min_offset": -8,
        "truncated": False,
        "objects": [
            {
                "id": "stack_obj_m10",
                "start": -16,
                "end": -8,
                "width_bits": 64,
                "status": "local_promoted",
                "provenance": "disjoint_below_escaped_object",
                "def_sites": [0x402128],
                "read_sites": [0x40213d],
                "escape_sites": [],
                "barrier_ids": [1],
                "survives_barriers": True,
            },
            {
                "id": "stack_obj_m8",
                "start": -8,
                "end": 0,
                "width_bits": 64,
                "status": "escaped",
                "provenance": "escaped_via_lea",
                "def_sites": [0x40212d],
                "read_sites": [0x402142],
                "escape_sites": [0x402133],
                "barrier_ids": [1],
                "survives_barriers": False,
            },
        ],
        "versions": [
            {
                "id": 1,
                "object_id": "stack_obj_m10",
                "block_va": 0x402120,
                "site": 0x402128,
                "kind": "store",
                "width_bits": 64,
                "prev_version": None,
                "incoming": [],
                "has_clobber_incoming": False,
                "barrier_id": None,
            },
            {
                "id": 2,
                "object_id": "stack_obj_m8",
                "block_va": 0x402120,
                "site": 0x402138,
                "kind": "clobber",
                "width_bits": 64,
                "prev_version": None,
                "incoming": [],
                "has_clobber_incoming": False,
                "barrier_id": 1,
            },
            {
                "id": 3,
                "object_id": "stack_obj_m10",
                "block_va": 0x402150,
                "site": None,
                "kind": "phi",
                "width_bits": 64,
                "prev_version": None,
                "incoming": [{"pred_block": 0x402120, "version": 1}],
                "has_clobber_incoming": False,
                "barrier_id": None,
            },
        ],
        "uses": [
            {
                "site": 0x40213d,
                "block_va": 0x402138,
                "object_id": "stack_obj_m10",
                "offset": -16,
                "width_bits": 64,
                "reaching_version": 1,
                "status": "resolved",
            },
            {
                "site": 0x402142,
                "block_va": 0x402138,
                "object_id": "stack_obj_m8",
                "offset": -8,
                "width_bits": 64,
                "reaching_version": 2,
                "status": "clobbered",
            },
        ],
        "barriers": [
            {
                "id": 1,
                "site": 0x402138,
                "block_va": 0x402120,
                "kind": "unknown_call",
                "detail": "call ext_fill@plt",
                "invalidated_objects": ["stack_obj_m8"],
                "surviving_objects": ["stack_obj_m10"],
            }
        ],
    }


def _mk_ok_cvalid() -> dict[str, Any]:
    return {
        "analysis_version": EXPECTED_ANALYSIS_VERSION,
        "status": "ready",
        "is_reconstruction": True,
        "stack_objects": [{"id": "stack_obj_m10"}],
        "memory_barriers": [{"id": 1, "kind": "unknown_call"}],
        "assumptions": ["escaped stack object stack_obj_m8 reloaded after call barrier"],
    }


def _mk_ok_view() -> dict[str, Any]:
    return {
        "schema": EXPECTED_VIEW_SCHEMA,
        "records": [
            {"id": "insn:402128", "kind": "instruction", "producer": "native", "text": "mov [rsp+8], rdi", "parents": []},
            {"id": "insn:402138", "kind": "instruction", "producer": "native", "text": "call ext_fill", "parents": []},
            {"id": "stack_obj:m10", "kind": "stack_object", "producer": "native", "text": "obj=stack_obj_m10 status=local_promoted", "parents": ["insn:402128"]},
            {"id": "mem_ssa:1", "kind": "memory_ssa", "producer": "native", "text": "obj=stack_obj_m10 kind=store", "parents": ["stack_obj:m10"]},
            {"id": "mem_barrier:1", "kind": "memory_barrier", "producer": "native", "text": "kind=unknown_call", "parents": ["insn:402138"]},
        ],
    }


def run_self_test() -> int:
    detectors: list[tuple[str, bool]] = []

    def check(name: str, ok_cond: bool, bad_cond: bool) -> None:
        detectors.append((name, bool(ok_cond) and bool(bad_cond)))

    sm = _mk_ok_sm()

    # 1..8: Schema validation
    check("01_sm_missing", not validate_stack_memory_schema(sm), bool(validate_stack_memory_schema(None)))
    bad = copy.deepcopy(sm); bad["abi"] = "arm64"
    check("02_sm_invalid_abi", not validate_stack_memory_schema(sm), bool(validate_stack_memory_schema(bad)))
    check("03_sm_wrong_abi_expected", not validate_stack_memory_schema(sm, expected_abi="sysv_amd64"), bool(validate_stack_memory_schema(sm, expected_abi="win64")))
    bad = copy.deepcopy(sm); bad["escaped_min_offset"] = 8
    check("04_sm_positive_escaped_min_offset", not validate_stack_memory_schema(sm), bool(validate_stack_memory_schema(bad)))
    bad = copy.deepcopy(sm); bad["objects"][0]["start"] = 0
    check("05_sm_non_negative_obj_start", not validate_stack_memory_schema(sm), bool(validate_stack_memory_schema(bad)))
    bad = copy.deepcopy(sm); bad["objects"][0]["end"] = 4
    check("06_sm_positive_obj_end", not validate_stack_memory_schema(sm), bool(validate_stack_memory_schema(bad)))
    bad = copy.deepcopy(sm); bad["objects"][0]["status"] = "bogus"
    check("07_sm_invalid_obj_status", not validate_stack_memory_schema(sm), bool(validate_stack_memory_schema(bad)))
    bad = copy.deepcopy(sm); bad["objects"][0]["provenance"] = "guessed"
    check("08_sm_invalid_obj_provenance", not validate_stack_memory_schema(sm), bool(validate_stack_memory_schema(bad)))

    # 9..13: Disjoint survival & escape invalidation
    bad = copy.deepcopy(sm); bad["objects"][0]["survives_barriers"] = False
    check("09_surviving_obj_false", not validate_object_survives(sm, -16), bool(validate_object_survives(bad, -16)))
    bad = copy.deepcopy(sm); bad["objects"][0]["provenance"] = "frame_local"
    check("10_surviving_obj_wrong_provenance", not validate_object_survives(sm, -16, expected_provenance="disjoint_below_escaped_object"), bool(validate_object_survives(bad, -16, expected_provenance="disjoint_below_escaped_object")))
    bad = copy.deepcopy(sm); bad["objects"][1]["survives_barriers"] = True
    check("11_escaped_obj_falsely_survived", not validate_object_invalidated(sm, -8, require_escaped_status=True), bool(validate_object_invalidated(bad, -8, require_escaped_status=True)))
    bad = copy.deepcopy(sm); bad["uses"][1]["status"] = "resolved"
    check("12_post_barrier_read_falsely_resolved", not validate_object_invalidated(sm, -8, read_site=0x402142), bool(validate_object_invalidated(bad, -8, read_site=0x402142)))
    bad = copy.deepcopy(sm); bad["objects"][1]["status"] = "local_tracked"
    check("13_escaped_obj_wrong_status", not validate_object_invalidated(sm, -8, require_escaped_status=True), bool(validate_object_invalidated(bad, -8, require_escaped_status=True)))

    # 14..16: Barriers
    check("14_missing_barrier_kind", not validate_barrier_present(sm, "unknown_call"), bool(validate_barrier_present(sm, "indirect_store")))
    check("15_barrier_missing_invalidated", not validate_barrier_present(sm, "unknown_call", must_invalidate="stack_obj_m8"), bool(validate_barrier_present(sm, "unknown_call", must_invalidate="stack_obj_m10")))
    check("16_barrier_missing_surviving", not validate_barrier_present(sm, "unknown_call", must_survive="stack_obj_m10"), bool(validate_barrier_present(sm, "unknown_call", must_survive="stack_obj_m8")))

    # 17..18: Partial overlap
    ov_ok = copy.deepcopy(sm)
    ov_ok["barriers"].append({"id": 2, "site": 0x402109, "block_va": 0x402100, "kind": "partial_overlap", "detail": "8->4", "invalidated_objects": [], "surviving_objects": []})
    ov_ok["uses"].append({"site": 0x402109, "block_va": 0x402100, "object_id": "stack_obj_m10", "offset": -12, "width_bits": 32, "reaching_version": 1, "status": "partial_overlap"})
    ov_bad = copy.deepcopy(ov_ok); ov_bad["uses"][-1]["status"] = "resolved"
    check("17_partial_overlap_falsely_resolved", not validate_partial_overlap(ov_ok, [0x402109]), bool(validate_partial_overlap(ov_bad, [0x402109])))
    check("18_partial_overlap_missing_barrier", not validate_partial_overlap(ov_ok, [0x402109]), bool(validate_partial_overlap(sm, [0x402109])))

    # 19..21: Phi nodes
    dirty_phi = copy.deepcopy(sm); dirty_phi["versions"][2]["has_clobber_incoming"] = True
    check("19_clean_phi_marked_dirty", not validate_phi_node(sm, expect_clobber_incoming=False), bool(validate_phi_node(dirty_phi, expect_clobber_incoming=False)))
    check("20_dirty_phi_marked_clean", not validate_phi_node(dirty_phi, expect_clobber_incoming=True), bool(validate_phi_node(sm, expect_clobber_incoming=True)))
    no_phi = copy.deepcopy(sm); no_phi["versions"] = no_phi["versions"][:2]
    check("21_missing_phi_node", not validate_phi_node(sm, expect_clobber_incoming=False), bool(validate_phi_node(no_phi, expect_clobber_incoming=False)))

    # 22..25: Full invalidation negatives
    fi_ok = copy.deepcopy(sm)
    fi_ok["escaped_all"] = True
    fi_ok["frame_balanced"] = False
    fi_ok["objects"][0]["survives_barriers"] = False
    fi_ok["barriers"] = [{"id": 1, "site": 0x100, "block_va": 0x100, "kind": "escape_sp_copy", "detail": "mov rsi, rsp", "invalidated_objects": ["stack_obj_m10", "stack_obj_m8"], "surviving_objects": []}]
    fi_bad_surv = copy.deepcopy(fi_ok); fi_bad_surv["barriers"][0]["surviving_objects"] = ["stack_obj_m10"]
    fi_bad_esc = copy.deepcopy(fi_ok); fi_bad_esc["escaped_all"] = False
    fi_bad_bal = copy.deepcopy(fi_ok); fi_bad_bal["frame_balanced"] = True
    fi_bad_obj = copy.deepcopy(fi_ok); fi_bad_obj["objects"][0]["survives_barriers"] = True
    check("22_full_inv_nonempty_surviving", not validate_full_invalidation(fi_ok, "escape_sp_copy"), bool(validate_full_invalidation(fi_bad_surv, "escape_sp_copy")))
    check("23_full_inv_escaped_all_false", not validate_full_invalidation(fi_ok, "escape_sp_copy", require_escaped_all=True), bool(validate_full_invalidation(fi_bad_esc, "escape_sp_copy", require_escaped_all=True)))
    check("24_full_inv_balanced_true", not validate_full_invalidation(fi_ok, "escape_sp_copy", require_unbalanced=True), bool(validate_full_invalidation(fi_bad_bal, "escape_sp_copy", require_unbalanced=True)))
    check("25_full_inv_obj_survives", not validate_full_invalidation(fi_ok, "escape_sp_copy"), bool(validate_full_invalidation(fi_bad_obj, "escape_sp_copy")))

    # 26..29: C-valid envelope & version 23
    cv = _mk_ok_cvalid()
    check("26_cvalid_wrong_version_22", not validate_c_valid_r41815_envelope(cv), bool(validate_c_valid_r41815_envelope({**cv, "analysis_version": 22})))
    check("27_cvalid_missing_stack_objects", not validate_c_valid_r41815_envelope(cv), bool(validate_c_valid_r41815_envelope({k: v for k, v in cv.items() if k != "stack_objects"})))
    check("28_cvalid_missing_memory_barriers", not validate_c_valid_r41815_envelope(cv), bool(validate_c_valid_r41815_envelope({k: v for k, v in cv.items() if k != "memory_barriers"})))
    check("29_cvalid_missing_stack_assumptions", not validate_c_valid_r41815_envelope(cv, require_stack_reconstruction=True), bool(validate_c_valid_r41815_envelope({**cv, "assumptions": []}, require_stack_reconstruction=True)))

    # 30..31: Partial text & decompile-all stack_summary
    check("30_partial_missing_stack_objects_header", not validate_partial_stack_text("Stack objects: 2 total\n"), bool(validate_partial_stack_text("Partial analysis\n")))
    da_ok = {"stack_summary": {"objects": 2, "escaped": 1, "surviving": 1, "barriers": 1, "phis": 1}}
    check("31_decompile_all_stack_summary_mismatch", not validate_decompile_all_stack_summary(da_ok, sm), bool(validate_decompile_all_stack_summary({"stack_summary": {"objects": 2, "escaped": 0, "surviving": 2, "barriers": 1, "phis": 1}}, sm)))

    # 32..33: Compiler warnings/errors
    check("32_gcc_warning_rejected", not validate_gcc_compile_result(0, ""), bool(validate_gcc_compile_result(0, "<stdin>:1: warning: unused")))
    check("33_gcc_error_rejected", not validate_gcc_compile_result(0, ""), bool(validate_gcc_compile_result(1, "<stdin>:1: error: syntax")))

    # 34..37: Cache v22 invalidation & overlay non-collision
    check("34_cache_missing_v23",
          not validate_cache_recovery({"user_version": 5, "analysis_versions": [22, 23]}, "n r", note_text="n", rename_to="r", v22_last_used_before=[3], v22_last_used_after=[3], explain_matches_nocache=True),
          bool(validate_cache_recovery({"user_version": 5, "analysis_versions": [22]}, "n r", note_text="n", rename_to="r", v22_last_used_before=[3], v22_last_used_after=[3], explain_matches_nocache=True)))
    check("35_cache_v22_last_used_mutated",
          not validate_cache_recovery({"user_version": 5, "analysis_versions": [22, 23]}, "n r", note_text="n", rename_to="r", v22_last_used_before=[3], v22_last_used_after=[3], explain_matches_nocache=True),
          bool(validate_cache_recovery({"user_version": 5, "analysis_versions": [22, 23]}, "n r", note_text="n", rename_to="r", v22_last_used_before=[3], v22_last_used_after=[4], explain_matches_nocache=True)))
    check("36_cache_explain_mismatch",
          not validate_cache_recovery({"user_version": 5, "analysis_versions": [22, 23]}, "n r", note_text="n", rename_to="r", explain_matches_nocache=True),
          bool(validate_cache_recovery({"user_version": 5, "analysis_versions": [22, 23]}, "n r", note_text="n", rename_to="r", explain_matches_nocache=False)))
    check("37_overlay_collision_detected",
          not validate_overlay_non_collision(sm, "stack_obj_custom note", rename_to="stack_obj_custom", note_text="note"),
          bool(validate_overlay_non_collision(sm, "stack_obj_m10 note", rename_to="stack_obj_m10", note_text="note")))

    # 38..40: MCP view records
    vw = _mk_ok_view()
    bad_vw1 = copy.deepcopy(vw); bad_vw1["records"][2]["text"] = "bad_prefix"
    check("38_view_bad_text_prefix", not validate_view_r41815_records(vw), bool(validate_view_r41815_records(bad_vw1)))
    bad_vw2 = copy.deepcopy(vw); bad_vw2["records"][3]["parents"] = ["stack_obj:missing"]
    check("39_view_dangling_parent", not validate_view_r41815_records(vw), bool(validate_view_r41815_records(bad_vw2)))
    bad_vw3 = copy.deepcopy(vw)
    for k in range(129):
        bad_vw3["records"].append({"id": f"stack_obj:x{k}", "kind": "stack_object", "producer": "native", "text": "obj=x", "parents": ["insn:402128"]})
    check("40_view_cap_exceeded", not validate_view_r41815_records(vw), bool(validate_view_r41815_records(bad_vw3)))

    passed = sum(1 for _, ok in detectors if ok)
    total = len(detectors)
    for name, ok in detectors:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    print(f"Self-test: {passed}/{total} detectors passed")
    return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind scorer for Revium R4.18.15.")
    parser.add_argument("--revium", "--cli", dest="cli", type=Path, help="Path to revium CLI binary")
    parser.add_argument("--out", "--output", dest="output", type=Path, help="Output JSON report path")
    parser.add_argument("--fixtures-dir", type=Path, default=DEFAULT_FIXTURES_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--allow-no-extensions", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if args.cli is None:
        parser.error("--revium / --cli is required unless --self-test is set")
    if not args.cli.exists():
        print(f"Error: CLI binary not found: {args.cli}", file=sys.stderr)
        return 2

    ref = json.loads(args.reference.read_text(encoding="utf-8"))
    cc = detect_cc()

    with tempfile.TemporaryDirectory(prefix="revium_r41815_") as td:
        tmp = Path(td)
        runners = [
            ("g1_disjoint_escape_elf_pe", lambda: eval_g1_disjoint_escape_elf_pe(args.cli, args.fixtures_dir, ref)),
            ("g2_overlap_and_mixed_width", lambda: eval_g2_overlap_and_mixed_width(args.cli, args.fixtures_dir, ref)),
            ("g3_diamond_and_loop_memory_ssa", lambda: eval_g3_diamond_and_loop_memory_ssa(args.cli, args.fixtures_dir, ref)),
            ("g4_unknown_index_and_sp_copy_negatives", lambda: eval_g4_unknown_index_and_sp_copy_negatives(args.cli, args.fixtures_dir, ref)),
            ("g5_indirect_store_and_verified_call", lambda: eval_g5_indirect_store_and_verified_call(args.cli, args.fixtures_dir, ref)),
            ("g6_c99_compilation_and_linked_truth", lambda: eval_g6_c99_compilation_and_linked_truth(args.cli, args.fixtures_dir, ref, cc, tmp)),
            ("g7_real_world_lua_minigzip", lambda: eval_g7_real_world_lua_minigzip(args.cli, ref, cc, tmp)),
            ("g8_cli_partial_memory_batch_parity", lambda: eval_g8_cli_partial_memory_batch_parity(args.cli, args.fixtures_dir, ref)),
            ("g9_cache_version_tamper_and_overlay", lambda: eval_g9_cache_version_tamper_and_overlay(args.cli, args.fixtures_dir, ref, tmp)),
            ("g10_mcp_view_parity", lambda: eval_g10_mcp_view_parity(args.cli, args.fixtures_dir, ref, tmp, allow_no_extensions=args.allow_no_extensions)),
        ]
        results: dict[str, Any] = {}
        passed = 0
        for name, fn in runners:
            res = fn()
            results[name] = res
            if res["passed"]:
                passed += 1
                tag = "SKIP" if res.get("skipped") else "PASS"
                print(f"[{tag}] {name}")
            else:
                print(f"[FAIL] {name}: {res['errors'][0] if res['errors'] else 'unknown error'}")

    report: dict[str, Any] = {
        "suite": "r4.18.15",
        "cli": str(args.cli),
        "platform": sys.platform,
        "compiler": Path(cc).name if cc else "skipped_no_cc",
        "passed": passed,
        "total": len(runners),
        "groups": results,
    }
    print(f"Total: {passed}/{len(runners)} groups passed")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote results to {args.output}")
    return 0 if passed == len(runners) else 1


if __name__ == "__main__":
    raise SystemExit(main())
