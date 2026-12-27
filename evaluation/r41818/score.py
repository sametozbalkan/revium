#!/usr/bin/env python3
"""Independent blind scorer for R4.18.18 ("Interprocedural analysis and ABI recovery").

Pure Python 3 stdlib — zero external packages. Windows & Unix compatible.
Uses host `gcc` (or `clang`) on PATH to compile Revium's emitted `--c-valid`
C99 source (`-std=c99 -Wall -Wextra -O2`) and link it against independent C
truth-vector harnesses. NEVER executes any input ELF64/PE32+ fixture binary.

Supports:
- `--self-test`: runs 44 deterministic negative/mutation detector checks across g1–g10.
- `--revium <path>` (alias `--cli`)
- `--fixtures <dir>` (alias `--fixtures-dir`, default: `target/r41818-fixtures`)
- `--reference <path>` (default: `evaluation/r41818/reference.json`)
- `--out <path>` (alias `--output`)
- `--allow-no-extensions`: skips only the live stdio MCP subcheck in `g9`.
- `--full-corpus`: enables `target/r410/{lua,minigzip}` 822-function regression &
  `unverified_internal_abi` reduction gate in `g8`.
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
DEFAULT_FIXTURES_DIR = Path("target/r41818-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

EXPECTED_MIN_ANALYSIS_VERSION = 25
EXPECTED_SCHEMA_VERSION = 5

SNAPSHOT_RE = re.compile(r"Snapshot\s+([0-9a-f]{64})")
GRANT_RE = re.compile(r"(?:^|\n)SHA-256\s+([0-9a-f]{64})")
C_SIG_RE = re.compile(
    r"^\s*(?:static\s+)?(?:const\s+)?(?:void|bool|float|double|uint\d+_t|int\d+_t|uintptr_t|intptr_t|size_t)\s*\*?\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*;?\s*$"
)
C_TYPE_KEYWORDS = {
    "void", "bool", "char", "short", "int", "long", "signed", "unsigned",
    "float", "double", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "int8_t", "int16_t", "int32_t", "int64_t", "uintptr_t", "intptr_t", "size_t", "const",
}


def detect_cc() -> str | None:
    for cand in ("gcc", "clang"):
        found = shutil.which(cand)
        if found:
            return found
    return None


def norm_hex(va: Any) -> str | None:
    if isinstance(va, int):
        return hex(va).lower()
    if isinstance(va, str):
        s = va.strip().lower()
        if s.startswith("0x"):
            try:
                return hex(int(s, 16))
            except ValueError:
                return None
    return None


def norm_reg(name: Any) -> str:
    return str(name or "").strip().lower()


def norm_reg_set(values: Any) -> set[str]:
    if not isinstance(values, (list, tuple, set)):
        return set()
    return {norm_reg(v) for v in values if v}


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
        return {"ok": False, "rc": -1, "stdout": "", "stderr": str(exc), "elapsed_ms": 0.0}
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


def inspect_sqlite_cache(proj: Path) -> dict[str, Any]:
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
# Summary / Call-Evidence / Trace-LLIL extraction helpers
# ---------------------------------------------------------------------------

def _find_summary(calls_doc: dict[str, Any], callee_va: int) -> dict[str, Any] | None:
    for s in calls_doc.get("summaries") or []:
        if isinstance(s, dict) and s.get("callee") == callee_va:
            return s
    return None


def _summary_input_regs(summary: dict[str, Any]) -> set[str]:
    regs: set[str] = set()
    for inp in summary.get("inputs") or []:
        if isinstance(inp, str):
            regs.add(norm_reg(inp))
        elif isinstance(inp, dict):
            for k in ("register", "reg", "name", "location"):
                if inp.get(k):
                    regs.add(norm_reg(inp[k]))
                    break
    return regs


def _summary_return_reg(summary: dict[str, Any]) -> str | None:
    rv = summary.get("return_value")
    if rv is None:
        return None
    if isinstance(rv, str):
        r = norm_reg(rv)
        return None if r in ("", "void", "none") else r
    if isinstance(rv, dict):
        if rv.get("kind") in ("Void", "void", "None", "none"):
            return None
        for k in ("register", "reg", "source_reg", "location"):
            if rv.get(k):
                return norm_reg(rv[k])
    return "unknown"


def _find_call_evidence(cvalid_doc: dict[str, Any], target_va: int | None = None, site_va: int | None = None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for ce in cvalid_doc.get("call_evidence") or []:
        if not isinstance(ce, dict):
            continue
        if target_va is not None and ce.get("target") != target_va:
            continue
        if site_va is not None and ce.get("site") != site_va:
            continue
        out.append(ce)
    return out


def _find_calls_at(calls_doc: dict[str, Any], site_va: int | None = None, target_va: int | None = None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for c in calls_doc.get("calls") or []:
        if not isinstance(c, dict):
            continue
        if site_va is not None and c.get("site") != site_va:
            continue
        if target_va is not None and c.get("target") != target_va:
            continue
        out.append(c)
    return out


def _span_tuple(src: Any) -> tuple[int, int, int] | None:
    if not isinstance(src, dict):
        return None
    va, foff, ln = src.get("va"), src.get("file"), src.get("len")
    if isinstance(va, int) and isinstance(foff, int) and isinstance(ln, int):
        return (va, foff, ln)
    return None


def _is_trace_opaque(step: dict[str, Any]) -> bool:
    for fld in ("raw", "ssa"):
        v = step.get(fld)
        if (isinstance(v, dict) and "Opaque" in v) or v == "Opaque":
            return True
    return False


def _is_llil_opaque(op: dict[str, Any]) -> bool:
    k = op.get("kind")
    return (isinstance(k, dict) and "OpaqueEffect" in k) or k == "OpaqueEffect"


def _compute_tc_lo(explain_doc: dict[str, Any], calls_doc: dict[str, Any]) -> list[int]:
    tmap: dict[int, list[dict[str, Any]]] = {}
    for blk in (explain_doc.get("traces") or {}).values():
        if isinstance(blk, dict):
            for step in blk.get("steps") or []:
                sp = _span_tuple(step.get("source")) if isinstance(step, dict) else None
                if sp is not None:
                    tmap.setdefault(sp[0], []).append(step)
    lmap: dict[int, list[dict[str, Any]]] = {}
    for blk in ((calls_doc.get("llil") or {}).get("blocks") or []):
        if isinstance(blk, dict):
            for op in blk.get("ops") or []:
                sp = _span_tuple(op.get("source")) if isinstance(op, dict) else None
                if sp is not None:
                    lmap.setdefault(sp[0], []).append(op)
    tc_lo: list[int] = []
    for va in sorted(set(tmap) & set(lmap)):
        t_opq = all(_is_trace_opaque(s) for s in tmap[va])
        l_opq = all(_is_llil_opaque(o) for o in lmap[va])
        if not t_opq and l_opq:
            tc_lo.append(va)
    return tc_lo


def _flow_kind(explain_doc: dict[str, Any]) -> str:
    fl = explain_doc.get("flow")
    if isinstance(fl, dict):
        for k in ("Ready", "Partial", "Unsupported"):
            if k in fl:
                return k
    if isinstance(fl, str):
        return fl
    return "Unknown"


# ---------------------------------------------------------------------------
# Pure Validators (shared between live checks & 44 --self-test detectors)
# ---------------------------------------------------------------------------

def _reg_matches(expected: str, got: str | None) -> bool:
    if got is None:
        return False
    e = norm_reg(expected)
    g = norm_reg(got)
    if e == g:
        return True
    # Accept exact architectural width aliases (e.g., eax <-> rax for 32-bit int return)
    aliases = {
        "rax": {"rax", "eax", "ax", "al"},
        "rdi": {"rdi", "edi", "di", "dil"},
        "rsi": {"rsi", "esi", "si", "sil"},
        "rdx": {"rdx", "edx", "dx", "dl"},
        "rcx": {"rcx", "ecx", "cx", "cl"},
    }
    return e in aliases and g in aliases[e]


def validate_verified_call_summary(
    calls_doc: dict[str, Any],
    callee_va: int,
    *,
    required_inputs: list[str] | None = None,
    forbidden_inputs: list[str] | None = None,
    expected_return_reg: str | None = None,
    forbid_return: bool = False,
    required_preserved: list[str] | None = None,
    required_clobbered: list[str] | None = None,
    forbidden_clobbered: list[str] | None = None,
    label: str = "summary",
) -> list[str]:
    errors: list[str] = []
    s = _find_summary(calls_doc, callee_va)
    if s is None:
        return [f"{label}: missing CallSummary for {hex(callee_va)}"]
    if s.get("status") != "Verified":
        errors.append(f"{label}: callee {hex(callee_va)} expected status='Verified', got {s.get('status')!r} ({s.get('reason')!r})")
    inps = _summary_input_regs(s)
    for r in required_inputs or []:
        if not any(_reg_matches(r, got) for got in inps):
            errors.append(f"{label}: callee {hex(callee_va)} missing input {r!r} (got {sorted(inps)})")
    for r in forbidden_inputs or []:
        if any(_reg_matches(r, got) for got in inps):
            errors.append(f"{label}: callee {hex(callee_va)} fabricated unused ABI input {r!r} (got {sorted(inps)})")
    ret = _summary_return_reg(s)
    if expected_return_reg is not None and not _reg_matches(expected_return_reg, ret):
        errors.append(f"{label}: callee {hex(callee_va)} expected return_reg={expected_return_reg!r}, got {ret!r}")
    if forbid_return and ret is not None:
        errors.append(f"{label}: void callee {hex(callee_va)} falsely fabricated return value {ret!r}")
    pres = norm_reg_set(s.get("preserved_regs"))
    clob = norm_reg_set(s.get("clobbered_regs"))
    for r in required_preserved or []:
        if norm_reg(r) not in pres:
            errors.append(f"{label}: callee {hex(callee_va)} missing preserved_reg {r!r} (got {sorted(pres)})")
    for r in required_clobbered or []:
        if norm_reg(r) not in clob:
            errors.append(f"{label}: callee {hex(callee_va)} missing clobbered_reg {r!r} (got {sorted(clob)})")
    for r in forbidden_clobbered or []:
        if norm_reg(r) in clob:
            errors.append(f"{label}: callee {hex(callee_va)} falsely clobbered callee-saved {r!r}")
    return errors


def validate_call_evidence_verified(
    cvalid_doc: dict[str, Any],
    target_va: int,
    *,
    required_int_args: list[str] | None = None,
    required_fp_args: list[str] | None = None,
    required_return_consumer: str | None = None,
    forbidden_return_consumer: str | None = None,
    require_known_memory: bool = False,
    label: str = "ce_verified",
) -> list[str]:
    errors: list[str] = []
    ces = _find_call_evidence(cvalid_doc, target_va=target_va)
    if not ces:
        return [f"{label}: missing call_evidence for target {hex(target_va)}"]
    ce = ces[0]
    prov = ce.get("provenance")
    if prov != "verified_summary":
        errors.append(f"{label}: target {hex(target_va)} expected provenance='verified_summary', got {prov!r}")
    iargs = norm_reg_set(ce.get("observed_int_args"))
    fargs = norm_reg_set(ce.get("observed_fp_args"))
    for r in required_int_args or []:
        if norm_reg(r) not in iargs:
            errors.append(f"{label}: target {hex(target_va)} missing observed_int_args {r!r} (got {sorted(iargs)})")
    for r in required_fp_args or []:
        if norm_reg(r) not in fargs:
            errors.append(f"{label}: target {hex(target_va)} missing observed_fp_args {r!r} (got {sorted(fargs)})")
    cons = norm_reg_set(ce.get("observed_return_consumers"))
    if required_return_consumer is not None and norm_reg(required_return_consumer) not in cons:
        errors.append(f"{label}: expected return consumer {required_return_consumer!r}, got {sorted(cons)}")
    if forbidden_return_consumer is not None and norm_reg(forbidden_return_consumer) in cons:
        errors.append(f"{label}: void call falsely reported return consumer {forbidden_return_consumer!r}")
    if require_known_memory and ce.get("unknown_memory_effects") is not False:
        errors.append(f"{label}: expected unknown_memory_effects=False for verified target {hex(target_va)}")
    return errors


def validate_clobbered_precall_invalidated(
    calls_doc: dict[str, Any],
    cvalid_doc: dict[str, Any],
    callee_va: int,
    clobbered_reg: str,
    *,
    label: str = "clobber_precall",
) -> list[str]:
    errors: list[str] = []
    cr = norm_reg(clobbered_reg)
    s = _find_summary(calls_doc, callee_va)
    if s is None:
        return [f"{label}: missing summary for {hex(callee_va)}"]
    if cr in norm_reg_set(s.get("preserved_regs")):
        errors.append(f"{label}: clobbered scratch reg {cr!r} falsely marked preserved")
    if cr not in norm_reg_set(s.get("clobbered_regs")):
        errors.append(f"{label}: clobbered scratch reg {cr!r} missing from clobbered_regs")
    ces = _find_call_evidence(cvalid_doc, target_va=callee_va)
    if ces and cr not in norm_reg_set(ces[0].get("assumed_clobbers")):
        errors.append(f"{label}: call_evidence missing {cr!r} in assumed_clobbers")
    return errors


def validate_tail_forwarding(
    cvalid_doc: dict[str, Any],
    target_va: int,
    *,
    require_verified_target: bool = True,
    label: str = "tail_fwd",
) -> list[str]:
    errors: list[str] = []
    if cvalid_doc.get("forwarded_tail_call") is not True:
        errors.append(f"{label}: expected forwarded_tail_call=True, got {cvalid_doc.get('forwarded_tail_call')!r}")
    tail_ces = [c for c in (cvalid_doc.get("call_evidence") or []) if isinstance(c, dict) and c.get("tail") is True]
    if not tail_ces:
        return errors + [f"{label}: call_evidence missing tail=True entry"]
    tce = tail_ces[0]
    if tce.get("target") != target_va:
        errors.append(f"{label}: tail target expected {hex(target_va)}, got {tce.get('target')!r}")
    if require_verified_target and tce.get("provenance") != "verified_summary":
        errors.append(f"{label}: tail call expected provenance='verified_summary', got {tce.get('provenance')!r}")
    return errors


def validate_diamond_summary_reuse(
    calls_doc: dict[str, Any],
    target_va: int,
    *,
    label: str = "diamond_reuse",
) -> list[str]:
    errors: list[str] = []
    calls = _find_calls_at(calls_doc, target_va=target_va)
    if len(calls) < 2:
        return [f"{label}: expected >= 2 calls to {hex(target_va)}, got {len(calls)}"]
    if not any(bool(c.get("summary_reused")) for c in calls):
        errors.append(f"{label}: expected at least one call with summary_reused=True")
    provs = [tuple(sorted(str(p) for p in (c.get("provenance") or []))) for c in calls]
    if any(len(p) == 0 for p in provs):
        errors.append(f"{label}: missing per-site provenance on reused call")
    elif len(set(provs)) < 2:
        errors.append(f"{label}: reused call sites did not preserve distinct provenance")
    return errors


def validate_modref_write_effect(
    calls_doc: dict[str, Any],
    callee_va: int,
    *,
    base_reg: str,
    offset: int,
    width_bits: int,
    label: str = "modref_write",
) -> list[str]:
    errors: list[str] = []
    s = _find_summary(calls_doc, callee_va)
    if s is None:
        return [f"{label}: missing summary for {hex(callee_va)}"]
    if s.get("status") != "Verified":
        errors.append(f"{label}: callee {hex(callee_va)} expected Verified, got {s.get('status')!r}")
    mem = s.get("memory") or {}
    if mem.get("kind") != "Proven":
        return errors + [f"{label}: expected memory.kind='Proven', got {mem.get('kind')!r}"]
    matched = False
    for eff in mem.get("effects") or []:
        if not isinstance(eff, dict):
            continue
        if (
            str(eff.get("direction", "")).lower() == "write"
            and norm_reg(eff.get("base_register")) == norm_reg(base_reg)
            and eff.get("offset") == offset
            and eff.get("width_bits") == width_bits
            and bool(eff.get("verified"))
        ):
            matched = True
            break
    if not matched:
        errors.append(f"{label}: missing verified write effect {base_reg}+{offset}:{width_bits} in {mem.get('effects')!r}")
    return errors


def validate_opaque_barrier_call(
    calls_doc: dict[str, Any],
    cvalid_doc: dict[str, Any] | None,
    site_va: int,
    *,
    label: str = "opaque_barrier",
) -> list[str]:
    errors: list[str] = []
    calls = _find_calls_at(calls_doc, site_va=site_va)
    if not calls:
        errors.append(f"{label}: missing call record at {hex(site_va)}")
    else:
        c = calls[0]
        if bool(c.get("verified")):
            errors.append(f"{label}: opaque call at {hex(site_va)} falsely marked verified=True")
        if not bool(c.get("memory_barrier")):
            errors.append(f"{label}: opaque call at {hex(site_va)} missing memory_barrier=True")
    if cvalid_doc is not None:
        ces = _find_call_evidence(cvalid_doc, site_va=site_va)
        if ces:
            ce = ces[0]
            if ce.get("provenance") == "verified_summary":
                errors.append(f"{label}: opaque call at {hex(site_va)} falsely got provenance='verified_summary'")
            if ce.get("unknown_memory_effects") is not True:
                errors.append(f"{label}: opaque call at {hex(site_va)} expected unknown_memory_effects=True")
    return errors


def validate_bounded_indirect_call(
    calls_doc: dict[str, Any],
    site_va: int,
    expected_targets: list[int],
    *,
    required_joined_clobbers: list[str] | None = None,
    label: str = "bounded_indirect",
) -> list[str]:
    errors: list[str] = []
    calls = _find_calls_at(calls_doc, site_va=site_va)
    if not calls:
        return [f"{label}: missing call record at {hex(site_va)}"]
    c = calls[0]
    found_targets: set[int] = set()
    if isinstance(c.get("target"), int):
        found_targets.add(c["target"])
    for key in ("targets", "bounded_targets", "possible_targets"):
        val = c.get(key)
        if isinstance(val, list):
            for t in val:
                if isinstance(t, int):
                    found_targets.add(t)
    exp_set = set(expected_targets)
    if not exp_set.issubset(found_targets):
        errors.append(f"{label}: expected bounded targets {sorted(hex(x) for x in exp_set)}, got {sorted(hex(x) for x in found_targets)}")
    if not bool(c.get("verified")):
        errors.append(f"{label}: bounded verified indirect call at {hex(site_va)} was not marked verified=True")
    if required_joined_clobbers:
        clobs = norm_reg_set(c.get("clobbered_regs") or c.get("joined_clobbers"))
        for tva in expected_targets:
            s = _find_summary(calls_doc, tva)
            if s:
                clobs |= norm_reg_set(s.get("clobbered_regs"))
        for r in required_joined_clobbers:
            if norm_reg(r) not in clobs:
                errors.append(f"{label}: joined clobbers missing {r!r} from alternative callee (got {sorted(clobs)})")
    return errors


def validate_unresolved_indirect_call(
    calls_doc: dict[str, Any],
    site_va: int,
    *,
    label: str = "unresolved_indirect",
) -> list[str]:
    errors: list[str] = []
    calls = _find_calls_at(calls_doc, site_va=site_va)
    if not calls:
        return [f"{label}: missing call record at {hex(site_va)}"]
    c = calls[0]
    if bool(c.get("verified")):
        errors.append(f"{label}: unresolved/mixed indirect call at {hex(site_va)} falsely marked verified=True")
    if not bool(c.get("memory_barrier")):
        errors.append(f"{label}: unresolved/mixed indirect call at {hex(site_va)} missing memory_barrier=True")
    return errors


def validate_recursive_summary(
    calls_doc: dict[str, Any],
    callee_va: int,
    *,
    label: str = "recursive",
) -> list[str]:
    errors: list[str] = []
    s = _find_summary(calls_doc, callee_va)
    if s is not None:
        if s.get("status") != "Recursive":
            errors.append(f"{label}: callee {hex(callee_va)} expected status='Recursive', got {s.get('status')!r}")
        if s.get("preserved_regs") or []:
            errors.append(f"{label}: recursive callee {hex(callee_va)} forged preserved_regs={s.get('preserved_regs')!r}")
        if (s.get("memory") or {}).get("kind") != "UnknownBarrier":
            errors.append(f"{label}: recursive callee {hex(callee_va)} expected memory.kind='UnknownBarrier'")
        return errors
    # Also accept recursion reported directly on call entries targeting callee_va (e.g. root self/mutual cycle)
    rec_calls = [c for c in (calls_doc.get("calls") or []) if isinstance(c, dict) and (c.get("summary_status") == "Recursive" or "recursive" in str(c.get("status", "")).lower())]
    if not rec_calls:
        return [f"{label}: missing summary or recursive call record for {hex(callee_va)}"]
    for c in rec_calls:
        if bool(c.get("verified")):
            errors.append(f"{label}: recursive call at {c.get('site')} falsely marked verified=True")
        if c.get("preserved_regs") or []:
            errors.append(f"{label}: recursive call at {c.get('site')} forged preserved_regs={c.get('preserved_regs')!r}")
        if not bool(c.get("memory_barrier")):
            errors.append(f"{label}: recursive call at {c.get('site')} missing memory_barrier=True")
    return errors


def validate_evidence_separation(
    cvalid_doc: dict[str, Any],
    *,
    verified_target_va: int,
    import_name: str,
    label: str = "evidence_sep",
) -> list[str]:
    errors: list[str] = []
    v_ces = _find_call_evidence(cvalid_doc, target_va=verified_target_va)
    if not v_ces:
        errors.append(f"{label}: missing call_evidence for verified internal target {hex(verified_target_va)}")
    elif v_ces[0].get("provenance") != "verified_summary":
        errors.append(f"{label}: internal target {hex(verified_target_va)} expected provenance='verified_summary', got {v_ces[0].get('provenance')!r}")

    imp_ces = [c for c in (cvalid_doc.get("call_evidence") or []) if isinstance(c, dict) and c.get("import_name") == import_name]
    if not imp_ces:
        errors.append(f"{label}: missing call_evidence for import {import_name!r}")
    elif imp_ces[0].get("provenance") == "verified_summary":
        errors.append(f"{label}: imported call {import_name!r} misclassified as verified_summary!")
    return errors


def validate_assumption_accounting(
    summary_doc: dict[str, Any],
    *,
    expected_unverified_internal: int | None = None,
    min_unverified_internal: int | None = None,
    require_imported: bool = False,
    label: str = "assumptions",
) -> list[str]:
    errors: list[str] = []
    asmp = summary_doc.get("assumptions")
    if not isinstance(asmp, dict):
        return [f"{label}: summary JSON missing 'assumptions' object"]
    unv = asmp.get("unverified_internal_abi_calls")
    if not isinstance(unv, int):
        return [f"{label}: assumptions.unverified_internal_abi_calls missing or non-int ({unv!r})"]
    if expected_unverified_internal is not None and unv != expected_unverified_internal:
        errors.append(f"{label}: expected unverified_internal_abi_calls={expected_unverified_internal}, got {unv}")
    if min_unverified_internal is not None and unv < min_unverified_internal:
        errors.append(f"{label}: expected unverified_internal_abi_calls >= {min_unverified_internal}, got {unv}")
    if require_imported and not (asmp.get("imported_calls") or []):
        errors.append(f"{label}: expected non-empty assumptions.imported_calls")
    return errors


def validate_full_corpus_r41818(
    *,
    ready_count: int,
    lost_ready: list[str],
    ready_tc_lo: int,
    unver_abi_fns: int,
    unver_abi_occ: int,
    min_ready: int = 442,
    max_ready_tc_lo: int = 0,
    baseline_unver_fns: int = 341,
    baseline_unver_occ: int = 2048,
    label: str = "full_corpus",
) -> list[str]:
    errors: list[str] = []
    if ready_count < min_ready:
        errors.append(f"{label}: Ready count regressed: {ready_count} < {min_ready}")
    if lost_ready:
        errors.append(f"{label}: lost {len(lost_ready)} previously Ready root(s): {lost_ready[:5]}")
    if ready_tc_lo > max_ready_tc_lo:
        errors.append(f"{label}: Ready TC/LO regressed: {ready_tc_lo} > {max_ready_tc_lo}")
    if unver_abi_fns >= baseline_unver_fns:
        errors.append(f"{label}: unverified_internal_abi Ready functions did not decrease ({unver_abi_fns} >= {baseline_unver_fns})")
    if unver_abi_occ >= baseline_unver_occ:
        errors.append(f"{label}: unverified_internal_abi occurrences did not decrease ({unver_abi_occ} >= {baseline_unver_occ})")
    return errors


def validate_analysis_version(ver: Any, *, min_version: int = EXPECTED_MIN_ANALYSIS_VERSION, label: str = "version") -> list[str]:
    if not isinstance(ver, int) or ver < min_version:
        return [f"{label}: ANALYSIS_VERSION expected >= {min_version}, got {ver!r}"]
    return []


def validate_stale_cache_recovery(
    sqlite_info: dict[str, Any],
    show_stdout: str,
    *,
    note_text: str,
    rename_to: str,
    stale_last_used_before: list[int],
    stale_last_used_after: list[int],
    output_matches_nocache: bool,
    min_version: int = EXPECTED_MIN_ANALYSIS_VERSION,
    label: str = "cache_recovery",
) -> list[str]:
    errors: list[str] = []
    if sqlite_info.get("user_version") != EXPECTED_SCHEMA_VERSION:
        errors.append(f"{label}: expected user_version={EXPECTED_SCHEMA_VERSION}, got {sqlite_info.get('user_version')!r}")
    versions = sqlite_info.get("analysis_versions") or []
    if not any(isinstance(v, int) and v >= min_version for v in versions):
        errors.append(f"{label}: no fresh analysis_version >= {min_version} row written (got {versions!r})")
    if not stale_last_used_before:
        errors.append(f"{label}: poisoned stale v24 row was not staged")
    elif stale_last_used_after != stale_last_used_before:
        errors.append(f"{label}: stale v24 row last_used changed ({stale_last_used_before} -> {stale_last_used_after}), indicating reuse")
    if not output_matches_nocache:
        errors.append(f"{label}: post-poison explain output did not match fresh --no-cache output")
    if note_text not in show_stdout:
        errors.append(f"{label}: analyst note {note_text!r} lost after cache invalidation")
    if rename_to not in show_stdout:
        errors.append(f"{label}: analyst rename {rename_to!r} lost after cache invalidation")
    return errors


def validate_determinism(stdout_a: str, stdout_b: str, *, label: str = "determinism") -> list[str]:
    if stdout_a != stdout_b:
        return [f"{label}: repeated runs produced non-identical output ({len(stdout_a)} vs {len(stdout_b)} bytes)"]
    return []


def validate_mcp_parity(
    *,
    desc: dict[str, Any] | None,
    entities: dict[str, Any] | None,
    listing: dict[str, Any] | None,
    expected_root_va: str,
    label: str = "mcp_parity",
) -> list[str]:
    errors: list[str] = []
    if not isinstance(desc, dict) or not desc.get("view"):
        errors.append(f"{label}: describe_view missing 'view' digest")
    if not isinstance(entities, dict) or not (entities.get("records") or []):
        errors.append(f"{label}: list_entities returned empty records for {expected_root_va}")
    if not isinstance(listing, dict) or not listing:
        errors.append(f"{label}: get_listing returned empty payload")
    else:
        txt = json.dumps(listing)
        exp_norm = norm_hex(expected_root_va)
        if exp_norm and exp_norm.removeprefix("0x") not in txt.lower() and str(int(exp_norm, 16)) not in txt:
            errors.append(f"{label}: get_listing did not reference root VA {expected_root_va}")
    return errors


# ---------------------------------------------------------------------------
# Live stdio MCP client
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
                "clientInfo": {"name": "revium-r41818-scorer", "version": "1.0"},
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

    def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        resp = self.request("tools/call", {"name": name, "arguments": arguments})
        if "error" in resp:
            return None, str(resp["error"].get("message") or resp["error"])
        res = resp.get("result") or {}
        if res.get("isError"):
            content = res.get("content") or []
            txt = content[0].get("text", "") if content and isinstance(content[0], dict) else str(res)
            return None, txt
        return res.get("structuredContent") or {}, None


# ---------------------------------------------------------------------------
# C99 Compilation & Linked Truth-Vector Harness Helpers
# ---------------------------------------------------------------------------

def _param_type_only(param: str) -> str:
    s = param.strip()
    m = re.match(r"^(.*?)(\s*\*\s*|\s+)([A-Za-z_][A-Za-z0-9_]*)$", s)
    if m and m.group(1).strip() and m.group(3) not in C_TYPE_KEYWORDS:
        sep = m.group(2).strip()
        return f"{m.group(1).strip()} {sep}".strip() if sep else m.group(1).strip()
    return s


def _parse_sig(sig: str) -> tuple[str, list[str]] | None:
    m = C_SIG_RE.match(sig.strip())
    if not m:
        return None
    fn_name = m.group(1)
    plist = [_param_type_only(p) for p in m.group(2).split(",") if p.strip() and p.strip() != "void"]
    return fn_name, plist


def _compile_and_run_c99(
    cc: str,
    harness_src: str,
    tmp: Path,
    tag: str,
    *,
    extra_c_files: list[Path] | None = None,
    require_zero_warnings: bool = True,
) -> list[str]:
    c_path = tmp / f"{tag}.c"
    exe_path = tmp / (f"{tag}.exe" if os.name == "nt" else tag)
    c_path.write_text(harness_src, encoding="utf-8")
    srcs = [str(c_path)] + [str(p) for p in (extra_c_files or [])]
    cmd = [cc, "-std=c99", "-Wall", "-Wextra", "-O2", *srcs, "-o", str(exe_path)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        return [f"{tag}: gcc compile failed (rc={proc.returncode}): {proc.stderr.strip()[:260]}"]
    if require_zero_warnings and "warning:" in proc.stderr.lower():
        return [f"{tag}: gcc emitted warnings: {proc.stderr.strip()[:240]}"]
    run = subprocess.run([str(exe_path)], capture_output=True, text=True, timeout=15)
    if run.returncode != 0:
        return [f"{tag}: truth vector FAILED (rc={run.returncode}): {(run.stderr or run.stdout).strip()[:260]}"]
    return []


EXTERN_SUB_RE = re.compile(r"^\s*extern\s+[^;]*\bsub_([0-9a-fA-F]+)\s*\([^;]*;\s*$", re.MULTILINE)


def _fetch_linked_callee_files(cli: Path, bpath: Path, src: str, tmp: Path, tag: str, cc: str) -> tuple[list[Path], list[str]]:
    extra: list[Path] = []
    errors: list[str] = []
    seen: set[str] = set()
    # Exclude any function already defined in `src` (e.g. root self-recursion).
    for dm in re.finditer(r"^\s*(?:static\s+)?[^\n;=]*\bsub_([0-9a-fA-F]+)\s*\([^;]*\)\s*\{", src, re.MULTILINE):
        seen.add(dm.group(1).lower())
    queue: list[str] = [src]
    max_callees = 32
    while queue and len(extra) < max_callees:
        cur_src = queue.pop(0)
        for m in EXTERN_SUB_RE.finditer(cur_src):
            va_s = m.group(1).lower()
            if va_s in seen:
                continue
            seen.add(va_s)
            if len(extra) >= max_callees:
                break
            va_hex = f"0x{va_s}"
            cdoc, cerr = _fetch_cvalid(cli, bpath, va_hex, f"{tag}.callee_{va_s}")
            if cerr or cdoc is None or cdoc.get("status") != "ready" or not isinstance(cdoc.get("source"), str):
                errors.append(f"{tag}: callee {va_hex} not ready for linking ({cerr or (cdoc or {}).get('status')!r})")
                continue
            cp = tmp / f"{tag}_callee_{va_s}.c"
            cp.write_text(cdoc["source"], encoding="utf-8")
            ce = _compile_c_obj_check(cc, cdoc["source"], tmp, f"{tag}_callee_{va_s}")
            if ce:
                errors.extend(ce)
                continue
            extra.append(cp)
            queue.append(cdoc["source"])
    return extra, errors


def _compile_c_obj_check(cc: str, source: str, tmp: Path, tag: str) -> list[str]:
    c_path = tmp / f"{tag}_chk.c"
    o_path = tmp / f"{tag}_chk.o"
    c_path.write_text(source, encoding="utf-8")
    proc = subprocess.run([cc, "-std=c99", "-Wall", "-Wextra", "-c", str(c_path), "-o", str(o_path)], capture_output=True, text=True, timeout=20)
    if proc.returncode != 0:
        return [f"{tag}: -c compile failed: {proc.stderr.strip()[:220]}"]
    if "warning:" in proc.stderr.lower():
        return [f"{tag}: -c emitted warnings: {proc.stderr.strip()[:220]}"]
    return []


def _build_truth_harness(fn_name: str, plist: list[str], source: str, kind: str, is_pe: bool) -> tuple[str | None, str | None]:
    hdr = "#include <stdint.h>\n#include <stdio.h>\n#include <string.h>\n#include <math.h>\n"
    write_off = 8 if is_pe else 4
    if kind == "g1_mixed_fp":
        if not plist:
            return None, "missing param"
        body = f"""
int main(void) {{
    const int32_t xs[3] = {{ 0, 4, -2 }};
    const double exps[3] = {{ 3.75, 7.75, 1.75 }};
    for (int i = 0; i < 3; ++i) {{
        double got = (double){fn_name}(({plist[0]})(int64_t)xs[i]);
        if (got != exps[i]) {{ fprintf(stderr, "mixed_fp[%d]: got %f exp %f\\n", i, got, exps[i]); return 1; }}
    }}
    return 0;
}}"""
    elif kind == "g1_mixed_int":
        if not plist:
            return None, "missing param"
        body = f"""
int main(void) {{
    const int32_t xs[3] = {{ 0, 10, -5 }};
    const int32_t exps[3] = {{ 2, 12, -3 }};
    for (int i = 0; i < 3; ++i) {{
        int32_t got = (int32_t)(uint32_t){fn_name}(({plist[0]})(uint32_t)xs[i]);
        if (got != exps[i]) {{ fprintf(stderr, "mixed_int[%d]: got %d exp %d\\n", i, got, exps[i]); return 1; }}
    }}
    return 0;
}}"""
    elif kind == "g1_callee_saved":
        if len(plist) < 2:
            return None, f"expected >=2 params, got {plist}"
        body = f"""
int main(void) {{
    const uint32_t as[2] = {{ 3u, 0u }};
    const uint32_t bs[2] = {{ 4u, 0u }};
    const uint32_t exps[2] = {{ 21u, 11u }};
    for (int i = 0; i < 2; ++i) {{
        uint32_t got = (uint32_t){fn_name}(({plist[0]})as[i], ({plist[1]})bs[i]);
        if (got != exps[i]) {{ fprintf(stderr, "cs[%d]: got %u exp %u\\n", i, got, exps[i]); return 1; }}
    }}
    return 0;
}}"""
    elif kind == "g2_value":
        if not plist:
            return None, "missing param"
        body = f"""
int main(void) {{
    const uint32_t xs[2] = {{ 0u, 5u }};
    const uint32_t exps[2] = {{ 10u, 15u }};
    for (int i = 0; i < 2; ++i) {{
        uint32_t got = (uint32_t){fn_name}(({plist[0]})xs[i]);
        if (got != exps[i]) {{ fprintf(stderr, "val[%d]: got %u exp %u\\n", i, got, exps[i]); return 1; }}
    }}
    return 0;
}}"""
    elif kind == "g2_void_scratch":
        if len(plist) < 2:
            return None, f"expected >=2 params, got {plist}"
        body = f"""
int main(void) {{
    uint32_t buf[4] = {{ 0xdeadbeefu, 0u, 0u, 0u }};
    uint32_t got = (uint32_t){fn_name}(({plist[0]})(uintptr_t)buf, ({plist[1]})0x1234u);
    if (got != 0x1234u || buf[0] != 0x1234u) {{
        fprintf(stderr, "void_scratch: got=0x%x buf[0]=0x%x\\n", got, buf[0]); return 1;
    }}
    return 0;
}}"""
    elif kind == "g3_caller_const":
        args = ", ".join(f"({t})0" for t in plist)
        body = f"""
int main(void) {{
    uint32_t got = (uint32_t){fn_name}({args});
    if (got != 26u) {{ fprintf(stderr, "caller_const: got %u exp 26\\n", got); return 1; }}
    return 0;
}}"""
    elif kind == "g3_caller_reg":
        if len(plist) < 2:
            return None, f"expected >=2 params, got {plist}"
        body = f"""
int main(void) {{
    const uint32_t as[2] = {{ 2u, 5u }};
    const uint32_t bs[2] = {{ 3u, 10u }};
    const uint32_t exps[2] = {{ 18u, 50u }};
    for (int i = 0; i < 2; ++i) {{
        uint32_t got = (uint32_t){fn_name}(({plist[0]})as[i], ({plist[1]})bs[i]);
        if (got != exps[i]) {{ fprintf(stderr, "caller_reg[%d]: got %u exp %u\\n", i, got, exps[i]); return 1; }}
    }}
    return 0;
}}"""
    elif kind == "g3_tail_caller":
        if len(plist) < 2:
            return None, f"expected >=2 params, got {plist}"
        body = f"""
int main(void) {{
    const uint32_t as[2] = {{ 2u, 0u }};
    const uint32_t bs[2] = {{ 3u, 7u }};
    const uint32_t exps[2] = {{ 12u, 10u }};
    for (int i = 0; i < 2; ++i) {{
        uint32_t got = (uint32_t){fn_name}(({plist[0]})as[i], ({plist[1]})bs[i]);
        if (got != exps[i]) {{ fprintf(stderr, "tail[%d]: got %u exp %u\\n", i, got, exps[i]); return 1; }}
    }}
    return 0;
}}"""
    elif kind == "g4_disjoint_survives":
        if len(plist) < 2:
            return None, f"expected >=2 params, got {plist}"
        body = f"""
int main(void) {{
    uint8_t buf[16];
    memset(buf, 0, sizeof(buf));
    uint32_t got = (uint32_t){fn_name}(({plist[0]})(uintptr_t)buf, ({plist[1]})0x7777u);
    uint32_t w = 0;
    memcpy(&w, buf + {write_off}, 4);
    if (got != 0x1111u || w != 0x7777u) {{
        fprintf(stderr, "disjoint: got=0x%x w=0x%x\\n", got, w); return 1;
    }}
    return 0;
}}"""
    elif kind == "g4_updated_offset":
        if len(plist) < 2:
            return None, f"expected >=2 params, got {plist}"
        body = f"""
int main(void) {{
    uint8_t buf[16];
    memset(buf, 0, sizeof(buf));
    uint32_t got = (uint32_t){fn_name}(({plist[0]})(uintptr_t)buf, ({plist[1]})0x9988u);
    if (got != 0x9988u) {{ fprintf(stderr, "updated: got=0x%x exp=0x9988\\n", got); return 1; }}
    return 0;
}}"""
    elif kind == "g6_loop_verified":
        if not plist:
            return None, "missing param"
        body = f"""
int main(void) {{
    const int32_t ns[3] = {{ 0, 4, 5 }};
    const uint32_t exps[3] = {{ 0u, 18u, 25u }};
    for (int i = 0; i < 3; ++i) {{
        uint32_t got = (uint32_t){fn_name}(({plist[0]})ns[i]);
        if (got != exps[i]) {{ fprintf(stderr, "loop[%d]: got %u exp %u\\n", i, got, exps[i]); return 1; }}
    }}
    return 0;
}}"""
    elif kind == "g7_trace_chain":
        if len(plist) < 2:
            return None, f"expected >=2 params, got {plist}"
        body = f"""
int main(void) {{
    uint8_t buf[16];
    const uint32_t xs[2] = {{ 0u, 10u }};
    const uint32_t exps[2] = {{ 20u, 30u }};
    for (int i = 0; i < 2; ++i) {{
        memset(buf, 0, sizeof(buf));
        uint32_t got = (uint32_t){fn_name}(({plist[0]})(uintptr_t)buf, ({plist[1]})xs[i]);
        uint32_t w = 0;
        memcpy(&w, buf + 4, 4);
        if (got != exps[i] || w != xs[i] + 13u) {{
            fprintf(stderr, "chain[%d]: got=%u w=%u\\n", i, got, w); return 1;
        }}
    }}
    return 0;
}}"""
    else:
        return None, f"unknown harness kind {kind!r}"
    return hdr + source + "\n" + body + "\n", None


# ---------------------------------------------------------------------------
# CLI query helpers
# ---------------------------------------------------------------------------

def _fetch_calls(cli: Path, bpath: Path, va_hex: str, label: str) -> tuple[dict[str, Any] | None, str | None]:
    return load_json_stdout(run_cmd(cli, [str(bpath), "calls", "--start", va_hex, "--summaries", "--json"]), label)


def _fetch_cvalid(cli: Path, bpath: Path, va_hex: str, label: str) -> tuple[dict[str, Any] | None, str | None]:
    return load_json_stdout(run_cmd(cli, [str(bpath), "pseudocode", "--start", va_hex, "--c-valid", "--json"]), label)


def _fetch_summary(cli: Path, bpath: Path, va_hex: str, label: str) -> tuple[dict[str, Any] | None, str | None]:
    return load_json_stdout(run_cmd(cli, [str(bpath), "summary", "--start", va_hex, "--local", "--json"]), label)


def _fetch_explain(cli: Path, bpath: Path, va_hex: str, label: str) -> tuple[dict[str, Any] | None, str | None]:
    return load_json_stdout(run_cmd(cli, [str(bpath), "explain", "--start", va_hex, "--local", "--json"]), label)


# ---------------------------------------------------------------------------
# 10 Frozen Blind Control Groups
# ---------------------------------------------------------------------------

def eval_g1_abi_mixed_args(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    for tag, fname in (("elf", "g1_abi_mixed_args.elf"), ("pe", "g1_abi_mixed_args.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        fns = fx["functions"]

        # Mixed int+FP returning double & int
        for caller_name, callee_name in (
            ("fn_mixed_fp_caller", "fn_mixed_fp_callee"),
            ("fn_mixed_int_caller", "fn_mixed_int_callee"),
        ):
            cm = fns[caller_name]
            km = fns[callee_name]
            cl, e1 = _fetch_calls(cli, bpath, cm["va_hex"], f"g1.{tag}.{caller_name}.calls")
            cv, e2 = _fetch_cvalid(cli, bpath, cm["va_hex"], f"g1.{tag}.{caller_name}.cvalid")
            if e1 or cl is None:
                errors.append(e1 or f"g1.{tag}.{caller_name} calls missing")
            else:
                errors.extend(validate_verified_call_summary(
                    cl, km["va"],
                    required_inputs=km["expected_int_inputs"] + km["expected_fp_inputs"],
                    expected_return_reg=km["expected_return_reg"],
                    label=f"g1.{tag}.{callee_name}",
                ))
            if e2 or cv is None:
                errors.append(e2 or f"g1.{tag}.{caller_name} cvalid missing")
            else:
                errors.extend(validate_call_evidence_verified(
                    cv, km["va"],
                    required_int_args=cm["expected_int_inputs"],
                    required_fp_args=cm["expected_fp_args"],
                    label=f"g1.{tag}.{caller_name}.ce",
                ))

        # Callee-saved register preservation
        cs_caller = fns["fn_callee_saved_caller"]
        cs_callee = fns["fn_callee_saved_callee"]
        cl_cs, e_cs = _fetch_calls(cli, bpath, cs_caller["va_hex"], f"g1.{tag}.cs.calls")
        if e_cs or cl_cs is None:
            errors.append(e_cs or f"g1.{tag}.cs calls missing")
        else:
            errors.extend(validate_verified_call_summary(
                cl_cs, cs_callee["va"],
                required_preserved=cs_callee["expected_preserved"],
                required_clobbered=cs_callee["expected_clobbered"],
                forbidden_clobbered=cs_callee["forbidden_clobbered"],
                label=f"g1.{tag}.cs",
            ))

        # Negative: unused ABI slot must not fabricate parameter
        un_caller = fns["neg_unused_slot_caller"]
        un_callee = fns["fn_unary_callee"]
        cl_un, e_un = _fetch_calls(cli, bpath, un_caller["va_hex"], f"g1.{tag}.unused.calls")
        if e_un or cl_un is None:
            errors.append(e_un or f"g1.{tag}.unused calls missing")
        else:
            errors.extend(validate_verified_call_summary(
                cl_un, un_callee["va"],
                required_inputs=un_callee["expected_int_inputs"],
                forbidden_inputs=un_callee["forbidden_inputs"],
                label=f"g1.{tag}.unused_slot",
            ))
    return _summary(not errors, errors)


def eval_g2_void_vs_return_clobber(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    for tag, fname in (("elf", "g2_void_vs_return_clobber.elf"), ("pe", "g2_void_vs_return_clobber.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        fns = fx["functions"]

        # Positive: consumed return (accept either verified call_evidence or fully inlined verified leaf)
        vc = fns["fn_value_caller"]
        vk = fns["fn_value_callee"]
        cl, e1 = _fetch_calls(cli, bpath, vc["va_hex"], f"g2.{tag}.val.calls")
        cv, e2 = _fetch_cvalid(cli, bpath, vc["va_hex"], f"g2.{tag}.val.cvalid")
        if e1 or cl is None:
            errors.append(e1 or f"g2.{tag}.val calls missing")
        else:
            errors.extend(validate_verified_call_summary(cl, vk["va"], expected_return_reg="rax", label=f"g2.{tag}.val_callee"))
        if e2 or cv is None:
            errors.append(e2 or f"g2.{tag}.val cvalid missing")
        elif _find_call_evidence(cv, target_va=vk["va"]):
            errors.extend(validate_call_evidence_verified(cv, vk["va"], required_return_consumer="rax", label=f"g2.{tag}.val_caller"))
        elif cv.get("status") != "ready":
            errors.append(f"g2.{tag}.val_caller: neither call_evidence nor ready inlined C99")

        # Negatives: void callee leaving scratch rax or xmm0
        for cname, kname, scratch in (
            ("fn_void_scratch_caller", "fn_void_scratch_callee", "rax"),
            ("fn_void_fp_scratch_caller", "fn_void_fp_scratch_callee", "xmm0"),
        ):
            cm = fns[cname]
            km = fns[kname]
            cl_v, ev1 = _fetch_calls(cli, bpath, cm["va_hex"], f"g2.{tag}.{cname}.calls")
            cv_v, ev2 = _fetch_cvalid(cli, bpath, cm["va_hex"], f"g2.{tag}.{cname}.cvalid")
            if ev1 or cl_v is None:
                errors.append(ev1 or f"g2.{tag}.{cname} calls missing")
            else:
                errors.extend(validate_verified_call_summary(cl_v, km["va"], forbid_return=True, label=f"g2.{tag}.{kname}"))
            if ev2 or cv_v is None:
                errors.append(ev2 or f"g2.{tag}.{cname} cvalid missing")
            else:
                errors.extend(validate_call_evidence_verified(
                    cv_v, km["va"], forbidden_return_consumer=scratch, label=f"g2.{tag}.{cname}.ce",
                ))

        # Negative: volatile scratch reg clobber invalidating pre-call value
        nc = fns["neg_clobbered_precall_caller"]
        nk = fns["fn_clobber_callee"]
        cl_c, ec1 = _fetch_calls(cli, bpath, nc["va_hex"], f"g2.{tag}.clob.calls")
        cv_c, ec2 = _fetch_cvalid(cli, bpath, nc["va_hex"], f"g2.{tag}.clob.cvalid")
        if ec1 or ec2 or cl_c is None or cv_c is None:
            errors.append(ec1 or ec2 or f"g2.{tag}.clob missing")
        else:
            errors.extend(validate_clobbered_precall_invalidated(cl_c, cv_c, nk["va"], nc["clobbered_reg"], label=f"g2.{tag}.clob"))
    return _summary(not errors, errors)


def eval_g3_tail_and_multicaller(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    for tag, fname in (("elf", "g3_tail_and_multicaller.elf"), ("pe", "g3_tail_and_multicaller.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        fns = fx["functions"]
        shared_va = fns["fn_shared_target"]["va"]

        # Tail forwarding
        tf = fns["fn_tail_forward"]
        cv_tf, e_tf = _fetch_cvalid(cli, bpath, tf["va_hex"], f"g3.{tag}.tail.cvalid")
        if e_tf or cv_tf is None:
            errors.append(e_tf or f"g3.{tag}.tail cvalid missing")
        else:
            errors.extend(validate_tail_forwarding(cv_tf, shared_va, require_verified_target=True, label=f"g3.{tag}.tail"))

        # Multi-caller distinct bindings sharing same callee (verified call_evidence OR inlined verified summary)
        for cname in ("fn_caller_const", "fn_caller_reg"):
            cm = fns[cname]
            cl_m, eclm = _fetch_calls(cli, bpath, cm["va_hex"], f"g3.{tag}.{cname}.calls")
            cv_m, em = _fetch_cvalid(cli, bpath, cm["va_hex"], f"g3.{tag}.{cname}.cvalid")
            if em or cv_m is None:
                errors.append(em or f"g3.{tag}.{cname} cvalid missing")
            elif _find_call_evidence(cv_m, target_va=shared_va):
                errors.extend(validate_call_evidence_verified(cv_m, shared_va, label=f"g3.{tag}.{cname}"))
            elif eclm or cl_m is None:
                errors.append(eclm or f"g3.{tag}.{cname} missing call_evidence and calls JSON")
            else:
                errors.extend(validate_verified_call_summary(cl_m, shared_va, label=f"g3.{tag}.{cname}.inlined"))

        # Diamond reuse with distinct per-site provenance
        dm = fns["fn_diamond_reuse"]
        cl_d, ed = _fetch_calls(cli, bpath, dm["va_hex"], f"g3.{tag}.diamond.calls")
        if ed or cl_d is None:
            errors.append(ed or f"g3.{tag}.diamond calls missing")
        else:
            errors.extend(validate_diamond_summary_reuse(cl_d, shared_va, label=f"g3.{tag}.diamond"))
    return _summary(not errors, errors)


def eval_g4_modref_byte_ranges(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    for tag, fname in (("elf", "g4_modref_byte_ranges.elf"), ("pe", "g4_modref_byte_ranges.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        fns = fx["functions"]

        wf = fns["fn_write_field"]
        for cname in ("fn_disjoint_survives_caller", "fn_updated_offset_caller"):
            cm = fns[cname]
            cl, e1 = _fetch_calls(cli, bpath, cm["va_hex"], f"g4.{tag}.{cname}.calls")
            cv, e2 = _fetch_cvalid(cli, bpath, cm["va_hex"], f"g4.{tag}.{cname}.cvalid")
            if e1 or cl is None:
                errors.append(e1 or f"g4.{tag}.{cname} calls missing")
            else:
                errors.extend(validate_modref_write_effect(
                    cl, wf["va"],
                    base_reg=wf["expected_write_base"],
                    offset=wf["expected_write_offset"],
                    width_bits=wf["expected_write_bits"],
                    label=f"g4.{tag}.{cname}.modref",
                ))
            if e2 or cv is None:
                errors.append(e2 or f"g4.{tag}.{cname} cvalid missing")
            else:
                errors.extend(validate_call_evidence_verified(
                    cv, wf["va"], require_known_memory=True, label=f"g4.{tag}.{cname}.ce",
                ))

        rw_k = fns["fn_rw_callee"]
        rw_c = fns["fn_rw_caller"]
        cl_rw, erw = _fetch_calls(cli, bpath, rw_c["va_hex"], f"g4.{tag}.rw.calls")
        if erw or cl_rw is None:
            errors.append(erw or f"g4.{tag}.rw calls missing")
        else:
            errors.extend(validate_modref_write_effect(
                cl_rw, rw_k["va"],
                base_reg=rw_k["expected_write_base"],
                offset=rw_k["expected_write_offset"],
                width_bits=rw_k["expected_write_bits"],
                label=f"g4.{tag}.rw.modref",
            ))

        # Negative: opaque external callee proves nothing about preservation
        op_c = fns["neg_opaque_callee_caller"]
        op_site = op_c["call_spans"][0]["va"]
        cl_op, eop1 = _fetch_calls(cli, bpath, op_c["va_hex"], f"g4.{tag}.opaque.calls")
        cv_op, _ = _fetch_cvalid(cli, bpath, op_c["va_hex"], f"g4.{tag}.opaque.cvalid")
        if eop1 or cl_op is None:
            errors.append(eop1 or f"g4.{tag}.opaque calls missing")
        else:
            errors.extend(validate_opaque_barrier_call(cl_op, cv_op, op_site, label=f"g4.{tag}.opaque"))
    return _summary(not errors, errors)


def eval_g5_indirect_targets(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    for tag, fname in (("elf", "g5_indirect_targets.elf"), ("pe", "g5_indirect_targets.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        fns = fx["functions"]

        # Positive 1: single RO function pointer
        s1 = fns["fn_ind_ro_single"]
        cl1, e1 = _fetch_calls(cli, bpath, s1["va_hex"], f"g5.{tag}.ro_single.calls")
        if e1 or cl1 is None:
            errors.append(e1 or f"g5.{tag}.ro_single calls missing")
        else:
            errors.extend(validate_bounded_indirect_call(
                cl1, s1["call_spans"][0]["va"], [fns["fn_inc1"]["va"]], label=f"g5.{tag}.ro_single",
            ))

        # Positive 2: bounded 2-target RO table
        s2 = fns["fn_ind_ro_two"]
        cl2, e2 = _fetch_calls(cli, bpath, s2["va_hex"], f"g5.{tag}.ro_two.calls")
        if e2 or cl2 is None:
            errors.append(e2 or f"g5.{tag}.ro_two calls missing")
        else:
            errors.extend(validate_bounded_indirect_call(
                cl2,
                s2["call_spans"][0]["va"],
                [fns["fn_inc1"]["va"], fns["fn_inc2"]["va"]],
                required_joined_clobbers=s2["expected_joined_clobbers"],
                label=f"g5.{tag}.ro_two",
            ))

        # Negatives: RW global, register arg, mixed RO table with opaque callee
        for neg_name in ("neg_ind_rw_global", "neg_ind_reg_arg", "neg_ind_mixed_opaque"):
            nm = fns[neg_name]
            cln, en = _fetch_calls(cli, bpath, nm["va_hex"], f"g5.{tag}.{neg_name}.calls")
            if en or cln is None:
                errors.append(en or f"g5.{tag}.{neg_name} calls missing")
            else:
                errors.extend(validate_unresolved_indirect_call(
                    cln, nm["call_spans"][0]["va"], label=f"g5.{tag}.{neg_name}",
                ))
    return _summary(not errors, errors)


def eval_g6_loops_and_sccs(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    for tag, fname in (("elf", "g6_loops_and_sccs.elf"), ("pe", "g6_loops_and_sccs.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        fns = fx["functions"]

        # Positive: verified call inside loop
        lv = fns["fn_loop_verified_call"]
        ps = fns["fn_pure_step"]
        cl_lv, e1 = _fetch_calls(cli, bpath, lv["va_hex"], f"g6.{tag}.loop_ver.calls")
        cv_lv, e2 = _fetch_cvalid(cli, bpath, lv["va_hex"], f"g6.{tag}.loop_ver.cvalid")
        if e1 or cl_lv is None:
            errors.append(e1 or f"g6.{tag}.loop_ver calls missing")
        else:
            errors.extend(validate_verified_call_summary(cl_lv, ps["va"], label=f"g6.{tag}.pure_step"))
        if e2 or cv_lv is None:
            errors.append(e2 or f"g6.{tag}.loop_ver cvalid missing")
        else:
            errors.extend(validate_call_evidence_verified(cv_lv, ps["va"], require_known_memory=True, label=f"g6.{tag}.loop_ver.ce"))

        # Negative 1: modifying call inside loop must not hide write effect
        lm = fns["neg_loop_mod_call"]
        wm = fns["fn_write_mem_callee"]
        cl_lm, elm = _fetch_calls(cli, bpath, lm["va_hex"], f"g6.{tag}.loop_mod.calls")
        if elm or cl_lm is None:
            errors.append(elm or f"g6.{tag}.loop_mod calls missing")
        else:
            errors.extend(validate_modref_write_effect(
                cl_lm, wm["va"],
                base_reg="rcx" if tag == "pe" else "rdi",
                offset=0, width_bits=32,
                label=f"g6.{tag}.loop_mod",
            ))

        # Negative 2 & 3: self-recursion and 2-fn mutual recursion SCC
        for rec_name in ("fn_self_rec", "fn_even", "fn_odd"):
            rm = fns[rec_name]
            cl_r, er = _fetch_calls(cli, bpath, rm["va_hex"], f"g6.{tag}.{rec_name}.calls")
            if er or cl_r is None:
                errors.append(er or f"g6.{tag}.{rec_name} calls missing")
            else:
                errors.extend(validate_recursive_summary(cl_r, rm["va"], label=f"g6.{tag}.{rec_name}"))
    return _summary(not errors, errors)


def eval_g7_value_trace_evidence(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    for tag, fname in (("elf", "g7_value_trace_evidence.elf"), ("pe", "g7_value_trace_evidence.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        fns = fx["functions"]

        tc = fns["fn_trace_chain_caller"]
        tr = fns["fn_transform"]
        wo = fns["fn_write_out"]
        cl_tc, e1 = _fetch_calls(cli, bpath, tc["va_hex"], f"g7.{tag}.chain.calls")
        cv_tc, e2 = _fetch_cvalid(cli, bpath, tc["va_hex"], f"g7.{tag}.chain.cvalid")
        if e1 or cl_tc is None:
            errors.append(e1 or f"g7.{tag}.chain calls missing")
        else:
            errors.extend(validate_verified_call_summary(cl_tc, tr["va"], label=f"g7.{tag}.transform"))
            errors.extend(validate_modref_write_effect(
                cl_tc, wo["va"],
                base_reg="rcx" if tag == "pe" else "rdi",
                offset=4, width_bits=32,
                label=f"g7.{tag}.write_out",
            ))
        if e2 or cv_tc is None:
            errors.append(e2 or f"g7.{tag}.chain cvalid missing")
        else:
            errors.extend(validate_call_evidence_verified(cv_tc, tr["va"], label=f"g7.{tag}.chain.tr"))
            errors.extend(validate_call_evidence_verified(cv_tc, wo["va"], label=f"g7.{tag}.chain.wo"))

        # Mixed verified internal + imported external call separation
        mx = fns["fn_mixed_evidence_caller"]
        cv_mx, emx = _fetch_cvalid(cli, bpath, mx["va_hex"], f"g7.{tag}.mixed.cvalid")
        if emx or cv_mx is None:
            errors.append(emx or f"g7.{tag}.mixed cvalid missing")
        else:
            errors.extend(validate_evidence_separation(
                cv_mx, verified_target_va=tr["va"], import_name="ext_helper", label=f"g7.{tag}.mixed",
            ))

        # Negative: opaque internal callee must NOT be verified
        oc = fns["neg_opaque_internal_caller"]
        oi = fns["fn_opaque_inner"]
        cl_o, eo1 = _fetch_calls(cli, bpath, oc["va_hex"], f"g7.{tag}.opaque_int.calls")
        cv_o, _ = _fetch_cvalid(cli, bpath, oc["va_hex"], f"g7.{tag}.opaque_int.cvalid")
        if eo1 or cl_o is None:
            errors.append(eo1 or f"g7.{tag}.opaque_int calls missing")
        else:
            errors.extend(validate_opaque_barrier_call(cl_o, cv_o, oc["call_spans"][0]["va"], label=f"g7.{tag}.opaque_int"))
            s_oi = _find_summary(cl_o, oi["va"])
            if s_oi and s_oi.get("status") == "Verified":
                errors.append(f"g7.{tag}.opaque_int: opaque callee falsely marked Verified")
    return _summary(not errors, errors)


def eval_g8_assumptions_and_full_corpus(
    cli: Path,
    fdir: Path,
    ref: dict[str, Any],
    tmp: Path,
    *,
    full_corpus: bool,
) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {"full_corpus_enabled": full_corpus}

    # Synthetic assumption accounting on ELF64 & PE32+
    for tag in ("elf", "pe"):
        checks = [
            (f"g1_abi_mixed_args.{tag}", "fn_mixed_fp_caller", 0, None, False),
            (f"g3_tail_and_multicaller.{tag}", "fn_caller_const", 0, None, False),
            (f"g7_value_trace_evidence.{tag}", "fn_trace_chain_caller", 0, None, False),
            (f"g7_value_trace_evidence.{tag}", "fn_mixed_evidence_caller", 0, None, True),
            (f"g7_value_trace_evidence.{tag}", "neg_opaque_internal_caller", None, 1, False),
        ]
        for fname, fn_name, exp_unv, min_unv, req_imp in checks:
            fx = ref["fixtures"][fname]
            va = fx["functions"][fn_name]["va_hex"]
            sd, es = _fetch_summary(cli, fdir / fx["file"], va, f"g8.{fname}.{fn_name}")
            if es or sd is None:
                errors.append(es or f"g8.{fname}.{fn_name} missing")
            else:
                errors.extend(validate_assumption_accounting(
                    sd,
                    expected_unverified_internal=exp_unv,
                    min_unverified_internal=min_unv,
                    require_imported=req_imp,
                    label=f"g8.{fname}.{fn_name}",
                ))

    if full_corpus:
        fc = ref["full_corpus"]
        scope_tsv = Path(fc["scope_tsv"])
        lua_path = Path(fc["lua_path"])
        mg_path = Path(fc["minigzip_path"])
        if not (scope_tsv.exists() and lua_path.exists() and mg_path.exists()):
            errors.append("g8.full_corpus: missing target/r410/{lua,minigzip} or scope TSV")
        else:
            rows = scope_tsv.read_text(encoding="utf-8").splitlines()[1:]
            by_img: dict[str, list[tuple[str, str, str]]] = {"lua": [], "minigzip": []}
            for line in rows:
                parts = line.split("\t")
                if len(parts) >= 5:
                    by_img[parts[0].strip()].append((parts[1].strip(), parts[2].strip(), parts[4].strip()))

            ready_count = 0
            lost_ready: list[str] = []
            unver_fns = 0
            unver_occ = 0
            ready_tc_lo = 0
            ready_pairs: list[tuple[str, Path, str]] = []

            for img, entries in by_img.items():
                bpath = lua_path if img == "lua" else mg_path
                sf = tmp / f"g8_{img}_starts.txt"
                sf.write_text("\n".join(va for va, _, _ in entries), encoding="utf-8")
                pr = run_cmd(cli, [str(bpath), "decompile-all", "--starts-file", str(sf), "--mode", "c-valid", "--json"], timeout=180.0)
                doc, derr = load_json_stdout(pr, f"g8.fc.{img}")
                if derr or doc is None:
                    errors.append(derr or f"g8.fc.{img} failed")
                    continue
                prev_map = {va.lower(): (name, st) for va, name, st in entries}
                for e in doc.get("entries") or []:
                    va = str(e.get("va") or "")
                    st = e.get("status")
                    name, prev_st = prev_map.get(va.lower(), ("?", ""))
                    if st == "ready":
                        ready_count += 1
                        ready_pairs.append((img, bpath, va))
                        cnt = (e.get("text") or "").count("unverified_internal_abi")
                        if cnt > 0:
                            unver_fns += 1
                            unver_occ += cnt
                    elif prev_st == "ready":
                        lost_ready.append(f"{img}:{name}@{va}")

            # Check TC/LO on Ready functions (preserving R4.18.17's 0 Ready TC/LO)
            for img, bpath, va in ready_pairs:
                ex, e1 = _fetch_explain(cli, bpath, va, f"g8.tclo.{img}.{va}.explain")
                cl, e2 = _fetch_calls(cli, bpath, va, f"g8.tclo.{img}.{va}.calls")
                if not e1 and not e2 and ex is not None and cl is not None:
                    ready_tc_lo += len(_compute_tc_lo(ex, cl))

            metrics["full_corpus"] = {
                "ready_count": ready_count,
                "lost_ready_count": len(lost_ready),
                "ready_tc_lo": ready_tc_lo,
                "unverified_internal_abi_functions": unver_fns,
                "unverified_internal_abi_occurrences": unver_occ,
            }
            errors.extend(validate_full_corpus_r41818(
                ready_count=ready_count,
                lost_ready=lost_ready,
                ready_tc_lo=ready_tc_lo,
                unver_abi_fns=unver_fns,
                unver_abi_occ=unver_occ,
                min_ready=fc["baseline_ready_count"],
                max_ready_tc_lo=fc["baseline_ready_tc_lo"],
                baseline_unver_fns=fc["baseline_unverified_internal_abi_functions"],
                baseline_unver_occ=fc["baseline_unverified_internal_abi_occurrences"],
                label="g8.full_corpus",
            ))

    return _summary(not errors, errors, metrics)


def eval_g9_version_cache_and_mcp(
    cli: Path,
    fdir: Path,
    ref: dict[str, Any],
    tmp: Path,
    *,
    allow_no_extensions: bool,
) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    fx = ref["fixtures"]["g7_value_trace_evidence.elf"]
    bpath = fdir / fx["file"]
    fn_va = fx["functions"]["fn_mixed_evidence_caller"]["va_hex"]
    note_text = "r41818 analyst annotation canary"
    rename_to = "r41818_mixed_evidence_renamed"

    proj = tmp / "g9_r41818.revium"
    snap, imp_err = import_snapshot(cli, bpath, proj)
    if imp_err or not snap:
        return _summary(False, [f"g9.import: {imp_err}"])

    # 1. ANALYSIS_VERSION >= 25
    r_cv = run_cmd(cli, [str(proj), "inspect", "pseudocode", "--start", fn_va, "--c-valid", "--json"])
    cv_doc, cv_err = load_json_stdout(r_cv, "g9.cvalid_ver")
    if cv_err or cv_doc is None:
        errors.append(cv_err or "g9.cvalid_ver missing")
    else:
        metrics["analysis_version"] = cv_doc.get("analysis_version")
        errors.extend(validate_analysis_version(cv_doc.get("analysis_version"), label="g9.version"))

    # 2. Clean/cold vs warm determinism
    r_cold = run_cmd(cli, [str(proj), "inspect", "explain", "--start", fn_va, "--local", "--json"])
    r_warm = run_cmd(cli, [str(proj), "inspect", "explain", "--start", fn_va, "--local", "--json"])
    if r_cold["ok"] and r_warm["ok"]:
        errors.extend(validate_determinism(r_cold["stdout"], r_warm["stdout"], label="g9.cold_vs_warm"))
    else:
        errors.append("g9: cold/warm inspect failed")

    # 3. Stale v24 cache invalidation while preserving analyst note & rename
    rn = run_cmd(cli, [str(proj), "note", snap, fn_va, note_text])
    re_ed = run_cmd(cli, [str(proj), "edit", snap, "0", fn_va, "rename", rename_to])
    if not rn["ok"] or not re_ed["ok"]:
        errors.append(f"g9: note/edit failed: {rn['stderr'].strip()[:80]} | {re_ed['stderr'].strip()[:80]}")

    r_ref = run_cmd(cli, [str(proj), "inspect", "--no-cache", "explain", "--start", fn_va, "--local", "--json"])
    doc_ref, e_ref = load_json_stdout(r_ref, "g9.nocache")

    poison_bytes = b"\xde\xad\xbe\xef"
    poison_sha = hashlib.sha256(poison_bytes).hexdigest()
    before_lu: list[int] = []
    after_lu: list[int] = []
    try:
        con = sqlite3.connect(str(proj))
        try:
            con.execute(
                "UPDATE analysis_cache SET analysis_version = 24, payload = ?, payload_sha256 = ?",
                (poison_bytes, poison_sha),
            )
            con.commit()
            before_lu = [
                r[0] for r in con.execute(
                    "SELECT last_used FROM analysis_cache WHERE analysis_version = 24 ORDER BY query_kind, scope, flags_hash"
                ).fetchall()
            ]
        finally:
            con.close()
    except sqlite3.Error as exc:
        errors.append(f"g9: failed to poison v24 cache row: {exc}")

    r_after = run_cmd(cli, [str(proj), "inspect", "explain", "--start", fn_va, "--local", "--json"])
    doc_after, _ = load_json_stdout(r_after, "g9.after_poison")
    try:
        con = sqlite3.connect(f"{proj.resolve().as_uri()}?mode=ro", uri=True)
        try:
            after_lu = [
                r[0] for r in con.execute(
                    "SELECT last_used FROM analysis_cache WHERE analysis_version = 24 ORDER BY query_kind, scope, flags_hash"
                ).fetchall()
            ]
        finally:
            con.close()
    except sqlite3.Error as exc:
        errors.append(f"g9: failed to read v24 last_used after refresh: {exc}")

    sq_after = inspect_sqlite_cache(proj)
    r_show = run_cmd(cli, [str(proj), "show", "--snapshot", snap])
    errors.extend(validate_stale_cache_recovery(
        sq_after,
        r_show["stdout"],
        note_text=note_text,
        rename_to=rename_to,
        stale_last_used_before=before_lu,
        stale_last_used_after=after_lu,
        output_matches_nocache=(e_ref is None and doc_ref is not None and doc_after == doc_ref),
        label="g9.stale_v24",
    ))

    # 4. Live stdio MCP parity
    vp = tmp / "g9_r41818.view.json"
    rp = run_cmd(cli, [str(proj), "prepare", str(vp), "--start", fn_va])
    rprev = run_cmd(cli, [str(vp), "preview"]) if rp["ok"] else rp
    m_grant = GRANT_RE.search(rprev["stdout"]) if rprev["ok"] else None
    if not rp["ok"] or not rprev["ok"] or not m_grant:
        msg = (rp["stderr"] or rprev["stderr"] or "preview missing SHA-256 grant")
        if allow_no_extensions and _is_no_extensions_error(msg):
            metrics["mcp"] = "skipped_no_extensions"
        else:
            errors.append(f"g9.mcp.prepare: {msg[:180]}")
    else:
        grant = m_grant.group(1)
        try:
            with McpClient(cli, vp, grant, ttl=60) as mcp:
                desc, de = mcp.call_tool("describe_view", {})
                view_id = desc.get("view") if isinstance(desc, dict) else None
                ents, ee = mcp.call_tool("list_entities", {"view": view_id, "snapshot": snap, "va": fn_va})
                lst, le = mcp.call_tool("get_listing", {"view": view_id, "snapshot": snap, "representation": "instruction"})
                if de or ee or le:
                    errors.append(f"g9.mcp: tool error desc={de} entities={ee} listing={le}")
                else:
                    errors.extend(validate_mcp_parity(
                        desc=desc, entities=ents, listing=lst, expected_root_va=fn_va, label="g9.mcp",
                    ))
                    metrics["mcp"] = "ok"
        except RuntimeError as exc:
            if allow_no_extensions and _is_no_extensions_error(str(exc)):
                metrics["mcp"] = "skipped_no_extensions"
            else:
                errors.append(f"g9.mcp: {exc}")

    return _summary(not errors, errors, metrics)


def eval_g10_c99_runtime_truth_harnesses(
    cli: Path,
    fdir: Path,
    ref: dict[str, Any],
    cc: str | None,
    tmp: Path,
) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {
        "compiler": Path(cc).name if cc else None,
        "truth_vectors_passed": 0,
        "truth_vectors_total": 0,
    }
    if not cc:
        return _summary(False, ["g10: no C99 compiler (gcc/clang) found on PATH"], metrics)

    truth_specs = [
        ("g1_abi_mixed_args", "fn_mixed_fp_caller", "g1_mixed_fp"),
        ("g1_abi_mixed_args", "fn_mixed_int_caller", "g1_mixed_int"),
        ("g1_abi_mixed_args", "fn_callee_saved_caller", "g1_callee_saved"),
        ("g2_void_vs_return_clobber", "fn_value_caller", "g2_value"),
        ("g2_void_vs_return_clobber", "fn_void_scratch_caller", "g2_void_scratch"),
        ("g3_tail_and_multicaller", "fn_caller_const", "g3_caller_const"),
        ("g3_tail_and_multicaller", "fn_caller_reg", "g3_caller_reg"),
        ("g3_tail_and_multicaller", "fn_tail_caller", "g3_tail_caller"),
        ("g4_modref_byte_ranges", "fn_disjoint_survives_caller", "g4_disjoint_survives"),
        ("g4_modref_byte_ranges", "fn_updated_offset_caller", "g4_updated_offset"),
        ("g6_loops_and_sccs", "fn_loop_verified_call", "g6_loop_verified"),
        ("g7_value_trace_evidence", "fn_trace_chain_caller", "g7_trace_chain"),
    ]

    for ext in ("elf", "pe"):
        is_pe = (ext == "pe")
        for stem, fn_name, hkind in truth_specs:
            metrics["truth_vectors_total"] += 1
            fx = ref["fixtures"][f"{stem}.{ext}"]
            bpath = fdir / fx["file"]
            va = fx["functions"][fn_name]["va_hex"]
            cdoc, cerr = _fetch_cvalid(cli, bpath, va, f"g10.{ext}.{fn_name}")
            if cerr or cdoc is None:
                errors.append(cerr or f"g10.{ext}.{fn_name} missing")
                continue
            src = cdoc.get("source")
            sig = cdoc.get("signature")
            if cdoc.get("status") != "ready" or not isinstance(src, str) or not isinstance(sig, str):
                errors.append(f"g10.{ext}.{fn_name}: not ready / missing C99 source (status={cdoc.get('status')!r})")
                continue
            ce = _compile_c_obj_check(cc, src, tmp, f"g10_{ext}_{fn_name}")
            if ce:
                errors.extend(ce)
                continue
            parsed = _parse_sig(sig)
            if not parsed:
                errors.append(f"g10.{ext}.{fn_name}: cannot parse signature {sig!r}")
                continue
            c_fn, plist = parsed
            hsrc, herr = _build_truth_harness(c_fn, plist, src, hkind, is_pe)
            if herr or hsrc is None:
                errors.append(f"g10.{ext}.{fn_name}: harness error: {herr}")
                continue
            extra_c, ext_errs = _fetch_linked_callee_files(cli, bpath, src, tmp, f"g10_lnk_{ext}_{fn_name}", cc)
            if ext_errs:
                errors.extend(ext_errs)
                continue
            he = _compile_and_run_c99(cc, hsrc, tmp, f"g10_run_{ext}_{fn_name}", extra_c_files=extra_c, require_zero_warnings=True)
            if he:
                errors.extend(he)
            else:
                metrics["truth_vectors_passed"] += 1

    return _summary(not errors, errors, metrics)


# ---------------------------------------------------------------------------
# 44 Deterministic Negative/Mutation Self-Test Detectors
# ---------------------------------------------------------------------------

def _mk_calls(
    callee: int = 0x402000,
    *,
    status: str = "Verified",
    inputs: Any = None,
    return_value: Any = "rax",
    preserved: list[str] | None = None,
    clobbered: list[str] | None = None,
    memory: dict[str, Any] | None = None,
    calls: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "summaries": [{
            "callee": callee,
            "status": status,
            "inputs": inputs if inputs is not None else ["rdi"],
            "return_value": return_value,
            "preserved_regs": preserved if preserved is not None else ["rbx"],
            "clobbered_regs": clobbered if clobbered is not None else ["rax"],
            "memory": memory if memory is not None else {"kind": "Proven", "effects": []},
        }],
        "calls": calls if calls is not None else [],
    }


def _mk_cv(
    target: int = 0x402000,
    *,
    site: int = 0x402100,
    provenance: str = "verified_summary",
    int_args: list[str] | None = None,
    fp_args: list[str] | None = None,
    consumers: list[str] | None = None,
    clobbers: list[str] | None = None,
    unknown_mem: bool = False,
    tail: bool = False,
    import_name: str | None = None,
) -> dict[str, Any]:
    return {
        "forwarded_tail_call": tail,
        "call_evidence": [{
            "site": site,
            "target": target,
            "provenance": provenance,
            "observed_int_args": int_args if int_args is not None else ["rdi"],
            "observed_fp_args": fp_args if fp_args is not None else [],
            "observed_return_consumers": consumers if consumers is not None else ["rax"],
            "assumed_clobbers": clobbers if clobbers is not None else ["rax", "r10"],
            "unknown_memory_effects": unknown_mem,
            "tail": tail,
            "import_name": import_name,
        }],
    }


def run_self_test() -> int:
    detectors: list[tuple[str, bool]] = []

    def check(name: str, ok_cond: bool, bad_cond: bool) -> None:
        detectors.append((name, bool(ok_cond) and bool(bad_cond)))

    # g1: ABI, mixed int/FP, callee-saved, unused slot (8)
    cs_ok = _mk_calls(inputs=["rdi", "xmm0"], return_value="xmm0", preserved=["rbx", "r12"], clobbered=["r10", "r11"])
    check("01_g1_rejects_missing_summary", not validate_verified_call_summary(cs_ok, 0x402000), bool(validate_verified_call_summary(cs_ok, 0x409999)))
    check("02_g1_rejects_partial_status", not validate_verified_call_summary(cs_ok, 0x402000), bool(validate_verified_call_summary(_mk_calls(status="Partial"), 0x402000)))
    check("03_g1_rejects_missing_fp_input", not validate_verified_call_summary(cs_ok, 0x402000, required_inputs=["rdi", "xmm0"]), bool(validate_verified_call_summary(_mk_calls(inputs=["rdi"]), 0x402000, required_inputs=["rdi", "xmm0"])))
    check("04_g1_rejects_fabricated_unused_abi_slot", not validate_verified_call_summary(_mk_calls(inputs=["rdi"]), 0x402000, forbidden_inputs=["rsi"]), bool(validate_verified_call_summary(_mk_calls(inputs=["rdi", "rsi"]), 0x402000, forbidden_inputs=["rsi"])))
    check("05_g1_rejects_wrong_return_reg", not validate_verified_call_summary(cs_ok, 0x402000, expected_return_reg="xmm0"), bool(validate_verified_call_summary(_mk_calls(return_value="rax"), 0x402000, expected_return_reg="xmm0")))
    check("06_g1_rejects_missing_preserved_reg", not validate_verified_call_summary(cs_ok, 0x402000, required_preserved=["rbx", "r12"]), bool(validate_verified_call_summary(_mk_calls(preserved=["rbx"]), 0x402000, required_preserved=["rbx", "r12"])))
    check("07_g1_rejects_clobbered_callee_saved", not validate_verified_call_summary(cs_ok, 0x402000, forbidden_clobbered=["rbx"]), bool(validate_verified_call_summary(_mk_calls(clobbered=["rbx"]), 0x402000, forbidden_clobbered=["rbx"])))
    cv_fp_ok = _mk_cv(int_args=["rdi"], fp_args=["xmm0"])
    check("08_g1_rejects_unverified_abi_provenance", not validate_call_evidence_verified(cv_fp_ok, 0x402000, required_fp_args=["xmm0"]), bool(validate_call_evidence_verified(_mk_cv(provenance="unverified_internal_abi", fp_args=["xmm0"]), 0x402000, required_fp_args=["xmm0"])))

    # g2: void vs consumed return & clobbers (6)
    check("09_g2_rejects_missing_return_consumer", not validate_call_evidence_verified(_mk_cv(consumers=["rax"]), 0x402000, required_return_consumer="rax"), bool(validate_call_evidence_verified(_mk_cv(consumers=[]), 0x402000, required_return_consumer="rax")))
    check("10_g2_rejects_void_fabricated_return_reg", not validate_verified_call_summary(_mk_calls(return_value=None), 0x402000, forbid_return=True), bool(validate_verified_call_summary(_mk_calls(return_value="rax"), 0x402000, forbid_return=True)))
    check("11_g2_rejects_void_fabricated_xmm0_consumer", not validate_call_evidence_verified(_mk_cv(consumers=[]), 0x402000, forbidden_return_consumer="xmm0"), bool(validate_call_evidence_verified(_mk_cv(consumers=["xmm0"]), 0x402000, forbidden_return_consumer="xmm0")))
    cl_clob = _mk_calls(preserved=["rbx"], clobbered=["r10", "r11"])
    check("12_g2_rejects_clobbered_reg_marked_preserved", not validate_clobbered_precall_invalidated(cl_clob, _mk_cv(clobbers=["r10"]), 0x402000, "r10"), bool(validate_clobbered_precall_invalidated(_mk_calls(preserved=["r10"], clobbered=["r10"]), _mk_cv(clobbers=["r10"]), 0x402000, "r10")))
    check("13_g2_rejects_missing_clobbered_reg", not validate_clobbered_precall_invalidated(cl_clob, _mk_cv(clobbers=["r10"]), 0x402000, "r10"), bool(validate_clobbered_precall_invalidated(_mk_calls(preserved=[], clobbered=["rax"]), _mk_cv(clobbers=["r10"]), 0x402000, "r10")))
    check("14_g2_rejects_missing_assumed_clobber_ce", not validate_clobbered_precall_invalidated(cl_clob, _mk_cv(clobbers=["r10"]), 0x402000, "r10"), bool(validate_clobbered_precall_invalidated(cl_clob, _mk_cv(clobbers=["rax"]), 0x402000, "r10")))

    # g3: tail forwarding & diamond reuse (5)
    check("15_g3_rejects_missing_tail_flag", not validate_tail_forwarding(_mk_cv(tail=True), 0x402000), bool(validate_tail_forwarding(_mk_cv(tail=False), 0x402000)))
    check("16_g3_rejects_wrong_tail_target", not validate_tail_forwarding(_mk_cv(tail=True, target=0x402000), 0x402000), bool(validate_tail_forwarding(_mk_cv(tail=True, target=0x409999), 0x402000)))
    check("17_g3_rejects_unverified_tail_target", not validate_tail_forwarding(_mk_cv(tail=True), 0x402000), bool(validate_tail_forwarding(_mk_cv(tail=True, provenance="unverified_internal_abi"), 0x402000)))
    reuse_ok = _mk_calls(calls=[
        {"site": 1, "target": 0x402000, "summary_reused": False, "provenance": [{"detail": "a"}]},
        {"site": 2, "target": 0x402000, "summary_reused": True, "provenance": [{"detail": "b"}]},
    ])
    reuse_no_flag = _mk_calls(calls=[
        {"site": 1, "target": 0x402000, "summary_reused": False, "provenance": [{"detail": "a"}]},
        {"site": 2, "target": 0x402000, "summary_reused": False, "provenance": [{"detail": "b"}]},
    ])
    reuse_same_prov = _mk_calls(calls=[
        {"site": 1, "target": 0x402000, "summary_reused": False, "provenance": [{"detail": "a"}]},
        {"site": 2, "target": 0x402000, "summary_reused": True, "provenance": [{"detail": "a"}]},
    ])
    check("18_g3_rejects_missing_summary_reused_flag", not validate_diamond_summary_reuse(reuse_ok, 0x402000), bool(validate_diamond_summary_reuse(reuse_no_flag, 0x402000)))
    check("19_g3_rejects_identical_per_site_provenance", not validate_diamond_summary_reuse(reuse_ok, 0x402000), bool(validate_diamond_summary_reuse(reuse_same_prov, 0x402000)))

    # g4: mod/ref byte-range memory effects & opaque barrier (5)
    mr_ok = _mk_calls(memory={"kind": "Proven", "effects": [{"direction": "write", "base_register": "rdi", "offset": 4, "width_bits": 32, "verified": True}]})
    mr_off = _mk_calls(memory={"kind": "Proven", "effects": [{"direction": "write", "base_register": "rdi", "offset": 8, "width_bits": 32, "verified": True}]})
    mr_unk = _mk_calls(memory={"kind": "UnknownBarrier", "effects": []})
    check("20_g4_rejects_wrong_write_offset", not validate_modref_write_effect(mr_ok, 0x402000, base_reg="rdi", offset=4, width_bits=32), bool(validate_modref_write_effect(mr_off, 0x402000, base_reg="rdi", offset=4, width_bits=32)))
    check("21_g4_rejects_unknown_barrier_as_proven", not validate_modref_write_effect(mr_ok, 0x402000, base_reg="rdi", offset=4, width_bits=32), bool(validate_modref_write_effect(mr_unk, 0x402000, base_reg="rdi", offset=4, width_bits=32)))
    check("22_g4_rejects_opaque_verified_call", not validate_opaque_barrier_call(_mk_calls(calls=[{"site": 0x402100, "verified": False, "memory_barrier": True}]), _mk_cv(provenance="imported_or_unknown", unknown_mem=True), 0x402100), bool(validate_opaque_barrier_call(_mk_calls(calls=[{"site": 0x402100, "verified": True, "memory_barrier": True}]), None, 0x402100)))
    check("23_g4_rejects_opaque_missing_barrier", not validate_opaque_barrier_call(_mk_calls(calls=[{"site": 0x402100, "verified": False, "memory_barrier": True}]), None, 0x402100), bool(validate_opaque_barrier_call(_mk_calls(calls=[{"site": 0x402100, "verified": False, "memory_barrier": False}]), None, 0x402100)))
    check("24_g4_rejects_unknown_mem_false_on_opaque", not validate_opaque_barrier_call(_mk_calls(calls=[{"site": 0x402100, "verified": False, "memory_barrier": True}]), _mk_cv(provenance="unknown", unknown_mem=True), 0x402100), bool(validate_opaque_barrier_call(_mk_calls(calls=[{"site": 0x402100, "verified": False, "memory_barrier": True}]), _mk_cv(provenance="unknown", unknown_mem=False), 0x402100)))

    # g5: bounded indirect vs unresolved/mixed (4)
    ind_ok = _mk_calls(calls=[{"site": 0x402100, "targets": [0x402000, 0x402010], "verified": True, "clobbered_regs": ["rax", "r10"]}])
    ind_miss_t = _mk_calls(calls=[{"site": 0x402100, "targets": [0x402000], "verified": True, "clobbered_regs": ["rax", "r10"]}])
    ind_miss_c = _mk_calls(calls=[{"site": 0x402100, "targets": [0x402000, 0x402010], "verified": True, "clobbered_regs": ["rax"]}])
    check("25_g5_rejects_missing_bounded_target", not validate_bounded_indirect_call(ind_ok, 0x402100, [0x402000, 0x402010]), bool(validate_bounded_indirect_call(ind_miss_t, 0x402100, [0x402000, 0x402010])))
    check("26_g5_rejects_missing_joined_clobber", not validate_bounded_indirect_call(ind_ok, 0x402100, [0x402000, 0x402010], required_joined_clobbers=["r10"]), bool(validate_bounded_indirect_call(ind_miss_c, 0x402100, [0x402000, 0x402010], required_joined_clobbers=["r10"])))
    check("27_g5_rejects_unresolved_promoted_verified", not validate_unresolved_indirect_call(_mk_calls(calls=[{"site": 0x402100, "verified": False, "memory_barrier": True}]), 0x402100), bool(validate_unresolved_indirect_call(_mk_calls(calls=[{"site": 0x402100, "verified": True, "memory_barrier": True}]), 0x402100)))
    check("28_g5_rejects_unresolved_missing_barrier", not validate_unresolved_indirect_call(_mk_calls(calls=[{"site": 0x402100, "verified": False, "memory_barrier": True}]), 0x402100), bool(validate_unresolved_indirect_call(_mk_calls(calls=[{"site": 0x402100, "verified": False, "memory_barrier": False}]), 0x402100)))

    # g6: recursion & mutual recursion SCCs (3)
    rec_ok = _mk_calls(status="Recursive", preserved=[], memory={"kind": "UnknownBarrier", "effects": []})
    check("29_g6_rejects_non_recursive_status", not validate_recursive_summary(rec_ok, 0x402000), bool(validate_recursive_summary(_mk_calls(status="Verified", preserved=[], memory={"kind": "UnknownBarrier"}), 0x402000)))
    check("30_g6_rejects_recursive_preserved_reg", not validate_recursive_summary(rec_ok, 0x402000), bool(validate_recursive_summary(_mk_calls(status="Recursive", preserved=["rbx"], memory={"kind": "UnknownBarrier"}), 0x402000)))
    check("31_g6_rejects_recursive_missing_barrier", not validate_recursive_summary(rec_ok, 0x402000), bool(validate_recursive_summary(_mk_calls(status="Recursive", preserved=[], memory={"kind": "Proven", "effects": []}), 0x402000)))

    # g7: evidence separation (2)
    sep_ok = {"call_evidence": [
        {"target": 0x402000, "provenance": "verified_summary", "import_name": None},
        {"target": 0x401000, "provenance": "imported_declaration", "import_name": "ext_helper"},
    ]}
    sep_bad = {"call_evidence": [
        {"target": 0x402000, "provenance": "verified_summary", "import_name": None},
        {"target": 0x401000, "provenance": "verified_summary", "import_name": "ext_helper"},
    ]}
    check("32_g7_rejects_import_as_verified_summary", not validate_evidence_separation(sep_ok, verified_target_va=0x402000, import_name="ext_helper"), bool(validate_evidence_separation(sep_bad, verified_target_va=0x402000, import_name="ext_helper")))
    check("33_g7_rejects_missing_import_entry", not validate_evidence_separation(sep_ok, verified_target_va=0x402000, import_name="ext_helper"), bool(validate_evidence_separation({"call_evidence": [{"target": 0x402000, "provenance": "verified_summary"}]}, verified_target_va=0x402000, import_name="ext_helper")))

    # g8: assumption accounting & full-corpus gates (6)
    as_ok = {"assumptions": {"unverified_internal_abi_calls": 0, "imported_calls": ["ext_helper"]}}
    as_bad = {"assumptions": {"unverified_internal_abi_calls": 2, "imported_calls": []}}
    check("34_g8_rejects_unexpected_unverified_abi", not validate_assumption_accounting(as_ok, expected_unverified_internal=0), bool(validate_assumption_accounting(as_bad, expected_unverified_internal=0)))
    check("35_g8_rejects_missing_retained_unverified_abi", not validate_assumption_accounting(as_bad, min_unverified_internal=1), bool(validate_assumption_accounting(as_ok, min_unverified_internal=1)))
    check("36_g8_rejects_missing_imported_calls", not validate_assumption_accounting(as_ok, require_imported=True), bool(validate_assumption_accounting(as_bad, require_imported=True)))
    check("37_g8_fc_rejects_ready_regression", not validate_full_corpus_r41818(ready_count=442, lost_ready=[], ready_tc_lo=0, unver_abi_fns=300, unver_abi_occ=1500), bool(validate_full_corpus_r41818(ready_count=441, lost_ready=[], ready_tc_lo=0, unver_abi_fns=300, unver_abi_occ=1500)))
    check("38_g8_fc_rejects_tc_lo_regression", not validate_full_corpus_r41818(ready_count=442, lost_ready=[], ready_tc_lo=0, unver_abi_fns=300, unver_abi_occ=1500), bool(validate_full_corpus_r41818(ready_count=442, lost_ready=[], ready_tc_lo=1, unver_abi_fns=300, unver_abi_occ=1500)))
    check("39_g8_fc_rejects_no_unver_abi_reduction", not validate_full_corpus_r41818(ready_count=442, lost_ready=[], ready_tc_lo=0, unver_abi_fns=300, unver_abi_occ=1500), bool(validate_full_corpus_r41818(ready_count=442, lost_ready=[], ready_tc_lo=0, unver_abi_fns=341, unver_abi_occ=2048)))

    # g9: version, stale v24 cache invalidation & MCP (4)
    check("40_g9_rejects_v24_analysis_version", not validate_analysis_version(25), bool(validate_analysis_version(24)))
    sq_ok = {"user_version": 5, "analysis_versions": [24, 25]}
    check("41_g9_rejects_reused_v24_last_used",
          not validate_stale_cache_recovery(sq_ok, "note ren", note_text="note", rename_to="ren", stale_last_used_before=[3], stale_last_used_after=[3], output_matches_nocache=True),
          bool(validate_stale_cache_recovery(sq_ok, "note ren", note_text="note", rename_to="ren", stale_last_used_before=[3], stale_last_used_after=[9], output_matches_nocache=True)))
    check("42_g9_rejects_lost_analyst_rename",
          not validate_stale_cache_recovery(sq_ok, "note ren", note_text="note", rename_to="ren", stale_last_used_before=[3], stale_last_used_after=[3], output_matches_nocache=True),
          bool(validate_stale_cache_recovery(sq_ok, "note", note_text="note", rename_to="ren", stale_last_used_before=[3], stale_last_used_after=[3], output_matches_nocache=True)))
    check("43_g9_mcp_rejects_missing_listing_va",
          not validate_mcp_parity(desc={"view": "v"}, entities={"records": [{}]}, listing={"text": "0x402000"}, expected_root_va="0x402000"),
          bool(validate_mcp_parity(desc={"view": "v"}, entities={"records": [{}]}, listing={"text": "0x999999"}, expected_root_va="0x402000")))

    # g10: determinism & signature parsing (1)
    check("44_g10_rejects_bad_c_sig_and_nondet",
          _parse_sig("double sub_402000(int32_t arg1)") is not None and not validate_determinism("a", "a"),
          _parse_sig("invalid signature") is None and bool(validate_determinism("a", "b")))

    passed = sum(1 for _, ok in detectors if ok)
    total = len(detectors)
    for name, ok in detectors:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    print(f"Self-test: {passed}/{total} detectors passed")
    return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind scorer for Revium R4.18.18.")
    parser.add_argument("--revium", "--cli", dest="cli", type=Path, help="Path to candidate revium executable")
    parser.add_argument("--fixtures", "--fixtures-dir", dest="fixtures_dir", type=Path, default=DEFAULT_FIXTURES_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--out", "--output", dest="output", type=Path, help="Output JSON report path")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--allow-no-extensions", action="store_true")
    parser.add_argument("--full-corpus", action="store_true")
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

    with tempfile.TemporaryDirectory(prefix="revium_r41818_") as td:
        tmp = Path(td)
        runners = [
            ("g1_abi_mixed_args", lambda: eval_g1_abi_mixed_args(args.cli, args.fixtures_dir, ref)),
            ("g2_void_vs_return_clobber", lambda: eval_g2_void_vs_return_clobber(args.cli, args.fixtures_dir, ref)),
            ("g3_tail_and_multicaller", lambda: eval_g3_tail_and_multicaller(args.cli, args.fixtures_dir, ref)),
            ("g4_modref_byte_ranges", lambda: eval_g4_modref_byte_ranges(args.cli, args.fixtures_dir, ref)),
            ("g5_indirect_targets", lambda: eval_g5_indirect_targets(args.cli, args.fixtures_dir, ref)),
            ("g6_loops_and_sccs", lambda: eval_g6_loops_and_sccs(args.cli, args.fixtures_dir, ref)),
            ("g7_value_trace_evidence", lambda: eval_g7_value_trace_evidence(args.cli, args.fixtures_dir, ref)),
            ("g8_assumptions_and_full_corpus", lambda: eval_g8_assumptions_and_full_corpus(args.cli, args.fixtures_dir, ref, tmp, full_corpus=args.full_corpus)),
            ("g9_version_cache_and_mcp", lambda: eval_g9_version_cache_and_mcp(args.cli, args.fixtures_dir, ref, tmp, allow_no_extensions=args.allow_no_extensions)),
            ("g10_c99_runtime_truth_harnesses", lambda: eval_g10_c99_runtime_truth_harnesses(args.cli, args.fixtures_dir, ref, cc, tmp)),
        ]
        results: dict[str, Any] = {}
        passed = 0
        for name, fn in runners:
            res = fn()
            results[name] = res
            if res["passed"]:
                passed += 1
                print(f"[PASS] {name}")
            else:
                print(f"[FAIL] {name}: {res['errors'][0] if res['errors'] else 'unknown error'}")

    report: dict[str, Any] = {
        "suite": "r4.18.18",
        "cli": str(args.cli),
        "platform": sys.platform,
        "compiler": Path(cc).name if cc else None,
        "full_corpus": bool(args.full_corpus),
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
