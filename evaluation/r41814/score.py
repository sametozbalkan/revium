#!/usr/bin/env python3
"""Independent blind scorer for R4.18.14 — "Instruction effects (movsd shared LLIL pilot), calls and C99".

Pure Python 3 stdlib — zero external packages. Windows & Unix compatible.
Uses `gcc` (or `clang`) when present on PATH for real `-std=c99` syntax checking,
object compilation (`-c -Wall -Wextra`, 0 errors / 0 warnings), and linked runtime
truth-vector harnesses (pure arithmetic, bit-exact IEEE-754 `movsd` store, and
stubbed `math_exp`-class FP return->arg chain).

Supports:
- `--self-test`: runs 34 deterministic negative-detector checks.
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
DEFAULT_FIXTURES_DIR = Path("target/r41814-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

EXPECTED_ANALYSIS_VERSION = 22
EXPECTED_SCHEMA_VERSION = 5
EXPECTED_VIEW_SCHEMA = "revium.view/1"

VALID_RETURN_KINDS = {
    "observed_void_no_exit_write",
    "observed_exit_reg_unverified",
    "observed_fp_exit_unverified",
    "tail_call_forwarded_unknown",
    "verified_summary",
    "imported_signature",
    "mixed_or_unknown",
}

REQUIRED_RETURN_KEYS = (
    "kind",
    "exit_register",
    "exit_def_consumed_internally",
    "c99_placeholder_used",
    "exit_sites",
    "detail",
)

REQUIRED_CALL_EVIDENCE_KEYS = (
    "site",
    "target",
    "provenance",
    "tail",
    "noreturn",
    "import_name",
    "observed_int_args",
    "observed_fp_args",
    "ambiguous_positional_slots",
    "forwarded_args_unknown",
    "assumed_clobbers",
    "unknown_memory_effects",
    "observed_return_consumers",
    "fp_return_source",
)

REQUIRED_SYNTHETIC_DECL_KEYS = (
    "c_name",
    "original_name",
    "va",
    "kind",
    "provenance",
    "assumed_signature",
    "reason",
)

SNAPSHOT_RE = re.compile(r"Snapshot\s+([0-9a-f]{64})")
GRANT_RE = re.compile(r"SHA-256\s+([0-9a-f]{64})")
INSN_PARENT_RE = re.compile(r"^insn:(?:0x)?([0-9a-fA-F]+)$")
C_SIG_RE = re.compile(
    r"^\s*(?:static\s+)?(?:const\s+)?(?:void|bool|float|double|uint\d+_t|int\d+_t|uintptr_t|intptr_t|size_t)\s*\*?\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*;?\s*$"
)
EXP_OV_CALL_RE = re.compile(r"\bexp_ov\s*\(([^)]*)\)")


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
# Pure Validators (shared between live evaluation and 34 --self-test checks)
# ---------------------------------------------------------------------------

def find_llil_op_at_va(calls_doc: dict[str, Any], va: int) -> dict[str, Any] | None:
    llil = calls_doc.get("llil") or {}
    for blk in llil.get("blocks") or []:
        if not isinstance(blk, dict):
            continue
        for op in blk.get("ops") or []:
            if not isinstance(op, dict):
                continue
            src = op.get("source") or {}
            if src.get("va") == va:
                return op
    return None


def validate_llil_float_store(
    calls_doc: dict[str, Any],
    va: int,
    *,
    expected_src_xmm: int | None = None,
    expected_disp: int | None = None,
    label: str = "llil_float_store",
) -> list[str]:
    errors: list[str] = []
    op = find_llil_op_at_va(calls_doc, va)
    if op is None:
        return [f"{label}: no LLIL op found at VA {hex(va)}"]
    kind = op.get("kind")
    if not isinstance(kind, dict) or "FloatStore" not in kind:
        return [f"{label}: expected LlilKind::FloatStore at {hex(va)}, got {kind!r}"]
    fs = kind["FloatStore"]
    if not isinstance(fs, dict):
        return [f"{label}: FloatStore payload must be object, got {fs!r}"]
    if fs.get("width_bits") != 64:
        errors.append(f"{label}: FloatStore.width_bits expected 64, got {fs.get('width_bits')!r}")
    if expected_src_xmm is not None:
        src_xmm = fs.get("src_xmm")
        if src_xmm != expected_src_xmm:
            errors.append(f"{label}: FloatStore.src_xmm expected {expected_src_xmm}, got {src_xmm!r}")
    if "addr" not in fs or not isinstance(fs.get("addr"), dict):
        errors.append(f"{label}: FloatStore.addr missing or not object: {fs!r}")
    elif expected_disp is not None:
        disp = fs["addr"].get("disp")
        if disp != expected_disp:
            errors.append(f"{label}: FloatStore.addr.disp expected {expected_disp}, got {disp!r}")
    return errors


def validate_llil_opaque_unsupported(calls_doc: dict[str, Any], va: int, *, label: str = "llil_opaque") -> list[str]:
    op = find_llil_op_at_va(calls_doc, va)
    if op is None:
        return [f"{label}: no LLIL op found at VA {hex(va)}"]
    kind = op.get("kind")
    if not isinstance(kind, dict) or "OpaqueEffect" not in kind:
        return [f"{label}: expected OpaqueEffect at {hex(va)}, got {kind!r}"]
    oe = kind["OpaqueEffect"]
    if not isinstance(oe, dict) or oe.get("stop") != "Unsupported":
        return [f"{label}: expected OpaqueEffect.stop == 'Unsupported' at {hex(va)}, got {oe!r}"]
    return []


def validate_llil_not_float_store(calls_doc: dict[str, Any], va: int, *, label: str = "llil_neg") -> list[str]:
    op = find_llil_op_at_va(calls_doc, va)
    if op is None:
        return []
    kind = op.get("kind")
    if isinstance(kind, dict) and "FloatStore" in kind:
        return [f"{label}: negative control at {hex(va)} illegally emitted FloatStore: {kind!r}"]
    return []


def validate_movsd_summary_partial(calls_doc: dict[str, Any], callee_va: int, *, label: str = "summary_partial") -> list[str]:
    errors: list[str] = []
    summaries = [s for s in (calls_doc.get("summaries") or []) if isinstance(s, dict) and s.get("callee") == callee_va]
    call_sites = [c for c in (calls_doc.get("calls") or []) if isinstance(c, dict) and c.get("target") == callee_va]
    if not summaries and not call_sites:
        return [f"{label}: no CallSummary or call entry found for callee {hex(callee_va)}"]
    for s in summaries:
        st = s.get("status")
        if st == "Verified":
            errors.append(f"{label}: movsd-storing callee {hex(callee_va)} falsely marked Verified!")
        elif st != "Partial":
            errors.append(f"{label}: expected status='Partial' for {hex(callee_va)}, got {st!r}")
        mem = s.get("memory") or {}
        if mem.get("kind") != "UnknownBarrier":
            errors.append(f"{label}: expected memory.kind='UnknownBarrier' for {hex(callee_va)}, got {mem!r}")
    for c in call_sites:
        if c.get("verified") is True or c.get("summary_status") == "Verified":
            errors.append(f"{label}: call site to movsd callee {hex(callee_va)} falsely marked verified!")
    return errors


def validate_explain_float_store(
    explain_doc: dict[str, Any],
    fn_va: int,
    movsd_va: int,
    *,
    expected_kind: str,
    label: str = "explain_float",
) -> list[str]:
    errors: list[str] = []
    flow = explain_doc.get("flow") or {}
    if "Ready" not in flow:
        errors.append(f"{label}: expected Flow::Ready, got {flow!r}")
    trace = (explain_doc.get("traces") or {}).get(str(fn_va)) or {}
    steps = [s for s in (trace.get("steps") or []) if (s.get("source") or {}).get("va") == movsd_va]
    if not steps:
        return errors + [f"{label}: missing trace step at {hex(movsd_va)}"]
    step = steps[0]
    src = step.get("source") or {}
    if not isinstance(src.get("len"), int) or src["len"] <= 0:
        errors.append(f"{label}: invalid source span length at {hex(movsd_va)}: {src!r}")
    raw = step.get("raw")
    if not isinstance(raw, dict) or expected_kind not in raw:
        errors.append(f"{label}: expected Trace raw.{expected_kind} at {hex(movsd_va)}, got {raw!r}")
    return errors


def validate_explain_partial(explain_doc: dict[str, Any], *, label: str = "explain_partial") -> list[str]:
    flow = explain_doc.get("flow") or {}
    if "Ready" in flow:
        return [f"{label}: negative control illegally produced Flow::Ready!"]
    if "Partial" not in flow:
        return [f"{label}: expected Flow::Partial, got {flow!r}"]
    return []


def validate_c_valid_r41814_envelope(
    doc: dict[str, Any],
    *,
    expected_version: int = EXPECTED_ANALYSIS_VERSION,
    require_banner: bool = True,
    label: str = "c_valid",
) -> list[str]:
    errors: list[str] = []
    if doc.get("analysis_version") != expected_version:
        errors.append(f"{label}: analysis_version expected {expected_version}, got {doc.get('analysis_version')!r}")
    if doc.get("status") != "ready":
        errors.append(f"{label}: expected status='ready', got {doc.get('status')!r}")
    for key in ("is_reconstruction", "forwarded_tail_call", "return_evidence", "call_evidence", "synthetic_decls", "assumptions"):
        if key not in doc:
            errors.append(f"{label}: missing required R4.18.14 field {key!r}")
    if not isinstance(doc.get("is_reconstruction"), bool):
        errors.append(f"{label}: is_reconstruction must be bool, got {doc.get('is_reconstruction')!r}")
    if not isinstance(doc.get("forwarded_tail_call"), bool):
        errors.append(f"{label}: forwarded_tail_call must be bool, got {doc.get('forwarded_tail_call')!r}")

    ret = doc.get("return_evidence")
    if not isinstance(ret, dict):
        errors.append(f"{label}: return_evidence must be object")
    else:
        for rk in REQUIRED_RETURN_KEYS:
            if rk not in ret:
                errors.append(f"{label}: return_evidence missing key {rk!r}")
        if ret.get("kind") not in VALID_RETURN_KINDS:
            errors.append(f"{label}: invalid return_evidence.kind {ret.get('kind')!r}")
        if ret.get("exit_register") not in (None, "rax", "xmm0"):
            errors.append(f"{label}: invalid return_evidence.exit_register {ret.get('exit_register')!r}")
        if not isinstance(ret.get("exit_def_consumed_internally"), bool):
            errors.append(f"{label}: return_evidence.exit_def_consumed_internally must be bool")
        if not isinstance(ret.get("c99_placeholder_used"), bool):
            errors.append(f"{label}: return_evidence.c99_placeholder_used must be bool")
        if not isinstance(ret.get("exit_sites"), list):
            errors.append(f"{label}: return_evidence.exit_sites must be list")
        if not isinstance(ret.get("detail"), str):
            errors.append(f"{label}: return_evidence.detail must be string")

    ce_list = doc.get("call_evidence")
    if not isinstance(ce_list, list):
        errors.append(f"{label}: call_evidence must be list")
    else:
        for idx, ce in enumerate(ce_list):
            if not isinstance(ce, dict):
                errors.append(f"{label}: call_evidence[{idx}] must be object")
                continue
            for ck in REQUIRED_CALL_EVIDENCE_KEYS:
                if ck not in ce:
                    errors.append(f"{label}: call_evidence[{idx}] missing key {ck!r}")

    sd_list = doc.get("synthetic_decls")
    if not isinstance(sd_list, list):
        errors.append(f"{label}: synthetic_decls must be list")
    else:
        for idx, sd in enumerate(sd_list):
            if not isinstance(sd, dict):
                errors.append(f"{label}: synthetic_decls[{idx}] must be object")
                continue
            for sk in REQUIRED_SYNTHETIC_DECL_KEYS:
                if sk not in sd:
                    errors.append(f"{label}: synthetic_decls[{idx}] missing key {sk!r}")

    assumptions = doc.get("assumptions")
    if not isinstance(assumptions, list) or not all(isinstance(a, str) for a in assumptions):
        errors.append(f"{label}: assumptions must be list of strings")

    src = doc.get("source")
    if require_banner and doc.get("is_reconstruction") is True:
        if not isinstance(src, str) or "Revium C99 reconstruction" not in src:
            errors.append(f"{label}: source missing 'Revium C99 reconstruction' banner despite is_reconstruction=true")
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


def validate_fp_exp_chain(doc: dict[str, Any], *, check_produce_callee: bool = True, label: str = "fp_chain") -> list[str]:
    errors = validate_c_valid_r41814_envelope(doc, label=label)
    ce_list = doc.get("call_evidence") or []
    exp_calls = [c for c in ce_list if isinstance(c, dict) and c.get("import_name") == "exp"]
    if not exp_calls:
        errors.append(f"{label}: call_evidence missing entry with import_name == 'exp'")
    else:
        exp_c = exp_calls[0]
        if "xmm0" not in (exp_c.get("observed_fp_args") or []):
            errors.append(f"{label}: exp call missing 'xmm0' in observed_fp_args: {exp_c.get('observed_fp_args')!r}")

    if check_produce_callee:
        inferred = [c for c in ce_list if isinstance(c, dict) and c.get("fp_return_source") == "inferred_from_resume_call"]
        if not inferred:
            errors.append(f"{label}: missing callee with fp_return_source == 'inferred_from_resume_call'")

    sdecls = doc.get("synthetic_decls") or []
    exp_decl = [s for s in sdecls if isinstance(s, dict) and s.get("original_name") == "exp"]
    if not exp_decl:
        errors.append(f"{label}: synthetic_decls missing entry with original_name == 'exp'")

    src = doc.get("source") or ""
    call_matches = [
        m.group(1)
        for m in EXP_OV_CALL_RE.finditer(src)
        if not re.search(r"(?:extern\s+)?double\s+$", src[max(0, m.start() - 16) : m.start()])
    ]
    if not call_matches:
        errors.append(f"{label}: source missing call to exp_ov(...)")
    elif not any(args.strip() for args in call_matches):
        errors.append(f"{label}: source called exp_ov() with zero arguments instead of 1 double arg!")
    if "double exp_ov(double" not in src and "double exp_ov( double" not in src:
        errors.append(f"{label}: source missing 'double exp_ov(double...' prototype")
    return errors


def validate_tail_call_disclosure(doc: dict[str, Any], clike_text: str | None = None, *, label: str = "tail_call") -> list[str]:
    errors = validate_c_valid_r41814_envelope(doc, label=label)
    if doc.get("forwarded_tail_call") is not True:
        errors.append(f"{label}: expected forwarded_tail_call == True, got {doc.get('forwarded_tail_call')!r}")
    ret = doc.get("return_evidence") or {}
    if ret.get("kind") != "tail_call_forwarded_unknown":
        errors.append(f"{label}: expected return_evidence.kind == 'tail_call_forwarded_unknown', got {ret.get('kind')!r}")
    if ret.get("c99_placeholder_used") is not True:
        errors.append(f"{label}: expected return_evidence.c99_placeholder_used == True")
    ce_list = doc.get("call_evidence") or []
    tail_ce = [c for c in ce_list if isinstance(c, dict) and c.get("tail") is True]
    if not tail_ce:
        errors.append(f"{label}: call_evidence missing entry with tail == True")
    elif tail_ce[0].get("forwarded_args_unknown") is not True:
        errors.append(f"{label}: tail call missing forwarded_args_unknown == True")
    src = (doc.get("source") or "").lower()
    if not any(tok in src for tok in ("forward", "tail", "unknown")):
        errors.append(f"{label}: C99 source missing forwarded/unknown tail-call comment disclosure")
    if "placeholder" not in src and "unknown" not in src:
        errors.append(f"{label}: C99 source missing placeholder/unknown return disclosure")
    if clike_text is not None and "tail_call_forwarded_unknown" not in clike_text:
        errors.append(f"{label}: --c-like output missing 'tail_call_forwarded_unknown'")
    return errors


def validate_void_lookalike(doc: dict[str, Any], *, label: str = "void_lookalike") -> list[str]:
    errors = validate_c_valid_r41814_envelope(doc, label=label)
    ret = doc.get("return_evidence") or {}
    if ret.get("kind") != "observed_exit_reg_unverified":
        errors.append(f"{label}: expected return_evidence.kind == 'observed_exit_reg_unverified', got {ret.get('kind')!r}")
    if ret.get("exit_register") != "rax":
        errors.append(f"{label}: expected exit_register == 'rax', got {ret.get('exit_register')!r}")
    if ret.get("exit_def_consumed_internally") is not True:
        errors.append(f"{label}: expected exit_def_consumed_internally == True")
    src = (doc.get("source") or "").lower()
    if not any(tok in src for tok in ("may be void", "source may be void", "unverified return")):
        errors.append(f"{label}: C99 comments missing void/unverified return qualification")
    return errors


def validate_pure_value_return(doc: dict[str, Any], *, label: str = "pure_value") -> list[str]:
    errors = validate_c_valid_r41814_envelope(doc, label=label)
    ret = doc.get("return_evidence") or {}
    if ret.get("kind") != "observed_exit_reg_unverified":
        errors.append(f"{label}: expected return_evidence.kind == 'observed_exit_reg_unverified', got {ret.get('kind')!r}")
    if ret.get("exit_register") != "rax":
        errors.append(f"{label}: expected exit_register == 'rax', got {ret.get('exit_register')!r}")
    if ret.get("exit_def_consumed_internally") is not False:
        errors.append(f"{label}: expected exit_def_consumed_internally == False")
    return errors


def validate_true_void(doc: dict[str, Any], *, label: str = "true_void") -> list[str]:
    errors = validate_c_valid_r41814_envelope(doc, label=label)
    ret = doc.get("return_evidence") or {}
    if ret.get("kind") != "observed_void_no_exit_write":
        errors.append(f"{label}: expected return_evidence.kind == 'observed_void_no_exit_write', got {ret.get('kind')!r}")
    if ret.get("exit_register") is not None:
        errors.append(f"{label}: expected exit_register is None, got {ret.get('exit_register')!r}")
    sig = (doc.get("signature") or "").strip()
    if not sig.startswith("void "):
        errors.append(f"{label}: expected void C99 signature, got {sig!r}")
    return errors


def validate_view_r41814_records(
    view_doc: dict[str, Any],
    *,
    require_kinds: tuple[str, ...] = ("return_contract", "synthetic_decl", "call_assumption"),
    label: str = "view_records",
) -> list[str]:
    errors: list[str] = []
    if view_doc.get("schema") != EXPECTED_VIEW_SCHEMA:
        errors.append(f"{label}: schema expected {EXPECTED_VIEW_SCHEMA!r}, got {view_doc.get('schema')!r}")
    records = [r for r in (view_doc.get("records") or []) if isinstance(r, dict)]
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for r in records:
        by_kind.setdefault(str(r.get("kind")), []).append(r)
    for rk in require_kinds:
        matching = by_kind.get(rk) or []
        if not matching:
            errors.append(f"{label}: missing required view record kind {rk!r}")
            continue
        for idx, rec in enumerate(matching):
            if rec.get("producer") != "native":
                errors.append(f"{label}: {rk}[{idx}].producer expected 'native', got {rec.get('producer')!r}")
            parents = rec.get("parents") or []
            if not parents:
                errors.append(f"{label}: {rk}[{idx}] missing parents")
            for p in parents:
                if not isinstance(p, str) or not INSN_PARENT_RE.match(p):
                    errors.append(f"{label}: {rk}[{idx}] invalid parent {p!r}")
    return errors


def validate_mixed_win64_ambig(doc: dict[str, Any], *, label: str = "win64_ambig") -> list[str]:
    errors = validate_c_valid_r41814_envelope(doc, label=label)
    ce_list = doc.get("call_evidence") or []
    if not ce_list:
        return errors + [f"{label}: missing call_evidence entries"]
    ambig = [c for c in ce_list if isinstance(c, dict) and 0 in (c.get("ambiguous_positional_slots") or [])]
    if not ambig:
        errors.append(f"{label}: expected slot 0 in ambiguous_positional_slots, got {[c.get('ambiguous_positional_slots') for c in ce_list]!r}")
    assumptions = " ".join(doc.get("assumptions") or []).lower()
    if not any(tok in assumptions for tok in ("ambig", "slot 0", "rcx", "xmm0")):
        errors.append(f"{label}: assumptions missing Win64 slot-0 ambiguity disclosure: {doc.get('assumptions')!r}")
    return errors


def validate_sparse_xmm1(doc: dict[str, Any], *, label: str = "sparse_xmm1") -> list[str]:
    errors = validate_c_valid_r41814_envelope(doc, label=label)
    ce_list = doc.get("call_evidence") or []
    if not ce_list:
        return errors + [f"{label}: missing call_evidence entries"]
    ce = ce_list[0]
    fp_args = ce.get("observed_fp_args") or []
    if "xmm1" not in fp_args:
        errors.append(f"{label}: expected 'xmm1' in observed_fp_args (no compaction), got {fp_args!r}")
    if "xmm0" in fp_args:
        errors.append(f"{label}: sparse xmm1-only call illegally reported 'xmm0' in observed_fp_args: {fp_args!r}")
    return errors


def validate_cache_recovery(
    ver_after: dict[str, Any],
    show_stdout: str,
    *,
    note_text: str,
    rename_to: str,
    v21_last_used_before: list[int] | None = None,
    v21_last_used_after: list[int] | None = None,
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
        errors.append(f"{label}: post-poison explain output did not match --no-cache (poisoned v21 row may have been reused!)")
    if v21_last_used_before is not None and v21_last_used_after is not None:
        if v21_last_used_after != v21_last_used_before:
            errors.append(f"{label}: poisoned v21 row last_used changed ({v21_last_used_before!r} -> {v21_last_used_after!r})!")
    if note_text not in show_stdout:
        errors.append(f"{label}: analyst note {note_text!r} lost after stale cache invalidation")
    if rename_to not in show_stdout:
        errors.append(f"{label}: rename edit {rename_to!r} lost after stale cache invalidation")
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
        [cc, "-x", "c", "-std=c99", "-O0", "-", "-o", str(exe), "-lm"],
        input=harness_src, text=True, capture_output=True, timeout=20,
    )
    if p.returncode != 0:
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


def run_movsd_bit_exact_harness(cc: str, source: str, sig: str, tmp: Path, tag: str) -> list[str]:
    m = C_SIG_RE.match(sig.strip())
    if not m:
        return [f"{tag}: cannot parse signature {sig!r}"]
    fn_name = m.group(1)
    harness = f"""
{source}
#include <stdio.h>
#include <stdint.h>
#include <string.h>
int main(void) {{
    uint64_t vecs[4] = {{
        0x8000000000000000ull, /* -0.0 */
        0x7ff8000000000001ull, /* qNaN */
        0x0000000000000001ull, /* subnormal */
        0xbff8000000000000ull  /* -1.5 */
    }};
    for (int i = 0; i < 4; ++i) {{
        uint64_t slot[2] = {{ 0xaaaaaaaaaaaaaaaaull, 0xaaaaaaaaaaaaaaaaull }};
        double d = 0.0;
        memcpy(&d, &vecs[i], 8);
        {fn_name}((uintptr_t)&slot[0], d);
        if (slot[0] != vecs[i] || slot[1] != 0xaaaaaaaaaaaaaaaaull) {{
            fprintf(stderr, "vec %d mismatch: got 0x%016llx guard=0x%016llx\\n", i,
                    (unsigned long long)slot[0], (unsigned long long)slot[1]);
            return 1;
        }}
    }}
    return 0;
}}
"""
    return _link_and_run_c(cc, harness, tmp, tag)


def run_pure_arith_harness(cc: str, source: str, sig: str, tmp: Path, tag: str) -> list[str]:
    m = C_SIG_RE.match(sig.strip())
    if not m:
        return [f"{tag}: cannot parse signature {sig!r}"]
    fn_name = m.group(1)
    harness = f"""
{source}
#include <stdio.h>
#include <stdint.h>
int main(void) {{
    if ((uint32_t){fn_name}(3u, 7u) != 17u) return 1;
    if ((uint32_t){fn_name}(0u, 0u) != 0u) return 2;
    if ((uint32_t){fn_name}(100u, 50u) != 200u) return 3;
    return 0;
}}
"""
    return _link_and_run_c(cc, harness, tmp, tag)


def run_exp_chain_harness(cc: str, source: str, sig: str, callees: list[dict[str, Any]], tmp: Path, tag: str) -> list[str]:
    m = C_SIG_RE.match(sig.strip())
    if not m:
        return [f"{tag}: cannot parse signature {sig!r}"]
    fn_name = m.group(1)
    if "exp_ov" not in source:
        return [f"{tag}: source missing exp_ov call"]
    # Stub callees emitted as extern declarations
    by_name = {c.get("name"): c.get("va") for c in callees if isinstance(c, dict)}
    prod_name = next((n for n in by_name if n and n != "exp_ov" and "produce" in n), None)
    cons_name = next((n for n in by_name if n and n != "exp_ov" and "consume" in n), None)
    if not prod_name or not cons_name:
        # Fallback: match order of extern decls in source (ignoring exp_ov)
        other = [n for n in by_name if n and n != "exp_ov"]
        if len(other) < 2:
            return [f"{tag}: could not identify produce/consume callees from {by_name!r}"]
        prod_name, cons_name = sorted(other)
    # Match declared parameter lists for produce/consume safely via macro-guarded definitions
    prod_m = re.search(rf"extern\s+([A-Za-z0-9_*\s]+?)\s+{re.escape(prod_name)}\s*\(([^)]*)\);", source)
    cons_m = re.search(rf"extern\s+([A-Za-z0-9_*\s]+?)\s+{re.escape(cons_name)}\s*\(([^)]*)\);", source)
    if not prod_m or not cons_m:
        return [f"{tag}: missing extern declarations for {prod_name} / {cons_name}"]

    def _named_params(plist: str) -> str:
        pts = [p.strip() for p in plist.split(",") if p.strip() and p.strip() != "void"]
        return ", ".join(f"{t} p{i}" for i, t in enumerate(pts)) or "void"

    prod_ret = prod_m.group(1).strip()
    cons_ret = cons_m.group(1).strip()
    prod_ret_stmt = "" if prod_ret == "void" else f"return ({prod_ret})(2.25);"
    cons_ret_stmt = "" if cons_ret == "void" else f"return ({cons_ret})0;"

    harness = f"""
{source}
#include <stdio.h>
#include <math.h>
static double g_exp_in = -999.0;
static double g_cons_in = -999.0;
{prod_ret} {prod_name}({_named_params(prod_m.group(2))}) {{ {prod_ret_stmt} }}
double exp_ov(double x) {{ g_exp_in = x; return x * 10.0; }}
{cons_ret} {cons_name}({_named_params(cons_m.group(2))}) {{
    /* Record double arg if passed */
    {"g_cons_in = p1;" if "double" in cons_m.group(2) else "(void)0;"}
    {cons_ret_stmt}
}}
int main(void) {{
    uint64_t dummy[4] = {{0}};
    (void){fn_name}((uintptr_t)dummy);
    if (!(fabs(g_exp_in - 2.25) < 1e-12)) {{
        fprintf(stderr, "exp_ov received %f, expected 2.25\\n", g_exp_in);
        return 1;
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
                "clientInfo": {"name": "revium-r41814-scorer", "version": "1.0"},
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

def eval_g1_movsd_shared_llil_elf_pe(cli: Path, fdir: Path, ref: dict[str, Any], cc: str | None, tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {"cc": Path(cc).name if cc else "skipped_no_cc"}

    elf_fx = ref["fixtures"]["g1_movsd_shared.elf"]
    pe_fx = ref["fixtures"]["g1_movsd_shared.pe"]
    elf_p = fdir / elf_fx["file"]
    pe_p = fdir / pe_fx["file"]

    for tag, bpath, fx, names in (
        ("elf", elf_p, elf_fx, ("store_rdi_xmm0", "store_rax_neg10_xmm0", "store_r8_disp100_xmm10", "store_rsp_neg10_xmm0", "store_rbp_neg10_xmm0")),
        ("pe", pe_p, pe_fx, ("store_rcx_xmm15", "store_rcx_xmm0", "store_rbp_neg10_xmm0")),
    ):
        for fn_name in names:
            info = fx["functions"][fn_name]
            rc = run_cmd(cli, [str(bpath), "calls", "--start", info["va_hex"], "--summaries", "--json"])
            cdoc, cerr = load_json_stdout(rc, f"g1.{tag}.{fn_name}.calls")
            if cerr or cdoc is None:
                errors.append(cerr or f"g1.{tag}.{fn_name}.calls missing")
            else:
                errors.extend(validate_llil_float_store(
                    cdoc, info["movsd_va"],
                    expected_src_xmm=info["src_xmm"],
                    expected_disp=info["disp"],
                    label=f"g1.{tag}.{fn_name}.llil",
                ))
            re_x = run_cmd(cli, [str(bpath), "explain", "--start", info["va_hex"], "--json"])
            edoc, eerr = load_json_stdout(re_x, f"g1.{tag}.{fn_name}.explain")
            if eerr or edoc is None:
                errors.append(eerr or f"g1.{tag}.{fn_name}.explain missing")
            else:
                errors.extend(validate_explain_float_store(
                    edoc, info["va"], info["movsd_va"],
                    expected_kind=info["trace_kind"],
                    label=f"g1.{tag}.{fn_name}.explain",
                ))

        # Callee summary MUST stay Partial (UnknownBarrier), NEVER Verified
        caller_info = fx["functions"]["call_movsd_callee"]
        rc_sum = run_cmd(cli, [str(bpath), "calls", "--start", caller_info["va_hex"], "--summaries", "--json"])
        sdoc, serr = load_json_stdout(rc_sum, f"g1.{tag}.caller.calls")
        if serr or sdoc is None:
            errors.append(serr or f"g1.{tag}.caller.calls missing")
        else:
            errors.extend(validate_movsd_summary_partial(sdoc, caller_info["callee_va"], label=f"g1.{tag}.summary"))

    # Emitted --c-valid + bit-exact IEEE-754 runtime harness on store_rdi_xmm0
    st_info = elf_fx["functions"]["store_rdi_xmm0"]
    rcv = run_cmd(cli, [str(elf_p), "pseudocode", "--start", st_info["va_hex"], "--c-valid", "--json"])
    vdoc, verr = load_json_stdout(rcv, "g1.store_rdi_xmm0.cvalid")
    if verr or vdoc is None:
        errors.append(verr or "g1.store_rdi_xmm0.cvalid missing")
    else:
        errors.extend(validate_c_valid_r41814_envelope(vdoc, label="g1.store_rdi_xmm0"))
        if cc and isinstance(vdoc.get("source"), str) and isinstance(vdoc.get("signature"), str):
            ce, cs = compile_c99_checks(cc, vdoc["source"], tmp, "g1_store_rdi_xmm0")
            errors.extend(ce)
            metrics["store_rdi_xmm0_cc"] = cs
            if not ce:
                errors.extend(run_movsd_bit_exact_harness(cc, vdoc["source"], vdoc["signature"], tmp, "g1_movsd_vec"))
    return _summary(not errors, errors, metrics)


def eval_g2_movsd_siblings_and_negatives(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    elf_fx = ref["fixtures"]["g2_movsd_negatives.elf"]
    pe_fx = ref["fixtures"]["g2_movsd_negatives.pe"]

    elf_sibs = ("sib_load_xmm0_rdi", "sib_reg_xmm0_xmm1", "sib_movss_rdi_xmm0", "sib_movapd_rdi_xmm0")
    elf_negs = ("neg_dyn_index", "neg_rip_rodata", "neg_fs_segment", "neg_vex_vmovsd")
    elf_explain_only_negs = (("neg_lea_rip_rodata", "FloatFieldStore"), ("neg_unclosed_rsp_plus8", "FloatStoreStack"))
    pe_sibs = ("sib_load_xmm0_rcx", "sib_movss_rcx_xmm0")
    pe_negs = ("neg_dyn_index_pe", "neg_rip_rdata_pe")
    pe_explain_only_negs = (("neg_unclosed_rsp_plus8_pe", "FloatStoreStack"),)

    for tag, fx, sibs, negs, exp_only_negs in (
        ("elf", elf_fx, elf_sibs, elf_negs, elf_explain_only_negs),
        ("pe", pe_fx, pe_sibs, pe_negs, pe_explain_only_negs),
    ):
        bpath = fdir / fx["file"]
        for fn_name in sibs:
            info = fx["functions"][fn_name]
            rc = run_cmd(cli, [str(bpath), "calls", "--start", info["va_hex"], "--summaries", "--json"])
            cdoc, cerr = load_json_stdout(rc, f"g2.{tag}.{fn_name}")
            if cerr or cdoc is None:
                errors.append(cerr or f"g2.{tag}.{fn_name} missing")
            else:
                errors.extend(validate_llil_opaque_unsupported(cdoc, info["target_va"], label=f"g2.{tag}.{fn_name}"))

        for fn_name in negs:
            info = fx["functions"][fn_name]
            rc = run_cmd(cli, [str(bpath), "calls", "--start", info["va_hex"], "--summaries", "--json"])
            cdoc, cerr = load_json_stdout(rc, f"g2.{tag}.{fn_name}.calls")
            if cerr or cdoc is None:
                errors.append(cerr or f"g2.{tag}.{fn_name}.calls missing")
            else:
                errors.extend(validate_llil_not_float_store(cdoc, info["target_va"], label=f"g2.{tag}.{fn_name}.llil"))
            re_x = run_cmd(cli, [str(bpath), "explain", "--start", info["va_hex"], "--json"])
            edoc, eerr = load_json_stdout(re_x, f"g2.{tag}.{fn_name}.explain")
            if eerr or edoc is None:
                errors.append(eerr or f"g2.{tag}.{fn_name}.explain missing")
            else:
                errors.extend(validate_explain_partial(edoc, label=f"g2.{tag}.{fn_name}.explain"))

        # Context-sensitive negatives (stateless single-insn LLIL may emit FloatStore; Trace MUST reject!)
        for fn_name, forbidden_step in exp_only_negs:
            uinfo = fx["functions"][fn_name]
            re_u = run_cmd(cli, [str(bpath), "explain", "--start", uinfo["va_hex"], "--json"])
            udoc, uerr = load_json_stdout(re_u, f"g2.{tag}.{fn_name}.explain")
            if uerr or udoc is None:
                errors.append(uerr or f"g2.{tag}.{fn_name}.explain missing")
            else:
                errors.extend(validate_explain_partial(udoc, label=f"g2.{tag}.{fn_name}.explain"))
                utrace = (udoc.get("traces") or {}).get(str(uinfo["va"])) or {}
                if any(
                    isinstance(s.get("raw"), dict)
                    and forbidden_step in s["raw"]
                    and (s.get("source") or {}).get("va") == uinfo["target_va"]
                    for s in (utrace.get("steps") or [])
                ):
                    errors.append(f"g2.{tag}.{fn_name}: context-sensitive negative illegally emitted {forbidden_step} at {hex(uinfo['target_va'])}")

    return _summary(not errors, errors)


def eval_g3_fp_return_to_fp_arg_chain(cli: Path, fdir: Path, ref: dict[str, Any], cc: str | None, tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {"cc": Path(cc).name if cc else "skipped_no_cc"}
    fx = ref["fixtures"]["g3_fp_chain.elf"]
    bpath = fdir / fx["file"]

    for fn_name, check_prod in (("math_exp_chain", True), ("forward_exp", False)):
        info = fx["functions"][fn_name]
        rc = run_cmd(cli, [str(bpath), "pseudocode", "--start", info["va_hex"], "--c-valid", "--json"])
        doc, err = load_json_stdout(rc, f"g3.{fn_name}")
        if err or doc is None:
            errors.append(err or f"g3.{fn_name} missing")
            continue
        errors.extend(validate_fp_exp_chain(doc, check_produce_callee=check_prod, label=f"g3.{fn_name}"))
        if cc and isinstance(doc.get("source"), str) and isinstance(doc.get("signature"), str):
            ce, cs = compile_c99_checks(cc, doc["source"], tmp, f"g3_{fn_name}")
            errors.extend(ce)
            metrics[f"{fn_name}_cc"] = cs
            if not ce and fn_name == "math_exp_chain":
                errors.extend(run_exp_chain_harness(cc, doc["source"], doc["signature"], doc.get("callees") or [], tmp, "g3_exp_chain_run"))

    return _summary(not errors, errors, metrics)


def eval_g4_tail_call_forwarded_unknown(cli: Path, fdir: Path, ref: dict[str, Any], cc: str | None, tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    for tag, fname, fn_name in (
        ("elf", "g4_tail_call.elf", "tail_wrapper"),
        ("pe", "g4_tail_call.pe", "tail_wrapper_pe"),
    ):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        info = fx["functions"][fn_name]
        rc = run_cmd(cli, [str(bpath), "pseudocode", "--start", info["va_hex"], "--c-valid", "--json"])
        doc, err = load_json_stdout(rc, f"g4.{tag}")
        rl = run_cmd(cli, [str(bpath), "pseudocode", "--start", info["va_hex"], "--c-like"])
        clike = rl["stdout"] if rl["ok"] else None
        if err or doc is None:
            errors.append(err or f"g4.{tag} missing")
            continue
        errors.extend(validate_tail_call_disclosure(doc, clike, label=f"g4.{tag}"))
        if cc and isinstance(doc.get("source"), str):
            ce, cs = compile_c99_checks(cc, doc["source"], tmp, f"g4_{tag}")
            errors.extend(ce)
            metrics[f"{tag}_cc"] = cs
    return _summary(not errors, errors, metrics)


def eval_g5_void_vs_value_returning_lookalikes(cli: Path, fdir: Path, ref: dict[str, Any], cc: str | None, tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {}

    elf_fx = ref["fixtures"]["g5_void_vs_value.elf"]
    pe_fx = ref["fixtures"]["g5_void_vs_value.pe"]
    elf_p = fdir / elf_fx["file"]
    pe_p = fdir / pe_fx["file"]

    checks = [
        ("elf_lookalike", elf_p, elf_fx["functions"]["void_ptr_lookalike"], validate_void_lookalike),
        ("pe_lookalike", pe_p, pe_fx["functions"]["void_ptr_lookalike_pe"], validate_void_lookalike),
        ("elf_pure", elf_p, elf_fx["functions"]["pure_arith_ret"], validate_pure_value_return),
        ("pe_pure", pe_p, pe_fx["functions"]["pure_arith_ret_pe"], validate_pure_value_return),
        ("elf_void", elf_p, elf_fx["functions"]["true_void_fn"], validate_true_void),
        ("pe_void", pe_p, pe_fx["functions"]["true_void_fn_pe"], validate_true_void),
    ]
    for tag, bpath, info, validator in checks:
        rc = run_cmd(cli, [str(bpath), "pseudocode", "--start", info["va_hex"], "--c-valid", "--json"])
        doc, err = load_json_stdout(rc, f"g5.{tag}")
        if err or doc is None:
            errors.append(err or f"g5.{tag} missing")
            continue
        errors.extend(validator(doc, label=f"g5.{tag}"))
        if cc and isinstance(doc.get("source"), str):
            ce, cs = compile_c99_checks(cc, doc["source"], tmp, f"g5_{tag}")
            errors.extend(ce)
            metrics[f"{tag}_cc"] = cs

    # Direct caller comparing verified_summary vs unverified_internal_abi and rax consumer vs ignored rax
    cinfo = elf_fx["functions"]["caller_verified_and_unverified"]
    rc = run_cmd(cli, [str(elf_p), "pseudocode", "--start", cinfo["va_hex"], "--c-valid", "--json"])
    cdoc, cerr = load_json_stdout(rc, "g5.caller")
    if cerr or cdoc is None:
        errors.append(cerr or "g5.caller missing")
    else:
        errors.extend(validate_c_valid_r41814_envelope(cdoc, label="g5.caller"))
        ce_list = cdoc.get("call_evidence") or []
        ver = [c for c in ce_list if isinstance(c, dict) and c.get("target") == cinfo["verified_va"]]
        unv = [c for c in ce_list if isinstance(c, dict) and c.get("target") == cinfo["unverified_va"]]
        if not ver or ver[0].get("provenance") != "verified_summary":
            errors.append(f"g5.caller: verified_leaf expected provenance='verified_summary', got {ver!r}")
        elif "rax" not in (ver[0].get("observed_return_consumers") or []):
            errors.append(f"g5.caller: verified_leaf rax return consumer missing: {ver[0].get('observed_return_consumers')!r}")
        if not unv or unv[0].get("provenance") != "unverified_internal_abi":
            errors.append(f"g5.caller: unverified_callee expected provenance='unverified_internal_abi', got {unv!r}")
        elif "rax" in (unv[0].get("observed_return_consumers") or []):
            errors.append(f"g5.caller: ignored rax on unverified_callee falsely listed as consumed: {unv[0].get('observed_return_consumers')!r}")
    return _summary(not errors, errors, metrics)


def eval_g6_mixed_fp_int_sysv_and_win64(cli: Path, fdir: Path, ref: dict[str, Any], cc: str | None, tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    elf_fx = ref["fixtures"]["g6_mixed_abi.elf"]
    pe_fx = ref["fixtures"]["g6_mixed_abi.pe"]
    elf_p = fdir / elf_fx["file"]
    pe_p = fdir / pe_fx["file"]

    # SysV mixed
    m_info = elf_fx["functions"]["caller_sysv_mixed"]
    rc = run_cmd(cli, [str(elf_p), "pseudocode", "--start", m_info["va_hex"], "--c-valid", "--json"])
    mdoc, merr = load_json_stdout(rc, "g6.sysv_mixed")
    if merr or mdoc is None:
        errors.append(merr or "g6.sysv_mixed missing")
    else:
        errors.extend(validate_c_valid_r41814_envelope(mdoc, label="g6.sysv_mixed"))
        ce_list = mdoc.get("call_evidence") or []
        if not ce_list:
            errors.append("g6.sysv_mixed: empty call_evidence")
        else:
            ce = ce_list[0]
            if not {"rdi", "rsi"}.issubset(set(ce.get("observed_int_args") or [])):
                errors.append(f"g6.sysv_mixed: expected rdi+rsi in observed_int_args, got {ce.get('observed_int_args')!r}")
            if not {"xmm0", "xmm1"}.issubset(set(ce.get("observed_fp_args") or [])):
                errors.append(f"g6.sysv_mixed: expected xmm0+xmm1 in observed_fp_args, got {ce.get('observed_fp_args')!r}")
        if cc and isinstance(mdoc.get("source"), str):
            ce_r, cs = compile_c99_checks(cc, mdoc["source"], tmp, "g6_sysv_mixed")
            errors.extend(ce_r)
            metrics["sysv_mixed_cc"] = cs

    # SysV sparse xmm1
    sp_info = elf_fx["functions"]["caller_sysv_sparse_xmm1"]
    rc = run_cmd(cli, [str(elf_p), "pseudocode", "--start", sp_info["va_hex"], "--c-valid", "--json"])
    sdoc, serr = load_json_stdout(rc, "g6.sysv_sparse_xmm1")
    if serr or sdoc is None:
        errors.append(serr or "g6.sysv_sparse_xmm1 missing")
    else:
        errors.extend(validate_sparse_xmm1(sdoc, label="g6.sysv_sparse_xmm1"))
        if cc and isinstance(sdoc.get("source"), str):
            ce_r, cs = compile_c99_checks(cc, sdoc["source"], tmp, "g6_sysv_sparse")
            errors.extend(ce_r)
            metrics["sysv_sparse_cc"] = cs

    # Win64 unambiguous (rcx, xmm1)
    u_info = pe_fx["functions"]["caller_win64_unambiguous_rcx_xmm1"]
    rc = run_cmd(cli, [str(pe_p), "pseudocode", "--start", u_info["va_hex"], "--c-valid", "--json"])
    udoc, uerr = load_json_stdout(rc, "g6.win64_unambig")
    if uerr or udoc is None:
        errors.append(uerr or "g6.win64_unambig missing")
    else:
        errors.extend(validate_c_valid_r41814_envelope(udoc, label="g6.win64_unambig"))
        ce_list = udoc.get("call_evidence") or []
        if not ce_list:
            errors.append("g6.win64_unambig: empty call_evidence")
        else:
            ce = ce_list[0]
            if "rcx" not in (ce.get("observed_int_args") or []):
                errors.append(f"g6.win64_unambig: missing 'rcx' in observed_int_args: {ce.get('observed_int_args')!r}")
            if "xmm1" not in (ce.get("observed_fp_args") or []):
                errors.append(f"g6.win64_unambig: missing 'xmm1' in observed_fp_args: {ce.get('observed_fp_args')!r}")
        if cc and isinstance(udoc.get("source"), str):
            ce_r, cs = compile_c99_checks(cc, udoc["source"], tmp, "g6_win64_unambig")
            errors.extend(ce_r)
            metrics["win64_unambig_cc"] = cs

    # Win64 live-in rcx + xmm0
    l_info = pe_fx["functions"]["caller_win64_livein_rcx_xmm0"]
    rc = run_cmd(cli, [str(pe_p), "pseudocode", "--start", l_info["va_hex"], "--c-valid", "--json"])
    ldoc, lerr = load_json_stdout(rc, "g6.win64_livein")
    if lerr or ldoc is None:
        errors.append(lerr or "g6.win64_livein missing")
    else:
        errors.extend(validate_c_valid_r41814_envelope(ldoc, label="g6.win64_livein"))
        if cc and isinstance(ldoc.get("source"), str):
            ce_r, cs = compile_c99_checks(cc, ldoc["source"], tmp, "g6_win64_livein")
            errors.extend(ce_r)
            metrics["win64_livein_cc"] = cs

    # Win64 ambiguous slot 0 (rcx + xmm0 both defined)
    a_info = pe_fx["functions"]["caller_win64_ambig_slot0"]
    rc = run_cmd(cli, [str(pe_p), "pseudocode", "--start", a_info["va_hex"], "--c-valid", "--json"])
    adoc, aerr = load_json_stdout(rc, "g6.win64_ambig")
    if aerr or adoc is None:
        errors.append(aerr or "g6.win64_ambig missing")
    else:
        errors.extend(validate_mixed_win64_ambig(adoc, label="g6.win64_ambig"))
        if cc and isinstance(adoc.get("source"), str):
            ce_r, cs = compile_c99_checks(cc, adoc["source"], tmp, "g6_win64_ambig")
            errors.extend(ce_r)
            metrics["win64_ambig_cc"] = cs

    return _summary(not errors, errors, metrics)


def eval_g7_real_world_lua_counterexamples(cli: Path, ref: dict[str, Any], cc: str | None, tmp: Path) -> dict[str, Any]:
    lua_meta = ref["lua_real_world"]
    lua_path = Path(lua_meta["path"])
    if not lua_path.exists():
        return _summary(True, [], {"skipped": True, "reason": f"{lua_path} absent"}, skipped=True)

    errors: list[str] = []
    metrics: dict[str, Any] = {"skipped": False}

    # lua_pushnumber (0x404210)
    lp = lua_meta["lua_pushnumber"]
    rc_lp = run_cmd(cli, [str(lua_path), "calls", "--start", lp["va_hex"], "--summaries", "--json"])
    lp_calls, lp_cerr = load_json_stdout(rc_lp, "g7.lua_pushnumber.calls")
    if lp_cerr or lp_calls is None:
        errors.append(lp_cerr or "g7.lua_pushnumber.calls missing")
    else:
        errors.extend(validate_llil_float_store(lp_calls, lp["movsd_va"], expected_src_xmm=0, expected_disp=-16, label="g7.lua_pushnumber.llil"))
    rcv_lp = run_cmd(cli, [str(lua_path), "pseudocode", "--start", lp["va_hex"], "--c-valid", "--json"])
    lp_doc, lp_verr = load_json_stdout(rcv_lp, "g7.lua_pushnumber.cvalid")
    if lp_verr or lp_doc is None:
        errors.append(lp_verr or "g7.lua_pushnumber.cvalid missing")
    else:
        errors.extend(validate_void_lookalike(lp_doc, label="g7.lua_pushnumber"))
        if cc and isinstance(lp_doc.get("source"), str):
            ce, cs = compile_c99_checks(cc, lp_doc["source"], tmp, "g7_lua_pushnumber")
            errors.extend(ce)
            metrics["lua_pushnumber_cc"] = cs

    # lua_warning (0x405ba0)
    lw = lua_meta["lua_warning"]
    rcv_lw = run_cmd(cli, [str(lua_path), "pseudocode", "--start", lw["va_hex"], "--c-valid", "--json"])
    lw_doc, lw_verr = load_json_stdout(rcv_lw, "g7.lua_warning.cvalid")
    rl_lw = run_cmd(cli, [str(lua_path), "pseudocode", "--start", lw["va_hex"], "--c-like"])
    if lw_verr or lw_doc is None:
        errors.append(lw_verr or "g7.lua_warning.cvalid missing")
    else:
        errors.extend(validate_tail_call_disclosure(lw_doc, rl_lw["stdout"] if rl_lw["ok"] else None, label="g7.lua_warning"))
        if cc and isinstance(lw_doc.get("source"), str):
            ce, cs = compile_c99_checks(cc, lw_doc["source"], tmp, "g7_lua_warning")
            errors.extend(ce)
            metrics["lua_warning_cc"] = cs

    # math_exp (0x418a90)
    me = lua_meta["math_exp"]
    rcv_me = run_cmd(cli, [str(lua_path), "pseudocode", "--start", me["va_hex"], "--c-valid", "--json"])
    me_doc, me_verr = load_json_stdout(rcv_me, "g7.math_exp.cvalid")
    if me_verr or me_doc is None:
        errors.append(me_verr or "g7.math_exp.cvalid missing")
    else:
        errors.extend(validate_fp_exp_chain(me_doc, check_produce_callee=True, label="g7.math_exp"))
        if cc and isinstance(me_doc.get("source"), str):
            ce, cs = compile_c99_checks(cc, me_doc["source"], tmp, "g7_math_exp")
            errors.extend(ce)
            metrics["math_exp_cc"] = cs

    return _summary(not errors, errors, metrics)


def eval_g8_c99_behavior_and_syntax_separation(cli: Path, fdir: Path, ref: dict[str, Any], cc: str | None, tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {
        "compiler": Path(cc).name if cc else "skipped_no_cc",
        "syntax_ok": False,
        "object_ok": False,
        "zero_warnings_ok": False,
        "behavioral_vectors_ok": False,
        "disclosure_ok": False,
    }
    if not cc:
        return _summary(False, ["g8: no C99 compiler (gcc/clang) found on PATH"], metrics)

    targets = [
        ("pure_arith", fdir / ref["fixtures"]["g5_void_vs_value.elf"]["file"], ref["fixtures"]["g5_void_vs_value.elf"]["functions"]["pure_arith_ret"]),
        ("movsd_store", fdir / ref["fixtures"]["g1_movsd_shared.elf"]["file"], ref["fixtures"]["g1_movsd_shared.elf"]["functions"]["store_rdi_xmm0"]),
        ("exp_chain", fdir / ref["fixtures"]["g3_fp_chain.elf"]["file"], ref["fixtures"]["g3_fp_chain.elf"]["functions"]["math_exp_chain"]),
    ]

    syn_all = True
    obj_all = True
    warn_all = True
    beh_all = True
    disc_all = True

    for tag, bpath, info in targets:
        rc = run_cmd(cli, [str(bpath), "pseudocode", "--start", info["va_hex"], "--c-valid", "--json"])
        doc, err = load_json_stdout(rc, f"g8.{tag}")
        if err or doc is None:
            errors.append(err or f"g8.{tag} missing")
            syn_all = obj_all = warn_all = beh_all = disc_all = False
            continue
        disc_errs = validate_c_valid_r41814_envelope(doc, label=f"g8.{tag}.disc")
        if disc_errs:
            disc_all = False
            errors.extend(disc_errs)
        src = doc.get("source")
        sig = doc.get("signature")
        if not isinstance(src, str) or not isinstance(sig, str):
            syn_all = obj_all = warn_all = beh_all = False
            errors.append(f"g8.{tag}: missing source/signature")
            continue
        cc_errs, cs = compile_c99_checks(cc, src, tmp, f"g8_{tag}")
        syn_all = syn_all and cs["syntax_ok"]
        obj_all = obj_all and cs["object_ok"]
        warn_all = warn_all and cs["zero_warnings_ok"]
        errors.extend(cc_errs)
        if not cc_errs:
            if tag == "pure_arith":
                be = run_pure_arith_harness(cc, src, sig, tmp, "g8_beh_arith")
            elif tag == "movsd_store":
                be = run_movsd_bit_exact_harness(cc, src, sig, tmp, "g8_beh_movsd")
            else:
                be = run_exp_chain_harness(cc, src, sig, doc.get("callees") or [], tmp, "g8_beh_exp")
            if be:
                beh_all = False
                errors.extend(be)
        else:
            beh_all = False

    metrics.update({
        "syntax_ok": syn_all,
        "object_ok": obj_all,
        "zero_warnings_ok": warn_all,
        "behavioral_vectors_ok": beh_all,
        "disclosure_ok": disc_all,
    })
    return _summary(not errors, errors, metrics)


def eval_g9_cache_version_22_and_determinism(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    fx = ref["fixtures"]["g3_fp_chain.elf"]
    bpath = fdir / fx["file"]
    fn_info = fx["functions"]["math_exp_chain"]
    fn_va = fn_info["va_hex"]
    note_text = "r41814 stale-v21 canary note"
    rename_to = "r41814_preserved_fn"

    proj = tmp / "g9_cache.revium"
    snap, imp_err = import_snapshot(cli, bpath, proj)
    if imp_err or not snap:
        return _summary(False, [f"g9.import: {imp_err}"])

    # Cold run
    r_cold = run_cmd(cli, [str(proj), "inspect", "pseudocode", "--start", fn_va, "--c-valid", "--json"])
    doc_cold, e_cold = load_json_stdout(r_cold, "g9.cold")
    if e_cold or doc_cold is None:
        errors.append(e_cold or "g9.cold missing")
    else:
        if doc_cold.get("analysis_version") != EXPECTED_ANALYSIS_VERSION:
            errors.append(f"g9.cold: analysis_version expected {EXPECTED_ANALYSIS_VERSION}, got {doc_cold.get('analysis_version')!r}")

    # Warm run & determinism
    r_warm = run_cmd(cli, [str(proj), "inspect", "pseudocode", "--start", fn_va, "--c-valid", "--json"])
    if r_cold["ok"] and r_warm["ok"]:
        errors.extend(validate_determinism(r_cold["stdout"], r_warm["stdout"], label="g9.cold_vs_warm"))

    # --no-cache parity
    r_nc = run_cmd(cli, [str(proj), "inspect", "--no-cache", "pseudocode", "--start", fn_va, "--c-valid", "--json"])
    if r_cold["ok"] and r_nc["ok"]:
        errors.extend(validate_determinism(r_cold["stdout"], r_nc["stdout"], label="g9.cold_vs_nocache"))

    # Add analyst note + rename edit, then downgrade cache rows to v21 to simulate stale cache
    rn = run_cmd(cli, [str(proj), "note", snap, fn_va, note_text])
    re_ed = run_cmd(cli, [str(proj), "edit", snap, "0", fn_va, "rename", rename_to])
    if not rn["ok"] or not re_ed["ok"]:
        errors.append(f"g9: note/edit failed: {rn['stderr'].strip()[:80]} | {re_ed['stderr'].strip()[:80]}")

    # Ensure analysis_cache has a row populated via explain, record --no-cache reference,
    # then downgrade rows to v21 with a poisoned payload & checksum (dormant PRIMARY KEY rows).
    r_exp_ref = run_cmd(cli, [str(proj), "inspect", "--no-cache", "explain", "--start", fn_va, "--json"])
    doc_exp_ref, e_exp_ref = load_json_stdout(r_exp_ref, "g9.explain_nocache")
    if e_exp_ref or doc_exp_ref is None:
        errors.append(e_exp_ref or "g9.explain_nocache missing")

    run_cmd(cli, [str(proj), "inspect", "explain", "--start", fn_va, "--json"])
    poison_bytes = b"\xde\xad\xbe\xef"
    poison_sha = hashlib.sha256(poison_bytes).hexdigest()
    v21_last_used_before: list[int] = []
    v21_last_used_after: list[int] = []
    try:
        con = sqlite3.connect(str(proj))
        try:
            con.execute(
                "UPDATE analysis_cache SET analysis_version = 21, payload = ?, payload_sha256 = ?",
                (poison_bytes, poison_sha),
            )
            con.commit()
            v21_last_used_before = [
                r[0] for r in con.execute(
                    "SELECT last_used FROM analysis_cache WHERE analysis_version = 21 ORDER BY query_kind, scope, flags_hash"
                ).fetchall()
            ]
        finally:
            con.close()
    except sqlite3.Error as exc:
        errors.append(f"g9: failed to simulate poisoned stale v21 cache: {exc}")

    # Re-analyze and verify fresh v22 row inserted, poisoned v21 dormant/untouched, analyst data preserved
    r_exp_after = run_cmd(cli, [str(proj), "inspect", "explain", "--start", fn_va, "--json"])
    doc_exp_after, e_exp_after = load_json_stdout(r_exp_after, "g9.explain_after_poison")
    explain_matches = (e_exp_after is None) and (doc_exp_after == doc_exp_ref) and (doc_exp_ref is not None)
    if e_exp_after:
        errors.append(e_exp_after)

    try:
        con = sqlite3.connect(f"{proj.resolve().as_uri()}?mode=ro", uri=True)
        try:
            v21_last_used_after = [
                r[0] for r in con.execute(
                    "SELECT last_used FROM analysis_cache WHERE analysis_version = 21 ORDER BY query_kind, scope, flags_hash"
                ).fetchall()
            ]
        finally:
            con.close()
    except sqlite3.Error as exc:
        errors.append(f"g9: failed to read v21 last_used after refresh: {exc}")

    ver_after = inspect_sqlite_versions(proj)
    r_show = run_cmd(cli, [str(proj), "show", "--snapshot", snap])
    errors.extend(validate_cache_recovery(
        ver_after,
        r_show["stdout"],
        note_text=note_text,
        rename_to=rename_to,
        v21_last_used_before=v21_last_used_before,
        v21_last_used_after=v21_last_used_after,
        explain_matches_nocache=explain_matches,
        label="g9.v21_invalidation",
    ))

    # Repeated raw CLI determinism
    r1 = run_cmd(cli, [str(bpath), "pseudocode", "--start", fn_va, "--c-valid", "--json"])
    r2 = run_cmd(cli, [str(bpath), "pseudocode", "--start", fn_va, "--c-valid", "--json"])
    if r1["ok"] and r2["ok"]:
        errors.extend(validate_determinism(r1["stdout"], r2["stdout"], label="g9.raw_repeat"))

    return _summary(not errors, errors, {"sqlite_after": ver_after})


def eval_g10_live_mcp_cvalid_and_calls_disclosure(
    cli: Path,
    fdir: Path,
    ref: dict[str, Any],
    tmp: Path,
    *,
    allow_no_extensions: bool,
) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {}

    cases = [
        ("math_exp_class", ref["fixtures"]["g3_fp_chain.elf"], "math_exp_chain", ("return_contract", "synthetic_decl", "call_assumption")),
        ("lua_warning_class", ref["fixtures"]["g4_tail_call.elf"], "tail_wrapper", ("return_contract", "call_assumption")),
    ]

    for tag, fx, fn_name, req_kinds in cases:
        bpath = fdir / fx["file"]
        fn_va = fx["functions"][fn_name]["va_hex"]
        proj = tmp / f"g10_{tag}.revium"
        snap, imp_err = import_snapshot(cli, bpath, proj)
        if imp_err or not snap:
            errors.append(f"g10.{tag}.import: {imp_err}")
            continue

        for mode_flag, mode_tag in (("--c-valid", "cvalid"), ("--calls", "calls")):
            view_path = tmp / f"g10_{tag}_{mode_tag}.view.json"
            rp = run_cmd(cli, [str(proj), "prepare", str(view_path), "--start", fn_va, mode_flag])
            if not rp["ok"]:
                if allow_no_extensions and _is_no_extensions_error(rp["stderr"]):
                    return _summary(True, [], {"skipped": "no_extensions_feature"}, skipped=True)
                errors.append(f"g10.{tag}.{mode_tag}.prepare: rc={rp['rc']} {rp['stderr'].strip()[:180]}")
                continue

            vdoc = json.loads(view_path.read_text(encoding="utf-8"))
            if mode_tag == "cvalid":
                errors.extend(validate_view_r41814_records(vdoc, require_kinds=req_kinds, label=f"g10.{tag}.cvalid.view"))
            else:
                errors.extend(validate_view_r41814_records(vdoc, require_kinds=("call_assumption",), label=f"g10.{tag}.calls.view"))

            r_prev = run_cmd(cli, [str(view_path), "preview"])
            m = GRANT_RE.search(r_prev["stdout"])
            if not r_prev["ok"] or not m:
                errors.append(f"g10.{tag}.{mode_tag}.preview: missing SHA-256 grant")
                continue
            grant = m.group(1)

            try:
                with McpClient(cli, view_path, grant, ttl=60) as mcp:
                    desc = mcp.call_tool("describe_view", {}).get("structuredContent") or {}
                    view_id = desc.get("view")
                    if not view_id or desc.get("root") != fn_va:
                        errors.append(f"g10.{tag}.{mode_tag}.describe_view: unexpected root {desc.get('root')!r}")
                    base = {"view": view_id, "snapshot": snap, "limit": 50}
                    ents = mcp.call_tool("list_entities", {**base, "kind": "function"}).get("structuredContent") or {}
                    if not isinstance(ents.get("records"), list):
                        errors.append(f"g10.{tag}.{mode_tag}.list_entities: missing records")
                    listing = mcp.call_tool("get_listing", {**base, "representation": "c_valid" if mode_tag == "cvalid" else "instruction"}).get("structuredContent") or {}
                    if not (listing.get("records") or []):
                        errors.append(f"g10.{tag}.{mode_tag}.get_listing: empty records")
                    target_recs = [r for r in (vdoc.get("records") or []) if isinstance(r, dict) and r.get("kind") in req_kinds]
                    if target_recs:
                        rid = target_recs[0].get("id")
                        ev = mcp.call_tool("get_evidence", {"view": view_id, "snapshot": snap, "fact": rid}).get("structuredContent") or {}
                        if not (ev.get("records") or []):
                            errors.append(f"g10.{tag}.{mode_tag}.get_evidence: empty result for {rid!r}")
                        parent = (target_recs[0].get("parents") or [None])[0]
                        if parent:
                            refs = mcp.call_tool("list_references", {"view": view_id, "snapshot": snap, "entity": parent, "direction": "in"}).get("structuredContent") or {}
                            if not isinstance(refs.get("records"), list):
                                errors.append(f"g10.{tag}.{mode_tag}.list_references: missing records for {parent!r}")
                    metrics[f"{tag}_{mode_tag}_r41814_records"] = len(target_recs)
            except RuntimeError as exc:
                msg = str(exc)
                if allow_no_extensions and _is_no_extensions_error(msg):
                    return _summary(True, [], {"skipped": "no_extensions_feature", "reason": msg[:120]}, skipped=True)
                errors.append(f"g10.{tag}.{mode_tag}.mcp: {msg}")

    return _summary(not errors, errors, metrics)


# ---------------------------------------------------------------------------
# 34 Deterministic Negative-Detector Self-Tests
# ---------------------------------------------------------------------------

def _mk_ok_cvalid() -> dict[str, Any]:
    return {
        "root": 0x401000,
        "analysis_version": 22,
        "status": "ready",
        "signature": "uint32_t sub_401000(uintptr_t arg1)",
        "source": "/* Revium C99 reconstruction — unverified return / assumptions */\n#include <stdint.h>\ndouble exp_ov(double x);\nuint32_t sub_401000(uintptr_t arg1) { (void)arg1; return (uint32_t)exp_ov(1.0); }\n",
        "rows": [{"depth": 0, "origins": [0x401000], "text": "return (uint32_t)exp_ov(1.0);"}],
        "helpers": [],
        "callees": [{"name": "exp_ov", "va": 0x400500}],
        "partial": None,
        "is_reconstruction": True,
        "forwarded_tail_call": False,
        "return_evidence": {
            "kind": "observed_exit_reg_unverified",
            "exit_register": "rax",
            "exit_def_consumed_internally": False,
            "c99_placeholder_used": False,
            "exit_sites": [0x401010],
            "detail": "exit writes rax",
        },
        "call_evidence": [
            {
                "site": 0x401004,
                "target": 0x400400,
                "provenance": "unverified_internal_abi",
                "tail": False,
                "noreturn": False,
                "import_name": None,
                "observed_int_args": ["rdi"],
                "observed_fp_args": [],
                "ambiguous_positional_slots": [],
                "forwarded_args_unknown": False,
                "assumed_clobbers": ["rax", "xmm0"],
                "unknown_memory_effects": True,
                "observed_return_consumers": ["xmm0"],
                "fp_return_source": "inferred_from_resume_call",
            },
            {
                "site": 0x401009,
                "target": 0x400500,
                "provenance": "imported_plt",
                "tail": False,
                "noreturn": False,
                "import_name": "exp",
                "observed_int_args": [],
                "observed_fp_args": ["xmm0"],
                "ambiguous_positional_slots": [],
                "forwarded_args_unknown": False,
                "assumed_clobbers": ["rax", "xmm0"],
                "unknown_memory_effects": False,
                "observed_return_consumers": ["rax"],
                "fp_return_source": "imported_signature",
            },
        ],
        "synthetic_decls": [
            {
                "c_name": "exp_ov",
                "original_name": "exp",
                "va": 0x400500,
                "kind": "imported_math",
                "provenance": "imported_plt",
                "assumed_signature": "double exp_ov(double)",
                "reason": "renamed to avoid libc collision",
            }
        ],
        "assumptions": ["unverified internal callee assumed to return xmm0"],
    }


def _mk_ok_calls_float() -> dict[str, Any]:
    return {
        "llil": {
            "blocks": [
                {
                    "ops": [
                        {
                            "source": {"va": 0x404220, "file": 100, "len": 5},
                            "kind": {"FloatStore": {"width_bits": 64, "src_xmm": 0, "addr": {"base": 0, "index": None, "disp": -16}}},
                        }
                    ]
                }
            ]
        },
        "summaries": [
            {"callee": 0x404210, "status": "Partial", "memory": {"kind": "UnknownBarrier"}},
        ],
        "calls": [
            {"target": 0x404210, "verified": False, "summary_status": "Partial"},
        ],
    }


def run_self_test() -> int:
    detectors: list[tuple[str, bool]] = []

    def check(name: str, ok_cond: bool, bad_cond: bool) -> None:
        detectors.append((name, bool(ok_cond) and bool(bad_cond)))

    ok_calls = _mk_ok_calls_float()
    # 1..6: Track A LLIL FloatStore & Summary
    check("01_float_store_wrong_kind_opaque",
          not validate_llil_float_store(ok_calls, 0x404220, expected_src_xmm=0, expected_disp=-16),
          bool(validate_llil_float_store({"llil": {"blocks": [{"ops": [{"source": {"va": 0x404220}, "kind": {"OpaqueEffect": {"stop": "Unsupported"}}}]}]}}, 0x404220)))
    check("02_float_store_wrong_width_bits",
          not validate_llil_float_store(ok_calls, 0x404220),
          bool(validate_llil_float_store({"llil": {"blocks": [{"ops": [{"source": {"va": 0x404220}, "kind": {"FloatStore": {"width_bits": 32, "src_xmm": 0, "addr": {"disp": -16}}}}]}]}}, 0x404220)))
    check("03_float_store_wrong_src_xmm",
          not validate_llil_float_store(ok_calls, 0x404220, expected_src_xmm=0),
          bool(validate_llil_float_store(ok_calls, 0x404220, expected_src_xmm=10)))
    check("04_float_store_wrong_disp",
          not validate_llil_float_store(ok_calls, 0x404220, expected_disp=-16),
          bool(validate_llil_float_store(ok_calls, 0x404220, expected_disp=16)))
    check("05_movsd_summary_falsely_verified",
          not validate_movsd_summary_partial(ok_calls, 0x404210),
          bool(validate_movsd_summary_partial({"summaries": [{"callee": 0x404210, "status": "Verified", "memory": {"kind": "UnknownBarrier"}}], "calls": []}, 0x404210)))
    check("06_movsd_summary_missing_unknown_barrier",
          not validate_movsd_summary_partial(ok_calls, 0x404210),
          bool(validate_movsd_summary_partial({"summaries": [{"callee": 0x404210, "status": "Partial", "memory": {"kind": "ReadOnly"}}], "calls": []}, 0x404210)))

    # 7..10: Sibling & Negative controls
    sib_ok = {"llil": {"blocks": [{"ops": [{"source": {"va": 0x1000}, "kind": {"OpaqueEffect": {"stop": "Unsupported"}}}]}]}}
    check("07_sibling_accidental_migration",
          not validate_llil_opaque_unsupported(sib_ok, 0x1000),
          bool(validate_llil_opaque_unsupported({"llil": {"blocks": [{"ops": [{"source": {"va": 0x1000}, "kind": {"FloatStore": {}}}]}]}}, 0x1000)))
    check("08_negative_emitted_float_store",
          not validate_llil_not_float_store(sib_ok, 0x1000),
          bool(validate_llil_not_float_store(ok_calls, 0x404220)))
    exp_ok = {"flow": {"Ready": {}}, "traces": {"100": {"steps": [{"source": {"va": 0x404220, "len": 5}, "raw": {"FloatFieldStore": {}}}]}}}
    check("09_explain_missing_trace_kind",
          not validate_explain_float_store(exp_ok, 100, 0x404220, expected_kind="FloatFieldStore"),
          bool(validate_explain_float_store(exp_ok, 100, 0x404220, expected_kind="FloatStoreStack")))
    check("10_explain_negative_false_ready",
          not validate_explain_partial({"flow": {"Partial": "UnknownStack"}}),
          bool(validate_explain_partial({"flow": {"Ready": {}}})))

    # 11..15: R4.18.14 C-valid envelope & version
    ok_cv = _mk_ok_cvalid()
    check("11_wrong_analysis_version_21",
          not validate_c_valid_r41814_envelope(ok_cv),
          bool(validate_c_valid_r41814_envelope({**ok_cv, "analysis_version": 21})))
    bad = copy.deepcopy(ok_cv); del bad["return_evidence"]
    check("12_missing_return_evidence", not validate_c_valid_r41814_envelope(ok_cv), bool(validate_c_valid_r41814_envelope(bad)))
    bad = copy.deepcopy(ok_cv); bad["return_evidence"]["kind"] = "invented_kind"
    check("13_invalid_return_kind", not validate_c_valid_r41814_envelope(ok_cv), bool(validate_c_valid_r41814_envelope(bad)))
    bad = copy.deepcopy(ok_cv); bad["source"] = "uint32_t f(void) { return 0; }"
    check("14_missing_reconstruction_banner", not validate_c_valid_r41814_envelope(ok_cv), bool(validate_c_valid_r41814_envelope(bad)))
    bad = copy.deepcopy(ok_cv); del bad["call_evidence"][0]["fp_return_source"]
    check("15_missing_call_evidence_key", not validate_c_valid_r41814_envelope(ok_cv), bool(validate_c_valid_r41814_envelope(bad)))

    # 16..18: gcc compile warnings / errors
    check("16_gcc_warning_rejected",
          not validate_gcc_compile_result(0, ""),
          bool(validate_gcc_compile_result(0, "<stdin>:4:9: warning: unused variable 'x' [-Wunused-variable]")))
    check("17_gcc_error_rejected",
          not validate_gcc_compile_result(0, ""),
          bool(validate_gcc_compile_result(1, "<stdin>:4:9: error: expected ';'")))
    check("18_missing_synthetic_decl_key",
          not validate_c_valid_r41814_envelope(ok_cv),
          bool(validate_c_valid_r41814_envelope({**ok_cv, "synthetic_decls": [{"c_name": "exp_ov"}]})))

    # 19..22: math_exp chain
    check("19_fp_chain_dropped_exp_arg",
          not validate_fp_exp_chain(ok_cv),
          bool(validate_fp_exp_chain({**ok_cv, "source": "/* Revium C99 reconstruction */\ndouble exp_ov(double x);\nuint32_t f(void){return (uint32_t)exp_ov();}"})))
    bad = copy.deepcopy(ok_cv); bad["call_evidence"][1]["observed_fp_args"] = []
    check("20_fp_chain_missing_xmm0_arg", not validate_fp_exp_chain(ok_cv), bool(validate_fp_exp_chain(bad)))
    bad = copy.deepcopy(ok_cv); bad["call_evidence"][0]["fp_return_source"] = "unknown"
    check("21_fp_chain_missing_inferred_resume", not validate_fp_exp_chain(ok_cv), bool(validate_fp_exp_chain(bad)))
    bad = copy.deepcopy(ok_cv); bad["synthetic_decls"][0]["original_name"] = None
    check("22_fp_chain_missing_original_exp_name", not validate_fp_exp_chain(ok_cv), bool(validate_fp_exp_chain(bad)))

    # 23..25: tail call
    ok_tail = copy.deepcopy(ok_cv)
    ok_tail["forwarded_tail_call"] = True
    ok_tail["return_evidence"]["kind"] = "tail_call_forwarded_unknown"
    ok_tail["return_evidence"]["c99_placeholder_used"] = True
    ok_tail["call_evidence"][0]["tail"] = True
    ok_tail["call_evidence"][0]["forwarded_args_unknown"] = True
    ok_tail["source"] = "/* Revium C99 reconstruction: forwarded tail call with unknown args and placeholder return */\nint f(void){return 0;}"
    check("23_tail_call_flag_false",
          not validate_tail_call_disclosure(ok_tail, "tail_call_forwarded_unknown"),
          bool(validate_tail_call_disclosure({**ok_tail, "forwarded_tail_call": False}, "tail_call_forwarded_unknown")))
    bad = copy.deepcopy(ok_tail); bad["call_evidence"][0]["forwarded_args_unknown"] = False
    check("24_tail_call_args_unknown_false",
          not validate_tail_call_disclosure(ok_tail),
          bool(validate_tail_call_disclosure(bad)))
    check("25_tail_call_clike_missing_token",
          not validate_tail_call_disclosure(ok_tail, "/* tail_call_forwarded_unknown */"),
          bool(validate_tail_call_disclosure(ok_tail, "return sub_123();")))

    # 26..28: void vs value-returning
    ok_look = copy.deepcopy(ok_cv)
    ok_look["return_evidence"]["exit_def_consumed_internally"] = True
    ok_look["source"] = "/* Revium C99 reconstruction: source may be void */\nint f(void){return 0;}"
    check("26_void_lookalike_unqualified",
          not validate_void_lookalike(ok_look),
          bool(validate_void_lookalike({**ok_look, "source": "/* Revium C99 reconstruction */\nint f(void){return 0;}"})))
    check("27_pure_value_wrong_consumed_flag",
          not validate_pure_value_return(ok_cv),
          bool(validate_pure_value_return(ok_look)))
    ok_void = copy.deepcopy(ok_cv)
    ok_void["signature"] = "void f(uintptr_t p)"
    ok_void["return_evidence"]["kind"] = "observed_void_no_exit_write"
    ok_void["return_evidence"]["exit_register"] = None
    check("28_true_void_non_void_sig",
          not validate_true_void(ok_void),
          bool(validate_true_void({**ok_void, "signature": "uint64_t f(uintptr_t p)"})))

    # 29..30: mixed FP/int & Win64 ambiguity
    ok_sp = copy.deepcopy(ok_cv); ok_sp["call_evidence"] = [{**ok_cv["call_evidence"][0], "observed_fp_args": ["xmm1"]}]
    bad_sp = copy.deepcopy(ok_sp); bad_sp["call_evidence"][0]["observed_fp_args"] = ["xmm0"]
    check("29_sparse_xmm1_compacted_to_xmm0", not validate_sparse_xmm1(ok_sp), bool(validate_sparse_xmm1(bad_sp)))
    ok_amb = copy.deepcopy(ok_cv)
    ok_amb["call_evidence"] = [{**ok_cv["call_evidence"][0], "ambiguous_positional_slots": [0]}]
    ok_amb["assumptions"] = ["Win64 slot 0 ambiguous between rcx and xmm0"]
    bad_amb = copy.deepcopy(ok_amb); bad_amb["call_evidence"][0]["ambiguous_positional_slots"] = []
    check("30_win64_ambig_slot0_missing", not validate_mixed_win64_ambig(ok_amb), bool(validate_mixed_win64_ambig(bad_amb)))

    # 31..32 + 35..36: cache v21 dormant invalidation & analyst preservation
    check("31_stale_v21_cache_missing_v22_refresh",
          not validate_cache_recovery(
              {"user_version": 5, "analysis_versions": [21, 22]},
              "note rename", note_text="note", rename_to="rename",
              v21_last_used_before=[7], v21_last_used_after=[7], explain_matches_nocache=True,
          ),
          bool(validate_cache_recovery(
              {"user_version": 5, "analysis_versions": [21]},
              "note rename", note_text="note", rename_to="rename",
              v21_last_used_before=[7], v21_last_used_after=[7], explain_matches_nocache=True,
          )))
    check("32_cache_lost_analyst_note",
          not validate_cache_recovery({"user_version": 5, "analysis_versions": [22]}, "note rename", note_text="note", rename_to="rename"),
          bool(validate_cache_recovery({"user_version": 5, "analysis_versions": [22]}, "rename", note_text="note", rename_to="rename")))
    check("35_poisoned_v21_row_last_used_mutated",
          not validate_cache_recovery(
              {"user_version": 5, "analysis_versions": [21, 22]},
              "note rename", note_text="note", rename_to="rename",
              v21_last_used_before=[7], v21_last_used_after=[7], explain_matches_nocache=True,
          ),
          bool(validate_cache_recovery(
              {"user_version": 5, "analysis_versions": [21, 22]},
              "note rename", note_text="note", rename_to="rename",
              v21_last_used_before=[7], v21_last_used_after=[8], explain_matches_nocache=True,
          )))
    check("36_poisoned_v21_explain_mismatch",
          not validate_cache_recovery(
              {"user_version": 5, "analysis_versions": [21, 22]},
              "note rename", note_text="note", rename_to="rename",
              v21_last_used_before=[7], v21_last_used_after=[7], explain_matches_nocache=True,
          ),
          bool(validate_cache_recovery(
              {"user_version": 5, "analysis_versions": [21, 22]},
              "note rename", note_text="note", rename_to="rename",
              v21_last_used_before=[7], v21_last_used_after=[7], explain_matches_nocache=False,
          )))

    # 33..34: MCP / view records
    ok_view = {
        "schema": EXPECTED_VIEW_SCHEMA,
        "records": [
            {"id": "r1", "kind": "return_contract", "producer": "native", "parents": ["insn:401000"]},
            {"id": "r2", "kind": "synthetic_decl", "producer": "native", "parents": ["insn:401009"]},
            {"id": "r3", "kind": "call_assumption", "producer": "native", "parents": ["insn:401004"]},
        ],
    }
    bad_view = copy.deepcopy(ok_view); bad_view["records"] = bad_view["records"][:2]
    check("33_view_missing_call_assumption_record",
          not validate_view_r41814_records(ok_view),
          bool(validate_view_r41814_records(bad_view)))
    bad_view2 = copy.deepcopy(ok_view); bad_view2["records"][0]["parents"] = ["bad_parent"]
    check("34_view_invalid_insn_parent",
          not validate_view_r41814_records(ok_view),
          bool(validate_view_r41814_records(bad_view2)))

    passed = sum(1 for _, ok in detectors if ok)
    total = len(detectors)
    for name, ok in detectors:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    print(f"Self-test: {passed}/{total} detectors passed")
    return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind scorer for Revium R4.18.14.")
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

    with tempfile.TemporaryDirectory(prefix="revium_r41814_") as td:
        tmp = Path(td)
        runners = [
            ("g1_movsd_shared_llil_elf_pe", lambda: eval_g1_movsd_shared_llil_elf_pe(args.cli, args.fixtures_dir, ref, cc, tmp)),
            ("g2_movsd_siblings_and_negatives", lambda: eval_g2_movsd_siblings_and_negatives(args.cli, args.fixtures_dir, ref)),
            ("g3_fp_return_to_fp_arg_chain", lambda: eval_g3_fp_return_to_fp_arg_chain(args.cli, args.fixtures_dir, ref, cc, tmp)),
            ("g4_tail_call_forwarded_unknown", lambda: eval_g4_tail_call_forwarded_unknown(args.cli, args.fixtures_dir, ref, cc, tmp)),
            ("g5_void_vs_value_returning_lookalikes", lambda: eval_g5_void_vs_value_returning_lookalikes(args.cli, args.fixtures_dir, ref, cc, tmp)),
            ("g6_mixed_fp_int_sysv_and_win64", lambda: eval_g6_mixed_fp_int_sysv_and_win64(args.cli, args.fixtures_dir, ref, cc, tmp)),
            ("g7_real_world_lua_counterexamples", lambda: eval_g7_real_world_lua_counterexamples(args.cli, ref, cc, tmp)),
            ("g8_c99_behavior_and_syntax_separation", lambda: eval_g8_c99_behavior_and_syntax_separation(args.cli, args.fixtures_dir, ref, cc, tmp)),
            ("g9_cache_version_22_and_determinism", lambda: eval_g9_cache_version_22_and_determinism(args.cli, args.fixtures_dir, ref, tmp)),
            ("g10_live_mcp_cvalid_and_calls_disclosure", lambda: eval_g10_live_mcp_cvalid_and_calls_disclosure(args.cli, args.fixtures_dir, ref, tmp, allow_no_extensions=args.allow_no_extensions)),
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
        "suite": "r4.18.14",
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
