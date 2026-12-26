#!/usr/bin/env python3
"""Independent blind scorer for R4.18.17 ("Unified LLIL and extended instruction semantics").

Pure Python 3 stdlib — zero external packages. Windows & Unix compatible.
Uses host `gcc` (or `clang`) on PATH to compile Revium's emitted `--c-valid`
C99 source (`-std=c99 -Wall -Wextra`) and link it against independent C truth-vector
harnesses. NEVER executes any input ELF64/PE32+ fixture binary.

Supports:
- `--self-test`: runs 40 deterministic negative/mutation detector checks.
- `--revium <path>` (alias `--cli`)
- `--fixtures <dir>` (alias `--fixtures-dir`, default: `target/r41817-fixtures`)
- `--reference <path>` (default: `evaluation/r41817/reference.json`)
- `--out <path>` (alias `--output`)
- `--allow-no-extensions`: skips only the live stdio MCP subcheck in `g9`.
- `--full-corpus`: enables `target/r410/{lua,minigzip}` regression & TC/LO reduction gate in `g8`.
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
DEFAULT_FIXTURES_DIR = Path("target/r41817-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

EXPECTED_MIN_ANALYSIS_VERSION = 24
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
# Trace / LLIL extraction helpers
# ---------------------------------------------------------------------------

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
        if isinstance(v, dict) and "Opaque" in v:
            return True
        if v == "Opaque":
            return True
    return False


def _trace_opaque_reason(step: dict[str, Any]) -> str | None:
    for fld in ("raw", "ssa"):
        v = step.get(fld)
        if isinstance(v, dict) and "Opaque" in v:
            return str(v["Opaque"])
    return None


def _is_llil_opaque(op: dict[str, Any]) -> bool:
    k = op.get("kind")
    if isinstance(k, dict) and "OpaqueEffect" in k:
        return True
    if k == "OpaqueEffect":
        return True
    return False


def extract_trace_steps(explain_doc: dict[str, Any]) -> dict[int, list[dict[str, Any]]]:
    by_va: dict[int, list[dict[str, Any]]] = {}
    traces = explain_doc.get("traces") or {}
    if not isinstance(traces, dict):
        return by_va
    for blk in traces.values():
        if not isinstance(blk, dict):
            continue
        for step in blk.get("steps") or []:
            if not isinstance(step, dict):
                continue
            sp = _span_tuple(step.get("source"))
            if sp is not None:
                by_va.setdefault(sp[0], []).append(step)
    return by_va


def extract_llil_ops(calls_doc: dict[str, Any]) -> dict[int, list[dict[str, Any]]]:
    by_va: dict[int, list[dict[str, Any]]] = {}
    llil = calls_doc.get("llil") or {}
    if not isinstance(llil, dict):
        return by_va
    for blk in llil.get("blocks") or []:
        if not isinstance(blk, dict):
            continue
        for op in blk.get("ops") or []:
            if not isinstance(op, dict):
                continue
            sp = _span_tuple(op.get("source"))
            if sp is not None:
                by_va.setdefault(sp[0], []).append(op)
    return by_va


def flow_kind(explain_doc: dict[str, Any]) -> str:
    fl = explain_doc.get("flow")
    if isinstance(fl, dict):
        if "Ready" in fl:
            return "Ready"
        if "Partial" in fl:
            return "Partial"
        if "Unsupported" in fl:
            return "Unsupported"
    if isinstance(fl, str):
        return fl
    return "Unknown"


def compute_llil_trace_stats(explain_doc: dict[str, Any], calls_doc: dict[str, Any]) -> dict[str, Any]:
    tmap = extract_trace_steps(explain_doc)
    lmap = extract_llil_ops(calls_doc)
    t_vas = set(tmap)
    l_vas = set(lmap)
    matched = t_vas & l_vas
    trace_only = sorted(t_vas - l_vas)
    llil_only = sorted(l_vas - t_vas)
    tc_lo: list[int] = []
    to_lc: list[int] = []
    both_concrete: list[int] = []
    span_mismatches: list[str] = []

    for va in sorted(matched):
        t_steps = tmap[va]
        l_ops = lmap[va]
        t_spans = {_span_tuple(s.get("source")) for s in t_steps}
        l_spans = {_span_tuple(o.get("source")) for o in l_ops}
        if t_spans != l_spans:
            span_mismatches.append(f"{hex(va)}: trace={sorted(str(x) for x in t_spans)} llil={sorted(str(x) for x in l_spans)}")
        t_opq = all(_is_trace_opaque(s) for s in t_steps)
        l_opq = all(_is_llil_opaque(o) for o in l_ops)
        if not t_opq and l_opq:
            tc_lo.append(va)
        elif t_opq and not l_opq:
            to_lc.append(va)
        elif not t_opq and not l_opq:
            both_concrete.append(va)

    return {
        "matched": len(matched),
        "both_concrete": len(both_concrete),
        "trace_only": trace_only,
        "llil_only": llil_only,
        "tc_lo": tc_lo,
        "to_lc": to_lc,
        "span_mismatches": span_mismatches,
    }


# ---------------------------------------------------------------------------
# Pure Validators (shared between live checks & 40 --self-test detectors)
# ---------------------------------------------------------------------------

def validate_key_spans_concrete_both(
    explain_doc: dict[str, Any],
    calls_doc: dict[str, Any],
    key_spans: list[dict[str, Any]],
    *,
    require_ready: bool = True,
    label: str = "span_check",
) -> list[str]:
    errors: list[str] = []
    if require_ready and flow_kind(explain_doc) != "Ready":
        errors.append(f"{label}: expected Flow::Ready, got {flow_kind(explain_doc)}")
    tmap = extract_trace_steps(explain_doc)
    lmap = extract_llil_ops(calls_doc)
    for sp in key_spans:
        va = sp["va"]
        expected = (sp["va"], sp["file"], sp["len"])
        t_steps = tmap.get(va)
        if not t_steps:
            errors.append(f"{label}: missing Trace step at {hex(va)}")
        else:
            t_spans = {_span_tuple(s.get("source")) for s in t_steps}
            if expected not in t_spans:
                errors.append(f"{label}: Trace span mismatch at {hex(va)}: expected {expected}, got {sorted(t_spans)}")
            if all(_is_trace_opaque(s) for s in t_steps):
                reasons = [_trace_opaque_reason(s) for s in t_steps]
                errors.append(f"{label}: Trace opaque at {hex(va)} ({reasons})")
        l_ops = lmap.get(va)
        if not l_ops:
            errors.append(f"{label}: missing LLIL op at {hex(va)}")
        else:
            l_spans = {_span_tuple(o.get("source")) for o in l_ops}
            if expected not in l_spans:
                errors.append(f"{label}: LLIL span mismatch at {hex(va)}: expected {expected}, got {sorted(l_spans)}")
            if all(_is_llil_opaque(o) for o in l_ops):
                errors.append(f"{label}: LLIL OpaqueEffect at {hex(va)}")
    return errors


def validate_negative_fail_closed(
    explain_doc: dict[str, Any],
    calls_doc: dict[str, Any] | None,
    negative_spans: list[dict[str, Any]],
    *,
    require_partial: bool = True,
    require_reason_substring: str | None = None,
    label: str = "neg_check",
) -> list[str]:
    errors: list[str] = []
    fk = flow_kind(explain_doc)
    if require_partial and fk == "Ready":
        errors.append(f"{label}: negative control falsely returned Flow::Ready")
    if require_reason_substring is not None:
        raw_txt = json.dumps(explain_doc.get("flow") or {}) + json.dumps(explain_doc.get("traces") or {})
        if require_reason_substring.lower() not in raw_txt.lower():
            errors.append(f"{label}: expected reason containing {require_reason_substring!r}, not found")
    if negative_spans and fk == "Ready":
        tmap = extract_trace_steps(explain_doc)
        lmap = extract_llil_ops(calls_doc) if isinstance(calls_doc, dict) else {}
        for sp in negative_spans:
            va = sp["va"]
            t_opq = any(_is_trace_opaque(s) for s in tmap.get(va, []))
            l_opq = any(_is_llil_opaque(o) for o in lmap.get(va, []))
            if not (t_opq or l_opq):
                errors.append(f"{label}: negative span {hex(va)} was neither Partial nor Opaque")
    return errors


def validate_no_zerofill_claim(explain_doc: dict[str, Any], *, label: str = "no_zerofill") -> list[str]:
    raw = json.dumps(explain_doc.get("traces") or {})
    if "ZeroFillField16" in raw:
        return [f"{label}: falsely emitted ZeroFillField16 without proven zero xmm0"]
    return []


def validate_no_post_opaque_trace_leak(
    explain_doc: dict[str, Any],
    stop_va: int,
    forbidden_after_vas: list[int],
    *,
    label: str = "no_leak",
) -> list[str]:
    errors: list[str] = []
    tmap = extract_trace_steps(explain_doc)
    stop_steps = tmap.get(stop_va) or []
    if not stop_steps or not any(_is_trace_opaque(s) for s in stop_steps):
        errors.append(f"{label}: expected Trace Opaque stop at {hex(stop_va)}")
    elif not any((_trace_opaque_reason(s) or "") == "UnknownStack" for s in stop_steps):
        reasons = [_trace_opaque_reason(s) for s in stop_steps]
        errors.append(f"{label}: expected Opaque(UnknownStack) at {hex(stop_va)}, got {reasons}")
    for va in forbidden_after_vas:
        if va in tmap:
            errors.append(f"{label}: post-Opaque instruction {hex(va)} leaked into Trace!")
    return errors


def validate_no_non_fp_rbp_slot(explain_doc: dict[str, Any], *, label: str = "rbp_reuse") -> list[str]:
    sm = explain_doc.get("stack_memory")
    if isinstance(sm, dict):
        objs = sm.get("objects") or []
        if objs:
            return [f"{label}: fabricated {len(objs)} stack_memory object(s) for non-FP rbp reuse"]
    return []


def validate_movsxd_width(
    explain_text: str,
    explain_doc: dict[str, Any],
    memory_doc: dict[str, Any],
    target_va: int,
    *,
    label: str = "movsxd",
) -> list[str]:
    errors: list[str] = []
    bad_count = explain_text.count("sign_extend_read_le64")
    if bad_count > 0:
        errors.append(f"{label}: explain text printed sign_extend_read_le64 ({bad_count}x) instead of 32-bit read")

    # Inspect IndexedLoad in explain JSON
    tmap = extract_trace_steps(explain_doc)
    for step in tmap.get(target_va, []):
        for fld in ("raw", "ssa"):
            v = step.get(fld)
            if isinstance(v, dict) and "IndexedLoad" in v and isinstance(v["IndexedLoad"], dict):
                bits = v["IndexedLoad"].get("bits")
                if bits != 32:
                    errors.append(f"{label}: Trace IndexedLoad.{fld}.bits expected 32, got {bits!r}")

    # Inspect memory --json access at target_va
    accs = [a for a in (memory_doc.get("accesses") or []) if isinstance(a, dict) and a.get("site") == target_va]
    if not accs:
        errors.append(f"{label}: memory --json missing access at {hex(target_va)}")
    else:
        a0 = accs[0]
        if a0.get("bits") != 32 or a0.get("signed") is not True:
            errors.append(f"{label}: memory --json at {hex(target_va)} expected bits=32, signed=True, got bits={a0.get('bits')!r}, signed={a0.get('signed')!r}")
    return errors


def validate_knownbits_ssa_vs_clike(
    ssa_text: str,
    clike_text: str,
    or_movzx_clike_text: str | None = None,
    *,
    label: str = "knownbits",
) -> list[str]:
    errors: list[str] = []
    if "&" not in ssa_text:
        errors.append(f"{label}: raw --ssa mutated/dropped explicit '&' mask operation")
    if "4294967295" in clike_text or "0xffffffff" in clike_text.lower():
        errors.append(f"{label}: --c-like did not elide redundant low-32 mask (0xffffffff)")
    if or_movzx_clike_text is not None:
        low = or_movzx_clike_text.lower()
        if "255" not in low and "0xff" not in low:
            errors.append(f"{label}: or 0x100 + movzx al dropped required '& 0xff' mask in --c-like")
    return errors


def validate_span_consistency(stats: dict[str, Any], *, label: str = "consistency") -> list[str]:
    errors: list[str] = []
    if stats.get("trace_only"):
        errors.append(f"{label}: trace_only > 0 ({len(stats['trace_only'])})")
    if stats.get("tc_lo"):
        errors.append(f"{label}: TC/LO > 0 ({len(stats['tc_lo'])})")
    if stats.get("span_mismatches"):
        errors.append(f"{label}: span mismatches: {stats['span_mismatches'][0]}")
    return errors


def validate_full_corpus_metrics(
    *,
    ready_count: int,
    lost_ready: list[str],
    pqdownheap_se64_count: int,
    ready_tc_lo: int,
    total_tc_lo: int,
    min_ready: int = 421,
    max_ready_tc_lo: int = 25,
    max_total_tc_lo: int = 120,
    label: str = "full_corpus",
) -> list[str]:
    errors: list[str] = []
    if ready_count < min_ready:
        errors.append(f"{label}: Ready count regressed: {ready_count} < {min_ready}")
    if lost_ready:
        errors.append(f"{label}: lost {len(lost_ready)} previously Ready root(s): {lost_ready[:5]}")
    if pqdownheap_se64_count != 0:
        errors.append(f"{label}: minigzip:pqdownheap still prints sign_extend_read_le64 ({pqdownheap_se64_count}x)")
    if ready_tc_lo > max_ready_tc_lo:
        errors.append(f"{label}: Ready TC/LO {ready_tc_lo} > {max_ready_tc_lo}")
    if total_tc_lo > max_total_tc_lo:
        errors.append(f"{label}: Total TC/LO {total_tc_lo} > {max_total_tc_lo}")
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
        errors.append(f"{label}: poisoned stale v23 row was not staged")
    elif stale_last_used_after != stale_last_used_before:
        errors.append(f"{label}: stale v23 row last_used changed ({stale_last_used_before} -> {stale_last_used_after}), indicating reuse")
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
    if not isinstance(listing, dict):
        errors.append(f"{label}: get_listing returned non-object")
    else:
        txt = json.dumps(listing)
        if not txt or len(listing) == 0:
            errors.append(f"{label}: get_listing returned empty payload")
        exp_norm = norm_hex(expected_root_va)
        if exp_norm and exp_norm.removeprefix("0x") not in txt.lower() and str(int(exp_norm, 16)) not in txt:
            errors.append(f"{label}: get_listing did not reference root VA {expected_root_va}")
    return errors


def validate_rw_table_not_static_const(explain_doc: dict[str, Any], target_va: int, *, label: str = "rw_table") -> list[str]:
    tmap = extract_trace_steps(explain_doc)
    for step in tmap.get(target_va, []):
        if "StaticTableWord" in json.dumps(step):
            return [f"{label}: writable .data load at {hex(target_va)} falsely classified as StaticTableWord"]
    return []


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
                "clientInfo": {"name": "revium-r41817-scorer", "version": "1.0"},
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


def _compile_and_run_c99(cc: str, harness_src: str, tmp: Path, tag: str, *, require_zero_warnings: bool = True) -> list[str]:
    c_path = tmp / f"{tag}.c"
    exe_path = tmp / (f"{tag}.exe" if os.name == "nt" else tag)
    c_path.write_text(harness_src, encoding="utf-8")
    cmd = [cc, "-std=c99", "-Wall", "-Wextra", "-O2", str(c_path), "-o", str(exe_path)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        return [f"{tag}: gcc compile failed (rc={proc.returncode}): {proc.stderr.strip()[:260]}"]
    if require_zero_warnings and "warning:" in proc.stderr.lower():
        return [f"{tag}: gcc emitted warnings: {proc.stderr.strip()[:240]}"]
    run = subprocess.run([str(exe_path)], capture_output=True, text=True, timeout=15)
    if run.returncode != 0:
        return [f"{tag}: truth vector FAILED (rc={run.returncode}): {(run.stderr or run.stdout).strip()[:260]}"]
    return []


def _compile_c_obj_check(cc: str, source: str, tmp: Path, tag: str) -> list[str]:
    c_path = tmp / f"{tag}_chk.c"
    o_path = tmp / f"{tag}_chk.o"
    c_path.write_text(source, encoding="utf-8")
    proc = subprocess.run([cc, "-std=c99", "-Wall", "-Wextra", "-c", str(c_path), "-o", str(o_path)], capture_output=True, text=True, timeout=20)
    if proc.returncode != 0:
        return [f"{tag}: -c compile failed: {proc.stderr.strip()[:220]}"]
    return []


def _build_truth_harness(fn_name: str, plist: list[str], source: str, kind: str) -> tuple[str | None, str | None]:
    """Generate a standalone C99 test driver for a given function truth kind."""
    hdr = "#include <stdint.h>\n#include <stdio.h>\n#include <string.h>\n"
    if kind == "g1_test_mem_imm":
        if not plist:
            return None, "missing param"
        extra = "".join(f", ({t})0" for t in plist[1:])
        body = f"""
int main(void) {{
    uint8_t buf[32];
    const uint8_t vals[4] = {{ 0x04, 0x00, 0x05, 0xfb }};
    const int exps[4] = {{ 1, 0, 1, 0 }};
    for (int i = 0; i < 4; ++i) {{
        memset(buf, 0, sizeof(buf));
        buf[8] = vals[i];
        int got = (int){fn_name}(({plist[0]})(uintptr_t)buf{extra});
        if (got != exps[i]) {{ fprintf(stderr, "vec %d: got %d exp %d\\n", i, got, exps[i]); return 1; }}
    }}
    return 0;
}}"""
    elif kind == "g2_sar64_by_cl":
        if len(plist) < 2:
            return None, f"expected >=2 params, got {plist}"
        body = f"""
int main(void) {{
    const uint64_t xs[6] = {{ 0x8000000000000000ull, 0xffffffff80000000ull, 0x0123456789abcdefull, 0x8000000000000000ull, 0x8000000000000000ull, 0x8000000000000000ull }};
    const uint32_t cs[6] = {{ 0u, 1u, 4u, 63u, 64u, 65u }};
    for (int i = 0; i < 6; ++i) {{
        uint64_t got = (uint64_t){fn_name}(({plist[0]})xs[i], ({plist[1]})cs[i]);
        uint64_t exp = (uint64_t)((int64_t)xs[i] >> (cs[i] & 63u));
        if (got != exp) {{ fprintf(stderr, "sar64 vec %d: c=%u got 0x%llx exp 0x%llx\\n", i, cs[i], (unsigned long long)got, (unsigned long long)exp); return 1; }}
    }}
    return 0;
}}"""
    elif kind == "g2_shr32_by_cl":
        if len(plist) < 2:
            return None, f"expected >=2 params, got {plist}"
        body = f"""
int main(void) {{
    const uint32_t xs[5] = {{ 0x80000001u, 0x80000000u, 0x80000000u, 0xdeadbeefu, 0x80000000u }};
    const uint32_t cs[5] = {{ 0u, 1u, 31u, 32u, 33u }};
    for (int i = 0; i < 5; ++i) {{
        uint32_t got = (uint32_t){fn_name}(({plist[0]})xs[i], ({plist[1]})cs[i]);
        uint32_t exp = xs[i] >> (cs[i] & 31u);
        if (got != exp) {{ fprintf(stderr, "shr32 vec %d: c=%u got 0x%x exp 0x%x\\n", i, cs[i], got, exp); return 1; }}
    }}
    return 0;
}}"""
    elif kind == "g2_shift_zero_count":
        if not plist:
            return None, "missing param"
        body = f"""
int main(void) {{
    const uint64_t xs[3] = {{ 0ull, 0x1122334455667788ull, 0xffffffffffffffffull }};
    for (int i = 0; i < 3; ++i) {{
        uint64_t got = (uint64_t){fn_name}(({plist[0]})xs[i]);
        if (got != xs[i]) {{ fprintf(stderr, "zero_cnt vec %d: got 0x%llx exp 0x%llx\\n", i, (unsigned long long)got, (unsigned long long)xs[i]); return 1; }}
    }}
    return 0;
}}"""
    elif kind == "g3_wrapping_add32":
        if not plist:
            return None, "missing param"
        body = f"""
int main(void) {{
    const uint32_t xs[3] = {{ 0x7fffffffu, 0xffffffffu, 0u }};
    const uint32_t exps[3] = {{ 0x80000000u, 0u, 1u }};
    for (int i = 0; i < 3; ++i) {{
        uint32_t got = (uint32_t){fn_name}(({plist[0]})xs[i]);
        if (got != exps[i]) {{ fprintf(stderr, "wrap vec %d: got 0x%x exp 0x%x\\n", i, got, exps[i]); return 1; }}
    }}
    return 0;
}}"""
    elif kind in ("g3_narrow_al", "g3_narrow_ax", "g3_narrow_ah"):
        if len(plist) < 2:
            return None, f"expected >=2 params, got {plist}"
        if kind == "g3_narrow_al":
            expr = "(a & ~UINT64_C(0xff)) | (b & UINT64_C(0xff))"
        elif kind == "g3_narrow_ax":
            expr = "(a & ~UINT64_C(0xffff)) | (b & UINT64_C(0xffff))"
        else:
            expr = "(a & ~UINT64_C(0xff00)) | ((b & UINT64_C(0xff)) << 8)"
        body = f"""
int main(void) {{
    const uint64_t a = UINT64_C(0x1122334455667788);
    const uint64_t bs[3] = {{ 0x00u, 0xaau, 0xbeefu }};
    for (int i = 0; i < 3; ++i) {{
        uint64_t b = bs[i];
        uint64_t got = (uint64_t){fn_name}(({plist[0]})a, ({plist[1]})b);
        uint64_t exp = {expr};
        if (got != exp) {{ fprintf(stderr, "{kind} vec %d: got 0x%016llx exp 0x%016llx\\n", i, (unsigned long long)got, (unsigned long long)exp); return 1; }}
    }}
    return 0;
}}"""
    elif kind == "g3_or_100_movzx_al":
        if not plist:
            return None, "missing param"
        body = f"""
int main(void) {{
    const uint32_t xs[4] = {{ 0u, 0x123u, 0xffu, 0xffffffffu }};
    const uint32_t exps[4] = {{ 0u, 0x23u, 0xffu, 0xffu }};
    for (int i = 0; i < 4; ++i) {{
        uint32_t got = (uint32_t){fn_name}(({plist[0]})xs[i]);
        if (got != exps[i]) {{ fprintf(stderr, "movzx vec %d: got 0x%x exp 0x%x\\n", i, got, exps[i]); return 1; }}
    }}
    return 0;
}}"""
    elif kind == "g4_movsd_load_mem":
        if not plist:
            return None, "missing param"
        body = f"""
int main(void) {{
    const uint64_t bits[5] = {{
        UINT64_C(0x0000000000000000), /* +0.0 */
        UINT64_C(0x8000000000000000), /* -0.0 */
        UINT64_C(0x7ff8000000000000), /* qNaN */
        UINT64_C(0x0000000000000001), /* subnormal */
        UINT64_C(0x3ff8000000000000)  /* 1.5 */
    }};
    for (int i = 0; i < 5; ++i) {{
        double d = 0.0;
        memcpy(&d, &bits[i], sizeof(d));
        double got_d = {fn_name}(({plist[0]})(uintptr_t)&d);
        uint64_t got_b = 0;
        memcpy(&got_b, &got_d, sizeof(got_b));
        if (got_b != bits[i]) {{ fprintf(stderr, "movsd vec %d: got 0x%016llx exp 0x%016llx\\n", i, (unsigned long long)got_b, (unsigned long long)bits[i]); return 1; }}
    }}
    return 0;
}}"""
    elif kind == "g5_movsxd_boundary":
        if len(plist) < 2:
            return None, f"expected >=2 params, got {plist}"
        body = f"""
struct S {{
    uint8_t pad[16];
    uint32_t slot0;
    uint32_t guard; /* MUST NOT be read by 4-byte movsxd! */
}};
int main(void) {{
    struct S s;
    memset(&s, 0, sizeof(s));
    s.slot0 = 0xffffffffu; /* -1i32 -> -1i64 */
    s.guard = 0xdeadbeefu;
    uint64_t got = (uint64_t){fn_name}(({plist[0]})(uintptr_t)&s, ({plist[1]})0);
    if (got != UINT64_C(0xffffffffffffffff)) {{
        fprintf(stderr, "movsxd -1: got 0x%016llx exp 0xffffffffffffffff\\n", (unsigned long long)got);
        return 1;
    }}
    s.slot0 = 0x0000002au;
    got = (uint64_t){fn_name}(({plist[0]})(uintptr_t)&s, ({plist[1]})0);
    if (got != UINT64_C(0x2a)) {{
        fprintf(stderr, "movsxd 42: got 0x%016llx exp 0x2a\\n", (unsigned long long)got);
        return 1;
    }}
    return 0;
}}"""
    elif kind == "g6_cmovne32_zext":
        if len(plist) < 3:
            return None, f"expected >=3 params, got {plist}"
        body = f"""
int main(void) {{
    uint64_t a = UINT64_C(0x1122334455667788);
    uint64_t c = UINT64_C(0x99999999);
    /* False branch MUST still zero-extend upper 32 bits! */
    uint64_t got_f = (uint64_t){fn_name}(({plist[0]})a, ({plist[1]})0, ({plist[2]})c);
    if (got_f != UINT64_C(0x0000000055667788)) {{
        fprintf(stderr, "cmovne32 false: got 0x%016llx exp 0x0000000055667788\\n", (unsigned long long)got_f);
        return 1;
    }}
    uint64_t got_t = (uint64_t){fn_name}(({plist[0]})a, ({plist[1]})1, ({plist[2]})c);
    if (got_t != UINT64_C(0x0000000099999999)) {{
        fprintf(stderr, "cmovne32 true: got 0x%016llx exp 0x0000000099999999\\n", (unsigned long long)got_t);
        return 1;
    }}
    return 0;
}}"""
    elif kind == "g6_test_ah_imm":
        if not plist:
            return None, "missing param"
        body = f"""
int main(void) {{
    const uint32_t xs[4] = {{ 0x0800u, 0x0000u, 0x0700u, 0xf800u }};
    const uint32_t exps[4] = {{ 1u, 0u, 0u, 1u }};
    for (int i = 0; i < 4; ++i) {{
        uint32_t got = (uint32_t){fn_name}(({plist[0]})xs[i]);
        if (got != exps[i]) {{ fprintf(stderr, "test_ah vec %d: got %u exp %u\\n", i, got, exps[i]); return 1; }}
    }}
    return 0;
}}"""
    else:
        return None, f"unknown harness kind {kind!r}"
    return hdr + source + "\n" + body + "\n", None


# ---------------------------------------------------------------------------
# Helpers for querying CLI
# ---------------------------------------------------------------------------

def _fetch_explain(cli: Path, bpath: Path, va_hex: str, label: str) -> tuple[dict[str, Any] | None, str | None]:
    res = run_cmd(cli, [str(bpath), "explain", "--start", va_hex, "--local", "--json"])
    return load_json_stdout(res, label)


def _fetch_calls(cli: Path, bpath: Path, va_hex: str, label: str) -> tuple[dict[str, Any] | None, str | None]:
    res = run_cmd(cli, [str(bpath), "calls", "--start", va_hex, "--summaries", "--json"])
    return load_json_stdout(res, label)


def _check_positive_fn(
    cli: Path,
    bpath: Path,
    fn_name: str,
    meta: dict[str, Any],
    label: str,
) -> tuple[list[str], dict[str, Any] | None]:
    ex_doc, e1 = _fetch_explain(cli, bpath, meta["va_hex"], f"{label}.{fn_name}.explain")
    cl_doc, e2 = _fetch_calls(cli, bpath, meta["va_hex"], f"{label}.{fn_name}.calls")
    errs = [x for x in (e1, e2) if x]
    if errs or ex_doc is None or cl_doc is None:
        return errs, None
    v_errs = validate_key_spans_concrete_both(
        ex_doc,
        cl_doc,
        meta.get("key_spans") or [],
        require_ready=(meta.get("expected_flow") == "Ready"),
        label=f"{label}.{fn_name}",
    )
    stats = compute_llil_trace_stats(ex_doc, cl_doc)
    return v_errs, stats


# ---------------------------------------------------------------------------
# 10 Frozen Blind Control Groups
# ---------------------------------------------------------------------------

def eval_g1_unified_int_mem_alu(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    pos_fns = ("fn_test_mem_imm", "fn_alu_mem_ops", "fn_cdqe_and_mul", "fn_shr_word_mem")
    neg_fns = ("neg_lock_add", "neg_fs_add", "neg_rodata_write")
    for tag, fname in (("elf", "g1_int_mem_alu.elf"), ("pe", "g1_int_mem_alu.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        for fn in pos_fns:
            errs, _ = _check_positive_fn(cli, bpath, fn, fx["functions"][fn], f"g1.{tag}")
            errors.extend(errs)
        for fn in neg_fns:
            meta = fx["functions"][fn]
            ex, e1 = _fetch_explain(cli, bpath, meta["va_hex"], f"g1.{tag}.{fn}")
            cl, _ = _fetch_calls(cli, bpath, meta["va_hex"], f"g1.{tag}.{fn}.calls")
            if e1 or ex is None:
                errors.append(e1 or f"g1.{tag}.{fn} missing")
            else:
                errors.extend(validate_negative_fail_closed(ex, cl, meta.get("negative_spans") or [], label=f"g1.{tag}.{fn}"))
    return _summary(not errors, errors)


def eval_g2_shifts_rotates(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    pos_fns = (
        "fn_shr32_by_1", "fn_shl64_by_1", "fn_sar64_by_cl",
        "fn_shr32_by_cl", "fn_ror64_imm", "fn_rol32_imm", "fn_shift_zero_count",
    )
    neg_fns = ("neg_shr_gt1_jo", "neg_rol_je", "neg_ror_js")
    for tag, fname in (("elf", "g2_shifts_rotates.elf"), ("pe", "g2_shifts_rotates.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        for fn in pos_fns:
            errs, _ = _check_positive_fn(cli, bpath, fn, fx["functions"][fn], f"g2.{tag}")
            errors.extend(errs)
        for fn in neg_fns:
            meta = fx["functions"][fn]
            ex, e1 = _fetch_explain(cli, bpath, meta["va_hex"], f"g2.{tag}.{fn}")
            cl, _ = _fetch_calls(cli, bpath, meta["va_hex"], f"g2.{tag}.{fn}.calls")
            if e1 or ex is None:
                errors.append(e1 or f"g2.{tag}.{fn} missing")
            else:
                errors.extend(validate_negative_fail_closed(ex, cl, meta.get("negative_spans") or [], label=f"g2.{tag}.{fn}"))
    return _summary(not errors, errors)


def eval_g3_knownbits_width(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    pos_fns = (
        "fn_redundant_mask32", "fn_knownbits_and_or", "fn_wrapping_add32",
        "fn_narrow_write_al", "fn_narrow_write_ax", "fn_narrow_write_ah", "fn_or_100_movzx_al",
    )
    for tag, fname in (("elf", "g3_knownbits_width.elf"), ("pe", "g3_knownbits_width.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        for fn in pos_fns:
            errs, _ = _check_positive_fn(cli, bpath, fn, fx["functions"][fn], f"g3.{tag}")
            errors.extend(errs)
        # Raw --ssa vs simplified --c-like check on fn_redundant_mask32
        rm_va = fx["functions"]["fn_redundant_mask32"]["va_hex"]
        r_ssa = run_cmd(cli, [str(bpath), "pseudocode", "--start", rm_va, "--ssa"])
        r_cl = run_cmd(cli, [str(bpath), "pseudocode", "--start", rm_va, "--c-like"])
        om_va = fx["functions"]["fn_or_100_movzx_al"]["va_hex"]
        r_om = run_cmd(cli, [str(bpath), "pseudocode", "--start", om_va, "--c-like"])
        if not r_ssa["ok"] or not r_cl["ok"]:
            errors.append(f"g3.{tag}: failed to fetch --ssa/--c-like for fn_redundant_mask32")
        else:
            errors.extend(validate_knownbits_ssa_vs_clike(
                r_ssa["stdout"],
                r_cl["stdout"],
                r_om["stdout"] if r_om["ok"] else None,
                label=f"g3.{tag}.knownbits",
            ))
    return _summary(not errors, errors)


def eval_g4_sse_scalar(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    pos_fns = (
        "fn_movsd_load_mem", "fn_movsd_load_rodata", "fn_movsd_reg_reg",
        "fn_movsd_store_mem", "fn_pxor_movups_zero16", "fn_sse_arith_const",
        "fn_sse_cvt", "fn_comisd_branch", "fn_ucomisd_reg",
    )
    for tag, fname in (("elf", "g4_sse_scalar.elf"), ("pe", "g4_sse_scalar.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        for fn in pos_fns:
            errs, _ = _check_positive_fn(cli, bpath, fn, fx["functions"][fn], f"g4.{tag}")
            errors.extend(errs)
        # Negative controls
        for fn in ("neg_vmovsd", "neg_movsd_rodata_write"):
            meta = fx["functions"][fn]
            ex, e1 = _fetch_explain(cli, bpath, meta["va_hex"], f"g4.{tag}.{fn}")
            cl, _ = _fetch_calls(cli, bpath, meta["va_hex"], f"g4.{tag}.{fn}.calls")
            if e1 or ex is None:
                errors.append(e1 or f"g4.{tag}.{fn} missing")
            else:
                errors.extend(validate_negative_fail_closed(ex, cl, meta.get("negative_spans") or [], label=f"g4.{tag}.{fn}"))
        # neg_movups_nonzero must NOT claim ZeroFillField16
        mu_meta = fx["functions"]["neg_movups_nonzero"]
        mu_ex, e_mu = _fetch_explain(cli, bpath, mu_meta["va_hex"], f"g4.{tag}.neg_movups_nonzero")
        if e_mu or mu_ex is None:
            errors.append(e_mu or f"g4.{tag}.neg_movups_nonzero missing")
        else:
            errors.extend(validate_no_zerofill_claim(mu_ex, label=f"g4.{tag}.neg_movups_nonzero"))
        # neg_movsd_unclosed_rsp must keep UnknownStack stop
        ur_meta = fx["functions"]["neg_movsd_unclosed_rsp"]
        ur_ex, e_ur = _fetch_explain(cli, bpath, ur_meta["va_hex"], f"g4.{tag}.neg_movsd_unclosed_rsp")
        if e_ur or ur_ex is None:
            errors.append(e_ur or f"g4.{tag}.neg_movsd_unclosed_rsp missing")
        else:
            stop_va = ur_meta["negative_spans"][0]["va"]
            errors.extend(validate_no_post_opaque_trace_leak(ur_ex, stop_va, [], label=f"g4.{tag}.neg_movsd_unclosed_rsp"))
    return _summary(not errors, errors)


def eval_g5_movsxd_mixed_mem(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    pos_fns = ("fn_movsxd_pqdownheap_shape", "fn_movzx_byte_word", "fn_static_ro_table_load", "fn_imul_and_lea_scale")
    for tag, fname in (("elf", "g5_movsxd_mixed_mem.elf"), ("pe", "g5_movsxd_mixed_mem.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        for fn in pos_fns:
            errs, _ = _check_positive_fn(cli, bpath, fn, fx["functions"][fn], f"g5.{tag}")
            errors.extend(errs)
        # Specific movsxd 4-byte read width checks
        ms_meta = fx["functions"]["fn_movsxd_pqdownheap_shape"]
        r_txt = run_cmd(cli, [str(bpath), "explain", "--start", ms_meta["va_hex"], "--local"])
        ex_doc, e1 = _fetch_explain(cli, bpath, ms_meta["va_hex"], f"g5.{tag}.movsxd.explain")
        mem_doc, e2 = load_json_stdout(run_cmd(cli, [str(bpath), "memory", "--start", ms_meta["va_hex"], "--json"]), f"g5.{tag}.movsxd.mem")
        if not r_txt["ok"] or e1 or e2 or ex_doc is None or mem_doc is None:
            errors.append(e1 or e2 or f"g5.{tag}.movsxd failed")
        else:
            errors.extend(validate_movsxd_width(
                r_txt["stdout"], ex_doc, mem_doc, ms_meta["key_spans"][0]["va"], label=f"g5.{tag}.movsxd",
            ))
        # Negative: RW .data table load must not claim StaticTableWord
        rw_meta = fx["functions"]["neg_rw_data_table_load"]
        rw_ex, e_rw = _fetch_explain(cli, bpath, rw_meta["va_hex"], f"g5.{tag}.neg_rw_table")
        if e_rw or rw_ex is None:
            errors.append(e_rw or f"g5.{tag}.neg_rw_table missing")
        else:
            errors.extend(validate_rw_table_not_static_const(rw_ex, rw_meta["negative_spans"][0]["va"], label=f"g5.{tag}.neg_rw_table"))
    return _summary(not errors, errors)


def eval_g6_flags_cmov_setcc(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    pos_fns = (
        "fn_sete", "fn_setne", "fn_setg", "fn_seta", "fn_setbe",
        "fn_cmovne32_zext", "fn_cmovns_cmove", "fn_cmova_cmovs",
        "fn_narrow_cmp_mem", "fn_test_ah_imm",
    )
    neg_fns = ("neg_cmov_after_opaque", "neg_setcc_after_opaque", "neg_jcc_unknown_flags")
    for tag, fname in (("elf", "g6_flags_cmov_setcc.elf"), ("pe", "g6_flags_cmov_setcc.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        for fn in pos_fns:
            errs, _ = _check_positive_fn(cli, bpath, fn, fx["functions"][fn], f"g6.{tag}")
            errors.extend(errs)
        for fn in neg_fns:
            meta = fx["functions"][fn]
            ex, e1 = _fetch_explain(cli, bpath, meta["va_hex"], f"g6.{tag}.{fn}")
            cl, _ = _fetch_calls(cli, bpath, meta["va_hex"], f"g6.{tag}.{fn}.calls")
            if e1 or ex is None:
                errors.append(e1 or f"g6.{tag}.{fn} missing")
            else:
                errors.extend(validate_negative_fail_closed(ex, cl, meta.get("negative_spans") or [], label=f"g6.{tag}.{fn}"))
    return _summary(not errors, errors)


def eval_g7_nop_stack_stops(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    for tag, fname in (("elf", "g7_nop_stack_stops.elf"), ("pe", "g7_nop_stack_stops.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        # Positive: nop idioms
        errs, _ = _check_positive_fn(cli, bpath, "fn_nop_idioms", fx["functions"]["fn_nop_idioms"], f"g7.{tag}")
        errors.extend(errs)

        # Negative 1: unclosed [rsp+0x18] stops at UnknownStack with zero leak
        u_meta = fx["functions"]["neg_unclosed_rsp_no_leak"]
        u_ex, e_u = _fetch_explain(cli, bpath, u_meta["va_hex"], f"g7.{tag}.neg_unclosed_rsp")
        if e_u or u_ex is None:
            errors.append(e_u or f"g7.{tag}.neg_unclosed_rsp missing")
        else:
            spans = u_meta["negative_spans"]
            errors.extend(validate_no_post_opaque_trace_leak(
                u_ex, spans[0]["va"], [s["va"] for s in spans[1:]], label=f"g7.{tag}.neg_unclosed_rsp",
            ))

        # Negative 2: non-FP rbp reuse must not fabricate stack object
        r_meta = fx["functions"]["neg_rbp_non_fp_reuse"]
        r_ex, e_r = _fetch_explain(cli, bpath, r_meta["va_hex"], f"g7.{tag}.neg_rbp_reuse")
        if e_r or r_ex is None:
            errors.append(e_r or f"g7.{tag}.neg_rbp_reuse missing")
        else:
            errors.extend(validate_no_non_fp_rbp_slot(r_ex, label=f"g7.{tag}.neg_rbp_reuse"))

        # Negative 3: unverified call barrier clears KnownBits & XMM zero-fill
        c_meta = fx["functions"]["neg_unverified_call_barrier"]
        c_ex, e_c = _fetch_explain(cli, bpath, c_meta["va_hex"], f"g7.{tag}.neg_call_barrier")
        if e_c or c_ex is None:
            errors.append(e_c or f"g7.{tag}.neg_call_barrier missing")
        else:
            errors.extend(validate_no_zerofill_claim(c_ex, label=f"g7.{tag}.neg_call_barrier"))
    return _summary(not errors, errors)


def eval_g8_llil_trace_consistency_and_corpus(
    cli: Path,
    fdir: Path,
    ref: dict[str, Any],
    *,
    full_corpus: bool,
) -> dict[str, Any]:
    errors: list[str] = []
    tot_matched = 0
    tot_trace_only = 0
    tot_tc_lo = 0
    tot_mismatches = 0

    for fname, fx in ref["fixtures"].items():
        bpath = fdir / fx["file"]
        for fn, meta in fx["functions"].items():
            if meta.get("kind") != "positive":
                continue
            ex, e1 = _fetch_explain(cli, bpath, meta["va_hex"], f"g8.{fname}.{fn}.explain")
            cl, e2 = _fetch_calls(cli, bpath, meta["va_hex"], f"g8.{fname}.{fn}.calls")
            if e1 or e2 or ex is None or cl is None:
                errors.append(e1 or e2 or f"g8.{fname}.{fn} missing")
                continue
            st = compute_llil_trace_stats(ex, cl)
            tot_matched += st["matched"]
            tot_trace_only += len(st["trace_only"])
            tot_tc_lo += len(st["tc_lo"])
            tot_mismatches += len(st["span_mismatches"])
            errors.extend(validate_span_consistency(st, label=f"g8.{fname}.{fn}"))

    metrics: dict[str, Any] = {
        "synthetic_matched": tot_matched,
        "synthetic_trace_only": tot_trace_only,
        "synthetic_tc_lo": tot_tc_lo,
        "synthetic_span_mismatches": tot_mismatches,
        "full_corpus_enabled": full_corpus,
    }

    if full_corpus:
        fc = ref["full_corpus"]
        scope_tsv = Path(fc["scope_tsv"])
        lua_path = Path(fc["lua_path"])
        mg_path = Path(fc["minigzip_path"])
        if not (scope_tsv.exists() and lua_path.exists() and mg_path.exists()):
            errors.append("g8.full_corpus: missing target/r410/{lua,minigzip} or scope TSV")
        else:
            ready_count = 0
            lost_ready: list[str] = []
            ready_tc_lo = 0
            total_tc_lo = 0
            rows = scope_tsv.read_text(encoding="utf-8").splitlines()[1:]
            for line in rows:
                parts = line.split("\t")
                if len(parts) < 5:
                    continue
                img, va, name, _sz, prev_status = parts[0].strip(), parts[1].strip(), parts[2].strip(), parts[3], parts[4].strip()
                bpath = lua_path if img == "lua" else mg_path
                ex, e1 = _fetch_explain(cli, bpath, va, f"fc.{img}.{va}.explain")
                cl, e2 = _fetch_calls(cli, bpath, va, f"fc.{img}.{va}.calls")
                if e1 or e2 or ex is None or cl is None:
                    if prev_status == "ready":
                        lost_ready.append(f"{img}:{name}@{va}")
                    continue
                is_ready = flow_kind(ex) == "Ready"
                if is_ready:
                    ready_count += 1
                elif prev_status == "ready":
                    lost_ready.append(f"{img}:{name}@{va}")
                st = compute_llil_trace_stats(ex, cl)
                total_tc_lo += len(st["tc_lo"])
                if is_ready:
                    ready_tc_lo += len(st["tc_lo"])

            # minigzip:pqdownheap check
            pq_res = run_cmd(cli, [str(mg_path), "explain", "--start", fc["pqdownheap_va"], "--local"])
            pq_se64 = pq_res["stdout"].count("sign_extend_read_le64") if pq_res["ok"] else -1

            metrics["full_corpus"] = {
                "ready_count": ready_count,
                "lost_ready_count": len(lost_ready),
                "ready_tc_lo": ready_tc_lo,
                "total_tc_lo": total_tc_lo,
                "pqdownheap_sign_extend_read_le64": pq_se64,
            }
            errors.extend(validate_full_corpus_metrics(
                ready_count=ready_count,
                lost_ready=lost_ready,
                pqdownheap_se64_count=pq_se64,
                ready_tc_lo=ready_tc_lo,
                total_tc_lo=total_tc_lo,
                min_ready=fc["baseline_ready_count"],
                max_ready_tc_lo=fc["max_ready_tc_lo"],
                max_total_tc_lo=fc["max_total_tc_lo"],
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
    fx = ref["fixtures"]["g5_movsxd_mixed_mem.elf"]
    bpath = fdir / fx["file"]
    fn_va = fx["functions"]["fn_movsxd_pqdownheap_shape"]["va_hex"]
    note_text = "r41817 analyst annotation canary"
    rename_to = "r41817_pqdownheap_renamed"

    proj = tmp / "g9_r41817.revium"
    snap, imp_err = import_snapshot(cli, bpath, proj)
    if imp_err or not snap:
        return _summary(False, [f"g9.import: {imp_err}"])

    # 1. Verify ANALYSIS_VERSION >= 24
    r_cv = run_cmd(cli, [str(proj), "inspect", "pseudocode", "--start", fn_va, "--c-valid", "--json"])
    cv_doc, cv_err = load_json_stdout(r_cv, "g9.cvalid_ver")
    if cv_err or cv_doc is None:
        errors.append(cv_err or "g9.cvalid_ver missing")
    else:
        metrics["analysis_version"] = cv_doc.get("analysis_version")
        errors.extend(validate_analysis_version(cv_doc.get("analysis_version"), label="g9.version"))

    # 2. Cold vs warm determinism
    r_cold = run_cmd(cli, [str(proj), "inspect", "explain", "--start", fn_va, "--local", "--json"])
    r_warm = run_cmd(cli, [str(proj), "inspect", "explain", "--start", fn_va, "--local", "--json"])
    if r_cold["ok"] and r_warm["ok"]:
        errors.extend(validate_determinism(r_cold["stdout"], r_warm["stdout"], label="g9.cold_vs_warm"))
    else:
        errors.append("g9: cold/warm inspect failed")

    # 3. Analyst note + rename survival across stale v23 cache invalidation
    rn = run_cmd(cli, [str(proj), "note", snap, fn_va, note_text])
    re_ed = run_cmd(cli, [str(proj), "edit", snap, "0", fn_va, "rename", rename_to])
    if not rn["ok"] or not re_ed["ok"]:
        errors.append(f"g9: note/edit failed: {rn['stderr'].strip()[:80]} | {re_ed['stderr'].strip()[:80]}")

    r_ref = run_cmd(cli, [str(proj), "inspect", "--no-cache", "explain", "--start", fn_va, "--local", "--json"])
    doc_ref, e_ref = load_json_stdout(r_ref, "g9.nocache")

    poison_bytes = b"\xca\xfe\xba\xbe"
    poison_sha = hashlib.sha256(poison_bytes).hexdigest()
    before_lu: list[int] = []
    after_lu: list[int] = []
    try:
        con = sqlite3.connect(str(proj))
        try:
            con.execute(
                "UPDATE analysis_cache SET analysis_version = 23, payload = ?, payload_sha256 = ?",
                (poison_bytes, poison_sha),
            )
            con.commit()
            before_lu = [
                r[0] for r in con.execute(
                    "SELECT last_used FROM analysis_cache WHERE analysis_version = 23 ORDER BY query_kind, scope, flags_hash"
                ).fetchall()
            ]
        finally:
            con.close()
    except sqlite3.Error as exc:
        errors.append(f"g9: failed to poison v23 cache row: {exc}")

    r_after = run_cmd(cli, [str(proj), "inspect", "explain", "--start", fn_va, "--local", "--json"])
    doc_after, _ = load_json_stdout(r_after, "g9.after_poison")
    try:
        con = sqlite3.connect(f"{proj.resolve().as_uri()}?mode=ro", uri=True)
        try:
            after_lu = [
                r[0] for r in con.execute(
                    "SELECT last_used FROM analysis_cache WHERE analysis_version = 23 ORDER BY query_kind, scope, flags_hash"
                ).fetchall()
            ]
        finally:
            con.close()
    except sqlite3.Error as exc:
        errors.append(f"g9: failed to read v23 last_used after refresh: {exc}")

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
        label="g9.stale_v23",
    ))

    # 4. Live stdio MCP parity
    vp = tmp / "g9_r41817.view.json"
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


def eval_g10_determinism_ssa_and_c99_truth(
    cli: Path,
    fdir: Path,
    ref: dict[str, Any],
    cc: str | None,
    tmp: Path,
) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {"compiler": Path(cc).name if cc else None, "truth_vectors_passed": 0, "truth_vectors_total": 0}

    # 1. Cross-format determinism (repeated runs identical)
    for tag, fname, fn in (
        ("elf", "g1_int_mem_alu.elf", "fn_alu_mem_ops"),
        ("pe", "g1_int_mem_alu.pe", "fn_alu_mem_ops"),
        ("elf_sse", "g4_sse_scalar.elf", "fn_movsd_load_rodata"),
        ("pe_sse", "g4_sse_scalar.pe", "fn_movsd_load_rodata"),
    ):
        fx = ref["fixtures"][fname]
        va = fx["functions"][fn]["va_hex"]
        r1 = run_cmd(cli, [str(fdir / fx["file"]), "explain", "--start", va, "--local", "--json"])
        r2 = run_cmd(cli, [str(fdir / fx["file"]), "explain", "--start", va, "--local", "--json"])
        if r1["ok"] and r2["ok"]:
            errors.extend(validate_determinism(r1["stdout"], r2["stdout"], label=f"g10.det.{tag}"))
        else:
            errors.append(f"g10.det.{tag}: command failed")

    # 2. Raw --ssa immutability on g3 redundant mask
    for tag, fname in (("elf", "g3_knownbits_width.elf"), ("pe", "g3_knownbits_width.pe")):
        fx = ref["fixtures"][fname]
        va = fx["functions"]["fn_redundant_mask32"]["va_hex"]
        r_ssa = run_cmd(cli, [str(fdir / fx["file"]), "pseudocode", "--start", va, "--ssa"])
        r_cl = run_cmd(cli, [str(fdir / fx["file"]), "pseudocode", "--start", va, "--c-like"])
        if r_ssa["ok"] and r_cl["ok"]:
            errors.extend(validate_knownbits_ssa_vs_clike(r_ssa["stdout"], r_cl["stdout"], label=f"g10.ssa.{tag}"))
        else:
            errors.append(f"g10.ssa.{tag}: command failed")

    # 3. C99 compilation & linked truth-vector execution across g1-g6 (ELF64 & PE32+)
    if not cc:
        errors.append("g10: no C99 compiler (gcc/clang) found on PATH")
        return _summary(False, errors, metrics)

    truth_specs = [
        ("g1_int_mem_alu", "fn_test_mem_imm", "g1_test_mem_imm"),
        ("g2_shifts_rotates", "fn_sar64_by_cl", "g2_sar64_by_cl"),
        ("g2_shifts_rotates", "fn_shr32_by_cl", "g2_shr32_by_cl"),
        ("g2_shifts_rotates", "fn_shift_zero_count", "g2_shift_zero_count"),
        ("g3_knownbits_width", "fn_wrapping_add32", "g3_wrapping_add32"),
        ("g3_knownbits_width", "fn_narrow_write_al", "g3_narrow_al"),
        ("g3_knownbits_width", "fn_narrow_write_ax", "g3_narrow_ax"),
        ("g3_knownbits_width", "fn_narrow_write_ah", "g3_narrow_ah"),
        ("g3_knownbits_width", "fn_or_100_movzx_al", "g3_or_100_movzx_al"),
        ("g4_sse_scalar", "fn_movsd_load_mem", "g4_movsd_load_mem"),
        ("g5_movsxd_mixed_mem", "fn_movsxd_pqdownheap_shape", "g5_movsxd_boundary"),
        ("g6_flags_cmov_setcc", "fn_cmovne32_zext", "g6_cmovne32_zext"),
        ("g6_flags_cmov_setcc", "fn_test_ah_imm", "g6_test_ah_imm"),
    ]

    for ext in ("elf", "pe"):
        for stem, fn_name, hkind in truth_specs:
            metrics["truth_vectors_total"] += 1
            fx = ref["fixtures"][f"{stem}.{ext}"]
            bpath = fdir / fx["file"]
            va = fx["functions"][fn_name]["va_hex"]
            rcv = run_cmd(cli, [str(bpath), "pseudocode", "--start", va, "--c-valid", "--json"])
            cdoc, cerr = load_json_stdout(rcv, f"g10.{ext}.{fn_name}")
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
            hsrc, herr = _build_truth_harness(c_fn, plist, src, hkind)
            if herr or hsrc is None:
                errors.append(f"g10.{ext}.{fn_name}: harness error: {herr}")
                continue
            he = _compile_and_run_c99(cc, hsrc, tmp, f"g10_run_{ext}_{fn_name}", require_zero_warnings=True)
            if he:
                errors.extend(he)
            else:
                metrics["truth_vectors_passed"] += 1

    return _summary(not errors, errors, metrics)


# ---------------------------------------------------------------------------
# 40 Deterministic Negative/Mutation Self-Test Detectors
# ---------------------------------------------------------------------------

def _mk_ok_explain(va: int = 0x402000, foff: int = 0x2000, ln: int = 4, *, raw: Any = "EntryMarker") -> dict[str, Any]:
    return {
        "flow": {"Ready": {"nodes": []}},
        "traces": {
            str(va): {
                "steps": [{
                    "source": {"va": va, "file": foff, "len": ln},
                    "raw": raw,
                    "ssa": raw,
                }]
            }
        },
        "stack_memory": {"objects": []},
    }


def _mk_ok_calls(va: int = 0x402000, foff: int = 0x2000, ln: int = 4, *, kind: Any = None) -> dict[str, Any]:
    k = kind if kind is not None else {"BinOp": {"op": "Add"}}
    return {
        "llil": {
            "blocks": [{
                "start": va,
                "ops": [{
                    "source": {"va": va, "file": foff, "len": ln},
                    "kind": k,
                }],
            }]
        }
    }


def run_self_test() -> int:
    detectors: list[tuple[str, bool]] = []

    def check(name: str, ok_cond: bool, bad_cond: bool) -> None:
        detectors.append((name, bool(ok_cond) and bool(bad_cond)))

    sp = [{"va": 0x402000, "file": 0x2000, "len": 4}]
    ex_ok = _mk_ok_explain()
    cl_ok = _mk_ok_calls()

    # g1/positive span matching (6)
    ex_partial = copy.deepcopy(ex_ok); ex_partial["flow"] = {"Partial": "stop"}
    check("01_pos_rejects_partial_flow", not validate_key_spans_concrete_both(ex_ok, cl_ok, sp), bool(validate_key_spans_concrete_both(ex_partial, cl_ok, sp)))
    ex_miss = {"flow": {"Ready": {}}, "traces": {}}
    check("02_pos_rejects_missing_trace_step", not validate_key_spans_concrete_both(ex_ok, cl_ok, sp), bool(validate_key_spans_concrete_both(ex_miss, cl_ok, sp)))
    cl_miss = {"llil": {"blocks": []}}
    check("03_pos_rejects_missing_llil_op", not validate_key_spans_concrete_both(ex_ok, cl_ok, sp), bool(validate_key_spans_concrete_both(ex_ok, cl_miss, sp)))
    ex_opq = _mk_ok_explain(raw={"Opaque": "Unsupported"})
    check("04_pos_rejects_trace_opaque", not validate_key_spans_concrete_both(ex_ok, cl_ok, sp), bool(validate_key_spans_concrete_both(ex_opq, cl_ok, sp)))
    cl_opq = _mk_ok_calls(kind={"OpaqueEffect": {"mnemonic": "add"}})
    check("05_pos_rejects_llil_opaque", not validate_key_spans_concrete_both(ex_ok, cl_ok, sp), bool(validate_key_spans_concrete_both(ex_ok, cl_opq, sp)))
    cl_bad_len = _mk_ok_calls(ln=5)
    check("06_pos_rejects_span_len_mismatch", not validate_key_spans_concrete_both(ex_ok, cl_ok, sp), bool(validate_key_spans_concrete_both(ex_ok, cl_bad_len, sp)))

    # span file offset mismatch + negative fail-closed (5)
    ex_bad_file = _mk_ok_explain(foff=0x2001)
    check("07_pos_rejects_file_off_mismatch", not validate_key_spans_concrete_both(ex_ok, cl_ok, sp), bool(validate_key_spans_concrete_both(ex_bad_file, cl_ok, sp)))
    check("08_neg_rejects_ready_flow", not validate_negative_fail_closed(ex_partial, cl_ok, sp), bool(validate_negative_fail_closed(ex_ok, cl_ok, sp)))
    ex_pf = _mk_ok_explain(raw={"Opaque": "UnknownFlags"}); ex_pf["flow"] = {"Partial": "UnknownFlags"}
    check("09_neg_rejects_missing_reason_substr", not validate_negative_fail_closed(ex_pf, cl_ok, sp, require_reason_substring="UnknownFlags"), bool(validate_negative_fail_closed(ex_partial, cl_ok, sp, require_reason_substring="UnknownFlags")))
    check("10_neg_allows_opaque_when_not_partial_req", not validate_negative_fail_closed(ex_opq, cl_ok, sp, require_partial=False), bool(validate_negative_fail_closed(ex_ok, cl_ok, sp, require_partial=True)))
    check("11_neg_catches_non_opaque_concrete_span", not validate_negative_fail_closed(ex_opq, cl_opq, sp, require_partial=False), bool(validate_negative_fail_closed(ex_ok, cl_ok, sp, require_partial=False)))

    # g4 zerofill & g7 no-leak / rbp (6)
    ex_zf = _mk_ok_explain(raw={"ZeroFillField16": {}})
    check("12_g4_rejects_false_zerofill", not validate_no_zerofill_claim(ex_ok), bool(validate_no_zerofill_claim(ex_zf)))
    ex_us = _mk_ok_explain(va=0x402000, raw={"Opaque": "UnknownStack"})
    check("13_g7_requires_unknown_stack_stop", not validate_no_post_opaque_trace_leak(ex_us, 0x402000, [0x402005]), bool(validate_no_post_opaque_trace_leak(ex_opq, 0x402000, [0x402005])))
    ex_leak = copy.deepcopy(ex_us); ex_leak["traces"]["4202496"]["steps"].append({"source": {"va": 0x402005, "file": 0x2005, "len": 3}, "raw": "AddImmediate", "ssa": "AddImmediate"})
    check("14_g7_rejects_post_opaque_trace_leak", not validate_no_post_opaque_trace_leak(ex_us, 0x402000, [0x402005]), bool(validate_no_post_opaque_trace_leak(ex_leak, 0x402000, [0x402005])))
    check("15_g7_rejects_missing_stop_va", not validate_no_post_opaque_trace_leak(ex_us, 0x402000, []), bool(validate_no_post_opaque_trace_leak(ex_us, 0x402099, [])))
    ex_rbp_bad = _mk_ok_explain(); ex_rbp_bad["stack_memory"] = {"objects": [{"id": "stack_obj_m8"}]}
    check("16_g7_rejects_fabricated_rbp_slot", not validate_no_non_fp_rbp_slot(ex_ok), bool(validate_no_non_fp_rbp_slot(ex_rbp_bad)))
    ex_st = _mk_ok_explain(va=0x402000, raw={"StaticTableWord": 1})
    check("17_g5_rejects_rw_static_table_word", not validate_rw_table_not_static_const(ex_ok, 0x402000), bool(validate_rw_table_not_static_const(ex_st, 0x402000)))

    # g5 movsxd width (5)
    ex_ms_ok = _mk_ok_explain(va=0x402000, raw={"IndexedLoad": {"bits": 32, "signed": True}})
    ex_ms_bad = _mk_ok_explain(va=0x402000, raw={"IndexedLoad": {"bits": 64, "signed": True}})
    mem_ok = {"accesses": [{"site": 0x402000, "bits": 32, "signed": True}]}
    mem_bad_b = {"accesses": [{"site": 0x402000, "bits": 64, "signed": True}]}
    mem_bad_s = {"accesses": [{"site": 0x402000, "bits": 32, "signed": False}]}
    check("18_g5_rejects_sign_extend_read_le64_text", not validate_movsxd_width("sign_extend_i64(read_le32(x))", ex_ms_ok, mem_ok, 0x402000), bool(validate_movsxd_width("sign_extend_read_le64(x)", ex_ms_ok, mem_ok, 0x402000)))
    check("19_g5_rejects_indexed_load_64bit", not validate_movsxd_width("ok", ex_ms_ok, mem_ok, 0x402000), bool(validate_movsxd_width("ok", ex_ms_bad, mem_ok, 0x402000)))
    check("20_g5_rejects_memory_json_64bit", not validate_movsxd_width("ok", ex_ms_ok, mem_ok, 0x402000), bool(validate_movsxd_width("ok", ex_ms_ok, mem_bad_b, 0x402000)))
    check("21_g5_rejects_memory_json_unsigned", not validate_movsxd_width("ok", ex_ms_ok, mem_ok, 0x402000), bool(validate_movsxd_width("ok", ex_ms_ok, mem_bad_s, 0x402000)))
    check("22_g5_rejects_memory_json_missing_site", not validate_movsxd_width("ok", ex_ms_ok, mem_ok, 0x402000), bool(validate_movsxd_width("ok", ex_ms_ok, {"accesses": []}, 0x402000)))

    # g3 knownbits (4)
    check("23_g3_rejects_ssa_dropped_and", not validate_knownbits_ssa_vs_clike("v2 = (v0 & v1)", "return arg1;", "return (arg1 & 0xff);"), bool(validate_knownbits_ssa_vs_clike("v2 = v0", "return arg1;")))
    check("24_g3_rejects_clike_kept_4294967295", not validate_knownbits_ssa_vs_clike("v2 = (v0 & v1)", "return arg1;"), bool(validate_knownbits_ssa_vs_clike("v2 = (v0 & v1)", "return (arg1 & 4294967295u);")))
    check("25_g3_rejects_clike_kept_0xffffffff", not validate_knownbits_ssa_vs_clike("v2 = (v0 & v1)", "return arg1;"), bool(validate_knownbits_ssa_vs_clike("v2 = (v0 & v1)", "return (arg1 & 0xffffffffu);")))
    check("26_g3_rejects_dropped_ff_mask", not validate_knownbits_ssa_vs_clike("v2 = (v0 & v1)", "return arg1;", "return (arg1 & 255u);"), bool(validate_knownbits_ssa_vs_clike("v2 = (v0 & v1)", "return arg1;", "return arg1;")))

    # g8 consistency & full-corpus (7)
    st_ok = {"trace_only": [], "tc_lo": [], "span_mismatches": []}
    check("27_g8_rejects_trace_only", not validate_span_consistency(st_ok), bool(validate_span_consistency({**st_ok, "trace_only": [1]})))
    check("28_g8_rejects_tc_lo", not validate_span_consistency(st_ok), bool(validate_span_consistency({**st_ok, "tc_lo": [1]})))
    check("29_g8_rejects_span_mismatch", not validate_span_consistency(st_ok), bool(validate_span_consistency({**st_ok, "span_mismatches": ["x"]})))
    check("30_g8_fc_rejects_ready_regression", not validate_full_corpus_metrics(ready_count=421, lost_ready=[], pqdownheap_se64_count=0, ready_tc_lo=10, total_tc_lo=50), bool(validate_full_corpus_metrics(ready_count=420, lost_ready=[], pqdownheap_se64_count=0, ready_tc_lo=10, total_tc_lo=50)))
    check("31_g8_fc_rejects_lost_ready_root", not validate_full_corpus_metrics(ready_count=421, lost_ready=[], pqdownheap_se64_count=0, ready_tc_lo=10, total_tc_lo=50), bool(validate_full_corpus_metrics(ready_count=425, lost_ready=["lua:foo"], pqdownheap_se64_count=0, ready_tc_lo=10, total_tc_lo=50)))
    check("32_g8_fc_rejects_pqdownheap_se64", not validate_full_corpus_metrics(ready_count=421, lost_ready=[], pqdownheap_se64_count=0, ready_tc_lo=10, total_tc_lo=50), bool(validate_full_corpus_metrics(ready_count=421, lost_ready=[], pqdownheap_se64_count=2, ready_tc_lo=10, total_tc_lo=50)))
    check("33_g8_fc_rejects_high_tc_lo", not validate_full_corpus_metrics(ready_count=421, lost_ready=[], pqdownheap_se64_count=0, ready_tc_lo=10, total_tc_lo=50), bool(validate_full_corpus_metrics(ready_count=421, lost_ready=[], pqdownheap_se64_count=0, ready_tc_lo=26, total_tc_lo=121)))

    # g9 version, stale cache & MCP parity (5)
    check("34_g9_rejects_v23_analysis_version", not validate_analysis_version(24), bool(validate_analysis_version(23)))
    sq_ok = {"user_version": 5, "analysis_versions": [23, 24]}
    check("35_g9_rejects_reused_v23_last_used",
          not validate_stale_cache_recovery(sq_ok, "note ren", note_text="note", rename_to="ren", stale_last_used_before=[3], stale_last_used_after=[3], output_matches_nocache=True),
          bool(validate_stale_cache_recovery(sq_ok, "note ren", note_text="note", rename_to="ren", stale_last_used_before=[3], stale_last_used_after=[9], output_matches_nocache=True)))
    check("36_g9_rejects_lost_analyst_note",
          not validate_stale_cache_recovery(sq_ok, "note ren", note_text="note", rename_to="ren", stale_last_used_before=[3], stale_last_used_after=[3], output_matches_nocache=True),
          bool(validate_stale_cache_recovery(sq_ok, "ren", note_text="note", rename_to="ren", stale_last_used_before=[3], stale_last_used_after=[3], output_matches_nocache=True)))
    check("37_g9_rejects_poison_output_mismatch",
          not validate_stale_cache_recovery(sq_ok, "note ren", note_text="note", rename_to="ren", stale_last_used_before=[3], stale_last_used_after=[3], output_matches_nocache=True),
          bool(validate_stale_cache_recovery(sq_ok, "note ren", note_text="note", rename_to="ren", stale_last_used_before=[3], stale_last_used_after=[3], output_matches_nocache=False)))
    check("38_g9_mcp_rejects_missing_listing_va",
          not validate_mcp_parity(desc={"view": "v"}, entities={"records": [{}]}, listing={"text": "0x402000"}, expected_root_va="0x402000"),
          bool(validate_mcp_parity(desc={"view": "v"}, entities={"records": [{}]}, listing={"text": "0x999999"}, expected_root_va="0x402000")))

    # g10 determinism & signature parsing (2)
    check("39_g10_rejects_nondeterministic_json", not validate_determinism('{"a":1}', '{"a":1}'), bool(validate_determinism('{"a":1}', '{"a":2}')))
    check("40_g10_rejects_unparseable_c_sig", _parse_sig("uint64_t sub_402000(uint64_t arg1)") is not None, _parse_sig("not a valid signature") is None)

    passed = sum(1 for _, ok in detectors if ok)
    total = len(detectors)
    for name, ok in detectors:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    print(f"Self-test: {passed}/{total} detectors passed")
    return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind scorer for Revium R4.18.17.")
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

    with tempfile.TemporaryDirectory(prefix="revium_r41817_") as td:
        tmp = Path(td)
        runners = [
            ("g1_unified_int_mem_alu", lambda: eval_g1_unified_int_mem_alu(args.cli, args.fixtures_dir, ref)),
            ("g2_shifts_rotates", lambda: eval_g2_shifts_rotates(args.cli, args.fixtures_dir, ref)),
            ("g3_knownbits_width", lambda: eval_g3_knownbits_width(args.cli, args.fixtures_dir, ref)),
            ("g4_sse_scalar", lambda: eval_g4_sse_scalar(args.cli, args.fixtures_dir, ref)),
            ("g5_movsxd_mixed_mem", lambda: eval_g5_movsxd_mixed_mem(args.cli, args.fixtures_dir, ref)),
            ("g6_flags_cmov_setcc", lambda: eval_g6_flags_cmov_setcc(args.cli, args.fixtures_dir, ref)),
            ("g7_nop_stack_stops", lambda: eval_g7_nop_stack_stops(args.cli, args.fixtures_dir, ref)),
            ("g8_llil_trace_consistency_and_corpus", lambda: eval_g8_llil_trace_consistency_and_corpus(args.cli, args.fixtures_dir, ref, full_corpus=args.full_corpus)),
            ("g9_version_cache_and_mcp", lambda: eval_g9_version_cache_and_mcp(args.cli, args.fixtures_dir, ref, tmp, allow_no_extensions=args.allow_no_extensions)),
            ("g10_determinism_ssa_and_c99_truth", lambda: eval_g10_determinism_ssa_and_c99_truth(args.cli, args.fixtures_dir, ref, cc, tmp)),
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
        "suite": "r4.18.17",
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
