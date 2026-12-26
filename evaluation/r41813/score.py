#!/usr/bin/env python3
"""Independent blind scorer for R4.18.13 — "Worker isolation" + LLIL/Trace audit.

Pure Python 3 stdlib — zero external packages. Windows & Unix compatible.
Matches Revium's blind-scorer conventions (`evaluation/r41812/score.py`).

Supports:
- `--self-test`: runs 30 deterministic synthetic negative-detector checks.
- `--cli <path>` (alias `--revium`) / `--output <path>` (alias `--out`):
  evaluates all 10 frozen blind control groups.
- `--allow-no-extensions`: records provider (g3) and live stdio MCP (g10)
  extension checks as skipped cleanly on hosts built without `--features extensions`.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_FIXTURES_DIR = Path("target/r41813-fixtures")
DEFAULT_CORPUS_DIR = SCRIPT_DIR / "corpus"
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

SCHEMA_SANDBOX_CHECK = "revium.sandbox_check/1"
SCHEMA_LLIL_TRACE = "revium.llil_trace_summary/1"
SCHEMA_MOVSD_CONTROLS = "revium.movsd_controls/1"

REQUIRED_CHECKS = (
    "fs_read_denied",
    "fs_write_denied",
    "net_tcp_denied",
    "net_udp_denied",
    "spawn_denied",
    "env_cleared",
    "cwd_isolated",
    "memory_limit_enforced",
    "timeout_cleanup_enforced",
)

PANIC_MARKERS = (
    "panicked at",
    "RUST_BACKTRACE",
    "thread '",
    "fatal runtime error",
    "overflow in",
)

SNAPSHOT_RE = re.compile(r"Snapshot\s+([0-9a-f]{64})")
GRANT_RE = re.compile(r"SHA-256\s+([0-9a-f]{64})")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def parse_va(raw: str | int) -> int:
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw
    s = str(raw).strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s, 10)


def hex_va(va: int) -> str:
    return f"0x{va:x}"


def run_cmd(
    cli: Path,
    args: list[str],
    *,
    timeout: float = 30.0,
    env_extra: dict[str, str] | None = None,
    raw_bytes: bool = False,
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
            text=not raw_bytes,
            encoding=None if raw_bytes else "utf-8",
            errors=None if raw_bytes else "replace",
            env=env,
        )
    except OSError as exc:
        return {
            "ok": False,
            "rc": -1,
            "stdout": b"" if raw_bytes else "",
            "stderr": b"" if raw_bytes else str(exc),
            "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
            "timed_out": False,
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
            "stderr": stderr if raw_bytes else (stderr or "timeout"),
            "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
            "timed_out": True,
        }
    return {
        "ok": proc.returncode == 0,
        "rc": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
        "timed_out": False,
    }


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


# ---------------------------------------------------------------------------
# Pure validators (exercised both live and by --self-test negative detectors)
# ---------------------------------------------------------------------------

def validate_sandbox_check(doc: dict[str, Any], *, label: str = "sandbox-check") -> list[str]:
    errors: list[str] = []
    if doc.get("schema") != SCHEMA_SANDBOX_CHECK:
        errors.append(f"{label}: schema expected {SCHEMA_SANDBOX_CHECK!r}, got {doc.get('schema')!r}")
    host_os = doc.get("host_os")
    if not isinstance(host_os, str) or not host_os:
        errors.append(f"{label}: host_os must be non-empty string, got {host_os!r}")
    host_arch = doc.get("host_arch")
    if not isinstance(host_arch, str) or not host_arch:
        errors.append(f"{label}: host_arch must be non-empty string, got {host_arch!r}")
    if doc.get("status") != "enforced":
        errors.append(f"{label}: status expected 'enforced', got {doc.get('status')!r}")
    if doc.get("all_passed") is not True:
        errors.append(f"{label}: all_passed expected True, got {doc.get('all_passed')!r}")
    mechs = doc.get("mechanisms")
    if not isinstance(mechs, list) or not mechs or not all(isinstance(m, str) and m.strip() for m in mechs):
        errors.append(f"{label}: mechanisms must be non-empty list of strings, got {mechs!r}")
    elif isinstance(host_os, str):
        joined = " ".join(m.lower() for m in mechs)
        if host_os.lower() == "windows":
            for req in ("appcontainer", "job", "handle"):
                if req not in joined:
                    errors.append(f"{label}: Windows mechanisms missing {req!r}: {mechs!r}")
        elif host_os.lower() == "linux":
            for req in ("landlock", "seccomp", "rlimit"):
                if req not in joined:
                    errors.append(f"{label}: Linux mechanisms missing {req!r}: {mechs!r}")
    untested = doc.get("untested_hosts")
    if not isinstance(untested, list) or "macos-arm64" not in untested:
        errors.append(f"{label}: untested_hosts must include 'macos-arm64', got {untested!r}")
    checks = doc.get("checks")
    if not isinstance(checks, dict):
        return errors + [f"{label}: checks must be object"]
    for cname in REQUIRED_CHECKS:
        obj = checks.get(cname)
        if not isinstance(obj, dict):
            errors.append(f"{label}: missing probe object checks.{cname}")
            continue
        if obj.get("passed") is not True:
            errors.append(f"{label}: probe checks.{cname}.passed expected True, got {obj.get('passed')!r}")
        if not isinstance(obj.get("detail"), str):
            errors.append(f"{label}: probe checks.{cname}.detail must be string")
    return errors


def validate_stats_line(stderr: str, *, expect_token: str, forbid_token: str | None = None, label: str = "stats") -> list[str]:
    errors: list[str] = []
    if expect_token not in stderr:
        errors.append(f"{label}: stderr missing {expect_token!r} (got: {stderr.strip()[:200]!r})")
    if forbid_token and forbid_token in stderr:
        errors.append(f"{label}: stderr unexpectedly contained forbidden token {forbid_token!r}")
    return errors


def validate_dev_warning(stderr: str, *, label: str = "dev_profile") -> list[str]:
    errors: list[str] = []
    if "UNSANDBOXED" not in stderr:
        errors.append(f"{label}: missing explicit 'UNSANDBOXED' warning on stderr")
    errors.extend(validate_stats_line(stderr, expect_token="sandbox=unsandboxed_dev", forbid_token="sandbox=enforced", label=label))
    return errors


def validate_non_panic_result(
    res: dict[str, Any],
    *,
    label: str,
    max_ms: float = 5000.0,
    require_nonzero_stderr: bool = True,
) -> list[str]:
    errors: list[str] = []
    if res.get("timed_out"):
        return [f"{label}: timed out (exceeded {max_ms:.0f} ms bound)"]
    if res.get("elapsed_ms", 0.0) > max_ms:
        errors.append(f"{label}: elapsed {res['elapsed_ms']:.1f} ms exceeded bound {max_ms:.0f} ms")
    rc = res.get("rc", -1)
    if rc == 101 or rc < 0:
        errors.append(f"{label}: crash/panic exit code rc={rc}")
    stderr = res.get("stderr", "")
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", errors="replace")
    stdout = res.get("stdout", "")
    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", errors="replace")
    combined = stderr + "\n" + stdout
    for marker in PANIC_MARKERS:
        if marker in combined:
            errors.append(f"{label}: panic marker {marker!r} emitted")
            break
    if require_nonzero_stderr and rc != 0 and not stderr.strip():
        errors.append(f"{label}: non-zero exit (rc={rc}) had empty stderr")
    return errors


def validate_no_raw_esc(raw_stdout: bytes, *, label: str = "escaping") -> list[str]:
    if b"\x1b" in raw_stdout:
        return [f"{label}: raw ESC byte (0x1b) leaked to stdout"]
    return []


def validate_project_recovery(show_stdout: str, *, note_text: str, rename_to: str, label: str = "recovery") -> list[str]:
    errors: list[str] = []
    if note_text not in show_stdout:
        errors.append(f"{label}: note text {note_text!r} missing from project show output")
    if rename_to not in show_stdout:
        errors.append(f"{label}: rename edit {rename_to!r} missing from project show output")
    return errors


def validate_llil_trace_summary(doc: dict[str, Any], expected: dict[str, Any], *, label: str = "llil_trace_summary") -> list[str]:
    errors: list[str] = []
    if doc.get("schema") != expected["schema"]:
        errors.append(f"{label}: schema mismatch {doc.get('schema')!r} != {expected['schema']!r}")
    if doc.get("r41811_vs_r41812_diffs") != expected["r41811_vs_r41812_diffs"]:
        errors.append(f"{label}: r41811_vs_r41812_diffs expected 0, got {doc.get('r41811_vs_r41812_diffs')!r}")
    counts = doc.get("counts") or {}
    for key in ("matched_both", "both_concrete", "both_opaque", "trace_concrete_llil_opaque", "trace_opaque_llil_concrete", "llil_only", "trace_only"):
        if counts.get(key) != expected[key]:
            errors.append(f"{label}: counts.{key} expected {expected[key]}, got {counts.get(key)!r}")
    return errors


def validate_movsd_controls(doc: dict[str, Any], expected: dict[str, Any], *, label: str = "movsd_controls") -> list[str]:
    errors: list[str] = []
    if doc.get("schema") != expected["schema"]:
        errors.append(f"{label}: schema mismatch {doc.get('schema')!r} != {expected['schema']!r}")
    canary = expected["upper64_canary"]
    if doc.get("upper64_canary") != canary:
        errors.append(f"{label}: upper64_canary expected {canary!r}, got {doc.get('upper64_canary')!r}")
    vecs = doc.get("ieee754_vectors") or []
    if len(vecs) < expected["min_vectors"]:
        errors.append(f"{label}: ieee754_vectors count {len(vecs)} < {expected['min_vectors']}")
    vec_ids = {v.get("id") for v in vecs if isinstance(v, dict)}
    for req_v in ("pos_zero", "neg_zero", "pos_inf", "neg_inf", "qnan", "snan", "subnormal", "neg_1_5"):
        if req_v not in vec_ids:
            errors.append(f"{label}: missing IEEE-754 vector {req_v!r}")
    pos = doc.get("positive_stores") or []
    sib = doc.get("sibling_boundary_controls") or []
    neg = doc.get("negative_controls") or []
    if len(pos) < expected["min_positive_stores"]:
        errors.append(f"{label}: positive_stores count {len(pos)} < {expected['min_positive_stores']}")
    if len(sib) < expected["min_sibling_controls"]:
        errors.append(f"{label}: sibling_boundary_controls count {len(sib)} < {expected['min_sibling_controls']}")
    if len(neg) < expected["min_negative_controls"]:
        errors.append(f"{label}: negative_controls count {len(neg)} < {expected['min_negative_controls']}")
    if not any(c.get("bytes") == "f20f1140f0" for c in pos if isinstance(c, dict)):
        errors.append(f"{label}: missing exact lua_pushnumber bytes 'f20f1140f0'")
    if not any(c.get("abi") == "win64_pe32p" for c in pos if isinstance(c, dict)):
        errors.append(f"{label}: missing win64_pe32p positive store")
    neg_ids = {c.get("id") for c in neg if isinstance(c, dict)}
    for req_n in ("neg_dynamic_index_store", "neg_rodata_write", "neg_partial_int_alias_overlap", "neg_unclosed_frame_rsp_plus_8", "neg_truncated_opcode", "neg_disallowed_lock_prefix", "neg_disallowed_fs_segment", "neg_disallowed_vex_vmovsd"):
        if req_n not in neg_ids:
            errors.append(f"{label}: missing negative control {req_n!r}")
    return errors


# ---------------------------------------------------------------------------
# Live stdio MCP helper (matching evaluation/r41812/score.py)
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
                "clientInfo": {"name": "revium-r41813-scorer", "version": "1.0"},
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
# Helpers
# ---------------------------------------------------------------------------

def import_snapshot(cli: Path, bin_path: Path, proj: Path, *, stats: bool = False) -> tuple[str | None, str, str | None]:
    args = (["--stats"] if stats else []) + [str(bin_path), "import", str(proj)]
    res = run_cmd(cli, args)
    m = SNAPSHOT_RE.search(res["stdout"])
    if not res["ok"] or not m:
        return None, res["stderr"], f"import failed: {res['stderr'].strip()[:200]}"
    return m.group(1), res["stderr"], None


def _is_no_extensions_error(msg: str) -> bool:
    low = msg.lower()
    return any(tok in low for tok in ("extensions", "feature", "unrecognized subcommand", "not compiled", "not enabled", "closed stdout"))


# ---------------------------------------------------------------------------
# 10 Frozen Blind Control Groups
# ---------------------------------------------------------------------------

def eval_g1_sandbox_self_test(cli: Path) -> dict[str, Any]:
    res = run_cmd(cli, ["sandbox-check", "--json"], timeout=30.0)
    doc, err = load_json_stdout(res, "g1.sandbox-check")
    if err or doc is None:
        return _summary(False, [err or "g1: missing sandbox-check JSON"])
    errors = validate_sandbox_check(doc, label="g1")
    return _summary(not errors, errors, {"host_os": doc.get("host_os"), "status": doc.get("status"), "mechanisms": doc.get("mechanisms")})


def eval_g2_worker_mode_parity(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    fx_elf = ref["fixtures"]["elf_plain"]
    fx_pe = ref["fixtures"]["pe_plain"]
    fx_sparse = ref["fixtures"]["elf_sparse_65m"]
    elf_bin = fdir / fx_elf["file"]
    pe_bin = fdir / fx_pe["file"]
    sparse_bin = fdir / fx_sparse["file"]
    add_va = fx_elf["functions"]["add_fn"]["va_hex"]

    # Plain ELF + PE info & explain --json
    for tag, bpath, fx, fn_va in (
        ("elf_plain", elf_bin, fx_elf, add_va),
        ("pe_plain", pe_bin, fx_pe, fx_pe["functions"]["add_fn"]["va_hex"]),
    ):
        r_info = run_cmd(cli, ["--stats", str(bpath), "info"])
        if not r_info["ok"]:
            errors.append(f"g2.{tag}.info: rc={r_info['rc']} {r_info['stderr'].strip()[:160]}")
        else:
            if fx["sha256"] not in r_info["stdout"]:
                errors.append(f"g2.{tag}.info: SHA-256 mismatch")
            errors.extend(validate_stats_line(r_info["stderr"], expect_token="sandbox=enforced", forbid_token="sandbox=unsandboxed_dev", label=f"g2.{tag}.info"))
        r_exp = run_cmd(cli, ["--stats", str(bpath), "explain", "--start", fn_va, "--json"])
        doc, err = load_json_stdout(r_exp, f"g2.{tag}.explain")
        if err or doc is None:
            errors.append(err or f"g2.{tag}.explain missing")
        else:
            if "Ready" not in (doc.get("flow") or {}):
                errors.append(f"g2.{tag}.explain: expected Flow::Ready, got {doc.get('flow')!r}")
            errors.extend(validate_stats_line(r_exp["stderr"], expect_token="sandbox=enforced", forbid_token="sandbox=unsandboxed_dev", label=f"g2.{tag}.explain"))

    # Debug mode (xrefs --debug --json against corrupt PDB cleanly fails closed in-band under sandbox)
    corrupt_pdb = DEFAULT_CORPUS_DIR / "pdb_corrupt_msf7.bin"
    r_dbg = run_cmd(cli, ["--stats", str(pe_bin), "xrefs", "--debug", str(corrupt_pdb), "--json"])
    errors.extend(validate_non_panic_result(r_dbg, label="g2.debug_xrefs", require_nonzero_stderr=False))
    if r_dbg["ok"]:
        dbg_doc, dbg_err = load_json_stdout(r_dbg, "g2.debug_xrefs")
        if dbg_err or dbg_doc is None:
            errors.append(dbg_err or "g2.debug_xrefs missing JSON")
        else:
            syms = dbg_doc.get("symbols") or {}
            status = syms.get("debug_status")
            if status not in ("rejected_invalid", "rejected_mismatch"):
                errors.append(f"g2.debug_xrefs: expected rejected debug_status, got {status!r}")
            if any((s or {}).get("provenance") == "pdb_public" for s in (syms.get("symbols") or [])):
                errors.append("g2.debug_xrefs: corrupt PDB unexpectedly merged pdb_public symbols")
            errors.extend(validate_stats_line(r_dbg["stderr"], expect_token="sandbox=enforced", forbid_token="sandbox=unsandboxed_dev", label="g2.debug_xrefs"))

    # Ranged (>64 MiB) sparse ELF64
    if sparse_bin.exists():
        r_sp_info = run_cmd(cli, ["--stats", str(sparse_bin), "info"])
        if not r_sp_info["ok"]:
            errors.append(f"g2.ranged.info: rc={r_sp_info['rc']} {r_sp_info['stderr'].strip()[:160]}")
        else:
            if fx_sparse["sha256"] not in r_sp_info["stdout"]:
                errors.append("g2.ranged.info: SHA-256 mismatch")
            errors.extend(validate_stats_line(r_sp_info["stderr"], expect_token="sandbox=enforced", forbid_token="sandbox=unsandboxed_dev", label="g2.ranged.info"))
        r_sp_exp = run_cmd(cli, ["--stats", str(sparse_bin), "explain", "--start", add_va, "--json"])
        sp_doc, sp_err = load_json_stdout(r_sp_exp, "g2.ranged.explain")
        if sp_err or sp_doc is None:
            errors.append(sp_err or "g2.ranged.explain missing")
        else:
            if "Ready" not in (sp_doc.get("flow") or {}):
                errors.append(f"g2.ranged.explain: expected Flow::Ready, got {sp_doc.get('flow')!r}")
            errors.extend(validate_stats_line(r_sp_exp["stderr"], expect_token="sandbox=enforced", forbid_token="sandbox=unsandboxed_dev", label="g2.ranged.explain"))
    else:
        errors.append(f"g2.ranged: sparse fixture missing: {sparse_bin}")

    # Batch mode (decompile-all --json)
    r_bat = run_cmd(cli, ["--stats", str(elf_bin), "decompile-all", "--json", "--starts", add_va])
    bdoc, berr = load_json_stdout(r_bat, "g2.batch")
    if berr or bdoc is None:
        errors.append(berr or "g2.batch missing")
    else:
        e0 = (bdoc.get("entries") or [{}])[0]
        if e0.get("status") != "ready":
            errors.append(f"g2.batch: expected status='ready', got {e0.get('status')!r}")
        errors.extend(validate_stats_line(r_bat["stderr"], expect_token="sandbox=enforced", forbid_token="sandbox=unsandboxed_dev", label="g2.batch"))

    # Project mode (import, verify, replay, inspect)
    with tempfile.TemporaryDirectory(prefix="r41813_g2_") as td:
        proj = Path(td) / "proj.revium"
        snap, imp_err_str, imp_err = import_snapshot(cli, elf_bin, proj, stats=True)
        if imp_err or not snap:
            errors.append(f"g2.project.import: {imp_err}")
        else:
            errors.extend(validate_stats_line(imp_err_str, expect_token="sandbox=enforced", forbid_token="sandbox=unsandboxed_dev", label="g2.project.import"))
            r_ver = run_cmd(cli, ["--stats", str(proj), "verify"])
            if not r_ver["ok"]:
                errors.append(f"g2.project.verify: rc={r_ver['rc']} {r_ver['stderr'].strip()[:160]}")
            r_rep = run_cmd(cli, ["--stats", str(proj), "replay", "--snapshot", snap])
            if not r_rep["ok"]:
                errors.append(f"g2.project.replay: rc={r_rep['rc']} {r_rep['stderr'].strip()[:160]}")
            else:
                errors.extend(validate_stats_line(r_rep["stderr"], expect_token="sandbox=enforced", forbid_token="sandbox=unsandboxed_dev", label="g2.project.replay"))
            r_ins = run_cmd(cli, ["--stats", str(proj), "inspect", "info"])
            if not r_ins["ok"]:
                errors.append(f"g2.project.inspect: rc={r_ins['rc']} {r_ins['stderr'].strip()[:160]}")
            else:
                errors.extend(validate_stats_line(r_ins["stderr"], expect_token="sandbox=enforced", forbid_token="sandbox=unsandboxed_dev", label="g2.project.inspect"))

    return _summary(not errors, errors)


def eval_g3_plugin_and_prepare_isolation(cli: Path, fdir: Path, ref: dict[str, Any], *, allow_no_extensions: bool) -> dict[str, Any]:
    errors: list[str] = []
    fx = ref["fixtures"]["elf_plain"]
    elf_bin = fdir / fx["file"]
    root_va = fx["functions"]["caller_fn"]["va_hex"]
    provs = ref["providers"]

    with tempfile.TemporaryDirectory(prefix="r41813_g3_") as td:
        proj = Path(td) / "proj.revium"
        snap, _, imp_err = import_snapshot(cli, elf_bin, proj)
        if imp_err or not snap:
            return _summary(False, [f"g3.import: {imp_err}"])

        # prepare --types and prepare --calls (mutually exclusive CLI flags) under enforced sandbox
        for mode_flag, mode_tag in (("--types", "types"), ("--calls", "calls")):
            view_m = Path(td) / f"view_{mode_tag}.json"
            r_m = run_cmd(cli, ["--stats", str(proj), "prepare", str(view_m), "--start", root_va, mode_flag])
            if not r_m["ok"]:
                if allow_no_extensions and _is_no_extensions_error(r_m["stderr"]):
                    return _summary(True, [], {"skipped": "no_extensions_feature"}, skipped=True)
                errors.append(f"g3.prepare_{mode_tag}: rc={r_m['rc']} {r_m['stderr'].strip()[:180]}")
            else:
                errors.extend(validate_stats_line(r_m["stderr"], expect_token="sandbox=enforced", forbid_token="sandbox=unsandboxed_dev", label=f"g3.prepare_{mode_tag}"))
                vdoc = json.loads(view_m.read_text(encoding="utf-8"))
                kinds = {r.get("kind") for r in (vdoc.get("records") or []) if isinstance(r, dict)}
                if not (vdoc.get("records") or []):
                    errors.append(f"g3.prepare_{mode_tag}: produced empty records list")
                if not kinds:
                    errors.append(f"g3.prepare_{mode_tag}: no record kinds emitted")

        # Valid WAT provider
        view_p = Path(td) / "view_p.json"
        valid_manifest = fdir / provs["valid_manifest"]
        r_valid = run_cmd(cli, ["--stats", str(proj), "prepare", str(view_p), "--start", root_va, "--provider", str(valid_manifest)])
        if not r_valid["ok"]:
            if allow_no_extensions and _is_no_extensions_error(r_valid["stderr"]):
                return _summary(True, [], {"skipped": "no_extensions_feature", "reason": r_valid["stderr"].strip()[:120]}, skipped=True)
            errors.append(f"g3.valid_provider: rc={r_valid['rc']} {r_valid['stderr'].strip()[:180]}")
        else:
            errors.extend(validate_stats_line(r_valid["stderr"], expect_token="sandbox=enforced", forbid_token="sandbox=unsandboxed_dev", label="g3.valid_provider"))

        # Invalid import-requesting provider MUST be rejected
        bad_imp = fdir / provs["invalid_import_manifest"]
        r_imp = run_cmd(cli, [str(proj), "prepare", str(Path(td) / "bad_imp.json"), "--start", root_va, "--provider", str(bad_imp)])
        if r_imp["ok"]:
            errors.append("g3.invalid_import_provider: forbidden import-requesting provider was ACCEPTED")
        errors.extend(validate_non_panic_result(r_imp, label="g3.invalid_import_provider"))

        # Tampered digest provider MUST be rejected
        bad_tamper = fdir / provs["tampered_digest_manifest"]
        r_tamp = run_cmd(cli, [str(proj), "prepare", str(Path(td) / "bad_tamp.json"), "--start", root_va, "--provider", str(bad_tamper)])
        if r_tamp["ok"]:
            errors.append("g3.tampered_digest_provider: tampered digest provider was ACCEPTED")
        errors.extend(validate_non_panic_result(r_tamp, label="g3.tampered_digest_provider"))

    return _summary(not errors, errors)


def eval_g4_project_recovery_after_failure(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    fx = ref["fixtures"]["elf_plain"]
    elf_bin = fdir / fx["file"]
    fn_va = fx["functions"]["add_fn"]["va_hex"]
    note_text = "r41813 recovery canary note"
    rename_to = "r41813_survived_fn"

    with tempfile.TemporaryDirectory(prefix="r41813_g4_") as td:
        proj = Path(td) / "proj.revium"
        snap, _, imp_err = import_snapshot(cli, elf_bin, proj)
        if imp_err or not snap:
            return _summary(False, [f"g4.import: {imp_err}"])

        r_note = run_cmd(cli, [str(proj), "note", snap, fn_va, note_text])
        if not r_note["ok"]:
            return _summary(False, [f"g4.note: rc={r_note['rc']} {r_note['stderr'].strip()[:180]}"])
        r_edit = run_cmd(cli, [str(proj), "edit", snap, "0", fn_va, "rename", rename_to])
        if not r_edit["ok"]:
            return _summary(False, [f"g4.edit: rc={r_edit['rc']} {r_edit['stderr'].strip()[:180]}"])

        # Trigger failing worker invocations against the project / malformed inputs
        bad_calls = [
            ("bad_start_va", [str(proj), "inspect", "explain", "--start", "0xdead0000", "--json"]),
            ("bad_debug_sidecar", [str(proj), "inspect", "xrefs", "--debug", str(DEFAULT_CORPUS_DIR / "pdb_corrupt_msf7.bin"), "--json"]),
            ("malformed_elf", [str(DEFAULT_CORPUS_DIR / "elf_huge_phnum.bin"), "info"]),
        ]
        for tag, args in bad_calls:
            r_bad = run_cmd(cli, args, timeout=10.0)
            errors.extend(validate_non_panic_result(r_bad, label=f"g4.fail.{tag}", require_nonzero_stderr=False))

        # Verify snapshot, note, and edit survived 100% intact
        r_ver = run_cmd(cli, [str(proj), "verify"])
        if not r_ver["ok"]:
            errors.append(f"g4.verify: rc={r_ver['rc']} {r_ver['stderr'].strip()[:180]}")
        r_rep = run_cmd(cli, [str(proj), "replay", "--snapshot", snap])
        if not r_rep["ok"]:
            errors.append(f"g4.replay: rc={r_rep['rc']} {r_rep['stderr'].strip()[:180]}")
        r_show = run_cmd(cli, [str(proj), "show", "--snapshot", snap])
        if not r_show["ok"]:
            errors.append(f"g4.show: rc={r_show['rc']} {r_show['stderr'].strip()[:180]}")
        else:
            errors.extend(validate_project_recovery(r_show["stdout"], note_text=note_text, rename_to=rename_to, label="g4.show"))

    return _summary(not errors, errors)


def eval_g5_malformed_elf_corpus(cli: Path, corpus_dir: Path) -> dict[str, Any]:
    errors: list[str] = []
    files = sorted(p for p in corpus_dir.glob("elf_*.bin"))
    if not files:
        return _summary(False, [f"g5: no elf_*.bin corpus files found in {corpus_dir}"])
    checked = 0
    for fpath in files:
        for cmd_args in (["info"], ["symbols", "main"], ["functions"], ["explain", "--start", "0x401000"]):
            res = run_cmd(cli, [str(fpath), *cmd_args], timeout=5.0)
            checked += 1
            errors.extend(validate_non_panic_result(
                res,
                label=f"g5.{fpath.name}.{cmd_args[0]}",
                max_ms=5000.0,
                require_nonzero_stderr=True,
            ))
    return _summary(not errors, errors, {"files": len(files), "invocations": checked})


def eval_g6_malformed_pe_pdb_corpus(cli: Path, corpus_dir: Path) -> dict[str, Any]:
    errors: list[str] = []
    pe_files = sorted(p for p in corpus_dir.glob("pe_*.bin"))
    pdb_path = corpus_dir / "pdb_corrupt_msf7.bin"
    if not pe_files or not pdb_path.exists():
        return _summary(False, [f"g6: missing pe_*.bin or pdb_corrupt_msf7.bin in {corpus_dir}"])
    checked = 0
    timings: dict[str, float] = {}
    for fpath in pe_files:
        max_ms = 3000.0 if "amplification" in fpath.name else 5000.0
        for cmd_args in (["info"], ["symbols", "main"], ["xrefs", "--debug", str(pdb_path)]):
            res = run_cmd(cli, [str(fpath), *cmd_args], timeout=max_ms / 1000.0 + 1.0)
            checked += 1
            if "amplification" in fpath.name:
                timings[f"{fpath.name}.{cmd_args[0]}_ms"] = res["elapsed_ms"]
            errors.extend(validate_non_panic_result(
                res,
                label=f"g6.{fpath.name}.{cmd_args[0]}",
                max_ms=max_ms,
                require_nonzero_stderr=True,
            ))
    return _summary(not errors, errors, {"pe_files": len(pe_files), "invocations": checked, **timings})


def eval_g7_malformed_view_and_control_escaping(cli: Path, fdir: Path, corpus_dir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    fx_elf = ref["fixtures"]["elf_plain"]
    elf_bin = fdir / fx_elf["file"]
    ctrl_bin = fdir / ref["fixtures"]["elf_control_sym"]["file"]
    bad_exchange = fdir / ref["fixtures"]["bad_exchange"]["file"]

    # 1. Raw ESC byte check on symbol & function output of ANSI-injected ELF fixture
    ctrl_sym_name = next(iter(ref["fixtures"]["elf_control_sym"]["functions"].keys()))
    for sub in (["symbols", ctrl_sym_name], ["functions"], ["functions", "--json"]):
        r_sym = run_cmd(cli, [str(ctrl_bin), *sub], raw_bytes=True)
        if not r_sym["ok"]:
            errors.append(f"g7.ctrl.{'_'.join(sub)}: rc={r_sym['rc']}")
        else:
            errors.extend(validate_no_raw_esc(r_sym["stdout"], label=f"g7.ctrl.{'_'.join(sub)}"))

    # 2. Malformed exchange JSON rejected cleanly by `apply`
    with tempfile.TemporaryDirectory(prefix="r41813_g7_") as td:
        proj = Path(td) / "proj.revium"
        snap, _, imp_err = import_snapshot(cli, elf_bin, proj)
        if imp_err or not snap:
            errors.append(f"g7.import: {imp_err}")
        else:
            r_app = run_cmd(cli, [str(proj), "apply", snap, "0", str(bad_exchange)])
            if r_app["ok"]:
                errors.append("g7.bad_exchange: malformed exchange JSON was ACCEPTED by apply")
            errors.extend(validate_non_panic_result(r_app, label="g7.bad_exchange"))

            r_ctrl_json = run_cmd(cli, [str(proj), "apply", snap, "0", str(corpus_dir / "json_control_chars.json")])
            errors.extend(validate_non_panic_result(r_ctrl_json, label="g7.json_control_chars", require_nonzero_stderr=False))
            errors.extend(validate_no_raw_esc(r_ctrl_json["stdout"].encode("utf-8", errors="replace"), label="g7.json_control_chars"))

    # 3. Malformed view JSON rejected cleanly by `preview`
    r_view = run_cmd(cli, [str(corpus_dir / "json_bad_view.json"), "preview"])
    if r_view["ok"]:
        errors.append("g7.bad_view: malformed view JSON was ACCEPTED by preview")
    errors.extend(validate_non_panic_result(r_view, label="g7.bad_view"))

    # 4. Malformed provider manifest rejected cleanly
    r_man = run_cmd(cli, [str(corpus_dir / "json_bad_manifest.json"), "provider-test", str(corpus_dir / "json_control_chars.json")])
    if r_man["ok"]:
        errors.append("g7.bad_manifest: malformed manifest JSON was ACCEPTED")
    errors.extend(validate_non_panic_result(r_man, label="g7.bad_manifest", require_nonzero_stderr=False))

    return _summary(not errors, errors)


def eval_g8_fail_closed_and_dev_profile(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    fx = ref["fixtures"]["elf_plain"]
    elf_bin = fdir / fx["file"]
    fn_va = fx["functions"]["add_fn"]["va_hex"]
    canary_val = "r41813_secret_canary_value_9941"

    # Default mode: enforced sandbox, secret env canary never leaks
    r_def = run_cmd(
        cli,
        ["--stats", str(elf_bin), "explain", "--start", fn_va, "--json"],
        env_extra={"REVIUM_SECRET_CANARY": canary_val},
    )
    def_doc, def_err = load_json_stdout(r_def, "g8.default")
    if def_err or def_doc is None:
        errors.append(def_err or "g8.default missing")
    else:
        errors.extend(validate_stats_line(r_def["stderr"], expect_token="sandbox=enforced", forbid_token="sandbox=unsandboxed_dev", label="g8.default"))
    if canary_val in r_def["stdout"] or canary_val in r_def["stderr"]:
        errors.append("g8.default: parent secret env canary leaked to output/stderr")

    # Explicit --allow-unsandboxed-dev: explicit UNSANDBOXED warning + sandbox=unsandboxed_dev + identical result
    r_dev = run_cmd(
        cli,
        ["--allow-unsandboxed-dev", "--stats", str(elf_bin), "explain", "--start", fn_va, "--json"],
        env_extra={"REVIUM_SECRET_CANARY": canary_val},
    )
    dev_doc, dev_err = load_json_stdout(r_dev, "g8.dev_flag")
    if dev_err or dev_doc is None:
        errors.append(dev_err or "g8.dev_flag missing")
    else:
        errors.extend(validate_dev_warning(r_dev["stderr"], label="g8.dev_flag"))
        if def_doc is not None and dev_doc.get("flow") != def_doc.get("flow"):
            errors.append("g8.dev_flag: flow diverged from enforced-sandbox default run")
    if canary_val in r_dev["stdout"] or canary_val in r_dev["stderr"]:
        errors.append("g8.dev_flag: parent secret env canary leaked to output/stderr")

    return _summary(not errors, errors)


def eval_g9_llil_trace_and_movsd_controls(ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    sum_path = SCRIPT_DIR / "llil_trace_summary.json"
    mov_path = SCRIPT_DIR / "movsd_controls.json"
    if not sum_path.exists():
        errors.append(f"g9: missing {sum_path}")
    else:
        sdoc = json.loads(sum_path.read_text(encoding="utf-8"))
        errors.extend(validate_llil_trace_summary(sdoc, ref["expected_llil_trace_summary"]))
    if not mov_path.exists():
        errors.append(f"g9: missing {mov_path}")
    else:
        mdoc = json.loads(mov_path.read_text(encoding="utf-8"))
        errors.extend(validate_movsd_controls(mdoc, ref["expected_movsd_controls"]))
    return _summary(not errors, errors)


def eval_g10_live_mcp_sandboxed_parity(cli: Path, fdir: Path, ref: dict[str, Any], *, allow_no_extensions: bool) -> dict[str, Any]:
    errors: list[str] = []
    fx = ref["fixtures"]["elf_plain"]
    elf_bin = fdir / fx["file"]
    root_va = fx["functions"]["caller_fn"]["va_hex"]

    with tempfile.TemporaryDirectory(prefix="r41813_g10_") as td:
        proj = Path(td) / "proj.revium"
        snap, _, imp_err = import_snapshot(cli, elf_bin, proj)
        if imp_err or not snap:
            return _summary(False, [f"g10.import: {imp_err}"])

        # Exercise all four mutually-exclusive prepare modes under enforced sandbox
        for mode_tag, extra_args in (
            ("functions", ["--functions"]),
            ("symbols", ["--symbols"]),
            ("types", ["--start", root_va, "--types"]),
            ("calls", ["--start", root_va, "--calls"]),
        ):
            vp = Path(td) / f"view_{mode_tag}.json"
            rp = run_cmd(cli, ["--stats", str(proj), "prepare", str(vp), *extra_args])
            if not rp["ok"]:
                if allow_no_extensions and _is_no_extensions_error(rp["stderr"]):
                    return _summary(True, [], {"skipped": "no_extensions_feature"}, skipped=True)
                return _summary(False, [f"g10.prepare_{mode_tag}: rc={rp['rc']} {rp['stderr'].strip()[:180]}"])
            errors.extend(validate_stats_line(rp["stderr"], expect_token="sandbox=enforced", forbid_token="sandbox=unsandboxed_dev", label=f"g10.prepare_{mode_tag}"))

        view_path = Path(td) / "view_calls.json"

        r_prev = run_cmd(cli, [str(view_path), "preview"])
        m = GRANT_RE.search(r_prev["stdout"])
        if not r_prev["ok"] or not m:
            return _summary(False, errors + [f"g10.preview: missing SHA-256 grant"])
        grant = m.group(1)

        try:
            with McpClient(cli, view_path, grant, ttl=60) as mcp:
                desc = mcp.call_tool("describe_view", {}).get("structuredContent") or {}
                view_id = desc.get("view")
                if not view_id or desc.get("root") != root_va:
                    errors.append(f"g10.describe_view: unexpected root {desc.get('root')!r} (expected {root_va!r})")
                base = {"view": view_id, "snapshot": snap, "limit": 50}
                listing = mcp.call_tool("get_listing", {**base, "representation": "instruction"}).get("structuredContent") or {}
                recs = listing.get("records") or []
                if not recs:
                    errors.append("g10.get_listing: zero instruction records returned")
                else:
                    rid = recs[0].get("id")
                    got = mcp.call_tool("get_evidence", {"view": view_id, "snapshot": snap, "fact": rid}).get("structuredContent") or {}
                    if not got or not got.get("records"):
                        errors.append(f"g10.get_evidence: empty result for {rid!r}")
                    refs = mcp.call_tool("list_references", {"view": view_id, "snapshot": snap, "entity": rid, "direction": "out"}).get("structuredContent") or {}
                    if not isinstance(refs.get("records"), list):
                        errors.append(f"g10.list_references: missing records list for {rid!r}")
                ents = mcp.call_tool("list_entities", {**base, "kind": "function"}).get("structuredContent") or {}
                if not isinstance(ents.get("records"), list):
                    errors.append("g10.list_entities: missing records list")
        except RuntimeError as exc:
            msg = str(exc)
            if allow_no_extensions and _is_no_extensions_error(msg):
                return _summary(True, [], {"skipped": "no_extensions_feature", "reason": msg[:120]}, skipped=True)
            errors.append(f"g10.mcp: {msg}")

    return _summary(not errors, errors)


# ---------------------------------------------------------------------------
# Self-test: 30 deterministic synthetic negative-detector checks
# ---------------------------------------------------------------------------

def _mk_sandbox_ok(host_os: str = "windows") -> dict[str, Any]:
    mechs = ["AppContainer", "JobObject", "HandleList"] if host_os == "windows" else ["Landlock", "Seccomp", "rlimit"]
    return {
        "schema": SCHEMA_SANDBOX_CHECK,
        "host_os": host_os,
        "host_arch": "x86_64",
        "status": "enforced",
        "mechanisms": mechs,
        "untested_hosts": ["macos-arm64"],
        "all_passed": True,
        "checks": {name: {"passed": True, "detail": "ok"} for name in REQUIRED_CHECKS},
    }


def run_self_test() -> int:
    detectors: list[tuple[str, bool]] = []

    def check(name: str, caught: bool) -> None:
        detectors.append((name, bool(caught)))

    ok_win = _mk_sandbox_ok("windows")
    ok_lin = _mk_sandbox_ok("linux")
    check("01_clean_windows_sandbox_check_accepted", not validate_sandbox_check(ok_win))
    check("02_clean_linux_sandbox_check_accepted", not validate_sandbox_check(ok_lin))

    d = copy.deepcopy(ok_win); d["schema"] = "revium.wrong/1"
    check("03_wrong_sandbox_schema_rejected", bool(validate_sandbox_check(d)))

    d = copy.deepcopy(ok_win); d["status"] = "unsupported"
    check("04_status_unsupported_rejected", bool(validate_sandbox_check(d)))

    d = copy.deepcopy(ok_win); d["status"] = "failed"
    check("05_status_failed_rejected", bool(validate_sandbox_check(d)))

    d = copy.deepcopy(ok_win); d["all_passed"] = False
    check("06_all_passed_false_rejected", bool(validate_sandbox_check(d)))

    d = copy.deepcopy(ok_win); d["mechanisms"] = []
    check("07_empty_mechanisms_rejected", bool(validate_sandbox_check(d)))

    d = copy.deepcopy(ok_win); d["mechanisms"] = ["JobObject"]
    check("08_incomplete_windows_mechanisms_rejected", bool(validate_sandbox_check(d)))

    d = copy.deepcopy(ok_lin); d["mechanisms"] = ["Seccomp"]
    check("09_incomplete_linux_mechanisms_rejected", bool(validate_sandbox_check(d)))

    d = copy.deepcopy(ok_win); d["untested_hosts"] = []
    check("10_missing_macos_arm64_untested_host_rejected", bool(validate_sandbox_check(d)))

    # 11..19: every single one of the 9 probes failing must be caught
    for idx, cname in enumerate(REQUIRED_CHECKS, start=11):
        d = copy.deepcopy(ok_win)
        d["checks"][cname]["passed"] = False
        check(f"{idx:02d}_probe_false_{cname}_rejected", bool(validate_sandbox_check(d)))

    # 20..22: --stats & dev warning detectors
    check("20_missing_sandbox_enforced_token_rejected", bool(validate_stats_line("worker pid=1 elapsed_ms=5", expect_token="sandbox=enforced")))
    check("21_dev_token_leaked_in_enforced_mode_rejected", bool(validate_stats_line("worker sandbox=enforced sandbox=unsandboxed_dev", expect_token="sandbox=enforced", forbid_token="sandbox=unsandboxed_dev")))
    check("22_dev_mode_missing_warning_rejected", bool(validate_dev_warning("worker sandbox=unsandboxed_dev")))

    # 23..26: crash, panic, timeout, empty stderr detectors
    check("23_panic_marker_detected", bool(validate_non_panic_result({"rc": 1, "stderr": "thread 'main' panicked at foo.rs:1", "stdout": "", "elapsed_ms": 10, "timed_out": False}, label="t")))
    check("24_exit_101_detected", bool(validate_non_panic_result({"rc": 101, "stderr": "boom", "stdout": "", "elapsed_ms": 10, "timed_out": False}, label="t")))
    check("25_timeout_detected", bool(validate_non_panic_result({"rc": -1, "stderr": "timeout", "stdout": "", "elapsed_ms": 6000, "timed_out": True}, label="t", max_ms=5000)))
    check("26_empty_stderr_on_error_detected", bool(validate_non_panic_result({"rc": 1, "stderr": "", "stdout": "", "elapsed_ms": 10, "timed_out": False}, label="t", require_nonzero_stderr=True)))

    # 27..28: raw ESC byte & project recovery detectors
    check("27_raw_esc_byte_leak_detected", bool(validate_no_raw_esc(b"sym_\x1b[31mINJECT")))
    check("28_corrupted_project_note_detected", bool(validate_project_recovery("renamed_ok", note_text="canary_note", rename_to="renamed_ok")))

    # 29..30: llil_trace_summary & movsd_controls detectors
    check("29_llil_trace_diff_nonzero_rejected", bool(validate_llil_trace_summary(
        {"schema": SCHEMA_LLIL_TRACE, "r41811_vs_r41812_diffs": 1, "counts": {}},
        {"schema": SCHEMA_LLIL_TRACE, "r41811_vs_r41812_diffs": 0, "matched_both": 11170, "both_concrete": 10627, "both_opaque": 7, "trace_concrete_llil_opaque": 142, "trace_opaque_llil_concrete": 394, "llil_only": 1239, "trace_only": 0},
    )))
    check("30_movsd_missing_negative_control_rejected", bool(validate_movsd_controls(
        {"schema": SCHEMA_MOVSD_CONTROLS, "upper64_canary": "0xdeadbeefcafebabe", "ieee754_vectors": [], "positive_stores": [], "sibling_boundary_controls": [], "negative_controls": []},
        {"schema": SCHEMA_MOVSD_CONTROLS, "upper64_canary": "0xdeadbeefcafebabe", "min_vectors": 8, "min_positive_stores": 9, "min_sibling_controls": 6, "min_negative_controls": 9},
    )))

    passed = sum(1 for _, ok in detectors if ok)
    total = len(detectors)
    for name, ok in detectors:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    print(f"Self-test: {passed}/{total} detectors passed")
    return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind scorer for Revium R4.18.13 ('Worker isolation').")
    parser.add_argument("--cli", "--revium", dest="cli", type=Path, help="Path to revium CLI binary")
    parser.add_argument("--output", "--out", dest="output", type=Path, help="Optional JSON output report path")
    parser.add_argument("--fixtures-dir", type=Path, default=DEFAULT_FIXTURES_DIR)
    parser.add_argument("--corpus-dir", type=Path, default=DEFAULT_CORPUS_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--allow-no-extensions", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if args.cli is None:
        parser.error("--cli / --revium is required unless --self-test is set")
    if not args.cli.exists():
        print(f"Error: CLI binary not found: {args.cli}", file=sys.stderr)
        return 2

    ref = json.loads(args.reference.read_text(encoding="utf-8"))

    runners = [
        ("g1_sandbox_self_test", lambda: eval_g1_sandbox_self_test(args.cli)),
        ("g2_worker_mode_parity", lambda: eval_g2_worker_mode_parity(args.cli, args.fixtures_dir, ref)),
        ("g3_plugin_and_prepare_isolation", lambda: eval_g3_plugin_and_prepare_isolation(args.cli, args.fixtures_dir, ref, allow_no_extensions=args.allow_no_extensions)),
        ("g4_project_recovery_after_failure", lambda: eval_g4_project_recovery_after_failure(args.cli, args.fixtures_dir, ref)),
        ("g5_malformed_elf_corpus", lambda: eval_g5_malformed_elf_corpus(args.cli, args.corpus_dir)),
        ("g6_malformed_pe_pdb_corpus", lambda: eval_g6_malformed_pe_pdb_corpus(args.cli, args.corpus_dir)),
        ("g7_malformed_view_and_control_escaping", lambda: eval_g7_malformed_view_and_control_escaping(args.cli, args.fixtures_dir, args.corpus_dir, ref)),
        ("g8_fail_closed_and_dev_profile", lambda: eval_g8_fail_closed_and_dev_profile(args.cli, args.fixtures_dir, ref)),
        ("g9_llil_trace_and_movsd_controls", lambda: eval_g9_llil_trace_and_movsd_controls(ref)),
        ("g10_live_mcp_sandboxed_parity", lambda: eval_g10_live_mcp_sandboxed_parity(args.cli, args.fixtures_dir, ref, allow_no_extensions=args.allow_no_extensions)),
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
        "suite": "r4.18.13",
        "cli": str(args.cli),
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
