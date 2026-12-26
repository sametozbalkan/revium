#!/usr/bin/env python3
"""Independent blind scorer for R4.18.16 (16A Analysis Performance + 16B Navigation & Evidence).

Pure Python 3 stdlib — zero external packages. Windows & Unix compatible.
Supports:
- `--self-test`: runs 40 deterministic negative-detector checks.
- `--revium <path>` (alias `--cli`) / `--out <path>` (alias `--output`):
  evaluates all 10 frozen blind control groups (`g1`–`g10`).
- `--baseline <path>` (default: `target/r41815-baseline-revium.exe`) and
  optional `--baseline-r41814 <path>`.
- `--fixtures <dir>` (default: `target/r41816-fixtures`).
- `--full-corpus`: enables real-world `target/r410/{lua,minigzip}` checks
  (`K3` `0x4046c0 -> 0x404760` + paired `lua_43` / `minigzip_136` timing & parity).
- `--allow-no-extensions`: marks live stdio MCP checks skipped cleanly on hosts
  built without `--features extensions`.
- `--run-desktop-tests`: optionally runs authoritative Rust desktop unit tests
  (`desktop::routes` and `desktop::functions::tests::cancel_`).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_FIXTURES_DIR = Path("target/r41816-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"
DEFAULT_BASELINE = Path("target/r41815-baseline-revium.exe")

EXPECTED_ANALYSIS_VERSION = 23
EXPECTED_SCHEMA_VERSION = 5
EXPECTED_SUMMARY_SCHEMA = "revium.summary/1"
EXPECTED_LOOKUP_SCHEMA = "revium.lookup/1"
EXPECTED_VIEW_SCHEMA = "revium.view/1"
EXPECTED_PAGE_SCHEMA = "revium.page/1"

REQUIRED_16A_METRICS = (
    "analysis_ms",
    "verification_ms",
    "serialization_ms",
    "summary_builds",
    "facts_read",
    "bytes_verified",
)
DESKTOP_RUST_TEST_FILTERS = [
    "desktop::routes",
    "desktop::functions::tests::cancel_",
]

SNAPSHOT_RE = re.compile(r"Snapshot\s+([0-9a-f]{64})")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
VIEW_SHA_RE = re.compile(r"View SHA-256\s+([0-9a-f]{64})")
SNAP_ID_RE = re.compile(r"Snapshot ID\s+([0-9a-f]{64})")
IMG_SHA_RE = re.compile(r"Image SHA-256\s+([0-9a-f]{64})")
GRANT_RE = re.compile(r"(?:^|\n)SHA-256\s+([0-9a-f]{64})")
WORKER_STARTUP_RE = re.compile(r"worker_startup_ms=(\d+)")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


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


def parse_file_off(val: Any) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        return val
    if isinstance(val, str):
        s = val.strip().lower()
        try:
            return int(s, 16) if s.startswith("0x") else int(s, 10)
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
            "timed_out": True,
            "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
        }
    return {
        "ok": proc.returncode == 0,
        "rc": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": False,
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
        rows: list[dict[str, Any]] = []
        if "analysis_cache" in tables:
            cols = [r[1] for r in con.execute("PRAGMA table_info(analysis_cache)").fetchall()]
            if {"analysis_version", "query_kind", "scope", "flags_hash", "payload", "payload_sha256", "last_used"}.issubset(cols):
                for av, qk, sc, fh, pl, ps, lu in con.execute(
                    "SELECT analysis_version, query_kind, scope, flags_hash, payload, payload_sha256, last_used "
                    "FROM analysis_cache ORDER BY analysis_version, query_kind, scope, flags_hash"
                ).fetchall():
                    actual_sha = hashlib.sha256(pl).hexdigest() if isinstance(pl, (bytes, bytearray)) else ""
                    rows.append({
                        "analysis_version": av,
                        "query_kind": qk,
                        "scope": sc,
                        "flags_hash": fh,
                        "payload_len": len(pl) if pl is not None else 0,
                        "sha_ok": actual_sha == ps,
                        "last_used": lu,
                    })
        return {
            "user_version": user_version,
            "row_count": len(rows),
            "analysis_versions": sorted({r["analysis_version"] for r in rows}),
            "corrupt_rows": sum(1 for r in rows if not r["sha_ok"] or r["payload_len"] == 0),
            "rows": rows,
        }
    finally:
        con.close()


# ---------------------------------------------------------------------------
# Live stdio MCP Client (strictly real MCP protocol)
# ---------------------------------------------------------------------------

class McpClient:
    def __init__(self, cli: Path, view_path: Path, grant: str, ttl: int = 60) -> None:
        self.cli = cli
        self.view_path = view_path
        self.grant = grant
        self.ttl = ttl
        self.proc: subprocess.Popen[str] | None = None
        self._id = 0
        self.call_count = 0
        self.response_bytes = 0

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
                "clientInfo": {"name": "revium-r41816-scorer", "version": "1.0"},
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
        self.response_bytes += len(line.encode("utf-8"))
        return json.loads(line)

    def call_tool_raw(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self.call_count += 1
        return self.request("tools/call", {"name": name, "arguments": arguments})

    def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        resp = self.call_tool_raw(name, arguments)
        if "error" in resp:
            return None, str(resp["error"].get("message") or resp["error"])
        res = resp.get("result") or {}
        if res.get("isError"):
            content = res.get("content") or []
            txt = content[0].get("text", "") if content and isinstance(content[0], dict) else str(res)
            return None, txt
        return res.get("structuredContent") or {}, None


# ---------------------------------------------------------------------------
# Pure Validators (shared between live checks & 40 --self-test detectors)
# ---------------------------------------------------------------------------

def canonical_batch_map(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for e in doc.get("entries") or []:
        if not isinstance(e, dict):
            continue
        va = norm_hex(e.get("va"))
        if not va:
            continue
        out[va] = {
            "status": e.get("status"),
            "stack_summary": e.get("stack_summary"),
            "diagnostics": e.get("diagnostics") or e.get("stop_diagnostics"),
            "error": e.get("error"),
            "spans": e.get("spans"),
            "partial_rows": e.get("partial_rows"),
        }
    return out


def validate_batch_parity(
    ref_doc: dict[str, Any],
    cand_doc: dict[str, Any],
    *,
    label: str = "parity",
) -> list[str]:
    rmap = canonical_batch_map(ref_doc)
    cmap = canonical_batch_map(cand_doc)
    errors: list[str] = []
    if set(rmap.keys()) != set(cmap.keys()):
        errors.append(f"{label}: VA set mismatch ref={sorted(rmap)} cand={sorted(cmap)}")
        return errors
    for va in sorted(rmap):
        r, c = rmap[va], cmap[va]
        if r["status"] != c["status"]:
            errors.append(f"{label}[{va}]: status mismatch {r['status']!r} != {c['status']!r}")
        if r["stack_summary"] != c["stack_summary"]:
            errors.append(f"{label}[{va}]: stack_summary mismatch")
        if r["diagnostics"] != c["diagnostics"]:
            errors.append(f"{label}[{va}]: diagnostics mismatch")
        if r["error"] != c["error"]:
            errors.append(f"{label}[{va}]: error mismatch")
        if r["spans"] != c["spans"]:
            errors.append(f"{label}[{va}]: spans mismatch")
        if r["partial_rows"] != c["partial_rows"]:
            errors.append(f"{label}[{va}]: partial_rows mismatch")
    return errors


def validate_cache_invalidation(
    ver_after: dict[str, Any],
    show_stdout: str,
    *,
    note_text: str,
    rename_to: str,
    poisoned_last_used_before: list[int],
    poisoned_last_used_after: list[int],
    matches_nocache: bool,
    twin_differs: bool,
    label: str = "cache_inv",
) -> list[str]:
    errors: list[str] = []
    if ver_after.get("user_version") != EXPECTED_SCHEMA_VERSION:
        errors.append(f"{label}: user_version expected {EXPECTED_SCHEMA_VERSION}, got {ver_after.get('user_version')!r}")
    if EXPECTED_ANALYSIS_VERSION not in (ver_after.get("analysis_versions") or []):
        errors.append(f"{label}: missing analysis_version {EXPECTED_ANALYSIS_VERSION}")
    if poisoned_last_used_after != poisoned_last_used_before:
        errors.append(f"{label}: poisoned stale row last_used mutated ({poisoned_last_used_before} -> {poisoned_last_used_after})")
    if not matches_nocache:
        errors.append(f"{label}: post-poison result did not match fresh --no-cache")
    if not twin_differs:
        errors.append(f"{label}: mutated twin image falsely reused base analysis output")
    if note_text not in show_stdout or rename_to not in show_stdout:
        errors.append(f"{label}: analyst note or rename lost after invalidation")
    return errors


def validate_cancel_budget_outcome(
    doc: dict[str, Any] | None,
    sqlite_state: dict[str, Any] | None,
    *,
    expect_not_ready: bool = True,
    allowed_statuses: tuple[str, ...] = ("cancelled", "timeout", "partial", "error"),
    target_va: str | None = None,
    label: str = "cancel_budget",
) -> list[str]:
    if not isinstance(doc, dict):
        return [f"{label}: missing or malformed JSON envelope"]
    errors: list[str] = []
    entries = doc.get("entries")
    summary = doc.get("summary")
    if not isinstance(entries, list) or not isinstance(summary, dict):
        return [f"{label}: envelope missing entries/summary"]
    if target_va is not None:
        want = norm_hex(target_va)
        matched = [e for e in entries if isinstance(e, dict) and norm_hex(e.get("va")) == want]
        if not matched:
            return [f"{label}: target entry {target_va} missing from envelope"]
        statuses = [str(e.get("status", "")).lower() for e in matched]
    else:
        statuses = [str(e.get("status", "")).lower() for e in entries if isinstance(e, dict)]
    if expect_not_ready and any(s == "ready" for s in statuses):
        errors.append(f"{label}: bounded/cancelled entry falsely reported status='ready'")
    if expect_not_ready and statuses and not any(s in allowed_statuses for s in statuses):
        errors.append(f"{label}: expected status in {allowed_statuses}, got {statuses!r}")
    if sqlite_state is not None and sqlite_state.get("corrupt_rows", 0) > 0:
        errors.append(f"{label}: SQLite analysis_cache contains {sqlite_state['corrupt_rows']} corrupt/partial row(s)")
    return errors


def validate_timing_record(
    rec: dict[str, Any],
    *,
    require_16a_metrics: bool = True,
    require_worker_startup: bool = False,
    label: str = "timing",
) -> list[str]:
    errors: list[str] = []
    for k in ("exe_sha256", "cache_state", "order", "median_ms", "min_ms", "max_ms"):
        if k not in rec or rec[k] is None:
            errors.append(f"{label}: missing provenance/timing field {k!r}")
    for k in ("median_ms", "min_ms", "max_ms"):
        v = rec.get(k)
        if not isinstance(v, (int, float)) or v < 0:
            errors.append(f"{label}: invalid {k}={v!r}")
    if isinstance(rec.get("min_ms"), (int, float)) and isinstance(rec.get("max_ms"), (int, float)):
        if rec["max_ms"] < rec["min_ms"]:
            errors.append(f"{label}: max_ms < min_ms")
    if rec.get("semantic_parity_ok") is not True:
        errors.append(f"{label}: timed candidate failed semantic parity check")
    if require_16a_metrics:
        m = rec.get("metrics")
        if not isinstance(m, dict):
            errors.append(f"{label}: missing decompile-all metrics object")
        else:
            for mk in REQUIRED_16A_METRICS:
                if mk not in m or not isinstance(m[mk], int) or m[mk] < 0:
                    errors.append(f"{label}: metrics.{mk} missing or invalid ({m.get(mk)!r})")
    if require_worker_startup:
        ws = rec.get("worker_startup_ms")
        if not isinstance(ws, int) or ws < 0:
            errors.append(f"{label}: missing/invalid worker_startup_ms ({ws!r})")
    return errors


def validate_summary_and_stop(
    doc: dict[str, Any],
    *,
    expected_root: str,
    expected_stop_va: str | None = None,
    forbidden_callee_vas: list[str] | None = None,
    expected_image_digest: str | None = None,
    binary_bytes: bytes | None = None,
    expected_stop_bytes_hex: str | None = None,
    is_mcp: bool = False,
    mcp_calls: int | None = None,
    mcp_bytes: int | None = None,
    max_mcp_calls: int = 3,
    max_mcp_bytes: int = 20_000,
    label: str = "summary",
) -> list[str]:
    errors: list[str] = []
    if not is_mcp and doc.get("schema") != EXPECTED_SUMMARY_SCHEMA:
        errors.append(f"{label}: schema expected {EXPECTED_SUMMARY_SCHEMA!r}, got {doc.get('schema')!r}")
    if norm_hex(doc.get("root")) != norm_hex(expected_root):
        errors.append(f"{label}: root expected {expected_root!r}, got {doc.get('root')!r}")
    if expected_image_digest is not None and doc.get("image_digest") != expected_image_digest:
        errors.append(f"{label}: image_digest mismatch")
    diags = doc.get("diagnostics")
    if not isinstance(diags, list):
        errors.append(f"{label}: missing diagnostics list")
        diags = []
    if "assumptions" not in doc or not isinstance(doc.get("assumptions"), dict):
        errors.append(f"{label}: missing assumptions object")
    if "counts" not in doc or not isinstance(doc.get("counts"), dict):
        errors.append(f"{label}: missing counts object")
    if "truncated" not in doc or not isinstance(doc.get("truncated"), dict):
        errors.append(f"{label}: missing truncated object")

    for d in diags:
        if not isinstance(d, dict):
            continue
        reason = str(d.get("reason", "")).lower()
        if "truncat" in reason and d.get("va") is not None:
            errors.append(f"{label}: truncation notice illegally cited as stop diagnostic: {d!r}")

    if expected_stop_va is not None:
        exp_norm = norm_hex(expected_stop_va)
        matched = [d for d in diags if isinstance(d, dict) and norm_hex(d.get("va")) == exp_norm]
        if not matched:
            errors.append(f"{label}: missing expected stop diagnostic at {expected_stop_va} (got {[d.get('va') for d in diags if isinstance(d, dict)]!r})")
        else:
            stop = matched[0]
            if not stop.get("insn_id"):
                errors.append(f"{label}: stop diagnostic missing insn_id")
            span = stop.get("span")
            if not isinstance(span, dict) or not isinstance(span.get("file"), int) or not isinstance(span.get("length"), int):
                errors.append(f"{label}: stop diagnostic missing integer span {{file, length}}: {span!r}")
            elif binary_bytes is not None:
                foff, length = span["file"], span["length"]
                actual_hex = binary_bytes[foff : foff + length].hex()
                if expected_stop_bytes_hex is not None and actual_hex != expected_stop_bytes_hex:
                    errors.append(f"{label}: reopened file span bytes mismatch ({actual_hex} != {expected_stop_bytes_hex})")
        for bad_va in forbidden_callee_vas or []:
            if any(isinstance(d, dict) and norm_hex(d.get("va")) == norm_hex(bad_va) for d in diags):
                errors.append(f"{label}: unrelated lower callee VA {bad_va} cited as stop diagnostic")

    if mcp_calls is not None and mcp_calls > max_mcp_calls:
        errors.append(f"{label}: MCP call count {mcp_calls} exceeded budget {max_mcp_calls}")
    if mcp_bytes is not None and mcp_bytes > max_mcp_bytes:
        errors.append(f"{label}: MCP bytes {mcp_bytes} exceeded budget {max_mcp_bytes}")
    return errors


def validate_reopened_insn_bytes(
    rec: dict[str, Any],
    binary_bytes: bytes,
    *,
    expected_va: str,
    expected_bytes_hex: str | None = None,
    label: str = "reopen_insn",
) -> list[str]:
    errors: list[str] = []
    if norm_hex(rec.get("va")) != norm_hex(expected_va):
        errors.append(f"{label}: va expected {expected_va!r}, got {rec.get('va')!r}")
    span = rec.get("span")
    if not isinstance(span, dict):
        return errors + [f"{label}: instruction record missing span"]
    foff = parse_file_off(span.get("file"))
    length = span.get("length")
    if foff is None or not isinstance(length, int) or length <= 0:
        return errors + [f"{label}: invalid span {span!r}"]
    if foff + length > len(binary_bytes):
        return errors + [f"{label}: span exceeds binary size"]
    actual = binary_bytes[foff : foff + length].hex()
    if expected_bytes_hex is not None and actual != expected_bytes_hex:
        errors.append(f"{label}: binary bytes mismatch ({actual} != {expected_bytes_hex})")
    return errors


def validate_lookup_page_and_errors(
    *,
    missing_va_resp: dict[str, Any] | None,
    missing_id_resp: dict[str, Any] | None,
    cross_snap_err: str | None,
    bad_grant_rejected: bool,
    tampered_cursor_err: str | None,
    capped_page: dict[str, Any] | None,
    label: str = "lookup_bounds",
) -> list[str]:
    errors: list[str] = []
    if not isinstance(missing_va_resp, dict) or (missing_va_resp.get("records") or []) != [] or missing_va_resp.get("truncated") is not False:
        errors.append(f"{label}: nonexistent VA did not return empty non-truncated page")
    if not isinstance(missing_id_resp, dict) or (missing_id_resp.get("records") or []) != [] or missing_id_resp.get("truncated") is not False:
        errors.append(f"{label}: nonexistent ID did not return empty non-truncated page")
    if not cross_snap_err or "OUT_OF_SCOPE" not in cross_snap_err:
        errors.append(f"{label}: cross-snapshot citation was not rejected with OUT_OF_SCOPE (got {cross_snap_err!r})")
    if not bad_grant_rejected:
        errors.append(f"{label}: invalid grant SHA-256 was not rejected")
    if not tampered_cursor_err or "INVALID_CURSOR" not in tampered_cursor_err:
        errors.append(f"{label}: tampered cursor was not rejected with INVALID_CURSOR (got {tampered_cursor_err!r})")
    if not isinstance(capped_page, dict) or capped_page.get("truncated") is not True or not capped_page.get("next_cursor"):
        errors.append(f"{label}: capped page missing truncated=true and next_cursor")
    return errors


def validate_digest_distinction(
    *,
    image_digest: str | None,
    snapshot_id: str | None,
    view_id: str | None,
    view_id_alt: str | None = None,
    image_digest_alt: str | None = None,
    snapshot_id_alt: str | None = None,
    label: str = "digests",
) -> list[str]:
    errors: list[str] = []
    for name, val in (("image_digest", image_digest), ("snapshot_id", snapshot_id), ("view_id", view_id)):
        if not isinstance(val, str) or not HEX64_RE.match(val):
            errors.append(f"{label}: {name} missing or invalid 64-hex SHA-256: {val!r}")
    if image_digest and snapshot_id and image_digest == snapshot_id:
        errors.append(f"{label}: image_digest aliased to snapshot_id")
    if snapshot_id and view_id and snapshot_id == view_id:
        errors.append(f"{label}: snapshot_id aliased to view_id")
    if image_digest and view_id and image_digest == view_id:
        errors.append(f"{label}: image_digest aliased to view_id")
    if view_id_alt is not None:
        if view_id_alt == view_id:
            errors.append(f"{label}: view_id did not change after changing view option")
        if image_digest_alt is not None and image_digest_alt != image_digest:
            errors.append(f"{label}: image_digest changed across view-only option change")
        if snapshot_id_alt is not None and snapshot_id_alt != snapshot_id:
            errors.append(f"{label}: snapshot_id changed across view-only option change")
    return errors


def validate_pe_imports_and_elf_negative(
    *,
    pe_summary: dict[str, Any],
    pe_describe_summary: dict[str, Any] | None,
    expected_libs: list[str],
    expected_indirect_va: str,
    elf_summary: dict[str, Any],
    label: str = "imports",
) -> list[str]:
    errors: list[str] = []
    assump = pe_summary.get("assumptions") or {}
    imp_calls = assump.get("imported_calls") or []
    seen_libs = {str(c.get("library")) for c in imp_calls if isinstance(c, dict) and c.get("library")}
    for lib in expected_libs:
        if lib not in seen_libs:
            errors.append(f"{label}: PE summary missing imported library {lib!r} (got {sorted(seen_libs)})")
    unres = [norm_hex(v) for v in (assump.get("unresolved_indirect_calls") or [])]
    if norm_hex(expected_indirect_va) not in unres:
        errors.append(f"{label}: PE summary missing unresolved indirect call {expected_indirect_va!r}")
    if pe_describe_summary is not None:
        mcp_libs = set(((pe_describe_summary.get("assumptions") or {}).get("imported_call_libs") or []))
        for lib in expected_libs:
            if lib not in mcp_libs:
                errors.append(f"{label}: MCP describe_view missing imported_call_libs entry {lib!r}")
    elf_calls = (elf_summary.get("assumptions") or {}).get("imported_calls") or []
    for c in elf_calls:
        if isinstance(c, dict) and c.get("library") is not None and str(c.get("library")).lower().endswith(".dll"):
            errors.append(f"{label}: ELF negative control fabricated PE DLL library {c.get('library')!r}")
    return errors


def validate_lookup_boundaries(
    *,
    exact_doc: dict[str, Any],
    interior_doc: dict[str, Any],
    end_doc: dict[str, Any],
    cold_in_doc: dict[str, Any],
    owner_out_doc: dict[str, Any],
    expected_leaf_va: str,
    expected_leaf_end_va: str,
    expected_cold_va: str,
    expected_owners: list[str],
    label: str = "range_lookup",
) -> list[str]:
    errors: list[str] = []
    for name, doc in (("exact", exact_doc), ("interior", interior_doc), ("end", end_doc), ("cold_in", cold_in_doc), ("owner_out", owner_out_doc)):
        if doc.get("schema") != EXPECTED_LOOKUP_SCHEMA:
            errors.append(f"{label}.{name}: schema expected {EXPECTED_LOOKUP_SCHEMA!r}, got {doc.get('schema')!r}")

    leaf_norm = norm_hex(expected_leaf_va)
    exact_entries = [norm_hex(v) for v in (exact_doc.get("exact_entries") or [])]
    if leaf_norm not in exact_entries:
        errors.append(f"{label}: exact_entries missing {expected_leaf_va!r}: {exact_entries!r}")

    int_exact = [norm_hex(v) for v in (interior_doc.get("exact_entries") or [])]
    if leaf_norm in int_exact:
        errors.append(f"{label}: interior VA falsely appeared in exact_entries")
    int_owners = [norm_hex(v) for v in (interior_doc.get("containing_owners") or [])]
    if leaf_norm not in int_owners:
        errors.append(f"{label}: interior VA missing owner {expected_leaf_va!r} in containing_owners")

    end_norm = norm_hex(expected_leaf_end_va)
    for row in (end_doc.get("containing") or []):
        if isinstance(row, dict) and norm_hex(row.get("owner")) == leaf_norm and norm_hex(row.get("end")) == end_norm:
            errors.append(f"{label}: half-open exclusive end {expected_leaf_end_va!r} falsely included in containing")

    in_xrefs = cold_in_doc.get("xrefs_in") or []
    if len(in_xrefs) < len(expected_owners):
        errors.append(f"{label}: cold fragment expected >= {len(expected_owners)} incoming xrefs, got {len(in_xrefs)}")
    out_xrefs = owner_out_doc.get("xrefs_out") or []
    cold_norm = norm_hex(expected_cold_va)
    if not any(isinstance(x, dict) and norm_hex(x.get("to")) == cold_norm for x in out_xrefs):
        errors.append(f"{label}: owner outgoing xrefs missing target {expected_cold_va!r}")
    return errors


def validate_desktop_attestation(
    *,
    route_parity_ok: bool,
    cancel_resume_state: dict[str, Any],
    label: str = "desktop",
) -> list[str]:
    errors: list[str] = []
    if not route_parity_ok:
        errors.append(f"{label}: indexed crossing routes did not match full scan")
    for k in ("snapshot_id", "selection", "history", "draft_edits"):
        if k not in cancel_resume_state or not cancel_resume_state[k]:
            errors.append(f"{label}: cancel/resume attestation missing preserved {k!r}")
    return errors


# ---------------------------------------------------------------------------
# Helpers for live groups
# ---------------------------------------------------------------------------

def _prepare_and_preview(
    cli: Path,
    proj: Path,
    view_path: Path,
    start_va: str,
    *,
    extra_args: list[str] | None = None,
) -> tuple[str | None, dict[str, str], str | None]:
    args = [str(proj), "prepare", str(view_path), "--start", start_va] + (extra_args or [])
    rp = run_cmd(cli, args)
    if not rp["ok"]:
        return None, {}, f"prepare failed (rc={rp['rc']}): {rp['stderr'].strip()[:200]}"
    rprev = run_cmd(cli, [str(view_path), "preview"])
    if not rprev["ok"]:
        return None, {}, f"preview failed (rc={rprev['rc']}): {rprev['stderr'].strip()[:200]}"
    out = rprev["stdout"]
    digests: dict[str, str] = {}
    for key, pat in (
        ("view_id", VIEW_SHA_RE),
        ("snapshot_id", SNAP_ID_RE),
        ("image_digest", IMG_SHA_RE),
        ("grant", GRANT_RE),
    ):
        m = pat.search(out)
        if m:
            digests[key] = m.group(1)
    grant = digests.get("grant") or digests.get("view_id")
    if not grant:
        return None, digests, "preview missing SHA-256 grant line"
    return grant, digests, None


# ---------------------------------------------------------------------------
# 10 Frozen Blind Control Groups
# ---------------------------------------------------------------------------

def eval_g1_16a_semantic_parity(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    for tag, fname in (("elf", "p1_batch_parity.elf"), ("pe", "p1_batch_parity.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        vas = [fx["functions"][k]["va_hex"] for k in ("root_a", "root_b", "root_diag", "shared_helper", "leaf_pure")]
        rev_vas = list(reversed(vas))

        r_sh = run_cmd(cli, [str(bpath), "decompile-all", "--starts", ",".join(vas), "--partial", "--json"])
        r_ns = run_cmd(cli, [str(bpath), "decompile-all", "--starts", ",".join(vas), "--partial", "--no-shared-summaries", "--json"])
        r_rv = run_cmd(cli, [str(bpath), "decompile-all", "--starts", ",".join(rev_vas), "--partial", "--json"])
        d_sh, e_sh = load_json_stdout(r_sh, f"g1.{tag}.shared")
        d_ns, e_ns = load_json_stdout(r_ns, f"g1.{tag}.no_shared")
        d_rv, e_rv = load_json_stdout(r_rv, f"g1.{tag}.reversed")
        for err in (e_sh, e_ns, e_rv):
            if err:
                errors.append(err)
        if d_sh and d_ns:
            errors.extend(validate_batch_parity(d_sh, d_ns, label=f"g1.{tag}.shared_vs_noshared"))
        if d_sh and d_rv:
            errors.extend(validate_batch_parity(d_sh, d_rv, label=f"g1.{tag}.fwd_vs_rev"))

        # Check isolated explain --json status & stack_memory parity on root_a
        ra_va = fx["functions"]["root_a"]["va_hex"]
        r_ex = run_cmd(cli, [str(bpath), "explain", "--start", ra_va, "--json"])
        d_ex, e_ex = load_json_stdout(r_ex, f"g1.{tag}.explain_root_a")
        if e_ex or d_ex is None:
            errors.append(e_ex or f"g1.{tag}.explain_root_a missing")
        elif d_sh:
            entry = canonical_batch_map(d_sh).get(norm_hex(ra_va) or "")
            if entry is None:
                errors.append(f"g1.{tag}: root_a missing from batch output")
            elif entry["status"] != "ready":
                errors.append(f"g1.{tag}: root_a expected ready, got {entry['status']!r}")
            if not isinstance(d_ex.get("stack_memory"), dict):
                errors.append(f"g1.{tag}: explain missing stack_memory")

        # Project cold vs warm parity
        proj = tmp / f"g1_{tag}.revium"
        snap, imp_err = import_snapshot(cli, bpath, proj)
        if imp_err or not snap:
            errors.append(f"g1.{tag}.import: {imp_err}")
            continue
        r_cold = run_cmd(cli, [str(proj), "inspect", "decompile-all", "--starts", ",".join(vas), "--partial", "--json"])
        r_warm = run_cmd(cli, [str(proj), "inspect", "decompile-all", "--starts", ",".join(vas), "--partial", "--json"])
        d_cold, e_cold = load_json_stdout(r_cold, f"g1.{tag}.proj_cold")
        d_warm, e_warm = load_json_stdout(r_warm, f"g1.{tag}.proj_warm")
        if e_cold or e_warm:
            errors.append(e_cold or e_warm or "g1 project parity failed")
        elif d_cold and d_warm and d_sh:
            errors.extend(validate_batch_parity(d_sh, d_cold, label=f"g1.{tag}.raw_vs_cold"))
            errors.extend(validate_batch_parity(d_cold, d_warm, label=f"g1.{tag}.cold_vs_warm"))
    return _summary(not errors, errors)


def eval_g2_16a_cache_invalidation(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    for tag, base_name, mut_name in (
        ("elf", "p2_cache_invalidation.elf", "p2_cache_invalidation_mutated.elf"),
        ("pe", "p2_cache_invalidation.pe", "p2_cache_invalidation_mutated.pe"),
    ):
        base_fx = ref["fixtures"][base_name]
        mut_fx = ref["fixtures"][mut_name]
        base_path = fdir / base_fx["file"]
        mut_path = fdir / mut_fx["file"]
        va = base_fx["functions"]["caller_root"]["va_hex"]
        note_text = f"r41816_canary_note_{tag}"
        rename_to = f"r41816_custom_{tag}"

        proj_base = tmp / f"g2_{tag}_base.revium"
        proj_mut = tmp / f"g2_{tag}_mut.revium"
        snap_b, eb = import_snapshot(cli, base_path, proj_base)
        snap_m, em = import_snapshot(cli, mut_path, proj_mut)
        if eb or not snap_b or em or not snap_m:
            errors.append(f"g2.{tag}.import: {eb or em}")
            continue

        # Base vs 1-byte mutated twin must differ
        r_b = run_cmd(cli, [str(proj_base), "inspect", "explain", "--start", va, "--json"])
        r_m = run_cmd(cli, [str(proj_mut), "inspect", "explain", "--start", va, "--json"])
        d_b, e_b = load_json_stdout(r_b, f"g2.{tag}.base")
        d_m, e_m = load_json_stdout(r_m, f"g2.{tag}.mut")
        if e_b or e_m or not d_b or not d_m:
            errors.append(e_b or e_m or "g2 missing explain output")
            continue
        twin_differs = (d_b != d_m) and (snap_b != snap_m)

        # Budget/flag sensitivity check
        r_f1 = run_cmd(cli, [str(proj_base), "inspect", "decompile-all", "--starts", va, "--partial", "--max-blocks", "2", "--json"])
        r_f2 = run_cmd(cli, [str(proj_base), "inspect", "decompile-all", "--starts", va, "--partial", "--max-blocks", "1", "--json"])
        d_f1, _ = load_json_stdout(r_f1, f"g2.{tag}.flag2")
        d_f2, _ = load_json_stdout(r_f2, f"g2.{tag}.flag1")
        if d_f1 and d_f2:
            s1 = (canonical_batch_map(d_f1).get(norm_hex(va) or "") or {}).get("status")
            s2 = (canonical_batch_map(d_f2).get(norm_hex(va) or "") or {}).get("status")
            if s1 == s2 and s2 == "ready":
                errors.append(f"g2.{tag}: --max-blocks 1 did not differ from --max-blocks 2 (possible stale cache key)")

        # Analyst note + edit + poisoned v22 row
        run_cmd(cli, [str(proj_base), "note", snap_b, va, note_text])
        run_cmd(cli, [str(proj_base), "edit", snap_b, "0", va, "rename", rename_to])
        r_ref = run_cmd(cli, [str(proj_base), "inspect", "--no-cache", "explain", "--start", va, "--json"])
        d_ref, _ = load_json_stdout(r_ref, f"g2.{tag}.nocache")
        poison_bytes = b"\xde\xad\xbe\xef"
        poison_sha = hashlib.sha256(poison_bytes).hexdigest()
        before_lu: list[int] = []
        after_lu: list[int] = []
        try:
            con = sqlite3.connect(str(proj_base))
            try:
                con.execute(
                    "UPDATE analysis_cache SET analysis_version = 22, payload = ?, payload_sha256 = ?",
                    (poison_bytes, poison_sha),
                )
                con.commit()
                before_lu = [
                    r[0] for r in con.execute(
                        "SELECT last_used FROM analysis_cache WHERE analysis_version = 22 ORDER BY query_kind, scope, flags_hash"
                    ).fetchall()
                ]
            finally:
                con.close()
        except sqlite3.Error as exc:
            errors.append(f"g2.{tag}: sqlite poison failed: {exc}")

        r_after = run_cmd(cli, [str(proj_base), "inspect", "explain", "--start", va, "--json"])
        d_after, _ = load_json_stdout(r_after, f"g2.{tag}.after_poison")
        try:
            con = sqlite3.connect(f"{proj_base.resolve().as_uri()}?mode=ro", uri=True)
            try:
                after_lu = [
                    r[0] for r in con.execute(
                        "SELECT last_used FROM analysis_cache WHERE analysis_version = 22 ORDER BY query_kind, scope, flags_hash"
                    ).fetchall()
                ]
            finally:
                con.close()
        except sqlite3.Error as exc:
            errors.append(f"g2.{tag}: sqlite read failed: {exc}")

        ver_after = inspect_sqlite_cache(proj_base)
        r_show = run_cmd(cli, [str(proj_base), "show", "--snapshot", snap_b])
        errors.extend(validate_cache_invalidation(
            ver_after,
            r_show["stdout"],
            note_text=note_text,
            rename_to=rename_to,
            poisoned_last_used_before=before_lu,
            poisoned_last_used_after=after_lu,
            matches_nocache=(d_ref is not None and d_after == d_ref),
            twin_differs=twin_differs,
            label=f"g2.{tag}",
        ))
    return _summary(not errors, errors)


def eval_g3_16a_cancel_and_budget(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    for tag, fname in (("elf", "p3_cancel_budget.elf"), ("pe", "p3_cancel_budget.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        root_va = fx["functions"]["budget_root"]["va_hex"]

        # 1. --max-blocks 1
        rb = run_cmd(cli, [str(bpath), "decompile-all", "--starts", root_va, "--partial", "--max-blocks", "1", "--json"])
        db, eb = load_json_stdout(rb, f"g3.{tag}.max_blocks")
        errors.extend([eb] if eb else validate_cancel_budget_outcome(db, None, label=f"g3.{tag}.max_blocks"))

        # 2. --max-insns 1
        ri = run_cmd(cli, [str(bpath), "decompile-all", "--starts", root_va, "--partial", "--max-insns", "1", "--json"])
        di, ei = load_json_stdout(ri, f"g3.{tag}.max_insns")
        errors.extend([ei] if ei else validate_cancel_budget_outcome(di, None, label=f"g3.{tag}.max_insns"))

        # 3. Project-backed --timeout-ms 1 / budget check verifying zero corrupt SQLite rows
        proj = tmp / f"g3_{tag}.revium"
        snap, imp_err = import_snapshot(cli, bpath, proj)
        if imp_err or not snap:
            errors.append(f"g3.{tag}.import: {imp_err}")
            continue
        all_vas = ",".join(fx["functions"][k]["va_hex"] for k in sorted(fx["functions"]))
        rt = run_cmd(cli, [str(proj), "inspect", "decompile-all", "--starts", all_vas, "--partial", "--timeout-ms", "1", "--json"], timeout=15.0)
        if rt.get("timed_out"):
            errors.append(f"g3.{tag}.timeout: exceeded 15s bound with --timeout-ms 1")
        else:
            dt, et = load_json_stdout(rt, f"g3.{tag}.timeout")
            sq = inspect_sqlite_cache(proj)
            if et:
                if sq["corrupt_rows"] > 0:
                    errors.append(f"g3.{tag}.timeout: corrupt SQLite rows after failure: {sq['corrupt_rows']}")
            else:
                errors.extend(validate_cancel_budget_outcome(
                    dt,
                    sq,
                    allowed_statuses=("timeout", "cancelled", "partial"),
                    target_va=root_va,
                    label=f"g3.{tag}.timeout",
                ))
    return _summary(not errors, errors)


def eval_g4_16a_paired_timing_harness(
    cli: Path,
    baseline: Path | None,
    baseline_r41814: Path | None,
    fdir: Path,
    ref: dict[str, Any],
    *,
    full_corpus: bool,
    runs: int,
) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {"runs_per_binary": runs}
    if baseline is None or not baseline.exists():
        return _summary(False, [f"g4: baseline executable not found: {baseline}"], metrics)

    workloads: list[tuple[str, Path, list[str]]] = []
    fx = ref["fixtures"]["p1_batch_parity.elf"]
    workloads.append((
        "p1_batch_parity.elf",
        fdir / fx["file"],
        [fx["functions"][k]["va_hex"] for k in ("root_a", "root_b", "root_diag", "shared_helper", "leaf_pure")],
    ))

    if full_corpus:
        scope_tsv = Path(ref["real_world"]["scope_tsv"])
        lua_path = Path(ref["real_world"]["lua_path"])
        mg_path = Path(ref["real_world"]["minigzip_path"])
        if scope_tsv.exists() and lua_path.exists() and mg_path.exists():
            lua_vas, mg_vas = [], []
            for line in scope_tsv.read_text(encoding="utf-8").splitlines()[1:]:
                parts = line.split("\t")
                if len(parts) < 2:
                    continue
                img, va = parts[0].strip(), parts[1].strip()
                if img == "lua":
                    lua_vas.append(va)
                elif img == "minigzip":
                    mg_vas.append(va)
            lua_vas = sorted(lua_vas, key=lambda v: int(v, 16))[::16]
            mg_vas = sorted(mg_vas, key=lambda v: int(v, 16))
            if lua_vas:
                workloads.append(("lua_43", lua_path, lua_vas))
            if mg_vas:
                workloads.append(("minigzip_136", mg_path, mg_vas))

    cand_sha = sha256_file(cli)
    base_sha = sha256_file(baseline)
    metrics["candidate_sha256"] = cand_sha
    metrics["baseline_sha256"] = base_sha
    if baseline_r41814 and baseline_r41814.exists():
        metrics["baseline_r41814_sha256"] = sha256_file(baseline_r41814)

    for wname, bpath, vas in workloads:
        cand_times: list[float] = []
        base_times: list[float] = []
        last_cand_doc: dict[str, Any] | None = None
        last_base_doc: dict[str, Any] | None = None
        worker_startup_ms: int | None = None
        order: list[str] = []

        for r in range(runs):
            pair = [("candidate", cli), ("baseline", baseline)] if r % 2 == 0 else [("baseline", baseline), ("candidate", cli)]
            for who, exe in pair:
                order.append(who)
                args = [str(bpath), "--stats", "decompile-all", "--starts", ",".join(vas), "--partial", "--json"]
                res = run_cmd(exe, args, timeout=120.0)
                doc, err = load_json_stdout(res, f"g4.{wname}.{who}")
                if err:
                    errors.append(err)
                    continue
                if who == "candidate":
                    cand_times.append(res["elapsed_ms"])
                    last_cand_doc = doc
                    m = WORKER_STARTUP_RE.search(res["stderr"])
                    if m:
                        worker_startup_ms = int(m.group(1))
                else:
                    base_times.append(res["elapsed_ms"])
                    last_base_doc = doc

        parity_ok = False
        if last_cand_doc and last_base_doc:
            # Strip new 16A metrics & compare semantic map
            parity_errs = validate_batch_parity(last_base_doc, last_cand_doc, label=f"g4.{wname}.parity")
            parity_ok = not parity_errs
            errors.extend(parity_errs)

        if cand_times:
            rec: dict[str, Any] = {
                "exe_sha256": cand_sha,
                "cache_state": "raw_no_cache",
                "order": order,
                "median_ms": round(statistics.median(cand_times), 3),
                "min_ms": round(min(cand_times), 3),
                "max_ms": round(max(cand_times), 3),
                "baseline_median_ms": round(statistics.median(base_times), 3) if base_times else None,
                "semantic_parity_ok": parity_ok,
                "metrics": (last_cand_doc or {}).get("metrics"),
                "worker_startup_ms": worker_startup_ms,
            }
            metrics[wname] = rec
            errors.extend(validate_timing_record(rec, require_16a_metrics=True, require_worker_startup=True, label=f"g4.{wname}"))
    return _summary(not errors, errors, metrics)


def eval_g5_16b_compact_summary_cli_mcp(
    cli: Path,
    fdir: Path,
    ref: dict[str, Any],
    tmp: Path,
    *,
    full_corpus: bool,
    allow_no_extensions: bool,
) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    targets: list[tuple[str, Path, str, str, str, str | None, list[str]]] = []

    for tag, fname in (("elf", "p4_k3_like_partial.elf"), ("pe", "p4_k3_like_partial.pe")):
        fx = ref["fixtures"][fname]
        rt = fx["functions"]["root_k3_like"]
        targets.append((
            tag,
            fdir / fx["file"],
            fx["sha256"],
            rt["va_hex"],
            rt["stop_site"]["va_hex"],
            rt["stop_site"]["bytes_hex"],
            rt["lower_callee_vas"],
        ))

    if full_corpus:
        mg_path = Path(ref["real_world"]["minigzip_path"])
        if mg_path.exists():
            k3 = ref["real_world"]["k3"]
            targets.append((
                "k3_minigzip",
                mg_path,
                k3["image_sha256"],
                k3["root_va"],
                k3["stop_va"],
                None,
                [],
            ))

    for tag, bpath, img_sha, root_va, stop_va, stop_hex, forbidden_callees in targets:
        raw_bytes = bpath.read_bytes()
        rs = run_cmd(cli, [str(bpath), "summary", "--start", root_va, "--json"])
        sdoc, serr = load_json_stdout(rs, f"g5.{tag}.cli_summary")
        if serr or sdoc is None:
            errors.append(serr or f"g5.{tag}.cli_summary missing")
        else:
            errors.extend(validate_summary_and_stop(
                sdoc,
                expected_root=root_va,
                expected_stop_va=stop_va,
                forbidden_callee_vas=forbidden_callees,
                expected_image_digest=img_sha,
                binary_bytes=raw_bytes,
                expected_stop_bytes_hex=stop_hex,
                is_mcp=False,
                label=f"g5.{tag}.cli",
            ))

        proj = tmp / f"g5_{tag}.revium"
        snap, imp_err = import_snapshot(cli, bpath, proj)
        if imp_err or not snap:
            errors.append(f"g5.{tag}.import: {imp_err}")
            continue
        view_path = tmp / f"g5_{tag}.view.json"
        grant, _digests, perr = _prepare_and_preview(cli, proj, view_path, root_va)
        if perr or not grant:
            if allow_no_extensions and _is_no_extensions_error(perr or ""):
                metrics[f"{tag}_mcp"] = "skipped_no_extensions"
                continue
            errors.append(f"g5.{tag}.preview: {perr}")
            continue

        try:
            with McpClient(cli, view_path, grant, ttl=60) as mcp:
                desc, derr = mcp.call_tool("describe_view", {})
                if derr or desc is None:
                    errors.append(f"g5.{tag}.describe_view: {derr}")
                    continue
                view_id = desc.get("view")
                msum = desc.get("summary")
                if not isinstance(msum, dict):
                    errors.append(f"g5.{tag}.describe_view: missing summary object")
                    continue
                diags = [d for d in (msum.get("diagnostics") or []) if isinstance(d, dict) and norm_hex(d.get("va")) == norm_hex(stop_va)]
                if not diags:
                    errors.append(f"g5.{tag}.mcp: describe_view.summary missing stop diagnostic at {stop_va}")
                    continue
                diag_id = diags[0].get("id")
                insn_id = diags[0].get("insn_id")
                if diag_id:
                    _dev, dev_err = mcp.call_tool("get_evidence", {"view": view_id, "snapshot": snap, "fact": diag_id})
                    if dev_err:
                        errors.append(f"g5.{tag}.get_evidence(diag): {dev_err}")
                if insn_id:
                    iev, iev_err = mcp.call_tool("get_evidence", {"view": view_id, "snapshot": snap, "fact": insn_id})
                    if iev_err or not iev:
                        errors.append(f"g5.{tag}.get_evidence(insn): {iev_err}")
                    else:
                        recs = iev.get("records") or []
                        if not recs:
                            errors.append(f"g5.{tag}.get_evidence(insn): empty records")
                        else:
                            errors.extend(validate_reopened_insn_bytes(
                                recs[0], raw_bytes, expected_va=stop_va, expected_bytes_hex=stop_hex, label=f"g5.{tag}.reopen"
                            ))
                errors.extend(validate_summary_and_stop(
                    {**msum, "image_digest": desc.get("image_digest")},
                    expected_root=root_va,
                    expected_stop_va=stop_va,
                    forbidden_callee_vas=forbidden_callees,
                    expected_image_digest=img_sha,
                    binary_bytes=raw_bytes,
                    expected_stop_bytes_hex=stop_hex,
                    is_mcp=True,
                    mcp_calls=mcp.call_count,
                    mcp_bytes=mcp.response_bytes,
                    label=f"g5.{tag}.mcp",
                ))
                metrics[f"{tag}_mcp"] = {"calls": mcp.call_count, "bytes": mcp.response_bytes}
        except RuntimeError as exc:
            if allow_no_extensions and _is_no_extensions_error(str(exc)):
                metrics[f"{tag}_mcp"] = "skipped_no_extensions"
                continue
            errors.append(f"g5.{tag}.mcp: {exc}")

    return _summary(not errors, errors, metrics)


def eval_g6_16b_lookup_and_boundaries(
    cli: Path,
    fdir: Path,
    ref: dict[str, Any],
    tmp: Path,
    *,
    allow_no_extensions: bool,
) -> dict[str, Any]:
    fx = ref["fixtures"]["p1_batch_parity.elf"]
    bpath = fdir / fx["file"]
    root_va = fx["functions"]["root_a"]["va_hex"]
    proj = tmp / "g6.revium"
    snap, imp_err = import_snapshot(cli, bpath, proj)
    if imp_err or not snap:
        return _summary(False, [f"g6.import: {imp_err}"])

    view_path = tmp / "g6.view.json"
    grant, _digests, perr = _prepare_and_preview(cli, proj, view_path, root_va)
    if perr or not grant:
        if allow_no_extensions and _is_no_extensions_error(perr or ""):
            return _summary(True, [], {"skipped": True}, skipped=True)
        return _summary(False, [f"g6.preview: {perr}"])

    # Wrong grant check
    wrong_grant = "0" * 64 if grant != "0" * 64 else "1" * 64
    bad_grant_rejected = False
    try:
        with McpClient(cli, view_path, wrong_grant, ttl=60) as _bad:
            bad_grant_rejected = False
    except RuntimeError:
        bad_grant_rejected = True

    errors: list[str] = []
    try:
        with McpClient(cli, view_path, grant, ttl=60) as mcp:
            desc, derr = mcp.call_tool("describe_view", {})
            if derr or not desc:
                return _summary(False, [f"g6.describe_view: {derr}"])
            view_id = desc.get("view")

            # Exact VA hit
            va_hit, va_err = mcp.call_tool("list_entities", {"view": view_id, "snapshot": snap, "va": root_va})
            if va_err or not va_hit or not (va_hit.get("records") or []):
                errors.append(f"g6.va_hit: failed for {root_va} ({va_err or va_hit})")

            # Exact ID hit
            rec_id = f"insn:{root_va.removeprefix('0x')}"
            id_hit, id_err = mcp.call_tool("list_entities", {"view": view_id, "snapshot": snap, "id": rec_id})
            if id_err or not id_hit or not (id_hit.get("records") or []):
                errors.append(f"g6.id_hit: failed for {rec_id} ({id_err or id_hit})")

            # Negative controls
            miss_va, mve = mcp.call_tool("list_entities", {"view": view_id, "snapshot": snap, "va": "0xdeadbeef"})
            if mve:
                errors.append(f"g6.miss_va: unexpected error {mve}")
            miss_id, mie = mcp.call_tool("list_entities", {"view": view_id, "snapshot": snap, "id": "insn:deadbeef"})
            if mie:
                errors.append(f"g6.miss_id: unexpected error {mie}")
            _bad_va, bad_va_err = mcp.call_tool("list_entities", {"view": view_id, "snapshot": snap, "va": "not_hex"})
            if not bad_va_err or "INVALID_ARGUMENTS" not in bad_va_err:
                errors.append(f"g6.bad_va: expected INVALID_ARGUMENTS, got {bad_va_err!r}")

            fake_snap = "a" * 64 if snap != "a" * 64 else "b" * 64
            _xs, xs_err = mcp.call_tool("get_evidence", {"view": view_id, "snapshot": fake_snap, "fact": rec_id})

            capped, cap_err = mcp.call_tool("list_entities", {"view": view_id, "snapshot": snap, "limit": 1})
            if cap_err:
                errors.append(f"g6.capped: {cap_err}")
            tampered_cursor = ("0" * 72) if not capped or capped.get("next_cursor") != "0" * 72 else ("1" * 72)
            _tc, tc_err = mcp.call_tool("list_entities", {"view": view_id, "snapshot": snap, "limit": 1, "cursor": tampered_cursor})

            errors.extend(validate_lookup_page_and_errors(
                missing_va_resp=miss_va,
                missing_id_resp=miss_id,
                cross_snap_err=xs_err,
                bad_grant_rejected=bad_grant_rejected,
                tampered_cursor_err=tc_err,
                capped_page=capped,
                label="g6",
            ))
    except RuntimeError as exc:
        if allow_no_extensions and _is_no_extensions_error(str(exc)):
            return _summary(True, [], {"skipped": True}, skipped=True)
        errors.append(f"g6.mcp: {exc}")

    return _summary(not errors, errors)


def eval_g7_16b_digest_distinction(
    cli: Path,
    fdir: Path,
    ref: dict[str, Any],
    tmp: Path,
    *,
    allow_no_extensions: bool,
) -> dict[str, Any]:
    fx = ref["fixtures"]["p1_batch_parity.elf"]
    bpath = fdir / fx["file"]
    root_va = fx["functions"]["root_a"]["va_hex"]
    proj = tmp / "g7.revium"
    snap, imp_err = import_snapshot(cli, bpath, proj)
    if imp_err or not snap:
        return _summary(False, [f"g7.import: {imp_err}"])

    v1 = tmp / "g7_default.view.json"
    v2 = tmp / "g7_cvalid.view.json"
    g1, d1, e1 = _prepare_and_preview(cli, proj, v1, root_va)
    g2, d2, e2 = _prepare_and_preview(cli, proj, v2, root_va, extra_args=["--c-valid"])
    if e1 or not g1 or e2 or not g2:
        if allow_no_extensions and _is_no_extensions_error((e1 or "") + (e2 or "")):
            return _summary(True, [], {"skipped": True}, skipped=True)
        return _summary(False, [f"g7.preview: {e1 or e2}"])

    errors = validate_digest_distinction(
        image_digest=d1.get("image_digest"),
        snapshot_id=d1.get("snapshot_id"),
        view_id=d1.get("view_id"),
        view_id_alt=d2.get("view_id"),
        image_digest_alt=d2.get("image_digest"),
        snapshot_id_alt=d2.get("snapshot_id"),
        label="g7.preview",
    )
    if d1.get("image_digest") != fx["sha256"]:
        errors.append(f"g7.preview: image_digest {d1.get('image_digest')!r} != fixture sha256 {fx['sha256']!r}")

    try:
        with McpClient(cli, v1, g1, ttl=60) as mcp1, McpClient(cli, v2, g2, ttl=60) as mcp2:
            desc1, de1 = mcp1.call_tool("describe_view", {})
            desc2, de2 = mcp2.call_tool("describe_view", {})
            if de1 or not desc1 or de2 or not desc2:
                errors.append(f"g7.describe_view: {de1 or de2}")
            else:
                errors.extend(validate_digest_distinction(
                    image_digest=desc1.get("image_digest"),
                    snapshot_id=desc1.get("snapshot_id"),
                    view_id=desc1.get("view_id"),
                    view_id_alt=desc2.get("view_id"),
                    image_digest_alt=desc2.get("image_digest"),
                    snapshot_id_alt=desc2.get("snapshot_id"),
                    label="g7.mcp",
                ))
    except RuntimeError as exc:
        if allow_no_extensions and _is_no_extensions_error(str(exc)):
            return _summary(not errors, errors, {"mcp": "skipped_no_extensions"}, skipped=not errors)
        errors.append(f"g7.mcp: {exc}")

    return _summary(not errors, errors)


def eval_g8_16b_pe_import_module_names(
    cli: Path,
    fdir: Path,
    ref: dict[str, Any],
    tmp: Path,
    *,
    allow_no_extensions: bool,
) -> dict[str, Any]:
    errors: list[str] = []
    pe_fx = ref["fixtures"]["p5_pe_imports_and_c3.pe"]
    elf_fx = ref["fixtures"]["p5_elf_unresolved.elf"]
    pe_path = fdir / pe_fx["file"]
    elf_path = fdir / elf_fx["file"]
    pe_root = pe_fx["functions"]["fn_c3_like"]["va_hex"]
    pe_ind = pe_fx["functions"]["fn_c3_like"]["indirect_call_site"]["va_hex"]
    elf_root = elf_fx["functions"]["fn_elf_unresolved"]["va_hex"]

    r_pe_sum = run_cmd(cli, [str(pe_path), "summary", "--start", pe_root, "--json"])
    r_elf_sum = run_cmd(cli, [str(elf_path), "summary", "--start", elf_root, "--json"])
    pe_sum, e_pe = load_json_stdout(r_pe_sum, "g8.pe_summary")
    elf_sum, e_elf = load_json_stdout(r_elf_sum, "g8.elf_summary")
    if e_pe or e_elf or not pe_sum or not elf_sum:
        return _summary(False, [x for x in (e_pe, e_elf) if x])

    # Check symbols --json preserves library field
    r_sym = run_cmd(cli, [str(pe_path), "symbols", "--json"])
    sym_doc, sym_err = load_json_stdout(r_sym, "g8.pe_symbols")
    if sym_err or not sym_doc:
        errors.append(sym_err or "g8.pe_symbols missing")
    else:
        imp_libs = {str(i.get("library")) for i in (sym_doc.get("imports") or []) if isinstance(i, dict)}
        for req in ("TESTDLL.dll", "AUXDLL.dll"):
            if req not in imp_libs:
                errors.append(f"g8.pe_symbols: missing library {req!r} in imports (got {sorted(imp_libs)})")

    pe_desc_sum: dict[str, Any] | None = None
    proj = tmp / "g8_pe.revium"
    snap, imp_err = import_snapshot(cli, pe_path, proj)
    if imp_err or not snap:
        errors.append(f"g8.import: {imp_err}")
    else:
        vp = tmp / "g8_pe.view.json"
        grant, _d, perr = _prepare_and_preview(cli, proj, vp, pe_root)
        if perr or not grant:
            if not (allow_no_extensions and _is_no_extensions_error(perr or "")):
                errors.append(f"g8.preview: {perr}")
        else:
            try:
                with McpClient(cli, vp, grant, ttl=60) as mcp:
                    desc, derr = mcp.call_tool("describe_view", {})
                    if derr or not desc:
                        errors.append(f"g8.describe_view: {derr}")
                    else:
                        pe_desc_sum = desc.get("summary")
            except RuntimeError as exc:
                if not (allow_no_extensions and _is_no_extensions_error(str(exc))):
                    errors.append(f"g8.mcp: {exc}")

    errors.extend(validate_pe_imports_and_elf_negative(
        pe_summary=pe_sum,
        pe_describe_summary=pe_desc_sum,
        expected_libs=["TESTDLL.dll", "AUXDLL.dll"],
        expected_indirect_va=pe_ind,
        elf_summary=elf_sum,
        label="g8",
    ))
    return _summary(not errors, errors)


def eval_g9_16b_range_interval_xref_boundaries(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    for tag, fname in (("elf", "p6_intervals_and_xrefs.elf"), ("pe", "p6_intervals_and_xrefs.pe")):
        fx = ref["fixtures"][fname]
        bpath = fdir / fx["file"]
        leaf = fx["functions"]["fn_leaf_target"]
        cold = fx["functions"]["cold_shared_frag"]
        oa = fx["functions"]["fn_owner_a"]
        ob = fx["functions"]["fn_owner_b"]

        q_exact, e1 = load_json_stdout(run_cmd(cli, [str(bpath), "lookup", "--va", leaf["va_hex"], "--json"]), f"g9.{tag}.exact")
        q_int, e2 = load_json_stdout(run_cmd(cli, [str(bpath), "lookup", "--va", leaf["interior_va_hex"], "--json"]), f"g9.{tag}.interior")
        q_end, e3 = load_json_stdout(run_cmd(cli, [str(bpath), "lookup", "--va", leaf["end_va_hex"], "--json"]), f"g9.{tag}.end")
        q_cold, e4 = load_json_stdout(run_cmd(cli, [str(bpath), "lookup", "--va", cold["va_hex"], "--direction", "in", "--json"]), f"g9.{tag}.cold_in")
        q_oa, e5 = load_json_stdout(run_cmd(cli, [str(bpath), "lookup", "--va", oa["branch_to_cold"]["va_hex"], "--start", oa["va_hex"], "--direction", "out", "--json"]), f"g9.{tag}.owner_out")
        errs = [x for x in (e1, e2, e3, e4, e5) if x]
        if errs:
            errors.extend(errs)
            continue
        assert q_exact and q_int and q_end and q_cold and q_oa
        errors.extend(validate_lookup_boundaries(
            exact_doc=q_exact,
            interior_doc=q_int,
            end_doc=q_end,
            cold_in_doc=q_cold,
            owner_out_doc=q_oa,
            expected_leaf_va=leaf["va_hex"],
            expected_leaf_end_va=leaf["end_va_hex"],
            expected_cold_va=cold["va_hex"],
            expected_owners=[oa["va_hex"], ob["va_hex"]],
            label=f"g9.{tag}",
        ))
    return _summary(not errors, errors)


def eval_g10_16b_desktop_route_index_verification(
    cli: Path,
    fdir: Path,
    ref: dict[str, Any],
    *,
    run_desktop_tests: bool,
) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {
        "authoritative_verifier": "rust_unit_tests",
        "desktop_rust_test_filters": DESKTOP_RUST_TEST_FILTERS,
        "desktop_rust_tests_executed": False,
    }

    # Headless CLI/worker cancellation/resumption check
    fx = ref["fixtures"]["p3_cancel_budget.elf"]
    bpath = fdir / fx["file"]
    root_va = fx["functions"]["budget_root"]["va_hex"]
    r_b = run_cmd(cli, [str(bpath), "decompile-all", "--starts", root_va, "--partial", "--max-blocks", "1", "--json"])
    db, eb = load_json_stdout(r_b, "g10.headless_cancel")
    if eb:
        errors.append(eb)
    else:
        errors.extend(validate_cancel_budget_outcome(db, None, label="g10.headless_cancel"))

    if run_desktop_tests:
        cmd = ["cargo", "test", "-p", "revium-cli", "--features", "desktop", "--bin", "revium", "--"]
        all_ok = True
        for flt in DESKTOP_RUST_TEST_FILTERS:
            proc = subprocess.run(cmd + [flt], text=True, capture_output=True, timeout=180)
            metrics[f"cargo_test_{flt}"] = proc.returncode
            if proc.returncode != 0:
                all_ok = False
                errors.append(f"g10.cargo_test[{flt}]: rc={proc.returncode} {proc.stderr.strip()[:200]}")
        metrics["desktop_rust_tests_executed"] = True
        metrics["desktop_rust_tests_ok"] = all_ok

    return _summary(not errors, errors, metrics)


# ---------------------------------------------------------------------------
# 40 Deterministic Negative-Detector Self-Tests
# ---------------------------------------------------------------------------

def _mk_ok_batch() -> dict[str, Any]:
    return {
        "summary": {"requested": 1, "processed": 1, "ready": 1, "partial": 0, "error": 0, "timeout": 0, "cancelled": 0, "truncated": False},
        "metrics": {
            "load_ms": 1, "first_result_ms": 2, "total_wall_ms": 5, "peak_rss_bytes": 1024,
            "cache_hits": 0, "cache_misses": 1, "summary_hits": 1, "summary_misses": 1,
            "analysis_ms": 2, "verification_ms": 1, "serialization_ms": 1,
            "summary_builds": 1, "facts_read": 2, "bytes_verified": 64,
        },
        "entries": [{
            "va": "0x402000",
            "status": "ready",
            "stack_summary": {"objects": 1, "escaped": 0, "surviving": 1, "barriers": 0, "phis": 0},
            "diagnostics": [],
            "error": None,
            "spans": [{"file": 8192, "length": 4}],
            "partial_rows": [],
        }],
    }


def _mk_ok_summary(raw: bytes = b"\x0f\xa2\xc3") -> dict[str, Any]:
    return {
        "schema": EXPECTED_SUMMARY_SCHEMA,
        "image_digest": "1" * 64,
        "root": "0x402100",
        "root_status": "partial",
        "flow_strategy": "abi_calls",
        "diagnostics": [{
            "strategy": "abi",
            "id": "diag:abi:402110",
            "reason": "cpuid opaque instruction",
            "va": "0x402110",
            "insn_id": "insn:402110",
            "span": {"file": 0, "length": 2},
        }],
        "assumptions": {
            "unverified_internal_abi_calls": 0,
            "call_assumptions": 1,
            "return_contract": None,
            "imported_calls": [{"va": "0x140001004", "slot": "0x140003000", "library": "TESTDLL.dll", "symbol": "ext_target"}],
            "unresolved_indirect_calls": ["0x14000100d"],
        },
        "counts": {"instructions": 4, "blocks": 1, "partial_rows": 2, "stack_objects": 0, "memory_barriers": 0},
        "truncated": {"partial_pseudocode_truncated": False, "stack_memory_truncated": False},
    }


def run_self_test() -> int:
    detectors: list[tuple[str, bool]] = []

    def check(name: str, ok_cond: bool, bad_cond: bool) -> None:
        detectors.append((name, bool(ok_cond) and bool(bad_cond)))

    b = _mk_ok_batch()
    # g1 (4)
    b2 = copy.deepcopy(b); b2["entries"][0]["status"] = "partial"
    check("01_g1_status_mismatch", not validate_batch_parity(b, b), bool(validate_batch_parity(b, b2)))
    b2 = copy.deepcopy(b); b2["entries"][0]["stack_summary"]["escaped"] = 1
    check("02_g1_stack_summary_drift", not validate_batch_parity(b, b), bool(validate_batch_parity(b, b2)))
    b2 = copy.deepcopy(b); b2["entries"][0]["diagnostics"] = [{"va": "0x402004"}]
    check("03_g1_missing_diagnostic", not validate_batch_parity(b, b), bool(validate_batch_parity(b, b2)))
    b2 = copy.deepcopy(b); b2["entries"][0]["spans"][0]["file"] = 9999
    check("04_g1_span_drift", not validate_batch_parity(b, b), bool(validate_batch_parity(b, b2)))

    # g2 (4)
    ok_ver = {"user_version": 5, "analysis_versions": [22, 23]}
    check("05_g2_stale_version_reused",
          not validate_cache_invalidation(ok_ver, "n r", note_text="n", rename_to="r", poisoned_last_used_before=[3], poisoned_last_used_after=[3], matches_nocache=True, twin_differs=True),
          bool(validate_cache_invalidation({"user_version": 5, "analysis_versions": [22]}, "n r", note_text="n", rename_to="r", poisoned_last_used_before=[3], poisoned_last_used_after=[3], matches_nocache=True, twin_differs=True)))
    check("06_g2_poisoned_last_used_mutated",
          not validate_cache_invalidation(ok_ver, "n r", note_text="n", rename_to="r", poisoned_last_used_before=[3], poisoned_last_used_after=[3], matches_nocache=True, twin_differs=True),
          bool(validate_cache_invalidation(ok_ver, "n r", note_text="n", rename_to="r", poisoned_last_used_before=[3], poisoned_last_used_after=[4], matches_nocache=True, twin_differs=True)))
    check("07_g2_mutated_twin_false_parity",
          not validate_cache_invalidation(ok_ver, "n r", note_text="n", rename_to="r", poisoned_last_used_before=[3], poisoned_last_used_after=[3], matches_nocache=True, twin_differs=True),
          bool(validate_cache_invalidation(ok_ver, "n r", note_text="n", rename_to="r", poisoned_last_used_before=[3], poisoned_last_used_after=[3], matches_nocache=True, twin_differs=False)))
    check("08_g2_lost_note_after_invalidation",
          not validate_cache_invalidation(ok_ver, "canary_note rename_sym", note_text="canary_note", rename_to="rename_sym", poisoned_last_used_before=[3], poisoned_last_used_after=[3], matches_nocache=True, twin_differs=True),
          bool(validate_cache_invalidation(ok_ver, "rename_sym only", note_text="canary_note", rename_to="rename_sym", poisoned_last_used_before=[3], poisoned_last_used_after=[3], matches_nocache=True, twin_differs=True)))

    # g3 (4)
    c_ok = copy.deepcopy(b); c_ok["entries"][0]["status"] = "cancelled"
    c_bad_ready = copy.deepcopy(b)
    c_bad_status = copy.deepcopy(b); c_bad_status["entries"][0]["status"] = "unknown_weird"
    check("09_g3_partial_masquerading_ready", not validate_cancel_budget_outcome(c_ok, {"corrupt_rows": 0}), bool(validate_cancel_budget_outcome(c_bad_ready, {"corrupt_rows": 0})))
    check("10_g3_unexpected_cancel_status", not validate_cancel_budget_outcome(c_ok, {"corrupt_rows": 0}), bool(validate_cancel_budget_outcome(c_bad_status, {"corrupt_rows": 0})))
    check("11_g3_corrupt_sqlite_row", not validate_cancel_budget_outcome(c_ok, {"corrupt_rows": 0}), bool(validate_cancel_budget_outcome(c_ok, {"corrupt_rows": 2})))
    check("12_g3_malformed_json_envelope", not validate_cancel_budget_outcome(c_ok, None), bool(validate_cancel_budget_outcome(None, None)))

    # g4 (3)
    t_ok = {
        "exe_sha256": "a" * 64, "cache_state": "raw", "order": ["candidate", "baseline"],
        "median_ms": 10.0, "min_ms": 9.0, "max_ms": 12.0, "semantic_parity_ok": True,
        "metrics": b["metrics"], "worker_startup_ms": 4,
    }
    check("13_g4_timing_semantic_drift", not validate_timing_record(t_ok, require_worker_startup=True), bool(validate_timing_record({**t_ok, "semantic_parity_ok": False}, require_worker_startup=True)))
    check("14_g4_missing_provenance", not validate_timing_record(t_ok, require_worker_startup=True), bool(validate_timing_record({k: v for k, v in t_ok.items() if k != "exe_sha256"}, require_worker_startup=True)))
    check("15_g4_missing_16a_metrics", not validate_timing_record(t_ok, require_worker_startup=True), bool(validate_timing_record({**t_ok, "metrics": {"load_ms": 1}}, require_worker_startup=True)))

    # g5 (5)
    raw = b"\x0f\xa2\xc3"
    s_ok = _mk_ok_summary(raw)
    s_trunc = copy.deepcopy(s_ok); s_trunc["diagnostics"].append({"va": "0x402104", "reason": "output truncated"})
    s_bad_callee = copy.deepcopy(s_ok); s_bad_callee["diagnostics"].append({"va": "0x402000", "reason": "callee"})
    s_no_assump = {k: v for k, v in s_ok.items() if k != "assumptions"}
    check("16_g5_truncation_as_stop",
          not validate_summary_and_stop(s_ok, expected_root="0x402100", expected_stop_va="0x402110", binary_bytes=raw, expected_stop_bytes_hex="0fa2"),
          bool(validate_summary_and_stop(s_trunc, expected_root="0x402100", expected_stop_va="0x402110", binary_bytes=raw, expected_stop_bytes_hex="0fa2")))
    check("17_g5_unrelated_callee_as_stop",
          not validate_summary_and_stop(s_ok, expected_root="0x402100", expected_stop_va="0x402110", forbidden_callee_vas=["0x402000"]),
          bool(validate_summary_and_stop(s_bad_callee, expected_root="0x402100", expected_stop_va="0x402110", forbidden_callee_vas=["0x402000"])))
    check("18_g5_reopened_bytes_mismatch",
          not validate_reopened_insn_bytes({"va": "0x402110", "span": {"file": "0x0", "length": 2}}, raw, expected_va="0x402110", expected_bytes_hex="0fa2"),
          bool(validate_reopened_insn_bytes({"va": "0x402110", "span": {"file": "0x0", "length": 2}}, raw, expected_va="0x402110", expected_bytes_hex="9090")))
    check("19_g5_missing_assumptions",
          not validate_summary_and_stop(s_ok, expected_root="0x402100"),
          bool(validate_summary_and_stop(s_no_assump, expected_root="0x402100")))
    check("20_g5_mcp_call_budget_exceeded",
          not validate_summary_and_stop(s_ok, expected_root="0x402100", is_mcp=True, mcp_calls=3, mcp_bytes=1200),
          bool(validate_summary_and_stop(s_ok, expected_root="0x402100", is_mcp=True, mcp_calls=4, mcp_bytes=1200)))

    # g6 (6)
    lp_ok = dict(
        missing_va_resp={"records": [], "truncated": False},
        missing_id_resp={"records": [], "truncated": False},
        cross_snap_err="OUT_OF_SCOPE",
        bad_grant_rejected=True,
        tampered_cursor_err="INVALID_CURSOR",
        capped_page={"records": [{}], "truncated": True, "next_cursor": "a" * 72},
    )
    check("21_g6_missing_va_accepted", not validate_lookup_page_and_errors(**lp_ok), bool(validate_lookup_page_and_errors(**{**lp_ok, "missing_va_resp": {"records": [{}], "truncated": False}})))
    check("22_g6_missing_id_accepted", not validate_lookup_page_and_errors(**lp_ok), bool(validate_lookup_page_and_errors(**{**lp_ok, "missing_id_resp": {"records": [{}], "truncated": False}})))
    check("23_g6_cross_snap_accepted", not validate_lookup_page_and_errors(**lp_ok), bool(validate_lookup_page_and_errors(**{**lp_ok, "cross_snap_err": None})))
    check("24_g6_bad_grant_accepted", not validate_lookup_page_and_errors(**lp_ok), bool(validate_lookup_page_and_errors(**{**lp_ok, "bad_grant_rejected": False})))
    check("25_g6_tampered_cursor_accepted", not validate_lookup_page_and_errors(**lp_ok), bool(validate_lookup_page_and_errors(**{**lp_ok, "tampered_cursor_err": None})))
    check("26_g6_capped_missing_truncated", not validate_lookup_page_and_errors(**lp_ok), bool(validate_lookup_page_and_errors(**{**lp_ok, "capped_page": {"records": [{}], "truncated": False, "next_cursor": None}})))

    # g7 (4)
    d1, d2, d3, d4 = "1" * 64, "2" * 64, "3" * 64, "4" * 64
    check("27_g7_image_eq_snapshot", not validate_digest_distinction(image_digest=d1, snapshot_id=d2, view_id=d3), bool(validate_digest_distinction(image_digest=d1, snapshot_id=d1, view_id=d3)))
    check("28_g7_snapshot_eq_view", not validate_digest_distinction(image_digest=d1, snapshot_id=d2, view_id=d3), bool(validate_digest_distinction(image_digest=d1, snapshot_id=d2, view_id=d2)))
    check("29_g7_missing_digest", not validate_digest_distinction(image_digest=d1, snapshot_id=d2, view_id=d3), bool(validate_digest_distinction(image_digest=None, snapshot_id=d2, view_id=d3)))
    check("30_g7_view_digest_unchanged", not validate_digest_distinction(image_digest=d1, snapshot_id=d2, view_id=d3, view_id_alt=d4), bool(validate_digest_distinction(image_digest=d1, snapshot_id=d2, view_id=d3, view_id_alt=d3)))

    # g8 (3)
    elf_ok = {"assumptions": {"imported_calls": [{"va": "0x401000", "library": None, "symbol": "ext_target"}], "unresolved_indirect_calls": []}}
    pe_no_lib = copy.deepcopy(s_ok); pe_no_lib["assumptions"]["imported_calls"][0]["library"] = None
    pe_no_ind = copy.deepcopy(s_ok); pe_no_ind["assumptions"]["unresolved_indirect_calls"] = []
    elf_bad_dll = {"assumptions": {"imported_calls": [{"va": "0x401000", "library": "FAKE.dll", "symbol": "ext_target"}]}}
    check("31_g8_missing_pe_dll_name",
          not validate_pe_imports_and_elf_negative(pe_summary=s_ok, pe_describe_summary=None, expected_libs=["TESTDLL.dll"], expected_indirect_va="0x14000100d", elf_summary=elf_ok),
          bool(validate_pe_imports_and_elf_negative(pe_summary=pe_no_lib, pe_describe_summary=None, expected_libs=["TESTDLL.dll"], expected_indirect_va="0x14000100d", elf_summary=elf_ok)))
    check("32_g8_dropped_indirect_call",
          not validate_pe_imports_and_elf_negative(pe_summary=s_ok, pe_describe_summary=None, expected_libs=["TESTDLL.dll"], expected_indirect_va="0x14000100d", elf_summary=elf_ok),
          bool(validate_pe_imports_and_elf_negative(pe_summary=pe_no_ind, pe_describe_summary=None, expected_libs=["TESTDLL.dll"], expected_indirect_va="0x14000100d", elf_summary=elf_ok)))
    check("33_g8_elf_fabricated_dll",
          not validate_pe_imports_and_elf_negative(pe_summary=s_ok, pe_describe_summary=None, expected_libs=["TESTDLL.dll"], expected_indirect_va="0x14000100d", elf_summary=elf_ok),
          bool(validate_pe_imports_and_elf_negative(pe_summary=s_ok, pe_describe_summary=None, expected_libs=["TESTDLL.dll"], expected_indirect_va="0x14000100d", elf_summary=elf_bad_dll)))

    # g9 (5)
    lk_base = dict(
        exact_doc={"schema": EXPECTED_LOOKUP_SCHEMA, "exact_entries": ["0x402020"], "containing": [], "containing_owners": ["0x402020"]},
        interior_doc={"schema": EXPECTED_LOOKUP_SCHEMA, "exact_entries": [], "containing": [{"start": "0x402020", "end": "0x402028", "owner": "0x402020"}], "containing_owners": ["0x402020"]},
        end_doc={"schema": EXPECTED_LOOKUP_SCHEMA, "exact_entries": [], "containing": [], "containing_owners": []},
        cold_in_doc={"schema": EXPECTED_LOOKUP_SCHEMA, "xrefs_in": [{"from": "0x402040"}, {"from": "0x402070"}]},
        owner_out_doc={"schema": EXPECTED_LOOKUP_SCHEMA, "xrefs_out": [{"to": "0x402000"}]},
        expected_leaf_va="0x402020", expected_leaf_end_va="0x402028", expected_cold_va="0x402000", expected_owners=["0x402040", "0x402070"],
    )
    check("34_g9_end_boundary_inclusive", not validate_lookup_boundaries(**lk_base),
          bool(validate_lookup_boundaries(**{**lk_base, "end_doc": {"schema": EXPECTED_LOOKUP_SCHEMA, "containing": [{"start": "0x402020", "end": "0x402028", "owner": "0x402020"}]}})))
    check("35_g9_missing_overlapping_owner", not validate_lookup_boundaries(**lk_base),
          bool(validate_lookup_boundaries(**{**lk_base, "cold_in_doc": {"schema": EXPECTED_LOOKUP_SCHEMA, "xrefs_in": [{"from": "0x402040"}]}})))
    check("36_g9_interior_as_exact", not validate_lookup_boundaries(**lk_base),
          bool(validate_lookup_boundaries(**{**lk_base, "interior_doc": {**lk_base["interior_doc"], "exact_entries": ["0x402020"]}})))
    check("37_g9_inverted_xref_direction", not validate_lookup_boundaries(**lk_base),
          bool(validate_lookup_boundaries(**{**lk_base, "owner_out_doc": {"schema": EXPECTED_LOOKUP_SCHEMA, "xrefs_out": []}})))
    check("38_g9_exact_entry_missing", not validate_lookup_boundaries(**lk_base),
          bool(validate_lookup_boundaries(**{**lk_base, "exact_doc": {**lk_base["exact_doc"], "exact_entries": []}})))

    # g10 (2)
    cr_ok = {"snapshot_id": d1, "selection": "0x402000", "history": ["0x402000"], "draft_edits": ["rename"]}
    check("39_g10_route_index_mismatch", not validate_desktop_attestation(route_parity_ok=True, cancel_resume_state=cr_ok),
          bool(validate_desktop_attestation(route_parity_ok=False, cancel_resume_state=cr_ok)))
    check("40_g10_cancel_resume_lost_snapshot", not validate_desktop_attestation(route_parity_ok=True, cancel_resume_state=cr_ok),
          bool(validate_desktop_attestation(route_parity_ok=True, cancel_resume_state={**cr_ok, "snapshot_id": None})))

    passed = sum(1 for _, ok in detectors if ok)
    total = len(detectors)
    for name, ok in detectors:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    print(f"Self-test: {passed}/{total} detectors passed")
    return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind scorer for Revium R4.18.16.")
    parser.add_argument("--revium", "--cli", dest="cli", type=Path, help="Path to candidate revium executable")
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE, help="Pinned R4.18.15 baseline executable")
    parser.add_argument("--baseline-r41814", type=Path, default=None, help="Optional pinned R4.18.14 baseline executable")
    parser.add_argument("--fixtures", "--fixtures-dir", dest="fixtures_dir", type=Path, default=DEFAULT_FIXTURES_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--out", "--output", dest="output", type=Path, help="Output JSON report path")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--full-corpus", action="store_true")
    parser.add_argument("--allow-no-extensions", action="store_true")
    parser.add_argument("--run-desktop-tests", action="store_true")
    parser.add_argument("--timing-runs", type=int, default=None)
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if args.cli is None:
        parser.error("--revium / --cli is required unless --self-test is set")
    if not args.cli.exists():
        print(f"Error: CLI binary not found: {args.cli}", file=sys.stderr)
        return 2

    ref = json.loads(args.reference.read_text(encoding="utf-8"))
    runs = args.timing_runs if args.timing_runs is not None else (4 if args.full_corpus else 2)

    with tempfile.TemporaryDirectory(prefix="revium_r41816_") as td:
        tmp = Path(td)
        runners = [
            ("g1_16a_semantic_parity", lambda: eval_g1_16a_semantic_parity(args.cli, args.fixtures_dir, ref, tmp)),
            ("g2_16a_cache_invalidation", lambda: eval_g2_16a_cache_invalidation(args.cli, args.fixtures_dir, ref, tmp)),
            ("g3_16a_cancel_and_budget", lambda: eval_g3_16a_cancel_and_budget(args.cli, args.fixtures_dir, ref, tmp)),
            ("g4_16a_paired_timing_harness", lambda: eval_g4_16a_paired_timing_harness(args.cli, args.baseline, args.baseline_r41814, args.fixtures_dir, ref, full_corpus=args.full_corpus, runs=runs)),
            ("g5_16b_compact_summary_cli_mcp", lambda: eval_g5_16b_compact_summary_cli_mcp(args.cli, args.fixtures_dir, ref, tmp, full_corpus=args.full_corpus, allow_no_extensions=args.allow_no_extensions)),
            ("g6_16b_lookup_and_boundaries", lambda: eval_g6_16b_lookup_and_boundaries(args.cli, args.fixtures_dir, ref, tmp, allow_no_extensions=args.allow_no_extensions)),
            ("g7_16b_digest_distinction", lambda: eval_g7_16b_digest_distinction(args.cli, args.fixtures_dir, ref, tmp, allow_no_extensions=args.allow_no_extensions)),
            ("g8_16b_pe_import_module_names", lambda: eval_g8_16b_pe_import_module_names(args.cli, args.fixtures_dir, ref, tmp, allow_no_extensions=args.allow_no_extensions)),
            ("g9_16b_range_interval_xref_boundaries", lambda: eval_g9_16b_range_interval_xref_boundaries(args.cli, args.fixtures_dir, ref)),
            ("g10_16b_desktop_route_index_verification", lambda: eval_g10_16b_desktop_route_index_verification(args.cli, args.fixtures_dir, ref, run_desktop_tests=args.run_desktop_tests)),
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
        "suite": "r4.18.16",
        "cli": str(args.cli),
        "baseline": str(args.baseline) if args.baseline else None,
        "platform": sys.platform,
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
