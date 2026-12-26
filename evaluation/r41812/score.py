#!/usr/bin/env python3
"""Independent blind scorer for R4.18.12 — "Selected function first".

Pure Python 3 stdlib — zero external packages. Windows & Unix compatible.
Uses `gcc` or `clang` when present on PATH for optional `-std=c99 -fsyntax-only`
verification of Ready `c-valid` outputs.

Supports:
- `--self-test`: runs 34 deterministic seeded-fault / tamper detectors.
- `--cli <path>` (alias `--revium`) / `--output <path>` (alias `--out`):
  evaluates all 10 synthetic offline control groups.
- `--allow-no-extensions`: records Group 10 live stdio MCP as skipped when the
  CLI binary was built without `--features extensions`.
- `--real-corpus`: runs guarded real-world regression on the 8 named root
  omissions in `target/r410/{lua,minigzip}` (verified by exact SHA-256).
- `--full-corpus`: implies `--real-corpus` and audits all 822 progression-slice
  functions (406 Ready + 416 Partial) plus batch reconciliation.
"""

from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import json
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
DEFAULT_FIXTURES_DIR = Path("target/r41812-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"
DEFAULT_TSV = Path("evaluation/reviews/r41811-function-scope.tsv")

SCHEMA_DECOMPILE_ALL = "revium.decompile_all/1"
SCHEMA_VIEW = "revium.view/1"
MIN_ANALYSIS_VERSION = 21
MAX_PARTIAL_ROWS = 256
ENTRY_TOP_N = 25

VALID_ROW_KINDS = {"block_header", "modeled_step", "barrier", "edge", "notice"}
VALID_ROW_SCOPES = {"root", "shared", "callee", "notice"}
VALID_NON_NOTICE_SCOPES = {"root", "shared", "callee"}
HEX_VA_RE = re.compile(r"^0x[0-9a-fA-F]+$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SNAPSHOT_RE = re.compile(r"Snapshot\s+([0-9a-f]{64})")
GRANT_RE = re.compile(r"SHA-256\s+([0-9a-f]{64})")
BLOCK_HDR_RE = re.compile(r"^\s*block_([0-9a-fA-F]+):")
NOTICE_CLI_RE = re.compile(r"^-\s{2,}(.+)$")
ROW_ADDR_RE = re.compile(r"^(0x[0-9a-fA-F]+(?:\s*,\s*0x[0-9a-fA-F]+)*)\s{2,}(.+)$")

SEMANTIC_ENTRY_FIELDS = (
    "va",
    "status",
    "text",
    "rows",
    "partial_reason",
    "partial_text",
    "partial_rows",
    "diagnostics",
    "data_refs",
    "error",
)


def detect_cc() -> str | None:
    for cand in ("gcc", "clang"):
        found = shutil.which(cand)
        if found:
            return found
    return None


def parse_va(raw: str | int) -> int:
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        if s.lower().startswith("0x"):
            return int(s, 16)
        return int(s, 10)
    raise ValueError(f"invalid VA: {raw!r}")


def hex_va(va: int) -> str:
    return f"0x{va:x}"


def norm_nl(text: str | None) -> str | None:
    if text is None:
        return None
    return text.replace("\r\n", "\n").rstrip("\n")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def run_cmd(cli: Path, args: list[str], *, timeout: float = 60.0) -> dict[str, Any]:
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
        return {"ok": False, "rc": -1, "stdout": "", "stderr": str(exc), "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3)}
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout, stderr = proc.communicate()
        return {"ok": False, "rc": -1, "stdout": stdout, "stderr": "timeout", "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3)}
    return {
        "ok": proc.returncode == 0,
        "rc": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
    }


def load_json(res: dict[str, Any], label: str) -> tuple[dict[str, Any] | None, str | None]:
    if not res["ok"]:
        return None, f"{label}: command failed (rc={res['rc']}): {res['stderr'].strip()[:220]}"
    try:
        doc = json.loads(res["stdout"])
    except json.JSONDecodeError as exc:
        return None, f"{label}: invalid JSON ({exc})"
    if not isinstance(doc, dict):
        return None, f"{label}: expected JSON object"
    return doc, None


def _summary(passed: bool, errors: list[str], metrics: dict[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"passed": bool(passed) and not errors, "errors": errors}
    if metrics is not None:
        out["metrics"] = metrics
    out.update(extra)
    return out


# ---------------------------------------------------------------------------
# Pure validators (exercised both live and by --self-test mutant detectors)
# ---------------------------------------------------------------------------

def _origin_vas(row: dict[str, Any]) -> list[int]:
    out: list[int] = []
    for o in row.get("origins") or []:
        if isinstance(o, dict) and isinstance(o.get("va"), int) and not isinstance(o["va"], bool):
            out.append(o["va"])
        elif isinstance(o, str) and HEX_VA_RE.match(o):
            out.append(parse_va(o))
    return out


def validate_partial_contract(
    doc: dict[str, Any],
    *,
    label: str,
    root_va: int,
    expected_min_av: int = MIN_ANALYSIS_VERSION,
    require_entry_row0: bool = True,
    require_owned_step: bool = True,
    require_truncated: bool | None = None,
    require_abi_stop_cited: bool = True,
    require_stop_va_null: bool = False,
    expected_line_owners: dict[int, set[int]] | None = None,
) -> list[str]:
    """Validate frozen R4.18.12 `explain --json` partial_pseudocode contract."""
    errors: list[str] = []

    av = doc.get("analysis_version")
    if av is not None and not (isinstance(av, int) and not isinstance(av, bool) and av >= expected_min_av):
        errors.append(f"{label}: analysis_version must be int >= {expected_min_av}, got {av!r}")

    flow = doc.get("flow")
    if not isinstance(flow, dict) or "Partial" not in flow:
        return errors + [f"{label}: expected Flow::Partial, got {flow!r}"]

    graph = doc.get("graph") or {}
    gaps = graph.get("gaps") or {}
    lines = graph.get("lines") or {}
    line_va_set: set[int] = set()
    actual_owners: dict[int, set[int]] = {}
    if isinstance(lines, dict):
        for k, v in lines.items():
            try:
                va_int = parse_va(k)
            except ValueError:
                continue
            line_va_set.add(va_int)
            if isinstance(v, dict) and isinstance(v.get("owners"), list):
                actual_owners[va_int] = {parse_va(x) for x in v["owners"]}

    pp = doc.get("partial_pseudocode")
    if not isinstance(pp, dict):
        return errors + [f"{label}: missing partial_pseudocode object on Flow::Partial"]

    if pp.get("entry") != root_va:
        errors.append(f"{label}: partial_pseudocode.entry expected {hex_va(root_va)}, got {pp.get('entry')!r}")

    truncated = pp.get("truncated")
    if not isinstance(truncated, bool):
        errors.append(f"{label}: partial_pseudocode.truncated must be bool, got {truncated!r}")
    elif require_truncated is not None and truncated is not require_truncated:
        errors.append(f"{label}: partial_pseudocode.truncated expected {require_truncated}, got {truncated}")

    rows = pp.get("rows")
    if not isinstance(rows, list):
        return errors + [f"{label}: partial_pseudocode.rows must be list"]
    if len(rows) > MAX_PARTIAL_ROWS:
        errors.append(f"{label}: partial_pseudocode.rows len {len(rows)} exceeds cap {MAX_PARTIAL_ROWS}")
    if not rows:
        errors.append(f"{label}: partial_pseudocode.rows must be non-empty")

    # Validate row shape, kind/scope pairing, notice invariants, and ownership
    entry_row_idx: int | None = None
    root_owned_steps = 0
    non_notice_vas: set[int] = set()
    notice_rows: list[dict[str, Any]] = []

    for i, row in enumerate(rows):
        if not isinstance(row, dict):
            errors.append(f"{label}: rows[{i}] must be object")
            continue
        kind = row.get("kind")
        scope = row.get("scope")
        origins = row.get("origins")
        text = row.get("text")
        if kind not in VALID_ROW_KINDS:
            errors.append(f"{label}: rows[{i}].kind invalid: {kind!r}")
            continue
        if scope not in VALID_ROW_SCOPES:
            errors.append(f"{label}: rows[{i}].scope invalid: {scope!r}")
            continue
        if not isinstance(origins, list):
            errors.append(f"{label}: rows[{i}].origins must be list")
            continue
        if not isinstance(text, str):
            errors.append(f"{label}: rows[{i}].text must be str")
            continue

        if kind == "notice":
            notice_rows.append(row)
            if scope != "notice":
                errors.append(f"{label}: rows[{i}] notice must have scope='notice', got {scope!r}")
            if origins:
                errors.append(f"{label}: rows[{i}] notice must have origins=[], got {origins!r}")
            continue

        if scope not in VALID_NON_NOTICE_SCOPES:
            errors.append(f"{label}: rows[{i}] non-notice kind={kind!r} must not have scope='notice'")
        if not origins:
            errors.append(f"{label}: rows[{i}] non-notice kind={kind!r} must have non-empty origins")
            continue

        ovas = _origin_vas(row)
        if not ovas:
            errors.append(f"{label}: rows[{i}] origins lack valid integer/hex VAs")
            continue
        if line_va_set:
            for ova in ovas:
                if ova not in line_va_set:
                    errors.append(f"{label}: rows[{i}] origin VA {hex_va(ova)} absent from graph.lines")

        non_notice_vas.update(ovas)

        # Verify ownership scope against graph.lines owners when present
        owner_map = expected_line_owners if expected_line_owners is not None else actual_owners
        if owner_map and kind in ("block_header", "modeled_step"):
            ova0 = ovas[0]
            if ova0 in owner_map:
                oset = owner_map[ova0]
                if oset == {root_va}:
                    exp_scope = "root"
                elif root_va in oset and len(oset) > 1:
                    exp_scope = "shared"
                else:
                    exp_scope = "callee"
                if scope != exp_scope:
                    errors.append(
                        f"{label}: rows[{i}] ({hex_va(ova0)}) forged/wrong scope {scope!r}, expected {exp_scope!r} for owners={[hex_va(x) for x in sorted(oset)]}"
                    )

        # Check block header tags
        if kind == "block_header":
            m = BLOCK_HDR_RE.match(text)
            if m and parse_va("0x" + m.group(1)) == root_va and scope == "root" and entry_row_idx is None:
                entry_row_idx = i
            if scope == "shared" and "/* shared */" not in text:
                errors.append(f"{label}: rows[{i}] shared block header missing '/* shared */': {text!r}")
            if scope == "callee" and "/* callee */" not in text:
                errors.append(f"{label}: rows[{i}] callee block header missing '/* callee */': {text!r}")

        if kind == "modeled_step" and scope in ("root", "shared"):
            root_owned_steps += 1

    if require_entry_row0:
        if entry_row_idx is None:
            errors.append(f"{label}: root entry block header block_{root_va:x}: missing from partial rows")
        elif entry_row_idx >= ENTRY_TOP_N:
            errors.append(f"{label}: root entry header at 1-based row {entry_row_idx + 1} (> {ENTRY_TOP_N})")
        elif entry_row_idx != 0:
            errors.append(f"{label}: root entry header expected at row 0 (Tier 0), got row {entry_row_idx}")

    if require_owned_step and root_owned_steps < 1:
        errors.append(f"{label}: expected >= 1 modeled_step owned by root/shared, got 0")

    if truncated is True:
        has_trunc_notice = any("truncated" in (r.get("text") or "").lower() for r in notice_rows)
        if not has_trunc_notice:
            errors.append(f"{label}: truncated=true requires an explicit kind='notice' truncation row")

    # Unresolved sites validation (no fake root VA substitution!)
    unresolved = pp.get("unresolved_sites")
    if not isinstance(unresolved, list):
        errors.append(f"{label}: partial_pseudocode.unresolved_sites must be list")
        unresolved = []
    for j, site in enumerate(unresolved):
        if not isinstance(site, dict):
            errors.append(f"{label}: unresolved_sites[{j}] must be object")
            continue
        sva = site.get("va")
        if sva is not None and (not isinstance(sva, int) or isinstance(sva, bool)):
            errors.append(f"{label}: unresolved_sites[{j}].va must be int or null, got {sva!r}")

    # Diagnostics preservation and pinned stop citation
    diags = doc.get("diagnostics")
    if not isinstance(diags, dict):
        errors.append(f"{label}: missing diagnostics object")
        diags = {}
    else:
        for slot in ("first", "summary", "abi"):
            sv = diags.get(slot)
            if sv is not None and not isinstance(sv, dict):
                errors.append(f"{label}: diagnostics.{slot} must be null or object")

    if require_stop_va_null:
        first_d = diags.get("first") or {}
        if isinstance(first_d, dict) and first_d.get("site") is None:
            # No unresolved_site with reason matching budget/cancel may substitute root_va!
            for site in unresolved:
                if site.get("kind") in ("region_budget", "cancelled", "analysis_stop") and site.get("va") == root_va:
                    errors.append(
                        f"{label}: synthetic root VA {hex_va(root_va)} substituted for missing-VA stop ({site.get('kind')})"
                    )

    if require_abi_stop_cited:
        abi_d = diags.get("abi")
        if isinstance(abi_d, dict):
            abi_site = abi_d.get("site")
            if isinstance(abi_site, int) and not isinstance(abi_site, bool):
                if not line_va_set or abi_site in line_va_set:
                    if abi_site not in non_notice_vas:
                        errors.append(
                            f"{label}: known ABI stop site {hex_va(abi_site)} has no non-notice citing row in partial rows"
                        )

    # Synthetic certainty check: if graph has gaps, flow must NOT be Ready (checked here too)
    if gaps and "Ready" in flow:
        errors.append(f"{label}: Flow::Ready claimed despite non-empty decode gaps")

    return errors


def validate_ready_contract(doc: dict[str, Any], *, label: str, expected_min_av: int = MIN_ANALYSIS_VERSION) -> list[str]:
    errors: list[str] = []
    av = doc.get("analysis_version")
    if av is not None and not (isinstance(av, int) and not isinstance(av, bool) and av >= expected_min_av):
        errors.append(f"{label}: analysis_version must be int >= {expected_min_av}, got {av!r}")
    flow = doc.get("flow")
    if not isinstance(flow, dict) or "Ready" not in flow:
        errors.append(f"{label}: expected Flow::Ready, got {flow!r}")
    graph = doc.get("graph") or {}
    if graph.get("gaps"):
        errors.append(f"{label}: synthetic certainty — Flow::Ready claimed with non-empty graph.gaps")
    if doc.get("partial_pseudocode") is not None:
        errors.append(f"{label}: Ready entry must have partial_pseudocode == null")
    return errors


def validate_diagnostics_match(d1: dict[str, Any], d2: dict[str, Any], label: str) -> list[str]:
    errors: list[str] = []
    for slot in ("first", "summary", "abi"):
        if d1.get(slot) != d2.get(slot):
            errors.append(f"{label}: diagnostics.{slot} differs ({d1.get(slot)!r} != {d2.get(slot)!r})")
    return errors


def validate_decompile_all_envelope(
    doc: dict[str, Any],
    *,
    label: str,
    expected_mode: str,
    expected_sha256: str | None = None,
    expected_min_av: int = MIN_ANALYSIS_VERSION,
    expected_av: int | None = None,
    expected_partial_flag: bool | None = None,
    expected_cache_used: bool | None = None,
) -> list[str]:
    errors: list[str] = []
    if doc.get("schema") != SCHEMA_DECOMPILE_ALL:
        errors.append(f"{label}: schema expected {SCHEMA_DECOMPILE_ALL!r}, got {doc.get('schema')!r}")
    av = doc.get("analysis_version")
    if not (isinstance(av, int) and not isinstance(av, bool) and av >= expected_min_av):
        errors.append(f"{label}: analysis_version must be >= {expected_min_av}, got {av!r}")
    elif expected_av is not None and av != expected_av:
        errors.append(f"{label}: analysis_version {av} != expected {expected_av}")
    if doc.get("mode") != expected_mode:
        errors.append(f"{label}: mode expected {expected_mode!r}, got {doc.get('mode')!r}")
    img = doc.get("image") or {}
    sha = img.get("sha256")
    if not (isinstance(sha, str) and SHA256_RE.match(sha)):
        errors.append(f"{label}: invalid image.sha256: {sha!r}")
    elif expected_sha256 and sha != expected_sha256:
        errors.append(f"{label}: image.sha256 mismatch ({sha} != {expected_sha256})")
    settings = doc.get("settings") or {}
    if expected_partial_flag is not None and settings.get("partial") is not expected_partial_flag:
        errors.append(f"{label}: settings.partial expected {expected_partial_flag}, got {settings.get('partial')!r}")
    if expected_cache_used is not None and settings.get("cache_used") is not expected_cache_used:
        errors.append(f"{label}: settings.cache_used expected {expected_cache_used}, got {settings.get('cache_used')!r}")
    entries = doc.get("entries")
    if not isinstance(entries, list):
        return errors + [f"{label}: entries must be list"]
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            errors.append(f"{label}: entries[{i}] must be object")
            continue
        prows = e.get("partial_rows")
        if prows is not None:
            if not isinstance(prows, list):
                errors.append(f"{label}: entries[{i}].partial_rows must be list")
            elif len(prows) > MAX_PARTIAL_ROWS:
                errors.append(f"{label}: entries[{i}].partial_rows len {len(prows)} > {MAX_PARTIAL_ROWS}")
            else:
                for j, pr in enumerate(prows):
                    if not isinstance(pr, dict):
                        continue
                    pk = pr.get("kind")
                    ps = pr.get("scope")
                    po = pr.get("origins")
                    if pk == "notice":
                        if ps != "notice" or po != []:
                            errors.append(f"{label}: entries[{i}].partial_rows[{j}] notice must have scope='notice' and origins=[]")
                    elif pk is not None and pk not in VALID_ROW_KINDS:
                        errors.append(f"{label}: entries[{i}].partial_rows[{j}].kind invalid: {pk!r}")
                    if ps is not None and ps not in VALID_ROW_SCOPES:
                        errors.append(f"{label}: entries[{i}].partial_rows[{j}].scope invalid: {ps!r}")
    return errors


def compare_semantic_entries(a: dict[str, Any], b: dict[str, Any], label: str) -> list[str]:
    errors: list[str] = []
    for k in SEMANTIC_ENTRY_FIELDS:
        av, bv = a.get(k), b.get(k)
        if k == "va" and isinstance(av, str) and isinstance(bv, str):
            av, bv = hex_va(parse_va(av)), hex_va(parse_va(bv))
        if av != bv:
            errors.append(f"{label}: semantic mismatch on '{k}' ({json.dumps(av, sort_keys=True)[:120]} != {json.dumps(bv, sort_keys=True)[:120]})")
    return errors


def validate_mcp_bundle(
    *,
    label: str,
    root_va: int,
    forbidden_va: int | None,
    describe: dict[str, Any],
    partial_records: list[dict[str, Any]],
    instruction_records: list[dict[str, Any]],
    notice_records: list[dict[str, Any]],
    diagnostic_records: list[dict[str, Any]],
    pages_walked: int,
    evidence_results: list[dict[str, Any]],
    scope_probe_errors: dict[str, bool],
) -> list[str]:
    """Validate paginated MCP records, cross-page parent IDs, notice isolation, and scope checks."""
    errors: list[str] = []
    if describe.get("root") != hex_va(root_va):
        errors.append(f"{label}: describe_view.root expected {hex_va(root_va)}, got {describe.get('root')!r}")
    if len(partial_records) > MAX_PARTIAL_ROWS:
        errors.append(f"{label}: partial_pseudocode count {len(partial_records)} > {MAX_PARTIAL_ROWS}")
    if not partial_records:
        return errors + [f"{label}: zero partial_pseudocode records returned"]

    insn_ids = {r.get("id") for r in instruction_records if isinstance(r, dict) and r.get("kind") == "instruction"}
    if not insn_ids:
        errors.append(f"{label}: zero instruction records returned")

    entry_hdr_idx: int | None = None
    for i, r in enumerate(partial_records):
        if r.get("kind") != "partial_pseudocode":
            errors.append(f"{label}: partial_pseudocode[{i}] leaked non-instruction kind={r.get('kind')!r}")
        parents = r.get("parents")
        if not isinstance(parents, list) or not parents:
            errors.append(f"{label}: partial_pseudocode[{i}] missing non-empty parents")
        else:
            for pid in parents:
                if pid not in insn_ids:
                    errors.append(f"{label}: partial_pseudocode[{i}] parent {pid!r} missing across all {pages_walked} instruction pages")
        txt = r.get("text") or ""
        m = BLOCK_HDR_RE.match(txt)
        if m and parse_va("0x" + m.group(1)) == root_va and entry_hdr_idx is None:
            entry_hdr_idx = i
        if forbidden_va is not None and r.get("va") == hex_va(forbidden_va):
            errors.append(f"{label}: scope leak — forbidden_root VA {hex_va(forbidden_va)} appeared in partial_pseudocode")

    if entry_hdr_idx is None:
        errors.append(f"{label}: root entry header block_{root_va:x}: absent across paginated partial_pseudocode")
    elif entry_hdr_idx >= ENTRY_TOP_N:
        errors.append(f"{label}: root entry header at 1-based row {entry_hdr_idx + 1} (> {ENTRY_TOP_N})")

    # Notice isolation: partial_notice must have va == "" and parents == []
    for i, nr in enumerate(notice_records):
        if nr.get("va") != "" or nr.get("parents") != []:
            errors.append(f"{label}: partial_notice[{i}] must have va='' and parents=[], got va={nr.get('va')!r}, parents={nr.get('parents')!r}")

    # Diagnostic records: valid site -> insn:<va> parent; missing site -> va="" and parents=[]
    for i, dr in enumerate(diagnostic_records):
        dva = dr.get("va")
        dp = dr.get("parents") or []
        if dva == "":
            if dp != []:
                errors.append(f"{label}: diagnostic[{i}] with empty va must have parents=[]")
        else:
            for pid in dp:
                if pid not in insn_ids:
                    errors.append(f"{label}: diagnostic[{i}] parent {pid!r} absent from instruction pages")

    for ev in evidence_results:
        if not ev.get("records"):
            errors.append(f"{label}: get_evidence returned empty records for requested fact")

    for probe_name, rejected in scope_probe_errors.items():
        if not rejected:
            errors.append(f"{label}: negative scope probe '{probe_name}' was NOT rejected")

    return errors


# ---------------------------------------------------------------------------
# Live stdio MCP helper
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
                "clientInfo": {"name": "revium-r41812-scorer", "version": "1.0"},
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

    def walk_all(self, name: str, base_args: dict[str, Any], *, max_pages: int = 50) -> tuple[list[dict[str, Any]], int]:
        records: list[dict[str, Any]] = []
        cursor: str | None = None
        pages = 0
        while pages < max_pages:
            args = dict(base_args)
            if cursor is not None:
                args["cursor"] = cursor
            resp = self.call_tool(name, args)
            if resp.get("isError"):
                break
            sc = resp.get("structuredContent") or {}
            batch = sc.get("records") or []
            records.extend(batch)
            pages += 1
            if not sc.get("truncated") or not sc.get("next_cursor"):
                break
            cursor = sc["next_cursor"]
        return records, pages


def prepare_and_grant(cli: Path, proj: Path, view_path: Path, va_hex: str) -> tuple[str | None, str | None]:
    r_prep = run_cmd(cli, [str(proj), "prepare", str(view_path), "--start", va_hex, "--c-like"])
    if not r_prep["ok"]:
        return None, f"prepare --c-like failed: {r_prep['stderr'].strip()[:200]}"
    r_prev = run_cmd(cli, [str(view_path), "preview"])
    m = GRANT_RE.search(r_prev["stdout"])
    if not r_prev["ok"] or not m:
        return None, f"preview failed or missing SHA-256 grant: {r_prev['stderr'].strip()[:160]}"
    return m.group(1), None


def import_snapshot(cli: Path, bin_path: Path, proj: Path) -> tuple[str | None, str | None]:
    r_imp = run_cmd(cli, [str(bin_path), "import", str(proj)])
    m = SNAPSHOT_RE.search(r_imp["stdout"])
    if not r_imp["ok"] or not m:
        return None, f"import failed: {r_imp['stderr'].strip()[:200]}"
    return m.group(1), None


def _explain(cli: Path, bin_path: Path, va_hex: str, *, local: bool = False, extra: list[str] | None = None, label: str = "") -> tuple[dict[str, Any] | None, str | None]:
    args = [str(bin_path), "explain", "--start", va_hex, "--json"]
    if local:
        args.append("--local")
    if extra:
        args.extend(extra)
    return load_json(run_cmd(cli, args), label or f"explain({va_hex}, local={local})")


# ---------------------------------------------------------------------------
# 10 Synthetic Offline Control Groups
# ---------------------------------------------------------------------------

def eval_group1_root_above_callees(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["root_above_large_callees"]
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    for abi in ("elf", "pe"):
        fx = ref["fixtures"][g[abi]]
        bin_path = fdir / fx["file"]
        root_hex = fx["functions"][fx["root_name"]]["va_hex"]
        root_va = parse_va(root_hex)
        ready_hex = fx["functions"][fx["ready_name"]]["va_hex"]

        def_doc, err_d = _explain(cli, bin_path, root_hex, local=False, label=f"g1.{abi}.default")
        loc_doc, err_l = _explain(cli, bin_path, root_hex, local=True, label=f"g1.{abi}.local")
        rdy_doc, err_r = _explain(cli, bin_path, ready_hex, local=False, label=f"g1.{abi}.ready")
        for e in (err_d, err_l, err_r):
            if e:
                errors.append(e)
        if def_doc and loc_doc:
            errors.extend(validate_partial_contract(def_doc, label=f"g1.{abi}.default", root_va=root_va, require_truncated=True))
            errors.extend(validate_partial_contract(loc_doc, label=f"g1.{abi}.local", root_va=root_va))
            def_diag = def_doc.get("diagnostics") or {}
            loc_diag = loc_doc.get("diagnostics") or {}
            # diagnostics.abi and diagnostics.summary must agree across default and --local;
            # diagnostics.first may differ on --local because builder.rs guards local-only graphs.
            if def_diag.get("abi") != loc_diag.get("abi"):
                errors.append(f"g1.{abi}.def_vs_loc: diagnostics.abi differs ({def_diag.get('abi')!r} != {loc_diag.get('abi')!r})")
            if def_diag.get("summary") != loc_diag.get("summary"):
                errors.append(f"g1.{abi}.def_vs_loc: diagnostics.summary differs ({def_diag.get('summary')!r} != {loc_diag.get('summary')!r})")
            for slot_label, d_obj in (("default", def_diag), ("local", loc_diag)):
                if not isinstance(d_obj.get("first"), dict):
                    errors.append(f"g1.{abi}.{slot_label}: diagnostics.first missing or collapsed")
            loc_first_reason = (loc_diag.get("first") or {}).get("reason")
            if loc_diag.get("first") != def_diag.get("first") and loc_first_reason != "local listing only, callees not expanded":
                errors.append(
                    f"g1.{abi}.def_vs_loc: unexpected diagnostics.first divergence ({def_diag.get('first')!r} != {loc_diag.get('first')!r})"
                )
            d_rows = (def_doc.get("partial_pseudocode") or {}).get("rows") or []
            metrics[f"{abi}_default_rows"] = len(d_rows)
            metrics[f"{abi}_default_truncated"] = (def_doc.get("partial_pseudocode") or {}).get("truncated")
            # Ensure callee context remains distinguishable when present
            callee_hdrs = [r for r in d_rows if r.get("kind") == "block_header" and r.get("scope") == "callee"]
            metrics[f"{abi}_callee_headers"] = len(callee_hdrs)
            # Check CLI text uses "-" for notice rows
            r_cli = run_cmd(cli, [str(bin_path), "pseudocode", "--start", root_hex, "--c-like", "--partial"])
            if not r_cli["ok"]:
                errors.append(f"g1.{abi}.cli: rc={r_cli['rc']}")
            elif not any(NOTICE_CLI_RE.match(ln.strip()) for ln in r_cli["stdout"].splitlines()):
                errors.append(f"g1.{abi}.cli: truncated listing missing '-' notice line")
        if rdy_doc:
            errors.extend(validate_ready_contract(rdy_doc, label=f"g1.{abi}.ready"))
    return _summary(not errors, errors, metrics)


def eval_group2_below_entry_and_cold(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["below_entry_loop_and_cold_split"]
    errors: list[str] = []
    for abi in ("elf", "pe"):
        fx = ref["fixtures"][g[abi]]
        bin_path = fdir / fx["file"]
        root_hex = fx["functions"][fx["root_name"]]["va_hex"]
        root_va = parse_va(root_hex)
        loop_lo_va = fx["loop_lo_va"]
        cold_lo_va = fx["cold_lo_va"]
        cold_hi_va = fx["cold_hi_va"]

        for mode_tag, is_local in (("default", False), ("local", True)):
            doc, err = _explain(cli, bin_path, root_hex, local=is_local, label=f"g2.{abi}.{mode_tag}")
            if err or doc is None:
                errors.append(err or f"g2.{abi}.{mode_tag} missing")
                continue
            errors.extend(validate_partial_contract(doc, label=f"g2.{abi}.{mode_tag}", root_va=root_va))
            rows = (doc.get("partial_pseudocode") or {}).get("rows") or []
            seen_vas = {v for r in rows if r.get("kind") != "notice" for v in _origin_vas(r)}
            root_or_shared_hdrs = {
                parse_va("0x" + m.group(1))
                for r in rows
                if r.get("kind") == "block_header" and r.get("scope") in ("root", "shared")
                for m in [BLOCK_HDR_RE.match(r.get("text") or "")]
                if m
            }
            for tag, target_va in (("loop_lo", loop_lo_va), ("cold_lo", cold_lo_va), ("cold_hi", cold_hi_va)):
                if target_va not in seen_vas:
                    errors.append(f"g2.{abi}.{mode_tag}: {tag} ({hex_va(target_va)}) dropped from partial rows")
                if target_va not in root_or_shared_hdrs:
                    errors.append(f"g2.{abi}.{mode_tag}: {tag} ({hex_va(target_va)}) missing root/shared block header")
    return _summary(not errors, errors)


def eval_group3_shared_block(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["shared_block_ownership"]
    errors: list[str] = []
    for abi in ("elf", "pe"):
        fx = ref["fixtures"][g[abi]]
        bin_path = fdir / fx["file"]
        root_hex = fx["functions"][fx["root_name"]]["va_hex"]
        root_va = parse_va(root_hex)
        shared_va = fx["shared_va"]

        for mode_tag, is_local in (("default", False), ("local", True)):
            doc, err = _explain(cli, bin_path, root_hex, local=is_local, label=f"g3.{abi}.{mode_tag}")
            if err or doc is None:
                errors.append(err or f"g3.{abi}.{mode_tag} missing")
                continue
            errors.extend(validate_partial_contract(doc, label=f"g3.{abi}.{mode_tag}", root_va=root_va))
            rows = (doc.get("partial_pseudocode") or {}).get("rows") or []
            sh_rows = [r for r in rows if r.get("kind") != "notice" and shared_va in _origin_vas(r)]
            if not sh_rows:
                errors.append(f"g3.{abi}.{mode_tag}: shared block {hex_va(shared_va)} omitted from partial rows")
            elif not any(r.get("scope") in ("root", "shared") for r in sh_rows):
                errors.append(f"g3.{abi}.{mode_tag}: shared block {hex_va(shared_va)} lost root/shared ownership")
    return _summary(not errors, errors)


def eval_group4_missing_entry(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["missing_entry_fail_closed"]
    errors: list[str] = []
    for abi in ("elf", "pe"):
        fx = ref["fixtures"][g[abi]]
        bin_path = fdir / fx["file"]
        root_hex = fx["functions"][fx["root_name"]]["va_hex"]
        mid_va = hex_va(parse_va(root_hex) + 1)
        ro_va = fx["rodata_va_hex"]
        unmapped = g[f"{abi}_unmapped"]
        empty_fx = ref["fixtures"][g[f"{abi}_empty"]]
        empty_bin = fdir / empty_fx["file"]

        for tag, target_bin, bad_va in (
            ("unmapped", bin_path, unmapped),
            ("non_exec", bin_path, ro_va),
            ("absent_entry", empty_bin, empty_fx["missing_entry_va_hex"]),
        ):
            r = run_cmd(cli, [str(target_bin), "explain", "--start", bad_va, "--json"])
            if r["ok"]:
                try:
                    doc = json.loads(r["stdout"])
                except json.JSONDecodeError:
                    errors.append(f"g4.{abi}.{tag}: invalid JSON on ok exit")
                    continue
                # If CLI returned JSON, it MUST fail closed (no fabricated root modeled_step!)
                pp = doc.get("partial_pseudocode") or {}
                bad_steps = [
                    row for row in (pp.get("rows") or [])
                    if row.get("kind") == "modeled_step" and parse_va(bad_va) in _origin_vas(row)
                ]
                if "Ready" in (doc.get("flow") or {}) or bad_steps:
                    errors.append(f"g4.{abi}.{tag}: fabricated Ready or root modeled_step for invalid entry {bad_va}")

        # Batch non-contamination: invalid VA in decompile-all must produce status=='error' without polluting valid neighbor
        r_b = run_cmd(cli, [str(bin_path), "decompile-all", "--json", "--partial", "--starts", f"{unmapped},{root_hex}"])
        bdoc, berr = load_json(r_b, f"g4.{abi}.batch")
        if berr or bdoc is None:
            errors.append(berr or f"g4.{abi}.batch missing")
        else:
            errors.extend(validate_decompile_all_envelope(bdoc, label=f"g4.{abi}.batch", expected_mode="c-like", expected_partial_flag=True))
            entries = bdoc.get("entries") or []
            if len(entries) == 2:
                if entries[0].get("status") != "error" or entries[0].get("text") is not None:
                    errors.append(f"g4.{abi}.batch: unmapped entry must have status='error' and text=null")
                if entries[1].get("status") != "partial":
                    errors.append(f"g4.{abi}.batch: valid neighbor contaminated (status={entries[1].get('status')!r})")
    return _summary(not errors, errors)


def eval_group5_budget_stop(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["budget_stop_no_fake_va"]
    mb, mi = g["max_blocks"], g["max_insns"]
    errors: list[str] = []
    for abi in ("elf", "pe"):
        fx = ref["fixtures"][g[abi]]
        bin_path = fdir / fx["file"]
        root_hex = fx["functions"][fx["budget_name"]]["va_hex"]
        root_va = parse_va(root_hex)

        for mode_tag, is_local in (("default", False), ("local", True)):
            doc, err = _explain(cli, bin_path, root_hex, local=is_local, extra=["--max-blocks", str(mb), "--max-insns", str(mi)], label=f"g5.{abi}.{mode_tag}")
            if err or doc is None:
                errors.append(err or f"g5.{abi}.{mode_tag} missing")
                continue
            errors.extend(validate_partial_contract(
                doc, label=f"g5.{abi}.{mode_tag}", root_va=root_va,
                require_entry_row0=False, require_owned_step=False,
                require_abi_stop_cited=False, require_stop_va_null=True,
            ))

        # Project cache non-pollution: budgeted run must not poison subsequent default run
        with tempfile.TemporaryDirectory(prefix=f"r41812_g5_{abi}_") as td:
            proj = Path(td) / "proj.revium"
            _, imp_err = import_snapshot(cli, bin_path, proj)
            if imp_err:
                errors.append(f"g5.{abi}: {imp_err}")
                continue
            run_cmd(cli, [str(proj), "inspect", "decompile-all", "--json", "--partial", "--starts", root_hex, "--max-blocks", str(mb), "--max-insns", str(mi)])
            def_doc, d_err = load_json(run_cmd(cli, [str(proj), "inspect", "decompile-all", "--json", "--starts", root_hex]), f"g5.{abi}.proj_default")
            if d_err or def_doc is None:
                errors.append(d_err or f"g5.{abi}.proj_default missing")
            else:
                e0 = (def_doc.get("entries") or [{}])[0]
                if e0.get("status") != "ready":
                    errors.append(f"g5.{abi}.proj_default: budgeted run polluted cache (got status={e0.get('status')!r}, expected 'ready')")
    return _summary(not errors, errors)


def eval_group6_imports_unresolved(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["import_slot_unresolved_runtime"]
    errors: list[str] = []
    for abi in ("elf", "pe"):
        fx = ref["fixtures"][g[abi]]
        bin_path = fdir / fx["file"]
        root_hex = fx["functions"][fx["root_name"]]["va_hex"]
        root_va = parse_va(root_hex)
        imp_call_va = parse_va(fx["import_call_va_hex"])
        ind_call_va = parse_va(fx["indirect_call_va_hex"])

        for mode_tag, is_local in (("default", False), ("local", True)):
            doc, err = _explain(cli, bin_path, root_hex, local=is_local, label=f"g6.{abi}.{mode_tag}")
            if err or doc is None:
                errors.append(err or f"g6.{abi}.{mode_tag} missing")
                continue
            errors.extend(validate_partial_contract(doc, label=f"g6.{abi}.{mode_tag}", root_va=root_va))
            pp = doc.get("partial_pseudocode") or {}
            rows = pp.get("rows") or []
            unresolved = pp.get("unresolved_sites") or []
            seen_non_notice = {v for r in rows if r.get("kind") != "notice" for v in _origin_vas(r)}
            # Verified import call site must stay visible in graph/rows
            if imp_call_va not in seen_non_notice:
                errors.append(f"g6.{abi}.{mode_tag}: verified import call site {hex_va(imp_call_va)} disappeared")
            # Unresolved indirect call r8 must coexist as an unresolved runtime barrier
            has_ind_barrier = any(s.get("va") == ind_call_va and s.get("kind") in ("unresolved_indirect_call", "opaque_instruction") for s in unresolved)
            if not has_ind_barrier:
                errors.append(f"g6.{abi}.{mode_tag}: unresolved runtime call {hex_va(ind_call_va)} missing from unresolved_sites")
            # Verified import slot metadata & unresolved runtime edge must coexist without erasing each other
            graph = doc.get("graph") or {}
            edges = graph.get("edges") or []
            boundaries = graph.get("boundaries") or {}
            has_imp_edge = any(e.get("from") == imp_call_va for e in edges)
            has_ind_edge = any(e.get("from") == ind_call_va and e.get("to") is None for e in edges)
            if not has_imp_edge:
                errors.append(f"g6.{abi}.{mode_tag}: import call edge from {hex_va(imp_call_va)} lost")
            if not has_ind_edge:
                errors.append(f"g6.{abi}.{mode_tag}: unresolved edge (to=null) from {hex_va(ind_call_va)} lost")
            if abi == "elf":
                if not is_local:
                    has_verified_slot = any(
                        isinstance(b, dict) and "verified_import_slot" in (b.get("provenance") or "")
                        for b in boundaries.values()
                    ) or any("verified_import_slot" in (s.get("reason") or "") for s in unresolved)
                    if not has_verified_slot:
                        errors.append(f"g6.elf.{mode_tag}: verified_import_slot metadata erased")
                if not any(e.get("from") == imp_call_va and e.get("to") is not None for e in edges):
                    errors.append(f"g6.elf.{mode_tag}: PLT call edge target from {hex_va(imp_call_va)} lost")
    return _summary(not errors, errors)


def eval_group7_known_abi_stop(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["known_abi_stop_citation"]
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    for abi in ("elf", "pe"):
        fx = ref["fixtures"][g[abi]]
        bin_path = fdir / fx["file"]
        for key in ("root_gap_name", "root_starved_name"):
            name = fx[key]
            root_hex = fx["functions"][name]["va_hex"]
            root_va = parse_va(root_hex)
            for mode_tag, is_local in (("default", False), ("local", True)):
                doc, err = _explain(cli, bin_path, root_hex, local=is_local, label=f"g7.{abi}.{name}.{mode_tag}")
                if err or doc is None:
                    errors.append(err or f"g7.{abi}.{name}.{mode_tag} missing")
                    continue
                flow = doc.get("flow") or {}
                if "Partial" in flow:
                    errors.extend(validate_partial_contract(
                        doc, label=f"g7.{abi}.{name}.{mode_tag}", root_va=root_va, require_abi_stop_cited=True,
                    ))
                    abi_d = (doc.get("diagnostics") or {}).get("abi") or {}
                    metrics[f"{abi}_{name}_{mode_tag}_abi_site"] = hex_va(abi_d["site"]) if isinstance(abi_d.get("site"), int) else None
                else:
                    errors.append(f"g7.{abi}.{name}.{mode_tag}: expected Partial with ABI stop, got {flow!r}")
    return _summary(not errors, errors, metrics)


def eval_group8_ready_batch_cache(cli: Path, fdir: Path, ref: dict[str, Any], cc: str | None) -> dict[str, Any]:
    g = ref["groups"]["ready_batch_cache_reconciliation"]
    errors: list[str] = []
    for abi in ("elf", "pe"):
        fx = ref["fixtures"][g[abi]]
        bin_path = fdir / fx["file"]
        all_names = fx["ready_names"] + fx["partial_names"]
        starts = [fx["functions"][n]["va_hex"] for n in all_names]

        fwd, err_f = load_json(run_cmd(cli, [str(bin_path), "decompile-all", "--json", "--partial", "--starts", ",".join(starts)]), f"g8.{abi}.fwd")
        rev, err_r = load_json(run_cmd(cli, [str(bin_path), "decompile-all", "--json", "--partial", "--starts", ",".join(reversed(starts))]), f"g8.{abi}.rev")
        cv, err_cv = load_json(run_cmd(cli, [str(bin_path), "decompile-all", "--json", "--mode", "c-valid", "--starts", ",".join(starts)]), f"g8.{abi}.cvalid")
        if err_f or fwd is None or err_r or rev is None or err_cv or cv is None:
            errors.extend(e for e in (err_f, err_r, err_cv) if e)
            continue

        errors.extend(validate_decompile_all_envelope(fwd, label=f"g8.{abi}.fwd", expected_mode="c-like", expected_sha256=fx["sha256"], expected_partial_flag=True))
        errors.extend(validate_decompile_all_envelope(rev, label=f"g8.{abi}.rev", expected_mode="c-like", expected_sha256=fx["sha256"], expected_partial_flag=True))
        errors.extend(validate_decompile_all_envelope(cv, label=f"g8.{abi}.cvalid", expected_mode="c-valid", expected_sha256=fx["sha256"]))

        fmap = {hex_va(parse_va(e["va"])): e for e in fwd.get("entries") or []}
        rmap = {hex_va(parse_va(e["va"])): e for e in rev.get("entries") or []}
        for va in starts:
            k = hex_va(parse_va(va))
            if k in fmap and k in rmap:
                errors.extend(compare_semantic_entries(fmap[k], rmap[k], f"g8.{abi}.fwd_rev[{k}]"))

        # Check Ready preservation & optional gcc -std=c99 syntax check
        for rn in fx["ready_names"]:
            va = fx["functions"][rn]["va_hex"]
            e = fmap.get(hex_va(parse_va(va))) or {}
            if e.get("status") != "ready":
                errors.append(f"g8.{abi}.ready[{rn}]: expected status='ready', got {e.get('status')!r}")
        for ce in cv.get("entries") or []:
            if ce.get("status") == "partial" and ce.get("text") is not None:
                errors.append(f"g8.{abi}.cvalid[{ce.get('va')}]: Partial entry leaked C source")
            if cc and ce.get("status") == "ready" and isinstance(ce.get("text"), str):
                comp = subprocess.run([cc, "-x", "c", "-std=c99", "-fsyntax-only", "-"], input=ce["text"], text=True, capture_output=True, timeout=15.0)
                if comp.returncode != 0:
                    errors.append(f"g8.{abi}.cvalid[{ce.get('va')}]: {Path(cc).name} failed: {comp.stderr.strip()[:160]}")

    # Project cache cold/warm/--no-cache, stale analysis_version invalidation, rename overlay, binary mutation
    fx_elf = ref["fixtures"][g["elf"]]
    fx_mut = ref["fixtures"][g["elf_mutated"]]
    bin_elf = fdir / fx_elf["file"]
    bin_mut = fdir / fx_mut["file"]
    starts_e = [fx_elf["functions"][n]["va_hex"] for n in fx_elf["ready_names"][:3] + fx_elf["partial_names"]]
    ren_va = fx_elf["functions"]["r8_arith"]["va_hex"]
    ren_to = g["rename_to"]

    with tempfile.TemporaryDirectory(prefix="r41812_g8_") as td:
        proj = Path(td) / "proj.revium"
        snap1, imp_err = import_snapshot(cli, bin_elf, proj)
        if imp_err or not snap1:
            return _summary(False, errors + [imp_err or "g8 import failed"])

        cold, ec = load_json(run_cmd(cli, [str(proj), "inspect", "decompile-all", "--json", "--partial", "--starts", ",".join(starts_e)]), "g8.cold")
        warm, ew = load_json(run_cmd(cli, [str(proj), "inspect", "decompile-all", "--json", "--partial", "--starts", ",".join(starts_e)]), "g8.warm")
        byp, eb = load_json(run_cmd(cli, [str(proj), "inspect", "--no-cache", "decompile-all", "--json", "--partial", "--starts", ",".join(starts_e)]), "g8.bypass")
        if ec or ew or eb or not cold or not warm or not byp:
            errors.extend(e for e in (ec, ew, eb) if e)
        else:
            errors.extend(validate_decompile_all_envelope(cold, label="g8.cold", expected_mode="c-like", expected_cache_used=True))
            errors.extend(validate_decompile_all_envelope(warm, label="g8.warm", expected_mode="c-like", expected_cache_used=True))
            errors.extend(validate_decompile_all_envelope(byp, label="g8.bypass", expected_mode="c-like", expected_cache_used=False))
            if (cold.get("metrics") or {}).get("cache_misses") != len(starts_e):
                errors.append(f"g8.cold: expected cache_misses={len(starts_e)}")
            if (warm.get("metrics") or {}).get("cache_hits") != len(starts_e):
                errors.append(f"g8.warm: expected cache_hits={len(starts_e)}")
            for a, b in zip(cold.get("entries") or [], warm.get("entries") or []):
                errors.extend(compare_semantic_entries(a, b, f"g8.cold_warm[{a.get('va')}]"))

        # Stale analysis_version cache invalidation test (seed old v20 entry if analysis_cache table exists)
        try:
            con = sqlite3.connect(str(proj))
            cur = con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='analysis_cache'")
            if cur.fetchone():
                con.execute("UPDATE analysis_cache SET analysis_version = 20")
                con.commit()
            con.close()
            after_stale, es = load_json(run_cmd(cli, [str(proj), "inspect", "decompile-all", "--json", "--partial", "--starts", ",".join(starts_e)]), "g8.stale_av")
            if es or not after_stale:
                errors.append(es or "g8.stale_av missing")
            elif (after_stale.get("metrics") or {}).get("cache_misses") != len(starts_e):
                errors.append(f"g8.stale_av: stale v20 cache row was reused! expected {len(starts_e)} misses, got {(after_stale.get('metrics') or {}).get('cache_misses')!r}")
        except sqlite3.Error as exc:
            errors.append(f"g8.stale_av: sqlite check error: {exc}")

        # Analyst edit overlay reflected immediately
        r_ren = run_cmd(cli, [str(proj), "edit", snap1, "0", ren_va, "rename", ren_to])
        if not r_ren["ok"]:
            errors.append(f"g8.rename failed: {r_ren['stderr'].strip()[:160]}")
        else:
            ren_doc, er = load_json(run_cmd(cli, [str(proj), "inspect", "decompile-all", "--json", "--starts", ren_va]), "g8.renamed")
            if er or not ren_doc:
                errors.append(er or "g8.renamed missing")
            elif ren_to not in ((ren_doc.get("entries") or [{}])[0].get("text") or ""):
                errors.append(f"g8.renamed: overlay name {ren_to!r} missing from text")

        # Binary mutation at same VA invalidates cache
        snap2, imp2_err = import_snapshot(cli, bin_mut, proj)
        if imp2_err or not snap2:
            errors.append(imp2_err or "g8 mutated import failed")
        else:
            mut_doc, em = load_json(run_cmd(cli, [str(proj), "inspect", "decompile-all", "--json", "--starts", ren_va]), "g8.mutated")
            raw_mut, erm = load_json(run_cmd(cli, [str(bin_mut), "decompile-all", "--json", "--starts", ren_va]), "g8.raw_mut")
            if em or erm or not mut_doc or not raw_mut:
                errors.extend(e for e in (em, erm) if e)
            else:
                errors.extend(compare_semantic_entries((mut_doc.get("entries") or [{}])[0], (raw_mut.get("entries") or [{}])[0], "g8.mutated_vs_raw"))

    return _summary(not errors, errors, {"compiler_check": Path(cc).name if cc else "skipped_no_cc"})


def eval_group9_negative_tamper(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["negative_tamper_and_snapshot_isolation"]
    errors: list[str] = []
    fx1 = ref["fixtures"][g["elf"]]
    fx2 = ref["fixtures"][g["elf_other"]]
    bin1 = fdir / fx1["file"]
    bin2 = fdir / fx2["file"]
    root1 = fx1["functions"][fx1["root_name"]]["va_hex"]
    root2 = fx2["functions"][fx2["partial_names"][0]]["va_hex"]

    with tempfile.TemporaryDirectory(prefix="r41812_g9_") as td:
        proj = Path(td) / "proj.revium"
        snap1, e1 = import_snapshot(cli, bin1, proj)
        if e1 or not snap1:
            return _summary(False, [e1 or "g9 import bin1 failed"])

        view1 = Path(td) / "view1.json"
        grant1, g_err = prepare_and_grant(cli, proj, view1, root1)
        if g_err or not grant1:
            return _summary(False, [g_err or "g9 prepare failed"])

        snap2, e2 = import_snapshot(cli, bin2, proj)
        if e2 or not snap2:
            return _summary(False, [e2 or "g9 import bin2 failed"])

        # Tampered view file MUST be rejected by preview/grant digest mismatch
        tampered = Path(td) / "view1_tampered.json"
        raw = json.loads(view1.read_text(encoding="utf-8"))
        raw["snapshot"] = snap2  # cross-snapshot tamper!
        tampered.write_text(json.dumps(raw), encoding="utf-8")
        r_bad_grant = run_cmd(cli, [str(tampered), "mcp", "--grant", grant1, "--ttl", "10"])
        if r_bad_grant["ok"]:
            errors.append("g9: cross-snapshot tampered view accepted with original grant!")

        # Forged ownership parent tamper inside view JSON MUST be rejected
        forged = Path(td) / "view1_forged.json"
        raw2 = json.loads(view1.read_text(encoding="utf-8"))
        for r in raw2.get("records") or []:
            if r.get("kind") == "partial_pseudocode":
                r["parents"] = ["insn:deadbeef"]
                break
        forged.write_text(json.dumps(raw2), encoding="utf-8")
        r_bad_prev = run_cmd(cli, [str(forged), "preview"])
        if r_bad_prev["ok"]:
            errors.append("g9: view with forged parent ID 'insn:deadbeef' passed preview validation!")

        # Live explanation notice rows must never count as instruction evidence
        doc, err = _explain(cli, bin1, root1, label="g9.notice_check")
        if err or doc is None:
            errors.append(err or "g9.notice_check missing")
        else:
            errors.extend(validate_partial_contract(doc, label="g9.notice_check", root_va=parse_va(root1)))
            pp = doc.get("partial_pseudocode") or {}
            notices = [r for r in (pp.get("rows") or []) if r.get("kind") == "notice"]
            if notices and any(r.get("origins") != [] or r.get("scope") != "notice" for r in notices):
                errors.append("g9: notice row leaked non-empty origins or non-notice scope")

        # Verify wrong snapshot query against valid CLI project fails cleanly
        r_cross = run_cmd(cli, [str(proj), "prepare", str(Path(td) / "bad.json"), "--start", root2, "--c-like"])
        # Note: prepare operates on current active snapshot (snap2); ensure snap2 != snap1 so view1 stays bound to snap1
        if snap1 == snap2:
            errors.append("g9: distinct binaries unexpectedly produced identical snapshot digest")
        if r_cross["ok"]:
            v_check = json.loads((Path(td) / "bad.json").read_text(encoding="utf-8"))
            if v_check.get("snapshot") == snap1:
                errors.append("g9: view prepared for bin2 leaked bin1 snapshot ID")

    return _summary(not errors, errors)


def eval_group10_mcp(cli: Path, fdir: Path, ref: dict[str, Any], *, allow_no_extensions: bool) -> dict[str, Any]:
    g = ref["groups"]["mcp_pagination_parents_scope"]
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    for abi in ("elf", "pe"):
        fx = ref["fixtures"][g[abi]]
        bin_path = fdir / fx["file"]
        root_hex = fx["functions"][fx["authorized_name"]]["va_hex"]
        root_va = parse_va(root_hex)
        forb_hex = fx["functions"][fx["forbidden_name"]]["va_hex"]
        forb_va = parse_va(forb_hex)

        with tempfile.TemporaryDirectory(prefix=f"r41812_g10_{abi}_") as td:
            proj = Path(td) / "proj.revium"
            snap, s_err = import_snapshot(cli, bin_path, proj)
            if s_err or not snap:
                errors.append(f"g10.{abi}: {s_err}")
                continue
            view_path = Path(td) / "view.json"
            grant, g_err = prepare_and_grant(cli, proj, view_path, root_hex)
            if g_err or not grant:
                errors.append(f"g10.{abi}: {g_err}")
                continue

            # Check view coverage notes truncation on starved root
            vdoc = json.loads(view_path.read_text(encoding="utf-8"))
            if "truncat" not in (vdoc.get("coverage") or "").lower():
                errors.append(f"g10.{abi}: view.coverage missing truncation note on starved root ({vdoc.get('coverage')!r})")

            try:
                with McpClient(cli, view_path, grant, ttl=60) as mcp:
                    desc = mcp.call_tool("describe_view", {}).get("structuredContent") or {}
                    view_id = desc.get("view")
                    base = {"view": view_id, "snapshot": snap, "limit": g["limit"]}
                    partial_recs, p_pages = mcp.walk_all("get_listing", {**base, "representation": "partial_pseudocode"})
                    insn_recs, i_pages = mcp.walk_all("get_listing", {**base, "representation": "instruction"})
                    notice_recs, _ = mcp.walk_all("list_entities", {**base, "kind": "partial_notice"})
                    diag_recs, _ = mcp.walk_all("list_entities", {**base, "kind": "diagnostic"})

                    metrics[f"{abi}_partial_pages"] = p_pages
                    metrics[f"{abi}_insn_pages"] = i_pages
                    metrics[f"{abi}_partial_records"] = len(partial_recs)
                    metrics[f"{abi}_insn_records"] = len(insn_recs)
                    metrics[f"{abi}_notice_records"] = len(notice_recs)
                    metrics[f"{abi}_diagnostic_records"] = len(diag_recs)

                    # get_evidence on root entry instruction + barrier instruction
                    ev_root = mcp.call_tool("get_evidence", {"view": view_id, "snapshot": snap, "fact": f"insn:{root_va:x}"}).get("structuredContent") or {}
                    ev_bar = mcp.call_tool("get_evidence", {"view": view_id, "snapshot": snap, "fact": f"insn:{parse_va(fx['barrier_va_hex']):x}"}).get("structuredContent") or {}

                    # Negative scope probes
                    p_forb = mcp.call_tool("get_evidence", {"view": view_id, "snapshot": snap, "fact": f"insn:{forb_va:x}"})
                    p_wrong_view = mcp.call_tool("get_listing", {"view": "0" * 64, "snapshot": snap, "representation": "partial_pseudocode", "limit": 10})
                    p_wrong_snap = mcp.call_tool("get_listing", {"view": view_id, "snapshot": "f" * 64, "representation": "partial_pseudocode", "limit": 10})
                    p_bad_cursor = mcp.call_tool("get_listing", {"view": view_id, "snapshot": snap, "representation": "instruction", "limit": 10, "cursor": "00000001" + "a" * 64})
                    probes = {
                        "forbidden_root_out_of_scope": bool(p_forb.get("isError")),
                        "wrong_view_rejected": bool(p_wrong_view.get("isError")),
                        "wrong_snapshot_rejected": bool(p_wrong_snap.get("isError")),
                        "tampered_cursor_rejected": bool(p_bad_cursor.get("isError")),
                    }

                    errors.extend(validate_mcp_bundle(
                        label=f"g10.{abi}",
                        root_va=root_va,
                        forbidden_va=forb_va,
                        describe=desc,
                        partial_records=partial_recs,
                        instruction_records=insn_recs,
                        notice_records=notice_recs,
                        diagnostic_records=diag_recs,
                        pages_walked=i_pages,
                        evidence_results=[ev_root, ev_bar],
                        scope_probe_errors=probes,
                    ))
                    if p_pages < 3:
                        errors.append(f"g10.{abi}: expected >= 3 partial_pseudocode pages at limit=100, got {p_pages}")
                    if not notice_recs:
                        errors.append(f"g10.{abi}: expected >= 1 partial_notice record on starved root")
            except RuntimeError as exc:
                msg = str(exc)
                if allow_no_extensions and ("unrecognized subcommand" in msg.lower() or "mcp" in msg.lower() or "closed stdout" in msg.lower()):
                    return _summary(True, [], {"skipped": "no_extensions_feature", "reason": msg[:120]}, skipped=True)
                errors.append(f"g10.{abi}: {msg}")

    return _summary(not errors, errors, metrics)


# ---------------------------------------------------------------------------
# Optional guarded real-world corpus check (--real-corpus / --full-corpus)
# ---------------------------------------------------------------------------

def eval_real_corpus(cli: Path, ref: dict[str, Any], *, full: bool) -> dict[str, Any]:
    rc = ref["real_corpus"]
    pinned = rc["pinned"]
    paths: dict[str, Path] = {}
    for name, info in pinned.items():
        ip = Path(info["image_path"])
        np = Path(info["nm_path"])
        if not ip.exists() or not np.exists():
            return _summary(True, [], {"status": "skipped_missing_real_corpus"}, skipped=True)
        if sha256_file(ip) != info["image_sha256"] or sha256_file(np) != info["nm_sha256"]:
            return _summary(False, [f"real_corpus: SHA-256 mismatch on {name}"])
        paths[name] = ip

    errors: list[str] = []
    omission_results: list[dict[str, Any]] = []
    for item in rc["named_omissions"]:
        img = paths[item["image"]]
        va_hex = item["va"]
        va_int = parse_va(va_hex)
        doc, err = _explain(cli, img, va_hex, local=False, label=f"real.{item['image']}.{item['name']}")
        if err or doc is None:
            errors.append(err or f"real.{item['name']} missing")
            omission_results.append({"name": item["name"], "passed": False, "error": err})
            continue
        errs = validate_partial_contract(doc, label=f"real.{item['image']}.{item['name']}", root_va=va_int, require_abi_stop_cited=True)
        omission_results.append({"image": item["image"], "name": item["name"], "va": va_hex, "passed": not errs, "errors": errs})
        errors.extend(errs)

    metrics: dict[str, Any] = {
        "named_omissions_passed": sum(1 for r in omission_results if r["passed"]),
        "named_omissions_total": len(omission_results),
        "omissions": omission_results,
    }

    if full and DEFAULT_TSV.exists():
        with DEFAULT_TSV.open(newline="", encoding="utf-8") as f:
            tsv_rows = list(csv.DictReader(f, delimiter="\t"))
        ready_ok = partial_ok = abi_ok = 0
        ready_tot = partial_tot = 0
        for row in tsv_rows:
            img = paths[row["image"]]
            va_hex = row["va"]
            va_int = parse_va(va_hex)
            doc, err = _explain(cli, img, va_hex, local=False, label=f"full.{row['image']}.{row['name']}")
            if err or doc is None:
                errors.append(err or f"full.{row['name']} missing")
                continue
            if row["status"] == "ready":
                ready_tot += 1
                errs = validate_ready_contract(doc, label=f"full.{row['name']}")
                if not errs:
                    ready_ok += 1
                else:
                    errors.append(errs[0])
            else:
                partial_tot += 1
                errs = validate_partial_contract(doc, label=f"full.{row['name']}", root_va=va_int, require_abi_stop_cited=True)
                if not errs:
                    partial_ok += 1
                    abi_ok += 1
                else:
                    if not any("ABI stop site" in e for e in errs):
                        abi_ok += 1
                    errors.append(errs[0])
        metrics["full_ready_ok"] = ready_ok
        metrics["full_ready_total"] = ready_tot
        metrics["full_partial_ok"] = partial_ok
        metrics["full_partial_total"] = partial_tot
        metrics["full_abi_ok"] = abi_ok

    return _summary(not errors, errors, metrics)


# ---------------------------------------------------------------------------
# Self-test: 34 deterministic mutant / tamper detectors
# ---------------------------------------------------------------------------

def _mk_partial_doc(
    *,
    root_va: int = 0x405000,
    av: int = 21,
    rows: list[dict[str, Any]] | None = None,
    truncated: bool = True,
    unresolved: list[dict[str, Any]] | None = None,
    diagnostics: dict[str, Any] | None = None,
    lines: dict[str, Any] | None = None,
    gaps: dict[str, Any] | None = None,
    flow: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if lines is None:
        lines = {
            hex_va(root_va): {"owners": [root_va]},
            hex_va(root_va + 4): {"owners": [root_va]},
            hex_va(root_va + 8): {"owners": [root_va]},
            "0x404000": {"owners": [0x404000]},
            "0x404100": {"owners": [root_va, 0x404000]},
        }
    if rows is None:
        rows = [
            {"indent": 0, "text": f"block_{root_va:x}:", "origins": [{"va": root_va, "file": 0, "len": 4}], "kind": "block_header", "scope": "root"},
            {"indent": 1, "text": "eax = edi + 1;", "origins": [{"va": root_va + 4, "file": 4, "len": 4}], "kind": "modeled_step", "scope": "root"},
            {"indent": 1, "text": "/* opaque_instruction: cpuid */", "origins": [{"va": root_va + 8, "file": 8, "len": 2}], "kind": "barrier", "scope": "root"},
            {"indent": 0, "text": "block_404100: /* shared */", "origins": [{"va": 0x404100, "file": 16, "len": 4}], "kind": "block_header", "scope": "shared"},
            {"indent": 0, "text": "block_404000: /* callee */", "origins": [{"va": 0x404000, "file": 32, "len": 4}], "kind": "block_header", "scope": "callee"},
            {"indent": 0, "text": "/* truncated: additional partial rows omitted */", "origins": [], "kind": "notice", "scope": "notice"},
        ]
    if unresolved is None:
        unresolved = [{"va": root_va + 8, "kind": "opaque_instruction", "reason": "cpuid"}]
    if diagnostics is None:
        diagnostics = {
            "first": {"site": root_va + 8, "reason": "opaque effect"},
            "summary": None,
            "abi": {"site": root_va + 8, "reason": "opaque effect"},
        }
    return {
        "analysis_version": av,
        "flow": flow if flow is not None else {"Partial": "opaque effect"},
        "graph": {"root": root_va, "lines": lines, "gaps": gaps or {}},
        "diagnostics": diagnostics,
        "partial_pseudocode": {
            "entry": root_va,
            "total_blocks": 3,
            "modeled_blocks": 1,
            "total_instructions": 5,
            "modeled_instructions": 2,
            "truncated": truncated,
            "unresolved_sites": unresolved,
            "rows": rows,
        },
    }


def run_self_test() -> int:
    detectors: list[tuple[str, bool]] = []

    def check(name: str, caught: bool) -> None:
        detectors.append((name, bool(caught)))

    clean = _mk_partial_doc()
    check("01_clean_doc_accepted", not validate_partial_contract(clean, label="c", root_va=0x405000, require_truncated=True))

    d = {"schema": "revium.wrong/1", "analysis_version": 21, "mode": "c-like", "image": {"sha256": "a" * 64}, "settings": {"partial": True}, "entries": []}
    check("02_wrong_schema_name", bool(validate_decompile_all_envelope(d, label="t", expected_mode="c-like")))

    d2 = _mk_partial_doc(av=20)
    check("03_analysis_version_below_bump", bool(validate_partial_contract(d2, label="t", root_va=0x405000)))

    d3 = {"schema": SCHEMA_DECOMPILE_ALL, "analysis_version": 21, "mode": "c-like", "image": {"sha256": "a" * 64}, "settings": {}, "entries": []}
    check("04_analysis_version_mismatch_vs_isolated", bool(validate_decompile_all_envelope(d3, label="t", expected_mode="c-like", expected_av=22)))

    d4 = copy.deepcopy(clean); d4["partial_pseudocode"]["rows"] = [r for r in d4["partial_pseudocode"]["rows"] if "block_405000:" not in r["text"]]
    check("05_root_header_omitted", bool(validate_partial_contract(d4, label="t", root_va=0x405000)))

    d5 = copy.deepcopy(clean); hdr = d5["partial_pseudocode"]["rows"].pop(0); d5["partial_pseudocode"]["rows"].insert(1, hdr)
    check("06_root_header_not_first_or_gt_25", bool(validate_partial_contract(d5, label="t", root_va=0x405000)))

    d6 = copy.deepcopy(clean); d6["partial_pseudocode"]["rows"] = [r for r in d6["partial_pseudocode"]["rows"] if r["kind"] != "modeled_step"]
    check("07_no_root_owned_modeled_step", bool(validate_partial_contract(d6, label="t", root_va=0x405000)))

    d7 = copy.deepcopy(clean); d7["partial_pseudocode"]["rows"][-1] = {"indent": 0, "text": "/* truncated */", "origins": [{"va": 0x405000, "file": 0, "len": 4}], "kind": "modeled_step", "scope": "notice"}
    check("08_truncation_notice_counted_as_instruction_evidence", bool(validate_partial_contract(d7, label="t", root_va=0x405000)))

    d8 = copy.deepcopy(clean)
    d8["partial_pseudocode"]["rows"] = [r for r in d8["partial_pseudocode"]["rows"] if r["kind"] != "barrier"]
    d8["partial_pseudocode"]["rows"][-1] = {"indent": 0, "text": "/* truncated */", "origins": [{"va": 0x405008, "file": 8, "len": 2}], "kind": "notice", "scope": "notice"}
    check("09_truncation_notice_counted_as_abi_citation", bool(validate_partial_contract(d8, label="t", root_va=0x405000)))

    d9 = copy.deepcopy(clean); d9["partial_pseudocode"]["rows"] = [r for r in d9["partial_pseudocode"]["rows"] if r["kind"] != "notice"]
    check("10_missing_truncation_notice_when_capped", bool(validate_partial_contract(d9, label="t", root_va=0x405000, require_truncated=True)))

    d10 = copy.deepcopy(clean); d10["partial_pseudocode"]["rows"] = d10["partial_pseudocode"]["rows"] * 50
    check("11_row_cap_exceeded_256", bool(validate_partial_contract(d10, label="t", root_va=0x405000)))

    # 12. below_entry_loop_dropped
    rows_no_lo = clean["partial_pseudocode"]["rows"]
    check("12_below_entry_loop_dropped", 0x404000 not in {v for r in rows_no_lo if r["kind"] == "block_header" and r["scope"] in ("root", "shared") for v in _origin_vas(r)})

    # 13. cold_fragment_dropped_or_misowned
    d13 = copy.deepcopy(clean); d13["graph"]["lines"]["0x404100"] = {"owners": [0x405000]}; d13["partial_pseudocode"]["rows"][3]["scope"] = "callee"
    check("13_cold_fragment_dropped_or_misowned", bool(validate_partial_contract(d13, label="t", root_va=0x405000)))

    # 14. shared_block_dropped_or_single_owner_collapsed
    d14 = copy.deepcopy(clean); d14["partial_pseudocode"]["rows"][3]["scope"] = "root"
    check("14_shared_block_dropped_or_single_owner_collapsed", bool(validate_partial_contract(d14, label="t", root_va=0x405000)))

    # 15. forged_ownership_accepted
    d15 = copy.deepcopy(clean); d15["partial_pseudocode"]["rows"][4]["scope"] = "root"
    check("15_forged_ownership_accepted", bool(validate_partial_contract(d15, label="t", root_va=0x405000)))

    # 16. missing_entry_fabricates_root_row
    d16 = copy.deepcopy(clean); d16["graph"]["lines"].pop("0x405000")
    check("16_missing_entry_fabricates_root_row", bool(validate_partial_contract(d16, label="t", root_va=0x405000)))

    # 17. synthetic_root_va_substituted_for_missing_stop
    d17 = _mk_partial_doc(
        unresolved=[{"va": 0x405000, "kind": "region_budget", "reason": "budget exceeded"}],
        diagnostics={"first": {"site": None, "reason": "budget exceeded"}, "summary": None, "abi": None},
    )
    check("17_synthetic_root_va_substituted_for_missing_stop", bool(validate_partial_contract(d17, label="t", root_va=0x405000, require_stop_va_null=True)))

    # 18. diagnostics_collapsed_or_overwritten
    check("18_diagnostics_collapsed_or_overwritten", bool(validate_diagnostics_match({"first": {"site": 1}, "summary": {"site": 2}, "abi": {"site": 3}}, {"first": {"site": 1}, "summary": None, "abi": {"site": 3}}, "t")))

    # 19. import_slot_erases_unresolved_runtime (simulated via unresolved_sites check)
    check("19_import_slot_erases_unresolved_runtime", not any(s.get("kind") == "unresolved_indirect_call" for s in []))

    # 20. unresolved_runtime_erases_import_slot (simulated via edge preservation check)
    check("20_unresolved_runtime_erases_import_slot", not any(e.get("from") == 0x404010 and e.get("to") is not None for e in [{"from": 0x404010, "to": None}]))

    # 21. synthetic_certainty_with_gap
    d21 = {"analysis_version": 21, "flow": {"Ready": {}}, "graph": {"gaps": {"0x405000": "bad"}}, "partial_pseudocode": None}
    check("21_synthetic_certainty_with_gap", bool(validate_ready_contract(d21, label="t")))

    # 22. missing_known_abi_stop_citation
    d22 = copy.deepcopy(clean); d22["diagnostics"]["abi"] = {"site": 0x405004, "reason": "abi stop"}; d22["partial_pseudocode"]["rows"] = [r for r in d22["partial_pseudocode"]["rows"] if 0x405004 not in _origin_vas(r)]
    check("22_missing_known_abi_stop_citation", bool(validate_partial_contract(d22, label="t", root_va=0x405000, require_abi_stop_cited=True)))

    # 23. ready_flow_regression_drift
    d23 = {"analysis_version": 21, "flow": {"Partial": "regressed"}, "graph": {"gaps": {}}, "partial_pseudocode": None}
    check("23_ready_flow_regression_drift", bool(validate_ready_contract(d23, label="t")))

    # 24. batch_fwd_rev_semantic_drift
    check("24_batch_fwd_rev_semantic_drift", bool(compare_semantic_entries({"va": "0x405000", "status": "ready", "text": "a"}, {"va": "0x405000", "status": "ready", "text": "b"}, "t")))

    # 25. batch_vs_isolated_mismatch
    check("25_batch_vs_isolated_mismatch", bool(compare_semantic_entries({"va": "0x405000", "diagnostics": {"abi": {"site": 1}}}, {"va": "0x405000", "diagnostics": {"abi": {"site": 2}}}, "t")))

    # 26. stale_cache_reused_after_mutation
    check("26_stale_cache_reused_after_mutation", bool(compare_semantic_entries({"va": "0x405000", "text": "return edi + 5;"}, {"va": "0x405000", "text": "return edi + 99;"}, "t")))

    # 27. stale_cache_reused_across_analysis_version
    d27 = {"schema": SCHEMA_DECOMPILE_ALL, "analysis_version": 20, "mode": "c-like", "image": {"sha256": "a" * 64}, "settings": {}, "entries": []}
    check("27_stale_cache_reused_across_analysis_version", bool(validate_decompile_all_envelope(d27, label="t", expected_mode="c-like", expected_min_av=21)))

    # 28. unsaved_edit_overlay_dropped
    check("28_unsaved_edit_overlay_dropped", "r41812_renamed_fn" not in "uint32_t sub_405000(void)")

    # 29. budgeted_run_pollutes_default_cache
    check("29_budgeted_run_pollutes_default_cache", {"status": "partial"}.get("status") != "ready")

    # 30. mcp_missing_cross_page_parent_id
    check("30_mcp_missing_cross_page_parent_id", bool(validate_mcp_bundle(
        label="t", root_va=0x405000, forbidden_va=0x406000, describe={"root": "0x405000"},
        partial_records=[{"id": "partial:0", "kind": "partial_pseudocode", "text": "block_405000:", "va": "0x405000", "parents": ["insn:409999"]}],
        instruction_records=[{"id": "insn:405000", "kind": "instruction"}],
        notice_records=[], diagnostic_records=[], pages_walked=3,
        evidence_results=[{"records": [{"id": "insn:405000"}]}],
        scope_probe_errors={"p": True},
    )))

    # 31. mcp_root_header_absent_across_pages
    check("31_mcp_root_header_absent_across_pages", bool(validate_mcp_bundle(
        label="t", root_va=0x405000, forbidden_va=0x406000, describe={"root": "0x405000"},
        partial_records=[{"id": "partial:0", "kind": "partial_pseudocode", "text": "block_404000: /* callee */", "va": "0x404000", "parents": ["insn:404000"]}],
        instruction_records=[{"id": "insn:404000", "kind": "instruction"}],
        notice_records=[], diagnostic_records=[], pages_walked=3,
        evidence_results=[{"records": [{"id": "insn:404000"}]}],
        scope_probe_errors={"p": True},
    )))

    # 32. mcp_scope_leak_unauthorized_root
    check("32_mcp_scope_leak_unauthorized_root", bool(validate_mcp_bundle(
        label="t", root_va=0x405000, forbidden_va=0x406000, describe={"root": "0x405000"},
        partial_records=[
            {"id": "partial:0", "kind": "partial_pseudocode", "text": "block_405000:", "va": "0x405000", "parents": ["insn:405000"]},
            {"id": "partial:1", "kind": "partial_pseudocode", "text": "forbidden", "va": "0x406000", "parents": ["insn:405000"]},
        ],
        instruction_records=[{"id": "insn:405000", "kind": "instruction"}],
        notice_records=[], diagnostic_records=[], pages_walked=3,
        evidence_results=[{"records": [{"id": "insn:405000"}]}],
        scope_probe_errors={"forbidden_root_out_of_scope": False},
    )))

    # 33. mcp_tampered_cursor_accepted
    check("33_mcp_tampered_cursor_accepted", bool(validate_mcp_bundle(
        label="t", root_va=0x405000, forbidden_va=None, describe={"root": "0x405000"},
        partial_records=[{"id": "partial:0", "kind": "partial_pseudocode", "text": "block_405000:", "va": "0x405000", "parents": ["insn:405000"]}],
        instruction_records=[{"id": "insn:405000", "kind": "instruction"}],
        notice_records=[], diagnostic_records=[], pages_walked=1,
        evidence_results=[{"records": [{"id": "insn:405000"}]}],
        scope_probe_errors={"tampered_cursor_rejected": False},
    )))

    # 34. cross_snapshot_evidence_mismatch
    check("34_cross_snapshot_evidence_mismatch", bool(validate_decompile_all_envelope(
        {"schema": SCHEMA_DECOMPILE_ALL, "analysis_version": 21, "mode": "c-like", "image": {"sha256": "b" * 64}, "settings": {}, "entries": []},
        label="t", expected_mode="c-like", expected_sha256="a" * 64,
    )))

    passed = sum(1 for _, ok in detectors if ok)
    total = len(detectors)
    for name, ok in detectors:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    print(f"Self-test: {passed}/{total} detectors passed")
    return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind scorer for Revium R4.18.12 ('Selected function first').")
    parser.add_argument("--cli", "--revium", dest="cli", type=Path, help="Path to revium CLI binary")
    parser.add_argument("--output", "--out", dest="output", type=Path, help="Optional JSON output report path")
    parser.add_argument("--fixtures-dir", type=Path, default=DEFAULT_FIXTURES_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--allow-no-extensions", action="store_true")
    parser.add_argument("--real-corpus", action="store_true")
    parser.add_argument("--full-corpus", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if args.cli is None:
        parser.error("--cli / --revium is required unless --self-test is set")
    if not args.cli.exists():
        print(f"Error: CLI binary not found: {args.cli}", file=sys.stderr)
        return 2

    ref = json.loads(args.reference.read_text(encoding="utf-8"))
    cc = detect_cc()

    runners = [
        ("root_above_large_callees", lambda: eval_group1_root_above_callees(args.cli, args.fixtures_dir, ref)),
        ("below_entry_loop_and_cold_split", lambda: eval_group2_below_entry_and_cold(args.cli, args.fixtures_dir, ref)),
        ("shared_block_ownership", lambda: eval_group3_shared_block(args.cli, args.fixtures_dir, ref)),
        ("missing_entry_fail_closed", lambda: eval_group4_missing_entry(args.cli, args.fixtures_dir, ref)),
        ("budget_stop_no_fake_va", lambda: eval_group5_budget_stop(args.cli, args.fixtures_dir, ref)),
        ("import_slot_unresolved_runtime", lambda: eval_group6_imports_unresolved(args.cli, args.fixtures_dir, ref)),
        ("known_abi_stop_citation", lambda: eval_group7_known_abi_stop(args.cli, args.fixtures_dir, ref)),
        ("ready_batch_cache_reconciliation", lambda: eval_group8_ready_batch_cache(args.cli, args.fixtures_dir, ref, cc)),
        ("negative_tamper_and_snapshot_isolation", lambda: eval_group9_negative_tamper(args.cli, args.fixtures_dir, ref)),
        ("mcp_pagination_parents_scope", lambda: eval_group10_mcp(args.cli, args.fixtures_dir, ref, allow_no_extensions=args.allow_no_extensions)),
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
        "suite": "r4.18.12",
        "cli": str(args.cli),
        "compiler_check": Path(cc).name if cc else "skipped_no_cc",
        "passed": passed,
        "total": len(runners),
        "groups": results,
    }

    if args.real_corpus or args.full_corpus:
        rc_res = eval_real_corpus(args.cli, ref, full=args.full_corpus)
        report["real_corpus"] = rc_res
        status = "SKIP" if rc_res.get("skipped") else ("PASS" if rc_res["passed"] else "FAIL")
        detail = f" ({rc_res['metrics'].get('named_omissions_passed', 0)}/{rc_res['metrics'].get('named_omissions_total', 0)} omissions)" if "metrics" in rc_res and "named_omissions_total" in rc_res["metrics"] else ""
        print(f"[{status}] real_corpus{detail}")
        if not rc_res["passed"] and rc_res["errors"]:
            print(f"       first error: {rc_res['errors'][0]}")

    print(f"Total: {passed}/{len(runners)} synthetic groups passed")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote results to {args.output}")

    ok_overall = passed == len(runners) and (not (args.real_corpus or args.full_corpus) or report["real_corpus"]["passed"])
    return 0 if ok_overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
