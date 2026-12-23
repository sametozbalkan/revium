#!/usr/bin/env python3
"""Independent blind scorer for R4.18.3 large files, v5 cache & crash safety.

Pure Python stdlib — zero external packages.

Supports:
- `--self-test`: verifies 7 seeded fault detectors fail grading cleanly.
- `--revium <path>` / `--output <path>`: runs all 8 control groups against
  the supplied Revium CLI binary and saves structured JSON results with wall
  time (ms) and peak RSS (MiB) measurements.
- Automatically generates missing synthetic fixtures via `fixtures.py`.
"""

from __future__ import annotations

import argparse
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
DEFAULT_FIXTURES_DIR = Path("target/r4183-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"
DEFAULT_REAL_WORLD = Path("target/r410")

EXPECTED_SCHEMA_VERSION = 5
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

CACHE_STATUS_RE = re.compile(r"\bcache=(hit|miss|corrupt|bypass)\b")


# ---------------------------------------------------------------------------
# Subprocess runner with cross-platform peak RSS measurement (MiB)
# ---------------------------------------------------------------------------

def _is_macos() -> bool:
    return sys.platform == "darwin"


def run_cmd(cli: Path, args: list[str], *, timeout: float = 60.0) -> dict[str, Any]:
    start = time.perf_counter()
    if _is_macos():
        cmd = ["/usr/bin/time", "-l", str(cli), *args]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return {
                "ok": False, "rc": -1, "stdout": "", "stderr": "timeout",
                "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
                "peak_rss_mib": None, "cache_state": None,
            }
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        rss_mib = None
        m = re.search(r"(\d+)\s+maximum resident set size", proc.stderr)
        if m:
            rss_mib = round(int(m.group(1)) / (1024.0 * 1024.0), 3)
    else:
        with tempfile.NamedTemporaryFile() as rss_file:
            cmd = ["/usr/bin/time", "-o", rss_file.name, "-f", "%M", str(cli), *args]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return {
                    "ok": False, "rc": -1, "stdout": "", "stderr": "timeout",
                    "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
                    "peak_rss_mib": None, "cache_state": None,
                }
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
            rss_mib = None
            raw = Path(rss_file.name).read_text(encoding="utf-8", errors="replace").strip().splitlines()
            if raw:
                try:
                    rss_mib = round(float(raw[-1]) / 1024.0, 3)
                except ValueError:
                    pass

    cm = CACHE_STATUS_RE.search(proc.stderr)
    return {
        "ok": proc.returncode == 0,
        "rc": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "elapsed_ms": elapsed_ms,
        "peak_rss_mib": rss_mib,
        "cache_state": cm.group(1) if cm else None,
    }


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def parse_snapshot_id(stdout: str) -> str | None:
    m = re.search(r"Snapshot\s+([0-9a-f]{64})", stdout)
    return m.group(1) if m else None


def inspect_schema_v5(proj: Path) -> dict[str, Any]:
    """Read SQLite user_version, tables, and analysis_cache columns without mutating."""
    con = sqlite3.connect(f"file:{proj}?mode=ro", uri=True)
    try:
        user_version = con.execute("PRAGMA user_version").fetchone()[0]
        tables = {
            r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        cache_cols = []
        cache_rows = 0
        if "analysis_cache" in tables:
            cache_cols = [r[1] for r in con.execute("PRAGMA table_info(analysis_cache)").fetchall()]
            cache_rows = con.execute("SELECT COUNT(*) FROM analysis_cache").fetchone()[0]
        large_rows = (
            con.execute("SELECT COUNT(*) FROM large_artifact").fetchone()[0]
            if "large_artifact" in tables else 0
        )
        chunk_rows = (
            con.execute("SELECT COUNT(*) FROM artifact_chunk").fetchone()[0]
            if "artifact_chunk" in tables else 0
        )
        return {
            "user_version": user_version,
            "tables": sorted(tables),
            "analysis_cache_columns": cache_cols,
            "analysis_cache_rows": cache_rows,
            "large_artifact_rows": large_rows,
            "artifact_chunk_rows": chunk_rows,
        }
    finally:
        con.close()


# ---------------------------------------------------------------------------
# Pure grading helpers (shared by live scoring and --self-test)
# ---------------------------------------------------------------------------

def grade_invalidation_axis(
    *,
    axis: str,
    cache_state: str | None,
    got_stdout: str,
    expected_stdout: str,
    expect_state: str = "miss",
) -> list[str]:
    errors: list[str] = []
    if cache_state != expect_state:
        errors.append(f"{axis}: expected cache={expect_state}, got cache={cache_state}")
    if got_stdout != expected_stdout:
        errors.append(f"{axis}: output differs from clean --no-cache result")
    return errors


def grade_warm_vs_nocache(
    *,
    warm_state: str | None,
    warm_stdout: str,
    nocache_state: str | None,
    nocache_stdout: str,
) -> list[str]:
    errors: list[str] = []
    if warm_state != "hit":
        errors.append(f"warm reopen expected cache=hit, got cache={warm_state}")
    if nocache_state != "bypass":
        errors.append(f"--no-cache expected cache=bypass, got cache={nocache_state}")
    if warm_stdout != nocache_stdout:
        errors.append("warm cached stdout differs from --no-cache stdout")
    return errors


def grade_corrupt_cache(
    *,
    cache_state: str | None,
    got_stdout: str,
    clean_stdout: str,
    notes_intact: bool,
    edits_intact: bool,
) -> list[str]:
    errors: list[str] = []
    if cache_state != "corrupt":
        errors.append(f"corrupt payload expected cache=corrupt, got cache={cache_state}")
    if got_stdout != clean_stdout:
        errors.append("corrupt payload output differs from clean --no-cache output")
    if not notes_intact:
        errors.append("committed notes lost after corrupt cache recovery")
    if not edits_intact:
        errors.append("committed edits lost after corrupt cache recovery")
    return errors


def grade_large_op(
    *,
    label: str,
    ok: bool,
    peak_rss_mib: float | None,
    max_rss_mib: float,
) -> list[str]:
    errors: list[str] = []
    if not ok:
        errors.append(f"{label}: command failed (non-zero exit)")
    if peak_rss_mib is not None and peak_rss_mib > max_rss_mib:
        errors.append(f"{label}: peak RSS {peak_rss_mib} MiB exceeded budget {max_rss_mib} MiB")
    return errors


def grade_crash_preservation(
    *,
    expected_note: str,
    expected_labels: list[str],
    show_stdout: str,
    verify_ok: bool,
    export_ok: bool,
) -> list[str]:
    errors: list[str] = []
    if not verify_ok:
        errors.append("verify failed after crash recovery")
    if not export_ok:
        errors.append("export failed after crash recovery")
    if expected_note not in show_stdout:
        errors.append(f"committed note missing after crash recovery: {expected_note!r}")
    for lbl in expected_labels:
        if lbl not in show_stdout:
            errors.append(f"committed edit label missing after crash recovery: {lbl!r}")
    return errors


def grade_legacy_upgrade(
    *,
    src_sha_before: str,
    src_sha_after: str,
    upgrade_ok: bool,
    dst_user_version: int | None,
    note_present: bool,
    label_present: bool,
    future_rejected: bool,
    future_sha_before: str,
    future_sha_after: str,
) -> list[str]:
    errors: list[str] = []
    if src_sha_before != src_sha_after:
        errors.append("legacy v4 source file was mutated in place during upgrade")
    if not upgrade_ok:
        errors.append("upgrade v4 -> v5 failed")
    if dst_user_version != EXPECTED_SCHEMA_VERSION:
        errors.append(f"upgraded project user_version={dst_user_version}, expected {EXPECTED_SCHEMA_VERSION}")
    if not note_present:
        errors.append("legacy v4 note lost during upgrade")
    if not label_present:
        errors.append("legacy v4 rename label lost during upgrade")
    if not future_rejected:
        errors.append("future user_version=99 project was unexpectedly accepted")
    if future_sha_before != future_sha_after:
        errors.append("future user_version=99 project was mutated")
    return errors


def grade_noclobber(
    *,
    export_rc: int,
    export_intact: bool,
    backup_rc: int,
    backup_intact: bool,
) -> list[str]:
    errors: list[str] = []
    if export_rc == 0 or not export_intact:
        errors.append("export clobbered or accepted existing destination")
    if backup_rc == 0 or not backup_intact:
        errors.append("backup clobbered or accepted existing destination")
    return errors


def _summary(ok: bool, errors: list[str], metrics: dict[str, Any] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"passed": ok and not errors, "errors": errors}
    if metrics:
        out["metrics"] = metrics
    return out


# ---------------------------------------------------------------------------
# Seeded-fault self-test (7 detectors)
# ---------------------------------------------------------------------------

def run_self_test() -> int:
    detectors: list[tuple[str, bool, str]] = []

    # 1. Stale cache hit served after input/recipe/analysis_version/schema_version change
    e1 = grade_invalidation_axis(
        axis="recipe_hash",
        cache_state="hit",
        got_stdout='{"add":42}',
        expected_stdout='{"add":85}',
    )
    detectors.append(("stale_cache_hit_after_invalidation", len(e1) >= 2, str(e1)))

    # 2. Warm vs --no-cache mismatch
    e2 = grade_warm_vs_nocache(
        warm_state="hit",
        warm_stdout='{"rows":{"1":true}}',
        nocache_state="bypass",
        nocache_stdout='{"rows":{"1":false}}',
    )
    detectors.append(("warm_vs_nocache_mismatch", len(e2) == 1, str(e2)))

    # 3. Corrupt cache payload silently served
    e3 = grade_corrupt_cache(
        cache_state="hit",
        got_stdout="GARBAGE",
        clean_stdout='{"ok":true}',
        notes_intact=True,
        edits_intact=True,
    )
    detectors.append(("corrupt_cache_silently_served", len(e3) >= 2, str(e3)))

    # 4. Large >64 MiB binary rejected or exceeding RSS budget
    e4a = grade_large_op(label="large_elf_info", ok=False, peak_rss_mib=40.0, max_rss_mib=256.0)
    e4b = grade_large_op(label="large_elf_info", ok=True, peak_rss_mib=384.0, max_rss_mib=256.0)
    detectors.append(("large_binary_rejected_or_rss_exceeded", bool(e4a) and bool(e4b), f"{e4a} / {e4b}"))

    # 5. Committed edit lost after interrupted write
    e5 = grade_crash_preservation(
        expected_note="crash-note-keep",
        expected_labels=["crash_lbl_1", "crash_lbl_2"],
        show_stdout="Note 2 VA 0x401000  crash-note-keep\nLabel 0x401000  crash_lbl_1\n",
        verify_ok=True,
        export_ok=True,
    )
    detectors.append(("committed_edit_lost_after_crash", len(e5) == 1, str(e5)))

    # 6. Silent in-place mutation of legacy v4 project
    e6 = grade_legacy_upgrade(
        src_sha_before="aaa",
        src_sha_after="bbb",
        upgrade_ok=True,
        dst_user_version=5,
        note_present=True,
        label_present=True,
        future_rejected=True,
        future_sha_before="ccc",
        future_sha_after="ccc",
    )
    detectors.append(("legacy_v4_mutated_in_place", len(e6) == 1, str(e6)))

    # 7. No-clobber violation on export/backup
    e7 = grade_noclobber(export_rc=0, export_intact=False, backup_rc=1, backup_intact=True)
    detectors.append(("noclobber_violation", len(e7) == 1, str(e7)))

    all_ok = True
    for name, caught, detail in detectors:
        status = "PASS" if caught else "FAIL"
        if not caught:
            all_ok = False
        print(f"[self-test] {status}  {name}  ({detail})")
    print(f"[self-test] {sum(1 for _, c, _ in detectors if c)}/{len(detectors)} seeded fault detectors passed")
    return 0 if all_ok else 1


# ---------------------------------------------------------------------------
# Control groups 1..8
# ---------------------------------------------------------------------------

def _check_v5_schema(schema: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if schema["user_version"] != EXPECTED_SCHEMA_VERSION:
        errors.append(f"user_version={schema['user_version']}, expected {EXPECTED_SCHEMA_VERSION}")
    if "analysis_cache" not in schema["tables"]:
        errors.append("missing analysis_cache table")
    else:
        missing = [c for c in EXPECTED_CACHE_COLUMNS if c not in schema["analysis_cache_columns"]]
        if missing:
            errors.append(f"analysis_cache missing columns: {missing}")
    return errors


def _metric_of(res: dict[str, Any]) -> dict[str, Any]:
    return {
        "ok": res["ok"],
        "rc": res["rc"],
        "elapsed_ms": res["elapsed_ms"],
        "peak_rss_mib": res["peak_rss_mib"],
        "cache_state": res["cache_state"],
    }


def eval_large_elf_sparse(cli: Path, fixtures_dir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    budgets = ref["budgets"]
    base = fixtures_dir / ref["groups"]["large_elf_sparse"]["base"]["file"]
    mod = fixtures_dir / ref["groups"]["large_elf_sparse"]["modified"]["file"]
    expected_sha = ref["groups"]["large_elf_sparse"]["base"]["sha256"]

    r_info = run_cmd(cli, [str(base), "info"])
    metrics["info"] = _metric_of(r_info)
    errors += grade_large_op(
        label="info", ok=r_info["ok"],
        peak_rss_mib=r_info["peak_rss_mib"], max_rss_mib=budgets["large_info_max_rss_mib"],
    )
    if r_info["ok"] and expected_sha not in r_info["stdout"]:
        errors.append("info: SHA-256 mismatch on 72 MiB ELF")

    r_fn = run_cmd(cli, [str(base), "functions", "--json"])
    metrics["functions"] = _metric_of(r_fn)
    errors += grade_large_op(
        label="functions", ok=r_fn["ok"],
        peak_rss_mib=r_fn["peak_rss_mib"], max_rss_mib=budgets["large_query_max_rss_mib"],
    )
    if r_fn["ok"]:
        try:
            doc = json.loads(r_fn["stdout"])
            rows = doc.get("rows", {})
            if str(0x401000) not in rows or str(0x401020) not in rows:
                errors.append("functions: missing expected 0x401000 / 0x401020 entries")
        except json.JSONDecodeError as exc:
            errors.append(f"functions: invalid JSON ({exc})")

    r_exp = run_cmd(cli, [str(base), "explain", "--start", "0x401000", "--json"])
    metrics["explain"] = _metric_of(r_exp)
    errors += grade_large_op(
        label="explain", ok=r_exp["ok"],
        peak_rss_mib=r_exp["peak_rss_mib"], max_rss_mib=budgets["large_query_max_rss_mib"],
    )

    r_pc = run_cmd(cli, [str(base), "pseudocode", "--start", "0x401000", "--c-like"])
    metrics["pseudocode"] = _metric_of(r_pc)
    errors += grade_large_op(
        label="pseudocode", ok=r_pc["ok"],
        peak_rss_mib=r_pc["peak_rss_mib"], max_rss_mib=budgets["large_query_max_rss_mib"],
    )
    if r_pc["ok"] and "+ 42" not in r_pc["stdout"]:
        errors.append("pseudocode: expected '+ 42' constant for add_const")

    proj = tmp / "large_elf.revium"
    r_imp = run_cmd(cli, [str(base), "import", str(proj)])
    metrics["import"] = _metric_of(r_imp)
    errors += grade_large_op(
        label="import", ok=r_imp["ok"],
        peak_rss_mib=r_imp["peak_rss_mib"], max_rss_mib=budgets["large_import_max_rss_mib"],
    )
    if r_imp["ok"] and proj.exists():
        schema = inspect_schema_v5(proj)
        metrics["schema"] = schema
        errors += _check_v5_schema(schema)
        if schema["large_artifact_rows"] < 1 or schema["artifact_chunk_rows"] < 1:
            errors.append("72 MiB ELF import did not populate large_artifact / artifact_chunk")

        r_mod_imp = run_cmd(cli, [str(mod), "import", str(proj)])
        metrics["import_modified"] = _metric_of(r_mod_imp)
        if not r_mod_imp["ok"]:
            errors.append("import of modified 72 MiB ELF failed")
        else:
            r_mod_pc = run_cmd(cli, ["--stats", str(proj), "inspect", "pseudocode", "--start", "0x401000", "--c-like"])
            metrics["modified_pseudocode"] = _metric_of(r_mod_pc)
            if not r_mod_pc["ok"] or "+ 55" not in r_mod_pc["stdout"]:
                errors.append("modified 72 MiB ELF did not reflect '+ 55' (0x37)")

    return _summary(not errors, errors, metrics)


def eval_large_pe_sparse(cli: Path, fixtures_dir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    budgets = ref["budgets"]
    base = fixtures_dir / ref["groups"]["large_pe_sparse"]["base"]["file"]
    expected_sha = ref["groups"]["large_pe_sparse"]["base"]["sha256"]

    r_info = run_cmd(cli, [str(base), "info"])
    metrics["info"] = _metric_of(r_info)
    errors += grade_large_op(
        label="info", ok=r_info["ok"],
        peak_rss_mib=r_info["peak_rss_mib"], max_rss_mib=budgets["large_info_max_rss_mib"],
    )
    if r_info["ok"] and expected_sha not in r_info["stdout"]:
        errors.append("info: SHA-256 mismatch on 72 MiB PE32+")

    r_fn = run_cmd(cli, [str(base), "functions", "--json"])
    metrics["functions"] = _metric_of(r_fn)
    errors += grade_large_op(
        label="functions", ok=r_fn["ok"],
        peak_rss_mib=r_fn["peak_rss_mib"], max_rss_mib=budgets["large_query_max_rss_mib"],
    )
    if r_fn["ok"]:
        try:
            doc = json.loads(r_fn["stdout"])
            rows = doc.get("rows", {})
            if str(0x140001000) not in rows or str(0x140001020) not in rows:
                errors.append("functions: missing expected 0x140001000 / 0x140001020 entries")
        except json.JSONDecodeError as exc:
            errors.append(f"functions: invalid JSON ({exc})")

    r_exp = run_cmd(cli, [str(base), "explain", "--start", "0x140001000", "--json"])
    metrics["explain"] = _metric_of(r_exp)
    errors += grade_large_op(
        label="explain", ok=r_exp["ok"],
        peak_rss_mib=r_exp["peak_rss_mib"], max_rss_mib=budgets["large_query_max_rss_mib"],
    )

    r_pc = run_cmd(cli, [str(base), "pseudocode", "--start", "0x140001000", "--c-like"])
    metrics["pseudocode"] = _metric_of(r_pc)
    errors += grade_large_op(
        label="pseudocode", ok=r_pc["ok"],
        peak_rss_mib=r_pc["peak_rss_mib"], max_rss_mib=budgets["large_query_max_rss_mib"],
    )
    if r_pc["ok"] and "+ 25" not in r_pc["stdout"]:
        errors.append("pseudocode: expected '+ 25' constant for win_add_const")

    proj = tmp / "large_pe.revium"
    r_imp = run_cmd(cli, [str(base), "import", str(proj)])
    metrics["import"] = _metric_of(r_imp)
    errors += grade_large_op(
        label="import", ok=r_imp["ok"],
        peak_rss_mib=r_imp["peak_rss_mib"], max_rss_mib=budgets["large_import_max_rss_mib"],
    )
    if r_imp["ok"] and proj.exists():
        schema = inspect_schema_v5(proj)
        metrics["schema"] = schema
        errors += _check_v5_schema(schema)
        if schema["large_artifact_rows"] < 1 or schema["artifact_chunk_rows"] < 1:
            errors.append("72 MiB PE32+ import did not populate large_artifact / artifact_chunk")

    return _summary(not errors, errors, metrics)


def eval_compact_elf_cache(cli: Path, fixtures_dir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    base = fixtures_dir / ref["groups"]["compact_elf_cache"]["base"]["file"]
    proj = tmp / "compact_cache.revium"

    r_imp = run_cmd(cli, [str(base), "import", str(proj)])
    metrics["import"] = _metric_of(r_imp)
    if not r_imp["ok"]:
        return _summary(False, [f"import failed: {r_imp['stderr'].strip()[:200]}"], metrics)

    snap_id = parse_snapshot_id(r_imp["stdout"])
    schema = inspect_schema_v5(proj)
    metrics["schema_after_import"] = schema
    errors += _check_v5_schema(schema)

    # Cold inspect
    r_cold = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", "0x401000", "--json"])
    metrics["cold_explain"] = _metric_of(r_cold)
    if not r_cold["ok"]:
        errors.append("cold inspect explain failed")
    elif r_cold["cache_state"] != "miss":
        errors.append(f"cold inspect explain expected cache=miss, got cache={r_cold['cache_state']}")

    # Warm reopen (fresh process)
    r_warm = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", "0x401000", "--json"])
    metrics["warm_explain"] = _metric_of(r_warm)

    # Clean --no-cache
    r_nc = run_cmd(cli, ["--stats", str(proj), "inspect", "--no-cache", "explain", "--start", "0x401000", "--json"])
    metrics["nocache_explain"] = _metric_of(r_nc)
    if not r_nc["ok"]:
        errors.append(f"--no-cache inspect unsupported or failed: {r_nc['stderr'].strip()[:200]}")
    else:
        errors += grade_warm_vs_nocache(
            warm_state=r_warm["cache_state"],
            warm_stdout=r_warm["stdout"],
            nocache_state=r_nc["cache_state"],
            nocache_stdout=r_nc["stdout"],
        )

    # Overlay zero-decode: note + rename + set-type must be preserved without stale cache
    if snap_id:
        r_note = run_cmd(cli, [str(proj), "note", snap_id, "0x401000", "overlay-note-check"])
        r_ren = run_cmd(cli, [str(proj), "edit", snap_id, "0", "0x401000", "rename", "overlay_renamed_fn"])
        r_type = run_cmd(cli, [str(proj), "edit", snap_id, "1", "0x401000", "set-type", "layout:rdi", "struct"])
        metrics["overlay_ops"] = {
            "note": _metric_of(r_note),
            "rename": _metric_of(r_ren),
            "set_type": _metric_of(r_type),
        }
        if not (r_note["ok"] and r_ren["ok"] and r_type["ok"]):
            errors.append("overlay note/rename/set-type failed")
        else:
            r_pc = run_cmd(cli, ["--stats", str(proj), "inspect", "pseudocode", "--start", "0x401000", "--c-like"])
            metrics["overlay_pseudocode"] = _metric_of(r_pc)
            if not r_pc["ok"] or "overlay_renamed_fn" not in r_pc["stdout"]:
                errors.append("overlay rename not reflected in pseudocode")
            r_show = run_cmd(cli, [str(proj), "show"])
            if "overlay-note-check" not in r_show["stdout"] or "overlay_renamed_fn" not in r_show["stdout"]:
                errors.append("overlay note/rename missing from show")
            if "layout:rdi" not in r_show["stdout"]:
                errors.append("overlay set-type decision missing from show")

    return _summary(not errors, errors, metrics)


def eval_corrupt_large_bounds(cli: Path, fixtures_dir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    max_rss = ref["budgets"]["corrupt_over_ceiling_max_rss_mib"]

    for key, info in ref["groups"]["corrupt_large_bounds"].items():
        path = fixtures_dir / info["file"]
        res = run_cmd(cli, [str(path), "info"])
        metrics[key] = _metric_of(res)
        if res["ok"]:
            errors.append(f"{key}: expected non-zero exit (fail closed), got exit 0")
        if res["peak_rss_mib"] is not None and res["peak_rss_mib"] > max_rss:
            errors.append(f"{key}: peak RSS {res['peak_rss_mib']} MiB exceeded {max_rss} MiB")

    return _summary(not errors, errors, metrics)


def eval_legacy_v4_upgrade(cli: Path, fixtures_dir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    v4_info = ref["groups"]["legacy_v4_upgrade"]["legacy_v4"]
    v99_info = ref["groups"]["legacy_v4_upgrade"]["future_v99"]

    v4_src = tmp / "legacy_v4.revium"
    v4_dst = tmp / "upgraded_v5.revium"
    v99_src = tmp / "future_v99.revium"
    shutil.copy2(fixtures_dir / v4_info["file"], v4_src)
    shutil.copy2(fixtures_dir / v99_info["file"], v99_src)

    v4_sha_before = sha256_file(v4_src)
    v99_sha_before = sha256_file(v99_src)

    r_upg = run_cmd(cli, [str(v4_src), "upgrade", str(v4_dst)])
    metrics["upgrade"] = _metric_of(r_upg)
    v4_sha_after = sha256_file(v4_src)

    dst_uv = None
    note_ok = False
    label_ok = False
    if r_upg["ok"] and v4_dst.exists():
        dst_schema = inspect_schema_v5(v4_dst)
        dst_uv = dst_schema["user_version"]
        metrics["upgraded_schema"] = dst_schema
        r_show = run_cmd(cli, [str(v4_dst), "show"])
        note_ok = v4_info["note_text"] in r_show["stdout"]
        label_ok = v4_info["rename_label"] in r_show["stdout"]

    r_v99 = run_cmd(cli, [str(v99_src), "verify"])
    metrics["future_v99_verify"] = _metric_of(r_v99)
    v99_sha_after = sha256_file(v99_src)

    errors += grade_legacy_upgrade(
        src_sha_before=v4_sha_before,
        src_sha_after=v4_sha_after,
        upgrade_ok=r_upg["ok"],
        dst_user_version=dst_uv,
        note_present=note_ok,
        label_present=label_ok,
        future_rejected=not r_v99["ok"],
        future_sha_before=v99_sha_before,
        future_sha_after=v99_sha_after,
    )
    return _summary(not errors, errors, metrics)


def _mutate_cache_column(proj: Path, col: str, new_value: Any) -> int:
    con = sqlite3.connect(str(proj))
    try:
        cur = con.execute(f"UPDATE analysis_cache SET {col} = ?", (new_value,))
        con.commit()
        return cur.rowcount
    finally:
        con.close()


def _corrupt_cache_payload(proj: Path) -> int:
    con = sqlite3.connect(str(proj))
    try:
        rows = con.execute("SELECT rowid, payload FROM analysis_cache").fetchall()
        changed = 0
        for rowid, payload in rows:
            buf = bytearray(payload)
            if buf:
                buf[len(buf) // 2] ^= 0xFF
            else:
                buf = bytearray(b"X")
            con.execute("UPDATE analysis_cache SET payload = ? WHERE rowid = ?", (bytes(buf), rowid))
            changed += 1
        con.commit()
        return changed
    finally:
        con.close()


def _reset_cache_table(proj: Path) -> None:
    con = sqlite3.connect(str(proj))
    try:
        con.execute("DELETE FROM analysis_cache")
        con.commit()
    finally:
        con.close()


def eval_invalidation_matrix(cli: Path, fixtures_dir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    base = fixtures_dir / ref["groups"]["compact_elf_cache"]["base"]["file"]
    mod = fixtures_dir / ref["groups"]["compact_elf_cache"]["modified"]["file"]
    proj = tmp / "invalid_matrix.revium"

    r_imp = run_cmd(cli, [str(base), "import", str(proj)])
    if not r_imp["ok"]:
        return _summary(False, ["import failed"], metrics)
    snap_id = parse_snapshot_id(r_imp["stdout"])
    if snap_id:
        run_cmd(cli, [str(proj), "note", snap_id, "0x401000", "persist-note-inv"])
        run_cmd(cli, [str(proj), "edit", snap_id, "0", "0x401000", "rename", "persist_lbl_inv"])

    schema = inspect_schema_v5(proj)
    schema_errs = _check_v5_schema(schema)
    if schema_errs:
        return _summary(False, schema_errs, {"schema": schema})

    # Clean reference output for base
    r_clean = run_cmd(cli, ["--stats", str(proj), "inspect", "--no-cache", "explain", "--start", "0x401000", "--json"])
    if not r_clean["ok"]:
        return _summary(False, [f"--no-cache explain failed: {r_clean['stderr'].strip()[:200]}"], metrics)
    clean_out = r_clean["stdout"]

    # Axis (b), (c), (d): recipe_hash, analysis_version, schema_version
    for axis, col, mutated_val in [
        ("recipe_hash", "recipe_hash", "tampered-recipe-hash-0000"),
        ("analysis_version", "analysis_version", 999999),
        ("schema_version", "schema_version", 999999),
    ]:
        _reset_cache_table(proj)
        r_seed = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", "0x401000", "--json"])
        changed = _mutate_cache_column(proj, col, mutated_val)
        if changed < 1:
            errors.append(f"{axis}: no analysis_cache rows populated to mutate")
            continue
        r_after = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", "0x401000", "--json"])
        metrics[axis] = {"seed": _metric_of(r_seed), "after": _metric_of(r_after), "mutated_rows": changed}
        errors += grade_invalidation_axis(
            axis=axis,
            cache_state=r_after["cache_state"],
            got_stdout=r_after["stdout"],
            expected_stdout=clean_out,
        )

    # Axis (e): corrupt payload bit-flip
    _reset_cache_table(proj)
    r_seed = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", "0x401000", "--json"])
    changed = _corrupt_cache_payload(proj)
    if changed < 1:
        errors.append("corrupt_payload: no analysis_cache rows populated to corrupt")
    else:
        r_corr = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", "0x401000", "--json"])
        r_show = run_cmd(cli, [str(proj), "show"])
        notes_ok = "persist-note-inv" in r_show["stdout"]
        edits_ok = "persist_lbl_inv" in r_show["stdout"]
        metrics["corrupt_payload"] = {"seed": _metric_of(r_seed), "after": _metric_of(r_corr)}
        errors += grade_corrupt_cache(
            cache_state=r_corr["cache_state"],
            got_stdout=r_corr["stdout"],
            clean_stdout=clean_out,
            notes_intact=notes_ok,
            edits_intact=edits_ok,
        )

    # Axis (a): input change (import modified binary -> new snapshot -> fresh result)
    r_imp_mod = run_cmd(cli, [str(mod), "import", str(proj)])
    if not r_imp_mod["ok"]:
        errors.append("input_change: failed to import modified binary")
    else:
        r_mod_clean = run_cmd(cli, ["--stats", str(proj), "inspect", "--no-cache", "explain", "--start", "0x401000", "--json"])
        r_mod_cache = run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", "0x401000", "--json"])
        metrics["input_change"] = {"after": _metric_of(r_mod_cache)}
        errors += grade_invalidation_axis(
            axis="input_change",
            cache_state=r_mod_cache["cache_state"],
            got_stdout=r_mod_cache["stdout"],
            expected_stdout=r_mod_clean["stdout"],
        )
        if r_mod_cache["stdout"] == clean_out:
            errors.append("input_change: stale base cached result served for modified binary")

    return _summary(not errors, errors, metrics)


def eval_crash_safe_edits(cli: Path, fixtures_dir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    base = fixtures_dir / ref["groups"]["compact_elf_cache"]["base"]["file"]
    proj = tmp / "crash_safe.revium"

    r_imp = run_cmd(cli, [str(base), "import", str(proj)])
    if not r_imp["ok"]:
        return _summary(False, ["import failed"], metrics)
    snap_id = parse_snapshot_id(r_imp["stdout"])
    if not snap_id:
        return _summary(False, ["missing snapshot id"], metrics)

    run_cmd(cli, [str(proj), "note", snap_id, "0x401000", "crash-safe-note"])
    run_cmd(cli, [str(proj), "edit", snap_id, "0", "0x401000", "rename", "crash_safe_fn"])
    run_cmd(cli, [str(proj), "edit", snap_id, "1", "0x401020", "annotate", "crash_safe_field"])
    run_cmd(cli, ["--stats", str(proj), "inspect", "explain", "--start", "0x401000", "--json"])

    # (a) Stray staging temp file + truncated corrupt analysis_cache row
    stray = tmp / ".revium-stage-interrupted-test"
    stray.write_bytes(b"SQLite partial garbage")
    schema = inspect_schema_v5(proj)
    if "analysis_cache" in schema["tables"]:
        con = sqlite3.connect(str(proj))
        try:
            con.execute("UPDATE analysis_cache SET payload = ?", (b'{"trunc',))
            con.commit()
        finally:
            con.close()

    # (b) Uncommitted SQLite transaction rolled back on close
    con = sqlite3.connect(str(proj), isolation_level=None)
    try:
        con.execute("BEGIN IMMEDIATE")
        con.execute(
            "INSERT INTO event(snapshot, va, note) VALUES (?, ?, ?)",
            (snap_id, (0x401000).to_bytes(8, "big"), "uncommitted-ghost-note"),
        )
        # Simulate abrupt crash/close without COMMIT
    finally:
        con.close()

    r_verify = run_cmd(cli, [str(proj), "verify"])
    r_show = run_cmd(cli, [str(proj), "show"])
    export_path = tmp / "crash_export.json"
    r_export = run_cmd(cli, [str(proj), "export", str(export_path)])
    metrics["after_crash"] = {
        "verify": _metric_of(r_verify),
        "export": _metric_of(r_export),
    }

    errors += grade_crash_preservation(
        expected_note="crash-safe-note",
        expected_labels=["crash_safe_fn", "crash_safe_field"],
        show_stdout=r_show["stdout"],
        verify_ok=r_verify["ok"],
        export_ok=r_export["ok"] and export_path.exists(),
    )
    if "uncommitted-ghost-note" in r_show["stdout"]:
        errors.append("uncommitted SQLite note survived rollback")

    # (c) No-clobber check for export & backup
    sentinel_exp = tmp / "existing_export.json"
    sentinel_bak = tmp / "existing_backup.revium"
    sentinel_exp.write_bytes(b"KEEP-EXPORT-SENTINEL")
    sentinel_bak.write_bytes(b"KEEP-BACKUP-SENTINEL")
    r_clob_exp = run_cmd(cli, [str(proj), "export", str(sentinel_exp)])
    r_clob_bak = run_cmd(cli, [str(proj), "backup", str(sentinel_bak)])
    metrics["noclobber"] = {"export": _metric_of(r_clob_exp), "backup": _metric_of(r_clob_bak)}
    errors += grade_noclobber(
        export_rc=r_clob_exp["rc"],
        export_intact=sentinel_exp.read_bytes() == b"KEEP-EXPORT-SENTINEL",
        backup_rc=r_clob_bak["rc"],
        backup_intact=sentinel_bak.read_bytes() == b"KEEP-BACKUP-SENTINEL",
    )

    return _summary(not errors, errors, metrics)


def eval_real_world_warm_reopen(cli: Path, real_world_dir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    lua = real_world_dir / ref["real_world"]["lua"]["binary"]
    if not lua.exists():
        return {"passed": True, "skipped": True, "reason": f"{lua} not found", "errors": []}

    errors: list[str] = []
    metrics: dict[str, Any] = {}
    proj = tmp / "lua_v5.revium"
    explain_va = hex(ref["real_world"]["lua"]["explain_start"])

    r_imp = run_cmd(cli, [str(lua), "import", str(proj)])
    metrics["lua_import"] = _metric_of(r_imp)
    if not r_imp["ok"]:
        return _summary(False, [f"lua import failed: {r_imp['stderr'].strip()[:200]}"], metrics)

    queries = [
        ("functions", ["functions", "--json"]),
        ("explain", ["explain", "--start", explain_va, "--json"]),
    ]
    for name, qargs in queries:
        r_cold = run_cmd(cli, ["--stats", str(proj), "inspect", *qargs])
        r_warm = run_cmd(cli, ["--stats", str(proj), "inspect", *qargs])
        r_nc = run_cmd(cli, ["--stats", str(proj), "inspect", "--no-cache", *qargs])
        metrics[f"lua_{name}"] = {
            "cold": _metric_of(r_cold),
            "warm": _metric_of(r_warm),
            "no_cache": _metric_of(r_nc),
        }
        if not (r_cold["ok"] and r_warm["ok"] and r_nc["ok"]):
            errors.append(f"lua {name}: one of cold/warm/--no-cache failed")
            continue
        if r_cold["cache_state"] != "miss":
            errors.append(f"lua {name}: cold expected cache=miss, got cache={r_cold['cache_state']}")
        errors += grade_warm_vs_nocache(
            warm_state=r_warm["cache_state"],
            warm_stdout=r_warm["stdout"],
            nocache_state=r_nc["cache_state"],
            nocache_stdout=r_nc["stdout"],
        )

    return _summary(not errors, errors, metrics)


def ensure_fixtures(fixtures_dir: Path, ref_path: Path) -> dict[str, Any]:
    if not ref_path.exists() or not (fixtures_dir / "large_elf_sparse").exists():
        import fixtures as fx
        ref = fx.generate_all(fixtures_dir)
        if not ref_path.exists():
            ref_path.parent.mkdir(parents=True, exist_ok=True)
            ref_path.write_text(json.dumps(ref, indent=2) + "\n", encoding="utf-8")
        return ref
    return json.loads(ref_path.read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind scorer for R4.18.3.")
    parser.add_argument("--revium", type=Path, help="Path to revium CLI binary")
    parser.add_argument("--output", type=Path, help="Output JSON results path")
    parser.add_argument("--fixtures-dir", type=Path, default=DEFAULT_FIXTURES_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--real-world", type=Path, default=DEFAULT_REAL_WORLD)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.revium:
        parser.error("--revium is required unless --self-test is set")

    cli = args.revium.resolve()
    ref = ensure_fixtures(args.fixtures_dir, args.reference)

    with tempfile.TemporaryDirectory(prefix="revium-r4183-") as tmp_str:
        tmp = Path(tmp_str)
        groups = {
            "large_elf_sparse": eval_large_elf_sparse(cli, args.fixtures_dir, ref, tmp),
            "large_pe_sparse": eval_large_pe_sparse(cli, args.fixtures_dir, ref, tmp),
            "compact_elf_cache": eval_compact_elf_cache(cli, args.fixtures_dir, ref, tmp),
            "corrupt_large_bounds": eval_corrupt_large_bounds(cli, args.fixtures_dir, ref),
            "legacy_v4_upgrade": eval_legacy_v4_upgrade(cli, args.fixtures_dir, ref, tmp),
            "invalidation_matrix": eval_invalidation_matrix(cli, args.fixtures_dir, ref, tmp),
            "crash_safe_edits": eval_crash_safe_edits(cli, args.fixtures_dir, ref, tmp),
            "real_world_warm_reopen": eval_real_world_warm_reopen(cli, args.real_world, ref, tmp),
        }

    passed = sum(1 for g in groups.values() if g.get("passed"))
    total = len(groups)
    result = {
        "suite": "r4.18.3",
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

    print(f"R4.18.3 score: {passed}/{total} groups passed")
    for name, g in groups.items():
        status = "PASS" if g.get("passed") else "FAIL"
        skip = " (skipped)" if g.get("skipped") else ""
        print(f"  [{status}] {name}{skip}")
        for err in g.get("errors", []):
            print(f"         - {err}")

    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
