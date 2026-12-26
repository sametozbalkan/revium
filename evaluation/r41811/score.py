#!/usr/bin/env python3
"""Independent blind scorer for R4.18.11 — Batch analysis (`decompile-all`) & shared `SummaryStore`.

Pure Python 3 stdlib — zero external packages. Windows & Unix compatible.
Uses `gcc` or `clang` when present on PATH for optional `-std=c99 -fsyntax-only`
verification of `--mode c-valid` Ready outputs.

Supports:
- `--self-test`: runs 30 deterministic seeded-fault/tamper detectors.
- `--cli <path>` (alias `--revium`) / `--out <path>` (alias `--output`):
  evaluates all 10 control groups against the supplied Revium CLI binary.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_FIXTURES_DIR = Path("target/r41811-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

SCHEMA_NAME = "revium.decompile_all/1"
MIN_ANALYSIS_VERSION = 20

HEX_VA_RE = re.compile(r"^0x[0-9a-fA-F]+$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ROW_ADDR_RE = re.compile(r"^(0x[0-9a-fA-F]+(?:\s*,\s*0x[0-9a-fA-F]+)*)\s{2,}(.+)$")
SNAPSHOT_RE = re.compile(r"Snapshot\s+([0-9a-f]{64})")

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

VALID_STATUSES = {"ready", "partial", "error", "timeout", "cancelled"}
VALID_CACHE_STATES = {"hit", "miss", "bypass"}
VALID_MODES = {"c-like", "c-valid", "ssa", "explain"}


def detect_cc() -> str | None:
    for cand in ("gcc", "clang"):
        found = shutil.which(cand)
        if found:
            return found
    return None


def norm_nl(text: str | None) -> str | None:
    if text is None:
        return None
    return text.replace("\r\n", "\n").rstrip("\n")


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


def is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def is_pos_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 1


def is_hex_va_str(val: Any) -> bool:
    return isinstance(val, str) and bool(HEX_VA_RE.match(val))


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
            "stderr": "timeout",
            "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
        }
    return {
        "ok": proc.returncode == 0,
        "rc": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
    }


def _load_json(res: dict[str, Any], label: str) -> tuple[dict[str, Any] | None, str | None]:
    if not res["ok"]:
        return None, f"{label}: command failed (rc={res['rc']}): {res['stderr'].strip()[:220]}"
    try:
        doc = json.loads(res["stdout"])
    except json.JSONDecodeError as exc:
        return None, f"{label}: invalid JSON ({exc})"
    if not isinstance(doc, dict):
        return None, f"{label}: expected JSON object"
    return doc, None


def parse_snapshot_id(stdout: str) -> str | None:
    m = SNAPSHOT_RE.search(stdout)
    return m.group(1) if m else None


def parse_plain_rows(stdout: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for ln in norm_nl(stdout).splitlines() if stdout else []:
        m = ROW_ADDR_RE.match(ln.strip())
        if not m:
            continue
        origins = [hex_va(parse_va(tok)) for tok in m.group(1).split(",") if tok.strip()]
        rows.append({"text": m.group(2).strip(), "origins": origins})
    return rows


def split_partial_section(stdout: str) -> tuple[str, str]:
    text = norm_nl(stdout) or ""
    marker = "\nPartial block listing\n"
    if marker in text:
        head, tail = text.split(marker, 1)
        return head.rstrip("\n"), tail
    return text, ""


def _summary(passed: bool, errors: list[str], metrics: dict[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"passed": passed and not errors, "errors": errors}
    if metrics is not None:
        out["metrics"] = metrics
    out.update(extra)
    return out


# ---------------------------------------------------------------------------
# Strict envelope & semantic validators (also directly exercised by --self-test)
# ---------------------------------------------------------------------------

def validate_row_list(rows: Any, label: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(rows, list):
        return [f"{label}: expected list of row objects"]
    for i, row in enumerate(rows):
        if not isinstance(row, dict):
            errors.append(f"{label}[{i}]: expected object")
            continue
        if not isinstance(row.get("text"), str):
            errors.append(f"{label}[{i}].text: expected string")
        origins = row.get("origins")
        if not isinstance(origins, list):
            errors.append(f"{label}[{i}].origins: expected list")
        else:
            for j, o in enumerate(origins):
                if not is_hex_va_str(o):
                    errors.append(f"{label}[{i}].origins[{j}]: expected hex VA string, got {o!r}")
    return errors


def validate_envelope(
    doc: dict[str, Any],
    *,
    label: str,
    expected_mode: str,
    expected_selection: str,
    expected_sha256: str | None = None,
    expected_analysis_version: int | None = None,
    expected_requested: int | None = None,
    expected_truncated: bool | None = None,
    expected_cache_used: bool | None = None,
    expected_shared_summaries: bool | None = None,
    expected_partial_flag: bool | None = None,
) -> list[str]:
    errors: list[str] = []
    if doc.get("schema") != SCHEMA_NAME:
        errors.append(f"{label}: schema expected {SCHEMA_NAME!r}, got {doc.get('schema')!r}")

    av = doc.get("analysis_version")
    if not (isinstance(av, int) and not isinstance(av, bool) and av >= MIN_ANALYSIS_VERSION):
        errors.append(f"{label}: analysis_version must be int >= {MIN_ANALYSIS_VERSION}, got {av!r}")
    elif expected_analysis_version is not None and av != expected_analysis_version:
        errors.append(f"{label}: analysis_version {av} != isolated {expected_analysis_version}")

    if doc.get("mode") != expected_mode:
        errors.append(f"{label}: mode expected {expected_mode!r}, got {doc.get('mode')!r}")
    if doc.get("selection") != expected_selection:
        errors.append(f"{label}: selection expected {expected_selection!r}, got {doc.get('selection')!r}")

    img = doc.get("image")
    if not isinstance(img, dict):
        errors.append(f"{label}: missing/invalid image object")
    else:
        if img.get("format") not in ("ELF64", "PE32+"):
            errors.append(f"{label}: image.format unexpected {img.get('format')!r}")
        if not is_hex_va_str(img.get("entry")):
            errors.append(f"{label}: image.entry must be hex VA string, got {img.get('entry')!r}")
        sha = img.get("sha256")
        if not (isinstance(sha, str) and SHA256_RE.match(sha)):
            errors.append(f"{label}: image.sha256 invalid: {sha!r}")
        elif expected_sha256 is not None and sha != expected_sha256:
            errors.append(f"{label}: image.sha256 mismatch ({sha} != {expected_sha256})")

    settings = doc.get("settings")
    if not isinstance(settings, dict):
        errors.append(f"{label}: missing/invalid settings object")
    else:
        for k in ("partial", "shared_summaries", "cache_used"):
            if not isinstance(settings.get(k), bool):
                errors.append(f"{label}: settings.{k} must be bool")
        for k in ("max_blocks", "max_insns", "max_entries", "max_output_bytes"):
            if not is_pos_int(settings.get(k)):
                errors.append(f"{label}: settings.{k} must be positive int")
        if not is_nonneg_int(settings.get("timeout_ms")):
            errors.append(f"{label}: settings.timeout_ms must be non-negative int")
        if expected_cache_used is not None and settings.get("cache_used") is not expected_cache_used:
            errors.append(f"{label}: settings.cache_used expected {expected_cache_used}, got {settings.get('cache_used')!r}")
        if expected_shared_summaries is not None and settings.get("shared_summaries") is not expected_shared_summaries:
            errors.append(f"{label}: settings.shared_summaries expected {expected_shared_summaries}, got {settings.get('shared_summaries')!r}")
        if expected_partial_flag is not None and settings.get("partial") is not expected_partial_flag:
            errors.append(f"{label}: settings.partial expected {expected_partial_flag}, got {settings.get('partial')!r}")

    entries = doc.get("entries")
    if not isinstance(entries, list):
        errors.append(f"{label}: entries must be list")
        entries = []

    counts = {"ready": 0, "partial": 0, "error": 0, "timeout": 0, "cancelled": 0}
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"{label}: entries[{i}] must be object")
            continue
        if entry.get("index") != i:
            errors.append(f"{label}: entries[{i}].index expected {i}, got {entry.get('index')!r}")
        if not is_hex_va_str(entry.get("va")):
            errors.append(f"{label}: entries[{i}].va must be hex VA string, got {entry.get('va')!r}")
        st = entry.get("status")
        if st not in VALID_STATUSES:
            errors.append(f"{label}: entries[{i}].status invalid: {st!r}")
        else:
            counts[st] += 1
        if entry.get("cache") not in VALID_CACHE_STATES:
            errors.append(f"{label}: entries[{i}].cache invalid: {entry.get('cache')!r}")
        if not is_nonneg_int(entry.get("elapsed_ms")):
            errors.append(f"{label}: entries[{i}].elapsed_ms must be non-negative int")
        if not isinstance(entry.get("data_refs"), list):
            errors.append(f"{label}: entries[{i}].data_refs must be list")
        if entry.get("rows") is not None:
            errors.extend(validate_row_list(entry.get("rows"), f"{label}.entries[{i}].rows"))
        if entry.get("partial_rows") is not None:
            errors.extend(validate_row_list(entry.get("partial_rows"), f"{label}.entries[{i}].partial_rows"))
        if st == "error":
            if not (isinstance(entry.get("error"), str) and entry["error"].strip()):
                errors.append(f"{label}: entries[{i}] error status requires non-empty error message")
            if entry.get("text") is not None:
                errors.append(f"{label}: entries[{i}] error status must have text == null")
        if expected_mode == "c-valid" and st == "partial":
            if entry.get("text") is not None:
                errors.append(f"{label}: entries[{i}] c-valid partial entry must fail closed with text == null")

    summary = doc.get("summary")
    if not isinstance(summary, dict):
        errors.append(f"{label}: missing/invalid summary object")
    else:
        for k in ("requested", "processed", "ready", "partial", "error", "timeout", "cancelled"):
            if not is_nonneg_int(summary.get(k)):
                errors.append(f"{label}: summary.{k} must be non-negative int")
        if not isinstance(summary.get("truncated"), bool):
            errors.append(f"{label}: summary.truncated must be bool")
        if summary.get("processed") != len(entries):
            errors.append(f"{label}: summary.processed ({summary.get('processed')}) != len(entries) ({len(entries)})")
        if (
            summary.get("truncated") is False
            and is_nonneg_int(summary.get("requested"))
            and is_nonneg_int(summary.get("processed"))
            and summary["processed"] != summary["requested"]
        ):
            errors.append(
                f"{label}: summary.processed ({summary['processed']}) != summary.requested ({summary['requested']}) when truncated=false"
            )
        for st, cnt in counts.items():
            if summary.get(st) != cnt:
                errors.append(f"{label}: summary.{st} ({summary.get(st)}) != counted {cnt}")
        if expected_requested is not None and summary.get("requested") != expected_requested:
            errors.append(f"{label}: summary.requested ({summary.get('requested')}) != expected {expected_requested}")
        if expected_truncated is not None and summary.get("truncated") is not expected_truncated:
            errors.append(f"{label}: summary.truncated ({summary.get('truncated')!r}) != expected {expected_truncated!r}")

    metrics = doc.get("metrics")
    if not isinstance(metrics, dict):
        errors.append(f"{label}: missing/invalid metrics object")
    else:
        for k in ("load_ms", "first_result_ms", "total_wall_ms", "cache_hits", "cache_misses", "summary_hits", "summary_misses"):
            if not is_nonneg_int(metrics.get(k)):
                errors.append(f"{label}: metrics.{k} must be non-negative int")
        prss = metrics.get("peak_rss_bytes")
        if prss is not None and not is_nonneg_int(prss):
            errors.append(f"{label}: metrics.peak_rss_bytes must be null or non-negative int")
        if is_nonneg_int(metrics.get("first_result_ms")) and is_nonneg_int(metrics.get("total_wall_ms")):
            if metrics["total_wall_ms"] < metrics["first_result_ms"]:
                errors.append(
                    f"{label}: metrics.total_wall_ms ({metrics['total_wall_ms']}) < first_result_ms ({metrics['first_result_ms']})"
                )
    return errors


def semantic_view(entry: dict[str, Any]) -> dict[str, Any]:
    """Extract semantic-only fields, explicitly excluding telemetry (`elapsed_ms`, `cache`)."""
    out = {k: entry.get(k) for k in SEMANTIC_ENTRY_FIELDS}
    if isinstance(out.get("va"), str):
        out["va"] = hex_va(parse_va(out["va"]))
    return out


def compare_semantic_entries(a: dict[str, Any], b: dict[str, Any], label: str) -> list[str]:
    sa = semantic_view(a)
    sb = semantic_view(b)
    errors: list[str] = []
    for k in SEMANTIC_ENTRY_FIELDS:
        if sa[k] != sb[k]:
            av = json.dumps(sa[k], sort_keys=True)[:140]
            bv = json.dumps(sb[k], sort_keys=True)[:140]
            errors.append(f"{label}: semantic mismatch on '{k}' ({av} != {bv})")
    return errors


def compare_entry_order(entries: list[dict[str, Any]], expected_vas: list[str], label: str) -> list[str]:
    errors: list[str] = []
    if len(entries) != len(expected_vas):
        errors.append(f"{label}: entry count {len(entries)} != expected {len(expected_vas)}")
        return errors
    for i, (e, exp_va) in enumerate(zip(entries, expected_vas)):
        got_va = e.get("va")
        if not is_hex_va_str(got_va) or parse_va(got_va) != parse_va(exp_va):
            errors.append(f"{label}: entries[{i}].va expected {exp_va}, got {got_va!r}")
    return errors


def compare_forward_reverse(fwd: dict[str, Any], rev: dict[str, Any], fwd_vas: list[str], label: str) -> list[str]:
    errors: list[str] = []
    f_entries = fwd.get("entries") or []
    r_entries = rev.get("entries") or []
    errors.extend(compare_entry_order(f_entries, fwd_vas, f"{label}.fwd_order"))
    errors.extend(compare_entry_order(r_entries, list(reversed(fwd_vas)), f"{label}.rev_order"))
    if errors:
        return errors
    # Key by (canonical_va, occurrence_index) so duplicate VAs also pair deterministically.
    def by_va(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        seen: dict[str, int] = {}
        for it in items:
            va = hex_va(parse_va(it["va"]))
            occ = seen.get(va, 0)
            seen[va] = occ + 1
            out[f"{va}#{occ}"] = it
        return out

    fm = by_va(f_entries)
    rm = by_va(r_entries)
    if set(fm.keys()) != set(rm.keys()):
        errors.append(f"{label}: VA key set mismatch between forward and reverse")
        return errors
    for key in sorted(fm.keys()):
        errors.extend(compare_semantic_entries(fm[key], rm[key], f"{label}[{key}]"))
    return errors


def compare_entry_with_isolated_explain(entry: dict[str, Any], explain_doc: dict[str, Any], label: str) -> list[str]:
    errors: list[str] = []
    flow = explain_doc.get("flow") or {}
    exp_status = "ready" if "Ready" in flow else ("partial" if "Partial" in flow else "unknown")
    exp_reason = flow.get("Partial") if isinstance(flow.get("Partial"), str) else None
    exp_diag = explain_doc.get("diagnostics")
    exp_data_refs = explain_doc.get("data_refs") if explain_doc.get("data_refs") is not None else []

    if entry.get("status") != exp_status:
        errors.append(f"{label}: status {entry.get('status')!r} != isolated explain {exp_status!r}")
    if entry.get("partial_reason") != exp_reason:
        errors.append(f"{label}: partial_reason {entry.get('partial_reason')!r} != isolated {exp_reason!r}")
    if entry.get("diagnostics") != exp_diag:
        errors.append(f"{label}: diagnostics differ from isolated explain")
    if (entry.get("data_refs") or []) != exp_data_refs:
        errors.append(f"{label}: data_refs differ from isolated explain")
    return errors


def compare_entry_with_isolated_clike(
    entry: dict[str, Any],
    iso_stdout: str,
    *,
    partial_flag: bool,
    label: str,
) -> list[str]:
    errors: list[str] = []
    if partial_flag and entry.get("status") == "partial":
        _head, part_body = split_partial_section(iso_stdout)
        exp_text = norm_nl(iso_stdout)
        got_text = norm_nl(entry.get("text"))
        if got_text != exp_text:
            errors.append(f"{label}: c-like text differs from isolated pseudocode --c-like --partial")
        if not part_body:
            errors.append(f"{label}: isolated --c-like --partial had no Partial block listing")
        else:
            if not isinstance(entry.get("partial_text"), str) or not entry["partial_text"].strip():
                errors.append(f"{label}: missing partial_text on Partial entry with --partial")
            elif norm_nl(part_body) not in (norm_nl(entry["partial_text"]) or "") and norm_nl(entry["partial_text"]) != norm_nl(part_body):
                errors.append(f"{label}: partial_text differs from isolated Partial block listing")
            exp_prows = parse_plain_rows(part_body)
            got_prows = entry.get("partial_rows")
            if not isinstance(got_prows, list) or not got_prows:
                errors.append(f"{label}: missing partial_rows on Partial entry with --partial")
            elif exp_prows and len(got_prows) != len(exp_prows):
                errors.append(f"{label}: partial_rows len {len(got_prows)} != isolated {len(exp_prows)}")
            elif exp_prows:
                for i, (g, x) in enumerate(zip(got_prows, exp_prows)):
                    if g.get("text") != x.get("text") or g.get("origins") != x.get("origins"):
                        errors.append(f"{label}: partial_rows[{i}] mismatch ({g!r} != {x!r})")
                        break
    else:
        exp_text = norm_nl(iso_stdout)
        got_text = norm_nl(entry.get("text"))
        if got_text != exp_text:
            errors.append(f"{label}: c-like text differs from isolated pseudocode --c-like")
        exp_rows = parse_plain_rows(iso_stdout)
        got_rows = entry.get("rows")
        if exp_rows:
            if not isinstance(got_rows, list) or len(got_rows) != len(exp_rows):
                errors.append(f"{label}: rows len {len(got_rows) if isinstance(got_rows, list) else None} != isolated {len(exp_rows)}")
            else:
                for i, (g, x) in enumerate(zip(got_rows, exp_rows)):
                    if g.get("text") != x.get("text") or g.get("origins") != x.get("origins"):
                        errors.append(f"{label}: rows[{i}] mismatch ({g!r} != {x!r})")
                        break
        if entry.get("status") == "ready":
            if entry.get("partial_reason") is not None or entry.get("partial_text") is not None or entry.get("partial_rows") is not None:
                errors.append(f"{label}: Ready entry must have null partial_* fields")
    return errors


def compare_entry_with_isolated_cvalid(
    entry: dict[str, Any],
    iso_cv: dict[str, Any],
    *,
    cc: str | None,
    label: str,
) -> list[str]:
    errors: list[str] = []
    exp_status = iso_cv.get("status")
    if entry.get("status") != exp_status:
        errors.append(f"{label}: c-valid status {entry.get('status')!r} != isolated {exp_status!r}")
    if exp_status == "partial":
        if entry.get("text") is not None:
            errors.append(f"{label}: c-valid Partial entry must have text == null (fail-closed)")
        if entry.get("rows") not in ([], None):
            errors.append(f"{label}: c-valid Partial entry must have empty/null rows")
        if entry.get("partial_reason") != iso_cv.get("partial"):
            errors.append(f"{label}: c-valid partial_reason mismatch")
        return errors

    exp_src = norm_nl(iso_cv.get("source"))
    got_src = norm_nl(entry.get("text"))
    if got_src != exp_src:
        errors.append(f"{label}: c-valid text differs from isolated source")

    exp_rows = [
        {"text": r.get("text"), "origins": [hex_va(parse_va(o)) for o in (r.get("origins") or [])]}
        for r in (iso_cv.get("rows") or [])
    ]
    got_rows = entry.get("rows") or []
    if len(got_rows) != len(exp_rows):
        errors.append(f"{label}: c-valid rows len {len(got_rows)} != isolated {len(exp_rows)}")
    else:
        for i, (g, x) in enumerate(zip(got_rows, exp_rows)):
            if g.get("text") != x.get("text") or g.get("origins") != x.get("origins"):
                errors.append(f"{label}: c-valid rows[{i}] mismatch ({g!r} != {x!r})")
                break

    if cc and isinstance(entry.get("text"), str) and entry["text"].strip():
        comp = subprocess.run(
            [cc, "-x", "c", "-std=c99", "-fsyntax-only", "-"],
            input=entry["text"],
            text=True,
            capture_output=True,
            timeout=15.0,
        )
        if comp.returncode != 0:
            errors.append(f"{label}: c-valid output failed {Path(cc).name} -std=c99 -fsyntax-only: {comp.stderr.strip()[:200]}")
    return errors


def compare_entry_with_isolated_ssa(entry: dict[str, Any], iso_stdout: str, label: str) -> list[str]:
    if norm_nl(entry.get("text")) != norm_nl(iso_stdout):
        return [f"{label}: ssa text differs from isolated pseudocode --ssa"]
    return []


# ---------------------------------------------------------------------------
# Live helpers for isolated baseline calls
# ---------------------------------------------------------------------------

def fetch_isolated_analysis_version(cli: Path, bin_path: Path, va_hex: str) -> tuple[int | None, str | None]:
    res = run_cmd(cli, [str(bin_path), "pseudocode", "--start", va_hex, "--c-valid", "--json"])
    doc, err = _load_json(res, f"isolated c-valid version probe ({va_hex})")
    if err or doc is None:
        return None, err
    av = doc.get("analysis_version")
    if not (isinstance(av, int) and not isinstance(av, bool)):
        return None, f"isolated c-valid analysis_version invalid: {av!r}"
    return av, None


def run_decompile_all(cli: Path, target_args: list[str], extra_flags: list[str], label: str) -> tuple[dict[str, Any] | None, str | None, dict[str, Any]]:
    res = run_cmd(cli, [*target_args, "decompile-all", "--json", *extra_flags])
    doc, err = _load_json(res, label)
    return doc, err, res


# ---------------------------------------------------------------------------
# 10 Control Groups
# ---------------------------------------------------------------------------

def eval_group1_explicit_elf(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["explicit_elf_parity"]
    fx = ref["fixtures"][g["fixture"]]
    bin_path = fdir / fx["file"]
    starts = g["starts"]
    errors: list[str] = []

    iso_ver, ver_err = fetch_isolated_analysis_version(cli, bin_path, starts[0])
    if ver_err:
        errors.append(ver_err)

    doc, err, _ = run_decompile_all(
        cli, [str(bin_path)], ["--starts", ",".join(starts), "--mode", "c-like", "--partial"], "g1.batch"
    )
    if err or doc is None:
        return _summary(False, errors + ([err] if err else []))

    errors.extend(validate_envelope(
        doc, label="g1", expected_mode="c-like", expected_selection="explicit",
        expected_sha256=fx["sha256"], expected_analysis_version=iso_ver,
        expected_requested=len(starts), expected_truncated=False,
        expected_cache_used=False, expected_partial_flag=True,
    ))
    entries = doc.get("entries") or []
    errors.extend(compare_entry_order(entries, starts, "g1"))
    if not errors:
        for e, va in zip(entries, starts):
            r_exp = run_cmd(cli, [str(bin_path), "explain", "--start", va, "--json"])
            exp_doc, exp_err = _load_json(r_exp, f"g1.explain({va})")
            if exp_err or exp_doc is None:
                errors.append(exp_err or f"g1.explain({va}) missing")
                continue
            errors.extend(compare_entry_with_isolated_explain(e, exp_doc, f"g1[{va}]"))

            r_cl = run_cmd(cli, [str(bin_path), "pseudocode", "--start", va, "--c-like", "--partial"])
            if not r_cl["ok"]:
                errors.append(f"g1.clike({va}): rc={r_cl['rc']}")
                continue
            errors.extend(compare_entry_with_isolated_clike(e, r_cl["stdout"], partial_flag=True, label=f"g1[{va}]"))

    return _summary(not errors, errors, {"entries": len(entries), "analysis_version": doc.get("analysis_version")})


def eval_group2_explicit_pe_starts_file(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["explicit_pe_starts_file"]
    fx = ref["fixtures"][g["fixture"]]
    bin_path = fdir / fx["file"]
    starts_file = fdir / g["starts_file"]
    starts = g["starts"]
    errors: list[str] = []

    iso_ver, ver_err = fetch_isolated_analysis_version(cli, bin_path, starts[0])
    if ver_err:
        errors.append(ver_err)

    doc, err, _ = run_decompile_all(
        cli, [str(bin_path)], ["--starts-file", str(starts_file), "--mode", "c-like", "--partial"], "g2.batch"
    )
    if err or doc is None:
        return _summary(False, errors + ([err] if err else []))

    errors.extend(validate_envelope(
        doc, label="g2", expected_mode="c-like", expected_selection="explicit",
        expected_sha256=fx["sha256"], expected_analysis_version=iso_ver,
        expected_requested=len(starts), expected_truncated=False,
        expected_cache_used=False, expected_partial_flag=True,
    ))
    entries = doc.get("entries") or []
    errors.extend(compare_entry_order(entries, starts, "g2"))
    if not errors:
        for e, va in zip(entries, starts):
            r_exp = run_cmd(cli, [str(bin_path), "explain", "--start", va, "--json"])
            exp_doc, exp_err = _load_json(r_exp, f"g2.explain({va})")
            if exp_err or exp_doc is None:
                errors.append(exp_err or f"g2.explain({va}) missing")
                continue
            errors.extend(compare_entry_with_isolated_explain(e, exp_doc, f"g2[{va}]"))

            r_cl = run_cmd(cli, [str(bin_path), "pseudocode", "--start", va, "--c-like", "--partial"])
            if not r_cl["ok"]:
                errors.append(f"g2.clike({va}): rc={r_cl['rc']}")
                continue
            errors.extend(compare_entry_with_isolated_clike(e, r_cl["stdout"], partial_flag=True, label=f"g2[{va}]"))

    return _summary(not errors, errors, {"entries": len(entries)})


def eval_group3_forward_reverse(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["forward_reverse_order_parity"]
    errors: list[str] = []
    for tag, fx_key, starts_key in (("elf", "elf_fixture", "elf_starts"), ("pe", "pe_fixture", "pe_starts")):
        fx = ref["fixtures"][g[fx_key]]
        bin_path = fdir / fx["file"]
        fwd_vas = g[starts_key]
        rev_vas = list(reversed(fwd_vas))

        fwd_doc, err_f, _ = run_decompile_all(cli, [str(bin_path)], ["--starts", ",".join(fwd_vas), "--partial"], f"g3.{tag}.fwd")
        rev_doc, err_r, _ = run_decompile_all(cli, [str(bin_path)], ["--starts", ",".join(rev_vas), "--partial"], f"g3.{tag}.rev")
        if err_f or fwd_doc is None:
            errors.append(err_f or f"g3.{tag}.fwd missing")
            continue
        if err_r or rev_doc is None:
            errors.append(err_r or f"g3.{tag}.rev missing")
            continue
        errors.extend(validate_envelope(
            fwd_doc, label=f"g3.{tag}.fwd", expected_mode="c-like", expected_selection="explicit",
            expected_sha256=fx["sha256"], expected_requested=len(fwd_vas), expected_truncated=False,
        ))
        errors.extend(validate_envelope(
            rev_doc, label=f"g3.{tag}.rev", expected_mode="c-like", expected_selection="explicit",
            expected_sha256=fx["sha256"], expected_requested=len(rev_vas), expected_truncated=False,
        ))
        errors.extend(compare_forward_reverse(fwd_doc, rev_doc, fwd_vas, f"g3.{tag}"))

    return _summary(not errors, errors)


def eval_group4_shared_summaries(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["shared_summary_store_reuse"]
    errors: list[str] = []
    metrics: dict[str, Any] = {}

    for tag, fx_key, starts_key in (("elf", "elf_fixture", "elf_starts"), ("pe", "pe_fixture", "pe_starts")):
        fx = ref["fixtures"][g[fx_key]]
        bin_path = fdir / fx["file"]
        vas = g[starts_key]

        sh_doc, err_s, _ = run_decompile_all(cli, [str(bin_path)], ["--starts", ",".join(vas)], f"g4.{tag}.shared")
        un_doc, err_u, _ = run_decompile_all(cli, [str(bin_path)], ["--starts", ",".join(vas), "--no-shared-summaries"], f"g4.{tag}.unshared")
        rv_doc, err_r, _ = run_decompile_all(cli, [str(bin_path)], ["--starts", ",".join(reversed(vas))], f"g4.{tag}.rev")
        if err_s or sh_doc is None:
            errors.append(err_s or f"g4.{tag}.shared missing")
            continue
        if err_u or un_doc is None:
            errors.append(err_u or f"g4.{tag}.unshared missing")
            continue
        if err_r or rv_doc is None:
            errors.append(err_r or f"g4.{tag}.rev missing")
            continue

        errors.extend(validate_envelope(
            sh_doc, label=f"g4.{tag}.shared", expected_mode="c-like", expected_selection="explicit",
            expected_sha256=fx["sha256"], expected_requested=len(vas), expected_shared_summaries=True,
        ))
        errors.extend(validate_envelope(
            un_doc, label=f"g4.{tag}.unshared", expected_mode="c-like", expected_selection="explicit",
            expected_sha256=fx["sha256"], expected_requested=len(vas), expected_shared_summaries=False,
        ))

        sh_hits = (sh_doc.get("metrics") or {}).get("summary_hits")
        un_hits = (un_doc.get("metrics") or {}).get("summary_hits")
        metrics[f"{tag}_shared_summary_hits"] = sh_hits
        metrics[f"{tag}_unshared_summary_hits"] = un_hits
        if not (is_nonneg_int(sh_hits) and sh_hits > 0):
            errors.append(f"g4.{tag}: expected metrics.summary_hits > 0 with shared summaries, got {sh_hits!r}")
        if un_hits != 0:
            errors.append(f"g4.{tag}: expected metrics.summary_hits == 0 with --no-shared-summaries, got {un_hits!r}")

        # Shared vs unshared semantic equality
        for se, ue in zip(sh_doc.get("entries") or [], un_doc.get("entries") or []):
            errors.extend(compare_semantic_entries(se, ue, f"g4.{tag}.shared_vs_unshared[{se.get('va')}]"))

        # Shared forward vs reverse equality
        errors.extend(compare_forward_reverse(sh_doc, rv_doc, vas, f"g4.{tag}.fwd_rev"))

        # Shared vs isolated single-entry parity
        for se, va in zip(sh_doc.get("entries") or [], vas):
            r_cl = run_cmd(cli, [str(bin_path), "pseudocode", "--start", va, "--c-like"])
            if not r_cl["ok"]:
                errors.append(f"g4.{tag}.iso({va}): rc={r_cl['rc']}")
                continue
            errors.extend(compare_entry_with_isolated_clike(se, r_cl["stdout"], partial_flag=False, label=f"g4.{tag}.iso[{va}]"))

    return _summary(not errors, errors, metrics)


def eval_group5_multi_mode(cli: Path, fdir: Path, ref: dict[str, Any], cc: str | None) -> dict[str, Any]:
    g = ref["groups"]["multi_mode_parity"]
    fx = ref["fixtures"][g["fixture"]]
    bin_path = fdir / fx["file"]
    starts = g["starts"]
    errors: list[str] = []

    iso_ver, ver_err = fetch_isolated_analysis_version(cli, bin_path, starts[0])
    if ver_err:
        errors.append(ver_err)

    # c-valid
    cv_doc, err_cv, _ = run_decompile_all(cli, [str(bin_path)], ["--starts", ",".join(starts), "--mode", "c-valid"], "g5.c_valid")
    if err_cv or cv_doc is None:
        errors.append(err_cv or "g5.c_valid missing")
    else:
        errors.extend(validate_envelope(
            cv_doc, label="g5.c_valid", expected_mode="c-valid", expected_selection="explicit",
            expected_sha256=fx["sha256"], expected_analysis_version=iso_ver, expected_requested=len(starts),
        ))
        errors.extend(compare_entry_order(cv_doc.get("entries") or [], starts, "g5.c_valid"))
        for e, va in zip(cv_doc.get("entries") or [], starts):
            r_iso = run_cmd(cli, [str(bin_path), "pseudocode", "--start", va, "--c-valid", "--json"])
            iso_doc, iso_err = _load_json(r_iso, f"g5.iso_cvalid({va})")
            if iso_err or iso_doc is None:
                errors.append(iso_err or f"g5.iso_cvalid({va}) missing")
                continue
            errors.extend(compare_entry_with_isolated_cvalid(e, iso_doc, cc=cc, label=f"g5.c_valid[{va}]"))

    # ssa
    ssa_doc, err_ssa, _ = run_decompile_all(cli, [str(bin_path)], ["--starts", ",".join(starts), "--mode", "ssa"], "g5.ssa")
    if err_ssa or ssa_doc is None:
        errors.append(err_ssa or "g5.ssa missing")
    else:
        errors.extend(validate_envelope(
            ssa_doc, label="g5.ssa", expected_mode="ssa", expected_selection="explicit",
            expected_sha256=fx["sha256"], expected_analysis_version=iso_ver, expected_requested=len(starts),
        ))
        for e, va in zip(ssa_doc.get("entries") or [], starts):
            r_iso = run_cmd(cli, [str(bin_path), "pseudocode", "--start", va, "--ssa"])
            if not r_iso["ok"]:
                errors.append(f"g5.iso_ssa({va}): rc={r_iso['rc']}")
                continue
            errors.extend(compare_entry_with_isolated_ssa(e, r_iso["stdout"], f"g5.ssa[{va}]"))

    # explain
    ex_doc, err_ex, _ = run_decompile_all(cli, [str(bin_path)], ["--starts", ",".join(starts), "--mode", "explain"], "g5.explain")
    if err_ex or ex_doc is None:
        errors.append(err_ex or "g5.explain missing")
    else:
        errors.extend(validate_envelope(
            ex_doc, label="g5.explain", expected_mode="explain", expected_selection="explicit",
            expected_sha256=fx["sha256"], expected_analysis_version=iso_ver, expected_requested=len(starts),
        ))
        for e, va in zip(ex_doc.get("entries") or [], starts):
            r_iso = run_cmd(cli, [str(bin_path), "explain", "--start", va, "--json"])
            iso_doc, iso_err = _load_json(r_iso, f"g5.iso_explain({va})")
            if iso_err or iso_doc is None:
                errors.append(iso_err or f"g5.iso_explain({va}) missing")
                continue
            errors.extend(compare_entry_with_isolated_explain(e, iso_doc, f"g5.explain[{va}]"))

    return _summary(not errors, errors, {"compiler_check": Path(cc).name if cc else "skipped_no_cc"})


def eval_group6_error_non_contamination(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["error_non_contamination"]
    fx = ref["fixtures"][g["fixture"]]
    bin_path = fdir / fx["file"]
    starts = g["starts"]
    unmapped = parse_va(g["unmapped_va"])
    non_exec = parse_va(g["non_exec_va"])
    errors: list[str] = []

    doc, err, _ = run_decompile_all(cli, [str(bin_path)], ["--starts", ",".join(starts), "--partial"], "g6.batch")
    if err or doc is None:
        return _summary(False, [err or "g6.batch missing"])

    errors.extend(validate_envelope(
        doc, label="g6", expected_mode="c-like", expected_selection="explicit",
        expected_sha256=fx["sha256"], expected_requested=len(starts), expected_truncated=False,
    ))
    entries = doc.get("entries") or []
    errors.extend(compare_entry_order(entries, starts, "g6"))
    if len(entries) == len(starts):
        for e, va_str in zip(entries, starts):
            va_int = parse_va(va_str)
            if va_int in (unmapped, non_exec):
                if e.get("status") != "error":
                    errors.append(f"g6[{va_str}]: expected status 'error', got {e.get('status')!r}")
                if not (isinstance(e.get("error"), str) and e["error"].strip()):
                    errors.append(f"g6[{va_str}]: expected non-empty error message")
                if e.get("text") is not None:
                    errors.append(f"g6[{va_str}]: expected text == null on error")
            else:
                r_cl = run_cmd(cli, [str(bin_path), "pseudocode", "--start", va_str, "--c-like", "--partial"])
                if not r_cl["ok"]:
                    errors.append(f"g6.iso({va_str}): rc={r_cl['rc']}")
                    continue
                errors.extend(compare_entry_with_isolated_clike(e, r_cl["stdout"], partial_flag=True, label=f"g6[{va_str}]"))

    # CLI conflict & invalid argument negative controls
    starts_file = fdir / ref["fixtures"]["g2_pe"]["starts_file"]
    bad_invocations = [
        ("starts_plus_starts_file", ["--starts", starts[0], "--starts-file", str(starts_file)]),
        ("c_valid_plus_partial", ["--mode", "c-valid", "--partial"]),
        ("ssa_plus_partial", ["--mode", "ssa", "--partial"]),
        ("explain_plus_partial", ["--mode", "explain", "--partial"]),
        ("max_blocks_zero", ["--max-blocks", "0"]),
        ("max_entries_zero", ["--max-entries", "0"]),
    ]
    for name, flags in bad_invocations:
        res = run_cmd(cli, [str(bin_path), "decompile-all", "--json", *flags])
        if res["ok"]:
            errors.append(f"g6.bad_cli[{name}]: expected non-zero exit, got 0")

    return _summary(not errors, errors)


def eval_group7_auto_discovered(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["auto_discovered_batch"]
    errors: list[str] = []
    counts: dict[str, int] = {}

    for tag, fx_key in (("elf", "elf_fixture"), ("pe", "pe_fixture")):
        fx = ref["fixtures"][g[fx_key]]
        bin_path = fdir / fx["file"]

        r_fn = run_cmd(cli, [str(bin_path), "functions", "--json"])
        fn_doc, fn_err = _load_json(r_fn, f"g7.{tag}.functions")
        if fn_err or fn_doc is None:
            errors.append(fn_err or f"g7.{tag}.functions missing")
            continue
        expected_vas = [hex_va(v) for v in sorted(int(k) for k in (fn_doc.get("rows") or {}).keys())]
        counts[tag] = len(expected_vas)

        doc, err, _ = run_decompile_all(cli, [str(bin_path)], [], f"g7.{tag}.discovered")
        if err or doc is None:
            errors.append(err or f"g7.{tag}.discovered missing")
            continue

        errors.extend(validate_envelope(
            doc, label=f"g7.{tag}", expected_mode="c-like", expected_selection="discovered",
            expected_sha256=fx["sha256"], expected_requested=len(expected_vas), expected_truncated=False,
        ))
        entries = doc.get("entries") or []
        errors.extend(compare_entry_order(entries, expected_vas, f"g7.{tag}"))
        for e, va in zip(entries, expected_vas):
            r_cl = run_cmd(cli, [str(bin_path), "pseudocode", "--start", va, "--c-like"])
            if not r_cl["ok"]:
                errors.append(f"g7.{tag}.iso({va}): rc={r_cl['rc']}")
                continue
            errors.extend(compare_entry_with_isolated_clike(e, r_cl["stdout"], partial_flag=False, label=f"g7.{tag}[{va}]"))

    return _summary(not errors, errors, counts)


def eval_group8_project_cache_lifecycle(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["project_cache_lifecycle"]
    fx = ref["fixtures"][g["fixture"]]
    fx_mut = ref["fixtures"][g["mutated_fixture"]]
    bin_path = fdir / fx["file"]
    mut_path = fdir / fx_mut["file"]
    starts = g["starts"]
    rename_va = g["rename_va"]
    rename_to = g["rename_to"]
    errors: list[str] = []

    with tempfile.TemporaryDirectory(prefix="r41811_g8_") as td:
        proj = Path(td) / "proj.revium"
        r_imp = run_cmd(cli, [str(bin_path), "import", str(proj)])
        snap1 = parse_snapshot_id(r_imp["stdout"])
        if not r_imp["ok"] or not snap1:
            return _summary(False, [f"g8.import failed (rc={r_imp['rc']}): {r_imp['stderr'].strip()[:200]}"])

        flags = ["--starts", ",".join(starts)]
        cold, err_c, _ = run_decompile_all(cli, [str(proj), "inspect"], flags, "g8.cold")
        warm, err_w, _ = run_decompile_all(cli, [str(proj), "inspect"], flags, "g8.warm")
        byp, err_b, _ = run_decompile_all(cli, [str(proj), "inspect", "--no-cache"], flags, "g8.no_cache")
        raw, err_r, _ = run_decompile_all(cli, [str(bin_path)], flags, "g8.raw")

        for name, doc, err in (("cold", cold, err_c), ("warm", warm, err_w), ("no_cache", byp, err_b), ("raw", raw, err_r)):
            if err or doc is None:
                errors.append(err or f"g8.{name} missing")

        if errors:
            return _summary(False, errors)

        assert cold is not None and warm is not None and byp is not None and raw is not None
        errors.extend(validate_envelope(
            cold, label="g8.cold", expected_mode="c-like", expected_selection="explicit",
            expected_sha256=fx["sha256"], expected_requested=len(starts), expected_cache_used=True,
        ))
        errors.extend(validate_envelope(
            warm, label="g8.warm", expected_mode="c-like", expected_selection="explicit",
            expected_sha256=fx["sha256"], expected_requested=len(starts), expected_cache_used=True,
        ))
        errors.extend(validate_envelope(
            byp, label="g8.no_cache", expected_mode="c-like", expected_selection="explicit",
            expected_sha256=fx["sha256"], expected_requested=len(starts), expected_cache_used=False,
        ))

        cm = cold.get("metrics") or {}
        wm = warm.get("metrics") or {}
        if cm.get("cache_misses") != len(starts) or cm.get("cache_hits") != 0:
            errors.append(f"g8.cold: expected misses={len(starts)}, hits=0; got misses={cm.get('cache_misses')}, hits={cm.get('cache_hits')}")
        if wm.get("cache_hits") != len(starts) or wm.get("cache_misses") != 0:
            errors.append(f"g8.warm: expected hits={len(starts)}, misses=0; got hits={wm.get('cache_hits')}, misses={wm.get('cache_misses')}")
        for i, e in enumerate(byp.get("entries") or []):
            if e.get("cache") != "bypass":
                errors.append(f"g8.no_cache: entries[{i}].cache expected 'bypass', got {e.get('cache')!r}")

        for label_pair, d2 in (("cold_vs_warm", warm), ("cold_vs_no_cache", byp), ("cold_vs_raw", raw)):
            for e1, e2 in zip(cold.get("entries") or [], d2.get("entries") or []):
                errors.extend(compare_semantic_entries(e1, e2, f"g8.{label_pair}[{e1.get('va')}]"))

        # Analyst rename overlay reflected immediately on warm inspect decompile-all
        r_ren = run_cmd(cli, [str(proj), "edit", snap1, "0", rename_va, "rename", rename_to])
        if not r_ren["ok"]:
            errors.append(f"g8.rename failed (rc={r_ren['rc']}): {r_ren['stderr'].strip()[:200]}")
        else:
            ren_doc, err_ren, _ = run_decompile_all(cli, [str(proj), "inspect"], ["--starts", rename_va], "g8.renamed")
            r_iso_ren = run_cmd(cli, [str(proj), "inspect", "pseudocode", "--start", rename_va, "--c-like"])
            if err_ren or ren_doc is None:
                errors.append(err_ren or "g8.renamed missing")
            elif not r_iso_ren["ok"]:
                errors.append(f"g8.iso_renamed failed (rc={r_iso_ren['rc']})")
            else:
                re_entry = (ren_doc.get("entries") or [{}])[0]
                if rename_to not in (re_entry.get("text") or ""):
                    errors.append(f"g8.renamed: expected overlay name {rename_to!r} in decompile-all text")
                errors.extend(compare_entry_with_isolated_clike(re_entry, r_iso_ren["stdout"], partial_flag=False, label="g8.renamed"))

        # Binary mutation invalidation (same VA, different instruction byte in second snapshot)
        r_imp2 = run_cmd(cli, [str(mut_path), "import", str(proj)])
        snap2 = parse_snapshot_id(r_imp2["stdout"])
        if not r_imp2["ok"] or not snap2:
            errors.append(f"g8.import_mutated failed (rc={r_imp2['rc']})")
        else:
            mut_doc, err_m, _ = run_decompile_all(cli, [str(proj), "inspect"], ["--starts", rename_va], "g8.mutated")
            raw_mut, err_rm, _ = run_decompile_all(cli, [str(mut_path)], ["--starts", rename_va], "g8.raw_mut")
            if err_m or mut_doc is None:
                errors.append(err_m or "g8.mutated missing")
            elif err_rm or raw_mut is None:
                errors.append(err_rm or "g8.raw_mut missing")
            else:
                errors.extend(validate_envelope(
                    mut_doc, label="g8.mutated", expected_mode="c-like", expected_selection="explicit",
                    expected_sha256=fx_mut["sha256"], expected_requested=1, expected_cache_used=True,
                ))
                me = (mut_doc.get("entries") or [{}])[0]
                rme = (raw_mut.get("entries") or [{}])[0]
                orig_e = (cold.get("entries") or [{}])[0]
                errors.extend(compare_semantic_entries(me, rme, "g8.mutated_vs_raw_mut"))
                if norm_nl(me.get("text")) == norm_nl(orig_e.get("text")):
                    errors.append("g8.mutated: stale cache reused across mutated binary at same VA!")
                if (mut_doc.get("metrics") or {}).get("cache_misses") != 1:
                    errors.append(f"g8.mutated: expected cache_misses=1 after binary mutation, got {(mut_doc.get('metrics') or {}).get('cache_misses')!r}")

    return _summary(not errors, errors)


def eval_group9_budgets_and_truncation(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["budgets_and_truncation"]
    fx = ref["fixtures"][g["fixture"]]
    bin_path = fdir / fx["file"]
    budget_va = g["budget_va"]
    starts = g["starts"]
    mb = g["max_blocks"]
    mi = g["max_insns"]
    me = g["max_entries"]
    mob = g["max_output_bytes"]
    errors: list[str] = []

    # 1. --max-blocks / --max-insns degrades Ready multi-block fn to Partial identically to explain
    b_doc, err_b, _ = run_decompile_all(
        cli, [str(bin_path)], ["--starts", budget_va, "--max-blocks", str(mb), "--max-insns", str(mi)], "g9.budget"
    )
    r_iso = run_cmd(cli, [str(bin_path), "explain", "--start", budget_va, "--max-blocks", str(mb), "--max-insns", str(mi), "--json"])
    iso_doc, iso_err = _load_json(r_iso, "g9.iso_budget")
    if err_b or b_doc is None:
        errors.append(err_b or "g9.budget missing")
    elif iso_err or iso_doc is None:
        errors.append(iso_err or "g9.iso_budget missing")
    else:
        errors.extend(validate_envelope(
            b_doc, label="g9.budget", expected_mode="c-like", expected_selection="explicit",
            expected_sha256=fx["sha256"], expected_requested=1,
        ))
        be = (b_doc.get("entries") or [{}])[0]
        if be.get("status") != "partial":
            errors.append(f"g9.budget: expected status 'partial' under --max-blocks {mb} --max-insns {mi}, got {be.get('status')!r}")
        errors.extend(compare_entry_with_isolated_explain(be, iso_doc, "g9.budget"))

    # 2. Budgeted run in .revium project must NOT pollute default-budget cached run
    with tempfile.TemporaryDirectory(prefix="r41811_g9_") as td:
        proj = Path(td) / "proj.revium"
        r_imp = run_cmd(cli, [str(bin_path), "import", str(proj)])
        if not r_imp["ok"]:
            errors.append(f"g9.import failed (rc={r_imp['rc']})")
        else:
            run_decompile_all(cli, [str(proj), "inspect"], ["--starts", budget_va, "--max-blocks", str(mb), "--max-insns", str(mi)], "g9.proj_budget")
            def_doc, err_d, _ = run_decompile_all(cli, [str(proj), "inspect"], ["--starts", budget_va], "g9.proj_default")
            if err_d or def_doc is None:
                errors.append(err_d or "g9.proj_default missing")
            else:
                de = (def_doc.get("entries") or [{}])[0]
                if de.get("status") != "ready":
                    errors.append(f"g9.proj_default: budgeted run polluted cache! expected 'ready', got {de.get('status')!r}")

    # 3. --max-entries truncation
    me_doc, err_me, _ = run_decompile_all(cli, [str(bin_path)], ["--starts", ",".join(starts), "--max-entries", str(me)], "g9.max_entries")
    if err_me or me_doc is None:
        errors.append(err_me or "g9.max_entries missing")
    else:
        errors.extend(validate_envelope(
            me_doc, label="g9.max_entries", expected_mode="c-like", expected_selection="explicit",
            expected_sha256=fx["sha256"], expected_requested=len(starts), expected_truncated=True,
        ))
        if len(me_doc.get("entries") or []) != me:
            errors.append(f"g9.max_entries: expected {me} entries, got {len(me_doc.get('entries') or [])}")

    # 4. --max-output-bytes truncation
    ob_doc, err_ob, _ = run_decompile_all(cli, [str(bin_path)], ["--starts", ",".join(starts), "--max-output-bytes", str(mob)], "g9.max_output_bytes")
    if err_ob or ob_doc is None:
        errors.append(err_ob or "g9.max_output_bytes missing")
    else:
        errors.extend(validate_envelope(
            ob_doc, label="g9.max_output_bytes", expected_mode="c-like", expected_selection="explicit",
            expected_sha256=fx["sha256"], expected_requested=len(starts), expected_truncated=True,
        ))
        proc_cnt = (ob_doc.get("summary") or {}).get("processed")
        if not (is_nonneg_int(proc_cnt) and proc_cnt < len(starts)):
            errors.append(f"g9.max_output_bytes: expected processed < {len(starts)}, got {proc_cnt!r}")

    return _summary(not errors, errors)


def eval_group10_stress_telemetry(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    g = ref["groups"]["stress_batch_telemetry"]
    fx = ref["fixtures"][g["fixture"]]
    bin_path = fdir / fx["file"]
    starts = g["starts"]
    errors: list[str] = []

    if len(starts) < g["min_functions"]:
        return _summary(False, [f"g10: fixture has only {len(starts)} functions (< {g['min_functions']})"])

    doc, err, res = run_decompile_all(cli, [str(bin_path)], ["--starts", ",".join(starts), "--partial"], "g10.stress")
    if err or doc is None:
        return _summary(False, [err or "g10.stress missing"])

    errors.extend(validate_envelope(
        doc, label="g10", expected_mode="c-like", expected_selection="explicit",
        expected_sha256=fx["sha256"], expected_requested=len(starts), expected_truncated=False,
    ))
    metrics = doc.get("metrics") or {}
    if not (is_nonneg_int(metrics.get("summary_hits")) and metrics["summary_hits"] > 0):
        errors.append(f"g10: expected metrics.summary_hits > 0, got {metrics.get('summary_hits')!r}")

    entries = doc.get("entries") or []
    errors.extend(compare_entry_order(entries, starts, "g10"))
    for e, va in zip(entries, starts):
        r_cl = run_cmd(cli, [str(bin_path), "pseudocode", "--start", va, "--c-like", "--partial"])
        if not r_cl["ok"]:
            errors.append(f"g10.iso({va}): rc={r_cl['rc']}")
            continue
        errors.extend(compare_entry_with_isolated_clike(e, r_cl["stdout"], partial_flag=True, label=f"g10[{va}]"))

    return _summary(
        not errors,
        errors,
        {
            "functions": len(starts),
            "wall_ms": res["elapsed_ms"],
            "load_ms": metrics.get("load_ms"),
            "first_result_ms": metrics.get("first_result_ms"),
            "total_wall_ms": metrics.get("total_wall_ms"),
            "summary_hits": metrics.get("summary_hits"),
            "summary_misses": metrics.get("summary_misses"),
        },
    )


# ---------------------------------------------------------------------------
# Self-test: 30 independent mutation/tamper detectors
# ---------------------------------------------------------------------------

def _mk_entry(
    idx: int,
    va: str,
    status: str = "ready",
    *,
    cache: str = "bypass",
    text: str | None = "C-like pseudocode\n0x402000  return edi;\n",
    rows: list[dict[str, Any]] | None = None,
    partial_reason: str | None = None,
    partial_text: str | None = None,
    partial_rows: list[dict[str, Any]] | None = None,
    diagnostics: Any = None,
    data_refs: list[Any] | None = None,
    error: str | None = None,
    elapsed_ms: int = 1,
) -> dict[str, Any]:
    if rows is None and status == "ready":
        rows = [{"text": "return edi;", "origins": [va]}]
    return {
        "index": idx,
        "va": va,
        "status": status,
        "cache": cache,
        "text": text,
        "rows": rows,
        "partial_reason": partial_reason,
        "partial_text": partial_text,
        "partial_rows": partial_rows,
        "diagnostics": diagnostics,
        "data_refs": [] if data_refs is None else data_refs,
        "error": error,
        "elapsed_ms": elapsed_ms,
    }


def _mk_doc(
    entries: list[dict[str, Any]],
    *,
    mode: str = "c-like",
    selection: str = "explicit",
    analysis_version: int = 20,
    sha256: str = "a" * 64,
    requested: int | None = None,
    truncated: bool = False,
    cache_used: bool = False,
    shared_summaries: bool = True,
    partial_flag: bool = False,
    cache_hits: int = 0,
    cache_misses: int = 0,
    summary_hits: int = 2,
    summary_misses: int = 1,
    load_ms: int = 1,
    first_result_ms: int = 2,
    total_wall_ms: int = 5,
    peak_rss_bytes: int | None = None,
) -> dict[str, Any]:
    counts = {"ready": 0, "partial": 0, "error": 0, "timeout": 0, "cancelled": 0}
    for e in entries:
        st = e.get("status")
        if st in counts:
            counts[st] += 1
    return {
        "schema": SCHEMA_NAME,
        "analysis_version": analysis_version,
        "mode": mode,
        "selection": selection,
        "image": {"format": "ELF64", "entry": "0x402000", "sha256": sha256},
        "settings": {
            "partial": partial_flag,
            "max_blocks": 512,
            "max_insns": 2048,
            "max_entries": 4096,
            "max_output_bytes": 33554432,
            "timeout_ms": 0,
            "shared_summaries": shared_summaries,
            "cache_used": cache_used,
        },
        "summary": {
            "requested": len(entries) if requested is None else requested,
            "processed": len(entries),
            **counts,
            "truncated": truncated,
        },
        "metrics": {
            "load_ms": load_ms,
            "first_result_ms": first_result_ms,
            "total_wall_ms": total_wall_ms,
            "peak_rss_bytes": peak_rss_bytes,
            "cache_hits": cache_hits,
            "cache_misses": cache_misses,
            "summary_hits": summary_hits,
            "summary_misses": summary_misses,
        },
        "entries": entries,
    }


def run_self_test() -> int:
    detectors: list[tuple[str, bool]] = []

    def check(name: str, caught: bool) -> None:
        detectors.append((name, caught))

    base_entries = [_mk_entry(0, "0x402000"), _mk_entry(1, "0x402010")]
    base_doc = _mk_doc(base_entries)

    # 0. Sanity: clean doc passes envelope
    check("clean_envelope_accepted", not validate_envelope(base_doc, label="clean", expected_mode="c-like", expected_selection="explicit", expected_sha256="a" * 64, expected_analysis_version=20, expected_requested=2, expected_truncated=False))

    # 1. Wrong schema name
    d = copy.deepcopy(base_doc); d["schema"] = "revium.wrong/1"
    check("bad_schema_name", bool(validate_envelope(d, label="t", expected_mode="c-like", expected_selection="explicit")))

    # 2. analysis_version < 20
    d = copy.deepcopy(base_doc); d["analysis_version"] = 19
    check("analysis_version_too_low", bool(validate_envelope(d, label="t", expected_mode="c-like", expected_selection="explicit")))

    # 3. analysis_version mismatch vs isolated
    check("analysis_version_mismatch_isolated", bool(validate_envelope(base_doc, label="t", expected_mode="c-like", expected_selection="explicit", expected_analysis_version=21)))

    # 4. Missing entry (processed < requested without truncation)
    d = _mk_doc([_mk_entry(0, "0x402000")], requested=2, truncated=False)
    check("missing_entry_detected", bool(validate_envelope(d, label="t", expected_mode="c-like", expected_selection="explicit", expected_requested=2, expected_truncated=False)))

    # 5. Extra entry
    check("extra_entry_detected", bool(compare_entry_order([_mk_entry(0, "0x402000"), _mk_entry(1, "0x402010"), _mk_entry(2, "0x402020")], ["0x402000", "0x402010"], "t")))

    # 6. Swapped order
    check("swapped_order_detected", bool(compare_entry_order([_mk_entry(0, "0x402010"), _mk_entry(1, "0x402000")], ["0x402000", "0x402010"], "t")))

    # 7. Bad entry index field
    d = copy.deepcopy(base_doc); d["entries"][1]["index"] = 99
    check("bad_entry_index", bool(validate_envelope(d, label="t", expected_mode="c-like", expected_selection="explicit")))

    # 8. Forward vs reverse semantic drift
    fwd = _mk_doc([_mk_entry(0, "0x402000", text="a"), _mk_entry(1, "0x402010", text="b")])
    rev = _mk_doc([_mk_entry(0, "0x402010", text="b_DRIFT"), _mk_entry(1, "0x402000", text="a")])
    check("fwd_rev_semantic_drift", bool(compare_forward_reverse(fwd, rev, ["0x402000", "0x402010"], "t")))

    # 9. Telemetry excluded from semantic parity
    e_t1 = _mk_entry(0, "0x402000", cache="miss", elapsed_ms=12)
    e_t2 = _mk_entry(0, "0x402000", cache="hit", elapsed_ms=1)
    check("telemetry_excluded_from_parity", not compare_semantic_entries(e_t1, e_t2, "t"))

    # 10. Batch vs isolated c-like text drift
    check("batch_vs_isolated_clike_text_drift", bool(compare_entry_with_isolated_clike(_mk_entry(0, "0x402000", text="C-like pseudocode\n0x402000  return 1;\n"), "C-like pseudocode\n0x402000  return 2;\n", partial_flag=False, label="t")))

    # 11. Origin/span drift in rows
    check("origin_span_drift", bool(compare_entry_with_isolated_clike(_mk_entry(0, "0x402000", text="0x402000  return edi;\n", rows=[{"text": "return edi;", "origins": ["0x409999"]}]), "0x402000  return edi;\n", partial_flag=False, label="t")))

    # 12. Diagnostics drift
    check("diagnostics_drift", bool(compare_entry_with_isolated_explain(_mk_entry(0, "0x402000", diagnostics={"resolved_by": "abi_calls"}), {"flow": {"Ready": {}}, "diagnostics": {"resolved_by": "direct"}}, "t")))

    # 13. data_refs drift
    check("data_refs_drift", bool(compare_entry_with_isolated_explain(_mk_entry(0, "0x402000", data_refs=[{"va": 1}]), {"flow": {"Ready": {}}, "diagnostics": None, "data_refs": []}, "t")))

    # 14. partial_reason drift
    check("partial_reason_drift", bool(compare_entry_with_isolated_explain(_mk_entry(0, "0x402000", status="partial", partial_reason="wrong"), {"flow": {"Partial": "opaque cpuid"}, "diagnostics": None}, "t")))

    # 15. c-valid emitting code on Partial (fail-closed violation)
    d = _mk_doc([_mk_entry(0, "0x402000", status="partial", text="int f(void) { return 0; }", rows=[], partial_reason="cpuid")], mode="c-valid")
    check("cvalid_partial_leaks_code", bool(validate_envelope(d, label="t", expected_mode="c-valid", expected_selection="explicit")))

    # 16. c-valid Ready text mismatch vs isolated
    check("cvalid_ready_source_drift", bool(compare_entry_with_isolated_cvalid(_mk_entry(0, "0x402000", text="int f(void){return 1;}", rows=[]), {"status": "ready", "source": "int f(void){return 2;}", "rows": []}, cc=None, label="t")))

    # 17. ssa text drift
    check("ssa_text_drift", bool(compare_entry_with_isolated_ssa(_mk_entry(0, "0x402000", text="ssa_a"), "ssa_b", "t")))

    # 18. Error status with missing message
    d = _mk_doc([_mk_entry(0, "0xdeadbeef", status="error", text=None, rows=None, error="")])
    check("error_empty_message", bool(validate_envelope(d, label="t", expected_mode="c-like", expected_selection="explicit")))

    # 19. Error status leaking non-null text
    d = _mk_doc([_mk_entry(0, "0xdeadbeef", status="error", text="stale text", rows=None, error="unmapped")])
    check("error_non_null_text", bool(validate_envelope(d, label="t", expected_mode="c-like", expected_selection="explicit")))

    # 20. Summary ready/partial/error count lie
    d = copy.deepcopy(base_doc); d["summary"]["ready"] = 99
    check("summary_count_lie", bool(validate_envelope(d, label="t", expected_mode="c-like", expected_selection="explicit")))

    # 21. Cache hit/miss accounting negative value
    d = copy.deepcopy(base_doc); d["metrics"]["cache_hits"] = -1
    check("negative_cache_hits", bool(validate_envelope(d, label="t", expected_mode="c-like", expected_selection="explicit")))

    # 22. --no-cache claiming cache_used == true
    d = _mk_doc(base_entries, cache_used=True)
    check("no_cache_flag_lied", bool(validate_envelope(d, label="t", expected_mode="c-like", expected_selection="explicit", expected_cache_used=False)))

    # 23. Shared summaries flag lie
    d = _mk_doc(base_entries, shared_summaries=False)
    check("shared_summaries_flag_lied", bool(validate_envelope(d, label="t", expected_mode="c-like", expected_selection="explicit", expected_shared_summaries=True)))

    # 24. Truncation flag ignored when --max-entries expects truncated=True
    d = _mk_doc([_mk_entry(0, "0x402000")], requested=5, truncated=False)
    check("truncation_flag_ignored", bool(validate_envelope(d, label="t", expected_mode="c-like", expected_selection="explicit", expected_requested=5, expected_truncated=True)))

    # 25. total_wall_ms < first_result_ms
    d = _mk_doc(base_entries, first_result_ms=10, total_wall_ms=3)
    check("wall_ms_less_than_first_result", bool(validate_envelope(d, label="t", expected_mode="c-like", expected_selection="explicit")))

    # 26. Wrong image sha256
    check("image_sha256_mismatch", bool(validate_envelope(base_doc, label="t", expected_mode="c-like", expected_selection="explicit", expected_sha256="b" * 64)))

    # 27. Wrong selection mode (explicit vs discovered)
    check("selection_mode_mismatch", bool(validate_envelope(base_doc, label="t", expected_mode="c-like", expected_selection="discovered")))

    # 28. Non-hex VA format in entry
    d = copy.deepcopy(base_doc); d["entries"][0]["va"] = 4202496
    check("non_hex_va_rejected", bool(validate_envelope(d, label="t", expected_mode="c-like", expected_selection="explicit")))

    # 29. Partial entry missing partial_text/partial_rows when --partial requested
    pe = _mk_entry(0, "0x40203a", status="partial", text="Partial analysis  opaque\nPartial block listing\n0x40203a  cpuid", rows=[], partial_reason="opaque", partial_text=None, partial_rows=None)
    check("missing_partial_listing_fields", bool(compare_entry_with_isolated_clike(pe, "Partial analysis  opaque\nPartial block listing\n0x40203a  cpuid", partial_flag=True, label="t")))

    # 30. Ready entry carrying stale partial_* fields
    re_bad = _mk_entry(0, "0x402000", text="0x402000  return edi;\n", partial_reason="stale")
    check("ready_with_stale_partial_field", bool(compare_entry_with_isolated_clike(re_bad, "0x402000  return edi;\n", partial_flag=False, label="t")))

    # 31. Duplicate VA drift caught in forward/reverse comparator
    fwd_dup = _mk_doc([_mk_entry(0, "0x402000", text="a"), _mk_entry(1, "0x402000", text="a")])
    rev_dup = _mk_doc([_mk_entry(0, "0x402000", text="a"), _mk_entry(1, "0x402000", text="CORRUPT")])
    check("duplicate_va_drift_detected", bool(compare_forward_reverse(fwd_dup, rev_dup, ["0x402000", "0x402000"], "t")))

    passed = sum(1 for _, ok in detectors if ok)
    total = len(detectors)
    for name, ok in detectors:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    print(f"Self-test: {passed}/{total} detectors passed")
    return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind scorer for Revium R4.18.11 batch analysis.")
    parser.add_argument("--cli", "--revium", dest="cli", type=Path, help="Path to revium CLI binary")
    parser.add_argument("--out", "--output", dest="out", type=Path, help="Optional JSON output report path")
    parser.add_argument("--fixtures-dir", type=Path, default=DEFAULT_FIXTURES_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if args.cli is None:
        parser.error("--cli / --revium is required unless --self-test is set")

    cli = args.cli
    if not cli.exists():
        print(f"Error: CLI binary not found: {cli}", file=sys.stderr)
        return 2

    ref = json.loads(args.reference.read_text(encoding="utf-8"))
    cc = detect_cc()

    runners = [
        ("explicit_elf_parity", lambda: eval_group1_explicit_elf(cli, args.fixtures_dir, ref)),
        ("explicit_pe_starts_file", lambda: eval_group2_explicit_pe_starts_file(cli, args.fixtures_dir, ref)),
        ("forward_reverse_order_parity", lambda: eval_group3_forward_reverse(cli, args.fixtures_dir, ref)),
        ("shared_summary_store_reuse", lambda: eval_group4_shared_summaries(cli, args.fixtures_dir, ref)),
        ("multi_mode_parity", lambda: eval_group5_multi_mode(cli, args.fixtures_dir, ref, cc)),
        ("error_non_contamination", lambda: eval_group6_error_non_contamination(cli, args.fixtures_dir, ref)),
        ("auto_discovered_batch", lambda: eval_group7_auto_discovered(cli, args.fixtures_dir, ref)),
        ("project_cache_lifecycle", lambda: eval_group8_project_cache_lifecycle(cli, args.fixtures_dir, ref)),
        ("budgets_and_truncation", lambda: eval_group9_budgets_and_truncation(cli, args.fixtures_dir, ref)),
        ("stress_batch_telemetry", lambda: eval_group10_stress_telemetry(cli, args.fixtures_dir, ref)),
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

    report = {
        "suite": "r4.18.11",
        "cli": str(cli),
        "compiler_check": Path(cc).name if cc else "skipped_no_cc",
        "passed": passed,
        "total": len(runners),
        "groups": results,
    }

    print(f"Total: {passed}/{len(runners)} groups passed")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote results to {args.out}")

    return 0 if passed == len(runners) else 1


if __name__ == "__main__":
    raise SystemExit(main())
