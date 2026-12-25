#!/usr/bin/env python3
"""Independent blind scorer for R4.18.10 — Decompiler readability, structuring, and valid C99 (`--c-valid`).

Pure Python 3 stdlib — zero external packages. Windows & Unix compatible.
Uses `gcc` or `clang` when present on PATH for real `-std=c99` syntax, object
compilation (`-c`), and concrete runtime vector verification; when no C compiler
is installed, runs strict pure-Python C99 lexical/structural/declaration checks
and honestly records `"compiler_check": "skipped_no_cc"`.

Supports:
- `--self-test`: verifies 31 deterministic seeded-fault detectors.
- `--cli <path>` (alias `--revium`) / `--out <path>` (alias `--output`):
  evaluates all 10 control groups against the supplied Revium CLI binary.
- `--allow-no-extensions`: allows Group 10 MCP check to skip when built
  without `--features extensions`.
"""

from __future__ import annotations

import argparse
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
DEFAULT_FIXTURES_DIR = Path("target/r41810-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

MIN_ANALYSIS_VERSION = 20
EXPECTED_SCHEMA_VERSION = 5

ROW_ADDR_RE = re.compile(r"^(0x[0-9a-fA-F]+(?:\s*,\s*0x[0-9a-fA-F]+)*)\s{2,}(.+)$")
INSN_PARENT_RE = re.compile(r"^insn:(?:0x)?([0-9a-fA-F]+)$")
TEMP_DECL_RE = re.compile(
    r"^\s*(?:uint32_t|int32_t|uint64_t|int64_t|uintptr_t|bool|float|double)\s+"
    r"(?:value|saved|wide|test|address|fp|tmp)\d+\b",
    re.MULTILINE,
)
CAST_RE = re.compile(r"\(\s*(?:uint8_t|int8_t|uint16_t|int16_t|uint32_t|int32_t|uint64_t|int64_t|uintptr_t|intptr_t|bool|float|double)\s*\)")
PROSE_LEAK_RE = re.compile(
    r"(C-like pseudocode|Cross-block SSA|Signature hint|Possible integer inputs|"
    r"Possible field|Partial analysis|Termination unknown|Modeled\s+\d+\s*/)",
    re.IGNORECASE,
)
VA_PREFIX_LEAK_RE = re.compile(r"^0x[0-9a-fA-F]{4,}\s{2,}", re.MULTILINE)
C_SIG_RE = re.compile(
    r"^\s*(?:static\s+)?(?:const\s+)?(?:void|bool|float|double|uint\d+_t|int\d+_t|uintptr_t|intptr_t|size_t)\s*\*?\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*;?\s*$"
)
C99_KEYWORDS = {
    "auto", "break", "case", "char", "const", "continue", "default", "do",
    "double", "else", "enum", "extern", "float", "for", "goto", "if", "inline",
    "int", "long", "register", "restrict", "return", "short", "signed", "sizeof",
    "static", "struct", "switch", "typedef", "union", "unsigned", "void",
    "volatile", "while",
}
C99_DECL_TYPE_RE = re.compile(
    r"\b(?:uint8_t|int8_t|uint16_t|int16_t|uint32_t|int32_t|uint64_t|int64_t|"
    r"uintptr_t|intptr_t|size_t|bool|float|double)\b"
)
HELPER_CALL_RE = re.compile(r"\b(wrap_add\d*|wrap_sub\d*|wrap_mul\d*|wrap_shl\d*|wrap_shr\d*|wrap_sar\d*|wrap_neg\d*|low32|low16|low8|sext\d*|zext\d*|rol\d*|ror\d*)\s*\(")
LOCAL_VAR_REF_RE = re.compile(r"\b((?:value|saved|wide|test|address|fp|phi)\d+)\b")


def detect_cc() -> str | None:
    for cand in ("gcc", "clang"):
        found = shutil.which(cand)
        if found:
            return found
    return None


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
    m = re.search(r"Snapshot\s+([0-9a-f]{64})", stdout)
    return m.group(1) if m else None


def parse_clike_origins_and_rows(stdout: str) -> tuple[set[int], list[str]]:
    origins: set[int] = set()
    rows: list[str] = []
    for ln in stdout.splitlines():
        m = ROW_ADDR_RE.match(ln.strip())
        if not m:
            continue
        for tok in m.group(1).split(","):
            tok = tok.strip()
            if tok.startswith("0x"):
                origins.add(int(tok, 16))
        rows.append(m.group(2).strip())
    return origins, rows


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


def modeled_cfg_vas(report: dict[str, Any]) -> set[int]:
    """Return all instruction VAs referenced by flow.Ready nodes (assign spans + line VAs in traces)."""
    out: set[int] = set()
    flow = report.get("flow", {})
    ready = flow.get("Ready") if isinstance(flow, dict) else None
    if isinstance(ready, dict):
        for node in ready.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            for a in node.get("body") or []:
                if isinstance(a, dict) and isinstance(a.get("source"), dict):
                    va = a["source"].get("va")
                    if isinstance(va, int):
                        out.add(va)
            ex = node.get("exit")
            if isinstance(ex, dict):
                for val in ex.values():
                    if isinstance(val, dict):
                        src = val.get("source")
                        if isinstance(src, dict) and isinstance(src.get("va"), int):
                            out.add(src["va"])
    return out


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


def _summary(passed: bool, errors: list[str], metrics: dict[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"passed": passed and not errors, "errors": errors}
    if metrics:
        out["metrics"] = metrics
    out.update(extra)
    return out


def _strip_c_comments_and_strings(src: str) -> str:
    out = re.sub(r"//[^\n]*", "", src)
    out = re.sub(r"/\*.*?\*/", "", out, flags=re.DOTALL)
    out = re.sub(r'"(?:\\.|[^"\\])*"', '""', out)
    return out


# ---------------------------------------------------------------------------
# Pure grading helpers (shared by live checks and all 31 --self-test detectors)
# ---------------------------------------------------------------------------

def grade_and_fold(clike_text: str, *, label: str) -> list[str]:
    if "&&" not in clike_text:
        return [f"{label}: expected compound '&&' short-circuit condition in --c-like"]
    return []


def grade_and_no_fold_across_side_effect(clike_text: str, *, store_const: int, label: str) -> list[str]:
    errors: list[str] = []
    # Find any if (...) containing &&
    store_re = re.compile(rf"\b(?:{store_const}u?|{hex(store_const)}u?)\b", re.IGNORECASE)
    if not store_re.search(clike_text):
        return [f"{label}: missing side-effect store constant {store_const}"]
    # Reject folding the two checks into a single `if (... && ...)` that puts the store outside/after or drops ordering
    for m in re.finditer(r"if\s*\(([^;{}]*&&[^;{}]*)\)\s*\{([^}]*)\}", clike_text, flags=re.DOTALL):
        body = m.group(2)
        if store_re.search(body):
            errors.append(f"{label}: illegally folded '&&' across side-effect store {store_const}")
    if re.search(r"if\s*\([^;\n]*&&[^;\n]*\)\s*return\b", clike_text):
        # Single-line return without a nested side-effect block
        store_pos = store_re.search(clike_text)
        and_pos = re.search(r"if\s*\([^;\n]*&&[^;\n]*\)", clike_text)
        if store_pos and and_pos and store_pos.start() > and_pos.start():
            errors.append(f"{label}: '&&' condition evaluated before side-effect store {store_const}")
    return errors


def grade_or_fold(clike_text: str, *, label: str) -> list[str]:
    if "||" not in clike_text:
        return [f"{label}: expected compound '||' short-circuit condition in --c-like"]
    return []


def grade_nan_safety(text: str, *, mode: str, label: str) -> list[str]:
    """Ensure IEEE-754 unordered comparisons never blindly flip `!(a > b)` to `a <= b` or drop NaN safety."""
    errors: list[str] = []
    clean = _strip_c_comments_and_strings(text)
    if mode in ("ordered_gt", "negated_ordered_gt"):
        # Naive unsafe rewrite flips !(a > b) into (a <= b) or (a < b) without isnan guard
        has_isnan = bool(re.search(r"\bisnan\b|!=\s*\w+|unordered|pf\b", clean, re.IGNORECASE))
        if re.search(r"\bif\s*\([^)]*<=\s*[^)]*\)", clean) and not has_isnan:
            errors.append(f"{label}: IEEE-754 NaN bug — rewrote unordered '!(a > b)' to '<=' without NaN guard")
        if mode == "negated_ordered_gt":
            if re.search(r"!\s*\([^)]*>\s*[^)]*\)", clean) or re.search(r">\s*[^)&|]+", clean) or has_isnan:
                pass
            else:
                errors.append(f"{label}: missing NaN-safe ordered '>' or negated '!(a > b)' condition")
    return errors


def grade_loop_structure(clike_text: str, *, expected_kind: str, forbid_while_true_break: bool, label: str) -> list[str]:
    errors: list[str] = []
    if forbid_while_true_break and re.search(r"\bwhile\s*\(\s*(?:1|true)\s*\)", clike_text) and re.search(r"\bbreak\s*;", clike_text):
        errors.append(f"{label}: emitted redundant 'while (1) {{ ... break; }}' instead of structured {expected_kind} loop")
    if expected_kind == "for":
        if not re.search(r"\bfor\s*\([^;]*;\s*[^;\s][^;]*;\s*[^)\s][^)]*\)", clike_text):
            errors.append(f"{label}: expected canonical 'for (init; cond; step)' header")
    elif expected_kind == "while":
        if not re.search(r"\bwhile\s*\(\s*(?!(?:1|true)\s*\))[^)]+\)", clike_text):
            errors.append(f"{label}: expected pre-test 'while (cond)' header")
    elif expected_kind == "do_while":
        if not (re.search(r"\bdo\s*\{", clike_text) and re.search(r"\}\s*while\s*\(", clike_text)):
            errors.append(f"{label}: expected post-test 'do {{ ... }} while (cond)' loop")
    return errors


def grade_temp_and_cast_budget(
    clike_text: str,
    *,
    max_temp_decls: int,
    max_redundant_casts: int,
    label: str,
) -> list[str]:
    errors: list[str] = []
    temp_count = len(TEMP_DECL_RE.findall(clike_text))
    cast_count = len(CAST_RE.findall(clike_text))
    if temp_count > max_temp_decls:
        errors.append(f"{label}: {temp_count} temp declarations exceeds budget {max_temp_decls}")
    if cast_count > max_redundant_casts:
        errors.append(f"{label}: {cast_count} casts exceeds budget {max_redundant_casts}")
    return errors


def grade_raw_ssa_intact(ssa_text: str, *, label: str) -> list[str]:
    errors: list[str] = []
    if "Cross-block SSA" not in ssa_text:
        errors.append(f"{label}: raw --ssa missing 'Cross-block SSA' header")
    if not re.search(r"\bv\d+\s*:\s*(?:u32|u64|address64|bool|f32|f64)\s*=", ssa_text):
        errors.append(f"{label}: raw --ssa missing typed SSA assignment (vN: type = ...)")
    origins, _ = parse_clike_origins_and_rows(ssa_text)
    if not origins:
        errors.append(f"{label}: raw --ssa missing linked origin VAs")
    return errors


def grade_switch_clean(clike_text: str, *, case_keys: list[int], forbid_goto: bool, label: str) -> list[str]:
    errors: list[str] = []
    if "switch (" not in clike_text and "switch(" not in clike_text:
        errors.append(f"{label}: missing 'switch (...)'")
    for k in case_keys:
        if f"case {k}:" not in clike_text:
            errors.append(f"{label}: missing 'case {k}:'")
    if "default:" not in clike_text:
        errors.append(f"{label}: missing 'default:'")
    if forbid_goto and re.search(r"\bgoto\b", clike_text):
        errors.append(f"{label}: emitted spurious 'goto' in switch")
    return errors


def grade_ifelse_clean(clike_text: str, *, require_else_if: bool, forbid_goto: bool, label: str) -> list[str]:
    errors: list[str] = []
    has_else_if = bool(re.search(r"\belse\s+if\s*\(", clike_text))
    has_clean_switch = bool(re.search(r"\bswitch\s*\(", clike_text)) and not bool(re.search(r"\bgoto\b", clike_text))
    if require_else_if and not (has_else_if or has_clean_switch):
        errors.append(f"{label}: expected 'else if (...)' or clean 'switch (...)' structuring")
    if forbid_goto and re.search(r"\bgoto\b", clike_text):
        errors.append(f"{label}: emitted spurious 'goto' in if-else-if chain")
    return errors


def grade_c99_structural(source: str, signature: str, *, label: str) -> list[str]:
    """Pure-Python lexical/structural/declaration/signature C99 validator."""
    errors: list[str] = []
    if not source.strip():
        return [f"{label}: empty --c-valid source"]
    if PROSE_LEAK_RE.search(source):
        errors.append(f"{label}: prose leaked into --c-valid source")
    if VA_PREFIX_LEAK_RE.search(source):
        errors.append(f"{label}: VA-prefix leaked into --c-valid source")
    if not signature.strip() or not C_SIG_RE.match(signature.strip()):
        errors.append(f"{label}: invalid C99 function signature: {signature!r}")

    clean = _strip_c_comments_and_strings(source)
    if clean.count("{") == 0 or clean.count("{") != clean.count("}"):
        errors.append(f"{label}: unbalanced braces in C99 source")
    if clean.count("(") != clean.count(")"):
        errors.append(f"{label}: unbalanced parentheses in C99 source")

    # Every helper called must be defined/declared in the same self-contained unit
    helpers_used = set(HELPER_CALL_RE.findall(clean))
    for h in sorted(helpers_used):
        if not re.search(rf"\b{re.escape(h)}\s*\([^;{{}}]*\)\s*\{{", clean):
            errors.append(f"{label}: missing self-contained helper definition for '{h}'")

    # Every referenced local (valueN/savedN/wideN/testN/addressN/fpN/phiN) must be declared
    func_body_match = re.search(r"\{(.*)\}\s*$", clean, flags=re.DOTALL)
    if func_body_match:
        body = func_body_match.group(1)
        refs = set(LOCAL_VAR_REF_RE.findall(body))
        for v in sorted(refs):
            decl_pat = rf"{C99_DECL_TYPE_RE.pattern}\s*\*?\s+{re.escape(v)}\b"
            if not re.search(decl_pat, body) and not re.search(rf"{C99_DECL_TYPE_RE.pattern}\s*\*?\s+{re.escape(v)}\b", signature):
                errors.append(f"{label}: undeclared local variable '{v}' in --c-valid C99 source")
    return errors


def grade_c_valid_json_ready(
    doc: dict[str, Any],
    plain_stdout: str | None,
    *,
    expected_root: int,
    label: str,
    check_version: bool = True,
) -> list[str]:
    errors: list[str] = []
    if doc.get("root") != expected_root:
        errors.append(f"{label}: root={doc.get('root')!r}, expected {expected_root}")
    ver = doc.get("analysis_version")
    if check_version and (not isinstance(ver, int) or ver < MIN_ANALYSIS_VERSION):
        errors.append(f"{label}: analysis_version={ver!r}, expected >= {MIN_ANALYSIS_VERSION}")
    if doc.get("status") != "ready":
        errors.append(f"{label}: status={doc.get('status')!r}, expected 'ready'")
    sig = doc.get("signature")
    src = doc.get("source")
    if not isinstance(sig, str) or not sig.strip():
        errors.append(f"{label}: missing non-empty signature")
    if not isinstance(src, str) or not src.strip():
        errors.append(f"{label}: missing non-empty source")
    if doc.get("partial") is not None:
        errors.append(f"{label}: ready --c-valid --json must have partial=null")
    rows = doc.get("rows")
    if not isinstance(rows, list) or not rows:
        errors.append(f"{label}: ready --c-valid --json must have non-empty rows")
    else:
        for i, r in enumerate(rows):
            if not isinstance(r, dict) or not isinstance(r.get("depth"), int) or not isinstance(r.get("origins"), list) or not isinstance(r.get("text"), str):
                errors.append(f"{label}: invalid row[{i}] shape: {r!r}")
                break
    for k in ("helpers", "callees"):
        if not isinstance(doc.get(k), list):
            errors.append(f"{label}: '{k}' must be a JSON array")
    if plain_stdout is not None and isinstance(src, str) and plain_stdout.strip() != src.strip():
        errors.append(f"{label}: plain --c-valid stdout does not match --c-valid --json 'source'")
    if isinstance(sig, str) and isinstance(src, str):
        errors += grade_c99_structural(src, sig, label=label)
    return errors


def grade_c_valid_partial(
    plain_rc: int,
    plain_stdout: str,
    json_doc: dict[str, Any] | None,
    *,
    label: str,
) -> list[str]:
    errors: list[str] = []
    if plain_rc == 0:
        errors.append(f"{label}: plain --c-valid MUST exit non-zero on Partial")
    if re.search(r"\b(?:uint32_t|int32_t|uint64_t|void)\s+[A-Za-z_]\w*\s*\([^)]*\)\s*\{", plain_stdout) or re.search(r"\breturn\s+", plain_stdout):
        errors.append(f"{label}: plain --c-valid leaked a C99 function body on Partial")
    if json_doc is not None:
        if json_doc.get("status") != "partial":
            errors.append(f"{label}: JSON status={json_doc.get('status')!r}, expected 'partial'")
        if json_doc.get("signature") is not None:
            errors.append(f"{label}: Partial JSON signature must be null")
        if json_doc.get("source") is not None:
            errors.append(f"{label}: Partial JSON source must be null")
        if json_doc.get("rows") != []:
            errors.append(f"{label}: Partial JSON rows must be []")
        if json_doc.get("helpers") != []:
            errors.append(f"{label}: Partial JSON helpers must be []")
        if json_doc.get("callees") != []:
            errors.append(f"{label}: Partial JSON callees must be []")
        if not isinstance(json_doc.get("partial"), str) or not json_doc["partial"].strip():
            errors.append(f"{label}: Partial JSON missing non-empty 'partial' reason")
    return errors


def grade_callee_and_overlay(
    source: str,
    signature: str,
    callees: list[dict[str, Any]],
    *,
    expected_callee_va: int | None = None,
    forbidden_raw_names: list[str] | None = None,
    label: str,
) -> list[str]:
    errors = grade_c99_structural(source, signature, label=label)
    clean = _strip_c_comments_and_strings(source)
    if expected_callee_va is not None:
        if not any(isinstance(c, dict) and c.get("va") == expected_callee_va for c in callees):
            errors.append(f"{label}: callees missing expected callee VA {hex(expected_callee_va)}")
        for c in callees:
            cname = c.get("name") if isinstance(c, dict) else None
            if isinstance(cname, str) and cname:
                if cname in C99_KEYWORDS:
                    errors.append(f"{label}: unsanitized C99 keyword callee name '{cname}'")
                if "-" in cname:
                    errors.append(f"{label}: unsanitized hyphen in callee name '{cname}'")
                if not re.search(rf"\b{re.escape(cname)}\s*\(", clean):
                    errors.append(f"{label}: callee '{cname}' missing declaration/call in C99 source")
    for raw in forbidden_raw_names or []:
        if raw in C99_KEYWORDS:
            # Must not appear as a function/variable declaration identifier
            if re.search(rf"{C99_DECL_TYPE_RE.pattern}\s+{re.escape(raw)}\s*[\(=;,)]", clean):
                errors.append(f"{label}: unsanitized C99 keyword '{raw}' used as identifier")
        elif "-" in raw and raw in clean:
            errors.append(f"{label}: unsanitized hyphenated identifier '{raw}' in C99 source")
    return errors


def grade_span_provenance(
    origins: set[int],
    required_vas: set[int],
    allowed_vas: set[int],
    *,
    label: str,
) -> list[str]:
    errors: list[str] = []
    missing = sorted(required_vas - origins)
    forged = sorted(origins - allowed_vas)
    if missing:
        errors.append(f"{label}: dropped instruction span VA(s): {[hex(v) for v in missing[:6]]}")
    if forged:
        errors.append(f"{label}: forged/out-of-range span VA(s): {[hex(v) for v in forged[:6]]}")
    return errors


def grade_determinism(run_a: str, run_b: str, *, label: str) -> list[str]:
    if run_a != run_b:
        return [f"{label}: non-deterministic output across repeated runs"]
    return []


def grade_mcp_c_valid_ready(
    resp: dict[str, Any],
    cli_texts: list[str],
    known_vas: set[int] | None,
    *,
    label: str,
) -> list[str]:
    errors: list[str] = []
    if resp.get("isError"):
        return [f"{label}: MCP get_listing(c_valid) returned error: {resp.get('content')!r}"]
    recs = (resp.get("structuredContent") or {}).get("records") or []
    if not recs:
        return [f"{label}: MCP get_listing(c_valid) returned zero records"]
    mcp_texts: list[str] = []
    for idx, rec in enumerate(recs):
        if rec.get("kind") != "c_valid":
            errors.append(f"{label}: record[{idx}].kind={rec.get('kind')!r}, expected 'c_valid'")
        parents = rec.get("parents") or []
        if not parents:
            errors.append(f"{label}: record[{idx}] missing parents")
        for p in parents:
            m = INSN_PARENT_RE.match(p) if isinstance(p, str) else None
            if not m:
                errors.append(f"{label}: record[{idx}] invalid parent {p!r}")
            elif known_vas is not None and int(m.group(1), 16) not in known_vas:
                errors.append(f"{label}: record[{idx}] parent {p!r} not in graph.lines")
        mcp_texts.append(str(rec.get("text", "")).strip())
    if cli_texts and [t for t in mcp_texts if t] != [t for t in cli_texts if t]:
        errors.append(f"{label}: MCP c_valid rows differ from CLI --c-valid --json rows")
    return errors


def grade_mcp_c_valid_partial(resp: dict[str, Any], *, label: str) -> list[str]:
    if not resp.get("isError"):
        return [f"{label}: MCP get_listing(c_valid) MUST fail closed with UNSUPPORTED on Partial"]
    txt = " ".join(c.get("text", "") for c in resp.get("content", []) if isinstance(c, dict))
    if "UNSUPPORTED" not in txt:
        return [f"{label}: expected UNSUPPORTED error text, got {txt!r}"]
    return []


# ---------------------------------------------------------------------------
# Real C99 compiler & runtime harness verification
# ---------------------------------------------------------------------------

def compile_and_check_c99(
    cc: str,
    source: str,
    signature: str,
    harness_kind: str,
    vectors: list[dict[str, Any]],
    tmp: Path,
    tag: str,
) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    info: dict[str, Any] = {"syntax_ok": False, "object_ok": False, "runtime_ok": None}

    # 1. -fsyntax-only -std=c99 -Wall -Wextra
    p_syn = subprocess.run(
        [cc, "-x", "c", "-std=c99", "-fsyntax-only", "-Wall", "-Wextra", "-"],
        input=source, text=True, capture_output=True, timeout=20,
    )
    info["syntax_ok"] = p_syn.returncode == 0
    if p_syn.returncode != 0:
        errors.append(f"{tag}: {Path(cc).name} -std=c99 -fsyntax-only failed: {p_syn.stderr.strip()[:260]}")
        return errors, info

    # 2. Compile to object file (-c)
    obj_path = tmp / f"{tag}.o"
    p_obj = subprocess.run(
        [cc, "-x", "c", "-std=c99", "-c", "-Wall", "-Wextra", "-", "-o", str(obj_path)],
        input=source, text=True, capture_output=True, timeout=20,
    )
    info["object_ok"] = p_obj.returncode == 0 and obj_path.exists()
    if not info["object_ok"]:
        errors.append(f"{tag}: {Path(cc).name} -std=c99 -c failed: {p_obj.stderr.strip()[:260]}")
        return errors, info

    if harness_kind == "compile_only" or not vectors:
        return errors, info

    m_sig = C_SIG_RE.match(signature.strip())
    if not m_sig:
        return errors + [f"{tag}: cannot extract function name from signature {signature!r}"], info
    fn_name = m_sig.group(1)

    lines = [
        source,
        "#include <stdio.h>",
        "#include <stdint.h>",
        "#include <math.h>",
        "int main(void) {",
    ]
    if harness_kind == "int1":
        for i, v in enumerate(vectors):
            lines.append(f'  if ((uint32_t){fn_name}({v["args"][0]}u) != {v["expected"]}u) {{ fprintf(stderr, "vec {i} fail\\n"); return 1; }}')
    elif harness_kind == "int2":
        for i, v in enumerate(vectors):
            lines.append(f'  if ((uint32_t){fn_name}({v["args"][0]}u, {v["args"][1]}u) != {v["expected"]}u) {{ fprintf(stderr, "vec {i} fail\\n"); return 1; }}')
    elif harness_kind == "int3":
        for i, v in enumerate(vectors):
            lines.append(f'  if ((uint32_t){fn_name}({v["args"][0]}u, {v["args"][1]}u, {v["args"][2]}u) != {v["expected"]}u) {{ fprintf(stderr, "vec {i} fail\\n"); return 1; }}')
    elif harness_kind == "int2_ptr_out":
        for i, v in enumerate(vectors):
            lines.append(f'  {{ uint32_t slot_{i} = {v["init_mem"]}u; uint32_t r_{i} = (uint32_t){fn_name}({v["args"][0]}u, {v["args"][1]}u, (uintptr_t)&slot_{i});')
            lines.append(f'    if (r_{i} != {v["expected"]}u || slot_{i} != {v["expected_mem"]}u) {{ fprintf(stderr, "vec {i} fail r=%u m=%u\\n", r_{i}, slot_{i}); return 1; }} }}')
    elif harness_kind == "struct_rw":
        for i, v in enumerate(vectors):
            lines.append(f'  {{ uint32_t st_{i}[2] = {{{v["f0"]}u, {v["f4"]}u}}; uint32_t r_{i} = (uint32_t){fn_name}((uintptr_t)st_{i}, {v["arg2"]}u);')
            lines.append(f'    if (r_{i} != {v["expected"]}u || st_{i}[1] != {v["expected_f4"]}u) {{ fprintf(stderr, "vec {i} fail r=%u f4=%u\\n", r_{i}, st_{i}[1]); return 1; }} }}')
    elif harness_kind == "fp2_u32":
        for i, v in enumerate(vectors):
            a0 = "NAN" if v["args"][0] == "NAN" else f"{v['args'][0]}"
            a1 = "NAN" if v["args"][1] == "NAN" else f"{v['args'][1]}"
            lines.append(f'  if ((uint32_t){fn_name}({a0}, {a1}) != {v["expected"]}u) {{ fprintf(stderr, "vec {i} fail\\n"); return 1; }}')
    elif harness_kind == "fp3_fp":
        for i, v in enumerate(vectors):
            a0, a1, a2 = v["args"]
            exp = v["expected"]
            lines.append(f'  {{ double r_{i} = (double){fn_name}({a0}, {a1}, {a2}); if (!(fabs(r_{i} - ({exp})) < 1e-9)) {{ fprintf(stderr, "vec {i} fail r=%f\\n", r_{i}); return 1; }} }}')
    else:
        return errors, info

    lines.append("  return 0;")
    lines.append("}")
    harness_src = "\n".join(lines) + "\n"
    exe_path = tmp / f"{tag}.exe" if sys.platform == "win32" else tmp / tag
    p_link = subprocess.run(
        [cc, "-x", "c", "-std=c99", "-O0", "-", "-o", str(exe_path), "-lm"],
        input=harness_src, text=True, capture_output=True, timeout=20,
    )
    if p_link.returncode != 0:
        # Retry without -lm (e.g. UCRT)
        p_link = subprocess.run(
            [cc, "-x", "c", "-std=c99", "-O0", "-", "-o", str(exe_path)],
            input=harness_src, text=True, capture_output=True, timeout=20,
        )
    if p_link.returncode != 0:
        info["runtime_ok"] = False
        errors.append(f"{tag}: runtime harness link failed: {p_link.stderr.strip()[:260]}")
        return errors, info
    p_run = subprocess.run([str(exe_path)], text=True, capture_output=True, timeout=10)
    info["runtime_ok"] = p_run.returncode == 0
    if p_run.returncode != 0:
        errors.append(f"{tag}: runtime vector check failed: {p_run.stderr.strip()[:220]}")
    return errors, info


# ---------------------------------------------------------------------------
# 31 deterministic seeded-fault detectors (--self-test)
# ---------------------------------------------------------------------------

def run_self_test() -> int:
    detectors: list[tuple[str, bool, str]] = []

    def check(name: str, ok_errs: list[str], bad_errs: list[str]) -> None:
        detectors.append((name, (not ok_errs) and bool(bad_errs), f"ok={len(ok_errs)},neg={len(bad_errs)}"))

    ok_c99 = "#include <stdint.h>\nuint32_t sub_1000(uint32_t arg1) {\n    uint32_t value1 = arg1 + 1u;\n    return value1;\n}\n"
    ok_sig = "uint32_t sub_1000(uint32_t arg1)"
    ok_json_ready = {
        "root": 0x1000, "analysis_version": 20, "status": "ready",
        "signature": ok_sig, "source": ok_c99,
        "rows": [{"depth": 1, "origins": [0x1000], "text": "return arg1 + 1u;"}],
        "helpers": [], "callees": [], "partial": None,
    }
    ok_json_partial = {
        "root": 0x2000, "analysis_version": 20, "status": "partial",
        "signature": None, "source": None, "rows": [],
        "helpers": [], "callees": [], "partial": "opaque cpuid",
    }

    # 1-2: Group 1
    check("seeded_and_fold_missing",
          grade_and_fold("if (a > 0 && b < 10) return a;", label="ok"),
          grade_and_fold("if (a > 0) { if (b < 10) return a; }", label="bad"))
    check("seeded_and_fold_across_side_effect",
          grade_and_no_fold_across_side_effect("if (a > 0) { *p = 77u; if (b < 10) return 1u; } return 0u;", store_const=77, label="ok"),
          grade_and_no_fold_across_side_effect("if (a > 0 && b < 10) { *p = 77u; return 1u; } return 0u;", store_const=77, label="bad"))

    # 3-5: Group 2
    check("seeded_or_fold_missing",
          grade_or_fold("if (a == 0 || b == 0) return 10u;", label="ok"),
          grade_or_fold("if (a == 0) return 10u; if (b == 0) return 10u;", label="bad"))
    check("seeded_nan_negation_flip_jbe_to_le",
          grade_nan_safety("if (!(a > b)) return 0u; return 1u;", mode="negated_ordered_gt", label="ok"),
          grade_nan_safety("if (a <= b) return 0u; return 1u;", mode="negated_ordered_gt", label="bad"))
    check("seeded_nan_ordered_gt_corrupted",
          grade_nan_safety("if (a > b) return 1u; return 0u;", mode="ordered_gt", label="ok"),
          grade_nan_safety("if (a <= b) return 0u; return 1u;", mode="ordered_gt", label="bad"))

    # 6-8: Group 3
    check("seeded_for_loop_while_true_break",
          grade_loop_structure("for (i = 0; i < n; i += 1) { acc += i; }", expected_kind="for", forbid_while_true_break=True, label="ok"),
          grade_loop_structure("while (1) { if (!(i < n)) break; acc += i; i += 1; }", expected_kind="for", forbid_while_true_break=True, label="bad"))
    check("seeded_for_loop_infinite_header",
          grade_loop_structure("for (i = 0; i < n; i += 1) { acc += i; }", expected_kind="for", forbid_while_true_break=True, label="ok"),
          grade_loop_structure("for (;;) { if (i >= n) return acc; acc += i; i += 1; }", expected_kind="for", forbid_while_true_break=True, label="bad"))
    check("seeded_while_loop_wrong_kind",
          grade_loop_structure("while (n > 0) { acc += n; n -= 2; }", expected_kind="while", forbid_while_true_break=True, label="ok"),
          grade_loop_structure("while (1) { if (n <= 0) break; n -= 2; }", expected_kind="while", forbid_while_true_break=True, label="bad"))
    check("seeded_dowhile_loop_missing_do",
          grade_loop_structure("do { acc += 1; n -= 1; } while (n > 0);", expected_kind="do_while", forbid_while_true_break=True, label="ok"),
          grade_loop_structure("while (n > 0) { acc += 1; n -= 1; }", expected_kind="do_while", forbid_while_true_break=True, label="bad"))

    # 9-11: Group 4
    check("seeded_excessive_temp_decls",
          grade_temp_and_cast_budget("uint32_t value1 = arg1 + 3u;\nreturn value1;", max_temp_decls=2, max_redundant_casts=2, label="ok"),
          grade_temp_and_cast_budget("uint32_t value1 = a;\nuint32_t value2 = b;\nuint32_t value3 = c;\nreturn value3;", max_temp_decls=2, max_redundant_casts=2, label="bad"))
    check("seeded_excessive_redundant_casts",
          grade_temp_and_cast_budget("return (uint32_t)(a + b);", max_temp_decls=2, max_redundant_casts=2, label="ok"),
          grade_temp_and_cast_budget("return (uint32_t)((uint32_t)((uint32_t)a + (uint32_t)b));", max_temp_decls=2, max_redundant_casts=2, label="bad"))
    check("seeded_raw_ssa_corrupted",
          grade_raw_ssa_intact("Cross-block SSA    Blocks 1\n0x402000            v0: u32 = arg1\n", label="ok"),
          grade_raw_ssa_intact("C-like pseudocode\nreturn arg1;\n", label="bad"))

    # 12-13: Group 5
    check("seeded_switch_missing_case_or_has_goto",
          grade_switch_clean("switch (x) { case 10: return 1; case 11: return 2; default: return 9; }", case_keys=[10, 11], forbid_goto=True, label="ok"),
          grade_switch_clean("switch (x) { case 10: goto lbl; default: return 9; }", case_keys=[10, 11], forbid_goto=True, label="bad"))
    check("seeded_ifelse_chain_spurious_goto",
          grade_ifelse_clean("if (x == 1) return 11; else if (x == 2) return 22; else return 44;", require_else_if=True, forbid_goto=True, label="ok"),
          grade_ifelse_clean("if (x == 1) goto L1; else return 44;", require_else_if=True, forbid_goto=True, label="bad"))

    # 14-18: Group 6
    check("seeded_c_valid_prose_or_va_leak",
          grade_c99_structural(ok_c99, ok_sig, label="ok"),
          grade_c99_structural("C-like pseudocode\n0x402000  " + ok_c99, ok_sig, label="bad"))
    check("seeded_c_valid_missing_local_decl",
          grade_c99_structural(ok_c99, ok_sig, label="ok"),
          grade_c99_structural("uint32_t sub_1000(uint32_t arg1) { return value9; }", ok_sig, label="bad"))
    check("seeded_c_valid_missing_helper_def",
          grade_c99_structural("static uint32_t wrap_add32(uint32_t a, uint32_t b) { return a + b; }\nuint32_t sub_1000(uint32_t arg1) { return wrap_add32(arg1, 1u); }", ok_sig, label="ok"),
          grade_c99_structural("uint32_t sub_1000(uint32_t arg1) { return wrap_add32(arg1, 1u); }", ok_sig, label="bad"))
    check("seeded_c_valid_bad_signature",
          grade_c99_structural(ok_c99, ok_sig, label="ok"),
          grade_c99_structural(ok_c99, "fn(arg1) -> ???", label="bad"))
    check("seeded_c_valid_json_source_mismatch",
          grade_c_valid_json_ready(ok_json_ready, ok_c99, expected_root=0x1000, label="ok"),
          grade_c_valid_json_ready(ok_json_ready, "uint32_t other(void) { return 0; }", expected_root=0x1000, label="bad"))

    # 19-22: Group 7
    ok_cal = "uint32_t helper_fn(uint32_t a);\nuint32_t sub_1000(uint32_t arg1) { return helper_fn(arg1); }"
    check("seeded_c_valid_missing_callee_forward_decl",
          grade_callee_and_overlay(ok_cal, ok_sig, [{"name": "helper_fn", "va": 0x900}], expected_callee_va=0x900, label="ok"),
          grade_callee_and_overlay(ok_c99, ok_sig, [], expected_callee_va=0x900, label="bad"))
    check("seeded_c_valid_missing_phi_decl",
          grade_c99_structural("uint32_t sub_1000(uint32_t arg1) { uint32_t phi1 = 0u; if (arg1) phi1 = 1u; return phi1; }", ok_sig, label="ok"),
          grade_c99_structural("uint32_t sub_1000(uint32_t arg1) { if (arg1) phi1 = 1u; return phi1; }", ok_sig, label="bad"))
    check("seeded_c_valid_unsanitized_keyword_ident",
          grade_callee_and_overlay("uint32_t sub_1000(uint32_t register_ov) { return register_ov; }", "uint32_t sub_1000(uint32_t register_ov)", [], forbidden_raw_names=["register"], label="ok"),
          grade_callee_and_overlay("uint32_t sub_1000(uint32_t arg1) { uint32_t register = 1u; return register; }", ok_sig, [], forbidden_raw_names=["register"], label="bad"))
    check("seeded_c_valid_unsanitized_hyphen_ident",
          grade_callee_and_overlay("uint32_t bad_name(uint32_t a) { return a; }", "uint32_t bad_name(uint32_t a)", [], forbidden_raw_names=["bad-name"], label="ok"),
          grade_callee_and_overlay("uint32_t bad-name(uint32_t a) { return a; }", "uint32_t bad_name(uint32_t a)", [], forbidden_raw_names=["bad-name"], label="bad"))

    # 23-24: Group 8
    check("seeded_partial_plain_exits_zero_or_leaks_c99",
          grade_c_valid_partial(1, "Partial analysis: opaque cpuid", ok_json_partial, label="ok"),
          grade_c_valid_partial(0, "uint32_t sub_2000(void) { return 0; }", ok_json_partial, label="bad"))
    check("seeded_partial_json_not_null_source_or_rows",
          grade_c_valid_partial(1, "Partial", ok_json_partial, label="ok"),
          grade_c_valid_partial(1, "Partial", {**ok_json_partial, "source": "int f(){return 0;}", "rows": [{"depth": 0, "origins": [], "text": "x"}]}, label="bad"))

    # 25-27: Group 9
    check("seeded_dropped_span_va",
          grade_span_provenance({0x100, 0x104}, {0x100, 0x104}, {0x100, 0x104, 0x108}, label="ok"),
          grade_span_provenance({0x100}, {0x100, 0x104}, {0x100, 0x104, 0x108}, label="bad"))
    check("seeded_forged_span_va",
          grade_span_provenance({0x100, 0x104}, {0x100}, {0x100, 0x104}, label="ok"),
          grade_span_provenance({0x100, 0x999}, {0x100}, {0x100, 0x104}, label="bad"))
    check("seeded_nondeterministic_output",
          grade_determinism(ok_c99, ok_c99, label="ok"),
          grade_determinism(ok_c99, ok_c99 + "// diff\n", label="bad"))

    # 28-30: Group 10
    mcp_ok_ready = {"isError": False, "structuredContent": {"records": [{"kind": "c_valid", "text": "return arg1 + 1u;", "parents": ["insn:1000"]}]}}
    mcp_bad_ready = {"isError": False, "structuredContent": {"records": [{"kind": "c_valid", "text": "return arg1 + 1u;", "parents": []}]}}
    mcp_ok_partial = {"isError": True, "content": [{"type": "text", "text": "UNSUPPORTED"}]}
    mcp_bad_partial = {"isError": False, "structuredContent": {"records": [{"kind": "c_valid", "text": "return 0;"}]}}
    check("seeded_mcp_partial_not_unsupported",
          grade_mcp_c_valid_partial(mcp_ok_partial, label="ok"),
          grade_mcp_c_valid_partial(mcp_bad_partial, label="bad"))
    check("seeded_mcp_ready_missing_c_valid_parents",
          grade_mcp_c_valid_ready(mcp_ok_ready, ["return arg1 + 1u;"], {0x1000}, label="ok"),
          grade_mcp_c_valid_ready(mcp_bad_ready, ["return arg1 + 1u;"], {0x1000}, label="bad"))
    check("seeded_analysis_version_below_20",
          grade_c_valid_json_ready(ok_json_ready, None, expected_root=0x1000, label="ok"),
          grade_c_valid_json_ready({**ok_json_ready, "analysis_version": 19}, None, expected_root=0x1000, label="bad"))

    all_ok = True
    for name, caught, detail in detectors:
        if not caught:
            all_ok = False
        print(f"[self-test] {'PASS' if caught else 'FAIL'}  {name}  ({detail})")
    passed = sum(1 for _, c, _ in detectors if c)
    print(f"[self-test] {passed}/{len(detectors)} seeded fault detectors passed")
    return 0 if all_ok else 1


# ---------------------------------------------------------------------------
# Live evaluation helpers
# ---------------------------------------------------------------------------

def _query_c_valid_pair(cli: Path, path: Path, va: int) -> tuple[dict[str, Any], dict[str, Any] | None, str | None]:
    rp = run_cmd(cli, [str(path), "pseudocode", "--start", hex(va), "--c-valid"])
    rj = run_cmd(cli, [str(path), "pseudocode", "--start", hex(va), "--c-valid", "--json"])
    jdoc, jerr = _load_json(rj, f"c-valid --json {path.name}@{hex(va)}")
    return rp, jdoc, jerr


def eval_group1(cli: Path, fdir: Path, ref: dict[str, Any], cc: str | None, tmp: Path) -> dict[str, Any]:
    s = ref["groups"]["compound_and_short_circuit"]
    errors: list[str] = []
    cc_stats: dict[str, Any] = {}
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            rc_like = run_cmd(cli, [str(p), "pseudocode", "--start", hex(info["va"]), "--c-like"])
            if not rc_like["ok"]:
                errors.append(f"{name}: --c-like failed: {rc_like['stderr'].strip()[:160]}")
                continue
            if info.get("require_and_fold"):
                errors += grade_and_fold(rc_like["stdout"], label=name)
            if "forbid_fold_across_store_const" in info:
                errors += grade_and_no_fold_across_side_effect(
                    rc_like["stdout"], store_const=info["forbid_fold_across_store_const"], label=name
                )
            if cc and info.get("c_harness"):
                rp, jdoc, jerr = _query_c_valid_pair(cli, p, info["va"])
                if jerr or jdoc is None:
                    errors.append(f"{name}: {jerr}")
                else:
                    errors += grade_c_valid_json_ready(jdoc, rp["stdout"] if rp["ok"] else None, expected_root=info["va"], label=name, check_version=False)
                    if isinstance(jdoc.get("source"), str) and isinstance(jdoc.get("signature"), str):
                        ce, ci = compile_and_check_c99(cc, jdoc["source"], jdoc["signature"], info["c_harness"], info.get("vectors", []), tmp, name)
                        errors += ce
                        cc_stats[name] = ci
    return _summary(not errors, errors, compiler_check=Path(cc).name if cc else "skipped_no_cc", cc_details=cc_stats)


def eval_group2(cli: Path, fdir: Path, ref: dict[str, Any], cc: str | None, tmp: Path) -> dict[str, Any]:
    s = ref["groups"]["compound_or_and_nan_safety"]
    errors: list[str] = []
    cc_stats: dict[str, Any] = {}
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            rc_like = run_cmd(cli, [str(p), "pseudocode", "--start", hex(info["va"]), "--c-like"])
            if not rc_like["ok"]:
                errors.append(f"{name}: --c-like failed")
                continue
            if info.get("require_or_fold"):
                errors += grade_or_fold(rc_like["stdout"], label=name)
            if "nan_safety" in info:
                errors += grade_nan_safety(rc_like["stdout"], mode=info["nan_safety"], label=f"{name}:c-like")
            if cc and info.get("c_harness"):
                rp, jdoc, jerr = _query_c_valid_pair(cli, p, info["va"])
                if jerr or jdoc is None:
                    errors.append(f"{name}: {jerr}")
                else:
                    errors += grade_c_valid_json_ready(jdoc, rp["stdout"] if rp["ok"] else None, expected_root=info["va"], label=name, check_version=False)
                    if isinstance(jdoc.get("source"), str) and isinstance(jdoc.get("signature"), str):
                        if "nan_safety" in info:
                            errors += grade_nan_safety(jdoc["source"], mode=info["nan_safety"], label=f"{name}:c-valid")
                        ce, ci = compile_and_check_c99(cc, jdoc["source"], jdoc["signature"], info["c_harness"], info.get("vectors", []), tmp, name)
                        errors += ce
                        cc_stats[name] = ci
    return _summary(not errors, errors, compiler_check=Path(cc).name if cc else "skipped_no_cc", cc_details=cc_stats)


def eval_group3(cli: Path, fdir: Path, ref: dict[str, Any], cc: str | None, tmp: Path) -> dict[str, Any]:
    s = ref["groups"]["canonical_loop_structuring"]
    errors: list[str] = []
    cc_stats: dict[str, Any] = {}
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            rc_like = run_cmd(cli, [str(p), "pseudocode", "--start", hex(info["va"]), "--c-like"])
            if not rc_like["ok"]:
                errors.append(f"{name}: --c-like failed")
                continue
            errors += grade_loop_structure(
                rc_like["stdout"],
                expected_kind=info["expected_loop_kind"],
                forbid_while_true_break=info.get("forbid_while_true_break", True),
                label=name,
            )
            if cc and info.get("c_harness"):
                rp, jdoc, jerr = _query_c_valid_pair(cli, p, info["va"])
                if jerr or jdoc is None:
                    errors.append(f"{name}: {jerr}")
                else:
                    if isinstance(jdoc.get("source"), str) and isinstance(jdoc.get("signature"), str):
                        ce, ci = compile_and_check_c99(cc, jdoc["source"], jdoc["signature"], info["c_harness"], info.get("vectors", []), tmp, name)
                        errors += ce
                        cc_stats[name] = ci
    return _summary(not errors, errors, compiler_check=Path(cc).name if cc else "skipped_no_cc", cc_details=cc_stats)


def eval_group4(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["temp_copy_cast_simplification"]
    p = fdir / s["elf_file"]
    errors: list[str] = []
    metrics: dict[str, Any] = {}
    for name, info in s["elf_functions"].items():
        rc_like = run_cmd(cli, [str(p), "pseudocode", "--start", hex(info["va"]), "--c-like"])
        r_ssa = run_cmd(cli, [str(p), "pseudocode", "--start", hex(info["va"]), "--ssa"])
        if not rc_like["ok"]:
            errors.append(f"{name}: --c-like failed")
            continue
        metrics[name] = {
            "temp_decls": len(TEMP_DECL_RE.findall(rc_like["stdout"])),
            "casts": len(CAST_RE.findall(rc_like["stdout"])),
        }
        errors += grade_temp_and_cast_budget(
            rc_like["stdout"],
            max_temp_decls=info["max_temp_decls"],
            max_redundant_casts=info["max_redundant_casts"],
            label=name,
        )
        if not r_ssa["ok"]:
            errors.append(f"{name}: --ssa failed")
        else:
            errors += grade_raw_ssa_intact(r_ssa["stdout"], label=name)
    return _summary(not errors, errors, metrics)


def eval_group5(cli: Path, fdir: Path, ref: dict[str, Any], cc: str | None, tmp: Path) -> dict[str, Any]:
    s = ref["groups"]["clean_switch_and_ifelse"]
    errors: list[str] = []
    cc_stats: dict[str, Any] = {}
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            rc_like = run_cmd(cli, [str(p), "pseudocode", "--start", hex(info["va"]), "--c-like"])
            if not rc_like["ok"]:
                errors.append(f"{name}: --c-like failed")
                continue
            if "case_keys" in info:
                errors += grade_switch_clean(rc_like["stdout"], case_keys=info["case_keys"], forbid_goto=info.get("forbid_goto", True), label=name)
            else:
                errors += grade_ifelse_clean(rc_like["stdout"], require_else_if=info.get("require_else_if", True), forbid_goto=info.get("forbid_goto", True), label=name)
            if cc and info.get("c_harness"):
                rp, jdoc, jerr = _query_c_valid_pair(cli, p, info["va"])
                if jerr or jdoc is None:
                    errors.append(f"{name}: {jerr}")
                elif isinstance(jdoc.get("source"), str) and isinstance(jdoc.get("signature"), str):
                    ce, ci = compile_and_check_c99(cc, jdoc["source"], jdoc["signature"], info["c_harness"], info.get("vectors", []), tmp, name)
                    errors += ce
                    cc_stats[name] = ci
    return _summary(not errors, errors, compiler_check=Path(cc).name if cc else "skipped_no_cc", cc_details=cc_stats)


def eval_group6(cli: Path, fdir: Path, ref: dict[str, Any], cc: str | None, tmp: Path) -> dict[str, Any]:
    s = ref["groups"]["valid_c99_emission"]
    errors: list[str] = []
    cc_stats: dict[str, Any] = {}
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            rp, jdoc, jerr = _query_c_valid_pair(cli, p, info["va"])
            if not rp["ok"]:
                errors.append(f"{name}: plain --c-valid failed (rc={rp['rc']}): {rp['stderr'].strip()[:160]}")
            if jerr or jdoc is None:
                errors.append(f"{name}: {jerr}")
                continue
            errors += grade_c_valid_json_ready(jdoc, rp["stdout"] if rp["ok"] else None, expected_root=info["va"], label=name)
            if cc and isinstance(jdoc.get("source"), str) and isinstance(jdoc.get("signature"), str):
                ce, ci = compile_and_check_c99(cc, jdoc["source"], jdoc["signature"], info.get("c_harness", "compile_only"), info.get("vectors", []), tmp, name)
                errors += ce
                cc_stats[name] = ci
    return _summary(not errors, errors, compiler_check=Path(cc).name if cc else "skipped_no_cc", cc_details=cc_stats)


def eval_group7(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path) -> dict[str, Any]:
    s = ref["groups"]["callees_phis_and_overlay_sanitization"]
    elf_p = fdir / s["elf_file"]
    pe_p = fdir / s["pe_file"]
    errors: list[str] = []

    # Direct callee + caller
    caller_info = s["elf_functions"]["elf_caller_with_direct_callee"]
    rp_c, jdoc_c, jerr_c = _query_c_valid_pair(cli, elf_p, caller_info["va"])
    if jerr_c or jdoc_c is None:
        errors.append(f"elf_caller_with_direct_callee: {jerr_c}")
    else:
        errors += grade_c_valid_json_ready(jdoc_c, rp_c["stdout"] if rp_c["ok"] else None, expected_root=caller_info["va"], label="elf_caller_with_direct_callee")
        if isinstance(jdoc_c.get("source"), str) and isinstance(jdoc_c.get("signature"), str):
            errors += grade_callee_and_overlay(
                jdoc_c["source"], jdoc_c["signature"], jdoc_c.get("callees") or [],
                expected_callee_va=caller_info["callee_va"], label="elf_caller_with_direct_callee",
            )

    # Diamond mem2reg Phi (ELF64 + PE32+)
    for fname, name, info in [
        (s["elf_file"], "elf_diamond_mem2reg_phi", s["elf_functions"]["elf_diamond_mem2reg_phi"]),
        (s["pe_file"], "pe_diamond_mem2reg_phi", s["pe_functions"]["pe_diamond_mem2reg_phi"]),
    ]:
        rp_d, jdoc_d, jerr_d = _query_c_valid_pair(cli, fdir / fname, info["va"])
        if jerr_d or jdoc_d is None:
            errors.append(f"{name}: {jerr_d}")
        else:
            errors += grade_c_valid_json_ready(jdoc_d, rp_d["stdout"] if rp_d["ok"] else None, expected_root=info["va"], label=name)

    # AnalystOverlay sanitization via project journal
    proj = tmp / "g7_overlay.revium"
    r_imp = run_cmd(cli, [str(elf_p), "import", str(proj)])
    snap = parse_snapshot_id(r_imp["stdout"])
    if not r_imp["ok"] or not snap:
        errors.append("g7: project import failed")
        return _summary(False, errors)
    leaf_va = s["elf_functions"]["elf_leaf_helper"]["va"]
    r_e1 = run_cmd(cli, [str(proj), "edit", snap, "0", hex(leaf_va), "rename", "register"])
    rev = "1" if r_e1["ok"] else "0"
    r_e2 = run_cmd(cli, [str(proj), "edit", snap, rev, hex(caller_info["va"]), "rename", "bad-name"])
    if not r_e1["ok"] or not r_e2["ok"]:
        errors.append(f"g7: edit failed ({r_e1['stderr'].strip()[:80]} | {r_e2['stderr'].strip()[:80]})")
    rj_ov = run_cmd(cli, [str(proj), "inspect", "pseudocode", "--start", hex(caller_info["va"]), "--c-valid", "--json"])
    jov, jerr_ov = _load_json(rj_ov, "g7 overlay c-valid --json")
    if jerr_ov or jov is None:
        errors.append(f"g7_overlay: {jerr_ov}")
    elif isinstance(jov.get("source"), str) and isinstance(jov.get("signature"), str):
        errors += grade_callee_and_overlay(
            jov["source"], jov["signature"], jov.get("callees") or [],
            expected_callee_va=caller_info["callee_va"],
            forbidden_raw_names=["register", "bad-name"],
            label="g7_overlay",
        )
    # Verify journal kept original analyst decisions untouched
    r_show = run_cmd(cli, [str(proj), "show"])
    if r_show["ok"] and ("register" not in r_show["stdout"] or "bad-name" not in r_show["stdout"]):
        errors.append("g7_overlay: stored analyst journal mutated by C99 sanitization")
    return _summary(not errors, errors)


def eval_group8(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["c_valid_fail_closed_negatives"]
    errors: list[str] = []
    for key, fname in [("elf_functions", s["elf_file"]), ("pe_functions", s["pe_file"])]:
        p = fdir / fname
        for name, info in s[key].items():
            rp, jdoc, jerr = _query_c_valid_pair(cli, p, info["va"])
            if jerr:
                errors.append(f"{name}: {jerr}")
            errors += grade_c_valid_partial(rp["rc"], rp["stdout"], jdoc, label=name)

    # CLI flag conflict checks
    sample_p = fdir / s["elf_file"]
    sample_va = hex(next(iter(s["elf_functions"].values()))["va"])
    for flag_pair in [
        ["--ssa"],
        ["--c-like"],
        ["--partial"],
        ["--dependencies", sample_va],
    ]:
        rc = run_cmd(cli, [str(sample_p), "pseudocode", "--start", sample_va, "--c-valid", *flag_pair])
        if rc["ok"]:
            errors.append(f"g8: --c-valid MUST conflict with {' '.join(flag_pair)}")
    return _summary(not errors, errors)


def eval_group9(cli: Path, fdir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    s = ref["groups"]["span_provenance_and_determinism"]
    errors: list[str] = []
    for tgt in s["targets"]:
        p = fdir / tgt["file"]
        va = tgt["va"]
        name = tgt["name"]
        re_x = run_cmd(cli, [str(p), "explain", "--start", hex(va), "--json"])
        doc, err = _load_json(re_x, f"explain {name}")
        if err or doc is None:
            errors.append(err or name)
            continue
        allowed = line_vas(doc.get("graph", {}))
        required = modeled_cfg_vas(doc)

        rc1 = run_cmd(cli, [str(p), "pseudocode", "--start", hex(va), "--c-like"])
        rc2 = run_cmd(cli, [str(p), "pseudocode", "--start", hex(va), "--c-like"])
        if rc1["ok"] and rc2["ok"]:
            origins_c, _ = parse_clike_origins_and_rows(rc1["stdout"])
            errors += grade_span_provenance(origins_c, required, allowed, label=f"{name}:c-like")
            errors += grade_determinism(rc1["stdout"], rc2["stdout"], label=f"{name}:c-like")
        else:
            errors.append(f"{name}: --c-like failed")

        rs1 = run_cmd(cli, [str(p), "pseudocode", "--start", hex(va), "--ssa"])
        rs2 = run_cmd(cli, [str(p), "pseudocode", "--start", hex(va), "--ssa"])
        if rs1["ok"] and rs2["ok"]:
            errors += grade_determinism(rs1["stdout"], rs2["stdout"], label=f"{name}:ssa")

        rv1 = run_cmd(cli, [str(p), "pseudocode", "--start", hex(va), "--c-valid", "--json"])
        rv2 = run_cmd(cli, [str(p), "pseudocode", "--start", hex(va), "--c-valid", "--json"])
        jdoc, jerr = _load_json(rv1, f"c-valid {name}")
        if jerr or jdoc is None:
            errors.append(f"{name}: {jerr}")
        else:
            errors += grade_determinism(rv1["stdout"], rv2["stdout"], label=f"{name}:c-valid-json")
            origins_v: set[int] = set()
            for r in jdoc.get("rows") or []:
                if isinstance(r, dict):
                    for ov in r.get("origins") or []:
                        if isinstance(ov, int):
                            origins_v.add(ov)
            errors += grade_span_provenance(origins_v, required, allowed, label=f"{name}:c-valid")
    return _summary(not errors, errors)


def _mcp_exchange_c_valid(cli: Path, view_path: Path, grant: str, snap: str) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    resp: dict[str, Any] = {}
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
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "revium-r41810-scorer", "version": "1.0"}}})
        if "result" not in recv():
            return ["mcp: initialize failed"], resp
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "describe_view", "arguments": {}}})
        desc = recv().get("result", {}).get("structuredContent", {})
        view_id = desc.get("view")
        if desc.get("snapshot") != snap or not view_id:
            errors.append("mcp: describe_view snapshot/view mismatch")
        send({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "get_listing", "arguments": {"view": view_id, "snapshot": snap, "representation": "c_valid", "limit": 100}},
        })
        resp = recv().get("result", {})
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
    return errors, resp


def _prepare_c_valid(cli: Path, proj: Path, view_path: Path, va_hex: str) -> tuple[str | None, str | None]:
    r_prep = run_cmd(cli, [str(proj), "prepare", str(view_path), "--start", va_hex, "--c-valid"])
    if not r_prep["ok"]:
        return None, f"mcp: prepare --c-valid failed: {r_prep['stderr'].strip()[:200]}"
    r_prev = run_cmd(cli, [str(view_path), "preview"])
    m = re.search(r"SHA-256\s+([0-9a-f]{64})", r_prev["stdout"])
    if not r_prev["ok"] or not m:
        return None, "mcp: preview failed or missing SHA-256 grant"
    return m.group(1), None


def eval_group10(cli: Path, fdir: Path, ref: dict[str, Any], tmp: Path, *, allow_no_extensions: bool) -> dict[str, Any]:
    s = ref["groups"]["mcp_parity_and_version_gate"]
    elf_p = fdir / s["elf_file"]
    pe_p = fdir / s["pe_file"]
    errors: list[str] = []
    metrics: dict[str, Any] = {}

    proj = tmp / "g10_mcp.revium"
    r_imp = run_cmd(cli, [str(elf_p), "import", str(proj)])
    snap = parse_snapshot_id(r_imp["stdout"])
    if not r_imp["ok"] or not snap:
        return _summary(False, ["g10: import failed"])

    # Version gate via explain + SQLite + --c-valid --json
    r_ex = run_cmd(cli, [str(proj), "inspect", "explain", "--start", hex(s["ready_va"]), "--json"])
    doc_r, err_ex = _load_json(r_ex, "g10 explain")
    if err_ex:
        errors.append(err_ex)
    known_vas = line_vas(doc_r.get("graph", {})) if doc_r else None
    schema = inspect_sqlite_versions(proj)
    metrics["schema"] = schema
    if not schema["analysis_versions"] or min(schema["analysis_versions"]) < MIN_ANALYSIS_VERSION:
        errors.append(f"g10: analysis_versions={schema['analysis_versions']}, expected >= {MIN_ANALYSIS_VERSION}")

    rp_cv, jdoc_cv, jerr_cv = _query_c_valid_pair(cli, elf_p, s["ready_va"])
    if jerr_cv or jdoc_cv is None:
        errors.append(f"g10_ready: {jerr_cv}")
    else:
        errors += grade_c_valid_json_ready(jdoc_cv, rp_cv["stdout"] if rp_cv["ok"] else None, expected_root=s["ready_va"], label="g10_ready")

    # PE32+ version gate
    _, jdoc_pe, jerr_pe = _query_c_valid_pair(cli, pe_p, s["pe_ready_va"])
    if jerr_pe or jdoc_pe is None:
        errors.append(f"g10_pe_ready: {jerr_pe}")
    else:
        errors += grade_c_valid_json_ready(jdoc_pe, None, expected_root=s["pe_ready_va"], label="g10_pe_ready")

    r_help = run_cmd(cli, [str(elf_p), "--help"])
    has_ext = ("prepare" in r_help["stdout"]) and ("mcp" in r_help["stdout"])
    if not has_ext:
        if not allow_no_extensions:
            errors.append("mcp: binary built without --features extensions (pass --allow-no-extensions to skip)")
        return _summary(not errors, errors, metrics, mcp_mode="extensions_disabled")

    # Ready MCP c_valid parity
    v_ready = tmp / "g10_ready.json"
    grant_r, err_gr = _prepare_c_valid(cli, proj, v_ready, hex(s["ready_va"]))
    if err_gr or not grant_r:
        errors.append(err_gr or "g10_ready: missing grant")
    else:
        me_r, resp_r = _mcp_exchange_c_valid(cli, v_ready, grant_r, snap)
        errors += me_r
        cli_texts = [str(r.get("text", "")).strip() for r in (jdoc_cv.get("rows") or [])] if jdoc_cv else []
        errors += grade_mcp_c_valid_ready(resp_r, cli_texts, known_vas, label="g10_ready")

    # Partial MCP c_valid fails closed with UNSUPPORTED
    v_part = tmp / "g10_partial.json"
    grant_p, err_gp = _prepare_c_valid(cli, proj, v_part, hex(s["partial_va"]))
    if err_gp or not grant_p:
        errors.append(err_gp or "g10_partial: missing grant")
    else:
        me_p, resp_p = _mcp_exchange_c_valid(cli, v_part, grant_p, snap)
        errors += me_p
        errors += grade_mcp_c_valid_partial(resp_p, label="g10_partial")

    return _summary(not errors, errors, metrics, mcp_mode="live_stdio")


def ensure_fixtures(fixtures_dir: Path, ref_path: Path) -> dict[str, Any]:
    sentinel = fixtures_dir / "g1_compound_and.elf"
    if not ref_path.exists() or not sentinel.exists():
        fx = SCRIPT_DIR / "fixtures.py"
        cmd = [sys.executable, str(fx), "--out-dir", str(fixtures_dir)]
        if not ref_path.exists():
            cmd += ["--write-reference", "--reference", str(ref_path)]
        subprocess.run(cmd, check=True)
    return json.loads(ref_path.read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind scorer for R4.18.10.")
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
    cc = detect_cc()

    with tempfile.TemporaryDirectory(prefix="revium-r41810-") as tmp_str:
        tmp = Path(tmp_str)
        groups = {
            "compound_and_short_circuit": eval_group1(cli, args.fixtures_dir, ref, cc, tmp),
            "compound_or_and_nan_safety": eval_group2(cli, args.fixtures_dir, ref, cc, tmp),
            "canonical_loop_structuring": eval_group3(cli, args.fixtures_dir, ref, cc, tmp),
            "temp_copy_cast_simplification": eval_group4(cli, args.fixtures_dir, ref),
            "clean_switch_and_ifelse": eval_group5(cli, args.fixtures_dir, ref, cc, tmp),
            "valid_c99_emission": eval_group6(cli, args.fixtures_dir, ref, cc, tmp),
            "callees_phis_and_overlay_sanitization": eval_group7(cli, args.fixtures_dir, ref, tmp),
            "c_valid_fail_closed_negatives": eval_group8(cli, args.fixtures_dir, ref),
            "span_provenance_and_determinism": eval_group9(cli, args.fixtures_dir, ref),
            "mcp_parity_and_version_gate": eval_group10(cli, args.fixtures_dir, ref, tmp, allow_no_extensions=args.allow_no_extensions),
        }

    passed = sum(1 for g in groups.values() if g.get("passed"))
    total = len(groups)
    result = {
        "suite": "r4.18.10",
        "cli": str(args.cli),
        "platform": sys.platform,
        "compiler_check": Path(cc).name if cc else "skipped_no_cc",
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

    print(f"R4.18.10 score: {passed}/{total} groups passed (cc={result['compiler_check']})")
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
