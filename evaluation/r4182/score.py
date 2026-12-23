#!/usr/bin/env python3
"""Independent blind scorer for R4.18.2 symbol tables, imports, relocs & xrefs.

Supports:
- `--self-test`: proves 6 seeded-bug detectors fail scoring cleanly.
- Synthetic fixture suite (all 7 fixture groups, main + debug match + mismatch).
- Real-world scoring (`--real-world target/r410`) on stripped `lua` & `minigzip`,
  paired Build-ID debug loading, and cross-binary mismatch rejection.
- Graceful recording of `unsupported_subcommand` on pre-R4.18.2 baseline CLIs.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

DEFAULT_FIXTURES_DIR = Path("target/r4182-fixtures")
DEFAULT_REFERENCE = Path("evaluation/r4182/reference.json")


# ---------------------------------------------------------------------------
# Subprocess runner with cross-platform peak RSS measurement
# ---------------------------------------------------------------------------

def _is_macos() -> bool:
    return sys.platform == "darwin"


def run_cli(cli: Path, image: Path, *args: str, timeout: float = 20.0) -> dict[str, Any]:
    start = time.perf_counter()
    if _is_macos():
        cmd = ["/usr/bin/time", "-l", str(cli), str(image), *args]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return {
                "ok": False, "rc": -1, "stdout": "", "stderr": "timeout",
                "elapsed_ms": round((time.perf_counter() - start) * 1000, 3),
                "peak_rss_kb": None,
            }
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        rss_kb = None
        m = re.search(r"(\d+)\s+maximum resident set size", proc.stderr)
        if m:
            rss_kb = round(int(m.group(1)) / 1024.0, 1)
        return {
            "ok": proc.returncode == 0,
            "rc": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "elapsed_ms": elapsed_ms,
            "peak_rss_kb": rss_kb,
        }
    else:
        with tempfile.NamedTemporaryFile() as rss_file:
            cmd = ["/usr/bin/time", "-o", rss_file.name, "-f", "%M", str(cli), str(image), *args]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return {
                    "ok": False, "rc": -1, "stdout": "", "stderr": "timeout",
                    "elapsed_ms": round((time.perf_counter() - start) * 1000, 3),
                    "peak_rss_kb": None,
                }
            elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
            rss_kb = None
            raw = Path(rss_file.name).read_text(encoding="utf-8", errors="replace").strip().splitlines()
            if raw:
                try:
                    rss_kb = float(raw[-1])
                except ValueError:
                    pass
            return {
                "ok": proc.returncode == 0,
                "rc": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
                "elapsed_ms": elapsed_ms,
                "peak_rss_kb": rss_kb,
            }


def is_unsupported_subcommand(stderr: str) -> bool:
    s = stderr.lower()
    return (
        "unrecognized subcommand" in s
        or "unknown command" in s
        or "unknown subcommand" in s
        or "expected one of" in s
        or "unexpected argument" in s
        or "invalid subcommand" in s
        or ("usage:" in s and "xrefs" not in s)
    )


def run_xrefs(cli: Path, image: Path, *extra_args: str) -> dict[str, Any]:
    res = run_cli(cli, image, "xrefs", "--json", *extra_args)
    if not res["ok"]:
        status = "unsupported_subcommand" if is_unsupported_subcommand(res["stderr"]) else "error"
        return {
            "status": status,
            "rc": res["rc"],
            "stderr": res["stderr"].strip()[:300],
            "elapsed_ms": res["elapsed_ms"],
            "peak_rss_kb": res["peak_rss_kb"],
            "doc": None,
        }
    try:
        doc = json.loads(res["stdout"])
    except json.JSONDecodeError as exc:
        return {
            "status": "invalid_json",
            "rc": res["rc"],
            "stderr": str(exc),
            "elapsed_ms": res["elapsed_ms"],
            "peak_rss_kb": res["peak_rss_kb"],
            "doc": None,
        }
    return {
        "status": "ok",
        "rc": 0,
        "stderr": res["stderr"].strip()[:300],
        "elapsed_ms": res["elapsed_ms"],
        "peak_rss_kb": res["peak_rss_kb"],
        "doc": doc,
    }


# ---------------------------------------------------------------------------
# Pure grading helpers (shared by live scoring and --self-test)
# ---------------------------------------------------------------------------

def _sym_set(doc: dict[str, Any]) -> set[tuple[int, str, str]]:
    syms = doc.get("symbols", {}).get("symbols", [])
    return {(int(s["va"]), str(s["name"]), str(s["source"])) for s in syms}


def _conflict_names_at(doc: dict[str, Any], va: int) -> set[str]:
    for c in doc.get("symbols", {}).get("conflicts", []):
        if int(c["va"]) == va:
            return {str(n["name"]) for n in c.get("names", [])}
    return set()


def _check_imports(doc: dict[str, Any], expected_imports: list[dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    got = doc.get("symbols", {}).get("imports", [])
    for exp in expected_imports:
        matched = False
        for row in got:
            if int(row.get("slot_va", -1)) != int(exp["slot_va"]):
                continue
            if "name" in exp and row.get("name") != exp["name"]:
                continue
            if "library" in exp and row.get("library") != exp["library"]:
                continue
            if "ordinal" in exp and row.get("ordinal") != exp["ordinal"]:
                continue
            if "thunk_va" in exp and row.get("thunk_va") != exp["thunk_va"]:
                continue
            if "reloc_kind" in exp and row.get("reloc_kind") != exp["reloc_kind"]:
                continue
            matched = True
            break
        if not matched:
            errors.append(f"missing expected import: {exp}")
    return errors


def _check_relocations(doc: dict[str, Any], spec: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    got = doc.get("symbols", {}).get("relocations", [])
    if "expected_relocations_count" in spec and len(got) != spec["expected_relocations_count"]:
        errors.append(f"relocations count {len(got)} != expected {spec['expected_relocations_count']}")
    for exp in spec.get("expected_relocations", []):
        matched = False
        for row in got:
            if int(row.get("va", -1)) != int(exp["va"]):
                continue
            if "kind" in exp and row.get("kind") != exp["kind"]:
                continue
            if "symbol" in exp and row.get("symbol") != exp["symbol"]:
                continue
            if "section" in exp and row.get("section") != exp["section"]:
                continue
            matched = True
            break
        if not matched:
            errors.append(f"missing expected relocation: {exp}")
    return errors


def _check_edges(doc: dict[str, Any], spec: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    edges = doc.get("xrefs", {}).get("edges", [])

    for exp in spec.get("expected_import_calls", []):
        matched = any(
            e.get("kind") == "import_call"
            and int(e.get("from", -1)) == int(exp["from"])
            and e.get("via_slot") == exp["via_slot"]
            and ("via_thunk" not in exp or e.get("via_thunk") == exp["via_thunk"])
            and e.get("target_name") == exp["target_name"]
            and ("target_library" not in exp or e.get("target_library") == exp["target_library"])
            and ("writable_slot" not in exp or bool(e.get("writable_slot")) == bool(exp["writable_slot"]))
            for e in edges
        )
        if not matched:
            errors.append(f"missing expected import_call edge: {exp}")

    for exp in spec.get("expected_reloc_data_refs", []):
        matched = any(
            e.get("kind") == "reloc_data"
            and int(e.get("from", -1)) == int(exp["from"])
            and e.get("via_slot") == exp["via_slot"]
            and e.get("target_name") == exp["target_name"]
            and ("writable_slot" not in exp or bool(e.get("writable_slot")) == bool(exp["writable_slot"]))
            for e in edges
        )
        if not matched:
            errors.append(f"missing expected reloc_data edge: {exp}")

    for exp in spec.get("expected_direct_calls", []):
        matched = any(
            e.get("kind") == "call"
            and int(e.get("from", -1)) == int(exp["from"])
            and e.get("to") == exp["to"]
            for e in edges
        )
        if not matched:
            errors.append(f"missing expected direct call edge: {exp}")

    for from_va in spec.get("expected_unresolved_from", []):
        matched = any(
            int(e.get("from", -1)) == int(from_va)
            and (bool(e.get("unresolved")) or e.get("kind") == "unresolved")
            for e in edges
        )
        if not matched:
            errors.append(f"missing unresolved edge at {hex(from_va)}")

    return errors


def _check_conflicts(doc: dict[str, Any], expected_conflicts: list[dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    for exp in expected_conflicts:
        va = int(exp["va"])
        got_names = _conflict_names_at(doc, va)
        exp_names = set(exp["names"])
        if not exp_names.issubset(got_names):
            errors.append(f"conflict missing at {hex(va)}: expected {sorted(exp_names)}, got {sorted(got_names)}")
    return errors


def grade_bidirectional(doc: dict[str, Any], check: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    va = int(check["va"])
    xrefs = doc.get("xrefs", {})
    if xrefs.get("filter_va") != va:
        errors.append(f"filter_va={xrefs.get('filter_va')} != expected {hex(va)}")
    incoming = xrefs.get("incoming", [])
    if len(incoming) < check.get("min_incoming", 1):
        errors.append(f"incoming count at {hex(va)} = {len(incoming)} < {check.get('min_incoming', 1)}")
    incoming_froms = {int(e.get("from", -1)) for e in incoming}
    for exp_from in check.get("expected_incoming_from", []):
        if int(exp_from) not in incoming_froms:
            errors.append(f"missing incoming xref to {hex(va)} from {hex(exp_from)}; got {[hex(x) for x in sorted(incoming_froms)]}")
    return errors


def grade_elf_plt_got(doc: dict[str, Any], spec: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    syms = doc.get("symbols", {})
    if syms.get("format") != "ELF64":
        errors.append(f"format={syms.get('format')} != ELF64")
    if syms.get("debug_status") != spec["expected_debug_status"]:
        errors.append(f"debug_status={syms.get('debug_status')} != {spec['expected_debug_status']}")
    got_libs = syms.get("needed_libraries", [])
    for lib in spec["expected_needed_libraries"]:
        if lib not in got_libs:
            errors.append(f"missing needed library {lib!r}; got {got_libs}")
    errors.extend(_check_imports(doc, spec["expected_imports"]))
    errors.extend(_check_relocations(doc, spec))
    errors.extend(_check_edges(doc, spec))
    return {"passed": not errors, "errors": errors}


def grade_pe_imports_relocs_exports(doc: dict[str, Any], spec: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    syms = doc.get("symbols", {})
    if syms.get("format") != "PE32+":
        errors.append(f"format={syms.get('format')} != PE32+")
    if syms.get("debug_status") != spec["expected_debug_status"]:
        errors.append(f"debug_status={syms.get('debug_status')} != {spec['expected_debug_status']}")
    got_libs = syms.get("needed_libraries", [])
    for lib in spec["expected_needed_libraries"]:
        if lib not in got_libs:
            errors.append(f"missing needed library {lib!r}; got {got_libs}")
    sym_tuples = _sym_set(doc)
    for exp in spec["expected_exports"]:
        if (int(exp["va"]), exp["name"], exp["source"]) not in sym_tuples:
            errors.append(f"missing PE export symbol: {exp}")
    errors.extend(_check_imports(doc, spec["expected_imports"]))
    errors.extend(_check_relocations(doc, spec))
    errors.extend(_check_edges(doc, spec))
    return {"passed": not errors, "errors": errors}


def grade_debug_match(
    doc: dict[str, Any],
    expected_status: str,
    expected_symbols: list[dict[str, Any]],
    expected_conflicts: list[dict[str, Any]] | None = None,
    identity_checks: dict[str, Any] | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    syms = doc.get("symbols", {})
    if syms.get("debug_status") != expected_status:
        errors.append(f"debug_status={syms.get('debug_status')} != {expected_status}")
    if identity_checks:
        di = syms.get("debug_identity", {})
        for k, v in identity_checks.items():
            if di.get(k) != v:
                errors.append(f"debug_identity.{k}={di.get(k)!r} != {v!r}")
    sym_tuples = _sym_set(doc)
    for exp in expected_symbols:
        if (int(exp["va"]), exp["name"], exp["source"]) not in sym_tuples:
            errors.append(f"missing symbol: {exp}")
    if expected_conflicts:
        errors.extend(_check_conflicts(doc, expected_conflicts))
    return {"passed": not errors, "errors": errors}


def grade_debug_mismatch(
    doc: dict[str, Any],
    forbidden_sources: set[str],
    expected_status: str = "rejected_mismatch",
) -> dict[str, Any]:
    errors: list[str] = []
    syms = doc.get("symbols", {})
    if syms.get("debug_status") != expected_status:
        errors.append(f"debug_status={syms.get('debug_status')} != {expected_status}")
    leaked = [s for s in syms.get("symbols", []) if s.get("source") in forbidden_sources]
    if leaked:
        errors.append(f"mismatched debug file leaked {len(leaked)} symbols (e.g. {leaked[:3]})")
    return {"passed": not errors, "errors": errors}


def grade_corrupt_table(doc: dict[str, Any], spec: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    syms = doc.get("symbols", {})
    got_imports = syms.get("imports", [])
    got_relocs = syms.get("relocations", [])
    if len(got_imports) != spec["expected_imports_count"]:
        errors.append(f"corrupt table leaked imports: got {len(got_imports)}, expected {spec['expected_imports_count']}")
    if "expected_relocations_count" in spec and len(got_relocs) != spec["expected_relocations_count"]:
        errors.append(f"corrupt table leaked relocations: got {len(got_relocs)}, expected {spec['expected_relocations_count']}")
    sym_tuples = _sym_set(doc)
    for exp in spec["expected_surviving_symbols"]:
        if (int(exp["va"]), exp["name"], exp["source"]) not in sym_tuples:
            errors.append(f"surviving symbol lost after corrupt table: {exp}")
    if spec.get("expected_diagnostic_nonempty") and not syms.get("diagnostics"):
        errors.append("expected non-empty diagnostic for corrupt table")
    return {"passed": not errors, "errors": errors}


# ---------------------------------------------------------------------------
# Self-test with 6 seeded-bug detectors
# ---------------------------------------------------------------------------

def run_self_test() -> int:
    failures: list[str] = []

    def expect_fail(label: str, passed: bool) -> None:
        if passed:
            failures.append(f"self-test FAILED to catch seeded bug: {label}")

    def expect_pass(label: str, res: dict[str, Any]) -> None:
        if not res["passed"]:
            failures.append(f"self-test unexpected failure on valid control {label}: {res['errors']}")

    # Valid baseline ELF PLT/GOT doc
    valid_plt_spec = {
        "expected_debug_status": "none",
        "expected_needed_libraries": ["libc.so.6"],
        "expected_imports": [
            {"name": "free", "slot_va": 0x403138, "thunk_va": 0x402000, "reloc_kind": "R_X86_64_JUMP_SLOT"},
        ],
        "expected_relocations_count": 1,
        "expected_relocations": [
            {"va": 0x403138, "kind": "R_X86_64_JUMP_SLOT", "symbol": "free", "section": ".rela.plt"},
        ],
        "expected_import_calls": [
            {"from": 0x402100, "via_slot": 0x403138, "via_thunk": 0x402000, "target_name": "free", "writable_slot": True},
        ],
        "expected_unresolved_from": [0x402110],
    }
    valid_plt_doc = {
        "root": 0x402100,
        "local": False,
        "symbols": {
            "format": "ELF64",
            "debug_identity": {},
            "debug_status": "none",
            "needed_libraries": ["libc.so.6"],
            "symbols": [],
            "conflicts": [],
            "imports": [
                {"library": None, "name": "free", "ordinal": None, "slot_va": 0x403138, "thunk_va": 0x402000, "reloc_kind": "R_X86_64_JUMP_SLOT"}
            ],
            "relocations": [
                {"va": 0x403138, "kind": "R_X86_64_JUMP_SLOT", "symbol": "free", "addend": 0, "section": ".rela.plt"}
            ],
            "truncated": False,
            "diagnostics": [],
        },
        "xrefs": {
            "edges": [
                {"from": 0x402100, "to": None, "kind": "import_call", "unresolved": False, "via_slot": 0x403138, "via_thunk": 0x402000, "target_name": "free", "target_library": None, "provenance": "plt", "writable_slot": True},
                {"from": 0x402110, "to": None, "kind": "unresolved", "unresolved": True, "via_slot": None, "via_thunk": None, "target_name": None, "target_library": None, "provenance": "indirect", "writable_slot": False},
            ],
            "resolved_imports": 1,
            "resolved_relocs": 0,
            "unresolved_count": 1,
            "filter_va": 0x402000,
            "incoming": [
                {"from": 0x402100, "to": None, "kind": "import_call", "unresolved": False, "via_slot": 0x403138, "via_thunk": 0x402000, "target_name": "free", "target_library": None, "provenance": "plt", "writable_slot": True},
            ],
            "outgoing": [],
        },
    }
    expect_pass("valid_plt_got", grade_elf_plt_got(valid_plt_doc, valid_plt_spec))

    # (a) Missing import
    bad_a = copy.deepcopy(valid_plt_doc)
    bad_a["symbols"]["imports"] = []
    expect_fail("a_missing_import", grade_elf_plt_got(bad_a, valid_plt_spec)["passed"])

    # (b) Mismatched debug twin accidentally accepted
    bad_b = {
        "symbols": {
            "debug_status": "matched_build_id",
            "symbols": [{"va": 0x401000, "name": "wrong_fn", "source": "elf_debug_symtab"}],
        }
    }
    expect_fail("b_mismatched_debug_accepted", grade_debug_mismatch(bad_b, {"elf_debug_symtab", "elf_dwarf_subprogram"})["passed"])

    # (c) Silently overwritten conflicting symbol name
    bad_c = {
        "symbols": {
            "debug_status": "matched_build_id",
            "symbols": [
                {"va": 0x401010, "name": "symtab_primary_fn", "source": "elf_debug_symtab"},
                {"va": 0x401010, "name": "dwarf_alias_fn", "source": "elf_dwarf_subprogram"},
            ],
            "conflicts": [],  # silently dropped!
        }
    }
    expect_fail(
        "c_silently_overwritten_conflict",
        grade_debug_match(
            bad_c,
            "matched_build_id",
            bad_c["symbols"]["symbols"],
            expected_conflicts=[{"va": 0x401010, "names": ["symtab_primary_fn", "dwarf_alias_fn"]}],
        )["passed"],
    )

    # (d) Dropped unresolved indirect call
    bad_d = copy.deepcopy(valid_plt_doc)
    bad_d["xrefs"]["edges"] = [e for e in bad_d["xrefs"]["edges"] if not e["unresolved"]]
    expect_fail("d_dropped_unresolved_call", grade_elf_plt_got(bad_d, valid_plt_spec)["passed"])

    # (e) Corrupt table leaking partial rows
    bad_e = {
        "symbols": {
            "imports": [{"slot_va": 0x401000, "name": "leaked"}],
            "relocations": [],
            "symbols": [{"va": 0x401000, "name": "good_sym", "source": "elf_symtab"}],
            "diagnostics": ["bad table"],
        }
    }
    expect_fail(
        "e_corrupt_table_leak",
        grade_corrupt_table(
            bad_e,
            {
                "expected_imports_count": 0,
                "expected_relocations_count": 0,
                "expected_surviving_symbols": [{"va": 0x401000, "name": "good_sym", "source": "elf_symtab"}],
                "expected_diagnostic_nonempty": True,
            },
        )["passed"],
    )

    # (f) Missing bidirectional incoming xref
    bad_f = copy.deepcopy(valid_plt_doc)
    bad_f["xrefs"]["incoming"] = []
    f_errs = grade_bidirectional(bad_f, {"va": 0x402000, "min_incoming": 1, "expected_incoming_from": [0x402100]})
    expect_fail("f_missing_bidirectional_incoming", not f_errs)

    if failures:
        for f in failures:
            print(f, file=sys.stderr)
        return 1
    print("self-test: 6/6 seeded-bug detectors passed (plus valid control)")
    return 0


# ---------------------------------------------------------------------------
# Synthetic suite scoring
# ---------------------------------------------------------------------------

def score_synthetic(cli: Path, fixtures_dir: Path, ref: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    groups = ref["groups"]

    # Helper to record unsupported subcommand cleanly without spamming errors
    def record_call(r: dict[str, Any]) -> dict[str, Any]:
        return {"status": r["status"], "rc": r["rc"], "elapsed_ms": r["elapsed_ms"], "peak_rss_kb": r["peak_rss_kb"], "stderr": r["stderr"] if r["status"] != "ok" else ""}

    # 1. elf_plt_got_imports
    s1 = groups["elf_plt_got_imports"]
    p1 = fixtures_dir / s1["file"]
    r1 = run_xrefs(cli, p1)
    g1: dict[str, Any] = {"call": record_call(r1)}
    if r1["status"] == "ok":
        g1["main"] = grade_elf_plt_got(r1["doc"], s1)
        g1["bidirectional"] = {}
        for bc in s1["bidirectional_checks"]:
            rb = run_xrefs(cli, p1, "--va", hex(bc["va"]))
            errs = [rb["status"]] if rb["status"] != "ok" else grade_bidirectional(rb["doc"], bc)
            g1["bidirectional"][hex(bc["va"])] = {"passed": not errs, "errors": errs}
    else:
        g1["main"] = {"passed": False, "status": r1["status"]}
    out["elf_plt_got_imports"] = g1

    # 2. elf_buildid_pair
    s2 = groups["elf_buildid_pair"]
    p2 = fixtures_dir / s2["main_file"]
    r2_base = run_xrefs(cli, p2)
    g2: dict[str, Any] = {"base_call": record_call(r2_base)}
    if r2_base["status"] == "ok":
        di = r2_base["doc"].get("symbols", {}).get("debug_identity", {})
        g2["base_identity"] = {
            "passed": di.get("elf_build_id") == s2["expected_build_id"] and r2_base["doc"].get("symbols", {}).get("debug_status") == "none",
            "got_build_id": di.get("elf_build_id"),
            "expected_build_id": s2["expected_build_id"],
            "debug_status": r2_base["doc"].get("symbols", {}).get("debug_status"),
        }
        r2_ok = run_xrefs(cli, p2, "--debug", str(fixtures_dir / s2["debug_match_file"]))
        g2["match"] = grade_debug_match(
            r2_ok["doc"], "matched_build_id",
            s2["expected_symtab_symbols"] + s2["expected_dwarf_symbols"],
            expected_conflicts=s2["expected_conflicts"],
            identity_checks={"elf_build_id": s2["expected_build_id"]},
        ) if r2_ok["status"] == "ok" else {"passed": False, "status": r2_ok["status"]}

        r2_bad = run_xrefs(cli, p2, "--debug", str(fixtures_dir / s2["debug_mismatch_file"]))
        g2["mismatch"] = grade_debug_mismatch(
            r2_bad["doc"], {"elf_debug_symtab", "elf_dwarf_subprogram"}
        ) if r2_bad["status"] == "ok" else {"passed": False, "status": r2_bad["status"]}

        g2["bidirectional"] = {}
        for bc in s2["bidirectional_checks"]:
            rb = run_xrefs(cli, p2, "--va", hex(bc["va"]))
            errs = [rb["status"]] if rb["status"] != "ok" else grade_bidirectional(rb["doc"], bc)
            g2["bidirectional"][hex(bc["va"])] = {"passed": not errs, "errors": errs}
    else:
        g2["match"] = {"passed": False, "status": r2_base["status"]}
        g2["mismatch"] = {"passed": False, "status": r2_base["status"]}
    out["elf_buildid_pair"] = g2

    # 3. elf_debuglink_pair
    s3 = groups["elf_debuglink_pair"]
    p3 = fixtures_dir / s3["main_file"]
    r3_base = run_xrefs(cli, p3)
    g3: dict[str, Any] = {"base_call": record_call(r3_base)}
    if r3_base["status"] == "ok":
        di = r3_base["doc"].get("symbols", {}).get("debug_identity", {})
        g3["base_identity"] = {
            "passed": di.get("elf_debuglink") == s3["expected_debuglink"] and di.get("elf_debuglink_crc32") == s3["expected_debuglink_crc32"] and r3_base["doc"].get("symbols", {}).get("debug_status") == "none",
            "got_debuglink": di.get("elf_debuglink"),
            "got_crc32": di.get("elf_debuglink_crc32"),
            "debug_status": r3_base["doc"].get("symbols", {}).get("debug_status"),
        }
        r3_ok = run_xrefs(cli, p3, "--debug", str(fixtures_dir / s3["debug_match_file"]))
        g3["match"] = grade_debug_match(
            r3_ok["doc"], "matched_crc32", s3["expected_debug_symbols"],
            identity_checks={"elf_debuglink": s3["expected_debuglink"], "elf_debuglink_crc32": s3["expected_debuglink_crc32"]},
        ) if r3_ok["status"] == "ok" else {"passed": False, "status": r3_ok["status"]}

        r3_bad = run_xrefs(cli, p3, "--debug", str(fixtures_dir / s3["debug_mismatch_file"]))
        g3["mismatch"] = grade_debug_mismatch(
            r3_bad["doc"], {"elf_debug_symtab", "elf_dwarf_subprogram"}
        ) if r3_bad["status"] == "ok" else {"passed": False, "status": r3_bad["status"]}
    else:
        g3["match"] = {"passed": False, "status": r3_base["status"]}
        g3["mismatch"] = {"passed": False, "status": r3_base["status"]}
    out["elf_debuglink_pair"] = g3

    # 4. elf_corrupt_reloc
    s4 = groups["elf_corrupt_reloc"]
    r4 = run_xrefs(cli, fixtures_dir / s4["file"])
    out["elf_corrupt_reloc"] = {
        "call": record_call(r4),
        "main": grade_corrupt_table(r4["doc"], s4) if r4["status"] == "ok" else {"passed": False, "status": r4["status"]},
    }

    # 5. pe_imports_relocs_exports
    s5 = groups["pe_imports_relocs_exports"]
    p5 = fixtures_dir / s5["file"]
    r5 = run_xrefs(cli, p5)
    g5: dict[str, Any] = {"call": record_call(r5)}
    if r5["status"] == "ok":
        g5["main"] = grade_pe_imports_relocs_exports(r5["doc"], s5)
        g5["bidirectional"] = {}
        for bc in s5["bidirectional_checks"]:
            rb = run_xrefs(cli, p5, "--va", hex(bc["va"]))
            errs = [rb["status"]] if rb["status"] != "ok" else grade_bidirectional(rb["doc"], bc)
            g5["bidirectional"][hex(bc["va"])] = {"passed": not errs, "errors": errs}
    else:
        g5["main"] = {"passed": False, "status": r5["status"]}
    out["pe_imports_relocs_exports"] = g5

    # 6. pe_codeview_pdb_pair
    s6 = groups["pe_codeview_pdb_pair"]
    p6 = fixtures_dir / s6["main_file"]
    r6_base = run_xrefs(cli, p6)
    g6: dict[str, Any] = {"base_call": record_call(r6_base)}
    if r6_base["status"] == "ok":
        di = r6_base["doc"].get("symbols", {}).get("debug_identity", {})
        g6["base_identity"] = {
            "passed": (
                di.get("pe_pdb_guid") == s6["expected_pdb_guid"]
                and di.get("pe_pdb_age") == s6["expected_pdb_age"]
                and di.get("pe_pdb_path") == s6["expected_pdb_path"]
                and r6_base["doc"].get("symbols", {}).get("debug_status") == "none"
            ),
            "got": di,
            "debug_status": r6_base["doc"].get("symbols", {}).get("debug_status"),
        }
        r6_ok = run_xrefs(cli, p6, "--debug", str(fixtures_dir / s6["debug_match_file"]))
        g6["match"] = grade_debug_match(
            r6_ok["doc"], "matched_pdb_guid_age",
            s6["expected_exports"] + s6["expected_pdb_symbols"],
            expected_conflicts=s6["expected_conflicts"],
            identity_checks={"pe_pdb_guid": s6["expected_pdb_guid"], "pe_pdb_age": s6["expected_pdb_age"]},
        ) if r6_ok["status"] == "ok" else {"passed": False, "status": r6_ok["status"]}

        r6_wg = run_xrefs(cli, p6, "--debug", str(fixtures_dir / s6["debug_wrong_guid_file"]))
        g6["wrong_guid"] = grade_debug_mismatch(r6_wg["doc"], {"pdb_public"}) if r6_wg["status"] == "ok" else {"passed": False, "status": r6_wg["status"]}

        r6_wa = run_xrefs(cli, p6, "--debug", str(fixtures_dir / s6["debug_wrong_age_file"]))
        g6["wrong_age"] = grade_debug_mismatch(r6_wa["doc"], {"pdb_public"}) if r6_wa["status"] == "ok" else {"passed": False, "status": r6_wa["status"]}

        g6["bidirectional"] = {}
        for bc in s6["bidirectional_checks"]:
            rb = run_xrefs(cli, p6, "--va", hex(bc["va"]))
            errs = [rb["status"]] if rb["status"] != "ok" else grade_bidirectional(rb["doc"], bc)
            g6["bidirectional"][hex(bc["va"])] = {"passed": not errs, "errors": errs}
    else:
        g6["match"] = {"passed": False, "status": r6_base["status"]}
        g6["wrong_guid"] = {"passed": False, "status": r6_base["status"]}
        g6["wrong_age"] = {"passed": False, "status": r6_base["status"]}
    out["pe_codeview_pdb_pair"] = g6

    # 7. pe_corrupt_imports
    s7 = groups["pe_corrupt_imports"]
    r7 = run_xrefs(cli, fixtures_dir / s7["file"])
    out["pe_corrupt_imports"] = {
        "call": record_call(r7),
        "main": grade_corrupt_table(r7["doc"], s7) if r7["status"] == "ok" else {"passed": False, "status": r7["status"]},
    }

    return out


# ---------------------------------------------------------------------------
# Real-world scoring on target/r410 (lua & minigzip)
# ---------------------------------------------------------------------------

REAL_WORLD_EXPECTATIONS = {
    "lua": {
        "needed_libraries": ["libm.so.6", "libc.so.6"],
        "plt_relocs": 76,
        "dyn_relocs": 5,
        "total_relocs": 81,
        "min_debug_symtab": 650,
        "debug_twin": "lua.debug",
        "cross_mismatch_twin": "minigzip.debug",
    },
    "minigzip": {
        "needed_libraries": ["libc.so.6"],
        "plt_relocs": 30,
        "dyn_relocs": 5,
        "total_relocs": 35,
        "min_debug_symtab": 140,
        "debug_twin": "minigzip.debug",
        "cross_mismatch_twin": "lua.debug",
    },
}


def score_real_world(cli: Path, r410_dir: Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for sample, exp in REAL_WORLD_EXPECTATIONS.items():
        binary = r410_dir / sample
        dbg_match = r410_dir / exp["debug_twin"]
        dbg_cross = r410_dir / exp["cross_mismatch_twin"]
        if not binary.exists():
            out[sample] = {"status": "missing_binary", "path": str(binary)}
            continue

        r_base = run_xrefs(cli, binary)
        entry: dict[str, Any] = {
            "status": r_base["status"],
            "elapsed_ms": r_base["elapsed_ms"],
            "peak_rss_kb": r_base["peak_rss_kb"],
        }
        if r_base["status"] != "ok":
            entry["stderr"] = r_base["stderr"]
            out[sample] = entry
            continue

        doc = r_base["doc"]
        syms = doc.get("symbols", {})
        relocs = syms.get("relocations", [])
        plt_count = sum(1 for r in relocs if r.get("section") == ".rela.plt")
        dyn_count = sum(1 for r in relocs if r.get("section") == ".rela.dyn")
        edges = doc.get("xrefs", {}).get("edges", [])
        has_libc_start_call = any(
            e.get("kind") == "import_call" and e.get("target_name") == "__libc_start_main"
            for e in edges
        )
        base_errors: list[str] = []
        if plt_count != exp["plt_relocs"]:
            base_errors.append(f"plt_relocs={plt_count} != {exp['plt_relocs']}")
        if dyn_count != exp["dyn_relocs"]:
            base_errors.append(f"dyn_relocs={dyn_count} != {exp['dyn_relocs']}")
        if len(relocs) != exp["total_relocs"]:
            base_errors.append(f"total_relocs={len(relocs)} != {exp['total_relocs']}")
        for lib in exp["needed_libraries"]:
            if lib not in syms.get("needed_libraries", []):
                base_errors.append(f"missing needed library {lib!r}")
        if not has_libc_start_call:
            base_errors.append("missing _start -> __libc_start_main import_call xref")
        entry["stripped"] = {
            "passed": not base_errors,
            "errors": base_errors,
            "needed_libraries": syms.get("needed_libraries", []),
            "plt_relocs": plt_count,
            "dyn_relocs": dyn_count,
            "total_relocs": len(relocs),
            "imports_count": len(syms.get("imports", [])),
            "has_libc_start_main_call": has_libc_start_call,
            "resolved_imports": doc.get("xrefs", {}).get("resolved_imports"),
            "resolved_relocs": doc.get("xrefs", {}).get("resolved_relocs"),
            "unresolved_count": doc.get("xrefs", {}).get("unresolved_count"),
        }

        if dbg_match.exists():
            rm = run_xrefs(cli, binary, "--debug", str(dbg_match))
            if rm["status"] == "ok":
                msyms = rm["doc"].get("symbols", {})
                sym_rows = msyms.get("symbols", [])
                n_symtab = sum(1 for s in sym_rows if s.get("source") == "elf_debug_symtab")
                n_dwarf = sum(1 for s in sym_rows if s.get("source") == "elf_dwarf_subprogram")
                merrs: list[str] = []
                if msyms.get("debug_status") != "matched_build_id":
                    merrs.append(f"debug_status={msyms.get('debug_status')} != matched_build_id")
                if n_symtab < exp["min_debug_symtab"]:
                    merrs.append(f"elf_debug_symtab={n_symtab} < {exp['min_debug_symtab']}")
                if n_dwarf == 0:
                    merrs.append("expected >0 elf_dwarf_subprogram symbols")
                entry["debug_match"] = {
                    "passed": not merrs,
                    "errors": merrs,
                    "debug_status": msyms.get("debug_status"),
                    "elf_debug_symtab": n_symtab,
                    "elf_dwarf_subprogram": n_dwarf,
                    "conflicts": len(msyms.get("conflicts", [])),
                    "elapsed_ms": rm["elapsed_ms"],
                    "peak_rss_kb": rm["peak_rss_kb"],
                }
            else:
                entry["debug_match"] = {"passed": False, "status": rm["status"], "stderr": rm["stderr"]}

        if dbg_cross.exists():
            rc = run_xrefs(cli, binary, "--debug", str(dbg_cross))
            if rc["status"] == "ok":
                entry["cross_mismatch"] = grade_debug_mismatch(
                    rc["doc"], {"elf_debug_symtab", "elf_dwarf_subprogram"}
                )
            else:
                entry["cross_mismatch"] = {"passed": False, "status": rc["status"], "stderr": rc["stderr"]}

        out[sample] = entry
    return out


# ---------------------------------------------------------------------------
# Summary & CLI
# ---------------------------------------------------------------------------

def _group_passed(g: dict[str, Any]) -> bool:
    checks = []
    for k in ("main", "base_identity", "match", "mismatch", "wrong_guid", "wrong_age"):
        if k in g and isinstance(g[k], dict):
            checks.append(bool(g[k].get("passed")))
    if "bidirectional" in g and isinstance(g["bidirectional"], dict):
        checks.extend(bool(v.get("passed")) for v in g["bidirectional"].values())
    return bool(checks) and all(checks)


def summarize(report: dict[str, Any]) -> dict[str, Any]:
    syn = report.get("synthetic", {})
    passed = sum(1 for g in syn.values() if _group_passed(g))
    unsupported = sum(
        1 for g in syn.values()
        if (g.get("call", {}) or g.get("base_call", {})).get("status") == "unsupported_subcommand"
    )
    rw_sum: dict[str, Any] = {}
    for s, v in report.get("real_world", {}).items():
        if v.get("status") != "ok":
            rw_sum[s] = {"status": v.get("status")}
        else:
            rw_sum[s] = {
                "stripped_passed": v.get("stripped", {}).get("passed"),
                "debug_match_passed": v.get("debug_match", {}).get("passed"),
                "cross_mismatch_passed": v.get("cross_mismatch", {}).get("passed"),
                "elapsed_ms": v.get("elapsed_ms"),
                "peak_rss_kb": v.get("peak_rss_kb"),
            }
    return {
        "synthetic_groups_passed": f"{passed}/{len(syn)}",
        "unsupported_subcommand_groups": unsupported,
        "real_world": rw_sum,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="R4.18.2 independent blind scorer.")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--cli", type=Path)
    ap.add_argument("--fixtures-dir", type=Path, default=DEFAULT_FIXTURES_DIR)
    ap.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    ap.add_argument("--real-world", type=Path)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    if args.cli is None:
        ap.error("--cli is required unless --self-test is passed")

    report: dict[str, Any] = {"cli": str(args.cli)}
    if args.reference.exists() and args.fixtures_dir.exists():
        ref = json.loads(args.reference.read_text(encoding="utf-8"))
        report["synthetic"] = score_synthetic(args.cli, args.fixtures_dir, ref)
    if args.real_world is not None:
        report["real_world"] = score_real_world(args.cli, args.real_world)
    report["summary"] = summarize(report)

    text = json.dumps(report, indent=2) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(f"Wrote report to {args.out}")
    print(json.dumps(report["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
