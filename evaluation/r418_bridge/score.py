#!/usr/bin/env python3
"""Independent blind scorer for R4.18 Option 2 "Decompiler Coverage Bridge".

Evaluates a Revium CLI binary against 18 deterministic passive ELF64/PE32+
control fixtures across 4 groups (A: zero-call memory/int ops, B: PLT/GOT &
PE32+ IAT ABI calls + tail calls, C: IPA-RA verified summary vs unverified ABI
+ stack spills + red zone, D: strict negative/contrary soundness controls).

Pure Python 3.9+ standard library only.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import fixtures as fixtures_mod  # noqa: E402

DEFAULT_FIXTURES_DIR = Path("target/r418-bridge-fixtures")
DEFAULT_REFERENCE = HERE / "reference.json"
DEFAULT_BIN = Path("target/release/revium")

CALL_KEYS = frozenset({
    "CallResult",
    "AbiCall",
    "TailCall",
    "AbiTailCall",
    "ExternalCall",
    "ExternalTailCall",
    "DirectCall",
})

LOAD_KEY_HINTS = (
    "Load",
    "Read",
    "MovLoad",
    "Field32",
    "Field64",
    "NarrowField",
    "SignedField",
    "Reload",
    "StaticTableWord",
)
STORE_KEY_HINTS = ("Store", "Write")
ADD_KEYS = frozenset({"Add32", "Add64", "Add"})
HEX_VA_RE = re.compile(r"0x([0-9a-fA-F]+)")


# ---------------------------------------------------------------------------
# Subprocess runner
# ---------------------------------------------------------------------------

def run_cli(cli: Path, binary: Path, *args: str, timeout: float = 20.0) -> dict[str, Any]:
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [str(cli), str(binary), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "rc": -1,
            "stdout": "",
            "stderr": "timeout",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }
    return {
        "ok": proc.returncode == 0,
        "rc": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


# ---------------------------------------------------------------------------
# Provenance & JSON extraction helpers
# ---------------------------------------------------------------------------

def normalize_provenance(raw: Any) -> str | None:
    if raw is None:
        return None
    if isinstance(raw, dict) and len(raw) == 1:
        raw = next(iter(raw.keys()))
    if not isinstance(raw, str):
        return None
    s = re.sub(r"[^a-z0-9]+", "_", raw.strip().lower()).strip("_")
    if s in {"external_abi_import", "external_abi", "abi_import", "external", "import_abi", "plt_import", "iat_import"}:
        return "external_abi_import"
    if s in {"verified_summary", "verified", "summary_verified", "ipara_verified", "machine_verified"}:
        return "verified_summary"
    if s in {"unverified_internal_abi", "unverified_internal", "internal_abi", "unverified_abi", "unverified"}:
        return "unverified_internal_abi"
    return s


def extract_flow_status(explain_json: dict[str, Any] | None, pseudo_text: str) -> tuple[str, str | None]:
    if isinstance(explain_json, dict) and "flow" in explain_json:
        flow = explain_json["flow"]
        if isinstance(flow, dict):
            if "Ready" in flow:
                return "Ready", None
            if "Partial" in flow:
                reason = flow["Partial"]
                return "Partial", reason if isinstance(reason, str) else json.dumps(reason)
        elif isinstance(flow, str) and flow in {"Ready", "Partial"}:
            return flow, None
    first = (pseudo_text.strip().splitlines() or [""])[0].strip()
    if first.startswith("Partial analysis"):
        return "Partial", first
    if first.startswith(("C-like pseudocode", "Cross-block SSA", "Pseudocode")):
        return "Ready", None
    return "Unknown", first or "missing flow"


def _collect_source_vas_recursive(obj: Any, out: set[int]) -> None:
    if isinstance(obj, dict):
        if (
            isinstance(obj.get("va"), int)
            and isinstance(obj.get("file"), int)
            and isinstance(obj.get("len"), int)
        ):
            out.add(obj["va"])
        src = obj.get("source")
        if isinstance(src, dict) and isinstance(src.get("va"), int):
            out.add(src["va"])
        end = obj.get("end")
        if isinstance(end, dict) and isinstance(end.get("va"), int):
            out.add(end["va"])
        for v in obj.values():
            _collect_source_vas_recursive(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_source_vas_recursive(item, out)


def extract_spans(explain_json: dict[str, Any] | None) -> set[int]:
    spans: set[int] = set()
    if not isinstance(explain_json, dict):
        return spans
    flow = explain_json.get("flow")
    if isinstance(flow, dict) and isinstance(flow.get("Ready"), dict):
        _collect_source_vas_recursive(flow["Ready"], spans)
    return spans


def _extract_call_record(
    key: str,
    payload: Any,
    site_va: int | None,
    is_exit: bool,
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {
            "kind": key,
            "site_va": site_va,
            "target_va": payload if isinstance(payload, int) else None,
            "import_name": None,
            "provenance": None,
            "is_tail": is_exit or "Tail" in key,
        }
    target_va = payload.get("target")
    if target_va is None:
        target_va = payload.get("target_va")
    if target_va is None:
        target_va = payload.get("callee")
    import_name = (
        payload.get("import_name")
        or payload.get("symbol")
        or payload.get("target_name")
        or payload.get("name")
    )
    prov_raw = payload.get("provenance")
    if prov_raw is None:
        prov_raw = payload.get("call_provenance")
    is_tail = bool(payload.get("is_tail", is_exit or "Tail" in key))
    return {
        "kind": key,
        "site_va": payload.get("site_va", site_va),
        "target_va": target_va,
        "import_name": import_name,
        "provenance": normalize_provenance(prov_raw),
        "is_tail": is_tail,
    }


def extract_calls(explain_json: dict[str, Any] | None) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    if not isinstance(explain_json, dict):
        return calls
    flow = explain_json.get("flow")
    if not isinstance(flow, dict) or not isinstance(flow.get("Ready"), dict):
        return calls
    nodes = flow["Ready"].get("nodes", [])
    if not isinstance(nodes, list):
        return calls

    for node in nodes:
        if not isinstance(node, dict):
            continue
        for step in node.get("body", []) or []:
            if not isinstance(step, dict):
                continue
            src = step.get("source")
            site_va = src.get("va") if isinstance(src, dict) else None
            expr = step.get("expr")
            if isinstance(expr, dict):
                for key, payload in expr.items():
                    if key in CALL_KEYS:
                        calls.append(_extract_call_record(key, payload, site_va, False))
        exit_obj = node.get("exit")
        end = node.get("end")
        end_va = end.get("va") if isinstance(end, dict) else None
        if isinstance(exit_obj, dict):
            for key, payload in exit_obj.items():
                if key in CALL_KEYS:
                    calls.append(_extract_call_record(key, payload, end_va, True))
    return calls


def _expr_is_load(expr: Any) -> bool:
    if isinstance(expr, str):
        return any(h in expr for h in LOAD_KEY_HINTS)
    if isinstance(expr, dict):
        return any(any(h in k for h in LOAD_KEY_HINTS) for k in expr.keys())
    return False


def _expr_is_store(expr: Any) -> bool:
    if isinstance(expr, str):
        return any(h in expr for h in STORE_KEY_HINTS)
    if isinstance(expr, dict):
        return any(any(h in k for h in STORE_KEY_HINTS) for k in expr.keys())
    return False


def extract_body_steps(explain_json: dict[str, Any] | None) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    if not isinstance(explain_json, dict):
        return steps
    flow = explain_json.get("flow")
    if not isinstance(flow, dict) or not isinstance(flow.get("Ready"), dict):
        return steps
    for node in flow["Ready"].get("nodes", []) or []:
        if not isinstance(node, dict):
            continue
        for step in node.get("body", []) or []:
            if isinstance(step, dict):
                steps.append(step)
    return steps


def extract_exit_returns(explain_json: dict[str, Any] | None) -> list[Any]:
    rets: list[Any] = []
    if not isinstance(explain_json, dict):
        return rets
    flow = explain_json.get("flow")
    if not isinstance(flow, dict) or not isinstance(flow.get("Ready"), dict):
        return rets
    for node in flow["Ready"].get("nodes", []) or []:
        if not isinstance(node, dict):
            continue
        exit_obj = node.get("exit")
        if isinstance(exit_obj, dict) and "Return" in exit_obj:
            rets.append(exit_obj["Return"])
    return rets


def _def_id(val: Any) -> int | None:
    if isinstance(val, dict) and isinstance(val.get("Def"), int):
        return val["Def"]
    return None


def _input_slot(val: Any) -> int | None:
    if isinstance(val, dict) and isinstance(val.get("Input"), int):
        return val["Input"]
    return None


def check_pseudocode_imports(pseudo_text: str, expected_names: list[str]) -> list[str]:
    missing: list[str] = []
    for name in expected_names:
        # Accept call syntax `free(`, plt syntax `free@plt`, or standalone symbol token
        if not re.search(rf"\b{re.escape(name)}\b", pseudo_text):
            missing.append(name)
    return missing


# ---------------------------------------------------------------------------
# Entry-level grading logic (pure function for --self-test mutability)
# ---------------------------------------------------------------------------

def grade_entry(
    spec: dict[str, Any],
    explain_json: dict[str, Any] | None,
    pseudo_text: str,
) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    status, reason = extract_flow_status(explain_json, pseudo_text)
    expected_flow = spec["expected_flow"]

    result: dict[str, Any] = {
        "entry": spec["entry"],
        "expected_flow": expected_flow,
        "actual_flow": status,
        "reason": reason,
        "passed": False,
        "errors": errors,
        "warnings": warnings,
    }

    # Case 1: Strict negative must stay Partial
    if expected_flow == "Partial":
        if status != "Partial":
            errors.append(f"negative_control_turned_ready: expected Partial, got {status}")
        result["passed"] = not errors
        return result

    # Case 2: Negative allowing Partial OR fresh reload (no stale stack forwarding)
    if expected_flow == "PartialOrFreshReload":
        if status == "Partial":
            result["passed"] = True
            return result
        if status != "Ready":
            errors.append(f"unexpected_flow_status: {status} ({reason})")
            result["passed"] = False
            return result
        reload_va = spec["reload_va"]
        spans = extract_spans(explain_json)
        if reload_va not in spans:
            errors.append(f"stale_stack_forward: missing reload span {hex(reload_va)}")
        steps = extract_body_steps(explain_json)
        reload_steps = [
            s for s in steps
            if isinstance(s.get("source"), dict) and s["source"].get("va") == reload_va
        ]
        if not reload_steps:
            errors.append(f"stale_stack_forward: no IR step for reload {hex(reload_va)}")
        elif not any(_expr_is_load(s.get("expr")) for s in reload_steps):
            errors.append(f"stale_stack_forward: reload {hex(reload_va)} was folded instead of loading memory")
        for ret_val in extract_exit_returns(explain_json):
            if _input_slot(ret_val) == 7:
                errors.append("stale_stack_forward: return directly forwards pre-call rdi (Input 7)")
        result["passed"] = not errors
        return result

    # Case 3: Negative allowing Partial OR Ready with NO aliasing CSE
    if expected_flow == "PartialOrNoAliasCse":
        if status == "Partial":
            result["passed"] = True
            return result
        if status != "Ready":
            errors.append(f"unexpected_flow_status: {status} ({reason})")
            result["passed"] = False
            return result
        load1_va = spec["load1_va"]
        load2_va = spec["load2_va"]
        spans = extract_spans(explain_json)
        for req in spec.get("required_spans_if_ready", []):
            if req not in spans:
                errors.append(f"missing_span: {hex(req)}")
        steps = extract_body_steps(explain_json)
        load1_steps = [s for s in steps if isinstance(s.get("source"), dict) and s["source"].get("va") == load1_va]
        load2_steps = [s for s in steps if isinstance(s.get("source"), dict) and s["source"].get("va") == load2_va]
        if not any(_expr_is_load(s.get("expr")) for s in load1_steps):
            errors.append(f"alias_cse: missing first load at {hex(load1_va)}")
        if not any(_expr_is_load(s.get("expr")) for s in load2_steps):
            errors.append(f"alias_cse: second load at {hex(load2_va)} was eliminated or folded")
        for s in steps:
            expr = s.get("expr")
            if isinstance(expr, dict):
                for k, v in expr.items():
                    if k in ADD_KEYS and isinstance(v, list) and len(v) == 2:
                        d0, d1 = _def_id(v[0]), _def_id(v[1])
                        if d0 is not None and d0 == d1:
                            errors.append(f"alias_cse: {k} folds two loads into same Def({d0})")
                    if k in {"ShlImmediate", "MulImmediate"} and isinstance(v, list) and len(v) == 2:
                        if (k == "ShlImmediate" and v[1] == 1) or (k == "MulImmediate" and v[1] == 2):
                            d0 = _def_id(v[0])
                            if d0 is not None:
                                errors.append(f"alias_cse: {k} doubles single Def({d0}) across aliasing store")
        # Also inspect C-like pseudocode for folded self-add/double patterns on return
        for line in pseudo_text.splitlines():
            if "return" in line:
                if re.search(r"\b((?:value|wide|tmp)\d+)\s*\+\s*\1\b", line):
                    errors.append(f"alias_cse_pseudocode: self-addition detected in '{line.strip()}'")
                if re.search(r"\b(?:value|wide|tmp)\d+\s*(?:\*\s*2u?|<<\s*1u?)\b", line):
                    errors.append(f"alias_cse_pseudocode: doubled load detected in '{line.strip()}'")
        result["passed"] = not errors
        return result

    # Case 4: Positive control — MUST be Ready
    if status != "Ready":
        errors.append(f"positive_control_not_ready: expected Ready, got {status} ({reason})")
        result["passed"] = False
        return result

    # 4a. Required instruction spans
    spans = extract_spans(explain_json)
    missing_spans = [va for va in spec.get("required_spans", []) if va not in spans]
    if missing_spans:
        errors.append("missing_spans: " + ", ".join(hex(va) for va in missing_spans))

    # 4b. Write order check (e.g. ptr_chase_multi_write)
    expected_write_order = spec.get("expected_write_order_vas")
    if expected_write_order:
        steps = extract_body_steps(explain_json)
        seen_order: list[int] = []
        for s in steps:
            src = s.get("source")
            va = src.get("va") if isinstance(src, dict) else None
            if va in expected_write_order and va not in seen_order:
                seen_order.append(va)
        if seen_order != expected_write_order:
            errors.append(
                "wrong_write_order: expected "
                + str([hex(v) for v in expected_write_order])
                + ", got "
                + str([hex(v) for v in seen_order])
            )

    # 4c. Wide struct offset visibility (best-effort warning if formatted in decimal)
    for off_hex in spec.get("expected_wide_offsets", []):
        off_int = int(off_hex, 16)
        raw_json = json.dumps(explain_json) if explain_json is not None else ""
        if off_hex.lower() not in pseudo_text.lower() and str(off_int) not in raw_json:
            errors.append(f"missing_wide_offset: {off_hex} ({off_int})")

    # 4d. Calls, provenance, import names
    expected_calls = spec.get("expected_calls", [])
    actual_calls = extract_calls(explain_json)
    for exp_c in expected_calls:
        site_va = exp_c["site_va"]
        target_va = exp_c.get("target_va")
        matches = [
            c for c in actual_calls
            if c.get("site_va") == site_va
            or (target_va is not None and c.get("target_va") == target_va and c.get("is_tail") == exp_c.get("is_tail", False))
        ]
        if not matches:
            errors.append(f"missing_call_site: {hex(site_va)} -> {hex(target_va) if target_va else 'unknown'}")
            continue
        call = matches[0]
        exp_prov = exp_c.get("provenance")
        if exp_prov is not None:
            if call.get("provenance") != exp_prov:
                errors.append(
                    f"wrong_call_provenance: at {hex(site_va)} expected {exp_prov}, got {call.get('provenance')}"
                )
        exp_name = exp_c.get("import_name")
        if exp_name is not None:
            in_json = call.get("import_name") == exp_name
            in_pseudo = bool(re.search(rf"\b{re.escape(exp_name)}\b", pseudo_text))
            if not (in_json or in_pseudo):
                errors.append(f"missing_import_name: '{exp_name}' at {hex(site_va)} not found in JSON or pseudocode")
            elif not in_json:
                warnings.append(f"import_name '{exp_name}' present in pseudocode but absent on JSON call node")

    # 4e. Overall expected import names check
    exp_imp_names = spec.get("expected_import_names", [])
    if exp_imp_names:
        json_names = {c.get("import_name") for c in actual_calls if c.get("import_name")}
        for name in exp_imp_names:
            in_json = name in json_names
            in_pseudo = bool(re.search(rf"\b{re.escape(name)}\b", pseudo_text))
            if not (in_json or in_pseudo):
                errors.append(f"missing_import_name: '{name}' absent from both JSON and pseudocode")

    result["passed"] = not errors
    return result


# ---------------------------------------------------------------------------
# Prediction collector & full suite scorer
# ---------------------------------------------------------------------------

def collect_fixture_prediction(cli: Path, fixtures_dir: Path, spec: dict[str, Any]) -> dict[str, Any]:
    path = fixtures_dir / spec["file"]
    entry_va = spec["entry"]

    def query(va: int) -> dict[str, Any]:
        r_exp = run_cli(cli, path, "explain", "--start", hex(va), "--json")
        r_pse = run_cli(cli, path, "pseudocode", "--start", hex(va), "--c-like")
        exp_json = None
        if r_exp["ok"]:
            try:
                exp_json = json.loads(r_exp["stdout"])
            except json.JSONDecodeError:
                exp_json = None
        return {
            "entry": va,
            "explain_ok": r_exp["ok"],
            "explain_rc": r_exp["rc"],
            "explain_elapsed_ms": r_exp["elapsed_ms"],
            "explain_json": exp_json,
            "explain_stderr": r_exp["stderr"].strip(),
            "pseudocode_ok": r_pse["ok"],
            "pseudocode_rc": r_pse["rc"],
            "pseudocode_elapsed_ms": r_pse["elapsed_ms"],
            "pseudocode_text": r_pse["stdout"],
            "pseudocode_stderr": r_pse["stderr"].strip(),
        }

    pred = {
        "id": spec["id"],
        "file": spec["file"],
        "group": spec["group"],
        "primary": query(entry_va),
        "secondary": [query(sec["entry"]) for sec in spec.get("secondary_entries", [])],
    }
    return pred


def score_predictions(reference: dict[str, Any], predictions: list[dict[str, Any]]) -> dict[str, Any]:
    pred_by_id = {p["id"]: p for p in predictions}
    fixture_reports: list[dict[str, Any]] = []
    by_group: dict[str, dict[str, int]] = {}

    passed_count = 0
    total_count = 0
    pos_ready = 0
    pos_total = 0
    neg_passed = 0
    neg_total = 0
    total_elapsed_ms = 0.0

    for spec in reference["fixtures"]:
        fid = spec["id"]
        grp = spec["group"]
        by_group.setdefault(grp, {"passed": 0, "total": 0})
        pred = pred_by_id.get(fid)
        if pred is None:
            fixture_reports.append({
                "id": fid,
                "group": grp,
                "passed": False,
                "errors": ["missing_prediction"],
            })
            total_count += 1
            by_group[grp]["total"] += 1
            continue

        prim = pred["primary"]
        total_elapsed_ms += prim.get("explain_elapsed_ms", 0.0) + prim.get("pseudocode_elapsed_ms", 0.0)
        g_prim = grade_entry(spec, prim.get("explain_json"), prim.get("pseudocode_text", ""))

        sec_reports: list[dict[str, Any]] = []
        sec_all_ok = True
        for sec_spec, sec_pred in zip(spec.get("secondary_entries", []), pred.get("secondary", [])):
            total_elapsed_ms += sec_pred.get("explain_elapsed_ms", 0.0) + sec_pred.get("pseudocode_elapsed_ms", 0.0)
            g_sec = grade_entry(sec_spec, sec_pred.get("explain_json"), sec_pred.get("pseudocode_text", ""))
            g_sec["name"] = sec_spec.get("name")
            sec_reports.append(g_sec)
            if not g_sec["passed"]:
                sec_all_ok = False

        fx_ok = g_prim["passed"] and sec_all_ok
        total_count += 1
        by_group[grp]["total"] += 1
        if fx_ok:
            passed_count += 1
            by_group[grp]["passed"] += 1

        if spec["group"] == "D":
            neg_total += 1
            if fx_ok:
                neg_passed += 1
        else:
            pos_total += 1
            if g_prim["actual_flow"] == "Ready" and all(s["actual_flow"] == "Ready" for s in sec_reports):
                pos_ready += 1

        fixture_reports.append({
            "id": fid,
            "file": spec["file"],
            "group": grp,
            "format": spec["format"],
            "abi": spec["abi"],
            "expected_flow": spec["expected_flow"],
            "actual_flow": g_prim["actual_flow"],
            "reason": g_prim["reason"],
            "passed": fx_ok,
            "errors": g_prim["errors"],
            "warnings": g_prim["warnings"],
            "secondary": sec_reports,
        })

    return {
        "schema": "revium.r418_bridge.results.v1",
        "summary": {
            "passed": passed_count,
            "total": total_count,
            "positive_ready": pos_ready,
            "positive_total": pos_total,
            "negative_sound": neg_passed,
            "negative_total": neg_total,
            "by_group": by_group,
            "total_elapsed_ms": round(total_elapsed_ms, 2),
        },
        "fixtures": fixture_reports,
    }


# ---------------------------------------------------------------------------
# Synthetic golden builder & 7 mutation self-tests (required >= 6)
# ---------------------------------------------------------------------------

def _make_golden_explain(spec: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Construct a minimal synthetic passing output for a given fixture spec."""
    exp_flow = spec["expected_flow"]
    if exp_flow == "Partial":
        return {"flow": {"Partial": "unsupported effect"}}, "Partial analysis    unsupported effect\n"
    if exp_flow == "PartialOrFreshReload":
        return {"flow": {"Partial": "escaping stack slot"}}, "Partial analysis    escaping stack slot\n"
    if exp_flow == "PartialOrNoAliasCse":
        load1 = spec["load1_va"]
        store = spec["store_va"]
        load2 = spec["load2_va"]
        spans = spec["required_spans_if_ready"]
        body = [
            {"output": {"id": 0, "ty": "Word32", "slot": 0}, "source": {"va": load1, "file": 0, "len": 2}, "expr": {"Load32": {"Input": 7}}},
            {"output": None, "source": {"va": store, "file": 2, "len": 2}, "expr": {"Store32": [{"Input": 6}, {"Input": 2}]}},
            {"output": {"id": 1, "ty": "Word32", "slot": 1}, "source": {"va": load2, "file": 4, "len": 2}, "expr": {"Load32": {"Input": 7}}},
            {"output": {"id": 2, "ty": "Word32", "slot": 0}, "source": {"va": spans[3], "file": 6, "len": 2}, "expr": {"Add32": [{"Def": 0}, {"Def": 1}]}},
        ]
        pseudo = (
            "C-like pseudocode    Blocks 1    5 / 5 modeled\n"
            f"{hex(load1)}    uint32_t value0 = *(uint32_t *)arg1;\n"
            f"{hex(store)}    *(uint32_t *)arg2 = arg3;\n"
            f"{hex(load2)}    uint32_t value1 = *(uint32_t *)arg1;\n"
            f"{hex(spans[4])}    return (value0 + value1);\n"
        )
        return {
            "flow": {"Ready": {"nodes": [{"start": spec["entry"], "body": body, "exit": {"Return": {"Def": 2}}, "end": {"va": spans[-1], "file": 8, "len": 1}}]}},
        }, pseudo

    # Positive control
    body: list[dict[str, Any]] = []
    call_sites = {c["site_va"]: c for c in spec.get("expected_calls", [])}
    node_exit: dict[str, Any] = {"Return": {"Input": 0}}
    end_va = spec["required_spans"][-1] if spec.get("required_spans") else spec["entry"]
    pseudo_lines = ["C-like pseudocode    Blocks 1    ok"]

    for i, va in enumerate(spec.get("required_spans", [])):
        if va in call_sites:
            c = call_sites[va]
            key = "AbiTailCall" if c.get("is_tail") else "CallResult"
            payload: dict[str, Any] = {
                "target": c["target_va"],
                "provenance": c["provenance"],
                "is_tail": c.get("is_tail", False),
            }
            if c.get("import_name"):
                payload["import_name"] = c["import_name"]
                pseudo_lines.append(f"{hex(va)}    {c['import_name']}(arg1);")
            if c.get("is_tail"):
                node_exit = {key: payload}
                end_va = va
                continue
            body.append({"output": {"id": i, "ty": "Word32", "slot": 0}, "source": {"va": va, "file": i, "len": 5}, "expr": {key: payload}})
        else:
            body.append({"output": {"id": i, "ty": "Wide64", "slot": 0}, "source": {"va": va, "file": i, "len": 3}, "expr": {"Move64": {"Input": 7}}})

    for off_hex in spec.get("expected_wide_offsets", []):
        pseudo_lines.append(f"0x0    field_{off_hex} = value0;")

    return {
        "flow": {"Ready": {"nodes": [{"start": spec["entry"], "body": body, "exit": node_exit, "end": {"va": end_va, "file": 0, "len": 1}}]}},
    }, "\n".join(pseudo_lines) + "\n"


def run_self_test(reference: dict[str, Any]) -> bool:
    by_id = {fx["id"]: fx for fx in reference["fixtures"]}

    # Sanity check: unmutated golden passes EVERY fixture
    for spec in reference["fixtures"]:
        ej, pt = _make_golden_explain(spec)
        g = grade_entry(spec, ej, pt)
        if not g["passed"]:
            print(f"[FAIL] Golden sanity failed on {spec['id']}: {g['errors']}")
            return False

    detectors: list[tuple[str, str, Any, str]] = []

    # 1. Positive control wrongly staying Partial
    def mut_pos_partial(ej: dict[str, Any], pt: str) -> tuple[dict[str, Any], str]:
        return {"flow": {"Partial": "regressed"}}, "Partial analysis    regressed\n"

    detectors.append(("positive_stays_partial", "ptr_chase_multi_write", mut_pos_partial, "positive_control_not_ready"))

    # 2. Negative control wrongly turning Ready (volatile read after ABI call)
    def mut_neg_ready(ej: dict[str, Any], pt: str) -> tuple[dict[str, Any], str]:
        return {"flow": {"Ready": {"nodes": []}}}, "C-like pseudocode    Blocks 1\n"

    detectors.append(("negative_turns_ready", "neg_clobbered_volatile_after_abi", mut_neg_ready, "negative_control_turned_ready"))

    # 3. Missing/wrong CallProvenance (external ABI import mislabeled as verified_summary)
    def mut_wrong_prov(ej: dict[str, Any], pt: str) -> tuple[dict[str, Any], str]:
        m = copy.deepcopy(ej)
        for step in m["flow"]["Ready"]["nodes"][0]["body"]:
            if "CallResult" in step.get("expr", {}):
                step["expr"]["CallResult"]["provenance"] = "VerifiedSummary"
        return m, pt

    detectors.append(("wrong_call_provenance", "elf_plt_call_and_tail", mut_wrong_prov, "wrong_call_provenance"))

    # 4. Missing/wrong import name (`free` / `realloc`) in pseudocode and JSON
    def mut_missing_import(ej: dict[str, Any], pt: str) -> tuple[dict[str, Any], str]:
        m = copy.deepcopy(ej)
        for step in m["flow"]["Ready"]["nodes"][0]["body"]:
            if "CallResult" in step.get("expr", {}):
                step["expr"]["CallResult"]["import_name"] = "sub_402000"
        exit_obj = m["flow"]["Ready"]["nodes"][0]["exit"]
        if "AbiTailCall" in exit_obj:
            exit_obj["AbiTailCall"]["import_name"] = "sub_402010"
        pt2 = pt.replace("free(", "sub_402000(").replace("realloc(", "sub_402010(")
        return m, pt2

    detectors.append(("missing_import_name", "elf_plt_call_and_tail", mut_missing_import, "missing_import_name"))

    # 5. Broken Span / byte attribution
    def mut_broken_span(ej: dict[str, Any], pt: str) -> tuple[dict[str, Any], str]:
        m = copy.deepcopy(ej)
        # Drop the second store step (0x40100c) in ptr_chase_multi_write
        body = m["flow"]["Ready"]["nodes"][0]["body"]
        m["flow"]["Ready"]["nodes"][0]["body"] = [s for s in body if s["source"]["va"] != 0x40100C]
        return m, pt

    detectors.append(("broken_span_attribution", "ptr_chase_multi_write", mut_broken_span, "missing_spans"))

    # 6. Unsound aliasing CSE (folding two loads across an aliasing store into one load)
    def mut_alias_cse(ej: dict[str, Any], pt: str) -> tuple[dict[str, Any], str]:
        m = copy.deepcopy(ej)
        body = m["flow"]["Ready"]["nodes"][0]["body"]
        # Drop second load and replace Add32([Def(0), Def(1)]) with Add32([Def(0), Def(0)])
        new_body = []
        for s in body:
            if s["source"]["va"] == 0x401004:
                continue
            if "Add32" in s.get("expr", {}):
                s = copy.deepcopy(s)
                s["expr"]["Add32"] = [{"Def": 0}, {"Def": 0}]
            new_body.append(s)
        m["flow"]["Ready"]["nodes"][0]["body"] = new_body
        pt2 = pt.replace("(value0 + value1)", "(value0 + value0)")
        return m, pt2

    detectors.append(("unsound_aliasing_cse", "neg_alias_store_no_stale_load", mut_alias_cse, "alias_cse"))

    # 7. Stale stack forwarding across escaping stack slot
    def mut_stale_stack(ej: dict[str, Any], pt: str) -> tuple[dict[str, Any], str]:
        spec = by_id["neg_escaping_stack_slot"]
        m = {
            "flow": {
                "Ready": {
                    "nodes": [
                        {
                            "start": spec["entry"],
                            "body": [
                                {"output": {"id": 0, "ty": "Wide64", "slot": 0}, "source": {"va": spec["reload_va"], "file": 0, "len": 5}, "expr": {"Move64": {"Input": 7}}}
                            ],
                            "exit": {"Return": {"Input": 7}},
                            "end": {"va": spec["reload_va"], "file": 0, "len": 5},
                        }
                    ]
                }
            }
        }
        return m, "C-like pseudocode    Blocks 1\n    return arg1;\n"

    detectors.append(("stale_escaping_stack_forward", "neg_escaping_stack_slot", mut_stale_stack, "stale_stack_forward"))

    all_ok = True
    print(f"Running {len(detectors)} self-test mutation detectors...")
    for name, fid, mutator, expected_err_substr in detectors:
        spec = by_id[fid]
        ej, pt = _make_golden_explain(spec)
        m_ej, m_pt = mutator(ej, pt)
        g = grade_entry(spec, m_ej, m_pt)
        caught = (not g["passed"]) and any(expected_err_substr in e for e in g["errors"])
        if caught:
            print(f"  [PASS] {name}: caught '{expected_err_substr}' on {fid}")
        else:
            print(f"  [FAIL] {name}: expected error '{expected_err_substr}' on {fid}, got passed={g['passed']} errors={g['errors']}")
            all_ok = False
    return all_ok


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="Blind scorer for R4.18 Coverage Bridge.")
    ap.add_argument("--fixtures", type=Path, default=DEFAULT_FIXTURES_DIR)
    ap.add_argument("--regenerate", action="store_true", help="Regenerate fixtures before scoring.")
    ap.add_argument("--bin", dest="cli", type=Path, default=DEFAULT_BIN, help="Path to revium binary.")
    ap.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    reference = json.loads(args.reference.read_text(encoding="utf-8"))

    if args.self_test:
        ok = run_self_test(reference)
        print("SELF-TEST:", "PASS" if ok else "FAIL")
        return 0 if ok else 1

    # Ensure fixtures exist (or regenerate on request)
    missing = any(not (args.fixtures / fx["file"]).exists() for fx in reference["fixtures"])
    if args.regenerate or missing:
        print(f"Generating fixtures into {args.fixtures} ...")
        fixtures_mod.generate_all(args.fixtures, reference_path=None)

    if not args.cli.exists():
        print(f"ERROR: revium binary not found at {args.cli}", file=sys.stderr)
        return 2

    predictions: list[dict[str, Any]] = []
    for spec in reference["fixtures"]:
        predictions.append(collect_fixture_prediction(args.cli, args.fixtures, spec))

    report = score_predictions(reference, predictions)
    report["binary"] = str(args.cli)
    report["fixtures_dir"] = str(args.fixtures)

    s = report["summary"]
    print(
        f"Score: {s['passed']}/{s['total']} controls passed | "
        f"Positive Ready: {s['positive_ready']}/{s['positive_total']} | "
        f"Negative Sound: {s['negative_sound']}/{s['negative_total']} | "
        f"Elapsed: {s['total_elapsed_ms']} ms"
    )
    for grp in sorted(s["by_group"]):
        g = s["by_group"][grp]
        print(f"  Group {grp}: {g['passed']}/{g['total']}")
    for fx in report["fixtures"]:
        mark = "PASS" if fx["passed"] else "FAIL"
        err_note = f" :: {'; '.join(fx['errors'])}" if fx["errors"] else ""
        print(f"  [{mark}] {fx['id']:34s} ({fx['group']}) {fx['actual_flow']:7s} (exp {fx['expected_flow']}){err_note}")
        for sec in fx.get("secondary", []):
            smark = "PASS" if sec["passed"] else "FAIL"
            serr = f" :: {'; '.join(sec['errors'])}" if sec["errors"] else ""
            print(f"     [{smark}] {sec.get('name', 'secondary'):29s} {sec['actual_flow']:7s} (exp {sec['expected_flow']}){serr}")

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote results to {args.out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
