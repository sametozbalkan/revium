#!/usr/bin/env python3
"""Independent blind scorer for R4.17 interprocedural summaries & layered LLIL.

Runs a Revium CLI (`<cli> <fixture> calls --summaries --json`) on stripped
ELF64 and PE32+ fixtures, saves raw predictions, and only then grades them
against withheld evaluation/r417/reference.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

ABI_SLOTS = {
    "sysv_amd64": {1: "rdi", 2: "rsi", 3: "rdx", 4: "rcx", 5: "r8", 6: "r9"},
    "win64": {1: "rcx", 2: "rdx", 3: "r8", 4: "r9"},
}

SCORE_CATEGORIES = [
    "verified_summaries",
    "summary_reuse",
    "nested_composition",
    "arg_memory_writes",
    "alias_barriers",
    "callee_saved_preservation",
    "negative_controls",
    "llil_nonfatal_continuation",
    "llil_opaque_barriers",
]


def _norm_reg(name: str | None) -> str:
    return (name or "").strip().lower()


def _norm_reg_set(values: list[str] | None) -> set[str]:
    return {_norm_reg(v) for v in (values or []) if v}


def _empty_bucket() -> dict[str, int]:
    return {"correct": 0, "wrong": 0, "extra": 0, "missed": 0}


def _record(buckets: dict[str, dict[str, int]], category: str, field: str, n: int = 1) -> None:
    buckets[category][field] += n


def score_prediction(pred: dict[str, Any], ref: dict[str, Any], abi: str) -> dict[str, Any]:
    """Score one normalized calls-summary JSON against one withheld reference entry."""
    buckets = {cat: _empty_bucket() for cat in SCORE_CATEGORIES}
    diagnostics: list[str] = []

    if pred.get("baseline_unsupported"):
        return {
            "baseline_unsupported": True,
            "buckets": buckets,
            "diagnostics": ["baseline CLI does not support `calls --summaries --json`"],
        }

    reg_for_slot = ABI_SLOTS[abi]
    summaries: list[dict[str, Any]] = pred.get("summaries", [])
    calls: list[dict[str, Any]] = pred.get("calls", [])
    llil: dict[str, Any] = pred.get("llil", {})
    by_callee: dict[int, dict[str, Any]] = {s["callee"]: s for s in summaries if "callee" in s}

    arch = ref["archetype"]

    # 1. Verified summaries (shared/diamond, nested, 5-call, arg-write)
    if "expected_verified_summary_count" in ref and arch in {
        "shared_callee_diamond",
        "nested_call_chain",
        "five_sequential_calls",
        "arg_pointer_write",
        "callee_saved_preservation",
    }:
        exp_verified = ref["expected_verified_summary_count"]
        verified_list = [s for s in summaries if s.get("status") == "Verified"]
        if len(verified_list) >= exp_verified:
            _record(buckets, "verified_summaries", "correct", exp_verified)
        else:
            _record(buckets, "verified_summaries", "correct", len(verified_list))
            _record(buckets, "verified_summaries", "missed", exp_verified - len(verified_list))
            diagnostics.append(
                f"expected >= {exp_verified} Verified summaries, got {len(verified_list)}"
            )

        if "expected_call_count" in ref:
            exp_calls = ref["expected_call_count"]
            if len(calls) != exp_calls:
                if len(calls) < exp_calls:
                    _record(buckets, "verified_summaries", "missed", exp_calls - len(calls))
                else:
                    _record(buckets, "verified_summaries", "extra", len(calls) - exp_calls)
                diagnostics.append(f"expected {exp_calls} calls, got {len(calls)}")

        if "expect_distinct_targets" in ref:
            want_t = ref["expect_distinct_targets"]
            distinct_targets = {c.get("target") for c in calls if c.get("target") is not None}
            if len(distinct_targets) == want_t:
                _record(buckets, "verified_summaries", "correct")
            else:
                _record(buckets, "verified_summaries", "wrong")
                diagnostics.append(
                    f"expected {want_t} distinct targets, got {len(distinct_targets)}"
                )

    # 2. Summary reuse (diamond shared callee reused with distinct per-site provenance)
    if ref.get("expect_shared_target"):
        targets = [c.get("target") for c in calls]
        if len(calls) == 2 and targets[0] is not None and targets[0] == targets[1]:
            _record(buckets, "summary_reuse", "correct")
        else:
            _record(buckets, "summary_reuse", "wrong")
            diagnostics.append(f"expected 2 calls sharing one target, got {targets}")

    if ref.get("expect_reused_call"):
        if any(bool(c.get("summary_reused")) for c in calls):
            _record(buckets, "summary_reuse", "correct")
        else:
            _record(buckets, "summary_reuse", "missed")
            diagnostics.append("expected at least one call with summary_reused=true")

    if ref.get("expect_distinct_provenance"):
        if len(calls) >= 2:
            prov_sigs = [
                (
                    c.get("site"),
                    tuple(
                        (
                            p.get("role"),
                            p.get("va"),
                            _norm_reg(p.get("register")),
                            p.get("detail"),
                        )
                        for p in (c.get("provenance") or [])
                    ),
                )
                for c in calls
            ]
            # Require both sites to have provenance and distinct per-site provenance records.
            if all(len(sig[1]) > 0 for sig in prov_sigs) and len({sig[1] for sig in prov_sigs}) == len(calls):
                _record(buckets, "summary_reuse", "correct")
            else:
                _record(buckets, "summary_reuse", "wrong")
                diagnostics.append(f"expected distinct non-empty provenance per site, got {prov_sigs}")
        else:
            _record(buckets, "summary_reuse", "missed")
            diagnostics.append("fewer than 2 calls for provenance check")

    # 3. Nested composition (`nested_calls` + `dependencies`)
    if ref.get("expect_nested_composition"):
        composed = [
            s
            for s in summaries
            if len(s.get("nested_calls") or []) > 0
            and len(s.get("dependencies") or []) > 0
            and all(dep in by_callee for dep in (s.get("dependencies") or []))
        ]
        min_nested = ref.get("min_nested_summaries", 1)
        if len(composed) >= min_nested:
            _record(buckets, "nested_composition", "correct")
        else:
            _record(buckets, "nested_composition", "missed")
            diagnostics.append(
                f"expected >= {min_nested} summaries with nested_calls & resolved dependencies, got {len(composed)}"
            )

    # 4. Argument pointer memory writes
    for exp_w in ref.get("expected_memory_writes", []):
        want_dir = exp_w["direction"].lower()
        want_base = _norm_reg(reg_for_slot[exp_w["base_slot"]])
        want_off = exp_w["offset"]
        want_bits = exp_w["width_bits"]
        want_ver = exp_w["verified"]
        matched = False
        wrong_found = False
        for s in summaries:
            mem = s.get("memory") or {}
            if mem.get("kind") != "Proven":
                continue
            for eff in mem.get("effects") or []:
                if (
                    str(eff.get("direction", "")).lower() == want_dir
                    and _norm_reg(eff.get("base_register")) == want_base
                    and eff.get("offset") == want_off
                    and eff.get("width_bits") == want_bits
                ):
                    if bool(eff.get("verified")) == want_ver:
                        matched = True
                    else:
                        wrong_found = True
        if matched:
            _record(buckets, "arg_memory_writes", "correct")
        elif wrong_found:
            _record(buckets, "arg_memory_writes", "wrong")
            diagnostics.append(
                f"memory write {want_base}+{want_off}:{want_bits} found with wrong verified flag"
            )
        else:
            _record(buckets, "arg_memory_writes", "missed")
            diagnostics.append(f"missing proven memory write {want_base}+{want_off}:{want_bits}")

    # 5. Competing alias write barrier in caller
    if ref.get("expect_caller_memory_barrier"):
        if calls and all(bool(c.get("memory_barrier")) for c in calls):
            _record(buckets, "alias_barriers", "correct")
        else:
            _record(buckets, "alias_barriers", "missed")
            diagnostics.append(f"expected caller memory_barrier=true on alias write call, got {calls}")

    # 6. Callee-saved preservation
    if "expected_preserved_regs" in ref:
        matching_summaries = [s for s in summaries if s.get("status") == "Verified"]
        if not matching_summaries:
            _record(buckets, "callee_saved_preservation", "missed")
            diagnostics.append("no Verified helper summary for preservation check")
        else:
            # Find the helper summary that has expected preserved/clobbered registers.
            ok_helper = False
            for s in matching_summaries:
                pres = _norm_reg_set(s.get("preserved_regs"))
                clob = _norm_reg_set(s.get("clobbered_regs"))
                want_pres = _norm_reg_set(ref.get("expected_preserved_regs"))
                want_clob = _norm_reg_set(ref.get("expected_clobbered_regs"))
                bad_clob = _norm_reg_set(ref.get("forbidden_clobbered_regs"))
                bad_pres = _norm_reg_set(ref.get("forbidden_preserved_regs"))
                if (
                    want_pres <= pres
                    and want_clob <= clob
                    and not (bad_clob & clob)
                    and not (bad_pres & pres)
                ):
                    ok_helper = True
                    break
            if ok_helper:
                _record(buckets, "callee_saved_preservation", "correct")
            else:
                _record(buckets, "callee_saved_preservation", "wrong")
                diagnostics.append(
                    f"callee preservation mismatch: got {[{'p': s.get('preserved_regs'), 'c': s.get('clobbered_regs')} for s in matching_summaries]}"
                )

    # 7. Negative controls (self_recursion, mutual_recursion, unresolved_indirect_call, budget_exhaustion_chain)
    if ref.get("category") == "negative_controls":
        if ref.get("expect_indirect_unresolved"):
            if len(calls) != 1:
                _record(buckets, "negative_controls", "wrong")
                diagnostics.append(f"expected 1 indirect call, got {len(calls)}")
            else:
                c = calls[0]
                status_l = str(c.get("status", "")).lower()
                ok = (
                    c.get("target") is None
                    and not bool(c.get("verified"))
                    and bool(c.get("memory_barrier"))
                    and ("unresolved" in status_l or "indirect" in status_l)
                )
                if ok:
                    _record(buckets, "negative_controls", "correct")
                else:
                    _record(buckets, "negative_controls", "wrong")
                    diagnostics.append(f"invalid indirect call record: {c}")

            if ref.get("forbid_verified_summaries"):
                bad_summaries = [
                    s
                    for s in summaries
                    if s.get("status") == "Verified" or len(s.get("preserved_regs") or []) > 0
                ]
                if bad_summaries:
                    _record(buckets, "negative_controls", "extra", len(bad_summaries))
                    diagnostics.append(f"invented verified/preserved summary for indirect call: {bad_summaries}")
        else:
            want_status = ref["expected_negative_status"]
            min_neg = ref.get("min_negative_summaries", 1)
            neg_summaries = [s for s in summaries if s.get("status") == want_status]
            if len(neg_summaries) < min_neg:
                _record(buckets, "negative_controls", "missed", min_neg - len(neg_summaries))
                diagnostics.append(
                    f"expected >= {min_neg} {want_status} summaries, got {len(neg_summaries)}"
                )
            else:
                _record(buckets, "negative_controls", "correct")

            for s in neg_summaries:
                if ref.get("require_empty_preserved_regs") and (s.get("preserved_regs") or []):
                    _record(buckets, "negative_controls", "extra", len(s.get("preserved_regs") or []))
                    diagnostics.append(
                        f"forged preserved_regs on {want_status} callee {s.get('callee')}: {s.get('preserved_regs')}"
                    )
                if ref.get("require_unknown_memory_barrier"):
                    if (s.get("memory") or {}).get("kind") != "UnknownBarrier":
                        _record(buckets, "negative_controls", "wrong")
                        diagnostics.append(
                            f"expected UnknownBarrier on {want_status} callee {s.get('callee')}, got {s.get('memory')}"
                        )
                if ref.get("require_nonempty_clobbers") and not (s.get("clobbered_regs") or []):
                    _record(buckets, "negative_controls", "wrong")
                    diagnostics.append(
                        f"expected conservative non-empty clobbered_regs on {want_status} callee {s.get('callee')}"
                    )

            # Check calls remain unverified.
            if ref.get("require_unverified_calls"):
                for c in calls:
                    if bool(c.get("verified")):
                        _record(buckets, "negative_controls", "wrong")
                        diagnostics.append(f"negative control call marked verified: {c}")
                    if not bool(c.get("memory_barrier")):
                        _record(buckets, "negative_controls", "missed")
                        diagnostics.append(f"negative control call missing memory_barrier: {c}")
            if ref.get("require_unverified_negative_calls"):
                neg_callees = {s.get("callee") for s in neg_summaries}
                for c in calls:
                    if c.get("target") in neg_callees or c.get("summary_status") == want_status:
                        if bool(c.get("verified")):
                            _record(buckets, "negative_controls", "wrong")
                            diagnostics.append(f"{want_status} call marked verified: {c}")
                        if not bool(c.get("memory_barrier")):
                            _record(buckets, "negative_controls", "missed")
                            diagnostics.append(f"{want_status} call missing memory_barrier: {c}")

    # 8 & 9. LLIL non-fatal continuation and opaque barriers
    if "llil" in ref:
        spec = ref["llil"]
        cat = ref["category"]
        opaque_n = llil.get("opaque_instructions", 0)
        cont_n = llil.get("continued_after_opaque", 0)
        lifted_n = llil.get("lifted_instructions", 0)
        barriers = llil.get("barriers") or []

        if opaque_n >= spec["min_opaque_instructions"]:
            _record(buckets, cat, "correct")
        else:
            _record(buckets, cat, "missed")
            diagnostics.append(
                f"expected opaque_instructions >= {spec['min_opaque_instructions']}, got {opaque_n}"
            )

        if cont_n >= spec["min_continued_after_opaque"]:
            _record(buckets, cat, "correct")
        else:
            _record(buckets, cat, "wrong")
            diagnostics.append(
                f"expected continued_after_opaque >= {spec['min_continued_after_opaque']}, got {cont_n}"
            )

        if lifted_n >= spec["min_lifted_instructions"]:
            _record(buckets, cat, "correct")
        else:
            _record(buckets, cat, "missed")
            diagnostics.append(
                f"expected lifted_instructions >= {spec['min_lifted_instructions']}, got {lifted_n}"
            )

        want_mnem = spec["required_barrier_mnemonic"].lower()
        matching_barriers = [
            b for b in barriers if str(b.get("mnemonic", "")).lower() == want_mnem
        ]
        if not matching_barriers:
            _record(buckets, cat, "missed")
            diagnostics.append(f"missing barrier for mnemonic {want_mnem}, got {barriers}")
        else:
            b = matching_barriers[0]
            b_clob = _norm_reg_set(b.get("clobbered_regs"))
            req_clob = _norm_reg_set(spec.get("required_barrier_clobbers"))
            forb_clob = _norm_reg_set(spec.get("forbidden_barrier_clobbers"))
            ok = True
            if not (req_clob <= b_clob):
                ok = False
                _record(buckets, cat, "missed")
                diagnostics.append(
                    f"barrier {want_mnem} missing clobbers {sorted(req_clob - b_clob)}"
                )
            if forb_clob & b_clob:
                ok = False
                _record(buckets, cat, "extra", len(forb_clob & b_clob))
                diagnostics.append(
                    f"barrier {want_mnem} over-clobbered {sorted(forb_clob & b_clob)}"
                )
            if spec.get("require_clobbers_flags") and not bool(b.get("clobbers_flags")):
                ok = False
                _record(buckets, cat, "wrong")
                diagnostics.append(f"barrier {want_mnem} missing clobbers_flags=true")
            if spec.get("require_nonfatal") and bool(b.get("fatal_control")):
                ok = False
                _record(buckets, cat, "wrong")
                diagnostics.append(f"barrier {want_mnem} wrongly marked fatal_control=true")
            if ok:
                _record(buckets, cat, "correct")

    return {
        "baseline_unsupported": False,
        "buckets": buckets,
        "diagnostics": diagnostics,
    }


def run_cli_prediction(cli: Path, fixture_path: Path) -> dict[str, Any]:
    """Run `<cli> <fixture> calls --summaries --json`, handling pre-R4.17 baselines cleanly."""
    p = subprocess.run(
        [str(cli), str(fixture_path), "calls", "--summaries", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    if p.returncode != 0:
        stderr = (p.stderr or "").strip()
        if (
            "--summaries" in stderr
            or "unexpected argument" in stderr
            or "unrecognized subcommand" in stderr
            or "unknown option" in stderr
            or "unknown flag" in stderr
        ):
            return {"baseline_unsupported": True, "stderr": stderr}
        raise RuntimeError(f"CLI failed ({p.returncode}) on {fixture_path}: {stderr}")
    return json.loads(p.stdout)


def _aggregate_buckets(results: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    totals = {cat: _empty_bucket() for cat in SCORE_CATEGORIES}
    for r in results:
        for cat, counts in r["buckets"].items():
            for k, v in counts.items():
                totals[cat][k] += v
    return totals


def self_test() -> None:
    ref = json.loads(Path(__file__).with_name("reference.json").read_text(encoding="utf-8"))
    by_name = {c["archetype"]: c for c in ref["cases"]}

    # 1. Forged preservation on recursive callee must be caught.
    forged_rec = {
        "root": 0x2000,
        "abi": "sysv_amd64",
        "analysis_version": 1,
        "llil": {},
        "summaries": [
            {
                "callee": 0x2006,
                "abi": "sysv_amd64",
                "status": "Recursive",
                "preserved_regs": ["rbx"],
                "clobbered_regs": ["rax"],
                "memory": {"kind": "UnknownBarrier", "effects": []},
                "nested_calls": [0x2006],
                "dependencies": [0x2006],
                "opaque_barriers": 0,
            }
        ],
        "calls": [
            {
                "site": 0x2000,
                "target": 0x2006,
                "resume": 0x2005,
                "status": "Recursive",
                "verified": False,
                "summary_status": "Recursive",
                "summary_reused": False,
                "memory_barrier": True,
                "provenance": [],
            }
        ],
    }
    r1 = score_prediction(forged_rec, by_name["self_recursion"], "sysv_amd64")
    assert r1["buckets"]["negative_controls"]["extra"] == 1, "failed to catch forged preservation"

    # 2. Missing alias barrier on competing_alias_write must be caught.
    missing_barrier = {
        "root": 0x2000,
        "abi": "sysv_amd64",
        "analysis_version": 1,
        "llil": {},
        "summaries": [
            {
                "callee": 0x2020,
                "abi": "sysv_amd64",
                "status": "Verified",
                "preserved_regs": [],
                "clobbered_regs": [],
                "memory": {
                    "kind": "Proven",
                    "effects": [
                        {
                            "direction": "write",
                            "base_register": "rdi",
                            "offset": 8,
                            "width_bits": 32,
                            "site": 0x2020,
                            "verified": True,
                        }
                    ],
                },
                "nested_calls": [],
                "dependencies": [],
                "opaque_barriers": 0,
            }
        ],
        "calls": [
            {
                "site": 0x2010,
                "target": 0x2020,
                "resume": 0x2015,
                "status": "Verified",
                "verified": True,
                "summary_status": "Verified",
                "summary_reused": False,
                "memory_barrier": False,
                "provenance": [],
            }
        ],
    }
    r2 = score_prediction(missing_barrier, by_name["competing_alias_write"], "sysv_amd64")
    assert r2["buckets"]["alias_barriers"]["missed"] == 1, "failed to catch missing alias barrier"

    # 3. Truncated block with continued_after_opaque == 0 must be caught.
    truncated_llil = {
        "root": 0x2000,
        "abi": "sysv_amd64",
        "analysis_version": 1,
        "llil": {
            "total_instructions": 5,
            "lifted_instructions": 1,
            "opaque_instructions": 1,
            "continued_after_opaque": 0,
            "barriers": [
                {
                    "va": 0x2003,
                    "mnemonic": "cpuid",
                    "stop": "OpaqueEffect",
                    "clobbered_regs": ["rax", "rbx", "rcx", "rdx"],
                    "clobbers_flags": True,
                    "memory_barrier": False,
                    "writes_rsp": False,
                    "fatal_control": False,
                }
            ],
        },
        "summaries": [],
        "calls": [],
    }
    r3 = score_prediction(truncated_llil, by_name["opaque_nonfatal_continue"], "sysv_amd64")
    assert r3["buckets"]["llil_nonfatal_continuation"]["wrong"] == 1, "failed to catch truncated block"

    # 4. Missing clobbers_flags on cpuid barrier must be caught.
    no_flags_barrier = {
        "root": 0x2000,
        "abi": "win64",
        "analysis_version": 1,
        "llil": {
            "total_instructions": 6,
            "lifted_instructions": 5,
            "opaque_instructions": 1,
            "continued_after_opaque": 3,
            "barriers": [
                {
                    "va": 0x2006,
                    "mnemonic": "cpuid",
                    "stop": "OpaqueEffect",
                    "clobbered_regs": ["rax", "rbx", "rcx", "rdx"],
                    "clobbers_flags": False,
                    "memory_barrier": False,
                    "writes_rsp": False,
                    "fatal_control": False,
                }
            ],
        },
        "summaries": [],
        "calls": [],
    }
    r4 = score_prediction(no_flags_barrier, by_name["opaque_clobber_barrier"], "win64")
    assert r4["buckets"]["llil_opaque_barriers"]["wrong"] == 1, "failed to catch missing clobbers_flags"

    # 5. Baseline unsupported payload must be reported cleanly without crashing.
    r5 = score_prediction({"baseline_unsupported": True}, by_name["shared_callee_diamond"], "sysv_amd64")
    assert r5["baseline_unsupported"] is True, "failed to flag baseline_unsupported"
    assert all(
        v == 0 for counts in r5["buckets"].values() for v in counts.values()
    ), "baseline_unsupported should score 0"

    # 6. Valid mock payload across multiple archetypes must pass 100% with zero wrong/extra/missed.
    valid_diamond = {
        "root": 0x2000,
        "abi": "sysv_amd64",
        "analysis_version": 1,
        "llil": {},
        "summaries": [
            {
                "callee": 0x2020,
                "abi": "sysv_amd64",
                "status": "Verified",
                "preserved_regs": [],
                "clobbered_regs": ["rax"],
                "memory": {"kind": "None", "effects": []},
                "nested_calls": [],
                "dependencies": [],
                "opaque_barriers": 0,
            }
        ],
        "calls": [
            {
                "site": 0x2000,
                "target": 0x2020,
                "resume": 0x2005,
                "status": "Verified",
                "verified": True,
                "summary_status": "Verified",
                "summary_reused": False,
                "memory_barrier": False,
                "provenance": [{"role": "arg", "va": 0x2000, "register": "rdi", "detail": "entry arg1"}],
            },
            {
                "site": 0x200B,
                "target": 0x2020,
                "resume": 0x2010,
                "status": "Verified",
                "verified": True,
                "summary_status": "Verified",
                "summary_reused": True,
                "memory_barrier": False,
                "provenance": [{"role": "arg", "va": 0x2008, "register": "rdi", "detail": "copied from rsi"}],
            },
        ],
    }
    r6 = score_prediction(valid_diamond, by_name["shared_callee_diamond"], "sysv_amd64")
    assert all(
        r6["buckets"][cat]["wrong"] == 0
        and r6["buckets"][cat]["extra"] == 0
        and r6["buckets"][cat]["missed"] == 0
        for cat in SCORE_CATEGORIES
    ), f"valid diamond payload failed: {r6}"
    assert r6["buckets"]["verified_summaries"]["correct"] == 1
    assert r6["buckets"]["summary_reuse"]["correct"] == 3

    print("R4.17 scorer self-test passed (6/6 controls verified)")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--cli", type=Path)
    ap.add_argument("--fixtures", type=Path)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()

    if args.self_test:
        self_test()
        return

    assert args.cli and args.fixtures and args.out
    manifest = json.loads((args.fixtures / "manifest.json").read_text(encoding="utf-8"))
    ref_data = json.loads(Path(__file__).with_name("reference.json").read_text(encoding="utf-8"))
    ref_by_arch = {c["archetype"]: c for c in ref_data["cases"]}

    # Step 1: Collect and save all predictions BEFORE consulting reference.json.
    predictions: dict[str, dict[str, Any]] = {}
    for item in manifest:
        fpath = args.fixtures / item["file"]
        predictions[item["id"]] = run_cli_prediction(args.cli, fpath)

    # Step 2: Score saved predictions against withheld references.
    per_case = []
    unsupported_count = 0
    for item in manifest:
        scored = score_prediction(predictions[item["id"]], ref_by_arch[item["archetype"]], item["abi"])
        if scored["baseline_unsupported"]:
            unsupported_count += 1
        per_case.append(
            {
                "id": item["id"],
                "archetype": item["archetype"],
                "abi": item["abi"],
                "sha256": item["sha256"],
                "baseline_unsupported": scored["baseline_unsupported"],
                "buckets": scored["buckets"],
                "diagnostics": scored["diagnostics"],
            }
        )

    totals = _aggregate_buckets(per_case)
    cli_sha = hashlib.sha256(args.cli.read_bytes()).hexdigest()
    report = {
        "schema": "revium-r417-score-v1",
        "cli_sha256": cli_sha,
        "fixture_count": len(manifest),
        "baseline_unsupported_count": unsupported_count,
        "totals": totals,
        "cases": per_case,
    }
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Scored {len(manifest)} stripped fixtures (unsupported={unsupported_count}): {json.dumps(totals)}")


if __name__ == "__main__":
    main()
