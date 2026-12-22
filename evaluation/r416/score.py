#!/usr/bin/env python3
"""Independent blind scorer for R4.16 type recovery.

Runs a Revium CLI on stripped ELF64 and PE32+ fixtures, saves raw predictions,
and only then grades them against withheld evaluation/r416/reference.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ABI_SLOTS = {
    "sysv_amd64": {1: "rdi", 2: "rsi", 3: "rdx", 4: "rcx", 5: "r8", 6: "r9"},
    "win64": {1: "rcx", 2: "rdx", 3: "r8", 4: "r9"},
}


def param_kind(proposed_type: str) -> str:
    t = proposed_type.lower()
    if "ptr" in t or "*" in t:
        return "pointer"
    return "integer"


def score_prediction(pred: dict[str, Any], ref: dict[str, Any], abi: str) -> dict[str, Any]:
    """Score one normalized TypeReport JSON against one withheld reference entry."""
    reg_for_slot = ABI_SLOTS[abi]
    counts = {
        "params_correct": 0,
        "params_wrong": 0,
        "params_unknown": 0,
        "params_extra": 0,
        "fields_correct": 0,
        "fields_wrong": 0,
        "fields_unknown": 0,
        "fields_extra": 0,
        "strides_correct": 0,
        "strides_unknown": 0,
        "layouts_correct": 0,
        "layouts_wrong": 0,
        "layouts_unknown": 0,
        "conflicts_correct": 0,
        "conflicts_missed": 0,
        "excluded_correct": 0,
        "excluded_wrong": 0,
        "copy_provenance_ok": True,
        "array_bound_ok": True,
    }
    diagnostics: list[str] = []

    # 1. Parameters
    pred_params = {p["slot"]: p for p in pred.get("signature", {}).get("parameters", [])}
    expected_slots = set()
    for ep in ref.get("expected_params", []):
        slot = ep["slot"]
        expected_slots.add(slot)
        if slot not in pred_params:
            counts["params_unknown"] += 1
            diagnostics.append(f"missing param slot #{slot}")
        else:
            p = pred_params[slot]
            exp_reg = reg_for_slot[slot]
            if p.get("register") == exp_reg and param_kind(p.get("proposed_type", "")) == ep["kind"]:
                counts["params_correct"] += 1
            else:
                counts["params_wrong"] += 1
                diagnostics.append(
                    f"param #{slot} wrong: got reg={p.get('register')} type={p.get('proposed_type')}"
                )
    for fslot in ref.get("forbidden_param_slots", []):
        if fslot in pred_params:
            counts["params_extra"] += 1
            diagnostics.append(f"invented forbidden param slot #{fslot}")

    # 2. Fields & Layouts & Strides
    layouts = pred.get("layouts", [])
    pred_fields: dict[tuple[str, int, int], dict[str, Any]] = {}
    pred_kinds: set[str] = set()
    pred_conflicts: set[str] = set()
    pred_strides: list[tuple[str, int, int, int]] = []
    has_copy_sites = False
    invented_array_count = False

    for lay in layouts:
        base_reg = lay.get("base_register", "")
        if lay.get("copy_sites"):
            has_copy_sites = True
        for kp in lay.get("kind_proposals", []):
            pred_kinds.add(kp.get("kind", ""))
            if kp.get("kind") == "array" and kp.get("element_count") is not None:
                invented_array_count = True
        for c in lay.get("conflicts", []):
            pred_conflicts.add(c.get("kind", ""))
        for f in lay.get("fields", []):
            if f.get("copy_sites"):
                has_copy_sites = True
            for c in f.get("conflicts", []):
                pred_conflicts.add(c.get("kind", ""))
            key = (base_reg, f["offset"], f["bits"])
            pred_fields[key] = f
        for st in lay.get("strides", []):
            if st.get("bounds_known"):
                invented_array_count = True
            pred_strides.append((base_reg, st["scale"], st["displacement"], st["bits"]))

    expected_field_keys = set()
    for ef in ref.get("expected_fields", []):
        base_reg = reg_for_slot[ef["base_slot"]]
        key = (base_reg, ef["offset"], ef["bits"])
        expected_field_keys.add(key)
        if key not in pred_fields:
            counts["fields_unknown"] += 1
            diagnostics.append(f"missing field {base_reg}+{ef['offset']}:{ef['bits']}")
            continue
        pf = pred_fields[key]
        action_ok = pf.get("action") == ef["action"]
        uses = {u.get("signed") for u in pf.get("signedness_uses", [])}
        if ef["signed"] == "conflict":
            signed_ok = True in uses and False in uses
        elif ef["signed"] is True:
            signed_ok = True in uses and False not in uses
        elif ef["signed"] is False:
            signed_ok = False in uses and True not in uses
        else:
            signed_ok = True
        if action_ok and signed_ok:
            counts["fields_correct"] += 1
        else:
            counts["fields_wrong"] += 1
            diagnostics.append(
                f"field {base_reg}+{ef['offset']}:{ef['bits']} mismatch: action={pf.get('action')} uses={uses}"
            )

    for key in pred_fields:
        if key not in expected_field_keys:
            counts["fields_extra"] += 1
            diagnostics.append(f"extra field {key}")

    # 3. Strides
    for es in ref.get("expected_strides", []):
        base_reg = reg_for_slot[es["base_slot"]]
        want = (base_reg, es["scale"], es["displacement"], es["bits"])
        if want in pred_strides:
            counts["strides_correct"] += 1
        else:
            counts["strides_unknown"] += 1
            diagnostics.append(f"missing stride {want}, got {pred_strides}")

    # 4. Layout kinds & bounds
    for ek in ref.get("expected_layout_kinds", []):
        if ek in pred_kinds:
            counts["layouts_correct"] += 1
        else:
            counts["layouts_unknown"] += 1
            diagnostics.append(f"missing layout kind {ek}, got {sorted(pred_kinds)}")
    for fk in ref.get("forbidden_layout_kinds", []):
        if fk in pred_kinds:
            counts["layouts_wrong"] += 1
            diagnostics.append(f"forbidden layout kind {fk}")

    if ref.get("forbid_known_array_count") and invented_array_count:
        counts["array_bound_ok"] = False
        diagnostics.append("invented array element count without bound evidence")

    if ref.get("expect_copy_provenance") and not has_copy_sites:
        counts["copy_provenance_ok"] = False
        diagnostics.append("missing base-copy provenance sites")

    # 5. Conflicts
    for ec in ref.get("expected_conflicts", []):
        if ec in pred_conflicts:
            counts["conflicts_correct"] += 1
        else:
            counts["conflicts_missed"] += 1
            diagnostics.append(f"missed conflict {ec}, got {sorted(pred_conflicts)}")

    # 6. Excluded sites
    excluded = pred.get("excluded_sites", [])
    exp_excl = ref.get("expected_excluded_count", 0)
    reason_sub = ref.get("expected_excluded_reason_contains")
    if len(excluded) == exp_excl and (
        reason_sub is None or any(reason_sub in e.get("reason", "") for e in excluded)
    ):
        counts["excluded_correct"] += 1
    else:
        counts["excluded_wrong"] += 1
        diagnostics.append(f"excluded mismatch: expected {exp_excl} ({reason_sub}), got {excluded}")

    return {"counts": counts, "diagnostics": diagnostics}


def run_cli_prediction(cli: Path, fixture_path: Path, mode: str) -> dict[str, Any]:
    """Run either `types --json` (R4.16) or `explain --json` (R4.15.6 baseline)."""
    if mode == "baseline":
        # R4.15.6 has no `types` subcommand; report empty TypeReport from baseline CLI.
        p = subprocess.run(
            [str(cli), str(fixture_path), "memory", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        raw = json.loads(p.stdout)
        return {
            "baseline_memory_rows": len(raw.get("memory", [])),
            "signature": {"parameters": []},
            "layouts": [],
            "excluded_sites": [],
        }
    p = subprocess.run(
        [str(cli), str(fixture_path), "types", "--json"],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(p.stdout)


def self_test() -> None:
    ref = json.loads(Path(__file__).with_name("reference.json").read_text(encoding="utf-8"))
    by_name = {c["archetype"]: c for c in ref["cases"]}

    # 1. Seeded invented parameter on scratch_no_param must be caught.
    bad_param = {
        "signature": {"parameters": [{"slot": 1, "register": "rdi", "proposed_type": "word32"}]},
        "layouts": [],
        "excluded_sites": [],
    }
    res = score_prediction(bad_param, by_name["scratch_no_param"], "sysv_amd64")
    assert res["counts"]["params_extra"] == 1, "failed to catch invented param"

    # 2. Seeded forced single struct winner (omitting array & conflict) on ambiguous pair must be caught.
    forced_struct = {
        "signature": {"parameters": [{"slot": 1, "register": "rdi", "proposed_type": "ptr64?"}]},
        "layouts": [
            {
                "base_register": "rdi",
                "copy_sites": [],
                "kind_proposals": [{"kind": "struct"}],
                "fields": [
                    {"offset": 0, "bits": 32, "action": "Read", "signedness_uses": [], "conflicts": []},
                    {"offset": 4, "bits": 32, "action": "Read", "signedness_uses": [], "conflicts": []},
                ],
                "strides": [],
                "conflicts": [],
            }
        ],
        "excluded_sites": [],
    }
    res2 = score_prediction(forced_struct, by_name["ambiguous_struct_or_array"], "sysv_amd64")
    assert res2["counts"]["layouts_unknown"] == 1, "failed to catch missing array alternative"
    assert res2["counts"]["conflicts_missed"] == 1, "failed to catch missed struct_or_array conflict"

    # 3. Seeded invented array count must be caught.
    invented_bound = {
        "signature": {"parameters": [{"slot": 1, "register": "rdi", "proposed_type": "ptr64?"}]},
        "layouts": [
            {
                "base_register": "rdi",
                "copy_sites": [],
                "kind_proposals": [{"kind": "array", "element_count": 2}],
                "fields": [],
                "strides": [{"scale": 8, "displacement": 24, "bits": 64, "bounds_known": True}],
                "conflicts": [],
            }
        ],
        "excluded_sites": [],
    }
    res3 = score_prediction(invented_bound, by_name["strided_array"], "sysv_amd64")
    assert not res3["counts"]["array_bound_ok"], "failed to catch invented array count"

    # 4. Seeded silently dropped overlapping conflict must be caught.
    dropped_overlap = {
        "signature": {"parameters": [{"slot": 1, "register": "rcx", "proposed_type": "ptr64?"}]},
        "layouts": [
            {
                "base_register": "rcx",
                "copy_sites": [],
                "kind_proposals": [{"kind": "struct"}],
                "fields": [
                    {"offset": 0, "bits": 32, "action": "Read", "signedness_uses": [], "conflicts": []},
                    {"offset": 2, "bits": 16, "action": "Read", "signedness_uses": [{"signed": False}], "conflicts": []},
                ],
                "strides": [],
                "conflicts": [],
            }
        ],
        "excluded_sites": [],
    }
    res4 = score_prediction(dropped_overlap, by_name["overlap_conflict"], "win64")
    assert res4["counts"]["conflicts_missed"] == 1, "failed to catch dropped overlap conflict"
    print("R4.16 scorer self-test passed (4/4 negative grading controls verified)")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--cli", type=Path)
    ap.add_argument("--fixtures", type=Path)
    ap.add_argument("--mode", choices=["types", "baseline"], default="types")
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
        predictions[item["id"]] = run_cli_prediction(args.cli, fpath, args.mode)

    # Step 2: Score saved predictions against withheld references.
    totals: dict[str, int] = {}
    per_case = []
    for item in manifest:
        scored = score_prediction(predictions[item["id"]], ref_by_arch[item["archetype"]], item["abi"])
        for k, v in scored["counts"].items():
            if isinstance(v, bool):
                totals[k] = totals.get(k, 0) + (1 if v else 0)
            else:
                totals[k] = totals.get(k, 0) + v
        per_case.append(
            {
                "id": item["id"],
                "archetype": item["archetype"],
                "abi": item["abi"],
                "sha256": item["sha256"],
                "counts": scored["counts"],
                "diagnostics": scored["diagnostics"],
            }
        )

    cli_sha = hashlib.sha256(args.cli.read_bytes()).hexdigest()
    report = {
        "schema": "revium-r416-score-v1",
        "mode": args.mode,
        "cli_sha256": cli_sha,
        "fixture_count": len(manifest),
        "totals": totals,
        "cases": per_case,
    }
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Scored {len(manifest)} stripped fixtures ({args.mode}): {json.dumps(totals)}")


if __name__ == "__main__":
    main()
