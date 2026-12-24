"""Offline checks using the frozen release snapshot and simulated probe failures."""
import contextlib
import copy
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from corpus import HISTORY_DIR
import diff_snapshots
from full_corpus import (
    classify_diagnostic_sites,
    diff_sweeps,
    format_diff,
    normalize_diagnostics,
    outcome,
    summarize,
    sweep,
    validate_snapshot,
)
from run_revium import analyze_revium_function, measure_reference


class FullCorpusTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = json.loads((HISTORY_DIR / "04_r4.18.3-full.json").read_text())
        self.rows = self.snapshot["full_corpus"]["rows"]

    def test_reference_and_legacy_history(self):
        for path in HISTORY_DIR.glob("*.json"):
            validate_snapshot(json.loads(path.read_text()))
        summary = summarize(self.rows)
        self.assertEqual((summary["all"]["linked"], summary["all"]["partial"]), (319, 521))
        self.assertEqual(summary["all"]["linked_with_unverified_internal_abi"], 234)
        self.assertEqual([s["linked"] for s in summary["images"].values()], [254, 65])
        self.assertEqual([summary[k]["linked"] for k in ("selected", "remaining", "over_256")],
                         [47, 272, 15])

    def test_changed_input(self):
        self.snapshot["whole_image"]["lua"]["sha256"] = "different"
        with self.assertRaises(ValueError):
            validate_snapshot(self.snapshot)

    def test_missing_row(self):
        self.rows.pop()
        with self.assertRaises(ValueError):
            validate_snapshot(self.snapshot)

    def test_duplicate_va(self):
        self.rows[1] = self.rows[0]
        with self.assertRaises(ValueError):
            validate_snapshot(self.snapshot)

    def test_lost_historical_link(self):
        row = next(r for r in self.rows if r["selected"] and r["status"] == "linked")
        row["status"] = "unlinked"
        self.snapshot["full_corpus"]["summary"] = summarize(self.rows)
        with self.assertRaises(ValueError):
            validate_snapshot(self.snapshot)

    def test_stale_total(self):
        self.snapshot["full_corpus"]["summary"]["all"]["linked"] += 1
        with self.assertRaises(ValueError):
            validate_snapshot(self.snapshot)

    def test_size_boundaries_and_unlinked(self):
        sizes = [1, 32, 33, 128, 129, 256, 257, 512, 513]
        result = dict(status="ready", all_spans_linked=False, call_provenances=[])
        rows = [outcome("lua", n, n, "f", False, result) for n in sizes]
        summary = summarize(rows)
        self.assertEqual([s["total"] for s in summary["sizes"].values()], [2, 2, 2, 2, 1])
        self.assertEqual(summary["over_256"]["total"], 3)
        self.assertEqual(summary["all"]["unlinked"], 9)
        self.assertEqual(summary["all"]["linked"], 0)

    def test_timeout_and_failed_command_stay_in_denominator(self):
        with patch("run_revium.subprocess.run", side_effect=[
                subprocess.TimeoutExpired("explain", 30),
                subprocess.CompletedProcess([], 1, "", "failed")]):
            rows = [outcome("lua", i, 5, "f", False,
                            measure_reference(Path("cli"), Path("lua"), hex(i))) for i in (1, 2)]
        s = summarize(rows)["all"]
        self.assertEqual((s["total"], s["timeout"], s["error"], s["linked"]), (2, 1, 1, 0))

    def test_sampled_results_used_once(self):
        targets = {}
        for image in ("lua", "minigzip"):
            group = [r for r in self.rows if r["image"] == image]
            targets[image] = dict(binary=image, selected=[dict(va=int(r["va"], 16))
                                                           for r in group if r["selected"]],
                                  references={int(r["va"], 16): (r["size"], r["name"]) for r in group})
        calls = []
        def probe(binary, va):
            calls.append((binary, va))
            return dict(status="partial", call_provenances=[])
        with patch("full_corpus.verify_targets"):
            results = sweep(targets, probe, self.snapshot["functions"])
        self.assertEqual(len(set(calls)), 776)
        self.assertEqual(len(calls), 776)
        self.assertEqual(results["summary"]["all"]["linked"], 47)

    def _mutate_row(self, snap, image, va, *, status, reason=None, diagnostics=None):
        row = next(r for r in snap["full_corpus"]["rows"] if r["image"] == image and r["va"] == va)
        row["status"] = status
        row["reason"] = reason
        if status == "linked":
            row["unverified_internal_abi"] = False
        if diagnostics is not None:
            row["diagnostics"] = normalize_diagnostics(diagnostics)
        elif "diagnostics" in row:
            del row["diagnostics"]
        if row["selected"]:
            fn = snap["functions"][f"{image}:{va}"]
            fn["status"] = "ready" if status == "linked" else status
            fn["ready"] = status == "linked"
            fn["all_spans_linked"] = status == "linked"
            fn["partial_reason"] = reason if status == "partial" else None
            fn["error"] = reason if status in ("error", "timeout") else None
            fn["call_provenances"] = []
            if diagnostics is not None:
                fn["diagnostics"] = diagnostics
            elif "diagnostics" in fn:
                del fn["diagnostics"]
        snap["full_corpus"]["summary"] = summarize(snap["full_corpus"]["rows"])
        return row

    def test_diff_sweeps_gained_lost_other_and_buckets(self):
        before = copy.deepcopy(self.snapshot)
        after = copy.deepcopy(self.snapshot)
        after["label"] = "r4.18.4-synth"
        after["commit"] = "deadbeef"

        gained_sel = next(r for r in before["full_corpus"]["rows"] if r["selected"] and r["status"] == "partial")
        gained_rem = next(
            r for r in before["full_corpus"]["rows"]
            if not r["selected"] and r["status"] == "partial" and r["image"] == "minigzip"
        )
        lost_sel = next(r for r in before["full_corpus"]["rows"] if r["selected"] and r["status"] == "linked")
        other_row = next(
            r for r in before["full_corpus"]["rows"]
            if not r["selected"] and r["status"] == "partial" and r["image"] == "lua"
            and r["va"] != gained_sel["va"]
        )

        self._mutate_row(
            after, gained_sel["image"], gained_sel["va"], status="linked",
            diagnostics={"resolved_by": "abi_calls", "first": {"reason": "local only", "site": None},
                         "summary": None, "abi": None},
        )
        self._mutate_row(
            after, gained_rem["image"], gained_rem["va"], status="linked",
            diagnostics={"resolved_by": "direct", "first": None, "summary": None, "abi": None},
        )
        self._mutate_row(
            after, lost_sel["image"], lost_sel["va"], status="partial", reason="frame check failed",
            diagnostics={"resolved_by": None, "first": {"reason": "frame check failed", "site": 0x403617},
                         "summary": None, "abi": {"reason": "frame check failed", "site": 0x403617}},
        )
        self._mutate_row(after, other_row["image"], other_row["va"], status="error", reason="boom")

        diff = diff_sweeps(before, after)
        self.assertEqual(diff["total"], 840)
        self.assertEqual(diff["before_linked"], 319)
        self.assertEqual(diff["after_linked"], 320)
        self.assertEqual(diff["net_delta"], 1)
        self.assertEqual(diff["selected_gained"], 1)
        self.assertEqual(diff["selected_lost"], 1)
        self.assertEqual(diff["unchanged_linked"], 318)
        self.assertEqual(diff["unchanged_non_linked"], 518)

        gained_keys = {(x["image"], x["va"]) for x in diff["gained_links"]}
        self.assertEqual(gained_keys, {(gained_sel["image"], gained_sel["va"]),
                                       (gained_rem["image"], gained_rem["va"])})
        gained_sel_entry = next(x for x in diff["gained_links"] if x["va"] == gained_sel["va"])
        self.assertEqual(gained_sel_entry["after_resolved_by"], "abi_calls")
        self.assertEqual(gained_sel_entry["before_status"], "partial")

        self.assertEqual(len(diff["lost_links"]), 1)
        lost_entry = diff["lost_links"][0]
        self.assertEqual((lost_entry["image"], lost_entry["va"]), (lost_sel["image"], lost_sel["va"]))
        self.assertEqual(lost_entry["after_abi_reason"], "frame check failed")
        self.assertEqual(lost_entry["after_abi_site"], "0x403617")

        self.assertEqual(len(diff["other_transitions"]), 1)
        other_entry = diff["other_transitions"][0]
        self.assertEqual((other_entry["before_status"], other_entry["after_status"]), ("partial", "error"))

        self.assertEqual(sum(b["net_delta"] for b in diff["by_image"].values()), 1)
        self.assertEqual(sum(b["net_delta"] for b in diff["by_size_band"].values()), 1)
        self.assertEqual(sum(b["gained"] for b in diff["by_size_band"].values()), 2)
        self.assertEqual(sum(b["lost"] for b in diff["by_size_band"].values()), 1)
        self.assertEqual(sum(b["other_transitions"] for b in diff["by_size_band"].values()), 1)

        rendered = format_diff(diff)
        self.assertIn("Gained links (2):", rendered)
        self.assertIn("Lost links (1):", rendered)
        self.assertIn("0x403617", rendered)

        with tempfile.TemporaryDirectory() as tmp:
            p_before = Path(tmp) / "before.json"
            p_after = Path(tmp) / "after.json"
            p_before.write_text(json.dumps(before), encoding="utf-8")
            p_after.write_text(json.dumps(after), encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = diff_snapshots.main([str(p_before), str(p_after), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue()), diff)

    def test_diff_sweeps_rejects_v1_and_mismatched_sets(self):
        legacy = json.loads((HISTORY_DIR / "03_r4.18.3.json").read_text())
        with self.assertRaises(ValueError):
            diff_sweeps(legacy, self.snapshot)
        with self.assertRaises(ValueError):
            diff_sweeps(self.snapshot, legacy)

        mismatched = copy.deepcopy(self.snapshot)
        mismatched["full_corpus"]["rows"].pop()
        with self.assertRaises(ValueError):
            diff_sweeps(self.snapshot, mismatched)

        swapped_ref = copy.deepcopy(self.snapshot)
        swapped_ref["full_corpus"]["reference_sha256"]["lua"] = "0" * 64
        with self.assertRaises(ValueError):
            diff_sweeps(self.snapshot, swapped_ref)

    def test_diagnostics_backward_compat_and_rollup(self):
        # Legacy snapshot without diagnostics must not gain diagnostics_summary
        legacy_summary = summarize(self.rows)
        self.assertNotIn("diagnostics_summary", legacy_summary)
        self.assertEqual(legacy_summary, self.snapshot["full_corpus"]["summary"])

        # outcome omits diagnostics when absent or None
        base_res = dict(status="partial", partial_reason="local only", call_provenances=[])
        self.assertNotIn("diagnostics", outcome("lua", 0x100, 10, "f", False, base_res))
        self.assertNotIn("diagnostics", outcome("lua", 0x100, 10, "f", False, {**base_res, "diagnostics": None}))

        # validate_snapshot rejects explicit diagnostics=None on non-selected rows (S6)
        tampered = copy.deepcopy(self.snapshot)
        non_sel = next(r for r in tampered["full_corpus"]["rows"] if not r["selected"])
        non_sel["diagnostics"] = None
        with self.assertRaises(ValueError):
            validate_snapshot(tampered)

        # Structured diagnostics with int site and None site
        rows = [
            outcome("lua", 0x100, 16, "f_direct", False, {
                "status": "ready", "all_spans_linked": True, "call_provenances": [],
                "diagnostics": {"resolved_by": "direct", "first": None, "summary": None, "abi": None},
            }),
            outcome("lua", 0x200, 48, "f_frame", False, {
                "status": "partial", "partial_reason": "local listing only, callees not expanded",
                "call_provenances": [],
                "diagnostics": {
                    "resolved_by": None,
                    "first": {"reason": "local listing only, callees not expanded", "site": None},
                    "summary": {"reason": "not a straight-line caller", "site": 0x210},
                    "abi": {"reason": "frame check failed at 0x317", "site": 0x317},
                },
            }),
            outcome("lua", 0x400, 48, "f_nosite", False, {
                "status": "partial", "partial_reason": "opaque effect at 0x410",
                "call_provenances": [],
                "diagnostics": {
                    "resolved_by": None,
                    "first": {"reason": "opaque effect at 0x410", "site": 0x410},
                    "summary": None,
                    "abi": {"reason": "call inside loop", "site": None},
                },
            }),
        ]
        self.assertEqual(rows[1]["diagnostics"]["abi"]["site"], "0x317")
        self.assertIsNone(rows[2]["diagnostics"]["abi"]["site"])

        ds = summarize(rows)["diagnostics_summary"]
        self.assertEqual(ds["rows_with_diagnostics"], 3)
        self.assertEqual(ds["resolved_by"], {"direct": 1})
        self.assertEqual(ds["first_reasons"], {
            "local listing only, callees not expanded": 1,
            "opaque effect at VA": 1,
        })
        self.assertEqual(ds["summary_reasons"], {"not a straight-line caller": 1})
        self.assertEqual(ds["abi_reasons"], {"call inside loop": 1, "frame check failed at VA": 1})
        self.assertEqual((ds["abi_site_present"], ds["abi_site_missing"]), (1, 1))

        # Full snapshot with diagnostics passes validate_snapshot
        snap = copy.deepcopy(self.snapshot)
        target = next(r for r in snap["full_corpus"]["rows"] if r["selected"] and r["status"] == "partial")
        self._mutate_row(
            snap, target["image"], target["va"], status="partial", reason=target["reason"],
            diagnostics={
                "resolved_by": None,
                "first": {"reason": target["reason"], "site": 0x4029b0},
                "summary": None,
                "abi": {"reason": "opaque effect", "site": None},
            },
        )
        validate_snapshot(snap)
        self.assertIn("diagnostics_summary", snap["full_corpus"]["summary"])

    def test_analyze_revium_captures_optional_diagnostics(self):
        exp_doc = {
            "graph": {"lines": {"4198400": "ret"}},
            "flow": {"Partial": "local listing only, callees not expanded"},
            "diagnostics": {
                "resolved_by": None,
                "first": {"reason": "local listing only, callees not expanded", "site": None},
                "summary": None,
                "abi": {"reason": "frame check failed", "site": 0x403617},
            },
        }
        with patch("run_revium.subprocess.run", side_effect=[
            subprocess.CompletedProcess([], 0, json.dumps(exp_doc), ""),
            subprocess.CompletedProcess([], 0, "Partial", ""),
        ]):
            res = analyze_revium_function(Path("cli"), Path("lua"), "0x403500")
        self.assertEqual(res["diagnostics"], exp_doc["diagnostics"])

        exp_doc_old = {"graph": {"lines": {}}, "flow": {"Partial": "local only"}}
        with patch("run_revium.subprocess.run", side_effect=[
            subprocess.CompletedProcess([], 0, json.dumps(exp_doc_old), ""),
            subprocess.CompletedProcess([], 0, "Partial", ""),
        ]):
            res_old = analyze_revium_function(Path("cli"), Path("lua"), "0x403500")
        self.assertIsNone(res_old["diagnostics"])

    def test_classify_diagnostic_sites(self):
        refs = {
            "lua": {
                0x403500: (0x50, "lua_isnumber"),
                0x403600: (0x30, "lua_isstring"),
                0x403700: (0x20, "lua_tonumber"),
            }
        }
        rows = [
            # other symbol: lua_isnumber -> 0x403617 inside lua_isstring
            outcome("lua", 0x403500, 0x50, "lua_isnumber", False, {
                "status": "partial", "partial_reason": "local only", "call_provenances": [],
                "diagnostics": {"resolved_by": None, "first": None, "summary": None,
                                "abi": {"reason": "frame check failed", "site": 0x403617}},
            }),
            # same symbol
            outcome("lua", 0x403600, 0x30, "lua_isstring", False, {
                "status": "partial", "partial_reason": "local only", "call_provenances": [],
                "diagnostics": {"resolved_by": None, "first": None, "summary": None,
                                "abi": {"reason": "opaque effect at 0x403610", "site": 0x403610}},
            }),
            # outside references
            outcome("lua", 0x403700, 0x20, "lua_tonumber", False, {
                "status": "partial", "partial_reason": "local only", "call_provenances": [],
                "diagnostics": {"resolved_by": None, "first": None, "summary": None,
                                "abi": {"reason": "unresolved edge", "site": 0x500000}},
            }),
            # missing site
            outcome("lua", 0x403800, 0x10, "lua_other", False, {
                "status": "partial", "partial_reason": "local only", "call_provenances": [],
                "diagnostics": {"resolved_by": None, "first": None, "summary": None,
                                "abi": {"reason": "call inside loop", "site": None}},
            }),
            # linked row ignored
            outcome("lua", 0x403900, 0x10, "lua_ok", False, {
                "status": "ready", "all_spans_linked": True, "call_provenances": [],
            }),
        ]
        report = classify_diagnostic_sites(rows, refs)
        self.assertEqual(report["total_partial"], 4)
        self.assertEqual(report["counts"], {
            "same_symbol": 1,
            "other_symbol": 1,
            "outside_references": 1,
            "missing_site": 1,
        })
        self.assertEqual(len(report["other_symbol_exits"]), 1)
        exit_item = report["other_symbol_exits"][0]
        self.assertEqual(exit_item["name"], "lua_isnumber")
        self.assertEqual(exit_item["owner_name"], "lua_isstring")
        self.assertEqual(exit_item["site"], "0x403617")
        self.assertEqual(exit_item["owner_va"], "0x403600")
        self.assertEqual(len(report["outside_reference_exits"]), 1)
        self.assertEqual(report["outside_reference_exits"][0]["site"], "0x500000")
