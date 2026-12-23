"""Offline checks using the frozen release snapshot and simulated probe failures."""
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from corpus import HISTORY_DIR
from full_corpus import outcome, summarize, sweep, validate_snapshot
from run_revium import measure_reference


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
