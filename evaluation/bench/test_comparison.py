"""Validate the measured three-tool study without installed analyzers."""
import json
import unittest

from run_comparison import (
    COMPARISON, SNAPSHOT, ghidra_row, index_rows, kuna_row, summary, validate,
)


class ComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.snapshot = json.loads(SNAPSHOT.read_text())

    def setUp(self):
        self.data = json.loads(COMPARISON.read_text())
        self.lua = self.data["images"]["lua"]

    def test_reconcile(self):
        self.assertEqual(summary(self.data, self.snapshot), self.data["summary"])
        pairs = [(r, self.data["images"][r["image"]]["rows"][r["va"]])
                 for r in self.snapshot["full_corpus"]["rows"]]
        self.assertEqual(len(pairs), 840)
        self.assertEqual(sum(x["kuna"]["status"] == "exact" for _, x in pairs), 840)
        self.assertEqual(sum(x["ghidra"]["status"] == "exact" for _, x in pairs), 828)
        self.assertEqual(sum(x["ghidra"]["status"] == "parent" for _, x in pairs), 12)
        self.assertEqual(sum(x["ghidra"]["created"] for _, x in pairs), 277)
        gaps = [r for r, x in pairs if r["status"] == "partial"
                and x["kuna"]["status"] == x["ghidra"]["status"] == "exact"]
        self.assertEqual(len(gaps), 509)
        self.assertEqual(sum(r["size"] > 256 for r in gaps), 196)
        guards = [(r, x) for r, x in pairs if x["guard_tail"]]
        self.assertEqual(len(guards), 132)
        self.assertTrue(all(r["status"] == "partial" for r, _ in guards))
        self.assertEqual(sum(x["kuna"]["guard_visible_off"] for _, x in guards), 130)
        self.assertIn("__stack_chk_fail", self.lua["rows"]["0x403500"]["kuna"]["guard_example"])

    def test_duplicate_or_substituted_address(self):
        for vas in ([1, 1], [1], [1, 3]):
            with self.assertRaises(ValueError):
                index_rows([dict(address=v) for v in vas], "address", [1, 2])

    def test_error_with_text_gets_no_credit(self):
        row = kuna_row(dict(address=5, error="timeout", code="partial", warnings=[]), 1, set())
        self.assertEqual(row["status"], "error")
        self.assertFalse(row["auto"])

    def test_empty_and_parent_body(self):
        row = dict(va=42, c_code=" ", decompile_ok=True, found_exact=True,
                   created_on_demand=False, warning_count=0)
        self.assertEqual(ghidra_row(row, set())["status"], "error")
        row.update(found_exact=False, c_code="body", containing_va="0x20", status="merged_into_parent")
        self.assertEqual(ghidra_row(row, set())["status"], "parent")

    def test_corrupt_image_identity(self):
        self.lua["sha256"] = "mismatch"
        with self.assertRaises(ValueError):
            validate(self.data, self.snapshot)

    def test_catalog_precedes_creation(self):
        self.lua["starts"]["ghidra"] = []
        with self.assertRaises(ValueError):
            validate(self.data, self.snapshot)

    def test_false_exact_credit(self):
        parent = next(r["ghidra"] for r in self.lua["rows"].values() if r["ghidra"]["parent"])
        parent["status"] = "exact"
        with self.assertRaises(ValueError):
            validate(self.data, self.snapshot)
