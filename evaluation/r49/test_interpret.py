"""Checks independent of the generated compiler specimens."""
import unittest

from interpret import Unscored, evaluate, expression, score


class InterpreterTest(unittest.TestCase):
    def test_dead_merge_does_not_invent_a_word(self):
        merge = {"output": {"id": 1}, "incoming": {"10": {"Input": 0}}}
        nodes = {10: {"phis": [], "body": [], "exit": {"Next": 20}},
                 20: {"phis": [merge], "body": [], "exit": {"Return": {"Input": 7}}}}
        self.assertEqual(evaluate(nodes, 10, 123, 456), 123)
        nodes[20]["exit"] = {"Return": {"Def": 1}}
        with self.assertRaises(Unscored):
            evaluate(nodes, 10, 123, 456)

    def test_exceptional_dividend_never_produces_a_result(self):
        self.assertEqual(expression({"Quotient32": [19, 0, 6]}, int), 3)
        for args in ([1, 0, 0], [0, 1, 1]):
            with self.assertRaises(ValueError):
                expression({"Quotient32": args}, int)

    def test_bounded_walk(self):
        nodes = {1: {"phis": [], "body": [], "exit": {"Next": 1}}}
        with self.assertRaises(Unscored):
            evaluate(nodes, 1, 0, 0)

    def test_first_disagreement_and_partial_reason(self):
        node = {"start": 1, "phis": [], "body": [], "exit": {"Return": {"Input": 6}}}
        report = {"graph": {"root": 1}, "flow": {"Ready": {"nodes": [node]}}}
        pairs = [(0, 0), (3, 2), (1, 0)]
        result = score(report, 1, max, pairs)
        self.assertEqual(result, {"status": "incorrect", "inputs": [3, 2],
                                  "expected": 3, "actual": 2})
        report["flow"] = {"Partial": "missing evidence"}
        self.assertEqual(score(report, 1, max, pairs),
                         {"status": "unsupported", "reason": "missing evidence"})
