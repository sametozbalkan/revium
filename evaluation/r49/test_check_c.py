"""Exercise the independent checker with synthetic source-linked projections."""

import sys
import unittest

sys.dont_write_bytecode = True

from check_c import Unscored, parse_program, score_program


def projection(*statements, blocks=1):
    header = f"C-like pseudocode    Blocks {blocks}    2 / 2 modeled\n"
    lines = ["0x1000              uint32_t sub_1000(uint32_t arg1, uint32_t arg2) {"]
    lines.extend(f"0x1000, 0x1003      {statement}" for statement in statements)
    lines.append("0x1003              }")
    return (header + "\n".join(lines)).encode("ascii")


def parsed(*statements, blocks=1):
    return parse_program(projection(*statements, blocks=blocks), 0x1000, {0x1000, 0x1003}, blocks)


class ProjectionTests(unittest.TestCase):
    def test_rotates_selects_and_unsigned_comparisons(self):
        program = parsed("bool test7 = (arg1 <= arg2);",
                         "uint32_t value9 = rotate_left32(arg1, arg2);",
                         "return select32(test7, value9, rotate_right32(arg1, arg2));")
        expected = {(0, 0): 0, (1, 33): 2, (7, 32): 7, (0x80000001, 1): 0xC0000000}
        result = score_program(program, lambda a, b: expected[a, b], tuple(expected))
        self.assertEqual(result, {"status": "correct", "vectors": 4})
        result = score_program(program, lambda _, __: 0x80000000, [(1, 1)])
        self.assertEqual(result, {"status": "incorrect", "inputs": [1, 1], "actual": 2,
                                  "expected": 0x80000000})

    def test_full_width_product_for_binding_and_inline_form(self):
        for statements in (
            ("uint64_t wide3 = mul_wide32(arg1, arg2);", "return upper32(wide3);"),
            ("return upper32(mul_wide32(arg1, arg2));",),
        ):
            result = score_program(parsed(*statements), lambda _, __: 0xFFFFFFFE,
                                   [(0xFFFFFFFF, 0xFFFFFFFF)])
            self.assertEqual(result, {"status": "correct", "vectors": 1})
        program = parsed("uint64_t wide3 = mul_wide32(arg1, arg2);",
                         "return (uint32_t)wide3 ^ upper32(wide3);")
        result = score_program(program, lambda _, __: 0xFFFFFFFF, [(0xFFFFFFFF, 0xFFFFFFFF)])
        self.assertEqual(result, {"status": "correct", "vectors": 1})

    def test_wraps_at_word_width_and_uses_logical_right_shift(self):
        program = parsed("return ((arg1 + 1u) >> 1u) ^ (0u - arg2);")
        expected = {0xFFFFFFFF: 0xFFFFFFFF, 0x80000001: 0xBFFFFFFE}
        result = score_program(program, lambda a, _: expected[a], [(a, 1) for a in expected])
        self.assertEqual(result, {"status": "correct", "vectors": 2})

    def test_rejects_python_only_and_unsupported_syntax(self):
        for expr in ("__import__(arg1)", "arg1.__class__", "(arg1 if arg2 else 0u)",
                     "read_byte(arg1)", "upper32(arg1)", "01u",
                     "select32(arg1 & arg2 == 0u, arg1, arg2)", "(1u, 2u)"):
            with self.subTest(expr=expr), self.assertRaises(Unscored):
                parsed(f"return {expr};")
        program = parsed("return select32(((arg1 & arg2) == 0u), 4u, 5u);")
        self.assertEqual(score_program(program, lambda _, __: 4, [(1, 2)])["status"], "correct")

    def test_refuses_unbounded_shift_and_multiblock_output(self):
        program = parsed("return arg1 << arg2;")
        with self.assertRaisesRegex(Unscored, "shift count"):
            score_program(program, lambda _, __: 0, [(1, 0xFFFFFFFF)])
        with self.assertRaisesRegex(Unscored, "control flow"):
            parsed("goto block_1003;", "return arg1;", blocks=2)

    def test_guarded_paths(self):
        branch = ["if ((arg1 < arg2)) {", "return arg1;", "} else {", "return arg2;", "}"]
        cases = [(1, 2), (2, 1), (1, 1)]
        self.assertEqual(score_program(parsed(*branch, blocks=3), min, cases)["status"], "correct")
        self.assertEqual(score_program(parsed(*branch, blocks=3), max, cases)["status"], "incorrect")
        with self.assertRaises(Unscored):
            parsed(*branch, "return 9u;", blocks=3)

    def test_zero_trip_loop_and_timeout(self):
        code = ["if ((arg1 == 0u)) {", "return arg2;", "}", "uint32_t value1 = arg1;",
                "for (;;) {", "uint32_t value2 = (value1 - 1u);", "if ((value2 == 0u)) {",
                "return value1;", "}", "value1 = value2;", "}"]
        loop = parsed(*code, blocks=4)
        result = score_program(loop, lambda a, b: 1 if a else b, [(0, 7), (12, 8)])
        self.assertEqual(result["status"], "correct")
        with self.assertRaisesRegex(Unscored, "iterations"):
            score_program(loop, lambda *_: 1, [(65, 8)])
        code[-2] = "value1 = value1;"
        with self.assertRaises(Unscored):
            parsed(*code, blocks=4)

    def test_unsigned_division_rejects_zero(self):
        program = parsed("return div32(arg1, arg2);")
        self.assertEqual(score_program(program, lambda _, __: 0x7FFFFFFF,
                                       [(0xFFFFFFFF, 2)])["status"], "correct")
        with self.assertRaisesRegex(Unscored, "zero divisor"):
            score_program(program, lambda _, __: 0, [(1, 0)])

    def test_rejects_wrong_entry_or_source_link(self):
        data = projection("return arg1;")
        with self.assertRaisesRegex(ValueError, "entry address"):
            parse_program(data, 0x1001, {0x1000, 0x1003}, 1)
        with self.assertRaisesRegex(ValueError, "source address"):
            parse_program(data, 0x1000, {0x1000, 0x1002}, 1)


if __name__ == "__main__":
    unittest.main()
