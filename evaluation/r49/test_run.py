"""Check byte-range validation and accounting without the held-out inputs."""

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
import run as runner


def elf(*segments):
    header_size = runner.ELF_HEADER.size
    entry_size = runner.PROGRAM_HEADER.size
    ident = b"\x7fELF\x02\x01\x01".ljust(16, b"\0")
    header = runner.ELF_HEADER.pack(ident, 3, 62, 1, 0, header_size, 0, 0,
                                    header_size, entry_size, len(segments), 0, 0, 0)
    table = b"".join(runner.PROGRAM_HEADER.pack(*segment) for segment in segments)
    return (header + table).ljust(256, b"\0") + b"0123456789abcdef"


class FunctionByteTests(unittest.TestCase):
    executable = (1, 5, 256, 0x1000, 0, 16, 24, 1)

    def test_maps_exact_bytes_at_executable_boundary(self):
        data = elf(self.executable)
        self.assertEqual(runner.function_bytes(data, runner.load_segments(data), 0x100C, 4), b"cdef")

    def test_rejects_unbacked_or_ambiguous_ranges(self):
        invalid = [
            (elf(self.executable), 0x100C, 5),  # Zero-filled tail.
            (elf(self.executable), 0x0FFF, 2),  # Starts outside the segment.
            (elf(self.executable), 0x1000, 0),
            (elf(self.executable, (1, 4, 264, 0x1002, 0, 4, 4, 1)), 0x1000, 4),
            (elf((1, 4, 256, 0x1000, 0, 16, 16, 1)), 0x1000, 4),
            (elf((1, 5, 256, 0x1000, 0, 4, 4, 1), (1, 5, 260, 0x1004, 0, 4, 4, 1)), 0x1000, 8),
        ]
        for data, address, size in invalid:
            with self.subTest(address=address, size=size), self.assertRaises(ValueError):
                runner.function_bytes(data, runner.load_segments(data), address, size)

    def test_rejects_truncated_header_or_file_range(self):
        data = elf(self.executable)
        for truncated in (data[:32], data[:64], data[:-1]):
            with self.subTest(size=len(truncated)), self.assertRaises(ValueError):
                runner.load_segments(truncated)

    def test_requires_symbol_info_and_disallows_duplicate_exports(self):
        with patch.object(runner, "run", return_value=b"calc T 1004 a\nignored R 2000 4\n"):
            self.assertEqual(runner.symbols(Path("fixture.so"), {"calc"}), {"calc": (0x1004, 10)})
        invalid_outputs = (b"", b"calc T 1004\n", b"calc T 1004 a\ncalc T 1004 a\n")
        for output in invalid_outputs:
            with self.subTest(output=output), patch.object(runner, "run", return_value=output):
                with self.assertRaises(ValueError):
                    runner.symbols(Path("fixture.so"), {"calc"})

    def test_dedup_keeps_all_rows_and_conflicting_outcomes(self):
        def member(name, level, status):
            return {"family": "C", "symbol": name, "optimization": level, "status": status}

        # The same bytes can appear with different results at different addresses.
        groups = {
            b"same": [member("a", 1, "correct"), member("a", 2, "unsupported"),
                      member("b", 1, "correct")],
            b"other": [member("b", 2, "correct")],
        }
        counted = runner.summarize_bytes(groups)
        self.assertEqual((counted["rows"], counted["unique"], counted["duplicate_rows"]), (4, 2, 2))
        self.assertEqual(counted["same_symbol_o1_o2_pairs"], 1)
        self.assertEqual(counted["unique_totals"]["mixed"], 1)
        self.assertEqual(counted["unique_totals"]["correct"], 1)
        self.assertEqual(counted["duplicate_groups"][0]["rows"], groups[b"same"])


if __name__ == "__main__":
    unittest.main()
