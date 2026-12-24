#!/usr/bin/env python3
"""Compare two schema-v2 benchmark snapshots across all 840 frozen reference starts."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True

from full_corpus import diff_sweeps, format_diff

__all__ = ["diff_sweeps", "format_diff", "main"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path, help="Earlier schema-v2 snapshot JSON")
    parser.add_argument("after", type=Path, help="Later schema-v2 snapshot JSON")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON diff")
    args = parser.parse_args(argv)

    before_snapshot = json.loads(args.before.read_text(encoding="utf-8"))
    after_snapshot = json.loads(args.after.read_text(encoding="utf-8"))
    try:
        diff = diff_sweeps(before_snapshot, after_snapshot)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(diff, indent=2))
    else:
        print(format_diff(diff))
    return 0


if __name__ == "__main__":
    sys.exit(main())
