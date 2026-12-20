"""Compare paired observations. Keep program failures distinct from partial results."""
import json
from pathlib import Path
import sys


def read(path):
    return json.loads(path.read_text())


def check_programs(root):
    for name in ("lua", "minigzip"):
        pair = [read(root / f"paired{version}-{name}.json") for version in ("49", "410")]
        if name == "minigzip":
            for version, result in zip(("49", "410"), pair):
                original = read(root / f"first{version}-{name}.json")
                for key in ("catalog", "selection"):
                    original.pop(key)
                assert original == {k: v for k, v in result.items() if k not in ("catalog", "selection")}
        before, after = pair
        assert before["image"] == after["image"] and before["reference"] == after["reference"]
        for result in pair:
            rows = result["rows"]
            assert len(rows) == 32 and len({r["start"] for r in rows}) == 32
            assert result["matches"] + result["misses"] == result["reference"]
            assert result["found"] == result["matches"] + result["unknown"] + len(result["spurious"])
            assert not result["error"] and result["linked"] == sum(r.get("linked", False) for r in rows)
            partial = sum("partial" in r for r in rows)
            failed = sum("error" in r for r in rows)
            assert result["linked"] + partial + failed == len(rows)
            print(name, result["cli"][:10], result["matches"], "matched,", result["linked"],
                  "linked,", partial, "partial,", failed, "failed")
        for a, b in zip(before["rows"], after["rows"]):
            assert (a["name"], a["start"]) == (b["name"], b["start"])
            assert not a.get("linked") or b.get("linked")
            if "decoded" in a:
                assert a["decoded"] == b["decoded"] and a["modeled"] <= b["modeled"]


def compiler(folder):
    result = read(folder / "report.json")
    printed = read(folder / "printed.json")
    key = lambda row: (row["family"], row["optimization"], row["symbol"])
    rendered = {key(r): r["status"] for r in printed["rows"]}
    rows = {}
    for build in result["builds"]:
        for row in build["rows"]:
            k = key(dict(build, symbol=row["symbol"]))
            rows[k] = (row["function_sha256"], row["status"], rendered[k])
    assert len(rows) == len(rendered) == 24
    print(folder.name, sum(r[1] == "correct" for r in rows.values()), "SSA,",
          sum(r[2] == "correct" for r in rows.values()), "printed")
    return result, rows


def check_compiler(prefix, candidate):
    for corpus in ("r48", "r49"):
        (a, old), (b, new) = [compiler(Path("target/r49") / f"{label}-{corpus}")
                              for label in (prefix, candidate)]
        for key in ("source_sha256", "runner_sha256", "vectors"):
            assert a[key] == b[key]
        for key, row in old.items():
            assert row[0] == new[key][0]
            for i in (1, 2):
                assert new[key][i] != "incorrect"
                if row[i] == "correct":
                    assert new[key][i] == "correct", key


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Checks require normal Python assertion mode")
    check_programs(Path(sys.argv[1]))
    if len(sys.argv) > 2:
        check_compiler(*sys.argv[2:])
