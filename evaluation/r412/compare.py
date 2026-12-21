"""Measure first opaque instruction by address in the frozen local selections."""

from collections import Counter
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "r410"))
from measure import ROOT, references, run, select, sha  # noqa: E402


def sample(cli, image, inspect_memory):
    symbols = references(image)
    for address in select(symbols):
        data, _, error = run(cli, image, "explain", "--local", "--start", hex(address), "--json")
        if error:
            raise ValueError(error)
        doc = json.loads(data)
        lines = doc["graph"]["lines"]
        steps = {s["source"]["va"]: s["raw"] for t in doc["traces"].values() for s in t["steps"]}
        assert len(steps) + sum(t.get("skipped", 0) for t in doc["traces"].values()) == len(lines)
        opaque = sorted(a for a, op in steps.items() if "Opaque" in op)
        deferred = (
            {
                "StackInput",
                "DirectCall",
                "Field32",
                "WriteField32",
                "Field64",
                "WriteField64",
                "NarrowField",
                "SignedField",
                "Quotient32",
            }
            if "Partial" in doc["flow"]
            else set()
        )
        modeled = sorted(
            a
            for a, op in steps.items()
            if "Opaque" not in op and not (isinstance(op, dict) and deferred.intersection(op))
        )
        row = dict(
            image=image.name,
            name=symbols[address][1],
            root=address,
            count=len(lines),
            modeled=modeled,
            opaque=opaque,
            first=lines[str(opaque[0])]["text"] if opaque else None,
        )
        if inspect_memory:
            raw, _, error = run(cli, image, "memory", "--local", "--start", hex(address), "--json")
            assert not error, error
            view = json.loads(raw)
            assert view["root"] == address and view["local"]
            assert view["partial"] == doc["flow"].get("Partial")
            sites = [r["site"] for r in view["accesses"]]
            assert sites == sorted(set(sites)) and set(sites) <= set(map(int, lines))
            for access in view["accesses"]:
                assert access["bits"] in (8, 16, 32, 64)
                if access["verified"]:
                    assert access["site"] in modeled and not view["partial"]
                if access["kind"] == "Decoded":
                    assert not access["verified"] and access["data"] is None
            row["memory"] = Counter(r["kind"] for r in view["accesses"])
            row["verified"] = sum(r["verified"] for r in view["accesses"])
        yield row


def main(cli, output, previous=None):
    images = [ROOT / name for name in ("lua", "minigzip")]
    rows = [row for image in images for row in sample(cli, image, previous is not None)]
    assert len(rows) == 64
    report = dict(cli=sha(cli), images=list(map(sha, images)), rows=rows)
    if previous:
        base = json.loads(previous.read_text())
        assert base["images"] == report["images"]
        for a, b in zip(base["rows"], rows, strict=True):
            assert all(a[k] == b[k] for k in ("image", "root", "count", "name"))
            assert set(a["modeled"]) <= set(b["modeled"]), b
        print(sum((Counter(r["memory"]) for r in rows), Counter()), sum(r["verified"] for r in rows))
    with output.open("x") as out:
        json.dump(report, out, indent=2)
    print(Counter(row["first"].split()[0] if row["first"] else "-" for row in rows))
    print(sum(len(row["modeled"]) for row in rows), "/", sum(row["count"] for row in rows))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    main(*map(Path, sys.argv[1:]))
