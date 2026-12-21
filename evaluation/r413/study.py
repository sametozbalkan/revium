"""Compare matched R4.12 and R4.13 evidence. Keep historical and focused scores distinct."""

from collections import Counter
import json
from pathlib import Path
import re
import sys

import grid
import paths

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "r412"))
import results as prior  # noqa: E402

HERE = Path("target/r413")


def projection(cli, image, row, family, cases, pairs):
    args = ["--start", hex(row["address"])]
    graph = json.loads(paths.r49.run([cli, str(image), "explain", *args, "--json"]))["graph"]
    text = paths.r49.run([cli, str(image), "pseudocode", *args, "--c-like"])
    if text.startswith(b"Partial analysis"):
        return dict(status="unsupported")
    code = [m for line in text.decode("ascii").splitlines() if (m := paths.c.ROW.fullmatch(line))]
    origins = {int(a, 16) for m in code for a in m[1].split(", ")}
    assert origins == set(map(int, graph["lines"]))
    stats = dict(
        sites=len(origins),
        duplicate_rows=sum(len(a) != len(set(a)) for a in (m[1].split(", ") for m in code)),
        labels=sum(bool(re.fullmatch(r"block_[0-9a-f]+:", m[2])) for m in code),
        jumps=text.count(b"goto block_"),
        merges=text.count(b"phi("),
    )
    if stats["duplicate_rows"]:
        return dict(**stats, status="unscored", reason="duplicate origins")
    try:
        stats.update(paths.verify(cli, image, args, dict(cases[family])[row["symbol"]], pairs))
    except paths.c.Unscored as err:
        stats.update(status="unscored", reason=str(err))
    return stats


def measure(exe, label, source):
    cli = str(exe.resolve(strict=True))
    root = Path("target/r49")
    tables = prior.check_corpus(cli, root / (label + "-r49"))
    byte_tables = grid.check_corpus(cli, root / (label + "-r48"))
    out = prior.collect(HERE / source, label, tables if label == "final413" else [])
    for name, extra in [("r48", byte_tables), ("r49", tables)]:
        folder = root / (label + "-" + name)
        cases, pairs = paths.r49.load_corpus(name)
        summary = out["compiler"][name]
        scores = {
            f"{r['symbol']}-O{r['optimization']}": r["status"]
            for r in prior.load(folder / "printed.json")["rows"]
        }
        focus = {f"{r['symbol']}-O{r['optimization']}": r for r in extra}
        assert len(scores) == 24 and len(focus) == 2
        for build in prior.load(folder / "report.json")["builds"]:
            family, level = build["family"], build["optimization"]
            image = folder / f"{family}-O{level}" / "fixture.so"
            assert paths.r49.digest(image) == build["sha256"]
            for row in build["rows"]:
                if row["symbol"] in paths.CASES[name]:
                    key = f"{row['symbol']}-O{level}"
                    assert key not in focus
                    focus[key] = projection(cli, image, row, family, cases, pairs)
        assert len(focus) == 2 + 2 * len(paths.CASES[name])
        for key, check in focus.items():
            if key.startswith(("rust_grid_choice-", "studio_palette-")):
                assert check["status"] == "correct" and scores[key] == "unscored"
            assert scores[key] in ("unsupported", "unscored")
            scores[key] = check["status"]
            if check["status"] == "correct":
                assert check["vectors"] == len(pairs)
        summary.update(focused=focus, combined=scores)
    return out


def main(base, candidate, dest):
    old = measure(base, "base413", "original.json")
    new = measure(candidate, "final413", "final.json")
    checks = {}
    for name in ("r48", "r49"):
        a, b = old["compiler"][name], new["compiler"][name]
        assert all(a[k] == b[k] for k in ("checker", "runner", "sources", "vectors"))
        assert a["combined"].keys() == b["combined"].keys()
        assert set(b["combined"].values()) == {"correct"}
        print(name, Counter(a["combined"].values()), Counter(b["combined"].values()))
        rows = paths.corpus(str(candidate), Path("target/r49/final413-" + name))
        for key, row in rows.items():
            assert all(b["focused"][key][k] == v for k, v in row.items())
            if a["focused"][key]["status"] != "unsupported":
                assert a["focused"][key]["sites"] == row["sites"]
            assert all(b["focused"][key][m] == 0 for m in ("labels", "jumps", "merges", "duplicate_rows"))
        checks.update(rows)
    for name in ("lua", "minigzip", "control"):
        for k in ("image", "matches", "reference", "found", "truncated", "spurious", "unknown"):
            assert old[name][k] == new[name][k]
        if name != "control":
            for a, b in zip(old[name]["rows"], new[name]["rows"], strict=True):
                assert all(a[k] == b[k] for k in ("start", "name", "decoded", "local_count"))
                assert all(a[k] <= b[k] for k in ("modeled", "linked", "local_modeled"))
    examples = paths.fixtures(str(candidate), HERE)
    assert {**checks, **examples} == prior.load(HERE / "paths.json")
    with dest.open("x") as f:
        json.dump(dict(r412=old, r413=new, examples=examples), f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    main(*map(Path, sys.argv[1:]))
