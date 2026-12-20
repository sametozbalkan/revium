"""Join matched local, expanded and compiler observations without storing binaries."""

import json
from collections import Counter
from pathlib import Path
import sys

from check_tables import check_corpus, r49

TARGET = Path("target")


def load(path):
    return json.loads(path.read_text())


def compiler(label, digest, extra):
    summary = {}
    for name in ("r48", "r49"):
        folder = TARGET / "r49" / (label + "-" + name)
        data = load(folder / "report.json")
        printed = load(folder / "printed.json")
        assert data["revium_sha256"] == digest
        assert printed["measurement_sha256"] == r49.digest(folder / "report.json")

        def key(r):
            return (r["family"], r["optimization"], r["symbol"])

        outcomes = {key(r): r["status"] for r in printed["rows"]}
        assert len(outcomes) == 24
        if name == "r49":
            for r in extra:
                assert outcomes["C++", r["optimization"], r["symbol"]] == "unscored"
                assert r["status"] == "correct" and r["vectors"] == data["vectors"]
        summary[name] = dict(
            ssa=data["totals"],
            printed=printed["totals"],
            vectors=data["vectors"],
            checker=printed["checker_sha256"],
            runner=data["runner_sha256"],
            sources=data["source_sha256"],
        )
    return summary


def collect(path, label, extra):
    report = load(path)
    rows = report["rows"]
    output = dict(cli=report["cli"], compiler=compiler(label, report["cli"], extra))
    for i, name in enumerate(("lua", "minigzip", "control")):
        whole = load(TARGET / "r410" / f"{label}-{name}.json")
        assert not whole["error"] and whole["cli"] == report["cli"]
        output[name] = {k: v for k, v in whole.items() if k not in ("rows", "opaque", "cli")}
        if name == "control":
            assert whole["truncated"]
            continue
        assert whole["image"] == report["images"][i]
        local = [r for r in rows if r["image"] == name]
        assert len(whole["rows"]) == len(local) == 32
        selected = []
        for a, b in zip(local, whole["rows"], strict=True):
            assert (hex(a["root"]), a["name"]) == (b["start"], b["name"])
            assert "error" not in b
            selected.append(
                dict(
                    start=b["start"],
                    name=a["name"],
                    linked=b.get("linked", False),
                    modeled=b["modeled"],
                    decoded=b["decoded"],
                    local_count=a["count"],
                    local_modeled=len(a["modeled"]),
                    first=a["first"],
                )
            )
        output[name]["rows"] = selected
        if extra:
            output[name]["accesses"] = sum((Counter(a["memory"]) for a in local), Counter())
            output[name]["closed_accesses"] = sum(a["verified"] for a in local)
    return output


def main(cli, out):
    extra = check_corpus(str(cli.resolve(strict=True)), TARGET / "r49/final412-r49")
    old = collect(TARGET / "r412/original.json", "base412", [])
    new = collect(TARGET / "r412/final.json", "final412", extra)
    for name in ("lua", "minigzip", "control"):
        for k in ("image", "matches", "reference", "found", "truncated", "spurious", "unknown"):
            assert old[name][k] == new[name][k]
        if name != "control":
            for a, b in zip(old[name]["rows"], new[name]["rows"], strict=True):
                assert all(a[k] == b[k] for k in ("start", "name", "decoded", "local_count"))
                assert all(a[k] <= b[k] for k in ("modeled", "linked", "local_modeled"))
                if b["linked"] and not a["linked"]:
                    print("new linked projection", b["name"])
        print(name, new[name].get("accesses"), new[name].get("closed_accesses"))
    with out.open("x") as f:
        json.dump(dict(r411=old, r412=new, independent_tables=extra), f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    main(*map(Path, sys.argv[1:]))
