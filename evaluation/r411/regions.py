"""Compare the original reachable listings with explicit function-local queries."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "r410"))
from measure import ROOT, references, run, select, sha


def query(cli, image, *args):
    data, _, error = run(cli, image, *args)
    if error:
        raise RuntimeError(error)
    return json.loads(data)


def compare(image, candidate, original, base_sha):
    # Both labels use the R4.10 harness and unchanged program identities.
    def load(label):
        return json.loads((ROOT / f"{label}-{image.name}.json").read_text())

    baseline, current = load("replay410"), load("final411")
    assert baseline["cli"] == base_sha and current["cli"] == sha(candidate)
    for key in ("image", "matches", "misses", "spurious", "unknown", "reference",
                "found", "truncated", "error"):
        assert baseline[key] == original[key] == current[key], key
    assert not current["error"]
    assert baseline["rows"] == original["rows"]
    assert len(current["rows"]) == len(baseline["rows"]) == 32
    for old, new in zip(baseline["rows"], current["rows"]):
        assert (old["name"], old["start"]) == (new["name"], new["start"])
        assert old["decoded"] == new["decoded"] and new["modeled"] >= old["modeled"]
        assert not old.get("linked") or new.get("linked")
        assert "error" not in new
    return {key: current[key] for key in ("matches", "misses", "linked", "modeled", "decoded")}


def program(cli, image, base_sha):
    reference = Path(__file__).resolve().parents[1] / "r410" / "results"
    original = json.loads((reference / f"paired410-{image.name}.json").read_text())
    assert original["image"] == sha(image)
    assert [int(r["start"], 16) for r in original["rows"]] == select(references(image))
    replay = compare(image, cli, original, base_sha)
    rows = []
    for old in original["rows"]:
        offset = ["--start", old["start"], "--json"]
        whole = query(cli, image, "explain", *offset)
        local = query(cli, image, "explain", "--local", *offset)
        overview = query(cli, image, "calls", "--local", *offset)
        root = int(old["start"], 16)
        graph = local["graph"]
        assert graph["root"] == overview["root"] == whole["graph"]["root"] == root
        assert len(graph["lines"]) == overview["instructions"]
        # Derive the expected set by walking the old expanded edges, skipping
        # every call and data edge. Shared targets may still be branch destinations.
        expanded = whole["graph"]
        successors = {}
        for e in expanded["edges"]:
            if e["kind"] not in ("Call", "Data") and e["to"] is not None:
                successors.setdefault(e["from"], []).append(e["to"])
        seen, todo = set(), [root]
        while todo:
            va = todo.pop()
            if va in seen or str(va) not in expanded["lines"]:
                continue
            seen.add(va)
            todo.extend(successors.get(va, ()))
        assert seen == set(map(int, graph["lines"]))
        for key, line in graph["lines"].items():
            assert line["owners"] == [root]
            assert line["bytes"] == expanded["lines"][key]["bytes"]
        sites = {r["site"]: r for r in overview["sites"]}
        calls = {e["from"]: e["to"] for e in expanded["edges"]
                 if e["kind"] == "Call" and e["from"] in seen}
        assert len(sites) == len(overview["sites"]) and calls == {s: r["target"] for s, r in sites.items()}
        for site, row in sites.items():
            assert not row["verified"] and not row["inputs"] and row["result"] is None
            assert row["resume"] == site + len(graph["lines"][str(site)]["bytes"])
            for write in row["setup"]:
                assert write["site"] in seen and write["site"] < site
            if row["resume_read"] is not None:
                assert row["resume_read"] in seen and row["resume_read"] >= row["resume"]
        if calls:
            assert "Partial" in local["flow"]
        assert len(expanded["lines"]) == old["decoded"]
        rows.append(dict(start=old["start"], expanded=old["decoded"], local=len(seen),
                         setup=sum(bool(r["setup"]) for r in sites.values()),
                         reads=sum(r["resume_read"] is not None for r in sites.values()),
                         calls=len(calls), indirect=sum(t is None for t in calls.values()),
                         fallback=expanded.get("local_only", False), gaps=len(graph["gaps"])))
    summary = {k: sum(r[k] for r in rows) for k in ("expanded", "local", "calls", "setup", "reads", "indirect", "fallback", "gaps")}
    summary["with_calls"] = sum(bool(r["calls"]) for r in rows)
    summary["smaller"] = sum(r["local"] < r["expanded"] for r in rows)
    print(image.name, summary)
    return dict(image=sha(image), replay=replay, totals=summary, rows=rows)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("normal Python assertion mode required")
    candidate = Path(sys.argv[1]).resolve()
    results = {"cli": sha(candidate), "baseline": sha(Path(sys.argv[3]))}
    for name in ("lua", "minigzip"):
        results[name] = program(candidate, ROOT / name, results["baseline"])
    with Path(sys.argv[2]).open("x") as out:
        json.dump(results, out, indent=2)
