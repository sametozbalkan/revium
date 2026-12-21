"""Match R4.14 and R4.15 selections and follow each previously recorded blocker."""

from collections import Counter
import json
from pathlib import Path
import sys

from words import HERE, check, frames, run, study


def compare(base, candidate, label, dest):
    load = study.prior.load
    left, right = HERE / "original.json", HERE / (label + ".json")
    old, new = load(left), load(right)
    assert old["images"] == new["images"]
    assert [old["cli"], new["cli"]] == [study.paths.r49.digest(p) for p in (base, candidate)]
    a = study.measure(base, "base415", left.resolve())
    b = study.measure(candidate, label, right.resolve())
    for key in ("r48", "r49"):
        assert a["compiler"][key] == b["compiler"][key]
        assert set(b["compiler"][key]["combined"].values()) == {"correct"}
        assert b["compiler"][key]["ssa"]["correct"] == 24
    for image in ("lua", "minigzip", "control"):
        for k in ("image", "matches", "reference", "found", "truncated", "spurious", "unknown"):
            assert a[image][k] == b[image][k]
        if image == "control":
            assert b[image]["truncated"]
            continue
        for x, y in zip(a[image]["rows"], b[image]["rows"], strict=True):
            assert all(x[k] == y[k] for k in ("start", "name", "decoded", "local_count"))
            assert all(x[k] <= y[k] for k in ("modeled", "linked", "local_modeled")), (x, y)

    prior = load(Path(__file__).resolve().parents[1] / "r414/results.json")
    tracked = {(r["image"], r["name"]): r for r in prior["prologues"] if r["tracked"]}
    progress = []
    for x, y in zip(old["rows"], new["rows"], strict=True):
        assert all(x[k] == y[k] for k in ("root", "image", "count", "name"))
        assert set(x["modeled"]) <= set(y["modeled"])
        marker = tracked.get((x["image"], x["name"]))
        if not marker:
            continue
        site = x["opaque"][0]
        assert marker["next_site"] == hex(site) and marker["next_instruction"] == x["first"]
        image = Path("target/r410") / x["image"]
        args = ["--local", "--start", hex(x["root"]), "--json"]
        doc = json.loads(run(candidate, image, "explain", *args))
        step, = [s for t in doc["traces"].values() for s in t["steps"] if s["source"]["va"] == site]
        effect, = step["raw"]
        assert doc["graph"]["lines"][str(site)]["text"] == x["first"]
        if effect in ("Field64", "Opaque"):
            view = json.loads(run(candidate, image, "memory", *args))
            row, = [r for r in view["accesses"] if r["site"] == site]
            parts = view["operands"][str(site)]
            assert row["kind"] == "Decoded" and not row["verified"] and row["data"] is None
            assert parts["bits"] == 64 and parts["segment"] == ("fs" if effect == "Opaque" else None)
        assert (site in y["modeled"]) == (effect in ("Move64", "Test64"))
        progress.append(dict(image=y["image"], name=y["name"], site=hex(site), instruction=x["first"],
                             effect=effect, modeled=site in y["modeled"],
                             next_site=hex(y["opaque"][0]) if y["opaque"] else None, next_instruction=y["first"]))
    counts = Counter(r["effect"] for r in progress)
    assert counts == {"Move64": 12, "Test64": 4, "Field64": 1, "Opaque": 2}, counts
    demos = dict(frames.fixture(candidate, pe, calls) for pe in (False, True) for calls in (False, True))
    result = dict(r414=a, r415=b, blockers=progress, frames=demos, words=check(candidate))
    for key in ("r414", "r415"):
        rows = result[key]["lua"]["rows"] + result[key]["minigzip"]["rows"]
        print(key, {field: sum(r[field] for r in rows) for field in
                    ("modeled", "decoded", "local_modeled", "local_count", "linked")})
    with dest.open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    base, candidate, label, dest = sys.argv[1:]
    compare(Path(base), Path(candidate), label, Path(dest))
