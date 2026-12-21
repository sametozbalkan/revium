"""Check entry-relative frame evidence against frozen listings and exact fixture layouts."""

from collections import Counter
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "r413"))
import study  # noqa: E402

HERE = Path("target/r414")
load = study.prior.load


def run(cli, image, *args):
    return study.paths.r49.run([str(cli), str(image), *args])


def fixture(cli, pe, calls):
    name = "frame" + ("-call" if calls else "") + ("-pe" if pe else "")
    image = HERE / (name + ".bin")
    root = 0x140001000 if pe else 0x2000
    if not calls:
        expected = [
            (0, "Save", 0, -8, -8), (1, "Establish", -8, -8, None),
            (4, "Allocate", -8, -24, None), (8, "Write", -24, -24, -12),
            (11, "Read", -24, -24, -12), (14, "Release", -24, -8, None),
            (18, "Restore", -8, 0, -8), (19, "Return", 0, 0, None),
        ]
    elif pe:
        expected = [
            (0, "Save", 0, -8, -8), (1, "Allocate", -8, -40, None),
            (5, "Call", -40, -40, None), (10, "Release", -40, -8, None),
            (14, "Restore", -8, 0, -8), (15, "Return", 0, 0, None),
        ]
    else:
        expected = [
            (0, "Save", 0, -8, -8), (1, "Call", -8, -8, None),
            (6, "Restore", -8, 0, -8), (7, "Return", 0, 0, None),
        ]
    frame = json.loads(run(cli, image, "memory", "--json"))["frame"]
    assert frame == json.loads(run(cli, image, "memory", "--local", "--json"))["frame"]
    assert frame["balanced"] and ("Windows" in frame["abi"]) == pe
    events = frame["events"]
    assert [(e["site"] - root, e["action"], e["before"], e["after"], e["slot"])
            for e in events] == expected
    assert events[-2]["save"] == root
    assert events[-2]["register"] == events[0]["register"] == ("rbx" if calls else "rbp")
    doc = json.loads(run(cli, image, "explain", "--json"))
    assert "Ready" in doc["flow"]
    lines = run(cli, image, "pseudocode", "--c-like").decode().splitlines()
    rows = [m for line in lines if (m := study.paths.c.ROW.fullmatch(line))]
    assert rows[0][1] == hex(root)
    assert {int(a, 16) for m in rows for a in m[1].split(", ")} == set(map(int, doc["graph"]["lines"]))
    body = [m[2] for m in rows[1:-1] if not m[2].startswith("//")]
    assert body == (["uint32_t value0 = arg1;", "return value0;"] if calls else [
        "uint32_t saved0 = store_le32(entry_rsp-12, arg1);",
        "uint32_t value1 = read_u32(saved0, 0);", "return value1;",
    ])
    return name, dict(sha256=study.paths.r49.digest(image), events=len(events), sites=len(doc["graph"]["lines"]))


def compare(base, candidate, label, dest):
    left = load(HERE / "original.json")
    right = load(HERE / (label + ".json"))
    assert left["images"] == right["images"]
    a = study.measure(base, "base414", (HERE / "original.json").resolve())
    b = study.measure(candidate, label, (HERE / (label + ".json")).resolve())
    for name in ("r48", "r49"):
        old, new = a["compiler"][name], b["compiler"][name]
        assert old == new and set(new["combined"].values()) == {"correct"}
    for image in ("lua", "minigzip", "control"):
        for k in ("image", "matches", "reference", "found", "truncated", "spurious", "unknown"):
            assert a[image][k] == b[image][k]
        if image != "control":
            for old, new in zip(a[image]["rows"], b[image]["rows"], strict=True):
                assert all(old[k] == new[k] for k in ("start", "name", "decoded", "local_count"))
                assert all(old[k] <= new[k] for k in ("modeled", "linked", "local_modeled")), (old, new)
    progress = []
    counts = Counter()
    for old, new in zip(left["rows"], right["rows"], strict=True):
        assert all(old[k] == new[k] for k in ("root", "image", "count", "name"))
        assert set(old["modeled"]) <= set(new["modeled"]), old["name"]
        image = Path("target/r410") / new["image"]
        args = ["--local", "--start", hex(new["root"]), "--json"]
        report = json.loads(run(candidate, image, "explain", *args))
        view = json.loads(run(candidate, image, "memory", *args))
        events = view["frame"]["events"]
        lines = report["graph"]["lines"]
        assert len(lines) == new["count"]
        index = {e["site"]: e for e in events}
        assert list(index) == sorted(set(index)) and len(index) == len(events)
        for event in events:
            assert str(event["site"]) in lines
            if event["save"] is not None:
                saved = index[event["save"]]
                assert saved["action"] == "Save" and event["action"] == "Restore"
                assert (saved["slot"], saved["register"]) == (event["slot"], event["register"])
        counts.update(e["action"] for e in events)
        if (old["first"] or "").startswith("push "):
            first = old["opaque"][0]
            tracked = first in new["modeled"]
            if tracked:
                assert index[first]["action"] == "Save"
            else:
                assert first == new["opaque"][0] and not view["frame"]["balanced"]
                assert any(e["action"] == "Unknown" for e in events)
            progress.append(dict(image=new["image"], name=new["name"], save=hex(first),
                                 instruction=old["first"], tracked=tracked, slot=index.get(first, {}).get("slot"),
                                 issue=next((e["detail"] for e in events if e["action"] == "Unknown"), None),
                                 next_site=hex(new["opaque"][0]) if new["opaque"] else None,
                                 next_instruction=new["first"], balanced=view["frame"]["balanced"],
                                 saves=sum(e["action"] == "Save" for e in events),
                                 restores=sum(e["action"] == "Restore" for e in events)))
    assert len(progress) == 20
    assert sum(r["tracked"] for r in progress) >= 19
    demos = dict(fixture(candidate, pe, calls) for pe in (False, True) for calls in (False, True))
    print(counts, Counter((r["next_instruction"] or "-").split()[0] for r in progress))
    with dest.open("x") as out:
        json.dump(dict(r413=a, r414=b, events=counts, prologues=progress, fixtures=demos), out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    base, candidate, label, dest = sys.argv[1:]
    compare(Path(base), Path(candidate), label, Path(dest))
