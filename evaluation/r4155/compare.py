"""Replay the frozen R4.15.4 and candidate Linux CLIs on passive inputs."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from evaluation.r4154.compare import digest, local_status, printed_memory, pseudocode, query


REGISTER = r"r(?:ax|bx|cx|dx|di|si|bp|sp|[89]|1[0-5])"
COPY = re.compile(rf"mov {REGISTER}\s*,\s*{REGISTER}")
# Post-run regression controls. Checked against the encoded instructions.
# A well-formed register name alone cannot establish which input survived.
COPIED = {
    ("minigzip", 0x407020, 0x406E90): (0x406E6E, "4889f9", "4c894168", "rdi"),
    ("minigzip", 0x407020, 0x406ECB): (0x406E6E, "4889f9", "8b01", "rdi"),
    ("minigzip", 0x40AC90, 0x40ABBD): (0x40AC96, "4889f2", "803a31", "rsi"),
}
PSEUDOCODE = (
    ("Pseudocode", ()),
    ("Cross-block SSA", ("--ssa",)),
    ("C-like pseudocode", ("--c-like",)),
)


def check_evidence(evidence, site, status, listing, totals):
    assert evidence.keys() == {"status", "origin", "copies", "stop", "stop_site"}, site
    assert evidence["status"] == status[site].title(), (site, evidence)
    origin, copies, stop, stop_site = (evidence[k] for k in ("origin", "copies", "stop", "stop_site"))
    assert isinstance(copies, list) and all(type(va) is int for va in copies), (site, evidence)
    assert copies == sorted(set(copies)), (site, copies)
    for va in copies:
        instruction = listing[str(va)]["text"]
        assert COPY.fullmatch(instruction), (hex(va), instruction)

    prefix = f"    Base flow    {evidence['status']}    "
    totals["access_status"][status[site]] += 1
    if origin is not None:
        assert re.fullmatch(REGISTER, origin) and stop is None and stop_site is None, (site, evidence)
        totals["origins"][origin] += 1
        totals["origin_status"][status[site]] += 1
        if copies:
            totals["copy_status"][status[site]] += 1
            suffix = ", ".join(f"{va:#x}" for va in copies)
            return f"{prefix}entry {origin}    copies {suffix}\n"
        return f"{prefix}entry {origin}\n"

    assert isinstance(stop, str) and stop.strip(), (site, evidence)
    assert type(stop_site) is int and str(stop_site) in listing, (site, evidence)
    totals["stops"][stop] += 1
    totals["stopped_status"][status[site]] += 1
    return f"{prefix}stopped at {stop_site:#x}    {stop}\n"


def check_root(base, candidate, image, row, totals):
    def pair(command, *options):
        return [query(cli, image, row, command, *options) for cli in (base, candidate)]

    root = int(row["start"], 16)
    local, new_local = pair("explain", "--local", "--json")
    expanded, new_expanded = pair("explain", "--json")
    assert local == new_local, "local explanation changed"
    assert expanded == new_expanded, "expanded explanation changed"
    local, expanded = json.loads(local), json.loads(expanded)
    assert local["graph"]["root"] == expanded["graph"]["root"] == root
    listing = local["graph"]["lines"]
    status = local_status(local)
    counts = Counter(status.values())
    assert len(listing) == row["local_count"]
    assert counts["modeled"] == row["local_modeled"]
    totals["local"].update(counts)
    decoded = len(expanded["graph"]["lines"])
    stop = expanded["flow"].get("Partial")
    assert decoded == row["decoded"] and (stop is None) == row["linked"]
    totals["expanded"].update(modeled=row["modeled"], decoded=decoded, linked=int(stop is None))
    if stop is not None:
        reason = "opaque effect" if stop.startswith("opaque effect at ") else stop
        totals["expanded_stops"][reason] += 1
    for title, options in PSEUDOCODE:
        old, new = pair("pseudocode", *options)
        assert old == new, (title, "printed output changed")
        pseudocode(new, title, expanded, row)

    old, new = map(json.loads, pair("memory", "--local", "--json"))
    assert "base_flow" not in old and "base_flow" in new
    evidence = new.pop("base_flow")
    assert old == new, "legacy Memory JSON changed"
    assert old["root"] == root and old["local"] is True
    assert old["partial"] == local["flow"].get("Partial")
    accesses = {str(access["site"]): access for access in old["accesses"]}
    assert len(accesses) == len(old["accesses"]) and accesses.keys() <= listing.keys()
    assert old["operands"].keys() <= accesses.keys()
    assert evidence.keys() == accesses.keys(), "base-flow access sites differ"
    for (name, start, va), (copy, move, access, reg) in COPIED.items():
        if (image.name, root) == (name, start):
            assert bytes(listing[str(copy)]["bytes"]).hex() == move
            assert bytes(listing[str(va)]["bytes"]).hex() == access
            item = evidence[str(va)]
            assert item["origin"] == reg and item["copies"] == [copy], (hex(va), item)
    totals["memory"].update(
        "verified" if a["verified"] else "unverified_" + a["kind"] for a in accesses.values()
    )
    lines = {site: check_evidence(item, site, status, listing, totals) for site, item in evidence.items()}
    old_text, new_text = pair("memory", "--local")
    printed_memory(old_text, accesses, root, old["partial"])
    expected = []
    for line in old_text.splitlines(keepends=True):
        expected.append(line)
        if line.endswith(("    observation\n", "    closed flow\n")):
            site = str(int(line.split("    ", 1)[0], 16))
            expected.append(lines.pop(site))
    assert not lines, ("unprinted base flow", lines.keys())
    assert new_text == "".join(expected), "printed Memory or base-flow evidence changed"


def compare(base, candidate):
    published = json.loads((ROOT / "evaluation/r4154/results.json").read_text(encoding="utf-8"))
    selection = json.loads((ROOT / "evaluation/r415/results.json").read_text(encoding="utf-8"))["r415"]
    hashes = {"baseline": digest(base), "candidate": digest(candidate)}
    assert hashes["baseline"] == published["cli"]["candidate"], "use the frozen R4.15.4 Linux executable"
    assert hashes["candidate"] != hashes["baseline"], "candidate is the frozen baseline"
    totals = {key: Counter() for key in (
        "local", "expanded", "expanded_stops", "memory", "access_status",
        "origins", "origin_status", "copy_status", "stops", "stopped_status",
    )}
    for name in ("lua", "minigzip"):
        image = ROOT / "target/r410" / name
        assert digest(image) == selection[name]["image"] == published["images"][name]["sha256"], name
        rows = selection[name]["rows"]
        assert len({row["start"] for row in rows}) == len(rows) == published["images"][name]["roots"] == 32
        for row in rows:
            try:
                check_root(base, candidate, image, row, totals)
            except (AssertionError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
                raise RuntimeError(f"{name} {row['start']} {row['name']}: {error}") from error
    for key in ("local", "expanded", "expanded_stops"):
        assert totals[key] == published["totals"][key], (key, totals[key])
    assert totals["memory"] == published["totals"]["candidate"], totals["memory"]
    assert totals["access_status"] == totals["origin_status"] + totals["stopped_status"]
    assert totals["access_status"]["deferred"] and totals["access_status"]["skipped"]
    assert totals["copy_status"] and totals["stops"], "expected copied origins and explicit stops"
    return {"cli": hashes, "images": published["images"], "totals": totals}


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.baseline.resolve(), args.candidate.resolve()), indent=2, sort_keys=True))
