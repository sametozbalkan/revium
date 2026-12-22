"""Recount the published R4.15 Linux inputs with the frozen CLI. No sample runs."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

if not __debug__:
    raise SystemExit("Run with assertions enabled")
baseline = json.loads(Path("evaluation/r415/results.json").read_text())["r415"]
cli = Path(sys.argv[1]).resolve()
assert sha256(cli.read_bytes()).hexdigest() == baseline["cli"]
deferred = {
    "StackInput", "DirectCall", "Field64", "WriteField64", "Field32", "WriteField32",
    "NarrowField", "SignedField", "Quotient32", "ScaleRemainder",
}
reasons = {
    "local listing only, callees not expanded": "local fallback",
    "region exceeds 128 blocks or 512 instructions": "budget",
    "at most four direct arithmetic leaves": "calls",
    "requires distinct direct arithmetic leaves in a straight-line caller": "calls",
    "callee or caller has unknown, stack or memory effects": "calls",
}


def observe(image, row):
    def read(command, *args):
        return subprocess.check_output(
            [cli, image, command, "--start", row["start"], *args], timeout=20, text=True
        )

    local = json.loads(read("explain", "--local", "--json"))
    memory = json.loads(read("memory", "--local", "--json"))
    expanded = json.loads(read("explain", "--json"))
    root = int(row["start"], 16)
    assert root == local["graph"]["root"] == memory["root"] == expanded["graph"]["root"]
    assert len(expanded["graph"]["lines"]) == row["decoded"]
    assert memory["local"] and memory["partial"] == local["flow"].get("Partial")
    lines = {int(k): v for k, v in local["graph"]["lines"].items()}
    counts = Counter()
    opaque, seen = set(), set()
    for trace in local["traces"].values():
        counts["skipped"] += trace.get("skipped", 0)
        for step in trace["steps"]:
            site, op = step["source"]["va"], step["raw"]
            assert site in lines and site not in seen
            seen.add(site)
            kind = next(iter(op)) if isinstance(op, dict) else op
            if kind == "Opaque":
                opaque.add(site)
            elif memory["partial"] and kind in deferred:
                counts["deferred"] += 1
                counts["remainder"] += int(kind == "ScaleRemainder")
            else:
                counts["modeled"] += 1
    counts["opaque"] = len(opaque)
    assert len(seen) + counts["skipped"] == len(lines) == row["local_count"]
    # The historical R4.12 counter omits ScaleRemainder from deferred operations.
    assert counts["modeled"] + counts["remainder"] == row["local_modeled"]
    assert sum(counts[k] for k in ("modeled", "opaque", "deferred", "skipped")) == len(lines)
    first = min(opaque, default=None)
    assert (lines[first]["text"] if first is not None else None) == row["first"]
    accesses = {a["site"]: a for a in memory["accesses"]}
    assert len(accesses) == len(memory["accesses"]) and accesses.keys() <= lines.keys()
    for access in accesses.values():
        if access["verified"]:
            assert not memory["partial"]
            counts["verified"] += 1
        else:
            counts["unverified_" + access["kind"]] += 1
    text = read("pseudocode", "--c-like")
    match = re.search(r"(\d+) / (\d+) modeled|Modeled (\d+) / (\d+)", text)
    assert match and list(map(int, filter(None, match.groups()))) == [row["modeled"], row["decoded"]]
    why = expanded["flow"].get("Partial")
    if why is None:
        assert row["linked"] and text.startswith("C-like pseudocode")
        rendered = [line for line in text.splitlines() if line.startswith("0x")]
        assert rendered
        for line in rendered:
            origins = re.match(r"^(0x[\da-f]+(?:, 0x[\da-f]+)*)\s+", line)
            assert origins and all(str(int(a, 16)) in expanded["graph"]["lines"]
                                   for a in origins[1].split(", "))
        return "linked", counts, opaque
    assert not row["linked"] and text.splitlines()[0].endswith(why)
    if why.startswith("opaque effect at "):
        assert int(why.split()[-1], 16) == first
        reason = "opaque"
    else:
        reason = reasons[why]
    assert first is not None
    if re.match(r"^(mov|cmp|add) .*\[", row["first"]):
        counts["first_memory"] += 1
        counts["first_in_memory_view"] += int(first in accesses)
        counts["first_in_operand_map"] += int(str(first) in memory["operands"])
        if first not in accesses:
            counts["missing_" + row["first"].split()[0]] += 1
    elif row["first"].startswith("lea "):
        counts["first_address_calculation"] += 1
    return reason, counts, opaque


summary = {key: Counter() for key in ("linked", "incomplete", "stops", "memory_stops")}
distinct, first_sites = set(), set()
for name in ("lua", "minigzip"):
    image = Path("target/r410") / name
    source = baseline[name]
    assert sha256(image.read_bytes()).hexdigest() == source["image"]
    assert len({row["start"] for row in source["rows"]}) == len(source["rows"]) == 32
    for row in source["rows"]:
        reason, counts, sites = observe(image, row)
        group = "linked" if row["linked"] else "incomplete"
        summary[group].update(counts)
        summary[group]["rows"] += 1
        if not row["linked"]:
            assert counts["verified"] == 0
            summary["stops"][reason] += 1
            if counts["first_memory"]:
                summary["memory_stops"][reason] += 1
            distinct.update((name, site) for site in sites)
            first_sites.add((name, min(sites)))
summary["incomplete"].update(distinct_opaque=len(distinct), distinct_first=len(first_sites))
for group in ("linked", "incomplete"):
    summary[group].setdefault("verified", 0)
print(json.dumps(summary, indent=2, sort_keys=True))
