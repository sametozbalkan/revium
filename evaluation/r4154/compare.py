"""Compare the frozen and candidate Linux CLIs. Images are opened as data only."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parents[2]
# Image, root: first opaque site, access, encoded base, displacement, width.
FIRST = {
    ("lua", 0x4246B0): (0x4246D0, "Read", "rax", 0x20, 64),
    ("minigzip", 0x404BE0): (0x404BE9, "Read", "rdi", 0x40, 64),
    ("minigzip", 0x407910): (0x40794A, "ReadWrite", "rbx", 0x08, 64),
    ("minigzip", 0x404A00): (0x404A11, "Read", "rdi", 0x40, 64),
    ("minigzip", 0x408940): (0x40894D, "Read", "rdi", 0x18, 32),
    ("minigzip", 0x407190): (0x40719B, "Read", "rdi", 0x18, 32),
    ("minigzip", 0x40D6D0): (0x40D6D9, "Read", "rdi", 0x40, 64),
    ("minigzip", 0x4088D0): (0x4088D9, "Read", "rdi", 0x18, 32),
    ("minigzip", 0x408C20): (0x408C37, "Read", "rdi", 0x18, 32),
}
DEFERRED = {
    "StackInput", "DirectCall", "Field64", "WriteField64", "Field32", "WriteField32",
    "NarrowField", "SignedField", "Quotient32", "ScaleRemainder",
}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def query(cli, image, row, command, *options):
    return subprocess.check_output(
        [cli, image, command, "--start", row["start"], *options],
        encoding="utf-8", timeout=20,
    )


def local_status(doc):
    status = dict.fromkeys(doc["graph"]["lines"], "skipped")
    skipped = 0
    for trace in doc["traces"].values():
        skipped += trace.get("skipped", 0)
        for step in trace["steps"]:
            key = str(step["source"]["va"])
            assert status[key] == "skipped", ("duplicate trace site", key)
            raw = step["raw"]
            kind = next(iter(raw)) if isinstance(raw, dict) else raw
            if kind == "Opaque":
                status[key] = "opaque"
            elif "Partial" in doc["flow"] and kind in DEFERRED:
                status[key] = "deferred"
            else:
                status[key] = "modeled"
    assert skipped == Counter(status.values())["skipped"]
    return status


def printed_memory(text, accesses, root, partial):
    lines = text.splitlines()
    assert lines[0] == f"Memory at {root:#x}    {len(accesses)} access(es)", lines[0]
    if partial is not None:
        assert lines[1] == f"Partial analysis    {partial}", lines[1]
    found = set()
    for line in lines:
        if not line.endswith(("    observation", "    closed flow")):
            continue
        site, kind, effect, location, detail, proof = line.split("    ")
        key = str(int(site, 16))
        assert key not in found, ("duplicate printed access", site)
        found.add(key)
        access = accesses[key]
        width = f"{'signed ' if access['signed'] else ''}{access['bits']}-bit"
        assert effect.lower().replace("/", "") == f"{access['action'].lower()} {width}", line
        assert (kind, location, detail) == (access["kind"], access["location"], access["detail"]), line
        assert proof == ("closed flow" if access["verified"] else "observation"), line
    assert found == accesses.keys(), ("printed access sites differ", found ^ accesses.keys())


def pseudocode(text, title, doc, row):
    lines = text.splitlines()
    listing = doc["graph"]["lines"]
    partial = doc["flow"].get("Partial")
    coverage = f"{row['modeled']} / {row['decoded']}"
    if partial is not None:
        assert lines[0] == f"Partial analysis    {partial}", lines[0]
        assert lines[1].startswith(f"Modeled {coverage} instructions."), lines[1]
        return
    assert lines[0].startswith(f"{title}    Blocks ") and lines[0].endswith(f"{coverage} modeled"), lines[0]
    linked = [line for line in lines if line.startswith("0x")]
    assert linked, ("missing source-linked rows", title)
    for line in linked:
        match = re.match(r"^(0x[0-9a-f]+(?:, 0x[0-9a-f]+)*)\s+", line)
        assert match and all(str(int(a, 16)) in listing for a in match[1].split(", ")), line


def check_root(base, candidate, image, row, totals, recovered, distinct):
    def pair(command, *options):
        return [query(cli, image, row, command, *options) for cli in (base, candidate)]

    root = int(row["start"], 16)
    local, other_local = map(json.loads, pair("explain", "--local", "--json"))
    expanded, other_expanded = map(json.loads, pair("explain", "--json"))
    for label, old, new in (("local", local, other_local), ("expanded", expanded, other_expanded)):
        assert old.keys() == new.keys()
        for key in old:
            assert old[key] == new[key], (label, key, "changed")
        assert old["graph"]["root"] == root

    listing = local["graph"]["lines"]
    status = local_status(local)
    counts = Counter(status.values())
    assert len(listing) == row["local_count"]
    assert counts["modeled"] == row["local_modeled"]
    totals["local"].update(counts)
    first = min((key for key in status if status[key] == "opaque"), key=int, default=None)
    assert (listing[first]["text"] if first else None) == row["first"]
    assert len(expanded["graph"]["lines"]) == row["decoded"]
    stop = expanded["flow"].get("Partial")
    assert (stop is None) == row["linked"]
    totals["expanded"].update(modeled=row["modeled"], decoded=row["decoded"], linked=int(row["linked"]))
    if stop is not None:
        reason = "opaque effect" if stop.startswith("opaque effect at ") else stop
        totals["expanded_stops"][reason] += 1
    for title, options in (("Pseudocode", ()), ("Cross-block SSA", ("--ssa",)),
                           ("C-like pseudocode", ("--c-like",))):
        old, new = pair("pseudocode", *options)
        # The validated copy gains exactly one destination hint. No edit to
        # the body, to any other hint or to source links is allowed.
        if (image.name, root) == ("lua", 0x40A5E0):
            read = "Possible field    rdi + 0x20    word32 read at 0x40a5e4\n"
            write = "Possible field    rdi + 0x24    word32 write at 0x40a5e7\n"
            assert old.count(read) == 1 and write not in old
            old = old.replace(read, read + write)
        assert old == new, (title, "printed output changed")
        pseudocode(new, title, expanded, row)

    views = list(map(json.loads, pair("memory", "--local", "--json")))
    texts = pair("memory", "--local")
    assert views[0].keys() == views[1].keys()
    assert all(views[0][key] == views[1][key] for key in views[0] if key not in ("accesses", "operands"))
    access_maps = []
    for label, view, text in zip(("baseline", "candidate"), views, texts, strict=True):
        assert view["root"] == root and view["local"] is True
        assert view["partial"] == local["flow"].get("Partial")
        accesses = {str(a["site"]): a for a in view["accesses"]}
        assert len(accesses) == len(view["accesses"]) and accesses.keys() <= listing.keys()
        assert view["operands"].keys() <= accesses.keys()
        assert all(not a["verified"] or view["partial"] is None for a in accesses.values())
        printed_memory(text, accesses, root, view["partial"])
        access_maps.append(accesses)
        totals[label].update(
            "verified" if a["verified"] else "unverified_" + a["kind"]
            for a in accesses.values()
        )

    old, new = access_maps
    old_parts, new_parts = (view["operands"] for view in views)
    for key, access in old.items():
        assert new.get(key) == access, ("historical access changed", hex(int(key)))
        assert new_parts.get(key) == old_parts.get(key), ("historical operands changed", hex(int(key)))

    added = new.keys() - old.keys()
    for key in added:
        access = new[key]
        instruction = listing[key]["text"]
        mnemonic, _, operands = instruction.partition(" ")
        assert mnemonic in ("cmp", "add") and "[" in operands, instruction
        action = "ReadWrite" if mnemonic == "add" and "[" in operands.split(",", 1)[0] else "Read"
        assert access["action"] == action, (instruction, access)
        assert (access["kind"], access["verified"], access["data"]) == ("Decoded", False, None), access
        assert access["signed"] is False and access["location"] == instruction, access
        assert access["bits"] == new_parts[key]["bits"] and access["bits"] in (8, 16, 32, 64), access
        totals["new_by_action"][action] += 1
        totals["new_by_local_status"][status[key]] += 1
        identity = (image.name, key)
        assert distinct.setdefault(identity, action) == action

    if first and re.match(r"^(mov|cmp|add) .*\[", row["first"]):
        totals["first_memory"].update(selected=1, baseline=int(first in old), candidate=int(first in new))
    expected = FIRST.get((image.name, root))
    if expected is not None:
        site, action, base_reg, delta, bits = expected
        assert first == str(site) and first in added, ("expected recovery missing", hex(site))
        access = new[first]
        assert access["action"] == action, access
        parts = new_parts[first]
        assert parts == dict(base=base_reg, displacement=delta, bits=bits,
                             index=None, scale=1, segment=None), parts
        recovered.append(dict(image=image.name, name=row["name"], root=hex(root), site=hex(site),
                              instruction=listing[first]["text"], action=action, operands=parts))
    else:
        assert first not in added, ("unexpected new first opaque site", first)


def compare(base, candidate):
    published = json.loads((ROOT / "evaluation/r415/results.json").read_text(encoding="utf-8"))["r415"]
    hashes = {"baseline": digest(base), "candidate": digest(candidate)}
    assert hashes["baseline"] == published["cli"], "use the frozen R4.15 Linux executable"
    totals = {key: Counter() for key in (
        "local", "expanded", "expanded_stops", "baseline", "candidate", "first_memory",
        "new_by_action", "new_by_local_status", "distinct_new_by_action",
    )}
    images, recovered, distinct = {}, [], {}
    for name in ("lua", "minigzip"):
        source = published[name]
        image = ROOT / "target/r410" / name
        image_hash = digest(image)
        assert image_hash == source["image"], ("unexpected input hash", name)
        rows = source["rows"]
        assert len({row["start"] for row in rows}) == len(rows) == 32
        images[name] = {"sha256": image_hash, "roots": len(rows)}
        for row in rows:
            try:
                check_root(base, candidate, image, row, totals, recovered, distinct)
            except (AssertionError, KeyError, ValueError, subprocess.SubprocessError) as error:
                raise RuntimeError(f"{name} {row['start']} {row['name']}: comparison failed") from error
    totals["distinct_new_by_action"].update(distinct.values())
    assert Counter(r["action"] for r in recovered) == {"Read": 8, "ReadWrite": 1}
    assert totals["first_memory"] == {"selected": 29, "baseline": 20, "candidate": 29}
    recovered.sort(key=lambda r: (r["image"], int(r["site"], 16)))
    return dict(cli=hashes, images=images, totals=totals, recovered_first_sites=recovered)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.baseline.resolve(), args.candidate.resolve()), indent=2, sort_keys=True))
