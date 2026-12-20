"""Supplemental matched startup runs. Do not combine with the original triplets."""
import json
from pathlib import Path
from statistics import median
import sys

from measure import ROOT, references, run, select, sha


def sample(name, versions):
    image = ROOT / name
    queries = {"catalog": ["functions", "--json"]}
    if name != "control":
        address = select(references(image))[0]
        queries["selection"] = ["explain", "--start", hex(address), "--json"]
    results = {}
    for key, query in queries.items():
        for i in range(30):
            for cli in (versions if i % 2 == 0 else versions[::-1]):
                data, times, error = run(cli, image, *query)
                if error:
                    raise RuntimeError(error)
                slot = results.setdefault(cli.name, {}).setdefault(key, [])
                slot.append([*times[0], len(data.encode())])
    for version, tasks in results.items():
        for label, rows in tasks.items():
            ms = sorted(t for t, _, _ in rows)
            print(name, version, label, round(median(ms), 3), ms[28], ms[-1],
                  max(r[1] for r in rows), max(r[2] for r in rows))
    return {"sha256": sha(image), "results": results}


if __name__ == "__main__":
    versions = [Path(arg).resolve() for arg in sys.argv[1:3]]
    if len({cli.name for cli in versions}) != 2:
        raise ValueError("Use distinct executable names")
    with Path(sys.argv[3]).open("x") as out:
        report = {"versions": {cli.name: sha(cli) for cli in versions}}
        for name in ("lua", "minigzip", "control"):
            report[name] = sample(name, versions)
        json.dump(report, out, indent=2)
