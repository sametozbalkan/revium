"""Paired cost of two query scopes on selected, previously inspected inputs."""
import json
from pathlib import Path
from statistics import median
import sys

from regions import ROOT, run, sha


def sample(cli, name, address):
    image = ROOT / name
    choices = {"expanded": [], "local": []}
    for i in range(30):
        for label in list(choices)[::1 if i % 2 == 0 else -1]:
            options = ["--local"] if label == "local" else []
            data, timing, error = run(cli, image, "explain", "--json", "--start", address, *options)
            if error:
                raise RuntimeError(error)
            doc = json.loads(data)
            choices[label].append([*timing[0], len(data.encode()), len(doc["graph"]["lines"])])
    for label, rows in choices.items():
        ms = sorted(r[0] for r in rows)
        print(name, label, median(ms), ms[28], ms[29], max(r[1] for r in rows), rows[0][2:])
    return dict(address=address, image=sha(image), observations=choices)


if __name__ == "__main__":
    cli = Path(sys.argv[1]).resolve()
    with Path(sys.argv[2]).open("x") as out:
        json.dump({"cli": sha(cli), "lua": sample(cli, "lua", "0x4072e0"),
                   "minigzip": sample(cli, "minigzip", "0x408150")}, out, indent=2)
