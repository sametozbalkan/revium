"""Run with a release CLI, sample name and fresh output path."""
from collections import Counter
from pathlib import Path
import json
import re
import subprocess
import sys
import tempfile
import time

from build import ROOT, sha
from hashlib import sha256


def references(image):
    rows = subprocess.check_output(["nm", "-nS", "--defined-only", str(image)+".debug"], text=True)
    symbols = {}
    for line in rows.splitlines():
        fields = line.split(maxsplit=3)
        if len(fields) == 4 and fields[2] in ("t", "T") and int(fields[1], 16):
            symbols[int(fields[0], 16)] = (int(fields[1], 16), fields[3])
    return symbols


def select(symbols):
    first = sorted(symbols, key=lambda x: (symbols[x][0], x))[:16]
    rest = sorted(symbols.keys() - set(first), key=lambda x: (sha256(str(x).encode()).digest(), x))
    return first + rest[:16]


def run(cli, image, *args, repeats=1):
    timing = []
    data = None
    with tempfile.NamedTemporaryFile() as rss:
        for _ in range(repeats):
            start = time.perf_counter()
            try:
                process = subprocess.run(["/usr/bin/time", "-o", rss.name, "-f", "%M",
                                          cli, image, *args], capture_output=True,
                                         timeout=20, text=True)
            except subprocess.TimeoutExpired:
                return None, timing, "timeout"
            ms = round((time.perf_counter() - start) * 1000, 3)
            timing.append([ms, int(Path(rss.name).read_text().splitlines()[-1])])
            if process.returncode:
                return None, timing, process.stderr.strip()[:180]
            if data is not None and data != process.stdout:
                raise ValueError("inconsistent repeated output")
            data = process.stdout
    return data, timing, None


def measure(cli, image):
    control = image.name == "control"
    symbols = {} if control else references(image)
    data, times, error = run(cli, image, "functions", "--json", repeats=3)
    result = dict(cli=sha(cli), image=sha(image), catalog=times, error=error)
    if data:
        cat = json.loads(data)
        found = set(map(int, cat["rows"]))
        extras = found - symbols.keys()
        inside = {x for x in extras if any(a < x < a+s for a, (s, _) in symbols.items())}
        result.update(found=len(found), truncated=cat["truncated"], reference=len(symbols),
                      matches=len(found & symbols.keys()), misses=len(symbols.keys()-found),
                      spurious=sorted(inside), unknown=len(extras-inside))
    if control:
        return result
    rows = []
    blockers = Counter()
    for address in select(symbols):
        row = dict(start=hex(address), name=symbols[address][1])
        arg = ["--start", hex(address)]
        data, times, error = run(cli, image, "explain", *arg, "--json", repeats=3 if not rows else 1)
        if not rows:
            result["selection"] = times
        rows.append(row)
        if error:
            row["error"] = error
            continue
        doc = json.loads(data)
        lines = doc["graph"]["lines"]
        row["decoded"] = len(lines)
        for trace in doc["traces"].values():
            for step in trace["steps"]:
                if "Opaque" in step["raw"]:
                    blockers[lines[str(step["source"]["va"])]["text"].split()[0]] += 1
        printed, _, error = run(cli, image, "pseudocode", *arg, "--c-like")
        if error:
            row["error"] = error
            continue
        full = printed.startswith("C-like pseudocode")
        count = re.search(r"(\d+) / (\d+) modeled|Modeled (\d+) / (\d+)", printed)
        if not count:
            raise ValueError(printed[:150])
        modeled, total = map(int, count.groups()[:2] if full else count.groups()[2:])
        assert total == len(lines) and modeled <= total
        row["modeled"] = modeled
        if full:
            sites = [re.match(r"^(0x[\da-f]+(?:, 0x[\da-f]+)*)\s+", line)
                     for line in printed.splitlines() if line.startswith("0x")]
            row["linked"] = bool(sites) and all(m and all(str(int(a, 16)) in lines
                                               for a in m[1].split(", ")) for m in sites)
        else:
            row["partial"] = printed.splitlines()[0]
    result.update(rows=rows, opaque=blockers, linked=sum(bool(r.get("linked")) for r in rows),
                  decoded=sum(r.get("decoded", 0) for r in rows),
                  modeled=sum(r.get("modeled", 0) for r in rows))
    return result


if __name__ == "__main__":
    cli, name, path = sys.argv[1:]
    with Path(path).open("x") as out:
        result = measure(Path(cli).resolve(), ROOT / name)
        json.dump(result, out, indent=2)
        print({k: v for k, v in result.items() if k not in ("rows", "cli", "image")})
