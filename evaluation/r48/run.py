#!/usr/bin/env python3
"""Build the held-out inputs and score Revium's static joined SSA on Linux."""

import argparse
import hashlib
import json
import operator
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
from oracle import CASES, MASK, VECTORS

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUTPUT_LIMIT = 2**20
REPEATS = 3
TIME = Path("/usr/bin/time")

UNARY = {"Copy32": operator.pos, "Neg32": operator.neg, "Not32": operator.invert}
BINARY = {
    "Add32": operator.add, "Sub32": operator.sub, "Multiply32": operator.mul,
    "And32": operator.and_, "Or32": operator.or_, "Xor32": operator.xor,
}
IMMEDIATE = {
    "AddImmediate": operator.add, "SubImmediate": operator.sub,
    "Multiply": operator.mul, "AndImmediate": operator.and_,
    "OrImmediate": operator.or_, "XorImmediate": operator.xor,
    "ShiftLeft": operator.lshift, "ShiftRight": operator.rshift,
}


class Unscored(ValueError):
    pass


def uint(value, limit=MASK):
    if type(value) is not int or not 0 <= value <= limit:
        raise Unscored("out-of-range integer in SSA")
    return value


def variant(tagged):
    if not isinstance(tagged, dict) or len(tagged) != 1:
        raise Unscored("expected one tagged SSA value")
    return next(iter(tagged.items()))


def evaluate(node, a, b):
    inputs = {7: a, 6: b}
    values = {}

    def read(use):
        kind, index = variant(use)
        if kind == "Input" and uint(index, 255) in inputs:
            return inputs[index]
        if kind == "Def" and uint(index, 63) in values:
            return values[index]
        raise Unscored(f"unknown incoming value or definition: {use}")

    for assignment in node["body"]:
        output = assignment["output"]
        binding = uint(output["id"], 63)
        if output["ty"] != "Word32" or binding in values:
            raise Unscored("non-word or repeated SSA binding")
        op, args = variant(assignment["expr"])
        if op == "Constant32":
            value = uint(args)
        elif op in UNARY:
            value = UNARY[op](read(args))
        elif op in BINARY and isinstance(args, list) and len(args) == 2:
            value = BINARY[op](read(args[0]), read(args[1]))
        elif op in IMMEDIATE and isinstance(args, list) and len(args) == 2:
            limit = 31 if op in ("ShiftLeft", "ShiftRight") else MASK
            value = IMMEDIATE[op](read(args[0]), uint(args[1], limit))
        elif op == "ScaledAdd" and isinstance(args, list) and len(args) == 4:
            left, right, scale, offset = args
            if uint(scale) not in (1, 2, 4, 8):
                raise Unscored("unsupported scale")
            value = read(left) + read(right) * scale + uint(offset)
        else:
            raise Unscored(f"expression outside arithmetic interpreter: {op}")
        values[binding] = value & MASK
    return read(node["exit"]["Return"])


def score(report, address, expected):
    if report["graph"]["root"] != address:
        raise ValueError("explain used a different root address")
    kind, flow = variant(report["flow"])
    if kind == "Partial" and isinstance(flow, str):
        return {"status": "unsupported", "reason": flow}
    if kind != "Ready":
        raise ValueError("unknown explain flow format")
    try:
        nodes = flow["nodes"]
        if flow.get("call") is not None or len(nodes) != 1:
            raise Unscored("call or multiple joined blocks")
        node = nodes[0]
        if node["start"] != address:
            raise ValueError("joined entry differs from explain root")
        if node["phis"] or len(node["body"]) > 64:
            raise Unscored("phi or too many assignments")
        if not isinstance(node["exit"], dict) or node["exit"].get("Return") is None:
            raise Unscored("no value-bearing return")
        for a, b in VECTORS:
            actual = evaluate(node, a, b)
            reference = expected(a, b)
            if actual != reference:
                return {"status": "incorrect", "inputs": [a, b],
                        "actual": actual, "expected": reference}
    except Unscored as error:
        return {"status": "unscored", "reason": str(error)}
    return {"status": "correct", "vectors": len(VECTORS)}


def run(command, *, timeout=30):
    with tempfile.TemporaryFile() as output:
        process = subprocess.run(command, cwd=ROOT, stdout=output, stderr=subprocess.PIPE,
                                 timeout=timeout, check=False)
        if process.returncode:
            detail = process.stderr.decode(errors="replace").strip()
            raise RuntimeError(f"{command} exited {process.returncode}\n{detail}")
        output.seek(0)
        data = output.read(OUTPUT_LIMIT + 1)
        if len(data) > OUTPUT_LIMIT:
            raise RuntimeError(f"output exceeded {OUTPUT_LIMIT} bytes: {command}")
        return data


def explain(cli, artifact, address, rss_file):
    command = [str(TIME), "-f", "%M", "-o", str(rss_file), "--",
               cli, str(artifact), "explain", "--start", hex(address), "--json"]
    durations = []
    peaks = []
    first = None
    for _ in range(REPEATS + 1):
        start = time.perf_counter_ns()
        data = run(command)
        durations.append((time.perf_counter_ns() - start) / 1e6)
        peaks.append(int(rss_file.read_text().strip()))
        if first is not None and first != data:
            raise RuntimeError(f"unstable explain JSON for {artifact} at {address:#x}")
        first = data
    return first, {
        "cold_process_ms": round(durations[0], 2),
        "repeated_process_ms": [round(ms, 2) for ms in durations[1:]],
        "repeated_median_ms": round(statistics.median(durations[1:]), 2),
        "peak_rss_kib": max(peaks),
    }


def compile_case(directory, family, level):
    artifact = directory / "fixture.so"
    if family == "Rust":
        command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--crate-name=r48_grid",
                   "--crate-type=cdylib", "-C", f"opt-level={level}", "-C", "panic=abort",
                   "-C", "link-arg=-nostdlib", str(HERE / "grid.rs"), "-o", str(artifact)]
    else:
        compiler, standard, source = {
            "C": (os.environ.get("CC", "gcc"), "c17", "parcel.c"),
            "C++": (os.environ.get("CXX", "g++"), "c++17", "meter.cpp"),
        }[family]
        command = [compiler, f"-std={standard}", f"-O{level}", "-fPIC", "-shared", "-nostdlib",
                   str(HERE / source), "-o", str(artifact)]
    run(command, timeout=60)
    tool_version = run([command[0], "--version"]).decode().splitlines()[0]
    return artifact, {"command": command, "compiler": tool_version, "sha256": digest(artifact)}


def symbols(artifact):
    output = run(["nm", "--defined-only", "--dynamic", "--format=posix", str(artifact)])
    return {name: int(address, 16) for name, kind, address, *_ in
            (line.split() for line in output.decode().splitlines()) if kind == "T"}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def measure(cli, output):
    if platform.system() != "Linux" or platform.machine() != "x86_64" or not TIME.is_file():
        raise RuntimeError("requires Linux x86-64 and GNU /usr/bin/time")
    files = ("parcel.c", "meter.cpp", "grid.rs", "oracle.py", "README.md", "run.py")
    report = {
        "revium_version": run([cli, "--version"]).decode().strip(),
        "revium_sha256": digest(Path(cli)),
        "host": platform.platform(),
        "python_version": platform.python_version(),
        "nm_version": run(["nm", "--version"]).decode().splitlines()[0],
        "source_sha256": {name: digest(HERE / name) for name in files},
        "builds": [],
    }
    statuses = dict.fromkeys(("correct", "incorrect", "unsupported", "unscored"), 0)
    with tempfile.TemporaryDirectory(dir=output) as scratch:
        rss_file = Path(scratch) / "rss"
        for family, examples in CASES.items():
            for level in (1, 2):
                directory = output / f"{family}-O{level}"
                directory.mkdir()
                artifact, build = compile_case(directory, family, level)
                addresses = symbols(artifact)
                rows = []
                for name, expected in examples:
                    address = addresses[name]
                    data, timings = explain(cli, artifact, address, rss_file)
                    ssa = run([cli, str(artifact), "pseudocode", "--start", hex(address), "--ssa"])
                    (directory / f"{name}.explain.json").write_bytes(data)
                    (directory / f"{name}.ssa.txt").write_bytes(ssa)
                    explanation = json.loads(data)
                    result = score(explanation, address, expected)
                    partial = result["status"] == "unsupported"
                    modeled = sum(not isinstance(step["raw"], dict) or (
                        "Opaque" not in step["raw"] and (
                            not partial or not step["raw"].keys() & {"StackInput", "DirectCall", "Field32"}
                        )) for trace in explanation["traces"].values() for step in trace["steps"])
                    coverage = {"modeled": modeled, "total": len(explanation["graph"]["lines"])}
                    rows.append({"symbol": name, "address": address, "coverage": coverage,
                                 "timings": timings, **result})
                    statuses[result["status"]] += 1
                    print(f"{family:4} O{level} {name:24} {result['status']:11} "
                          f"{modeled:2}/{coverage['total']:<2}  {result.get('reason', '')}", flush=True)
                report["builds"].append({"family": family, "optimization": level,
                                         **build, "rows": rows})
    report["totals"] = statuses
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revium", required=True, type=Path)
    parser.add_argument("--label", required=True, help="new output directory name under target/r48")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", args.label):
        parser.error("label must contain only letters, numbers, underscores or dashes")
    cli = str(args.revium.resolve(strict=True))
    output = ROOT / "target" / "r48" / args.label
    output.mkdir(parents=True)
    report = measure(cli, output)
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"{report['totals']}\nReport: {output / 'report.json'}")
    return int(report["totals"]["incorrect"] != 0)


if __name__ == "__main__":
    sys.exit(main())
