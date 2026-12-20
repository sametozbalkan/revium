#!/usr/bin/env python3
"""Measure Revium's joined SSA on owned Linux x86-64 arithmetic specimens."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import statistics
import struct
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
R48 = HERE.parent / "r48"
TIME = Path("/usr/bin/time")
REPEATS = 3
OUTPUT_LIMIT = 2**20
STATUSES = ("correct", "incorrect", "unsupported", "unscored")
LEVELS = (1, 2)
SOURCES = {
    "r48": {"C": "parcel.c", "C++": "meter.cpp", "Rust": "grid.rs"},
    "r49": {"C": "garden.c", "C++": "studio.cpp", "Rust": "orbit.rs"},
}

ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
PT_LOAD = 1
PF_X = 1
ADDRESS_LIMIT = 1 << 64


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_corpus(corpus):
    if corpus == "r48":
        # Import the frozen oracle by its fixed path without changing the
        # module search path or resolving the R4.9 oracle first.
        spec = importlib.util.spec_from_file_location("revium_r48_oracle", R48 / "oracle.py")
        oracle = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(oracle)
        return oracle.CASES, oracle.VECTORS

    from oracle import CASES
    from vectors import VECTORS

    return CASES, VECTORS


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


def version(executable):
    return run([executable, "--version"]).decode().splitlines()[0]


def compile_case(directory, corpus, family, level):
    source_root = R48 if corpus == "r48" else HERE
    source = str(source_root / SOURCES[corpus][family])
    artifact = directory / "fixture.so"
    link = None
    if family == "Rust":
        command = [os.environ.get("RUSTC", "rustc"), "--edition=2024",
                   f"--crate-name={corpus}_{Path(source).stem}"]
        if corpus == "r48":
            command += ["--crate-type=cdylib", "-C", f"opt-level={level}", "-C", "panic=abort",
                        "-C", "link-arg=-nostdlib", source, "-o", str(artifact)]
        else:
            object_path = directory / "fixture.o"
            command += ["--crate-type=lib", "--emit=obj", "-C", f"opt-level={level}",
                        "-C", "panic=abort", "-C", "relocation-model=pic",
                        source, "-o", str(object_path)]
            link = ["ld", "-shared", "-o", str(artifact), str(object_path)]
    else:
        compiler, standard = {
            "C": (os.environ.get("CC", "gcc"), "c17"),
            "C++": (os.environ.get("CXX", "g++"), "c++17"),
        }[family]
        command = [compiler, f"-std={standard}", f"-O{level}", "-fPIC", "-shared", "-nostdlib",
                   source, "-o", str(artifact)]
    run(command, timeout=60)
    build = {"command": command, "compiler": version(command[0])}
    if link is not None:
        run(link, timeout=60)
        build.update(link_command=link, linker=version(link[0]))
    return artifact, build


def symbols(artifact, expected_names):
    output = run(["nm", "--defined-only", "--dynamic", "--print-size", "--format=posix",
                  str(artifact)])
    found = {}
    for line in output.decode().splitlines():
        fields = line.split()
        if not fields or fields[0] not in expected_names:
            continue
        if len(fields) != 4 or fields[1] != "T" or fields[0] in found:
            raise ValueError(f"expected one sized text symbol in {artifact}: {line!r}")
        name, _, raw_address, raw_size = fields
        if any(re.fullmatch(r"[0-9a-fA-F]+", item) is None for item in (raw_address, raw_size)):
            raise ValueError(f"invalid address or size from nm in {artifact}: {line!r}")
        found[name] = int(raw_address, 16), int(raw_size, 16)
    missing = expected_names - found.keys()
    if missing:
        raise ValueError(f"missing text symbols in {artifact}: {', '.join(sorted(missing))}")
    return found


def load_segments(data):
    if len(data) < ELF_HEADER.size:
        raise ValueError("truncated ELF header")
    (ident, elf_type, machine, elf_version, _, phoff, _, _, ehsize,
     phentsize, phnum, _, _, _) = ELF_HEADER.unpack_from(data)
    if (ident[:7] != b"\x7fELF\x02\x01\x01" or elf_type not in (2, 3)
            or machine != 62 or elf_version != 1):
        raise ValueError("expected a linked little-endian x86-64 ELF specimen")
    if (ehsize != ELF_HEADER.size or phentsize != PROGRAM_HEADER.size or phoff < ehsize
            or not 0 < phnum < 0xFFFF or phoff + phentsize * phnum > len(data)):
        raise ValueError("invalid ELF program header table")

    segments = []
    for index in range(phnum):
        kind, flags, offset, va, _, filesz, memsz, align = PROGRAM_HEADER.unpack_from(
            data, phoff + index * phentsize,
        )
        if kind != PT_LOAD:
            continue
        if (filesz > memsz or offset + filesz > len(data) or va + memsz > ADDRESS_LIMIT
                or (align > 1 and (align & (align - 1) or offset % align != va % align))):
            raise ValueError("invalid ELF load segment")
        if memsz:
            segments.append((flags, offset, va, filesz, memsz))
    return segments


def function_bytes(data, segments, address, size):
    end = address + size
    if address < 0 or size <= 0 or end > ADDRESS_LIMIT:
        raise ValueError("invalid text symbol range")
    # Reject intersections with other load mappings, including ranges which
    # overlap only part of the function or contain only zero-filled bytes.
    hits = [segment for segment in segments if segment[2] < end and address < segment[2] + segment[4]]
    if len(hits) == 1:
        flags, offset, va, filesz, _ = hits[0]
        if flags & PF_X and va <= address and end <= va + filesz:
            start = offset + address - va
            return data[start:start + size]
    raise ValueError("text symbol range is not uniquely backed by one executable ELF segment")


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


def coverage(explanation, status):
    modeled = 0
    for trace in explanation["traces"].values():
        for step in trace["steps"]:
            raw = step["raw"]
            if isinstance(raw, dict) and (
                "Opaque" in raw or (status == "unsupported"
                                    and raw.keys() & {"StackInput", "DirectCall", "Field32", "Quotient32"})
            ):
                continue
            modeled += 1
    return {"modeled": modeled, "total": len(explanation["graph"]["lines"])}


def summarize_bytes(groups):
    unique_totals = dict.fromkeys((*STATUSES, "mixed"), 0)
    duplicate_groups = []
    same_symbol_pairs = 0
    rows = 0
    for code, members in groups.items():
        rows += len(members)
        statuses = {member["status"] for member in members}
        unique_totals[next(iter(statuses)) if len(statuses) == 1 else "mixed"] += 1
        if len(members) > 1:
            duplicate_groups.append({"sha256": hashlib.sha256(code).hexdigest(), "rows": members})
            first, second = ({(row["family"], row["symbol"]) for row in members
                              if row["optimization"] == level} for level in LEVELS)
            same_symbol_pairs += len(first & second)
    return {
        "rows": rows,
        "unique": len(groups),
        "duplicate_rows": rows - len(groups),
        "same_symbol_o1_o2_pairs": same_symbol_pairs,
        "unique_totals": unique_totals,
        "duplicate_groups": duplicate_groups,
    }


def measure(cli, output, corpus):
    from interpret import score

    cases, vectors = load_corpus(corpus)
    source_root = R48 if corpus == "r48" else HERE
    source_files = (*SOURCES[corpus].values(), "oracle.py")
    if corpus == "r48":
        source_files += ("README.md", "run.py")
    else:
        source_files += ("vectors.py",)
    if set(cases) != SOURCES[corpus].keys():
        raise ValueError("oracle does not cover the expected compiler families")

    report = {
        "corpus": corpus,
        "vectors": len(vectors),
        "revium_version": run([cli, "--version"]).decode().strip(),
        "revium_sha256": digest(Path(cli)),
        "host": platform.platform(),
        "python_version": platform.python_version(),
        "nm_version": version("nm"),
        "time_version": version(str(TIME)),
        "source_sha256": {name: digest(source_root / name) for name in source_files},
        "runner_sha256": {name: digest(HERE / name) for name in ("run.py", "interpret.py")},
        "builds": [],
    }
    statuses = dict.fromkeys(STATUSES, 0)
    groups = {}
    with tempfile.TemporaryDirectory(dir=output) as scratch:
        rss_file = Path(scratch) / "rss"
        for family, examples in cases.items():
            names = {name for name, _ in examples}
            if len(names) != len(examples) or any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name)
                                                   for name in names):
                raise ValueError(f"invalid oracle symbols for {family}")
            for level in LEVELS:
                directory = output / f"{family}-O{level}"
                directory.mkdir()
                artifact, build = compile_case(directory, corpus, family, level)
                ranges = symbols(artifact, names)
                image = artifact.read_bytes()
                segments = load_segments(image)
                rows = []
                for name, expected in examples:
                    address, size = ranges[name]
                    try:
                        code = function_bytes(image, segments, address, size)
                    except ValueError as error:
                        raise ValueError(f"{artifact}: {name} at {address:#x}: {error}") from error
                    data, timings = explain(cli, artifact, address, rss_file)
                    ssa = run([cli, str(artifact), "pseudocode", "--start", hex(address), "--ssa"])
                    (directory / f"{name}.explain.json").write_bytes(data)
                    (directory / f"{name}.ssa.txt").write_bytes(ssa)
                    explanation = json.loads(data)
                    result = score(explanation, address, expected, vectors)
                    status = result["status"]
                    counted = coverage(explanation, status)
                    rows.append({"symbol": name, "address": address, "size": size,
                                 "function_sha256": hashlib.sha256(code).hexdigest(),
                                 "coverage": counted, "timings": timings, **result})
                    groups.setdefault(code, []).append({"family": family, "optimization": level,
                                                        "symbol": name, "status": status})
                    statuses[status] += 1
                    print(f"{family:4} O{level} {name:24} {status:11} "
                          f"{counted['modeled']:2}/{counted['total']:<2}  {result.get('reason', '')}",
                          flush=True)
                report["builds"].append({"family": family, "optimization": level,
                                         **build, "sha256": hashlib.sha256(image).hexdigest(),
                                         "rows": rows})
    report["totals"] = statuses
    report["function_bytes"] = summarize_bytes(groups)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revium", required=True, type=Path)
    parser.add_argument("--label", required=True, help="new output directory name under target/r49")
    parser.add_argument("--corpus", choices=SOURCES, default="r49")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", args.label):
        parser.error("label must contain only letters, numbers, underscores or dashes")
    if platform.system() != "Linux" or platform.machine() != "x86_64" or not TIME.is_file():
        parser.error("requires Linux x86-64 and GNU /usr/bin/time")
    cli = str(args.revium.resolve(strict=True))
    output = ROOT / "target" / "r49" / args.label
    try:
        output.mkdir(parents=True)
    except FileExistsError:
        parser.error(f"output already exists: {output}")
    report = measure(cli, output, args.corpus)
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    summary = report["function_bytes"]
    print(f"{report['totals']}\n{summary['unique']}/{summary['rows']} unique byte ranges\n"
          f"Report: {output / 'report.json'}")
    return int(report["totals"]["incorrect"] != 0)


if __name__ == "__main__":
    sys.exit(main())
