#!/usr/bin/env python3
"""Reproduce the three-way development study, outside the 64-row baseline series."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True

from corpus import HERE, host_metadata, load_real_targets, run_timed, score_discovery, sha256_file
from full_corpus import validate_snapshot, verify_targets
from run_ghidra import default_java_env, find_analyze_headless, java_version_string, run_ghidra_on_binary

SNAPSHOT = HERE / "history/04_r4.18.3-full.json"
COMPARISON = HERE / "comparison.json"


def checked(cmd, timeout=600):
    res = run_timed(list(map(str, cmd)), timeout=timeout)
    if res["returncode"] != 0 or res["timeout"]:
        raise RuntimeError(f"{cmd[1]} failed, refusing incomplete batch: {res['stderr'][-500:]}")
    return res["stdout"], {k: res[k] for k in ("wall_ms", "peak_rss_mib")}


def index_rows(rows, key, expected):
    by_va = {r[key]: r for r in rows}
    if len(by_va) != len(rows) or by_va.keys() != set(expected):
        raise ValueError(f"Duplicate, missing or foreign address in {key} batch")
    return by_va


def kuna_row(r, size, discovered):
    va = r["address"]
    code = r.get("code") or ""
    ok = bool(code.strip()) and not r.get("error")
    mapped = {a for m in r.get("line_mappings", []) for a in m["addresses"]}
    return dict(status="exact" if ok else "error", auto=va in discovered,
                code=code, error=r.get("error"), mapped=len(mapped),
                outside=sorted(hex(a) for a in mapped if not va <= a < va + size),
                notes=dict(Counter(w["kind"] for w in r["warnings"])))


def ghidra_row(r, discovered):
    code = r.get("c_code") or ""
    status = "error"
    if r["decompile_ok"] and code.strip():
        if r["found_exact"]:
            status = "exact"
        elif r["status"] == "merged_into_parent" and r["containing_va"]:
            status = "parent"
    return dict(status=status, auto=r["va"] in discovered, created=r["created_on_demand"],
                parent=r["containing_va"] if status == "parent" else None,
                code=code, warnings=r["warning_count"], error=r.get("error") if status == "error" else None)


def measure_image(name, binary, refs, cli, kuna, headless, env, expected):
    addresses = sorted(refs)
    # No symbols, sizes, debug twins, boundary hints or analyst names go to a tool.
    discovery, kt = checked([kuna, "functions", binary, "--json", "--mode", "auto"])
    catalog = json.loads(discovery)
    selectors = [part for va in addresses for part in ("--addr", hex(va))]
    batch, kb = checked([kuna, "decompile-all", binary, "--json", "--no-vars",
                         "--max-fn-seconds", "30", "--mode", "auto", *selectors])
    kd = json.loads(batch)
    if catalog["error"] or kd["error"] or catalog["count"] != catalog["total"]:
        raise ValueError("Kuna reported a partial batch")
    discovered_k = {f["address"] for f in catalog["functions"]}
    kr = index_rows(kd["functions"], "address", addresses)

    targets = [dict(id=f"{name}:{hex(a)}", va_hex=hex(a), name="") for a in addresses]
    gd, gt = run_ghidra_on_binary(headless, env, binary, targets, is_et_dyn=False, timeout=600)
    if not gd["decompiler_opened"] or gd["rebase_applied"] != "0x0":
        raise ValueError("Unexpected Ghidra load")
    discovered_g = set(gd["discovered_all"])
    gr = index_rows(gd["targets"], "va", addresses)
    if any(r["id"] != f"{name}:{hex(a)}" for a, r in gr.items()):
        raise ValueError("Ghidra target identity mismatch")

    discovery, rt = checked([cli, binary, "functions", "--json"])
    discovered_r = set(map(int, json.loads(discovery)["rows"]))
    timings, results = [], {}
    for va in addresses:
        code, timing = checked([cli, binary, "pseudocode", "--start", hex(va), "--c-like"], 30)
        timings.append(timing)
        row = expected[name, hex(va)]
        if code.startswith("C-like pseudocode") != (row["status"] in ("linked", "unlinked")):
            raise ValueError(f"Revium output changed at {name}:{hex(va)}")
        if row["reason"] and row["reason"] not in code:
            raise ValueError(f"Revium partial reason changed at {name}:{hex(va)}")
        results[hex(va)] = dict(revium=code.strip(),
                                kuna=kuna_row(kr[va], refs[va][0], discovered_k),
                                ghidra=ghidra_row(gr[va], discovered_g))
    perf = dict(kuna_discovery=kt, kuna_batch=kb, ghidra_headless=gt, revium_discovery=rt,
                revium_probes=dict(wall_ms=round(sum(t["wall_ms"] for t in timings), 2),
                                   peak_rss_mib=max(t["peak_rss_mib"] for t in timings)))
    return dict(sha256=sha256_file(binary), ghidra_version=gd["ghidra_version"], timings=perf,
                starts=dict(kuna=sorted(discovered_k), ghidra=sorted(discovered_g),
                            ghidra_non_thunk=gd["discovered_non_thunk"], revium=sorted(discovered_r)),
                rows=results)


def guard_probe(binary, refs, cli, kuna, image):
    """Compare only presentation settings. Do not modify or execute the ELF."""
    xrefs = json.loads(checked([cli, binary, "xrefs", "--json"])[0])
    entry, = [s["va"] for s in xrefs["symbols"]["symbols"]
              if s["source"] == "elf_plt_thunk" and s["name"] == "__stack_chk_fail@plt"]
    # Both pinned ELF images have a linear executable mapping at VA 0x400000.
    raw = binary.read_bytes()
    selectors = [part for va in sorted(refs) for part in ("--addr", hex(va))]
    batch = json.loads(checked([kuna, "decompile-all", binary, "--json", "--no-vars",
                               "--max-fn-seconds", "30", "--mode", "auto",
                               "--option", "stackguard", "off", *selectors])[0])
    if batch["error"]:
        raise ValueError("Kuna guard control failed")
    alternative = index_rows(batch["functions"], "address", refs)
    image["guard_plt"] = hex(entry)
    for va, (size, _) in refs.items():
        end = va + size
        offset = end - 0x400000
        tail = raw[offset - 5:offset]
        row = image["rows"][hex(va)]
        row["guard_tail"] = (size >= 5 and tail[0] == 0xe8
                             and end + int.from_bytes(tail[1:], "little", signed=True) == entry)
        alt = alternative[va]
        if alt["error"] or not alt["code"].strip():
            raise ValueError(f"Missing guard control at {hex(va)}")
        row["kuna"]["guard_changed"] = alt["code"] != row["kuna"]["code"]
        row["kuna"]["guard_visible_off"] = "__stack_chk_fail" in alt["code"]
        if va == 0x403500 and binary.name == "lua":
            row["kuna"]["guard_example"] = alt["code"]


def validate(data, snapshot):
    validate_snapshot(snapshot)
    if data["schema_version"] != 1:
        raise ValueError("Unknown comparison schema")
    if (data["revium_sha256"] != snapshot["binary_sha256"]
            or data["reference_sha256"] != snapshot["full_corpus"]["reference_sha256"]
            or data["images"].keys() != snapshot["whole_image"].keys()):
        raise ValueError("Comparison inputs differ from snapshot")
    for image, result in data["images"].items():
        refs = {r["va"]: r for r in snapshot["full_corpus"]["rows"] if r["image"] == image}
        if (result["sha256"] != snapshot["whole_image"][image]["sha256"]
                or refs.keys() != result["rows"].keys() or result["ghidra_version"] != data["ghidra_version"]):
            raise ValueError(f"{image}: inconsistent comparison")
        for address, row in result["rows"].items():
            ref = refs[address]
            if not isinstance(row["guard_tail"], bool):
                raise ValueError("Missing guard cohort")
            if ref["reason"] and ref["reason"] not in row["revium"]:
                raise ValueError("Partial reason mismatch")
            if row["revium"].startswith("C-like pseudocode") != (ref["status"] in ("linked", "unlinked")):
                raise ValueError("Revium output mismatch")
            for tool in ("kuna", "ghidra"):
                item = row[tool]
                if item["auto"] != (int(address, 16) in result["starts"][tool]):
                    raise ValueError("Discovery mismatch")
                if item["status"] not in ("exact", "error", "parent"):
                    raise ValueError("Unexpected outcome")
                if item["status"] != "error" and not item["code"].strip():
                    raise ValueError("Empty output")
                if (item["status"] == "parent") != bool(item.get("parent")) or item.get("parent") == address:
                    raise ValueError("Parent entry mismatch")
                if item.get("created") and item["auto"]:
                    raise ValueError("Created and discovered entry")


def summary(data, snapshot):
    validate(data, snapshot)
    output = {}
    for name, img in data["images"].items():
        refs = {int(r["va"], 16): (r["size"], r["name"]) for r in snapshot["full_corpus"]["rows"]
                if r["image"] == name}
        disc = {k: score_discovery(set(v), refs) for k, v in img["starts"].items()}
        output[name] = dict(discovery=disc, **{tool: dict(Counter(r[tool]["status"]
                            for r in img["rows"].values())) for tool in ("kuna", "ghidra")})
    return output


def write_report_data(path, data):
    # Keep a line per address for reviewable diffs. Individual code strings use JSON escapes.
    def encode(value):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    with path.open("x", encoding="utf-8") as f:
        f.write(encode({k: v for k, v in data.items() if k != "images"})[:-1])
        f.write(',\n"images":{')
        blocks = []
        for name, image in data["images"].items():
            meta = encode({k: v for k, v in image.items() if k != "rows"})
            rows = ",\n".join(encode(va) + ":" + encode(row) for va, row in image["rows"].items())
            blocks.append(encode(name) + ":" + meta[:-1] + ',\n"rows":{\n' + rows + '\n}}')
        f.write(",\n".join(blocks) + "}}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kuna", type=Path, required=True)
    parser.add_argument("--bin", type=Path, default=HERE.parents[1] / "target/release/revium")
    parser.add_argument("--analyze-headless")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Use a fresh path. Preserve existing observations.")
    cli, kuna = args.bin.resolve(), args.kuna.resolve()
    headless = find_analyze_headless(args.analyze_headless)
    env = default_java_env()
    snapshot = json.loads(SNAPSHOT.read_text())
    validate_snapshot(snapshot)
    targets = load_real_targets()
    verify_targets(targets)
    if sha256_file(cli) != snapshot["binary_sha256"]:
        parser.error("Use the matching Revium release binary for snapshot 04")
    expected = {(r["image"], r["va"]): r for r in snapshot["full_corpus"]["rows"]}
    version = checked([kuna, "--version"], 15)[0].strip()
    images = {}
    data = dict(schema_version=1, captured_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                host=host_metadata(), java=java_version_string(env), kuna_version=version,
                kuna_sha256=sha256_file(kuna), revium_sha256=sha256_file(cli),
                reference_sha256=snapshot["full_corpus"]["reference_sha256"], images=images)
    with tempfile.TemporaryDirectory(prefix="revium-comparison-") as tmp:
        for name, info in targets.items():
            print("Measuring", name, len(info["references"]), flush=True)
            binary = Path(tmp) / name
            shutil.copyfile(info["binary"], binary)
            if sha256_file(binary) != info["sha256"]:
                raise ValueError("Input changed before analysis")
            images[name] = measure_image(name, binary, info["references"], cli, kuna, headless, env, expected)
            guard_probe(binary, info["references"], cli, kuna, images[name])
    if sha256_file(kuna) != data["kuna_sha256"] or sha256_file(cli) != data["revium_sha256"]:
        raise ValueError("CLI changed during run")
    data["ghidra_version"] = images["lua"]["ghidra_version"]
    data["summary"] = summary(data, snapshot)
    write_report_data(args.output, data)
    print("Saved", args.output)


if __name__ == "__main__":
    main()
