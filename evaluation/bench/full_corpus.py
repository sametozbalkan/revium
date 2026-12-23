"""Fixed reference-address sweep. No discovery or semantic credit for printing C."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import re

from corpus import select_r410, sha256_file

# GCC 13.3.0 -O2. Hash parsed reference tuples so whitespace in nm is immaterial.
PINS = {
    "lua": (698, "4d75773f8f3b0cd92bfe334e03b9c3a471e3de3e2b2be7d7a3cae2a64ab5c881",
            "7f57c81da3163b59110e4f3e387805da2670fc4b4e035085f2765d19f17b4de9"),
    "minigzip": (142, "26b2ec7b9c06714fc170a1f006585e55c624f4359b21a1dcaf72cc941b448a8d",
                 "31987ce50fd022d9859f96432fa730327415ad396da977dd486330b0fab45516"),
}
BANDS = ((1, 32), (33, 128), (129, 256), (257, 512), (513, None))


def reference_hash(refs):
    encoded = json.dumps(sorted(refs.items()), separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def verify_targets(targets):
    if targets.keys() != PINS.keys():
        raise ValueError("Expected exactly lua and minigzip")
    for name, info in targets.items():
        refs = info["references"]
        identity = len(refs), sha256_file(info["binary"]), reference_hash(refs)
        if identity != PINS[name] or identity[1] != info["sha256"]:
            raise ValueError(f"{name}: binary or reference set differs from the frozen 840")
        expected = {f"{name}:{hex(va)}": va for va in select_r410(refs)}
        selected = info["selected"]
        if (len(selected) != 32 or {t["id"]: t["va"] for t in selected} != expected
                or any(t["va_hex"] != hex(t["va"]) or t["corpus"] != name
                       or (t["size"], t["name"]) != refs[t["va"]] for t in selected)):
            raise ValueError(f"{name}: historical selection changed")


def outcome(name, va, size, symbol, selected, result):
    status = result["status"]
    if status == "ready":
        status = "linked" if result["all_spans_linked"] else "unlinked"
    if status not in ("linked", "unlinked", "partial", "error", "timeout"):
        raise ValueError(f"Unknown result {status}")
    return dict(image=name, va=hex(va), name=symbol, size=size, selected=selected,
                status=status, reason=result.get("partial_reason") or result.get("error"),
                unverified_internal_abi="unverified_internal_abi" in result["call_provenances"])


def counts(rows):
    statuses = Counter(row["status"] for row in rows)
    return dict(total=len(rows), linked=statuses["linked"], partial=statuses["partial"],
                unlinked=statuses["unlinked"], error=statuses["error"], timeout=statuses["timeout"],
                linked_with_unverified_internal_abi=sum(
                    r["status"] == "linked" and r["unverified_internal_abi"] for r in rows))


def summarize(rows):
    bands = {}
    for low, high in BANDS:
        label = f"{low}–{high}" if high else f"{low}+"
        bands[label] = counts([r for r in rows if r["size"] >= low and (not high or r["size"] <= high)])
    reasons = Counter(re.sub(r"0x[0-9a-fA-F]+", "VA", r["reason"] or "unspecified")
                      for r in rows if r["status"] == "partial")
    return dict(all=counts(rows), images={n: counts([r for r in rows if r["image"] == n]) for n in PINS},
                selected=counts([r for r in rows if r["selected"]]),
                remaining=counts([r for r in rows if not r["selected"]]),
                over_256=counts([r for r in rows if r["size"] > 256]),
                sizes=bands, partial_reasons=dict(reasons.most_common()))


def sweep(targets, analyze, sampled=None):
    """Reuse the 64 results only from this invocation. Never read a previous run."""
    verify_targets(targets)
    rows = []
    for image, info in targets.items():
        selected = {t["va"] for t in info["selected"]}
        for va, (size, symbol) in sorted(info["references"].items()):
            if va in selected and sampled is not None:
                result = sampled[f"{image}:{hex(va)}"]
            else:
                result = analyze(info["binary"], hex(va))
            rows.append(outcome(image, va, size, symbol, va in selected, result))
    verify_targets(targets)
    return dict(reference_sha256={n: p[2] for n, p in PINS.items()}, summary=summarize(rows), rows=rows)


def validate_snapshot(snapshot):
    """Reject missing rows, changed references and stale totals before rendering."""
    if snapshot["schema_version"] == 1:
        return
    full = snapshot["full_corpus"]
    rows = full["rows"]
    if len(rows) != sum(pin[0] for pin in PINS.values()):
        raise ValueError("Incomplete reference sweep")
    for image, (total, digest, ref_digest) in PINS.items():
        subset = [r for r in rows if r["image"] == image]
        refs = {int(r["va"], 16): (r["size"], r["name"]) for r in subset}
        if (len(refs) != total or reference_hash(refs) != ref_digest
                or full["reference_sha256"][image] != ref_digest
                or snapshot["whole_image"][image]["sha256"] != digest):
            raise ValueError(f"{image}: snapshot reference mismatch")
        selected = set(select_r410(refs))
        for row in subset:
            va = int(row["va"], 16)
            if row["selected"] != (va in selected):
                raise ValueError("Historical sample mismatch")
            if row["selected"]:
                result = snapshot["functions"][f"{image}:{hex(va)}"]
                if row != outcome(image, va, *refs[va], True, result):
                    raise ValueError("Inconsistent historical outcome")
    if summarize(rows) != full["summary"]:
        raise ValueError("Stale sweep summary")
