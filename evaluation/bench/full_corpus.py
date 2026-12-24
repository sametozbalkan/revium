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
VA_RE = re.compile(r"0x[0-9a-fA-F]+")


def band_label(size):
    for low, high in BANDS:
        if size >= low and (not high or size <= high):
            return f"{low}–{high}" if high else f"{low}+"
    return "0"


def _normalize_reason(reason):
    return VA_RE.sub("VA", reason or "unspecified")


def _sorted_counts(counter):
    return dict(sorted(counter.items(), key=lambda kv: (-kv[1], kv[0])))


def _parse_va(value):
    if isinstance(value, bool):
        raise ValueError(f"Invalid VA: {value!r}")
    if isinstance(value, int):
        if value < 0:
            raise ValueError(f"Negative VA: {value!r}")
        return value
    if isinstance(value, str):
        parsed = int(value, 16)
        if parsed < 0:
            raise ValueError(f"Negative VA: {value!r}")
        return parsed
    raise ValueError(f"Invalid VA: {value!r}")


def _normalize_site(site):
    if site is None:
        return None
    return hex(_parse_va(site))


def _normalize_attempt(attempt):
    if attempt is None:
        return None
    if not isinstance(attempt, dict):
        raise ValueError(f"Diagnostic attempt must be a dict or None, got {type(attempt).__name__}")
    reason = attempt.get("reason")
    if reason is not None and not isinstance(reason, str):
        raise ValueError(f"Diagnostic reason must be a str or None, got {type(reason).__name__}")
    return {
        "reason": reason,
        "site": _normalize_site(attempt.get("site")),
    }


def normalize_diagnostics(raw):
    """Normalize structured explain diagnostics into a compact, deterministic dict."""
    if not isinstance(raw, dict):
        raise ValueError(f"Diagnostics must be a dict, got {type(raw).__name__}")
    resolved_by = raw.get("resolved_by")
    if resolved_by is not None and not isinstance(resolved_by, str):
        raise ValueError(f"Diagnostics resolved_by must be a str or None, got {type(resolved_by).__name__}")
    return {
        "resolved_by": resolved_by,
        "first": _normalize_attempt(raw.get("first")),
        "summary": _normalize_attempt(raw.get("summary")),
        "abi": _normalize_attempt(raw.get("abi")),
    }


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
    row = dict(image=name, va=hex(va), name=symbol, size=size, selected=selected,
               status=status, reason=result.get("partial_reason") or result.get("error"),
               unverified_internal_abi="unverified_internal_abi" in result["call_provenances"])
    diagnostics = result.get("diagnostics")
    if isinstance(diagnostics, dict):
        row["diagnostics"] = normalize_diagnostics(diagnostics)
    return row


def counts(rows):
    statuses = Counter(row["status"] for row in rows)
    return dict(total=len(rows), linked=statuses["linked"], partial=statuses["partial"],
                unlinked=statuses["unlinked"], error=statuses["error"], timeout=statuses["timeout"],
                linked_with_unverified_internal_abi=sum(
                    r["status"] == "linked" and r["unverified_internal_abi"] for r in rows))


def _summarize_diagnostics(rows):
    diag_rows = [r for r in rows if isinstance(r.get("diagnostics"), dict)]
    if not diag_rows:
        return None
    resolved_by = Counter()
    first_reasons = Counter()
    summary_reasons = Counter()
    abi_reasons = Counter()
    abi_site_present = 0
    abi_site_missing = 0
    for row in diag_rows:
        diag = row["diagnostics"]
        if diag.get("resolved_by") is not None:
            resolved_by[diag["resolved_by"]] += 1
        if row["status"] != "partial":
            continue
        for stage, counter in (
            ("first", first_reasons),
            ("summary", summary_reasons),
            ("abi", abi_reasons),
        ):
            attempt = diag.get(stage)
            if isinstance(attempt, dict) and attempt.get("reason") is not None:
                counter[_normalize_reason(attempt["reason"])] += 1
        abi = diag.get("abi")
        if isinstance(abi, dict) and (abi.get("reason") is not None or abi.get("site") is not None):
            if abi.get("site") is not None:
                abi_site_present += 1
            else:
                abi_site_missing += 1
    return {
        "rows_with_diagnostics": len(diag_rows),
        "resolved_by": _sorted_counts(resolved_by),
        "first_reasons": _sorted_counts(first_reasons),
        "summary_reasons": _sorted_counts(summary_reasons),
        "abi_reasons": _sorted_counts(abi_reasons),
        "abi_site_present": abi_site_present,
        "abi_site_missing": abi_site_missing,
    }


def summarize(rows):
    bands = {}
    for low, high in BANDS:
        label = f"{low}–{high}" if high else f"{low}+"
        bands[label] = counts([r for r in rows if r["size"] >= low and (not high or r["size"] <= high)])
    reasons = Counter(_normalize_reason(r["reason"])
                      for r in rows if r["status"] == "partial")
    result = dict(all=counts(rows), images={n: counts([r for r in rows if r["image"] == n]) for n in PINS},
                  selected=counts([r for r in rows if r["selected"]]),
                  remaining=counts([r for r in rows if not r["selected"]]),
                  over_256=counts([r for r in rows if r["size"] > 256]),
                  sizes=bands, partial_reasons=dict(reasons.most_common()))
    diag_summary = _summarize_diagnostics(rows)
    if diag_summary is not None:
        result["diagnostics_summary"] = diag_summary
    return result


def classify_diagnostic_sites(rows, references_by_image):
    """Classify partial ABI diagnostic sites against reference symbol intervals."""
    intervals_by_image = {
        image: sorted((va, va + size, name) for va, (size, name) in refs.items())
        for image, refs in references_by_image.items()
    }

    def find_owner(image, site_va):
        for start, end, name in intervals_by_image.get(image, ()):
            if start <= site_va < end:
                return start, name
            if start > site_va:
                break
        return None

    class_counts = {
        "same_symbol": 0,
        "other_symbol": 0,
        "outside_references": 0,
        "missing_site": 0,
    }
    by_reason = {}
    other_symbol_exits = []
    outside_reference_exits = []
    total_partial = 0

    for row in sorted(rows, key=lambda r: (r["image"], _parse_va(r["va"]))):
        if row.get("status") != "partial":
            continue
        total_partial += 1
        diag = row.get("diagnostics")
        abi = diag.get("abi") if isinstance(diag, dict) else None
        raw_reason = abi.get("reason") if isinstance(abi, dict) else None
        norm_reason = _normalize_reason(raw_reason) if raw_reason is not None else "unspecified"
        raw_site = abi.get("site") if isinstance(abi, dict) else None
        bucket = by_reason.setdefault(norm_reason, {
            "same_symbol": 0,
            "other_symbol": 0,
            "outside_references": 0,
            "missing_site": 0,
        })

        if raw_site is None:
            cls = "missing_site"
        else:
            site_va = _parse_va(raw_site)
            row_va = _parse_va(row["va"])
            owner = find_owner(row["image"], site_va)
            if owner is None:
                cls = "outside_references"
                outside_reference_exits.append({
                    "image": row["image"],
                    "va": row["va"],
                    "name": row["name"],
                    "abi_reason": raw_reason,
                    "site": hex(site_va),
                })
            elif owner[0] == row_va:
                cls = "same_symbol"
            else:
                cls = "other_symbol"
                other_symbol_exits.append({
                    "image": row["image"],
                    "va": row["va"],
                    "name": row["name"],
                    "abi_reason": raw_reason,
                    "site": hex(site_va),
                    "owner_va": hex(owner[0]),
                    "owner_name": owner[1],
                })
        class_counts[cls] += 1
        bucket[cls] += 1

    return {
        "total_partial": total_partial,
        "counts": class_counts,
        "by_reason": dict(sorted(by_reason.items())),
        "other_symbol_exits": other_symbol_exits,
        "outside_reference_exits": outside_reference_exits,
    }


def _row_index(snapshot, side):
    if snapshot.get("schema_version", 0) < 2:
        raise ValueError(f"{side}: diff requires schema_version >= 2")
    validate_snapshot(snapshot)
    full = snapshot["full_corpus"]
    index = {}
    for row in full["rows"]:
        key = (row["image"], row["va"])
        if key in index:
            raise ValueError(f"{side}: duplicate key {key}")
        index[key] = row
    return full, index


def _transition_delta_bucket():
    return {
        "before_linked": 0,
        "after_linked": 0,
        "net_delta": 0,
        "gained": 0,
        "lost": 0,
        "other_transitions": 0,
    }


def diff_sweeps(before_snapshot, after_snapshot):
    """Compare two validated schema-v2 snapshots across every frozen (image, va) row."""
    before_full, before_rows = _row_index(before_snapshot, "before")
    after_full, after_rows = _row_index(after_snapshot, "after")

    if before_full["reference_sha256"] != after_full["reference_sha256"]:
        raise ValueError("Reference set mismatch between snapshots")
    if before_rows.keys() != after_rows.keys():
        missing = sorted(before_rows.keys() - after_rows.keys())[:5]
        extra = sorted(after_rows.keys() - before_rows.keys())[:5]
        raise ValueError(f"Address set mismatch between snapshots (missing={missing}, extra={extra})")

    gained_links = []
    lost_links = []
    other_transitions = []
    unchanged_linked = 0
    unchanged_non_linked = 0
    selected_gained = 0
    selected_lost = 0

    by_image = {image: _transition_delta_bucket() for image in PINS}
    by_size_band = {
        (f"{low}–{high}" if high else f"{low}+"): _transition_delta_bucket()
        for low, high in BANDS
    }

    ordered_keys = sorted(before_rows.keys(), key=lambda kv: (kv[0], _parse_va(kv[1])))
    for key in ordered_keys:
        b = before_rows[key]
        a = after_rows[key]
        if (b["name"], b["size"], b["selected"]) != (a["name"], a["size"], a["selected"]):
            raise ValueError(f"Metadata mismatch at {key}")

        image = b["image"]
        band = band_label(b["size"])
        img_bucket = by_image[image]
        band_bucket = by_size_band[band]

        b_linked = b["status"] == "linked"
        a_linked = a["status"] == "linked"
        if b_linked:
            img_bucket["before_linked"] += 1
            band_bucket["before_linked"] += 1
        if a_linked:
            img_bucket["after_linked"] += 1
            band_bucket["after_linked"] += 1

        if not b_linked and a_linked:
            a_diag = a.get("diagnostics") if isinstance(a.get("diagnostics"), dict) else None
            gained_links.append({
                "image": image,
                "va": b["va"],
                "name": b["name"],
                "size": b["size"],
                "selected": b["selected"],
                "before_status": b["status"],
                "before_reason": b.get("reason"),
                "after_status": a["status"],
                "after_resolved_by": a_diag.get("resolved_by") if a_diag else None,
            })
            img_bucket["gained"] += 1
            band_bucket["gained"] += 1
            if b["selected"]:
                selected_gained += 1
        elif b_linked and not a_linked:
            a_diag = a.get("diagnostics") if isinstance(a.get("diagnostics"), dict) else None
            a_abi = a_diag.get("abi") if (a_diag and isinstance(a_diag.get("abi"), dict)) else None
            lost_links.append({
                "image": image,
                "va": b["va"],
                "name": b["name"],
                "size": b["size"],
                "selected": b["selected"],
                "before_status": b["status"],
                "after_status": a["status"],
                "after_reason": a.get("reason"),
                "after_abi_reason": a_abi.get("reason") if a_abi else None,
                "after_abi_site": a_abi.get("site") if a_abi else None,
            })
            img_bucket["lost"] += 1
            band_bucket["lost"] += 1
            if b["selected"]:
                selected_lost += 1
        elif b["status"] != a["status"]:
            other_transitions.append({
                "image": image,
                "va": b["va"],
                "name": b["name"],
                "size": b["size"],
                "selected": b["selected"],
                "before_status": b["status"],
                "before_reason": b.get("reason"),
                "after_status": a["status"],
                "after_reason": a.get("reason"),
            })
            img_bucket["other_transitions"] += 1
            band_bucket["other_transitions"] += 1
        elif b_linked:
            unchanged_linked += 1
        else:
            unchanged_non_linked += 1

    for bucket in (*by_image.values(), *by_size_band.values()):
        bucket["net_delta"] = bucket["after_linked"] - bucket["before_linked"]

    before_linked = sum(b["before_linked"] for b in by_image.values())
    after_linked = sum(b["after_linked"] for b in by_image.values())
    return {
        "before_label": before_snapshot.get("label"),
        "before_commit": before_snapshot.get("commit"),
        "after_label": after_snapshot.get("label"),
        "after_commit": after_snapshot.get("commit"),
        "total": len(ordered_keys),
        "before_linked": before_linked,
        "after_linked": after_linked,
        "net_delta": after_linked - before_linked,
        "gained_links": gained_links,
        "lost_links": lost_links,
        "other_transitions": other_transitions,
        "unchanged_linked": unchanged_linked,
        "unchanged_non_linked": unchanged_non_linked,
        "selected_gained": selected_gained,
        "selected_lost": selected_lost,
        "by_image": by_image,
        "by_size_band": by_size_band,
    }


def format_diff(diff):
    """Format a diff_sweeps result as concise human-readable text."""
    lines = [
        f"Sweep diff: {diff['before_label'] or 'before'} ({diff['before_commit'] or '?'})"
        f" -> {diff['after_label'] or 'after'} ({diff['after_commit'] or '?'})",
        f"Linked: {diff['before_linked']}/{diff['total']} -> {diff['after_linked']}/{diff['total']}"
        f" (net {diff['net_delta']:+d}, +{len(diff['gained_links'])} gained,"
        f" -{len(diff['lost_links'])} lost, {len(diff['other_transitions'])} other transitions)",
        f"Selected (64): +{diff['selected_gained']} gained, -{diff['selected_lost']} lost",
        f"Unchanged: {diff['unchanged_linked']} linked, {diff['unchanged_non_linked']} non-linked",
        "",
        "By image:",
    ]
    for image, b in diff["by_image"].items():
        lines.append(
            f"  {image:8s} {b['before_linked']:3d} -> {b['after_linked']:3d} "
            f"(net {b['net_delta']:+d}, +{b['gained']}/-{b['lost']}, other={b['other_transitions']})"
        )
    lines.append("")
    lines.append("By size band:")
    for band, b in diff["by_size_band"].items():
        lines.append(
            f"  {band:8s} {b['before_linked']:3d} -> {b['after_linked']:3d} "
            f"(net {b['net_delta']:+d}, +{b['gained']}/-{b['lost']}, other={b['other_transitions']})"
        )
    if diff["gained_links"]:
        lines.append("")
        lines.append(f"Gained links ({len(diff['gained_links'])}):")
        for item in diff["gained_links"]:
            sel = " [sample]" if item["selected"] else ""
            res = f" via {item['after_resolved_by']}" if item["after_resolved_by"] else ""
            lines.append(
                f"  + {item['image']}:{item['va']} {item['name']} ({item['size']} B){sel}"
                f" [{item['before_status']} -> linked{res}]"
            )
    if diff["lost_links"]:
        lines.append("")
        lines.append(f"Lost links ({len(diff['lost_links'])}):")
        for item in diff["lost_links"]:
            sel = " [sample]" if item["selected"] else ""
            detail = item["after_abi_reason"] or item["after_reason"] or "unspecified"
            if item["after_abi_site"]:
                detail += f" @ {item['after_abi_site']}"
            lines.append(
                f"  - {item['image']}:{item['va']} {item['name']} ({item['size']} B){sel}"
                f" [linked -> {item['after_status']}: {detail}]"
            )
    if diff["other_transitions"]:
        lines.append("")
        lines.append(f"Other transitions ({len(diff['other_transitions'])}):")
        for item in diff["other_transitions"]:
            sel = " [sample]" if item["selected"] else ""
            lines.append(
                f"  ~ {item['image']}:{item['va']} {item['name']} ({item['size']} B){sel}"
                f" [{item['before_status']} -> {item['after_status']}]"
            )
    return "\n".join(lines)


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
            if "diagnostics" in row:
                if not isinstance(row["diagnostics"], dict):
                    raise ValueError(f"{image}:{row['va']}: diagnostics must be an object when present")
                if row["diagnostics"] != normalize_diagnostics(row["diagnostics"]):
                    raise ValueError(f"{image}:{row['va']}: unnormalized diagnostics")
            va = int(row["va"], 16)
            if row["selected"] != (va in selected):
                raise ValueError("Historical sample mismatch")
            if row["selected"]:
                result = snapshot["functions"][f"{image}:{hex(va)}"]
                if row != outcome(image, va, *refs[va], True, result):
                    raise ValueError("Inconsistent historical outcome")
    if summarize(rows) != full["summary"]:
        raise ValueError("Stale sweep summary")
