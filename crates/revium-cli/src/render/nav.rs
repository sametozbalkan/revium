//! Bounded CLI navigation & evidence views: `summary` (`revium.summary/1`),
//! `lookup` (`revium.lookup/1`), and `symbols --json` (R4.18.16 Checkpoint 16B).
use anyhow::{Result, ensure};
use revium_analysis::{
    Image,
    functions::{DiscoveryBudget, RangeEntry, RangeIndex},
    semantics::{Flow, FlowStrategy, Report},
    structure::Kind,
};
use revium_core::Va;
use serde_json::{Value, json};
use std::{collections::BTreeSet, io::Write};

fn fmt_va(v: u64) -> String {
    format!("{v:#x}")
}

fn clean_import_symbol(name: Option<&str>, ordinal: Option<u16>, slot_va: u64) -> String {
    if let Some(n) = name {
        n.strip_suffix("@plt").unwrap_or(n).to_owned()
    } else if let Some(ord) = ordinal {
        format!("ord_{ord}")
    } else {
        format!("import_{slot_va:x}")
    }
}

pub(super) fn render_symbols_json(
    image: &Image<'_>,
    name: &str,
    mut out: impl Write,
) -> Result<()> {
    let report = image.symbols_report()?;
    let needle = name.trim().to_ascii_lowercase();
    let matches_filter = |s: &str| needle.is_empty() || s.to_ascii_lowercase().contains(&needle);

    let symbols: Vec<Value> = report
        .symbols
        .iter()
        .filter(|s| matches_filter(&s.name) || matches_filter(&s.source))
        .map(|s| {
            json!({
                "va": fmt_va(s.va),
                "name": s.name,
                "source": s.source,
                "size": s.size,
                "binding": s.binding,
            })
        })
        .collect();

    let imports: Vec<Value> = report
        .imports
        .iter()
        .filter(|imp| {
            needle.is_empty()
                || imp.name.as_deref().is_some_and(matches_filter)
                || imp.library.as_deref().is_some_and(matches_filter)
        })
        .map(|imp| {
            json!({
                "library": imp.library,
                "name": imp.name,
                "ordinal": imp.ordinal,
                "slot": fmt_va(imp.slot_va),
                "thunk": imp.thunk_va.map(fmt_va),
                "reloc_kind": imp.reloc_kind,
            })
        })
        .collect();

    let payload = json!({
        "format": report.format,
        "symbols": symbols,
        "imports": imports,
        "needed_libraries": report.needed_libraries,
        "truncated": report.truncated,
    });
    serde_json::to_writer(&mut out, &payload)?;
    writeln!(out)?;
    Ok(())
}

pub(super) fn render_summary(
    image: &Image<'_>,
    is_pe: bool,
    start: Option<u64>,
    local: bool,
    json: bool,
    mut out: impl Write,
) -> Result<()> {
    let report = if local {
        image.explain_local(start.map(Va))?
    } else {
        image.explain(start.map(Va))?
    };
    let summary = build_summary_json(image, is_pe, local, &report);
    if json {
        serde_json::to_writer(&mut out, &summary)?;
        writeln!(out)?;
        return Ok(());
    }

    writeln!(
        out,
        "Summary {}  status={}  strategy={}",
        summary["root"].as_str().unwrap_or("?"),
        summary["root_status"].as_str().unwrap_or("?"),
        summary["flow_strategy"].as_str().unwrap_or("?"),
    )?;
    writeln!(
        out,
        "Image SHA-256  {}",
        summary["image_digest"].as_str().unwrap_or("?")
    )?;
    if let Some(diags) = summary["diagnostics"].as_array() {
        for d in diags {
            let va_part = d["va"].as_str().unwrap_or("-");
            writeln!(
                out,
                "  [{}] {}  va={}  {}",
                d["strategy"].as_str().unwrap_or("?"),
                d["id"].as_str().unwrap_or("?"),
                va_part,
                d["reason"].as_str().unwrap_or(""),
            )?;
        }
    }
    if let Some(imps) = summary["assumptions"]["imported_calls"].as_array() {
        for imp in imps {
            let lib = imp["library"].as_str().unwrap_or("-");
            writeln!(
                out,
                "  import call {}  lib={}  symbol={}",
                imp["va"].as_str().unwrap_or("?"),
                lib,
                imp["symbol"].as_str().unwrap_or("?"),
            )?;
        }
    }
    if let Some(unres) = summary["assumptions"]["unresolved_indirect_calls"].as_array()
        && !unres.is_empty()
    {
        let joined: Vec<&str> = unres.iter().filter_map(Value::as_str).collect();
        writeln!(out, "  unresolved indirect calls: {}", joined.join(", "))?;
    }
    Ok(())
}

fn build_summary_json(image: &Image<'_>, is_pe: bool, local: bool, report: &Report) -> Value {
    let root = report.graph.root;
    let root_status = match &report.flow {
        Flow::Ready(_) => "ready",
        Flow::Partial(_) => "partial",
    };
    let flow_strategy = match report.diagnostics.as_ref().and_then(|d| d.resolved_by) {
        Some(FlowStrategy::Direct) => "direct",
        Some(FlowStrategy::SummaryBridge) => "summary_bridge",
        Some(FlowStrategy::AbiCalls) => "abi_calls",
        None => "none",
    };

    let mut diagnostics = Vec::new();
    if let Some(d) = &report.diagnostics {
        for (strategy, opt) in [
            ("first", d.first.as_ref()),
            ("summary", d.summary.as_ref()),
            ("abi", d.abi.as_ref()),
        ] {
            let Some(stop) = opt else {
                continue;
            };
            let insn_id = stop
                .site
                .filter(|va| report.graph.lines.contains_key(va))
                .map(|va| format!("insn:{va:x}"));
            let span = stop.site.and_then(|va| {
                let line = report.graph.lines.get(&va)?;
                Some(json!({
                    "file": line.file,
                    "length": line.bytes.len() as u64,
                }))
            });
            diagnostics.push(json!({
                "strategy": strategy,
                "id": format!("diag:{strategy}"),
                "reason": stop.reason,
                "va": stop.site.map(fmt_va),
                "insn_id": insn_id,
                "span": span,
            }));
        }
    }

    // Resolve imports and unresolved indirect calls via Revium's own ReferencesBundle
    // (avoids duplicating x86 decoding or private boundary constructors in revium-cli).
    let mut imported_calls = Vec::new();
    let mut seen_imp_sites = BTreeSet::new();
    let mut unresolved_indirect = BTreeSet::new();

    if let Ok(bundle) = image.references_report(Some(Va(root)), local, None, None) {
        for edge in &bundle.xrefs.edges {
            if !edge.unresolved
                && matches!(edge.kind.as_str(), "import_call" | "import_jump")
                && seen_imp_sites.insert(edge.from)
            {
                let sym = clean_import_symbol(
                    edge.target_name.as_deref(),
                    None,
                    edge.via_slot.or(edge.to).unwrap_or(0),
                );
                imported_calls.push(json!({
                    "va": fmt_va(edge.from),
                    "slot": edge.via_slot.map(fmt_va),
                    "library": edge.target_library,
                    "symbol": sym,
                }));
            }
        }
    }
    for edge in report.graph.edges.iter() {
        if edge.kind == Kind::Call && edge.to.is_none() && !seen_imp_sites.contains(&edge.from) {
            unresolved_indirect.insert(edge.from);
        }
    }
    imported_calls.sort_by_key(|v| {
        v["va"]
            .as_str()
            .and_then(|s| s.strip_prefix("0x"))
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .unwrap_or(0)
    });

    let (unverified_internal_abi_calls, call_assumptions, return_contract) = match &report.flow {
        Flow::Ready(prog) => {
            let calls = prog.call_evidence(is_pe);
            let unverified = calls
                .iter()
                .filter(|c| c.provenance == "unverified_internal_abi")
                .count();
            let ret = prog.return_evidence().kind.as_str().to_owned();
            (unverified, calls.len(), Some(ret))
        }
        Flow::Partial(_) => (0, 0, None),
    };

    let partial_rows = report
        .partial_pseudocode
        .as_ref()
        .map_or(0, |p| p.rows.len());
    let partial_truncated = report
        .partial_pseudocode
        .as_ref()
        .is_some_and(|p| p.truncated);
    let (stack_objects, memory_barriers, stack_truncated) = match &report.stack_memory {
        Some(sm) => (sm.objects.len(), sm.barriers.len(), sm.truncated),
        None => (0, 0, false),
    };

    json!({
        "schema": "revium.summary/1",
        "image_digest": image.sha256(),
        "root": fmt_va(root),
        "root_status": root_status,
        "flow_strategy": flow_strategy,
        "diagnostics": diagnostics,
        "assumptions": {
            "unverified_internal_abi_calls": unverified_internal_abi_calls,
            "call_assumptions": call_assumptions,
            "return_contract": return_contract,
            "imported_calls": imported_calls,
            "unresolved_indirect_calls": unresolved_indirect.into_iter().map(fmt_va).collect::<Vec<_>>(),
        },
        "counts": {
            "instructions": report.graph.lines.len(),
            "blocks": report.graph.blocks.len(),
            "partial_rows": partial_rows,
            "stack_objects": stack_objects,
            "memory_barriers": memory_barriers,
        },
        "truncated": {
            "partial_pseudocode_truncated": partial_truncated,
            "stack_memory_truncated": stack_truncated,
        },
    })
}

pub(super) fn render_lookup(
    image: &Image<'_>,
    va: u64,
    start: Option<u64>,
    direction: &str,
    json: bool,
    mut out: impl Write,
) -> Result<()> {
    ensure!(
        matches!(direction, "in" | "out" | "both"),
        "invalid --direction {direction:?}; expected \"in\", \"out\", or \"both\""
    );

    let budget = DiscoveryBudget::default();
    let catalog = image.functions_with_budget_cancellable(start.map(Va), budget, &|| false)?;
    let mut range_items: Vec<RangeEntry> = RangeIndex::from_catalog(&catalog).entries().to_vec();

    // Supplement with symbol sizes when unwind/runtime tables are absent.
    if let Ok(syms) = image.symbols_report() {
        for sym in &syms.symbols {
            if let Some(sz) = sym.size
                && sz > 0
                && let Some(end) = sym.va.checked_add(sz)
            {
                range_items.push(RangeEntry {
                    start: sym.va,
                    end,
                    owner: sym.va,
                });
            }
        }
    }

    // Include decoded structure block ranges for the requested start (or all
    // discovered entries up to 512 when scanning the whole binary, including
    // owners that already have unwind/runtime extents so shared cold fragments
    // and out-of-line branch edges are never dropped).
    const MAX_LOOKUP_SEEDS: usize = 512;
    let mut struct_seeds = BTreeSet::new();
    if let Some(s) = start {
        struct_seeds.insert(s);
    } else {
        for &fn_va in catalog.rows.keys() {
            if struct_seeds.len() >= MAX_LOOKUP_SEEDS {
                break;
            }
            struct_seeds.insert(fn_va);
        }
    }
    for &seed in &struct_seeds {
        if let Ok(g) = image.function_structure(Some(Va(seed))) {
            range_items.extend(RangeIndex::from_structure(&g).entries().iter().copied());
        }
    }

    let index = RangeIndex::new(range_items);
    let mut exact_entries_set = BTreeSet::new();
    if catalog.rows.contains_key(&va) {
        exact_entries_set.insert(va);
    }
    for e in index.exact_start(va) {
        if e.owner == va {
            exact_entries_set.insert(e.start);
        }
    }
    let containing_raw = index.containing(va);
    let containing: Vec<Value> = containing_raw
        .iter()
        .map(|e| {
            json!({
                "start": fmt_va(e.start),
                "end": fmt_va(e.end),
                "owner": fmt_va(e.owner),
            })
        })
        .collect();
    let containing_owners: Vec<String> = containing_raw
        .iter()
        .map(|e| e.owner)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(fmt_va)
        .collect();

    let want_in = matches!(direction, "in" | "both");
    let want_out = matches!(direction, "out" | "both");

    let mut seen_in = BTreeSet::new();
    let mut seen_out = BTreeSet::new();
    let mut xrefs_in = Vec::new();
    let mut xrefs_out = Vec::new();
    let xref_seeds: Vec<u64> = if let Some(s) = start {
        vec![s]
    } else {
        struct_seeds.iter().copied().collect()
    };
    let edge_to_json = |e: &revium_analysis::symbols::XrefEdge| -> Value {
        json!({
            "from": fmt_va(e.from),
            "to": e.to.map(fmt_va),
            "kind": e.kind,
            "unresolved": e.unresolved,
            "via_slot": e.via_slot.map(fmt_va),
            "via_thunk": e.via_thunk.map(fmt_va),
            "target_name": e.target_name,
            "target_library": e.target_library,
            "provenance": e.provenance,
        })
    };
    let edge_key = |e: &revium_analysis::symbols::XrefEdge| {
        (
            e.from,
            e.to,
            e.kind.clone(),
            e.via_slot,
            e.via_thunk,
            e.target_name.clone(),
            e.target_library.clone(),
            e.unresolved,
        )
    };
    for seed in xref_seeds {
        let Ok(bundle) = image.references_report(Some(Va(seed)), false, Some(va), None) else {
            continue;
        };
        if want_in {
            let edges = if !bundle.xrefs.incoming.is_empty() {
                &bundle.xrefs.incoming
            } else {
                &bundle.xrefs.edges
            };
            for e in edges {
                if (e.to == Some(va) || e.via_slot == Some(va) || e.via_thunk == Some(va))
                    && seen_in.insert(edge_key(e))
                {
                    xrefs_in.push((edge_key(e), edge_to_json(e)));
                }
            }
        }
        if want_out {
            let edges = if !bundle.xrefs.outgoing.is_empty() {
                &bundle.xrefs.outgoing
            } else {
                &bundle.xrefs.edges
            };
            for e in edges {
                if e.from == va && seen_out.insert(edge_key(e)) {
                    xrefs_out.push((edge_key(e), edge_to_json(e)));
                }
            }
        }
    }
    xrefs_in.sort_by(|a, b| a.0.cmp(&b.0));
    xrefs_out.sort_by(|a, b| a.0.cmp(&b.0));
    let xrefs_in: Vec<Value> = xrefs_in.into_iter().map(|(_, v)| v).collect();
    let xrefs_out: Vec<Value> = xrefs_out.into_iter().map(|(_, v)| v).collect();

    let exact_entries: Vec<String> = exact_entries_set.into_iter().map(fmt_va).collect();
    let payload = json!({
        "schema": "revium.lookup/1",
        "va": fmt_va(va),
        "exact_entries": exact_entries,
        "containing": containing,
        "containing_owners": containing_owners,
        "xrefs_in": xrefs_in,
        "xrefs_out": xrefs_out,
    });
    if json {
        serde_json::to_writer(&mut out, &payload)?;
        writeln!(out)?;
        return Ok(());
    }

    writeln!(out, "Lookup {va:#x}  direction={direction}")?;
    writeln!(
        out,
        "  exact_entries: {}",
        if exact_entries.is_empty() {
            "none".into()
        } else {
            exact_entries.join(", ")
        }
    )?;
    writeln!(
        out,
        "  containing_owners: {}",
        if containing_owners.is_empty() {
            "none".into()
        } else {
            containing_owners.join(", ")
        }
    )?;
    writeln!(
        out,
        "  xrefs_in={}  xrefs_out={}",
        payload["xrefs_in"].as_array().map_or(0, Vec::len),
        payload["xrefs_out"].as_array().map_or(0, Vec::len)
    )?;
    Ok(())
}
