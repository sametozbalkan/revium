use super::flow_budget_from_args;
use anyhow::Result;
use revium_analysis::Image;
use revium_core::Va;
use std::io::Write;

pub(super) fn render_memory(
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
    let frame = report.frame_analysis(is_pe);
    let accesses = report.memory_accesses();
    let base_flow = report.base_flow(&accesses);
    let partial = match &report.flow {
        revium_analysis::semantics::Flow::Partial(why) => Some(why),
        _ => None,
    };
    if json {
        let operands: std::collections::BTreeMap<_, _> = accesses
            .iter()
            .filter_map(|a| {
                let line = report.graph.lines.get(&a.site)?;
                Some((a.site, revium_analysis::semantics::address_parts(line)?))
            })
            .collect();
        serde_json::to_writer(
            out,
            &serde_json::json!({
                "root":report.graph.root,"local":local || report.graph.local_only,
                "operands":operands,"partial":partial,"diagnostics":report.diagnostics,
                "accesses":accesses,"frame":frame,"base_flow":base_flow,
                "stack_memory":report.stack_memory
            }),
        )?;
        return Ok(());
    }
    writeln!(
        out,
        "Memory at {:#x}    {} access(es)",
        report.graph.root,
        accesses.len()
    )?;
    if let Some(why) = partial {
        writeln!(out, "Partial analysis    {why}")?;
    }
    if let Some(sm) = &report.stack_memory {
        writeln!(
            out,
            "Stack objects    {} object(s)    {} version(s)    {} barrier(s)    frame_balanced={}    escaped_all={}",
            sm.objects.len(),
            sm.versions.len(),
            sm.barriers.len(),
            sm.frame_balanced,
            sm.escaped_all
        )?;
        for obj in &sm.objects {
            let escapes = if obj.escape_sites.is_empty() {
                String::new()
            } else {
                format!(
                    "    escapes [{}]",
                    obj.escape_sites
                        .iter()
                        .map(|v| format!("{v:#x}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            let barriers = if obj.barrier_ids.is_empty() {
                String::new()
            } else {
                format!(
                    "    barriers [{}]",
                    obj.barrier_ids
                        .iter()
                        .map(|id| id.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            writeln!(
                out,
                "  {}  [{}, {})  {}-bit  {:?}  {}  survives={}{escapes}{barriers}",
                obj.id,
                obj.start,
                obj.end,
                obj.width_bits,
                obj.status,
                obj.provenance,
                obj.survives_barriers
            )?;
        }
        for b in &sm.barriers {
            writeln!(
                out,
                "  Barrier #{} at {:#x}  {:?}  invalidated=[{}]  surviving=[{}]  {}",
                b.id,
                b.site,
                b.kind,
                b.invalidated_objects.join(", "),
                b.surviving_objects.join(", "),
                b.detail
            )?;
        }
    }
    writeln!(
        out,
        "Frame    {}    {}    offsets relative to entry rsp",
        frame.abi,
        if frame.balanced {
            "balanced under ABI assumptions"
        } else {
            "incomplete"
        }
    )?;
    let offset = |n: Option<i64>| n.map_or_else(|| "?".into(), |v| format!("{v:+}"));
    for e in frame.events {
        let slot = e
            .slot
            .map(|n| format!("    slot {n:+}"))
            .unwrap_or_default();
        writeln!(
            out,
            "{:#x}    {}    rsp {} -> {}{slot}    {}",
            e.site,
            e.action,
            offset(e.before),
            offset(e.after),
            e.detail
        )?;
    }
    for r in accesses {
        writeln!(
            out,
            "{:#x}    {}    {} {}{}-bit    {}    {}    {}",
            r.site,
            r.kind,
            r.action,
            if r.signed { "signed " } else { "" },
            r.bits,
            r.location,
            r.detail,
            if r.verified {
                "closed flow"
            } else {
                "observation"
            }
        )?;
        let base = &base_flow[&r.site];
        write!(out, "    Base flow    {}    ", base.status)?;
        if let Some(origin) = &base.origin {
            write!(out, "entry {origin}")?;
            for (index, site) in base.copies.iter().enumerate() {
                let separator = if index == 0 { "    copies " } else { ", " };
                write!(out, "{separator}{site:#x}")?;
            }
            writeln!(out)?;
        } else if let (Some(site), Some(why)) = (base.stop_site, &base.stop) {
            writeln!(out, "stopped at {site:#x}    {why}")?;
        }
    }
    Ok(())
}

pub(super) fn render_calls(
    image: &Image<'_>,
    is_pe: bool,
    start: Option<u64>,
    local: bool,
    summaries: bool,
    json: bool,
    mut out: impl Write,
) -> Result<()> {
    if summaries {
        let ip = image.analyze_interprocedural(
            start.map(Va),
            revium_analysis::semantics::SummaryBudget::default(),
        )?;
        if json {
            serde_json::to_writer(out, &ip)?;
            return Ok(());
        }
        writeln!(
            out,
            "Interprocedural calls from {:#x}    {} call site(s)    {} summary(ies)    ABI {}    v{}",
            ip.root,
            ip.calls.len(),
            ip.summaries.len(),
            ip.abi,
            ip.analysis_version
        )?;
        writeln!(
            out,
            "LLIL    {} total    {} lifted    {} opaque    {} continued after opaque",
            ip.llil.total_instructions,
            ip.llil.lifted_instructions,
            ip.llil.opaque_instructions,
            ip.llil.continued_after_opaque
        )?;
        for b in &ip.llil.barriers {
            writeln!(
                out,
                "    Opaque barrier {:#x} ({})    clobbers [{}]    flags={}    mem_barrier={}    fatal={}",
                b.va,
                b.mnemonic,
                b.clobbered_regs.join(", "),
                b.clobbers_flags,
                b.memory_barrier,
                b.fatal_control
            )?;
        }
        for s in &ip.summaries {
            writeln!(
                out,
                "Summary {:#x}    {}    preserved [{}]    clobbers [{}]    mem={}",
                s.callee,
                s.status.as_str(),
                s.preserved_regs.join(", "),
                s.clobbered_regs.join(", "),
                s.memory.kind
            )?;
            for eff in &s.memory.effects {
                let off_fmt = if eff.offset < 0 {
                    format!("- 0x{:x}", eff.offset.unsigned_abs())
                } else {
                    format!("+ 0x{:x}", eff.offset)
                };
                writeln!(
                    out,
                    "    Memory {} [{} {}] ({}b) at {:#x}    verified={}",
                    eff.direction,
                    eff.base_register,
                    off_fmt,
                    eff.width_bits,
                    eff.site,
                    eff.verified
                )?;
            }
            if !s.nested_calls.is_empty() {
                let nested: Vec<String> =
                    s.nested_calls.iter().map(|va| format!("{va:#x}")).collect();
                writeln!(out, "    Nested callees    {}", nested.join(", "))?;
            }
        }
        let address = |v: Option<u64>| v.map_or_else(|| "unknown".into(), |a| format!("{a:#x}"));
        for c in &ip.calls {
            writeln!(
                out,
                "{:#x} -> {}    resume {}    {}    reused={}    mem_barrier={}",
                c.site,
                address(c.target),
                address(c.resume),
                c.status,
                c.summary_reused,
                c.memory_barrier
            )?;
            for hop in &c.provenance {
                writeln!(out, "    [{}] {:#x}    {}", hop.role, hop.va, hop.detail)?;
            }
        }
        return Ok(());
    }
    let report = if local {
        image.explain_local(start.map(Va))?
    } else {
        image.explain(start.map(Va))?
    };
    let graph = &report.graph;
    let pe = is_pe;
    let sites = revium_analysis::semantics::call_sites(graph, &report.traces, &report.flow, pe);
    let abi = if pe { "Windows x64" } else { "System V AMD64" };
    let reason = match &report.flow {
        revium_analysis::semantics::Flow::Partial(why) => Some(why),
        _ => None,
    };
    if json {
        serde_json::to_writer(
            out,
            &serde_json::json!({
                "root":graph.root, "local": local || graph.local_only, "abi":abi, "sites":sites,
                "instructions": graph.lines.len(),"blocks":graph.blocks.len(),"gaps":graph.gaps.len(),
                "partial":reason, "diagnostics":report.diagnostics
            }),
        )?;
        return Ok(());
    }
    writeln!(
        out,
        "Calls from {:#x}    {} site(s)    {} instructions    {}    assumed {abi}",
        graph.root,
        sites.len(),
        graph.lines.len(),
        if local || graph.local_only {
            "local"
        } else {
            "expanded"
        }
    )?;
    if let Some(why) = reason {
        writeln!(out, "Partial analysis    {why}")?;
    }
    let address = |v: Option<u64>| v.map_or_else(|| "unknown".into(), |a| format!("{a:#x}"));
    for row in sites {
        writeln!(
            out,
            "{:#x} -> {}    resume {}    {}",
            row.site,
            address(row.target),
            address(row.resume),
            row.status
        )?;
        for hint in &row.setup {
            writeln!(
                out,
                "    Nearby write    {} at {:#x} (possible #{})",
                hint.register, hint.site, hint.position
            )?;
        }
        if let Some(read) = row.resume_read {
            writeln!(out, "    Continuation reads eax/rax at {read:#x}")?;
        }
        for input in &row.arguments {
            writeln!(out, "    {input}")?;
        }
        if let Some(result) = row.result {
            writeln!(out, "    {result}    writes {}", row.clobbers.join(", "))?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_explain(
    image: &Image<'_>,
    start: Option<u64>,
    local: bool,
    effects: bool,
    max_blocks: Option<usize>,
    max_insns: Option<usize>,
    json: bool,
    mut out: impl Write,
) -> Result<()> {
    let flow_budget = flow_budget_from_args(max_blocks, max_insns)?;
    let structure_budget = if local {
        revium_analysis::structure::ExpansionBudget::local_default()
    } else {
        revium_analysis::structure::ExpansionBudget::default()
    };
    let report = image.explain_with_budget_cancellable(
        start.map(Va),
        local,
        structure_budget,
        flow_budget,
        &|| false,
    )?;
    if json {
        serde_json::to_writer(out, &report)?;
        return Ok(());
    }
    writeln!(
        out,
        "Block-local {}   Modeled {}/{} instructions   {} gaps",
        if effects { "register effects" } else { "SSA" },
        report.covered(),
        report.graph.lines.len(),
        report.graph.gaps.len()
    )?;
    writeln!(
        out,
        "Inputs reset at each block. Arithmetic wraps at 32 bits. File values are observations."
    )?;
    for (va, trace) in &report.traces {
        writeln!(out, "Block {va:#x}")?;
        for step in &trace.steps {
            let expr = if effects {
                step.effect()
            } else {
                step.pseudocode()
            };
            writeln!(
                out,
                "  {:#x}  file {:#x} + {}  {expr}",
                step.source.va, step.source.file, step.source.len
            )?;
            if let Some(value) = step.observation(false) {
                writeln!(out, "    {value}")?;
            }
        }
        if trace.skipped > 0 {
            writeln!(
                out,
                "  {} later instruction(s) skipped. See structure for original lines.",
                trace.skipped
            )?;
        }
    }
    Ok(())
}

fn format_signed_offset(offset: i64) -> String {
    if offset < 0 {
        format!("-0x{:x}", offset.unsigned_abs())
    } else {
        format!("+0x{offset:x}")
    }
}

pub(crate) fn write_type_report(
    report: &revium_analysis::semantics::TypeReport,
    mut out: impl Write,
) -> Result<()> {
    writeln!(
        out,
        "Type recovery at {:#x}  ABI {}  scope {}",
        report.root, report.abi, report.flow_scope
    )?;
    if report.signature.parameters.is_empty() {
        writeln!(out, "Parameters        none observed")?;
    } else {
        writeln!(out, "Parameters")?;
        for p in &report.signature.parameters {
            let sites = p
                .evidence_sites
                .iter()
                .map(|s| format!("{s:#x}"))
                .collect::<Vec<_>>()
                .join(", ");
            let alts = if p.alternatives.is_empty() {
                String::new()
            } else {
                format!("  alt [{}]", p.alternatives.join(", "))
            };
            writeln!(
                out,
                "  #{}  {:4}  {:8}  ({})  sites [{}]{alts}",
                p.slot, p.register, p.proposed_type, p.confidence, sites
            )?;
            for c in &p.conflicts {
                writeln!(out, "      conflict [{}] {}", c.kind, c.detail)?;
            }
        }
    }
    writeln!(out, "Return            {}", report.signature.return_type)?;
    if let Some(reason) = &report.signature.unknown_reason {
        writeln!(out, "Return note       {reason}")?;
    }
    if report.layouts.is_empty() {
        writeln!(out, "Layouts           none recovered")?;
    } else {
        for lay in &report.layouts {
            let slot = lay
                .abi_param_slot
                .map_or_else(String::new, |s| format!(" (param #{s})"));
            let kinds = lay
                .kind_proposals
                .iter()
                .map(|k| {
                    if let Some(st) = k.stride_bytes {
                        format!(
                            "{}(stride={},count=unknown{})",
                            k.kind,
                            st,
                            if k.ambiguous { ",ambiguous" } else { "" }
                        )
                    } else if k.ambiguous {
                        format!("{}(ambiguous)", k.kind)
                    } else {
                        k.kind.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(" | ");
            writeln!(out, "Layout base {}{slot}  [{kinds}]", lay.base_register)?;
            if !lay.copy_sites.is_empty() {
                let copies = lay
                    .copy_sites
                    .iter()
                    .map(|v| format!("{v:#x}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                writeln!(out, "  Copy sites      {copies}")?;
            }
            for f in &lay.fields {
                let sites = f
                    .supporting_sites
                    .iter()
                    .map(|v| format!("{v:#x}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let off_fmt = format_signed_offset(f.offset);
                let via = if f.via_call_sites.is_empty() {
                    String::new()
                } else {
                    let via_sites = f
                        .via_call_sites
                        .iter()
                        .map(|v| format!("{v:#x}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("  via [{via_sites}]")
                };
                writeln!(
                    out,
                    "  {off_fmt}  {:2}-bit  {:9}  {}  [{}, {}]  sites [{sites}]{via}",
                    f.bits,
                    f.action,
                    f.proposed_type,
                    if f.verified_flow {
                        "closed flow"
                    } else {
                        "unverified"
                    },
                    f.provenance
                )?;
                for u in &f.signedness_uses {
                    writeln!(
                        out,
                        "      use {:#x}  {}  ({})",
                        u.site,
                        if u.signed { "signed" } else { "unsigned" },
                        u.detail
                    )?;
                }
            }
            for st in &lay.strides {
                writeln!(
                    out,
                    "  stride {}*{} {}  {}-bit  {}  at {:#x}  (bounds unknown)",
                    st.index_register,
                    st.scale,
                    format_signed_offset(st.displacement),
                    st.bits,
                    st.action,
                    st.site
                )?;
            }
            for c in &lay.conflicts {
                let sites = c
                    .sites
                    .iter()
                    .map(|v| format!("{v:#x}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                writeln!(
                    out,
                    "  Conflict [{}] {}  sites [{}]",
                    c.kind, c.detail, sites
                )?;
            }
        }
    }
    if !report.strings.is_empty() {
        writeln!(out, "Strings")?;
        for s in &report.strings {
            let sites = s
                .referring_sites
                .iter()
                .map(|v| format!("{v:#x}"))
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(
                out,
                "  {:#x}  {}  {:?}  (len={}, {}, {}, {})  sites [{}]",
                s.target_va,
                s.proposed_type,
                s.value,
                s.byte_len,
                s.backing,
                if s.read_only { "ro" } else { "rw" },
                s.provenance,
                sites
            )?;
        }
    }
    if !report.globals.is_empty() {
        writeln!(out, "Globals")?;
        for g in &report.globals {
            let sites = g
                .referring_sites
                .iter()
                .map(|v| format!("{v:#x}"))
                .collect::<Vec<_>>()
                .join(", ");
            let preview = g
                .value_preview
                .as_deref()
                .map_or_else(String::new, |p| format!("  preview={p}"));
            writeln!(
                out,
                "  {:#x}  {}  {}  {}  {}-bit  [{}]  ({}){preview}  sites [{}]",
                g.target_va,
                g.proposed_type,
                g.backing,
                if g.read_only { "ro" } else { "rw" },
                g.bits,
                g.actions.join(", "),
                g.provenance,
                sites
            )?;
            for c in &g.conflicts {
                let csites = c
                    .sites
                    .iter()
                    .map(|v| format!("{v:#x}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                writeln!(
                    out,
                    "      conflict [{}] {}  sites [{}]",
                    c.kind, c.detail, csites
                )?;
            }
        }
    }
    if !report.imported_signatures.is_empty() {
        writeln!(out, "Imported signatures")?;
        for sig in &report.imported_signatures {
            let lib = sig.library.as_deref().unwrap_or("unknown");
            let params = sig
                .parameters
                .iter()
                .map(|p| format!("#{} {}: {}", p.slot, p.register, p.declared_type))
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(
                out,
                "  {:#x} -> {:#x}  {}  ({}, {}, {})  fn({}) -> {}",
                sig.call_site,
                sig.target_va,
                sig.import_name,
                lib,
                sig.provenance,
                sig.abi,
                params,
                sig.return_type
            )?;
            for arg in &sig.observed_args {
                let extra = if let Some(va) = arg.string_va {
                    format!("  string={va:#x}")
                } else if let Some(va) = arg.global_va {
                    format!("  global={va:#x}")
                } else if let Some(val) = arg.constant_value {
                    format!("  val={val}")
                } else {
                    String::new()
                };
                writeln!(
                    out,
                    "      observed #{} {}: {} ({}){extra}",
                    arg.slot, arg.register, arg.observed_type, arg.provenance
                )?;
            }
            for c in &sig.conflicts {
                let csites = c
                    .sites
                    .iter()
                    .map(|v| format!("{v:#x}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                writeln!(
                    out,
                    "      conflict [{}] {}  sites [{}]",
                    c.kind, c.detail, csites
                )?;
            }
        }
    }
    if let Some(sp) = &report.summary_propagation {
        writeln!(
            out,
            "Summary propagation  iterations={}  converged={}  summaries_applied={}  propagated_fields={}  preserved_origins={}",
            sp.iterations,
            sp.converged,
            sp.summaries_applied,
            sp.propagated_fields,
            sp.preserved_origins_across_calls
        )?;
    }
    for ex in &report.excluded_sites {
        let stop = ex
            .stop_site
            .map_or_else(String::new, |v| format!(" (stop {v:#x})"));
        writeln!(out, "Excluded {:#x}    {}{stop}", ex.site, ex.reason)?;
    }
    for d in &report.analyst_decisions {
        writeln!(
            out,
            "Analyst decision  {} = {}  (inferred observations retained)",
            d.target, d.spec
        )?;
    }
    Ok(())
}

pub fn write_c_valid_with_overlay(
    report: &revium_analysis::semantics::Report,
    pe: bool,
    json: bool,
    overlay: &revium_analysis::semantics::AnalystOverlay,
    mut out: impl Write,
) -> Result<()> {
    use revium_analysis::semantics::Flow;
    match &report.flow {
        Flow::Ready(p) => {
            let mut cv = p.c_valid_with_overlay(pe, overlay)?;
            let was_reconstruction = cv.is_reconstruction;
            let (stack_objects, memory_barriers) = match &report.stack_memory {
                Some(sm) => {
                    let escaped = sm
                        .objects
                        .iter()
                        .filter(|o| {
                            o.status == revium_analysis::semantics::StackObjectStatus::Escaped
                        })
                        .count();
                    if escaped > 0 || !sm.barriers.is_empty() || sm.escaped_all {
                        cv.is_reconstruction = true;
                        let note = format!(
                            "stack memory: {escaped} escaped object(s), {} barrier(s); disjoint non-escaped objects assume C object separation",
                            sm.barriers.len()
                        );
                        if let Some(existing) = cv
                            .assumptions
                            .iter_mut()
                            .find(|a| a.starts_with("stack memory:"))
                        {
                            *existing = note;
                        } else {
                            cv.assumptions.push(note);
                        }
                    }
                    (sm.objects.as_slice(), sm.barriers.as_slice())
                }
                None => (&[][..], &[][..]),
            };
            if !was_reconstruction && cv.is_reconstruction {
                let abi_label = if pe { "Windows x64" } else { "System V AMD64" };
                cv.source = format!(
                    "/* Revium C99 reconstruction — NOT proven original source. ABI: {abi_label}. */\n\n{}",
                    cv.source
                );
            }
            if json {
                let rows: Vec<serde_json::Value> = cv
                    .rows
                    .iter()
                    .map(|r| {
                        serde_json::json!({
                            "depth": r.depth,
                            "origins": r.origins.iter().map(|s| s.va).collect::<Vec<_>>(),
                            "text": r.text,
                        })
                    })
                    .collect();
                serde_json::to_writer(
                    &mut out,
                    &serde_json::json!({
                        "root": report.graph.root,
                        "analysis_version": revium_analysis::semantics::ANALYSIS_VERSION,
                        "status": "ready",
                        "signature": cv.signature,
                        "source": cv.source,
                        "rows": rows,
                        "helpers": cv.helpers,
                        "callees": cv.callees,
                        "is_reconstruction": cv.is_reconstruction,
                        "forwarded_tail_call": cv.forwarded_tail_call,
                        "return_evidence": cv.return_evidence,
                        "call_evidence": cv.call_evidence,
                        "synthetic_decls": cv.synthetic_decls,
                        "assumptions": cv.assumptions,
                        "stack_objects": stack_objects,
                        "memory_barriers": memory_barriers,
                        "partial": serde_json::Value::Null,
                    }),
                )?;
                writeln!(out)?;
            } else {
                out.write_all(cv.source.as_bytes())?;
            }
            Ok(())
        }
        Flow::Partial(reason) => {
            if json {
                let (stack_objects, memory_barriers) = match &report.stack_memory {
                    Some(sm) => (sm.objects.as_slice(), sm.barriers.as_slice()),
                    None => (&[][..], &[][..]),
                };
                serde_json::to_writer(
                    &mut out,
                    &serde_json::json!({
                        "root": report.graph.root,
                        "analysis_version": revium_analysis::semantics::ANALYSIS_VERSION,
                        "status": "partial",
                        "signature": serde_json::Value::Null,
                        "source": serde_json::Value::Null,
                        "rows": [],
                        "helpers": [],
                        "callees": [],
                        "is_reconstruction": false,
                        "forwarded_tail_call": false,
                        "return_evidence": serde_json::Value::Null,
                        "call_evidence": [],
                        "synthetic_decls": [],
                        "assumptions": [],
                        "stack_objects": stack_objects,
                        "memory_barriers": memory_barriers,
                        "partial": reason,
                    }),
                )?;
                writeln!(out)?;
                Ok(())
            } else {
                anyhow::bail!("partial analysis: {reason}");
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn write_pseudocode_with_overlay_and_partial(
    report: &revium_analysis::semantics::Report,
    pe: bool,
    ssa: bool,
    c_like: bool,
    partial: bool,
    dependencies: Option<u64>,
    overlay: &revium_analysis::semantics::AnalystOverlay,
    mut out: impl Write,
) -> Result<()> {
    use revium_analysis::semantics::Flow;
    match &report.flow {
        Flow::Ready(p) => {
            writeln!(
                out,
                "{}    Blocks {}    {} / {} modeled",
                if c_like {
                    "C-like pseudocode"
                } else if ssa {
                    "Cross-block SSA"
                } else {
                    "Pseudocode"
                },
                p.nodes.len(),
                report.covered(),
                report.graph.lines.len()
            )?;
            if let Some(kind) = if c_like {
                p.c_like_loop_kind()
            } else {
                p.loop_kind()
            } {
                writeln!(out, "{kind}. Termination unknown.")?;
            }
            writeln!(out, "Signature hint    {}", p.signature_hint(pe))?;
            for field in p.field_hints() {
                for site in field.sites {
                    writeln!(
                        out,
                        "Possible field    {} {}    {}word{} {} at {:#x}",
                        field.register,
                        format_signed_offset(i64::from(field.offset)),
                        if field.signed { "signed " } else { "" },
                        field.bits,
                        if field.write { "write" } else { "read" },
                        site.va
                    )?;
                }
            }
            let hints = p.input_hints(pe);
            if !hints.is_empty() {
                writeln!(
                    out,
                    "Possible integer inputs under {} (ABI assumption)",
                    if pe { "Windows x64" } else { "System V AMD64" }
                )?;
                for h in hints {
                    let sites = h
                        .sites
                        .iter()
                        .map(|s| format!("{:#x}", s.va))
                        .collect::<Vec<_>>()
                        .join(", ");
                    writeln!(
                        out,
                        "  #{}  {}    first use or merge edge  {sites}",
                        h.position, h.register
                    )?;
                }
            }
            if let Some(va) = dependencies {
                let sites = p.dependencies(va);
                anyhow::ensure!(
                    !sites.is_empty(),
                    "expected an instruction start in this region"
                );
                writeln!(out, "Data dependencies of {va:#x} (including selection)")?;
                for site in sites {
                    writeln!(
                        out,
                        "{:#x}    {}",
                        site.va, report.graph.lines[&site.va].text
                    )?;
                }
            } else {
                let rows = if c_like {
                    p.c_like_with_overlay(pe, overlay)?
                } else {
                    p.rows(!ssa)
                };
                for row in rows {
                    let sources = row
                        .origins
                        .iter()
                        .map(|s| format!("{:#x}", s.va))
                        .collect::<Vec<_>>()
                        .join(", ");
                    writeln!(
                        out,
                        "{sources:18}  {}{}",
                        "    ".repeat(row.depth),
                        row.text
                    )?;
                }
            }
        }
        Flow::Partial(reason) => {
            let format_stop = |stop: &revium_analysis::semantics::StopDiagnostic| match stop.site {
                Some(va) if !stop.reason.contains(&format!("{va:#x}")) => {
                    format!("{} (site {va:#x})", stop.reason)
                }
                _ => stop.reason.clone(),
            };
            if let Some(first) = report.diagnostics.as_ref().and_then(|d| d.first.as_ref()) {
                writeln!(out, "Partial analysis    {}", format_stop(first))?;
            } else {
                writeln!(out, "Partial analysis    {reason}")?;
            }
            if let Some(diag) = &report.diagnostics {
                if let Some(summary) = &diag.summary {
                    writeln!(out, "Summary attempt     {}", format_stop(summary))?;
                }
                if let Some(abi) = &diag.abi {
                    writeln!(out, "ABI attempt         {}", format_stop(abi))?;
                }
            }
            writeln!(
                out,
                "Modeled {} / {} instructions. Use explain for local effects or structure for the complete bounded listing.",
                report.covered(),
                report.graph.lines.len()
            )?;
            if partial && let Some(sm) = &report.stack_memory {
                let escaped = sm
                    .objects
                    .iter()
                    .filter(|o| o.status == revium_analysis::semantics::StackObjectStatus::Escaped)
                    .count();
                let surviving = sm.objects.iter().filter(|o| o.survives_barriers).count();
                let barrier_sites = sm
                    .barriers
                    .iter()
                    .take(8)
                    .map(|b| format!("{:#x}", b.site))
                    .collect::<Vec<_>>()
                    .join(", ");
                if barrier_sites.is_empty() {
                    writeln!(
                        out,
                        "Stack objects: {} object(s), {} escaped, {} surviving, {} barrier(s)",
                        sm.objects.len(),
                        escaped,
                        surviving,
                        sm.barriers.len()
                    )?;
                } else {
                    writeln!(
                        out,
                        "Stack objects: {} object(s), {} escaped, {} surviving, {} barrier(s) [{barrier_sites}]",
                        sm.objects.len(),
                        escaped,
                        surviving,
                        sm.barriers.len()
                    )?;
                }
            }
            if partial && let Some(pp) = &report.partial_pseudocode {
                writeln!(out)?;
                writeln!(out, "Partial block listing")?;
                for row in &pp.rows {
                    let sources = if row.origins.is_empty() {
                        "-".to_owned()
                    } else {
                        row.origins
                            .iter()
                            .map(|s| format!("{:#x}", s.va))
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    writeln!(
                        out,
                        "{sources:<18}  {}{}",
                        "  ".repeat(row.indent),
                        row.text
                    )?;
                }
            }
        }
    }
    Ok(())
}
