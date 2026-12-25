use crate::parse_number;
use anyhow::Result;
use clap::Subcommand;
use revium_analysis::Image;
use revium_core::{Backing, FileOffset, Resolution, Va};
use revium_project::{Load, Manifest};
use std::{io::Write, path::PathBuf};

#[derive(Subcommand, serde::Serialize, serde::Deserialize)]
pub(crate) enum Query {
    /// Summarize the input and loadable mappings
    Info,
    /// Resolve a link-time VA or a file offset (decimal or 0x-prefixed hex)
    Map {
        #[arg(value_parser=parse_number)]
        value: u64,
        /// Interpret the argument as a file offset instead of a VA
        #[arg(long)]
        from_file: bool,
    },
    /// Find named object and function definitions by raw or leaf name
    Symbols { name: String },
    /// Inspect imports, relocations, symbol provenance, debug identity, and bidirectional cross-references
    Xrefs {
        #[arg(long, value_parser = parse_number)]
        start: Option<u64>,
        /// Restrict traversal to the selected function and its call continuations
        #[arg(long)]
        #[serde(default)]
        local: bool,
        /// Show incoming and outgoing cross-references for a specific VA
        #[arg(long, value_parser = parse_number)]
        #[serde(default)]
        va: Option<u64>,
        /// Explicit external debug twin (ELF .debug or PE .pdb); verified by Build-ID/CRC32 or GUID+Age
        #[arg(long)]
        #[serde(skip)]
        debug: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Discover function candidates from entry, calls, ELF definitions and PE runtime ranges
    Functions {
        #[arg(long,value_parser=parse_number)]
        start: Option<u64>,
        /// Maximum number of candidates to return on this page (1..=16384)
        #[arg(long,value_parser=clap::value_parser!(usize))]
        #[serde(default)]
        limit: Option<usize>,
        /// Exclusive VA cursor from a previous page (`next_after`)
        #[arg(long,value_parser=parse_number)]
        #[serde(default)]
        after: Option<u64>,
        /// Filter candidates by evidence kind (e.g. "ELF unwind start", "ELF function", "PE export")
        #[arg(long)]
        #[serde(default)]
        evidence: Option<String>,
        /// Skip entry/seed direct-call graph traversal (metadata-only discovery)
        #[arg(long)]
        #[serde(default)]
        no_calls: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show printable ASCII file runs of at least four bytes
    Strings {
        #[arg(long,default_value_t=20,value_parser=clap::value_parser!(u16).range(1..=256))]
        limit: u16,
    },
    /// Show typed pseudocode or cross-block SSA for a closed arithmetic region
    Pseudocode {
        #[arg(long,value_parser=parse_number)]
        start: Option<u64>,
        #[arg(long)]
        ssa: bool,
        /// C-like arithmetic with typed names and source-preserving simplification
        #[arg(long,conflicts_with_all=["ssa","dependencies"])]
        c_like: bool,
        /// Include source-linked partial block listing when whole-function lifting is Partial
        #[arg(long,conflicts_with_all=["ssa","dependencies"])]
        #[serde(default)]
        partial: bool,
        /// List transitive producers of an instruction by link-time VA
        #[arg(long,value_parser=parse_number,conflicts_with="ssa")]
        dependencies: Option<u64>,
    },
    /// Inspect memory reads, writes, widths and the evidence for each access
    Memory {
        #[arg(long,value_parser=parse_number)]
        start: Option<u64>,
        #[arg(long)]
        local: bool,
        #[arg(long)]
        json: bool,
    },
    /// Recover candidate structures, arrays, pointers and function signatures
    Types {
        #[arg(long,value_parser=parse_number)]
        start: Option<u64>,
        #[arg(long)]
        local: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect direct and unresolved call sites, inputs and return evidence
    Calls {
        #[arg(long,value_parser=parse_number)]
        start: Option<u64>,
        /// Walk only the selected function, following call continuations
        #[arg(long)]
        local: bool,
        /// Compute reusable interprocedural summaries and layered LLIL barriers
        #[arg(long, conflicts_with = "local")]
        #[serde(default)]
        summaries: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show block-local value flow, source spans and unsupported effects
    Explain {
        #[arg(long,value_parser=parse_number)]
        start: Option<u64>,
        /// Restrict traversal to the selected function and its continuations
        #[arg(long)]
        #[serde(default)]
        local: bool,
        /// Show original register effects instead of SSA expressions
        #[arg(long, conflicts_with = "json")]
        effects: bool,
        /// Maximum blocks allowed in whole-function flow derivation (1..=512)
        #[arg(long, value_parser = clap::value_parser!(usize))]
        #[serde(default)]
        max_blocks: Option<usize>,
        /// Maximum instructions allowed in whole-function flow derivation (1..=2048)
        #[arg(long, value_parser = clap::value_parser!(usize))]
        #[serde(default)]
        max_insns: Option<usize>,
        /// Include both representations and the complete bounded listing
        #[arg(long)]
        json: bool,
    },
    /// Explore reachable blocks, references and data from the entry or a supplied VA
    Structure {
        #[arg(long,value_parser=parse_number)]
        start: Option<u64>,
        /// Restrict traversal to the selected function and its call continuations
        #[arg(long)]
        #[serde(default)]
        local: bool,
        /// Explicit instruction/gap budget for on-demand region expansion (1..=16384)
        #[arg(long,value_parser=clap::value_parser!(usize))]
        #[serde(default)]
        max_lines: Option<usize>,
        /// Explicit ownership-visit budget for on-demand region expansion (1..=65536)
        #[arg(long,value_parser=clap::value_parser!(usize))]
        #[serde(default)]
        max_seen: Option<usize>,
        #[arg(long)]
        json: bool,
    },
    /// Decode a bounded linear listing at a supplied executable VA
    Listing {
        #[arg(value_parser=parse_number)]
        va: u64,
        #[arg(long,default_value_t=8,value_parser=clap::value_parser!(u8).range(1..=64))]
        count: u8,
    },
}

pub fn render(query: Option<Query>, data: &[u8], out: impl Write) -> Result<()> {
    render_with_debug(query, data, None, out)
}

pub fn render_source(
    query: Option<Query>,
    source: &dyn revium_core::ByteSource,
    debug_bytes: Option<&[u8]>,
    mut out: impl Write,
) -> Result<()> {
    if let Some(slice) = source.as_slice()
        && slice.len() <= revium_analysis::MAX_BYTES
    {
        return render_with_debug(query, slice, debug_bytes, out);
    }
    if let Some(Query::Strings { limit }) = query {
        let runs = revium_analysis::strings_from_source(source, usize::from(limit) + 1)?;
        let more = runs.len() > usize::from(limit);
        for (file, run) in runs.into_iter().take(usize::from(limit)) {
            let snippet = &run[..run.len().min(120)];
            writeln!(
                out,
                "file {:#x}  {}{}",
                file.0,
                snippet.escape_ascii(),
                if snippet.len() < run.len() {
                    "... [shortened]"
                } else {
                    ""
                }
            )?;
        }
        if more {
            writeln!(out, "[partial: more runs omitted]")?;
        }
        return Ok(());
    }
    let sparse = revium_analysis::SparseBytes::from_source(source)?;
    let image = Image::parse_sparse(&sparse)?;
    render_image(query, &image, debug_bytes, out)
}

pub fn render_with_debug(
    query: Option<Query>,
    data: &[u8],
    debug_bytes: Option<&[u8]>,
    out: impl Write,
) -> Result<()> {
    let image = Image::parse(data)?;
    render_image(query, &image, debug_bytes, out)
}

fn render_image(
    query: Option<Query>,
    image: &Image<'_>,
    debug_bytes: Option<&[u8]>,
    mut out: impl Write,
) -> Result<()> {
    let is_pe = image.format() == "PE32+";
    let Some(query) = query else {
        let loads = image
            .segments()
            .iter()
            .map(|s| {
                let m = &s.mapping;
                Load {
                    offset: m.file_start().0,
                    va: m.va_start().0,
                    stored: m.file_size(),
                    mapped: m.memory_size(),
                    executable: s.executable,
                }
            })
            .collect();
        let manifest = Manifest::from_parts(
            is_pe,
            image.sha256(),
            image.len(),
            image.entry().map(|va| va.0),
            loads,
        );
        serde_json::to_writer(out, &manifest)?;
        return Ok(());
    };
    match query {
        Query::Info => {
            writeln!(
                out,
                "{}  x86-64  little-endian  {} bytes",
                image.format(),
                image.len()
            )?;
            writeln!(out, "SHA-256  {}", image.sha256())?;
            match image.entry() {
                Some(va) => writeln!(out, "Entry VA {:#x}", va.0)?,
                None => writeln!(out, "Entry VA none")?,
            }
            for (i, s) in image.segments().iter().enumerate() {
                let m = &s.mapping;
                writeln!(
                    out,
                    "LOAD {i}  file {:#x} + {:#x}  VA {:#x} + {:#x}  zero-fill {:#x}  executable {}",
                    m.file_start().0,
                    m.file_size(),
                    m.va_start().0,
                    m.memory_size(),
                    m.memory_size() - m.file_size(),
                    s.executable
                )?;
            }
        }
        Query::Map {
            value,
            from_file: true,
        } => {
            write!(out, "file {value:#x} -> ")?;
            match image.address(FileOffset(value)) {
                Resolution::Unique(va) => writeln!(out, "VA {:#x}", va.0)?,
                Resolution::Ambiguous => writeln!(out, "ambiguous")?,
                Resolution::Unmapped => writeln!(out, "unmapped")?,
            }
        }
        Query::Map {
            value,
            from_file: false,
        } => {
            write!(out, "VA {value:#x} -> ")?;
            match image.backing(Va(value)) {
                Resolution::Unique(Backing::File(file)) => writeln!(out, "file {:#x}", file.0)?,
                Resolution::Unique(Backing::ZeroFill) => writeln!(out, "zero-fill (no file byte)")?,
                Resolution::Ambiguous => writeln!(out, "ambiguous")?,
                Resolution::Unmapped => writeln!(out, "unmapped")?,
            }
        }
        Query::Symbols { name } => {
            let rows = image.symbols(&name)?;
            writeln!(
                out,
                "{} matching definitions (section-backed symbols only)",
                rows.len()
            )?;
            for symbol in rows {
                writeln!(
                    out,
                    "{}  VA {:#x}  {}",
                    symbol.table,
                    symbol.va.0,
                    symbol.name.escape_ascii()
                )?;
            }
        }
        Query::Xrefs {
            start,
            local,
            va,
            debug: _,
            json,
        } => {
            let bundle = image.references_report(start.map(Va), local, va, debug_bytes)?;
            if json {
                serde_json::to_writer(&mut out, &bundle)?;
                writeln!(out)?;
            } else {
                write_xrefs_bundle(&bundle, &mut out)?;
            }
        }
        Query::Strings { limit } => {
            let mut runs = image.strings();
            for (file, run) in runs.by_ref().take(limit.into()) {
                let snippet = &run[..run.len().min(120)];
                writeln!(
                    out,
                    "file {:#x}  {}{}",
                    file.0,
                    snippet.escape_ascii(),
                    if snippet.len() < run.len() {
                        "... [shortened]"
                    } else {
                        ""
                    }
                )?;
            }
            if runs.next().is_some() {
                writeln!(out, "[partial: more runs omitted]")?;
            }
        }
        Query::Pseudocode {
            start,
            ssa,
            c_like,
            partial,
            dependencies,
        } => {
            let report = image.explain(start.map(Va))?;
            write_pseudocode_with_overlay_and_partial(
                &report,
                is_pe,
                ssa,
                c_like,
                partial,
                dependencies,
                &revium_analysis::semantics::AnalystOverlay::default(),
                &mut out,
            )?;
        }
        Query::Types { start, local, json } => {
            let report = if local {
                image.explain_local(start.map(Va))?
            } else {
                image.explain(start.map(Va))?
            };
            let types = report.type_recovery(is_pe);
            if json {
                serde_json::to_writer(&mut out, &types)?;
                writeln!(out)?;
            } else {
                write_type_report(&types, &mut out)?;
            }
        }
        Query::Memory { start, local, json } => {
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
                        "accesses":accesses,"frame":frame,"base_flow":base_flow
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
        }
        Query::Calls {
            start,
            local,
            summaries,
            json,
        } => {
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
                let address =
                    |v: Option<u64>| v.map_or_else(|| "unknown".into(), |a| format!("{a:#x}"));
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
            let sites =
                revium_analysis::semantics::call_sites(graph, &report.traces, &report.flow, pe);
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
            let address =
                |v: Option<u64>| v.map_or_else(|| "unknown".into(), |a| format!("{a:#x}"));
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
        }
        Query::Explain {
            start,
            local,
            effects,
            max_blocks,
            max_insns,
            json,
        } => {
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
        }
        Query::Functions {
            start,
            limit,
            after,
            evidence,
            no_calls,
            json,
        } => {
            let budget = revium_analysis::functions::DiscoveryBudget {
                include_calls: !no_calls,
                ..Default::default()
            };
            let page = revium_analysis::functions::PageQuery {
                after,
                limit,
                evidence,
            };
            let table = image.functions_page(start.map(Va), budget, &page, &|| false)?;
            if json {
                serde_json::to_writer(&mut out, &table)?;
                writeln!(out)?;
            } else {
                writeln!(
                    out,
                    "{} / {} candidates    {} rejected    {} duplicates    truncated {}{}",
                    table.rows.len(),
                    table.total,
                    table.rejected,
                    table.duplicate_starts,
                    table.truncated,
                    table
                        .next_after
                        .map_or_else(String::new, |va| format!("    next_after {va:#x}"))
                )?;
                for (va, c) in table.rows {
                    writeln!(out, "{va:#x}    {}    {}", c.label(va), c.evidence())?;
                }
                for issue in table.diagnostics {
                    writeln!(out, "Coverage    {issue}")?;
                }
            }
        }
        Query::Structure {
            start,
            local,
            max_lines,
            max_seen,
            json,
        } => {
            let budget = revium_analysis::structure::ExpansionBudget {
                max_lines: max_lines.unwrap_or(revium_analysis::structure::DEFAULT_MAX_LINES),
                max_seen: max_seen.unwrap_or(revium_analysis::structure::DEFAULT_MAX_SEEN),
                follow_calls: !local,
            };
            let view = image.structure_with_budget(start.map(Va), budget, &|| false)?;
            if json {
                serde_json::to_writer(out, &view)?;
                return Ok(());
            }
            writeln!(
                out,
                "Candidates {}  Blocks {}  Instructions {}  Unresolved {}",
                view.functions.len(),
                view.blocks.len(),
                view.lines.len(),
                view.edges.iter().filter(|e| view.unresolved(e)).count()
            )?;
            writeln!(out, "Names  {}", view.symbols)?;
            for (addr, names) in &view.functions {
                writeln!(out, "Candidate {addr:#x}  {}", names.join(" / "))?;
            }
            for block in &view.blocks {
                writeln!(out, "Block {:#x}  owners {:#x?}", block.start, block.owners)?;
                for (addr, line) in view.lines.range(block.start..=block.last) {
                    writeln!(out, "  {addr:#x}  file {:#x}  {}", line.file, line.text)?;
                    for e in view.outgoing(*addr) {
                        let dst =
                            e.to.map(|va| format!("{va:#x}"))
                                .unwrap_or_else(|| "?".into());
                        writeln!(
                            out,
                            "    {:?} -> {dst}{}",
                            e.kind,
                            if view.unresolved(e) {
                                "  unresolved"
                            } else {
                                ""
                            }
                        )?;
                    }
                }
            }
            for (addr, line) in &view.data {
                writeln!(
                    out,
                    "Data {addr:#x}  file {:#x}  {}  from {:x?}",
                    line.file,
                    line.text,
                    view.incoming(*addr).map(|e| e.from).collect::<Vec<_>>()
                )?;
            }
            for (addr, reason) in &view.gaps {
                writeln!(out, "Gap {addr:#x}  {reason}")?;
            }
        }
        Query::Listing { va, count } => {
            let rows = image.listing(Va(va), count.into())?;
            writeln!(
                out,
                "Linear decode from supplied VA (instruction boundary assumed)"
            )?;
            for row in rows {
                writeln!(
                    out,
                    "VA {:#x}  file {:#x}  {:02x?}  {}",
                    row.va.0, row.file.0, row.bytes, row.instruction
                )?;
            }
        }
    }
    Ok(())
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
                writeln!(
                    out,
                    "  +{:#x}  {:2}-bit  {:9}  {}  [{}]  sites [{}]",
                    f.offset,
                    f.bits,
                    f.action,
                    f.proposed_type,
                    if f.verified_flow {
                        "closed flow"
                    } else {
                        "unverified"
                    },
                    sites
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
                    "  stride {}*{} + {:#x}  {}-bit  {}  at {:#x}  (bounds unknown)",
                    st.index_register, st.scale, st.displacement, st.bits, st.action, st.site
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

pub(crate) fn flow_budget_from_args(
    max_blocks: Option<usize>,
    max_insns: Option<usize>,
) -> Result<revium_analysis::semantics::FlowBudget> {
    if let Some(b) = max_blocks {
        anyhow::ensure!(
            (1..=revium_analysis::semantics::MAX_FLOW_BLOCKS).contains(&b),
            "--max-blocks must be between 1 and {}",
            revium_analysis::semantics::MAX_FLOW_BLOCKS
        );
    }
    if let Some(n) = max_insns {
        anyhow::ensure!(
            (1..=revium_analysis::semantics::MAX_FLOW_INSNS).contains(&n),
            "--max-insns must be between 1 and {}",
            revium_analysis::semantics::MAX_FLOW_INSNS
        );
    }
    let def = revium_analysis::semantics::FlowBudget::default();
    Ok(revium_analysis::semantics::FlowBudget {
        max_blocks: max_blocks.unwrap_or(def.max_blocks),
        max_insns: max_insns.unwrap_or(def.max_insns),
        ..def
    })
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
                        "Possible field    {} + {:#x}    {}word{} {} at {:#x}",
                        field.register,
                        field.offset,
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
            if partial && let Some(pp) = &report.partial_pseudocode {
                writeln!(out)?;
                writeln!(out, "Partial block listing")?;
                for row in &pp.rows {
                    let sources = row
                        .origins
                        .iter()
                        .map(|s| format!("{:#x}", s.va))
                        .collect::<Vec<_>>()
                        .join(", ");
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

pub(crate) fn write_xrefs_bundle(
    bundle: &revium_analysis::symbols::ReferencesBundle,
    mut out: impl Write,
) -> Result<()> {
    let syms = &bundle.symbols;
    let xrefs = &bundle.xrefs;
    writeln!(
        out,
        "References at {:#x}  format {}  scope {}  debug {}",
        bundle.root,
        syms.format,
        if bundle.local { "local" } else { "expanded" },
        syms.debug_status
    )?;
    if let Some(bid) = &syms.debug_identity.elf_build_id {
        writeln!(out, "Build-ID          {bid}")?;
    }
    if let Some(link) = &syms.debug_identity.elf_debuglink {
        let crc = syms
            .debug_identity
            .elf_debuglink_crc32
            .map_or_else(|| "none".into(), |c| format!("{c:#010x}"));
        writeln!(out, "Debuglink         {link}  crc32 {crc}")?;
    }
    if let Some(guid) = &syms.debug_identity.pe_pdb_guid {
        writeln!(
            out,
            "CodeView PDB      {guid}  age {}  path {}",
            syms.debug_identity.pe_pdb_age.unwrap_or(0),
            syms.debug_identity.pe_pdb_path.as_deref().unwrap_or("-")
        )?;
    }
    writeln!(
        out,
        "Summary           symbols {}  conflicts {}  imports {}  relocations {}  xrefs {} (imports {}  relocs {}  unresolved {})",
        syms.symbols.len(),
        syms.conflicts.len(),
        syms.imports.len(),
        syms.relocations.len(),
        xrefs.edges.len(),
        xrefs.resolved_imports,
        xrefs.resolved_relocs,
        xrefs.unresolved_count
    )?;
    for lib in &syms.needed_libraries {
        writeln!(out, "Library           {lib}")?;
    }
    for imp in &syms.imports {
        let lib = imp.library.as_deref().unwrap_or("-");
        let thunk = imp
            .thunk_va
            .map_or_else(|| "-".into(), |v| format!("{v:#x}"));
        writeln!(
            out,
            "Import            slot {:#x}  thunk {thunk}  {}  lib {lib}  {}",
            imp.slot_va,
            imp.display_name(),
            imp.reloc_kind
        )?;
    }
    for conflict in &syms.conflicts {
        let names = conflict
            .names
            .iter()
            .map(|n| format!("{} [{}]", n.name, n.source))
            .collect::<Vec<_>>()
            .join("  |  ");
        writeln!(out, "Conflict          {:#x}  {names}", conflict.va)?;
    }
    if let Some(va) = xrefs.filter_va {
        writeln!(
            out,
            "Filter VA         {va:#x}  incoming {}  outgoing {}",
            xrefs.incoming.len(),
            xrefs.outgoing.len()
        )?;
        for e in &xrefs.incoming {
            writeln!(
                out,
                "  IN   {:#x} -> {}  {}  {}  [{}]",
                e.from,
                e.to.map_or_else(|| "?".into(), |v| format!("{v:#x}")),
                e.kind,
                e.target_name.as_deref().unwrap_or("-"),
                e.provenance
            )?;
        }
        for e in &xrefs.outgoing {
            writeln!(
                out,
                "  OUT  {:#x} -> {}  {}  {}  [{}]",
                e.from,
                e.to.map_or_else(|| "?".into(), |v| format!("{v:#x}")),
                e.kind,
                e.target_name.as_deref().unwrap_or("-"),
                e.provenance
            )?;
        }
    }
    for diag in &syms.diagnostics {
        writeln!(out, "Diagnostic        {diag}")?;
    }
    Ok(())
}
