use anyhow::Result;
use revium_analysis::Image;
use revium_core::{Backing, FileOffset, Resolution, Va};
use std::io::Write;

pub(super) fn render_info(image: &Image<'_>, mut out: impl Write) -> Result<()> {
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
    Ok(())
}

pub(super) fn render_map(
    image: &Image<'_>,
    value: u64,
    from_file: bool,
    mut out: impl Write,
) -> Result<()> {
    if from_file {
        write!(out, "file {value:#x} -> ")?;
        match image.address(FileOffset(value)) {
            Resolution::Unique(va) => writeln!(out, "VA {:#x}", va.0)?,
            Resolution::Ambiguous => writeln!(out, "ambiguous")?,
            Resolution::Unmapped => writeln!(out, "unmapped")?,
        }
    } else {
        write!(out, "VA {value:#x} -> ")?;
        match image.backing(Va(value)) {
            Resolution::Unique(Backing::File(file)) => writeln!(out, "file {:#x}", file.0)?,
            Resolution::Unique(Backing::ZeroFill) => writeln!(out, "zero-fill (no file byte)")?,
            Resolution::Ambiguous => writeln!(out, "ambiguous")?,
            Resolution::Unmapped => writeln!(out, "unmapped")?,
        }
    }
    Ok(())
}

pub(super) fn render_symbols(image: &Image<'_>, name: &str, mut out: impl Write) -> Result<()> {
    let rows = image.symbols(name)?;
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
    Ok(())
}

pub(super) fn render_strings(image: &Image<'_>, limit: u16, mut out: impl Write) -> Result<()> {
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
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_functions(
    image: &Image<'_>,
    start: Option<u64>,
    limit: Option<usize>,
    after: Option<u64>,
    evidence: Option<String>,
    no_calls: bool,
    json: bool,
    mut out: impl Write,
) -> Result<()> {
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
    Ok(())
}

pub(super) fn render_structure(
    image: &Image<'_>,
    start: Option<u64>,
    local: bool,
    max_lines: Option<usize>,
    max_seen: Option<usize>,
    json: bool,
    mut out: impl Write,
) -> Result<()> {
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
    Ok(())
}

pub(super) fn render_listing(
    image: &Image<'_>,
    va: u64,
    count: u8,
    mut out: impl Write,
) -> Result<()> {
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
