use anyhow::Result;
use revium_analysis::Image;
use revium_core::Va;
use revium_project::{Load, Manifest};
use std::io::Write;

mod args;
mod nav;
mod pseudocode;
mod views;

pub(crate) use args::{DecompileMode, Query, flow_budget_from_args};
pub(crate) use pseudocode::write_type_report;
pub use pseudocode::{write_c_valid_with_overlay, write_pseudocode_with_overlay_and_partial};
pub(crate) use views::write_xrefs_bundle;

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

pub(crate) fn render_batch(
    req: &crate::batch::BatchWorkerRequest,
    data: &[u8],
    out: impl Write,
) -> Result<()> {
    let image = Image::parse(data)?;
    render_batch_image(req, &image, out)
}

pub(crate) fn render_batch_source(
    req: &crate::batch::BatchWorkerRequest,
    source: &dyn revium_core::ByteSource,
    out: impl Write,
) -> Result<()> {
    if let Some(slice) = source.as_slice()
        && slice.len() <= revium_analysis::MAX_BYTES
    {
        return render_batch(req, slice, out);
    }
    let sparse = revium_analysis::SparseBytes::from_source(source)?;
    let image = Image::parse_sparse(&sparse)?;
    render_batch_image(req, &image, out)
}

fn render_batch_image(
    req: &crate::batch::BatchWorkerRequest,
    image: &Image<'_>,
    out: impl Write,
) -> Result<()> {
    match &req.mode {
        crate::batch::BatchWorkerMode::Envelope => {
            crate::batch::execute_envelope_on_image(image, &req.options, out)
        }
        crate::batch::BatchWorkerMode::Reports { discover_if_empty } => {
            crate::batch::execute_reports_on_image(image, &req.options, *discover_if_empty, out)
        }
    }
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
        Query::Info => views::render_info(image, out)?,
        Query::Map { value, from_file } => views::render_map(image, value, from_file, out)?,
        Query::Symbols { name, json } => {
            if json {
                nav::render_symbols_json(image, &name, out)?
            } else {
                views::render_symbols(image, &name, out)?
            }
        }
        Query::Summary { start, local, json } => {
            nav::render_summary(image, is_pe, start, local, json, out)?
        }
        Query::Lookup {
            va,
            start,
            direction,
            json,
        } => nav::render_lookup(image, va, start, &direction, json, out)?,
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
        Query::Strings { limit } => views::render_strings(image, limit, out)?,
        Query::Pseudocode {
            start,
            ssa,
            c_like,
            partial,
            c_valid,
            json,
            dependencies,
        } => {
            let report = image.explain(start.map(Va))?;
            if c_valid {
                write_c_valid_with_overlay(
                    &report,
                    is_pe,
                    json,
                    &revium_analysis::semantics::AnalystOverlay::default(),
                    &mut out,
                )?;
            } else {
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
        }
        Query::Types { start, local, json } => {
            let report = if local {
                image.explain_local(start.map(Va))?
            } else {
                image.explain(start.map(Va))?
            };
            let types = report.type_recovery_with_context(image, None);
            if json {
                serde_json::to_writer(&mut out, &types)?;
                writeln!(out)?;
            } else {
                write_type_report(&types, &mut out)?;
            }
        }
        Query::Memory { start, local, json } => {
            pseudocode::render_memory(image, is_pe, start, local, json, out)?
        }
        Query::Calls {
            start,
            local,
            summaries,
            json,
        } => pseudocode::render_calls(image, is_pe, start, local, summaries, json, out)?,
        Query::Explain {
            start,
            local,
            effects,
            max_blocks,
            max_insns,
            json,
        } => pseudocode::render_explain(
            image, start, local, effects, max_blocks, max_insns, json, out,
        )?,
        Query::Functions {
            start,
            limit,
            after,
            evidence,
            no_calls,
            json,
        } => views::render_functions(image, start, limit, after, evidence, no_calls, json, out)?,
        Query::Structure {
            start,
            local,
            max_lines,
            max_seen,
            json,
        } => views::render_structure(image, start, local, max_lines, max_seen, json, out)?,
        Query::Listing { va, count } => views::render_listing(image, va, count, out)?,
        Query::DecompileAll { .. } => return Err(crate::batch::render_decompile_all_error()),
    }
    Ok(())
}
