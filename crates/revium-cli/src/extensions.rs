//! Opt-in local adapters. Only prepare may open a project.
mod mcp;
mod plugin;
use super::{Project, Query, input, worker};
use anyhow::{Result, ensure};
use clap::Subcommand;
pub use plugin::child;
use revium_analysis::semantics::Report;
use revium_view::{MAX_VIEW, Session, View, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Read, Write},
    path::{Path, PathBuf},
};

#[derive(Subcommand)]
pub enum Command {
    /// Create a new read-only projection for review. Providers run only here or in provider-test.
    Prepare {
        destination: PathBuf,
        #[arg(long,value_parser=super::parse_number)]
        start: Option<u64>,
        /// Include C-like pseudocode in this projection instead of the default rendering
        #[arg(long)]
        c_like: bool,
        /// Include self-contained valid C99 records (`kind = "c_valid"`) for Ready regions
        #[arg(long, conflicts_with_all = ["c_like", "types", "calls", "functions", "symbols"])]
        c_valid: bool,
        /// Include recovered types, conflicts and saved analyst type decisions for this root
        #[arg(long, conflicts_with = "c_like")]
        types: bool,
        /// Include interprocedural call summaries, caller↔callee provenance and LLIL opaque barriers
        #[arg(long, conflicts_with_all = ["c_like", "types", "functions", "symbols"])]
        calls: bool,
        /// Project a bounded page of the discovered function catalog instead of a single root region
        #[arg(long, conflicts_with_all = ["c_like", "types", "calls", "symbols"])]
        functions: bool,
        /// Project symbols, imports, relocations, conflicts, debug identity and bidirectional xrefs
        #[arg(long, conflicts_with_all = ["c_like", "types", "calls", "functions"])]
        symbols: bool,
        /// Optional external debug file verified by Build-ID/CRC32 or PDB GUID+Age (with `--symbols`)
        #[arg(long, requires = "symbols")]
        debug: Option<PathBuf>,
        /// Page size when preparing a `--functions` catalog projection (1..=2048)
        #[arg(long, requires = "functions", value_parser = clap::value_parser!(usize))]
        limit: Option<usize>,
        /// Exclusive VA cursor when preparing a `--functions` catalog projection
        #[arg(long, requires = "functions", value_parser = super::parse_number)]
        after: Option<u64>,
        /// Reviewed manifest. Repeat to enable more providers for this projection only.
        #[arg(long)]
        provider: Vec<PathBuf>,
    },
    /// Run a local component on a JSON array of synthetic classes
    ProviderTest { batch: PathBuf },
    /// Inspect the entire prepared projection and its digest
    Preview {
        #[cfg(feature = "desktop")]
        #[arg(long)]
        desktop: bool,
    },
    /// Read one JSON query per line from stdin against an approved projection
    Query(Grant),
    /// Start a local read-only MCP stdio server on a prepared projection
    Mcp(Grant),
}
#[derive(clap::Args)]
pub struct Grant {
    /// Full SHA-256 from local review
    #[arg(long)]
    grant: String,
    #[arg(long,default_value_t=300,value_parser=clap::value_parser!(u64).range(1..=900))]
    ttl: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    name: String,
    arguments: Value,
}
pub fn run(path: &Path, command: Command, stats: bool, out: &mut impl Write) -> Result<()> {
    match command {
        Command::Prepare {
            destination,
            c_like,
            c_valid,
            types,
            calls,
            functions,
            symbols,
            debug,
            limit,
            after,
            start,
            provider,
        } => {
            ensure!(provider.len() <= 8, "provider limit");
            let db = Project::open(path)?;
            let snapshot = db.load(None)?;
            let journal = db.journal(&snapshot)?;
            let revision = journal.revision;
            let mut view = if symbols {
                let debug_bytes = match &debug {
                    Some(dbg_path) => {
                        Some(input::read_bounded(dbg_path, revium_analysis::MAX_BYTES)?)
                    }
                    None => None,
                };
                let raw = worker::run_with_debug(
                    &snapshot.bytes,
                    debug_bytes.as_deref(),
                    Some(Query::Xrefs {
                        start,
                        local: false,
                        va: None,
                        debug: None,
                        json: true,
                    }),
                    stats,
                )?;
                let mut bundle: revium_analysis::symbols::ReferencesBundle =
                    serde_json::from_slice(&raw)?;
                bundle.apply_analyst_labels(&journal.labels);
                View::project_symbols(&bundle, snapshot.id, revision)
            } else if functions {
                let cap = limit.unwrap_or(revium_view::MAX_CATALOG_VIEW_RECORDS);
                ensure!(
                    (1..=revium_view::MAX_CATALOG_VIEW_RECORDS).contains(&cap),
                    "catalog projection limit must be between 1 and {}",
                    revium_view::MAX_CATALOG_VIEW_RECORDS
                );
                let raw = worker::run(
                    &snapshot.bytes,
                    Some(Query::Functions {
                        start,
                        limit: Some(cap),
                        after,
                        evidence: None,
                        no_calls: false,
                        json: true,
                    }),
                    stats,
                )?;
                let catalog: revium_analysis::functions::Catalog = serde_json::from_slice(&raw)?;
                View::project_catalog(&catalog, snapshot.id, revision)
            } else {
                let raw = worker::run(
                    &snapshot.bytes,
                    Some(Query::Explain {
                        local: false,
                        start,
                        json: true,
                        effects: false,
                        max_blocks: None,
                        max_insns: None,
                    }),
                    stats,
                )?;
                let report: Report = serde_json::from_slice(&raw)?;
                report.verify_sources(&snapshot.bytes)?;
                let pe = snapshot.bytes.starts_with(b"MZ");
                if types {
                    let types_raw = worker::run(
                        &snapshot.bytes,
                        Some(Query::Types {
                            start: Some(report.graph.root),
                            local: false,
                            json: true,
                        }),
                        stats,
                    )?;
                    let types_report: revium_analysis::semantics::TypeReport =
                        serde_json::from_slice(&types_raw)?;
                    let decisions = journal.decisions_for_root(report.graph.root);
                    View::project_type_report(
                        &report,
                        &types_report,
                        snapshot.id,
                        revision,
                        &decisions,
                    )
                } else if calls {
                    let ip_raw = worker::run(
                        &snapshot.bytes,
                        Some(Query::Calls {
                            start: Some(report.graph.root),
                            local: false,
                            summaries: true,
                            json: true,
                        }),
                        stats,
                    )?;
                    let ip: revium_analysis::semantics::InterproceduralReport =
                        serde_json::from_slice(&ip_raw)?;
                    View::project_calls(&report, &ip, snapshot.id, revision)
                } else if c_valid {
                    let overlay =
                        revium_analysis::semantics::AnalystOverlay {
                            labels: journal.labels.clone(),
                            type_decisions: journal
                                .decisions_for_root(report.graph.root)
                                .into_iter()
                                .map(|(target, spec)| {
                                    revium_analysis::semantics::AnalystTypeDecision { target, spec }
                                })
                                .collect(),
                        };
                    View::project_c_valid_with_overlay(
                        &report,
                        snapshot.id,
                        revision,
                        pe,
                        &overlay,
                    )?
                } else if c_like {
                    let overlay =
                        revium_analysis::semantics::AnalystOverlay {
                            labels: journal.labels.clone(),
                            type_decisions: journal
                                .decisions_for_root(report.graph.root)
                                .into_iter()
                                .map(|(target, spec)| {
                                    revium_analysis::semantics::AnalystTypeDecision { target, spec }
                                })
                                .collect(),
                        };
                    View::project_c_like_with_overlay(&report, snapshot.id, revision, pe, &overlay)?
                } else {
                    View::project(&report, snapshot.id, revision)
                }
            };
            for manifest in provider {
                plugin::Provider::load(&manifest)?.apply(&mut view, stats)?;
            }
            let data = view.encode()?;
            crate::atomic::write_atomic_noclobber(&destination, &data)?;
            writeln!(
                out,
                "Prepared {} records. Review with preview before sharing.",
                view.records.len()
            )?;
        }
        Command::ProviderTest { batch } => {
            let input: Vec<u32> = serde_json::from_slice(&input::read_bounded(&batch, 32768)?)?;
            writeln!(
                out,
                "{}",
                json!(plugin::Provider::load(path)?.evaluate(&input, stats)?)
            )?;
        }
        Command::Preview {
            #[cfg(feature = "desktop")]
            desktop,
        } => {
            let data = input::read_bounded(path, MAX_VIEW)?;
            let view = View::decode(&data)?;
            #[cfg(feature = "desktop")]
            if desktop {
                return super::desktop::review(view, digest(&data));
            }
            writeln!(
                out,
                "{}\nSHA-256 {}",
                serde_json::to_string_pretty(&view)?,
                digest(&data)
            )?;
        }
        Command::Query(ref grant) | Command::Mcp(ref grant) => {
            let data = input::read_bounded(path, MAX_VIEW)?;
            let session = Session::open(&data, &grant.grant, grant.ttl)?;
            if matches!(command, Command::Mcp(_)) {
                return mcp::serve(session);
            }
            let mut stdin = io::stdin().lock();
            loop {
                let mut line = String::new();
                if stdin.by_ref().take(8193).read_line(&mut line)? == 0 {
                    break;
                }
                ensure!(line.len() <= 8192, "request too large");
                let reply = match serde_json::from_str::<Request>(&line) {
                    Ok(req) => session
                        .call(&req.name, req.arguments)
                        .unwrap_or_else(|e| json!({"error":e})),
                    Err(_) => json!({"error":"INVALID_ARGUMENTS"}),
                };
                writeln!(out, "{reply}")?;
                out.flush()?;
            }
        }
    }
    Ok(())
}
