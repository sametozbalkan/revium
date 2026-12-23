#[cfg(feature = "desktop")]
mod desktop;
#[cfg(feature = "extensions")]
mod extensions;
mod input;
mod render;
mod worker;

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use render::Query;
use revium_analysis::MAX_BYTES;
use revium_core::Va;
use revium_project::{Manifest, Project};
use std::{
    io::{self, Write},
    path::PathBuf,
};

/// Inspect trusted ELF64 and PE32+ fixtures and maintain local Revium projects.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// An input fixture for raw queries and import, or a project for other commands
    file: PathBuf,
    /// Report worker I/O budgets and elapsed time on stderr
    #[arg(long, global = true)]
    stats: bool,
    #[command(subcommand)]
    command: Option<Action>,
}

#[derive(Subcommand)]
enum Action {
    #[cfg(feature = "extensions")]
    #[command(flatten)]
    Extension(extensions::Command),
    #[command(flatten)]
    Raw(Query),
    /// Add this input to a project. The input is copied, never executed.
    Import { project: PathBuf },
    /// Show a committed snapshot and its notes
    Show {
        #[arg(long)]
        snapshot: Option<String>,
    },
    /// Query the stored copy without requiring the original
    Inspect {
        #[arg(long)]
        snapshot: Option<String>,
        #[command(subcommand)]
        query: Query,
    },
    /// Append a note to a uniquely mapped VA in the current snapshot
    Note {
        snapshot: String,
        #[arg(value_parser=parse_number)]
        va: u64,
        text: String,
    },
    /// List committed imports in order
    History,
    /// Check stored data, references and snapshot identities
    Verify,
    /// Recompute the loader output from saved bytes and compare its identity
    Replay {
        #[arg(long)]
        snapshot: Option<String>,
    },
    /// Create a verified v4 copy of a v1, v2 or v3 project
    Upgrade { destination: PathBuf },
    /// Record a display edit against the expected snapshot and edit revision
    Edit {
        snapshot: String,
        expected: i64,
        #[arg(value_parser=parse_number)]
        va: u64,
        #[command(subcommand)]
        change: Change,
    },
    /// Export the current snapshot's display history as JSON
    Export { destination: PathBuf },
    /// Apply a matching JSON display history without overwriting local decisions
    Apply {
        snapshot: String,
        expected: i64,
        source: PathBuf,
    },
    /// Open the current project in the desktop workbench
    #[cfg(feature = "desktop")]
    Workbench {
        #[arg(long,value_parser=parse_number)]
        start: Option<u64>,
        #[arg(long)]
        graph: bool,
        /// Open the block-local value-flow view
        #[arg(long, conflicts_with = "graph")]
        explain: bool,
        /// Open the typed pseudocode view
        #[arg(long,conflicts_with_all=["graph","explain"])]
        pseudocode: bool,
        /// Open synchronized assembly and C-like pseudocode
        #[arg(long,conflicts_with_all=["graph","explain","pseudocode","data_flow","functions"])]
        c_like: bool,
        /// Follow data dependencies from the saved instruction or a return
        #[arg(long,conflicts_with_all=["graph","explain","pseudocode","functions"])]
        data_flow: bool,
        /// Browse candidates beyond the selected call graph
        #[arg(long,conflicts_with_all=["graph","explain","pseudocode"])]
        functions: bool,
        /// Inspect call sites, register inputs and return sites
        #[arg(long,conflicts_with_all=["graph","explain","pseudocode","functions","data_flow","c_like"])]
        calls: bool,
        /// Inspect observed memory accesses and their source sites
        #[arg(long,conflicts_with_all=["graph","explain","pseudocode","functions","data_flow","c_like","calls","types"])]
        memory: bool,
        /// Inspect recovered types, layouts, conflicts and analyst type decisions
        #[arg(long,conflicts_with_all=["graph","explain","pseudocode","functions","data_flow","c_like","calls","memory"])]
        types: bool,
        /// Open regions without recursively expanding calls
        #[arg(long)]
        local: bool,
    },
    /// Copy a consistent project to a new path and verify before publication
    Backup { destination: PathBuf },
}

#[derive(Subcommand)]
enum Change {
    Rename {
        name: String,
    },
    Annotate {
        text: String,
    },
    /// Record a sourced external u32 or i32 proposal
    Propose {
        source: String,
        ty: revium_project::WordType,
    },
    /// Save a display interpretation for four file bytes
    Choose {
        ty: revium_project::WordType,
    },
    /// Remove the human type choice and retain proposals
    ResetType,
    /// Save an analyst type decision (layout, field, parameter or signature) on a mapped root VA
    SetType {
        target: String,
        spec: String,
    },
    /// Remove an analyst type decision while retaining inferred observations
    ResetTypeDecision {
        target: String,
    },
    /// Undo the latest active human edit in this snapshot
    Undo,
    Select,
}

fn parse_number(raw: &str) -> Result<u64, String> {
    let value = match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => raw.parse(),
    };
    value.map_err(|_| "expected an unsigned decimal or 0x-prefixed hexadecimal number".into())
}

fn run(cli: Cli, mut out: impl Write) -> Result<()> {
    let path = &cli.file;
    let stats = cli.stats;
    match cli.command.unwrap_or(Action::Raw(Query::Info)) {
        #[cfg(feature = "extensions")]
        Action::Extension(command) => extensions::run(path, command, stats, &mut out)?,
        Action::Import { project } => {
            let data = input::read_bounded(path, MAX_BYTES)?;
            let encoded = worker::run(&data, None, stats)?;
            let manifest = Manifest::decode(&encoded, &data)?;
            let id = Project::import(&project, &data, &manifest)?;
            writeln!(out, "Snapshot {id}")?;
        }
        Action::Raw(query) => {
            let data = input::read_bounded(path, MAX_BYTES)?;
            let debug_bytes = match &query {
                Query::Xrefs {
                    debug: Some(dbg_path),
                    ..
                } => Some(input::read_bounded(dbg_path, MAX_BYTES)?),
                _ => None,
            };
            out.write_all(&worker::run_with_debug(
                &data,
                debug_bytes.as_deref(),
                Some(query),
                stats,
            )?)?;
        }
        Action::Inspect { snapshot, query } => {
            let db = Project::open(path)?;
            let view = db.load(snapshot.as_deref())?;
            if let Query::Pseudocode {
                start,
                ssa,
                c_like,
                dependencies,
            } = query
            {
                let raw = worker::run(
                    &view.bytes,
                    Some(Query::Explain {
                        start,
                        local: false,
                        effects: false,
                        json: true,
                    }),
                    stats,
                )?;
                let report: revium_analysis::semantics::Report = serde_json::from_slice(&raw)?;
                report.verify_sources(&view.bytes)?;
                let journal = db.journal(&view)?;
                let overlay = revium_analysis::semantics::AnalystOverlay {
                    labels: journal.labels.clone(),
                    type_decisions: journal
                        .decisions_for_root(report.graph.root)
                        .into_iter()
                        .map(
                            |(target, spec)| revium_analysis::semantics::AnalystTypeDecision {
                                target,
                                spec,
                            },
                        )
                        .collect(),
                };
                render::write_pseudocode_with_overlay(
                    &report,
                    view.bytes.starts_with(b"MZ"),
                    ssa,
                    c_like,
                    dependencies,
                    &overlay,
                    &mut out,
                )?;
            } else if let Query::Xrefs {
                start,
                local,
                va,
                debug,
                json,
            } = query
            {
                let debug_bytes = match &debug {
                    Some(dbg_path) => Some(input::read_bounded(dbg_path, MAX_BYTES)?),
                    None => None,
                };
                let raw = worker::run_with_debug(
                    &view.bytes,
                    debug_bytes.as_deref(),
                    Some(Query::Xrefs {
                        start,
                        local,
                        va,
                        debug: None,
                        json: true,
                    }),
                    stats,
                )?;
                let mut bundle: revium_analysis::symbols::ReferencesBundle =
                    serde_json::from_slice(&raw)?;
                let journal = db.journal(&view)?;
                bundle.apply_analyst_labels(&journal.labels);
                if json {
                    serde_json::to_writer(&mut out, &bundle)?;
                    writeln!(out)?;
                } else {
                    render::write_xrefs_bundle(&bundle, &mut out)?;
                }
            } else if let Query::Types { start, local, json } = query {
                let raw = worker::run(
                    &view.bytes,
                    Some(Query::Types {
                        start,
                        local,
                        json: true,
                    }),
                    stats,
                )?;
                let mut report: revium_analysis::semantics::TypeReport =
                    serde_json::from_slice(&raw)?;
                let journal = db.journal(&view)?;
                report.analyst_decisions = journal
                    .decisions_for_root(report.root)
                    .into_iter()
                    .map(
                        |(target, spec)| revium_analysis::semantics::AnalystTypeDecision {
                            target,
                            spec,
                        },
                    )
                    .collect();
                if json {
                    serde_json::to_writer(&mut out, &report)?;
                    writeln!(out)?;
                } else {
                    render::write_type_report(&report, &mut out)?;
                }
            } else {
                out.write_all(&worker::run(&view.bytes, Some(query), stats)?)?;
            }
        }
        Action::Note { snapshot, va, text } => {
            let revision = Project::open(path)?.note(&snapshot, Va(va), &text)?;
            writeln!(out, "Revision {revision}")?;
        }
        Action::Show { snapshot } => {
            let db = Project::open(path)?;
            let view = db.load(snapshot.as_deref())?;
            writeln!(out, "Snapshot {}", view.id)?;
            writeln!(
                out,
                "Artifact {}  {} bytes",
                view.manifest.artifact,
                view.bytes.len()
            )?;
            writeln!(
                out,
                "Coverage  load map complete ({} segments). Symbols, strings and listing pending (on demand).",
                view.manifest.loads.len()
            )?;
            let journal = db.journal(&view)?;
            writeln!(out, "Edit revision {}", journal.revision)?;
            if let Some(va) = journal.selection {
                writeln!(out, "Selection {va:#x}")?;
            }
            for (va, name) in journal.labels {
                writeln!(out, "Label {va:#x}  {name}")?;
            }
            for (va, text) in journal.fields {
                writeln!(out, "Field {va:#x}  {text}")?;
            }
            for (va, h) in journal.types {
                for (source, ty) in &h.proposals {
                    writeln!(out, "Proposal {va:#x}  {ty}  from {source}")?;
                }
                if let Some(ty) = &h.chosen {
                    writeln!(out, "Human choice {va:#x}  {ty}")?;
                }
                if h.conflict() {
                    writeln!(out, "Type conflict {va:#x}")?;
                }
            }
            for ((va, target), spec) in journal.type_decisions {
                writeln!(out, "Type decision {va:#x}  {target} = {spec}")?;
            }
            db.notes(&view, |n| {
                writeln!(
                    out,
                    "Note {} VA {:#x}  {}",
                    n.revision,
                    n.va.0,
                    n.text.escape_debug()
                )?;
                Ok(())
            })?;
        }
        Action::Upgrade { destination } => {
            Project::open(path)?.upgrade(&destination)?;
            writeln!(out, "Verified v4 copy created")?;
        }
        Action::Edit {
            snapshot,
            expected,
            va,
            change,
        } => {
            use revium_project::Action as Edit;
            let edit = match change {
                Change::Rename { name } => Edit::Rename(name),
                Change::Annotate { text } => Edit::Annotate(text),
                Change::Propose { source, ty } => Edit::Propose { source, ty },
                Change::Choose { ty } => Edit::Choose(ty),
                Change::ResetType => Edit::ResetType,
                Change::SetType { target, spec } => Edit::SetTypeDecision { target, spec },
                Change::ResetTypeDecision { target } => Edit::ResetTypeDecision { target },
                Change::Select => Edit::Select,
                Change::Undo => Edit::Undo,
            };
            let rev = Project::open(path)?.edit(&snapshot, expected, Va(va), edit)?;
            writeln!(out, "Edit revision {rev}")?;
        }
        Action::Export { destination } => {
            let db = Project::open(path)?;
            let log = db.journal(&db.load(None)?)?;
            let bytes = log.export()?;
            let mut file = std::fs::File::create_new(destination)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            writeln!(out, "Exported {} edits", log.revision)?;
        }
        Action::Apply {
            snapshot,
            expected,
            source,
        } => {
            let data = input::read_bounded(&source, revium_project::MAX_EXCHANGE)?;
            let report = Project::open(path)?.apply_exchange(&snapshot, expected, &data)?;
            writeln!(out, "{}", serde_json::to_string(&report)?)?;
            ensure!(report.accepted == report.input, "exchange rejected");
        }
        #[cfg(feature = "desktop")]
        Action::Workbench {
            start,
            graph,
            explain,
            pseudocode,
            c_like,
            data_flow,
            functions,
            calls,
            memory,
            types,
            local,
        } => desktop::open(
            path,
            start,
            stats,
            graph,
            explain,
            (pseudocode, data_flow, c_like),
            (functions, calls, memory, types, local),
        )?,
        Action::History => Project::open(path)?.history(|rev, id| {
            writeln!(out, "Revision {rev}  Snapshot {id}")?;
            Ok(())
        })?,
        Action::Verify => {
            let db = Project::open(path)?;
            let count = db.verify()?;
            writeln!(out, "Verified {count} snapshot(s)")?;
        }
        Action::Replay { snapshot } => {
            let view = Project::open(path)?.load(snapshot.as_deref())?;
            let encoded = worker::run(&view.bytes, None, stats)?;
            let replay = Manifest::decode(&encoded, &view.bytes)?;
            ensure!(
                replay.id()? == view.id,
                "replay differs from recorded load map"
            );
            writeln!(out, "Snapshot {}\nReplay matched", view.id)?;
        }
        Action::Backup { destination } => {
            Project::open(path)?.backup(&destination)?;
            writeln!(out, "Verified backup created")?;
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    #[cfg(feature = "extensions")]
    if extensions::child()? {
        return Ok(());
    }
    if worker::child()? {
        return Ok(());
    }
    let cli = Cli::parse();
    let mut out = io::stdout();
    run(cli, &mut out)?;
    out.flush()?;
    Ok(())
}
