mod atomic;
mod batch;
mod cache_exec;
mod cache_exec_batch;
#[cfg(feature = "desktop")]
mod desktop;
#[cfg(feature = "extensions")]
mod extensions;
mod file_source;
mod input;
mod render;
mod sandbox;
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
    /// Allow unsandboxed worker execution for trusted local development fixtures only
    #[arg(long, global = true)]
    allow_unsandboxed_dev: bool,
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
        /// Bypass persistent analysis cache and recompute fresh via worker
        #[arg(long)]
        no_cache: bool,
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
    /// Create a verified v5 copy of a v1, v2, v3 or v4 project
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
            let file = file_source::BoundedFile::open(path)?;
            let encoded = worker::run_source(&file, None, stats)?;
            let manifest = Manifest::decode_source(&encoded, &file)?;
            file.verify_unchanged()?;
            let id = Project::import_source(&project, &file, &manifest)?;
            file.verify_unchanged()?;
            writeln!(out, "Snapshot {id}")?;
        }
        Action::Raw(query) => {
            let file = file_source::BoundedFile::open(path)?;
            let reply = match query {
                Query::DecompileAll {
                    starts,
                    starts_file,
                    mode,
                    partial,
                    max_blocks,
                    max_insns,
                    max_entries,
                    max_output_bytes,
                    timeout_ms,
                    no_shared_summaries,
                    json,
                } => {
                    let opts = batch::BatchOptions::from_cli(
                        starts,
                        starts_file.as_deref(),
                        mode,
                        partial,
                        max_blocks,
                        max_insns,
                        max_entries,
                        max_output_bytes,
                        timeout_ms,
                        no_shared_summaries,
                        json,
                    )?;
                    let count = opts
                        .resolved_starts
                        .as_ref()
                        .map_or(opts.max_entries, |v| v.len().min(opts.max_entries));
                    let deadline = opts.worker_deadline(count);
                    let req = batch::BatchWorkerRequest {
                        options: opts,
                        mode: batch::BatchWorkerMode::Envelope,
                    };
                    worker::run_batch_source(
                        &file,
                        &req,
                        worker::WorkerLimits::batch(deadline),
                        stats,
                    )?
                }
                other => {
                    let debug_bytes = match &other {
                        Query::Xrefs {
                            debug: Some(dbg_path),
                            ..
                        } => Some(input::read_bounded(dbg_path, MAX_BYTES)?),
                        _ => None,
                    };
                    worker::run_source_with_debug(
                        &file,
                        debug_bytes.as_deref(),
                        Some(other),
                        stats,
                    )?
                }
            };
            file.verify_unchanged()?;
            out.write_all(&reply)?;
        }
        Action::Inspect {
            snapshot,
            no_cache,
            query,
        } => {
            cache_exec::run_inspect(path, snapshot.as_deref(), no_cache, query, stats, &mut out)?;
        }
        Action::Note { snapshot, va, text } => {
            let revision = Project::open(path)?.note(&snapshot, Va(va), &text)?;
            writeln!(out, "Revision {revision}")?;
        }
        Action::Show { snapshot } => {
            let db = Project::open(path)?;
            let view = db.load_meta(snapshot.as_deref())?;
            writeln!(out, "Snapshot {}", view.id)?;
            writeln!(
                out,
                "Artifact {}  {} bytes",
                view.manifest.artifact,
                view.manifest.size()
            )?;
            writeln!(
                out,
                "Coverage  load map complete ({} segments). Symbols, strings and listing pending (on demand).",
                view.manifest.loads.len()
            )?;
            let journal = db.journal_meta(&view)?;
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
            db.notes_meta(&view, |n| {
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
            writeln!(out, "Verified v5 copy created")?;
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
            let log = db.journal_meta(&db.load_meta(None)?)?;
            let bytes = log.export()?;
            atomic::write_atomic_noclobber(&destination, &bytes)?;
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
            let db = Project::open(path)?;
            let view = db.load_meta(snapshot.as_deref())?;
            let source = db.open_source(&view)?;
            let encoded = worker::run_source(&source, None, stats)?;
            let replay = Manifest::decode_source(&encoded, &source)?;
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
    if sandbox::child_probe()? {
        return Ok(());
    }
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("sandbox-check"))
        && !std::path::Path::new("sandbox-check").is_file()
    {
        let mut json = false;
        for arg in std::env::args_os().skip(2) {
            if arg == "--json" {
                json = true;
            } else {
                anyhow::bail!(
                    "unexpected argument to sandbox-check: {}",
                    arg.to_string_lossy()
                );
            }
        }
        let mut out = io::stdout();
        sandbox::run_sandbox_check(json, &mut out)?;
        out.flush()?;
        return Ok(());
    }
    let cli = Cli::parse();
    sandbox::configure_from_cli(cli.allow_unsandboxed_dev);
    let mut out = io::stdout();
    run(cli, &mut out)?;
    out.flush()?;
    Ok(())
}
