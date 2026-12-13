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

/// Inspect trusted ELF64 fixtures and maintain local Revium projects.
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
    /// Copy a consistent project to a new path and verify before publication
    Backup { destination: PathBuf },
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
        Action::Import { project } => {
            let data = input::read_bounded(path, MAX_BYTES)?;
            let encoded = worker::run(&data, None, stats)?;
            let manifest = Manifest::decode(&encoded, &data)?;
            let id = Project::import(&project, &data, &manifest)?;
            writeln!(out, "Snapshot {id}")?;
        }
        Action::Raw(query) => {
            let data = input::read_bounded(path, MAX_BYTES)?;
            out.write_all(&worker::run(&data, Some(query), stats)?)?;
        }
        Action::Inspect { snapshot, query } => {
            let view = Project::open(path)?.load(snapshot.as_deref())?;
            out.write_all(&worker::run(&view.bytes, Some(query), stats)?)?;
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
    if worker::child()? {
        return Ok(());
    }
    let cli = Cli::parse();
    let mut out = io::stdout().lock();
    run(cli, &mut out)?;
    out.flush()?;
    Ok(())
}
