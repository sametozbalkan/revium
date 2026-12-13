use crate::parse_number;
use anyhow::Result;
use clap::Subcommand;
use revium_analysis::Image;
use revium_core::{Backing, FileOffset, Resolution, Va};
use revium_project::{Load, Manifest};
use std::io::Write;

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
    /// Show printable ASCII file runs of at least four bytes
    Strings {
        #[arg(long,default_value_t=20,value_parser=clap::value_parser!(u16).range(1..=256))]
        limit: u16,
    },
    /// Decode a bounded linear listing at a supplied executable VA
    Listing {
        #[arg(value_parser=parse_number)]
        va: u64,
        #[arg(long,default_value_t=8,value_parser=clap::value_parser!(u8).range(1..=64))]
        count: u8,
    },
}

pub fn render(query: Option<Query>, data: &[u8], mut out: impl Write) -> Result<()> {
    let Some(query) = query else {
        let image = Image::parse(data)?;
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
        let manifest = Manifest::new(data, image.entry().map(|va| va.0), loads);
        serde_json::to_writer(out, &manifest)?;
        return Ok(());
    };
    let image = Image::parse(data)?;
    match query {
        Query::Info => {
            writeln!(out, "ELF64  x86-64  little-endian  {} bytes", data.len())?;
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
