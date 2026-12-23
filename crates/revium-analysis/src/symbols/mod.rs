//! Symbols, imports, relocations, debug identity verification, and bidirectional cross-references.
mod debug;
mod dwarf;
mod elf;
mod pdb;
mod pe;
mod xrefs;

use crate::{Image, structure::Structure};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_SYMBOLS: usize = 32_768;
pub const MAX_RELOCATIONS: usize = 32_768;
pub const MAX_IMPORTS: usize = 16_384;
pub const MAX_SYMBOL_NAME_BYTES: usize = 512;

#[derive(Default, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugIdentity {
    pub elf_build_id: Option<String>,
    pub elf_debuglink: Option<String>,
    pub elf_debuglink_crc32: Option<u32>,
    pub pe_pdb_guid: Option<String>,
    pub pe_pdb_age: Option<u32>,
    pub pe_pdb_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolRecord {
    pub va: u64,
    pub name: String,
    pub source: String,
    pub size: Option<u64>,
    pub binding: Option<String>,
    pub truncated_name: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictName {
    pub name: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolConflict {
    pub va: u64,
    pub names: Vec<ConflictName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportEntry {
    pub library: Option<String>,
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    pub slot_va: u64,
    pub thunk_va: Option<u64>,
    pub reloc_kind: String,
}

impl ImportEntry {
    pub fn display_name(&self) -> String {
        if let Some(name) = &self.name {
            name.clone()
        } else if let Some(ord) = self.ordinal {
            format!("ordinal#{ord}")
        } else {
            format!("slot_{:x}", self.slot_va)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelocationEntry {
    pub va: u64,
    pub kind: String,
    pub symbol: Option<String>,
    pub addend: i64,
    pub section: String,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolsReport {
    pub format: String,
    pub debug_identity: DebugIdentity,
    pub debug_status: String,
    pub needed_libraries: Vec<String>,
    pub symbols: Vec<SymbolRecord>,
    pub conflicts: Vec<SymbolConflict>,
    pub imports: Vec<ImportEntry>,
    pub relocations: Vec<RelocationEntry>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XrefEdge {
    pub from: u64,
    pub to: Option<u64>,
    pub kind: String,
    pub unresolved: bool,
    pub via_slot: Option<u64>,
    pub via_thunk: Option<u64>,
    pub target_name: Option<String>,
    pub target_library: Option<String>,
    pub provenance: String,
    pub writable_slot: bool,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XrefReport {
    pub edges: Vec<XrefEdge>,
    pub resolved_imports: usize,
    pub resolved_relocs: usize,
    pub unresolved_count: usize,
    pub filter_va: Option<u64>,
    pub incoming: Vec<XrefEdge>,
    pub outgoing: Vec<XrefEdge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferencesBundle {
    pub root: u64,
    pub local: bool,
    pub symbols: SymbolsReport,
    pub xrefs: XrefReport,
}

pub(crate) fn escape_symbol_name(raw: &[u8]) -> (String, bool) {
    let input_clipped = raw.len() > MAX_SYMBOL_NAME_BYTES;
    let escaped = raw[..raw.len().min(MAX_SYMBOL_NAME_BYTES)]
        .escape_ascii()
        .to_string();
    if escaped.len() > MAX_SYMBOL_NAME_BYTES {
        (escaped[..MAX_SYMBOL_NAME_BYTES].to_owned(), true)
    } else {
        (escaped, input_clipped)
    }
}

/// Sanitize a metadata path (`pe_pdb_path`, `elf_debuglink`) for display/JSON:
/// preserve printable ASCII (including Windows `\` separators) while escaping
/// control bytes and non-ASCII bytes so no terminal/log injection is possible.
pub(crate) fn sanitize_metadata_path(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SYMBOL_NAME_BYTES));
    for &b in raw.iter().take(MAX_SYMBOL_NAME_BYTES) {
        if (0x20..=0x7e).contains(&b) {
            if out.len() + 1 > MAX_SYMBOL_NAME_BYTES {
                break;
            }
            out.push(b as char);
        } else {
            let esc = format!("\\x{b:02x}");
            if out.len() + esc.len() > MAX_SYMBOL_NAME_BYTES {
                break;
            }
            out.push_str(&esc);
        }
    }
    out
}

pub(crate) fn format_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub(crate) fn format_ms_guid(raw: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let d2 = u16::from_le_bytes([raw[4], raw[5]]);
    let d3 = u16::from_le_bytes([raw[6], raw[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    )
}

pub(crate) fn rebuild_conflicts(symbols: &[SymbolRecord]) -> Vec<SymbolConflict> {
    let mut by_va: BTreeMap<u64, Vec<ConflictName>> = BTreeMap::new();
    for sym in symbols {
        if sym.name.is_empty() {
            continue;
        }
        let entry = by_va.entry(sym.va).or_default();
        let candidate = ConflictName {
            name: sym.name.clone(),
            source: sym.source.clone(),
        };
        if !entry.contains(&candidate) {
            entry.push(candidate);
        }
    }
    let mut conflicts = Vec::new();
    for (va, names) in by_va {
        let distinct_names: BTreeSet<&str> = names.iter().map(|n| n.name.as_str()).collect();
        if distinct_names.len() >= 2 {
            conflicts.push(SymbolConflict { va, names });
        }
    }
    conflicts
}

/// Explicit provenance precedence for primary-name display (conflicts always
/// preserve every distinct name and source regardless of rank).
pub(crate) fn source_rank(source: &str) -> u8 {
    match source {
        "analyst_label" => 0,
        "elf_symtab" => 1,
        "elf_debug_symtab" => 2,
        "pe_export" => 3,
        "pdb_public" => 4,
        "elf_dwarf_subprogram" => 5,
        "elf_dynsym" => 6,
        "pe_import" => 7,
        "elf_plt_thunk" => 8,
        _ => 9,
    }
}

impl SymbolsReport {
    /// Merge analyst labels from a project journal with explicit `"analyst_label"`
    /// provenance, preserving any conflicting binary/debug names at the same VA.
    pub fn apply_analyst_labels(&mut self, labels: &BTreeMap<u64, String>) {
        let mut existing: BTreeSet<(u64, String, String)> = self
            .symbols
            .iter()
            .map(|s| (s.va, s.source.clone(), s.name.clone()))
            .collect();
        for (&va, label) in labels {
            if label.is_empty() {
                continue;
            }
            let (name, truncated_name) = escape_symbol_name(label.as_bytes());
            let key = (va, "analyst_label".to_owned(), name.clone());
            if existing.contains(&key) {
                continue;
            }
            if self.symbols.len() >= MAX_SYMBOLS {
                self.truncated = true;
                break;
            }
            existing.insert(key);
            self.symbols.push(SymbolRecord {
                va,
                name,
                source: "analyst_label".into(),
                size: None,
                binding: None,
                truncated_name,
            });
        }
        self.sort_and_recompute_conflicts();
    }

    pub(crate) fn sort_and_recompute_conflicts(&mut self) {
        self.symbols.sort_by(|a, b| {
            a.va.cmp(&b.va)
                .then_with(|| source_rank(&a.source).cmp(&source_rank(&b.source)))
                .then_with(|| a.source.cmp(&b.source))
                .then_with(|| a.name.cmp(&b.name))
        });
        self.symbols.dedup();
        self.conflicts = rebuild_conflicts(&self.symbols);
    }

    /// Return all symbol records at `va` in deterministic provenance order.
    pub fn symbols_at(&self, va: u64) -> Vec<&SymbolRecord> {
        self.symbols.iter().filter(|s| s.va == va).collect()
    }
}

impl ReferencesBundle {
    /// Apply analyst labels to BOTH `symbols` (preserving conflicts) and `xrefs`
    /// (`edges`, `incoming`, `outgoing`) so CLI `inspect xrefs` and MCP
    /// `prepare --symbols` stay consistent with Desktop.
    pub fn apply_analyst_labels(&mut self, labels: &BTreeMap<u64, String>) {
        self.symbols.apply_analyst_labels(labels);
        self.xrefs.apply_analyst_labels(labels);
    }
}

impl Image<'_> {
    /// Extract symbols, imports, relocations, debug identity, and conflicts from this image.
    pub fn symbols_report(&self) -> Result<SymbolsReport> {
        let mut report = if self.header.is_some() {
            self.elf_symbols_report()?
        } else {
            self.pe_symbols_report()?
        };
        report.debug_status = "none".into();
        report.sort_and_recompute_conflicts();
        Ok(report)
    }

    /// Extract symbols from this image and, if `debug_bytes` passes strict identity
    /// verification (ELF Build-ID/CRC32 or PE CodeView GUID+Age), merge external
    /// debug symbols with explicit provenance. Never auto-loads embedded paths.
    pub fn symbols_report_with_debug(&self, debug_bytes: Option<&[u8]>) -> Result<SymbolsReport> {
        let mut report = self.symbols_report()?;
        let Some(bytes) = debug_bytes else {
            return Ok(report);
        };
        match debug::verify_and_load_debug(self, &report.debug_identity, bytes) {
            debug::DebugOutcome::Matched {
                status,
                symbols,
                diagnostics,
            } => {
                report.debug_status = status.into();
                for sym in symbols {
                    if report.symbols.len() >= MAX_SYMBOLS {
                        report.truncated = true;
                        break;
                    }
                    report.symbols.push(sym);
                }
                report.diagnostics.extend(diagnostics);
            }
            debug::DebugOutcome::RejectedMismatch(reason) => {
                report.debug_status = "rejected_mismatch".into();
                report
                    .diagnostics
                    .push(format!("Debug file rejected: {reason}"));
            }
            debug::DebugOutcome::RejectedInvalid(reason) => {
                report.debug_status = "rejected_invalid".into();
                report
                    .diagnostics
                    .push(format!("Debug file invalid: {reason}"));
            }
        }
        report.sort_and_recompute_conflicts();
        Ok(report)
    }

    /// Build a combined symbols + bidirectional cross-reference bundle for a region.
    pub fn references_report(
        &self,
        seed: Option<revium_core::Va>,
        local: bool,
        filter_va: Option<u64>,
        debug_bytes: Option<&[u8]>,
    ) -> Result<ReferencesBundle> {
        let graph = if local {
            self.function_structure(seed)?
        } else {
            self.structure(seed)?
        };
        let symbols = self.symbols_report_with_debug(debug_bytes)?;
        let xrefs = xrefs::build_xrefs(&graph, &symbols, filter_va);
        Ok(ReferencesBundle {
            root: graph.root,
            local: local || graph.local_only,
            symbols,
            xrefs,
        })
    }

    /// Build bidirectional cross-references over an already-decoded [`Structure`].
    pub fn xrefs_for_structure(
        &self,
        graph: &Structure,
        symbols: &SymbolsReport,
        filter_va: Option<u64>,
    ) -> XrefReport {
        xrefs::build_xrefs(graph, symbols, filter_va)
    }
}
