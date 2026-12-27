//! Read-only projection. No project handles, paths, raw bytes, edits or plugin execution.
mod calls;
mod catalog;
mod project;
mod query;
mod stack_memory;
mod summary;
mod symbols;
mod types;
use anyhow::{Result, ensure};
pub use catalog::MAX_CATALOG_VIEW_RECORDS;
pub use query::{Session, TOOLS, input_schema};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
pub use summary::{
    FUNCTION_SUMMARY_KIND, FunctionSummaryMeta, IMAGE_DIGEST_ID, IMAGE_IDENTITY_KIND,
    parse_canonical_hex_va,
};
pub use symbols::MAX_SYMBOL_VIEW_RECORDS;

pub const MAX_VIEW: usize = 8 * 1024 * 1024;
pub const MAX_VIEW_STACK_OBJECTS: usize = 128;
pub const MAX_VIEW_MEMORY_SSA: usize = 128;
pub const MAX_VIEW_MEMORY_BARRIERS: usize = 128;

pub fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub id: String,
    pub kind: String,
    pub text: String,
    pub va: String,
    pub producer: String,
    pub parents: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span: Option<Span>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Span {
    pub file: String,
    pub length: u8,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct View {
    pub schema: String,
    pub snapshot: String,
    pub revision: String,
    pub root: String,
    pub coverage: String,
    pub records: Vec<Record>,
    pub providers: Vec<String>,
}
fn addr(v: u64) -> String {
    format!("0x{v:x}")
}
fn format_signed_offset(offset: i64) -> String {
    if offset < 0 {
        format!("-0x{:x}", offset.unsigned_abs())
    } else {
        format!("+0x{offset:x}")
    }
}
fn truncate_text(mut text: String, max_len: usize) -> String {
    if text.len() > max_len {
        let mut end = max_len.saturating_sub(3);
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("...");
    }
    text
}
fn json_escaped_len(s: &str) -> usize {
    s.bytes()
        .map(|b| match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | b'\x08' | b'\x0c' => 2,
            0x00..=0x1f => 6,
            _ => 1,
        })
        .sum()
}
fn approx_record_json_bytes(r: &Record) -> usize {
    let mut n = 128
        + json_escaped_len(&r.id)
        + json_escaped_len(&r.kind)
        + json_escaped_len(&r.text)
        + json_escaped_len(&r.va)
        + json_escaped_len(&r.producer);
    for p in &r.parents {
        n += json_escaped_len(p) + 3;
    }
    if let Some(t) = &r.target {
        n += json_escaped_len(t) + 12;
    }
    if let Some(s) = &r.span {
        n += json_escaped_len(&s.file) + 36;
    }
    n
}
fn instruction(v: u64) -> String {
    format!("insn:{v:x}")
}
fn native(id: String, kind: &str, text: String, va: u64, parents: Vec<String>) -> Record {
    Record {
        id,
        kind: kind.into(),
        text,
        va: addr(va),
        producer: "native".into(),
        parents,
        target: None,
        span: None,
    }
}

pub(crate) fn format_call_assumption(ce: &revium_analysis::semantics::CallEvidence) -> String {
    format!(
        "site={} target={} provenance={} tail={} forwarded_args_unknown={} int_args=[{}] fp_args=[{}] ambig_slots=[{}] fp_ret_src={} mem_unknown={} consumers=[{}]",
        addr(ce.site),
        addr(ce.target),
        ce.provenance,
        ce.tail,
        ce.forwarded_args_unknown,
        ce.observed_int_args.join(","),
        ce.observed_fp_args.join(","),
        ce.ambiguous_positional_slots
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(","),
        ce.fp_return_source,
        ce.unknown_memory_effects,
        ce.observed_return_consumers.join(",")
    )
}

impl View {
    /// Counts derive from validated proposal rows, never guest-supplied totals.
    pub fn groups(
        &self,
    ) -> std::collections::BTreeMap<&str, std::collections::BTreeMap<&str, usize>> {
        let mut groups = std::collections::BTreeMap::new();
        for row in self.records.iter().filter(|r| r.kind == "proposal") {
            let counts = groups
                .entry(row.producer.as_str())
                .or_insert_with(std::collections::BTreeMap::new);
            *counts.entry(row.text.as_str()).or_default() += 1;
        }
        groups
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(bytes.len() <= MAX_VIEW, "view too large");
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= MAX_VIEW, "view too large");
        let v: Self = serde_json::from_slice(bytes)?;
        v.validate()?;
        Ok(v)
    }
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == "revium.view/1"
                && self.snapshot.len() == 64
                && self.snapshot.bytes().all(|b| b.is_ascii_hexdigit())
                && self.revision.parse::<u64>().is_ok(),
            "invalid view"
        );
        ensure!(
            self.records.len() <= 20000
                && self.coverage.len() <= 512
                && self.root.len() <= 18
                && self.providers.len() <= 8
                && self.providers.iter().all(|s| s.len() <= 160),
            "view exceeds limits"
        );
        let mut known = BTreeSet::new();
        let mut proposed = 0;
        let mut stack_objs = 0;
        let mut mem_ssa = 0;
        let mut mem_barriers = 0;
        let mut fn_summaries = 0;
        for r in &self.records {
            if r.kind == "proposal" {
                proposed += 1;
                ensure!(
                    proposed <= 10000
                        && self.providers.contains(&r.producer)
                        && r.parents.len() == 1
                        && matches!(
                            r.text.as_str(),
                            "Symbol-backed candidate"
                                | "Inferred candidate"
                                | "Four-byte field"
                                | "Unresolved read"
                        ),
                    "invalid proposal"
                );
            } else {
                ensure!(r.producer == "native", "unknown producer");
            }
            ensure!(
                r.id != IMAGE_DIGEST_ID || r.kind == IMAGE_IDENTITY_KIND,
                "reserved image_digest id used with wrong kind"
            );
            match r.kind.as_str() {
                "partial_notice" => ensure!(
                    r.va.is_empty() && r.parents.is_empty(),
                    "invalid partial_notice record"
                ),
                "image_identity" => ensure!(
                    r.id == IMAGE_DIGEST_ID
                        && r.va.is_empty()
                        && r.parents.is_empty()
                        && r.target.is_none()
                        && r.span.is_none()
                        && summary::is_hex64_lower(&r.text),
                    "invalid image_identity record"
                ),
                "function_summary" => {
                    fn_summaries += 1;
                    ensure!(
                        fn_summaries <= 1
                            && r.id.starts_with("summary:")
                            && r.target.is_none()
                            && r.parents.len() <= 1
                            && r.text.len() <= 4096
                            && serde_json::from_str::<serde_json::Value>(&r.text)
                                .is_ok_and(|v| v.is_object()),
                        "invalid function_summary record"
                    );
                }
                "partial_pseudocode" => ensure!(
                    !r.va.is_empty() && !r.parents.is_empty(),
                    "invalid partial_pseudocode record"
                ),
                "diagnostic" if r.va.is_empty() => {
                    ensure!(r.parents.is_empty(), "invalid site-less diagnostic record")
                }
                "stack_object" => {
                    stack_objs += 1;
                    ensure!(
                        stack_objs <= MAX_VIEW_STACK_OBJECTS
                            && !r.va.is_empty()
                            && !r.parents.is_empty()
                            && r.id.starts_with("stack_obj:")
                            && r.text.starts_with("obj="),
                        "invalid stack_object record"
                    );
                }
                "memory_ssa" => {
                    mem_ssa += 1;
                    ensure!(
                        mem_ssa <= MAX_VIEW_MEMORY_SSA
                            && !r.va.is_empty()
                            && !r.parents.is_empty()
                            && r.id.starts_with("mem_ssa:")
                            && r.text.starts_with("obj="),
                        "invalid memory_ssa record"
                    );
                }
                "memory_barrier" => {
                    mem_barriers += 1;
                    ensure!(
                        mem_barriers <= MAX_VIEW_MEMORY_BARRIERS
                            && !r.va.is_empty()
                            && !r.parents.is_empty()
                            && r.id.starts_with("mem_barrier:")
                            && r.text.starts_with("kind="),
                        "invalid memory_barrier record"
                    );
                }
                _ => {}
            }
            ensure!(
                r.parents.iter().all(|p| known.contains(p)) && known.insert(&r.id),
                "invalid citation order or duplicate ID"
            );
            ensure!(
                !r.id.is_empty()
                    && r.id.len() <= 128
                    && r.kind.len() <= 32
                    && r.text.len() <= 4096
                    && r.producer.len() <= 160
                    && r.va.len() <= 18
                    && serde_json::to_vec(r)?.len() <= 12_000,
                "record exceeds limits"
            );
        }
        Ok(())
    }
}
