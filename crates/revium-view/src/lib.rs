//! Read-only projection. No project handles, paths, raw bytes, edits or plugin execution.
mod query;
use anyhow::{Result, ensure};
pub use query::{Session, TOOLS, input_schema};
use revium_analysis::semantics::{Flow, Op, Report, Stop};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_VIEW: usize = 8 * 1024 * 1024;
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
    pub fn project(report: &Report, snapshot: String, revision: i64) -> Self {
        Self::project_rows(report, snapshot, revision, None)
    }

    /// Choose a C-like rendering at preparation time. The grant still covers
    /// only a single immutable projection and never triggers analysis.
    pub fn project_c_like(
        report: &Report,
        snapshot: String,
        revision: i64,
        pe: bool,
    ) -> Result<Self> {
        let rows = match &report.flow {
            Flow::Ready(p) => Some(p.c_like(pe)?),
            Flow::Partial(_) => None,
        };
        Ok(Self::project_rows(report, snapshot, revision, rows))
    }
    fn project_rows(
        report: &Report,
        snapshot: String,
        revision: i64,
        rows: Option<Vec<revium_analysis::semantics::SourceRow>>,
    ) -> Self {
        let graph = &report.graph;
        let mut records = vec![];
        for (&va, line) in &graph.lines {
            let mut r = native(
                instruction(va),
                "instruction",
                line.text.clone(),
                va,
                vec![],
            );
            r.span = Some(Span {
                file: addr(line.file),
                length: line.bytes.len() as u8,
            });
            records.push(r);
        }
        for (&va, names) in &graph.functions {
            if !graph.lines.contains_key(&va) {
                continue;
            }
            let (kind, text) = match names.first() {
                Some(s) => ("symbol", s.clone()),
                None => ("candidate", format!("sub_{va:x}")),
            };
            records.push(native(
                format!("function:{va:x}"),
                kind,
                text,
                va,
                vec![instruction(va)],
            ));
        }
        for step in report.traces.values().flat_map(|t| &t.steps) {
            let va = step.source.va;
            let (kind, text, span) = match step.raw {
                Op::ReadLe32 { span, bytes } => (
                    "word",
                    format!(
                        "{} (u32 LE file value, unit unknown)",
                        u32::from_le_bytes(bytes)
                    ),
                    Some(span),
                ),
                Op::Opaque(Stop::MissingBytes) => {
                    ("unresolved", "Read lacks four file bytes".into(), None)
                }
                _ => continue,
            };
            let mut r = native(
                format!("read:{va:x}"),
                kind,
                text,
                va,
                vec![instruction(va)],
            );
            if let Some(s) = span {
                r.span = Some(Span {
                    file: addr(s.file),
                    length: s.len,
                });
                r.va = addr(s.va);
            }
            records.push(r);
        }
        for (i, edge) in graph.edges.iter().enumerate() {
            if !graph.lines.contains_key(&edge.from) {
                continue;
            }
            let mut r = native(
                format!("ref:{i}"),
                "reference",
                format!("{:?}", edge.kind).to_lowercase(),
                edge.from,
                vec![instruction(edge.from)],
            );
            r.target = edge.to.map(addr);
            records.push(r);
        }
        let status = match &report.flow {
            Flow::Ready(p) => {
                let c_like = rows.is_some();
                for (i, row) in rows.unwrap_or_else(|| p.rows(true)).into_iter().enumerate() {
                    records.push(native(
                        format!("expr:{i}"),
                        "pseudocode",
                        if c_like {
                            format!("{}{}", "    ".repeat(row.depth), row.text)
                        } else {
                            row.text
                        },
                        row.origins[0].va,
                        row.origins.iter().map(|s| instruction(s.va)).collect(),
                    ));
                }
                let status = p.loop_kind().map_or_else(
                    || "closed region".to_string(),
                    |kind| format!("{}, termination unknown", kind.to_ascii_lowercase()),
                );
                if c_like {
                    format!("{status}, C-like pseudocode (inferred)")
                } else {
                    status
                }
            }
            Flow::Partial(reason) => format!("partial: {reason}"),
        };
        Self {
            schema: "revium.view/1".into(),
            snapshot,
            revision: revision.to_string(),
            root: addr(graph.root),
            coverage: format!(
                "{} / {} modeled, {} gaps, {status}",
                report.covered(),
                graph.lines.len(),
                graph.gaps.len()
            ),
            records,
            providers: vec![],
        }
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
