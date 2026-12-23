//! A display-only log. Each undo pops one active change, never a selection or R1 note.
use super::{Manifest, Project, Snapshot, SnapshotMeta, current, snapshot_meta, version};
use anyhow::{Context, Result, ensure};
use revium_core::Va;
use rusqlite::{Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_EXCHANGE: usize = 16 * 1024 * 1024;
const FORMAT: &str = "revium.edits/1";
const TYPED_FORMAT: &str = "revium.edits/2";
const DECISION_FORMAT: &str = "revium.edits/3";
const MAX_EDITS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WordType {
    U32,
    I32,
}

impl std::str::FromStr for WordType {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "i32" => Ok(Self::I32),
            "u32" => Ok(Self::U32),
            _ => Err("expected u32 or i32".into()),
        }
    }
}
impl std::fmt::Display for WordType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::I32 => "i32",
            Self::U32 => "u32",
        })
    }
}
#[derive(Debug, Default)]
pub struct TypeHistory {
    pub proposals: Vec<(String, WordType)>,
    pub chosen: Option<WordType>,
}
impl TypeHistory {
    pub fn conflict(&self) -> bool {
        let first = self
            .chosen
            .as_ref()
            .or_else(|| self.proposals.first().map(|p| &p.1));
        self.proposals.iter().any(|(_, ty)| Some(ty) != first)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Rename(String),
    Annotate(String),
    Undo,
    Select,
    Propose { source: String, ty: WordType },
    Choose(WordType),
    ResetType,
    SetTypeDecision { target: String, spec: String },
    ResetTypeDecision { target: String },
}
impl Action {
    fn is_type(&self) -> bool {
        matches!(
            self,
            Self::Propose { .. } | Self::Choose(_) | Self::ResetType
        )
    }
    fn is_type_decision(&self) -> bool {
        matches!(
            self,
            Self::SetTypeDecision { .. } | Self::ResetTypeDecision { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    va: u64,
    action: Action,
}

#[derive(Default)]
pub struct Journal {
    pub revision: i64,
    pub labels: BTreeMap<u64, String>,
    pub types: BTreeMap<u64, TypeHistory>,
    pub fields: BTreeMap<u64, String>,
    pub type_decisions: BTreeMap<(u64, String), String>,
    pub selection: Option<u64>,
    snapshot_id: String,
    records: Vec<Record>,
    active: Vec<usize>,
}

impl Journal {
    fn push(&mut self, view: &SnapshotMeta, r: Record) -> Result<()> {
        ensure!(self.records.len() < MAX_EDITS, "edit budget exceeded");
        ensure!(
            view.manifest.accepts(Va(r.va)),
            "va is ambiguous or unmapped"
        );
        if r.action.is_type() {
            let file = view
                .manifest
                .file_offset(r.va)
                .context("word needs four consecutive file bytes")?;
            for i in 1..4 {
                ensure!(
                    r.va.checked_add(i)
                        .and_then(|v| view.manifest.file_offset(v))
                        == file.checked_add(i),
                    "word needs four consecutive file bytes"
                );
            }
        }
        match &r.action {
            Action::Propose { source, ty } => {
                ensure!(
                    !source.trim().is_empty()
                        && source.len() <= 128
                        && !source.chars().any(char::is_control),
                    "invalid proposal source"
                );
                self.types
                    .entry(r.va)
                    .or_default()
                    .proposals
                    .push((source.clone(), ty.clone()));
            }
            Action::Choose(_) | Action::ResetType => self.active.push(self.records.len()),
            Action::SetTypeDecision { target, spec } => {
                ensure!(
                    !target.trim().is_empty()
                        && target.len() <= 128
                        && !target.chars().any(char::is_control),
                    "type decision target must be one nonempty line of at most 128 bytes"
                );
                ensure!(
                    !spec.trim().is_empty()
                        && spec.len() <= 256
                        && !spec.chars().any(char::is_control),
                    "type decision spec must be one nonempty line of at most 256 bytes"
                );
                self.active.push(self.records.len());
            }
            Action::ResetTypeDecision { target } => {
                ensure!(
                    !target.trim().is_empty()
                        && target.len() <= 128
                        && !target.chars().any(char::is_control),
                    "type decision target must be one nonempty line of at most 128 bytes"
                );
                self.active.push(self.records.len());
            }
            Action::Rename(text) | Action::Annotate(text) => {
                let max = if matches!(r.action, Action::Rename(_)) {
                    128
                } else {
                    1024
                };
                ensure!(
                    !text.trim().is_empty()
                        && text.len() <= max
                        && !text.chars().any(char::is_control),
                    "action text must be one nonempty line of at most {max} bytes"
                );
                self.active.push(self.records.len());
            }
            Action::Undo => {
                self.active.pop().context("nothing to undo")?;
            }
            Action::Select => (),
        }
        self.selection = Some(r.va);
        self.records.push(r);
        self.revision += 1;
        Ok(())
    }

    fn project(&mut self) {
        for &i in &self.active {
            let r = &self.records[i];
            match &r.action {
                Action::Rename(s) => {
                    self.labels.insert(r.va, s.clone());
                }
                Action::Annotate(s) => {
                    self.fields.insert(r.va, s.clone());
                }
                Action::Choose(ty) => self.types.entry(r.va).or_default().chosen = Some(ty.clone()),
                Action::ResetType => self.types.entry(r.va).or_default().chosen = None,
                Action::SetTypeDecision { target, spec } => {
                    self.type_decisions
                        .insert((r.va, target.clone()), spec.clone());
                }
                Action::ResetTypeDecision { target } => {
                    self.type_decisions.remove(&(r.va, target.clone()));
                }
                _ => unreachable!(),
            }
        }
    }

    pub fn can_undo(&self) -> bool {
        !self.active.is_empty()
    }

    pub fn decisions_for_root(&self, root: u64) -> Vec<(String, String)> {
        self.type_decisions
            .iter()
            .filter(|((va, _), _)| *va == root)
            .map(|((_, target), spec)| (target.clone(), spec.clone()))
            .collect()
    }

    pub fn export(&self) -> Result<Vec<u8>> {
        let schema = if self.records.iter().any(|r| r.action.is_type_decision()) {
            DECISION_FORMAT
        } else if self.records.iter().any(|r| r.action.is_type()) {
            TYPED_FORMAT
        } else {
            FORMAT
        };
        Ok(serde_json::to_vec(
            &serde_json::json!({"schema":schema,"snapshot":self.snapshot_id,"records":self.records}),
        )?)
    }
}

fn read(db: &Connection, view: &SnapshotMeta) -> Result<Journal> {
    let mut log = Journal {
        snapshot_id: view.id.clone(),
        ..Default::default()
    };
    let schema = version(db)?;
    if schema == 1 {
        return Ok(log);
    }
    let mut q =
        db.prepare("SELECT revision,record FROM edit WHERE snapshot=? ORDER BY revision")?;
    let mut rows = q.query([&view.id])?;
    while let Some(row) = rows.next()? {
        let rev: i64 = row.get(0)?;
        ensure!(rev == log.revision + 1, "edit revision gap");
        let blob = row.get_ref(1)?.as_blob()?;
        ensure!(blob.len() <= 4096, "oversized edit");
        let record: Record = serde_json::from_slice(blob)?;
        ensure!(
            schema >= 3 || !record.action.is_type(),
            "type history in legacy project"
        );
        ensure!(
            schema >= 4 || !record.action.is_type_decision(),
            "type decision in legacy project"
        );
        log.push(view, record)
            .with_context(|| format!("invalid edit {rev}"))?;
    }
    log.project();
    Ok(log)
}

fn append(db: &Connection, id: &str, revision: i64, r: &Record) -> Result<()> {
    let schema = version(db)?;
    ensure!(
        !r.action.is_type() || schema >= 3,
        "use upgrade to create a v5 copy for type edits"
    );
    ensure!(
        !r.action.is_type_decision() || schema >= 4,
        "use upgrade to create a v5 copy for type decisions"
    );
    db.execute(
        "INSERT INTO edit(snapshot,revision,record) VALUES(?,?,?)",
        params![id, revision, serde_json::to_vec(r)?],
    )?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exchange {
    schema: String,
    snapshot: String,
    records: Vec<serde_json::Value>,
}

// Keep report categories independent of Serde's diagnostic wording.
fn unsupported_key(value: &serde_json::Value) -> Option<&str> {
    let fields = value.as_object()?;
    if let Some(key) = fields
        .keys()
        .find(|k| !matches!(k.as_str(), "action" | "va"))
    {
        return Some(key);
    }
    let action = fields.get("action")?;
    if let Some(name) = action.as_str() {
        return (!matches!(name, "undo" | "select" | "reset_type")).then_some(name);
    }
    action
        .as_object()?
        .keys()
        .find(|k| {
            !matches!(
                k.as_str(),
                "annotate"
                    | "rename"
                    | "choose"
                    | "propose"
                    | "set_type_decision"
                    | "reset_type_decision"
            )
        })
        .map(String::as_str)
}

#[derive(Debug, Default, Serialize)]
pub struct ExchangeReport {
    pub input: usize,
    pub accepted: usize,
    pub rejected: usize,
    pub unsupported: usize,
    pub appended: usize,
    pub reasons: Vec<String>,
}

impl Project {
    pub fn journal(&self, view: &Snapshot) -> Result<Journal> {
        let meta = SnapshotMeta {
            id: view.id.clone(),
            manifest: Manifest::decode_meta(&serde_json::to_vec(&view.manifest)?)?,
        };
        read(&self.0, &meta)
    }

    pub fn journal_meta(&self, view: &SnapshotMeta) -> Result<Journal> {
        read(&self.0, view)
    }

    fn update<T>(
        &mut self,
        id: &str,
        expected: i64,
        apply: impl FnOnce(&Connection, &SnapshotMeta, Journal) -> Result<T>,
    ) -> Result<T> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(version(&tx)? >= 2, "use upgrade to create a v5 copy first");
        ensure!(current(&tx)? == id, "stale snapshot. Reopen before editing");
        let view = snapshot_meta(&tx, id.to_owned())?;
        let log = read(&tx, &view)?;
        ensure!(
            expected == log.revision,
            "edit conflict at revision {}. Reopen before editing",
            log.revision
        );
        let result = apply(&tx, &view, log)?;
        tx.commit()?;
        Ok(result)
    }

    pub fn edit(&mut self, id: &str, expected: i64, va: Va, action: Action) -> Result<i64> {
        self.update(id, expected, |db, view, mut log| {
            let r = Record { va: va.0, action };
            log.push(view, r.clone())?;
            append(db, id, log.revision, &r)?;
            Ok(log.revision)
        })
    }

    // Replay only a matching prefix plus an optional suffix. A conflict never
    // overwrites a local decision or applies a subset of the incoming history.
    pub fn apply_exchange(
        &mut self,
        id: &str,
        expected: i64,
        data: &[u8],
    ) -> Result<ExchangeReport> {
        ensure!(data.len() <= MAX_EXCHANGE, "exchange too large");
        let file: Exchange = serde_json::from_slice(data)?;
        ensure!(
            matches!(
                file.schema.as_str(),
                FORMAT | TYPED_FORMAT | DECISION_FORMAT
            ),
            "unsupported exchange schema"
        );
        ensure!(id == file.snapshot, "exchange snapshot mismatch");
        ensure!(file.records.len() <= MAX_EDITS, "edit budget exceeded");
        self.update(id, expected, |db, view, local| {
            let mut report = ExchangeReport {
                input: file.records.len(),
                ..Default::default()
            };
            let mut incoming = Journal::default();
            for (i, value) in file.records.into_iter().enumerate() {
                let pos = i + 1;
                if let Some(key) = unsupported_key(&value) {
                    report.unsupported += 1;
                    report
                        .reasons
                        .push(format!("record {pos} unsupported field or action {key:?}"));
                    continue;
                }
                let result = serde_json::from_value::<Record>(value)
                    .map_err(anyhow::Error::from)
                    .and_then(|r| {
                        ensure!(
                            !r.action.is_type()
                                || matches!(file.schema.as_str(), TYPED_FORMAT | DECISION_FORMAT),
                            "typed record requires revium.edits/2 or revium.edits/3"
                        );
                        ensure!(
                            !r.action.is_type_decision() || file.schema == DECISION_FORMAT,
                            "type decision record requires revium.edits/3"
                        );
                        ensure!(
                            local.records.get(i).is_none_or(|old| old == &r),
                            "conflicting local decision"
                        );
                        incoming.push(view, r)
                    });
                if let Err(e) = result {
                    report.reasons.push(format!("record {pos} {e}"));
                }
            }
            if report.reasons.is_empty() {
                for (i, r) in incoming
                    .records
                    .iter()
                    .enumerate()
                    .skip(local.records.len())
                {
                    append(db, id, i as i64 + 1, r)?;
                    report.appended += 1;
                }
                report.accepted = report.input;
            } else {
                report.rejected = report.input - report.unsupported;
                report
                    .reasons
                    .push("Batch rejected. No changes applied.".into());
            }
            Ok(report)
        })
    }
}
