//! Entry-directed, bounded navigation. No scanning of unrelated bytes.
use super::*;
use iced_x86::{FlowControl, OpKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

mod budget;
pub use budget::{
    DEFAULT_MAX_LINES, DEFAULT_MAX_SEEN, ExpansionBudget, MAX_EXPANSION_LINES, MAX_EXPANSION_SEEN,
};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Kind {
    Call,
    Jump,
    Taken,
    Next,
    Data,
    Unknown,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Edge {
    pub from: u64,
    pub to: Option<u64>,
    pub kind: Kind,
}

/// The wire representation is still the insertion-ordered edge array.
/// Rebuild both indexes at the reader boundary. Never accept supplied indexes.
#[derive(Debug, Default, Serialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct Edges {
    list: Vec<Edge>,
    #[serde(skip)]
    by_from: BTreeMap<u64, Vec<usize>>,
    #[serde(skip)]
    by_to: BTreeMap<u64, Vec<usize>>,
}

impl Edges {
    fn extend(&mut self, edges: Vec<Edge>) {
        for e in edges {
            let id = self.list.len();
            self.by_from.entry(e.from).or_default().push(id);
            if let Some(va) = e.to {
                self.by_to.entry(va).or_default().push(id);
            }
            self.list.push(e);
        }
    }
    pub fn references(&self, va: u64, incoming: bool) -> impl Iterator<Item = &Edge> {
        let index = if incoming { &self.by_to } else { &self.by_from };
        index
            .get(&va)
            .into_iter()
            .flatten()
            .map(|&id| &self.list[id])
    }
}

impl<'de> Deserialize<'de> for Edges {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut result = Self::default();
        result.extend(Vec::deserialize(d)?);
        Ok(result)
    }
}

impl std::ops::Deref for Edges {
    type Target = [Edge];
    fn deref(&self) -> &[Edge] {
        &self.list
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Line {
    pub va: u64,
    pub file: u64,
    pub bytes: Vec<u8>,
    pub text: String,
    pub owners: BTreeSet<u64>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Block {
    pub start: u64,
    pub last: u64,
    pub owners: BTreeSet<u64>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Structure {
    pub root: u64,
    pub functions: BTreeMap<u64, Vec<String>>,
    pub lines: BTreeMap<u64, Line>,
    pub blocks: Vec<Block>,
    pub data: BTreeMap<u64, Line>,
    pub edges: Edges,
    pub gaps: BTreeMap<u64, String>,
    pub symbols: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_only: bool,
}

impl Structure {
    // Both directions share one relation, including incomplete references.
    pub fn incoming(&self, va: u64) -> impl Iterator<Item = &Edge> {
        self.edges.references(va, true)
    }
    pub fn outgoing(&self, va: u64) -> impl Iterator<Item = &Edge> {
        self.edges.references(va, false)
    }
    pub fn unresolved(&self, e: &Edge) -> bool {
        e.to.is_none_or(|va| match e.kind {
            Kind::Data => !self.data.contains_key(&va),
            _ => !self.lines.contains_key(&va),
        })
    }

    /// Build an interval-containment index over all blocks in this structure,
    /// using the true exclusive byte end of each block's final instruction.
    pub fn range_index(&self) -> crate::functions::RangeIndex {
        crate::functions::RangeIndex::from_structure(self)
    }
    fn split_blocks(&mut self) {
        let mut leaders: BTreeSet<_> = self.functions.keys().copied().collect();
        for edge in self.edges.iter() {
            if matches!(edge.kind, Kind::Taken | Kind::Jump) {
                leaders.extend(edge.to);
            }
        }
        let mut previous = None;
        for (&va, line) in &self.lines {
            let continues = previous.is_some_and(|last| {
                let mut flow = self.outgoing(last).filter(|e| e.kind != Kind::Data);
                flow.next()
                    .is_some_and(|e| e.kind == Kind::Next && e.to == Some(va))
                    && flow.next().is_none()
            });
            if continues
                && !leaders.contains(&va)
                && let Some(b) = self.blocks.last_mut()
                && b.owners == line.owners
            {
                b.last = va;
            } else {
                self.blocks.push(Block {
                    start: va,
                    last: va,
                    owners: line.owners.clone(),
                });
            }
            previous = Some(va);
        }
    }
}

impl Image<'_> {
    pub fn structure(&self, seed: Option<Va>) -> Result<Structure> {
        self.structure_with_budget(seed, ExpansionBudget::default(), &|| false)
    }

    /// Follow in-function branches and call continuations, never a call edge.
    /// Tail jumps remain branches. This does not infer a symbol extent.
    pub fn function_structure(&self, seed: Option<Va>) -> Result<Structure> {
        self.function_structure_with_budget(seed, ExpansionBudget::local_default(), &|| false)
    }

    /// Expand a selected region on demand within an explicit instruction and
    /// ownership budget, stopping cleanly if `cancelled()` returns true.
    pub fn structure_with_budget(
        &self,
        seed: Option<Va>,
        budget: ExpansionBudget,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Structure> {
        budget.validate()?;
        let root = seed
            .or_else(|| self.entry())
            .context("no entry, supply --start")?
            .0;
        let mut graph = self.walk_with_budget(root, budget, cancelled)?;
        if !budget.follow_calls {
            graph.local_only = graph.edges.iter().any(|e| e.kind == Kind::Call);
        }
        Ok(graph)
    }

    pub fn function_structure_with_budget(
        &self,
        seed: Option<Va>,
        budget: ExpansionBudget,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Structure> {
        let local_budget = ExpansionBudget {
            follow_calls: false,
            ..budget
        };
        self.structure_with_budget(seed, local_budget, cancelled)
    }

    // Check each supplied instruction against its actual virtual mapping and
    // decoder edges. Do not repeat an unbounded transitive walk in the client.
    pub(crate) fn verify_call_listing(&self, graph: &Structure) -> Result<()> {
        ensure!(
            graph.lines.len() <= MAX_EXPANSION_LINES,
            "oversized call listing"
        );
        let mut formatter = IntelFormatter::new();
        for (&va, line) in &graph.lines {
            let (actual, edges) = self.decode_line(va, &mut formatter)?;
            ensure!(
                actual.file == line.file
                    && actual.bytes == line.bytes
                    && actual.text == line.text
                    && graph.outgoing(va).eq(edges.iter()),
                "call listing mismatch at {va:#x}"
            );
        }
        ensure!(
            graph
                .edges
                .iter()
                .all(|e| graph.lines.contains_key(&e.from)),
            "edge outside call listing"
        );
        Ok(())
    }

    fn walk_with_budget(
        &self,
        root: u64,
        budget: ExpansionBudget,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Structure> {
        ensure!(!cancelled(), "analysis cancelled");
        self.executable_bytes(Va(root))?;
        let follow_calls = budget.follow_calls;
        let mut result = Structure {
            root,
            functions: BTreeMap::from([(root, vec![])]),
            lines: BTreeMap::new(),
            blocks: vec![],
            data: BTreeMap::new(),
            edges: Edges::default(),
            gaps: BTreeMap::new(),
            symbols: String::new(),
            local_only: !follow_calls,
        };
        let mut work = VecDeque::from([(root, root)]);
        let mut seen = BTreeSet::new();
        let mut formatter = IntelFormatter::new();
        let mut steps = 0usize;
        while let Some((owner, va)) = work.pop_front() {
            steps += 1;
            if steps.is_multiple_of(64) && cancelled() {
                bail!("analysis cancelled");
            }
            if !seen.insert((owner, va)) || result.gaps.contains_key(&va) {
                continue;
            }
            // Retry at most once, dropping the entire transitive walk. Do not
            // expose a prefix of a truncated callee as a complete function.
            if follow_calls
                && result.functions.len() > 1
                && (seen.len() > budget.max_seen
                    || (!result.lines.contains_key(&va)
                        && result.lines.len() + result.gaps.len() >= budget.max_lines))
            {
                let mut local = self.walk_with_budget(
                    root,
                    ExpansionBudget {
                        follow_calls: false,
                        ..budget
                    },
                    cancelled,
                )?;
                local
                    .symbols
                    .push_str(" · call expansion budget reached, local listing only");
                return Ok(local);
            }
            ensure!(seen.len() <= budget.max_seen, "ownership budget exceeded");
            if !result.lines.contains_key(&va) {
                ensure!(
                    result.lines.len() + result.gaps.len() < budget.max_lines,
                    "structure budget exceeded, select a narrower start"
                );
                match self.decode_line(va, &mut formatter) {
                    Ok((line, edges)) => {
                        result.lines.insert(va, line);
                        result.edges.extend(edges);
                    }
                    Err(error) => {
                        result.gaps.insert(va, error.to_string());
                        continue;
                    }
                }
            }
            result.lines.get_mut(&va).unwrap().owners.insert(owner);
            for edge in result.edges.references(va, false) {
                let Some(target) = edge.to else { continue };
                match edge.kind {
                    Kind::Call => {
                        result.functions.entry(target).or_default();
                        if follow_calls {
                            work.push_back((target, target));
                        }
                    }
                    Kind::Data => {
                        if let Some(line) = self.data_line(target) {
                            result.data.insert(target, line);
                        }
                    }
                    _ => work.push_back((owner, target)),
                }
            }
        }
        ensure!(!result.lines.is_empty(), "no valid instruction at start");
        // Names decorate candidates. Results stay navigable without a symbol table.
        if self.header.is_none() {
            result.symbols = match self.pe_exports_cancellable(cancelled) {
                Ok((names, _)) => {
                    let mut count = 0;
                    for (va, labels) in names {
                        if let Some(entry) = result.functions.get_mut(&va) {
                            *entry = labels;
                            count += 1;
                        }
                    }
                    format!("PE export names in graph  {count}")
                }
                Err(e) => {
                    if cancelled() {
                        return Err(e);
                    }
                    format!("PE exports unavailable: {e}")
                }
            };
            result.split_blocks();
            return Ok(result);
        }
        let mut sym_steps = 0usize;
        let names = self.visit_symbols(|sym, is_func| {
            sym_steps += 1;
            if sym_steps.is_multiple_of(128) && cancelled() {
                bail!("analysis cancelled");
            }
            if is_func
                && let Some(labels) = result.functions.get_mut(&sym.va.0)
                && labels.len() < 4
            {
                // A public definition can appear in both symtab and dynsym.
                let name = crate::functions::escape_name(sym.name);
                if !labels.contains(&name) {
                    labels.push(name);
                }
            }
            Ok(())
        });
        result.symbols = match names {
            Ok(()) => "ELF definitions".into(),
            Err(e) => {
                if cancelled() {
                    return Err(e);
                }
                for labels in result.functions.values_mut() {
                    labels.clear()
                }
                e.to_string()
            }
        };
        result.split_blocks();
        Ok(result)
    }

    fn data_line(&self, va: u64) -> Option<Line> {
        let Resolution::Unique(Backing::File(file)) = self.backing(Va(va)) else {
            return None;
        };
        let mut bytes = Vec::new();
        for i in 0..16 {
            let Some(at) = va.checked_add(i) else { break };
            if self.backing(Va(at)) != Resolution::Unique(Backing::File(FileOffset(file.0 + i))) {
                break;
            }
            let Some(byte) = self.bytes.byte_at(file.0 + i) else {
                break;
            };
            bytes.push(byte);
        }
        let ascii: Vec<_> = bytes
            .iter()
            .copied()
            .take_while(|b| (32..=126).contains(b))
            .collect();
        let text = if ascii.len() >= 4 {
            bytes.truncate(ascii.len());
            format!("{:?}", String::from_utf8_lossy(&ascii))
        } else if let Some(word) = bytes.first_chunk::<4>() {
            let value = u32::from_le_bytes(*word);
            bytes.truncate(4);
            format!("u32 LE  {value}  (unit unknown)")
        } else {
            "raw bytes".into()
        };
        Some(Line {
            va,
            file: file.0,
            bytes,
            text,
            owners: BTreeSet::new(),
        })
    }

    fn decode_line(&self, va: u64, formatter: &mut IntelFormatter) -> Result<(Line, Vec<Edge>)> {
        let (file, source) = self.executable_bytes(Va(va))?;
        let ins = Decoder::with_ip(64, source, va, DecoderOptions::NONE).decode();
        ensure!(!ins.is_invalid(), "invalid or truncated instruction");
        let mut text = String::new();
        formatter.format(&ins, &mut text);
        let mut edges = vec![];
        let mut add = |kind, to| edges.push(Edge { from: va, to, kind });
        if ins.is_ip_rel_memory_operand() {
            add(Kind::Data, Some(ins.ip_rel_memory_address()))
        }
        let direct =
            matches!(ins.op0_kind(), OpKind::NearBranch64).then(|| ins.near_branch_target());
        let next = Some(ins.next_ip());
        match ins.flow_control() {
            FlowControl::Next => add(Kind::Next, next),
            FlowControl::ConditionalBranch => {
                add(Kind::Taken, direct);
                add(Kind::Next, next)
            }
            FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
                add(Kind::Jump, direct)
            }
            FlowControl::Call | FlowControl::IndirectCall => {
                add(Kind::Call, direct);
                add(Kind::Next, next)
            }
            FlowControl::Return => (),
            _ => add(Kind::Unknown, None),
        }
        Ok((
            Line {
                va,
                file: file.0,
                bytes: source[..ins.len()].to_vec(),
                text,
                owners: BTreeSet::new(),
            },
            edges,
        ))
    }
}
