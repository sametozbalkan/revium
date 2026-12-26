//! Entry-directed, bounded navigation. No scanning of unrelated bytes.
use super::*;
use crate::functions::{
    BoundaryIndex, Returnability, ReturnabilityProver, SharedRetContext, is_ambiguous_stop,
    is_hardware_trap,
};
use iced_x86::{Code, FlowControl, OpKind, Register};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

mod budget;
pub use budget::{
    DEFAULT_MAX_LINES, DEFAULT_MAX_SEEN, ExpansionBudget, MAX_EXPANSION_LINES, MAX_EXPANSION_SEEN,
};
pub mod jump_table;
pub use jump_table::JumpTable;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Kind {
    Call,
    Jump,
    Taken,
    Next,
    Data,
    Trap,
    Unknown,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryKind {
    NoReturnImport,
    NoReturnProvenBody,
    TailCallImport,
    TailCallSibling,
    ColdFragment,
    Trap,
    AmbiguousExit,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BoundaryNote {
    pub kind: BoundaryKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<u64>,
    pub provenance: String,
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
    fn replace_outgoing_jumps_with_unknown(&mut self, from: u64) {
        let mut kept = Vec::with_capacity(self.list.len());
        let mut replaced = false;
        for e in self.list.drain(..) {
            if e.from == from && e.kind == Kind::Jump {
                if !replaced {
                    kept.push(Edge {
                        from,
                        to: None,
                        kind: Kind::Jump,
                    });
                    replaced = true;
                }
            } else {
                kept.push(e);
            }
        }
        self.by_from.clear();
        self.by_to.clear();
        self.extend(kept);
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
    #[serde(default)]
    pub boundaries: BTreeMap<u64, BoundaryNote>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jump_tables: Vec<JumpTable>,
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
        if e.kind == Kind::Trap {
            return false;
        }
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
    fn compute_blocks(&self) -> Vec<Block> {
        let mut leaders: BTreeSet<_> = self.functions.keys().copied().collect();
        for edge in self.edges.iter() {
            if matches!(edge.kind, Kind::Taken | Kind::Jump) {
                leaders.extend(edge.to);
            }
        }
        let mut blocks: Vec<Block> = Vec::new();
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
                && let Some(b) = blocks.last_mut()
                && b.owners == line.owners
            {
                b.last = va;
            } else {
                blocks.push(Block {
                    start: va,
                    last: va,
                    owners: line.owners.clone(),
                });
            }
            previous = Some(va);
        }
        blocks
    }
    fn split_blocks(&mut self) {
        self.blocks = self.compute_blocks();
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
        let mut no_ret = None;
        self.structure_with_shared_state(seed, budget, None, &mut no_ret, cancelled)
    }

    pub(crate) fn structure_with_shared_state(
        &self,
        seed: Option<Va>,
        budget: ExpansionBudget,
        boundaries: Option<&BoundaryIndex>,
        ret_cache: &mut Option<&mut SharedRetContext<'_>>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Structure> {
        budget.validate()?;
        let root = seed
            .or_else(|| self.entry())
            .context("no entry, supply --start")?
            .0;
        let mut graph = self.walk_with_budget(root, budget, boundaries, ret_cache, cancelled)?;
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
        let mut no_ret = None;
        self.function_structure_with_shared_state(seed, budget, None, &mut no_ret, cancelled)
    }

    pub(crate) fn function_structure_with_shared_state(
        &self,
        seed: Option<Va>,
        budget: ExpansionBudget,
        boundaries: Option<&BoundaryIndex>,
        ret_cache: &mut Option<&mut SharedRetContext<'_>>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Structure> {
        let local_budget = ExpansionBudget {
            follow_calls: false,
            ..budget
        };
        self.structure_with_shared_state(seed, local_budget, boundaries, ret_cache, cancelled)
    }

    // Check each supplied instruction against its actual virtual mapping,
    // decoder edges, and deterministic boundary classifications.
    #[cfg(test)]
    pub(crate) fn verify_call_listing(&self, graph: &Structure) -> Result<()> {
        let boundaries = BoundaryIndex::from_image(self);
        self.verify_call_listing_with_boundaries(graph, &boundaries)
    }

    pub(crate) fn verify_call_listing_with_boundaries(
        &self,
        graph: &Structure,
        boundaries: &BoundaryIndex,
    ) -> Result<()> {
        ensure!(
            graph.lines.len() <= MAX_EXPANSION_LINES,
            "oversized call listing"
        );
        if graph.local_only {
            ensure!(
                graph.edges.iter().any(|e| e.kind == Kind::Call)
                    || graph
                        .symbols
                        .contains("call expansion budget reached, local listing only"),
                "invalid local_only flag on graph without calls or budget fallback"
            );
        }
        let mut prover = ReturnabilityProver::new(self, boundaries);
        let mut formatter = IntelFormatter::new();
        if !graph.jump_tables.is_empty() {
            struct BackingSource<'a>(BackingRef<'a>);
            impl revium_core::ByteSource for BackingSource<'_> {
                fn len(&self) -> u64 {
                    self.0.len()
                }
                fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
                    if buf.is_empty() {
                        return Ok(0);
                    }
                    let total = self.0.len();
                    if offset >= total {
                        return Ok(0);
                    }
                    let take = (total - offset).min(buf.len() as u64) as usize;
                    let slice = self.0.get_slice(offset, take).ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "jump table bytes outside loaded window",
                        )
                    })?;
                    buf[..take].copy_from_slice(slice);
                    Ok(take)
                }
            }
            jump_table::verify_structure_jump_tables_with_boundaries(
                self,
                graph,
                &BackingSource(self.bytes),
                boundaries,
            )?;
        }
        let jt_by_branch: BTreeMap<u64, &JumpTable> = graph
            .jump_tables
            .iter()
            .map(|jt| (jt.branch_va, jt))
            .collect();
        ensure!(
            graph.functions.contains_key(&graph.root),
            "missing root function entry"
        );
        ensure!(graph.lines.contains_key(&graph.root), "missing entry");
        for block in &graph.blocks {
            ensure!(
                block.start <= block.last
                    && graph.lines.contains_key(&block.start)
                    && graph.lines.contains_key(&block.last),
                "invalid block interval"
            );
            for (&addr, line) in graph.lines.range(block.start..=block.last) {
                ensure!(
                    line.owners == block.owners,
                    "block owner mismatch at {addr:#x} in block {:#x}",
                    block.start
                );
            }
        }
        let mut suppress_flags: BTreeMap<(u64, u64), (bool, bool)> = BTreeMap::new();
        for (&va, line) in &graph.lines {
            ensure!(!line.owners.is_empty(), "unowned line at {va:#x}");
            for &owner in &line.owners {
                ensure!(
                    graph.functions.contains_key(&owner),
                    "unknown line owner {owner:#x} at {va:#x}"
                );
            }
            let mut matched = false;
            for &owner in &line.owners {
                let mut no_ret = None;
                let mut decoded = self.decode_line_classified_with_lines(
                    va,
                    owner,
                    boundaries,
                    &mut prover,
                    &mut no_ret,
                    &|| false,
                    &mut formatter,
                    Some(&graph.lines),
                )?;
                if let Some(ref jt) = decoded.jump_table
                    && jump_table::has_side_entry_for_branch(
                        graph,
                        jt.branch_va,
                        self.format() == "PE32+",
                        jump_table::pe_image_base(self),
                    )
                {
                    decoded.jump_table = None;
                    decoded.edges.retain(|e| e.kind != Kind::Jump);
                    decoded.edges.push(Edge {
                        from: va,
                        to: None,
                        kind: Kind::Jump,
                    });
                    decoded.boundary = Some(BoundaryNote {
                        kind: BoundaryKind::AmbiguousExit,
                        target: None,
                        provenance: "unresolved_indirect_jump".into(),
                    });
                }
                if let Some(&expected_jt) = jt_by_branch.get(&va) {
                    if decoded.jump_table.as_ref() != Some(expected_jt) {
                        continue;
                    }
                } else if decoded.jump_table.is_some() {
                    continue;
                }
                if decoded.line.file == line.file
                    && decoded.line.bytes == line.bytes
                    && decoded.line.text == line.text
                    && graph.outgoing(va).eq(decoded.edges.iter())
                    && graph.boundaries.get(&va) == decoded.boundary.as_ref()
                {
                    suppress_flags.insert(
                        (owner, va),
                        (decoded.suppress_next_walk, decoded.suppress_jump_walk),
                    );
                    matched = true;
                    break;
                }
            }
            ensure!(matched, "call listing mismatch at {va:#x}");
        }
        ensure!(
            graph
                .edges
                .iter()
                .all(|e| graph.lines.contains_key(&e.from)),
            "edge outside call listing"
        );
        ensure!(
            graph
                .boundaries
                .keys()
                .all(|va| graph.lines.contains_key(va)),
            "boundary note outside call listing"
        );
        // Recompute exact CFG owner reachability, function table, and decode gaps
        // over verified edges to reject forged or stripped ownership/metadata.
        let mut work = VecDeque::from([(graph.root, graph.root)]);
        let mut seen: BTreeSet<(u64, u64)> = BTreeSet::new();
        let mut expected_owners: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
        let mut expected_functions: BTreeSet<u64> = BTreeSet::from([graph.root]);
        let mut expected_gaps: BTreeMap<u64, String> = BTreeMap::new();
        while let Some((owner, va)) = work.pop_front() {
            if !seen.insert((owner, va)) {
                continue;
            }
            if !graph.lines.contains_key(&va) {
                if let std::collections::btree_map::Entry::Vacant(e) = expected_gaps.entry(va) {
                    let mut no_ret = None;
                    let Err(err) = self.decode_line_classified_with_lines(
                        va,
                        owner,
                        boundaries,
                        &mut prover,
                        &mut no_ret,
                        &|| false,
                        &mut formatter,
                        Some(&graph.lines),
                    ) else {
                        bail!("forged or missing reachable instruction at {va:#x}");
                    };
                    e.insert(err.to_string());
                }
                continue;
            }
            let (suppress_next, suppress_jump) = match suppress_flags.get(&(owner, va)) {
                Some(&flags) => flags,
                None => {
                    let mut no_ret = None;
                    let decoded = self.decode_line_classified_with_lines(
                        va,
                        owner,
                        boundaries,
                        &mut prover,
                        &mut no_ret,
                        &|| false,
                        &mut formatter,
                        Some(&graph.lines),
                    )?;
                    let flags = (decoded.suppress_next_walk, decoded.suppress_jump_walk);
                    suppress_flags.insert((owner, va), flags);
                    flags
                }
            };
            expected_owners.entry(va).or_default().insert(owner);
            for edge in graph.outgoing(va) {
                let Some(target) = edge.to else { continue };
                match edge.kind {
                    Kind::Call => {
                        expected_functions.insert(target);
                        if !graph.local_only {
                            work.push_back((target, target));
                        }
                    }
                    Kind::Jump if suppress_jump => {
                        expected_functions.insert(target);
                    }
                    Kind::Next if suppress_next => {}
                    Kind::Data => {}
                    _ => work.push_back((owner, target)),
                }
            }
        }
        for (&va, line) in &graph.lines {
            ensure!(
                expected_owners.get(&va) == Some(&line.owners),
                "forged or inconsistent line owners at {va:#x}"
            );
        }
        ensure!(
            graph
                .functions
                .keys()
                .copied()
                .eq(expected_functions.iter().copied()),
            "forged or inconsistent function table"
        );
        ensure!(
            graph.gaps == expected_gaps,
            "forged or inconsistent decode gaps"
        );
        ensure!(
            graph.blocks == graph.compute_blocks(),
            "forged or non-canonical block partition"
        );
        Ok(())
    }

    fn walk_with_budget(
        &self,
        root: u64,
        budget: ExpansionBudget,
        shared_boundaries: Option<&BoundaryIndex>,
        ret_cache: &mut Option<&mut SharedRetContext<'_>>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Structure> {
        ensure!(!cancelled(), "analysis cancelled");
        self.executable_bytes(Va(root))?;
        let follow_calls = budget.follow_calls;
        let owned_boundaries;
        let boundaries = match shared_boundaries {
            Some(b) => b,
            None => {
                owned_boundaries = BoundaryIndex::from_image(self);
                &owned_boundaries
            }
        };
        let mut prover = ReturnabilityProver::new(self, boundaries);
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
            boundaries: BTreeMap::new(),
            jump_tables: Vec::new(),
        };
        let mut work = VecDeque::from([(root, root)]);
        let mut seen = BTreeSet::new();
        let mut formatter = IntelFormatter::new();
        let mut steps = 0usize;
        let mut suppressed_next: BTreeSet<(u64, u64)> = BTreeSet::new();
        let mut suppressed_jump: BTreeSet<(u64, u64)> = BTreeSet::new();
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
                    Some(boundaries),
                    ret_cache,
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
                match self.decode_line_classified_with_lines(
                    va,
                    owner,
                    boundaries,
                    &mut prover,
                    ret_cache,
                    cancelled,
                    &mut formatter,
                    Some(&result.lines),
                ) {
                    Ok(decoded) => {
                        result.lines.insert(va, decoded.line);
                        result.edges.extend(decoded.edges);
                        if let Some(note) = decoded.boundary {
                            result.boundaries.insert(va, note);
                        }
                        if let Some(jt) = decoded.jump_table
                            && !result
                                .jump_tables
                                .iter()
                                .any(|existing| existing.branch_va == jt.branch_va)
                        {
                            if let Some(line) = self.data_line(jt.table_va) {
                                result.data.entry(jt.table_va).or_insert(line);
                            }
                            result.jump_tables.push(jt);
                        }
                        if decoded.suppress_next_walk {
                            suppressed_next.insert((owner, va));
                        }
                        if decoded.suppress_jump_walk {
                            suppressed_jump.insert((owner, va));
                        }
                    }
                    Err(error) => {
                        if cancelled() {
                            return Err(error);
                        }
                        result.gaps.insert(va, error.to_string());
                        continue;
                    }
                }
            } else {
                if cancelled() {
                    bail!("analysis cancelled");
                }
                if let Ok(decoded) = self.decode_line_classified(
                    va,
                    owner,
                    boundaries,
                    &mut prover,
                    ret_cache,
                    cancelled,
                    &mut formatter,
                ) {
                    if decoded.suppress_next_walk {
                        suppressed_next.insert((owner, va));
                    }
                    if decoded.suppress_jump_walk {
                        suppressed_jump.insert((owner, va));
                    }
                } else if cancelled() {
                    bail!("analysis cancelled");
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
                    Kind::Jump if suppressed_jump.contains(&(owner, va)) => {
                        result.functions.entry(target).or_default();
                    }
                    Kind::Next if suppressed_next.contains(&(owner, va)) => {}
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
        // Post-walk check: revert any jump table if a later-discovered CFG edge
        // creates a side-entry bypassing the dominating unsigned bound check.
        if !result.jump_tables.is_empty() {
            let is_pe = self.format() == "PE32+";
            let pe_base = jump_table::pe_image_base(self);
            let mut reverted = Vec::new();
            for jt in &result.jump_tables {
                if jump_table::has_side_entry_for_branch(&result, jt.branch_va, is_pe, pe_base) {
                    reverted.push(jt.branch_va);
                }
            }
            if !reverted.is_empty() {
                let reverted_set: BTreeSet<u64> = reverted.iter().copied().collect();
                result
                    .jump_tables
                    .retain(|jt| !reverted_set.contains(&jt.branch_va));
                for branch_va in reverted {
                    result.edges.replace_outgoing_jumps_with_unknown(branch_va);
                    result.boundaries.insert(
                        branch_va,
                        BoundaryNote {
                            kind: BoundaryKind::AmbiguousExit,
                            target: None,
                            provenance: "unresolved_indirect_jump".into(),
                        },
                    );
                }
                // Prune lines, edges, boundaries, gaps, data, and functions that
                // became unreachable after reverting the jump table(s), and
                // recompute exact line owners before splitting blocks.
                let mut r_work = VecDeque::from([(root, root)]);
                let mut r_seen: BTreeSet<(u64, u64)> = BTreeSet::new();
                let mut r_owners: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
                let mut r_funcs: BTreeSet<u64> = BTreeSet::from([root]);
                let mut r_gaps: BTreeSet<u64> = BTreeSet::new();
                let mut r_data: BTreeSet<u64> = BTreeSet::new();
                while let Some((owner, va)) = r_work.pop_front() {
                    if !r_seen.insert((owner, va)) {
                        continue;
                    }
                    if result.gaps.contains_key(&va) {
                        r_gaps.insert(va);
                        continue;
                    }
                    if !result.lines.contains_key(&va) {
                        continue;
                    }
                    r_owners.entry(va).or_default().insert(owner);
                    for edge in result.edges.references(va, false) {
                        let Some(target) = edge.to else { continue };
                        match edge.kind {
                            Kind::Call => {
                                r_funcs.insert(target);
                                if follow_calls {
                                    r_work.push_back((target, target));
                                }
                            }
                            Kind::Jump if suppressed_jump.contains(&(owner, va)) => {
                                r_funcs.insert(target);
                            }
                            Kind::Next if suppressed_next.contains(&(owner, va)) => {}
                            Kind::Data => {
                                r_data.insert(target);
                            }
                            _ => r_work.push_back((owner, target)),
                        }
                    }
                }
                result.lines.retain(|va, line| {
                    if let Some(owners) = r_owners.get(va) {
                        line.owners = owners.clone();
                        true
                    } else {
                        false
                    }
                });
                let kept_edges: Vec<Edge> = result
                    .edges
                    .list
                    .drain(..)
                    .filter(|e| result.lines.contains_key(&e.from))
                    .collect();
                result.edges.by_from.clear();
                result.edges.by_to.clear();
                result.edges.extend(kept_edges);
                result
                    .boundaries
                    .retain(|va, _| result.lines.contains_key(va));
                result
                    .jump_tables
                    .retain(|jt| result.lines.contains_key(&jt.branch_va));
                for jt in &result.jump_tables {
                    r_data.insert(jt.table_va);
                }
                result.gaps.retain(|va, _| r_gaps.contains(va));
                result.data.retain(|va, _| r_data.contains(va));
                result.functions.retain(|va, _| r_funcs.contains(va));
            }
        }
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

    #[allow(clippy::too_many_arguments)]
    fn decode_line_classified(
        &self,
        va: u64,
        owner: u64,
        boundaries: &BoundaryIndex,
        prover: &mut ReturnabilityProver<'_>,
        ret_cache: &mut Option<&mut SharedRetContext<'_>>,
        cancelled: &dyn Fn() -> bool,
        formatter: &mut IntelFormatter,
    ) -> Result<DecodedLine> {
        self.decode_line_classified_with_lines(
            va, owner, boundaries, prover, ret_cache, cancelled, formatter, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_line_classified_with_lines(
        &self,
        va: u64,
        owner: u64,
        boundaries: &BoundaryIndex,
        prover: &mut ReturnabilityProver<'_>,
        ret_cache: &mut Option<&mut SharedRetContext<'_>>,
        cancelled: &dyn Fn() -> bool,
        formatter: &mut IntelFormatter,
        existing_lines: Option<&BTreeMap<u64, Line>>,
    ) -> Result<DecodedLine> {
        let (file, source) = self.executable_bytes(Va(va))?;
        let ins = Decoder::with_ip(64, source, va, DecoderOptions::NONE).decode();
        ensure!(!ins.is_invalid(), "invalid or truncated instruction");
        let pe = boundaries.is_pe();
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
        let mut boundary: Option<BoundaryNote> = None;
        let mut jump_table: Option<JumpTable> = None;
        let mut suppress_next_walk = false;
        let mut suppress_jump_walk = false;

        if is_hardware_trap(&ins, pe) {
            add(Kind::Trap, None);
            let prov = if ins.code() == Code::Ud2 {
                "hardware_trap:ud2"
            } else {
                "win64_fastfail:int29"
            };
            boundary = Some(BoundaryNote {
                kind: BoundaryKind::Trap,
                target: None,
                provenance: prov.into(),
            });
        } else if let Some(ambig_prov) = is_ambiguous_stop(&ins) {
            add(Kind::Unknown, None);
            boundary = Some(BoundaryNote {
                kind: BoundaryKind::AmbiguousExit,
                target: None,
                provenance: ambig_prov.into(),
            });
        } else {
            match ins.flow_control() {
                FlowControl::Next => add(Kind::Next, next),
                FlowControl::ConditionalBranch => {
                    add(Kind::Taken, direct);
                    add(Kind::Next, next);
                    if let Some(dst) = direct
                        && let Some(cold_prov) =
                            boundaries.classify_cold_fragment(self, owner, dst, true)
                    {
                        boundary = Some(BoundaryNote {
                            kind: BoundaryKind::ColdFragment,
                            target: Some(dst),
                            provenance: cold_prov,
                        });
                    }
                }
                FlowControl::UnconditionalBranch => {
                    add(Kind::Jump, direct);
                    if let Some(dst) = direct {
                        if let Some(name) = boundaries.plt_import_name(dst) {
                            suppress_jump_walk = true;
                            let kind = if BoundaryIndex::is_standard_abi_noreturn_import(name, pe) {
                                BoundaryKind::NoReturnImport
                            } else {
                                BoundaryKind::TailCallImport
                            };
                            boundary = Some(BoundaryNote {
                                kind,
                                target: Some(dst),
                                provenance: format!("verified_import:{name}"),
                            });
                        } else if let Some((slot, name)) = boundaries.got_stub_import(self, dst) {
                            suppress_jump_walk = true;
                            let lib = boundaries.slot_import_library(slot);
                            let kind = if BoundaryIndex::is_standard_abi_noreturn_import_with_lib(
                                &name, lib, pe,
                            ) {
                                BoundaryKind::NoReturnImport
                            } else {
                                BoundaryKind::TailCallImport
                            };
                            boundary = Some(BoundaryNote {
                                kind,
                                target: Some(dst),
                                provenance: format!("verified_import_stub:{name}"),
                            });
                        } else if let Some(cold_prov) =
                            boundaries.classify_cold_fragment(self, owner, dst, false)
                        {
                            boundary = Some(BoundaryNote {
                                kind: BoundaryKind::ColdFragment,
                                target: Some(dst),
                                provenance: cold_prov,
                            });
                        } else if let Some(sib_prov) =
                            boundaries.is_verified_sibling_entry(owner, dst)
                        {
                            suppress_jump_walk = true;
                            let (ret, _) = prover
                                .prove_direct_target_cached(dst, ret_cache, cancelled)
                                .ok_or_else(|| anyhow::anyhow!("analysis cancelled"))?;
                            boundary = Some(if ret == Returnability::ProvenBodyNoReturn {
                                BoundaryNote {
                                    kind: BoundaryKind::NoReturnProvenBody,
                                    target: Some(dst),
                                    provenance: "proven_body_noreturn".into(),
                                }
                            } else {
                                BoundaryNote {
                                    kind: BoundaryKind::TailCallSibling,
                                    target: Some(dst),
                                    provenance: sib_prov.into(),
                                }
                            });
                        }
                    }
                }
                FlowControl::IndirectBranch => {
                    if ins.code() == Code::Jmp_rm64
                        && ins.memory_base() == Register::RIP
                        && ins.memory_index() == Register::None
                        && let Some((name, ret)) =
                            prover.prove_import_slot(ins.ip_rel_memory_address())
                    {
                        add(Kind::Jump, None);
                        let slot = ins.ip_rel_memory_address();
                        let kind = if ret == Returnability::ImportedKnownAbiNoReturn {
                            BoundaryKind::NoReturnImport
                        } else {
                            BoundaryKind::TailCallImport
                        };
                        boundary = Some(BoundaryNote {
                            kind,
                            target: Some(slot),
                            provenance: format!("verified_import_slot:{name}"),
                        });
                    } else if let Some(lines) = existing_lines
                        && let Some(jt) = {
                            let mut lookup = BTreeMap::new();
                            for (&lva, lline) in lines.range(..va).rev().take(20) {
                                lookup.insert(lva, lline);
                            }
                            let mut with_cur: BTreeMap<u64, Line> = lookup
                                .into_iter()
                                .map(|(lva, lline)| {
                                    (
                                        lva,
                                        Line {
                                            va: lline.va,
                                            file: lline.file,
                                            bytes: lline.bytes.clone(),
                                            text: String::new(),
                                            owners: BTreeSet::new(),
                                        },
                                    )
                                })
                                .collect();
                            with_cur.insert(
                                va,
                                Line {
                                    va,
                                    file: file.0,
                                    bytes: source[..ins.len()].to_vec(),
                                    text: String::new(),
                                    owners: BTreeSet::new(),
                                },
                            );
                            jump_table::recover_jump_table_ctx(
                                self,
                                va,
                                &with_cur,
                                Some(owner),
                                Some(boundaries),
                            )
                        }
                    {
                        let mut seen_targets = BTreeSet::new();
                        for &target in &jt.targets {
                            if seen_targets.insert(target) {
                                add(Kind::Jump, Some(target));
                            }
                        }
                        jump_table = Some(jt);
                    } else {
                        add(Kind::Jump, None);
                        boundary = Some(BoundaryNote {
                            kind: BoundaryKind::AmbiguousExit,
                            target: None,
                            provenance: "unresolved_indirect_jump".into(),
                        });
                    }
                }
                FlowControl::Call => {
                    add(Kind::Call, direct);
                    let (ret, imp_name) = if let Some(dst) = direct {
                        prover
                            .prove_direct_target_cached(dst, ret_cache, cancelled)
                            .ok_or_else(|| anyhow::anyhow!("analysis cancelled"))?
                    } else {
                        (Returnability::Unknown, None)
                    };
                    match ret {
                        Returnability::ImportedKnownAbiNoReturn => {
                            let label = imp_name.unwrap_or_else(|| "import".into());
                            boundary = Some(BoundaryNote {
                                kind: BoundaryKind::NoReturnImport,
                                target: direct,
                                provenance: format!("verified_import:{label}"),
                            });
                        }
                        Returnability::ProvenBodyNoReturn => {
                            boundary = Some(BoundaryNote {
                                kind: BoundaryKind::NoReturnProvenBody,
                                target: direct,
                                provenance: "proven_body_noreturn".into(),
                            });
                        }
                        Returnability::ProvenReturns | Returnability::Unknown => {
                            add(Kind::Next, next);
                            if ret == Returnability::Unknown
                                && let Some((o_lo, o_hi)) = boundaries.enclosing_unwind(owner)
                                && (o_lo..o_hi).contains(&va)
                                && next.is_some_and(|n| !(o_lo..o_hi).contains(&n))
                            {
                                suppress_next_walk = true;
                                boundary = Some(BoundaryNote {
                                    kind: BoundaryKind::AmbiguousExit,
                                    target: next,
                                    provenance: "uncertain_call_crosses_unwind_boundary".into(),
                                });
                            }
                        }
                    }
                }
                FlowControl::IndirectCall => {
                    add(Kind::Call, None);
                    let slot_info = if ins.code() == Code::Call_rm64
                        && ins.memory_base() == Register::RIP
                        && ins.memory_index() == Register::None
                    {
                        let slot = ins.ip_rel_memory_address();
                        prover
                            .prove_import_slot(slot)
                            .map(|(name, ret)| (slot, name, ret))
                    } else {
                        None
                    };
                    if let Some((slot, name, Returnability::ImportedKnownAbiNoReturn)) = slot_info {
                        boundary = Some(BoundaryNote {
                            kind: BoundaryKind::NoReturnImport,
                            target: Some(slot),
                            provenance: format!("verified_import_slot:{name}"),
                        });
                    } else {
                        add(Kind::Next, next);
                        if let Some((o_lo, o_hi)) = boundaries.enclosing_unwind(owner)
                            && (o_lo..o_hi).contains(&va)
                            && next.is_some_and(|n| !(o_lo..o_hi).contains(&n))
                        {
                            suppress_next_walk = true;
                            boundary = Some(BoundaryNote {
                                kind: BoundaryKind::AmbiguousExit,
                                target: next,
                                provenance: "uncertain_call_crosses_unwind_boundary".into(),
                            });
                        } else if slot_info.is_none() {
                            boundary = Some(BoundaryNote {
                                kind: BoundaryKind::AmbiguousExit,
                                target: None,
                                provenance: "unresolved_indirect_call".into(),
                            });
                        }
                    }
                }
                FlowControl::Return => (),
                _ => add(Kind::Unknown, None),
            }
        }

        Ok(DecodedLine {
            line: Line {
                va,
                file: file.0,
                bytes: source[..ins.len()].to_vec(),
                text,
                owners: BTreeSet::new(),
            },
            edges,
            boundary,
            jump_table,
            suppress_next_walk,
            suppress_jump_walk,
        })
    }
}

struct DecodedLine {
    line: Line,
    edges: Vec<Edge>,
    boundary: Option<BoundaryNote>,
    jump_table: Option<JumpTable>,
    suppress_next_walk: bool,
    suppress_jump_walk: bool,
}
