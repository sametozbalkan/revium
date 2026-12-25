//! Must-agree register identity for Memory. This pass never supplies SSA values.
use super::*;
use crate::structure::Kind;
use iced_x86::{FlowControl, InstructionInfoFactory, Mnemonic, OpKind};
use std::collections::{BTreeSet, VecDeque};

/// The instruction's local status is independent of the evidence for its base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BaseFlow {
    pub status: String,
    pub origin: Option<String>,
    pub copies: Vec<u64>,
    pub stop: Option<String>,
    pub stop_site: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Barrier(u64, &'static str);

#[derive(Clone, PartialEq, Eq)]
struct Origin {
    reg: usize,
    copies: BTreeSet<u64>,
}
type Fact = Result<Origin, Barrier>;

impl Origin {
    fn extend(mut self, sites: impl IntoIterator<Item = u64>, at: u64) -> Fact {
        self.copies.extend(sites);
        if self.copies.len() > 32 {
            return Err(Barrier(at, "Copy evidence limit"));
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Range {
    reg: usize,
    offset: i64,
    size: i64,
}

impl Range {
    fn simple(ins: &Instruction, reg: usize) -> Option<Self> {
        let size = ins.memory_size().size() as i64;
        (ins.memory_index() == Register::None && matches!(size, 1 | 2 | 4 | 8)).then(|| Self {
            reg,
            offset: ins.memory_displacement64() as i32 as i64,
            size,
        })
    }
    fn disjoint(self, other: Self) -> bool {
        self.reg == other.reg
            && (self.offset + self.size <= other.offset || other.offset + other.size <= self.offset)
    }
}

#[derive(Clone, PartialEq, Eq)]
struct State {
    regs: [Fact; 16],
    // Record possible stores on either path. A different register does not
    // imply a different object. An unknown range is a barrier to every use.
    stores: Vec<(u64, Option<Range>)>,
    // Track unescaped local stack-frame depth allocated via `sub rsp, imm`.
    // Writes strictly within `[rsp + 0, rsp + depth)` cannot alias incoming
    // caller object pointers while `stack_escaped == false`.
    stack_frame_depth: Option<i64>,
    stack_escaped: bool,
}

fn gpr(reg: Register) -> usize {
    reg.full_register().number()
}

fn op1_immediate_i64(ins: &Instruction) -> Option<i64> {
    match ins.op1_kind() {
        OpKind::Immediate8 => Some(i64::from(ins.immediate8())),
        OpKind::Immediate8to16 => Some(i64::from(ins.immediate8to16())),
        OpKind::Immediate8to32 => Some(i64::from(ins.immediate8to32())),
        OpKind::Immediate8to64 => Some(ins.immediate8to64()),
        OpKind::Immediate16 => Some(i64::from(ins.immediate16())),
        OpKind::Immediate32 => Some(i64::from(ins.immediate32())),
        OpKind::Immediate32to64 => Some(ins.immediate32to64()),
        OpKind::Immediate64 => Some(ins.immediate64() as i64),
        _ => None,
    }
}

fn is_frame_rsp_use(ins: &Instruction) -> bool {
    let plain = !ins.has_segment_prefix() && !ins.has_lock_prefix() && !ins.has_rep_prefix();
    if !plain {
        return false;
    }
    match ins.mnemonic() {
        Mnemonic::Sub | Mnemonic::Add => {
            ins.op0_register() == Register::RSP && op1_immediate_i64(ins).is_some()
        }
        Mnemonic::Push | Mnemonic::Pop => {
            ins.op0_kind() == OpKind::Register
                && ins.op0_register().full_register() != Register::RSP
        }
        Mnemonic::Ret | Mnemonic::Call => true,
        Mnemonic::Mov => {
            ins.memory_base() == Register::RSP
                && ins.memory_index() == Register::None
                && ins.op0_register().full_register() != Register::RSP
                && ins.op1_register().full_register() != Register::RSP
        }
        _ => false,
    }
}

impl State {
    fn entry() -> Self {
        Self {
            regs: std::array::from_fn(|reg| {
                Ok(Origin {
                    reg,
                    copies: BTreeSet::new(),
                })
            }),
            stores: vec![],
            stack_frame_depth: Some(0),
            stack_escaped: false,
        }
    }

    fn block(&mut self, why: Barrier) {
        for fact in &mut self.regs {
            if fact.is_ok() {
                *fact = Err(why);
            }
        }
    }

    fn store(&mut self, at: u64, range: Option<Range>) {
        for (site, prior) in &mut self.stores {
            if *site == at && *prior != range {
                *prior = None;
            }
            if *site == at || prior.is_none() {
                return;
            }
        }
        // Bound the union even across many nested diamonds.
        self.stores
            .push((at, if self.stores.len() < 16 { range } else { None }));
    }

    fn join(&mut self, incoming: &Self, at: u64) {
        for (left, right) in self.regs.iter_mut().zip(&incoming.regs) {
            *left = match (&*left, right) {
                (Err(reason), _) | (_, Err(reason)) => Err(*reason),
                (Ok(a), Ok(b)) if a.reg == b.reg => a.clone().extend(b.copies.iter().copied(), at),
                _ => Err(Barrier(at, "Conflicting incoming bases")),
            };
        }
        for &(site, range) in &incoming.stores {
            self.store(site, range);
        }
        if self.stack_frame_depth != incoming.stack_frame_depth {
            self.stack_frame_depth = None;
        }
        self.stack_escaped |= incoming.stack_escaped;
    }

    fn base(&self, ins: &Instruction) -> Fact {
        let at = ins.ip();
        if !ins.op_kinds().any(|op| op == OpKind::Memory)
            || !ins.memory_base().is_gpr64()
            || ins.has_segment_prefix()
            || matches!(ins.mnemonic(), Mnemonic::Push | Mnemonic::Pop)
        {
            return Err(Barrier(at, "No plain 64-bit register base"));
        }
        self.regs[gpr(ins.memory_base())].clone()
    }

    fn observe(&self, ins: &Instruction) -> Fact {
        let origin = self.base(ins)?;
        let here = Range::simple(ins, origin.reg);
        for &(site, prior) in &self.stores {
            if !prior.zip(here).is_some_and(|(a, b)| a.disjoint(b)) {
                return Err(Barrier(site, "Earlier write may alias this access"));
            }
        }
        Ok(origin)
    }

    fn transfer(
        &mut self,
        ins: &Instruction,
        factory: &mut InstructionInfoFactory,
        summaries: Option<&BTreeMap<u64, CallSummary>>,
        expected_abi: Option<&str>,
    ) {
        let at = ins.ip();
        if matches!(
            ins.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        ) {
            if ins.code() == iced_x86::Code::Call_rel32_64
                && let Some(table) = summaries
                && let Some(summary) = table.get(&ins.near_branch_target())
                && summary.status == SummaryStatus::Verified
                && summary.analysis_version == ANALYSIS_VERSION
                && summary.rsp_delta == Some(0)
                && expected_abi.is_none_or(|abi| summary.abi == abi)
            {
                let preserved = summary.preserved_mask();
                for (slot, fact) in self.regs.iter_mut().enumerate() {
                    if slot == 4 {
                        if summary.rsp_delta != Some(0) && fact.is_ok() {
                            *fact = Err(Barrier(at, "Call modified stack pointer"));
                        }
                        continue;
                    }
                    if (preserved & (1u16 << slot)) == 0 && fact.is_ok() {
                        *fact = Err(Barrier(at, "Clobbered by call summary"));
                    }
                }
                // Soundness barrier: any callee with unknown or write memory
                // effects may alias a preserved caller pointer base.
                if summary.has_memory_write_barrier() {
                    self.store(at, None);
                }
                return;
            }
            self.block(Barrier(at, "Call boundary"));
            self.store(at, None);
            return;
        }
        if matches!(ins.mnemonic(), Mnemonic::Cpuid | Mnemonic::Syscall) {
            self.store(at, None);
        }
        // Track local unescaped stack-frame allocations/releases (`sub/add rsp, imm`, `push/pop`).
        if !ins.has_segment_prefix() && ins.op0_register() == Register::RSP {
            if ins.mnemonic() == Mnemonic::Sub
                && let Some(imm) = op1_immediate_i64(ins)
            {
                self.stack_frame_depth = if imm >= 0 {
                    self.stack_frame_depth.and_then(|d| d.checked_add(imm))
                } else {
                    None
                };
            } else if ins.mnemonic() == Mnemonic::Add
                && let Some(imm) = op1_immediate_i64(ins)
            {
                self.stack_frame_depth = if imm >= 0 {
                    self.stack_frame_depth
                        .and_then(|d| (imm <= d).then_some(d - imm))
                } else {
                    None
                };
            }
        } else if matches!(ins.mnemonic(), Mnemonic::Push | Mnemonic::Pop) {
            if ins.has_segment_prefix()
                || (ins.op0_kind() == OpKind::Register
                    && ins.op0_register().full_register() == Register::RSP)
            {
                self.stack_escaped = true;
                self.stack_frame_depth = None;
            } else if ins.mnemonic() == Mnemonic::Push {
                self.stack_frame_depth = self.stack_frame_depth.and_then(|d| d.checked_add(8));
            } else {
                self.stack_frame_depth = self
                    .stack_frame_depth
                    .and_then(|d| (d >= 8).then_some(d - 8));
            }
        }
        if ins.mnemonic() == Mnemonic::Mov
            && ins.op0_register().is_gpr64()
            && ins.op1_register().is_gpr64()
        {
            if ins.op0_register().full_register() == Register::RSP
                || ins.op1_register().full_register() == Register::RSP
            {
                self.stack_escaped = true;
                self.stack_frame_depth = None;
            }
            let src = self.regs[gpr(ins.op1_register())].clone();
            self.regs[gpr(ins.op0_register())] = src.and_then(|o| o.extend([at], at));
            return;
        }
        let info = factory.info(ins);
        let touches_rsp = info
            .used_registers()
            .iter()
            .any(|u| u.register().full_register() == Register::RSP);
        if touches_rsp && !is_frame_rsp_use(ins) {
            self.stack_escaped = true;
            self.stack_frame_depth = None;
        }
        let memory = info.used_memory();
        if memory.iter().any(|m| frames::writes(m.access())) {
            let unescaped_frame_push = !self.stack_escaped
                && ins.mnemonic() == Mnemonic::Push
                && !ins.has_segment_prefix()
                && ins.op0_kind() == OpKind::Register
                && ins.op0_register().full_register() != Register::RSP
                && self.stack_frame_depth.is_some();
            let unescaped_frame_spill = unescaped_frame_push
                || match memory {
                    [m] if !self.stack_escaped
                        && ins.mnemonic() == Mnemonic::Mov
                        && !ins.has_segment_prefix()
                        && m.base() == Register::RSP
                        && ins.memory_index() == Register::None =>
                    {
                        let disp = ins.memory_displacement64() as i32 as i64;
                        let size = ins.memory_size().size() as i64;
                        self.stack_frame_depth.is_some_and(|depth| {
                            disp >= 0
                                && size > 0
                                && disp.checked_add(size).is_some_and(|end| end <= depth)
                        })
                    }
                    _ => false,
                };
            if !unescaped_frame_spill {
                let range = match memory {
                    // Other instructions can adjust the effective address (e.g.
                    // bit-string updates) or write more than one element.
                    [m] if matches!(ins.mnemonic(), Mnemonic::Mov | Mnemonic::Add)
                        && m.base() == ins.memory_base()
                        && m.memory_size() == ins.memory_size() =>
                    {
                        self.base(ins).ok().and_then(|o| Range::simple(ins, o.reg))
                    }
                    _ => None,
                };
                self.store(at, range);
            }
        }
        for used in info.used_registers() {
            let reg = used.register();
            if !reg.is_gpr() || !frames::writes(used.access()) {
                continue;
            }
            // iced reports zero-extending 32-bit writes as full-register writes.
            let dst = ins.op0_register();
            let narrow =
                !reg.is_gpr64() || (dst.is_gpr() && gpr(dst) == gpr(reg) && !dst.is_gpr64());
            let reason = if narrow {
                "Partial or width-changing write"
            } else {
                "Register reassigned"
            };
            let fact = &mut self.regs[gpr(reg)];
            if fact.is_ok() {
                *fact = Err(Barrier(at, reason));
            }
        }
    }
}

impl BaseFlow {
    fn from_fact(status: &str, fact: Fact) -> Self {
        match fact {
            Ok(o) => Self {
                status: status.into(),
                origin: Some(display::slot(Slot(o.reg as u8)).into()),
                copies: o.copies.into_iter().collect(),
                stop: None,
                stop_site: None,
            },
            Err(Barrier(site, why)) => Self {
                status: status.into(),
                origin: None,
                copies: vec![],
                stop: Some(why.into()),
                stop_site: Some(site),
            },
        }
    }
}

/// Proven entry-register origin for one live GPR slot immediately before a call site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CallSiteOrigin {
    pub(super) origin_reg: u8,
    pub(super) copies: Vec<u64>,
}

/// Captured live origins and active memory write barriers immediately before a direct call site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CallSiteSnapshot {
    pub(super) origins: BTreeMap<u8, CallSiteOrigin>,
    stores: Vec<(u64, Option<Range>)>,
}

impl CallSiteSnapshot {
    /// Returns `true` if any active write barrier or potentially aliasing store
    /// precedes this call site for `(origin_reg, offset, width_bits)`.
    pub(super) fn has_alias_barrier(&self, origin_reg: u8, offset: i64, width_bits: u8) -> bool {
        let size = i64::from(width_bits / 8);
        let here = matches!(size, 1 | 2 | 4 | 8).then_some(Range {
            reg: usize::from(origin_reg),
            offset,
            size,
        });
        self.stores
            .iter()
            .any(|&(_, prior)| !prior.zip(here).is_some_and(|(a, b)| a.disjoint(b)))
    }
}

impl Report {
    /// Derive only from the selected report, including after a verified cache hit.
    pub fn base_flow(&self, accesses: &[MemoryAccess]) -> BTreeMap<u64, BaseFlow> {
        self.base_flow_with_budget(accesses, 16 * self.graph.lines.len(), None)
    }

    /// Derive base flow using verified interprocedural call summaries while
    /// preserving alias barriers for any callee that may write memory.
    pub fn base_flow_with_summaries(
        &self,
        accesses: &[MemoryAccess],
        summaries: &BTreeMap<u64, CallSummary>,
    ) -> BTreeMap<u64, BaseFlow> {
        self.base_flow_with_budget(accesses, 16 * self.graph.lines.len(), Some(summaries))
    }

    pub(super) fn base_flow_with_call_origins(
        &self,
        accesses: &[MemoryAccess],
        summaries: Option<&BTreeMap<u64, CallSummary>>,
        expected_abi: Option<&str>,
    ) -> (BTreeMap<u64, BaseFlow>, BTreeMap<u64, CallSiteSnapshot>) {
        self.base_flow_core(
            accesses,
            16 * self.graph.lines.len().max(1),
            summaries,
            expected_abi,
            true,
        )
    }

    fn base_flow_with_budget(
        &self,
        accesses: &[MemoryAccess],
        budget: usize,
        summaries: Option<&BTreeMap<u64, CallSummary>>,
    ) -> BTreeMap<u64, BaseFlow> {
        if accesses.is_empty() {
            return BTreeMap::new();
        }
        self.base_flow_core(accesses, budget, summaries, None, false)
            .0
    }

    fn base_flow_core(
        &self,
        accesses: &[MemoryAccess],
        mut budget: usize,
        summaries: Option<&BTreeMap<u64, CallSummary>>,
        expected_abi: Option<&str>,
        record_calls: bool,
    ) -> (BTreeMap<u64, BaseFlow>, BTreeMap<u64, CallSiteSnapshot>) {
        let graph = &self.graph;
        let partial = matches!(self.flow, Flow::Partial(_));
        let ops: BTreeMap<_, _> = self
            .traces
            .values()
            .flat_map(|t| &t.steps)
            .map(|s| (s.source.va, &s.raw))
            .collect();
        let sites: BTreeSet<_> = accesses.iter().map(|a| a.site).collect();
        let mut facts = BTreeMap::new();
        let mut call_origins: BTreeMap<u64, CallSiteSnapshot> = BTreeMap::new();
        let mut factory = InstructionInfoFactory::new();
        let ambiguous = frames::ambiguous_sites(graph);
        let blocks: BTreeMap<_, _> = graph.blocks.iter().map(|b| (b.start, b.last)).collect();
        let mut inputs = BTreeMap::from([(graph.root, State::entry())]);
        let mut ready = VecDeque::from([graph.root]);
        let mut queued = BTreeSet::from([graph.root]);
        // Revisit the whole block whenever any incoming fact weakens or gains
        // evidence. Never return a provisional answer on budget exhaustion.
        'work: while let Some(start) = ready.pop_front() {
            queued.remove(&start);
            let Some(&last) = blocks.get(&start) else {
                continue;
            };
            let mut state = inputs[&start].clone();
            for (&at, line) in graph.lines.range(start..=last) {
                if budget == 0 {
                    facts = sites
                        .iter()
                        .map(|&s| (s, Err(Barrier(at, "Base flow work limit"))))
                        .collect();
                    call_origins.clear();
                    break 'work;
                }
                budget -= 1;
                let ins = Decoder::with_ip(64, &line.bytes, at, DecoderOptions::NONE).decode();
                if line.owners.len() != 1 || !line.owners.contains(&graph.root) {
                    state.block(Barrier(at, "Ambiguous function ownership"));
                }
                if ins.is_invalid() || ins.len() != line.bytes.len() || ambiguous.contains(&at) {
                    let why = Barrier(at, "Ambiguous instruction");
                    state.block(why);
                    if sites.contains(&at) {
                        facts.insert(at, Err(why));
                    }
                    continue;
                }
                if sites.contains(&at) {
                    facts.insert(at, state.observe(&ins));
                }
                if record_calls && ins.code() == iced_x86::Code::Call_rel32_64 {
                    let mut snap = BTreeMap::new();
                    for (slot, fact) in state.regs.iter().enumerate() {
                        if let Ok(origin) = fact {
                            snap.insert(
                                slot as u8,
                                CallSiteOrigin {
                                    origin_reg: origin.reg as u8,
                                    copies: origin.copies.iter().copied().collect(),
                                },
                            );
                        }
                    }
                    call_origins.insert(
                        at,
                        CallSiteSnapshot {
                            origins: snap,
                            stores: state.stores.clone(),
                        },
                    );
                }
                state.transfer(&ins, &mut factory, summaries, expected_abi);
            }
            for target in graph
                .outgoing(last)
                .filter(|e| matches!(e.kind, Kind::Next | Kind::Taken | Kind::Jump))
                .filter_map(|e| e.to)
            {
                if !blocks.contains_key(&target) {
                    continue;
                }
                if let Some(previous) = inputs.get_mut(&target) {
                    let mut next = previous.clone();
                    next.join(&state, target);
                    if next == *previous {
                        continue;
                    }
                    *previous = next;
                } else {
                    inputs.insert(target, state.clone());
                }
                if queued.insert(target) {
                    ready.push_back(target);
                }
            }
        }
        let access_map = sites
            .into_iter()
            .map(|site| {
                let status = match ops.get(&site) {
                    None => "Skipped",
                    Some(Op::Opaque(_)) => "Opaque",
                    Some(op) if op.modeled(partial) => "Modeled",
                    _ => "Deferred",
                };
                let fact = facts
                    .remove(&site)
                    .unwrap_or(Err(Barrier(site, "Outside the selected entry flow")));
                (site, BaseFlow::from_fact(status, fact))
            })
            .collect();
        (access_map, call_origins)
    }
}

#[cfg(test)]
mod tests;
