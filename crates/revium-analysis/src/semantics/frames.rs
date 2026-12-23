//! Root-local frame facts. Never propagate a caller's RSP into a callee.
use super::*;
use crate::structure::Kind;
use iced_x86::{InstructionInfoFactory, OpAccess, OpKind};
use std::collections::{BTreeSet, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct FrameAnalysis {
    pub abi: String,
    pub balanced: bool,
    pub events: Vec<FrameEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct FrameEvent {
    pub site: u64,
    pub action: String,
    pub before: Option<i64>,
    pub after: Option<i64>,
    pub slot: Option<i64>,
    pub register: Option<String>,
    pub save: Option<u64>,
    pub detail: String,
}

impl Report {
    pub fn frame_analysis(&self, pe: bool) -> FrameAnalysis {
        analyze(&self.graph, pe)
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Save {
    slot: i64,
    site: u64,
    reg: Register,
    bp: Option<i64>,
    dirty: bool,
}

#[derive(Clone, Default, PartialEq, Eq)]
struct State {
    sp: i64,
    bp: Option<i64>,
    saves: Vec<Save>,
    dirty: u16,
}

pub(super) fn writes(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn preserved(r: Register, pe: bool) -> bool {
    use Register::*;
    matches!(r, RBX | RBP | R12 | R13 | R14 | R15) || (pe && matches!(r, RSI | RDI))
}

fn reg(r: Register) -> String {
    format!("{r:?}").to_ascii_lowercase()
}

fn unknown(site: u64, before: Option<i64>, why: &str) -> FrameEvent {
    FrameEvent {
        site,
        before,
        action: "Unknown".into(),
        detail: why.into(),
        ..Default::default()
    }
}

type Check<T> = std::result::Result<T, &'static str>;

impl State {
    fn release(&mut self, target: i64) -> Check<()> {
        if target < self.sp || target > 0 || self.saves.last().is_some_and(|s| s.slot < target) {
            return Err("Release crosses a saved register or the entry stack");
        }
        self.sp = target;
        Ok(())
    }

    fn restore(&mut self, r: Register, e: &mut FrameEvent) -> Check<()> {
        let Some(s) = self.saves.pop() else {
            return Err("Restore without a tracked save");
        };
        if s.slot != self.sp || s.reg != r {
            return Err("Mismatched restore or stack offset");
        }
        e.slot = Some(s.slot);
        e.register = Some(reg(r));
        e.save = Some(s.site);
        e.action = "Restore".into();
        e.detail = format!("{} from save at {:#x}", reg(r), s.site);
        if r == Register::RBP {
            self.bp = s.bp
        }
        if !s.dirty {
            self.dirty &= !(1 << r.number());
        }
        self.sp += 8;
        Ok(())
    }

    fn step(
        &mut self,
        i: &Instruction,
        pe: bool,
        f: &mut InstructionInfoFactory,
    ) -> Check<Option<FrameEvent>> {
        use Code::*;
        use Register::{RBP, RSP};
        let mut e = FrameEvent {
            site: i.ip(),
            before: Some(self.sp),
            ..Default::default()
        };
        let dst = i.op0_register();
        let src = i.op1_register();
        let plain = !i.has_lock_prefix()
            && !i.has_segment_prefix()
            && !i.has_rep_prefix()
            && !i.has_repne_prefix();
        match i.code() {
            Push_r64 if plain && dst != RSP => {
                if self.saves.len() >= 32 {
                    return Err("Save budget exceeded");
                }
                self.sp -= 8;
                self.saves.push(Save {
                    slot: self.sp,
                    reg: dst,
                    site: i.ip(),
                    bp: self.bp,
                    dirty: self.dirty & (1 << dst.number()) != 0,
                });
                e.slot = Some(self.sp);
                e.register = Some(reg(dst));
                e.action = "Save".into();
                e.detail = format!(
                    "{} · 8 bytes · {}",
                    reg(dst),
                    if preserved(dst, pe) {
                        "nonvolatile"
                    } else {
                        "volatile"
                    }
                );
            }
            Pop_r64 if plain && dst != RSP => self.restore(dst, &mut e)?,
            Leaveq if plain => {
                self.release(self.bp.ok_or("Unknown frame pointer at leave")?)?;
                self.restore(RBP, &mut e)?;
                e.detail.push_str(" · leave");
            }
            Mov_rm64_r64 | Mov_r64_rm64 if plain && dst == RBP && src == RSP => {
                self.bp = Some(self.sp);
                self.dirty |= 1 << RBP.number();
                e.action = "Establish".into();
                e.register = Some("rbp".into());
                e.detail = format!("rbp = entry rsp {:+}", self.sp);
            }
            Mov_rm64_r64 | Mov_r64_rm64 if plain && dst == RSP && src == RBP => {
                self.release(self.bp.ok_or("Unknown frame pointer at release")?)?;
                e.action = "Release".into();
                e.detail = "rsp = rbp".into();
            }
            Add_rm64_imm8 | Add_rm64_imm32 | Sub_rm64_imm8 | Sub_rm64_imm32
                if plain && dst == RSP =>
            {
                let imm = i.immediate(1) as i64;
                let delta = if matches!(i.code(), Sub_rm64_imm8 | Sub_rm64_imm32) {
                    -imm
                } else {
                    imm
                };
                if delta < 0 {
                    self.sp += delta;
                    e.action = "Allocate".into();
                } else {
                    self.release(self.sp + delta)?;
                    e.action = "Release".into();
                }
                e.detail = format!(
                    "{} bytes · rsp mod 16 = {}",
                    delta.abs(),
                    (self.sp + 8).rem_euclid(16)
                );
            }
            Call_rel32_64 | Call_rm64 if plain => {
                if i.op0_kind() == OpKind::Memory {
                    return Err("Indirect memory call requires target and address checks");
                }
                if (self.sp + 8).rem_euclid(16) != 0 {
                    return Err("Call site is not 16-byte aligned");
                }
                if pe && (self.sp > -32 || self.saves.last().is_some_and(|s| s.slot < self.sp + 32))
                {
                    return Err("Missing or overlapping Windows shadow space");
                }
                e.action = "Call".into();
                e.detail = if pe {
                    "16-byte aligned · 32-byte outgoing shadow space"
                } else {
                    "16-byte aligned · red zone expires"
                }
                .into();
            }
            Retnq if plain => {
                if self.sp != 0 || !self.saves.is_empty() {
                    return Err("Unbalanced stack at return");
                }
                if self.dirty != 0 {
                    return Err("Unrestored nonvolatile register");
                }
                e.action = "Return".into();
                e.detail = "Entry rsp restored before return".into();
            }
            _ => {
                let info = f.info(i);
                for r in info.used_registers().iter().filter(|r| writes(r.access())) {
                    let reg = r.register().full_register();
                    if pe && reg.is_vector_register() && (6..=15).contains(&reg.number()) {
                        return Err("Unverified write to Windows nonvolatile vector register");
                    }
                    if reg == RSP {
                        return Err("Unsupported stack pointer write");
                    }
                    if reg == RBP {
                        self.bp = None
                    }
                    if preserved(reg, pe) {
                        self.dirty |= 1 << reg.number()
                    }
                }
                for m in info.used_memory() {
                    let write = writes(m.access());
                    let base = match m.base() {
                        RSP => Some(self.sp),
                        RBP => self.bp,
                        _ => None,
                    };
                    let Some(base) = base else {
                        if write || matches!(m.base().full_register(), RSP | RBP) {
                            return Err("Unresolved access may alias the frame");
                        }
                        continue;
                    };
                    if !plain
                        || m.index() != Register::None
                        || i.op_kinds().all(|k| k != OpKind::Memory)
                        || !e.action.is_empty()
                    {
                        return Err("Unresolved stack addressing");
                    }
                    let size = m.memory_size().size() as i64;
                    if size == 0 {
                        return Err("Unknown stack access width");
                    }
                    let slot = base
                        .checked_add(m.displacement() as i64)
                        .ok_or("Stack offset overflow")?;
                    let end = slot.checked_add(size).ok_or("Stack extent overflow")?;
                    if write && self.saves.iter().any(|s| s.slot < end && slot < s.slot + 8) {
                        return Err("Store overlaps a saved register");
                    }
                    let region = if slot >= self.sp && end <= 0 {
                        "frame"
                    } else if !pe && slot >= self.sp - 128 && end <= self.sp {
                        "red zone"
                    } else if pe && slot >= 8 && end <= 40 {
                        "incoming shadow space"
                    } else if slot >= if pe { 40 } else { 8 } {
                        "caller stack"
                    } else {
                        return Err("Stack access outside a known region or across its boundary");
                    };
                    e.slot = Some(slot);
                    e.action = if write { "Write" } else { "Read" }.into();
                    e.detail = format!("{region} · {size} bytes · via {}", reg(m.base()));
                }
            }
        }
        e.after = Some(self.sp);
        Ok((!e.action.is_empty()).then_some(e))
    }
}

pub(super) fn ambiguous_sites(g: &Structure) -> BTreeSet<u64> {
    let mut ambiguous = BTreeSet::new();
    let mut last = None;
    for (&va, line) in &g.lines {
        if let Some((prev, end)) = last
            && va < end
        {
            ambiguous.extend([prev, va]);
            if end >= va.saturating_add(line.bytes.len() as u64) {
                continue;
            }
        }
        last = Some((va, va.saturating_add(line.bytes.len() as u64)));
    }
    ambiguous
}

pub(super) fn analyze(g: &Structure, pe: bool) -> FrameAnalysis {
    // A site changes at most twice: unseen -> exact -> unknown. Revisit
    // successors when a back edge or a late incoming path invalidates facts.
    let mut inputs = BTreeMap::from([(g.root, Some(State::default()))]);
    let mut pending = VecDeque::from([g.root]);
    let mut events = BTreeMap::new();
    let mut conflict = BTreeSet::new();
    let ambiguous = ambiguous_sites(g);
    let mut factory = InstructionInfoFactory::new();
    while let Some(site) = pending.pop_front() {
        events.remove(&site);
        let Some(line) = g.lines.get(&site) else {
            events.insert(site, unknown(site, None, "Missing instruction"));
            continue;
        };
        let ins = Decoder::with_ip(64, &line.bytes, site, DecoderOptions::NONE).decode();
        let mut state = inputs[&site].clone();
        if let Some(s) = state.as_mut() {
            let before = Some(s.sp);
            let result =
                if ambiguous.contains(&site) || ins.is_invalid() || ins.len() != line.bytes.len() {
                    Err("Ambiguous or invalid instruction")
                } else {
                    s.step(&ins, pe, &mut factory)
                };
            match result {
                Ok(Some(e)) => {
                    events.insert(site, e);
                }
                Ok(None) => (),
                Err(why) => {
                    events.insert(site, unknown(site, before, why));
                    state = None
                }
            }
        } else if conflict.contains(&site) {
            events.insert(
                site,
                unknown(site, None, "Conflicting incoming frame states"),
            );
        }
        let mut exits = 0;
        for edge in g
            .outgoing(site)
            .filter(|e| !matches!(e.kind, Kind::Data | Kind::Call))
        {
            exits += 1;
            let Some(to) = edge.to.filter(|v| g.lines.contains_key(v)) else {
                events.insert(
                    site,
                    unknown(
                        site,
                        inputs[&site].as_ref().map(|s| s.sp),
                        "Incomplete edge",
                    ),
                );
                continue;
            };
            match inputs.get(&to) {
                None => {
                    inputs.insert(to, state.clone());
                }
                Some(previous) if previous.is_none() || previous == &state => continue,
                Some(_) => {
                    if g.incoming(to)
                        .filter(|e| !matches!(e.kind, Kind::Call | Kind::Data))
                        .count()
                        > 1
                        || to == g.root
                    {
                        conflict.insert(to);
                    }
                    inputs.insert(to, None);
                }
            }
            pending.push_back(to);
        }
        if exits == 0 && ins.code() != Code::Retnq && state.is_some() {
            events.insert(
                site,
                unknown(
                    site,
                    inputs[&site].as_ref().map(|s| s.sp),
                    "No supported return",
                ),
            );
        }
    }
    FrameAnalysis {
        abi: if pe { "Windows x64" } else { "System V AMD64" }.into(),
        balanced: inputs.values().all(Option::is_some)
            && events.values().any(|e| e.action == "Return")
            && !events.values().any(|e| e.action == "Unknown"),
        events: events.into_values().collect(),
    }
}

/// Exact local changes to the frame, separate from the word-value lattice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FrameOp {
    Save(u8),
    Restore(u8),
    PopScratch(u8),
    Establish,
    Allocate,
    Release,
}

impl FrameOp {
    pub(super) fn label(self, after: i64) -> String {
        const GPR: [&str; 16] = [
            "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15",
        ];
        let register = |id: u8| GPR.get(usize::from(id)).copied().unwrap_or("?");
        match self {
            Self::Save(id) => format!("save {} at entry rsp {after:+}", register(id)),
            Self::Restore(id) => format!("restore {} · entry rsp {after:+}", register(id)),
            Self::PopScratch(id) => format!("pop scratch {} · entry rsp {after:+}", register(id)),
            Self::Establish => format!("rbp = entry rsp {after:+}"),
            Self::Allocate | Self::Release => format!("rsp = entry rsp {after:+}"),
        }
    }
}

#[derive(Default)]
pub(super) struct Plan {
    pub closed: bool,
    effects: BTreeMap<u64, FrameOp>,
    events: BTreeMap<u64, FrameEvent>,
}

impl Plan {
    pub fn new(g: &Structure, pe: bool) -> Self {
        // Avoid a second pass for ordinary arithmetic and table projections.
        if !g.lines.values().any(|l| {
            let i = Decoder::with_ip(64, &l.bytes, l.va, DecoderOptions::NONE).decode();
            matches!(i.code(), Code::Push_r64 | Code::Pop_r64 | Code::Leaveq)
                || i.op0_register() == Register::RSP
                || (i.op0_register() == Register::RBP && i.op1_register() == Register::RSP)
        }) {
            return Self::default();
        }
        let report = analyze(g, pe);
        let calls = g.edges.iter().any(|e| e.kind == Kind::Call);
        let mut plan = Self {
            closed: report.balanced && (g.blocks.len() == 1 || calls) && g.gaps.is_empty(),
            ..Default::default()
        };
        let mut saved = BTreeSet::new();
        for e in report.events {
            let Some(line) = g.lines.get(&e.site) else {
                continue;
            };
            let i = Decoder::with_ip(64, &line.bytes, e.site, DecoderOptions::NONE).decode();
            let id = if i.code() == Code::Leaveq {
                5
            } else {
                i.op0_register().number() as u8
            };
            let op = match e.action.as_str() {
                "Save" => {
                    saved.insert(id);
                    Some(FrameOp::Save(id))
                }
                "Restore" => Some(FrameOp::Restore(id)),
                "Establish" => Some(FrameOp::Establish),
                "Allocate" => Some(FrameOp::Allocate),
                "Release" => Some(FrameOp::Release),
                _ => None,
            };
            if let Some(op) = op {
                plan.effects.insert(e.site, op);
            }
            plan.events.insert(e.site, e);
        }
        // Erase register housekeeping from the *value* domain only for a
        // simple leaf or register-only call chain. No saved register may be reused as a word, and every
        // stack access must fall inside a single allocation lifetime.
        if plan.closed && !plan.effects.is_empty() {
            let mut stage = 0;
            let mut factory = InstructionInfoFactory::new();
            for (&site, line) in &g.lines {
                match plan.effects.get(&site) {
                    Some(FrameOp::Restore(_) | FrameOp::Release) => {
                        stage = 2;
                        continue;
                    }
                    Some(_) => {
                        plan.closed &= calls || stage == 0;
                        continue;
                    }
                    None => (),
                }
                let i = Decoder::with_ip(64, &line.bytes, site, DecoderOptions::NONE).decode();
                if matches!(i.code(), Code::Retnq | Code::Endbr64) {
                    continue;
                }
                if calls && i.code() == Code::Call_rel32_64 {
                    continue;
                }
                // Direct call regions must independently pass calls::identify,
                // including its register-only rule for every visited leaf.
                if !calls {
                    plan.closed &= stage != 2;
                }
                stage = 1;
                let info = factory.info(&i);
                let stack = !calls
                    && matches!(i.memory_base(), Register::RSP | Register::RBP)
                    && plan.events.get(&site).is_some_and(|e| {
                        matches!(e.action.as_str(), "Read" | "Write")
                            && e.slot.is_some_and(|s| s < 0)
                    });
                if !info.used_memory().is_empty() && !stack {
                    plan.closed = false
                }
                for r in info.used_registers() {
                    let reg = r.register().full_register();
                    if reg.is_gpr64()
                        && (matches!(reg, Register::RSP | Register::RBP)
                            || saved.contains(&(reg.number() as u8)))
                    {
                        plan.closed &= stack
                            && reg == i.memory_base()
                            && !writes(r.access())
                            && ![i.op0_register(), i.op1_register()]
                                .iter()
                                .any(|r| r.full_register() == reg);
                    }
                }
            }
        } else {
            plan.closed = false;
        }
        plan
    }

    pub fn effect(&self, site: u64) -> Option<Op<Slot>> {
        let action = *self.effects.get(&site)?;
        let e = &self.events[&site];
        Some(Op::Frame {
            action,
            before: e.before?,
            after: e.after?,
            closed: self.closed,
        })
    }
    pub fn normalize(&self, i: &mut Instruction) -> bool {
        // Do not use a current-RSP displacement as an entry-relative offset.
        if self.effects.is_empty() || !matches!(i.memory_base(), Register::RSP | Register::RBP) {
            return true;
        }
        if !self.closed {
            return false;
        }
        let Some(slot) = self.events.get(&i.ip()).and_then(|e| e.slot) else {
            return false;
        };
        if !(-128..=-1).contains(&slot) {
            return false;
        }
        i.set_memory_base(Register::RSP);
        i.set_memory_displacement64(slot as u64);
        true
    }
}
