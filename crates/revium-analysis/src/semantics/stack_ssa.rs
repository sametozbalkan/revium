//! Fixed-offset stack object & per-object Memory SSA analyzer (R4.18.15).
//!
//! Operates in pure safe Rust over normalized entry-relative stack intervals
//! `[start, end)` (`start < 0`, `end <= 0`) on both `Flow::Ready` and
//! `Flow::Partial` reports. Strictly fail-closed:
//! - Never forwards a stale pre-call value across an escaping `lea` + call.
//! - Escalates adjacent/higher fields `[off, 0)` when `lea [rsp/rbp+off]` escapes.
//! - Marks partial overlaps, unknown indexed accesses, `mov reg, rsp`, and
//!   unbalanced frames explicitly without silently claiming certainty.
//! - Preserves disjoint non-escaped fixed objects strictly below the lowest
//!   escaped offset with explicit provenance `"disjoint_below_escaped_object"`.

use crate::Image;
use crate::functions::BoundaryIndex;
use crate::semantics::flow::Flow;
use crate::semantics::{CallSummary, SummaryStatus, frames, stack};
use crate::structure::{Kind, Structure};
use iced_x86::{
    Code, Decoder, DecoderOptions, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind,
    Register,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const MAX_STACK_OBJECTS: usize = 256;
pub const MAX_MEMORY_SSA_VERSIONS: usize = 2048;
pub const MAX_MEMORY_SSA_USES: usize = 2048;
pub const MAX_MEMORY_BARRIERS: usize = 512;
pub const MAX_MEM_SSA_ITERS: usize = 64;

const MIN_STACK_OFFSET: i64 = -65_472;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackMemoryReport {
    pub root: u64,
    pub abi: String,
    pub frame_balanced: bool,
    pub escaped_all: bool,
    pub escaped_min_offset: Option<i32>,
    pub objects: Vec<StackObject>,
    pub versions: Vec<MemorySsaVersion>,
    pub uses: Vec<MemorySsaUse>,
    pub barriers: Vec<MemoryBarrier>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StackObjectStatus {
    LocalPromoted,
    LocalTracked,
    Escaped,
    Overlapping,
    BarrierInvalidated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackObject {
    pub id: String,
    pub start: i32,
    pub end: i32,
    pub width_bits: u16,
    pub status: StackObjectStatus,
    pub provenance: String,
    pub def_sites: Vec<u64>,
    pub read_sites: Vec<u64>,
    pub escape_sites: Vec<u64>,
    pub barrier_ids: Vec<u32>,
    pub survives_barriers: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryVersionKind {
    LiveIn,
    Store,
    Rmw,
    ZeroFill,
    Phi,
    Clobber,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryPhiIncoming {
    pub pred_block: u64,
    pub version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemorySsaVersion {
    pub id: u32,
    pub object_id: String,
    pub block_va: u64,
    pub site: Option<u64>,
    pub kind: MemoryVersionKind,
    pub width_bits: u16,
    pub prev_version: Option<u32>,
    pub incoming: Vec<MemoryPhiIncoming>,
    pub has_clobber_incoming: bool,
    pub barrier_id: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryUseStatus {
    Resolved,
    PartialOverlap,
    Clobbered,
    LiveInUninitialized,
    UnknownIndex,
    UnknownSp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemorySsaUse {
    pub site: u64,
    pub block_va: u64,
    pub object_id: String,
    pub offset: i32,
    pub width_bits: u16,
    pub reaching_version: u32,
    pub status: MemoryUseStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryBarrierKind {
    EscapeLea,
    EscapeSpCopy,
    UnknownIndex,
    UnknownCall,
    IndirectStore,
    PartialOverlap,
    UnknownSp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryBarrier {
    pub id: u32,
    pub site: u64,
    pub block_va: u64,
    pub kind: MemoryBarrierKind,
    pub detail: String,
    pub invalidated_objects: Vec<String>,
    pub surviving_objects: Vec<String>,
}

#[derive(Clone, Default, PartialEq, Eq)]
struct FrameState {
    sp: i64,
    bp: Option<i64>,
    saves: Vec<(i64, Register, Option<i64>)>,
}

fn is_callee_saved(r: Register, pe: bool) -> bool {
    use Register::*;
    matches!(r, RBX | RBP | R12 | R13 | R14 | R15) || (pe && matches!(r, RSI | RDI))
}

fn reads_access(a: OpAccess) -> bool {
    matches!(
        a,
        OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn plain(ins: &Instruction) -> bool {
    !ins.has_lock_prefix()
        && !ins.has_segment_prefix()
        && !ins.has_rep_prefix()
        && !ins.has_repne_prefix()
}

fn is_allowed_rsp_frame_op(ins: &Instruction) -> bool {
    if !plain(ins) {
        return false;
    }
    let is_fp_setup = matches!(ins.code(), Code::Mov_rm64_r64 | Code::Mov_r64_rm64)
        && ins.op0_kind() == OpKind::Register
        && ins.op1_kind() == OpKind::Register
        && ins.op0_register() == Register::RBP
        && ins.op1_register() == Register::RSP;
    let is_fp_teardown = matches!(ins.code(), Code::Mov_rm64_r64 | Code::Mov_r64_rm64)
        && ins.op0_kind() == OpKind::Register
        && ins.op1_kind() == OpKind::Register
        && ins.op0_register() == Register::RSP
        && ins.op1_register() == Register::RBP;
    (matches!(
        ins.code(),
        Code::Push_r64
            | Code::Pushq_imm8
            | Code::Pushq_imm32
            | Code::Pop_r64
            | Code::Call_rel32_64
            | Code::Call_rm64
            | Code::Retnq
            | Code::Leaveq
            | Code::Sub_rm64_imm8
            | Code::Sub_rm64_imm32
            | Code::Add_rm64_imm8
            | Code::Add_rm64_imm32
    ) && !(ins.code() == Code::Push_r64
        && ins.op0_kind() == OpKind::Register
        && ins.op0_register() == Register::RSP))
        || is_fp_setup
        || is_fp_teardown
}

fn is_zeroing_xmm_insn(ins: &Instruction) -> bool {
    matches!(
        ins.code(),
        Code::Xorps_xmm_xmmm128
            | Code::Xorpd_xmm_xmmm128
            | Code::Pxor_xmm_xmmm128
            | Code::VEX_Vxorps_xmm_xmm_xmmm128
            | Code::VEX_Vxorpd_xmm_xmm_xmmm128
            | Code::VEX_Vpxor_xmm_xmm_xmmm128
    ) && ins.op0_kind() == OpKind::Register
        && ins.op1_kind() == OpKind::Register
        && ins.op0_register() == ins.op1_register()
}

fn is_xmm_store_16(ins: &Instruction) -> bool {
    ins.op0_kind() == OpKind::Memory
        && ins.memory_size().size() == 16
        && ins.op1_kind() == OpKind::Register
        && ins.op1_register().is_xmm()
        && matches!(
            ins.mnemonic(),
            Mnemonic::Movaps
                | Mnemonic::Movups
                | Mnemonic::Movdqa
                | Mnemonic::Movdqu
                | Mnemonic::Vmovaps
                | Mnemonic::Vmovups
                | Mnemonic::Vmovdqa
                | Mnemonic::Vmovdqu
        )
}

fn is_plain_mem_base(ins: &Instruction, r: Register) -> bool {
    plain(ins)
        && !matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m)
        && ins.memory_base() == r
        && ins.memory_index() == Register::None
        && !(ins.op0_kind() == OpKind::Register && ins.op0_register().full_register() == r)
        && !(ins.op1_kind() == OpKind::Register && ins.op1_register().full_register() == r)
}

fn overlaps(a0: i32, a1: i32, b0: i32, b1: i32) -> bool {
    a0 < b1 && b0 < a1
}

fn format_obj_id(start: i32, width_bytes: i32, include_width: bool) -> String {
    let abs = start.unsigned_abs();
    if include_width {
        format!("stack_obj_m{abs:x}_{width_bytes}")
    } else {
        format!("stack_obj_m{abs:x}")
    }
}

/// Tracks what stack pointer (if any) resides in each GPR `0..16`.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum PtrOrigin {
    #[default]
    None,
    /// Known entry-relative offset `off < 0`.
    Fixed(i32),
    /// Unknown offset derived from a stack pointer (escalates to `escaped_all` on escape).
    UnknownStack,
}

#[derive(Clone, PartialEq, Eq)]
struct BlockInsn {
    va: u64,
    ins: Instruction,
    frame_before: Option<FrameState>,
}

#[derive(Clone)]
struct RootCfg {
    blocks: Vec<u64>,
    block_map: BTreeMap<u64, (u64, u64)>,
    preds: BTreeMap<u64, BTreeSet<u64>>,
    succs: BTreeMap<u64, Vec<u64>>,
    frame_entry: BTreeMap<u64, Option<FrameState>>,
    frame_balanced: bool,
    unknown_sp_site: Option<(u64, u64, String)>,
}

fn collect_root_cfg(
    graph: &Structure,
    image: Option<&Image<'_>>,
    boundaries: Option<&BoundaryIndex>,
    pe: bool,
) -> RootCfg {
    let blocks_by_start: BTreeMap<u64, (u64, u64)> = graph
        .blocks
        .iter()
        .map(|b| (b.start, (b.start, b.last)))
        .collect();
    let plt_thunks = boundaries.map(|b| b.plt_thunks());
    let import_slots = boundaries.map(|b| b.import_slots());

    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    let mut tail_vas = BTreeSet::new();
    let mut noreturn_vas = BTreeSet::new();
    let mut trap_vas = BTreeSet::new();
    let mut succs: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut queue = VecDeque::from([graph.root]);

    while let Some(bstart) = queue.pop_front() {
        if !visited.insert(bstart) {
            continue;
        }
        let Some(&(_, blast)) = blocks_by_start.get(&bstart) else {
            continue;
        };
        if let Some(line) = graph.lines.get(&bstart)
            && !line.owners.contains(&graph.root)
            && bstart != graph.root
        {
            visited.remove(&bstart);
            continue;
        }
        order.push(bstart);
        let Some(last_line) = graph.lines.get(&blast) else {
            succs.insert(bstart, Vec::new());
            continue;
        };
        let last_ins = Decoder::with_ip(64, &last_line.bytes, blast, DecoderOptions::NONE).decode();
        if last_ins.is_invalid() {
            succs.insert(bstart, Vec::new());
            continue;
        }
        if crate::functions::is_hardware_trap(&last_ins, pe) {
            trap_vas.insert(blast);
            succs.insert(bstart, Vec::new());
            continue;
        }
        if crate::functions::is_ambiguous_stop(&last_ins).is_some() {
            succs.insert(bstart, Vec::new());
            continue;
        }
        if last_ins.code() == Code::Retnq {
            succs.insert(bstart, Vec::new());
            continue;
        }
        if last_ins.code() == Code::Jmp_rm64
            && last_ins.memory_base() == Register::RIP
            && last_ins.memory_index() == Register::None
            && import_slots.is_some_and(|m| m.contains_key(&last_ins.ip_rel_memory_address()))
        {
            tail_vas.insert(blast);
            succs.insert(bstart, Vec::new());
            continue;
        }
        if matches!(last_ins.code(), Code::Jmp_rel8_64 | Code::Jmp_rel32_64) {
            let dst = last_ins.near_branch_target();
            let is_cold = image.zip(boundaries).is_some_and(|(img, b)| {
                b.classify_cold_fragment(img, graph.root, dst, false)
                    .is_some()
            });
            let is_tail = !is_cold
                && (plt_thunks.is_some_and(|m| m.contains_key(&dst))
                    || image
                        .zip(boundaries)
                        .is_some_and(|(img, b)| b.got_stub_import(img, dst).is_some())
                    || boundaries
                        .is_some_and(|b| b.is_verified_sibling_entry(graph.root, dst).is_some()));
            if is_tail {
                tail_vas.insert(blast);
                succs.insert(bstart, Vec::new());
                continue;
            }
        }
        let mut block_succs = Vec::new();
        if last_ins.code() == Code::Call_rel32_64 || last_ins.code() == Code::Call_rm64 {
            let resume = blast.saturating_add(last_line.bytes.len() as u64);
            let is_import_nr = if last_ins.code() == Code::Call_rm64
                && last_ins.memory_base() == Register::RIP
                && last_ins.memory_index() == Register::None
            {
                let slot = last_ins.ip_rel_memory_address();
                if let (Some(img), Some(b)) = (image, boundaries) {
                    let prover = crate::functions::ReturnabilityProver::new(img, b);
                    matches!(
                        prover.prove_import_slot(slot),
                        Some((_, crate::functions::Returnability::ImportedKnownAbiNoReturn))
                    )
                } else {
                    false
                }
            } else {
                false
            };
            let is_direct_nr = if last_ins.code() == Code::Call_rel32_64 {
                if let (Some(img), Some(b)) = (image, boundaries) {
                    let mut prover = crate::functions::ReturnabilityProver::new(img, b);
                    matches!(
                        prover.prove_direct_target(last_ins.near_branch_target()).0,
                        crate::functions::Returnability::ImportedKnownAbiNoReturn
                            | crate::functions::Returnability::ProvenBodyNoReturn
                    )
                } else {
                    false
                }
            } else {
                false
            };
            if is_import_nr || is_direct_nr {
                noreturn_vas.insert(blast);
            } else if blocks_by_start.contains_key(&resume)
                && graph
                    .lines
                    .get(&resume)
                    .is_some_and(|l| l.owners.contains(&graph.root))
            {
                block_succs.push(resume);
                queue.push_back(resume);
            }
            succs.insert(bstart, block_succs);
            continue;
        }
        for edge in graph.outgoing(blast) {
            if matches!(edge.kind, Kind::Data | Kind::Call) {
                continue;
            }
            let Some(dst) = edge.to else { continue };
            if blocks_by_start.contains_key(&dst)
                && graph
                    .lines
                    .get(&dst)
                    .is_some_and(|l| l.owners.contains(&graph.root) || dst == graph.root)
                && !block_succs.contains(&dst)
            {
                block_succs.push(dst);
                queue.push_back(dst);
            }
        }
        succs.insert(bstart, block_succs);
    }

    let mut preds: BTreeMap<u64, BTreeSet<u64>> =
        order.iter().map(|&b| (b, BTreeSet::new())).collect();
    for (&from, outs) in &succs {
        for &to in outs {
            if let Some(p) = preds.get_mut(&to) {
                p.insert(from);
            }
        }
    }

    // Propagate FrameState across root blocks without failing hard on unknown SP.
    let mut frame_entry: BTreeMap<u64, Option<FrameState>> = BTreeMap::new();
    frame_entry.insert(graph.root, Some(FrameState::default()));
    let mut fqueue = VecDeque::from([graph.root]);
    let mut frame_balanced = true;
    let mut unknown_sp_site: Option<(u64, u64, String)> = None;
    let mut factory = InstructionInfoFactory::new();

    while let Some(bstart) = fqueue.pop_front() {
        let Some(&(_, blast)) = blocks_by_start.get(&bstart) else {
            continue;
        };
        let mut st = frame_entry.get(&bstart).cloned().flatten();
        if st.is_some() {
            for (&va, line) in graph.lines.range(bstart..=blast) {
                let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
                let Some(cur) = st.as_mut() else { break };
                if ins.is_invalid() || ins.len() != line.bytes.len() {
                    frame_balanced = false;
                    if unknown_sp_site.is_none() {
                        unknown_sp_site = Some((bstart, va, "invalid instruction".into()));
                    }
                    st = None;
                    break;
                }
                if let Err(reason) = step_frame(cur, &ins, pe, &mut factory) {
                    frame_balanced = false;
                    if unknown_sp_site.is_none() {
                        unknown_sp_site = Some((bstart, va, reason.into()));
                    }
                    st = None;
                    break;
                }
            }
        }
        if let Some(final_st) = st.as_ref() {
            let last_line = &graph.lines[&blast];
            let last_ins =
                Decoder::with_ip(64, &last_line.bytes, blast, DecoderOptions::NONE).decode();
            if !noreturn_vas.contains(&blast)
                && !trap_vas.contains(&blast)
                && (last_ins.code() == Code::Retnq || tail_vas.contains(&blast))
                && (final_st.sp != 0 || !final_st.saves.is_empty())
            {
                frame_balanced = false;
                if unknown_sp_site.is_none() {
                    unknown_sp_site = Some((bstart, blast, "unbalanced frame at exit".into()));
                }
            }
        }
        if let Some(outs) = succs.get(&bstart) {
            for &dst in outs {
                match frame_entry.get(&dst) {
                    None => {
                        frame_entry.insert(dst, st.clone());
                        fqueue.push_back(dst);
                    }
                    Some(prev) if prev == &st => {}
                    Some(prev) if prev.is_none() => {}
                    Some(_) => {
                        frame_balanced = false;
                        if unknown_sp_site.is_none() {
                            unknown_sp_site =
                                Some((dst, dst, "conflicting frame state at merge".into()));
                        }
                        frame_entry.insert(dst, None);
                        fqueue.push_back(dst);
                    }
                }
            }
        }
    }

    RootCfg {
        blocks: order,
        block_map: blocks_by_start,
        preds,
        succs,
        frame_entry,
        frame_balanced,
        unknown_sp_site,
    }
}

fn step_frame(
    st: &mut FrameState,
    ins: &Instruction,
    pe: bool,
    factory: &mut InstructionInfoFactory,
) -> Result<(), &'static str> {
    let p = plain(ins);
    match ins.code() {
        Code::Push_r64 if p && ins.op0_register() != Register::RSP => {
            let r = ins.op0_register();
            st.sp = st.sp.checked_sub(8).ok_or("sp underflow")?;
            if is_callee_saved(r, pe) && st.saves.len() < 32 {
                st.saves.push((st.sp, r, st.bp));
            }
        }
        Code::Pushq_imm8 | Code::Pushq_imm32 if p => {
            st.sp = st.sp.checked_sub(8).ok_or("sp underflow")?;
        }
        Code::Pop_r64 if p && ins.op0_register() != Register::RSP => {
            let r = ins.op0_register();
            if let Some(&(slot, saved_r, saved_bp)) = st.saves.last()
                && slot == st.sp
                && saved_r == r
            {
                st.saves.pop();
                if r == Register::RBP {
                    st.bp = saved_bp;
                }
                st.sp += 8;
            } else if !is_callee_saved(r, pe)
                && st.sp < 0
                && !st
                    .saves
                    .last()
                    .is_some_and(|(slot, _, _)| *slot < st.sp + 8)
            {
                st.sp += 8;
            } else {
                return Err("unmatched pop");
            }
        }
        Code::Leaveq if p => {
            let target_bp = st.bp.ok_or("unknown frame pointer at leave")?;
            if target_bp < st.sp
                || target_bp > 0
                || st
                    .saves
                    .last()
                    .is_some_and(|(slot, _, _)| *slot < target_bp)
            {
                return Err("leave crosses saved slot");
            }
            st.sp = target_bp;
            let Some(&(slot, saved_r, saved_bp)) = st.saves.last() else {
                return Err("leave without saved rbp");
            };
            if slot != st.sp || saved_r != Register::RBP {
                return Err("mismatched rbp at leave");
            }
            st.saves.pop();
            st.bp = saved_bp;
            st.sp += 8;
        }
        Code::Mov_rm64_r64 | Code::Mov_r64_rm64
            if p && ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Register
                && ins.op0_register() == Register::RBP
                && ins.op1_register() == Register::RSP =>
        {
            st.bp = Some(st.sp);
        }
        Code::Mov_rm64_r64 | Code::Mov_r64_rm64
            if p && ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Register
                && ins.op0_register() == Register::RSP
                && ins.op1_register() == Register::RBP =>
        {
            let target_bp = st.bp.ok_or("unknown frame pointer at release")?;
            if target_bp < st.sp
                || target_bp > 0
                || st
                    .saves
                    .last()
                    .is_some_and(|(slot, _, _)| *slot < target_bp)
            {
                return Err("release crosses saved slot");
            }
            st.sp = target_bp;
        }
        Code::Sub_rm64_imm8 | Code::Sub_rm64_imm32
            if p && ins.op0_kind() == OpKind::Register && ins.op0_register() == Register::RSP =>
        {
            let imm = if ins.code() == Code::Sub_rm64_imm8 {
                ins.immediate8to64()
            } else {
                ins.immediate32to64()
            };
            let next = st.sp.checked_sub(imm).ok_or("sp overflow")?;
            if !(MIN_STACK_OFFSET..=0).contains(&next) {
                return Err("sp allocation out of bounds");
            }
            if st.saves.last().is_some_and(|(slot, _, _)| *slot < next) {
                return Err("allocation crosses saved slot");
            }
            st.sp = next;
        }
        Code::Add_rm64_imm8 | Code::Add_rm64_imm32
            if p && ins.op0_kind() == OpKind::Register && ins.op0_register() == Register::RSP =>
        {
            let imm = if ins.code() == Code::Add_rm64_imm8 {
                ins.immediate8to64()
            } else {
                ins.immediate32to64()
            };
            let next = st.sp.checked_add(imm).ok_or("sp overflow")?;
            if !(MIN_STACK_OFFSET..=0).contains(&next) {
                return Err("sp release out of bounds");
            }
            if st.saves.last().is_some_and(|(slot, _, _)| *slot < next) {
                return Err("release crosses saved slot");
            }
            st.sp = next;
        }
        Code::Call_rel32_64 | Code::Call_rm64 | Code::Retnq if p => {}
        _ => {
            let info = factory.info(ins);
            for u in info.used_registers() {
                if frames::writes(u.access()) {
                    let r = u.register().full_register();
                    if r == Register::RSP {
                        return Err("non-constant stack pointer update");
                    }
                    if r == Register::RBP {
                        st.bp = None;
                    }
                }
            }
        }
    }
    Ok(())
}

fn normalized_stack_offset(st: &FrameState, ins: &Instruction, pe: bool) -> Option<i32> {
    if !plain(ins) || ins.memory_index() != Register::None {
        return None;
    }
    let base_val = match ins.memory_base() {
        Register::RSP => st.sp,
        Register::RBP => st.bp?,
        _ => return None,
    };
    let disp = ins.memory_displacement64() as i64;
    let entry_off = base_val.checked_add(disp)?;
    let valid_lower = if pe {
        entry_off >= st.sp
    } else {
        entry_off >= st.sp - 128
    };
    if !valid_lower || !(MIN_STACK_OFFSET..=-1).contains(&entry_off) {
        return None;
    }
    i32::try_from(entry_off).ok()
}

fn normalized_stack_interval(
    st: &FrameState,
    ins: &Instruction,
    pe: bool,
) -> Option<(i32, i32, u16)> {
    let start = normalized_stack_offset(st, ins, pe)?;
    let size = ins.memory_size().size() as i64;
    if !matches!(size, 1 | 2 | 4 | 8 | 16) {
        return None;
    }
    let end = i64::from(start).checked_add(size)?;
    if end > 0 {
        return None;
    }
    // Exclude callee-save register slots.
    if st
        .saves
        .iter()
        .any(|&(s, _, _)| s < end && i64::from(start) < s + 8)
    {
        return None;
    }
    let end32 = i32::try_from(end).ok()?;
    Some((start, end32, (size * 8) as u16))
}

#[derive(Clone, Copy)]
enum StackAccessKind {
    Read,
    Write,
    Rmw,
    ZeroFill,
}

fn classify_stack_access(
    ins: &Instruction,
    factory: &mut InstructionInfoFactory,
    zero_xmms: u16,
) -> Option<StackAccessKind> {
    if matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m) {
        return None;
    }
    let info = factory.info(ins);
    let mems = info.used_memory();
    if mems.is_empty() {
        return None;
    }
    let mut is_read = false;
    let mut is_write = false;
    for m in mems {
        match m.access() {
            OpAccess::Read | OpAccess::CondRead => is_read = true,
            OpAccess::Write | OpAccess::CondWrite => is_write = true,
            OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                is_read = true;
                is_write = true;
            }
            _ => {}
        }
    }
    if !is_read && !is_write {
        return None;
    }
    if is_write && !is_read && is_xmm_store_16(ins) {
        let reg = ins.op1_register();
        if reg.is_xmm() && (zero_xmms & (1u16 << reg.number())) != 0 {
            return Some(StackAccessKind::ZeroFill);
        }
    }
    Some(match (is_read, is_write) {
        (true, true) => StackAccessKind::Rmw,
        (false, true) => StackAccessKind::Write,
        _ => StackAccessKind::Read,
    })
}

fn is_frame_housekeeping(ins: &Instruction) -> bool {
    plain(ins)
        && matches!(
            ins.code(),
            Code::Push_r64
                | Code::Pushq_imm8
                | Code::Pushq_imm32
                | Code::Pop_r64
                | Code::Leaveq
                | Code::Retnq
                | Code::Call_rel32_64
                | Code::Call_rm64
        )
}

#[derive(Clone, Default, PartialEq, Eq)]
struct FlowState {
    /// Current reaching version ID per object index.
    versions: Vec<u32>,
    /// GPR stack-pointer provenance.
    ptr_origins: [PtrOrigin; 16],
    /// True if full frame escaped (`mov reg, rsp`, indexed write/lea, non-constant ptr escape).
    escaped_all: bool,
    /// Minimum entry-relative offset escaped by `lea [rsp/rbp+disp]`.
    escaped_min_offset: Option<i32>,
    /// XMM registers known to contain all zeros (`xorps xmm, xmm`).
    zero_xmms: u16,
    /// True once `UnknownSp` has occurred on this path.
    sp_unknown: bool,
}

fn compute_rpo(root: u64, blocks: &[u64], succs: &BTreeMap<u64, Vec<u64>>) -> Vec<u64> {
    let mut visited = BTreeSet::new();
    let mut post = Vec::new();
    let mut stack: Vec<(u64, usize)> = vec![(root, 0)];
    visited.insert(root);
    while let Some((node, idx)) = stack.last_mut() {
        let outs = succs.get(node).map(Vec::as_slice).unwrap_or(&[]);
        if *idx < outs.len() {
            let next = outs[*idx];
            *idx += 1;
            if visited.insert(next) {
                stack.push((next, 0));
            }
        } else {
            post.push(*node);
            stack.pop();
        }
    }
    post.reverse();
    for &b in blocks {
        if !visited.contains(&b) {
            post.push(b);
        }
    }
    post
}

/// Analyze fixed-offset stack objects and emit a deterministic, verifiable
/// [`StackMemoryReport`] for `graph`.
///
/// Returns `None` when the root function has zero stack objects and zero stack
/// barriers.
pub fn analyze(
    graph: &Structure,
    image: Option<&Image<'_>>,
    boundaries: Option<&BoundaryIndex>,
    flow: &Flow,
    pure_call_targets: &BTreeSet<u64>,
    pe: bool,
) -> Option<StackMemoryReport> {
    let conservative_inputs: BTreeMap<u64, u16> =
        pure_call_targets.iter().map(|&va| (va, u16::MAX)).collect();
    analyze_with_pure_inputs(graph, image, boundaries, flow, &conservative_inputs, pe)
}

pub(crate) fn analyze_with_pure_inputs(
    graph: &Structure,
    image: Option<&Image<'_>>,
    boundaries: Option<&BoundaryIndex>,
    flow: &Flow,
    pure_call_inputs: &BTreeMap<u64, u16>,
    pe: bool,
) -> Option<StackMemoryReport> {
    let cfg = collect_root_cfg(graph, image, boundaries, pe);
    let rpo = compute_rpo(graph.root, &cfg.blocks, &cfg.succs);
    let mut factory = InstructionInfoFactory::new();

    // Decode all instructions with their per-instruction FrameState.
    let mut decoded: BTreeMap<u64, Vec<BlockInsn>> = BTreeMap::new();
    for &bstart in &rpo {
        let Some(&(_, blast)) = cfg.block_map.get(&bstart) else {
            continue;
        };
        let mut st = cfg.frame_entry.get(&bstart).cloned().flatten();
        let mut insns = Vec::new();
        for (&va, line) in graph.lines.range(bstart..=blast) {
            let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
            let before = st.clone();
            if let Some(cur) = st.as_mut()
                && (ins.is_invalid()
                    || ins.len() != line.bytes.len()
                    || step_frame(cur, &ins, pe, &mut factory).is_err())
            {
                st = None;
            }
            insns.push(BlockInsn {
                va,
                ins,
                frame_before: before,
            });
        }
        decoded.insert(bstart, insns);
    }

    // Pass 1: Discover all stack object intervals `(start, end)` and check if any barrier exists.
    let mut intervals = BTreeSet::<(i32, i32)>::new();
    let mut truncated = false;
    let mut has_potential_barrier = !cfg.frame_balanced;

    for &bstart in &rpo {
        let Some(insns) = decoded.get(&bstart) else {
            continue;
        };
        let mut zero_xmms = 0u16;
        for bi in insns {
            let ins = &bi.ins;
            if is_zeroing_xmm_insn(ins) {
                zero_xmms |= 1u16 << ins.op0_register().number();
            } else if ins.op0_kind() == OpKind::Register && ins.op0_register().is_xmm() {
                zero_xmms &= !(1u16 << ins.op0_register().number());
            }
            let Some(st) = bi.frame_before.as_ref() else {
                continue;
            };
            let bp_active = st.bp.is_some();
            if is_frame_housekeeping(ins) {
                if matches!(ins.code(), Code::Push_r64)
                    && ins.op0_kind() == OpKind::Register
                    && (ins.op0_register() == Register::RSP
                        || (bp_active && ins.op0_register() == Register::RBP))
                {
                    has_potential_barrier = true;
                }
                continue;
            }
            if matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m)
                && (ins.memory_base() == Register::RSP
                    || ins.memory_index() == Register::RSP
                    || (bp_active
                        && (ins.memory_base() == Register::RBP
                            || ins.memory_index() == Register::RBP)))
            {
                has_potential_barrier = true;
                continue;
            }
            if ins.memory_index() != Register::None
                && (ins.memory_base() == Register::RSP
                    || (bp_active && ins.memory_base() == Register::RBP))
            {
                has_potential_barrier = true;
                continue;
            }
            let info = factory.info(ins);
            let reads_rsp = info
                .used_registers()
                .iter()
                .any(|u| u.register().full_register() == Register::RSP && reads_access(u.access()));
            let reads_active_bp = bp_active
                && info.used_registers().iter().any(|u| {
                    u.register().full_register() == Register::RBP && reads_access(u.access())
                });
            if (reads_rsp
                && !is_allowed_rsp_frame_op(ins)
                && !is_plain_mem_base(ins, Register::RSP))
                || (reads_active_bp
                    && !is_allowed_rsp_frame_op(ins)
                    && !is_plain_mem_base(ins, Register::RBP))
            {
                has_potential_barrier = true;
                continue;
            }
            if classify_stack_access(ins, &mut factory, zero_xmms).is_some()
                && let Some((start, end, _)) = normalized_stack_interval(st, ins, pe)
            {
                if intervals.len() < MAX_STACK_OBJECTS {
                    intervals.insert((start, end));
                } else if !intervals.contains(&(start, end)) {
                    truncated = true;
                }
            }
        }
    }

    if intervals.is_empty() && !has_potential_barrier {
        return None;
    }

    // Build sorted object metadata and deterministic IDs.
    let mut start_counts: BTreeMap<i32, usize> = BTreeMap::new();
    for &(start, _) in &intervals {
        *start_counts.entry(start).or_default() += 1;
    }
    let mut objects: Vec<StackObject> = intervals
        .iter()
        .map(|&(start, end)| {
            let width_bytes = end - start;
            let include_width = start_counts.get(&start).copied().unwrap_or(0) > 1;
            StackObject {
                id: format_obj_id(start, width_bytes, include_width),
                start,
                end,
                width_bits: (width_bytes * 8) as u16,
                status: StackObjectStatus::LocalTracked,
                provenance: "frame_local".into(),
                def_sites: Vec::new(),
                read_sites: Vec::new(),
                escape_sites: Vec::new(),
                barrier_ids: Vec::new(),
                survives_barriers: false,
            }
        })
        .collect();
    let obj_index: BTreeMap<(i32, i32), usize> = objects
        .iter()
        .enumerate()
        .map(|(i, o)| ((o.start, o.end), i))
        .collect();
    let n_obj = objects.len();

    // Collect promoted offsets from `Flow::Ready(prog)`.
    let mut promoted_offsets = BTreeSet::<i32>::new();
    if let Flow::Ready(prog) = flow {
        for n in &prog.nodes {
            for p in &n.phis {
                if stack::is_stack_slot(p.output.slot) {
                    promoted_offsets.insert(i32::from(p.output.slot.0) - 145);
                }
            }
            for a in &n.body {
                if let Some(acc) = stack::stack_access_of(a.expr)
                    && stack::slot(acc.offset).is_some_and(stack::is_stack_slot)
                {
                    promoted_offsets.insert(acc.offset);
                }
            }
        }
    }

    // Seed initial `LiveIn` version for each object.
    let mut versions: Vec<MemorySsaVersion> = Vec::with_capacity(n_obj);
    let mut live_in_ids = Vec::with_capacity(n_obj);
    for o in &objects {
        let id = versions.len() as u32;
        versions.push(MemorySsaVersion {
            id,
            object_id: o.id.clone(),
            block_va: graph.root,
            site: None,
            kind: MemoryVersionKind::LiveIn,
            width_bits: o.width_bits,
            prev_version: None,
            incoming: Vec::new(),
            has_clobber_incoming: false,
            barrier_id: None,
        });
        live_in_ids.push(id);
    }

    // Detect natural-loop headers (targets of back-edges in RPO) for Phi stability.
    let rpo_pos: BTreeMap<u64, usize> = rpo.iter().enumerate().map(|(i, &b)| (b, i)).collect();
    let mut loop_headers = BTreeSet::new();
    for (&from, outs) in &cfg.succs {
        if let Some(&fp) = rpo_pos.get(&from) {
            for &to in outs {
                if let Some(&tp) = rpo_pos.get(&to)
                    && tp <= fp
                {
                    loop_headers.insert(to);
                }
            }
        }
    }

    // Pass 2: Bounded fixed-point to converge per-block exit FlowState (versions + escapes).
    // On the final converged pass, we record exact uses/barriers/def/read/escape sites.
    let mut block_out: BTreeMap<u64, FlowState> = BTreeMap::new();
    let mut header_phi_ids: BTreeMap<(u64, usize), u32> = BTreeMap::new();

    // Helper: is a version clobbered?
    let version_is_clobbered = |vid: u32, vs: &[MemorySsaVersion]| -> bool {
        vs.get(vid as usize).is_some_and(|v| {
            v.kind == MemoryVersionKind::Clobber
                || (v.kind == MemoryVersionKind::Phi && v.has_clobber_incoming)
        })
    };

    let mut converged = false;
    let mut final_escaped_all = false;
    let mut final_escaped_min: Option<i32> = None;

    let mut uses: Vec<MemorySsaUse> = Vec::new();
    let mut barriers: Vec<MemoryBarrier> = Vec::new();
    let mut obj_def_sites: Vec<BTreeSet<u64>> = vec![BTreeSet::new(); n_obj];
    let mut obj_read_sites: Vec<BTreeSet<u64>> = vec![BTreeSet::new(); n_obj];
    let mut obj_escape_sites: Vec<BTreeSet<u64>> = vec![BTreeSet::new(); n_obj];
    let mut obj_barrier_ids: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); n_obj];
    let mut obj_escaped_lea = vec![false; n_obj];
    let mut obj_escaped_sp = vec![false; n_obj];
    // S4: Precompute pairwise overlaps from Pass 1 intervals so overlap status
    // is order-independent across sibling branches.
    let precomputed_overlapped: Vec<bool> = (0..n_obj)
        .map(|i| {
            (0..n_obj).any(|j| {
                i != j
                    && overlaps(
                        objects[i].start,
                        objects[i].end,
                        objects[j].start,
                        objects[j].end,
                    )
            })
        })
        .collect();
    let mut obj_overlapped = precomputed_overlapped.clone();
    let mut obj_unknown_idx = vec![false; n_obj];
    let mut obj_unknown_sp = vec![false; n_obj];

    // Reserve phi versions across iterations until block_out stabilizes; then run one clean recording pass.
    let mut phi_snapshot: BTreeMap<(u64, usize), Vec<(u64, u32)>> = BTreeMap::new();
    let mut phi_clobber_state: BTreeMap<(u64, usize), bool> = BTreeMap::new();
    let iter_versions_base = versions.clone();
    // M2: Retain completed previous-iteration versions so back-edge version IDs
    // from `block_out` are NEVER looked up inside the partially-rebuilt `versions`.
    let mut prev_versions: Vec<MemorySsaVersion> = versions.clone();

    let mut iter_count = 0usize;
    let mut non_converged = false;
    loop {
        iter_count += 1;
        if iter_count > MAX_MEM_SSA_ITERS {
            truncated = true;
            non_converged = true;
            final_escaped_all = true;
            break;
        }
        let mut changed = false;
        let is_record_pass = converged;
        if is_record_pass {
            uses.clear();
            barriers.clear();
            for s in &mut obj_def_sites {
                s.clear();
            }
            for s in &mut obj_read_sites {
                s.clear();
            }
            for s in &mut obj_escape_sites {
                s.clear();
            }
            for s in &mut obj_barrier_ids {
                s.clear();
            }
            obj_escaped_lea.fill(false);
            obj_escaped_sp.fill(false);
            obj_overlapped.clone_from_slice(&precomputed_overlapped);
            obj_unknown_idx.fill(false);
            obj_unknown_sp.fill(false);
            final_escaped_all = false;
            final_escaped_min = None;
            versions = iter_versions_base.clone();
            header_phi_ids.clear();
        } else {
            versions = iter_versions_base.clone();
            header_phi_ids.clear();
        }

        let mut next_block_out: BTreeMap<u64, FlowState> = BTreeMap::new();
        let mut emitted_unknown_sp_barrier = false;

        for &bstart in &rpo {
            let preds = cfg.preds.get(&bstart).cloned().unwrap_or_default();
            let mut st = if preds.is_empty() {
                FlowState {
                    versions: live_in_ids.clone(),
                    ptr_origins: [PtrOrigin::None; 16],
                    escaped_all: false,
                    escaped_min_offset: None,
                    zero_xmms: 0,
                    sp_unknown: false,
                }
            } else {
                // Gather available predecessor states (from current pass or prior iteration for back-edges).
                let avail: Vec<(u64, &FlowState)> = preds
                    .iter()
                    .filter_map(|p| {
                        next_block_out
                            .get(p)
                            .or_else(|| block_out.get(p))
                            .map(|s| (*p, s))
                    })
                    .collect();
                let mut merged = FlowState {
                    versions: live_in_ids.clone(),
                    ptr_origins: avail
                        .first()
                        .map(|(_, s)| s.ptr_origins)
                        .unwrap_or([PtrOrigin::None; 16]),
                    escaped_all: avail.iter().any(|(_, s)| s.escaped_all),
                    escaped_min_offset: avail
                        .iter()
                        .filter_map(|(_, s)| s.escaped_min_offset)
                        .min(),
                    zero_xmms: avail.iter().fold(u16::MAX, |acc, (_, s)| acc & s.zero_xmms),
                    sp_unknown: avail.iter().any(|(_, s)| s.sp_unknown),
                };
                if avail.len() > 1 {
                    for r in 0..16 {
                        if avail
                            .iter()
                            .any(|(_, s)| s.ptr_origins[r] != merged.ptr_origins[r])
                        {
                            // Conflicting pointer origins: if any holds a stack ptr, mark UnknownStack.
                            if avail
                                .iter()
                                .any(|(_, s)| s.ptr_origins[r] != PtrOrigin::None)
                            {
                                merged.ptr_origins[r] = PtrOrigin::UnknownStack;
                            } else {
                                merged.ptr_origins[r] = PtrOrigin::None;
                            }
                        }
                    }
                }
                for obj_i in 0..n_obj {
                    let incoming_pairs: Vec<(u64, u32)> =
                        avail.iter().map(|&(p, s)| (p, s.versions[obj_i])).collect();
                    if incoming_pairs.is_empty() {
                        merged.versions[obj_i] = live_in_ids[obj_i];
                    } else if incoming_pairs.len() == 1 && !loop_headers.contains(&bstart) {
                        merged.versions[obj_i] = incoming_pairs[0].1;
                    } else {
                        let first_v = incoming_pairs[0].1;
                        let all_same = incoming_pairs.iter().all(|&(_, v)| v == first_v);
                        let is_hdr = loop_headers.contains(&bstart);
                        if all_same
                            && (!is_hdr
                                || (!is_record_pass
                                    && !phi_snapshot.contains_key(&(bstart, obj_i))))
                        {
                            merged.versions[obj_i] = first_v;
                        } else {
                            let has_clob = incoming_pairs.iter().any(|&(p, v)| {
                                let table = if next_block_out.contains_key(&p) {
                                    &versions
                                } else {
                                    &prev_versions
                                };
                                version_is_clobbered(v, table)
                            }) || phi_clobber_state
                                .get(&(bstart, obj_i))
                                .copied()
                                .unwrap_or(false);
                            if versions.len() < MAX_MEMORY_SSA_VERSIONS {
                                let vid = versions.len() as u32;
                                versions.push(MemorySsaVersion {
                                    id: vid,
                                    object_id: objects[obj_i].id.clone(),
                                    block_va: bstart,
                                    site: None,
                                    kind: MemoryVersionKind::Phi,
                                    width_bits: objects[obj_i].width_bits,
                                    prev_version: None,
                                    incoming: incoming_pairs
                                        .iter()
                                        .map(|&(pred_block, version)| MemoryPhiIncoming {
                                            pred_block,
                                            version,
                                        })
                                        .collect(),
                                    has_clobber_incoming: has_clob,
                                    barrier_id: None,
                                });
                                header_phi_ids.insert((bstart, obj_i), vid);
                                if phi_snapshot.get(&(bstart, obj_i)) != Some(&incoming_pairs)
                                    || phi_clobber_state.get(&(bstart, obj_i)).copied()
                                        != Some(has_clob)
                                {
                                    phi_snapshot.insert((bstart, obj_i), incoming_pairs);
                                    phi_clobber_state.insert((bstart, obj_i), has_clob);
                                    changed = true;
                                }
                                merged.versions[obj_i] = vid;
                            } else {
                                truncated = true;
                                merged.versions[obj_i] = first_v;
                            }
                        }
                    }
                }
                merged
            };

            let Some(insns) = decoded.get(&bstart) else {
                next_block_out.insert(bstart, st);
                continue;
            };

            let push_barrier = |site: u64,
                                kind: MemoryBarrierKind,
                                detail: String,
                                invalidated: Vec<usize>,
                                surviving: Vec<usize>,
                                barriers: &mut Vec<MemoryBarrier>,
                                truncated: &mut bool,
                                record: bool|
             -> Option<u32> {
                if !record {
                    return None;
                }
                if barriers.len() >= MAX_MEMORY_BARRIERS {
                    *truncated = true;
                    return None;
                }
                let bid = barriers.len() as u32;
                let mut inv_ids: Vec<String> =
                    invalidated.iter().map(|&i| objects[i].id.clone()).collect();
                inv_ids.sort();
                inv_ids.dedup();
                let mut surv_ids: Vec<String> =
                    surviving.iter().map(|&i| objects[i].id.clone()).collect();
                surv_ids.sort();
                surv_ids.dedup();
                barriers.push(MemoryBarrier {
                    id: bid,
                    site,
                    block_va: bstart,
                    kind,
                    detail,
                    invalidated_objects: inv_ids,
                    surviving_objects: surv_ids,
                });
                Some(bid)
            };

            let clobber_objs = |indices: &[usize],
                                site: u64,
                                bid: Option<u32>,
                                st: &mut FlowState,
                                versions: &mut Vec<MemorySsaVersion>,
                                truncated: &mut bool| {
                for &oi in indices {
                    if versions.len() < MAX_MEMORY_SSA_VERSIONS {
                        let prev = st.versions[oi];
                        let vid = versions.len() as u32;
                        versions.push(MemorySsaVersion {
                            id: vid,
                            object_id: objects[oi].id.clone(),
                            block_va: bstart,
                            site: Some(site),
                            kind: MemoryVersionKind::Clobber,
                            width_bits: objects[oi].width_bits,
                            prev_version: Some(prev),
                            incoming: Vec::new(),
                            has_clobber_incoming: false,
                            barrier_id: bid,
                        });
                        st.versions[oi] = vid;
                    } else {
                        *truncated = true;
                    }
                }
            };

            for bi in insns {
                let va = bi.va;
                let ins = &bi.ins;

                // Track UnknownSp stop site once.
                if let Some((ub, uv, ref reason)) = cfg.unknown_sp_site
                    && va == uv
                    && bstart == ub
                    && !emitted_unknown_sp_barrier
                {
                    emitted_unknown_sp_barrier = true;
                    st.sp_unknown = true;
                    st.escaped_all = true;
                    let all: Vec<usize> = (0..n_obj).collect();
                    let bid = push_barrier(
                        va,
                        MemoryBarrierKind::UnknownSp,
                        reason.clone(),
                        all.clone(),
                        Vec::new(),
                        &mut barriers,
                        &mut truncated,
                        is_record_pass,
                    );
                    if is_record_pass && let Some(id) = bid {
                        for &oi in &all {
                            obj_barrier_ids[oi].insert(id);
                            obj_unknown_sp[oi] = true;
                        }
                    }
                    clobber_objs(&all, va, bid, &mut st, &mut versions, &mut truncated);
                    continue;
                }

                // Track zeroing XMM instructions (`xorps/xorpd/pxor xmm, xmm`).
                if is_zeroing_xmm_insn(ins) {
                    st.zero_xmms |= 1u16 << ins.op0_register().number();
                    continue;
                } else if ins.op0_kind() == OpKind::Register && ins.op0_register().is_xmm() {
                    st.zero_xmms &= !(1u16 << ins.op0_register().number());
                }

                let Some(fst) = bi.frame_before.as_ref() else {
                    continue;
                };
                let bp_active = fst.bp.is_some();

                // Check calls BEFORE housekeeping skip!
                if matches!(ins.code(), Code::Call_rel32_64 | Code::Call_rm64) {
                    // M1: Check if any pure-callee input register holds a stack pointer.
                    let arg_regs: &[usize] = if pe {
                        &[1, 2, 8, 9]
                    } else {
                        &[7, 6, 2, 1, 8, 9]
                    };
                    let pure_mask = if ins.code() == Code::Call_rel32_64 {
                        pure_call_inputs.get(&ins.near_branch_target()).copied()
                    } else {
                        None
                    };
                    let is_pure = pure_mask.is_some();
                    let passes_stack_ptr = pure_mask.is_some_and(|mask| {
                        arg_regs.iter().any(|&r| {
                            (mask & (1u16 << r)) != 0 && st.ptr_origins[r] != PtrOrigin::None
                        })
                    });
                    if is_pure && passes_stack_ptr {
                        // Fail closed: passing a stack pointer into even a pure leaf
                        // can leak or return an alias to the frame.
                        st.escaped_all = true;
                        let all: Vec<usize> = (0..n_obj).collect();
                        let bid = push_barrier(
                            va,
                            MemoryBarrierKind::EscapeSpCopy,
                            "stack pointer passed to pure call".into(),
                            all.clone(),
                            Vec::new(),
                            &mut barriers,
                            &mut truncated,
                            is_record_pass,
                        );
                        if is_record_pass && let Some(id) = bid {
                            for &oi in &all {
                                obj_barrier_ids[oi].insert(id);
                                obj_escape_sites[oi].insert(va);
                                obj_escaped_sp[oi] = true;
                            }
                        }
                        clobber_objs(&all, va, bid, &mut st, &mut versions, &mut truncated);
                    } else if !is_pure {
                        let invalidated: Vec<usize> = if st.escaped_all {
                            (0..n_obj).collect()
                        } else if let Some(off) = st.escaped_min_offset {
                            (0..n_obj).filter(|&i| objects[i].end > off).collect()
                        } else {
                            Vec::new()
                        };
                        let surviving: Vec<usize> =
                            (0..n_obj).filter(|i| !invalidated.contains(i)).collect();
                        let detail = if st.escaped_all {
                            "unverified call after full-frame escape".into()
                        } else if let Some(off) = st.escaped_min_offset {
                            format!("unverified call with escaped stack >= {off:+}")
                        } else {
                            "unverified call with no escaped stack objects".into()
                        };
                        let bid = push_barrier(
                            va,
                            MemoryBarrierKind::UnknownCall,
                            detail,
                            invalidated.clone(),
                            surviving,
                            &mut barriers,
                            &mut truncated,
                            is_record_pass,
                        );
                        if is_record_pass && let Some(id) = bid {
                            for &oi in &invalidated {
                                obj_barrier_ids[oi].insert(id);
                            }
                        }
                        if !invalidated.is_empty() {
                            clobber_objs(
                                &invalidated,
                                va,
                                bid,
                                &mut st,
                                &mut versions,
                                &mut truncated,
                            );
                        }
                    }
                    // Clobber volatile GPR pointer origins on call; taint RAX if a
                    // stack pointer was passed to a pure call.
                    let volatile: &[usize] = if pe {
                        &[0, 1, 2, 8, 9, 10, 11]
                    } else {
                        &[0, 1, 2, 6, 7, 8, 9, 10, 11]
                    };
                    for &r in volatile {
                        st.ptr_origins[r] = PtrOrigin::None;
                    }
                    if is_pure && passes_stack_ptr {
                        st.ptr_origins[0] = PtrOrigin::UnknownStack;
                    }
                    continue;
                }

                // Check `push rsp` or `push active_rbp` as full-frame escape.
                if matches!(ins.code(), Code::Push_r64)
                    && ins.op0_kind() == OpKind::Register
                    && (ins.op0_register() == Register::RSP
                        || (bp_active && ins.op0_register() == Register::RBP))
                {
                    st.escaped_all = true;
                    let all: Vec<usize> = (0..n_obj).collect();
                    let bid = push_barrier(
                        va,
                        MemoryBarrierKind::EscapeSpCopy,
                        "stack/frame pointer pushed".into(),
                        all.clone(),
                        Vec::new(),
                        &mut barriers,
                        &mut truncated,
                        is_record_pass,
                    );
                    if is_record_pass && let Some(id) = bid {
                        for &oi in &all {
                            obj_barrier_ids[oi].insert(id);
                            obj_escape_sites[oi].insert(va);
                            obj_escaped_sp[oi] = true;
                        }
                    }
                    clobber_objs(&all, va, bid, &mut st, &mut versions, &mut truncated);
                    continue;
                }

                if is_frame_housekeeping(ins) {
                    continue;
                }

                // Check `lea r64/r32, [rsp/rbp + ...]`
                if matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m)
                    && (ins.memory_base() == Register::RSP
                        || ins.memory_index() == Register::RSP
                        || (bp_active
                            && (ins.memory_base() == Register::RBP
                                || ins.memory_index() == Register::RBP)))
                {
                    if ins.memory_index() != Register::None {
                        st.escaped_all = true;
                        let all: Vec<usize> = (0..n_obj).collect();
                        let bid = push_barrier(
                            va,
                            MemoryBarrierKind::UnknownIndex,
                            "indexed lea on stack/frame pointer".into(),
                            all.clone(),
                            Vec::new(),
                            &mut barriers,
                            &mut truncated,
                            is_record_pass,
                        );
                        if is_record_pass && let Some(id) = bid {
                            for &oi in &all {
                                obj_barrier_ids[oi].insert(id);
                                obj_escape_sites[oi].insert(va);
                                obj_unknown_idx[oi] = true;
                            }
                        }
                        clobber_objs(&all, va, bid, &mut st, &mut versions, &mut truncated);
                    } else if ins.code() == Code::Lea_r64_m
                        && let Some(off) = normalized_stack_offset(fst, ins, pe)
                    {
                        let dst = ins.op0_register().full_register().number();
                        if dst < 16 {
                            st.ptr_origins[dst] = PtrOrigin::Fixed(off);
                        }
                        st.escaped_min_offset =
                            Some(st.escaped_min_offset.map_or(off, |cur| cur.min(off)));
                        let invalidated: Vec<usize> =
                            (0..n_obj).filter(|&i| objects[i].end > off).collect();
                        let surviving: Vec<usize> =
                            (0..n_obj).filter(|&i| objects[i].end <= off).collect();
                        let bid = push_barrier(
                            va,
                            MemoryBarrierKind::EscapeLea,
                            format!("lea stack address at entry rsp {off:+}"),
                            invalidated.clone(),
                            surviving,
                            &mut barriers,
                            &mut truncated,
                            is_record_pass,
                        );
                        if is_record_pass && let Some(id) = bid {
                            for &oi in &invalidated {
                                obj_barrier_ids[oi].insert(id);
                                obj_escape_sites[oi].insert(va);
                                obj_escaped_lea[oi] = true;
                            }
                        }
                    } else {
                        // `lea r32, [rsp+...]` or unnormalized/overflowed offset -> full escape.
                        st.escaped_all = true;
                        let all: Vec<usize> = (0..n_obj).collect();
                        let bid = push_barrier(
                            va,
                            MemoryBarrierKind::EscapeSpCopy,
                            "non-64-bit or unnormalized stack address escape".into(),
                            all.clone(),
                            Vec::new(),
                            &mut barriers,
                            &mut truncated,
                            is_record_pass,
                        );
                        if is_record_pass && let Some(id) = bid {
                            for &oi in &all {
                                obj_barrier_ids[oi].insert(id);
                                obj_escape_sites[oi].insert(va);
                                obj_escaped_sp[oi] = true;
                            }
                        }
                        clobber_objs(&all, va, bid, &mut st, &mut versions, &mut truncated);
                    }
                    continue;
                }

                // Check indexed `[rsp/rbp + idx*s + d]`.
                if ins.memory_index() != Register::None
                    && (ins.memory_base() == Register::RSP
                        || (bp_active && ins.memory_base() == Register::RBP))
                {
                    let info = factory.info(ins);
                    let is_write = info
                        .used_memory()
                        .iter()
                        .any(|m| frames::writes(m.access()));
                    if is_write {
                        st.escaped_all = true;
                    }
                    let invalidated: Vec<usize> = if is_write {
                        (0..n_obj).collect()
                    } else {
                        Vec::new()
                    };
                    let surviving: Vec<usize> = if is_write {
                        Vec::new()
                    } else {
                        (0..n_obj).collect()
                    };
                    let bid = push_barrier(
                        va,
                        MemoryBarrierKind::UnknownIndex,
                        if is_write {
                            "indexed stack write invalidates all objects".into()
                        } else {
                            "indexed stack read".into()
                        },
                        invalidated.clone(),
                        surviving,
                        &mut barriers,
                        &mut truncated,
                        is_record_pass,
                    );
                    if is_record_pass && let Some(id) = bid {
                        for &oi in &invalidated {
                            obj_barrier_ids[oi].insert(id);
                            obj_unknown_idx[oi] = true;
                        }
                    }
                    if is_write {
                        clobber_objs(
                            &invalidated,
                            va,
                            bid,
                            &mut st,
                            &mut versions,
                            &mut truncated,
                        );
                    } else if is_record_pass && !objects.is_empty() {
                        // S4: Record an explicit UnknownIndex use for indexed stack reads.
                        let oi = 0usize;
                        if uses.len() < MAX_MEMORY_SSA_USES {
                            uses.push(MemorySsaUse {
                                site: va,
                                block_va: bstart,
                                object_id: objects[oi].id.clone(),
                                offset: objects[oi].start,
                                width_bits: (ins.memory_size().size() as u16) * 8,
                                reaching_version: st.versions[oi],
                                status: MemoryUseStatus::UnknownIndex,
                            });
                        } else {
                            truncated = true;
                        }
                    }
                    continue;
                }

                // Check `mov reg, rsp` or other direct read of RSP / active RBP.
                let (reads_rsp, reads_active_bp) = {
                    let info = factory.info(ins);
                    let rr = info.used_registers().iter().any(|u| {
                        u.register().full_register() == Register::RSP && reads_access(u.access())
                    });
                    let rbp = bp_active
                        && info.used_registers().iter().any(|u| {
                            u.register().full_register() == Register::RBP
                                && reads_access(u.access())
                        });
                    (rr, rbp)
                };
                if (reads_rsp
                    && !is_allowed_rsp_frame_op(ins)
                    && !is_plain_mem_base(ins, Register::RSP))
                    || (reads_active_bp
                        && !is_allowed_rsp_frame_op(ins)
                        && !is_plain_mem_base(ins, Register::RBP))
                {
                    st.escaped_all = true;
                    if ins.op0_kind() == OpKind::Register && ins.op0_register().is_gpr64() {
                        let dst = ins.op0_register().full_register().number();
                        if dst < 16 {
                            st.ptr_origins[dst] = PtrOrigin::UnknownStack;
                        }
                    }
                    let all: Vec<usize> = (0..n_obj).collect();
                    let bid = push_barrier(
                        va,
                        MemoryBarrierKind::EscapeSpCopy,
                        "stack/frame pointer copied or leaked".into(),
                        all.clone(),
                        Vec::new(),
                        &mut barriers,
                        &mut truncated,
                        is_record_pass,
                    );
                    if is_record_pass && let Some(id) = bid {
                        for &oi in &all {
                            obj_barrier_ids[oi].insert(id);
                            obj_escape_sites[oi].insert(va);
                            obj_escaped_sp[oi] = true;
                        }
                    }
                    clobber_objs(&all, va, bid, &mut st, &mut versions, &mut truncated);
                    continue;
                }

                // M5: Fail closed on wide/unnormalized stack writes (e.g. 32B AVX `vmovdqu`, x87 `fstp`).
                if (ins.memory_base() == Register::RSP
                    || (bp_active && ins.memory_base() == Register::RBP))
                    && {
                        let info = factory.info(ins);
                        info.used_memory()
                            .iter()
                            .any(|m| frames::writes(m.access()))
                    }
                    && normalized_stack_interval(fst, ins, pe).is_none()
                {
                    let size = ins.memory_size().size() as i64;
                    let bounded = normalized_stack_offset(fst, ins, pe).and_then(|start| {
                        if size > 0 {
                            let end = i64::from(start).checked_add(size)?;
                            Some((start, end))
                        } else {
                            None
                        }
                    });
                    if let Some((start, end64)) = bounded {
                        let affected: Vec<usize> = (0..n_obj)
                            .filter(|&i| {
                                i64::from(objects[i].start) < end64 && start < objects[i].end
                            })
                            .collect();
                        if !affected.is_empty() {
                            let surviving: Vec<usize> =
                                (0..n_obj).filter(|i| !affected.contains(i)).collect();
                            let bid = push_barrier(
                                va,
                                MemoryBarrierKind::PartialOverlap,
                                format!(
                                    "wide/unnormalized stack write [{start:+}, {end64:+}) ({}B)",
                                    size
                                ),
                                affected.clone(),
                                surviving,
                                &mut barriers,
                                &mut truncated,
                                is_record_pass,
                            );
                            if is_record_pass && let Some(id) = bid {
                                for &oi in &affected {
                                    obj_barrier_ids[oi].insert(id);
                                    obj_overlapped[oi] = true;
                                }
                            }
                            clobber_objs(
                                &affected,
                                va,
                                bid,
                                &mut st,
                                &mut versions,
                                &mut truncated,
                            );
                        } else {
                            st.escaped_all = true;
                            let all: Vec<usize> = (0..n_obj).collect();
                            let bid = push_barrier(
                                va,
                                MemoryBarrierKind::UnknownIndex,
                                format!(
                                    "unnormalized stack write ({}B) invalidates all objects",
                                    size
                                ),
                                all.clone(),
                                Vec::new(),
                                &mut barriers,
                                &mut truncated,
                                is_record_pass,
                            );
                            if is_record_pass && let Some(id) = bid {
                                for &oi in &all {
                                    obj_barrier_ids[oi].insert(id);
                                    obj_unknown_idx[oi] = true;
                                }
                            }
                            clobber_objs(&all, va, bid, &mut st, &mut versions, &mut truncated);
                        }
                    } else {
                        st.escaped_all = true;
                        let all: Vec<usize> = (0..n_obj).collect();
                        let bid = push_barrier(
                            va,
                            MemoryBarrierKind::UnknownIndex,
                            "unbounded stack write invalidates all objects".into(),
                            all.clone(),
                            Vec::new(),
                            &mut barriers,
                            &mut truncated,
                            is_record_pass,
                        );
                        if is_record_pass && let Some(id) = bid {
                            for &oi in &all {
                                obj_barrier_ids[oi].insert(id);
                                obj_unknown_idx[oi] = true;
                            }
                        }
                        clobber_objs(&all, va, bid, &mut st, &mut versions, &mut truncated);
                    }
                    continue;
                }

                // Check plain stack memory access `[rsp/rbp + disp]`.
                if (ins.memory_base() == Register::RSP
                    || (bp_active && ins.memory_base() == Register::RBP))
                    && let Some(kind) = classify_stack_access(ins, &mut factory, st.zero_xmms)
                    && let Some((start, end, width_bits)) = normalized_stack_interval(fst, ins, pe)
                {
                    // Helper state: capture tainted-pointer reads/writes BEFORE any early `continue;`.
                    let (reads_tainted_on_stack, written_gprs_on_stack) = {
                        let info = factory.info(ins);
                        let mut reads_t = false;
                        let mut written = Vec::new();
                        for u in info.used_registers() {
                            let r = u.register().full_register();
                            if r.is_gpr() && r.number() < 16 {
                                if reads_access(u.access())
                                    && st.ptr_origins[r.number()] != PtrOrigin::None
                                {
                                    reads_t = true;
                                }
                                if frames::writes(u.access()) {
                                    written.push(r.number());
                                }
                            }
                        }
                        (reads_t, written)
                    };
                    let apply_stack_ptr_update =
                        |st: &mut FlowState,
                         barriers: &mut Vec<MemoryBarrier>,
                         versions: &mut Vec<MemorySsaVersion>,
                         truncated: &mut bool,
                         obj_barrier_ids: &mut [BTreeSet<u32>],
                         obj_escape_sites: &mut [BTreeSet<u64>],
                         obj_escaped_sp: &mut [bool]| {
                            if reads_tainted_on_stack {
                                st.escaped_all = true;
                                let all: Vec<usize> = (0..n_obj).collect();
                                let bid = push_barrier(
                                    va,
                                    MemoryBarrierKind::EscapeSpCopy,
                                    "stack pointer stored to or combined with stack slot".into(),
                                    all.clone(),
                                    Vec::new(),
                                    barriers,
                                    truncated,
                                    is_record_pass,
                                );
                                if is_record_pass && let Some(id) = bid {
                                    for &oi in &all {
                                        obj_barrier_ids[oi].insert(id);
                                        obj_escape_sites[oi].insert(va);
                                        obj_escaped_sp[oi] = true;
                                    }
                                }
                                clobber_objs(&all, va, bid, st, versions, truncated);
                            }
                            for r in &written_gprs_on_stack {
                                st.ptr_origins[*r] = PtrOrigin::None;
                            }
                        };
                    // Find exact object & any partial overlaps.
                    let exact = obj_index.get(&(start, end)).copied();
                    let partial: Vec<usize> = (0..n_obj)
                        .filter(|&i| {
                            overlaps(start, end, objects[i].start, objects[i].end)
                                && (objects[i].start, objects[i].end) != (start, end)
                        })
                        .collect();
                    if !partial.is_empty() {
                        let mut affected = partial.clone();
                        if let Some(ei) = exact {
                            affected.push(ei);
                            affected.sort_unstable();
                            affected.dedup();
                        }
                        let surviving: Vec<usize> =
                            (0..n_obj).filter(|i| !affected.contains(i)).collect();
                        let bid = push_barrier(
                            va,
                            MemoryBarrierKind::PartialOverlap,
                            format!(
                                "partial overlap on stack [{start:+}, {end:+}) ({width_bits}-bit)"
                            ),
                            affected.clone(),
                            surviving,
                            &mut barriers,
                            &mut truncated,
                            is_record_pass,
                        );
                        if is_record_pass && let Some(id) = bid {
                            for &oi in &affected {
                                obj_barrier_ids[oi].insert(id);
                                obj_overlapped[oi] = true;
                            }
                        }
                        if matches!(
                            kind,
                            StackAccessKind::Write
                                | StackAccessKind::Rmw
                                | StackAccessKind::ZeroFill
                        ) {
                            clobber_objs(
                                &affected,
                                va,
                                bid,
                                &mut st,
                                &mut versions,
                                &mut truncated,
                            );
                        }
                        if let Some(ei) = exact
                            && matches!(kind, StackAccessKind::Read | StackAccessKind::Rmw)
                            && is_record_pass
                        {
                            obj_read_sites[ei].insert(va);
                            if uses.len() < MAX_MEMORY_SSA_USES {
                                uses.push(MemorySsaUse {
                                    site: va,
                                    block_va: bstart,
                                    object_id: objects[ei].id.clone(),
                                    offset: start,
                                    width_bits,
                                    reaching_version: st.versions[ei],
                                    status: MemoryUseStatus::PartialOverlap,
                                });
                            } else {
                                truncated = true;
                            }
                        }
                        apply_stack_ptr_update(
                            &mut st,
                            &mut barriers,
                            &mut versions,
                            &mut truncated,
                            &mut obj_barrier_ids,
                            &mut obj_escape_sites,
                            &mut obj_escaped_sp,
                        );
                        continue;
                    }
                    if let Some(ei) = exact {
                        if matches!(kind, StackAccessKind::Read | StackAccessKind::Rmw)
                            && is_record_pass
                        {
                            obj_read_sites[ei].insert(va);
                            let reach = st.versions[ei];
                            let vkind = versions.get(reach as usize).map(|v| v.kind);
                            let status = if st.sp_unknown {
                                MemoryUseStatus::UnknownSp
                            } else if obj_overlapped[ei] {
                                MemoryUseStatus::PartialOverlap
                            } else if version_is_clobbered(reach, &versions) {
                                MemoryUseStatus::Clobbered
                            } else if vkind == Some(MemoryVersionKind::LiveIn) {
                                MemoryUseStatus::LiveInUninitialized
                            } else {
                                MemoryUseStatus::Resolved
                            };
                            if uses.len() < MAX_MEMORY_SSA_USES {
                                uses.push(MemorySsaUse {
                                    site: va,
                                    block_va: bstart,
                                    object_id: objects[ei].id.clone(),
                                    offset: start,
                                    width_bits,
                                    reaching_version: reach,
                                    status,
                                });
                            } else {
                                truncated = true;
                            }
                        }
                        if matches!(
                            kind,
                            StackAccessKind::Write
                                | StackAccessKind::Rmw
                                | StackAccessKind::ZeroFill
                        ) {
                            if is_record_pass {
                                obj_def_sites[ei].insert(va);
                            }
                            if versions.len() < MAX_MEMORY_SSA_VERSIONS {
                                let prev = st.versions[ei];
                                let vid = versions.len() as u32;
                                let vkind = match kind {
                                    StackAccessKind::Rmw => MemoryVersionKind::Rmw,
                                    StackAccessKind::ZeroFill => MemoryVersionKind::ZeroFill,
                                    _ => MemoryVersionKind::Store,
                                };
                                versions.push(MemorySsaVersion {
                                    id: vid,
                                    object_id: objects[ei].id.clone(),
                                    block_va: bstart,
                                    site: Some(va),
                                    kind: vkind,
                                    width_bits,
                                    prev_version: Some(prev),
                                    incoming: Vec::new(),
                                    has_clobber_incoming: false,
                                    barrier_id: None,
                                });
                                st.versions[ei] = vid;
                            } else {
                                truncated = true;
                            }
                        }
                    }
                    apply_stack_ptr_update(
                        &mut st,
                        &mut barriers,
                        &mut versions,
                        &mut truncated,
                        &mut obj_barrier_ids,
                        &mut obj_escape_sites,
                        &mut obj_escaped_sp,
                    );
                    continue;
                }

                // Non-stack, non-RIP memory write (`IndirectStore`).
                let info = factory.info(ins);
                let mems = info.used_memory();
                let is_indirect_write = mems.iter().any(|m| {
                    frames::writes(m.access())
                        && m.base() != Register::RIP
                        && m.base() != Register::RSP
                        && !(bp_active && m.base() == Register::RBP)
                });
                if is_indirect_write && (st.escaped_all || st.escaped_min_offset.is_some()) {
                    let invalidated: Vec<usize> = if st.escaped_all {
                        (0..n_obj).collect()
                    } else if let Some(off) = st.escaped_min_offset {
                        (0..n_obj).filter(|&i| objects[i].end > off).collect()
                    } else {
                        Vec::new()
                    };
                    let surviving: Vec<usize> =
                        (0..n_obj).filter(|i| !invalidated.contains(i)).collect();
                    let bid = push_barrier(
                        va,
                        MemoryBarrierKind::IndirectStore,
                        if st.escaped_all {
                            "indirect store after full-frame escape".into()
                        } else {
                            format!(
                                "indirect store may alias escaped stack >= {:+}",
                                st.escaped_min_offset.unwrap_or(0)
                            )
                        },
                        invalidated.clone(),
                        surviving,
                        &mut barriers,
                        &mut truncated,
                        is_record_pass,
                    );
                    if is_record_pass && let Some(id) = bid {
                        for &oi in &invalidated {
                            obj_barrier_ids[oi].insert(id);
                        }
                    }
                    if !invalidated.is_empty() {
                        clobber_objs(
                            &invalidated,
                            va,
                            bid,
                            &mut st,
                            &mut versions,
                            &mut truncated,
                        );
                    }
                }

                // M1: Propagate `ptr_origins` strictly and fail closed on ANY unsafe use
                // (downward/non-constant arithmetic, `lea rdi, [rax-8]`, narrowing `mov eax, eax`,
                // `xchg`, storing a tainted stack pointer to memory, etc.).
                let is_safe_mov64 = plain(ins)
                    && matches!(ins.code(), Code::Mov_r64_rm64 | Code::Mov_rm64_r64)
                    && ins.op0_kind() == OpKind::Register
                    && ins.op0_register().is_gpr64()
                    && ins.op1_kind() == OpKind::Register
                    && ins.op1_register().is_gpr64();
                let is_safe_add_nonneg = plain(ins)
                    && matches!(ins.code(), Code::Add_rm64_imm8 | Code::Add_rm64_imm32)
                    && ins.op0_kind() == OpKind::Register
                    && ins.op0_register().is_gpr64()
                    && {
                        let imm = if ins.code() == Code::Add_rm64_imm8 {
                            ins.immediate8to64()
                        } else {
                            ins.immediate32to64()
                        };
                        imm >= 0
                    };
                let is_safe_lea_nonneg = plain(ins)
                    && ins.code() == Code::Lea_r64_m
                    && ins.op0_kind() == OpKind::Register
                    && ins.op0_register().is_gpr64()
                    && ins.op0_register() != Register::RSP
                    && ins.memory_index() == Register::None
                    && ins.memory_base().is_gpr64()
                    && (ins.memory_displacement64() as i64) >= 0;
                let is_safe_mem_base_nonneg = plain(ins)
                    && !matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m)
                    && ins.memory_index() == Register::None
                    && ins.memory_base().is_gpr64()
                    && (ins.memory_displacement64() as i64) >= 0
                    && !info.used_registers().iter().any(|u| {
                        let r = u.register().full_register();
                        r.is_gpr()
                            && r.number() < 16
                            && st.ptr_origins[r.number()] != PtrOrigin::None
                            && r != ins.memory_base().full_register()
                            && reads_access(u.access())
                    });
                let reads_tainted_ptr = info.used_registers().iter().any(|u| {
                    let r = u.register().full_register();
                    r.is_gpr()
                        && r.number() < 16
                        && st.ptr_origins[r.number()] != PtrOrigin::None
                        && reads_access(u.access())
                });
                let unsafe_tainted_use = reads_tainted_ptr
                    && !(is_safe_mov64
                        || is_safe_add_nonneg
                        || is_safe_lea_nonneg
                        || is_safe_mem_base_nonneg);
                if unsafe_tainted_use {
                    st.escaped_all = true;
                    let all: Vec<usize> = (0..n_obj).collect();
                    let bid = push_barrier(
                        va,
                        MemoryBarrierKind::EscapeSpCopy,
                        "unsafe arithmetic, truncation, or leak of stack pointer".into(),
                        all.clone(),
                        Vec::new(),
                        &mut barriers,
                        &mut truncated,
                        is_record_pass,
                    );
                    if is_record_pass && let Some(id) = bid {
                        for &oi in &all {
                            obj_barrier_ids[oi].insert(id);
                            obj_escape_sites[oi].insert(va);
                            obj_escaped_sp[oi] = true;
                        }
                    }
                    clobber_objs(&all, va, bid, &mut st, &mut versions, &mut truncated);
                }

                if is_safe_mov64 {
                    let dst = ins.op0_register().full_register().number();
                    let src = ins.op1_register().full_register().number();
                    if dst < 16 {
                        st.ptr_origins[dst] = if src < 16 {
                            st.ptr_origins[src]
                        } else {
                            PtrOrigin::None
                        };
                    }
                } else if is_safe_add_nonneg {
                    let dst = ins.op0_register().full_register().number();
                    let imm = if ins.code() == Code::Add_rm64_imm8 {
                        ins.immediate8to64()
                    } else {
                        ins.immediate32to64()
                    };
                    if dst < 16 {
                        st.ptr_origins[dst] = match st.ptr_origins[dst] {
                            PtrOrigin::Fixed(o) => {
                                if let Some(next) = i64::from(o).checked_add(imm)
                                    && let Ok(n32) = i32::try_from(next)
                                    && n32 < 0
                                {
                                    PtrOrigin::Fixed(n32)
                                } else {
                                    st.escaped_all = true;
                                    PtrOrigin::UnknownStack
                                }
                            }
                            other => other,
                        };
                    }
                } else if is_safe_lea_nonneg {
                    let dst = ins.op0_register().full_register().number();
                    let base = ins.memory_base().full_register().number();
                    let disp = ins.memory_displacement64() as i64;
                    if dst < 16 {
                        let base_origin = if base < 16 {
                            st.ptr_origins[base]
                        } else {
                            PtrOrigin::None
                        };
                        st.ptr_origins[dst] = match base_origin {
                            PtrOrigin::Fixed(o) => {
                                if let Some(next) = i64::from(o).checked_add(disp)
                                    && let Ok(n32) = i32::try_from(next)
                                    && n32 < 0
                                {
                                    PtrOrigin::Fixed(n32)
                                } else {
                                    st.escaped_all = true;
                                    PtrOrigin::UnknownStack
                                }
                            }
                            other => other,
                        };
                    }
                } else {
                    for u in info.used_registers() {
                        if frames::writes(u.access()) && u.register().is_gpr() {
                            let r = u.register().full_register().number();
                            if r < 16 {
                                st.ptr_origins[r] = PtrOrigin::None;
                            }
                        }
                    }
                }
            }

            if block_out.get(&bstart) != Some(&st) {
                changed = true;
            }
            if st.escaped_all {
                final_escaped_all = true;
            }
            if let Some(m) = st.escaped_min_offset {
                final_escaped_min = Some(final_escaped_min.map_or(m, |cur| cur.min(m)));
            }
            next_block_out.insert(bstart, st);
        }

        if is_record_pass {
            break;
        }
        prev_versions = versions.clone();
        block_out = next_block_out;
        if !changed {
            converged = true;
        }
    }

    // M2: Fail closed if Memory SSA fixed-point did not converge.
    if non_converged {
        let mut all_ids: Vec<String> = objects.iter().map(|o| o.id.clone()).collect();
        all_ids.sort();
        all_ids.dedup();
        let bid = barriers.len() as u32;
        if barriers.len() < MAX_MEMORY_BARRIERS {
            barriers.push(MemoryBarrier {
                id: bid,
                site: graph.root,
                block_va: graph.root,
                kind: MemoryBarrierKind::UnknownSp,
                detail: "memory SSA iteration limit reached".into(),
                invalidated_objects: all_ids,
                surviving_objects: Vec::new(),
            });
            for oi in 0..n_obj {
                obj_barrier_ids[oi].insert(bid);
                obj_unknown_sp[oi] = true;
            }
        }
    }

    // Finalize object metadata, status, provenance, and `survives_barriers` (M6).
    for (i, o) in objects.iter_mut().enumerate() {
        o.def_sites = obj_def_sites[i].iter().copied().collect();
        o.read_sites = obj_read_sites[i].iter().copied().collect();
        o.escape_sites = obj_escape_sites[i].iter().copied().collect();
        o.barrier_ids = obj_barrier_ids[i].iter().copied().collect();

        if non_converged || obj_unknown_sp[i] || !cfg.frame_balanced {
            o.status = StackObjectStatus::BarrierInvalidated;
            o.provenance = "unknown_sp".into();
        } else if obj_unknown_idx[i] {
            o.status = StackObjectStatus::BarrierInvalidated;
            o.provenance = "unknown_index".into();
        } else if obj_overlapped[i] {
            o.status = StackObjectStatus::Overlapping;
            o.provenance = "partial_overlap".into();
        } else if obj_escaped_sp[i] {
            o.status = StackObjectStatus::Escaped;
            o.provenance = "escaped_via_sp_copy".into();
        } else if obj_escaped_lea[i] {
            o.status = StackObjectStatus::Escaped;
            o.provenance = "escaped_via_lea".into();
        } else if !o.barrier_ids.is_empty() {
            o.status = StackObjectStatus::BarrierInvalidated;
            o.provenance = if final_escaped_all {
                "escaped_via_sp_copy".into()
            } else {
                "escaped_via_lea".into()
            };
        } else if promoted_offsets.contains(&o.start) {
            o.status = StackObjectStatus::LocalPromoted;
            o.provenance =
                if !final_escaped_all && final_escaped_min.is_some_and(|off| o.end <= off) {
                    "disjoint_below_escaped_object".into()
                } else {
                    "frame_local".into()
                };
        } else {
            o.status = StackObjectStatus::LocalTracked;
            o.provenance =
                if !final_escaped_all && final_escaped_min.is_some_and(|off| o.end <= off) {
                    "disjoint_below_escaped_object".into()
                } else {
                    "frame_local".into()
                };
        }

        o.survives_barriers = o.barrier_ids.is_empty()
            && !final_escaped_all
            && cfg.frame_balanced
            && !truncated
            && matches!(
                o.status,
                StackObjectStatus::LocalPromoted | StackObjectStatus::LocalTracked
            );
    }

    if objects.is_empty() && barriers.is_empty() {
        return None;
    }

    Some(StackMemoryReport {
        root: graph.root,
        abi: if pe { "win64" } else { "sysv_amd64" }.into(),
        frame_balanced: cfg.frame_balanced,
        escaped_all: final_escaped_all,
        escaped_min_offset: final_escaped_min,
        objects,
        versions,
        uses,
        barriers,
        truncated,
    })
}

/// Extract verified pure register-only call targets from a [`SummaryStore`].
#[allow(dead_code)]
pub fn pure_call_targets(
    summaries: &std::collections::BTreeMap<u64, CallSummary>,
) -> BTreeSet<u64> {
    summaries
        .iter()
        .filter(|(_, s)| {
            s.status == SummaryStatus::Verified
                && s.analysis_version == crate::semantics::ANALYSIS_VERSION
                && !s.has_memory_write_barrier()
        })
        .map(|(&va, _)| va)
        .collect()
}

/// Deterministically discover verified pure register-only direct call targets
/// referenced by root-owned blocks of `graph`, without requiring an external
/// [`SummaryStore`]. Bounded to at most 64 unique targets; skips self-recursion,
/// PLT thunks, and GOT import stubs.
pub(crate) fn compute_pure_call_inputs(
    image: &Image<'_>,
    graph: &Structure,
    boundaries: Option<&BoundaryIndex>,
    pe: bool,
) -> BTreeMap<u64, u16> {
    const MAX_PURE_CALL_TARGETS: usize = 64;
    let cfg = collect_root_cfg(graph, Some(image), boundaries, pe);
    let plt_thunks = boundaries.map(|b| b.plt_thunks());
    let mut targets = BTreeSet::new();
    for &bstart in &cfg.blocks {
        let Some(&(_, blast)) = cfg.block_map.get(&bstart) else {
            continue;
        };
        for (&va, line) in graph.lines.range(bstart..=blast) {
            let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
            if ins.code() != Code::Call_rel32_64 {
                continue;
            }
            let target = ins.near_branch_target();
            if target == graph.root {
                continue;
            }
            if plt_thunks.is_some_and(|m| m.contains_key(&target))
                || boundaries.is_some_and(|b| b.got_stub_import(image, target).is_some())
            {
                continue;
            }
            if targets.len() >= MAX_PURE_CALL_TARGETS {
                break;
            }
            targets.insert(target);
        }
        if targets.len() >= MAX_PURE_CALL_TARGETS {
            break;
        }
    }
    let budget = crate::semantics::SummaryBudget::default();
    let mut out = BTreeMap::new();
    for target in targets {
        let summary = crate::semantics::summaries::summarize_single_callee(image, target, budget);
        if summary.status == SummaryStatus::Verified && !summary.has_memory_write_barrier() {
            let input_mask = summary.inputs.iter().fold(0u16, |acc, inp| {
                if inp.slot < 16 {
                    acc | (1u16 << inp.slot)
                } else {
                    acc
                }
            });
            out.insert(target, input_mask);
        }
    }
    out
}
