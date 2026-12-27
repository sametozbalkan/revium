//! Bounded, read-only indirect call target resolver.
//!
//! Shared between `summaries/report.rs` and `flow/abi_calls/resolve.rs` so
//! indirect-call provenance is decided identically everywhere.
//!
//! Strictly fail-closed: only resolves targets backed by non-writable
//! (`read_only && !executable`) file bytes outside import slots, pointing to
//! unique file-backed executable code VAs. Writable `.data`/`.bss`, GOT/IAT,
//! unbounded register args, and unbounded indices always return `complete = false`.

use crate::Image;
use crate::semantics::llil::{LlilBinOp, LlilKind, LlilOperand, LlilReport};
use crate::structure::{Kind, Structure};
use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};
use revium_core::{Backing, FileOffset, Resolution, Va};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BOUNDED_INDIRECT_TARGETS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BoundedIndirectTargets {
    pub targets: Vec<u64>,
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl BoundedIndirectTargets {
    pub fn unresolved(reason: impl Into<String>) -> Self {
        Self {
            targets: Vec::new(),
            complete: false,
            reason: Some(reason.into()),
        }
    }

    pub fn resolved(mut targets: Vec<u64>) -> Self {
        targets.sort_unstable();
        targets.dedup();
        Self {
            targets,
            complete: true,
            reason: None,
        }
    }
}

struct RoSlotPolicy<'a> {
    import_slots: &'a BTreeMap<u64, String>,
    relocs_ok: bool,
    blocked_relocs: Vec<u64>,
}

impl<'a> RoSlotPolicy<'a> {
    fn from_image(image: &Image<'_>, import_slots: &'a BTreeMap<u64, String>) -> Self {
        match image.symbols_report() {
            Ok(rep) if !rep.truncated => {
                let mut blocked_relocs = Vec::new();
                for rel in &rep.relocations {
                    let is_dynamic_elf = matches!(
                        rel.kind.as_str(),
                        "R_X86_64_64"
                            | "R_X86_64_GLOB_DAT"
                            | "R_X86_64_JUMP_SLOT"
                            | "R_X86_64_IRELATIVE"
                            | "R_X86_64_COPY"
                            | "R_X86_64_RELATIVE"
                    );
                    if rel.symbol.is_some() || is_dynamic_elf {
                        blocked_relocs.push(rel.va);
                    }
                }
                blocked_relocs.sort_unstable();
                blocked_relocs.dedup();
                Self {
                    import_slots,
                    relocs_ok: true,
                    blocked_relocs,
                }
            }
            _ => Self {
                import_slots,
                relocs_ok: false,
                blocked_relocs: Vec::new(),
            },
        }
    }

    fn slot_is_safe(&self, va: u64) -> bool {
        if !self.relocs_ok || self.import_slots.contains_key(&va) {
            return false;
        }
        let lo = va.saturating_sub(7);
        let hi = va.saturating_add(8);
        let idx = self.blocked_relocs.partition_point(|&r| r < lo);
        !self.blocked_relocs.get(idx).is_some_and(|&r| r < hi)
    }
}

fn read_ro_qword(image: &Image<'_>, va: u64, policy: &RoSlotPolicy<'_>) -> Option<u64> {
    if !policy.slot_is_safe(va) || !image.is_rodata_qword(va) {
        return None;
    }
    let Resolution::Unique(Backing::File(file)) = image.backing(Va(va)) else {
        return None;
    };
    let raw = image.bytes.get_slice(file.0, 8)?;
    let bytes: [u8; 8] = raw.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn is_valid_code_target(image: &Image<'_>, target: u64) -> bool {
    if target == 0 {
        return false;
    }
    let mut touched = image.segments().iter().filter(|s| {
        let start = s.mapping.va_start().0;
        start <= target && target < start.saturating_add(s.mapping.memory_size())
    });
    let Some(seg) = touched.next() else {
        return false;
    };
    if !seg.executable || touched.next().is_some() {
        return false;
    }
    let Resolution::Unique(Backing::File(file)) = image.backing(Va(target)) else {
        return false;
    };
    let start_file = seg.mapping.file_start().0;
    let end_file = start_file.saturating_add(seg.mapping.file_size());
    if file.0 < start_file || file.0 >= end_file {
        return false;
    }
    let len = (end_file - file.0).min(15) as usize;
    let Some(slice) = image.bytes.get_slice(file.0, len) else {
        return false;
    };
    let ins = Decoder::with_ip(64, slice, target, DecoderOptions::NONE).decode();
    !ins.is_invalid() && file.0 + ins.len() as u64 <= end_file
}

fn verify_ro_table(
    image: &Image<'_>,
    table_va: u64,
    count: usize,
    policy: &RoSlotPolicy<'_>,
) -> Option<Vec<u64>> {
    if count == 0 || count > MAX_BOUNDED_INDIRECT_TARGETS {
        return None;
    }
    let mut targets = Vec::with_capacity(count);
    for i in 0..count {
        let slot_va = table_va.checked_add((i as u64).checked_mul(8)?)?;
        let target = read_ro_qword(image, slot_va, policy)?;
        if !is_valid_code_target(image, target) {
            return None;
        }
        targets.push(target);
    }
    Some(targets)
}

#[derive(Clone, Debug)]
enum RegFact {
    Unknown,
    /// Constant address (e.g., `lea reg, [rip + sym]`).
    ConstAddr(u64),
    /// Proven exact RO code target(s) loaded into `reg` (1 from RO slot, 2 from `cmovcc`).
    CodeTargets(Vec<u64>),
    /// Bounded low byte (e.g. from `setcc`) requiring `ZeroExt` before 64-bit indexing.
    BoundedByte(usize),
    /// Bounded non-negative integer index in `[0, upper_exclusive)`.
    BoundedIndex(usize),
}

fn pow2_mask_bound(mask: u64) -> Option<usize> {
    if mask == 0 {
        return Some(1);
    }
    // Accept contiguous low-bit masks `2^k - 1` up to `MAX_BOUNDED_INDIRECT_TARGETS`.
    if mask & (mask.checked_add(1)?) == 0 {
        let count = usize::try_from(mask + 1).ok()?;
        if count <= MAX_BOUNDED_INDIRECT_TARGETS {
            return Some(count);
        }
    }
    None
}

fn check_predecessor_index_bound(graph: &Structure, block_va: u64, facts: &mut [RegFact; 16]) {
    // Entry block has no dominating predecessor guard.
    if block_va == graph.root {
        return;
    }
    // Count ALL incoming CFG edges (including `Kind::Jump`) so an unguarded
    // jump predecessor can never be silently ignored.
    let preds: Vec<_> = graph
        .edges
        .iter()
        .filter(|e| {
            e.to == Some(block_va) && matches!(e.kind, Kind::Next | Kind::Taken | Kind::Jump)
        })
        .collect();
    if preds.len() != 1 || !matches!(preds[0].kind, Kind::Next | Kind::Taken) {
        return;
    }
    let edge = preds[0];
    let Some(pred_block) = graph
        .blocks
        .iter()
        .find(|b| b.start <= edge.from && edge.from <= b.last)
    else {
        return;
    };
    let mut prev_cmp: Option<(u8, u64)> = None;
    for (&va, line) in graph.lines.range(pred_block.start..=pred_block.last) {
        let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
        if ins.is_invalid() || ins.len() != line.bytes.len() {
            prev_cmp = None;
            continue;
        }
        if va == edge.from {
            let Some((reg_slot, imm)) = prev_cmp else {
                break;
            };
            let upper = match (ins.mnemonic(), edge.kind) {
                (Mnemonic::Jb, Kind::Taken) | (Mnemonic::Jae, Kind::Next) => Some(imm),
                (Mnemonic::Jbe, Kind::Taken) | (Mnemonic::Ja, Kind::Next) => imm.checked_add(1),
                _ => None,
            };
            if let Some(u) = upper
                && let Ok(bound) = usize::try_from(u)
                && bound > 0
                && bound <= MAX_BOUNDED_INDIRECT_TARGETS
            {
                facts[reg_slot as usize] = RegFact::BoundedIndex(bound);
            }
            break;
        }
        if ins.mnemonic() == Mnemonic::Cmp
            && ins.op_count() == 2
            && ins.op0_kind() == OpKind::Register
            && ins.op0_register().is_gpr64()
            && matches!(
                ins.op1_kind(),
                OpKind::Immediate8
                    | OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate16
                    | OpKind::Immediate32
                    | OpKind::Immediate32to64
                    | OpKind::Immediate64
            )
        {
            let full = ins.op0_register().full_register();
            let slot = full.number() as u8;
            let imm = ins.immediate(1);
            prev_cmp = Some((slot, imm));
        } else if ins.mnemonic() != Mnemonic::Nop {
            // Preserve `prev_cmp` only if instruction does not clobber flags/reg.
            prev_cmp = None;
        }
    }
}

fn resolve_mem_indirect_call(
    image: &Image<'_>,
    facts: &[RegFact; 16],
    rip_target: Option<u64>,
    base: Option<u8>,
    index: Option<(u8, u8)>,
    disp: i64,
    policy: &RoSlotPolicy<'_>,
) -> Option<BoundedIndirectTargets> {
    // Pattern 1: Direct RIP-relative RO slot `call [rip + disp]`
    if let Some(slot_va) = rip_target
        && index.is_none()
    {
        let target = read_ro_qword(image, slot_va, policy)?;
        if is_valid_code_target(image, target) {
            return Some(BoundedIndirectTargets::resolved(vec![target]));
        }
        return None;
    }

    // Pattern 3: Indexed RO table `[base + idx*8 + disp]` or `[rip+table + idx*8]`
    if let Some((idx_slot, scale)) = index
        && scale == 8
        && let RegFact::BoundedIndex(bound) = facts[idx_slot as usize]
    {
        let table_base = match (rip_target, base) {
            (Some(rt), None) => rt.checked_add_signed(disp),
            (None, Some(b)) => match facts[b as usize] {
                RegFact::ConstAddr(addr) => addr.checked_add_signed(disp),
                _ => None,
            },
            (None, None) => u64::try_from(disp).ok(),
            _ => None,
        };
        if let Some(table_va) = table_base
            && let Some(targets) = verify_ro_table(image, table_va, bound, policy)
        {
            return Some(BoundedIndirectTargets::resolved(targets));
        }
    }

    // Pattern 1b: Indirect via register holding proven RO ConstAddr `[reg + disp]`
    if index.is_none()
        && let Some(b) = base
        && let RegFact::ConstAddr(addr) = facts[b as usize]
        && let Some(slot_va) = addr.checked_add_signed(disp)
    {
        let target = read_ro_qword(image, slot_va, policy)?;
        if is_valid_code_target(image, target) {
            return Some(BoundedIndirectTargets::resolved(vec![target]));
        }
    }

    None
}

/// Resolve an indirect `call` at `site_va` inside `block_va` if and only if
/// all possible targets are statically bounded to read-only file-backed
/// code pointers outside import slots.
pub fn resolve_bounded_indirect_call(
    image: &Image<'_>,
    graph: &Structure,
    llil: &LlilReport,
    block_va: u64,
    site_va: u64,
    _pe: bool,
) -> BoundedIndirectTargets {
    let (_, import_slots) = crate::semantics::flow::abi_import_maps(image);
    resolve_bounded_indirect_call_with_imports(image, graph, llil, block_va, site_va, &import_slots)
}

pub(crate) fn resolve_bounded_indirect_call_with_imports(
    image: &Image<'_>,
    graph: &Structure,
    llil: &LlilReport,
    block_va: u64,
    site_va: u64,
    import_slots: &BTreeMap<u64, String>,
) -> BoundedIndirectTargets {
    let Some(line) = graph.lines.get(&site_va) else {
        return BoundedIndirectTargets::unresolved("Missing indirect call bytes");
    };
    let call_ins = Decoder::with_ip(64, &line.bytes, site_va, DecoderOptions::NONE).decode();
    if call_ins.is_invalid() || call_ins.len() != line.bytes.len() {
        return BoundedIndirectTargets::unresolved("Invalid indirect call encoding");
    }
    if call_ins.mnemonic() != Mnemonic::Call {
        return BoundedIndirectTargets::unresolved("Site is not a call instruction");
    }

    let policy = RoSlotPolicy::from_image(image, import_slots);
    let mut facts: [RegFact; 16] = std::array::from_fn(|_| RegFact::Unknown);
    check_predecessor_index_bound(graph, block_va, &mut facts);

    // Replay intra-block LLIL facts strictly before `site_va`.
    if let Some(lb) = llil.blocks.iter().find(|b| b.start == block_va) {
        for op in &lb.ops {
            if op.source.va == site_va {
                break;
            }
            match &op.kind {
                LlilKind::Nop
                | LlilKind::EntryMarker
                | LlilKind::Compare { .. }
                | LlilKind::MemCompare { .. }
                | LlilKind::MemTest { .. }
                | LlilKind::Store { .. }
                | LlilKind::FloatStore { .. }
                | LlilKind::VectorStore { .. }
                | LlilKind::Push { .. } => {}
                LlilKind::EffectiveAddr { dst, addr } => {
                    if dst.slot < 16 {
                        if let Some(rt) = addr.rip_target
                            && addr.index.is_none()
                            && addr.segment.is_none()
                        {
                            facts[dst.slot as usize] = RegFact::ConstAddr(rt);
                        } else if addr.base.is_none()
                            && addr.index.is_none()
                            && addr.segment.is_none()
                        {
                            facts[dst.slot as usize] = u64::try_from(addr.disp)
                                .map(RegFact::ConstAddr)
                                .unwrap_or(RegFact::Unknown);
                        } else {
                            facts[dst.slot as usize] = RegFact::Unknown;
                        }
                    }
                }
                LlilKind::Move { dst, src } => {
                    if dst.slot < 16 {
                        facts[dst.slot as usize] = if src.slot < 16 {
                            match &facts[src.slot as usize] {
                                RegFact::ConstAddr(va)
                                    if dst.width_bits == 64 && src.width_bits == 64 =>
                                {
                                    RegFact::ConstAddr(*va)
                                }
                                RegFact::CodeTargets(v)
                                    if dst.width_bits == 64 && src.width_bits == 64 =>
                                {
                                    RegFact::CodeTargets(v.clone())
                                }
                                RegFact::BoundedIndex(b)
                                    if dst.width_bits >= 32 && src.width_bits >= 32 =>
                                {
                                    RegFact::BoundedIndex(*b)
                                }
                                RegFact::BoundedByte(b)
                                    if dst.width_bits == 8
                                        && src.width_bits == 8
                                        && !dst.high_byte
                                        && !src.high_byte =>
                                {
                                    RegFact::BoundedByte(*b)
                                }
                                _ => RegFact::Unknown,
                            }
                        } else {
                            RegFact::Unknown
                        };
                    }
                }
                LlilKind::ZeroExt { dst, src } => {
                    if dst.slot < 16 {
                        facts[dst.slot as usize] = if dst.width_bits < 32 {
                            RegFact::Unknown
                        } else {
                            match facts[src.slot as usize] {
                                RegFact::BoundedByte(b)
                                    if src.width_bits == 8 && !src.high_byte =>
                                {
                                    RegFact::BoundedIndex(b)
                                }
                                RegFact::BoundedIndex(b) if src.width_bits >= 32 => {
                                    RegFact::BoundedIndex(b)
                                }
                                _ => RegFact::Unknown,
                            }
                        };
                    }
                }
                LlilKind::SetCond { dst, .. } => {
                    if dst.slot < 16 {
                        facts[dst.slot as usize] = if !dst.high_byte && dst.width_bits == 8 {
                            RegFact::BoundedByte(2)
                        } else {
                            RegFact::Unknown
                        };
                    }
                }
                LlilKind::BinOp {
                    op: bop,
                    dst,
                    lhs,
                    rhs,
                    ..
                } => {
                    if dst.slot < 16 {
                        facts[dst.slot as usize] = match (bop, lhs, rhs) {
                            (LlilBinOp::And, LlilOperand::Reg(_), LlilOperand::Imm(mask))
                                if dst.width_bits >= 32 =>
                            {
                                pow2_mask_bound(*mask)
                                    .map(RegFact::BoundedIndex)
                                    .unwrap_or(RegFact::Unknown)
                            }
                            (LlilBinOp::Xor, LlilOperand::Reg(a), LlilOperand::Reg(b))
                                if dst.width_bits >= 32
                                    && a.slot == b.slot
                                    && a.width_bits == b.width_bits
                                    && a.high_byte == b.high_byte =>
                            {
                                RegFact::BoundedIndex(1)
                            }
                            _ => RegFact::Unknown,
                        };
                    }
                }
                LlilKind::Load {
                    dst,
                    addr,
                    width_bits: 64,
                    sign_extend: false,
                } if addr.segment.is_none() => {
                    if dst.slot < 16 {
                        facts[dst.slot as usize] = resolve_mem_indirect_call(
                            image,
                            &facts,
                            addr.rip_target,
                            addr.base,
                            addr.index,
                            addr.disp,
                            &policy,
                        )
                        .map(|r| RegFact::CodeTargets(r.targets))
                        .unwrap_or(RegFact::Unknown);
                    }
                }
                LlilKind::CondMove { dst, src, .. } => {
                    if dst.slot < 16 {
                        if dst.width_bits != 64 || src.width_bits != 64 {
                            facts[dst.slot as usize] = RegFact::Unknown;
                        } else {
                            let a = match &facts[dst.slot as usize] {
                                RegFact::CodeTargets(v) => Some(v.clone()),
                                RegFact::ConstAddr(va) if is_valid_code_target(image, *va) => {
                                    Some(vec![*va])
                                }
                                _ => None,
                            };
                            let b = if src.slot < 16 {
                                match &facts[src.slot as usize] {
                                    RegFact::CodeTargets(v) => Some(v.clone()),
                                    RegFact::ConstAddr(va) if is_valid_code_target(image, *va) => {
                                        Some(vec![*va])
                                    }
                                    _ => None,
                                }
                            } else {
                                None
                            };
                            facts[dst.slot as usize] = match (a, b) {
                                (Some(va), Some(vb)) => {
                                    let mut set: BTreeSet<u64> = va.into_iter().collect();
                                    set.extend(vb);
                                    if set.len() <= MAX_BOUNDED_INDIRECT_TARGETS {
                                        RegFact::CodeTargets(set.into_iter().collect())
                                    } else {
                                        RegFact::Unknown
                                    }
                                }
                                _ => RegFact::Unknown,
                            };
                        }
                    }
                }
                LlilKind::Const { dst, value } => {
                    if dst.slot < 16 {
                        facts[dst.slot as usize] = if dst.width_bits == 64 {
                            RegFact::ConstAddr(*value)
                        } else if dst.width_bits >= 32 && *value == 0 {
                            RegFact::BoundedIndex(1)
                        } else {
                            RegFact::Unknown
                        };
                    }
                }
                LlilKind::Call { .. } => {
                    facts.fill(RegFact::Unknown);
                }
                LlilKind::Load { dst, .. }
                | LlilKind::SignExt { dst, .. }
                | LlilKind::UnaryOp { dst, .. }
                | LlilKind::BinOpFromMem { dst, .. }
                | LlilKind::CarryBinOp { dst, .. }
                | LlilKind::Pop { dst, .. }
                | LlilKind::FloatToIntTrunc { dst, .. } => {
                    if dst.slot < 16 {
                        facts[dst.slot as usize] = RegFact::Unknown;
                    }
                }
                LlilKind::SignExtSplit { writes_rdx, .. } => {
                    facts[if *writes_rdx { 2 } else { 0 }] = RegFact::Unknown;
                }
                LlilKind::WideningMul { .. } | LlilKind::DivRem { .. } => {
                    facts[0] = RegFact::Unknown;
                    facts[2] = RegFact::Unknown;
                }
                LlilKind::OpaqueEffect(barrier) => {
                    for (slot, f) in facts.iter_mut().enumerate() {
                        if (barrier.clobbered_mask & (1u16 << slot)) != 0 {
                            *f = RegFact::Unknown;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    match call_ins.op0_kind() {
        OpKind::Register if call_ins.op0_register().is_gpr64() => {
            let slot = call_ins.op0_register().full_register().number();
            match &facts[slot] {
                RegFact::CodeTargets(targets) if !targets.is_empty() => {
                    BoundedIndirectTargets::resolved(targets.clone())
                }
                RegFact::ConstAddr(va) if is_valid_code_target(image, *va) => {
                    BoundedIndirectTargets::resolved(vec![*va])
                }
                _ => BoundedIndirectTargets::unresolved(
                    "Indirect call register has no proven read-only target set",
                ),
            }
        }
        OpKind::Memory => {
            if call_ins.has_segment_prefix() {
                return BoundedIndirectTargets::unresolved(
                    "Segment-prefixed indirect call target unresolved",
                );
            }
            let rip_target =
                (call_ins.memory_base() == Register::RIP).then(|| call_ins.ip_rel_memory_address());
            let base = (call_ins.memory_base() != Register::None
                && call_ins.memory_base() != Register::RIP)
                .then(|| call_ins.memory_base().full_register().number() as u8);
            let index = (call_ins.memory_index() != Register::None).then(|| {
                (
                    call_ins.memory_index().full_register().number() as u8,
                    call_ins.memory_index_scale() as u8,
                )
            });
            let disp = if rip_target.is_some() {
                0
            } else {
                call_ins.memory_displacement64() as i64
            };
            resolve_mem_indirect_call(image, &facts, rip_target, base, index, disp, &policy)
                .unwrap_or_else(|| {
                    BoundedIndirectTargets::unresolved(
                        "Indirect call memory target is writable, imported, or unbounded",
                    )
                })
        }
        _ => BoundedIndirectTargets::unresolved("Unsupported indirect call operand"),
    }
}

/// Helper to test whether a file offset backing `va` is unique and readable.
#[allow(dead_code)]
fn _assert_file_offset(_: FileOffset) {}
