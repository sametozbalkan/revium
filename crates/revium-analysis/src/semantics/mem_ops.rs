//! Extended x86-64 memory, indexed-load, static-table, RIP-global, 64-bit stack
//! spill, and verified import-slot lifters for the closed `Flow`/`Program` bridge.
//!
//! Strictly fail-closed:
//! - Rejects segment prefixes (`fs:[28h]` canaries), `lock`/`rep`, and null/absolute
//!   pointer traps (`mov [0], rcx`, `mov [8], eax`).
//! - Lifts indirect RIP-relative `call`/`jmp [rip+disp]` ONLY when R4.18.2
//!   import metadata proves the target slot is a real ELF GOT / PE IAT import.
use super::data_ref::{DataBacking, classify_va};
use super::ir::{CallSymbol, CmpPred, MemRmwOp, Narrow, ZF};
use super::*;
use iced_x86::{Code, Instruction, Mnemonic, OpKind, Register};
use std::collections::BTreeMap;

const MAX_FIELD_OFFSET: i32 = 65_536;

fn slot(r: Register) -> Slot {
    Slot(r.full_register().number() as u8)
}

fn low_byte(r: Register) -> bool {
    r.is_gpr8() && !matches!(r, Register::AH | Register::BH | Register::CH | Register::DH)
}

fn plain(i: &Instruction) -> bool {
    !i.has_lock_prefix() && !i.has_segment_prefix() && !i.has_rep_prefix() && !i.has_repne_prefix()
}

fn signed_disp(i: &Instruction) -> Option<i32> {
    let raw = i.memory_displacement64() as i64;
    let d = i32::try_from(raw).ok()?;
    ((-MAX_FIELD_OFFSET)..=MAX_FIELD_OFFSET)
        .contains(&d)
        .then_some(d)
}

fn non_stack_base(r: Register, allow_rbp: bool) -> bool {
    r.is_gpr64() && r != Register::RSP && (allow_rbp || r != Register::RBP)
}

fn mem_width_bits(i: &Instruction) -> Option<u8> {
    use iced_x86::MemorySize::*;
    Some(match i.memory_size() {
        UInt8 | Int8 => 8,
        UInt16 | Int16 => 16,
        UInt32 | Int32 => 32,
        UInt64 | Int64 => 64,
        _ => return None,
    })
}

fn rmw_op(m: Mnemonic) -> Option<MemRmwOp> {
    Some(match m {
        Mnemonic::Add => MemRmwOp::Add,
        Mnemonic::Sub => MemRmwOp::Sub,
        Mnemonic::Xor => MemRmwOp::Xor,
        Mnemonic::And => MemRmwOp::And,
        Mnemonic::Or => MemRmwOp::Or,
        Mnemonic::Shr => MemRmwOp::Shr,
        _ => return None,
    })
}

/// Strictly match an ELF64 x86-64 GCC `-fstack-protector` TLS canary access:
/// `mov`/`sub`/`xor <r64>, qword ptr fs:[0x28]`. Rejects PE32+, non-`fs`
/// segments, offsets != `0x28`, base/index registers, writes, narrow widths,
/// `rsp` destination, and `lock`/`rep`/`repne` prefixes.
pub(super) fn is_elf64_stack_canary_insn(i: &Instruction, pe: bool) -> bool {
    !pe && !i.has_lock_prefix()
        && !i.has_rep_prefix()
        && !i.has_repne_prefix()
        && i.has_segment_prefix()
        && i.segment_prefix() == Register::FS
        && i.op1_kind() == OpKind::Memory
        && i.memory_base() == Register::None
        && i.memory_index() == Register::None
        && i.memory_displacement64() == 0x28
        && matches!(
            i.memory_size(),
            iced_x86::MemorySize::UInt64 | iced_x86::MemorySize::Int64
        )
        && i.op0_kind() == OpKind::Register
        && i.op0_register().is_gpr64()
        && i.op0_register() != Register::RSP
        && matches!(
            i.code(),
            Code::Mov_r64_rm64 | Code::Sub_r64_rm64 | Code::Xor_r64_rm64
        )
}

fn imm_for_op(i: &Instruction, op_idx: u32) -> Option<u64> {
    Some(match i.op_kind(op_idx) {
        OpKind::Immediate8 => u64::from(i.immediate8()),
        OpKind::Immediate8_2nd => u64::from(i.immediate8_2nd()),
        OpKind::Immediate16 => u64::from(i.immediate16()),
        OpKind::Immediate32 => u64::from(i.immediate32()),
        OpKind::Immediate64 => i.immediate64(),
        OpKind::Immediate8to16 => i.immediate8to16() as u16 as u64,
        OpKind::Immediate8to32 => i.immediate8to32() as u32 as u64,
        OpKind::Immediate8to64 => i.immediate8to64() as u64,
        OpKind::Immediate32to64 => i.immediate32to64() as u64,
        _ => return None,
    })
}

/// Lift extended memory operations, 64-bit stack spills, RIP-relative globals,
/// static `.rodata` table loads, and R4.18.2-verified import call/tail slots.
#[allow(clippy::too_many_arguments)]
pub(super) fn lift(
    image: &Image<'_>,
    i: &Instruction,
    trace: &Trace,
    slots: &stack::Slots,
    external_stack: bool,
    allow_rbp_base: bool,
    allow_stack64: bool,
    import_slots: &BTreeMap<u64, String>,
) -> Option<(Option<Slot>, Op<Slot>)> {
    let pe = image.header.is_none();
    // 0. Visible, non-pure ELF64 GCC `-fstack-protector` TLS canary read/check (`fs:[0x28]` only).
    if is_elf64_stack_canary_insn(i, pe) {
        let dst = slot(i.op0_register());
        let op = match i.code() {
            Code::Mov_r64_rm64 => Op::ReadStackCanary,
            Code::Sub_r64_rm64 => Op::SubStackCanary(dst),
            Code::Xor_r64_rm64 => Op::XorStackCanary(dst),
            _ => unreachable!(),
        };
        return Some((Some(dst), op));
    }
    if !plain(i) {
        return None;
    }
    // Emit `ResultBranch64` for `je`/`jne` immediately after `SubStackCanary`/`XorStackCanary`.
    if matches!(
        i.code(),
        Code::Je_rel8_64 | Code::Jne_rel8_64 | Code::Je_rel32_64 | Code::Jne_rel32_64
    ) && let Some(last) = trace.steps.last()
        && matches!(last.raw, Op::SubStackCanary(..) | Op::XorStackCanary(..))
        && let Some(word) = last.destination
    {
        return Some((
            None,
            Op::ResultBranch64 {
                word,
                on_equal: matches!(i.code(), Code::Je_rel8_64 | Code::Je_rel32_64),
                taken: i.near_branch_target(),
                other: i.next_ip(),
            },
        ));
    }

    // 1. Verified indirect import call / tail-jump through RIP-relative GOT/IAT slot.
    if i.op0_kind() == OpKind::Memory
        && i.memory_base() == Register::RIP
        && i.memory_index() == Register::None
    {
        let target_slot = i.ip_rel_memory_address();
        if let Some(name) = import_slots.get(&target_slot) {
            if matches!(i.code(), Code::Call_rm64) {
                return Some((
                    None,
                    Op::ImportCallSlot {
                        slot_va: target_slot,
                        import_name: CallSymbol::new(name),
                    },
                ));
            }
            if matches!(i.code(), Code::Jmp_rm64) {
                return Some((
                    None,
                    Op::ImportTailSlot {
                        slot_va: target_slot,
                        import_name: CallSymbol::new(name),
                    },
                ));
            }
        }
    }

    // 2. 32-bit and 64-bit stack spills, RMW, compares, and `lea` stack addresses on normalized RSP offsets.
    if i.memory_base() == Register::RSP && i.memory_index() == Register::None {
        if i.code() == Code::Lea_r64_m
            && i.op0_kind() == OpKind::Register
            && i.op0_register().is_gpr64()
            && i.op0_register() != Register::RSP
            && (!pe || allow_stack64)
        {
            let offset = i32::try_from(i.memory_displacement64() as i64).ok()?;
            if (-65_472..=-1).contains(&offset) {
                return Some((Some(slot(i.op0_register())), Op::StackAddr { offset }));
            }
            return None;
        }
        if let Some(res) = lift_stack32(i, slots, external_stack) {
            return Some(res);
        }
        return allow_stack64.then(|| lift_stack64(i, slots, external_stack))?;
    }

    // 3. RIP-relative 32/64-bit global / GOT slot loads and RW/.bss stores.
    if i.memory_base() == Register::RIP && i.memory_index() == Register::None {
        let va = i.ip_rel_memory_address();
        match i.code() {
            Code::Mov_r64_rm64
                if i.op0_register().is_gpr64() && i.op0_register() != Register::RSP =>
            {
                let (backing, _) = classify_va(image, va, 8);
                if matches!(
                    backing,
                    DataBacking::RoFile | DataBacking::RwFile | DataBacking::ZeroFill
                ) {
                    return Some((Some(slot(i.op0_register())), Op::ReadRip64 { va }));
                }
            }
            Code::Mov_r32_rm32
                if i.op0_register().is_gpr32() && i.op0_register() != Register::ESP =>
            {
                let (backing, _) = classify_va(image, va, 4);
                // Keep read-only 32-bit RIP loads on Op::ReadLe32 (fall through).
                if matches!(backing, DataBacking::RwFile | DataBacking::ZeroFill) {
                    return Some((Some(slot(i.op0_register())), Op::ReadRip32 { va }));
                }
            }
            Code::Mov_rm32_r32
                if i.op0_kind() == OpKind::Memory
                    && i.op1_register().is_gpr32()
                    && i.op1_register() != Register::ESP =>
            {
                let (backing, _) = classify_va(image, va, 4);
                if matches!(backing, DataBacking::RwFile | DataBacking::ZeroFill) {
                    return Some((
                        Some(stack::FIELD_WRITE),
                        Op::WriteRip32 {
                            va,
                            src: slot(i.op1_register()),
                        },
                    ));
                }
            }
            Code::Mov_rm64_r64
                if i.op0_kind() == OpKind::Memory
                    && i.op1_register().is_gpr64()
                    && i.op1_register() != Register::RSP =>
            {
                let (backing, _) = classify_va(image, va, 8);
                if matches!(backing, DataBacking::RwFile | DataBacking::ZeroFill) {
                    return Some((
                        Some(stack::FIELD_WRITE),
                        Op::WriteRip64 {
                            va,
                            src: slot(i.op1_register()),
                        },
                    ));
                }
            }
            _ => {}
        }
        return None;
    }

    // 4. Static `.rodata`/`.rdata` scaled table read (`mov`/`xor r32, [idx*4 + va]` or `mov r64, [idx*8 + va]`, base == None).
    // Strictly requires a read-only, non-executable segment.
    if i.memory_base() == Register::None && i.memory_index().is_gpr64() {
        if matches!(i.code(), Code::Mov_r32_rm32 | Code::Xor_r32_rm32)
            && i.op0_register().is_gpr32()
            && i.op0_register() != Register::ESP
            && i.memory_index() != Register::RSP
            && i.memory_index_scale() == 4
        {
            let table_va = i.memory_displacement64();
            if table_va != 0 && image.is_rodata_word(table_va) {
                let dst = slot(i.op0_register());
                return Some((
                    Some(dst),
                    Op::StaticTableWord {
                        index: slot(i.memory_index()),
                        table_va,
                        scale: 4,
                        xor_dst: (i.code() == Code::Xor_r32_rm32).then_some(dst),
                    },
                ));
            }
        }
        if i.code() == Code::Mov_r64_rm64
            && i.op0_register().is_gpr64()
            && i.op0_register() != Register::RSP
            && i.memory_index() != Register::RSP
            && i.memory_index_scale() == 8
        {
            let table_va = i.memory_displacement64();
            if table_va != 0 && image.is_rodata_qword(table_va) {
                let dst = slot(i.op0_register());
                return Some((
                    Some(dst),
                    Op::StaticTableQword {
                        index: slot(i.memory_index()),
                        table_va,
                    },
                ));
            }
        }
        return None;
    }

    // 5. Base-register memory operations (field or indexed).
    let base_reg = i.memory_base();
    if !non_stack_base(base_reg, allow_rbp_base) {
        return None;
    }
    let base = slot(base_reg);
    let disp = signed_disp(i)?;

    let result = if i.memory_index() != Register::None {
        // PE32+/PIC static RO 64-bit table load: `lea base, [rip+ro_va]; mov dst, [base + idx*8]`.
        if i.code() == Code::Mov_r64_rm64
            && i.op0_kind() == OpKind::Register
            && i.op0_register().is_gpr64()
            && i.op0_register() != Register::RSP
            && i.memory_index().is_gpr64()
            && i.memory_index() != Register::RSP
            && i.memory_index_scale() == 8
            && let Ok(Some(target)) = chase_static_base(trace, base, disp)
            && let Ok(table_va) = u64::try_from(target)
            && table_va != 0
            && image.is_rodata_qword(table_va)
        {
            return Some((
                Some(slot(i.op0_register())),
                Op::StaticTableQword {
                    index: slot(i.memory_index()),
                    table_va,
                },
            ));
        }
        lift_indexed(i, base, disp)
    } else {
        lift_field(i, base, disp)
    }?;
    // Fail closed if a memory write targets a static read-only, executable,
    // unmapped, or >16-hop unresolved `Address64` base (e.g. `lea rax, [rip+ro]; mov [rax], 5`).
    // For `IndexedStore`, reject ANY static `Address64` base unconditionally because
    // dynamic `index * scale` can escape the section.
    if let Op::IndexedStore { base: b, .. } = &result.1 {
        if static_origin_is_address64(trace, *b) {
            return None;
        }
    } else if let Some((b, off, byte_len)) = static_write_target(&result.1)
        && !check_static_writable_base(image, trace, b, off, byte_len)
    {
        return None;
    }
    Some(result)
}

fn chase_static_base(trace: &Trace, base: Slot, offset: i32) -> Result<Option<i128>, ()> {
    let mut cur = base;
    let mut acc_off: i128 = i128::from(offset);
    let mut hops = 0usize;
    for step in trace.steps.iter().rev() {
        if step.destination != Some(cur) {
            continue;
        }
        if hops >= 16 {
            return Err(());
        }
        hops += 1;
        match step.raw {
            Op::Address64(va) => {
                return i128::from(va).checked_add(acc_off).map(Some).ok_or(());
            }
            Op::Move64(src) | Op::CopyWide(src) => cur = src,
            Op::AddImm64(src, d) => {
                acc_off = acc_off.checked_add(i128::from(d as i64)).ok_or(())?;
                cur = src;
            }
            Op::SubImm64(src, d) => {
                acc_off = acc_off.checked_sub(i128::from(d as i64)).ok_or(())?;
                cur = src;
            }
            _ => break,
        }
    }
    Ok(None)
}

/// True when `base` resolves to a static `Op::Address64` or exceeds the 16-hop cap.
pub(super) fn static_origin_is_address64(trace: &Trace, base: Slot) -> bool {
    !matches!(chase_static_base(trace, base, 0), Ok(None))
}

/// Chase `base` backwards through up to 16 copies and constant offsets in
/// `trace`. If it resolves to a static `Op::Address64(va)` (or hits the 16-hop
/// cap), verify the target range is writable (`RwFile` or `ZeroFill`); fail
/// closed (`false`) on read-only, executable, unmapped, ambiguous, or overflowed
/// addresses. Dynamic pointer parameters without a static `Address64` origin
/// return `true`.
pub(super) fn check_static_writable_base(
    image: &Image<'_>,
    trace: &Trace,
    base: Slot,
    offset: i32,
    byte_len: usize,
) -> bool {
    match chase_static_base(trace, base, offset) {
        Err(()) => false,
        Ok(None) => true,
        Ok(Some(target)) => {
            let Ok(target_va) = u64::try_from(target) else {
                return false;
            };
            let (backing, _) = classify_va(image, target_va, byte_len.max(1));
            matches!(backing, DataBacking::RwFile | DataBacking::ZeroFill)
        }
    }
}

pub(super) fn static_write_target(op: &Op<Slot>) -> Option<(Slot, i32, usize)> {
    Some(match op {
        Op::WriteField32 { base, offset, .. } => (*base, *offset as i32, 4),
        Op::WriteField64 { base, offset, .. } => (*base, *offset as i32, 8),
        Op::WriteFieldSignedOff {
            base, offset, bits, ..
        } => (*base, *offset, (*bits as usize / 8).max(1)),
        Op::FieldWriteImm {
            base, offset, bits, ..
        }
        | Op::FieldRmw {
            base, offset, bits, ..
        } => (*base, *offset, (usize::from(*bits) / 8).max(1)),
        Op::FieldWriteNarrow {
            base,
            offset,
            width,
            ..
        } => (*base, *offset, (width.bits() as usize / 8).max(1)),
        Op::IndexedStore {
            base, disp, bits, ..
        } => (*base, *disp, (usize::from(*bits) / 8).max(1)),
        _ => return None,
    })
}

fn lift_stack32(
    i: &Instruction,
    slots: &stack::Slots,
    external_stack: bool,
) -> Option<(Option<Slot>, Op<Slot>)> {
    let offset = i32::try_from(i.memory_displacement64() as i64).ok()?;
    if !(-128..=-4).contains(&offset) {
        return None;
    }
    let out_slot = stack::slot(offset)?;
    let slot_ready = || match slots.load(offset, Width::Word) {
        Some((base, _)) => base == offset,
        None => external_stack && slots.is_clean(),
    };
    match i.code() {
        Code::Mov_rm32_imm32 if i.op0_kind() == OpKind::Memory => Some((
            Some(out_slot),
            Op::StoreImm32 {
                offset,
                value: i.immediate32(),
            },
        )),
        Code::Add_rm32_r32
        | Code::Sub_rm32_r32
        | Code::And_rm32_r32
        | Code::Or_rm32_r32
        | Code::Xor_rm32_r32
            if i.op0_kind() == OpKind::Memory
                && i.op1_register().is_gpr32()
                && i.op1_register() != Register::ESP
                && slot_ready() =>
        {
            let op = rmw_op(i.mnemonic())?;
            Some((
                Some(out_slot),
                Op::StackRmw32 {
                    op,
                    offset,
                    prev: out_slot,
                    rhs: slot(i.op1_register()),
                },
            ))
        }
        Code::Add_rm32_imm8
        | Code::Add_rm32_imm32
        | Code::Sub_rm32_imm8
        | Code::Sub_rm32_imm32
        | Code::And_rm32_imm8
        | Code::And_rm32_imm32
        | Code::Or_rm32_imm8
        | Code::Or_rm32_imm32
        | Code::Xor_rm32_imm8
        | Code::Xor_rm32_imm32
            if i.op0_kind() == OpKind::Memory && slot_ready() =>
        {
            let op = rmw_op(i.mnemonic())?;
            let imm = imm_for_op(i, 1)? as u32;
            Some((
                Some(out_slot),
                Op::StackRmwImm32 {
                    op,
                    offset,
                    prev: out_slot,
                    imm,
                },
            ))
        }
        Code::Add_r32_rm32
        | Code::Sub_r32_rm32
        | Code::And_r32_rm32
        | Code::Or_r32_rm32
        | Code::Xor_r32_rm32
            if i.op1_kind() == OpKind::Memory
                && i.op0_register().is_gpr32()
                && i.op0_register() != Register::ESP
                && slot_ready() =>
        {
            let op = rmw_op(i.mnemonic())?;
            let dst = slot(i.op0_register());
            Some((
                Some(dst),
                Op::StackBinOp32 {
                    op,
                    dst,
                    offset,
                    source: out_slot,
                },
            ))
        }
        Code::Cmp_rm32_imm8 | Code::Cmp_rm32_imm32
            if i.op0_kind() == OpKind::Memory && slot_ready() =>
        {
            let imm = imm_for_op(i, 1)? as u32;
            Some((Some(ZF), Op::EqualImmediate(out_slot, imm)))
        }
        Code::Cmp_r32_rm32
            if i.op1_kind() == OpKind::Memory
                && i.op0_register().is_gpr32()
                && i.op0_register() != Register::ESP
                && slot_ready() =>
        {
            Some((Some(ZF), Op::Equal32(slot(i.op0_register()), out_slot)))
        }
        Code::Cmp_rm32_r32
            if i.op0_kind() == OpKind::Memory
                && i.op1_register().is_gpr32()
                && i.op1_register() != Register::ESP
                && slot_ready() =>
        {
            Some((Some(ZF), Op::Equal32(out_slot, slot(i.op1_register()))))
        }
        _ => None,
    }
}

fn lift_stack64(
    i: &Instruction,
    slots: &stack::Slots,
    external_stack: bool,
) -> Option<(Option<Slot>, Op<Slot>)> {
    let offset = i32::try_from(i.memory_displacement64() as i64).ok()?;
    if !(-128..=-8).contains(&offset) {
        return None;
    }
    let out_slot = stack::slot(offset)?;
    match i.code() {
        Code::Mov_rm64_r64 if i.op1_register().is_gpr64() && i.op1_register() != Register::RSP => {
            Some((
                Some(out_slot),
                Op::Store64 {
                    offset,
                    source: slot(i.op1_register()),
                },
            ))
        }
        Code::Mov_rm64_imm32 if i.op0_kind() == OpKind::Memory => Some((
            Some(out_slot),
            Op::StoreImm64 {
                offset,
                value: i.immediate32to64(),
            },
        )),
        Code::Mov_r64_rm64 if i.op0_register().is_gpr64() && i.op0_register() != Register::RSP => {
            let dst = slot(i.op0_register());
            if let Some((base, _)) = slots.load(offset, Width::Qword)
                && let Some(source) = stack::slot(base)
            {
                return Some((
                    Some(dst),
                    Op::Reload {
                        offset,
                        base,
                        source,
                        width: Width::Qword,
                    },
                ));
            }
            if external_stack {
                return Some((
                    Some(dst),
                    Op::StackInput {
                        offset,
                        width: Width::Qword,
                    },
                ));
            }
            None
        }
        Code::Sub_rm64_imm8 | Code::Sub_rm64_imm32 | Code::Add_rm64_imm8 | Code::Add_rm64_imm32
            if i.op0_kind() == OpKind::Memory =>
        {
            let op = rmw_op(i.mnemonic())?;
            let imm = imm_for_op(i, 1)?;
            Some((
                Some(out_slot),
                Op::StackRmw64 {
                    offset,
                    op,
                    rhs: None,
                    imm,
                },
            ))
        }
        Code::Add_rm64_r64 | Code::Sub_rm64_r64
            if i.op0_kind() == OpKind::Memory
                && i.op1_register().is_gpr64()
                && i.op1_register() != Register::RSP =>
        {
            let op = rmw_op(i.mnemonic())?;
            Some((
                Some(out_slot),
                Op::StackRmw64 {
                    offset,
                    op,
                    rhs: Some(slot(i.op1_register())),
                    imm: 0,
                },
            ))
        }
        Code::Add_r64_rm64 | Code::Sub_r64_rm64 | Code::Xor_r64_rm64
            if i.op0_register().is_gpr64() && i.op0_register() != Register::RSP =>
        {
            let op = rmw_op(i.mnemonic())?;
            let dst = slot(i.op0_register());
            let (base, _) = slots.load(offset, Width::Qword)?;
            let source = stack::slot(base)?;
            Some((
                Some(dst),
                Op::StackBinOp64 {
                    dst,
                    offset,
                    base,
                    source,
                    op,
                },
            ))
        }
        _ => None,
    }
}

fn lift_field(i: &Instruction, base: Slot, disp: i32) -> Option<(Option<Slot>, Op<Slot>)> {
    use Code::*;
    let dst = i.op0_register();
    let src = i.op1_register();
    let non_neg_u32 = u32::try_from(disp).ok();

    // Loads from `[base + disp]` (widening offset cap up to 65536 and supporting negative disp).
    if i.op1_kind() == OpKind::Memory && dst.is_gpr() && dst.full_register() != Register::RSP {
        match i.code() {
            Movsxd_r64_rm32 if dst.is_gpr64() => {
                return Some((
                    Some(slot(dst)),
                    Op::SignedField32To64 { base, offset: disp },
                ));
            }
            Mov_r64_rm64 if dst.is_gpr64() => {
                if let Some(off) = non_neg_u32 {
                    return (off <= 65_528)
                        .then_some((Some(slot(dst)), Op::Field64 { base, offset: off }));
                }
                return Some((
                    Some(slot(dst)),
                    Op::FieldLoadSignedOff {
                        base,
                        offset: disp,
                        bits: 64,
                        signed: false,
                    },
                ));
            }
            Mov_r32_rm32 if dst.is_gpr32() => {
                if let Some(off) = non_neg_u32 {
                    return (off <= 65_532)
                        .then_some((Some(slot(dst)), Op::Field32 { base, offset: off }));
                }
                return Some((
                    Some(slot(dst)),
                    Op::FieldLoadSignedOff {
                        base,
                        offset: disp,
                        bits: 32,
                        signed: false,
                    },
                ));
            }
            Movzx_r32_rm8 | Movzx_r32_rm16 | Movsx_r32_rm8 | Movsx_r32_rm16 if dst.is_gpr32() => {
                let width = if matches!(i.code(), Movzx_r32_rm8 | Movsx_r32_rm8) {
                    Narrow::Byte
                } else {
                    Narrow::Half
                };
                let signed = matches!(i.code(), Movsx_r32_rm8 | Movsx_r32_rm16);
                if let Some(off) = non_neg_u32
                    && off <= 65_532
                {
                    let op = if signed {
                        Op::SignedField {
                            base,
                            offset: off,
                            width,
                        }
                    } else {
                        Op::NarrowField {
                            base,
                            offset: off,
                            width,
                        }
                    };
                    return Some((Some(slot(dst)), op));
                }
                return Some((
                    Some(slot(dst)),
                    Op::FieldLoadSignedOff {
                        base,
                        offset: disp,
                        bits: width.bits() as u8,
                        signed,
                    },
                ));
            }
            Movzx_r64_rm8 | Movzx_r64_rm16 | Movsx_r64_rm8 | Movsx_r64_rm16 if dst.is_gpr64() => {
                let bits = if matches!(i.code(), Movzx_r64_rm8 | Movsx_r64_rm8) {
                    8
                } else {
                    16
                };
                let signed = matches!(i.code(), Movsx_r64_rm8 | Movsx_r64_rm16);
                return Some((
                    Some(slot(dst)),
                    Op::FieldLoadExt64 {
                        base,
                        offset: disp,
                        bits,
                        signed,
                    },
                ));
            }
            // Reg-mem ALU (`add/sub/xor reg, [base+disp]`) and `test [base+disp], ...`
            // are projected via `llil_project::project_step`.
            // Reg-mem Compare: `cmp reg, [base + disp]` (8/16/32/64-bit).
            _ if i.mnemonic() == Mnemonic::Cmp
                && (low_byte(dst) || dst.is_gpr16() || dst.is_gpr32() || dst.is_gpr64()) =>
            {
                let bits = if dst.is_gpr64() {
                    64
                } else if dst.is_gpr32() {
                    32
                } else if dst.is_gpr16() {
                    16
                } else {
                    8
                };
                return Some((
                    Some(ZF),
                    Op::FieldEqualReg {
                        base,
                        offset: disp,
                        bits,
                        reg: slot(dst),
                        mem_lhs: false,
                        cmp: CmpPred::Eq,
                    },
                ));
            }
            _ => return None,
        }
    }

    // Stores, memory-LHS compares, and memory RMW to `[base + disp]`.
    if i.op0_kind() == OpKind::Memory {
        match i.mnemonic() {
            Mnemonic::Mov => {
                if i.op1_kind() == OpKind::Register && src.full_register() != Register::RSP {
                    if src.is_gpr64() {
                        if let Some(off) = non_neg_u32
                            && off <= 65_528
                        {
                            return Some((
                                Some(stack::FIELD_WRITE),
                                Op::WriteField64 {
                                    base,
                                    offset: off,
                                    source: slot(src),
                                },
                            ));
                        }
                        if disp < 0 {
                            return Some((
                                Some(stack::FIELD_WRITE),
                                Op::WriteFieldSignedOff {
                                    base,
                                    offset: disp,
                                    bits: 64,
                                    src: slot(src),
                                },
                            ));
                        }
                    }
                    if src.is_gpr32() {
                        if let Some(off) = non_neg_u32
                            && off <= 65_532
                        {
                            return Some((
                                Some(stack::FIELD_WRITE),
                                Op::WriteField32 {
                                    base,
                                    offset: off,
                                    source: slot(src),
                                },
                            ));
                        }
                        if disp < 0 {
                            return Some((
                                Some(stack::FIELD_WRITE),
                                Op::WriteFieldSignedOff {
                                    base,
                                    offset: disp,
                                    bits: 32,
                                    src: slot(src),
                                },
                            ));
                        }
                    }
                    if low_byte(src) || src.is_gpr16() {
                        let width = if low_byte(src) {
                            Narrow::Byte
                        } else {
                            Narrow::Half
                        };
                        return Some((
                            Some(stack::FIELD_WRITE),
                            Op::FieldWriteNarrow {
                                base,
                                offset: disp,
                                width,
                                source: slot(src),
                            },
                        ));
                    }
                } else if let Some(imm) = imm_for_op(i, 1)
                    && let Some(bits) = mem_width_bits(i)
                {
                    return Some((
                        Some(stack::FIELD_WRITE),
                        Op::FieldWriteImm {
                            base,
                            offset: disp,
                            bits,
                            imm,
                        },
                    ));
                }
            }
            Mnemonic::Cmp => {
                if i.op1_kind() == OpKind::Register
                    && (low_byte(src) || src.is_gpr16() || src.is_gpr32() || src.is_gpr64())
                {
                    let bits = if src.is_gpr64() {
                        64
                    } else if src.is_gpr32() {
                        32
                    } else if src.is_gpr16() {
                        16
                    } else {
                        8
                    };
                    return Some((
                        Some(ZF),
                        Op::FieldEqualReg {
                            base,
                            offset: disp,
                            bits,
                            reg: slot(src),
                            mem_lhs: true,
                            cmp: CmpPred::Eq,
                        },
                    ));
                }
                if let Some(imm) = imm_for_op(i, 1)
                    && let Some(bits) = mem_width_bits(i)
                {
                    match bits {
                        8 => {
                            return Some((
                                Some(ZF),
                                Op::FieldEqualImmNarrow {
                                    base,
                                    offset: disp,
                                    width: Narrow::Byte,
                                    imm: imm as u8 as u16,
                                },
                            ));
                        }
                        16 => {
                            return Some((
                                Some(ZF),
                                Op::FieldEqualImmNarrow {
                                    base,
                                    offset: disp,
                                    width: Narrow::Half,
                                    imm: imm as u16,
                                },
                            ));
                        }
                        32 if non_neg_u32.is_some_and(|o| o <= 65_532) => {
                            return Some((
                                Some(ZF),
                                Op::FieldEqualImm32 {
                                    base,
                                    offset: non_neg_u32.unwrap(),
                                    imm: imm as u32,
                                },
                            ));
                        }
                        32 if disp < 0 => {
                            return Some((
                                Some(ZF),
                                Op::FieldEqualImmSignedOff {
                                    base,
                                    offset: disp,
                                    bits: 32,
                                    imm: imm as i32 as i64,
                                },
                            ));
                        }
                        64 if non_neg_u32.is_some_and(|o| o <= 65_528) => {
                            return Some((
                                Some(ZF),
                                Op::FieldEqualImm64 {
                                    base,
                                    offset: non_neg_u32.unwrap(),
                                    imm,
                                },
                            ));
                        }
                        64 if disp < 0 => {
                            return Some((
                                Some(ZF),
                                Op::FieldEqualImmSignedOff {
                                    base,
                                    offset: disp,
                                    bits: 64,
                                    imm: imm as i64,
                                },
                            ));
                        }
                        _ => {}
                    }
                }
            }
            // `test [base + disp], ...` is projected via `llil_project::project_step`.
            m if rmw_op(m).is_some() => {
                let op = rmw_op(m)?;
                let bits = mem_width_bits(i)?;
                let valid_rhs = if op == MemRmwOp::Shr {
                    src == Register::CL
                } else {
                    src.is_gpr32() || src.is_gpr64() || src.is_gpr16() || low_byte(src)
                };
                if i.op1_kind() == OpKind::Register && valid_rhs {
                    return Some((
                        Some(stack::FIELD_WRITE),
                        Op::FieldRmw {
                            base,
                            offset: disp,
                            bits,
                            op,
                            rhs: Some(slot(src)),
                            imm: 0,
                        },
                    ));
                }
                if let Some(imm) = imm_for_op(i, 1) {
                    return Some((
                        Some(stack::FIELD_WRITE),
                        Op::FieldRmw {
                            base,
                            offset: disp,
                            bits,
                            op,
                            rhs: None,
                            imm,
                        },
                    ));
                }
            }
            _ => {}
        }
    }
    None
}

fn lift_indexed(i: &Instruction, base: Slot, disp: i32) -> Option<(Option<Slot>, Op<Slot>)> {
    let idx_reg = i.memory_index();
    if !idx_reg.is_gpr64() || idx_reg == Register::RSP {
        return None;
    }
    let scale = i.memory_index_scale() as u8;
    if !matches!(scale, 1 | 2 | 4 | 8) {
        return None;
    }
    let index = slot(idx_reg);
    let dst = i.op0_register();
    let src = i.op1_register();

    // Indexed loads (`mov/movzx/movsx/movsxd reg, [base + idx*scale + disp]`).
    if i.op1_kind() == OpKind::Memory && dst.is_gpr() && dst.full_register() != Register::RSP {
        let bits = match i.code() {
            Code::Mov_r64_rm64 if dst.is_gpr64() => (64, false),
            Code::Movsxd_r64_rm32 if dst.is_gpr64() => (32, true),
            Code::Mov_r32_rm32 if dst.is_gpr32() => (32, false),
            Code::Movzx_r32_rm8 if dst.is_gpr32() => (8, false),
            Code::Movzx_r32_rm16 if dst.is_gpr32() => (16, false),
            Code::Movsx_r32_rm8 if dst.is_gpr32() => (8, true),
            Code::Movsx_r32_rm16 if dst.is_gpr32() => (16, true),
            _ => return None,
        };
        return Some((
            Some(slot(dst)),
            Op::IndexedLoad {
                base,
                index,
                scale,
                disp,
                bits: bits.0,
                signed: bits.1,
            },
        ));
    }

    // Indexed stores & compares (`mov`/`cmp [base + idx*scale + disp], ...`).
    if i.op0_kind() == OpKind::Memory {
        let bits = mem_width_bits(i)?;
        if i.mnemonic() == Mnemonic::Mov {
            if i.op1_kind() == OpKind::Register
                && src.full_register() != Register::RSP
                && (src.is_gpr64() || src.is_gpr32() || src.is_gpr16() || low_byte(src))
            {
                return Some((
                    Some(stack::FIELD_WRITE),
                    Op::IndexedStore {
                        base,
                        index,
                        scale,
                        disp,
                        bits,
                        source: Some(slot(src)),
                        imm: 0,
                    },
                ));
            }
            if let Some(imm) = imm_for_op(i, 1) {
                return Some((
                    Some(stack::FIELD_WRITE),
                    Op::IndexedStore {
                        base,
                        index,
                        scale,
                        disp,
                        bits,
                        source: None,
                        imm,
                    },
                ));
            }
        }
        if i.mnemonic() == Mnemonic::Cmp {
            if let Some(imm) = imm_for_op(i, 1) {
                return Some((
                    Some(ZF),
                    Op::IndexedEqualImm {
                        base,
                        index,
                        scale,
                        disp,
                        bits,
                        imm,
                    },
                ));
            }
            if i.op1_kind() == OpKind::Register
                && src.full_register() != Register::RSP
                && (src.is_gpr64() || src.is_gpr32() || src.is_gpr16() || low_byte(src))
            {
                return Some((
                    Some(ZF),
                    Op::IndexedEqualReg {
                        base,
                        index,
                        scale,
                        disp,
                        bits,
                        reg: slot(src),
                        mem_lhs: true,
                        cmp: CmpPred::Eq,
                    },
                ));
            }
        }
    }
    None
}
