//! R4.18.6 floating-point ABI support (SysV AMD64 / Win64 XMM arguments,
//! `fp_return`, `xmm_clobbered_mask`, and Win64 callee-saved XMM validation).
use super::super::ir::FpType;
use super::super::stack;
use super::*;
use iced_x86::{
    Code, Decoder, DecoderOptions, EncodingKind, Instruction, InstructionInfoFactory, OpAccess,
    OpKind, Register,
};
use std::collections::VecDeque;

/// SysV AMD64 treats all 16 XMM registers (`xmm0..=xmm15`) as caller-saved.
pub(super) const SYSV_XMM_CLOBBER_MASK: u16 = 0xffff;
/// Win64 treats `xmm0..=xmm5` as volatile and `xmm6..=xmm15` as callee-saved.
pub(super) const WIN64_XMM_CLOBBER_MASK: u16 = 0x003f;

/// SysV AMD64 FP positional argument registers (`xmm0..=xmm7`).
#[allow(dead_code)]
pub(super) const SYSV_FP_ARGS: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 7];
/// Win64 mixed positional argument XMM indices (`xmm0..=xmm3`).
#[allow(dead_code)]
pub(super) const WIN64_FP_ARGS: [u8; 4] = [0, 1, 2, 3];

/// Resolved FP metadata for an `Op::AbiCall`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FpCallInfo {
    pub fp_args: u8,
    pub fp_return: Option<FpType>,
    pub xmm_clobbered_mask: u16,
}

/// Platform default XMM clobber mask for external/unverified calls.
pub(super) fn xmm_clobbered_mask(pe: bool) -> u16 {
    if pe {
        WIN64_XMM_CLOBBER_MASK
    } else {
        SYSV_XMM_CLOBBER_MASK
    }
}

/// Map a 0-based FP argument index to its `Slot` under the selected ABI.
#[allow(dead_code)]
pub(super) fn fp_arg_slot(pos: usize, pe: bool) -> Option<Slot> {
    let limit = if pe {
        WIN64_FP_ARGS.len()
    } else {
        SYSV_FP_ARGS.len()
    };
    (pos < limit).then(|| stack::xmm_slot(pos as u8)).flatten()
}

fn strip_import_suffix(name: &str) -> &str {
    name.strip_suffix("@plt").unwrap_or(name)
}

/// Known standard C libm FP parameter types for common imported math functions.
/// Returned slices describe positional XMM argument types (`xmm0`, `xmm1`, ...).
pub(in crate::semantics::flow) fn known_math_fp_arg_types(name: &str) -> Option<&'static [Type]> {
    static F64_1: [Type; 1] = [Type::Float64];
    static F64_2: [Type; 2] = [Type::Float64, Type::Float64];
    static F32_1: [Type; 1] = [Type::Float32];
    static F32_2: [Type; 2] = [Type::Float32, Type::Float32];
    match strip_import_suffix(name) {
        "exp" | "exp2" | "expm1" | "log" | "log2" | "log10" | "log1p" | "sin" | "cos" | "tan"
        | "asin" | "acos" | "atan" | "sinh" | "cosh" | "tanh" | "sqrt" | "cbrt" | "floor"
        | "ceil" | "trunc" | "round" | "rint" | "nearbyint" | "fabs" | "erf" | "erfc"
        | "tgamma" | "lgamma" | "ldexp" => Some(&F64_1),
        "pow" | "atan2" | "fmod" | "hypot" | "fmin" | "fmax" | "copysign" | "remainder" => {
            Some(&F64_2)
        }
        "expf" | "exp2f" | "expm1f" | "logf" | "log2f" | "log10f" | "log1pf" | "sinf" | "cosf"
        | "tanf" | "asinf" | "acosf" | "atanf" | "sinhf" | "coshf" | "tanhf" | "sqrtf"
        | "cbrtf" | "floorf" | "ceilf" | "truncf" | "roundf" | "rintf" | "nearbyintf" | "fabsf"
        | "erff" | "erfcf" | "tgammaf" | "lgammaf" | "ldexpf" => Some(&F32_1),
        "powf" | "atan2f" | "fmodf" | "hypotf" | "fminf" | "fmaxf" | "copysignf" | "remainderf" => {
            Some(&F32_2)
        }
        _ => None,
    }
}

pub(in crate::semantics::flow) fn known_math_fp_return(name: &str) -> Option<FpType> {
    match strip_import_suffix(name) {
        "exp" | "exp2" | "expm1" | "log" | "log2" | "log10" | "log1p" | "sin" | "cos" | "tan"
        | "asin" | "acos" | "atan" | "atan2" | "sinh" | "cosh" | "tanh" | "sqrt" | "cbrt"
        | "pow" | "hypot" | "floor" | "ceil" | "trunc" | "round" | "rint" | "nearbyint"
        | "fabs" | "fmod" | "remainder" | "copysign" | "fmin" | "fmax" | "fma" | "ldexp"
        | "erf" | "erfc" | "tgamma" | "lgamma" | "atof" | "strtod" | "difftime" => {
            Some(FpType::Float64)
        }
        "expf" | "exp2f" | "expm1f" | "logf" | "log2f" | "log10f" | "log1pf" | "sinf" | "cosf"
        | "tanf" | "asinf" | "acosf" | "atanf" | "atan2f" | "sinhf" | "coshf" | "tanhf"
        | "sqrtf" | "cbrtf" | "powf" | "hypotf" | "floorf" | "ceilf" | "truncf" | "roundf"
        | "rintf" | "nearbyintf" | "fabsf" | "fmodf" | "remainderf" | "copysignf" | "fminf"
        | "fmaxf" | "fmaf" | "ldexpf" | "erff" | "erfcf" | "tgammaf" | "lgammaf" | "strtof" => {
            Some(FpType::Float32)
        }
        _ => None,
    }
}

/// Resolve FP argument bitmask, FP return type, and XMM clobber mask for a call site.
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_call_fp(
    _target: u64,
    import_name: Option<&str>,
    pe: bool,
    state: &[Use; COUNT],
    clobbered_xmm: u16,
    bindings: &[Binding],
) -> FpCallInfo {
    let max_slots = if pe { 4usize } else { 8usize };
    let known_arg_tys = import_name.and_then(known_math_fp_arg_types);
    let mut fp_args = 0u8;
    for pos in 0..max_slots {
        let Some(slot) = stack::xmm_slot(pos as u8) else {
            continue;
        };
        if (clobbered_xmm & (1u16 << pos)) != 0 {
            continue;
        }
        match state[slot.0 as usize] {
            Use::Def(id) => {
                if matches!(
                    bindings.get(id).map(|b| b.ty),
                    Some(Type::Float32 | Type::Float64)
                ) {
                    fp_args |= 1u8 << pos;
                }
            }
            // Only forward live-in caller XMM registers when an imported signature
            // explicitly declares that XMM positional parameter.
            Use::Input(_) => {
                if known_arg_tys.is_some_and(|tys| pos < tys.len()) {
                    fp_args |= 1u8 << pos;
                }
            }
        }
    }
    let fp_return = import_name.and_then(known_math_fp_return);
    FpCallInfo {
        fp_args,
        fp_return,
        xmm_clobbered_mask: xmm_clobbered_mask(pe),
    }
}

/// Compute the SSA return `Type` for a call given `wide_return` and `fp_return`.
pub(super) fn call_return_type(wide_return: bool, fp_return: Option<FpType>) -> Type {
    match fp_return {
        Some(FpType::Float32) => Type::Float32,
        Some(FpType::Float64) => Type::Float64,
        None if wide_return => Type::Wide64,
        None => Type::Word32,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct XmmSaveSlot {
    offset: i64,
    width: u8,
}

#[derive(Clone, Default, PartialEq, Eq)]
struct XmmFrameState {
    sp: i64,
    /// Saved entry-relative slot for `xmm6..=xmm15` (index `k - 6`).
    saved: [Option<XmmSaveSlot>; 10],
    /// Bit `k - 6` set when low bits `0..64` (or any bits) of `xmm{k}` differ from entry.
    dirty: u16,
    /// Bit `k - 6` set when upper bits `64..128` of `xmm{k}` may differ from entry.
    upper_dirty: u16,
    /// True if `rsp` escaped into a GPR; saved stack slots can no longer be trusted.
    escaped: bool,
}

/// Supported Win64 callee-saved XMM save forms.
/// Accepts full 16-byte saves (`movaps`/`movups`/`movapd`/`movupd`/`movdqa`/`movdqu`)
/// and scalar-64-bit lane saves (`movsd`, required by frozen Group 8 `win64_xmm6_saved`)
/// strictly when `upper_dirty == false` so bits `64..127` stay unmodified.
/// 4-byte `movss` saves, any `upper_dirty` clobber, and unsaved `xmm6..=xmm15` writes fail closed.
fn xmm_save_width(code: Code) -> Option<u8> {
    match code {
        Code::Movsd_xmmm64_xmm => Some(8),
        Code::Movaps_xmmm128_xmm
        | Code::Movups_xmmm128_xmm
        | Code::Movapd_xmmm128_xmm
        | Code::Movupd_xmmm128_xmm
        | Code::Movdqa_xmmm128_xmm
        | Code::Movdqu_xmmm128_xmm => Some(16),
        _ => None,
    }
}

fn xmm_restore_width(code: Code) -> Option<u8> {
    match code {
        Code::Movsd_xmm_xmmm64 => Some(8),
        Code::Movaps_xmm_xmmm128
        | Code::Movups_xmm_xmmm128
        | Code::Movapd_xmm_xmmm128
        | Code::Movupd_xmm_xmmm128
        | Code::Movdqa_xmm_xmmm128
        | Code::Movdqu_xmm_xmmm128 => Some(16),
        _ => None,
    }
}

fn preserves_upper64_scalar(ins: &Instruction) -> bool {
    // Legacy reg-reg scalar SSE ops leave bits 64..127 of the destination XMM unchanged.
    // Per Intel SDM Vol. 2B, memory-source `movss`/`movsd` zeroes `DEST[127:32]` / `DEST[127:64]`.
    ins.encoding() == EncodingKind::Legacy
        && matches!(
            ins.code(),
            Code::Movsd_xmm_xmmm64
                | Code::Movss_xmm_xmmm32
                | Code::Addsd_xmm_xmmm64
                | Code::Subsd_xmm_xmmm64
                | Code::Mulsd_xmm_xmmm64
                | Code::Divsd_xmm_xmmm64
                | Code::Addss_xmm_xmmm32
                | Code::Subss_xmm_xmmm32
                | Code::Mulss_xmm_xmmm32
                | Code::Divss_xmm_xmmm32
                | Code::Cvtsi2sd_xmm_rm32
                | Code::Cvtsi2sd_xmm_rm64
                | Code::Cvtsi2ss_xmm_rm32
                | Code::Cvtsi2ss_xmm_rm64
                | Code::Cvtss2sd_xmm_xmmm32
                | Code::Cvtsd2ss_xmm_xmmm64
        )
        && !(matches!(ins.code(), Code::Movss_xmm_xmmm32 | Code::Movsd_xmm_xmmm64)
            && ins.op1_kind() == OpKind::Memory)
}

fn overlaps(a_off: i64, a_len: i64, b_off: i64, b_len: i64) -> bool {
    a_off < b_off.saturating_add(b_len) && b_off < a_off.saturating_add(a_len)
}

fn clear_overlapping_saves(st: &mut XmmFrameState, off: i64, len: i64) {
    for slot in &mut st.saved {
        if let Some(s) = *slot
            && overlaps(s.offset, i64::from(s.width), off, len)
        {
            *slot = None;
        }
    }
}

fn is_write(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn merge_xmm_state(dst: &mut XmmFrameState, incoming: &XmmFrameState) -> bool {
    let mut changed = false;
    if incoming.escaped && !dst.escaped {
        dst.escaped = true;
        changed = true;
    }
    if (dst.dirty | incoming.dirty) != dst.dirty {
        dst.dirty |= incoming.dirty;
        changed = true;
    }
    if (dst.upper_dirty | incoming.upper_dirty) != dst.upper_dirty {
        dst.upper_dirty |= incoming.upper_dirty;
        changed = true;
    }
    for (d, i) in dst.saved.iter_mut().zip(incoming.saved.iter()) {
        if dst.escaped {
            if d.is_some() {
                *d = None;
                changed = true;
            }
        } else if *d != *i && d.is_some() {
            *d = None;
            changed = true;
        }
    }
    changed
}

fn leaks_rsp(ins: &Instruction) -> bool {
    (matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m)
        && (ins.memory_base() == Register::RSP || ins.memory_index() == Register::RSP))
        || (matches!(
            ins.code(),
            Code::Mov_r64_rm64 | Code::Mov_rm64_r64 | Code::Mov_r32_rm32 | Code::Mov_rm32_r32
        ) && ins.op1_kind() == OpKind::Register
            && matches!(ins.op1_register(), Register::RSP | Register::ESP))
        || (matches!(ins.code(), Code::Push_r64)
            && ins.op0_kind() == OpKind::Register
            && ins.op0_register() == Register::RSP)
        || (ins.mnemonic() == iced_x86::Mnemonic::Xchg
            && (matches!(ins.op0_register(), Register::RSP | Register::ESP)
                || matches!(ins.op1_register(), Register::RSP | Register::ESP)))
        || (ins.op0_kind() == OpKind::Register
            && !matches!(ins.op0_register(), Register::RSP | Register::ESP)
            && ins.op_count() >= 2
            && ins.op1_kind() == OpKind::Register
            && matches!(ins.op1_register(), Register::RSP | Register::ESP))
}

/// Verify Win64 callee-saved XMM register (`xmm6..=xmm15`) preservation across
/// caller blocks. On SysV (`!pe`), all XMM registers are volatile so this returns `Ok(())`.
/// On Win64 (`pe`), any write to `xmm6..=xmm15` must be preceded by a matching save of
/// its entry value to a non-escaping `[rsp + disp]` slot and restored from that exact
/// entry-relative slot before every exit.
pub(super) fn check_xmm_callee_saves(
    graph: &Structure,
    caller_blocks: &Set<u64>,
    pe: bool,
) -> Result<()> {
    if !pe {
        return Ok(());
    }
    let blocks: Map<u64, &crate::structure::Block> =
        graph.blocks.iter().map(|b| (b.start, b)).collect();
    let mut entry_states: Map<u64, XmmFrameState> = Map::new();
    entry_states.insert(graph.root, XmmFrameState::default());
    let mut queue = VecDeque::from([graph.root]);
    let mut factory = InstructionInfoFactory::new();
    let mut steps = 0usize;

    while let Some(bstart) = queue.pop_front() {
        steps += 1;
        if steps > 1024 {
            return Err(diagnostics::stop_at(
                bstart,
                "Win64 callee-saved xmm analysis exceeded iteration budget",
            ));
        }
        let Some(block) = blocks.get(&bstart) else {
            continue;
        };
        let mut st = entry_states[&bstart].clone();

        for (&va, line) in graph.lines.range(block.start..=block.last) {
            let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
            if ins.is_invalid() {
                return Err(diagnostics::stop_at(
                    va,
                    "invalid instruction in Win64 xmm check",
                ));
            }
            if leaks_rsp(&ins) {
                st.escaped = true;
                st.saved = [None; 10];
            }
            let plain_mem = !ins.has_lock_prefix()
                && !ins.has_segment_prefix()
                && ins.encoding() == EncodingKind::Legacy;

            // Track RSP delta to match entry-relative stack slots.
            if plain_mem && !ins.has_rep_prefix() && !ins.has_repne_prefix() {
                match ins.code() {
                    Code::Push_r64 | Code::Pushq_imm8 | Code::Pushq_imm32 => st.sp -= 8,
                    Code::Pop_r64 => {
                        let sp = st.sp;
                        clear_overlapping_saves(&mut st, sp, 8);
                        st.sp += 8;
                    }
                    Code::Sub_rm64_imm8 | Code::Sub_rm64_imm32
                        if ins.op0_register() == Register::RSP =>
                    {
                        let imm = if ins.code() == Code::Sub_rm64_imm8 {
                            ins.immediate8to64()
                        } else {
                            ins.immediate32to64()
                        };
                        st.sp = st.sp.saturating_sub(imm);
                    }
                    Code::Add_rm64_imm8 | Code::Add_rm64_imm32
                        if ins.op0_register() == Register::RSP =>
                    {
                        let imm = if ins.code() == Code::Add_rm64_imm8 {
                            ins.immediate8to64()
                        } else {
                            ins.immediate32to64()
                        };
                        st.sp = st.sp.saturating_add(imm);
                        for slot in &mut st.saved {
                            if let Some(s) = *slot
                                && s.offset < st.sp
                            {
                                *slot = None;
                            }
                        }
                    }
                    _ => {}
                }
            }

            // Recognize callee-saved XMM save: `movsd`/`movaps`/etc. `[rsp + disp], xmm6..15`.
            if plain_mem
                && let Some(width) = xmm_save_width(ins.code())
                && ins.op0_kind() == OpKind::Memory
                && ins.memory_base() == Register::RSP
                && ins.memory_index() == Register::None
                && ins.op1_kind() == OpKind::Register
                && ins.op1_register().is_xmm()
                && (6..=15).contains(&ins.op1_register().number())
            {
                let disp = ins.memory_displacement64() as i64;
                if disp >= 0
                    && !st.escaped
                    && let Some(entry_off) = st.sp.checked_add(disp)
                {
                    let idx = ins.op1_register().number() - 6;
                    let bit = 1u16 << idx;
                    clear_overlapping_saves(&mut st, entry_off, i64::from(width));
                    let entry_clean = if width >= 16 {
                        (st.dirty & bit) == 0 && (st.upper_dirty & bit) == 0
                    } else {
                        (st.dirty & bit) == 0
                    };
                    if entry_clean {
                        st.saved[idx] = Some(XmmSaveSlot {
                            offset: entry_off,
                            width,
                        });
                    }
                }
                continue;
            }

            // Recognize callee-saved XMM restore: `movsd`/`movaps`/etc. `xmm6..15, [rsp + disp]`.
            if plain_mem
                && let Some(width) = xmm_restore_width(ins.code())
                && ins.op0_kind() == OpKind::Register
                && ins.op0_register().is_xmm()
                && (6..=15).contains(&ins.op0_register().number())
                && ins.op1_kind() == OpKind::Memory
                && ins.memory_base() == Register::RSP
                && ins.memory_index() == Register::None
            {
                let disp = ins.memory_displacement64() as i64;
                if disp >= 0
                    && !st.escaped
                    && let Some(entry_off) = st.sp.checked_add(disp)
                {
                    let idx = ins.op0_register().number() - 6;
                    let bit = 1u16 << idx;
                    if let Some(saved) = st.saved[idx]
                        && saved.offset == entry_off
                        && saved.width == width
                        && (width >= 16 || (st.upper_dirty & bit) == 0)
                    {
                        st.dirty &= !bit;
                        if width >= 16 {
                            st.upper_dirty &= !bit;
                        }
                        continue;
                    }
                }
            }

            // Any call when stack pointer escaped may overwrite saved XMM stack slots.
            if matches!(ins.code(), Code::Call_rel32_64 | Code::Call_rm64) && st.escaped {
                st.saved = [None; 10];
            }

            let info = factory.info(&ins);
            for m in info.used_memory() {
                if !is_write(m.access()) {
                    continue;
                }
                if m.base() == Register::RSP && m.index() == Register::None {
                    if let Some(off) = st.sp.checked_add(m.displacement() as i64) {
                        let sz = (m.memory_size().size() as i64).max(1);
                        clear_overlapping_saves(&mut st, off, sz);
                    } else {
                        st.saved = [None; 10];
                    }
                } else if m.base() == Register::RSP || m.index() == Register::RSP || st.escaped {
                    st.saved = [None; 10];
                }
            }

            let preserves_hi = preserves_upper64_scalar(&ins);
            for r in info.used_registers() {
                if !is_write(r.access()) {
                    continue;
                }
                let reg = r.register().full_register();
                if reg.is_vector_register() && (6..=15).contains(&reg.number()) {
                    let idx = reg.number() - 6;
                    let bit = 1u16 << idx;
                    st.dirty |= bit;
                    if !preserves_hi {
                        st.upper_dirty |= bit;
                    }
                }
            }
        }

        let last_line = &graph.lines[&block.last];
        let last_ins =
            Decoder::with_ip(64, &last_line.bytes, block.last, DecoderOptions::NONE).decode();
        if crate::functions::is_hardware_trap(&last_ins, pe) {
            continue;
        }
        let caller_succs: Vec<u64> = graph
            .outgoing(block.last)
            .filter(|e| !matches!(e.kind, Kind::Data | Kind::Call))
            .filter_map(|e| e.to)
            .filter(|dst| caller_blocks.contains(dst))
            .collect();

        if last_ins.code() == Code::Retnq || caller_succs.is_empty() {
            if st.dirty != 0 || st.upper_dirty != 0 {
                return Err(diagnostics::stop_at(
                    block.last,
                    "unrestored Win64 callee-saved xmm register",
                ));
            }
            continue;
        }

        for dst in caller_succs {
            if let Some(prev) = entry_states.get_mut(&dst) {
                if prev.sp != st.sp {
                    return Err(diagnostics::stop_at(
                        dst,
                        "mismatched stack delta in Win64 xmm check",
                    ));
                }
                if merge_xmm_state(prev, &st) {
                    queue.push_back(dst);
                }
            } else {
                entry_states.insert(dst, st.clone());
                queue.push_back(dst);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn difftime_returns_double_with_zero_fp_args() {
        assert_eq!(known_math_fp_return("difftime"), Some(FpType::Float64));
        assert_eq!(known_math_fp_return("difftime@plt"), Some(FpType::Float64));
        assert_eq!(known_math_fp_arg_types("difftime"), None);
        assert_eq!(known_math_fp_arg_types("difftime@plt"), None);
    }
}
