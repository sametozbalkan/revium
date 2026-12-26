//! R4.18.6 + R4.18.9 scalar SSE/FP instruction lifter (`movss`, `movsd`, `xorps`,
//! `xorpd`, `pxor` self-zero, 16-byte proven-zero stores, `add`/`sub`/`mul`/`div`,
//! `cvtsi2s*`, `cvtts*2si`, `cvts*2s*`, `ucomis*`, `comis*`).
//!
//! Strictly fail-closed:
//! - Rejects `lock`, segment prefixes (`fs:`, `gs:`, etc.), and non-legacy encodings
//!   (all VEX/EVEX AVX instructions like `vaddsd`, `vpxor`, `vmovdqu`).
//! - Rejects x87, non-zero packed SSE stores, packed SIMD arithmetic (`paddd`,
//!   `pshufd`, non-self `pxor`), MXCSR, and non-FP condition codes after `(u)comis*`.
//! - Rejects 16-byte zero stores to RIP-relative, `.rodata`, executable, unmapped,
//!   or ambiguous backing.
//! - Never folds `subsd xmm, xmm` or `subss xmm, xmm` to `0.0` (IEEE-754 NaN/Inf soundness).
use super::ir::{FloatBinOp, FloatPred, ZF};
use super::llil::{self, LlilKind};
use super::{Op, Slot, Span, Trace, Value, Width, stack};
use crate::Image;
use iced_x86::{
    Code, ConditionCode, EncodingKind, Instruction, InstructionInfoFactory, OpKind, Register,
};
use revium_core::{Backing, FileOffset, Resolution, Va};

const MAX_FIELD_OFFSET: i32 = 65_536;

fn xmm_reg(r: Register) -> Option<Slot> {
    (r.is_xmm() && r.number() < 16)
        .then(|| stack::xmm_slot(r.number() as u8))
        .flatten()
}

fn gpr32_reg(r: Register) -> Option<Slot> {
    (r.is_gpr32() && r != Register::ESP).then(|| Slot(r.number() as u8))
}

fn gpr64_reg(r: Register) -> Option<Slot> {
    (r.is_gpr64() && r != Register::RSP).then(|| Slot(r.number() as u8))
}

/// Read `N` contiguous bytes from a single immutable, read-only, non-executable
/// segment (e.g. `.rodata` / `.rdata`). Works on both static and dynamic images.
fn rodata_bytes<const N: usize>(image: &Image<'_>, va: u64) -> Option<(Span, [u8; N])> {
    let end = va.checked_add(N as u64)?;
    let mut touched = image.segments.iter().filter(|s| {
        let start = s.mapping.va_start().0;
        start < end && start.saturating_add(s.mapping.memory_size()) > va
    });
    let seg = touched.next()?;
    if !seg.read_only || seg.executable || touched.next().is_some() {
        return None;
    }
    let Resolution::Unique(Backing::File(file)) = image.backing(Va(va)) else {
        return None;
    };
    for i in 1..(N as u64) {
        if image.backing(Va(va.checked_add(i)?))
            != Resolution::Unique(Backing::File(FileOffset(file.0 + i)))
        {
            return None;
        }
    }
    let end_file = file.0.checked_add(N as u64)?;
    let mapping = &seg.mapping;
    if end_file > mapping.file_start().0 + mapping.file_size()
        || image.segments.iter().map(|s| &s.mapping).any(|other| {
            let start = other.file_start().0;
            !std::ptr::eq(other, mapping)
                && other.file_size() != 0
                && start < end_file
                && start + other.file_size() > file.0
        })
    {
        return None;
    }
    let raw = image.bytes.get_slice(file.0, N)?;
    let bytes: [u8; N] = raw.try_into().ok()?;
    Some((
        Span {
            va,
            file: file.0,
            len: N as u8,
        },
        bytes,
    ))
}

/// Return `true` only when the most recent write/clobber affecting `src` in
/// `trace.steps` is an explicit SSE all-bits-zero instruction (`pxor`/`xorps`/`xorpd`
/// self-zero). Any intervening write, call clobber, or unknown input returns `false`.
fn proven_xmm_zero(trace: &Trace, src: Slot) -> bool {
    if !stack::is_xmm(src) {
        return false;
    }
    let xmm_idx = src.0 - stack::XMM_BASE;
    for step in trace.steps.iter().rev() {
        match step.raw {
            Op::AbiCall {
                xmm_clobbered_mask,
                fp_return,
                ..
            } => {
                if (xmm_idx == 0 && fp_return.is_some())
                    || (xmm_clobbered_mask & (1u16 << xmm_idx)) != 0
                {
                    return false;
                }
                continue;
            }
            Op::CallResult { .. } => return false,
            _ => {}
        }
        if step.destination == Some(src) {
            return matches!(step.raw, Op::FloatZero32 | Op::FloatZero64);
        }
    }
    false
}

/// Resolve an immutable `.rodata` memory operand for either RIP-relative
/// (`[rip + disp]`) or `-no-pie` absolute (`[disp32]` with no base/index).
fn rodata_mem_va(ins: &Instruction) -> Option<u64> {
    if ins.op1_kind() != OpKind::Memory {
        return None;
    }
    if ins.memory_base() == Register::RIP && ins.memory_index() == Register::None {
        return Some(ins.ip_rel_memory_address());
    }
    if ins.memory_base() == Register::None && ins.memory_index() == Register::None {
        let va = ins.memory_displacement64();
        return (va != 0).then_some(va);
    }
    None
}

/// Lift a 16-byte SIMD zero-initialization store (`movdqu`/`movdqa`/`movups`/`movaps
/// [dst], xmmZero`) ONLY when `src` is proven all-bits-zero and `dst` is writable.
fn lift_zero_store16(
    image: &Image<'_>,
    ins: &Instruction,
    trace: &Trace,
    allow_stack64: bool,
) -> Option<(Option<Slot>, Op<Slot>)> {
    if ins.op0_kind() != OpKind::Memory || ins.op1_kind() != OpKind::Register {
        return None;
    }
    let src = xmm_reg(ins.op1_register())?;
    if !proven_xmm_zero(trace, src) {
        return None;
    }
    if ins.memory_index() != Register::None {
        return None;
    }
    let base_reg = ins.memory_base();
    if base_reg == Register::RIP || base_reg == Register::None {
        return None;
    }
    let offset = i32::try_from(ins.memory_displacement64() as i64).ok()?;
    if base_reg == Register::RSP {
        if !allow_stack64 || !(-128..=-16).contains(&offset) {
            return None;
        }
        return Some((Some(stack::slot(offset)?), Op::ZeroFillStack16 { offset }));
    }
    if !base_reg.is_gpr64() || base_reg == Register::RBP {
        return None;
    }
    if !(-MAX_FIELD_OFFSET..=(MAX_FIELD_OFFSET - 16)).contains(&offset) {
        return None;
    }
    let base = Slot(base_reg.number() as u8);
    if !super::mem_ops::check_static_writable_base(image, trace, base, offset, 16) {
        return None;
    }
    Some((
        Some(stack::FIELD_WRITE),
        Op::ZeroFillField16 { base, offset },
    ))
}

fn lift_cmp_scalar(
    image: &Image<'_>,
    ins: &Instruction,
    double: bool,
) -> Option<(Option<Slot>, Op<Slot>)> {
    let lhs = xmm_reg(ins.op0_register())?;
    if ins.op1_kind() == OpKind::Register {
        let rhs = xmm_reg(ins.op1_register())?;
        return Some((
            Some(ZF),
            if double {
                Op::FloatCmp64 {
                    pred: FloatPred::Ordered,
                    lhs,
                    rhs,
                }
            } else {
                Op::FloatCmp32 {
                    pred: FloatPred::Ordered,
                    lhs,
                    rhs,
                }
            },
        ));
    }
    let va = rodata_mem_va(ins)?;
    if double {
        let (span, bytes) = rodata_bytes::<8>(image, va)?;
        Some((
            Some(ZF),
            Op::FloatCmpConst64 {
                pred: FloatPred::Ordered,
                lhs,
                span,
                bits: u64::from_le_bytes(bytes),
            },
        ))
    } else {
        let (span, bytes) = rodata_bytes::<4>(image, va)?;
        Some((
            Some(ZF),
            Op::FloatCmpConst32 {
                pred: FloatPred::Ordered,
                lhs,
                span,
                bits: u32::from_le_bytes(bytes),
            },
        ))
    }
}

fn field_base_and_disp(ins: &Instruction, double: bool) -> Option<(Slot, i32)> {
    let base = ins.memory_base();
    if !base.is_gpr64()
        || matches!(base, Register::RSP | Register::RBP)
        || ins.memory_index() != Register::None
    {
        return None;
    }
    let disp = i32::try_from(ins.memory_displacement64() as i64).ok()?;
    let width = if double { 8 } else { 4 };
    (-MAX_FIELD_OFFSET..=(MAX_FIELD_OFFSET - width))
        .contains(&disp)
        .then_some((Slot(base.number() as u8), disp))
}

/// Project a legacy scalar double memory store `movsd [mem], xmm` directly
/// from the shared LLIL lifter (`llil::lift_decoded`) into `Trace` ops with
/// local stack-frame and static `.rodata` write guards.
fn project_movsd_store(
    image: &Image<'_>,
    ins: &Instruction,
    trace: &Trace,
    allow_stack64: bool,
) -> Option<(Option<Slot>, Op<Slot>)> {
    let mut factory = InstructionInfoFactory::new();
    let span = Span {
        va: ins.ip(),
        file: 0,
        len: ins.len() as u8,
    };
    let LlilKind::FloatStore {
        addr,
        src_xmm,
        width_bits: 64,
    } = llil::lift_decoded(ins, span, false, &mut factory).kind
    else {
        return None;
    };
    let base_idx = addr.base?;
    if addr.index.is_some() || addr.rip_target.is_some() || addr.segment.is_some() {
        return None;
    }
    let source = stack::xmm_slot(src_xmm)?;
    let offset = i32::try_from(addr.disp).ok()?;
    if base_idx == 4 {
        if !allow_stack64 || offset > -8 {
            return None;
        }
        let out_slot = stack::slot(offset)?;
        return Some((
            Some(out_slot),
            Op::FloatStoreStack {
                offset,
                source,
                double: true,
            },
        ));
    }
    if base_idx == 5 || base_idx >= 16 {
        return None;
    }
    if !(-MAX_FIELD_OFFSET..=(MAX_FIELD_OFFSET - 8)).contains(&offset) {
        return None;
    }
    let base = Slot(base_idx);
    if !super::mem_ops::check_static_writable_base(image, trace, base, offset, 8) {
        return None;
    }
    Some((
        Some(stack::FIELD_WRITE),
        Op::FloatFieldStore {
            base,
            offset,
            source,
            double: true,
        },
    ))
}

#[allow(clippy::too_many_arguments)]
fn lift_mov_scalar(
    image: &Image<'_>,
    ins: &Instruction,
    trace: &Trace,
    slots: &stack::Slots,
    external_stack: bool,
    allow_stack64: bool,
    double: bool,
    store: bool,
) -> Option<(Option<Slot>, Op<Slot>)> {
    if store {
        let src = xmm_reg(ins.op1_register())?;
        if ins.op0_kind() == OpKind::Register {
            let dst = xmm_reg(ins.op0_register())?;
            return Some((
                Some(dst),
                if double {
                    Op::FloatCopy64(src)
                } else {
                    Op::FloatCopy32(src)
                },
            ));
        }
        if ins.op0_kind() != OpKind::Memory {
            return None;
        }
        if ins.memory_base() == Register::RSP && ins.memory_index() == Register::None {
            if !allow_stack64 {
                return None;
            }
            let offset = i32::try_from(ins.memory_displacement64() as i64).ok()?;
            let width = if double { 8 } else { 4 };
            if offset > -width {
                return None;
            }
            let out_slot = stack::slot(offset)?;
            return Some((
                Some(out_slot),
                Op::FloatStoreStack {
                    offset,
                    source: src,
                    double,
                },
            ));
        }
        let (base, offset) = field_base_and_disp(ins, double)?;
        let width = if double { 8 } else { 4 };
        if !super::mem_ops::check_static_writable_base(image, trace, base, offset, width) {
            return None;
        }
        return Some((
            Some(stack::FIELD_WRITE),
            Op::FloatFieldStore {
                base,
                offset,
                source: src,
                double,
            },
        ));
    }

    let dst = xmm_reg(ins.op0_register())?;
    if ins.op1_kind() == OpKind::Register {
        let src = xmm_reg(ins.op1_register())?;
        return Some((
            Some(dst),
            if double {
                Op::FloatCopy64(src)
            } else {
                Op::FloatCopy32(src)
            },
        ));
    }
    if ins.op1_kind() != OpKind::Memory {
        return None;
    }
    if ins.memory_base() == Register::RIP && ins.memory_index() == Register::None {
        let va = ins.ip_rel_memory_address();
        return if double {
            let (span, bytes) = rodata_bytes::<8>(image, va)?;
            Some((
                Some(dst),
                Op::FloatConst64 {
                    span,
                    bits: u64::from_le_bytes(bytes),
                },
            ))
        } else {
            let (span, bytes) = rodata_bytes::<4>(image, va)?;
            Some((
                Some(dst),
                Op::FloatConst32 {
                    span,
                    bits: u32::from_le_bytes(bytes),
                },
            ))
        };
    }
    if ins.memory_base() == Register::RSP && ins.memory_index() == Register::None {
        if !allow_stack64 {
            return None;
        }
        let offset = i32::try_from(ins.memory_displacement64() as i64).ok()?;
        let width = if double { Width::Qword } else { Width::Word };
        if let Some((base, _)) = slots.load(offset, width)
            && let Some(source) = stack::slot(base)
        {
            return Some((
                Some(dst),
                Op::FloatReloadStack {
                    offset,
                    base,
                    source,
                    double,
                },
            ));
        }
        if external_stack && (-128..=-width.size()).contains(&offset) {
            return Some((Some(dst), Op::StackInput { offset, width }));
        }
        return None;
    }
    let (base, offset) = field_base_and_disp(ins, double)?;
    Some((
        Some(dst),
        Op::FloatFieldLoad {
            base,
            offset,
            double,
        },
    ))
}

fn lift_bin_scalar(
    image: &Image<'_>,
    ins: &Instruction,
    op: FloatBinOp,
    double: bool,
) -> Option<(Option<Slot>, Op<Slot>)> {
    let dst = xmm_reg(ins.op0_register())?;
    if ins.op1_kind() == OpKind::Register {
        let rhs = xmm_reg(ins.op1_register())?;
        // IEEE-754 soundness: NEVER fold `subsd x, x` / `subss x, x` to `0.0`.
        return Some((
            Some(dst),
            if double {
                Op::FloatBin64(op, dst, rhs)
            } else {
                Op::FloatBin32(op, dst, rhs)
            },
        ));
    }
    if ins.op1_kind() == OpKind::Memory
        && ins.memory_base() == Register::RIP
        && ins.memory_index() == Register::None
    {
        let va = ins.ip_rel_memory_address();
        return if double {
            let (span, bytes) = rodata_bytes::<8>(image, va)?;
            Some((
                Some(dst),
                Op::FloatBinConst64 {
                    op,
                    lhs: dst,
                    span,
                    bits: u64::from_le_bytes(bytes),
                },
            ))
        } else {
            let (span, bytes) = rodata_bytes::<4>(image, va)?;
            Some((
                Some(dst),
                Op::FloatBinConst32 {
                    op,
                    lhs: dst,
                    span,
                    bits: u32::from_le_bytes(bytes),
                },
            ))
        };
    }
    None
}

/// Attempt to lift a scalar SSE instruction or `ucomi*`-driven branch.
/// Returns `None` when the instruction is not handled by R4.18.6 scalar SSE.
#[allow(clippy::too_many_arguments)]
pub(super) fn lift(
    image: &Image<'_>,
    ins: &Instruction,
    trace: &Trace,
    _words: &[bool; 16],
    flag: Option<Value>,
    slots: &stack::Slots,
    external_stack: bool,
    allow_stack64: bool,
) -> Option<(Option<Slot>, Op<Slot>)> {
    // Reject lock, segment prefixes, and all VEX/EVEX/XOP encodings (e.g. AVX `vaddsd`).
    // Do NOT reject `has_rep_prefix()` / `has_repne_prefix()` blindly because scalar SSE
    // instructions use `F2`/`F3` as mandatory opcode prefixes.
    if ins.has_lock_prefix() || ins.has_segment_prefix() || ins.encoding() != EncodingKind::Legacy {
        return None;
    }

    // Consume an immediately active `ucomiss`/`ucomisd` flag definition on conditional jumps.
    if ins.is_jcc_short_or_near() {
        let Value::Definition(index) = flag? else {
            return None;
        };
        let (pred, on_true) = ucomi_cc_to_pred(ins.condition_code())?;
        let cmp = trace.steps.get(index)?;
        if cmp.destination != Some(ZF)
            || !matches!(
                cmp.raw,
                Op::FloatCmp32 { .. }
                    | Op::FloatCmp64 { .. }
                    | Op::FloatCmpConst32 { .. }
                    | Op::FloatCmpConst64 { .. }
            )
        {
            return None;
        }
        return Some((
            None,
            Op::FloatCmpBranch {
                cmp: ZF,
                pred,
                on_true,
                taken: ins.near_branch_target(),
                other: ins.next_ip(),
            },
        ));
    }

    use Code::*;
    match ins.code() {
        // Scalar moves (reg-reg, RIP-relative .rodata, [base+disp], [rsp+disp]).
        Movss_xmm_xmmm32 => lift_mov_scalar(
            image,
            ins,
            trace,
            slots,
            external_stack,
            allow_stack64,
            false,
            false,
        ),
        Movss_xmmm32_xmm => lift_mov_scalar(
            image,
            ins,
            trace,
            slots,
            external_stack,
            allow_stack64,
            false,
            true,
        ),
        Movsd_xmm_xmmm64 => lift_mov_scalar(
            image,
            ins,
            trace,
            slots,
            external_stack,
            allow_stack64,
            true,
            false,
        ),
        Movsd_xmmm64_xmm if ins.op0_kind() == OpKind::Memory => {
            project_movsd_store(image, ins, trace, allow_stack64)
        }
        Movsd_xmmm64_xmm => lift_mov_scalar(
            image,
            ins,
            trace,
            slots,
            external_stack,
            allow_stack64,
            true,
            true,
        ),

        // Scalar arithmetic (reg-reg and reg + RIP-relative .rodata).
        Addss_xmm_xmmm32 => lift_bin_scalar(image, ins, FloatBinOp::Add, false),
        Addsd_xmm_xmmm64 => lift_bin_scalar(image, ins, FloatBinOp::Add, true),
        Subss_xmm_xmmm32 => lift_bin_scalar(image, ins, FloatBinOp::Sub, false),
        Subsd_xmm_xmmm64 => lift_bin_scalar(image, ins, FloatBinOp::Sub, true),
        Mulss_xmm_xmmm32 => lift_bin_scalar(image, ins, FloatBinOp::Mul, false),
        Mulsd_xmm_xmmm64 => lift_bin_scalar(image, ins, FloatBinOp::Mul, true),
        Divss_xmm_xmmm32 => lift_bin_scalar(image, ins, FloatBinOp::Div, false),
        Divsd_xmm_xmmm64 => lift_bin_scalar(image, ins, FloatBinOp::Div, true),

        // Self-zero idiom ONLY (`xorps xmm, xmm` / `xorpd xmm, xmm` / `pxor xmm, xmm`).
        Xorps_xmm_xmmm128
            if ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Register
                && ins.op0_register() == ins.op1_register() =>
        {
            Some((Some(xmm_reg(ins.op0_register())?), Op::FloatZero32))
        }
        Xorpd_xmm_xmmm128 | Pxor_xmm_xmmm128
            if ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Register
                && ins.op0_register() == ins.op1_register() =>
        {
            Some((Some(xmm_reg(ins.op0_register())?), Op::FloatZero64))
        }

        // 16-byte proven-zero SIMD stores (`movdqu`/`movdqa`/`movups`/`movaps [dst], xmmZero`).
        Movdqu_xmmm128_xmm | Movdqa_xmmm128_xmm | Movups_xmmm128_xmm | Movaps_xmmm128_xmm => {
            lift_zero_store16(image, ins, trace, allow_stack64)
        }

        // Scalar integer <-> float conversions.
        Cvtsi2sd_xmm_rm32 if ins.op1_kind() == OpKind::Register => Some((
            Some(xmm_reg(ins.op0_register())?),
            Op::FloatFromInt {
                src: gpr32_reg(ins.op1_register())?,
                src_wide: false,
                dst_double: true,
            },
        )),
        Cvtsi2sd_xmm_rm64 if ins.op1_kind() == OpKind::Register => Some((
            Some(xmm_reg(ins.op0_register())?),
            Op::FloatFromInt {
                src: gpr64_reg(ins.op1_register())?,
                src_wide: true,
                dst_double: true,
            },
        )),
        Cvtsi2ss_xmm_rm32 if ins.op1_kind() == OpKind::Register => Some((
            Some(xmm_reg(ins.op0_register())?),
            Op::FloatFromInt {
                src: gpr32_reg(ins.op1_register())?,
                src_wide: false,
                dst_double: false,
            },
        )),
        Cvtsi2ss_xmm_rm64 if ins.op1_kind() == OpKind::Register => Some((
            Some(xmm_reg(ins.op0_register())?),
            Op::FloatFromInt {
                src: gpr64_reg(ins.op1_register())?,
                src_wide: true,
                dst_double: false,
            },
        )),
        Cvttsd2si_r32_xmmm64 if ins.op1_kind() == OpKind::Register => Some((
            Some(gpr32_reg(ins.op0_register())?),
            Op::FloatTruncToInt {
                src: xmm_reg(ins.op1_register())?,
                src_double: true,
                dst_wide: false,
            },
        )),
        Cvttsd2si_r64_xmmm64 if ins.op1_kind() == OpKind::Register => Some((
            Some(gpr64_reg(ins.op0_register())?),
            Op::FloatTruncToInt {
                src: xmm_reg(ins.op1_register())?,
                src_double: true,
                dst_wide: true,
            },
        )),
        Cvttss2si_r32_xmmm32 if ins.op1_kind() == OpKind::Register => Some((
            Some(gpr32_reg(ins.op0_register())?),
            Op::FloatTruncToInt {
                src: xmm_reg(ins.op1_register())?,
                src_double: false,
                dst_wide: false,
            },
        )),
        Cvttss2si_r64_xmmm32 if ins.op1_kind() == OpKind::Register => Some((
            Some(gpr64_reg(ins.op0_register())?),
            Op::FloatTruncToInt {
                src: xmm_reg(ins.op1_register())?,
                src_double: false,
                dst_wide: true,
            },
        )),
        Cvtss2sd_xmm_xmmm32 if ins.op1_kind() == OpKind::Register => Some((
            Some(xmm_reg(ins.op0_register())?),
            Op::FloatConvert {
                src: xmm_reg(ins.op1_register())?,
                dst_double: true,
            },
        )),
        Cvtsd2ss_xmm_xmmm64 if ins.op1_kind() == OpKind::Register => Some((
            Some(xmm_reg(ins.op0_register())?),
            Op::FloatConvert {
                src: xmm_reg(ins.op1_register())?,
                dst_double: false,
            },
        )),

        // Scalar floating-point comparisons (`ucomiss`/`ucomisd`/`comiss`/`comisd`),
        // accepting register RHS or immutable `.rodata` memory RHS.
        Ucomiss_xmm_xmmm32 | Comiss_xmm_xmmm32 => lift_cmp_scalar(image, ins, false),
        Ucomisd_xmm_xmmm64 | Comisd_xmm_xmmm64 => lift_cmp_scalar(image, ins, true),

        _ => None,
    }
}

/// Map an x86-64 `ConditionCode` following `ucomiss`/`ucomisd` to `(FloatPred, on_true)`.
/// Returns `None` for non-FP condition codes (e.g. `S`, `NS`, `G`, `L`, `O`).
pub(super) fn ucomi_cc_to_pred(cc: ConditionCode) -> Option<(FloatPred, bool)> {
    match cc {
        ConditionCode::a => Some((FloatPred::Gt, true)),
        ConditionCode::ae => Some((FloatPred::Ge, true)),
        ConditionCode::b => Some((FloatPred::LtOrUnordered, true)),
        ConditionCode::be => Some((FloatPred::LeOrUnordered, true)),
        ConditionCode::e => Some((FloatPred::EqOrUnordered, true)),
        ConditionCode::ne => Some((FloatPred::NeOrOrdered, true)),
        ConditionCode::p => Some((FloatPred::Unordered, true)),
        ConditionCode::np => Some((FloatPred::Ordered, true)),
        _ => None,
    }
}
