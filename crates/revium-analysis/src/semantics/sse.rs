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
use super::ir::{FloatPred, ZF};
use super::{Op, Slot, Span, Trace, Value, stack};
use crate::Image;
use iced_x86::{Code, ConditionCode, EncodingKind, Instruction, OpKind, Register};
use revium_core::{Backing, FileOffset, Resolution, Va};

const MAX_FIELD_OFFSET: i32 = 65_536;

fn xmm_reg(r: Register) -> Option<Slot> {
    (r.is_xmm() && r.number() < 16)
        .then(|| stack::xmm_slot(r.number() as u8))
        .flatten()
}

/// Read `N` contiguous bytes from a single immutable, read-only, non-executable
/// segment (e.g. `.rodata` / `.rdata`). Works on both static and dynamic images.
pub(in crate::semantics) fn rodata_bytes<const N: usize>(
    image: &Image<'_>,
    va: u64,
) -> Option<(Span, [u8; N])> {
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
pub(in crate::semantics) fn proven_xmm_zero(trace: &Trace, src: Slot) -> bool {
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

/// Lift a 16-byte SIMD zero-initialization store (`movdqu`/`movdqa [dst], xmmZero`)
/// ONLY when `src` is proven all-bits-zero and `dst` is writable.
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

/// Attempt to lift a scalar SSE instruction or `ucomi*`-driven branch.
/// Returns `None` when the instruction is not handled by R4.18.6 scalar SSE.
#[allow(clippy::too_many_arguments)]
pub(super) fn lift(
    image: &Image<'_>,
    ins: &Instruction,
    trace: &Trace,
    _words: &[bool; 16],
    flag: Option<Value>,
    _slots: &stack::Slots,
    _external_stack: bool,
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
        // Scalar SSE moves, arithmetic, zero-idioms, zero-stores, comparisons, and
        // int<->float conversions are now lifted once in `llil::lift_decoded` and
        // projected via `llil_project::project_step`. Only `cvtss2sd`/`cvtsd2ss`
        // (and `ucomi*`-driven branches above) remain here.
        // `-no-pie` absolute `.rodata` scalar comparison fallback (`comis*/ucomis* xmm, [disp32]`):
        // LLIL's `float_mem_expr` rejects `base == None && rip_target == None`.
        Ucomiss_xmm_xmmm32 | Comiss_xmm_xmmm32
            if ins.op1_kind() == OpKind::Memory
                && ins.memory_base() == Register::None
                && ins.memory_index() == Register::None
                && ins.memory_displacement64() != 0 =>
        {
            let lhs = xmm_reg(ins.op0_register())?;
            let (span, bytes) = rodata_bytes::<4>(image, ins.memory_displacement64())?;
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
        Ucomisd_xmm_xmmm64 | Comisd_xmm_xmmm64
            if ins.op1_kind() == OpKind::Memory
                && ins.memory_base() == Register::None
                && ins.memory_index() == Register::None
                && ins.memory_displacement64() != 0 =>
        {
            let lhs = xmm_reg(ins.op0_register())?;
            let (span, bytes) = rodata_bytes::<8>(image, ins.memory_displacement64())?;
            Some((
                Some(ZF),
                Op::FloatCmpConst64 {
                    pred: FloatPred::Ordered,
                    lhs,
                    span,
                    bits: u64::from_le_bytes(bytes),
                },
            ))
        }
        // 16-byte integer zero-init stores (`movdqu`/`movdqa`); `movups`/`movaps`
        // are projected via `llil_project::project_step`.
        Movdqu_xmmm128_xmm | Movdqa_xmmm128_xmm => {
            lift_zero_store16(image, ins, trace, allow_stack64)
        }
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
