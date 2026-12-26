//! Single-pass projection from verified [`LlilOp`] micro-ops into block-local
//! Trace [`Op`] steps with strict local frame, stack-slot, segment, and RO
//! write guards.
//!
//! Replaces duplicate decoding in `sse.rs`, `int_bridge.rs`, and `mem_ops.rs`
//! for all migrated instruction families while preserving every Trace
//! `Flow::Partial` boundary, `Stop::UnknownStack` stop, and verified `Span`.
use super::ir::{CmpPred, FloatBinOp, FloatPred, MemRmwOp, ZF};
use super::llil::{
    FloatBinOpKind, FloatOperand, LlilBinOp, LlilKind, LlilOp, LlilOperand, MemExpr,
};
use super::{Op, Slot, Stop, Trace, Width, mem_ops, sse, stack};
use crate::Image;
use iced_x86::{Code, Instruction, Register};

const MAX_FIELD_OFFSET: i32 = 65_536;

/// Local Trace context required to project an [`LlilOp`] conservatively.
pub(in crate::semantics) struct ProjectCtx<'a> {
    pub image: &'a Image<'a>,
    pub ins: &'a Instruction,
    pub trace: &'a Trace,
    pub slots: &'a stack::Slots,
    pub external_stack: bool,
    pub allow_rbp_base: bool,
    pub allow_stack64: bool,
}

fn check_no_segment_or_index(addr: &MemExpr) -> bool {
    addr.segment.is_none() && addr.index.is_none()
}

fn non_stack_base(addr: &MemExpr, allow_rbp: bool) -> Option<Slot> {
    if addr.segment.is_some() || addr.index.is_some() || addr.rip_target.is_some() {
        return None;
    }
    let b = addr.base?;
    if b >= 16 || b == 4 || (!allow_rbp && b == 5) {
        return None;
    }
    Some(Slot(b))
}

fn checked_disp(addr: &MemExpr, width_bytes: i32) -> Option<i32> {
    let d = i32::try_from(addr.disp).ok()?;
    (-MAX_FIELD_OFFSET..=(MAX_FIELD_OFFSET - width_bytes))
        .contains(&d)
        .then_some(d)
}

fn map_float_bin(op: FloatBinOpKind) -> FloatBinOp {
    match op {
        FloatBinOpKind::Add => FloatBinOp::Add,
        FloatBinOpKind::Sub => FloatBinOp::Sub,
        FloatBinOpKind::Mul => FloatBinOp::Mul,
        FloatBinOpKind::Div => FloatBinOp::Div,
    }
}

fn map_rmw_op(op: LlilBinOp) -> Option<MemRmwOp> {
    match op {
        LlilBinOp::Add => Some(MemRmwOp::Add),
        LlilBinOp::Sub => Some(MemRmwOp::Sub),
        LlilBinOp::Xor => Some(MemRmwOp::Xor),
        LlilBinOp::And => Some(MemRmwOp::And),
        LlilBinOp::Or => Some(MemRmwOp::Or),
        LlilBinOp::Shr => Some(MemRmwOp::Shr),
        _ => None,
    }
}

/// Resolve an immutable `.rodata`/`.rdata` address from a `MemExpr` (RIP-relative
/// or `-no-pie` absolute `[disp32]` with no base/index/segment).
fn rodata_va_of(addr: &MemExpr) -> Option<u64> {
    if addr.segment.is_some() || addr.index.is_some() {
        return None;
    }
    if let Some(rip) = addr.rip_target {
        return Some(rip);
    }
    if addr.base.is_none() {
        let va = addr.disp as u64;
        return (va != 0).then_some(va);
    }
    None
}

/// Project one verified [`LlilOp`] into a Trace `(Option<Slot>, Op<Slot>)`.
///
/// Returns `None` when the instruction is not a migrated family or when local
/// guards decline to project it (allowing callers to fail closed cleanly).
/// Returns `Some((None, Op::Opaque(Stop::UnknownStack)))` for unclosed legacy
/// `[rsp+disp]` scalar FP loads/stores.
pub(in crate::semantics) fn project_step(
    llil: &LlilOp,
    ctx: &ProjectCtx<'_>,
) -> Option<(Option<Slot>, Op<Slot>)> {
    // Never project an opaque barrier or any instruction with a lock/rep prefix.
    if ctx.ins.has_lock_prefix() || ctx.ins.has_segment_prefix() {
        return None;
    }
    match &llil.kind {
        LlilKind::Nop => {
            // Preserve legacy 1-byte `0x90` (`wide_specimen`) partial boundary in Trace;
            // multi-byte NOPs (`0f 1f ...`) and `66 90` (`xchg ax, ax`) project as Padding.
            (ctx.ins.len() >= 2).then_some((None, Op::Padding))
        }

        LlilKind::FloatZero { dst_xmm } => {
            let dst = stack::xmm_slot(*dst_xmm)?;
            let op = if ctx.ins.code() == Code::Xorps_xmm_xmmm128 {
                Op::FloatZero32
            } else {
                Op::FloatZero64
            };
            Some((Some(dst), op))
        }

        LlilKind::FloatMove {
            dst_xmm,
            src_xmm,
            width_bits,
        } => {
            let dst = stack::xmm_slot(*dst_xmm)?;
            let src = stack::xmm_slot(*src_xmm)?;
            let op = match *width_bits {
                32 => Op::FloatCopy32(src),
                64 => Op::FloatCopy64(src),
                _ => return None,
            };
            Some((Some(dst), op))
        }

        LlilKind::FloatStore {
            addr,
            src_xmm,
            width_bits,
        } => {
            let double = match *width_bits {
                32 => false,
                64 => true,
                _ => return None,
            };
            if !check_no_segment_or_index(addr) || addr.rip_target.is_some() {
                return None;
            }
            let source = stack::xmm_slot(*src_xmm)?;
            let byte_w = if double { 8 } else { 4 };
            if addr.base == Some(4) {
                let offset = i32::try_from(addr.disp).ok()?;
                if !ctx.allow_stack64 || offset > -byte_w {
                    return Some((None, Op::Opaque(Stop::UnknownStack)));
                }
                let out_slot = stack::slot(offset)?;
                return Some((
                    Some(out_slot),
                    Op::FloatStoreStack {
                        offset,
                        source,
                        double,
                    },
                ));
            }
            let base = non_stack_base(addr, false)?;
            let offset = checked_disp(addr, byte_w)?;
            if !mem_ops::check_static_writable_base(
                ctx.image,
                ctx.trace,
                base,
                offset,
                byte_w as usize,
            ) {
                return None;
            }
            Some((
                Some(stack::FIELD_WRITE),
                Op::FloatFieldStore {
                    base,
                    offset,
                    source,
                    double,
                },
            ))
        }

        LlilKind::FloatLoad {
            dst_xmm,
            addr,
            width_bits,
        } => {
            let double = match *width_bits {
                32 => false,
                64 => true,
                _ => return None,
            };
            if !check_no_segment_or_index(addr) {
                return None;
            }
            let dst = stack::xmm_slot(*dst_xmm)?;
            if let Some(va) = addr.rip_target {
                return if double {
                    let (span, bytes) = sse::rodata_bytes::<8>(ctx.image, va)?;
                    Some((
                        Some(dst),
                        Op::FloatConst64 {
                            span,
                            bits: u64::from_le_bytes(bytes),
                        },
                    ))
                } else {
                    let (span, bytes) = sse::rodata_bytes::<4>(ctx.image, va)?;
                    Some((
                        Some(dst),
                        Op::FloatConst32 {
                            span,
                            bits: u32::from_le_bytes(bytes),
                        },
                    ))
                };
            }
            if addr.base == Some(4) {
                if !ctx.allow_stack64 {
                    return Some((None, Op::Opaque(Stop::UnknownStack)));
                }
                let offset = i32::try_from(addr.disp).ok()?;
                let width = if double { Width::Qword } else { Width::Word };
                if let Some((base, _)) = ctx.slots.load(offset, width)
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
                if ctx.external_stack && (-128..=-width.size()).contains(&offset) {
                    return Some((Some(dst), Op::StackInput { offset, width }));
                }
                return Some((None, Op::Opaque(Stop::UnknownStack)));
            }
            let base = non_stack_base(addr, false)?;
            let offset = checked_disp(addr, if double { 8 } else { 4 })?;
            Some((
                Some(dst),
                Op::FloatFieldLoad {
                    base,
                    offset,
                    double,
                },
            ))
        }

        LlilKind::VectorStore {
            addr,
            src_xmm,
            width_bits: 128,
            ..
        } => {
            if !check_no_segment_or_index(addr) || addr.rip_target.is_some() {
                return None;
            }
            let src = stack::xmm_slot(*src_xmm)?;
            if !sse::proven_xmm_zero(ctx.trace, src) {
                return None;
            }
            let offset = i32::try_from(addr.disp).ok()?;
            if addr.base == Some(4) {
                if !ctx.allow_stack64 || !(-128..=-16).contains(&offset) {
                    return None;
                }
                return Some((Some(stack::slot(offset)?), Op::ZeroFillStack16 { offset }));
            }
            let base = non_stack_base(addr, false)?;
            if !(-MAX_FIELD_OFFSET..=(MAX_FIELD_OFFSET - 16)).contains(&offset) {
                return None;
            }
            if !mem_ops::check_static_writable_base(ctx.image, ctx.trace, base, offset, 16) {
                return None;
            }
            Some((
                Some(stack::FIELD_WRITE),
                Op::ZeroFillField16 { base, offset },
            ))
        }

        LlilKind::FloatBinOp {
            dst_xmm,
            op,
            rhs,
            width_bits,
        } => {
            let double = match *width_bits {
                32 => false,
                64 => true,
                _ => return None,
            };
            let dst = stack::xmm_slot(*dst_xmm)?;
            let bin = map_float_bin(*op);
            match rhs {
                FloatOperand::Xmm(r) => {
                    let rhs_slot = stack::xmm_slot(*r)?;
                    // IEEE-754 soundness: NEVER fold `subsd x, x` to `0.0`.
                    Some((
                        Some(dst),
                        if double {
                            Op::FloatBin64(bin, dst, rhs_slot)
                        } else {
                            Op::FloatBin32(bin, dst, rhs_slot)
                        },
                    ))
                }
                FloatOperand::Mem(addr) => {
                    if let Some(va) = addr.rip_target.filter(|_| check_no_segment_or_index(addr)) {
                        return if double {
                            let (span, bytes) = sse::rodata_bytes::<8>(ctx.image, va)?;
                            Some((
                                Some(dst),
                                Op::FloatBinConst64 {
                                    op: bin,
                                    lhs: dst,
                                    span,
                                    bits: u64::from_le_bytes(bytes),
                                },
                            ))
                        } else {
                            let (span, bytes) = sse::rodata_bytes::<4>(ctx.image, va)?;
                            Some((
                                Some(dst),
                                Op::FloatBinConst32 {
                                    op: bin,
                                    lhs: dst,
                                    span,
                                    bits: u32::from_le_bytes(bytes),
                                },
                            ))
                        };
                    }
                    let base = non_stack_base(addr, false)?;
                    let offset = checked_disp(addr, if double { 8 } else { 4 })?;
                    Some((
                        Some(dst),
                        Op::FloatBinField {
                            op: bin,
                            lhs: dst,
                            base,
                            offset,
                            double,
                        },
                    ))
                }
            }
        }

        LlilKind::FloatCompare {
            lhs_xmm,
            rhs,
            width_bits,
            ..
        } => {
            let double = match *width_bits {
                32 => false,
                64 => true,
                _ => return None,
            };
            let lhs = stack::xmm_slot(*lhs_xmm)?;
            match rhs {
                FloatOperand::Xmm(r) => {
                    let rhs_slot = stack::xmm_slot(*r)?;
                    Some((
                        Some(ZF),
                        if double {
                            Op::FloatCmp64 {
                                pred: FloatPred::Ordered,
                                lhs,
                                rhs: rhs_slot,
                            }
                        } else {
                            Op::FloatCmp32 {
                                pred: FloatPred::Ordered,
                                lhs,
                                rhs: rhs_slot,
                            }
                        },
                    ))
                }
                FloatOperand::Mem(addr) => {
                    let va = rodata_va_of(addr)?;
                    if double {
                        let (span, bytes) = sse::rodata_bytes::<8>(ctx.image, va)?;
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
                        let (span, bytes) = sse::rodata_bytes::<4>(ctx.image, va)?;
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
            }
        }

        LlilKind::IntToFloat {
            dst_xmm,
            src: LlilOperand::Reg(src),
            src_width_bits,
            dst_width_bits,
        } => {
            if src.slot >= 16 || src.slot == 4 {
                return None;
            }
            let src_wide = match *src_width_bits {
                32 => false,
                64 => true,
                _ => return None,
            };
            let dst_double = match *dst_width_bits {
                32 => false,
                64 => true,
                _ => return None,
            };
            let dst = stack::xmm_slot(*dst_xmm)?;
            Some((
                Some(dst),
                Op::FloatFromInt {
                    src: Slot(src.slot),
                    src_wide,
                    dst_double,
                },
            ))
        }

        LlilKind::FloatToIntTrunc {
            dst,
            src: FloatOperand::Xmm(src_xmm),
            src_width_bits,
            dst_width_bits,
        } => {
            if dst.slot >= 16 || dst.slot == 4 {
                return None;
            }
            let src_double = match *src_width_bits {
                32 => false,
                64 => true,
                _ => return None,
            };
            let dst_wide = match *dst_width_bits {
                32 => false,
                64 => true,
                _ => return None,
            };
            let src = stack::xmm_slot(*src_xmm)?;
            Some((
                Some(Slot(dst.slot)),
                Op::FloatTruncToInt {
                    src,
                    src_double,
                    dst_wide,
                },
            ))
        }

        LlilKind::SignExtSplit {
            src_width_bits: 32,
            writes_rdx: false,
        } => Some((Some(Slot(0)), Op::SignExtend32To64(Slot(0)))),

        LlilKind::WideningMul {
            src: LlilOperand::Reg(src),
            signed: false,
            width_bits: 64,
        } if src.slot < 16 && src.slot != 4 => {
            Some((Some(Slot(0)), Op::Mul64(Slot(0), Slot(src.slot))))
        }

        LlilKind::DivRem {
            divisor: LlilOperand::Reg(d),
            signed: false,
            width_bits: 64,
        } if d.slot < 16 && !matches!(d.slot, 0 | 2 | 4) => {
            Some((Some(Slot(0)), Op::Div64(Slot(0), Slot(2), Slot(d.slot))))
        }

        LlilKind::MemTest {
            addr,
            rhs,
            width_bits,
        } => {
            if !matches!(*width_bits, 8 | 16 | 32 | 64) {
                return None;
            }
            let base = non_stack_base(addr, ctx.allow_rbp_base)?;
            let offset = checked_disp(addr, 0)?;
            match rhs {
                LlilOperand::Reg(r) if r.slot < 16 && r.slot != 4 && !r.high_byte => {
                    if r.width_bits != *width_bits {
                        return None;
                    }
                    Some((
                        Some(ZF),
                        Op::TestFieldReg {
                            base,
                            offset,
                            bits: *width_bits,
                            reg: Slot(r.slot),
                            sign: false,
                        },
                    ))
                }
                LlilOperand::Imm(raw_imm) => {
                    let imm = match *width_bits {
                        8 => u64::from(*raw_imm as u8),
                        16 => u64::from(*raw_imm as u16),
                        32 => u64::from(*raw_imm as u32),
                        64 => *raw_imm,
                        _ => return None,
                    };
                    Some((
                        Some(ZF),
                        Op::TestFieldImm {
                            base,
                            offset,
                            bits: *width_bits,
                            imm,
                            sign: false,
                        },
                    ))
                }
                _ => None,
            }
        }

        LlilKind::BinOpFromMem {
            op,
            dst,
            addr,
            width_bits,
            ..
        } if matches!(*op, LlilBinOp::Add | LlilBinOp::Sub | LlilBinOp::Xor)
            && matches!(*width_bits, 32 | 64)
            && dst.slot < 16
            && dst.slot != 4 =>
        {
            let base = non_stack_base(addr, ctx.allow_rbp_base)?;
            let offset = checked_disp(addr, 0)?;
            let rmw = map_rmw_op(*op)?;
            Some((
                Some(Slot(dst.slot)),
                Op::FieldBinOpReg {
                    base,
                    offset,
                    bits: *width_bits,
                    op: rmw,
                    dst: Slot(dst.slot),
                },
            ))
        }

        LlilKind::MemCompare {
            addr,
            rhs,
            width_bits,
            reg_lhs,
        } if matches!(*width_bits, 8 | 16 | 32 | 64) => {
            let base = non_stack_base(addr, ctx.allow_rbp_base)?;
            let offset = checked_disp(addr, 0)?;
            if let LlilOperand::Reg(r) = rhs
                && r.slot < 16
                && r.slot != 4
                && !r.high_byte
                && r.width_bits == *width_bits
            {
                return Some((
                    Some(ZF),
                    Op::FieldEqualReg {
                        base,
                        offset,
                        bits: *width_bits,
                        reg: Slot(r.slot),
                        mem_lhs: !*reg_lhs,
                        cmp: CmpPred::Eq,
                    },
                ));
            }
            None
        }

        _ => None,
    }
}

/// Suppress unused warnings when `Register` is referenced only in docs/checks.
#[allow(dead_code)]
fn _check_rsp_slot() -> bool {
    Register::RSP.number() == 4
}
