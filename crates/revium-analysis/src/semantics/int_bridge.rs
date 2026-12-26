//! Extended x86-64 integer, flag, shift, multiply/divide, and condition-code
//! lifters (`cdqe`, `setcc`, `sbb`, `cmovcc`, `js`/`jns`/`jg`/`jle`/`jo`,
//! `shr r64, cl`, `mul`/`div` 64-bit, `sar` ZF, `xchg ax, ax` NOP).
use super::ir::{CmpPred, Narrow, ZF};
use super::*;
use iced_x86::{Code, ConditionCode as C, Instruction, OpKind, Register};

fn slot(r: Register) -> Slot {
    Slot(r.full_register().number() as u8)
}

fn plain(i: &Instruction) -> bool {
    !i.has_lock_prefix() && !i.has_segment_prefix() && !i.has_rep_prefix() && !i.has_repne_prefix()
}

pub(super) fn lift(
    i: &Instruction,
    trace: &mut Trace,
    words: &[bool; 16],
    flag: Option<Value>,
) -> Option<(Option<Slot>, Op<Slot>)> {
    if !plain(i) {
        return None;
    }
    use Code::*;
    let dst = i.op0_register();
    let src = i.op1_register();

    // Canonical 2-byte `66 90` (`xchg ax, ax`) padding and `cdqe`, `mul r64`,
    // `div r64` are lifted once in `llil::lift_decoded` and projected via
    // `llil_project::project_step`.

    // `shr r64, 32` fallback (only reached after `arithmetic.rs` declined `Product64` -> `Upper32`).
    // Do not lift if the register was just populated by a 32-bit write or copied from one.
    let copied_from_word = trace.steps.last().is_some_and(|s| {
        s.destination == Some(slot(dst))
            && matches!(s.raw, Op::Move64(src) if words[src.0 as usize])
    });
    if i.code() == Shr_rm64_imm8
        && dst.is_gpr64()
        && dst != Register::RSP
        && !words[dst.number()]
        && !copied_from_word
    {
        return Some((
            Some(slot(dst)),
            Op::ShiftRight64(slot(dst), i.immediate8() & 63),
        ));
    }

    // Variable 64-bit shifts by `cl`.
    if i.code() == Shr_rm64_CL && dst.is_gpr64() && dst != Register::RSP {
        return Some((Some(slot(dst)), Op::ShiftRightVar64(slot(dst), Slot(1))));
    }
    if i.code() == Shl_rm64_CL && dst.is_gpr64() && dst != Register::RSP {
        return Some((Some(slot(dst)), Op::ShiftLeftVar64(slot(dst), Slot(1))));
    }

    // Signed immediate 64-bit multiply (`imul r64, r64, imm`). Unsigned `mul r64`
    // and `div r64` are projected via `llil_project::project_step`.
    if matches!(i.code(), Imul_r64_rm64_imm8 | Imul_r64_rm64_imm32)
        && dst.is_gpr64()
        && src.is_gpr64()
        && dst != Register::RSP
        && src != Register::RSP
    {
        let imm = if i.code() == Imul_r64_rm64_imm8 {
            i.immediate8to64() as u64
        } else {
            i.immediate32to64() as u64
        };
        return Some((Some(slot(dst)), Op::MulImm64(slot(src), imm)));
    }

    // `sbb r64, r64` (same register -> `CF ? u64::MAX : 0`).
    if matches!(i.code(), Sbb_rm64_r64 | Sbb_r64_rm64)
        && dst.is_gpr64()
        && dst == src
        && dst != Register::RSP
    {
        if consume_borrow_for_sbb(trace, flag) {
            return Some((Some(slot(dst)), Op::BorrowMask64(ZF)));
        }
        if let Some(prev) = trace.steps.last()
            && matches!(prev.raw, Op::Neg32(..) | Op::Neg64(..))
            && let Some(word) = prev.destination
        {
            return Some((Some(slot(dst)), Op::BorrowMask64(word)));
        }
        return None;
    }

    // Narrow register comparisons (`cmp r16, r16/imm`, `cmp r8, r8/imm`, `test r8, r8`).
    match i.code() {
        Cmp_rm16_r16 | Cmp_r16_rm16 if dst.is_gpr16() && src.is_gpr16() => {
            return Some((
                Some(ZF),
                Op::CompareNarrow(slot(dst), slot(src), Narrow::Half),
            ));
        }
        Cmp_rm16_imm8 if i.op0_kind() == OpKind::Register && dst.is_gpr16() => {
            return Some((
                Some(ZF),
                Op::CompareNarrowImm(slot(dst), i.immediate8to16() as u16, Narrow::Half),
            ));
        }
        Cmp_AX_imm16 | Cmp_rm16_imm16 if i.op0_kind() == OpKind::Register && dst.is_gpr16() => {
            return Some((
                Some(ZF),
                Op::CompareNarrowImm(slot(dst), i.immediate16(), Narrow::Half),
            ));
        }
        Cmp_rm8_r8 | Cmp_r8_rm8 if low_byte(dst) && low_byte(src) => {
            return Some((
                Some(ZF),
                Op::CompareNarrow(slot(dst), slot(src), Narrow::Byte),
            ));
        }
        Cmp_rm8_imm8 | Cmp_AL_imm8 if low_byte(dst) => {
            return Some((
                Some(ZF),
                Op::CompareNarrowImm(slot(dst), u16::from(i.immediate8()), Narrow::Byte),
            ));
        }
        Test_rm8_r8 if low_byte(dst) && low_byte(src) => {
            return Some((Some(ZF), Op::TestByte(slot(dst), slot(src))));
        }
        _ => {}
    }

    // `setcc r8` (low 8-bit register; preserves bits 8..63 of the full 64-bit GPR).
    if i.op_count() == 1 && i.op0_kind() == OpKind::Register && low_byte(dst) && is_setcc(i.code())
    {
        if let Some(Value::Definition(fid)) = flag
            && trace.steps.get(fid).is_some_and(|s| {
                s.destination == Some(ZF)
                    && matches!(
                        s.raw,
                        Op::FloatCmp32 { .. }
                            | Op::FloatCmp64 { .. }
                            | Op::FloatCmpConst32 { .. }
                            | Op::FloatCmpConst64 { .. }
                    )
            })
        {
            let (fp_pred, positive) = super::sse::ucomi_cc_to_pred(i.condition_code())?;
            let consumed = already_consumed(trace, fid);
            let cmp = trace.steps.get_mut(fid)?;
            let cur_pred = match cmp.raw {
                Op::FloatCmp32 { pred, .. }
                | Op::FloatCmp64 { pred, .. }
                | Op::FloatCmpConst32 { pred, .. }
                | Op::FloatCmpConst64 { pred, .. } => pred,
                _ => return None,
            };
            if !consumed {
                fn set_fp_pred<T>(op: &mut Op<T>, fp_pred: super::ir::FloatPred) {
                    match op {
                        Op::FloatCmp32 { pred, .. }
                        | Op::FloatCmp64 { pred, .. }
                        | Op::FloatCmpConst32 { pred, .. }
                        | Op::FloatCmpConst64 { pred, .. } => *pred = fp_pred,
                        _ => {}
                    }
                }
                set_fp_pred(&mut cmp.raw, fp_pred);
                set_fp_pred(&mut cmp.ssa, fp_pred);
            } else if cur_pred != fp_pred {
                return None;
            }
            return Some((
                Some(slot(dst)),
                Op::SetByte {
                    dst: slot(dst),
                    cond: ZF,
                    invert: !positive,
                    pred: None,
                },
            ));
        }
        return match consume_predicate(i.condition_code(), trace, flag, false)? {
            ConsumeResult::ReuseZf(positive) => Some((
                Some(slot(dst)),
                Op::SetByte {
                    dst: slot(dst),
                    cond: ZF,
                    invert: !positive,
                    pred: None,
                },
            )),
            ConsumeResult::Derived { pred, positive } => Some((
                Some(slot(dst)),
                Op::SetByte {
                    dst: slot(dst),
                    cond: ZF,
                    invert: !positive,
                    pred: Some(pred),
                },
            )),
        };
    }

    // `cmovcc r64, r64` / `cmovcc r32, r32` consuming any supported predicate
    // (including 32-bit `Test32`/`Equal32`/`EqualImmediate` feeding 64-bit `cmov`!).
    if i.op_count() == 2
        && i.op0_kind() == OpKind::Register
        && i.op1_kind() == OpKind::Register
        && dst.full_register() != Register::RSP
        && is_cmovcc(i.code())
    {
        // `cmove`/`cmovne r64` right after `sbb r64, r64` (`BorrowMask64`):
        // `sbb r, r` sets ZF = (result == 0), so `ne` selects `src` when `result != 0`.
        if flag.is_none()
            && dst.is_gpr64()
            && matches!(i.condition_code(), C::e | C::ne)
            && let Some(prev) = trace.steps.last()
            && matches!(prev.raw, Op::BorrowMask64(..))
            && let Some(sbb_reg) = prev.destination
        {
            let (yes, no) = if i.condition_code() == C::ne {
                (src, dst)
            } else {
                (dst, src)
            };
            return Some((
                Some(slot(dst)),
                Op::SelectNonZero64(sbb_reg, slot(yes), slot(no)),
            ));
        }
        // Walk back across adjacent `cmovcc` steps (`Select32`/`Select64`/`SelectPred32`),
        // which do not modify RFLAGS in hardware, to locate an active cmp/test.
        let eff_flag = flag.or_else(|| {
            let mut idx = trace.steps.len();
            while idx > 0 {
                let s = &trace.steps[idx - 1];
                if matches!(
                    s.raw,
                    Op::Select32(c, ..)
                        | Op::Select64(c, ..)
                        | Op::SelectPred32 { pred: c, .. }
                        | Op::SelectPredCmp32 { cond: c, .. }
                        | Op::SelectPred64 { cond: c, .. }
                        if c == ZF
                ) || matches!(
                    s.raw,
                    Op::Constant32(..)
                        | Op::Constant64(..)
                        | Op::Copy32(..)
                        | Op::Move64(..)
                        | Op::CopyWide(..)
                        | Op::Padding
                        | Op::EntryMarker
                ) {
                    idx -= 1;
                    continue;
                }
                if s.destination == Some(ZF)
                    && matches!(
                        s.raw,
                        Op::IndexedEqualReg { .. }
                            | Op::Equal32(..)
                            | Op::Test32(..)
                            | Op::SignLtZero32(..)
                            | Op::SignedLt32(..)
                            | Op::SignedLe32(..)
                            | Op::UnsignedLt32(..)
                            | Op::UnsignedLe32(..)
                            | Op::SubSignLtZero32(..)
                            | Op::Equal64(..)
                            | Op::Test64(..)
                            | Op::SignLtZero64(..)
                            | Op::SignedLt64(..)
                            | Op::SignedLe64(..)
                            | Op::UnsignedLt64(..)
                            | Op::UnsignedLe64(..)
                            | Op::SubSignLtZero64(..)
                            | Op::FloatCmp32 { .. }
                            | Op::FloatCmp64 { .. }
                            | Op::FloatCmpConst32 { .. }
                            | Op::FloatCmpConst64 { .. }
                    )
                {
                    return Some(Value::Definition(idx - 1));
                }
                break;
            }
            None
        });
        // Consume scalar FP comparison flags (`(u)comiss`/`(u)comisd`) with IEEE-754
        // unordered-NaN semantics for `cmova`/`cmovae`/`cmovb`/`cmovbe`/`cmove`/`cmovne`.
        if let Some(Value::Definition(fid)) = eff_flag
            && trace.steps.get(fid).is_some_and(|s| {
                s.destination == Some(ZF)
                    && matches!(
                        s.raw,
                        Op::FloatCmp32 { .. }
                            | Op::FloatCmp64 { .. }
                            | Op::FloatCmpConst32 { .. }
                            | Op::FloatCmpConst64 { .. }
                    )
            })
        {
            let (fp_pred, positive) = super::sse::ucomi_cc_to_pred(i.condition_code())?;
            let consumed = already_consumed(trace, fid);
            let cmp = trace.steps.get_mut(fid)?;
            let cur_pred = match cmp.raw {
                Op::FloatCmp32 { pred, .. }
                | Op::FloatCmp64 { pred, .. }
                | Op::FloatCmpConst32 { pred, .. }
                | Op::FloatCmpConst64 { pred, .. } => pred,
                _ => return None,
            };
            if !consumed {
                fn set_fp_pred<T>(op: &mut Op<T>, fp_pred: super::ir::FloatPred) {
                    match op {
                        Op::FloatCmp32 { pred, .. }
                        | Op::FloatCmp64 { pred, .. }
                        | Op::FloatCmpConst32 { pred, .. }
                        | Op::FloatCmpConst64 { pred, .. } => *pred = fp_pred,
                        _ => {}
                    }
                }
                set_fp_pred(&mut cmp.raw, fp_pred);
                set_fp_pred(&mut cmp.ssa, fp_pred);
            } else if cur_pred != fp_pred {
                return None;
            }
            let (yes, no) = if positive { (src, dst) } else { (dst, src) };
            // 64-bit FP `cmovcc` has no dedicated `SelectPred64` float-flag op yet;
            // degrade cleanly to `Partial` instead of failing `Trace::valid()`.
            let op = if dst.is_gpr32() {
                Op::SelectPred32 {
                    pred: ZF,
                    yes: slot(yes),
                    no: slot(no),
                }
            } else {
                return None;
            };
            return Some((Some(slot(dst)), op));
        }
        match consume_predicate(i.condition_code(), trace, eff_flag, false)? {
            ConsumeResult::ReuseZf(positive) => {
                let (yes, no) = if positive { (src, dst) } else { (dst, src) };
                let op = if dst.is_gpr64() {
                    Op::Select64(ZF, slot(yes), slot(no))
                } else if dst.is_gpr32() {
                    Op::Select32(ZF, slot(yes), slot(no))
                } else {
                    return None;
                };
                return Some((Some(slot(dst)), op));
            }
            ConsumeResult::Derived { pred, positive } if dst.is_gpr64() => {
                return Some((
                    Some(slot(dst)),
                    Op::SelectPred64 {
                        cond: ZF,
                        pred,
                        invert: !positive,
                        yes: slot(src),
                        no: slot(dst),
                    },
                ));
            }
            ConsumeResult::Derived { pred, positive } if dst.is_gpr32() => {
                return Some((
                    Some(slot(dst)),
                    Op::SelectPredCmp32 {
                        cond: ZF,
                        pred,
                        invert: !positive,
                        yes: slot(src),
                        no: slot(dst),
                    },
                ));
            }
            ConsumeResult::Derived { .. } => return None,
        }
    }

    // Conditional branches (`jcc`) beyond `arithmetic.rs` / `wide.rs` / `wide_ops.rs`.
    if i.is_jcc_short_or_near() {
        let cc = i.condition_code();
        let taken = i.near_branch_target();
        let other = i.next_ip();

        // 1. `jo`/`jno` right after `Mul64`.
        if matches!(cc, C::o | C::no)
            && let Some(prev) = trace.steps.last()
            && let (Some(word), Op::Mul64(..)) = (prev.destination, prev.raw)
        {
            return Some((
                None,
                Op::OverflowBranch {
                    word,
                    on_overflow: cc == C::o,
                    taken,
                    other,
                },
            ));
        }

        // 2. `je`/`jne` right after 64-bit shift (non-zero count!) or arith (`sar rdx, 1; jne ...`).
        if matches!(cc, C::e | C::ne)
            && flag.is_none()
            && let Some(prev) = trace.steps.last()
            && let Some(word) = prev.destination
            && matches!(
                prev.raw,
                Op::ShiftArith64(_, 1..)
                    | Op::ShiftRight64(_, 1..)
                    | Op::ShiftLeft64(_, 1..)
                    | Op::SubImm64(..)
                    | Op::Sub64(..)
                    | Op::AddImm64(..)
                    | Op::Add64(..)
                    | Op::AndImm64(..)
                    | Op::And64(..)
                    | Op::Or64(..)
                    | Op::Xor64(..)
            )
        {
            return Some((
                None,
                Op::ResultBranch64 {
                    word,
                    on_equal: cc == C::e,
                    taken,
                    other,
                },
            ));
        }

        // 2b. `js`/`jns` right after 64-bit arith or non-zero `sar` (`add rcx, rax; jns ...`).
        if matches!(cc, C::s | C::ns)
            && flag.is_none()
            && let Some(prev) = trace.steps.last()
            && let Some(word) = prev.destination
            && matches!(
                prev.raw,
                Op::Add64(..)
                    | Op::Sub64(..)
                    | Op::AddImm64(..)
                    | Op::SubImm64(..)
                    | Op::And64(..)
                    | Op::Or64(..)
                    | Op::Xor64(..)
                    | Op::ShiftArith64(_, 1..)
            )
        {
            return Some((
                None,
                Op::SignBranch64 {
                    word,
                    on_negative: cc == C::s,
                    taken,
                    other,
                },
            ));
        }

        // 3. `js`/`jns`/`jg`/`jle`/`jl`/`jge`/`jb`/`jbe`/`ja`/`jae` consuming predicate.
        return match consume_predicate(cc, trace, flag, true)? {
            ConsumeResult::ReuseZf(on_equal) => Some((
                None,
                Op::Branch {
                    zero: ZF,
                    on_equal,
                    taken,
                    other,
                },
            )),
            ConsumeResult::Derived { pred, positive } => Some((
                None,
                Op::CmpBranch {
                    zero: ZF,
                    pred,
                    on_true: positive,
                    taken,
                    other,
                },
            )),
        };
    }

    None
}

fn low_byte(r: Register) -> bool {
    r.is_gpr8() && !matches!(r, Register::AH | Register::BH | Register::CH | Register::DH)
}

fn is_setcc(c: Code) -> bool {
    use Code::*;
    matches!(
        c,
        Sete_rm8
            | Setne_rm8
            | Setb_rm8
            | Setbe_rm8
            | Seta_rm8
            | Setae_rm8
            | Setl_rm8
            | Setle_rm8
            | Setg_rm8
            | Setge_rm8
            | Sets_rm8
            | Setns_rm8
    )
}

fn is_cmovcc(c: Code) -> bool {
    use Code::*;
    matches!(
        c,
        Cmove_r32_rm32
            | Cmovne_r32_rm32
            | Cmovb_r32_rm32
            | Cmovbe_r32_rm32
            | Cmova_r32_rm32
            | Cmovae_r32_rm32
            | Cmovl_r32_rm32
            | Cmovle_r32_rm32
            | Cmovg_r32_rm32
            | Cmovge_r32_rm32
            | Cmovs_r32_rm32
            | Cmovns_r32_rm32
            | Cmove_r64_rm64
            | Cmovne_r64_rm64
            | Cmovb_r64_rm64
            | Cmovbe_r64_rm64
            | Cmova_r64_rm64
            | Cmovae_r64_rm64
            | Cmovl_r64_rm64
            | Cmovle_r64_rm64
            | Cmovg_r64_rm64
            | Cmovge_r64_rm64
            | Cmovs_r64_rm64
            | Cmovns_r64_rm64
    )
}

enum ConsumeResult {
    ReuseZf(bool),
    Derived { pred: CmpPred, positive: bool },
}

pub(super) fn cc_to_pred(cc: C) -> Option<(CmpPred, bool)> {
    Some(match cc {
        C::e => (CmpPred::Eq, true),
        C::ne => (CmpPred::Eq, false),
        C::l => (CmpPred::SignedLt, true),
        C::ge => (CmpPred::SignedLt, false),
        C::le => (CmpPred::SignedLe, true),
        C::g => (CmpPred::SignedLe, false),
        C::b => (CmpPred::UnsignedLt, true),
        C::ae => (CmpPred::UnsignedLt, false),
        C::be => (CmpPred::UnsignedLe, true),
        C::a => (CmpPred::UnsignedLe, false),
        C::s => (CmpPred::SubSignNeg, true),
        C::ns => (CmpPred::SubSignNeg, false),
        _ => return None,
    })
}

fn already_consumed(trace: &Trace, cmp_id: usize) -> bool {
    trace.steps[cmp_id + 1..].iter().any(|s| {
        matches!(
            s.raw,
            Op::SetByte { .. }
                | Op::Select32(..)
                | Op::Select64(..)
                | Op::SelectPred32 { .. }
                | Op::SelectPredCmp32 { .. }
                | Op::SelectPred64 { .. }
                | Op::BorrowMask64(ZF)
                | Op::Branch { .. }
                | Op::CmpBranch { .. }
                | Op::CarryBranch { .. }
        )
    })
}

fn existing_pred(raw: Op<Slot>) -> Option<CmpPred> {
    use Op::*;
    Some(match raw {
        Equal32(..)
        | Equal64(..)
        | EqualImmediate(..)
        | EqualImm64(..)
        | CompareNarrow(..)
        | CompareNarrowImm(..)
        | Test32(..)
        | Test64(..)
        | TestImm32(..)
        | TestImm64(..)
        | TestNarrow(..)
        | TestNarrowImm(..)
        | TestHighByteImm(..)
        | TestFieldImm { sign: false, .. }
        | TestFieldReg { sign: false, .. }
        | TestByte(..)
        | MaskedZero(..)
        | FieldEqualImm32 { .. }
        | FieldEqualImm64 { .. }
        | FieldEqualImmSignedOff { .. }
        | FieldEqualImmNarrow { .. }
        | IndexedEqualImm { .. } => CmpPred::Eq,
        SignedLt32(..) | SignedLt64(..) | SignedLtImmediate(..) | SignedLtImm64(..) => {
            CmpPred::SignedLt
        }
        SignedLe32(..) | SignedLe64(..) | SignedLeImmediate(..) | SignedLeImm64(..) => {
            CmpPred::SignedLe
        }
        UnsignedLt32(..)
        | UnsignedLt64(..)
        | UnsignedLtImmediate(..)
        | UnsignedLtImm64(..)
        | UnsignedLtNarrow(..)
        | FieldUnsignedLtImm32 { .. } => CmpPred::UnsignedLt,
        UnsignedLe32(..) | UnsignedLe64(..) | UnsignedLeImmediate(..) | UnsignedLeImm64(..) => {
            CmpPred::UnsignedLe
        }
        SubSignLtZero32(..)
        | SubSignLtZero64(..)
        | SignLtZero32(..)
        | SignLtZero64(..)
        | TestNarrowSign(..)
        | TestNarrowImmSign(..)
        | TestImm32Sign(..)
        | TestImm64Sign(..)
        | TestFieldImm { sign: true, .. }
        | TestFieldReg { sign: true, .. } => CmpPred::SubSignNeg,
        FieldEqualReg { cmp, .. } | IndexedEqualReg { cmp, .. } => cmp,
        _ => return None,
    })
}

fn consume_borrow_for_sbb(t: &mut Trace, flag: Option<Value>) -> bool {
    use Op::*;
    let Some(Value::Definition(id)) = flag else {
        return false;
    };
    let consumed = already_consumed(t, id);
    let Some(cmp) = t.steps.get_mut(id) else {
        return false;
    };
    if matches!(
        cmp.raw,
        UnsignedLt32(..)
            | UnsignedLt64(..)
            | UnsignedLtImmediate(..)
            | UnsignedLtImm64(..)
            | FieldUnsignedLtImm32 { .. }
    ) {
        return true;
    }
    if consumed {
        // Never mutate an already-consumed comparison step in place.
        return false;
    }
    match (cmp.raw, cmp.ssa) {
        (Equal32(x, y), Equal32(a, b)) => {
            (cmp.raw, cmp.ssa) = (UnsignedLt32(x, y), UnsignedLt32(a, b));
            true
        }
        (Equal64(x, y), Equal64(a, b)) => {
            (cmp.raw, cmp.ssa) = (UnsignedLt64(x, y), UnsignedLt64(a, b));
            true
        }
        (EqualImmediate(x, k), EqualImmediate(a, b)) => {
            (cmp.raw, cmp.ssa) = (UnsignedLtImmediate(x, k), UnsignedLtImmediate(a, b));
            true
        }
        (EqualImm64(x, k), EqualImm64(a, b)) => {
            (cmp.raw, cmp.ssa) = (UnsignedLtImm64(x, k), UnsignedLtImm64(a, b));
            true
        }
        (
            FieldEqualImm32 { base, offset, imm },
            FieldEqualImm32 {
                base: b,
                offset: o,
                imm: k,
            },
        ) => {
            (cmp.raw, cmp.ssa) = (
                FieldUnsignedLtImm32 {
                    base,
                    offset: offset as i32,
                    imm,
                },
                FieldUnsignedLtImm32 {
                    base: b,
                    offset: o as i32,
                    imm: k,
                },
            );
            true
        }
        _ => false,
    }
}

fn consume_predicate(
    cc: C,
    t: &mut Trace,
    flag: Option<Value>,
    is_branch: bool,
) -> Option<ConsumeResult> {
    use Op::*;
    let (want_pred, positive) = cc_to_pred(cc)?;
    let Value::Definition(id) = flag? else {
        return None;
    };
    let consumed = already_consumed(t, id);
    let cmp = t.steps.get_mut(id)?;
    let cur_pred = existing_pred(cmp.raw)?;

    if consumed {
        if cur_pred == want_pred {
            return Some(ConsumeResult::ReuseZf(positive));
        }
        // Multi-consumer 32-bit or 64-bit register comparison: never mutate `cmp` in place;
        // emit a derived predicate referencing the original `cmp` operands.
        if matches!(
            cmp.raw,
            Equal32(..)
                | Test32(..)
                | SignLtZero32(..)
                | SignedLt32(..)
                | SignedLe32(..)
                | UnsignedLt32(..)
                | UnsignedLe32(..)
                | SubSignLtZero32(..)
                | Equal64(..)
                | Test64(..)
                | SignLtZero64(..)
                | SignedLt64(..)
                | SignedLe64(..)
                | UnsignedLt64(..)
                | UnsignedLe64(..)
                | SubSignLtZero64(..)
        ) {
            return Some(ConsumeResult::Derived {
                pred: want_pred,
                positive,
            });
        }
        return None;
    }

    if want_pred == CmpPred::Eq && cur_pred == CmpPred::Eq {
        return Some(ConsumeResult::ReuseZf(positive));
    }

    match (cmp.raw, cmp.ssa) {
        (Test32(x, y), Test32(a, _b))
            if x == y && (is_branch || want_pred == CmpPred::SubSignNeg) =>
        {
            match want_pred {
                CmpPred::SubSignNeg | CmpPred::SignedLt => {
                    (cmp.raw, cmp.ssa) = (SignLtZero32(x), SignLtZero32(a));
                    Some(ConsumeResult::ReuseZf(positive))
                }
                CmpPred::SignedLe if is_branch => {
                    (cmp.raw, cmp.ssa) = (SignedLeImmediate(x, 0), SignedLeImmediate(a, 0));
                    Some(ConsumeResult::ReuseZf(positive))
                }
                _ => None,
            }
        }
        (Test64(x, y), Test64(a, _b))
            if x == y && (is_branch || want_pred == CmpPred::SubSignNeg) =>
        {
            match want_pred {
                CmpPred::SubSignNeg | CmpPred::SignedLt => {
                    (cmp.raw, cmp.ssa) = (SignLtZero64(x), SignLtZero64(a));
                    Some(ConsumeResult::ReuseZf(positive))
                }
                CmpPred::SignedLe if is_branch => {
                    (cmp.raw, cmp.ssa) = (SignedLeImm64(x, 0), SignedLeImm64(a, 0));
                    Some(ConsumeResult::ReuseZf(positive))
                }
                _ => None,
            }
        }
        (TestByte(x, y), TestByte(a, b)) if want_pred == CmpPred::SubSignNeg => {
            (cmp.raw, cmp.ssa) = (
                TestNarrowSign(x, y, Narrow::Byte),
                TestNarrowSign(a, b, Narrow::Byte),
            );
            Some(ConsumeResult::ReuseZf(positive))
        }
        (TestNarrow(x, y, w), TestNarrow(a, b, _)) if want_pred == CmpPred::SubSignNeg => {
            (cmp.raw, cmp.ssa) = (TestNarrowSign(x, y, w), TestNarrowSign(a, b, w));
            Some(ConsumeResult::ReuseZf(positive))
        }
        (TestNarrowImm(x, k, w), TestNarrowImm(a, b, _)) if want_pred == CmpPred::SubSignNeg => {
            (cmp.raw, cmp.ssa) = (TestNarrowImmSign(x, k, w), TestNarrowImmSign(a, b, w));
            Some(ConsumeResult::ReuseZf(positive))
        }
        (MaskedZero(x, m), MaskedZero(a, _)) if want_pred == CmpPred::SubSignNeg => {
            (cmp.raw, cmp.ssa) = (
                TestNarrowImmSign(x, u16::from(m), Narrow::Byte),
                TestNarrowImmSign(a, u16::from(m), Narrow::Byte),
            );
            Some(ConsumeResult::ReuseZf(positive))
        }
        (TestImm32(x, k), TestImm32(a, b)) if want_pred == CmpPred::SubSignNeg => {
            (cmp.raw, cmp.ssa) = (TestImm32Sign(x, k), TestImm32Sign(a, b));
            Some(ConsumeResult::ReuseZf(positive))
        }
        (TestImm64(x, k), TestImm64(a, b)) if want_pred == CmpPred::SubSignNeg => {
            (cmp.raw, cmp.ssa) = (TestImm64Sign(x, k), TestImm64Sign(a, b));
            Some(ConsumeResult::ReuseZf(positive))
        }
        (
            TestFieldImm {
                base,
                offset,
                bits,
                imm,
                sign: false,
            },
            TestFieldImm {
                base: sb,
                offset: so,
                bits: sbits,
                imm: simm,
                sign: false,
            },
        ) if want_pred == CmpPred::SubSignNeg => {
            cmp.raw = TestFieldImm {
                base,
                offset,
                bits,
                imm,
                sign: true,
            };
            cmp.ssa = TestFieldImm {
                base: sb,
                offset: so,
                bits: sbits,
                imm: simm,
                sign: true,
            };
            Some(ConsumeResult::ReuseZf(positive))
        }
        (
            TestFieldReg {
                base,
                offset,
                bits,
                reg,
                sign: false,
            },
            TestFieldReg {
                base: sb,
                offset: so,
                bits: sbits,
                reg: sreg,
                sign: false,
            },
        ) if want_pred == CmpPred::SubSignNeg => {
            cmp.raw = TestFieldReg {
                base,
                offset,
                bits,
                reg,
                sign: true,
            };
            cmp.ssa = TestFieldReg {
                base: sb,
                offset: so,
                bits: sbits,
                reg: sreg,
                sign: true,
            };
            Some(ConsumeResult::ReuseZf(positive))
        }
        (Equal32(x, y), Equal32(a, b)) => {
            (cmp.raw, cmp.ssa) = match want_pred {
                CmpPred::SignedLt => (SignedLt32(x, y), SignedLt32(a, b)),
                CmpPred::SignedLe => (SignedLe32(x, y), SignedLe32(a, b)),
                CmpPred::UnsignedLt => (UnsignedLt32(x, y), UnsignedLt32(a, b)),
                CmpPred::UnsignedLe => (UnsignedLe32(x, y), UnsignedLe32(a, b)),
                CmpPred::SubSignNeg => (SubSignLtZero32(x, y), SubSignLtZero32(a, b)),
                CmpPred::Eq => unreachable!(),
            };
            Some(ConsumeResult::ReuseZf(positive))
        }
        (Equal64(x, y), Equal64(a, b)) => {
            (cmp.raw, cmp.ssa) = match want_pred {
                CmpPred::SignedLt => (SignedLt64(x, y), SignedLt64(a, b)),
                CmpPred::SignedLe => (SignedLe64(x, y), SignedLe64(a, b)),
                CmpPred::UnsignedLt => (UnsignedLt64(x, y), UnsignedLt64(a, b)),
                CmpPred::UnsignedLe => (UnsignedLe64(x, y), UnsignedLe64(a, b)),
                CmpPred::SubSignNeg => (SubSignLtZero64(x, y), SubSignLtZero64(a, b)),
                CmpPred::Eq => unreachable!(),
            };
            Some(ConsumeResult::ReuseZf(positive))
        }
        (EqualImmediate(x, k), EqualImmediate(a, b)) => {
            (cmp.raw, cmp.ssa) = match want_pred {
                CmpPred::SignedLt => (SignedLtImmediate(x, k), SignedLtImmediate(a, b)),
                CmpPred::SignedLe => (SignedLeImmediate(x, k), SignedLeImmediate(a, b)),
                CmpPred::UnsignedLt => (UnsignedLtImmediate(x, k), UnsignedLtImmediate(a, b)),
                CmpPred::UnsignedLe => (UnsignedLeImmediate(x, k), UnsignedLeImmediate(a, b)),
                _ => return None,
            };
            Some(ConsumeResult::ReuseZf(positive))
        }
        (EqualImm64(x, k), EqualImm64(a, b)) => {
            (cmp.raw, cmp.ssa) = match want_pred {
                CmpPred::SignedLt => (SignedLtImm64(x, k), SignedLtImm64(a, b)),
                CmpPred::SignedLe => (SignedLeImm64(x, k), SignedLeImm64(a, b)),
                CmpPred::UnsignedLt => (UnsignedLtImm64(x, k), UnsignedLtImm64(a, b)),
                CmpPred::UnsignedLe => (UnsignedLeImm64(x, k), UnsignedLeImm64(a, b)),
                _ => return None,
            };
            Some(ConsumeResult::ReuseZf(positive))
        }
        (CompareNarrow(x, y, w), CompareNarrow(a, b, _)) => match want_pred {
            CmpPred::UnsignedLt => {
                (cmp.raw, cmp.ssa) = (UnsignedLtNarrow(x, y, w), UnsignedLtNarrow(a, b, w));
                Some(ConsumeResult::ReuseZf(positive))
            }
            _ => None,
        },
        (
            IndexedEqualReg {
                base,
                index,
                scale,
                disp,
                bits,
                reg,
                mem_lhs,
                cmp: CmpPred::Eq,
            },
            IndexedEqualReg {
                base: sb,
                index: si,
                reg: sr,
                ..
            },
        ) => {
            cmp.raw = IndexedEqualReg {
                base,
                index,
                scale,
                disp,
                bits,
                reg,
                mem_lhs,
                cmp: want_pred,
            };
            cmp.ssa = IndexedEqualReg {
                base: sb,
                index: si,
                scale,
                disp,
                bits,
                reg: sr,
                mem_lhs,
                cmp: want_pred,
            };
            Some(ConsumeResult::ReuseZf(positive))
        }
        (
            FieldEqualReg {
                base,
                offset,
                bits,
                reg,
                mem_lhs,
                cmp: CmpPred::Eq,
            },
            FieldEqualReg {
                base: sb, reg: sr, ..
            },
        ) => {
            cmp.raw = FieldEqualReg {
                base,
                offset,
                bits,
                reg,
                mem_lhs,
                cmp: want_pred,
            };
            cmp.ssa = FieldEqualReg {
                base: sb,
                offset,
                bits,
                reg: sr,
                mem_lhs,
                cmp: want_pred,
            };
            Some(ConsumeResult::ReuseZf(positive))
        }
        _ => None,
    }
}
