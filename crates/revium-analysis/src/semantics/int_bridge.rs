//! Extended x86-64 integer, flag, shift, multiply/divide, and condition-code
//! lifters (`cdqe`, `setcc`, `sbb`, `cmovcc`, `js`/`jns`/`jg`/`jle`/`jo`,
//! `shr r64, cl`, `mul`/`div` 64-bit, `sar` ZF, `xchg ax, ax` NOP).
use super::ir::{Narrow, ZF};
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

    // Canonical 2-byte `66 90` (`xchg ax, ax`) padding. (1-byte `0x90` is handled
    // only in caller-only `abi_calls` so legacy wide-nop partial fixtures stay unchanged.)
    if i.code() == Xchg_r16_AX && dst == Register::AX {
        return Some((None, Op::Padding));
    }

    // `cdqe` (`movsxd rax, eax`).
    if i.code() == Cdqe {
        return Some((Some(Slot(0)), Op::SignExtend32To64(Slot(0))));
    }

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

    // 64-bit unsigned multiply (`mul r64`: rdx:rax = rax * rhs), signed imm multiply, and divide (`div r64`).
    if i.code() == Mul_rm64 && dst.is_gpr64() && dst != Register::RSP {
        return Some((Some(Slot(0)), Op::Mul64(Slot(0), slot(dst))));
    }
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
    if i.code() == Div_rm64
        && dst.is_gpr64()
        && !matches!(dst, Register::RAX | Register::RDX | Register::RSP)
    {
        return Some((Some(Slot(0)), Op::Div64(Slot(0), Slot(2), slot(dst))));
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

    // Narrow register comparisons (`cmp r16, r16`, `cmp r8, r8`, `cmp r8/r16, imm`, `test r8, r8`).
    match i.code() {
        Cmp_rm16_r16 | Cmp_r16_rm16 if dst.is_gpr16() && src.is_gpr16() => {
            return Some((
                Some(ZF),
                Op::CompareNarrow(slot(dst), slot(src), Narrow::Half),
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

    // `setcc r8` (low 8-bit register).
    if i.op_count() == 1 && i.op0_kind() == OpKind::Register && low_byte(dst) && is_setcc(i.code())
    {
        let positive = consume_predicate(i.condition_code(), trace, flag, false)?;
        return Some((
            Some(slot(dst)),
            Op::SetByte {
                dst: slot(dst),
                cond: ZF,
                invert: !positive,
            },
        ));
    }

    // `cmovcc r64, r64` / `cmovcc r32, r32` consuming any supported predicate
    // (including 32-bit `Test32`/`Equal32`/`EqualImmediate` feeding 64-bit `cmov`!).
    if i.op_count() == 2
        && i.op0_kind() == OpKind::Register
        && i.op1_kind() == OpKind::Register
        && dst.full_register() != Register::RSP
        && is_cmovcc(i.code())
    {
        let eff_flag = flag.or_else(|| {
            // Second adjacent `cmovcc` sharing an `IndexedEqualReg` predicate (e.g. `pqdownheap`).
            if trace.steps.len() >= 2
                && matches!(trace.steps.last().unwrap().raw, Op::Select32(c, ..) if c == ZF)
                && matches!(
                    trace.steps[trace.steps.len() - 2].raw,
                    Op::IndexedEqualReg { .. }
                )
            {
                Some(Value::Definition(trace.steps.len() - 2))
            } else {
                None
            }
        });
        if let Some(positive) = consume_predicate(i.condition_code(), trace, eff_flag, false) {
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
        return None;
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

        // 2. `je`/`jne` right after 64-bit shift/arith (`sar rdx, 1; jne ...`).
        if matches!(cc, C::e | C::ne)
            && flag.is_none()
            && let Some(prev) = trace.steps.last()
            && let Some(word) = prev.destination
            && matches!(
                prev.raw,
                Op::ShiftArith64(..)
                    | Op::ShiftRight64(..)
                    | Op::ShiftLeft64(..)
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

        // 2b. `js`/`jns` right after 64-bit arith (`add rcx, rax; jns ...`).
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
                    | Op::ShiftArith64(..)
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
        if let Some(on_equal) = consume_predicate(cc, trace, flag, true) {
            return Some((
                None,
                Op::Branch {
                    zero: ZF,
                    on_equal,
                    taken,
                    other,
                },
            ));
        }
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
    )
}

fn consume_borrow_for_sbb(t: &mut Trace, flag: Option<Value>) -> bool {
    use Op::*;
    let Some(Value::Definition(id)) = flag else {
        return false;
    };
    let Some(cmp) = t.steps.get_mut(id) else {
        return false;
    };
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
        (UnsignedLt32(..), UnsignedLt32(..))
        | (UnsignedLt64(..), UnsignedLt64(..))
        | (UnsignedLtImmediate(..), UnsignedLtImmediate(..))
        | (UnsignedLtImm64(..), UnsignedLtImm64(..))
        | (FieldUnsignedLtImm32 { .. }, FieldUnsignedLtImm32 { .. }) => true,
        _ => false,
    }
}

fn consume_predicate(cc: C, t: &mut Trace, flag: Option<Value>, is_branch: bool) -> Option<bool> {
    use Op::*;
    let Value::Definition(id) = flag? else {
        return None;
    };
    let cmp = t.steps.get_mut(id)?;
    if matches!(cc, C::e | C::ne) && cmp.raw.is_predicate() {
        return Some(cc == C::e);
    }
    match (cmp.raw, cmp.ssa) {
        (Test32(x, y), Test32(a, _b)) if x == y && is_branch => match cc {
            C::s | C::ns | C::l | C::ge => {
                (cmp.raw, cmp.ssa) = (SignLtZero32(x), SignLtZero32(a));
                Some(matches!(cc, C::s | C::l))
            }
            C::le | C::g => {
                (cmp.raw, cmp.ssa) = (SignedLeImmediate(x, 0), SignedLeImmediate(a, 0));
                Some(cc == C::le)
            }
            _ => None,
        },
        (Test64(x, y), Test64(a, _b)) if x == y && is_branch => match cc {
            C::s | C::ns | C::l | C::ge => {
                (cmp.raw, cmp.ssa) = (SignLtZero64(x), SignLtZero64(a));
                Some(matches!(cc, C::s | C::l))
            }
            C::le | C::g => {
                (cmp.raw, cmp.ssa) = (SignedLeImm64(x, 0), SignedLeImm64(a, 0));
                Some(cc == C::le)
            }
            _ => None,
        },
        (SignedLe64(..), SignedLe64(..))
        | (SignedLt64(..), SignedLt64(..))
        | (UnsignedLt64(..), UnsignedLt64(..))
        | (UnsignedLe64(..), UnsignedLe64(..))
            if is_branch
                && matches!(
                    cc,
                    C::s | C::ns | C::l | C::le | C::g | C::ge | C::b | C::be | C::a | C::ae
                ) =>
        {
            Some(matches!(cc, C::s | C::l | C::le | C::b | C::be))
        }
        (Equal32(x, y), Equal32(a, b)) => {
            (cmp.raw, cmp.ssa) = match cc {
                C::l | C::ge => (SignedLt32(x, y), SignedLt32(a, b)),
                C::le | C::g => (SignedLe32(x, y), SignedLe32(a, b)),
                C::b | C::ae => (UnsignedLt32(x, y), UnsignedLt32(a, b)),
                C::be | C::a => (UnsignedLe32(x, y), UnsignedLe32(a, b)),
                _ => return None,
            };
            Some(matches!(cc, C::l | C::le | C::b | C::be))
        }
        (Equal64(x, y), Equal64(a, b)) => {
            (cmp.raw, cmp.ssa) = match cc {
                C::l | C::ge => (SignedLt64(x, y), SignedLt64(a, b)),
                C::le | C::g => (SignedLe64(x, y), SignedLe64(a, b)),
                C::b | C::ae => (UnsignedLt64(x, y), UnsignedLt64(a, b)),
                C::be | C::a => (UnsignedLe64(x, y), UnsignedLe64(a, b)),
                _ => return None,
            };
            Some(matches!(cc, C::l | C::le | C::b | C::be))
        }
        (EqualImmediate(x, k), EqualImmediate(a, b)) => {
            (cmp.raw, cmp.ssa) = match cc {
                C::l | C::ge => (SignedLtImmediate(x, k), SignedLtImmediate(a, b)),
                C::le | C::g => (SignedLeImmediate(x, k), SignedLeImmediate(a, b)),
                C::b | C::ae => (UnsignedLtImmediate(x, k), UnsignedLtImmediate(a, b)),
                C::be | C::a => (UnsignedLeImmediate(x, k), UnsignedLeImmediate(a, b)),
                _ => return None,
            };
            Some(matches!(cc, C::l | C::le | C::b | C::be))
        }
        (EqualImm64(x, k), EqualImm64(a, b)) => {
            (cmp.raw, cmp.ssa) = match cc {
                C::l | C::ge => (SignedLtImm64(x, k), SignedLtImm64(a, b)),
                C::le | C::g => (SignedLeImm64(x, k), SignedLeImm64(a, b)),
                C::b | C::ae => (UnsignedLtImm64(x, k), UnsignedLtImm64(a, b)),
                C::be | C::a => (UnsignedLeImm64(x, k), UnsignedLeImm64(a, b)),
                _ => return None,
            };
            Some(matches!(cc, C::l | C::le | C::b | C::be))
        }
        (CompareNarrow(x, y, w), CompareNarrow(a, b, _)) => match cc {
            C::b | C::ae => {
                (cmp.raw, cmp.ssa) = (UnsignedLtNarrow(x, y, w), UnsignedLtNarrow(a, b, w));
                Some(cc == C::b)
            }
            _ => None,
        },
        (IndexedEqualReg { .. }, IndexedEqualReg { .. })
            if matches!(cc, C::b | C::ae | C::be | C::a) =>
        {
            Some(matches!(cc, C::b | C::be))
        }
        (FieldEqualReg { .. }, FieldEqualReg { .. })
            if matches!(
                cc,
                C::l | C::le | C::g | C::ge | C::b | C::be | C::a | C::ae
            ) =>
        {
            Some(matches!(cc, C::l | C::le | C::b | C::be))
        }
        _ => None,
    }
}
