//! Full-register x86-64 effects. A memory operand is never a register transfer.
use super::*;
use iced_x86::{ConditionCode as C, OpKind};

pub(super) fn lift(
    i: &Instruction,
    trace: &mut Trace,
    flag: Option<Value>,
) -> Option<(Option<Slot>, Op<Slot>)> {
    use Code::*;
    use Op::*;
    if i.has_lock_prefix() || i.has_segment_prefix() || i.has_rep_prefix() || i.has_repne_prefix() {
        return None;
    }
    let d = i.op0_register();
    let s = i.op1_register();
    let slot = |r: Register| Slot(r.number() as u8);
    let pair = d.is_gpr64() && s.is_gpr64();
    let field = || {
        let r = i.memory_base();
        (r.is_gpr64()
            && !matches!(r, Register::RSP | Register::RBP)
            && i.memory_index() == Register::None
            && i.memory_displacement64() <= 4088)
            .then(|| (slot(r), i.memory_displacement64() as u32))
    };
    if d == Register::RSP {
        return None;
    }
    let op = match i.code() {
        Mov_rm64_r64 | Mov_r64_rm64 if pair => Move64(slot(s)),
        Mov_r64_imm64 => Constant64(i.immediate64()),
        Mov_rm64_imm32 if d.is_gpr64() => Constant64(i.immediate32to64() as u64),
        Mov_r64_rm64 if d.is_gpr64() && i.op1_kind() == OpKind::Memory => {
            let (base, offset) = field()?;
            Field64 { base, offset }
        }
        Mov_rm64_r64 if s.is_gpr64() && i.op0_kind() == OpKind::Memory => {
            let (base, offset) = field()?;
            return Some((
                Some(stack::FIELD_WRITE),
                WriteField64 {
                    base,
                    offset,
                    source: slot(s),
                },
            ));
        }
        Add_r64_rm64 | Add_rm64_r64 if pair => Add64(slot(d), slot(s)),
        Sub_r64_rm64 | Sub_rm64_r64 if pair => Sub64(slot(d), slot(s)),
        Add_rm64_imm8 | Add_rm64_imm32 | Add_RAX_imm32 if d.is_gpr64() => {
            AddImm64(slot(d), i.immediate(1))
        }
        Sub_rm64_imm8 | Sub_rm64_imm32 | Sub_RAX_imm32 if d.is_gpr64() => {
            SubImm64(slot(d), i.immediate(1))
        }
        Test_rm64_r64 if pair => return Some((Some(ir::ZF), Test64(slot(d), slot(s)))),
        Cmp_rm64_r64 | Cmp_r64_rm64 if pair => {
            return Some((Some(ir::ZF), Equal64(slot(d), slot(s))));
        }
        Cmovl_r64_rm64 | Cmovle_r64_rm64 | Cmovg_r64_rm64 | Cmovge_r64_rm64 | Cmovb_r64_rm64
        | Cmovbe_r64_rm64 | Cmova_r64_rm64 | Cmovae_r64_rm64 | Cmove_r64_rm64 | Cmovne_r64_rm64
            if pair =>
        {
            let positive = consume(i.condition_code(), trace, flag)?;
            let (yes, no) = if positive { (s, d) } else { (d, s) };
            Select64(ir::ZF, slot(yes), slot(no))
        }
        _ if i.is_jcc_short_or_near() && !matches!(i.condition_code(), C::e | C::ne) => {
            let on_equal = consume(i.condition_code(), trace, flag)?;
            return Some((
                None,
                Branch {
                    zero: ir::ZF,
                    on_equal,
                    taken: i.near_branch_target(),
                    other: i.next_ip(),
                },
            ));
        }
        _ => return None,
    };
    Some((Some(slot(d)), op))
}

// Materialize exactly the comparison used. No general-purpose flags register
// is synthesized. A second consumer needs its own independent proof.
fn consume(cc: C, t: &mut Trace, flag: Option<Value>) -> Option<bool> {
    use Op::*;
    let Value::Definition(id) = flag? else {
        return None;
    };
    let consumed = t.steps[id + 1..].iter().any(|s| {
        matches!(
            s.raw,
            Op::SetByte { .. }
                | Op::Select32(..)
                | Op::Select64(..)
                | Op::SelectPred32 { .. }
                | Op::SelectPredCmp32 { .. }
                | Op::SelectPred64 { .. }
                | Op::BorrowMask64(ir::ZF)
                | Op::Branch { .. }
                | Op::CmpBranch { .. }
        )
    });
    let cmp = t.steps.get_mut(id)?;
    if matches!(cc, C::e | C::ne) && matches!(cmp.raw, Test64(..) | Equal64(..)) {
        return Some(cc == C::e);
    }
    if consumed {
        return None;
    }
    let (Equal64(x, y), Equal64(a, b)) = (cmp.raw, cmp.ssa) else {
        return None;
    };
    (cmp.raw, cmp.ssa) = match cc {
        C::l | C::ge => (SignedLt64(x, y), SignedLt64(a, b)),
        C::le | C::g => (SignedLe64(x, y), SignedLe64(a, b)),
        C::b | C::ae => (UnsignedLt64(x, y), UnsignedLt64(a, b)),
        C::be | C::a => (UnsignedLe64(x, y), UnsignedLe64(a, b)),
        _ => return None,
    };
    Some(matches!(cc, C::l | C::le | C::b | C::be))
}
