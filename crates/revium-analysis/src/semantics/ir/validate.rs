use super::ops::Op;
use super::types::{Slot, Trace, Value, ZF};

impl Trace {
    /// Definitions are numbered by step. Each operand must be the most recent
    /// earlier write to its slot, or a block input if no such write exists.
    pub fn valid(&self) -> bool {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum ZfKind {
            None,
            Normal,
            BitTest,
            FloatCmp,
        }
        let mut last = [None; 256];
        let mut zf_kind = ZfKind::None;
        let mut stack = crate::semantics::stack::Slots::default();
        for (i, s) in self.steps.iter().enumerate() {
            if !stack.accept(s.raw, s.destination, i)
                || s.source.len == 0
                || s.source.len > 15
                || matches!(
                    s.raw,
                    Op::ScaledAdd(_, _, scale, _)
                        | Op::ScaledAdd64(_, _, scale, _)
                        | Op::ScaledIndex64(_, scale, _)
                        if !matches!(scale, 1 | 2 | 4 | 8)
                )
                || matches!(
                    s.raw,
                    Op::IsZero(_)
                        | Op::Borrow32(..)
                        | Op::MulOverflow64(..)
                        | Op::ScaledRemainder32(..)
                        | Op::CallResult { .. }
                        | Op::AbiCall { .. }
                        | Op::SetByteCmp64 { .. }
                        | Op::SelectCmp64 { .. }
                        | Op::SelectCmp32 { .. }
                        | Op::StackLoadBarrier { .. }
                )
                || matches!(s.raw, Op::BorrowBranch{word,..} if i==0 || self.steps[i-1].destination!=Some(word) || !matches!(self.steps[i-1].raw,Op::Sub32(x,_) if x==word))
                || matches!(s.raw, Op::OverflowBranch{word,..} if i==0 || self.steps[i-1].destination!=Some(word) || !matches!(self.steps[i-1].raw,Op::Mul64(..)))
                || matches!(s.raw, Op::ScaleRemainder(q,k) if q!=Slot(0) || !matches!(k,2|3|5|9) || s.destination!=Some(Slot(2)) || i==0 || !matches!(self.steps[i-1].raw,Op::Quotient32(..)))
                || matches!(
                    s.raw,
                    Op::ShiftLeft(_, 32..)
                        | Op::ShiftRight(_, 32..)
                        | Op::ShiftArith32(_, 32..)
                        | Op::ShiftLeft64(_, 64..)
                        | Op::ShiftRight64(_, 64..)
                        | Op::ShiftArith64(_, 64..)
                        | Op::RotateLeftImm64(_, 64..)
                        | Op::RotateRightImm64(_, 64..)
                        | Op::BitTestImm32(_, 32..)
                        | Op::BitTestImm64(_, 64..)
                )
                || matches!(
                    s.raw,
                    Op::TestFieldImm { bits, .. } | Op::TestFieldReg { bits, .. }
                        if !matches!(bits, 8 | 16 | 32 | 64)
                )
                || matches!(
                    s.raw,
                    Op::FieldLoadExt64 { bits, .. } if !matches!(bits, 8 | 16)
                )
                || matches!(
                    s.raw,
                    Op::ReadRip32 { va }
                        | Op::ReadRip64 { va }
                        | Op::WriteRip32 { va, .. }
                        | Op::WriteRip64 { va, .. }
                        if va == 0
                )
                || matches!(
                    s.raw,
                    Op::WriteFieldSignedOff { bits, .. } | Op::FieldEqualImmSignedOff { bits, .. }
                        if !matches!(bits, 32 | 64)
                )
                || s.raw.field_signed().is_some_and(|(base, offset, _)| {
                    !(-65_536..=65_536).contains(&offset) || matches!(base.0, 4 | 16..)
                })
                || s.raw.field().is_some_and(|(base, offset, bits)| {
                    offset > 65536 - (bits / 8).max(4) || matches!(base.0, 4 | 16..)
                })
                || matches!(s.raw, Op::RotateImmediate(_, 32..))
                || matches!(s.raw, Op::ResultBranch{word,..} if i==0 || self.steps[i-1].destination!=Some(word) || !matches!(self.steps[i-1].raw,Op::SubImmediate(..) | Op::AndImmediate(..)))
                || matches!(s.raw, Op::ResultBranch64{word,..} if i==0 || self.steps[i-1].destination!=Some(word) || !matches!(self.steps[i-1].raw,Op::ShiftArith64(_, 1..) | Op::ShiftRight64(_, 1..) | Op::ShiftLeft64(_, 1..) | Op::SubImm64(..) | Op::Sub64(..) | Op::AddImm64(..) | Op::Add64(..) | Op::AndImm64(..) | Op::And64(..) | Op::Or64(..) | Op::Xor64(..) | Op::SubStackCanary(..) | Op::XorStackCanary(..)))
                || matches!(s.raw, Op::SignBranch64{word,..} if i==0 || self.steps[i-1].destination!=Some(word) || !matches!(self.steps[i-1].raw,Op::Add64(..) | Op::Sub64(..) | Op::AddImm64(..) | Op::SubImm64(..) | Op::And64(..) | Op::Or64(..) | Op::Xor64(..) | Op::ShiftArith64(_, 1..)))
                || s.raw.is_predicate() != (s.destination == Some(ZF))
                || matches!(s.raw, Op::TableWord{span,add,..} if span.len!=64 || (add.is_some() && s.destination!=add))
                || matches!(s.raw, Op::TableWord4{span,add,..} if span.len!=16 || (add.is_some() && s.destination!=add))
                || matches!(s.raw, Op::TableByte16{span,..} if span.len!=16)
                || matches!(s.raw, Op::FloatConst32{span,..} | Op::FloatBinConst32{span,..} | Op::FloatCmpConst32{span,..} if span.len!=4)
                || matches!(s.raw, Op::FloatConst64{span,..} | Op::FloatBinConst64{span,..} | Op::FloatCmpConst64{span,..} if span.len!=8)
                || matches!(s.raw, Op::InsertLow(dst,..) | Op::InsertLane64{dst,..} | Op::SetByte{dst,..} if s.destination!=Some(dst))
                || matches!(s.raw, Op::InsertLane64{dst_shift,src_shift,bits,..} if !((bits==8 && matches!(dst_shift,0|8) && matches!(src_shift,0|8)) || (bits==16 && dst_shift==0 && src_shift==0)))
                || matches!(s.raw, Op::SetByte{cond,pred,..} if cond!=ZF || last[16].is_none() || (zf_kind==ZfKind::BitTest && pred.is_some()) || (zf_kind==ZfKind::FloatCmp && pred.is_some()))
                || matches!(s.raw, Op::SelectPred64{cond,yes,no,..} if cond!=ZF || last[16].is_none() || zf_kind!=ZfKind::Normal || yes.0>=16 || no.0>=16)
                || matches!(s.raw, Op::SelectPredCmp32{cond,yes,no,..} if cond!=ZF || last[16].is_none() || zf_kind!=ZfKind::Normal || yes.0>=16 || no.0>=16)
                || matches!(s.raw, Op::SelectPred32{pred,yes,no} if pred!=ZF || last[16].is_none() || yes.0>=16 || no.0>=16)
                || matches!(s.raw, Op::CmpBranch{zero,..} if zero!=ZF || last[16].is_none() || zf_kind!=ZfKind::Normal)
                || matches!(s.raw, Op::CarryBranch{flag,..} if flag!=ZF || last[16].is_none() || zf_kind!=ZfKind::BitTest)
                || matches!(s.raw, Op::FloatCmpBranch{cmp,..} if cmp!=ZF || last[16].is_none() || zf_kind!=ZfKind::FloatCmp)
                || matches!(s.raw, Op::BorrowMask64(cond) if (cond==ZF && (last[16].is_none() || zf_kind!=ZfKind::Normal)) || (cond!=ZF && (i==0 || !matches!(self.steps[i-1].raw, Op::Neg32(..) | Op::Neg64(..)) || self.steps[i-1].destination != Some(cond))))
                || matches!(s.raw, Op::TableByte{span,..} if span.len!=4)
                || matches!(s.raw, Op::Quotient32(lo,hi,d) if lo!=Slot(0) || hi!=Slot(2) || matches!(d.0,0|2|4|16..) || s.destination!=Some(lo))
                || matches!(s.raw, Op::Div64(lo,hi,d) if lo!=Slot(0) || hi!=Slot(2) || matches!(d.0,0|2|4|16..) || s.destination!=Some(lo))
                || matches!(s.raw, Op::Select32(c,a,b)|Op::Select64(c,a,b) if c!=ZF || ((last[16].is_none() || zf_kind!=ZfKind::Normal) && !(i>=2 && matches!(self.steps[i-1].raw, Op::Select32(..)) && matches!(self.steps[i-2].raw, Op::IndexedEqualReg{..}))) || a.0>=16 || b.0>=16)
                || matches!(s.raw, Op::Branch{zero,..} if zero!=ZF || last[16].is_none() || zf_kind!=ZfKind::Normal)
                || (s.raw.ends_region()
                    || matches!(s.raw, Op::EntryMarker | Op::Padding | Op::Frame { .. }))
                    != s.destination.is_none()
                || (matches!(s.raw, Op::EntryMarker) && i != 0)
                || s.definition != s.destination.map(|_| i)
                || s.raw.map(|r| last[r.0 as usize].unwrap_or(Value::Input(r))) != s.ssa
                || (s.raw.ends_region() && i + 1 != self.steps.len())
            {
                return false;
            }
            if s.raw.flags_unknown() {
                last[16] = None;
                zf_kind = ZfKind::None;
            }
            if let Some(slot) = s.destination {
                last[slot.0 as usize] = Some(Value::Definition(i));
                if slot == ZF {
                    zf_kind = if s.raw.is_bit_test() {
                        ZfKind::BitTest
                    } else if s.raw.is_float_cmp() {
                        ZfKind::FloatCmp
                    } else {
                        ZfKind::Normal
                    };
                }
            }
        }
        !self.steps.is_empty()
            && (self.skipped == 0
                || matches!(self.steps.last().map(|s| s.raw), Some(Op::Opaque(_))))
    }
}

// These evaluators are test oracles for the pure arithmetic subset only.
// No call, memory operation, jump or input program can be executed here.
#[cfg(test)]
pub(in crate::semantics) mod checks {
    use super::*;
    fn compute(op: Op<u32>) -> Option<u32> {
        Some(match op {
            Op::Constant32(n) | Op::Copy32(n) => n,
            Op::Add32(a, b) => a.wrapping_add(b),
            Op::Sub32(a, b) => a.wrapping_sub(b),
            Op::Xor32(a, b) => a ^ b,
            _ => return None,
        })
    }

    pub fn effects(trace: &Trace, mut regs: [u32; 16]) -> Option<u32> {
        for step in &trace.steps {
            if step.raw == Op::Return {
                return Some(regs[0]);
            }
            let dst = step.destination?.0 as usize;
            regs[dst] = compute(step.raw.map(|r| regs[r.0 as usize]))?;
        }
        None
    }

    pub fn ssa(trace: &Trace, regs: [u32; 16]) -> Option<u32> {
        let mut values = vec![];
        let mut result = regs[0];
        for step in &trace.steps {
            if step.ssa == Op::Return {
                return Some(result);
            }
            let value = compute(step.ssa.map(|r| match r {
                Value::Input(slot) => regs[slot.0 as usize],
                Value::Definition(i) => values[i],
            }))?;
            values.push(value);
            if step.destination == Some(Slot(0)) {
                result = value
            }
        }
        None
    }
}
