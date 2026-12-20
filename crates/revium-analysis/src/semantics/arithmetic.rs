//! Operations whose meaning depends on earlier writes in this block.
use super::*;

pub(super) fn special(
    ins: &Instruction,
    trace: &mut Trace,
    words: &[bool; 16],
    predicate: Option<Value>,
) -> Option<(Option<Slot>, Op<Slot>)> {
    use Code::*;
    use Op::*;
    if ins.has_lock_prefix()
        || ins.has_segment_prefix()
        || ins.has_rep_prefix()
        || ins.has_repne_prefix()
    {
        return None;
    }
    let dst = ins.op0_register();
    let src = ins.op1_register();
    let slot = |r: Register| Slot(r.number() as u8);
    match ins.code() {
        Div_rm32
            if dst.is_gpr32() && !matches!(dst, Register::EDX | Register::EAX | Register::ESP) =>
        {
            // A candidate only. The joined graph must prove a nonzero divisor,
            // zero high word and a dead remainder on every continuation.
            let high = trace
                .steps
                .iter()
                .rev()
                .find(|s| s.destination == Some(Slot(2)))?;
            matches!(high.raw, Constant32(0) | Xor32(Slot(2), Slot(2)))
                .then_some((Some(Slot(0)), Quotient32(Slot(0), Slot(2), slot(dst))))
        }
        Imul_r64_rm64
            if dst.is_gpr64() && src.is_gpr64() && words[dst.number()] && words[src.number()] =>
        {
            // Low 64 bits of signed and unsigned products agree.
            Some((Some(slot(dst)), Product64(slot(dst), slot(src))))
        }
        Shr_rm64_imm8 if dst.is_gpr64() && ins.immediate8() & 63 == 32 => {
            let producer = trace
                .steps
                .iter()
                .rev()
                .find(|s| s.destination == Some(slot(dst)))?;
            matches!(producer.raw, Product64(..)).then_some((Some(slot(dst)), Upper32(slot(dst))))
        }
        Cmovbe_r32_rm32 | Cmova_r32_rm32 | Cmovb_r32_rm32 | Cmovae_r32_rm32 | Jb_rel8_64
        | Jb_rel32_64 | Jae_rel8_64 | Jae_rel32_64 | Jbe_rel8_64 | Jbe_rel32_64 | Ja_rel8_64
        | Ja_rel32_64 => {
            // Materialize just the predicate that consumes the comparison.
            // A second incompatible consumer has no live flags after Select32.
            let branch = ins.is_jcc_short_or_near();
            if !branch && !(dst.is_gpr32() && src.is_gpr32()) {
                return None;
            }
            let Value::Definition(index) = predicate? else {
                return None;
            };
            let cmp = trace.steps.get_mut(index)?;
            let (Equal32(x, y), Equal32(a, b)) = (cmp.raw, cmp.ssa) else {
                return None;
            };
            let inclusive = matches!(
                ins.code(),
                Cmovbe_r32_rm32
                    | Cmova_r32_rm32
                    | Jbe_rel8_64
                    | Jbe_rel32_64
                    | Ja_rel8_64
                    | Ja_rel32_64
            );
            let positive = matches!(
                ins.code(),
                Cmovbe_r32_rm32
                    | Cmovb_r32_rm32
                    | Jbe_rel8_64
                    | Jbe_rel32_64
                    | Jb_rel8_64
                    | Jb_rel32_64
            );
            (cmp.raw, cmp.ssa) = if inclusive {
                (UnsignedLe32(x, y), UnsignedLe32(a, b))
            } else {
                (UnsignedLt32(x, y), UnsignedLt32(a, b))
            };
            if branch {
                Some((
                    None,
                    Branch {
                        zero: ir::ZF,
                        on_equal: positive,
                        taken: ins.near_branch_target(),
                        other: ins.next_ip(),
                    },
                ))
            } else {
                let (yes, no) = if positive { (src, dst) } else { (dst, src) };
                Some((Some(slot(dst)), Select32(ir::ZF, slot(yes), slot(no))))
            }
        }
        _ => None,
    }
}

impl Image<'_> {
    pub(super) fn table_at(&self, va: u64) -> Option<(Span, [u8; 4])> {
        if !self.static_tables {
            return None;
        }
        let end = va.checked_add(4)?;
        let mut touched = self.segments.iter().filter(|s| {
            let start = s.mapping.va_start().0;
            start < end && start.saturating_add(s.mapping.memory_size()) > va
        });
        let s = touched.next()?;
        if !s.read_only || s.executable || touched.next().is_some() {
            return None;
        }
        self.word_at(va)
    }

    pub(super) fn table_read(
        &self,
        ins: &Instruction,
        trace: &Trace,
    ) -> Option<(Option<Slot>, Op<Slot>)> {
        if ins.code() != Code::Movzx_r32_rm8
            || !ins.memory_base().is_gpr64()
            || !ins.memory_index().is_gpr64()
            || ins.memory_index_scale() != 1
            || ins.memory_displacement64() != 0
            || ins.has_segment_prefix()
            || ins.has_lock_prefix()
            || ins.has_rep_prefix()
            || ins.has_repne_prefix()
        {
            return None;
        }
        let a = Slot(ins.memory_base().number() as u8);
        let b = Slot(ins.memory_index().number() as u8);
        let last = |r| {
            trace
                .steps
                .iter()
                .rev()
                .find(|s| s.destination == Some(r))
                .map(|s| s.raw)
        };
        // Scale one allows either register order.
        for (base, index) in [(a, b), (b, a)] {
            if let (Some(Op::Address64(va)), Some(Op::AndImmediate(_, 0..=3))) =
                (last(base), last(index))
            {
                let (span, bytes) = self.table_at(va)?;
                return Some((
                    Some(Slot(ins.op0_register().number() as u8)),
                    Op::TableByte {
                        base,
                        index,
                        span,
                        bytes,
                    },
                ));
            }
        }
        None
    }
}
