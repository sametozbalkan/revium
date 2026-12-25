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
        Jb_rel8_64 | Jb_rel32_64 | Jae_rel8_64 | Jae_rel32_64
            if matches!(trace.steps.last().map(|s| s.raw), Some(Sub32(..))) =>
        {
            Some((
                None,
                BorrowBranch {
                    word: trace.steps.last()?.destination?,
                    on_borrow: matches!(ins.code(), Jb_rel8_64 | Jb_rel32_64),
                    taken: ins.near_branch_target(),
                    other: ins.next_ip(),
                },
            ))
        }
        Lea_r32_m
            if dst == Register::EDX
                && ins.memory_base() == Register::RDX
                && ins.memory_index() == Register::RDX
                && ins.memory_displacement64() == 0
                && matches!(trace.steps.last().map(|s| s.raw), Some(Quotient32(..))) =>
        {
            Some((
                Some(Slot(2)),
                ScaleRemainder(Slot(0), 1 + ins.memory_index_scale()),
            ))
        }
        Div_rm32
            if dst.is_gpr32() && !matches!(dst, Register::EDX | Register::EAX | Register::ESP) =>
        {
            // A candidate only. The joined graph must prove a nonzero divisor,
            // zero high word and no untracked reads of the remainder.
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
        Mov_r64_rm64 | Mov_rm64_r64 if dst.is_gpr64() && src.is_gpr64() && dst != Register::RSP => {
            let producer = trace
                .steps
                .iter()
                .rev()
                .find(|s| s.destination == Some(slot(src)))?;
            matches!(producer.raw, Product64(..)).then_some((Some(slot(dst)), CopyWide(slot(src))))
        }
        Shr_rm64_imm8 if dst.is_gpr64() && ins.immediate8() & 63 == 32 => {
            let producer = trace
                .steps
                .iter()
                .rev()
                .find(|s| s.destination == Some(slot(dst)))?;
            matches!(producer.raw, Product64(..) | CopyWide(..))
                .then_some((Some(slot(dst)), Upper32(slot(dst))))
        }
        // A second unsigned selection may use the stricter ordering of
        // the same inputs. Prove both inputs still have their original values.
        Cmovb_r32_rm32
            if dst.is_gpr32()
                && src.is_gpr32()
                && trace.steps.last().is_some_and(|p| {
                    matches!(p.ssa, Select32(Value::Definition(i), _, _)
                        if matches!(trace.steps.get(i).map(|s| s.raw), Some(UnsignedLe32(..))))
                }) =>
        {
            let previous = trace.steps.last()?;
            let Select32(Value::Definition(i), _, _) = previous.ssa else {
                return None;
            };
            let UnsignedLe32(a, b) = trace.steps.get(i)?.raw else {
                return None;
            };
            if previous.destination == Some(slot(dst))
                || trace.steps[i + 1..]
                    .iter()
                    .any(|s| s.destination == Some(a) || s.destination == Some(b))
            {
                return None;
            }
            Some((Some(slot(dst)), SelectBelow32(a, b, slot(src), slot(dst))))
        }
        Cmovl_r32_rm32 | Cmovle_r32_rm32 | Cmovg_r32_rm32 | Cmovge_r32_rm32 | Jl_rel8_64
        | Jl_rel32_64 | Jge_rel8_64 | Jge_rel32_64 | Jle_rel8_64 | Jle_rel32_64 | Jg_rel8_64
        | Jg_rel32_64 | Cmovbe_r32_rm32 | Cmova_r32_rm32 | Cmovb_r32_rm32 | Cmovae_r32_rm32
        | Jb_rel8_64 | Jb_rel32_64 | Jae_rel8_64 | Jae_rel32_64 | Jbe_rel8_64 | Jbe_rel32_64
        | Ja_rel8_64 | Ja_rel32_64 => {
            // Materialize just the predicate that consumes the comparison.
            // All unrecognized flag uses remain opaque.
            let branch = ins.is_jcc_short_or_near();
            if !branch && !(dst.is_gpr32() && src.is_gpr32()) {
                return None;
            }
            let Value::Definition(index) = predicate? else {
                return None;
            };
            // M7: Do NOT rewrite a comparison in place if an earlier instruction
            // already consumed its ZF flag (e.g. `cmp edi, esi; cmove; cmovg`).
            if trace.steps.get(index + 1..).is_some_and(|rest| {
                rest.iter().any(|s| {
                    let mut reads_zf = false;
                    s.raw.map(|r| reads_zf |= r == ir::ZF);
                    reads_zf
                })
            }) {
                return None;
            }
            let cmp = trace.steps.get_mut(index)?;
            let signed = matches!(
                ins.code(),
                Cmovl_r32_rm32
                    | Cmovle_r32_rm32
                    | Cmovg_r32_rm32
                    | Cmovge_r32_rm32
                    | Jl_rel8_64
                    | Jl_rel32_64
                    | Jge_rel8_64
                    | Jge_rel32_64
                    | Jle_rel8_64
                    | Jle_rel32_64
                    | Jg_rel8_64
                    | Jg_rel32_64
            );
            let inclusive = matches!(
                ins.code(),
                Cmovbe_r32_rm32
                    | Cmova_r32_rm32
                    | Jbe_rel8_64
                    | Jbe_rel32_64
                    | Ja_rel8_64
                    | Ja_rel32_64
                    | Cmovle_r32_rm32
                    | Cmovg_r32_rm32
                    | Jle_rel8_64
                    | Jle_rel32_64
                    | Jg_rel8_64
                    | Jg_rel32_64
            );
            let positive = matches!(
                ins.code(),
                Cmovbe_r32_rm32
                    | Cmovb_r32_rm32
                    | Jbe_rel8_64
                    | Jbe_rel32_64
                    | Jb_rel8_64
                    | Jb_rel32_64
                    | Cmovl_r32_rm32
                    | Cmovle_r32_rm32
                    | Jl_rel8_64
                    | Jl_rel32_64
                    | Jle_rel8_64
                    | Jle_rel32_64
            );
            (cmp.raw, cmp.ssa) = match (cmp.raw, cmp.ssa) {
                (Equal32(x, y), Equal32(a, b)) => match (signed, inclusive) {
                    (true, true) => (SignedLe32(x, y), SignedLe32(a, b)),
                    (true, false) => (SignedLt32(x, y), SignedLt32(a, b)),
                    (false, true) => (UnsignedLe32(x, y), UnsignedLe32(a, b)),
                    (false, false) => (UnsignedLt32(x, y), UnsignedLt32(a, b)),
                },
                (EqualImmediate(x, y), EqualImmediate(a, b)) => match (signed, inclusive) {
                    (true, true) => (SignedLeImmediate(x, y), SignedLeImmediate(a, b)),
                    (true, false) => (SignedLtImmediate(x, y), SignedLtImmediate(a, b)),
                    (false, true) => (UnsignedLeImmediate(x, y), UnsignedLeImmediate(a, b)),
                    (false, false) => (UnsignedLtImmediate(x, y), UnsignedLtImmediate(a, b)),
                },
                _ => return None,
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
    fn table_mapping(&self, va: u64, len: u64) -> Option<&revium_core::Mapping> {
        if !self.static_tables {
            return None;
        }
        let end = va.checked_add(len)?;
        let mut touched = self.segments.iter().filter(|s| {
            let start = s.mapping.va_start().0;
            start < end && start.saturating_add(s.mapping.memory_size()) > va
        });
        let s = touched.next()?;
        if !s.read_only || s.executable || touched.next().is_some() {
            return None;
        }
        Some(&s.mapping)
    }

    pub(super) fn table_at(&self, va: u64) -> Option<(Span, [u8; 4])> {
        self.table_mapping(va, 4)?;
        self.word_at(va)
    }

    fn rodata_span(&self, va: u64, len: u8) -> Option<Span> {
        let mapping = self.table_mapping(va, u64::from(len))?;
        let Backing::File(file) = mapping.backing(Va(va))? else {
            return None;
        };
        let end = file.0.checked_add(u64::from(len))?;
        if end > mapping.file_start().0 + mapping.file_size()
            || self.segments.iter().map(|s| &s.mapping).any(|other| {
                let start = other.file_start().0;
                !std::ptr::eq(other, mapping)
                    && other.file_size() != 0
                    && start < end
                    && start + other.file_size() > file.0
            })
        {
            return None;
        }
        Some(Span {
            va,
            file: file.0,
            len,
        })
    }

    pub(super) fn table16_at(&self, va: u64) -> Option<(Span, [u8; 16])> {
        let span = self.rodata_span(va, 16)?;
        let raw = self.bytes.get_slice(span.file, span.len as usize)?;
        let bytes: [u8; 16] = raw.try_into().ok()?;
        Some((span, bytes))
    }

    pub(super) fn word_table4_at(&self, va: u64) -> Option<(Span, [u32; 4])> {
        let span = self.rodata_span(va, 16)?;
        let mut words = [0; 4];
        for (word, bytes) in words.iter_mut().zip(
            self.bytes
                .get_slice(span.file, span.len as usize)?
                .as_chunks::<4>()
                .0,
        ) {
            *word = u32::from_le_bytes(*bytes);
        }
        Some((span, words))
    }

    pub(super) fn word_table_at(&self, va: u64) -> Option<(Span, [u32; 16])> {
        let span = self.rodata_span(va, 64)?;
        let mut words = [0; 16];
        for (word, bytes) in words.iter_mut().zip(
            self.bytes
                .get_slice(span.file, span.len as usize)?
                .as_chunks::<4>()
                .0,
        ) {
            *word = u32::from_le_bytes(*bytes);
        }
        Some((span, words))
    }

    pub(super) fn table_read(
        &self,
        ins: &Instruction,
        trace: &Trace,
    ) -> Option<(Option<Slot>, Op<Slot>)> {
        let destination = ins.op0_register();
        if !destination.is_gpr32()
            || ins.op1_kind() != iced_x86::OpKind::Memory
            || !ins.memory_base().is_gpr64()
            || !ins.memory_index().is_gpr64()
            || ins.memory_displacement64() != 0
            || ins.has_segment_prefix()
            || ins.has_lock_prefix()
            || ins.has_rep_prefix()
            || ins.has_repne_prefix()
        {
            return None;
        }
        let destination = Slot(destination.number() as u8);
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
        if matches!(ins.code(), Code::Mov_r32_rm32 | Code::Add_r32_rm32)
            && ins.memory_index_scale() == 4
        {
            let add = (ins.code() == Code::Add_r32_rm32).then_some(destination);
            let prior_is_table_word =
                add.is_some() && matches!(last(destination), Some(Op::TableWord { .. }));
            let prior_is_table_word4 =
                add.is_some() && matches!(last(destination), Some(Op::TableWord4 { .. }));
            if let (
                Some(Op::Address64(va)),
                Some(Op::AndImmediate(_, 0..=3) | Op::AndImm64(_, 0..=3)),
            ) = (last(a), last(b))
                && !prior_is_table_word
            {
                if add.is_some() && !prior_is_table_word4 {
                    return None;
                }
                let (span, words) = self.word_table4_at(va)?;
                return Some((
                    Some(destination),
                    Op::TableWord4 {
                        base: a,
                        index: b,
                        span,
                        words,
                        add,
                    },
                ));
            }
            let (Some(Op::Address64(va)), Some(Op::AndImmediate(_, 0..=15))) = (last(a), last(b))
            else {
                return None;
            };
            if add.is_some() && !prior_is_table_word {
                return None;
            }
            let (span, words) = self.word_table_at(va)?;
            return Some((
                Some(destination),
                Op::TableWord {
                    base: a,
                    index: b,
                    span,
                    words,
                    add,
                },
            ));
        }
        if ins.code() != Code::Movzx_r32_rm8 || ins.memory_index_scale() != 1 {
            return None;
        }
        // Scale one allows either register order.
        for (base, index) in [(a, b), (b, a)] {
            if let (Some(Op::Address64(va)), Some(Op::AndImmediate(_, 0..=3))) =
                (last(base), last(index))
            {
                let (span, bytes) = self.table_at(va)?;
                return Some((
                    Some(destination),
                    Op::TableByte {
                        base,
                        index,
                        span,
                        bytes,
                    },
                ));
            }
            if let (Some(Op::Address64(va)), Some(Op::AndImmediate(_, 15) | Op::AndImm64(_, 15))) =
                (last(base), last(index))
            {
                let (span, bytes) = self.table16_at(va)?;
                return Some((
                    Some(destination),
                    Op::TableByte16 {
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
