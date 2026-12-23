use super::{Op, Slot, Step, Value};

pub(super) fn slot(r: Slot) -> &'static str {
    if r == super::ir::ZF {
        return "condition";
    }
    const NAMES: [&str; 16] = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];
    NAMES.get(r.0 as usize).copied().unwrap_or("?")
}

pub(super) fn expression<T: Copy>(op: Op<T>, read: impl Fn(T) -> String) -> String {
    expression_with(op, &read, |v| format!("low32({})", read(v)))
}
pub(super) fn expression_with<T: Copy>(
    op: Op<T>,
    read: impl Fn(T) -> String,
    word: impl Fn(T) -> String,
) -> String {
    use Op::*;
    match op {
        Frame { action, after, .. } => action.label(after),
        EntryMarker => "entry_marker()".into(),
        Padding => "nop()".into(),
        TableWord {
            base, index, add, ..
        } => {
            let value = format!("read_le32({} + ({} * 4))", read(base), word(index));
            if let Some(x) = add {
                format!("({} + {value})", word(x))
            } else {
                value
            }
        }
        Constant64(n) => format!("{n}ull"),
        Move64(x) => read(x),
        Add64(x, y) => format!("({} + {})", read(x), read(y)),
        Sub64(x, y) => format!("({} - {})", read(x), read(y)),
        AddImm64(x, n) => format!("({} + {n}ull)", read(x)),
        SubImm64(x, n) => format!("({} - {n}ull)", read(x)),
        Equal64(x, y) => format!("({} == {})", read(x), read(y)),
        SignedLt64(x, y) => format!("((int64_t){} < (int64_t){})", read(x), read(y)),
        SignedLe64(x, y) => format!("((int64_t){} <= (int64_t){})", read(x), read(y)),
        UnsignedLt64(x, y) => format!("({} < {})", read(x), read(y)),
        UnsignedLe64(x, y) => format!("({} <= {})", read(x), read(y)),
        Test64(x, y) => format!("(({} & {}) == 0ull)", read(x), read(y)),
        Select64(c, x, y) => format!("select64({}, {}, {})", read(c), read(x), read(y)),
        Field64 { base, offset } => format!("read_le64({} + {offset:#x}u)", read(base)),
        WriteField64 {
            base,
            offset,
            source,
        } => format!(
            "store_le64({} + {offset:#x}u, {})",
            read(base),
            read(source)
        ),
        CopyWide(x) => read(x),
        InsertLow(x, y, w) => format!(
            "(({} & {:#x}) | ({} & {:#x}))",
            word(x),
            !w.mask(),
            word(y),
            w.mask()
        ),
        SignExtend(x, w) => format!("sign_extend_i{}({} & {:#x})", w.bits(), word(x), w.mask()),
        SignedField {
            base,
            offset,
            width,
        } => format!(
            "sign_extend_i{}(read_le{}({} + {offset:#x}))",
            width.bits(),
            width.bits(),
            read(base)
        ),
        TableByte {
            base, index, span, ..
        } => format!(
            "read_byte({} + {})  [table at {:#x}]",
            read(base),
            word(index),
            span.va
        ),
        Quotient32(lo, hi, d) => format!(
            "div32_if_proven({}:{}, {})  /  edx holds remainder",
            word(hi),
            word(lo),
            word(d)
        ),
        RotateImmediate(x, n) => format!("rotate_left32({}, {n})", word(x)),
        ZeroExtend(x, w) => format!("({} & {:#x})", word(x), w.mask()),
        NarrowField {
            base,
            offset,
            width,
        } => format!("read_le{}({} + {offset:#x})", width.bits(), read(base)),
        RotateLeft32(x, n) => format!("rotate_left32({}, {})", word(x), word(n)),
        RotateRight32(x, n) => format!("rotate_right32({}, {})", word(x), word(n)),
        Product64(x, y) => format!("mul_wide32({}, {})", word(x), word(y)),
        Upper32(x) => format!("upper32({})", read(x)),
        SignedLt32(x, y) => format!("(i32({}) < i32({}))", word(x), word(y)),
        SignedLe32(x, y) => format!("(i32({}) <= i32({}))", word(x), word(y)),
        UnsignedLtImmediate(x, y) => format!("({} < {y}u32)", word(x)),
        SelectBelow32(a, b, x, y) => format!(
            "select32({} < {}, {}, {})",
            word(a),
            word(b),
            word(x),
            word(y)
        ),
        UnsignedLe32(x, y) => format!("({} <= {})", word(x), word(y)),
        UnsignedLt32(x, y) => format!("({} < {})", word(x), word(y)),
        Select32(c, x, y) => format!("select32({}, {}, {})", read(c), word(x), word(y)),
        ByteLogic32(x, m, n) => format!("({} & {m:#x}) ^ {n:#x}", word(x)),
        Copy32(a) => word(a),
        Constant32(n) => format!("{n}u32"),
        Test32(a, b) => format!("({} & {}) == 0", word(a), word(b)),
        BorrowBranch {
            word,
            on_borrow,
            taken,
            other,
        } => format!(
            "if {}borrow_from_sub({}) goto {taken:#x} else {other:#x}",
            if on_borrow { "" } else { "!" },
            read(word)
        ),
        ScaleRemainder(q, k) => format!("scaled_div_remainder({}, {k})", read(q)),
        Borrow32(_, x, y) => format!("({} < {})", word(x), word(y)),
        ScaledRemainder32(q, x, y, k) => format!(
            "wrap_mul32(wrap_sub32({}, wrap_mul32({}, {})), {k}u32)",
            word(x),
            word(q),
            word(y)
        ),
        IsZero(a) => format!("{} == 0", word(a)),
        StackInput { offset, width } => {
            format!("{}(incoming_stack[rsp{offset:+}])", width.operation())
        }
        ResultBranch {
            word: v,
            on_equal,
            taken,
            other,
        } => format!(
            "if {} {} 0 goto {taken:#x} else goto {other:#x}",
            word(v),
            if on_equal { "==" } else { "!=" }
        ),
        SubImmediate(a, b) => format!("wrap_sub32({}, {b}u32)", word(a)),
        Multiply(a, b) => format!("wrap_mul32({}, {b}u32)", word(a)),
        ShiftLeft(a, b) => format!("{} << {b}", word(a)),
        ShiftRight(a, b) => format!("{} >> {b}", word(a)),
        ShiftArith32(a, b) => format!("sar32({}, {b})", word(a)),
        ShiftLeft64(a, b) => format!("({} << {b}ull)", read(a)),
        ShiftRight64(a, b) => format!("({} >> {b}ull)", read(a)),
        ShiftArith64(a, b) => format!("sar64({}, {b})", read(a)),
        And64(x, y) => format!("({} & {})", read(x), read(y)),
        Or64(x, y) => format!("({} | {})", read(x), read(y)),
        Xor64(x, y) => format!("({} ^ {})", read(x), read(y)),
        AndImm64(x, k) => format!("({} & {k:#x}ull)", read(x)),
        OrImm64(x, k) => format!("({} | {k:#x}ull)", read(x)),
        XorImm64(x, k) => format!("({} ^ {k:#x}ull)", read(x)),
        Not64(x) => format!("~{}", read(x)),
        Neg64(x) => format!("wrap_neg64({})", read(x)),
        SignExtend32To64(x) => format!("sign_extend_i64({})", word(x)),
        ScaledAdd64(a, b, scale, offset) => format!(
            "wrap_add64({}, wrap_add64(wrap_mul64({}, {scale}ull), {offset}ull))",
            read(a),
            read(b)
        ),
        TestImm32(x, k) => format!("(({} & {k:#x}) == 0)", word(x)),
        EqualImm64(x, k) => format!("({} == {k}ull)", read(x)),
        SignedLtImm64(x, k) => format!("((int64_t){} < (int64_t){k}ull)", read(x)),
        SignedLeImm64(x, k) => format!("((int64_t){} <= (int64_t){k}ull)", read(x)),
        UnsignedLtImm64(x, k) => format!("({} < {k}ull)", read(x)),
        UnsignedLeImm64(x, k) => format!("({} <= {k}ull)", read(x)),
        SignedLtImmediate(x, k) => format!("(i32({}) < i32({k}u32))", word(x)),
        SignedLeImmediate(x, k) => format!("(i32({}) <= i32({k}u32))", word(x)),
        UnsignedLeImmediate(x, k) => format!("({} <= {k}u32)", word(x)),
        FieldEqualImm32 { base, offset, imm } => {
            format!("(read_le32({} + {offset:#x}) == {imm}u32)", read(base))
        }
        FieldEqualImm64 { base, offset, imm } => {
            format!("(read_le64({} + {offset:#x}) == {imm}ull)", read(base))
        }
        CallResult {
            target,
            args,
            arg_count,
            ..
        } => {
            let rendered = (0..usize::from(arg_count).min(4))
                .filter_map(|i| args[i].map(&read))
                .collect::<Vec<_>>()
                .join(", ");
            format!("call sub_{target:x}({rendered})")
        }
        AndImmediate(a, b) => format!("{} & {b:#x}", word(a)),
        Add32(a, b) => format!("wrap_add32({}, {})", word(a), word(b)),
        AddImmediate(a, b) => format!("wrap_add32({}, {b}u32)", word(a)),
        WriteField32 {
            base,
            offset,
            source,
        } => format!("store_le32({} + {offset:#x}, {})", read(base), word(source)),
        Store32 { offset, source } => format!("store_le32(rsp{offset:+}, {})", word(source)),
        Reload {
            offset,
            base,
            source,
            width,
        } => format!(
            "{}({}, byte {})",
            width.operation(),
            read(source),
            i64::from(offset) - i64::from(base)
        ),
        Sub32(a, b) => format!("wrap_sub32({}, {})", word(a), word(b)),
        Xor32(a, b) => format!("xor32({}, {})", word(a), word(b)),
        Address64(va) => format!("address64({va:#x})"),
        ReadLe32 { span, .. } => format!("read_le32({:#x})", span.va),
        MaskedZero(a, mask) => format!("({} & {mask}u32) == 0", word(a)),
        ScaledAdd(a, b, scale, offset) => format!(
            "wrap_add32({}, wrap_add32(wrap_mul32({}, {scale}u32), {offset}u32))",
            word(a),
            word(b)
        ),
        DirectCall(va) => format!("call {va:#x}  /  inspect callee effects"),
        Field32 { base, offset } => format!("read_le32({} + {offset:#x})", read(base)),
        EqualImmediate(x, k) => format!("{} == {k}u32", word(x)),
        Neg32(x) => format!("wrap_neg32({})", word(x)),
        Not32(x) => format!("~{}", word(x)),
        XorImmediate(x, k) => format!("{} ^ {k:#x}", word(x)),
        OrImmediate(x, k) => format!("{} | {k:#x}", word(x)),
        Or32(x, y) => format!("{} | {}", word(x), word(y)),
        And32(x, y) => format!("{} & {}", word(x), word(y)),
        Multiply32(x, y) => format!("wrap_mul32({}, {})", word(x), word(y)),
        Equal32(a, b) => format!("{} == {}", word(a), word(b)),
        Branch {
            zero,
            on_equal,
            taken,
            other,
        } => format!(
            "if {}{} goto {taken:#x} else goto {other:#x}",
            if on_equal { "" } else { "!" },
            read(zero)
        ),
        Jump(va) => format!("goto {va:#x}"),
        Return => "return".into(),
        Opaque(reason) => format!("unknown effect ({reason:?})  /  stop"),
    }
}

impl Step {
    pub fn pseudocode(&self) -> String {
        let rhs = expression(self.ssa, |v| match v {
            Value::Input(r) => format!("in.{}", slot(r)),
            Value::Definition(i) => format!("v{i}"),
        });
        match self.definition {
            Some(id) => format!(
                "v{id}: {} = {rhs}",
                if self.raw.wide_predicate()
                    || matches!(
                        self.raw,
                        Op::UnsignedLe32(..)
                            | Op::SignedLt32(..)
                            | Op::SignedLe32(..)
                            | Op::UnsignedLtImmediate(..)
                            | Op::UnsignedLt32(..)
                            | Op::Equal32(..)
                            | Op::EqualImmediate(..)
                            | Op::MaskedZero(..)
                            | Op::Test32(..)
                    )
                {
                    "bool"
                } else if self.raw.wide_effect()
                    || matches!(
                        self.raw,
                        Op::Address64(_) | Op::Product64(..) | Op::CopyWide(..)
                    )
                {
                    "u64"
                } else {
                    "u32"
                }
            ),
            None => rhs,
        }
    }

    pub fn effect(&self) -> String {
        if let Op::Reload { offset, width, .. } = self.raw
            && let Some(dst) = self.destination
        {
            return format!(
                "{} = zero_extend64({}(rsp{offset:+}))",
                slot(dst),
                width.operation()
            );
        }
        let rhs = expression(self.raw, |r| slot(r).into());
        match self.destination {
            Some(r) if matches!(self.raw, Op::ByteLogic32(..) | Op::InsertLow(..)) => {
                format!("low32({}) = {rhs}  /  upper bits unchanged", slot(r))
            }
            Some(_)
                if matches!(
                    self.raw,
                    Op::Store32 { .. } | Op::WriteField32 { .. } | Op::WriteField64 { .. }
                ) =>
            {
                rhs
            }
            Some(r)
                if self.raw.wide_effect()
                    || self.raw.wide_predicate()
                    || matches!(
                        self.raw,
                        Op::Address64(_)
                            | Op::CopyWide(..)
                            | Op::Product64(..)
                            | Op::UnsignedLe32(..)
                            | Op::SignedLt32(..)
                            | Op::SignedLe32(..)
                            | Op::UnsignedLtImmediate(..)
                            | Op::UnsignedLt32(..)
                            | Op::Equal32(..)
                            | Op::EqualImmediate(..)
                            | Op::MaskedZero(..)
                            | Op::Test32(..)
                    ) =>
            {
                format!("{} = {rhs}", slot(r))
            }
            Some(r) => format!(
                "{} = zero_extend64({rhs}){}",
                slot(r),
                if matches!(self.raw, Op::SubImmediate(..) | Op::AndImmediate(..)) {
                    "  /  condition = result == 0"
                } else if self.raw.flags_unknown() {
                    "  /  flags unknown"
                } else {
                    ""
                }
            ),
            None => rhs,
        }
    }
    /// A presentation override on the observed file bytes only.
    pub fn observation(&self, signed: bool) -> Option<String> {
        let Op::ReadLe32 { span, bytes } = self.raw else {
            return None;
        };
        let value = if signed {
            format!("i32 {}", i32::from_le_bytes(bytes))
        } else {
            format!("u32 {}", u32::from_le_bytes(bytes))
        };
        Some(format!("File {:#x}   {value}   unit unknown", span.file))
    }
}
