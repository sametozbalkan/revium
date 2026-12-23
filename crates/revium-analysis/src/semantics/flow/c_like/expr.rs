use super::*;

// Unsigned word operands make wraparound and logical right shift explicit.
pub(super) fn render(
    op: Op<Use>,
    word: impl Fn(Use) -> String,
    raw: impl Fn(Use) -> String,
) -> String {
    use Op::*;
    match op {
        Constant32(n) => format!("{n}u"),
        TableWord {
            base, index, add, ..
        } => {
            let value = format!("read_le32({} + ({} * 4u))", raw(base), word(index));
            if let Some(x) = add {
                format!("({} + {value})", word(x))
            } else {
                value
            }
        }
        Constant64(n) => format!("{n}ull"),
        Move64(x) => raw(x),
        Add64(x, y) => format!("({} + {})", raw(x), raw(y)),
        Sub64(x, y) => format!("({} - {})", raw(x), raw(y)),
        AddImm64(x, n) => format!("({} + {n}ull)", raw(x)),
        SubImm64(x, n) => format!("({} - {n}ull)", raw(x)),
        Equal64(x, y) => format!("({} == {})", raw(x), raw(y)),
        SignedLt64(x, y) => format!("((int64_t){} < (int64_t){})", raw(x), raw(y)),
        SignedLe64(x, y) => format!("((int64_t){} <= (int64_t){})", raw(x), raw(y)),
        UnsignedLt64(x, y) => format!("({} < {})", raw(x), raw(y)),
        UnsignedLe64(x, y) => format!("({} <= {})", raw(x), raw(y)),
        Test64(x, y) if x == y => format!("({} == 0ull)", raw(x)),
        Test64(x, y) => format!("(({} & {}) == 0ull)", raw(x), raw(y)),
        Select64(c, x, y) => format!("select64({}, {}, {})", raw(c), raw(x), raw(y)),
        Field64 { base, offset } => format!("read_le64({} + {offset:#x}u)", raw(base)),
        WriteField64 {
            base,
            offset,
            source,
        } => format!("store_le64({} + {offset:#x}u, {})", raw(base), raw(source)),
        CopyWide(x) => raw(x),
        InsertLow(x, y, w) => format!(
            "(({} & {:#x}u) | ({} & {:#x}u))",
            word(x),
            !w.mask(),
            word(y),
            w.mask()
        ),
        SignExtend(x, w) => format!("sign_extend_i{}({} & {:#x}u)", w.bits(), word(x), w.mask()),
        SignedField {
            base,
            offset,
            width,
        } => format!(
            "sign_extend_i{}(read_le{}({} + {offset:#x}u))",
            width.bits(),
            width.bits(),
            raw(base)
        ),
        TableByte { base, index, .. } => format!("read_byte({} + {})", raw(base), word(index)),
        Quotient32(lo, _, d) => format!("div32({}, {})", word(lo), word(d)),
        RotateImmediate(x, n) => format!("rotate_left32({}, {n}u)", word(x)),
        ZeroExtend(x, w) => format!("({} & {:#x}u)", word(x), w.mask()),
        NarrowField {
            base,
            offset,
            width,
        } => format!("read_le{}({} + {offset:#x}u)", width.bits(), raw(base)),
        RotateLeft32(x, n) => format!("rotate_left32({}, {})", word(x), word(n)),
        RotateRight32(x, n) => format!("rotate_right32({}, {})", word(x), word(n)),
        Product64(x, y) => format!("mul_wide32({}, {})", word(x), word(y)),
        Upper32(x) => format!("upper32({})", raw(x)),
        SignedLt32(x, y) => format!("((int32_t){} < (int32_t){})", word(x), word(y)),
        SignedLe32(x, y) => format!("((int32_t){} <= (int32_t){})", word(x), word(y)),
        UnsignedLtImmediate(x, y) => format!("({} < {y}u)", word(x)),
        SelectBelow32(a, b, x, y) => format!(
            "select32(({} < {}), {}, {})",
            word(a),
            word(b),
            word(x),
            word(y)
        ),
        UnsignedLe32(x, y) => format!("({} <= {})", word(x), word(y)),
        UnsignedLt32(x, y) => format!("({} < {})", word(x), word(y)),
        Select32(c, x, y) => format!("select32({}, {}, {})", raw(c), word(x), word(y)),
        ByteLogic32(x, m, n) if m == !n => format!("({} | {n:#x}u)", word(x)),
        ByteLogic32(x, m, n) => format!("(({} & {m:#x}u) ^ {n:#x}u)", word(x)),
        Copy32(x) => word(x),
        Add32(x, y) => format!("({} + {})", word(x), word(y)),
        Sub32(x, y) => format!("({} - {})", word(x), word(y)),
        Multiply32(x, y) => format!("({} * {})", word(x), word(y)),
        And32(x, y) => format!("({} & {})", word(x), word(y)),
        Or32(x, y) => format!("({} | {})", word(x), word(y)),
        Xor32(x, y) => format!("({} ^ {})", word(x), word(y)),
        AddImmediate(x, y) => format!("({} + {y}u)", word(x)),
        SubImmediate(x, y) => format!("({} - {y}u)", word(x)),
        Multiply(x, y) => format!("({} * {y}u)", word(x)),
        AndImmediate(x, y) => format!("({} & {y:#x}u)", word(x)),
        OrImmediate(x, y) => format!("({} | {y:#x}u)", word(x)),
        XorImmediate(x, y) => format!("({} ^ {y:#x}u)", word(x)),
        ShiftLeft(x, y) => format!("({} << {y}u)", word(x)),
        ShiftRight(x, y) => format!("({} >> {y}u)", word(x)),
        ShiftArith32(x, y) => format!("sar32({}, {y}u)", word(x)),
        ShiftLeft64(x, y) => format!("({} << {y}ull)", raw(x)),
        ShiftRight64(x, y) => format!("({} >> {y}ull)", raw(x)),
        ShiftArith64(x, y) => format!("sar64({}, {y}ull)", raw(x)),
        And64(x, y) => format!("({} & {})", raw(x), raw(y)),
        Or64(x, y) => format!("({} | {})", raw(x), raw(y)),
        Xor64(x, y) => format!("({} ^ {})", raw(x), raw(y)),
        AndImm64(x, k) => format!("({} & {k:#x}ull)", raw(x)),
        OrImm64(x, k) => format!("({} | {k:#x}ull)", raw(x)),
        XorImm64(x, k) => format!("({} ^ {k:#x}ull)", raw(x)),
        Not64(x) => format!("(~{})", raw(x)),
        Neg64(x) => format!("(0ull - {})", raw(x)),
        SignExtend32To64(x) => format!("sign_extend_i64({})", word(x)),
        ScaledAdd64(x, y, k, d) => {
            let rhs = if k == 1 {
                raw(y)
            } else {
                format!("{} * {k}ull", raw(y))
            };
            let offset = if d == 0 {
                String::new()
            } else {
                format!(" + {d}ull")
            };
            format!("({} + {rhs}{offset})", raw(x))
        }
        TestImm32(x, k) => format!("(({} & {k:#x}u) == 0u)", word(x)),
        EqualImm64(x, k) => format!("({} == {k}ull)", raw(x)),
        SignedLtImm64(x, k) => format!("((int64_t){} < (int64_t){k}ull)", raw(x)),
        SignedLeImm64(x, k) => format!("((int64_t){} <= (int64_t){k}ull)", raw(x)),
        UnsignedLtImm64(x, k) => format!("({} < {k}ull)", raw(x)),
        UnsignedLeImm64(x, k) => format!("({} <= {k}ull)", raw(x)),
        SignedLtImmediate(x, k) => format!("((int32_t){} < (int32_t){k}u)", word(x)),
        SignedLeImmediate(x, k) => format!("((int32_t){} <= (int32_t){k}u)", word(x)),
        UnsignedLeImmediate(x, k) => format!("({} <= {k}u)", word(x)),
        FieldEqualImm32 { base, offset, imm } => {
            format!("(read_le32({} + {offset:#x}u) == {imm}u)", raw(base))
        }
        FieldEqualImm64 { base, offset, imm } => {
            format!("(read_le64({} + {offset:#x}u) == {imm}ull)", raw(base))
        }
        CallResult {
            target,
            args,
            arg_count,
            wide_args,
            ..
        } => {
            let rendered = (0..usize::from(arg_count).min(4))
                .filter_map(|i| {
                    args[i].map(|v| {
                        if (wide_args & (1u8 << i)) != 0 {
                            raw(v)
                        } else {
                            word(v)
                        }
                    })
                })
                .collect::<Vec<_>>()
                .join(", ");
            format!("sub_{target:x}({rendered})")
        }
        Neg32(x) => format!("(0u - {})", word(x)),
        Not32(x) => format!("(~{})", word(x)),
        ScaledAdd(x, y, k, 0) if x == y => format!("({} * {}u)", word(x), k + 1),
        ScaledAdd(x, y, k, d) => {
            let rhs = if k == 1 {
                word(y)
            } else {
                format!("{} * {k}u", word(y))
            };
            let offset = if d == 0 {
                String::new()
            } else {
                format!(" + {d}u")
            };
            format!("({} + {rhs}{offset})", word(x))
        }
        EqualImmediate(x, y) => format!("({} == {y}u)", word(x)),
        Equal32(x, y) => format!("({} == {})", word(x), word(y)),
        Test32(x, y) if x == y => format!("({} == 0u)", word(x)),
        Test32(x, y) => format!("(({} & {}) == 0u)", word(x), word(y)),
        MaskedZero(x, m) => format!("(({} & {m:#x}u) == 0u)", word(x)),
        Borrow32(_, x, y) => format!("({} < {})", word(x), word(y)),
        ScaledRemainder32(q, x, y, k) => {
            format!("(({} - ({} * {})) * {k}u)", word(x), word(q), word(y))
        }
        IsZero(x) => format!("({} == 0u)", word(x)),
        Address64(va) => format!("(uintptr_t){va:#x}ull"),
        ReadLe32 { span, .. } => format!("read_le32({:#x}ull)", span.va),
        Field32 { base, offset } => format!("read_le32({} + {offset:#x}u)", raw(base)),
        WriteField32 {
            base,
            offset,
            source,
        } => format!("store_le32({} + {offset:#x}u, {})", raw(base), word(source)),
        Store32 { offset, source } => format!("store_le32(rsp{offset:+}, {})", word(source)),
        Reload {
            source,
            base,
            offset,
            width,
        } => format!(
            "{}({}, {})",
            width.operation(),
            raw(source),
            i64::from(offset) - i64::from(base)
        ),
        _ => unreachable!("only verified assignments have expressions"),
    }
}

/// Render the clean negated comparison directly (avoiding `!(...)`) for ordering
/// comparisons, and optionally equality/zero tests in SESE structured regions.
pub(super) fn render_negated(
    op: Op<Use>,
    allow_equality: bool,
    word: impl Fn(Use) -> String,
    raw: impl Fn(Use) -> String,
) -> Option<String> {
    use Op::*;
    Some(match op {
        SignedLt32(x, y) => format!("((int32_t){} >= (int32_t){})", word(x), word(y)),
        SignedLe32(x, y) => format!("((int32_t){} > (int32_t){})", word(x), word(y)),
        UnsignedLt32(x, y) => format!("({} >= {})", word(x), word(y)),
        UnsignedLe32(x, y) => format!("({} > {})", word(x), word(y)),
        UnsignedLtImmediate(x, k) => format!("({} >= {k}u)", word(x)),
        UnsignedLeImmediate(x, k) => format!("({} > {k}u)", word(x)),
        SignedLtImmediate(x, k) => format!("((int32_t){} >= (int32_t){k}u)", word(x)),
        SignedLeImmediate(x, k) => format!("((int32_t){} > (int32_t){k}u)", word(x)),
        SignedLt64(x, y) => format!("((int64_t){} >= (int64_t){})", raw(x), raw(y)),
        SignedLe64(x, y) => format!("((int64_t){} > (int64_t){})", raw(x), raw(y)),
        UnsignedLt64(x, y) => format!("({} >= {})", raw(x), raw(y)),
        UnsignedLe64(x, y) => format!("({} > {})", raw(x), raw(y)),
        SignedLtImm64(x, k) => format!("((int64_t){} >= (int64_t){k}ull)", raw(x)),
        SignedLeImm64(x, k) => format!("((int64_t){} > (int64_t){k}ull)", raw(x)),
        UnsignedLtImm64(x, k) => format!("({} >= {k}ull)", raw(x)),
        UnsignedLeImm64(x, k) => format!("({} > {k}ull)", raw(x)),
        Borrow32(_, x, y) => format!("({} >= {})", word(x), word(y)),
        Equal32(x, y) if allow_equality => format!("({} != {})", word(x), word(y)),
        EqualImmediate(x, k) if allow_equality => format!("({} != {k}u)", word(x)),
        Equal64(x, y) if allow_equality => format!("({} != {})", raw(x), raw(y)),
        EqualImm64(x, k) if allow_equality => format!("({} != {k}ull)", raw(x)),
        Test32(x, y) if allow_equality && x == y => format!("({} != 0u)", word(x)),
        Test32(x, y) if allow_equality => format!("(({} & {}) != 0u)", word(x), word(y)),
        Test64(x, y) if allow_equality && x == y => format!("({} != 0ull)", raw(x)),
        Test64(x, y) if allow_equality => format!("(({} & {}) != 0ull)", raw(x), raw(y)),
        TestImm32(x, k) if allow_equality => format!("(({} & {k:#x}u) != 0u)", word(x)),
        MaskedZero(x, m) if allow_equality => format!("(({} & {m:#x}u) != 0u)", word(x)),
        IsZero(x) if allow_equality => format!("({} != 0u)", word(x)),
        FieldEqualImm32 { base, offset, imm } if allow_equality => {
            format!("(read_le32({} + {offset:#x}u) != {imm}u)", raw(base))
        }
        FieldEqualImm64 { base, offset, imm } if allow_equality => {
            format!("(read_le64({} + {offset:#x}u) != {imm}ull)", raw(base))
        }
        _ => return None,
    })
}
