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
