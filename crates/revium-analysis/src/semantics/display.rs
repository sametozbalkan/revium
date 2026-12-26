use super::{Op, Slot, Step, Value};

pub(super) fn slot(r: Slot) -> &'static str {
    if r == super::ir::ZF {
        return "condition";
    }
    const NAMES: [&str; 16] = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];
    if let Some(name) = NAMES.get(r.0 as usize) {
        return name;
    }
    const XMM_NAMES: [&str; 16] = [
        "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
        "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
    ];
    if let Some(idx) = r.0.checked_sub(super::stack::XMM_BASE)
        && let Some(name) = XMM_NAMES.get(idx as usize)
    {
        return name;
    }
    "?"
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
        AbiCall {
            target,
            args,
            arg_count,
            provenance,
            import_name,
            tail,
            noreturn,
            ..
        } => {
            let mut parts: Vec<String> = (0..usize::from(arg_count).min(6))
                .map(|i| args[i].map_or_else(|| "/* clobbered_arg */".to_owned(), &read))
                .collect();
            if provenance != crate::semantics::CallProvenance::VerifiedSummary && parts.is_empty() {
                parts.push("...".to_owned());
            }
            let rendered = parts.join(", ");
            let callee = import_name
                .as_ref()
                .map(|s| s.as_str().to_owned())
                .unwrap_or_else(|| format!("sub_{target:x}"));
            let kw = if tail { "tail_call" } else { "call" };
            let suffix = if noreturn { ", noreturn" } else { "" };
            format!("{kw} {callee}({rendered})  /* {provenance:?}{suffix} */")
        }
        Trap => "trap()".into(),
        ImportCallSlot { import_name, .. } => {
            format!("call {}()  /* ExternalAbiImport */", import_name.as_str())
        }
        ImportTailSlot { import_name, .. } => format!(
            "tail_call {}()  /* ExternalAbiImport */",
            import_name.as_str()
        ),
        SignedField32To64 { base, offset } => {
            format!("sign_extend_i64(read_le32({} {offset:+#x}))", read(base))
        }
        FieldLoadSignedOff {
            base,
            offset,
            bits,
            signed,
        } => {
            let fn_name = if signed {
                "sign_extend_read_le"
            } else {
                "read_le"
            };
            format!("{fn_name}{bits}({} {offset:+#x})", read(base))
        }
        FieldLoadExt64 {
            base,
            offset,
            bits,
            signed,
        } => {
            if signed {
                format!(
                    "sign_extend_i64_from_i{bits}(read_le{bits}({} {offset:+#x}))",
                    read(base)
                )
            } else {
                format!("u64(read_le{bits}({} {offset:+#x}))", read(base))
            }
        }
        FieldWriteNarrow {
            base,
            offset,
            width,
            source,
        } => {
            format!(
                "store_le{}({} {offset:+#x}, {})",
                width.bits(),
                read(base),
                word(source)
            )
        }
        FieldWriteImm {
            base,
            offset,
            bits,
            imm,
        } => {
            format!("store_le{bits}({} {offset:+#x}, {imm:#x})", read(base))
        }
        FieldRmw {
            base,
            offset,
            bits,
            op,
            rhs,
            imm,
        } => {
            let val = rhs.map(&read).unwrap_or_else(|| format!("{imm:#x}"));
            format!("rmw_{op:?}_le{bits}({} {offset:+#x}, {val})", read(base))
        }
        FieldEqualImmNarrow {
            base,
            offset,
            width,
            imm,
        } => {
            format!(
                "(read_le{}({} {offset:+#x}) == {imm:#x})",
                width.bits(),
                read(base)
            )
        }
        FieldUnsignedLtImm32 { base, offset, imm } => {
            format!("(read_le32({} {offset:+#x}) < {imm}u32)", read(base))
        }
        FieldEqualReg {
            base,
            offset,
            bits,
            reg,
            mem_lhs,
            cmp,
        } => {
            let mem = format!("read_le{bits}({} {offset:+#x})", read(base));
            let r = read(reg);
            let (lhs, rhs) = if mem_lhs { (mem, r) } else { (r, mem) };
            format!("cmp_{cmp:?}({lhs}, {rhs})")
        }
        FieldBinOpReg {
            base,
            offset,
            bits,
            op,
            dst,
        } => {
            format!(
                "binop_{op:?}_{bits}({}, read_le{bits}({} {offset:+#x}))",
                read(dst),
                read(base)
            )
        }
        IndexedLoad {
            base,
            index,
            scale,
            disp,
            bits,
            signed,
        } => {
            if signed && bits == 32 {
                format!(
                    "sign_extend_i64(read_le32({} + {} * {scale} {disp:+#x}))",
                    read(base),
                    read(index)
                )
            } else {
                let p = if signed {
                    "sign_extend_read_le"
                } else {
                    "read_le"
                };
                format!(
                    "{p}{bits}({} + {} * {scale} {disp:+#x})",
                    read(base),
                    read(index)
                )
            }
        }
        IndexedStore {
            base,
            index,
            scale,
            disp,
            bits,
            source,
            imm,
        } => {
            let val = source.map(&read).unwrap_or_else(|| format!("{imm:#x}"));
            format!(
                "store_le{bits}({} + {} * {scale} {disp:+#x}, {val})",
                read(base),
                read(index)
            )
        }
        IndexedEqualImm {
            base,
            index,
            scale,
            disp,
            bits,
            imm,
        } => {
            format!(
                "(read_le{bits}({} + {} * {scale} {disp:+#x}) == {imm:#x})",
                read(base),
                read(index)
            )
        }
        IndexedEqualReg {
            base,
            index,
            scale,
            disp,
            bits,
            reg,
            mem_lhs,
            cmp,
        } => {
            let mem = format!(
                "read_le{bits}({} + {} * {scale} {disp:+#x})",
                read(base),
                read(index)
            );
            let r = read(reg);
            let (lhs, rhs) = if mem_lhs { (mem, r) } else { (r, mem) };
            format!("cmp_{cmp:?}({lhs}, {rhs})")
        }
        StaticTableWord {
            index,
            table_va,
            scale,
            xor_dst,
        } => {
            let load = format!("read_le32({table_va:#x} + ({} * {scale}))", read(index));
            if let Some(d) = xor_dst {
                format!("({} ^ {load})", word(d))
            } else {
                load
            }
        }
        ReadRip64 { va } => format!("read_le64({va:#x})"),
        ReadRip32 { va } => format!("read_le32({va:#x})"),
        WriteRip32 { va, src } => format!("store_le32({va:#x}, {})", word(src)),
        WriteRip64 { va, src } => format!("store_le64({va:#x}, {})", read(src)),
        WriteFieldSignedOff {
            base,
            offset,
            bits,
            src,
        } => {
            let val = if bits == 64 { read(src) } else { word(src) };
            let sign = if offset < 0 { "-" } else { "+" };
            format!(
                "store_le{bits}({} {sign} {:#x}, {val})",
                read(base),
                offset.unsigned_abs()
            )
        }
        FieldEqualImmSignedOff {
            base,
            offset,
            bits,
            imm,
        } => {
            let sign = if offset < 0 { "-" } else { "+" };
            format!(
                "(read_le{bits}({} {sign} {:#x}) == {imm:#x})",
                read(base),
                offset.unsigned_abs()
            )
        }
        Store64 { offset, source } => format!("store_le64(rsp{offset:+}, {})", read(source)),
        StackRmw64 {
            offset,
            op,
            rhs,
            imm,
        } => {
            let val = rhs.map(&read).unwrap_or_else(|| format!("{imm:#x}"));
            format!("rmw_{op:?}_le64(rsp{offset:+}, {val})")
        }
        StackBinOp64 {
            dst, source, op, ..
        } => format!("binop_{op:?}_64({}, {})", read(dst), read(source)),
        PushArg { source, imm } => {
            let v = source
                .map(&read)
                .unwrap_or_else(|| format!("{:#x}", imm.unwrap_or(0)));
            format!("push_arg({v})")
        }
        SetByte {
            dst, cond, invert, ..
        } => {
            let c = if invert {
                format!("!{}", read(cond))
            } else {
                read(cond)
            };
            format!("(({} & ~0xffull) | ({c} ? 1ull : 0ull))", read(dst))
        }
        SetByteCmp64 {
            dst,
            lhs,
            rhs,
            pred,
            invert,
            ..
        } => {
            let neg = if invert { "!" } else { "" };
            format!(
                "(({} & ~0xffull) | ({neg}cmp_{pred:?}({}, {}) ? 1ull : 0ull))",
                read(dst),
                read(lhs),
                read(rhs)
            )
        }
        SelectPred64 {
            cond,
            pred,
            invert,
            yes,
            no,
        } => {
            let neg = if invert { "!" } else { "" };
            format!(
                "({neg}pred_{pred:?}({}) ? {} : {})",
                read(cond),
                read(yes),
                read(no)
            )
        }
        SelectCmp64 {
            lhs,
            rhs,
            pred,
            invert,
            yes,
            no,
            cmp_32,
            cmp_is_test,
            ..
        } => {
            let neg = if invert { "!" } else { "" };
            let cond = if cmp_is_test {
                if cmp_32 {
                    format!("test32_{pred:?}({}, {})", word(lhs), word(rhs))
                } else {
                    format!("test64_{pred:?}({}, {})", read(lhs), read(rhs))
                }
            } else if cmp_32 {
                format!("cmp32_{pred:?}({}, {})", word(lhs), word(rhs))
            } else {
                format!("cmp_{pred:?}({}, {})", read(lhs), read(rhs))
            };
            format!("({neg}{cond} ? {} : {})", read(yes), read(no))
        }
        CmpBranch {
            pred,
            on_true,
            taken,
            other,
            ..
        } => format!(
            "if {}cmp_{pred:?} goto {taken:#x} else goto {other:#x}",
            if on_true { "" } else { "!" }
        ),
        SelectNonZero64(t, yes, no) => {
            format!("(({} != 0ull) ? {} : {})", read(t), read(yes), read(no))
        }
        BorrowMask64(c) => format!("({} ? ~0ull : 0ull)", read(c)),
        ShiftRightVar64(x, c) => format!("({} >> ({} & 63))", read(x), word(c)),
        ShiftLeftVar64(x, c) => format!("({} << ({} & 63))", read(x), word(c)),
        Mul64(a, b) => format!("wrap_mul64({}, {})", read(a), read(b)),
        MulImm64(a, k) => format!("wrap_mul64({}, {k:#x}ull)", read(a)),
        MulOverflow64(a, b) => format!("mul_overflow64({}, {})", read(a), read(b)),
        OverflowBranch {
            word: v,
            on_overflow,
            taken,
            other,
        } => format!(
            "if {}mul_overflow64({}) goto {taken:#x} else goto {other:#x}",
            if on_overflow { "" } else { "!" },
            read(v)
        ),
        Div64(lo, hi, d) => format!("div64({}:{}, {})", read(hi), read(lo), read(d)),
        SignLtZero32(x) => format!("(i32({}) < 0)", word(x)),
        SignLtZero64(x) => format!("(i64({}) < 0)", read(x)),
        SubSignLtZero32(x, y) => format!("(i32({} - {}) < 0)", word(x), word(y)),
        SubSignLtZero64(x, y) => format!("(i64({} - {}) < 0)", read(x), read(y)),
        ResultBranch64 {
            word: v,
            on_equal,
            taken,
            other,
        } => format!(
            "if {} {} 0ull goto {taken:#x} else goto {other:#x}",
            read(v),
            if on_equal { "==" } else { "!=" }
        ),
        SignBranch64 {
            word: v,
            on_negative,
            taken,
            other,
        } => format!(
            "if i64({}) {} 0 goto {taken:#x} else goto {other:#x}",
            read(v),
            if on_negative { "<" } else { ">=" }
        ),
        CompareNarrow(a, b, w) => format!(
            "(({} & {:#x}) == ({} & {:#x}))",
            word(a),
            w.mask(),
            word(b),
            w.mask()
        ),
        UnsignedLtNarrow(a, b, w) => format!(
            "(({} & {:#x}) < ({} & {:#x}))",
            word(a),
            w.mask(),
            word(b),
            w.mask()
        ),
        CompareNarrowImm(a, k, w) => format!("(({} & {:#x}) == {k:#x})", word(a), w.mask()),
        TestByte(a, b) => format!("((({} & 0xff) & ({} & 0xff)) == 0)", word(a), word(b)),
        NotZero32(x) => format!("({} != 0)", word(x)),
        NotZero64(x) => format!("({} != 0ull)", read(x)),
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
        TestNarrow(a, b, w) => format!(
            "((({} & {:#x}) & ({} & {:#x})) == 0)",
            word(a),
            w.mask(),
            word(b),
            w.mask()
        ),
        TestNarrowSign(a, b, w) => format!(
            "(i{}(({} & {:#x}) & ({} & {:#x})) < 0)",
            w.bits(),
            word(a),
            w.mask(),
            word(b),
            w.mask()
        ),
        TestNarrowImm(a, k, w) => {
            format!("((({} & {:#x}) & {k:#x}) == 0)", word(a), w.mask())
        }
        TestNarrowImmSign(a, k, w) => {
            format!(
                "(i{}(({} & {:#x}) & {k:#x}) < 0)",
                w.bits(),
                word(a),
                w.mask()
            )
        }
        TestImm32Sign(a, k) => format!("(i32({} & {k:#x}) < 0)", word(a)),
        TestImm64(a, k) => format!("(({} & {k:#x}ull) == 0ull)", read(a)),
        TestImm64Sign(a, k) => format!("(i64({} & {k:#x}ull) < 0)", read(a)),
        TestFieldImm {
            base,
            offset,
            bits,
            imm,
            sign,
        } => {
            let masked = format!("(read_le{bits}({} {offset:+#x}) & {imm:#x})", read(base));
            if sign {
                format!("(i{bits}({masked}) < 0)")
            } else {
                format!("({masked} == 0)")
            }
        }
        TestFieldReg {
            base,
            offset,
            bits,
            reg,
            sign,
        } => {
            let masked = format!(
                "(read_le{bits}({} {offset:+#x}) & {})",
                read(base),
                read(reg)
            );
            if sign {
                format!("(i{bits}({masked}) < 0)")
            } else {
                format!("({masked} == 0)")
            }
        }
        ZeroExtend64(x, w) => format!("u64({} & {:#x})", word(x), w.mask()),
        SignExtend64(x, w) => format!(
            "sign_extend_i64_from_i{}({} & {:#x})",
            w.bits(),
            word(x),
            w.mask()
        ),
        TableByte16 {
            base, index, span, ..
        } => format!(
            "read_byte({} + {})  [table16 at {:#x}]",
            read(base),
            word(index),
            span.va
        ),
        TableWord4 {
            base,
            index,
            span,
            add,
            ..
        } => {
            let val = format!(
                "read_le32({} + ({} * 4))  [table4 at {:#x}]",
                read(base),
                word(index),
                span.va
            );
            if let Some(a) = add {
                format!("({} + {val})", word(a))
            } else {
                val
            }
        }
        ShiftLeftVar32(x, c) => format!("({} << ({} & 31))", word(x), word(c)),
        ShiftRightVar32(x, c) => format!("({} >> ({} & 31))", word(x), word(c)),
        ShiftArithVar32(x, c) => format!("sar32({}, {} & 31)", word(x), word(c)),
        ShiftArithVar64(x, c) => format!("sar64({}, {} & 63)", read(x), word(c)),
        RotateLeftVar64(x, c) => format!("rotate_left64({}, {} & 63)", read(x), word(c)),
        RotateRightVar64(x, c) => format!("rotate_right64({}, {} & 63)", read(x), word(c)),
        BitTestImm32(x, bit) => format!("((({} >> {bit}) & 1) != 0)", word(x)),
        BitTestImm64(x, bit) => format!("((({} >> {bit}) & 1ull) != 0ull)", read(x)),
        BitTestReg32(x, bit) => format!("((({} >> ({} & 31)) & 1) != 0)", word(x), word(bit)),
        BitTestReg64(x, bit) => format!("((({} >> ({} & 63)) & 1ull) != 0ull)", read(x), word(bit)),
        CarryBranch {
            flag,
            on_carry,
            taken,
            other,
        } => format!(
            "if {}{} goto {taken:#x} else goto {other:#x}",
            if on_carry { "" } else { "!" },
            read(flag)
        ),
        FloatCopy32(x) => read(x),
        FloatCopy64(x) => read(x),
        FloatZero32 => "0.0f".into(),
        FloatZero64 => "0.0".into(),
        FloatConst32 { span, bits } => format!("f32({:#x}, {:#x})", span.va, bits),
        FloatConst64 { span, bits } => format!("f64({:#x}, {:#x})", span.va, bits),
        FloatBin32(op, lhs, rhs) => format!("{op:?}_f32({}, {})", read(lhs), read(rhs)),
        FloatBin64(op, lhs, rhs) => format!("{op:?}_f64({}, {})", read(lhs), read(rhs)),
        FloatBinConst32 { op, lhs, span, .. } => {
            format!("{op:?}_f32({}, read_f32({:#x}))", read(lhs), span.va)
        }
        FloatBinConst64 { op, lhs, span, .. } => {
            format!("{op:?}_f64({}, read_f64({:#x}))", read(lhs), span.va)
        }
        FloatFieldLoad {
            base,
            offset,
            double,
        } => {
            let kind = if double { "read_f64" } else { "read_f32" };
            format!("{kind}({} {offset:+#x})", read(base))
        }
        FloatFieldStore {
            base,
            offset,
            source,
            double,
        } => {
            let kind = if double { "store_f64" } else { "store_f32" };
            format!("{kind}({} {offset:+#x}, {})", read(base), read(source))
        }
        FloatStoreStack {
            offset,
            source,
            double,
        } => {
            let kind = if double { "store_f64" } else { "store_f32" };
            format!("{kind}(rsp{offset:+}, {})", read(source))
        }
        FloatReloadStack {
            offset,
            source,
            double,
            ..
        } => {
            let kind = if double { "read_f64" } else { "read_f32" };
            format!("{kind}(rsp{offset:+}, {})", read(source))
        }
        FloatFromInt {
            src,
            src_wide,
            dst_double,
        } => {
            let to = if dst_double { "f64" } else { "f32" };
            let from = if src_wide { "i64" } else { "i32" };
            format!(
                "{to}_from_{from}({})",
                if src_wide { read(src) } else { word(src) }
            )
        }
        FloatTruncToInt {
            src,
            src_double,
            dst_wide,
        } => {
            let name = match (src_double, dst_wide) {
                (true, true) => "cvttsd2si64",
                (true, false) => "cvttsd2si32",
                (false, true) => "cvttss2si64",
                (false, false) => "cvttss2si32",
            };
            format!("{name}({})", read(src))
        }
        FloatConvert { src, dst_double } => {
            let name = if dst_double { "cvtss2sd" } else { "cvtsd2ss" };
            format!("{name}({})", read(src))
        }
        FloatCmp32 { pred, lhs, rhs } => format!("fcmp32_{pred:?}({}, {})", read(lhs), read(rhs)),
        FloatCmp64 { pred, lhs, rhs } => format!("fcmp64_{pred:?}({}, {})", read(lhs), read(rhs)),
        FloatCmpBranch {
            cmp,
            pred,
            on_true,
            taken,
            other,
        } => format!(
            "if {}fcmp_{pred:?}({}) goto {taken:#x} else goto {other:#x}",
            if on_true { "" } else { "!" },
            read(cmp)
        ),
        ReadStackCanary => "read_stack_canary(fs:[0x28])".into(),
        SubStackCanary(v) => format!("sub_stack_canary({}, fs:[0x28])", read(v)),
        XorStackCanary(v) => format!("xor_stack_canary({}, fs:[0x28])", read(v)),
        StoreImm32 { offset, value } => format!("store_le32(rsp{offset:+}, {value}u32)"),
        StoreImm64 { offset, value } => format!("store_le64(rsp{offset:+}, {value:#x}ull)"),
        StackAddr { offset } => format!("stack_addr(rsp{offset:+})"),
        StackLoadBarrier {
            offset,
            width,
            barrier,
        } => format!(
            "stack_load_after_call(rsp{offset:+}, {}b, barrier={})",
            width.size() * 8,
            read(barrier)
        ),
        StackRmw32 {
            op, offset, rhs, ..
        } => format!(
            "store_le32(rsp{offset:+}, read_le32(rsp{offset:+}) {op:?} {})",
            word(rhs)
        ),
        StackRmwImm32 {
            op, offset, imm, ..
        } => format!("store_le32(rsp{offset:+}, read_le32(rsp{offset:+}) {op:?} {imm:#x}u32)"),
        StackBinOp32 {
            op, dst, source, ..
        } => format!("({} {op:?} {})", word(dst), word(source)),
        ZeroFillField16 { base, offset } => {
            format!("zero_init({} + {offset:#x}, 16)", read(base))
        }
        ZeroFillStack16 { offset } => format!("zero_init(stack[{offset:+}], 16)"),
        SelectPred32 { pred, yes, no } => {
            format!("({} ? {} : {})", read(pred), word(yes), word(no))
        }
        SelectPredCmp32 {
            cond,
            pred,
            invert,
            yes,
            no,
        } => {
            let neg = if invert { "!" } else { "" };
            format!(
                "({neg}{pred:?}({}) ? {} : {})",
                read(cond),
                word(yes),
                word(no)
            )
        }
        SelectCmp32 {
            lhs,
            rhs,
            pred,
            invert,
            yes,
            no,
            ..
        } => {
            let neg = if invert { "!" } else { "" };
            format!(
                "({neg}{pred:?}({}, {}) ? {} : {})",
                word(lhs),
                word(rhs),
                word(yes),
                word(no)
            )
        }
        FloatCmpConst32 {
            pred, lhs, bits, ..
        } => {
            format!("fcmp32_{pred:?}({}, {})", read(lhs), f32::from_bits(bits))
        }
        FloatCmpConst64 {
            pred, lhs, bits, ..
        } => {
            format!("fcmp64_{pred:?}({}, {})", read(lhs), f64::from_bits(bits))
        }
        InsertLane64 {
            dst,
            src,
            dst_shift,
            src_shift,
            bits,
        } => {
            let lane_mask = (1u64 << bits) - 1;
            let dst_mask = lane_mask << dst_shift;
            let shifted_src = if src_shift == 0 {
                format!("({} & {lane_mask:#x}ull)", read(src))
            } else {
                format!("(({} >> {src_shift}) & {lane_mask:#x}ull)", read(src))
            };
            let placed = if dst_shift == 0 {
                shifted_src
            } else {
                format!("({shifted_src} << {dst_shift})")
            };
            format!("(({} & {:#x}ull) | {placed})", read(dst), !dst_mask)
        }
        RotateLeftImm64(x, n) => format!("rotate_left64({}, {n})", read(x)),
        RotateRightImm64(x, n) => format!("rotate_right64({}, {n})", read(x)),
        TestHighByteImm(x, m) => format!("((({} >> 8) & {m:#x}ull) == 0ull)", read(x)),
        StaticTableQword { index, table_va } => {
            format!("read_le64({table_va:#x} + ({} * 8))", read(index))
        }
        ScaledIndex64(idx, scale, disp) => {
            format!(
                "wrap_add64(wrap_mul64({}, {scale}ull), {disp}ull)",
                read(idx)
            )
        }
        Imul64(a, b) => format!("wrap_mul64({}, {})", read(a), read(b)),
        FloatBinField {
            op,
            lhs,
            base,
            offset,
            double,
        } => {
            let kind = if double { "read_f64" } else { "read_f32" };
            let width = if double { "f64" } else { "f32" };
            format!(
                "{op:?}_{width}({}, {kind}({} {offset:+#x}))",
                read(lhs),
                read(base)
            )
        }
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
                if self.raw.is_predicate() {
                    "bool"
                } else if matches!(
                    self.raw,
                    Op::FloatCopy32(..)
                        | Op::FloatZero32
                        | Op::FloatConst32 { .. }
                        | Op::FloatBin32(..)
                        | Op::FloatBinConst32 { .. }
                        | Op::FloatFieldLoad { double: false, .. }
                        | Op::FloatBinField { double: false, .. }
                        | Op::FloatReloadStack { double: false, .. }
                        | Op::FloatFromInt {
                            dst_double: false,
                            ..
                        }
                        | Op::FloatConvert {
                            dst_double: false,
                            ..
                        }
                ) {
                    "f32"
                } else if matches!(
                    self.raw,
                    Op::FloatCopy64(..)
                        | Op::FloatZero64
                        | Op::FloatConst64 { .. }
                        | Op::FloatBin64(..)
                        | Op::FloatBinConst64 { .. }
                        | Op::FloatFieldLoad { double: true, .. }
                        | Op::FloatBinField { double: true, .. }
                        | Op::FloatReloadStack { double: true, .. }
                        | Op::FloatFromInt {
                            dst_double: true,
                            ..
                        }
                        | Op::FloatConvert {
                            dst_double: true,
                            ..
                        }
                ) {
                    "f64"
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
                    Op::Store32 { .. }
                        | Op::StoreImm32 { .. }
                        | Op::StoreImm64 { .. }
                        | Op::StackRmw32 { .. }
                        | Op::StackRmwImm32 { .. }
                        | Op::ZeroFillField16 { .. }
                        | Op::ZeroFillStack16 { .. }
                        | Op::WriteField32 { .. }
                        | Op::WriteField64 { .. }
                        | Op::WriteRip32 { .. }
                        | Op::WriteRip64 { .. }
                        | Op::WriteFieldSignedOff { .. }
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
