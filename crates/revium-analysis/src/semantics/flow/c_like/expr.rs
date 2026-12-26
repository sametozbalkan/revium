use super::*;

// Unsigned word operands make wraparound and logical right shift explicit.
pub(super) fn render(
    op: Op<Use>,
    word: impl Fn(Use) -> String,
    raw: impl Fn(Use) -> String,
) -> String {
    if let Some(rendered) = super::int_expr_r4186::render(op, &word, &raw) {
        return rendered;
    }
    if let Some(rendered) = super::fp_expr::render(op, &word, &raw) {
        return rendered;
    }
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
                format!("({} & {lane_mask:#x}ull)", raw(src))
            } else {
                format!("(({} >> {src_shift}u) & {lane_mask:#x}ull)", raw(src))
            };
            let placed = if dst_shift == 0 {
                shifted_src
            } else {
                format!("({shifted_src} << {dst_shift}u)")
            };
            format!("(({} & {:#x}ull) | {placed})", raw(dst), !dst_mask)
        }
        RotateLeftImm64(x, n) => format!("rotate_left64({}, {n}u)", raw(x)),
        RotateRightImm64(x, n) => format!("rotate_right64({}, {n}u)", raw(x)),
        StaticTableQword { index, table_va } => {
            format!("read_le64({table_va:#x}ull + ({} * 8ull))", raw(index))
        }
        ScaledIndex64(idx, k, d) => {
            let lhs = if k == 1 {
                raw(idx)
            } else {
                format!("{} * {k}ull", raw(idx))
            };
            if d == 0 {
                lhs
            } else {
                format!("({lhs} + {d}ull)")
            }
        }
        Imul64(a, b) => format!("({} * {})", raw(a), raw(b)),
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
        SignedLtImm64(x, k) => format!("((int64_t){} < {})", raw(x), fmt_s64(k)),
        SignedLeImm64(x, k) => format!("((int64_t){} <= {})", raw(x), fmt_s64(k)),
        UnsignedLtImm64(x, k) => format!("({} < {k}ull)", raw(x)),
        UnsignedLeImm64(x, k) => format!("({} <= {k}ull)", raw(x)),
        SignedLtImmediate(x, k) => format!("((int32_t){} < {})", word(x), fmt_s32(k)),
        SignedLeImmediate(x, k) => format!("((int32_t){} <= {})", word(x), fmt_s32(k)),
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
        Store64 { offset, source } => format!("store_le64(rsp{offset:+}, {})", raw(source)),
        StackRmw64 {
            offset,
            op,
            rhs,
            imm,
        } => {
            let sym = rmw_sym(op);
            let val = rhs.map(&raw).unwrap_or_else(|| format!("{imm:#x}ull"));
            format!("store_le64(rsp{offset:+}, read_le64(rsp{offset:+}) {sym} {val})")
        }
        StackBinOp64 {
            dst, source, op, ..
        } => format!("({} {} {})", raw(dst), rmw_sym(op), raw(source)),
        PushArg { source, imm } => {
            let v = source
                .map(&raw)
                .unwrap_or_else(|| format!("{:#x}ull", imm.unwrap_or(0)));
            format!("push_arg({v})")
        }
        AbiCall {
            target,
            args,
            arg_count,
            wide_args,
            provenance,
            import_name,
            ..
        } => {
            let mut parts: Vec<String> = (0..usize::from(arg_count).min(6))
                .map(|i| {
                    args[i].map_or_else(
                        || "/* clobbered_arg */".to_owned(),
                        |v| {
                            if (wide_args & (1u8 << i)) != 0 {
                                raw(v)
                            } else {
                                word(v)
                            }
                        },
                    )
                })
                .collect();
            if provenance != crate::semantics::CallProvenance::VerifiedSummary && parts.is_empty() {
                parts.push("...".to_owned());
            }
            let rendered = parts.join(", ");
            let callee = import_name
                .as_ref()
                .map(|s| s.as_str().to_owned())
                .unwrap_or_else(|| format!("sub_{target:x}"));
            format!("{callee}({rendered})")
        }
        SignedField32To64 { base, offset } => {
            format!(
                "sign_extend_i64(read_le32({}))",
                fmt_addr(&raw(base), offset)
            )
        }
        FieldLoadSignedOff {
            base,
            offset,
            bits,
            signed,
        } => {
            let addr = fmt_addr(&raw(base), offset);
            if signed {
                format!("sign_extend_i{bits}(read_le{bits}({addr}))")
            } else {
                format!("read_le{bits}({addr})")
            }
        }
        FieldLoadExt64 {
            base,
            offset,
            bits,
            signed,
        } => {
            let addr = fmt_addr(&raw(base), offset);
            if signed {
                format!("sign_extend_i64_from_i{bits}(read_le{bits}({addr}))")
            } else {
                format!("(uint64_t)read_le{bits}({addr})")
            }
        }
        FieldWriteNarrow {
            base,
            offset,
            width,
            source,
        } => format!(
            "store_le{}({}, {})",
            width.bits(),
            fmt_addr(&raw(base), offset),
            word(source)
        ),
        FieldWriteImm {
            base,
            offset,
            bits,
            imm,
        } => {
            let sfx = if bits == 64 { "ull" } else { "u" };
            format!(
                "store_le{bits}({}, {imm:#x}{sfx})",
                fmt_addr(&raw(base), offset)
            )
        }
        FieldRmw {
            base,
            offset,
            bits,
            op,
            rhs,
            imm,
        } => {
            let addr = fmt_addr(&raw(base), offset);
            let sym = rmw_sym(op);
            let rhs_str = if op == crate::semantics::MemRmwOp::Shr {
                let mask = if bits == 64 { 63u64 } else { 31u64 };
                rhs.map(|v| format!("({} & {mask}u)", word(v)))
                    .unwrap_or_else(|| format!("{}u", imm & mask))
            } else {
                rhs.map(|v| if bits == 64 { raw(v) } else { word(v) })
                    .unwrap_or_else(|| format!("{imm:#x}{}", if bits == 64 { "ull" } else { "u" }))
            };
            format!("store_le{bits}({addr}, read_le{bits}({addr}) {sym} {rhs_str})")
        }
        FieldEqualImmNarrow {
            base,
            offset,
            width,
            imm,
        } => format!(
            "(read_le{}({}) == {imm:#x}u)",
            width.bits(),
            fmt_addr(&raw(base), offset)
        ),
        FieldUnsignedLtImm32 { base, offset, imm } => {
            format!("(read_le32({}) < {imm}u)", fmt_addr(&raw(base), offset))
        }
        FieldEqualReg {
            base,
            offset,
            bits,
            reg,
            mem_lhs,
            cmp,
        } => {
            let mem = format!("read_le{bits}({})", fmt_addr(&raw(base), offset));
            let r = fmt_reg_width(bits, reg, &word, &raw);
            let (lhs, rhs) = if mem_lhs { (mem, r) } else { (r, mem) };
            fmt_cmp_pred(&lhs, &rhs, bits, cmp)
        }
        FieldBinOpReg {
            base,
            offset,
            bits,
            op,
            dst,
        } => {
            let mem = format!("read_le{bits}({})", fmt_addr(&raw(base), offset));
            let d = if bits == 64 { raw(dst) } else { word(dst) };
            format!("({d} {} {mem})", rmw_sym(op))
        }
        IndexedLoad {
            base,
            index,
            scale,
            disp,
            bits,
            signed,
        } => {
            let addr = fmt_idx_addr(&raw(base), &raw(index), scale, disp);
            if signed && bits == 32 {
                format!("sign_extend_i64(read_le32({addr}))")
            } else if signed {
                format!("sign_extend_i{bits}(read_le{bits}({addr}))")
            } else {
                format!("read_le{bits}({addr})")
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
            let addr = fmt_idx_addr(&raw(base), &raw(index), scale, disp);
            let s = source
                .map(|v| if bits == 64 { raw(v) } else { word(v) })
                .unwrap_or_else(|| format!("{imm:#x}{}", if bits == 64 { "ull" } else { "u" }));
            format!("store_le{bits}({addr}, {s})")
        }
        IndexedEqualImm {
            base,
            index,
            scale,
            disp,
            bits,
            imm,
        } => {
            let addr = fmt_idx_addr(&raw(base), &raw(index), scale, disp);
            let sfx = if bits == 64 { "ull" } else { "u" };
            format!("(read_le{bits}({addr}) == {imm:#x}{sfx})")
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
            let addr = fmt_idx_addr(&raw(base), &raw(index), scale, disp);
            let mem = format!("read_le{bits}({addr})");
            let r = fmt_reg_width(bits, reg, &word, &raw);
            let (lhs, rhs) = if mem_lhs { (mem, r) } else { (r, mem) };
            fmt_cmp_pred(&lhs, &rhs, bits, cmp)
        }
        StaticTableWord {
            index,
            table_va,
            scale,
            xor_dst,
        } => {
            let load = format!(
                "read_le32({table_va:#x}ull + ({} * {scale}ull))",
                raw(index)
            );
            if let Some(d) = xor_dst {
                format!("({} ^ {load})", word(d))
            } else {
                load
            }
        }
        ReadRip64 { va } => format!("read_le64({va:#x}ull)"),
        ReadRip32 { va } => format!("read_le32({va:#x}ull)"),
        WriteRip32 { va, src } => format!("store_le32({va:#x}ull, {})", word(src)),
        WriteRip64 { va, src } => format!("store_le64({va:#x}ull, {})", raw(src)),
        WriteFieldSignedOff {
            base,
            offset,
            bits,
            src,
        } => {
            let val = if bits == 64 { raw(src) } else { word(src) };
            format!("store_le{bits}({}, {val})", fmt_addr(&raw(base), offset))
        }
        FieldEqualImmSignedOff {
            base,
            offset,
            bits,
            imm,
        } => {
            let rhs = if bits == 64 {
                format!("{:#x}ull", imm as u64)
            } else {
                format!("{:#x}u", imm as u32)
            };
            format!("(read_le{bits}({}) == {rhs})", fmt_addr(&raw(base), offset))
        }
        SetByte {
            dst, cond, invert, ..
        } => {
            let c = if invert {
                format!("!{}", raw(cond))
            } else {
                raw(cond)
            };
            format!(
                "(({} & 0xffffffffffffff00ull) | ({c} ? 1ull : 0ull))",
                raw(dst)
            )
        }
        SetByteCmp64 {
            dst,
            lhs,
            rhs,
            pred,
            invert,
            ..
        } => {
            let p = fmt_cmp_pred(&raw(lhs), &raw(rhs), 64, pred);
            let c = if invert { format!("!{p}") } else { p };
            format!(
                "(({} & 0xffffffffffffff00ull) | ({c} ? 1ull : 0ull))",
                raw(dst)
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
            let p = if cmp_is_test {
                match (cmp_32, pred) {
                    (true, crate::semantics::ir::CmpPred::Eq) => {
                        format!("({} == 0u)", word(lhs))
                    }
                    (false, crate::semantics::ir::CmpPred::Eq) => {
                        format!("({} == 0ull)", raw(lhs))
                    }
                    (true, _) => format!("((int32_t){} < 0)", word(lhs)),
                    (false, _) => format!("((int64_t){} < 0ll)", raw(lhs)),
                }
            } else if cmp_32 {
                fmt_cmp_pred(&word(lhs), &word(rhs), 32, pred)
            } else {
                fmt_cmp_pred(&raw(lhs), &raw(rhs), 64, pred)
            };
            let c = if invert { format!("!{p}") } else { p };
            format!("({c} ? {} : {})", raw(yes), raw(no))
        }
        SelectNonZero64(t, yes, no) => {
            format!("(({} != 0ull) ? {} : {})", raw(t), raw(yes), raw(no))
        }
        BorrowMask64(c) => format!("({} ? 0xffffffffffffffffull : 0ull)", raw(c)),
        ShiftRightVar64(x, c) => format!("({} >> ({} & 63u))", raw(x), word(c)),
        ShiftLeftVar64(x, c) => format!("({} << ({} & 63u))", raw(x), word(c)),
        Mul64(a, b) => format!("({} * {})", raw(a), raw(b)),
        MulImm64(a, k) => format!("({} * {k:#x}ull)", raw(a)),
        MulOverflow64(a, b) => format!("mul_overflow64({}, {})", raw(a), raw(b)),
        Div64(lo, hi, d) => format!("div64({}, {}, {})", raw(hi), raw(lo), raw(d)),
        SignLtZero32(x) => format!("((int32_t){} < 0)", word(x)),
        SignLtZero64(x) => format!("((int64_t){} < 0ll)", raw(x)),
        SubSignLtZero32(x, y) => format!("((int32_t)({} - {}) < 0)", word(x), word(y)),
        SubSignLtZero64(x, y) => format!("((int64_t)({} - {}) < 0ll)", raw(x), raw(y)),
        CompareNarrow(a, b, w) => {
            format!(
                "(({} & {:#x}u) == ({} & {:#x}u))",
                word(a),
                w.mask(),
                word(b),
                w.mask()
            )
        }
        UnsignedLtNarrow(a, b, w) => {
            format!(
                "(({} & {:#x}u) < ({} & {:#x}u))",
                word(a),
                w.mask(),
                word(b),
                w.mask()
            )
        }
        CompareNarrowImm(a, k, w) => format!("(({} & {:#x}u) == {k:#x}u)", word(a), w.mask()),
        TestByte(a, b) => format!("((({} & 0xffu) & ({} & 0xffu)) == 0u)", word(a), word(b)),
        NotZero32(x) => format!("({} != 0u)", word(x)),
        NotZero64(x) => format!("({} != 0ull)", raw(x)),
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
        ReadStackCanary => "read_stack_canary(fs:[0x28])".into(),
        SubStackCanary(v) => format!("sub_stack_canary({}, fs:[0x28])", raw(v)),
        XorStackCanary(v) => format!("xor_stack_canary({}, fs:[0x28])", raw(v)),
        StoreImm32 { offset, value } => format!("store_le32(rsp{offset:+}, {value}u)"),
        StackRmw32 {
            op, offset, rhs, ..
        } => format!(
            "store_le32(rsp{offset:+}, read_le32(rsp{offset:+}) {} {})",
            rmw_sym(op),
            word(rhs)
        ),
        StackRmwImm32 {
            op, offset, imm, ..
        } => format!(
            "store_le32(rsp{offset:+}, read_le32(rsp{offset:+}) {} {imm:#x}u)",
            rmw_sym(op)
        ),
        StackBinOp32 {
            op, dst, source, ..
        } => format!("({} {} {})", word(dst), rmw_sym(op), word(source)),
        ZeroFillField16 { base, offset } => {
            format!("zero_init({}, 16)", fmt_addr(&raw(base), offset))
        }
        ZeroFillStack16 { offset } => format!("zero_init(stack[{offset:+}], 16)"),
        StackAddr { offset } => format!("(rsp{offset:+})"),
        StoreImm64 { offset, value } => {
            format!("store_le64(rsp{offset:+}, {:#x}ull)", value as u64)
        }
        StackLoadBarrier {
            offset,
            width,
            barrier,
        } => format!(
            "stack_reload_post_barrier(rsp{offset:+}, {}, after={})",
            width.size() * 8,
            raw(barrier)
        ),
        SelectPred32 { pred, yes, no } => {
            format!("({} ? {} : {})", raw(pred), word(yes), word(no))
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
            let cond = fmt_cmp_pred(&word(lhs), &word(rhs), 32, pred);
            let cond = if invert { format!("!{cond}") } else { cond };
            format!("({cond} ? {} : {})", word(yes), word(no))
        }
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
    if let Some(rendered) = super::int_expr_r4186::render_negated(op, allow_equality, &word, &raw) {
        return Some(rendered);
    }
    if let Some(rendered) = super::fp_expr::render_negated(op, allow_equality, &word, &raw) {
        return Some(rendered);
    }
    use Op::*;
    Some(match op {
        SignedLt32(x, y) => format!("((int32_t){} >= (int32_t){})", word(x), word(y)),
        SignedLe32(x, y) => format!("((int32_t){} > (int32_t){})", word(x), word(y)),
        UnsignedLt32(x, y) => format!("({} >= {})", word(x), word(y)),
        UnsignedLe32(x, y) => format!("({} > {})", word(x), word(y)),
        UnsignedLtImmediate(x, k) => format!("({} >= {k}u)", word(x)),
        UnsignedLeImmediate(x, k) => format!("({} > {k}u)", word(x)),
        SignedLtImmediate(x, k) => format!("((int32_t){} >= {})", word(x), fmt_s32(k)),
        SignedLeImmediate(x, k) => format!("((int32_t){} > {})", word(x), fmt_s32(k)),
        SignedLt64(x, y) => format!("((int64_t){} >= (int64_t){})", raw(x), raw(y)),
        SignedLe64(x, y) => format!("((int64_t){} > (int64_t){})", raw(x), raw(y)),
        UnsignedLt64(x, y) => format!("({} >= {})", raw(x), raw(y)),
        UnsignedLe64(x, y) => format!("({} > {})", raw(x), raw(y)),
        SignedLtImm64(x, k) => format!("((int64_t){} >= {})", raw(x), fmt_s64(k)),
        SignedLeImm64(x, k) => format!("((int64_t){} > {})", raw(x), fmt_s64(k)),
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
        FieldEqualImmSignedOff {
            base,
            offset,
            bits,
            imm,
        } if allow_equality => {
            let rhs = if bits == 64 {
                format!("{:#x}ull", imm as u64)
            } else {
                format!("{:#x}u", imm as u32)
            };
            format!("(read_le{bits}({}) != {rhs})", fmt_addr(&raw(base), offset))
        }
        SignLtZero32(x) => format!("((int32_t){} >= 0)", word(x)),
        SignLtZero64(x) => format!("((int64_t){} >= 0ll)", raw(x)),
        SubSignLtZero32(x, y) => format!("((int32_t)({} - {}) >= 0)", word(x), word(y)),
        SubSignLtZero64(x, y) => format!("((int64_t)({} - {}) >= 0ll)", raw(x), raw(y)),
        UnsignedLtNarrow(a, b, w) => {
            format!(
                "(({} & {:#x}u) >= ({} & {:#x}u))",
                word(a),
                w.mask(),
                word(b),
                w.mask()
            )
        }
        _ => return None,
    })
}

fn fmt_s32(bits: u32) -> String {
    let v = bits as i32;
    if v == i32::MIN {
        "(-2147483647 - 1)".to_owned()
    } else {
        format!("{v}")
    }
}

fn fmt_s64(bits: u64) -> String {
    let v = bits as i64;
    if v == i64::MIN {
        "(-9223372036854775807LL - 1)".to_owned()
    } else {
        format!("{v}LL")
    }
}

fn rmw_sym(op: crate::semantics::MemRmwOp) -> &'static str {
    use crate::semantics::MemRmwOp::*;
    match op {
        Add => "+",
        Sub => "-",
        Xor => "^",
        And => "&",
        Or => "|",
        Shr => ">>",
    }
}

fn fmt_addr(base: &str, offset: i32) -> String {
    if offset == 0 {
        base.to_owned()
    } else if offset > 0 {
        format!("{base} + {offset:#x}u")
    } else {
        format!("{base} - {:#x}u", offset.unsigned_abs())
    }
}

fn fmt_idx_addr(base: &str, index: &str, scale: u8, disp: i32) -> String {
    let idx = if scale == 1 {
        index.to_owned()
    } else {
        format!("{index} * {scale}ull")
    };
    let core = format!("{base} + {idx}");
    fmt_addr(&core, disp)
}

fn fmt_reg_width(
    bits: u8,
    reg: Use,
    word: &impl Fn(Use) -> String,
    raw: &impl Fn(Use) -> String,
) -> String {
    match bits {
        8 => format!("({} & 0xffu)", word(reg)),
        16 => format!("({} & 0xffffu)", word(reg)),
        32 => word(reg),
        _ => raw(reg),
    }
}

fn fmt_cmp_pred(lhs: &str, rhs: &str, bits: u8, cmp: crate::semantics::ir::CmpPred) -> String {
    use crate::semantics::ir::CmpPred::*;
    let stype = match bits {
        8 => "int8_t",
        16 => "int16_t",
        32 => "int32_t",
        _ => "int64_t",
    };
    let zero = if bits == 64 { "0ll" } else { "0" };
    match cmp {
        Eq => format!("({lhs} == {rhs})"),
        UnsignedLt => format!("({lhs} < {rhs})"),
        UnsignedLe => format!("({lhs} <= {rhs})"),
        SignedLt => format!("(({stype}){lhs} < ({stype}){rhs})"),
        SignedLe => format!("(({stype}){lhs} <= ({stype}){rhs})"),
        SubSignNeg => format!("(({stype})({lhs} - {rhs}) < {zero})"),
    }
}
