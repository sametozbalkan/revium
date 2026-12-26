//! R4.18.6 C-like rendering helpers for extended integer, narrow `test`,
//! `movzx`/`movsx` 64-bit, bounded `.rodata` tables, variable shifts, and `bt`.
use super::*;

pub(super) fn render(
    op: Op<Use>,
    word: &impl Fn(Use) -> String,
    raw: &impl Fn(Use) -> String,
) -> Option<String> {
    use Op::*;
    Some(match op {
        TestNarrow(a, b, w) => format!(
            "((({} & {:#x}u) & ({} & {:#x}u)) == 0u)",
            word(a),
            w.mask(),
            word(b),
            w.mask()
        ),
        TestNarrowSign(a, b, w) => format!(
            "(({})(({} & {:#x}u) & ({} & {:#x}u)) < 0)",
            stype_for_bits(w.bits() as u8),
            word(a),
            w.mask(),
            word(b),
            w.mask()
        ),
        TestNarrowImm(a, k, w) => {
            format!("(({} & {:#x}u) == 0u)", word(a), u32::from(k) & w.mask())
        }
        TestHighByteImm(a, m) => format!("((({} >> 8u) & {m:#x}u) == 0u)", word(a)),
        TestNarrowImmSign(a, k, w) => format!(
            "(({})({} & {:#x}u) < 0)",
            stype_for_bits(w.bits() as u8),
            word(a),
            u32::from(k) & w.mask()
        ),
        TestImm32Sign(a, k) => format!("((int32_t)({} & {k:#x}u) < 0)", word(a)),
        TestImm64(a, k) => format!("(({} & {k:#x}ull) == 0ull)", raw(a)),
        TestImm64Sign(a, k) => format!("((int64_t)({} & {k:#x}ull) < 0ll)", raw(a)),
        TestFieldImm {
            base,
            offset,
            bits,
            imm,
            sign,
        } => {
            let addr = fmt_addr(&raw(base), offset);
            let sfx = if bits == 64 { "ull" } else { "u" };
            if sign {
                let szero = if bits == 64 { "0ll" } else { "0" };
                format!(
                    "(({})(read_le{bits}({addr}) & {imm:#x}{sfx}) < {szero})",
                    stype_for_bits(bits)
                )
            } else {
                let zero = if bits == 64 { "0ull" } else { "0u" };
                format!("((read_le{bits}({addr}) & {imm:#x}{sfx}) == {zero})")
            }
        }
        TestFieldReg {
            base,
            offset,
            bits,
            reg,
            sign,
        } => {
            let addr = fmt_addr(&raw(base), offset);
            let r = fmt_reg_width(bits, reg, word, raw);
            if sign {
                let szero = if bits == 64 { "0ll" } else { "0" };
                format!(
                    "(({})(read_le{bits}({addr}) & {r}) < {szero})",
                    stype_for_bits(bits)
                )
            } else {
                let zero = if bits == 64 { "0ull" } else { "0u" };
                format!("((read_le{bits}({addr}) & {r}) == {zero})")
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
                format!("((uint64_t)read_le{bits}({addr}))")
            }
        }
        ZeroExtend64(x, w) => format!("((uint64_t)({} & {:#x}u))", word(x), w.mask()),
        SignExtend64(x, w) => format!(
            "sign_extend_i64_from_i{}({} & {:#x}u)",
            w.bits(),
            word(x),
            w.mask()
        ),
        TableByte16 { base, index, .. } => format!("read_byte({} + {})", raw(base), word(index)),
        TableWord4 {
            base, index, add, ..
        } => {
            let value = format!("read_le32({} + ({} * 4u))", raw(base), word(index));
            if let Some(x) = add {
                format!("({} + {value})", word(x))
            } else {
                value
            }
        }
        ShiftLeftVar32(x, c) => format!("({} << ({} & 31u))", word(x), word(c)),
        ShiftRightVar32(x, c) => format!("({} >> ({} & 31u))", word(x), word(c)),
        ShiftArithVar32(x, c) => format!("((int32_t){} >> ({} & 31u))", word(x), word(c)),
        ShiftArithVar64(x, c) => format!("((int64_t){} >> ({} & 63u))", raw(x), word(c)),
        RotateLeftVar64(x, c) => format!("rotate_left64({}, {} & 63u)", raw(x), word(c)),
        RotateRightVar64(x, c) => format!("rotate_right64({}, {} & 63u)", raw(x), word(c)),
        BitTestImm32(x, bit) => format!("((({} >> {}u) & 1u) != 0u)", word(x), bit & 31),
        BitTestImm64(x, bit) => format!("((({} >> {}u) & 1ull) != 0ull)", raw(x), bit & 63),
        BitTestReg32(x, bit) => format!("((({} >> ({} & 31u)) & 1u) != 0u)", word(x), word(bit)),
        BitTestReg64(x, bit) => {
            format!("((({} >> ({} & 63u)) & 1ull) != 0ull)", raw(x), word(bit))
        }
        _ => return None,
    })
}

pub(super) fn render_negated(
    op: Op<Use>,
    allow_equality: bool,
    word: &impl Fn(Use) -> String,
    raw: &impl Fn(Use) -> String,
) -> Option<String> {
    use Op::*;
    Some(match op {
        TestNarrow(a, b, w) if allow_equality => format!(
            "((({} & {:#x}u) & ({} & {:#x}u)) != 0u)",
            word(a),
            w.mask(),
            word(b),
            w.mask()
        ),
        TestNarrowSign(a, b, w) => format!(
            "(({})(({} & {:#x}u) & ({} & {:#x}u)) >= 0)",
            stype_for_bits(w.bits() as u8),
            word(a),
            w.mask(),
            word(b),
            w.mask()
        ),
        TestNarrowImm(a, k, w) if allow_equality => {
            format!("(({} & {:#x}u) != 0u)", word(a), u32::from(k) & w.mask())
        }
        TestHighByteImm(a, m) if allow_equality => {
            format!("((({} >> 8u) & {m:#x}u) != 0u)", word(a))
        }
        TestNarrowImmSign(a, k, w) => format!(
            "(({})({} & {:#x}u) >= 0)",
            stype_for_bits(w.bits() as u8),
            word(a),
            u32::from(k) & w.mask()
        ),
        TestImm32Sign(a, k) => format!("((int32_t)({} & {k:#x}u) >= 0)", word(a)),
        TestImm64(a, k) if allow_equality => format!("(({} & {k:#x}ull) != 0ull)", raw(a)),
        TestImm64Sign(a, k) => format!("((int64_t)({} & {k:#x}ull) >= 0ll)", raw(a)),
        TestFieldImm {
            base,
            offset,
            bits,
            imm,
            sign,
        } => {
            let addr = fmt_addr(&raw(base), offset);
            let sfx = if bits == 64 { "ull" } else { "u" };
            if sign {
                let szero = if bits == 64 { "0ll" } else { "0" };
                format!(
                    "(({})(read_le{bits}({addr}) & {imm:#x}{sfx}) >= {szero})",
                    stype_for_bits(bits)
                )
            } else if allow_equality {
                let zero = if bits == 64 { "0ull" } else { "0u" };
                format!("((read_le{bits}({addr}) & {imm:#x}{sfx}) != {zero})")
            } else {
                return None;
            }
        }
        TestFieldReg {
            base,
            offset,
            bits,
            reg,
            sign,
        } => {
            let addr = fmt_addr(&raw(base), offset);
            let r = fmt_reg_width(bits, reg, word, raw);
            if sign {
                let szero = if bits == 64 { "0ll" } else { "0" };
                format!(
                    "(({})(read_le{bits}({addr}) & {r}) >= {szero})",
                    stype_for_bits(bits)
                )
            } else if allow_equality {
                let zero = if bits == 64 { "0ull" } else { "0u" };
                format!("((read_le{bits}({addr}) & {r}) != {zero})")
            } else {
                return None;
            }
        }
        BitTestImm32(x, bit) if allow_equality => {
            format!("((({} >> {}u) & 1u) == 0u)", word(x), bit & 31)
        }
        BitTestImm64(x, bit) if allow_equality => {
            format!("((({} >> {}u) & 1ull) == 0ull)", raw(x), bit & 63)
        }
        BitTestReg32(x, bit) if allow_equality => {
            format!("((({} >> ({} & 31u)) & 1u) == 0u)", word(x), word(bit))
        }
        BitTestReg64(x, bit) if allow_equality => {
            format!("((({} >> ({} & 63u)) & 1ull) == 0ull)", raw(x), word(bit))
        }
        _ => return None,
    })
}

fn stype_for_bits(bits: u8) -> &'static str {
    match bits {
        8 => "int8_t",
        16 => "int16_t",
        32 => "int32_t",
        _ => "int64_t",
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
