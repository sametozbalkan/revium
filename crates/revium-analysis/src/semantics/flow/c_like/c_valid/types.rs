//! C99 type mapping, ABI slot rules, and pure formatting/analysis helpers.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CType {
    Void,
    Bool,
    U32,
    U64,
    Uptr,
    F32,
    F64,
}

impl CType {
    pub(super) fn from_ir(t: Type) -> Self {
        match t {
            Type::Word32 => Self::U32,
            Type::Wide64 => Self::U64,
            Type::Address64 => Self::Uptr,
            Type::Bool => Self::Bool,
            Type::Float32 => Self::F32,
            Type::Float64 => Self::F64,
        }
    }

    pub(super) fn c_name(self) -> &'static str {
        match self {
            Self::Void => "void",
            Self::Bool => "bool",
            Self::U32 => "uint32_t",
            Self::U64 => "uint64_t",
            Self::Uptr => "uintptr_t",
            Self::F32 => "float",
            Self::F64 => "double",
        }
    }

    pub(super) fn zero_lit(self) -> &'static str {
        match self {
            Self::Void => "0u",
            Self::Bool => "false",
            Self::U32 => "0u",
            Self::U64 => "0ull",
            Self::Uptr => "(uintptr_t)0",
            Self::F32 => "0.0f",
            Self::F64 => "0.0",
        }
    }

    pub(super) fn cast_expr(self, expr: &str, from: CType) -> String {
        if self == from {
            return expr.to_owned();
        }
        match (self, from) {
            (Self::Bool, Self::F32 | Self::F64) => format!("(({expr}) != 0.0)"),
            (Self::Bool, _) => format!("(({expr}) != 0)"),
            (Self::U32, Self::F32 | Self::F64) => format!("(uint32_t)({expr})"),
            (Self::U64, Self::F32 | Self::F64) => format!("(uint64_t)({expr})"),
            (Self::Uptr, Self::U32) => format!("(uintptr_t)({expr})"),
            (Self::Uptr, Self::U64) => format!("(uintptr_t)({expr})"),
            (Self::U32, Self::Uptr) => format!("(uint32_t)({expr})"),
            (Self::U64, Self::Uptr) => format!("(uint64_t)({expr})"),
            _ => format!("({})({expr})", self.c_name()),
        }
    }

    pub(super) fn unify(self, other: Self) -> Self {
        if self == other {
            return self;
        }
        match (self, other) {
            (Self::Void, x) | (x, Self::Void) => x,
            (Self::F64, _) | (_, Self::F64) => Self::F64,
            (Self::F32, _) | (_, Self::F32) => Self::F64,
            (Self::U64, _) | (_, Self::U64) => Self::U64,
            (Self::Uptr, _) | (_, Self::Uptr) => Self::U64,
            (Self::U32, _) | (_, Self::U32) => Self::U32,
            (Self::Bool, Self::Bool) => Self::Bool,
        }
    }
}

pub(super) fn abi_int_slots(pe: bool) -> &'static [u8] {
    if pe {
        // rcx, rdx, r8, r9
        &[1, 2, 8, 9]
    } else {
        // rdi, rsi, rdx, rcx, r8, r9
        &[7, 6, 2, 1, 8, 9]
    }
}

pub(super) fn abi_fp_count(pe: bool) -> usize {
    if pe { 4 } else { 8 }
}

pub(super) fn default_var_name(b: Binding) -> String {
    let prefix = match b.ty {
        Type::Bool => "test",
        Type::Wide64 => "wide",
        Type::Address64 => "address",
        Type::Float32 | Type::Float64 => "fp",
        Type::Word32 if b.slot.0 > 16 => "saved",
        Type::Word32 => "value",
    };
    format!("{prefix}{}", b.id)
}

pub(super) fn sanitize_c_comment(s: &str) -> String {
    s.replace("*/", "* /").replace(['\n', '\r'], " ")
}

pub(super) fn alloc_unique(base: &str, used: &mut Set<String>) -> String {
    let clean = overlay::sanitize_c99_ident(base, "id_0");
    let mut candidate = clean.clone();
    let mut suffix = 2usize;
    while used.contains(&candidate) {
        candidate = format!("{clean}_{suffix}");
        suffix += 1;
    }
    used.insert(candidate.clone());
    candidate
}

pub(super) fn c99_escape_bytes(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b'?' if i > 0 && bytes[i - 1] == b'?' => out.push_str("\\?"),
            0x20..=0x7e => out.push(b as char),
            other => {
                // Use 3-digit octal so following hex digits never merge (C99 §6.4.4.4).
                out.push_str(&format!("\\{other:03o}"));
            }
        }
    }
    out.push('"');
    out
}

pub(super) fn fmt_offset(base: &str, offset: i64) -> String {
    if offset == 0 {
        base.to_owned()
    } else if offset > 0 {
        format!("({base} + {offset:#x}u)")
    } else {
        format!("({base} - {:#x}u)", offset.unsigned_abs())
    }
}

pub(super) fn fmt_idx_addr(base: &str, index: &str, scale: u8, disp: i32) -> String {
    let idx = if scale == 1 {
        format!("(uint64_t)({index})")
    } else {
        format!("((uint64_t)({index}) * {scale}ull)")
    };
    let core = format!("({base} + {idx})");
    fmt_offset(&core, i64::from(disp))
}

pub(super) fn rmw_sym(op: crate::semantics::MemRmwOp) -> &'static str {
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

pub(super) fn fmt_rmw_rhs(op: crate::semantics::MemRmwOp, bits: u8, rhs_expr: &str) -> String {
    if op == crate::semantics::MemRmwOp::Shr {
        let mask = if bits == 64 { 63u32 } else { 31u32 };
        format!("(({rhs_expr}) & {mask}u)")
    } else {
        rhs_expr.to_owned()
    }
}

pub(super) fn fmt_s32(bits: u32) -> String {
    let v = bits as i32;
    if v == i32::MIN {
        "(-2147483647 - 1)".to_owned()
    } else {
        format!("{v}")
    }
}

pub(super) fn fmt_s64(bits: u64) -> String {
    let v = bits as i64;
    if v == i64::MIN {
        "(-9223372036854775807LL - 1)".to_owned()
    } else {
        format!("{v}LL")
    }
}

/// Strictly check whether an analyst scalar C99 type is bit-width- and
/// kind-compatible with the inferred IR `CType` so overlay decisions never
/// break GCC `-std=c99` compilation or truncate/introduce signed UB (M10).
pub(super) fn is_compatible_c99_overlay_type(ov_ty: &str, base: CType) -> bool {
    match base {
        CType::U32 => ov_ty == "uint32_t",
        CType::U64 | CType::Uptr => matches!(ov_ty, "uint64_t" | "uintptr_t" | "size_t"),
        CType::Bool => ov_ty == "bool",
        CType::F32 => ov_ty == "float",
        CType::F64 => ov_ty == "double",
        CType::Void => false,
    }
}

pub(super) fn stype_for_bits(bits: u8) -> &'static str {
    match bits {
        8 => "int8_t",
        16 => "int16_t",
        32 => "int32_t",
        _ => "int64_t",
    }
}

pub(super) fn fmt_cmp_pred(
    lhs: &str,
    rhs: &str,
    bits: u8,
    cmp: crate::semantics::ir::CmpPred,
) -> String {
    use crate::semantics::ir::CmpPred::*;
    let stype = stype_for_bits(bits);
    let zero = if bits == 64 { "0ll" } else { "0" };
    match cmp {
        Eq => format!("(({lhs}) == ({rhs}))"),
        UnsignedLt => format!("(({lhs}) < ({rhs}))"),
        UnsignedLe => format!("(({lhs}) <= ({rhs}))"),
        SignedLt => format!("(({stype})({lhs}) < ({stype})({rhs}))"),
        SignedLe => format!("(({stype})({lhs}) <= ({stype})({rhs}))"),
        SubSignNeg => format!("(({stype})(({lhs}) - ({rhs})) < {zero})"),
    }
}

pub(super) fn is_pointer_base_op(op: Op<Use>) -> Option<Slot> {
    match op {
        Op::Field32 {
            base: Use::Input(r),
            ..
        }
        | Op::Field64 {
            base: Use::Input(r),
            ..
        }
        | Op::WriteField32 {
            base: Use::Input(r),
            ..
        }
        | Op::WriteField64 {
            base: Use::Input(r),
            ..
        }
        | Op::SignedField {
            base: Use::Input(r),
            ..
        }
        | Op::NarrowField {
            base: Use::Input(r),
            ..
        }
        | Op::FieldEqualImm32 {
            base: Use::Input(r),
            ..
        }
        | Op::FieldEqualImm64 {
            base: Use::Input(r),
            ..
        }
        | Op::FieldEqualImmNarrow {
            base: Use::Input(r),
            ..
        }
        | Op::FieldUnsignedLtImm32 {
            base: Use::Input(r),
            ..
        }
        | Op::FieldEqualReg {
            base: Use::Input(r),
            ..
        }
        | Op::FieldBinOpReg {
            base: Use::Input(r),
            ..
        }
        | Op::FieldLoadSignedOff {
            base: Use::Input(r),
            ..
        }
        | Op::FieldLoadExt64 {
            base: Use::Input(r),
            ..
        }
        | Op::FieldWriteNarrow {
            base: Use::Input(r),
            ..
        }
        | Op::FieldWriteImm {
            base: Use::Input(r),
            ..
        }
        | Op::FieldRmw {
            base: Use::Input(r),
            ..
        }
        | Op::WriteFieldSignedOff {
            base: Use::Input(r),
            ..
        }
        | Op::FieldEqualImmSignedOff {
            base: Use::Input(r),
            ..
        }
        | Op::SignedField32To64 {
            base: Use::Input(r),
            ..
        }
        | Op::IndexedLoad {
            base: Use::Input(r),
            ..
        }
        | Op::IndexedStore {
            base: Use::Input(r),
            ..
        }
        | Op::IndexedEqualImm {
            base: Use::Input(r),
            ..
        }
        | Op::IndexedEqualReg {
            base: Use::Input(r),
            ..
        }
        | Op::TableByte {
            base: Use::Input(r),
            ..
        }
        | Op::TableByte16 {
            base: Use::Input(r),
            ..
        }
        | Op::TableWord {
            base: Use::Input(r),
            ..
        }
        | Op::TableWord4 {
            base: Use::Input(r),
            ..
        }
        | Op::FloatFieldLoad {
            base: Use::Input(r),
            ..
        }
        | Op::FloatFieldStore {
            base: Use::Input(r),
            ..
        }
        | Op::TestFieldImm {
            base: Use::Input(r),
            ..
        }
        | Op::TestFieldReg {
            base: Use::Input(r),
            ..
        }
        | Op::FloatBinField {
            base: Use::Input(r),
            ..
        }
        | Op::ZeroFillField16 {
            base: Use::Input(r),
            ..
        } => Some(r),
        _ => None,
    }
}

pub(super) fn stack_op_range(op: Op<Use>) -> Option<(i64, i64)> {
    match op {
        Op::Store32 { offset, .. }
        | Op::StoreImm32 { offset, .. }
        | Op::StackRmw32 { offset, .. }
        | Op::StackRmwImm32 { offset, .. }
        | Op::StackBinOp32 { offset, .. } => {
            let o = i64::from(offset);
            Some((o, o + 4))
        }
        Op::Store64 { offset, .. }
        | Op::StackRmw64 { offset, .. }
        | Op::StackBinOp64 { offset, .. } => {
            let o = i64::from(offset);
            Some((o, o + 8))
        }
        Op::FloatStoreStack { offset, double, .. }
        | Op::FloatReloadStack { offset, double, .. } => {
            let o = i64::from(offset);
            Some((o, o + if double { 8 } else { 4 }))
        }
        Op::Reload { offset, width, .. } => {
            let o = i64::from(offset);
            Some((o, o + i64::from(width.size())))
        }
        Op::ZeroFillStack16 { offset } => {
            let o = i64::from(offset);
            Some((o, o + 16))
        }
        Op::StackAddr { offset } => {
            let o = i64::from(offset);
            Some((o, o))
        }
        Op::StoreImm64 { offset, .. } => {
            let o = i64::from(offset);
            Some((o, o + 8))
        }
        Op::StackLoadBarrier { offset, width, .. } => {
            let o = i64::from(offset);
            Some((o, o + i64::from(width.size())))
        }
        _ => None,
    }
}

pub(super) fn overlay_scalar_and_name(
    spec: &str,
) -> (Option<String>, Option<String>, Option<String>) {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return (None, None, None);
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() >= 2 {
        let last = parts.last().unwrap();
        let stars = last.bytes().take_while(|&b| b == b'*').count();
        let ident_raw = &last[stars..];
        let mut ty_part = parts[..parts.len() - 1].join(" ");
        if stars > 0 {
            ty_part.push(' ');
            ty_part.push_str(&last[..stars]);
        }
        let scalar = overlay::sanitize_c99_scalar_type(&ty_part);
        let comment = if scalar.is_none() {
            Some(trimmed.replace("*/", "* /").replace(['\n', '\r'], " "))
        } else {
            None
        };
        let name = if !ident_raw.is_empty() {
            Some(overlay::sanitize_c99_ident(ident_raw, "ov_var"))
        } else {
            None
        };
        return (scalar, name, comment);
    }
    if let Some(scalar) = overlay::sanitize_c99_scalar_type(trimmed) {
        (Some(scalar), None, None)
    } else if trimmed.ends_with('*') {
        (
            None,
            None,
            Some(trimmed.replace("*/", "* /").replace(['\n', '\r'], " ")),
        )
    } else {
        (
            None,
            Some(overlay::sanitize_c99_ident(trimmed, "ov_var")),
            None,
        )
    }
}

pub(super) fn first_span(n: &Node) -> Span {
    n.marker
        .into_iter()
        .chain(n.frame.first().map(|(s, _, _)| *s))
        .chain(n.padding.first().copied())
        .chain(n.body.first().map(|a| a.source))
        .min_by_key(|s| s.va)
        .unwrap_or(n.end)
}

pub(super) fn fp_bin_sym(op: crate::semantics::FloatBinOp) -> &'static str {
    use crate::semantics::FloatBinOp::*;
    match op {
        Add => "+",
        Sub => "-",
        Mul => "*",
        Div => "/",
    }
}
