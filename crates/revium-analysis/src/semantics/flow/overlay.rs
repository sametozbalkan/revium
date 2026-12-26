//! Display-only analyst overlay (function labels and R4.16 type decisions) for
//! C-like pseudocode projection.
//!
//! Overlays never mutate SSA, machine types, proof boundaries, or source spans.
//! An empty overlay produces byte-identical output to `Program::c_like(pe)`.
use super::*;
use crate::semantics::AnalystTypeDecision;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnalystOverlay {
    pub labels: Map<u64, String>,
    pub type_decisions: Vec<AnalystTypeDecision>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FieldOverlay {
    pub ty: Option<String>,
    pub name: Option<String>,
    pub raw_spec: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParamOverlay {
    pub ty: Option<String>,
    pub name: Option<String>,
    pub raw_spec: String,
}

impl AnalystOverlay {
    pub fn is_empty(&self) -> bool {
        self.labels.is_empty() && self.type_decisions.is_empty()
    }

    /// Return a C-safe function identifier for `va`, or `sub_<va>` if unlabeled.
    pub(crate) fn function_name(&self, va: u64) -> String {
        if let Some(raw) = self.labels.get(&va)
            && let Some(clean) = sanitize_ident(raw)
        {
            return clean;
        }
        format!("sub_{va:x}")
    }

    /// Return a C99-safe function identifier for `va`, sanitizing keywords,
    /// hyphens, reserved prefixes (`__*`, `_[A-Z]*`), helper collisions, and
    /// leading digits without mutating the stored label.
    pub(crate) fn c99_function_name(&self, va: u64) -> String {
        let fallback = format!("sub_{va:x}");
        match self.labels.get(&va) {
            Some(raw) => sanitize_c99_file_scope_ident(raw, &fallback),
            None => fallback,
        }
    }

    /// Return a C99-safe identifier for an external/import symbol name.
    pub(crate) fn c99_import_name(&self, raw: &str, target: u64) -> String {
        let fallback = format!("sub_{target:x}");
        sanitize_c99_file_scope_ident(raw, &fallback)
    }

    /// Return an analyst parameter override matching `slot` / 1-based ABI `position`.
    pub(crate) fn param_override(
        &self,
        slot: Slot,
        position: Option<usize>,
        pe: bool,
    ) -> Option<ParamOverlay> {
        let reg = display::slot(slot);
        let mut matched = None;
        for dec in &self.type_decisions {
            let target = dec.target.trim();
            let hit = if let Some(rest) = target.strip_prefix("param:") {
                let r = rest.trim();
                r.eq_ignore_ascii_case(reg)
                    || position.is_some_and(|p| {
                        r == p.to_string() || r.eq_ignore_ascii_case(&format!("arg{p}"))
                    })
            } else if let Some(rest) = target.strip_prefix("layout:") {
                let r = rest.trim();
                r.eq_ignore_ascii_case(reg) || arg_slot(r, pe) == Some(slot)
            } else {
                false
            };
            if hit {
                let (ty, name) = parse_type_and_name(&dec.spec);
                matched = Some(ParamOverlay {
                    ty,
                    name,
                    raw_spec: sanitize_comment(&dec.spec),
                });
            }
        }
        matched
    }

    /// Return an analyst field override matching `(base_slot, signed_offset)`.
    /// Supports `field:<reg>:+0x<hex>`, `field:<reg>:-0x<hex>`,
    /// `field:<reg>+0x<hex>`, `field:<reg>-0x<hex>`, and `field:arg<n>:±0x<hex>`.
    pub(crate) fn field_override(&self, base: Slot, offset: i64, pe: bool) -> Option<FieldOverlay> {
        let mut matched = None;
        for dec in &self.type_decisions {
            let Some((target_slot, target_offset)) = parse_field_target(&dec.target, pe) else {
                continue;
            };
            if target_slot == base && target_offset == offset {
                let (ty, name) = parse_type_and_name(&dec.spec);
                matched = Some(FieldOverlay {
                    ty,
                    name,
                    raw_spec: sanitize_comment(&dec.spec),
                });
            }
        }
        matched
    }
}

fn arg_slot(name: &str, pe: bool) -> Option<Slot> {
    let lower = name.trim().to_ascii_lowercase();
    let abi: &[(&str, u8)] = if pe {
        &[("arg1", 1), ("arg2", 2), ("arg3", 8), ("arg4", 9)]
    } else {
        &[
            ("arg1", 7),
            ("arg2", 6),
            ("arg3", 2),
            ("arg4", 1),
            ("arg5", 8),
            ("arg6", 9),
        ]
    };
    for &(arg, slot) in abi {
        if lower == arg {
            return Some(Slot(slot));
        }
    }
    for s in 0..16u8 {
        if display::slot(Slot(s)).eq_ignore_ascii_case(&lower) {
            return Some(Slot(s));
        }
    }
    for s in 0..16u8 {
        let xmm = Slot(super::super::stack::XMM_BASE + s);
        if display::slot(xmm).eq_ignore_ascii_case(&lower) {
            return Some(xmm);
        }
    }
    None
}

fn parse_field_target(target: &str, pe: bool) -> Option<(Slot, i64)> {
    let rest = target.trim().strip_prefix("field:")?.trim();
    let (base_part, off_part, forced_neg) = if let Some((b, o)) = rest.split_once(':') {
        (b.trim(), o.trim(), false)
    } else if let Some((b, o)) = rest.split_once('+') {
        (b.trim(), o.trim(), false)
    } else if let Some((b, o)) = rest.split_once('-') {
        (b.trim(), o.trim(), true)
    } else {
        return None;
    };
    let slot = arg_slot(base_part, pe)?;
    let (neg, unsigned_str) = if forced_neg {
        (true, off_part)
    } else if let Some(s) = off_part.strip_prefix('-') {
        (true, s)
    } else if let Some(s) = off_part.strip_prefix('+') {
        (false, s)
    } else {
        (false, off_part)
    };
    let mag_u64 = if let Some(hex) = unsigned_str
        .strip_prefix("0x")
        .or_else(|| unsigned_str.strip_prefix("0X"))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()?
    } else {
        if unsigned_str.is_empty() || !unsigned_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        unsigned_str.parse::<u64>().ok()?
    };
    let mag = i64::try_from(mag_u64).ok()?;
    let offset = if neg { mag.checked_neg()? } else { mag };
    Some((slot, offset))
}

fn parse_type_and_name(spec: &str) -> (Option<String>, Option<String>) {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() >= 2 {
        let last = parts.last().unwrap();
        let (stars, ident_raw) = split_leading_stars(last);
        if let Some(ident) = sanitize_ident(ident_raw) {
            let mut ty_part = parts[..parts.len() - 1].join(" ");
            if !stars.is_empty() {
                ty_part.push(' ');
                ty_part.push_str(stars);
            }
            let ty = sanitize_c_type(&ty_part);
            return (ty, Some(ident));
        }
    }
    // Single token: treat known C scalar types as type-only, otherwise check ident.
    if let Some(ty) = sanitize_c_type(trimmed) {
        (Some(ty), None)
    } else {
        (None, sanitize_ident(trimmed))
    }
}

fn split_leading_stars(s: &str) -> (&str, &str) {
    let count = s.bytes().take_while(|&b| b == b'*').count();
    (&s[..count], &s[count..])
}

fn sanitize_c_type(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    const SCALARS: &[&str] = &[
        "uint8_t",
        "int8_t",
        "uint16_t",
        "int16_t",
        "uint32_t",
        "int32_t",
        "uint64_t",
        "int64_t",
        "uintptr_t",
        "intptr_t",
        "size_t",
        "bool",
        "float",
        "double",
        "void *",
    ];
    if SCALARS.contains(&trimmed) {
        return Some(trimmed.to_owned());
    }
    // Allow simple pointer types like `Packet *` or `struct Foo *`.
    if let Some(base) = trimmed.strip_suffix('*') {
        let base_trim = base.trim();
        let inner = base_trim
            .strip_prefix("struct ")
            .unwrap_or(base_trim)
            .trim();
        if let Some(clean) = sanitize_ident(inner) {
            let prefix = if base_trim.starts_with("struct ") {
                "struct "
            } else {
                ""
            };
            return Some(format!("{prefix}{clean} *"));
        }
    }
    None
}

pub(crate) fn is_stack_backing_name(name: &str) -> bool {
    name == "entry_rsp"
        || name == "revium_stack"
        || name.starts_with("stack_obj_")
        || name.starts_with("mem_phi_")
}

pub(crate) fn is_reserved_ssa_name(name: &str) -> bool {
    if is_stack_backing_name(name) || name.starts_with("in_") {
        return true;
    }
    for prefix in [
        "value", "saved", "wide", "test", "address", "fp", "next", "arg",
    ] {
        if let Some(rest) = name.strip_prefix(prefix)
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

pub(crate) fn sanitize_ident(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len());
    for (i, ch) in trimmed.chars().enumerate() {
        let ok = if i == 0 {
            ch.is_ascii_alphabetic() || ch == '_'
        } else {
            ch.is_ascii_alphanumeric() || ch == '_'
        };
        if ok {
            out.push(ch);
        } else if ch == '-' || ch == '.' || ch == ' ' {
            out.push('_');
        } else {
            return None;
        }
    }
    if out.is_empty() || out.chars().all(|c| c == '_') || is_c_keyword(&out) {
        return None;
    }
    Some(out)
}

pub(crate) fn sanitize_c99_ident(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return fallback.to_owned();
    }
    let mut out = String::with_capacity(trimmed.len().min(64));
    for ch in trimmed.chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    // Collapse empty / all-underscore names to the fallback.
    if out.is_empty() || out.bytes().all(|b| b == b'_') {
        return fallback.to_owned();
    }
    // Identifiers cannot start with a digit in C99.
    if out.as_bytes()[0].is_ascii_digit() {
        out = format!("id_{out}");
    }
    // Guard C99 §7.1.3 reserved prefixes (`__*` and `_[A-Z]*`).
    if is_c99_reserved_prefix(&out) {
        out = format!("r_{out}");
    }
    // Guard C99 keywords, standard type/macro names, helper names, stack backing names, and `main`.
    if is_c99_keyword_or_reserved(&out) || is_stack_backing_name(&out) {
        out = format!("{out}_ov");
    }
    // Keep within 64 chars without creating a trailing empty name or keyword.
    if out.len() > 64 {
        out.truncate(64);
        if is_c99_reserved_prefix(&out)
            || is_c99_keyword_or_reserved(&out)
            || is_stack_backing_name(&out)
        {
            out.truncate(60);
            out.push_str("_ov");
        }
    }
    out
}

pub(crate) fn is_c99_reserved_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0] == b'_' && (bytes[1] == b'_' || bytes[1].is_ascii_uppercase())
}

pub(crate) fn is_c99_helper_name(s: &str) -> bool {
    matches!(
        s,
        "read_le8"
            | "read_le16"
            | "read_le32"
            | "read_le64"
            | "store_le8"
            | "store_le16"
            | "store_le32"
            | "store_le64"
            | "read_f32"
            | "read_f64"
            | "store_f32"
            | "store_f64"
            | "stack_reload_u8"
            | "stack_reload_i8"
            | "stack_reload_u16"
            | "stack_reload_i16"
            | "stack_reload_u32"
            | "stack_reload_u64"
            | "stack_reload_f32"
            | "stack_reload_f64"
            | "rotate_left32"
            | "rotate_right32"
            | "rotate_left64"
            | "rotate_right64"
            | "sar32"
            | "sar64"
            | "mul_wide32"
            | "upper32"
            | "div32"
            | "div64"
            | "mul_overflow64"
            | "select32"
            | "select64"
            | "sign_extend_i8"
            | "sign_extend_i16"
            | "sign_extend_i32"
            | "sign_extend_i64"
            | "sign_extend_i64_from_i8"
            | "sign_extend_i64_from_i16"
            | "sign_extend_i64_from_i32"
            | "sign_extend_i64_from_i64"
            | "cvttsd2si32"
            | "cvttsd2si64"
            | "cvttss2si32"
            | "cvttss2si64"
            | "is_unordered"
            | "is_ordered"
            | "zero_init16"
            | "read_stack_canary"
            | "sub_stack_canary"
            | "xor_stack_canary"
            | "revium_read_stack_canary"
            | "revium_trap"
            | "push_arg"
            | "revium_stack"
            | "entry_rsp"
    )
}

/// Guard file-scope C99 identifiers against leading single underscore (`_foo`)
/// in addition to keywords, `__*`, `_[A-Z]*`, and stdlib/helper collisions (§7.1.3).
pub(crate) fn sanitize_c99_file_scope_ident(raw: &str, fallback: &str) -> String {
    let clean = sanitize_c99_ident(raw, fallback);
    if clean.starts_with('_') {
        let mut prefixed = format!("r_{clean}");
        if prefixed.len() > 64 {
            prefixed.truncate(64);
        }
        prefixed
    } else {
        clean
    }
}

pub(crate) fn is_c99_keyword_or_reserved(s: &str) -> bool {
    is_c_keyword(s)
        || is_c99_helper_name(s)
        || matches!(
            s,
            "_Bool"
                | "_Complex"
                | "_Imaginary"
                | "_Alignas"
                | "_Alignof"
                | "_Atomic"
                | "_Generic"
                | "_Noreturn"
                | "_Static_assert"
                | "_Thread_local"
                | "size_t"
                | "ptrdiff_t"
                | "intptr_t"
                | "max_align_t"
                | "main"
                | "NULL"
                // <string.h>
                | "memcpy"
                | "memmove"
                | "memset"
                | "memcmp"
                | "memchr"
                | "strcpy"
                | "strncpy"
                | "strcat"
                | "strncat"
                | "strcmp"
                | "strncmp"
                | "strchr"
                | "strrchr"
                | "strstr"
                | "strspn"
                | "strcspn"
                | "strpbrk"
                | "strtok"
                | "strerror"
                | "strlen"
                // <math.h>
                | "nan"
                | "nanf"
                | "NAN"
                | "INFINITY"
                | "HUGE_VAL"
                | "HUGE_VALF"
                | "isunordered"
                | "isnan"
                | "isinf"
                | "isfinite"
                | "isnormal"
                | "signbit"
                | "fpclassify"
                | "fabs"
                | "fabsf"
                | "sqrt"
                | "sqrtf"
                | "sin"
                | "sinf"
                | "cos"
                | "cosf"
                | "tan"
                | "tanf"
                | "asin"
                | "asinf"
                | "acos"
                | "acosf"
                | "atan"
                | "atanf"
                | "atan2"
                | "atan2f"
                | "sinh"
                | "sinhf"
                | "cosh"
                | "coshf"
                | "tanh"
                | "tanhf"
                | "pow"
                | "powf"
                | "exp"
                | "expf"
                | "exp2"
                | "exp2f"
                | "expm1"
                | "expm1f"
                | "log"
                | "logf"
                | "log2"
                | "log2f"
                | "log10"
                | "log10f"
                | "log1p"
                | "log1pf"
                | "cbrt"
                | "cbrtf"
                | "hypot"
                | "hypotf"
                | "floor"
                | "floorf"
                | "ceil"
                | "ceilf"
                | "round"
                | "roundf"
                | "trunc"
                | "truncf"
                | "rint"
                | "rintf"
                | "nearbyint"
                | "nearbyintf"
                | "fmod"
                | "fmodf"
                | "remainder"
                | "remainderf"
                | "copysign"
                | "copysignf"
                | "fma"
                | "fmaf"
                | "fmax"
                | "fmaxf"
                | "fmin"
                | "fminf"
                | "ldexp"
                | "ldexpf"
                | "erf"
                | "erff"
                | "erfc"
                | "erfcf"
                | "tgamma"
                | "tgammaf"
                | "lgamma"
                | "lgammaf"
                // <stdlib.h>
                | "atof"
                | "strtod"
                | "strtof"
        )
}

/// Only accept concrete scalar C99 types for `--c-valid` signatures and locals.
/// Struct/pointer names (like `Packet *`) return `None` so byte-offset memory
/// arithmetic stays valid C99 `uintptr_t`.
pub(crate) fn sanitize_c99_scalar_type(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    const SCALARS: &[&str] = &[
        "uint8_t",
        "int8_t",
        "uint16_t",
        "int16_t",
        "uint32_t",
        "int32_t",
        "uint64_t",
        "int64_t",
        "uintptr_t",
        "intptr_t",
        "size_t",
        "bool",
        "float",
        "double",
    ];
    SCALARS.contains(&trimmed).then(|| trimmed.to_owned())
}

fn sanitize_comment(raw: &str) -> String {
    raw.trim().replace("*/", "* /").replace(['\n', '\r'], " ")
}

fn is_c_keyword(s: &str) -> bool {
    matches!(
        s,
        "auto"
            | "break"
            | "case"
            | "char"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "extern"
            | "float"
            | "for"
            | "goto"
            | "if"
            | "inline"
            | "int"
            | "long"
            | "register"
            | "restrict"
            | "return"
            | "short"
            | "signed"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "typedef"
            | "union"
            | "unsigned"
            | "void"
            | "volatile"
            | "while"
            | "bool"
            | "true"
            | "false"
            | "uint8_t"
            | "uint16_t"
            | "uint32_t"
            | "uint64_t"
            | "int8_t"
            | "int16_t"
            | "int32_t"
            | "int64_t"
            | "uintptr_t"
    )
}
