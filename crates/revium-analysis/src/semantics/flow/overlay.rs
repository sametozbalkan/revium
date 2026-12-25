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

pub(crate) fn is_reserved_ssa_name(name: &str) -> bool {
    if name == "entry_rsp" || name.starts_with("in_") {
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
