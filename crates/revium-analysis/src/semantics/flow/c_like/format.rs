//! Formatting and loop-step helper functions for C-like pseudocode projection.
use super::*;

pub(super) fn ty(t: Type) -> &'static str {
    match t {
        Type::Word32 => "uint32_t",
        Type::Wide64 => "uint64_t",
        Type::Address64 => "uintptr_t",
        Type::Bool => "bool",
        Type::Float32 => "float",
        Type::Float64 => "double",
    }
}

pub(super) fn variable(b: Binding) -> String {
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

pub(super) fn has_outer_cast(s: &str, cast_prefix: &str) -> bool {
    let Some(rest) = s.strip_prefix(cast_prefix) else {
        return false;
    };
    if !rest.starts_with('(') {
        // Bare identifier/literal cast like `(uint32_t)arg1` or `(uint32_t)read_le64(...)`.
        return !rest.contains(|c: char| {
            matches!(
                c,
                '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^' | '<' | '>' | '=' | '!' | '?' | ' '
            )
        });
    }
    let mut depth = 0usize;
    for (idx, ch) in rest.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return idx + 1 == rest.len();
                }
            }
            _ => {}
        }
    }
    false
}

pub(super) fn wrap_u32_cast(s: String) -> String {
    if has_outer_cast(&s, "(uint32_t)") {
        s
    } else {
        format!("(uint32_t){s}")
    }
}

pub(super) fn wrap_u64_cast(s: String) -> String {
    if has_outer_cast(&s, "(uint64_t)") || has_outer_cast(&s, "(uintptr_t)") {
        s
    } else {
        format!("(uint64_t)({s})")
    }
}

pub(super) fn fmt_step_rhs(
    op: Op<Use>,
    phi_id: usize,
    word: impl Fn(Use) -> String,
    raw: impl Fn(Use) -> String,
) -> Option<(String, String)> {
    let is_self = |u: Use| u == Use::Def(phi_id);
    match op {
        Op::AddImmediate(x, k) if is_self(x) && k != 0 => Some(("+=".to_owned(), format!("{k}u"))),
        Op::SubImmediate(x, k) if is_self(x) && k != 0 => Some(("-=".to_owned(), format!("{k}u"))),
        Op::AddImm64(x, k) if is_self(x) && k != 0 => Some(("+=".to_owned(), format!("{k}ull"))),
        Op::SubImm64(x, k) if is_self(x) && k != 0 => Some(("-=".to_owned(), format!("{k}ull"))),
        Op::Add32(x, y) if is_self(x) && !is_self(y) => Some(("+=".to_owned(), word(y))),
        Op::Add32(x, y) if is_self(y) && !is_self(x) => Some(("+=".to_owned(), word(x))),
        Op::Sub32(x, y) if is_self(x) && !is_self(y) => Some(("-=".to_owned(), word(y))),
        Op::Add64(x, y) if is_self(x) && !is_self(y) => Some(("+=".to_owned(), raw(y))),
        Op::Add64(x, y) if is_self(y) && !is_self(x) => Some(("+=".to_owned(), raw(x))),
        Op::Sub64(x, y) if is_self(x) && !is_self(y) => Some(("-=".to_owned(), raw(y))),
        Op::StackRmwImm32 {
            op: crate::semantics::MemRmwOp::Add,
            prev,
            imm,
            ..
        } if is_self(prev) && imm != 0 => Some(("+=".to_owned(), format!("{imm}u"))),
        Op::StackRmwImm32 {
            op: crate::semantics::MemRmwOp::Sub,
            prev,
            imm,
            ..
        } if is_self(prev) && imm != 0 => Some(("-=".to_owned(), format!("{imm}u"))),
        _ => None,
    }
}

pub(super) fn is_ordering_pred(op: Op<Use>) -> bool {
    matches!(
        op,
        Op::SignedLt32(..)
            | Op::SignedLe32(..)
            | Op::UnsignedLt32(..)
            | Op::UnsignedLe32(..)
            | Op::SignedLtImmediate(..)
            | Op::SignedLeImmediate(..)
            | Op::UnsignedLtImmediate(..)
            | Op::UnsignedLeImmediate(..)
            | Op::SignedLt64(..)
            | Op::SignedLe64(..)
            | Op::UnsignedLt64(..)
            | Op::UnsignedLe64(..)
            | Op::SignedLtImm64(..)
            | Op::SignedLeImm64(..)
            | Op::UnsignedLtImm64(..)
            | Op::UnsignedLeImm64(..)
            | Op::Borrow32(..)
    )
}

pub(super) fn step_rhs_is_loop_invariant(
    op: Op<Use>,
    ind_id: usize,
    loop_defs: &Set<usize>,
    hdr_phi_ids: &Set<usize>,
) -> bool {
    let invariant = |u: Use| match u {
        Use::Input(_) => true,
        Use::Def(id) => !loop_defs.contains(&id) && !hdr_phi_ids.contains(&id),
    };
    let is_self = |u: Use| u == Use::Def(ind_id);
    match op {
        Op::AddImmediate(x, _)
        | Op::SubImmediate(x, _)
        | Op::AddImm64(x, _)
        | Op::SubImm64(x, _) => is_self(x),
        Op::StackRmwImm32 { prev, .. } => is_self(prev),
        Op::Add32(x, y) | Op::Add64(x, y) if is_self(x) => invariant(y),
        Op::Add32(x, y) | Op::Add64(x, y) if is_self(y) => invariant(x),
        Op::Sub32(x, y) | Op::Sub64(x, y) if is_self(x) => invariant(y),
        _ => false,
    }
}

pub(super) fn c_escape_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

pub(super) fn first(n: &Node) -> Span {
    n.marker
        .into_iter()
        .chain(n.frame.first().map(|(s, _, _)| *s))
        .chain(n.padding.first().copied())
        .chain(n.body.first().map(|a| a.source))
        .min_by_key(|s| s.va)
        .unwrap_or(n.end)
}
