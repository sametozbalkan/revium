//! R4.18.6 C-like rendering helpers for scalar SSE/FP operations and IEEE-754 predicates.
use super::*;
use crate::semantics::ir::{FloatBinOp, FloatPred};

fn bin_sym(op: FloatBinOp) -> &'static str {
    match op {
        FloatBinOp::Add => "+",
        FloatBinOp::Sub => "-",
        FloatBinOp::Mul => "*",
        FloatBinOp::Div => "/",
    }
}

fn fmt_f64(bits: u64) -> String {
    let v = f64::from_bits(bits);
    if v.is_nan() {
        return "nan(\"\")".into();
    }
    if v.is_infinite() {
        return if v.is_sign_negative() {
            "-INFINITY".into()
        } else {
            "INFINITY".into()
        };
    }
    if v == 0.0 {
        return if v.is_sign_negative() {
            "-0.0".into()
        } else {
            "0.0".into()
        };
    }
    let s = format!("{v}");
    if s.contains('.') || s.contains('e') || s.contains('E') {
        s
    } else {
        format!("{s}.0")
    }
}

fn fmt_f32(bits: u32) -> String {
    let v = f32::from_bits(bits);
    if v.is_nan() {
        return "nanf(\"\")".into();
    }
    if v.is_infinite() {
        return if v.is_sign_negative() {
            "-INFINITY".into()
        } else {
            "INFINITY".into()
        };
    }
    if v == 0.0 {
        return if v.is_sign_negative() {
            "-0.0f".into()
        } else {
            "0.0f".into()
        };
    }
    let s = format!("{v}");
    if s.contains('.') || s.contains('e') || s.contains('E') {
        format!("{s}f")
    } else {
        format!("{s}.0f")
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

fn fmt_fp_pred(pred: FloatPred, lhs: &str, rhs: &str) -> String {
    match pred {
        FloatPred::Gt => format!("({lhs} > {rhs})"),
        FloatPred::Ge => format!("({lhs} >= {rhs})"),
        FloatPred::LtOrUnordered => format!("(({lhs} < {rhs}) || is_unordered({lhs}, {rhs}))"),
        FloatPred::LeOrUnordered => format!("(({lhs} <= {rhs}) || is_unordered({lhs}, {rhs}))"),
        FloatPred::EqOrUnordered => format!("(({lhs} == {rhs}) || is_unordered({lhs}, {rhs}))"),
        FloatPred::NeOrOrdered => format!("(({lhs} != {rhs}) && is_ordered({lhs}, {rhs}))"),
        FloatPred::Unordered => format!("is_unordered({lhs}, {rhs})"),
        FloatPred::Ordered => format!("is_ordered({lhs}, {rhs})"),
    }
}

pub(super) fn render(
    op: Op<Use>,
    word: &impl Fn(Use) -> String,
    raw: &impl Fn(Use) -> String,
) -> Option<String> {
    use Op::*;
    Some(match op {
        FloatCopy32(x) | FloatCopy64(x) => raw(x),
        FloatZero32 => "0.0f".into(),
        FloatZero64 => "0.0".into(),
        FloatConst32 { bits, .. } => fmt_f32(bits),
        FloatConst64 { bits, .. } => fmt_f64(bits),
        // IEEE-754 soundness: always render explicit binary operation (never fold `x - x` to `0.0`).
        FloatBin32(op, lhs, rhs) | FloatBin64(op, lhs, rhs) => {
            format!("({} {} {})", raw(lhs), bin_sym(op), raw(rhs))
        }
        FloatBinConst32 { op, lhs, bits, .. } => {
            format!("({} {} {})", raw(lhs), bin_sym(op), fmt_f32(bits))
        }
        FloatBinConst64 { op, lhs, bits, .. } => {
            format!("({} {} {})", raw(lhs), bin_sym(op), fmt_f64(bits))
        }
        FloatFieldLoad {
            base,
            offset,
            double,
        } => {
            let fn_name = if double { "read_f64" } else { "read_f32" };
            format!("{fn_name}({})", fmt_addr(&raw(base), offset))
        }
        FloatBinField {
            op,
            lhs,
            base,
            offset,
            double,
        } => {
            let fn_name = if double { "read_f64" } else { "read_f32" };
            format!(
                "({} {} {fn_name}({}))",
                raw(lhs),
                bin_sym(op),
                fmt_addr(&raw(base), offset)
            )
        }
        FloatFieldStore {
            base,
            offset,
            source,
            double,
        } => {
            let fn_name = if double { "store_f64" } else { "store_f32" };
            format!(
                "{fn_name}({}, {})",
                fmt_addr(&raw(base), offset),
                raw(source)
            )
        }
        FloatStoreStack {
            offset,
            source,
            double,
        } => {
            let fn_name = if double { "store_f64" } else { "store_f32" };
            format!("{fn_name}(rsp{offset:+}, {})", raw(source))
        }
        FloatReloadStack {
            offset,
            base,
            source,
            double,
        } => {
            let fn_name = if double { "read_f64" } else { "read_f32" };
            format!(
                "{fn_name}({}, {})",
                raw(source),
                i64::from(offset) - i64::from(base)
            )
        }
        FloatFromInt {
            src,
            src_wide,
            dst_double,
        } => {
            let dst_ty = if dst_double { "double" } else { "float" };
            let (src_ty, s) = if src_wide {
                ("int64_t", raw(src))
            } else {
                ("int32_t", word(src))
            };
            format!("({dst_ty})({src_ty}){s}")
        }
        // Explicit truncation helpers for `cvtt*` — never bare `(int32_t)x` / `(int64_t)x`.
        FloatTruncToInt {
            src,
            src_double,
            dst_wide,
        } => {
            let helper = match (src_double, dst_wide) {
                (true, false) => "cvttsd2si32",
                (true, true) => "cvttsd2si64",
                (false, false) => "cvttss2si32",
                (false, true) => "cvttss2si64",
            };
            format!("{helper}({})", raw(src))
        }
        FloatConvert { src, dst_double } => {
            let dst_ty = if dst_double { "double" } else { "float" };
            format!("({dst_ty}){}", raw(src))
        }
        FloatCmp32 { pred, lhs, rhs } | FloatCmp64 { pred, lhs, rhs } => {
            fmt_fp_pred(pred, &raw(lhs), &raw(rhs))
        }
        FloatCmpConst32 {
            pred, lhs, bits, ..
        } => fmt_fp_pred(pred, &raw(lhs), &fmt_f32(bits)),
        FloatCmpConst64 {
            pred, lhs, bits, ..
        } => fmt_fp_pred(pred, &raw(lhs), &fmt_f64(bits)),
        _ => return None,
    })
}

pub(super) fn render_negated(
    op: Op<Use>,
    allow_equality: bool,
    _word: &impl Fn(Use) -> String,
    raw: &impl Fn(Use) -> String,
) -> Option<String> {
    let (pred, a, b) = match op {
        Op::FloatCmp32 { pred, lhs, rhs } | Op::FloatCmp64 { pred, lhs, rhs } => {
            (pred, raw(lhs), raw(rhs))
        }
        Op::FloatCmpConst32 {
            pred, lhs, bits, ..
        } => (pred, raw(lhs), fmt_f32(bits)),
        Op::FloatCmpConst64 {
            pred, lhs, bits, ..
        } => (pred, raw(lhs), fmt_f64(bits)),
        _ => return None,
    };
    Some(match pred {
        FloatPred::Gt => format!("!({a} > {b})"),
        FloatPred::Ge => format!("!({a} >= {b})"),
        FloatPred::LtOrUnordered => format!("({a} >= {b})"),
        FloatPred::LeOrUnordered => format!("({a} > {b})"),
        FloatPred::EqOrUnordered if allow_equality => {
            format!("(({a} != {b}) && is_ordered({a}, {b}))")
        }
        // Keep exact hardware `ZF` semantics (`a == b || unordered`) without introducing
        // `|| is_unordered`, so compiler NaN-safe equality (`ucomisd; jne; jp`) remains exact.
        FloatPred::NeOrOrdered if allow_equality => {
            format!("!(({a} != {b}) && is_ordered({a}, {b}))")
        }
        FloatPred::Unordered => format!("is_ordered({a}, {b})"),
        FloatPred::Ordered => format!("is_unordered({a}, {b})"),
        _ => return None,
    })
}
