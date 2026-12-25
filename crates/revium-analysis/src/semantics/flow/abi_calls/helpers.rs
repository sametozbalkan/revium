//! Flag-origin tracking, predicate materialization, and branch lowering helpers.
use super::super::super::int_bridge;
use super::super::super::ir::{CmpPred, FloatPred, Narrow, ZF};
use super::super::super::sse;
use super::super::super::stack::COUNT;
use super::super::super::{Op, Span};
use super::super::{Assign, Binding, Exit, Node, Phi, Type, Use, diagnostics, infer};
use anyhow::{Context, Result, bail, ensure};
use iced_x86::ConditionCode;
use std::collections::BTreeSet as Set;

#[derive(Clone, Copy)]
pub(super) enum FlagOrigin {
    Cmp64(Use, Use),
    Cmp32(Use, Use),
    CmpImm64(Use, u64),
    CmpImm32(Use, u32),
    CmpNarrow(Use, Use, Narrow),
    CmpNarrowImm(Use, u16, Narrow),
    Test64(Use, Use),
    Test32(Use, Use),
    TestImm64(Use, u64),
    TestImm32(Use, u32),
    TestNarrow(Use, Use, Narrow),
    TestNarrowImm(Use, u16, Narrow),
    MaskedZero(Use, u8),
    TestFieldImm {
        base: Use,
        offset: i32,
        bits: u8,
        imm: u64,
    },
    TestFieldReg {
        base: Use,
        offset: i32,
        bits: u8,
        reg: Use,
    },
    BitTestImm32(Use, u8),
    BitTestImm64(Use, u8),
    BitTestReg32(Use, Use),
    BitTestReg64(Use, Use),
    FloatCmp32(Use, Use),
    FloatCmp64(Use, Use),
    FloatCmpConst32(Use, Span, u32),
    FloatCmpConst64(Use, Span, u64),
    FieldReg {
        base: Use,
        offset: i32,
        bits: u8,
        reg: Use,
        mem_lhs: bool,
    },
    IndexedReg {
        base: Use,
        index: Use,
        scale: u8,
        disp: i32,
        bits: u8,
        reg: Use,
        mem_lhs: bool,
    },
}

pub(super) fn flag_origin_from_expr(expr: Op<Use>) -> Option<FlagOrigin> {
    use Op::*;
    Some(match expr {
        Equal64(a, b)
        | SignedLt64(a, b)
        | SignedLe64(a, b)
        | UnsignedLt64(a, b)
        | UnsignedLe64(a, b)
        | SubSignLtZero64(a, b) => FlagOrigin::Cmp64(a, b),
        Equal32(a, b)
        | SignedLt32(a, b)
        | SignedLe32(a, b)
        | UnsignedLt32(a, b)
        | UnsignedLe32(a, b)
        | SubSignLtZero32(a, b) => FlagOrigin::Cmp32(a, b),
        EqualImm64(a, k)
        | SignedLtImm64(a, k)
        | SignedLeImm64(a, k)
        | UnsignedLtImm64(a, k)
        | UnsignedLeImm64(a, k) => FlagOrigin::CmpImm64(a, k),
        EqualImmediate(a, k)
        | SignedLtImmediate(a, k)
        | SignedLeImmediate(a, k)
        | UnsignedLtImmediate(a, k)
        | UnsignedLeImmediate(a, k) => FlagOrigin::CmpImm32(a, k),
        CompareNarrow(a, b, w) | UnsignedLtNarrow(a, b, w) => FlagOrigin::CmpNarrow(a, b, w),
        CompareNarrowImm(a, k, w) => FlagOrigin::CmpNarrowImm(a, k, w),
        Test64(a, b) => FlagOrigin::Test64(a, b),
        Test32(a, b) => FlagOrigin::Test32(a, b),
        SignLtZero32(a) => FlagOrigin::Test32(a, a),
        SignLtZero64(a) => FlagOrigin::Test64(a, a),
        TestByte(a, b) => FlagOrigin::TestNarrow(a, b, Narrow::Byte),
        TestImm64(a, k) | TestImm64Sign(a, k) => FlagOrigin::TestImm64(a, k),
        TestImm32(a, k) | TestImm32Sign(a, k) => FlagOrigin::TestImm32(a, k),
        TestNarrow(a, b, w) | TestNarrowSign(a, b, w) => FlagOrigin::TestNarrow(a, b, w),
        TestNarrowImm(a, k, w) | TestNarrowImmSign(a, k, w) => FlagOrigin::TestNarrowImm(a, k, w),
        MaskedZero(a, m) => FlagOrigin::MaskedZero(a, m),
        TestFieldImm {
            base,
            offset,
            bits,
            imm,
            ..
        } => FlagOrigin::TestFieldImm {
            base,
            offset,
            bits,
            imm,
        },
        TestFieldReg {
            base,
            offset,
            bits,
            reg,
            ..
        } => FlagOrigin::TestFieldReg {
            base,
            offset,
            bits,
            reg,
        },
        BitTestImm32(a, bit) => FlagOrigin::BitTestImm32(a, bit),
        BitTestImm64(a, bit) => FlagOrigin::BitTestImm64(a, bit),
        BitTestReg32(a, bit) => FlagOrigin::BitTestReg32(a, bit),
        BitTestReg64(a, bit) => FlagOrigin::BitTestReg64(a, bit),
        FloatCmp32 { lhs, rhs, .. } => FlagOrigin::FloatCmp32(lhs, rhs),
        FloatCmp64 { lhs, rhs, .. } => FlagOrigin::FloatCmp64(lhs, rhs),
        FloatCmpConst32 {
            lhs, span, bits, ..
        } => FlagOrigin::FloatCmpConst32(lhs, span, bits),
        FloatCmpConst64 {
            lhs, span, bits, ..
        } => FlagOrigin::FloatCmpConst64(lhs, span, bits),
        FieldEqualReg {
            base,
            offset,
            bits,
            reg,
            mem_lhs,
            ..
        } => FlagOrigin::FieldReg {
            base,
            offset,
            bits,
            reg,
            mem_lhs,
        },
        IndexedEqualReg {
            base,
            index,
            scale,
            disp,
            bits,
            reg,
            mem_lhs,
            ..
        } => FlagOrigin::IndexedReg {
            base,
            index,
            scale,
            disp,
            bits,
            reg,
            mem_lhs,
        },
        _ => return None,
    })
}

pub(super) fn materialize_pred(origin: FlagOrigin, pred: CmpPred) -> Option<Op<Use>> {
    use Op::*;
    Some(match origin {
        FlagOrigin::Cmp64(a, b) => match pred {
            CmpPred::Eq => Equal64(a, b),
            CmpPred::SignedLt => SignedLt64(a, b),
            CmpPred::SignedLe => SignedLe64(a, b),
            CmpPred::UnsignedLt => UnsignedLt64(a, b),
            CmpPred::UnsignedLe => UnsignedLe64(a, b),
            CmpPred::SubSignNeg => SubSignLtZero64(a, b),
        },
        FlagOrigin::Cmp32(a, b) => match pred {
            CmpPred::Eq => Equal32(a, b),
            CmpPred::SignedLt => SignedLt32(a, b),
            CmpPred::SignedLe => SignedLe32(a, b),
            CmpPred::UnsignedLt => UnsignedLt32(a, b),
            CmpPred::UnsignedLe => UnsignedLe32(a, b),
            CmpPred::SubSignNeg => SubSignLtZero32(a, b),
        },
        FlagOrigin::CmpImm64(a, k) => match pred {
            CmpPred::Eq => EqualImm64(a, k),
            CmpPred::SignedLt => SignedLtImm64(a, k),
            CmpPred::SignedLe => SignedLeImm64(a, k),
            CmpPred::UnsignedLt => UnsignedLtImm64(a, k),
            CmpPred::UnsignedLe => UnsignedLeImm64(a, k),
            CmpPred::SubSignNeg => return None,
        },
        FlagOrigin::CmpImm32(a, k) => match pred {
            CmpPred::Eq => EqualImmediate(a, k),
            CmpPred::SignedLt => SignedLtImmediate(a, k),
            CmpPred::SignedLe => SignedLeImmediate(a, k),
            CmpPred::UnsignedLt => UnsignedLtImmediate(a, k),
            CmpPred::UnsignedLe => UnsignedLeImmediate(a, k),
            CmpPred::SubSignNeg => return None,
        },
        FlagOrigin::CmpNarrow(a, b, w) => match pred {
            CmpPred::Eq => CompareNarrow(a, b, w),
            CmpPred::UnsignedLt => UnsignedLtNarrow(a, b, w),
            _ => return None,
        },
        FlagOrigin::CmpNarrowImm(a, k, w) => match pred {
            CmpPred::Eq => CompareNarrowImm(a, k, w),
            _ => return None,
        },
        FlagOrigin::Test64(a, b) if a == b => match pred {
            CmpPred::Eq => Test64(a, b),
            CmpPred::SubSignNeg | CmpPred::SignedLt => SignLtZero64(a),
            CmpPred::SignedLe => SignedLeImm64(a, 0),
            _ => return None,
        },
        FlagOrigin::Test32(a, b) if a == b => match pred {
            CmpPred::Eq => Test32(a, b),
            CmpPred::SubSignNeg | CmpPred::SignedLt => SignLtZero32(a),
            CmpPred::SignedLe => SignedLeImmediate(a, 0),
            _ => return None,
        },
        FlagOrigin::Test64(..) | FlagOrigin::Test32(..) => return None,
        FlagOrigin::TestImm64(a, k) => match pred {
            CmpPred::Eq => TestImm64(a, k),
            CmpPred::SubSignNeg | CmpPred::SignedLt => TestImm64Sign(a, k),
            _ => return None,
        },
        FlagOrigin::TestImm32(a, k) => match pred {
            CmpPred::Eq => TestImm32(a, k),
            CmpPred::SubSignNeg | CmpPred::SignedLt => TestImm32Sign(a, k),
            _ => return None,
        },
        FlagOrigin::TestNarrow(a, b, w) => match pred {
            CmpPred::Eq => TestNarrow(a, b, w),
            CmpPred::SubSignNeg | CmpPred::SignedLt => TestNarrowSign(a, b, w),
            _ => return None,
        },
        FlagOrigin::TestNarrowImm(a, k, w) => match pred {
            CmpPred::Eq => TestNarrowImm(a, k, w),
            CmpPred::SubSignNeg | CmpPred::SignedLt => TestNarrowImmSign(a, k, w),
            _ => return None,
        },
        FlagOrigin::MaskedZero(a, m) => match pred {
            CmpPred::Eq => MaskedZero(a, m),
            CmpPred::SubSignNeg | CmpPred::SignedLt => {
                TestNarrowImmSign(a, u16::from(m), Narrow::Byte)
            }
            _ => return None,
        },
        FlagOrigin::TestFieldImm {
            base,
            offset,
            bits,
            imm,
        } => match pred {
            CmpPred::Eq => TestFieldImm {
                base,
                offset,
                bits,
                imm,
                sign: false,
            },
            CmpPred::SubSignNeg | CmpPred::SignedLt => TestFieldImm {
                base,
                offset,
                bits,
                imm,
                sign: true,
            },
            _ => return None,
        },
        FlagOrigin::TestFieldReg {
            base,
            offset,
            bits,
            reg,
        } => match pred {
            CmpPred::Eq => TestFieldReg {
                base,
                offset,
                bits,
                reg,
                sign: false,
            },
            CmpPred::SubSignNeg | CmpPred::SignedLt => TestFieldReg {
                base,
                offset,
                bits,
                reg,
                sign: true,
            },
            _ => return None,
        },
        FlagOrigin::BitTestImm32(a, bit) => match pred {
            CmpPred::UnsignedLt => BitTestImm32(a, bit),
            _ => return None,
        },
        FlagOrigin::BitTestImm64(a, bit) => match pred {
            CmpPred::UnsignedLt => BitTestImm64(a, bit),
            _ => return None,
        },
        FlagOrigin::BitTestReg32(a, bit) => match pred {
            CmpPred::UnsignedLt => BitTestReg32(a, bit),
            _ => return None,
        },
        FlagOrigin::BitTestReg64(a, bit) => match pred {
            CmpPred::UnsignedLt => BitTestReg64(a, bit),
            _ => return None,
        },
        FlagOrigin::FloatCmp32(..)
        | FlagOrigin::FloatCmp64(..)
        | FlagOrigin::FloatCmpConst32(..)
        | FlagOrigin::FloatCmpConst64(..) => return None,
        FlagOrigin::FieldReg {
            base,
            offset,
            bits,
            reg,
            mem_lhs,
        } => FieldEqualReg {
            base,
            offset,
            bits,
            reg,
            mem_lhs,
            cmp: pred,
        },
        FlagOrigin::IndexedReg {
            base,
            index,
            scale,
            disp,
            bits,
            reg,
            mem_lhs,
        } => IndexedEqualReg {
            base,
            index,
            scale,
            disp,
            bits,
            reg,
            mem_lhs,
            cmp: pred,
        },
    })
}

pub(super) fn materialize_fp_pred(origin: FlagOrigin, pred: FloatPred) -> Option<Op<Use>> {
    match origin {
        FlagOrigin::FloatCmp32(lhs, rhs) => Some(Op::FloatCmp32 { pred, lhs, rhs }),
        FlagOrigin::FloatCmp64(lhs, rhs) => Some(Op::FloatCmp64 { pred, lhs, rhs }),
        FlagOrigin::FloatCmpConst32(lhs, span, bits) => Some(Op::FloatCmpConst32 {
            pred,
            lhs,
            span,
            bits,
        }),
        FlagOrigin::FloatCmpConst64(lhs, span, bits) => Some(Op::FloatCmpConst64 {
            pred,
            lhs,
            span,
            bits,
        }),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn lower_inherited_jcc_node(
    start: u64,
    jcc_span: Span,
    cc: ConditionCode,
    taken: u64,
    other: u64,
    flag_origin: Option<FlagOrigin>,
    dominators: Set<u64>,
    phis: Vec<Phi>,
    bindings: &mut Vec<Binding>,
) -> Result<(Node, Use, FlagOrigin)> {
    let origin = flag_origin
        .ok_or_else(|| diagnostics::stop_at(jcc_span.va, "unknown inherited branch condition"))?;
    let (expr, on_true) = if matches!(
        origin,
        FlagOrigin::FloatCmp32(..)
            | FlagOrigin::FloatCmp64(..)
            | FlagOrigin::FloatCmpConst32(..)
            | FlagOrigin::FloatCmpConst64(..)
    ) {
        let (pred, on_true) = sse::ucomi_cc_to_pred(cc).ok_or_else(|| {
            diagnostics::stop_at(jcc_span.va, "unsupported inherited float condition")
        })?;
        let expr = materialize_fp_pred(origin, pred).ok_or_else(|| {
            diagnostics::stop_at(jcc_span.va, "cannot materialize float branch predicate")
        })?;
        (expr, on_true)
    } else {
        let (pred, on_true) = int_bridge::cc_to_pred(cc).ok_or_else(|| {
            diagnostics::stop_at(jcc_span.va, "unsupported inherited branch condition")
        })?;
        let expr = materialize_pred(origin, pred).ok_or_else(|| {
            diagnostics::stop_at(jcc_span.va, "cannot materialize inherited branch predicate")
        })?;
        (expr, on_true)
    };
    let output = Binding {
        id: bindings.len(),
        slot: ZF,
        ty: diagnostics::at_site(infer(expr), jcc_span.va)?,
    };
    bindings.push(output);
    let cond = Use::Def(output.id);
    let (yes, no) = if on_true {
        (taken, other)
    } else {
        (other, taken)
    };
    let node = Node {
        padding: vec![],
        frame: vec![],
        marker: None,
        start,
        dominators,
        phis,
        body: vec![Assign {
            output,
            source: jcc_span,
            expr,
        }],
        exit: Exit::If {
            condition: cond,
            yes,
            no,
        },
        end: jcc_span,
    };
    Ok((node, cond, origin))
}

#[allow(clippy::too_many_arguments)]
fn emit_bool_branch(
    expr: Op<Use>,
    source: Span,
    on_true: bool,
    taken: u64,
    other: u64,
    flag: &mut Option<Use>,
    flag_origin: &mut Option<FlagOrigin>,
    bindings: &mut Vec<Binding>,
    body: &mut Vec<Assign>,
) -> Exit {
    let output = Binding {
        id: bindings.len(),
        slot: ZF,
        ty: Type::Bool,
    };
    bindings.push(output);
    body.push(Assign {
        output,
        source,
        expr,
    });
    *flag = None;
    *flag_origin = None;
    let (yes, no) = if on_true {
        (taken, other)
    } else {
        (other, taken)
    };
    Exit::If {
        condition: Use::Def(output.id),
        yes,
        no,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn lower_branch_step(
    raw: Op<super::super::super::Slot>,
    source: Span,
    state: &[Use; COUNT],
    clobbered: u16,
    flag: &mut Option<Use>,
    flag_origin: &mut Option<FlagOrigin>,
    bindings: &mut Vec<Binding>,
    used_defs: &mut Set<usize>,
    body: &mut Vec<Assign>,
) -> Result<Exit> {
    match raw {
        Op::Branch {
            on_equal,
            taken,
            other,
            ..
        } => {
            let (yes, no) = if on_equal {
                (taken, other)
            } else {
                (other, taken)
            };
            Ok(Exit::If {
                condition: flag.context("unknown zero flag")?,
                yes,
                no,
            })
        }
        Op::CarryBranch {
            on_carry,
            taken,
            other,
            ..
        } => {
            let (yes, no) = if on_carry {
                (taken, other)
            } else {
                (other, taken)
            };
            Ok(Exit::If {
                condition: flag.context("unknown carry flag")?,
                yes,
                no,
            })
        }
        Op::FloatCmpBranch {
            pred,
            on_true,
            taken,
            other,
            ..
        } => {
            let condition = if let Some(origin) = *flag_origin
                && let Some(expr) = materialize_fp_pred(origin, pred)
            {
                if let Some(Use::Def(fid)) = *flag
                    && !used_defs.contains(&fid)
                    && let Some(idx) = body.iter().position(|a| a.output.id == fid)
                    && matches!(
                        body[idx].expr,
                        Op::FloatCmp32 { .. }
                            | Op::FloatCmp64 { .. }
                            | Op::FloatCmpConst32 { .. }
                            | Op::FloatCmpConst64 { .. }
                    )
                {
                    body[idx].expr = expr;
                    Use::Def(fid)
                } else {
                    let output = Binding {
                        id: bindings.len(),
                        slot: ZF,
                        ty: Type::Bool,
                    };
                    bindings.push(output);
                    body.push(Assign {
                        output,
                        source,
                        expr,
                    });
                    let cond = Use::Def(output.id);
                    *flag = Some(cond);
                    cond
                }
            } else {
                flag.context("unknown float flag")?
            };
            if let Use::Def(id) = condition {
                used_defs.insert(id);
            }
            let (yes, no) = if on_true {
                (taken, other)
            } else {
                (other, taken)
            };
            Ok(Exit::If { condition, yes, no })
        }
        Op::CmpBranch {
            pred,
            on_true,
            taken,
            other,
            ..
        } => {
            let origin = flag_origin.context("unknown comparison origin")?;
            let expr = materialize_pred(origin, pred)
                .context("cannot materialize derived branch predicate")?;
            let output = Binding {
                id: bindings.len(),
                slot: ZF,
                ty: infer(expr)?,
            };
            bindings.push(output);
            expr.map(|v| {
                if let Use::Def(id) = v {
                    used_defs.insert(id);
                }
            });
            body.push(Assign {
                output,
                source,
                expr,
            });
            let cond = Use::Def(output.id);
            *flag = Some(cond);
            let (yes, no) = if on_true {
                (taken, other)
            } else {
                (other, taken)
            };
            Ok(Exit::If {
                condition: cond,
                yes,
                no,
            })
        }
        Op::ResultBranch {
            word,
            on_equal,
            taken,
            other,
        } => {
            ensure!(
                (clobbered & (1u16 << word.0)) == 0,
                "use of call-clobbered register"
            );
            Ok(emit_bool_branch(
                Op::IsZero(state[word.0 as usize]),
                source,
                on_equal,
                taken,
                other,
                flag,
                flag_origin,
                bindings,
                body,
            ))
        }
        Op::ResultBranch64 {
            word,
            on_equal,
            taken,
            other,
        } => {
            ensure!(
                (clobbered & (1u16 << word.0)) == 0,
                "use of call-clobbered register"
            );
            Ok(emit_bool_branch(
                Op::EqualImm64(state[word.0 as usize], 0),
                source,
                on_equal,
                taken,
                other,
                flag,
                flag_origin,
                bindings,
                body,
            ))
        }
        Op::SignBranch64 {
            word,
            on_negative,
            taken,
            other,
        } => {
            ensure!(
                (clobbered & (1u16 << word.0)) == 0,
                "use of call-clobbered register"
            );
            Ok(emit_bool_branch(
                Op::SignLtZero64(state[word.0 as usize]),
                source,
                on_negative,
                taken,
                other,
                flag,
                flag_origin,
                bindings,
                body,
            ))
        }
        Op::OverflowBranch {
            on_overflow,
            taken,
            other,
            ..
        } => {
            let Some(prev) = body.last() else {
                bail!("missing multiplication");
            };
            let Op::Mul64(a, b) = prev.expr else {
                bail!("missing Mul64 before overflow branch");
            };
            Ok(emit_bool_branch(
                Op::MulOverflow64(a, b),
                source,
                on_overflow,
                taken,
                other,
                flag,
                flag_origin,
                bindings,
                body,
            ))
        }
        Op::BorrowBranch {
            on_borrow,
            taken,
            other,
            ..
        } => {
            let Some(prev) = body.last() else {
                bail!("missing subtraction");
            };
            let Op::Sub32(x, y) = prev.expr else {
                bail!("missing subtraction");
            };
            let prev_id = Use::Def(prev.output.id);
            Ok(emit_bool_branch(
                Op::Borrow32(prev_id, x, y),
                source,
                on_borrow,
                taken,
                other,
                flag,
                flag_origin,
                bindings,
                body,
            ))
        }
        _ => unreachable!(),
    }
}
