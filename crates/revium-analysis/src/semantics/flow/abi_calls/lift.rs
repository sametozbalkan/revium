//! Per-block ABI lifting and standalone `jcc` inheritance tracking.
use super::super::super::int_bridge;
use super::super::super::ir::ZF;
use super::super::super::sse;
use super::super::super::{FrameOp, Op, Slot, Span, Step, Stop, Trace, Value, Width, stack};
use super::super::abi_frame::{AbiFramePlan, StackAction};
use super::super::{
    Assign, Binding, Use, check_loop_write, cycle, diagnostics, infer, switch_lower,
};
use super::helpers::{FlagOrigin, flag_origin_from_expr};
use crate::Image;
use crate::structure::{Block, Structure};
use anyhow::{Context, Result, bail, ensure};
use iced_x86::{Code, ConditionCode, Decoder, DecoderOptions};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

pub(super) struct LiftedCaller {
    pub(super) traces: Map<u64, Trace>,
    pub(super) inherited_jcc: Map<u64, (Span, ConditionCode, u64, u64)>,
    pub(super) call_targets: Set<u64>,
}

/// 3. Lift caller-only blocks using the normalized ABI frame plan.
///
/// Track single-block standalone `jcc` continuations (e.g. `cmp; jb; je` or `js; jg; jle`)
/// preserving their exact `ConditionCode` to materialize a fresh typed predicate.
#[allow(clippy::too_many_arguments)]
pub(super) fn lift_caller_blocks(
    image: &Image<'_>,
    graph: &Structure,
    block_map: &Map<u64, &Block>,
    caller_set: &Set<u64>,
    switches: &Map<u64, (switch_lower::LoweredSwitch, bool)>,
    frame: &AbiFramePlan,
    import_slots: &Map<u64, String>,
    tail_vas: &Set<u64>,
    bounded_indirect_sites: &Map<u64, Vec<u64>>,
    pe: bool,
    cancelled: &dyn Fn() -> bool,
) -> Result<LiftedCaller> {
    let mut traces = Map::new();
    let mut inherited_jcc: Map<u64, (Span, ConditionCode, u64, u64)> = Map::new();
    let mut call_targets = Set::new();
    for (lift_idx, &va) in caller_set.iter().enumerate() {
        if lift_idx.is_multiple_of(64) && cancelled() {
            return Err(diagnostics::stop_no_site("analysis cancelled"));
        }
        let block = block_map[&va];
        if block.start == block.last && !switches.contains_key(&va) {
            let line = &graph.lines[&block.start];
            let ins = Decoder::with_ip(64, &line.bytes, line.va, DecoderOptions::NONE).decode();
            if ins.is_jcc_short_or_near() {
                let cc = ins.condition_code();
                if int_bridge::cc_to_pred(cc).is_none() && sse::ucomi_cc_to_pred(cc).is_none() {
                    return Err(diagnostics::stop_at(
                        line.va,
                        format!("unsupported inherited jcc condition at {:#x}", line.va),
                    ));
                }
                inherited_jcc.insert(
                    va,
                    (
                        Span {
                            va: line.va,
                            file: line.file,
                            len: line.bytes.len() as u8,
                        },
                        cc,
                        ins.near_branch_target(),
                        ins.next_ip(),
                    ),
                );
                continue;
            }
        }
        let skip_vas = switches.get(&va).map(|(sw, _)| &sw.dispatch_vas);
        let trace = diagnostics::at_site(
            lift_caller_block(
                image,
                graph,
                block,
                frame,
                import_slots,
                tail_vas,
                bounded_indirect_sites,
                skip_vas,
                pe,
            ),
            va,
        )?;
        if !trace.valid() && !(skip_vas.is_some() && trace.steps.is_empty() && trace.skipped == 0) {
            return Err(diagnostics::stop_at(va, "invalid caller trace"));
        }
        for step in &trace.steps {
            if matches!(step.raw, Op::Opaque(_)) {
                return Err(diagnostics::stop_at(
                    step.source.va,
                    format!("opaque effect at {:#x}", step.source.va),
                ));
            }
            if let Op::DirectCall(t) = step.raw {
                if caller_set.contains(&t) {
                    return Err(diagnostics::stop_at(
                        step.source.va,
                        format!("direct recursive call at {:#x}", step.source.va),
                    ));
                }
                call_targets.insert(t);
            }
        }
        traces.insert(va, trace);
    }
    Ok(LiftedCaller {
        traces,
        inherited_jcc,
        call_targets,
    })
}

#[allow(clippy::too_many_arguments)]
fn lift_caller_block(
    image: &Image<'_>,
    graph: &Structure,
    block: &Block,
    frame: &AbiFramePlan,
    import_slots: &Map<u64, String>,
    tail_vas: &Set<u64>,
    bounded_indirect_sites: &Map<u64, Vec<u64>>,
    skip_vas: Option<&Set<u64>>,
    pe: bool,
) -> Result<Trace> {
    let mut trace = Trace::default();
    let mut last = [None; stack::COUNT];
    let mut words = [false; 16];
    let mut remainder_unknown = false;
    let mut slots = stack::Slots::default();
    let external_stack = block.start != graph.root;
    let mut info_factory = iced_x86::InstructionInfoFactory::new();

    for (_, line) in graph.lines.range(block.start..=block.last) {
        if skip_vas.is_some_and(|set| set.contains(&line.va)) {
            continue;
        }
        if trace.steps.last().is_some_and(|s| s.raw.ends_region()) {
            trace.skipped += 1;
            continue;
        }
        let source = Span {
            va: line.va,
            file: line.file,
            len: line.bytes.len() as u8,
        };
        let mut ins = Decoder::with_ip(64, &line.bytes, line.va, DecoderOptions::NONE).decode();
        if ins.is_invalid() || ins.len() != line.bytes.len() {
            return Err(diagnostics::stop_at(line.va, "source width mismatch"));
        }
        let (destination, raw) =
            if ins.code() == Code::Endbr64 && line.bytes == [0xf3, 0x0f, 0x1e, 0xfa] {
                if graph.functions.contains_key(&line.va) {
                    (None, Op::EntryMarker)
                } else {
                    (None, Op::Padding)
                }
            } else if let Some(&act) = frame.actions.get(&line.va) {
                match act {
                    StackAction::Frame {
                        action,
                        before,
                        after,
                    } => (
                        None,
                        Op::Frame {
                            action,
                            before,
                            after,
                            closed: true,
                        },
                    ),
                    StackAction::PushArg { .. } => {
                        let op = if ins.code() == Code::Push_r64 {
                            Op::PushArg {
                                source: Some(Slot(ins.op0_register().number() as u8)),
                                imm: None,
                            }
                        } else {
                            let imm = if ins.code() == Code::Pushq_imm8 {
                                ins.immediate8to64() as u64
                            } else {
                                ins.immediate32to64() as u64
                            };
                            Op::PushArg {
                                source: None,
                                imm: Some(imm),
                            }
                        };
                        (Some(stack::FIELD_WRITE), op)
                    }
                    StackAction::PopCleanup { reg, before, after } => (
                        None,
                        Op::Frame {
                            action: FrameOp::PopScratch(reg.number() as u8),
                            before,
                            after,
                            closed: true,
                        },
                    ),
                }
            } else if !frame.normalize(line.va, &mut ins) {
                (None, Op::Opaque(Stop::UnknownStack))
            } else if matches!(ins.code(), Code::Nopd | Code::Nopq | Code::Nopw)
                && !ins.has_lock_prefix()
                && !ins.has_segment_prefix()
                && !ins.has_rep_prefix()
                && !ins.has_repne_prefix()
            {
                (None, Op::Padding)
            } else if crate::functions::is_hardware_trap(&ins, pe) {
                (None, Op::Trap)
            } else if tail_vas.contains(&line.va)
                && matches!(ins.code(), Code::Jmp_rel8_64 | Code::Jmp_rel32_64)
            {
                (None, Op::Jump(ins.near_branch_target()))
            } else if let Some(targets) = bounded_indirect_sites.get(&line.va)
                && !targets.is_empty()
            {
                (None, Op::DirectCall(targets[0]))
            } else {
                let llil_op =
                    crate::semantics::llil::lift_decoded(&ins, source, false, &mut info_factory);
                image.lift_step_extended(
                    &ins,
                    &llil_op,
                    &mut trace,
                    &words,
                    last[16],
                    &slots,
                    external_stack,
                    true,
                    true,
                    import_slots,
                )
            };

        let self_zero_rem = matches!(
            raw,
            Op::Xor32(a, b) | Op::Sub32(a, b) | Op::Xor64(a, b) | Op::Sub64(a, b)
                if a == b && a == Slot(2)
        );
        let mut reads_remainder = false;
        if !self_zero_rem {
            raw.map(|s| reads_remainder |= s == Slot(2));
        }
        let (destination, raw) = if remainder_unknown && reads_remainder {
            (None, Op::Opaque(Stop::UnknownRemainder))
        } else {
            (destination, raw)
        };
        if matches!(raw, Op::Quotient32(..) | Op::Mul64(..) | Op::Div64(..)) {
            remainder_unknown = true;
            words[2] = false;
        } else if matches!(raw, Op::ScaleRemainder(..)) || destination == Some(Slot(2)) {
            remainder_unknown = false;
        }
        let (destination, raw) = if slots.accept(raw, destination, trace.steps.len()) {
            (destination, raw)
        } else {
            (None, Op::Opaque(Stop::MemoryConflict))
        };
        let ssa = raw.map(|r| last[r.0 as usize].unwrap_or(Value::Input(r)));
        if raw.flags_unknown() {
            last[16] = None;
        }
        let definition = destination.map(|slot| {
            let i = trace.steps.len();
            if slot.0 < 16 {
                words[slot.0 as usize] =
                    ins.op0_register().is_gpr32() || matches!(raw, Op::Upper32(_));
            }
            last[slot.0 as usize] = Some(Value::Definition(i));
            i
        });
        trace.steps.push(Step {
            source,
            destination,
            raw,
            ssa,
            definition,
        });
    }
    Ok(trace)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn lower_raw_step(
    raw: Op<Slot>,
    slot: Slot,
    source: Span,
    start: u64,
    cycles: &[cycle::Cycle],
    escaped_all: bool,
    escaped_min_offset: Option<i32>,
    promotable: &Map<u8, stack::SlotAccess>,
    stack: &mut stack::Slots,
    state: &mut [Use; stack::COUNT],
    clobbered: &mut u16,
    xmm_clobbered: &mut u16,
    flag: &mut Option<Use>,
    flag_origin: &mut Option<FlagOrigin>,
    bindings: &mut Vec<Binding>,
    used_defs: &mut Set<usize>,
    body: &mut Vec<Assign>,
) -> Result<()> {
    let mut barrier_reload: Option<(i32, Width, usize)> = None;
    let raw = match raw {
        Op::StackInput { offset, width } => {
            if let Some((base, _)) = stack.load(offset, width) {
                let source = stack::slot(base).context("invalid stack offset")?;
                if stack::is_xmm(slot) {
                    Op::FloatReloadStack {
                        offset,
                        base,
                        source,
                        double: width == Width::Qword,
                    }
                } else {
                    Op::Reload {
                        offset,
                        base,
                        source,
                        width,
                    }
                }
            } else if !stack::is_xmm(slot)
                && (escaped_all
                    || escaped_min_offset.is_some_and(|min_off| {
                        i64::from(offset) + i64::from(width.size()) > i64::from(min_off)
                    }))
                && let Some(barrier_id) = stack.last_barrier_def()
            {
                barrier_reload = Some((offset, width, barrier_id));
                Op::StackInput { offset, width }
            } else {
                bail!("no common stack definition");
            }
        }
        other => other,
    };
    check_loop_write(cycles, start, raw, slot, promotable)?;
    ensure!(
        stack.accept_ssa(raw, Some(slot), bindings.len()),
        "ambiguous stack access"
    );
    let self_zero_32 = matches!(raw, Op::Xor32(a, b) | Op::Sub32(a, b) if a == b);
    let self_zero_64 = matches!(raw, Op::Xor64(a, b) | Op::Sub64(a, b) if a == b);
    let self_zero = self_zero_32 || self_zero_64;
    let mut valid = true;
    let mut clobbered_use = false;
    let expr = if let Some((offset, width, barrier_id)) = barrier_reload {
        Op::StackLoadBarrier {
            offset,
            width,
            barrier: Use::Def(barrier_id),
        }
    } else if let Op::SetByte {
        dst,
        cond: ZF,
        invert,
        pred: Some(pred),
    } = raw
    {
        let cmp = flag.context("missing comparison for derived setcc")?;
        let Some(FlagOrigin::Cmp64(lhs, rhs)) = *flag_origin else {
            bail!("derived setcc requires 64-bit register comparison");
        };
        if dst.0 < 16 && (*clobbered & (1u16 << dst.0)) != 0 {
            bail!("use of call-clobbered register");
        }
        let dst_use = state
            .get(dst.0 as usize)
            .copied()
            .context("unknown register")?;
        Op::SetByteCmp64 {
            dst: dst_use,
            cmp,
            lhs,
            rhs,
            pred,
            invert,
        }
    } else if let Op::SelectPred64 {
        cond: ZF,
        pred,
        invert,
        yes,
        no,
    } = raw
    {
        let cmp = flag.context("missing comparison for derived cmov")?;
        if (yes.0 < 16 && (*clobbered & (1u16 << yes.0)) != 0)
            || (no.0 < 16 && (*clobbered & (1u16 << no.0)) != 0)
        {
            bail!("use of call-clobbered register");
        }
        let yes_use = state
            .get(yes.0 as usize)
            .copied()
            .context("unknown register")?;
        let no_use = state
            .get(no.0 as usize)
            .copied()
            .context("unknown register")?;
        match *flag_origin {
            Some(FlagOrigin::Cmp64(lhs, rhs)) => Op::SelectCmp64 {
                cmp,
                lhs,
                rhs,
                pred,
                invert,
                yes: yes_use,
                no: no_use,
                cmp_32: false,
                cmp_is_test: false,
            },
            Some(FlagOrigin::Cmp32(lhs, rhs)) => Op::SelectCmp64 {
                cmp,
                lhs,
                rhs,
                pred,
                invert,
                yes: yes_use,
                no: no_use,
                cmp_32: true,
                cmp_is_test: false,
            },
            Some(FlagOrigin::Test64(a, b))
                if a == b
                    && matches!(
                        pred,
                        crate::semantics::ir::CmpPred::Eq
                            | crate::semantics::ir::CmpPred::SubSignNeg
                            | crate::semantics::ir::CmpPred::SignedLt
                    ) =>
            {
                Op::SelectCmp64 {
                    cmp,
                    lhs: a,
                    rhs: b,
                    pred,
                    invert,
                    yes: yes_use,
                    no: no_use,
                    cmp_32: false,
                    cmp_is_test: true,
                }
            }
            Some(FlagOrigin::Test32(a, b))
                if a == b
                    && matches!(
                        pred,
                        crate::semantics::ir::CmpPred::Eq
                            | crate::semantics::ir::CmpPred::SubSignNeg
                            | crate::semantics::ir::CmpPred::SignedLt
                    ) =>
            {
                Op::SelectCmp64 {
                    cmp,
                    lhs: a,
                    rhs: b,
                    pred,
                    invert,
                    yes: yes_use,
                    no: no_use,
                    cmp_32: true,
                    cmp_is_test: true,
                }
            }
            _ => bail!("derived cmov requires 32/64-bit register comparison or self-test"),
        }
    } else if let Op::SelectPredCmp32 {
        cond: ZF,
        pred,
        invert,
        yes,
        no,
    } = raw
    {
        let cmp = flag.context("missing comparison for derived cmov32")?;
        let Some(FlagOrigin::Cmp32(lhs, rhs)) = *flag_origin else {
            bail!("derived cmov32 requires 32-bit register comparison");
        };
        if (yes.0 < 16 && (*clobbered & (1u16 << yes.0)) != 0)
            || (no.0 < 16 && (*clobbered & (1u16 << no.0)) != 0)
        {
            bail!("use of call-clobbered register");
        }
        let yes_use = state
            .get(yes.0 as usize)
            .copied()
            .context("unknown register")?;
        let no_use = state
            .get(no.0 as usize)
            .copied()
            .context("unknown register")?;
        Op::SelectCmp32 {
            cmp,
            lhs,
            rhs,
            pred,
            invert,
            yes: yes_use,
            no: no_use,
        }
    } else if self_zero && slot.0 < 16 && (*clobbered & (1u16 << slot.0)) != 0 {
        if self_zero_64 {
            Op::Constant64(0)
        } else {
            Op::Constant32(0)
        }
    } else {
        raw.map(|s| {
            if s == ZF
                && matches!(
                    raw,
                    Op::Select32(..)
                        | Op::Select64(..)
                        | Op::SelectPred32 { .. }
                        | Op::SetByte { .. }
                        | Op::BorrowMask64(..)
                )
            {
                return flag.unwrap_or_else(|| {
                    valid = false;
                    Use::Input(s)
                });
            }
            if !self_zero && s.0 < 16 && (*clobbered & (1u16 << s.0)) != 0 {
                clobbered_use = true;
            }
            if stack::is_xmm(s) && (*xmm_clobbered & (1u16 << (s.0 - stack::XMM_BASE))) != 0 {
                clobbered_use = true;
            }
            state.get(s.0 as usize).copied().unwrap_or_else(|| {
                valid = false;
                Use::Input(s)
            })
        })
    };
    ensure!(!clobbered_use, "use of call-clobbered register");
    ensure!(valid, "unknown register");
    let output = Binding {
        id: bindings.len(),
        slot,
        ty: infer(expr)?,
    };
    let value = Use::Def(output.id);
    if raw.flags_unknown()
        && !(matches!(raw, Op::Select32(..))
            && body
                .last()
                .is_some_and(|prev| matches!(prev.expr, Op::IndexedEqualReg { .. })))
    {
        *flag = None;
        *flag_origin = None;
    }
    if slot == ZF {
        *flag = Some(value);
        *flag_origin = flag_origin_from_expr(expr);
    } else {
        if slot.0 < 16 {
            *clobbered &= !(1u16 << slot.0);
        } else if stack::is_xmm(slot) {
            *xmm_clobbered &= !(1u16 << (slot.0 - stack::XMM_BASE));
        }
        if matches!(expr, Op::Mul64(..) | Op::Div64(..) | Op::Quotient32(..)) {
            *clobbered |= 1u16 << 2;
        }
        *state
            .get_mut(slot.0 as usize)
            .context("invalid destination")? = value;
    }
    if raw.is_memory_write() && stack::stack_access_of(raw).is_none() {
        if escaped_all {
            stack.invalidate_all();
        } else if let Some(min_off) = escaped_min_offset {
            stack.invalidate_from(min_off);
        }
    }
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
    Ok(())
}
