//! Bridge R4.17 verified `CallSummary` records into closed `Flow`/`Program`
//! SSA when legacy straight-line leaf expansion cannot apply (e.g. shared
//! callees, nested call chains, >4 direct calls, or `local_only` graphs).
//!
//! Strictly fail-closed:
//! - Every direct call in the caller's reachable blocks MUST have
//!   `SummaryStatus::Verified`, a verified return value, and no
//!   `unknown_barrier`.
//! - Non-preserved registers are marked clobbered immediately after each call;
//!   any read of a clobbered register before redefinition fails closed.
//! - Indirect calls, recursion, partial callees, and exhausted budgets stay
//!   `Flow::Partial`.
use super::*;
use crate::Image;
use crate::semantics::{SummaryBudget, SummaryStatus, stack};
use std::collections::VecDeque;

/// Attempt to build a verified `Program` for the caller's own blocks using
/// R4.17 `CallSummary` records for direct calls.
pub(super) fn build_with_summaries(
    image: &Image<'_>,
    graph: &Structure,
    traces: &Map<u64, Trace>,
) -> Result<Program> {
    let has_direct_call = graph.edges.iter().any(|e| e.kind == Kind::Call);
    ensure!(has_direct_call, "no direct calls to summarize");

    // 1. Collect ONLY the caller's intra-function blocks by following
    //    Next / Jump / Taken edges and call continuations (never entering callees).
    let block_map: Map<u64, &crate::structure::Block> =
        graph.blocks.iter().map(|b| (b.start, b)).collect();
    let mut caller_set = Set::new();
    let mut queue = VecDeque::from([graph.root]);
    while let Some(va) = queue.pop_front() {
        if !caller_set.insert(va) {
            continue;
        }
        let b = block_map
            .get(&va)
            .ok_or_else(|| diagnostics::stop_at(va, "missing caller block"))?;
        let t = traces
            .get(&va)
            .ok_or_else(|| diagnostics::stop_at(va, "missing caller trace"))?;
        if !t.valid() {
            return Err(diagnostics::stop_at(va, "invalid caller trace"));
        }
        let last = t
            .steps
            .last()
            .ok_or_else(|| diagnostics::stop_at(va, "empty caller trace"))?;
        if matches!(last.raw, Op::Opaque(_)) {
            return Err(diagnostics::stop_at(
                last.source.va,
                format!("opaque effect at {:#x}", last.source.va),
            ));
        }
        let edges: Vec<_> = graph
            .outgoing(b.last)
            .filter(|e| e.kind != Kind::Data)
            .map(|e| (e.kind, e.to))
            .collect();
        match last.raw {
            Op::DirectCall(target) => {
                let resume = last
                    .source
                    .va
                    .checked_add(u64::from(last.source.len))
                    .ok_or_else(|| {
                        diagnostics::stop_at(last.source.va, "call continuation overflow")
                    })?;
                if !(edges.contains(&(Kind::Call, Some(target)))
                    && edges.contains(&(Kind::Next, Some(resume)))
                    && edges.len() == 2)
                {
                    return Err(diagnostics::stop_at(
                        last.source.va,
                        "call edges disagree with terminator",
                    ));
                }
                queue.push_back(resume);
            }
            Op::Return => {
                if !edges.is_empty() {
                    return Err(diagnostics::stop_at(
                        last.source.va,
                        "return has outgoing edge",
                    ));
                }
            }
            Op::Jump(dst) => {
                if edges != [(Kind::Jump, Some(dst))] {
                    return Err(diagnostics::stop_at(last.source.va, "bad jump edge"));
                }
                queue.push_back(dst);
            }
            Op::Branch { taken, other, .. }
            | Op::BorrowBranch { taken, other, .. }
            | Op::ResultBranch { taken, other, .. } => {
                if taken == other {
                    return Err(diagnostics::stop_at(
                        last.source.va,
                        "both guarded edges target the same block",
                    ));
                }
                if !(edges.len() == 2
                    && edges.contains(&(Kind::Taken, Some(taken)))
                    && edges.contains(&(Kind::Next, Some(other))))
                {
                    return Err(diagnostics::stop_at(
                        last.source.va,
                        "branch edges disagree with terminator",
                    ));
                }
                queue.push_back(taken);
                queue.push_back(other);
            }
            _ => {
                let next = b.last.checked_add(u64::from(last.source.len));
                if edges != [(Kind::Next, next)] {
                    return Err(diagnostics::stop_at(b.last, "bad fall-through edge"));
                }
                queue.push_back(
                    next.ok_or_else(|| diagnostics::stop_at(b.last, "unresolved fall-through"))?,
                );
            }
        }
    }
    ensure!(
        caller_set.len() <= 128
            && caller_set
                .iter()
                .map(|va| traces[va].steps.len())
                .sum::<usize>()
                <= 512,
        "caller exceeds 128 blocks or 512 instructions"
    );
    // Reject unresolved gaps inside the caller's own blocks.
    for &va in &caller_set {
        let b = block_map[&va];
        if let Some((&gap_va, _)) = graph.gaps.range(b.start..=b.last).next() {
            return Err(diagnostics::stop_at(gap_va, "missing target in caller"));
        }
    }

    // 2. Analyze direct calls via R4.17 interprocedural summary engine.
    let ip = image
        .analyze_interprocedural(Some(revium_core::Va(graph.root)), SummaryBudget::default())?;
    let summary_by_callee: Map<u64, _> = ip.summaries.iter().map(|s| (s.callee, s)).collect();
    let mut call_summaries = Map::new();
    for site in &ip.calls {
        if let Some(target) = site.target
            && let Some(&summary) = summary_by_callee.get(&target)
        {
            call_summaries.insert(site.site, summary);
        }
    }

    // Build caller-only predecessor / successor maps.
    let mut parents: Map<u64, Set<u64>> = caller_set.iter().map(|&va| (va, Set::new())).collect();
    let mut children: Map<u64, Vec<u64>> = Map::new();
    for &va in &caller_set {
        let b = block_map[&va];
        let last = traces[&va].steps.last().unwrap();
        let succs = match last.raw {
            Op::DirectCall(_) => vec![last.source.va + u64::from(last.source.len)],
            Op::Return => vec![],
            Op::Jump(dst) => vec![dst],
            Op::Branch { taken, other, .. }
            | Op::BorrowBranch { taken, other, .. }
            | Op::ResultBranch { taken, other, .. } => vec![taken, other],
            _ => vec![b.last + u64::from(last.source.len)],
        };
        for &dst in &succs {
            parents
                .get_mut(&dst)
                .ok_or_else(|| diagnostics::stop_at(va, "caller target not a leader"))?
                .insert(va);
        }
        children.insert(va, succs);
    }
    if !parents.get(&graph.root).is_some_and(Set::is_empty) {
        return Err(diagnostics::stop_at(graph.root, "cycle at entry"));
    }

    let cycles = cycle::schedule(&mut parents, graph.root)?;
    // Fail closed on direct calls inside natural loops so caller-saved
    // register clobbers can never silently leak across a back-edge.
    for c in &cycles {
        for start in &c.members {
            if let Some(call_step) = traces[start]
                .steps
                .iter()
                .find(|s| matches!(s.raw, Op::DirectCall(_)))
            {
                return Err(diagnostics::stop_at(
                    call_step.source.va,
                    "direct call inside loop not supported by summary bridge",
                ));
            }
        }
    }
    let mut written = Map::<u64, Set<u8>>::new();
    for c in &cycles {
        let slots = written.entry(c.header).or_default();
        for start in &c.members {
            for s in &traces[start].steps {
                if let Some(r) = s.destination {
                    slots.insert(r.0);
                }
                if matches!(s.raw, Op::DirectCall(_)) {
                    slots.insert(0);
                }
            }
        }
    }

    let mut todo = Set::from([graph.root]);
    let mut nodes = Vec::new();
    let mut index = Map::new();
    let mut outputs = Map::<u64, [Use; COUNT]>::new();
    let mut clobbered_out = Map::<u64, u16>::new();
    let mut memory = Map::new();
    let mut bindings = Vec::<Binding>::new();

    while let Some(start) = todo.pop_first() {
        let preds = &parents[&start];
        let mut dominators = intersection(preds, &nodes, &index)?;
        dominators.insert(start);
        let mut state: [Use; COUNT] = std::array::from_fn(|i| Use::Input(Slot(i as u8)));
        let mut clobbered: u16 = preds.iter().fold(0u16, |acc, p| {
            acc | clobbered_out.get(p).copied().unwrap_or(0)
        });
        let mut stack = Slots::merge(preds.iter().map(|p| &memory[p]));
        if let Some(first) = preds.first() {
            state[17..].copy_from_slice(&outputs[first][17..]);
            if preds.len() > 1 {
                for x in 0..16usize {
                    let slot = stack::XMM_BASE as usize + x;
                    let first_val = outputs[first][slot];
                    if preds.iter().any(|p| outputs[p][slot] != first_val) {
                        return Err(diagnostics::stop_at(
                            start,
                            "unsupported divergent XMM register merge",
                        ));
                    }
                }
            }
        }
        let mut phis = Vec::new();
        let carried = |i: usize| written.get(&start).is_some_and(|s| s.contains(&(i as u8)));
        let remainder_unknown = preds.iter().any(|va| {
            traces[va]
                .steps
                .iter()
                .any(|s| matches!(s.raw, Op::Quotient32(..)))
        });
        for (i, value) in state.iter_mut().enumerate().take(16) {
            if (i == 2 && remainder_unknown) || (clobbered & (1u16 << i)) != 0 {
                continue;
            }
            let incoming: Map<_, _> = preds.iter().map(|p| (*p, outputs[p][i])).collect();
            let Some(&first) = incoming.values().next() else {
                continue;
            };
            if !carried(i) && incoming.values().all(|v| *v == first) {
                *value = first;
                continue;
            }
            let ty = |v: &Use| match v {
                Use::Input(_) => Type::Word32,
                Use::Def(id) => bindings[*id].ty,
            };
            if !incoming.values().all(|v| ty(v) == ty(&first)) {
                return Err(diagnostics::stop_at(start, "incompatible join types"));
            }
            if written.contains_key(&start) && ty(&first) != Type::Word32 {
                return Err(diagnostics::stop_at(
                    start,
                    "unsupported address recurrence",
                ));
            }
            let output = Binding {
                id: bindings.len(),
                slot: Slot(i as u8),
                ty: ty(&first),
            };
            *value = Use::Def(output.id);
            bindings.push(output);
            phis.push(Phi { output, incoming });
        }

        let mut flag = None;
        let mut body: Vec<Assign> = Vec::new();
        let mut marker = None;
        let mut frame = Vec::new();
        let mut padding = Vec::new();
        let trace = &traces[&start];
        let end = trace
            .steps
            .last()
            .ok_or_else(|| diagnostics::stop_at(start, "missing terminator"))?
            .source;
        let mut exit = None;

        for step in &trace.steps {
            diagnostics::at_site(
                (|| -> Result<()> {
                    match step.raw {
                        Op::Frame {
                            action,
                            after,
                            closed,
                            ..
                        } => {
                            ensure!(closed, "frame evidence only at {:#x}", step.source.va);
                            frame.push((step.source, action, after));
                        }
                        Op::Padding => padding.push(step.source),
                        Op::EntryMarker => {
                            ensure!(
                                graph.functions.contains_key(&step.source.va),
                                "unexpected entry"
                            );
                            marker = Some(step.source);
                        }
                        Op::DirectCall(target) => {
                            let resume = step
                                .source
                                .va
                                .checked_add(u64::from(step.source.len))
                                .context("call continuation overflow")?;
                            ensure!(
                                !caller_set.contains(&target) && target != resume,
                                "call targets caller block at {:#x}",
                                step.source.va
                            );
                            let summary = call_summaries
                                .get(&step.source.va)
                                .copied()
                                .context("missing call summary")?;
                            ensure!(
                                summary.status == SummaryStatus::Verified
                                    && summary.memory.kind == "None"
                                    && summary.rsp_delta == Some(0),
                                "unverified, unbalanced, or memory-accessing call at {:#x}",
                                step.source.va
                            );
                            // Fail closed: require clean LLIL lifting of the callee and
                            // reject arbitrary/uninitialized stack reads or `rsp`/`esp`
                            // value reads even when no external memory effect was classified.
                            let callee_graph =
                                image.function_structure(Some(revium_core::Va(target)))?;
                            let callee_llil = crate::semantics::llil::lift_graph(&callee_graph)?;
                            let has_disallowed_op =
                                llil_reads_memory(&callee_llil) || llil_reads_rsp(&callee_llil);
                            ensure!(
                                !has_disallowed_op,
                                "call at {:#x} to callee {:#x} reads memory or stack pointer",
                                step.source.va,
                                target
                            );
                            let ret = summary
                                .return_value
                                .as_ref()
                                .filter(|r| r.verified)
                                .context("unverified call return")?;
                            ensure!(summary.inputs.len() <= 4, "too many call arguments");

                            let mut sorted_inputs = summary.inputs.clone();
                            sorted_inputs.sort_by_key(|inp| {
                                (inp.argument_position.unwrap_or(99), inp.register.clone())
                            });
                            let mut args = [None, None, None, None];
                            let mut wide_args = 0u8;
                            for (idx, inp) in sorted_inputs.iter().enumerate() {
                                ensure!(
                                    inp.slot < 16 && inp.slot != 4,
                                    "unsupported call argument register"
                                );
                                let slot = Slot(inp.slot);
                                ensure!(
                                    (clobbered & (1u16 << slot.0)) == 0,
                                    "clobbered call argument"
                                );
                                let arg_val = state[slot.0 as usize];
                                if inp.width_bits > 32
                                    || matches!(
                                        arg_val,
                                        Use::Def(id) if matches!(bindings[id].ty, Type::Wide64 | Type::Address64)
                                    )
                                {
                                    wide_args |= 1u8 << idx;
                                }
                                args[idx] = Some(arg_val);
                            }
                            let wide_return = ret.width_bits > 32;
                            let preserved = summary.preserved_mask();
                            let call_clobbered = (!preserved) & !((1u16 << 0) | (1u16 << 4));
                            let output = Binding {
                                id: bindings.len(),
                                slot: Slot(0),
                                ty: if wide_return {
                                    Type::Wide64
                                } else {
                                    Type::Word32
                                },
                            };
                            let expr = Op::CallResult {
                                target,
                                args,
                                arg_count: sorted_inputs.len() as u8,
                                wide_args,
                                wide_return,
                                clobbered_mask: call_clobbered,
                            };
                            bindings.push(output);
                            body.push(Assign {
                                output,
                                source: step.source,
                                expr,
                            });
                            state[0] = Use::Def(output.id);
                            flag = None;
                            clobbered = (clobbered | call_clobbered) & !(1u16 << 0);
                            exit = Some(Exit::Next(resume));
                        }
                        Op::BorrowBranch {
                            word,
                            taken,
                            other,
                            on_borrow: on_equal,
                        }
                        | Op::ResultBranch {
                            word,
                            taken,
                            other,
                            on_equal,
                        } => {
                            ensure!(
                                (clobbered & (1u16 << word.0)) == 0,
                                "clobbered branch operand"
                            );
                            let output = Binding {
                                id: bindings.len(),
                                slot: ZF,
                                ty: Type::Bool,
                            };
                            let condition = Use::Def(output.id);
                            bindings.push(output);
                            body.push(Assign {
                                output,
                                source: step.source,
                                expr: if matches!(step.raw, Op::BorrowBranch { .. }) {
                                    let Some(Op::Sub32(x, y)) = body.last().map(|a| a.expr) else {
                                        bail!("missing subtraction")
                                    };
                                    Op::Borrow32(state[word.0 as usize], x, y)
                                } else {
                                    Op::IsZero(state[word.0 as usize])
                                },
                            });
                            let (yes, no) = if on_equal {
                                (taken, other)
                            } else {
                                (other, taken)
                            };
                            exit = Some(Exit::If { condition, yes, no });
                        }
                        Op::Branch {
                            taken,
                            other,
                            on_equal,
                            ..
                        } => {
                            let (yes, no) = if on_equal {
                                (taken, other)
                            } else {
                                (other, taken)
                            };
                            exit = Some(Exit::If {
                                condition: flag.context("unknown zero flag")?,
                                yes,
                                no,
                            });
                        }
                        Op::Return => {
                            exit = Some(Exit::Return(match state[0] {
                                Use::Input(_) => None,
                                v if (clobbered & 1) == 0 => Some(v),
                                _ => None,
                            }));
                        }
                        Op::Jump(va) => exit = Some(Exit::Next(va)),
                        Op::Opaque(_) => bail!("opaque path"),
                        raw => {
                            let slot = step.destination.context("missing output")?;
                            let raw = match raw {
                                Op::StackInput { offset, width } => {
                                    let (base, _) = stack
                                        .load(offset, width)
                                        .context("no common stack definition")?;
                                    Op::Reload {
                                        offset,
                                        width,
                                        base,
                                        source: stack::slot(base)
                                            .context("invalid stack offset")?,
                                    }
                                }
                                other => other,
                            };
                            check_loop_write(&cycles, start, raw, slot)?;
                            ensure!(
                                stack.accept(raw, Some(slot), bindings.len()),
                                "ambiguous stack access"
                            );
                            let mut valid = true;
                            let expr = raw.map(|s| {
                                if s == ZF && matches!(raw, Op::Select32(..) | Op::Select64(..)) {
                                    return flag.unwrap_or_else(|| {
                                        valid = false;
                                        Use::Input(s)
                                    });
                                }
                                if s.0 < 16 && (clobbered & (1u16 << s.0)) != 0 {
                                    valid = false;
                                    return Use::Input(s);
                                }
                                state.get(s.0 as usize).copied().unwrap_or_else(|| {
                                    valid = false;
                                    Use::Input(s)
                                })
                            });
                            ensure!(valid, "unknown or call-clobbered register");
                            let expr = if let Op::ScaleRemainder(q, k) = expr {
                                let Some(Op::Quotient32(x, _, y)) = body.last().map(|a| a.expr)
                                else {
                                    bail!("missing division")
                                };
                                Op::ScaledRemainder32(q, x, y, k)
                            } else {
                                expr
                            };
                            let output = Binding {
                                id: bindings.len(),
                                slot,
                                ty: infer(expr)?,
                            };
                            let value = Use::Def(output.id);
                            if raw.flags_unknown() {
                                flag = None;
                            }
                            if slot == ZF {
                                flag = Some(value);
                            } else {
                                if slot.0 < 16 {
                                    clobbered &= !(1u16 << slot.0);
                                }
                                *state
                                    .get_mut(slot.0 as usize)
                                    .context("invalid destination")? = value;
                            }
                            bindings.push(output);
                            body.push(Assign {
                                output,
                                source: step.source,
                                expr,
                            });
                        }
                    }
                    Ok(())
                })(),
                step.source.va,
            )?;
        }
        let exit = exit
            .or_else(|| children[&start].first().copied().map(Exit::Next))
            .ok_or_else(|| diagnostics::stop_at(end.va, "missing exit"))?;
        memory.insert(start, stack);
        outputs.insert(start, state);
        clobbered_out.insert(start, clobbered);
        index.insert(start, nodes.len());
        nodes.push(Node {
            padding,
            frame,
            marker,
            start,
            dominators,
            phis,
            body,
            exit,
            end,
        });
        for next in &children[&start] {
            if !index.contains_key(next) && parents[next].iter().all(|p| index.contains_key(p)) {
                todo.insert(*next);
            }
        }
    }
    if nodes.len() != parents.len() {
        let missing = parents.keys().find(|va| !index.contains_key(*va)).copied();
        return Err(match missing {
            Some(va) => diagnostics::stop_at(va, "cycle or disconnected region"),
            None => diagnostics::stop_no_site("cycle or disconnected region"),
        });
    }
    for c in &cycles {
        for phi in &mut nodes[index[&c.header]].phis {
            for &latch in &c.latches {
                phi.incoming
                    .insert(latch, outputs[&latch][phi.output.slot.0 as usize]);
            }
        }
    }
    let result = Program {
        nodes,
        call: None,
        extra_calls: Vec::new(),
    };
    result.validate()?;
    Ok(result)
}

pub(super) fn llil_reads_memory(llil: &crate::semantics::llil::LlilReport) -> bool {
    use crate::semantics::llil::LlilKind;
    llil.blocks.iter().flat_map(|b| &b.ops).any(|op| {
        matches!(
            &op.kind,
            LlilKind::Load { .. } | LlilKind::MemBinOp { .. } | LlilKind::MemCompare { .. }
        )
    })
}

pub(super) fn llil_reads_rsp(llil: &crate::semantics::llil::LlilReport) -> bool {
    use crate::semantics::llil::{LlilKind, LlilOperand};
    let reads_rsp_op = |v: &LlilOperand| matches!(v, LlilOperand::Reg(r) if r.slot == 4);
    llil.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .any(|op| match &op.kind {
            LlilKind::Move { dst, src }
            | LlilKind::ZeroExt { dst, src }
            | LlilKind::SignExt { dst, src }
            | LlilKind::UnaryOp { dst, src, .. }
            | LlilKind::CondMove { dst, src, .. } => dst.slot != 4 && src.slot == 4,
            LlilKind::Load { addr, .. } => {
                addr.base == Some(4) || addr.index.is_some_and(|(s, _)| s == 4)
            }
            LlilKind::BinOp { dst, lhs, rhs, .. } => {
                dst.slot != 4 && (reads_rsp_op(lhs) || reads_rsp_op(rhs))
            }
            LlilKind::Compare { lhs, rhs, .. } => reads_rsp_op(lhs) || reads_rsp_op(rhs),
            LlilKind::BitTest { base, bit, .. } => reads_rsp_op(base) || reads_rsp_op(bit),
            LlilKind::EffectiveAddr { dst, addr } => {
                dst.slot != 4 && (addr.base == Some(4) || addr.index.is_some_and(|(s, _)| s == 4))
            }
            _ => false,
        })
}
