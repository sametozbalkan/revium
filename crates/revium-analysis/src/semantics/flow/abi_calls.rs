//! Caller-only ABI-contract and R4.18.2 import-bridged `Program` builder.
//!
//! Invoked only after both `Program::build` (zero-call / straight-line leaves)
//! and strict `summary_bridge::build_with_summaries` return `Err`.
//!
//! Soundness guarantees:
//! - Strictly separates `CallProvenance::VerifiedSummary` (R4.17 machine-verified),
//!   `CallProvenance::ExternalAbiImport` (R4.18.2 PLT/GOT/IAT), and
//!   `CallProvenance::UnverifiedInternalAbi` (other direct internal calls).
//! - Clobbers ALL platform-volatile registers (SysV AMD64 or Win64) across any
//!   non-verified call; reading a clobbered volatile register before redefinition
//!   fails closed (`Err`).
//! - Invalidates stack spill forwarding across calls whenever `stack_escaped`
//!   is true (`lea reg, [rsp+off]`).
//! - Rejects calls inside natural loops, indirect unresolved calls, segment
//!   prefixes (`fs:[28h]`), and null traps.
use super::super::ir::{CallProvenance, CallSymbol};
use super::abi_frame::{AbiFramePlan, StackAction};
use super::*;
use crate::Image;
use crate::semantics::{SummaryBudget, SummaryStatus, Value, stack};
use iced_x86::{Code, Decoder, DecoderOptions, Register};
use std::collections::VecDeque;

/// Volatile (caller-saved) register bitmasks (bit `i` = `Slot(i)`).
/// SysV AMD64: rax(0), rcx(1), rdx(2), rsi(6), rdi(7), r8(8), r9(9), r10(10), r11(11).
const SYSV_VOLATILE_MASK: u16 = (1 << 0)
    | (1 << 1)
    | (1 << 2)
    | (1 << 6)
    | (1 << 7)
    | (1 << 8)
    | (1 << 9)
    | (1 << 10)
    | (1 << 11);
/// Win64: rax(0), rcx(1), rdx(2), r8(8), r9(9), r10(10), r11(11).
const WIN64_VOLATILE_MASK: u16 =
    (1 << 0) | (1 << 1) | (1 << 2) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11);

const SYSV_ARGS: [u8; 6] = [7, 6, 2, 1, 8, 9];
const WIN64_ARGS: [u8; 4] = [1, 2, 8, 9];

fn volatile_mask(pe: bool) -> u16 {
    if pe {
        WIN64_VOLATILE_MASK
    } else {
        SYSV_VOLATILE_MASK
    }
}

fn abi_arg_slots(pe: bool) -> &'static [u8] {
    if pe { &WIN64_ARGS } else { &SYSV_ARGS }
}

struct ResolvedCall {
    target: u64,
    provenance: CallProvenance,
    import_name: Option<CallSymbol>,
    clobbered_mask: u16,
    required_input_mask: u16,
    wide_return: bool,
    arg_count: u8,
    wide_args: u8,
}

/// Extract R4.18.2 import maps:
/// - `plt_thunks`: PLT stub VA -> clean import name (e.g. `"free"`).
/// - `import_slots`: GOT/IAT slot VA -> clean import name (e.g. `"realloc"`, `"GetTickCount"`).
pub(crate) fn import_maps(image: &Image<'_>) -> (Map<u64, String>, Map<u64, String>) {
    let mut plt_thunks = Map::new();
    let mut import_slots = Map::new();
    if let Ok(report) = image.symbols_report() {
        for imp in &report.imports {
            let raw_name = imp
                .name
                .as_deref()
                .map(|s| s.strip_suffix("@plt").unwrap_or(s).to_owned())
                .unwrap_or_else(|| {
                    if let Some(ord) = imp.ordinal {
                        format!("ord_{ord}")
                    } else {
                        format!("import_{:x}", imp.slot_va)
                    }
                });
            if let Some(tva) = imp.thunk_va {
                plt_thunks.insert(tva, raw_name.clone());
            }
            if imp.slot_va != 0 {
                import_slots.insert(imp.slot_va, raw_name);
            }
        }
    }
    (plt_thunks, import_slots)
}

pub(super) fn build_abi_program(image: &Image<'_>, graph: &Structure) -> Result<Program> {
    let pe = image.header.is_none();
    let (plt_thunks, import_slots) = import_maps(image);
    let block_map: Map<u64, &crate::structure::Block> =
        graph.blocks.iter().map(|b| (b.start, b)).collect();

    // 1. Collect caller-only blocks (stopping at PLT/GOT tail-calls, never entering callees).
    let mut caller_set = Set::new();
    let mut tail_vas = Set::new();
    let mut queue = VecDeque::from([graph.root]);
    let mut total_insns = 0usize;

    while let Some(va) = queue.pop_front() {
        if !caller_set.insert(va) {
            continue;
        }
        let b = block_map.get(&va).context("missing caller block")?;
        let count = graph.lines.range(b.start..=b.last).count();
        total_insns += count;
        ensure!(
            caller_set.len() <= 128 && total_insns <= 512,
            "caller exceeds 128 blocks or 512 instructions"
        );
        ensure!(
            graph.gaps.range(b.start..=b.last).next().is_none(),
            "missing target in caller"
        );

        let last_line = &graph.lines[&b.last];
        let last_ins =
            Decoder::with_ip(64, &last_line.bytes, b.last, DecoderOptions::NONE).decode();
        ensure!(!last_ins.is_invalid(), "invalid terminator");

        // Check for direct or indirect PLT/GOT tail-jump, or CET `endbr64` sibling-function tail-jump.
        if matches!(last_ins.code(), Code::Jmp_rel8_64 | Code::Jmp_rel32_64) {
            let dst = last_ins.near_branch_target();
            if plt_thunks.contains_key(&dst)
                || is_got_tail_stub(graph, &block_map, dst, &import_slots).is_some()
                || is_sibling_function_entry(graph, dst)
            {
                tail_vas.insert(b.last);
                continue;
            }
            queue.push_back(dst);
            continue;
        }
        if last_ins.code() == Code::Jmp_rm64
            && last_ins.memory_base() == Register::RIP
            && last_ins.memory_index() == Register::None
            && import_slots.contains_key(&last_ins.ip_rel_memory_address())
        {
            tail_vas.insert(b.last);
            continue;
        }
        if last_ins.code() == Code::Retnq {
            continue;
        }
        if last_ins.code() == Code::Call_rel32_64
            || (last_ins.code() == Code::Call_rm64
                && last_ins.memory_base() == Register::RIP
                && last_ins.memory_index() == Register::None
                && import_slots.contains_key(&last_ins.ip_rel_memory_address()))
        {
            let resume = b
                .last
                .checked_add(last_line.bytes.len() as u64)
                .context("call continuation overflow")?;
            queue.push_back(resume);
            continue;
        }
        for edge in graph.outgoing(b.last) {
            if matches!(edge.kind, Kind::Data | Kind::Call) {
                continue;
            }
            let dst = edge.to.context("unresolved caller edge")?;
            queue.push_back(dst);
        }
    }

    // 2. Analyze caller-only ABI frame (balanced saves/restores + stack escape check).
    let frame = AbiFramePlan::analyze(graph, &caller_set, &tail_vas, pe);
    ensure!(frame.balanced, "unbalanced caller frame");

    // 3. Lift caller-only blocks using the normalized ABI frame plan.
    // Track single-block standalone `jcc` continuations (e.g. `cmp; jb; je` or `js; jg; jle`)
    // that consume a sole predecessor's preserved comparison flags.
    let mut traces = Map::new();
    let mut inherited_jcc: Map<u64, (Span, bool, u64, u64)> = Map::new();
    let mut call_targets = Set::new();
    for &va in &caller_set {
        let block = block_map[&va];
        if block.start == block.last {
            let line = &graph.lines[&block.start];
            let ins = Decoder::with_ip(64, &line.bytes, line.va, DecoderOptions::NONE).decode();
            if ins.is_jcc_short_or_near() {
                let cc = ins.condition_code();
                let on_equal = matches!(
                    cc,
                    iced_x86::ConditionCode::e
                        | iced_x86::ConditionCode::l
                        | iced_x86::ConditionCode::le
                        | iced_x86::ConditionCode::b
                        | iced_x86::ConditionCode::be
                        | iced_x86::ConditionCode::s
                );
                inherited_jcc.insert(
                    va,
                    (
                        Span {
                            va: line.va,
                            file: line.file,
                            len: line.bytes.len() as u8,
                        },
                        on_equal,
                        ins.near_branch_target(),
                        ins.next_ip(),
                    ),
                );
                continue;
            }
        }
        let trace = lift_caller_block(
            image,
            graph,
            block,
            &frame,
            &import_slots,
            &plt_thunks,
            &tail_vas,
            &block_map,
        )?;
        ensure!(trace.valid(), "invalid caller trace");
        for step in &trace.steps {
            ensure!(
                !matches!(step.raw, Op::Opaque(_)),
                "opaque effect at {:#x}",
                step.source.va
            );
            if let Op::DirectCall(t) = step.raw {
                ensure!(
                    !caller_set.contains(&t),
                    "direct recursive call at {:#x}",
                    step.source.va
                );
                call_targets.insert(t);
            }
        }
        traces.insert(va, trace);
    }

    // 4. Build caller-only predecessor/successor maps and check cycles.
    let mut parents: Map<u64, Set<u64>> = caller_set.iter().map(|&va| (va, Set::new())).collect();
    let mut children: Map<u64, Vec<u64>> = Map::new();
    for &va in &caller_set {
        let b = block_map[&va];
        let succs = if let Some(&(_, _, taken, other)) = inherited_jcc.get(&va) {
            ensure!(taken != other, "both guarded edges target the same block");
            vec![taken, other]
        } else {
            let last = traces[&va].steps.last().context("empty trace")?;
            match last.raw {
                Op::DirectCall(_) | Op::ImportCallSlot { .. } => {
                    vec![last.source.va + u64::from(last.source.len)]
                }
                Op::Return | Op::ImportTailSlot { .. } => vec![],
                Op::Jump(dst) => {
                    if tail_vas.contains(&b.last) {
                        vec![]
                    } else {
                        vec![dst]
                    }
                }
                Op::Branch { taken, other, .. }
                | Op::BorrowBranch { taken, other, .. }
                | Op::OverflowBranch { taken, other, .. }
                | Op::ResultBranch { taken, other, .. }
                | Op::ResultBranch64 { taken, other, .. }
                | Op::SignBranch64 { taken, other, .. } => {
                    ensure!(taken != other, "both guarded edges target the same block");
                    vec![taken, other]
                }
                _ => vec![b.last + u64::from(last.source.len)],
            }
        };
        for &dst in &succs {
            parents
                .get_mut(&dst)
                .context("caller target not a leader")?
                .insert(va);
        }
        children.insert(va, succs);
    }
    ensure!(
        parents.get(&graph.root).is_some_and(Set::is_empty),
        "cycle at entry"
    );
    let cycles = cycle::schedule(&mut parents, graph.root)?;
    // Fail closed on calls inside natural loops.
    for c in &cycles {
        for start in &c.members {
            if let Some(tr) = traces.get(start) {
                ensure!(
                    !tr.steps.iter().any(|s| matches!(
                        s.raw,
                        Op::DirectCall(_) | Op::ImportCallSlot { .. } | Op::ImportTailSlot { .. }
                    )),
                    "call inside loop not supported by ABI bridge"
                );
            }
        }
    }

    // 5. Resolve each direct internal call target (PLT -> VerifiedSummary -> UnverifiedInternalAbi).
    let mut resolved_targets = Map::new();
    for &target in &call_targets {
        let resolved = resolve_direct_target(image, target, pe, &plt_thunks);
        resolved_targets.insert(target, resolved);
    }

    let mut written = Map::<u64, Set<u8>>::new();
    for c in &cycles {
        let slots = written.entry(c.header).or_default();
        for start in &c.members {
            if let Some(tr) = traces.get(start) {
                for s in &tr.steps {
                    if let Some(r) = s.destination
                        && r.0 < 16
                    {
                        slots.insert(r.0);
                    }
                }
            }
        }
    }

    // 6. Emit caller-only SSA nodes with strict clobber and stack-escape tracking.
    let mut todo = Set::from([graph.root]);
    let mut nodes = Vec::new();
    let mut index = Map::new();
    let mut outputs = Map::<u64, [Use; COUNT]>::new();
    let mut clobbered_out = Map::<u64, u16>::new();
    let mut flag_out = Map::<u64, Option<Use>>::new();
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
        }
        let mut phis = Vec::new();
        let carried = |i: usize| written.get(&start).is_some_and(|s| s.contains(&(i as u8)));
        for (i, value) in state.iter_mut().enumerate().take(16) {
            if (clobbered & (1u16 << i)) != 0 {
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
                Use::Input(_) => Type::Wide64,
                Use::Def(id) => bindings[*id].ty,
            };
            let chosen_ty = ty(&first);
            let all_same = incoming.values().all(|v| ty(v) == chosen_ty);
            let final_ty = if all_same {
                chosen_ty
            } else if incoming
                .values()
                .all(|v| matches!(ty(v), Type::Word32 | Type::Wide64))
            {
                Type::Wide64
            } else {
                bail!("incompatible join types");
            };
            ensure!(
                !written.contains_key(&start) || matches!(final_ty, Type::Word32 | Type::Wide64),
                "unsupported address recurrence"
            );
            let output = Binding {
                id: bindings.len(),
                slot: Slot(i as u8),
                ty: final_ty,
            };
            *value = Use::Def(output.id);
            bindings.push(output);
            phis.push(Phi { output, incoming });
        }

        let mut flag = if preds.len() == 1 {
            flag_out.get(preds.first().unwrap()).copied().flatten()
        } else {
            None
        };
        if let Some(&(jcc_span, on_equal, taken, other)) = inherited_jcc.get(&start) {
            let cond = flag.context("unknown inherited branch condition")?;
            let (yes, no) = if on_equal {
                (taken, other)
            } else {
                (other, taken)
            };
            index.insert(start, nodes.len());
            outputs.insert(start, state);
            clobbered_out.insert(start, clobbered);
            flag_out.insert(start, flag);
            memory.insert(start, stack);
            nodes.push(Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start,
                dominators,
                phis,
                body: vec![],
                exit: Exit::If {
                    condition: cond,
                    yes,
                    no,
                },
                end: jcc_span,
            });
            for &next in &children[&start] {
                if !index.contains_key(&next)
                    && parents[&next].iter().all(|p| index.contains_key(p))
                {
                    todo.insert(next);
                }
            }
            continue;
        }
        let mut body: Vec<Assign> = Vec::new();
        let mut marker = None;
        let mut frame_rows = Vec::new();
        let mut padding = Vec::new();
        let trace = &traces[&start];
        let end = trace.steps.last().context("missing terminator")?.source;
        let mut exit = None;

        for step in &trace.steps {
            match step.raw {
                Op::Frame { action, after, .. } => {
                    if matches!(action, super::super::FrameOp::Release) {
                        stack.invalidate_below(after);
                    }
                    frame_rows.push((step.source, action, after));
                }
                Op::Padding => padding.push(step.source),
                Op::EntryMarker => marker = Some(step.source),
                Op::DirectCall(target) => {
                    let resume = step.source.va + u64::from(step.source.len);
                    let info = &resolved_targets[&target];
                    let expr = build_abi_call_expr(info, false, pe, &state, clobbered, &bindings)?;
                    let output = Binding {
                        id: bindings.len(),
                        slot: Slot(0),
                        ty: infer(expr)?,
                    };
                    bindings.push(output);
                    body.push(Assign {
                        output,
                        source: step.source,
                        expr,
                    });
                    state[0] = Use::Def(output.id);
                    clobbered = (clobbered | info.clobbered_mask) & !(1u16 << 0);
                    flag = None;
                    if frame.stack_escaped && info.provenance != CallProvenance::VerifiedSummary {
                        stack.invalidate_all();
                    }
                    exit = Some(Exit::Next(resume));
                }
                Op::ImportCallSlot {
                    slot_va,
                    import_name,
                } => {
                    let resume = step.source.va + u64::from(step.source.len);
                    let info = ResolvedCall {
                        target: slot_va,
                        provenance: CallProvenance::ExternalAbiImport,
                        import_name: Some(import_name),
                        clobbered_mask: volatile_mask(pe),
                        required_input_mask: 0,
                        wide_return: true,
                        arg_count: abi_arg_slots(pe).len() as u8,
                        wide_args: 0x3f,
                    };
                    let expr = build_abi_call_expr(&info, false, pe, &state, clobbered, &bindings)?;
                    let output = Binding {
                        id: bindings.len(),
                        slot: Slot(0),
                        ty: infer(expr)?,
                    };
                    bindings.push(output);
                    body.push(Assign {
                        output,
                        source: step.source,
                        expr,
                    });
                    state[0] = Use::Def(output.id);
                    clobbered = (clobbered | info.clobbered_mask) & !(1u16 << 0);
                    flag = None;
                    if frame.stack_escaped {
                        stack.invalidate_all();
                    }
                    exit = Some(Exit::Next(resume));
                }
                Op::ImportTailSlot {
                    slot_va,
                    import_name,
                } => {
                    let info = ResolvedCall {
                        target: slot_va,
                        provenance: CallProvenance::ExternalAbiImport,
                        import_name: Some(import_name),
                        clobbered_mask: volatile_mask(pe),
                        required_input_mask: 0,
                        wide_return: true,
                        arg_count: abi_arg_slots(pe).len() as u8,
                        wide_args: 0x3f,
                    };
                    let expr = build_abi_call_expr(&info, true, pe, &state, clobbered, &bindings)?;
                    let output = Binding {
                        id: bindings.len(),
                        slot: Slot(0),
                        ty: infer(expr)?,
                    };
                    bindings.push(output);
                    body.push(Assign {
                        output,
                        source: step.source,
                        expr,
                    });
                    exit = Some(Exit::Return(Some(Use::Def(output.id))));
                }
                Op::Jump(dst) if tail_vas.contains(&step.source.va) => {
                    let info = if let Some(name) = plt_thunks
                        .get(&dst)
                        .cloned()
                        .or_else(|| is_got_tail_stub(graph, &block_map, dst, &import_slots))
                    {
                        ResolvedCall {
                            target: dst,
                            provenance: CallProvenance::ExternalAbiImport,
                            import_name: Some(CallSymbol::new(&name)),
                            clobbered_mask: volatile_mask(pe),
                            required_input_mask: 0,
                            wide_return: true,
                            arg_count: abi_arg_slots(pe).len() as u8,
                            wide_args: 0x3f,
                        }
                    } else {
                        resolve_direct_target(image, dst, pe, &plt_thunks)
                    };
                    let expr = build_abi_call_expr(&info, true, pe, &state, clobbered, &bindings)?;
                    let output = Binding {
                        id: bindings.len(),
                        slot: Slot(0),
                        ty: infer(expr)?,
                    };
                    bindings.push(output);
                    body.push(Assign {
                        output,
                        source: step.source,
                        expr,
                    });
                    exit = Some(Exit::Return(Some(Use::Def(output.id))));
                }
                Op::Jump(dst) => exit = Some(Exit::Next(dst)),
                Op::Return => {
                    exit = Some(Exit::Return(match state[0] {
                        Use::Input(_) => None,
                        v if (clobbered & 1) == 0 => Some(v),
                        _ => None,
                    }));
                }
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
                    exit = Some(Exit::If {
                        condition: flag.context("unknown zero flag")?,
                        yes,
                        no,
                    });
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
                    let output = Binding {
                        id: bindings.len(),
                        slot: ZF,
                        ty: Type::Bool,
                    };
                    bindings.push(output);
                    body.push(Assign {
                        output,
                        source: step.source,
                        expr: Op::IsZero(state[word.0 as usize]),
                    });
                    let (yes, no) = if on_equal {
                        (taken, other)
                    } else {
                        (other, taken)
                    };
                    exit = Some(Exit::If {
                        condition: Use::Def(output.id),
                        yes,
                        no,
                    });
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
                    let output = Binding {
                        id: bindings.len(),
                        slot: ZF,
                        ty: Type::Bool,
                    };
                    bindings.push(output);
                    body.push(Assign {
                        output,
                        source: step.source,
                        expr: Op::EqualImm64(state[word.0 as usize], 0),
                    });
                    let (yes, no) = if on_equal {
                        (taken, other)
                    } else {
                        (other, taken)
                    };
                    exit = Some(Exit::If {
                        condition: Use::Def(output.id),
                        yes,
                        no,
                    });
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
                    let output = Binding {
                        id: bindings.len(),
                        slot: ZF,
                        ty: Type::Bool,
                    };
                    bindings.push(output);
                    body.push(Assign {
                        output,
                        source: step.source,
                        expr: Op::SignLtZero64(state[word.0 as usize]),
                    });
                    let (yes, no) = if on_negative {
                        (taken, other)
                    } else {
                        (other, taken)
                    };
                    exit = Some(Exit::If {
                        condition: Use::Def(output.id),
                        yes,
                        no,
                    });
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
                    let output = Binding {
                        id: bindings.len(),
                        slot: ZF,
                        ty: Type::Bool,
                    };
                    bindings.push(output);
                    body.push(Assign {
                        output,
                        source: step.source,
                        expr: Op::MulOverflow64(a, b),
                    });
                    let (yes, no) = if on_overflow {
                        (taken, other)
                    } else {
                        (other, taken)
                    };
                    exit = Some(Exit::If {
                        condition: Use::Def(output.id),
                        yes,
                        no,
                    });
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
                    let output = Binding {
                        id: bindings.len(),
                        slot: ZF,
                        ty: Type::Bool,
                    };
                    bindings.push(output);
                    body.push(Assign {
                        output,
                        source: step.source,
                        expr: Op::Borrow32(Use::Def(prev.output.id), x, y),
                    });
                    let (yes, no) = if on_borrow {
                        (taken, other)
                    } else {
                        (other, taken)
                    };
                    exit = Some(Exit::If {
                        condition: Use::Def(output.id),
                        yes,
                        no,
                    });
                }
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
                                base,
                                source: stack::slot(base).context("invalid stack offset")?,
                                width,
                            }
                        }
                        other => other,
                    };
                    check_loop_write(&cycles, start, raw, slot)?;
                    ensure!(
                        stack.accept(raw, Some(slot), bindings.len()),
                        "ambiguous stack access"
                    );
                    let self_zero_32 = matches!(raw, Op::Xor32(a, b) | Op::Sub32(a, b) if a == b);
                    let self_zero_64 = matches!(raw, Op::Xor64(a, b) | Op::Sub64(a, b) if a == b);
                    let self_zero = self_zero_32 || self_zero_64;
                    let mut valid = true;
                    let mut clobbered_use = false;
                    let expr = if self_zero && slot.0 < 16 && (clobbered & (1u16 << slot.0)) != 0 {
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
                                        | Op::SetByte { .. }
                                        | Op::BorrowMask64(..)
                                )
                            {
                                return flag.unwrap_or_else(|| {
                                    valid = false;
                                    Use::Input(s)
                                });
                            }
                            if !self_zero && s.0 < 16 && (clobbered & (1u16 << s.0)) != 0 {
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
                            && body.last().is_some_and(|prev| {
                                matches!(prev.expr, Op::IndexedEqualReg { .. })
                            }))
                    {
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
        }

        let exit = exit
            .or_else(|| children[&start].first().copied().map(Exit::Next))
            .context("missing block exit")?;
        index.insert(start, nodes.len());
        outputs.insert(start, state);
        clobbered_out.insert(start, clobbered);
        flag_out.insert(start, flag);
        memory.insert(start, stack);
        nodes.push(Node {
            padding,
            frame: frame_rows,
            marker,
            start,
            dominators,
            phis,
            body,
            exit,
            end,
        });
        for &next in &children[&start] {
            if !index.contains_key(&next) && parents[&next].iter().all(|p| index.contains_key(p)) {
                todo.insert(next);
            }
        }
    }

    ensure!(nodes.len() == caller_set.len(), "unreachable caller block");
    let mut program = Program {
        call: None,
        extra_calls: vec![],
        nodes,
    };
    for c in &cycles {
        let header = &mut program.nodes[index[&c.header]];
        for phi in &mut header.phis {
            for &latch in &c.latches {
                phi.incoming
                    .insert(latch, outputs[&latch][phi.output.slot.0 as usize]);
            }
        }
    }
    program.validate()?;
    Ok(program)
}

fn is_sibling_function_entry(graph: &Structure, dst: u64) -> bool {
    dst != graph.root
        && graph
            .lines
            .get(&dst)
            .is_some_and(|ln| ln.bytes == [0xf3, 0x0f, 0x1e, 0xfa])
}

fn is_got_tail_stub(
    graph: &Structure,
    block_map: &Map<u64, &crate::structure::Block>,
    dst: u64,
    import_slots: &Map<u64, String>,
) -> Option<String> {
    let b = block_map.get(&dst)?;
    let lines: Vec<_> = graph.lines.range(b.start..=b.last).collect();
    if lines.is_empty() || lines.len() > 2 {
        return None;
    }
    let last = lines.last()?.1;
    let ins = Decoder::with_ip(64, &last.bytes, last.va, DecoderOptions::NONE).decode();
    if ins.code() == Code::Jmp_rm64
        && ins.memory_base() == Register::RIP
        && ins.memory_index() == Register::None
    {
        return import_slots.get(&ins.ip_rel_memory_address()).cloned();
    }
    None
}

fn resolve_direct_target(
    image: &Image<'_>,
    target: u64,
    pe: bool,
    plt_thunks: &Map<u64, String>,
) -> ResolvedCall {
    if let Some(name) = plt_thunks.get(&target) {
        return ResolvedCall {
            target,
            provenance: CallProvenance::ExternalAbiImport,
            import_name: Some(CallSymbol::new(name)),
            clobbered_mask: volatile_mask(pe),
            required_input_mask: 0,
            wide_return: true,
            arg_count: abi_arg_slots(pe).len() as u8,
            wide_args: 0x3f,
        };
    }
    // Check if the internal callee is small and machine-verified via R4.17 CallSummary
    // (proving exact preserved/clobbered registers, e.g. GCC IPA-RA state checks).
    if let Ok(callee_graph) = image.function_structure(Some(revium_core::Va(target)))
        && callee_graph.lines.len() <= 64
    {
        let summary = crate::semantics::summaries::summarize_single_callee(
            image,
            target,
            SummaryBudget::default(),
        );
        let is_read_only_mem = summary.memory.kind == "None"
            || (summary.memory.kind == "Proven"
                && summary.memory.effects.iter().all(|e| e.direction == "read"));
        let has_verified_return = summary.return_value.as_ref().is_some_and(|r| r.verified);
        let reads_rsp = crate::semantics::llil::lift_graph(&callee_graph)
            .ok()
            .is_none_or(|llil| {
                llil.blocks
                    .iter()
                    .flat_map(|b| &b.ops)
                    .any(|op| match &op.kind {
                        crate::semantics::llil::LlilKind::Move { dst, src }
                        | crate::semantics::llil::LlilKind::ZeroExt { dst, src }
                        | crate::semantics::llil::LlilKind::SignExt { dst, src }
                        | crate::semantics::llil::LlilKind::UnaryOp { dst, src, .. }
                        | crate::semantics::llil::LlilKind::CondMove { dst, src, .. } => {
                            dst.slot != 4 && src.slot == 4
                        }
                        crate::semantics::llil::LlilKind::Load { addr, .. } => {
                            addr.base == Some(4) || addr.index.is_some_and(|(s, _)| s == 4)
                        }
                        _ => false,
                    })
            });
        if summary.status == SummaryStatus::Verified
            && summary.rsp_delta == Some(0)
            && is_read_only_mem
            && has_verified_return
            && !reads_rsp
        {
            let arg_slots = abi_arg_slots(pe);
            let mut arg_count = 0u8;
            let mut wide_args = 0u8;
            let mut required_input_mask = 0u16;
            for inp in &summary.inputs {
                if inp.slot < 16 {
                    required_input_mask |= 1u16 << inp.slot;
                }
            }
            for (i, &reg_slot) in arg_slots.iter().enumerate() {
                let name = display::slot(Slot(reg_slot));
                if let Some(inp) = summary.inputs.iter().find(|x| x.register == name) {
                    arg_count = (i as u8) + 1;
                    if inp.width_bits == 64 {
                        wide_args |= 1u8 << i;
                    }
                }
            }
            return ResolvedCall {
                target,
                provenance: CallProvenance::VerifiedSummary,
                import_name: None,
                clobbered_mask: summary.clobbered_mask(),
                required_input_mask,
                wide_return: summary
                    .return_value
                    .as_ref()
                    .is_some_and(|r| r.width_bits == 64),
                arg_count,
                wide_args,
            };
        }
    }
    ResolvedCall {
        target,
        provenance: CallProvenance::UnverifiedInternalAbi,
        import_name: None,
        clobbered_mask: volatile_mask(pe),
        required_input_mask: 0,
        wide_return: true,
        arg_count: abi_arg_slots(pe).len() as u8,
        wide_args: 0x3f,
    }
}

fn build_abi_call_expr(
    info: &ResolvedCall,
    tail: bool,
    pe: bool,
    state: &[Use; COUNT],
    clobbered: u16,
    bindings: &[Binding],
) -> Result<Op<Use>> {
    // For machine-verified summaries, fail closed if any proven callee input
    // register was clobbered by an earlier call and never reloaded.
    if info.provenance == CallProvenance::VerifiedSummary {
        ensure!(
            (clobbered & info.required_input_mask) == 0,
            "clobbered verified call argument"
        );
    }
    let arg_slots = abi_arg_slots(pe);
    let mut args = [None; 6];
    let mut actual_count = 0u8;
    let mut wide_args = info.wide_args;
    let max_args = usize::from(info.arg_count).min(arg_slots.len());
    for (i, &slot) in arg_slots.iter().take(max_args).enumerate() {
        if (clobbered & (1u16 << slot)) != 0 {
            continue;
        }
        let val = state[slot as usize];
        // For unverified/external calls, include arguments that were explicitly written
        // in the caller OR the first 2 incoming args if live, avoiding spurious unused args.
        let include = info.provenance == CallProvenance::VerifiedSummary
            || matches!(val, Use::Def(_))
            || i == 0;
        if include {
            args[i] = Some(val);
            actual_count = (i as u8) + 1;
            if let Use::Def(id) = val {
                if matches!(bindings[id].ty, Type::Wide64 | Type::Address64) {
                    wide_args |= 1u8 << i;
                } else {
                    wide_args &= !(1u8 << i);
                }
            }
        }
    }
    Ok(Op::AbiCall {
        target: info.target,
        args,
        arg_count: actual_count,
        wide_args,
        wide_return: info.wide_return,
        clobbered_mask: info.clobbered_mask,
        provenance: info.provenance,
        import_name: info.import_name,
        tail,
    })
}

#[allow(clippy::too_many_arguments)]
fn lift_caller_block(
    image: &Image<'_>,
    graph: &Structure,
    block: &crate::structure::Block,
    frame: &AbiFramePlan,
    import_slots: &Map<u64, String>,
    plt_thunks: &Map<u64, String>,
    tail_vas: &Set<u64>,
    block_map: &Map<u64, &crate::structure::Block>,
) -> Result<Trace> {
    let mut trace = Trace::default();
    let mut last = [None; stack::COUNT];
    let mut words = [false; 16];
    let mut remainder_unknown = false;
    let mut slots = stack::Slots::default();
    let external_stack = block.start != graph.root;

    for (_, line) in graph.lines.range(block.start..=block.last) {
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
        ensure!(
            !ins.is_invalid() && ins.len() == line.bytes.len(),
            "source width mismatch"
        );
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
                            action: super::super::FrameOp::Restore(reg.number() as u8),
                            before,
                            after,
                            closed: true,
                        },
                    ),
                }
            } else if !frame.normalize(line.va, &mut ins) {
                (None, Op::Opaque(super::super::Stop::UnknownStack))
            } else if matches!(ins.code(), Code::Nopd | Code::Nopq | Code::Nopw)
                && !ins.has_lock_prefix()
                && !ins.has_segment_prefix()
                && !ins.has_rep_prefix()
                && !ins.has_repne_prefix()
            {
                (None, Op::Padding)
            } else if tail_vas.contains(&line.va)
                && matches!(ins.code(), Code::Jmp_rel8_64 | Code::Jmp_rel32_64)
                && (plt_thunks.contains_key(&ins.near_branch_target())
                    || is_got_tail_stub(graph, block_map, ins.near_branch_target(), import_slots)
                        .is_some()
                    || is_sibling_function_entry(graph, ins.near_branch_target()))
            {
                (None, Op::Jump(ins.near_branch_target()))
            } else {
                image.lift_step_extended(
                    &ins,
                    &mut trace,
                    &words,
                    last[16],
                    &slots,
                    external_stack,
                    true,
                    import_slots,
                )
            };

        let mut reads_remainder = false;
        raw.map(|s| reads_remainder |= s == Slot(2));
        let (destination, raw) = if remainder_unknown && reads_remainder {
            (None, Op::Opaque(super::super::Stop::UnknownRemainder))
        } else {
            (destination, raw)
        };
        if matches!(raw, Op::Quotient32(..)) {
            remainder_unknown = true;
            words[2] = false;
        } else if matches!(raw, Op::ScaleRemainder(..)) {
            remainder_unknown = false;
        }
        let (destination, raw) = if slots.accept(raw, destination, trace.steps.len()) {
            (destination, raw)
        } else {
            (None, Op::Opaque(super::super::Stop::MemoryConflict))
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
        trace.steps.push(super::super::Step {
            source,
            destination,
            raw,
            ssa,
            definition,
        });
    }
    Ok(trace)
}
