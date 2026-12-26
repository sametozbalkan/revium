//! Frame tracking, stack-access classification, root CFG collection, and pure-call discovery.
use super::*;

#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct FrameState {
    pub(super) sp: i64,
    pub(super) bp: Option<i64>,
    saves: Vec<(i64, Register, Option<i64>)>,
}

pub(super) fn is_callee_saved(r: Register, pe: bool) -> bool {
    use Register::*;
    matches!(r, RBX | RBP | R12 | R13 | R14 | R15) || (pe && matches!(r, RSI | RDI))
}

pub(super) fn reads_access(a: OpAccess) -> bool {
    matches!(
        a,
        OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

pub(super) fn plain(ins: &Instruction) -> bool {
    !ins.has_lock_prefix()
        && !ins.has_segment_prefix()
        && !ins.has_rep_prefix()
        && !ins.has_repne_prefix()
}

pub(super) fn is_allowed_rsp_frame_op(ins: &Instruction) -> bool {
    if !plain(ins) {
        return false;
    }
    let is_fp_setup = matches!(ins.code(), Code::Mov_rm64_r64 | Code::Mov_r64_rm64)
        && ins.op0_kind() == OpKind::Register
        && ins.op1_kind() == OpKind::Register
        && ins.op0_register() == Register::RBP
        && ins.op1_register() == Register::RSP;
    let is_fp_teardown = matches!(ins.code(), Code::Mov_rm64_r64 | Code::Mov_r64_rm64)
        && ins.op0_kind() == OpKind::Register
        && ins.op1_kind() == OpKind::Register
        && ins.op0_register() == Register::RSP
        && ins.op1_register() == Register::RBP;
    (matches!(
        ins.code(),
        Code::Push_r64
            | Code::Pushq_imm8
            | Code::Pushq_imm32
            | Code::Pop_r64
            | Code::Call_rel32_64
            | Code::Call_rm64
            | Code::Retnq
            | Code::Leaveq
            | Code::Sub_rm64_imm8
            | Code::Sub_rm64_imm32
            | Code::Add_rm64_imm8
            | Code::Add_rm64_imm32
    ) && !(ins.code() == Code::Push_r64
        && ins.op0_kind() == OpKind::Register
        && ins.op0_register() == Register::RSP))
        || is_fp_setup
        || is_fp_teardown
}

pub(super) fn is_zeroing_xmm_insn(ins: &Instruction) -> bool {
    matches!(
        ins.code(),
        Code::Xorps_xmm_xmmm128
            | Code::Xorpd_xmm_xmmm128
            | Code::Pxor_xmm_xmmm128
            | Code::VEX_Vxorps_xmm_xmm_xmmm128
            | Code::VEX_Vxorpd_xmm_xmm_xmmm128
            | Code::VEX_Vpxor_xmm_xmm_xmmm128
    ) && ins.op0_kind() == OpKind::Register
        && ins.op1_kind() == OpKind::Register
        && ins.op0_register() == ins.op1_register()
}

pub(super) fn is_xmm_store_16(ins: &Instruction) -> bool {
    ins.op0_kind() == OpKind::Memory
        && ins.memory_size().size() == 16
        && ins.op1_kind() == OpKind::Register
        && ins.op1_register().is_xmm()
        && matches!(
            ins.mnemonic(),
            Mnemonic::Movaps
                | Mnemonic::Movups
                | Mnemonic::Movdqa
                | Mnemonic::Movdqu
                | Mnemonic::Vmovaps
                | Mnemonic::Vmovups
                | Mnemonic::Vmovdqa
                | Mnemonic::Vmovdqu
        )
}

pub(super) fn is_plain_mem_base(ins: &Instruction, r: Register) -> bool {
    plain(ins)
        && !matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m)
        && ins.memory_base() == r
        && ins.memory_index() == Register::None
        && !(ins.op0_kind() == OpKind::Register && ins.op0_register().full_register() == r)
        && !(ins.op1_kind() == OpKind::Register && ins.op1_register().full_register() == r)
}

pub(super) fn overlaps(a0: i32, a1: i32, b0: i32, b1: i32) -> bool {
    a0 < b1 && b0 < a1
}

pub(super) fn format_obj_id(start: i32, width_bytes: i32, include_width: bool) -> String {
    let abs = start.unsigned_abs();
    if include_width {
        format!("stack_obj_m{abs:x}_{width_bytes}")
    } else {
        format!("stack_obj_m{abs:x}")
    }
}

/// Tracks what stack pointer (if any) resides in each GPR `0..16`.

#[derive(Clone, PartialEq, Eq)]
pub(super) struct BlockInsn {
    pub(super) va: u64,
    pub(super) ins: Instruction,
    pub(super) frame_before: Option<FrameState>,
}

#[derive(Clone)]
pub(super) struct RootCfg {
    pub(super) blocks: Vec<u64>,
    pub(super) block_map: BTreeMap<u64, (u64, u64)>,
    pub(super) preds: BTreeMap<u64, BTreeSet<u64>>,
    pub(super) succs: BTreeMap<u64, Vec<u64>>,
    pub(super) frame_entry: BTreeMap<u64, Option<FrameState>>,
    pub(super) frame_balanced: bool,
    pub(super) unknown_sp_site: Option<(u64, u64, String)>,
}

pub(super) fn collect_root_cfg(
    graph: &Structure,
    image: Option<&Image<'_>>,
    boundaries: Option<&BoundaryIndex>,
    pe: bool,
    ret_cache: &mut Option<&mut crate::functions::SharedRetContext<'_>>,
    cancelled: &dyn Fn() -> bool,
) -> Option<RootCfg> {
    if cancelled() {
        return None;
    }
    let blocks_by_start: BTreeMap<u64, (u64, u64)> = graph
        .blocks
        .iter()
        .map(|b| (b.start, (b.start, b.last)))
        .collect();
    let plt_thunks = boundaries.map(|b| b.plt_thunks());
    let import_slots = boundaries.map(|b| b.import_slots());
    let mut prover = image
        .zip(boundaries)
        .map(|(img, b)| crate::functions::ReturnabilityProver::new(img, b));

    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    let mut tail_vas = BTreeSet::new();
    let mut noreturn_vas = BTreeSet::new();
    let mut trap_vas = BTreeSet::new();
    let mut succs: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut queue = VecDeque::from([graph.root]);

    let mut visited_steps = 0usize;
    while let Some(bstart) = queue.pop_front() {
        if visited_steps.is_multiple_of(64) && cancelled() {
            return None;
        }
        visited_steps += 1;
        if !visited.insert(bstart) {
            continue;
        }
        let Some(&(_, blast)) = blocks_by_start.get(&bstart) else {
            continue;
        };
        if let Some(line) = graph.lines.get(&bstart)
            && !line.owners.contains(&graph.root)
            && bstart != graph.root
        {
            visited.remove(&bstart);
            continue;
        }
        order.push(bstart);
        let Some(last_line) = graph.lines.get(&blast) else {
            succs.insert(bstart, Vec::new());
            continue;
        };
        let last_ins = Decoder::with_ip(64, &last_line.bytes, blast, DecoderOptions::NONE).decode();
        if last_ins.is_invalid() {
            succs.insert(bstart, Vec::new());
            continue;
        }
        if crate::functions::is_hardware_trap(&last_ins, pe) {
            trap_vas.insert(blast);
            succs.insert(bstart, Vec::new());
            continue;
        }
        if crate::functions::is_ambiguous_stop(&last_ins).is_some() {
            succs.insert(bstart, Vec::new());
            continue;
        }
        if last_ins.code() == Code::Retnq {
            succs.insert(bstart, Vec::new());
            continue;
        }
        if last_ins.code() == Code::Jmp_rm64
            && last_ins.memory_base() == Register::RIP
            && last_ins.memory_index() == Register::None
            && import_slots.is_some_and(|m| m.contains_key(&last_ins.ip_rel_memory_address()))
        {
            tail_vas.insert(blast);
            succs.insert(bstart, Vec::new());
            continue;
        }
        if matches!(last_ins.code(), Code::Jmp_rel8_64 | Code::Jmp_rel32_64) {
            let dst = last_ins.near_branch_target();
            let is_cold = image.zip(boundaries).is_some_and(|(img, b)| {
                b.classify_cold_fragment(img, graph.root, dst, false)
                    .is_some()
            });
            let is_tail = !is_cold
                && (plt_thunks.is_some_and(|m| m.contains_key(&dst))
                    || image
                        .zip(boundaries)
                        .is_some_and(|(img, b)| b.got_stub_import(img, dst).is_some())
                    || boundaries
                        .is_some_and(|b| b.is_verified_sibling_entry(graph.root, dst).is_some()));
            if is_tail {
                tail_vas.insert(blast);
                succs.insert(bstart, Vec::new());
                continue;
            }
        }
        let mut block_succs = Vec::new();
        if last_ins.code() == Code::Call_rel32_64 || last_ins.code() == Code::Call_rm64 {
            let resume = blast.saturating_add(last_line.bytes.len() as u64);
            let is_import_nr = if last_ins.code() == Code::Call_rm64
                && last_ins.memory_base() == Register::RIP
                && last_ins.memory_index() == Register::None
            {
                let slot = last_ins.ip_rel_memory_address();
                if let Some(ref p) = prover {
                    matches!(
                        p.prove_import_slot(slot),
                        Some((_, crate::functions::Returnability::ImportedKnownAbiNoReturn))
                    )
                } else {
                    false
                }
            } else {
                false
            };
            let is_direct_nr = if last_ins.code() == Code::Call_rel32_64 {
                if let Some(ref mut p) = prover {
                    let (ret, _) = p.prove_direct_target_cached(
                        last_ins.near_branch_target(),
                        ret_cache,
                        cancelled,
                    )?;
                    matches!(
                        ret,
                        crate::functions::Returnability::ImportedKnownAbiNoReturn
                            | crate::functions::Returnability::ProvenBodyNoReturn
                    )
                } else {
                    false
                }
            } else {
                false
            };
            if is_import_nr || is_direct_nr {
                noreturn_vas.insert(blast);
            } else if blocks_by_start.contains_key(&resume)
                && graph
                    .lines
                    .get(&resume)
                    .is_some_and(|l| l.owners.contains(&graph.root))
            {
                block_succs.push(resume);
                queue.push_back(resume);
            }
            succs.insert(bstart, block_succs);
            continue;
        }
        for edge in graph.outgoing(blast) {
            if matches!(edge.kind, Kind::Data | Kind::Call) {
                continue;
            }
            let Some(dst) = edge.to else { continue };
            if blocks_by_start.contains_key(&dst)
                && graph
                    .lines
                    .get(&dst)
                    .is_some_and(|l| l.owners.contains(&graph.root) || dst == graph.root)
                && !block_succs.contains(&dst)
            {
                block_succs.push(dst);
                queue.push_back(dst);
            }
        }
        succs.insert(bstart, block_succs);
    }

    let mut preds: BTreeMap<u64, BTreeSet<u64>> =
        order.iter().map(|&b| (b, BTreeSet::new())).collect();
    for (&from, outs) in &succs {
        for &to in outs {
            if let Some(p) = preds.get_mut(&to) {
                p.insert(from);
            }
        }
    }

    // Propagate FrameState across root blocks without failing hard on unknown SP.
    let mut frame_entry: BTreeMap<u64, Option<FrameState>> = BTreeMap::new();
    frame_entry.insert(graph.root, Some(FrameState::default()));
    let mut fqueue = VecDeque::from([graph.root]);
    let mut frame_balanced = true;
    let mut unknown_sp_site: Option<(u64, u64, String)> = None;
    let mut factory = InstructionInfoFactory::new();

    while let Some(bstart) = fqueue.pop_front() {
        let Some(&(_, blast)) = blocks_by_start.get(&bstart) else {
            continue;
        };
        let mut st = frame_entry.get(&bstart).cloned().flatten();
        if st.is_some() {
            for (&va, line) in graph.lines.range(bstart..=blast) {
                let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
                let Some(cur) = st.as_mut() else { break };
                if ins.is_invalid() || ins.len() != line.bytes.len() {
                    frame_balanced = false;
                    if unknown_sp_site.is_none() {
                        unknown_sp_site = Some((bstart, va, "invalid instruction".into()));
                    }
                    st = None;
                    break;
                }
                if let Err(reason) = step_frame(cur, &ins, pe, &mut factory) {
                    frame_balanced = false;
                    if unknown_sp_site.is_none() {
                        unknown_sp_site = Some((bstart, va, reason.into()));
                    }
                    st = None;
                    break;
                }
            }
        }
        if let Some(final_st) = st.as_ref() {
            let last_line = &graph.lines[&blast];
            let last_ins =
                Decoder::with_ip(64, &last_line.bytes, blast, DecoderOptions::NONE).decode();
            if !noreturn_vas.contains(&blast)
                && !trap_vas.contains(&blast)
                && (last_ins.code() == Code::Retnq || tail_vas.contains(&blast))
                && (final_st.sp != 0 || !final_st.saves.is_empty())
            {
                frame_balanced = false;
                if unknown_sp_site.is_none() {
                    unknown_sp_site = Some((bstart, blast, "unbalanced frame at exit".into()));
                }
            }
        }
        if let Some(outs) = succs.get(&bstart) {
            for &dst in outs {
                match frame_entry.get(&dst) {
                    None => {
                        frame_entry.insert(dst, st.clone());
                        fqueue.push_back(dst);
                    }
                    Some(prev) if prev == &st => {}
                    Some(prev) if prev.is_none() => {}
                    Some(_) => {
                        frame_balanced = false;
                        if unknown_sp_site.is_none() {
                            unknown_sp_site =
                                Some((dst, dst, "conflicting frame state at merge".into()));
                        }
                        frame_entry.insert(dst, None);
                        fqueue.push_back(dst);
                    }
                }
            }
        }
    }

    Some(RootCfg {
        blocks: order,
        block_map: blocks_by_start,
        preds,
        succs,
        frame_entry,
        frame_balanced,
        unknown_sp_site,
    })
}

pub(super) fn step_frame(
    st: &mut FrameState,
    ins: &Instruction,
    pe: bool,
    factory: &mut InstructionInfoFactory,
) -> Result<(), &'static str> {
    let p = plain(ins);
    match ins.code() {
        Code::Push_r64 if p && ins.op0_register() != Register::RSP => {
            let r = ins.op0_register();
            st.sp = st.sp.checked_sub(8).ok_or("sp underflow")?;
            if is_callee_saved(r, pe) && st.saves.len() < 32 {
                st.saves.push((st.sp, r, st.bp));
            }
        }
        Code::Pushq_imm8 | Code::Pushq_imm32 if p => {
            st.sp = st.sp.checked_sub(8).ok_or("sp underflow")?;
        }
        Code::Pop_r64 if p && ins.op0_register() != Register::RSP => {
            let r = ins.op0_register();
            if let Some(&(slot, saved_r, saved_bp)) = st.saves.last()
                && slot == st.sp
                && saved_r == r
            {
                st.saves.pop();
                if r == Register::RBP {
                    st.bp = saved_bp;
                }
                st.sp += 8;
            } else if !is_callee_saved(r, pe)
                && st.sp < 0
                && !st
                    .saves
                    .last()
                    .is_some_and(|(slot, _, _)| *slot < st.sp + 8)
            {
                st.sp += 8;
            } else {
                return Err("unmatched pop");
            }
        }
        Code::Leaveq if p => {
            let target_bp = st.bp.ok_or("unknown frame pointer at leave")?;
            if target_bp < st.sp
                || target_bp > 0
                || st
                    .saves
                    .last()
                    .is_some_and(|(slot, _, _)| *slot < target_bp)
            {
                return Err("leave crosses saved slot");
            }
            st.sp = target_bp;
            let Some(&(slot, saved_r, saved_bp)) = st.saves.last() else {
                return Err("leave without saved rbp");
            };
            if slot != st.sp || saved_r != Register::RBP {
                return Err("mismatched rbp at leave");
            }
            st.saves.pop();
            st.bp = saved_bp;
            st.sp += 8;
        }
        Code::Mov_rm64_r64 | Code::Mov_r64_rm64
            if p && ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Register
                && ins.op0_register() == Register::RBP
                && ins.op1_register() == Register::RSP =>
        {
            st.bp = Some(st.sp);
        }
        Code::Mov_rm64_r64 | Code::Mov_r64_rm64
            if p && ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Register
                && ins.op0_register() == Register::RSP
                && ins.op1_register() == Register::RBP =>
        {
            let target_bp = st.bp.ok_or("unknown frame pointer at release")?;
            if target_bp < st.sp
                || target_bp > 0
                || st
                    .saves
                    .last()
                    .is_some_and(|(slot, _, _)| *slot < target_bp)
            {
                return Err("release crosses saved slot");
            }
            st.sp = target_bp;
        }
        Code::Sub_rm64_imm8 | Code::Sub_rm64_imm32
            if p && ins.op0_kind() == OpKind::Register && ins.op0_register() == Register::RSP =>
        {
            let imm = if ins.code() == Code::Sub_rm64_imm8 {
                ins.immediate8to64()
            } else {
                ins.immediate32to64()
            };
            let next = st.sp.checked_sub(imm).ok_or("sp overflow")?;
            if !(MIN_STACK_OFFSET..=0).contains(&next) {
                return Err("sp allocation out of bounds");
            }
            if st.saves.last().is_some_and(|(slot, _, _)| *slot < next) {
                return Err("allocation crosses saved slot");
            }
            st.sp = next;
        }
        Code::Add_rm64_imm8 | Code::Add_rm64_imm32
            if p && ins.op0_kind() == OpKind::Register && ins.op0_register() == Register::RSP =>
        {
            let imm = if ins.code() == Code::Add_rm64_imm8 {
                ins.immediate8to64()
            } else {
                ins.immediate32to64()
            };
            let next = st.sp.checked_add(imm).ok_or("sp overflow")?;
            if !(MIN_STACK_OFFSET..=0).contains(&next) {
                return Err("sp release out of bounds");
            }
            if st.saves.last().is_some_and(|(slot, _, _)| *slot < next) {
                return Err("release crosses saved slot");
            }
            st.sp = next;
        }
        Code::Call_rel32_64 | Code::Call_rm64 | Code::Retnq if p => {}
        _ => {
            let info = factory.info(ins);
            for u in info.used_registers() {
                if frames::writes(u.access()) {
                    let r = u.register().full_register();
                    if r == Register::RSP {
                        return Err("non-constant stack pointer update");
                    }
                    if r == Register::RBP {
                        st.bp = None;
                    }
                }
            }
        }
    }
    Ok(())
}

pub(super) fn normalized_stack_offset(st: &FrameState, ins: &Instruction, pe: bool) -> Option<i32> {
    if !plain(ins) || ins.memory_index() != Register::None {
        return None;
    }
    let base_val = match ins.memory_base() {
        Register::RSP => st.sp,
        Register::RBP => st.bp?,
        _ => return None,
    };
    let disp = ins.memory_displacement64() as i64;
    let entry_off = base_val.checked_add(disp)?;
    let valid_lower = if pe {
        entry_off >= st.sp
    } else {
        entry_off >= st.sp - 128
    };
    if !valid_lower || !(MIN_STACK_OFFSET..=-1).contains(&entry_off) {
        return None;
    }
    i32::try_from(entry_off).ok()
}

pub(super) fn normalized_stack_interval(
    st: &FrameState,
    ins: &Instruction,
    pe: bool,
) -> Option<(i32, i32, u16)> {
    let start = normalized_stack_offset(st, ins, pe)?;
    let size = ins.memory_size().size() as i64;
    if !matches!(size, 1 | 2 | 4 | 8 | 16) {
        return None;
    }
    let end = i64::from(start).checked_add(size)?;
    if end > 0 {
        return None;
    }
    // Exclude callee-save register slots.
    if st
        .saves
        .iter()
        .any(|&(s, _, _)| s < end && i64::from(start) < s + 8)
    {
        return None;
    }
    let end32 = i32::try_from(end).ok()?;
    Some((start, end32, (size * 8) as u16))
}

#[derive(Clone, Copy)]
pub(super) enum StackAccessKind {
    Read,
    Write,
    Rmw,
    ZeroFill,
}

pub(super) fn classify_stack_access(
    ins: &Instruction,
    factory: &mut InstructionInfoFactory,
    zero_xmms: u16,
) -> Option<StackAccessKind> {
    if matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m) {
        return None;
    }
    let info = factory.info(ins);
    let mems = info.used_memory();
    if mems.is_empty() {
        return None;
    }
    let mut is_read = false;
    let mut is_write = false;
    for m in mems {
        match m.access() {
            OpAccess::Read | OpAccess::CondRead => is_read = true,
            OpAccess::Write | OpAccess::CondWrite => is_write = true,
            OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                is_read = true;
                is_write = true;
            }
            _ => {}
        }
    }
    if !is_read && !is_write {
        return None;
    }
    if is_write && !is_read && is_xmm_store_16(ins) {
        let reg = ins.op1_register();
        if reg.is_xmm() && (zero_xmms & (1u16 << reg.number())) != 0 {
            return Some(StackAccessKind::ZeroFill);
        }
    }
    Some(match (is_read, is_write) {
        (true, true) => StackAccessKind::Rmw,
        (false, true) => StackAccessKind::Write,
        _ => StackAccessKind::Read,
    })
}

pub(super) fn is_frame_housekeeping(ins: &Instruction) -> bool {
    plain(ins)
        && matches!(
            ins.code(),
            Code::Push_r64
                | Code::Pushq_imm8
                | Code::Pushq_imm32
                | Code::Pop_r64
                | Code::Leaveq
                | Code::Retnq
                | Code::Call_rel32_64
                | Code::Call_rm64
        )
}

pub(super) fn compute_rpo(root: u64, blocks: &[u64], succs: &BTreeMap<u64, Vec<u64>>) -> Vec<u64> {
    let mut visited = BTreeSet::new();
    let mut post = Vec::new();
    let mut stack: Vec<(u64, usize)> = vec![(root, 0)];
    visited.insert(root);
    while let Some((node, idx)) = stack.last_mut() {
        let outs = succs.get(node).map(Vec::as_slice).unwrap_or(&[]);
        if *idx < outs.len() {
            let next = outs[*idx];
            *idx += 1;
            if visited.insert(next) {
                stack.push((next, 0));
            }
        } else {
            post.push(*node);
            stack.pop();
        }
    }
    post.reverse();
    for &b in blocks {
        if !visited.contains(&b) {
            post.push(b);
        }
    }
    post
}

#[allow(clippy::too_many_arguments)]
pub(super) fn compute_pure_call_inputs_from_cfg(
    image: &Image<'_>,
    graph: &Structure,
    cfg: &RootCfg,
    decoded: Option<&BTreeMap<u64, Vec<BlockInsn>>>,
    boundaries: Option<&BoundaryIndex>,
    ret_cache: &mut Option<&mut crate::functions::SharedRetContext<'_>>,
    sum_cache: &mut Option<&mut crate::semantics::summaries::StagedSummaryCache<'_>>,
    cancelled: &dyn Fn() -> bool,
) -> anyhow::Result<BTreeMap<u64, u16>> {
    const MAX_PURE_CALL_TARGETS: usize = 64;
    if cancelled() {
        anyhow::bail!("analysis cancelled");
    }
    let plt_thunks = boundaries.map(|b| b.plt_thunks());
    let mut targets = BTreeSet::new();
    for &bstart in &cfg.blocks {
        if let Some(dec) = decoded {
            let Some(insns) = dec.get(&bstart) else {
                continue;
            };
            for bi in insns {
                if bi.ins.code() != Code::Call_rel32_64 {
                    continue;
                }
                let target = bi.ins.near_branch_target();
                if target == graph.root {
                    continue;
                }
                if plt_thunks.is_some_and(|m| m.contains_key(&target))
                    || boundaries.is_some_and(|b| b.got_stub_import(image, target).is_some())
                {
                    continue;
                }
                if targets.len() >= MAX_PURE_CALL_TARGETS {
                    break;
                }
                targets.insert(target);
            }
        } else {
            let Some(&(_, blast)) = cfg.block_map.get(&bstart) else {
                continue;
            };
            for (&va, line) in graph.lines.range(bstart..=blast) {
                let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
                if ins.code() != Code::Call_rel32_64 {
                    continue;
                }
                let target = ins.near_branch_target();
                if target == graph.root {
                    continue;
                }
                if plt_thunks.is_some_and(|m| m.contains_key(&target))
                    || boundaries.is_some_and(|b| b.got_stub_import(image, target).is_some())
                {
                    continue;
                }
                if targets.len() >= MAX_PURE_CALL_TARGETS {
                    break;
                }
                targets.insert(target);
            }
        }
        if targets.len() >= MAX_PURE_CALL_TARGETS {
            break;
        }
    }
    if targets.is_empty() {
        return Ok(BTreeMap::new());
    }
    let budget = crate::semantics::SummaryBudget::default();
    let mut local_cache;
    let mut out = BTreeMap::new();
    for target in targets {
        if cancelled() {
            anyhow::bail!("analysis cancelled");
        }
        let summary = match sum_cache.as_deref_mut() {
            Some(sc) => crate::semantics::summaries::summarize_single_callee_cached(
                image, target, budget, sc, boundaries, ret_cache, cancelled,
            ),
            None => {
                local_cache = crate::semantics::summaries::StagedSummaryCache::new(None);
                crate::semantics::summaries::summarize_single_callee_cached(
                    image,
                    target,
                    budget,
                    &mut local_cache,
                    boundaries,
                    ret_cache,
                    cancelled,
                )
            }
        };
        let Some(summary) = summary else {
            anyhow::bail!("analysis cancelled");
        };
        if summary.status == SummaryStatus::Verified && !summary.has_memory_write_barrier() {
            let input_mask = summary.inputs.iter().fold(0u16, |acc, inp| {
                if inp.slot < 16 {
                    acc | (1u16 << inp.slot)
                } else {
                    acc
                }
            });
            out.insert(target, input_mask);
        }
    }
    Ok(out)
}
