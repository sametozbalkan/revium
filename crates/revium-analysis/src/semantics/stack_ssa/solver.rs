//! Pass 1 discovery, Pass 2 fixed-point Memory SSA solver, and report finalization.
use super::*;

/// Tracks what stack pointer (if any) resides in each GPR `0..16`.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum PtrOrigin {
    #[default]
    None,
    /// Known entry-relative offset `off < 0`.
    Fixed(i32),
    /// Unknown offset derived from a stack pointer (escalates to `escaped_all` on escape).
    UnknownStack,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct FlowState {
    /// Current reaching version ID per object index.
    pub(super) versions: Vec<u32>,
    /// GPR stack-pointer provenance.
    pub(super) ptr_origins: [PtrOrigin; 16],
    /// True if full frame escaped (`mov reg, rsp`, indexed write/lea, non-constant ptr escape).
    pub(super) escaped_all: bool,
    /// Minimum entry-relative offset escaped by `lea [rsp/rbp+disp]`.
    pub(super) escaped_min_offset: Option<i32>,
    /// XMM registers known to contain all zeros (`xorps xmm, xmm`).
    pub(super) zero_xmms: u16,
    /// True once `UnknownSp` has occurred on this path.
    pub(super) sp_unknown: bool,
}

pub(crate) fn analyze_with_pure_inputs(
    graph: &Structure,
    image: Option<&Image<'_>>,
    boundaries: Option<&BoundaryIndex>,
    flow: &Flow,
    pure_call_inputs: &BTreeMap<u64, u16>,
    pe: bool,
) -> Option<StackMemoryReport> {
    let mut no_ret = None;
    let cfg = collect_root_cfg(graph, image, boundaries, pe, &mut no_ret, &|| false)?;
    let (rpo, decoded, intervals, has_potential_barrier, truncated) =
        prepare_pass1(graph, &cfg, pe);
    if intervals.is_empty() && !has_potential_barrier {
        return None;
    }
    solve_with_prepared(
        graph,
        &cfg,
        rpo,
        decoded,
        intervals,
        truncated,
        flow,
        pure_call_inputs,
        pe,
        &|| false,
    )
    .ok()
    .flatten()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn analyze_with_shared_state(
    graph: &Structure,
    image: &Image<'_>,
    boundaries: &BoundaryIndex,
    flow: &Flow,
    pe: bool,
    ret_cache: &mut Option<&mut crate::functions::SharedRetContext<'_>>,
    sum_cache: &mut Option<&mut crate::semantics::summaries::StagedSummaryCache<'_>>,
    cancelled: &dyn Fn() -> bool,
) -> anyhow::Result<Option<StackMemoryReport>> {
    if cancelled() {
        anyhow::bail!("analysis cancelled");
    }
    let Some(cfg) = collect_root_cfg(
        graph,
        Some(image),
        Some(boundaries),
        pe,
        ret_cache,
        cancelled,
    ) else {
        anyhow::bail!("analysis cancelled");
    };
    let (rpo, decoded, intervals, has_potential_barrier, truncated) =
        prepare_pass1(graph, &cfg, pe);
    if intervals.is_empty() && !has_potential_barrier {
        return Ok(None);
    }
    if cancelled() {
        anyhow::bail!("analysis cancelled");
    }
    let pure_call_inputs = compute_pure_call_inputs_from_cfg(
        image,
        graph,
        &cfg,
        Some(&decoded),
        Some(boundaries),
        ret_cache,
        sum_cache,
        cancelled,
    )?;
    solve_with_prepared(
        graph,
        &cfg,
        rpo,
        decoded,
        intervals,
        truncated,
        flow,
        &pure_call_inputs,
        pe,
        cancelled,
    )
}

#[allow(clippy::type_complexity)]
fn prepare_pass1(
    graph: &Structure,
    cfg: &RootCfg,
    pe: bool,
) -> (
    Vec<u64>,
    BTreeMap<u64, Vec<BlockInsn>>,
    BTreeSet<(i32, i32)>,
    bool,
    bool,
) {
    let rpo = compute_rpo(graph.root, &cfg.blocks, &cfg.succs);
    let mut factory = InstructionInfoFactory::new();

    // Decode all instructions with their per-instruction FrameState.
    let mut decoded: BTreeMap<u64, Vec<BlockInsn>> = BTreeMap::new();
    for &bstart in &rpo {
        let Some(&(_, blast)) = cfg.block_map.get(&bstart) else {
            continue;
        };
        let mut st = cfg.frame_entry.get(&bstart).cloned().flatten();
        let mut insns = Vec::new();
        for (&va, line) in graph.lines.range(bstart..=blast) {
            let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
            let before = st.clone();
            if let Some(cur) = st.as_mut()
                && (ins.is_invalid()
                    || ins.len() != line.bytes.len()
                    || step_frame(cur, &ins, pe, &mut factory).is_err())
            {
                st = None;
            }
            insns.push(BlockInsn {
                va,
                ins,
                frame_before: before,
            });
        }
        decoded.insert(bstart, insns);
    }

    // Pass 1: Discover all stack object intervals `(start, end)` and check if any barrier exists.
    let mut intervals = BTreeSet::<(i32, i32)>::new();
    let mut truncated = false;
    let mut has_potential_barrier = !cfg.frame_balanced;

    for &bstart in &rpo {
        let Some(insns) = decoded.get(&bstart) else {
            continue;
        };
        let mut zero_xmms = 0u16;
        for bi in insns {
            let ins = &bi.ins;
            if is_zeroing_xmm_insn(ins) {
                zero_xmms |= 1u16 << ins.op0_register().number();
            } else if ins.op0_kind() == OpKind::Register && ins.op0_register().is_xmm() {
                zero_xmms &= !(1u16 << ins.op0_register().number());
            }
            let Some(st) = bi.frame_before.as_ref() else {
                continue;
            };
            let bp_active = st.bp.is_some();
            if is_frame_housekeeping(ins) {
                if matches!(ins.code(), Code::Push_r64)
                    && ins.op0_kind() == OpKind::Register
                    && (ins.op0_register() == Register::RSP
                        || (bp_active && ins.op0_register() == Register::RBP))
                {
                    has_potential_barrier = true;
                }
                continue;
            }
            if matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m)
                && (ins.memory_base() == Register::RSP
                    || ins.memory_index() == Register::RSP
                    || (bp_active
                        && (ins.memory_base() == Register::RBP
                            || ins.memory_index() == Register::RBP)))
            {
                has_potential_barrier = true;
                continue;
            }
            if ins.memory_index() != Register::None
                && (ins.memory_base() == Register::RSP
                    || (bp_active && ins.memory_base() == Register::RBP))
            {
                has_potential_barrier = true;
                continue;
            }
            let info = factory.info(ins);
            let reads_rsp = info
                .used_registers()
                .iter()
                .any(|u| u.register().full_register() == Register::RSP && reads_access(u.access()));
            let reads_active_bp = bp_active
                && info.used_registers().iter().any(|u| {
                    u.register().full_register() == Register::RBP && reads_access(u.access())
                });
            if (reads_rsp
                && !is_allowed_rsp_frame_op(ins)
                && !is_plain_mem_base(ins, Register::RSP))
                || (reads_active_bp
                    && !is_allowed_rsp_frame_op(ins)
                    && !is_plain_mem_base(ins, Register::RBP))
            {
                has_potential_barrier = true;
                continue;
            }
            if classify_stack_access(ins, &mut factory, zero_xmms).is_some()
                && let Some((start, end, _)) = normalized_stack_interval(st, ins, pe)
            {
                if intervals.len() < MAX_STACK_OBJECTS {
                    intervals.insert((start, end));
                } else if !intervals.contains(&(start, end)) {
                    truncated = true;
                }
            }
        }
    }

    (rpo, decoded, intervals, has_potential_barrier, truncated)
}

#[allow(clippy::too_many_arguments)]
fn solve_with_prepared(
    graph: &Structure,
    cfg: &RootCfg,
    rpo: Vec<u64>,
    decoded: BTreeMap<u64, Vec<BlockInsn>>,
    intervals: BTreeSet<(i32, i32)>,
    mut truncated: bool,
    flow: &Flow,
    pure_call_inputs: &BTreeMap<u64, u16>,
    pe: bool,
    cancelled: &dyn Fn() -> bool,
) -> anyhow::Result<Option<StackMemoryReport>> {
    let mut factory = InstructionInfoFactory::new();

    // Build sorted object metadata and deterministic IDs.
    let mut start_counts: BTreeMap<i32, usize> = BTreeMap::new();
    for &(start, _) in &intervals {
        *start_counts.entry(start).or_default() += 1;
    }
    let mut objects: Vec<StackObject> = intervals
        .iter()
        .map(|&(start, end)| {
            let width_bytes = end - start;
            let include_width = start_counts.get(&start).copied().unwrap_or(0) > 1;
            StackObject {
                id: format_obj_id(start, width_bytes, include_width),
                start,
                end,
                width_bits: (width_bytes * 8) as u16,
                status: StackObjectStatus::LocalTracked,
                provenance: "frame_local".into(),
                def_sites: Vec::new(),
                read_sites: Vec::new(),
                escape_sites: Vec::new(),
                barrier_ids: Vec::new(),
                survives_barriers: false,
            }
        })
        .collect();
    let obj_index: BTreeMap<(i32, i32), usize> = objects
        .iter()
        .enumerate()
        .map(|(i, o)| ((o.start, o.end), i))
        .collect();
    let n_obj = objects.len();

    // Collect promoted offsets from `Flow::Ready(prog)`.
    let mut promoted_offsets = BTreeSet::<i32>::new();
    if let Flow::Ready(prog) = flow {
        for n in &prog.nodes {
            for p in &n.phis {
                if stack::is_stack_slot(p.output.slot) {
                    promoted_offsets.insert(i32::from(p.output.slot.0) - 145);
                }
            }
            for a in &n.body {
                if let Some(acc) = stack::stack_access_of(a.expr)
                    && stack::slot(acc.offset).is_some_and(stack::is_stack_slot)
                {
                    promoted_offsets.insert(acc.offset);
                }
            }
        }
    }

    // Seed initial `LiveIn` version for each object.
    let mut versions: Vec<MemorySsaVersion> = Vec::with_capacity(n_obj);
    let mut live_in_ids = Vec::with_capacity(n_obj);
    for o in &objects {
        let id = versions.len() as u32;
        versions.push(MemorySsaVersion {
            id,
            object_id: o.id.clone(),
            block_va: graph.root,
            site: None,
            kind: MemoryVersionKind::LiveIn,
            width_bits: o.width_bits,
            prev_version: None,
            incoming: Vec::new(),
            has_clobber_incoming: false,
            barrier_id: None,
        });
        live_in_ids.push(id);
    }

    // Detect natural-loop headers (targets of back-edges in RPO) for Phi stability.
    let rpo_pos: BTreeMap<u64, usize> = rpo.iter().enumerate().map(|(i, &b)| (b, i)).collect();
    let mut loop_headers = BTreeSet::new();
    for (&from, outs) in &cfg.succs {
        if let Some(&fp) = rpo_pos.get(&from) {
            for &to in outs {
                if let Some(&tp) = rpo_pos.get(&to)
                    && tp <= fp
                {
                    loop_headers.insert(to);
                }
            }
        }
    }

    // Pass 2: Bounded fixed-point to converge per-block exit FlowState (versions + escapes).
    // On the final converged pass, we record exact uses/barriers/def/read/escape sites.
    let mut block_out: BTreeMap<u64, FlowState> = BTreeMap::new();
    let mut header_phi_ids: BTreeMap<(u64, usize), u32> = BTreeMap::new();

    let mut converged = false;
    let mut final_escaped_all = false;
    let mut final_escaped_min: Option<i32> = None;

    let mut uses: Vec<MemorySsaUse> = Vec::new();
    let mut barriers: Vec<MemoryBarrier> = Vec::new();
    let mut obj_def_sites: Vec<BTreeSet<u64>> = vec![BTreeSet::new(); n_obj];
    let mut obj_read_sites: Vec<BTreeSet<u64>> = vec![BTreeSet::new(); n_obj];
    let mut obj_escape_sites: Vec<BTreeSet<u64>> = vec![BTreeSet::new(); n_obj];
    let mut obj_barrier_ids: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); n_obj];
    let mut obj_escaped_lea = vec![false; n_obj];
    let mut obj_escaped_sp = vec![false; n_obj];
    // S4: Precompute pairwise overlaps from Pass 1 intervals so overlap status
    // is order-independent across sibling branches.
    let precomputed_overlapped: Vec<bool> = (0..n_obj)
        .map(|i| {
            (0..n_obj).any(|j| {
                i != j
                    && overlaps(
                        objects[i].start,
                        objects[i].end,
                        objects[j].start,
                        objects[j].end,
                    )
            })
        })
        .collect();
    let mut obj_overlapped = precomputed_overlapped.clone();
    let mut obj_unknown_idx = vec![false; n_obj];
    let mut obj_unknown_sp = vec![false; n_obj];

    // Reserve phi versions across iterations until block_out stabilizes; then run one clean recording pass.
    let mut phi_snapshot: BTreeMap<(u64, usize), Vec<(u64, u32)>> = BTreeMap::new();
    let mut phi_clobber_state: BTreeMap<(u64, usize), bool> = BTreeMap::new();
    let iter_versions_base = versions.clone();
    // M2: Retain completed previous-iteration versions so back-edge version IDs
    // from `block_out` are NEVER looked up inside the partially-rebuilt `versions`.
    let mut prev_versions: Vec<MemorySsaVersion> = versions.clone();

    let mut iter_count = 0usize;
    let mut non_converged = false;
    loop {
        if cancelled() {
            anyhow::bail!("analysis cancelled");
        }
        iter_count += 1;
        if iter_count > MAX_MEM_SSA_ITERS {
            truncated = true;
            non_converged = true;
            final_escaped_all = true;
            break;
        }
        let mut changed = false;
        let is_record_pass = converged;
        if is_record_pass {
            uses.clear();
            barriers.clear();
            for s in &mut obj_def_sites {
                s.clear();
            }
            for s in &mut obj_read_sites {
                s.clear();
            }
            for s in &mut obj_escape_sites {
                s.clear();
            }
            for s in &mut obj_barrier_ids {
                s.clear();
            }
            obj_escaped_lea.fill(false);
            obj_escaped_sp.fill(false);
            obj_overlapped.clone_from_slice(&precomputed_overlapped);
            obj_unknown_idx.fill(false);
            obj_unknown_sp.fill(false);
            final_escaped_all = false;
            final_escaped_min = None;
            versions = iter_versions_base.clone();
            header_phi_ids.clear();
        } else {
            versions = iter_versions_base.clone();
            header_phi_ids.clear();
        }

        let mut next_block_out: BTreeMap<u64, FlowState> = BTreeMap::new();
        let mut emitted_unknown_sp_barrier = false;

        for &bstart in &rpo {
            let preds = cfg.preds.get(&bstart).cloned().unwrap_or_default();
            let mut st = if preds.is_empty() {
                FlowState {
                    versions: live_in_ids.clone(),
                    ptr_origins: [PtrOrigin::None; 16],
                    escaped_all: false,
                    escaped_min_offset: None,
                    zero_xmms: 0,
                    sp_unknown: false,
                }
            } else {
                // Gather available predecessor states (from current pass or prior iteration for back-edges).
                let avail: Vec<(u64, &FlowState)> = preds
                    .iter()
                    .filter_map(|p| {
                        next_block_out
                            .get(p)
                            .or_else(|| block_out.get(p))
                            .map(|s| (*p, s))
                    })
                    .collect();
                let mut merged = FlowState {
                    versions: live_in_ids.clone(),
                    ptr_origins: avail
                        .first()
                        .map(|(_, s)| s.ptr_origins)
                        .unwrap_or([PtrOrigin::None; 16]),
                    escaped_all: avail.iter().any(|(_, s)| s.escaped_all),
                    escaped_min_offset: avail
                        .iter()
                        .filter_map(|(_, s)| s.escaped_min_offset)
                        .min(),
                    zero_xmms: avail.iter().fold(u16::MAX, |acc, (_, s)| acc & s.zero_xmms),
                    sp_unknown: avail.iter().any(|(_, s)| s.sp_unknown),
                };
                if avail.len() > 1 {
                    for r in 0..16 {
                        if avail
                            .iter()
                            .any(|(_, s)| s.ptr_origins[r] != merged.ptr_origins[r])
                        {
                            // Conflicting pointer origins: if any holds a stack ptr, mark UnknownStack.
                            if avail
                                .iter()
                                .any(|(_, s)| s.ptr_origins[r] != PtrOrigin::None)
                            {
                                merged.ptr_origins[r] = PtrOrigin::UnknownStack;
                            } else {
                                merged.ptr_origins[r] = PtrOrigin::None;
                            }
                        }
                    }
                }
                for obj_i in 0..n_obj {
                    let incoming_pairs: Vec<(u64, u32)> =
                        avail.iter().map(|&(p, s)| (p, s.versions[obj_i])).collect();
                    if incoming_pairs.is_empty() {
                        merged.versions[obj_i] = live_in_ids[obj_i];
                    } else if incoming_pairs.len() == 1 && !loop_headers.contains(&bstart) {
                        merged.versions[obj_i] = incoming_pairs[0].1;
                    } else {
                        let first_v = incoming_pairs[0].1;
                        let all_same = incoming_pairs.iter().all(|&(_, v)| v == first_v);
                        let is_hdr = loop_headers.contains(&bstart);
                        if all_same
                            && (!is_hdr
                                || (!is_record_pass
                                    && !phi_snapshot.contains_key(&(bstart, obj_i))))
                        {
                            merged.versions[obj_i] = first_v;
                        } else {
                            let has_clob = incoming_pairs.iter().any(|&(p, v)| {
                                let table = if next_block_out.contains_key(&p) {
                                    &versions
                                } else {
                                    &prev_versions
                                };
                                version_is_clobbered(v, table)
                            }) || phi_clobber_state
                                .get(&(bstart, obj_i))
                                .copied()
                                .unwrap_or(false);
                            if versions.len() < MAX_MEMORY_SSA_VERSIONS {
                                let vid = versions.len() as u32;
                                versions.push(MemorySsaVersion {
                                    id: vid,
                                    object_id: objects[obj_i].id.clone(),
                                    block_va: bstart,
                                    site: None,
                                    kind: MemoryVersionKind::Phi,
                                    width_bits: objects[obj_i].width_bits,
                                    prev_version: None,
                                    incoming: incoming_pairs
                                        .iter()
                                        .map(|&(pred_block, version)| MemoryPhiIncoming {
                                            pred_block,
                                            version,
                                        })
                                        .collect(),
                                    has_clobber_incoming: has_clob,
                                    barrier_id: None,
                                });
                                header_phi_ids.insert((bstart, obj_i), vid);
                                if phi_snapshot.get(&(bstart, obj_i)) != Some(&incoming_pairs)
                                    || phi_clobber_state.get(&(bstart, obj_i)).copied()
                                        != Some(has_clob)
                                {
                                    phi_snapshot.insert((bstart, obj_i), incoming_pairs);
                                    phi_clobber_state.insert((bstart, obj_i), has_clob);
                                    changed = true;
                                }
                                merged.versions[obj_i] = vid;
                            } else {
                                truncated = true;
                                merged.versions[obj_i] = first_v;
                            }
                        }
                    }
                }
                merged
            };

            let Some(insns) = decoded.get(&bstart) else {
                next_block_out.insert(bstart, st);
                continue;
            };

            TransferCtx {
                cfg,
                objects: &objects,
                obj_index: &obj_index,
                pure_call_inputs,
                pe,
                is_record_pass,
                factory: &mut factory,
                versions: &mut versions,
                uses: &mut uses,
                barriers: &mut barriers,
                truncated: &mut truncated,
                obj_def_sites: &mut obj_def_sites,
                obj_read_sites: &mut obj_read_sites,
                obj_escape_sites: &mut obj_escape_sites,
                obj_barrier_ids: &mut obj_barrier_ids,
                obj_escaped_lea: &mut obj_escaped_lea,
                obj_escaped_sp: &mut obj_escaped_sp,
                obj_overlapped: &mut obj_overlapped,
                obj_unknown_idx: &mut obj_unknown_idx,
                obj_unknown_sp: &mut obj_unknown_sp,
                emitted_unknown_sp_barrier: &mut emitted_unknown_sp_barrier,
            }
            .transfer_block_insns(bstart, insns, &mut st);

            if block_out.get(&bstart) != Some(&st) {
                changed = true;
            }
            if st.escaped_all {
                final_escaped_all = true;
            }
            if let Some(m) = st.escaped_min_offset {
                final_escaped_min = Some(final_escaped_min.map_or(m, |cur| cur.min(m)));
            }
            next_block_out.insert(bstart, st);
        }

        if is_record_pass {
            break;
        }
        prev_versions = versions.clone();
        block_out = next_block_out;
        if !changed {
            converged = true;
        }
    }

    // M2: Fail closed if Memory SSA fixed-point did not converge.
    if non_converged {
        let mut all_ids: Vec<String> = objects.iter().map(|o| o.id.clone()).collect();
        all_ids.sort();
        all_ids.dedup();
        let bid = barriers.len() as u32;
        if barriers.len() < MAX_MEMORY_BARRIERS {
            barriers.push(MemoryBarrier {
                id: bid,
                site: graph.root,
                block_va: graph.root,
                kind: MemoryBarrierKind::UnknownSp,
                detail: "memory SSA iteration limit reached".into(),
                invalidated_objects: all_ids,
                surviving_objects: Vec::new(),
            });
            for oi in 0..n_obj {
                obj_barrier_ids[oi].insert(bid);
                obj_unknown_sp[oi] = true;
            }
        }
    }

    // Finalize object metadata, status, provenance, and `survives_barriers` (M6).
    for (i, o) in objects.iter_mut().enumerate() {
        o.def_sites = obj_def_sites[i].iter().copied().collect();
        o.read_sites = obj_read_sites[i].iter().copied().collect();
        o.escape_sites = obj_escape_sites[i].iter().copied().collect();
        o.barrier_ids = obj_barrier_ids[i].iter().copied().collect();

        if non_converged || obj_unknown_sp[i] || !cfg.frame_balanced {
            o.status = StackObjectStatus::BarrierInvalidated;
            o.provenance = "unknown_sp".into();
        } else if obj_unknown_idx[i] {
            o.status = StackObjectStatus::BarrierInvalidated;
            o.provenance = "unknown_index".into();
        } else if obj_overlapped[i] {
            o.status = StackObjectStatus::Overlapping;
            o.provenance = "partial_overlap".into();
        } else if obj_escaped_sp[i] {
            o.status = StackObjectStatus::Escaped;
            o.provenance = "escaped_via_sp_copy".into();
        } else if obj_escaped_lea[i] {
            o.status = StackObjectStatus::Escaped;
            o.provenance = "escaped_via_lea".into();
        } else if !o.barrier_ids.is_empty() {
            o.status = StackObjectStatus::BarrierInvalidated;
            o.provenance = if final_escaped_all {
                "escaped_via_sp_copy".into()
            } else {
                "escaped_via_lea".into()
            };
        } else if promoted_offsets.contains(&o.start) {
            o.status = StackObjectStatus::LocalPromoted;
            o.provenance =
                if !final_escaped_all && final_escaped_min.is_some_and(|off| o.end <= off) {
                    "disjoint_below_escaped_object".into()
                } else {
                    "frame_local".into()
                };
        } else {
            o.status = StackObjectStatus::LocalTracked;
            o.provenance =
                if !final_escaped_all && final_escaped_min.is_some_and(|off| o.end <= off) {
                    "disjoint_below_escaped_object".into()
                } else {
                    "frame_local".into()
                };
        }

        o.survives_barriers = o.barrier_ids.is_empty()
            && !final_escaped_all
            && cfg.frame_balanced
            && !truncated
            && matches!(
                o.status,
                StackObjectStatus::LocalPromoted | StackObjectStatus::LocalTracked
            );
    }

    if objects.is_empty() && barriers.is_empty() {
        return Ok(None);
    }

    Ok(Some(StackMemoryReport {
        root: graph.root,
        abi: if pe { "win64" } else { "sysv_amd64" }.into(),
        frame_balanced: cfg.frame_balanced,
        escaped_all: final_escaped_all,
        escaped_min_offset: final_escaped_min,
        objects,
        versions,
        uses,
        barriers,
        truncated,
    }))
}
