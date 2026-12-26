//! Per-instruction Memory SSA transfer function (escape, barrier, overlap, and pointer-origin rules).
use super::*;

pub(super) fn version_is_clobbered(vid: u32, vs: &[MemorySsaVersion]) -> bool {
    vs.get(vid as usize).is_some_and(|v| {
        v.kind == MemoryVersionKind::Clobber
            || (v.kind == MemoryVersionKind::Phi && v.has_clobber_incoming)
    })
}

pub(super) struct TransferCtx<'a> {
    pub(super) cfg: &'a RootCfg,
    pub(super) objects: &'a [StackObject],
    pub(super) obj_index: &'a BTreeMap<(i32, i32), usize>,
    pub(super) pure_call_inputs: &'a BTreeMap<u64, u16>,
    pub(super) pe: bool,
    pub(super) is_record_pass: bool,
    pub(super) factory: &'a mut InstructionInfoFactory,
    pub(super) versions: &'a mut Vec<MemorySsaVersion>,
    pub(super) uses: &'a mut Vec<MemorySsaUse>,
    pub(super) barriers: &'a mut Vec<MemoryBarrier>,
    pub(super) truncated: &'a mut bool,
    pub(super) obj_def_sites: &'a mut [BTreeSet<u64>],
    pub(super) obj_read_sites: &'a mut [BTreeSet<u64>],
    pub(super) obj_escape_sites: &'a mut [BTreeSet<u64>],
    pub(super) obj_barrier_ids: &'a mut [BTreeSet<u32>],
    pub(super) obj_escaped_lea: &'a mut [bool],
    pub(super) obj_escaped_sp: &'a mut [bool],
    pub(super) obj_overlapped: &'a mut [bool],
    pub(super) obj_unknown_idx: &'a mut [bool],
    pub(super) obj_unknown_sp: &'a mut [bool],
    pub(super) emitted_unknown_sp_barrier: &'a mut bool,
}

impl TransferCtx<'_> {
    pub(super) fn transfer_block_insns(
        &mut self,
        bstart: u64,
        insns: &[BlockInsn],
        st: &mut FlowState,
    ) {
        let cfg = self.cfg;
        let objects = self.objects;
        let obj_index = self.obj_index;
        let pure_call_inputs = self.pure_call_inputs;
        let pe = self.pe;
        let is_record_pass = self.is_record_pass;
        let n_obj = objects.len();
        let factory = &mut *self.factory;
        let versions = &mut *self.versions;
        let uses = &mut *self.uses;
        let barriers = &mut *self.barriers;
        let truncated = &mut *self.truncated;
        let obj_def_sites = &mut *self.obj_def_sites;
        let obj_read_sites = &mut *self.obj_read_sites;
        let obj_escape_sites = &mut *self.obj_escape_sites;
        let obj_barrier_ids = &mut *self.obj_barrier_ids;
        let obj_escaped_lea = &mut *self.obj_escaped_lea;
        let obj_escaped_sp = &mut *self.obj_escaped_sp;
        let obj_overlapped = &mut *self.obj_overlapped;
        let obj_unknown_idx = &mut *self.obj_unknown_idx;
        let obj_unknown_sp = &mut *self.obj_unknown_sp;
        let emitted_unknown_sp_barrier = &mut *self.emitted_unknown_sp_barrier;
        let surviving_except = |inv_sorted: &[usize], record: bool| -> Vec<usize> {
            if !record {
                return Vec::new();
            }
            let mut out = Vec::with_capacity(n_obj.saturating_sub(inv_sorted.len()));
            let mut k = 0usize;
            for i in 0..n_obj {
                if k < inv_sorted.len() && inv_sorted[k] == i {
                    k += 1;
                } else {
                    out.push(i);
                }
            }
            out
        };
        let push_barrier = |site: u64,
                            kind: MemoryBarrierKind,
                            detail: String,
                            invalidated: Vec<usize>,
                            surviving: Vec<usize>,
                            barriers: &mut Vec<MemoryBarrier>,
                            truncated: &mut bool,
                            record: bool|
         -> Option<u32> {
            if !record {
                return None;
            }
            if barriers.len() >= MAX_MEMORY_BARRIERS {
                *truncated = true;
                return None;
            }
            let bid = barriers.len() as u32;
            let mut inv_ids: Vec<String> =
                invalidated.iter().map(|&i| objects[i].id.clone()).collect();
            inv_ids.sort();
            inv_ids.dedup();
            let mut surv_ids: Vec<String> =
                surviving.iter().map(|&i| objects[i].id.clone()).collect();
            surv_ids.sort();
            surv_ids.dedup();
            barriers.push(MemoryBarrier {
                id: bid,
                site,
                block_va: bstart,
                kind,
                detail,
                invalidated_objects: inv_ids,
                surviving_objects: surv_ids,
            });
            Some(bid)
        };

        let clobber_objs = |indices: &[usize],
                            site: u64,
                            bid: Option<u32>,
                            st: &mut FlowState,
                            versions: &mut Vec<MemorySsaVersion>,
                            truncated: &mut bool| {
            for &oi in indices {
                if versions.len() < MAX_MEMORY_SSA_VERSIONS {
                    let prev = st.versions[oi];
                    let vid = versions.len() as u32;
                    versions.push(MemorySsaVersion {
                        id: vid,
                        object_id: objects[oi].id.clone(),
                        block_va: bstart,
                        site: Some(site),
                        kind: MemoryVersionKind::Clobber,
                        width_bits: objects[oi].width_bits,
                        prev_version: Some(prev),
                        incoming: Vec::new(),
                        has_clobber_incoming: false,
                        barrier_id: bid,
                    });
                    st.versions[oi] = vid;
                } else {
                    *truncated = true;
                }
            }
        };

        for bi in insns {
            let va = bi.va;
            let ins = &bi.ins;

            // Track UnknownSp stop site once.
            if let Some((ub, uv, ref reason)) = cfg.unknown_sp_site
                && va == uv
                && bstart == ub
                && !*emitted_unknown_sp_barrier
            {
                *emitted_unknown_sp_barrier = true;
                st.sp_unknown = true;
                st.escaped_all = true;
                let all: Vec<usize> = (0..n_obj).collect();
                let bid = push_barrier(
                    va,
                    MemoryBarrierKind::UnknownSp,
                    reason.clone(),
                    all.clone(),
                    Vec::new(),
                    barriers,
                    truncated,
                    is_record_pass,
                );
                if is_record_pass && let Some(id) = bid {
                    for &oi in &all {
                        obj_barrier_ids[oi].insert(id);
                        obj_unknown_sp[oi] = true;
                    }
                }
                clobber_objs(&all, va, bid, st, versions, truncated);
                continue;
            }

            // Track zeroing XMM instructions (`xorps/xorpd/pxor xmm, xmm`).
            if is_zeroing_xmm_insn(ins) {
                st.zero_xmms |= 1u16 << ins.op0_register().number();
                continue;
            } else if ins.op0_kind() == OpKind::Register && ins.op0_register().is_xmm() {
                st.zero_xmms &= !(1u16 << ins.op0_register().number());
            }

            let Some(fst) = bi.frame_before.as_ref() else {
                continue;
            };
            let bp_active = fst.bp.is_some();

            // Check calls BEFORE housekeeping skip!
            if matches!(ins.code(), Code::Call_rel32_64 | Code::Call_rm64) {
                // M1: Check if any pure-callee input register holds a stack pointer.
                let arg_regs: &[usize] = if pe {
                    &[1, 2, 8, 9]
                } else {
                    &[7, 6, 2, 1, 8, 9]
                };
                let pure_mask = if ins.code() == Code::Call_rel32_64 {
                    pure_call_inputs.get(&ins.near_branch_target()).copied()
                } else {
                    None
                };
                let is_pure = pure_mask.is_some();
                let passes_stack_ptr = pure_mask.is_some_and(|mask| {
                    arg_regs
                        .iter()
                        .any(|&r| (mask & (1u16 << r)) != 0 && st.ptr_origins[r] != PtrOrigin::None)
                });
                if is_pure && passes_stack_ptr {
                    // Fail closed: passing a stack pointer into even a pure leaf
                    // can leak or return an alias to the frame.
                    st.escaped_all = true;
                    let all: Vec<usize> = (0..n_obj).collect();
                    let bid = push_barrier(
                        va,
                        MemoryBarrierKind::EscapeSpCopy,
                        "stack pointer passed to pure call".into(),
                        all.clone(),
                        Vec::new(),
                        barriers,
                        truncated,
                        is_record_pass,
                    );
                    if is_record_pass && let Some(id) = bid {
                        for &oi in &all {
                            obj_barrier_ids[oi].insert(id);
                            obj_escape_sites[oi].insert(va);
                            obj_escaped_sp[oi] = true;
                        }
                    }
                    clobber_objs(&all, va, bid, st, versions, truncated);
                } else if !is_pure {
                    let invalidated: Vec<usize> = if st.escaped_all {
                        (0..n_obj).collect()
                    } else if let Some(off) = st.escaped_min_offset {
                        (0..n_obj).filter(|&i| objects[i].end > off).collect()
                    } else {
                        Vec::new()
                    };
                    let surviving = surviving_except(&invalidated, is_record_pass);
                    let detail = if st.escaped_all {
                        "unverified call after full-frame escape".into()
                    } else if let Some(off) = st.escaped_min_offset {
                        format!("unverified call with escaped stack >= {off:+}")
                    } else {
                        "unverified call with no escaped stack objects".into()
                    };
                    let bid = push_barrier(
                        va,
                        MemoryBarrierKind::UnknownCall,
                        detail,
                        invalidated.clone(),
                        surviving,
                        barriers,
                        truncated,
                        is_record_pass,
                    );
                    if is_record_pass && let Some(id) = bid {
                        for &oi in &invalidated {
                            obj_barrier_ids[oi].insert(id);
                        }
                    }
                    if !invalidated.is_empty() {
                        clobber_objs(&invalidated, va, bid, st, versions, truncated);
                    }
                }
                // Clobber volatile GPR pointer origins on call; taint RAX if a
                // stack pointer was passed to a pure call.
                let volatile: &[usize] = if pe {
                    &[0, 1, 2, 8, 9, 10, 11]
                } else {
                    &[0, 1, 2, 6, 7, 8, 9, 10, 11]
                };
                for &r in volatile {
                    st.ptr_origins[r] = PtrOrigin::None;
                }
                if is_pure && passes_stack_ptr {
                    st.ptr_origins[0] = PtrOrigin::UnknownStack;
                }
                continue;
            }

            // Check `push rsp` or `push active_rbp` as full-frame escape.
            if matches!(ins.code(), Code::Push_r64)
                && ins.op0_kind() == OpKind::Register
                && (ins.op0_register() == Register::RSP
                    || (bp_active && ins.op0_register() == Register::RBP))
            {
                st.escaped_all = true;
                let all: Vec<usize> = (0..n_obj).collect();
                let bid = push_barrier(
                    va,
                    MemoryBarrierKind::EscapeSpCopy,
                    "stack/frame pointer pushed".into(),
                    all.clone(),
                    Vec::new(),
                    barriers,
                    truncated,
                    is_record_pass,
                );
                if is_record_pass && let Some(id) = bid {
                    for &oi in &all {
                        obj_barrier_ids[oi].insert(id);
                        obj_escape_sites[oi].insert(va);
                        obj_escaped_sp[oi] = true;
                    }
                }
                clobber_objs(&all, va, bid, st, versions, truncated);
                continue;
            }

            if is_frame_housekeeping(ins) {
                continue;
            }

            // Check `lea r64/r32, [rsp/rbp + ...]`
            if matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m)
                && (ins.memory_base() == Register::RSP
                    || ins.memory_index() == Register::RSP
                    || (bp_active
                        && (ins.memory_base() == Register::RBP
                            || ins.memory_index() == Register::RBP)))
            {
                if ins.memory_index() != Register::None {
                    st.escaped_all = true;
                    let all: Vec<usize> = (0..n_obj).collect();
                    let bid = push_barrier(
                        va,
                        MemoryBarrierKind::UnknownIndex,
                        "indexed lea on stack/frame pointer".into(),
                        all.clone(),
                        Vec::new(),
                        barriers,
                        truncated,
                        is_record_pass,
                    );
                    if is_record_pass && let Some(id) = bid {
                        for &oi in &all {
                            obj_barrier_ids[oi].insert(id);
                            obj_escape_sites[oi].insert(va);
                            obj_unknown_idx[oi] = true;
                        }
                    }
                    clobber_objs(&all, va, bid, st, versions, truncated);
                } else if ins.code() == Code::Lea_r64_m
                    && let Some(off) = normalized_stack_offset(fst, ins, pe)
                {
                    let dst = ins.op0_register().full_register().number();
                    if dst < 16 {
                        st.ptr_origins[dst] = PtrOrigin::Fixed(off);
                    }
                    st.escaped_min_offset =
                        Some(st.escaped_min_offset.map_or(off, |cur| cur.min(off)));
                    let invalidated: Vec<usize> =
                        (0..n_obj).filter(|&i| objects[i].end > off).collect();
                    let surviving: Vec<usize> =
                        (0..n_obj).filter(|&i| objects[i].end <= off).collect();
                    let bid = push_barrier(
                        va,
                        MemoryBarrierKind::EscapeLea,
                        format!("lea stack address at entry rsp {off:+}"),
                        invalidated.clone(),
                        surviving,
                        barriers,
                        truncated,
                        is_record_pass,
                    );
                    if is_record_pass && let Some(id) = bid {
                        for &oi in &invalidated {
                            obj_barrier_ids[oi].insert(id);
                            obj_escape_sites[oi].insert(va);
                            obj_escaped_lea[oi] = true;
                        }
                    }
                } else {
                    // `lea r32, [rsp+...]` or unnormalized/overflowed offset -> full escape.
                    st.escaped_all = true;
                    let all: Vec<usize> = (0..n_obj).collect();
                    let bid = push_barrier(
                        va,
                        MemoryBarrierKind::EscapeSpCopy,
                        "non-64-bit or unnormalized stack address escape".into(),
                        all.clone(),
                        Vec::new(),
                        barriers,
                        truncated,
                        is_record_pass,
                    );
                    if is_record_pass && let Some(id) = bid {
                        for &oi in &all {
                            obj_barrier_ids[oi].insert(id);
                            obj_escape_sites[oi].insert(va);
                            obj_escaped_sp[oi] = true;
                        }
                    }
                    clobber_objs(&all, va, bid, st, versions, truncated);
                }
                continue;
            }

            // Check indexed `[rsp/rbp + idx*s + d]`.
            if ins.memory_index() != Register::None
                && (ins.memory_base() == Register::RSP
                    || (bp_active && ins.memory_base() == Register::RBP))
            {
                let info = factory.info(ins);
                let is_write = info
                    .used_memory()
                    .iter()
                    .any(|m| frames::writes(m.access()));
                if is_write {
                    st.escaped_all = true;
                }
                let invalidated: Vec<usize> = if is_write {
                    (0..n_obj).collect()
                } else {
                    Vec::new()
                };
                let surviving: Vec<usize> = if is_write {
                    Vec::new()
                } else {
                    (0..n_obj).collect()
                };
                let bid = push_barrier(
                    va,
                    MemoryBarrierKind::UnknownIndex,
                    if is_write {
                        "indexed stack write invalidates all objects".into()
                    } else {
                        "indexed stack read".into()
                    },
                    invalidated.clone(),
                    surviving,
                    barriers,
                    truncated,
                    is_record_pass,
                );
                if is_record_pass && let Some(id) = bid {
                    for &oi in &invalidated {
                        obj_barrier_ids[oi].insert(id);
                        obj_unknown_idx[oi] = true;
                    }
                }
                if is_write {
                    clobber_objs(&invalidated, va, bid, st, versions, truncated);
                } else if is_record_pass && !objects.is_empty() {
                    // S4: Record an explicit UnknownIndex use for indexed stack reads.
                    let oi = 0usize;
                    if uses.len() < MAX_MEMORY_SSA_USES {
                        uses.push(MemorySsaUse {
                            site: va,
                            block_va: bstart,
                            object_id: objects[oi].id.clone(),
                            offset: objects[oi].start,
                            width_bits: (ins.memory_size().size() as u16) * 8,
                            reaching_version: st.versions[oi],
                            status: MemoryUseStatus::UnknownIndex,
                        });
                    } else {
                        *truncated = true;
                    }
                }
                continue;
            }

            // Check `mov reg, rsp` or other direct read of RSP / active RBP.
            let (reads_rsp, reads_active_bp) = {
                let info = factory.info(ins);
                let rr = info.used_registers().iter().any(|u| {
                    u.register().full_register() == Register::RSP && reads_access(u.access())
                });
                let rbp = bp_active
                    && info.used_registers().iter().any(|u| {
                        u.register().full_register() == Register::RBP && reads_access(u.access())
                    });
                (rr, rbp)
            };
            if (reads_rsp
                && !is_allowed_rsp_frame_op(ins)
                && !is_plain_mem_base(ins, Register::RSP))
                || (reads_active_bp
                    && !is_allowed_rsp_frame_op(ins)
                    && !is_plain_mem_base(ins, Register::RBP))
            {
                st.escaped_all = true;
                if ins.op0_kind() == OpKind::Register && ins.op0_register().is_gpr64() {
                    let dst = ins.op0_register().full_register().number();
                    if dst < 16 {
                        st.ptr_origins[dst] = PtrOrigin::UnknownStack;
                    }
                }
                let all: Vec<usize> = (0..n_obj).collect();
                let bid = push_barrier(
                    va,
                    MemoryBarrierKind::EscapeSpCopy,
                    "stack/frame pointer copied or leaked".into(),
                    all.clone(),
                    Vec::new(),
                    barriers,
                    truncated,
                    is_record_pass,
                );
                if is_record_pass && let Some(id) = bid {
                    for &oi in &all {
                        obj_barrier_ids[oi].insert(id);
                        obj_escape_sites[oi].insert(va);
                        obj_escaped_sp[oi] = true;
                    }
                }
                clobber_objs(&all, va, bid, st, versions, truncated);
                continue;
            }

            // M5: Fail closed on wide/unnormalized stack writes (e.g. 32B AVX `vmovdqu`, x87 `fstp`).
            if (ins.memory_base() == Register::RSP
                || (bp_active && ins.memory_base() == Register::RBP))
                && {
                    let info = factory.info(ins);
                    info.used_memory()
                        .iter()
                        .any(|m| frames::writes(m.access()))
                }
                && normalized_stack_interval(fst, ins, pe).is_none()
            {
                let size = ins.memory_size().size() as i64;
                let bounded = normalized_stack_offset(fst, ins, pe).and_then(|start| {
                    if size > 0 {
                        let end = i64::from(start).checked_add(size)?;
                        Some((start, end))
                    } else {
                        None
                    }
                });
                if let Some((start, end64)) = bounded {
                    let affected: Vec<usize> = (0..n_obj)
                        .filter(|&i| i64::from(objects[i].start) < end64 && start < objects[i].end)
                        .collect();
                    if !affected.is_empty() {
                        let surviving: Vec<usize> =
                            (0..n_obj).filter(|i| !affected.contains(i)).collect();
                        let bid = push_barrier(
                            va,
                            MemoryBarrierKind::PartialOverlap,
                            format!(
                                "wide/unnormalized stack write [{start:+}, {end64:+}) ({}B)",
                                size
                            ),
                            affected.clone(),
                            surviving,
                            barriers,
                            truncated,
                            is_record_pass,
                        );
                        if is_record_pass && let Some(id) = bid {
                            for &oi in &affected {
                                obj_barrier_ids[oi].insert(id);
                                obj_overlapped[oi] = true;
                            }
                        }
                        clobber_objs(&affected, va, bid, st, versions, truncated);
                    } else {
                        st.escaped_all = true;
                        let all: Vec<usize> = (0..n_obj).collect();
                        let bid = push_barrier(
                            va,
                            MemoryBarrierKind::UnknownIndex,
                            format!(
                                "unnormalized stack write ({}B) invalidates all objects",
                                size
                            ),
                            all.clone(),
                            Vec::new(),
                            barriers,
                            truncated,
                            is_record_pass,
                        );
                        if is_record_pass && let Some(id) = bid {
                            for &oi in &all {
                                obj_barrier_ids[oi].insert(id);
                                obj_unknown_idx[oi] = true;
                            }
                        }
                        clobber_objs(&all, va, bid, st, versions, truncated);
                    }
                } else {
                    st.escaped_all = true;
                    let all: Vec<usize> = (0..n_obj).collect();
                    let bid = push_barrier(
                        va,
                        MemoryBarrierKind::UnknownIndex,
                        "unbounded stack write invalidates all objects".into(),
                        all.clone(),
                        Vec::new(),
                        barriers,
                        truncated,
                        is_record_pass,
                    );
                    if is_record_pass && let Some(id) = bid {
                        for &oi in &all {
                            obj_barrier_ids[oi].insert(id);
                            obj_unknown_idx[oi] = true;
                        }
                    }
                    clobber_objs(&all, va, bid, st, versions, truncated);
                }
                continue;
            }

            // Check plain stack memory access `[rsp/rbp + disp]`.
            if (ins.memory_base() == Register::RSP
                || (bp_active && ins.memory_base() == Register::RBP))
                && let Some(kind) = classify_stack_access(ins, &mut *factory, st.zero_xmms)
                && let Some((start, end, width_bits)) = normalized_stack_interval(fst, ins, pe)
            {
                // Helper state: capture tainted-pointer reads/writes BEFORE any early `continue;`.
                let (reads_tainted_on_stack, written_gprs_on_stack) = {
                    let info = factory.info(ins);
                    let mut reads_t = false;
                    let mut written = Vec::new();
                    for u in info.used_registers() {
                        let r = u.register().full_register();
                        if r.is_gpr() && r.number() < 16 {
                            if reads_access(u.access())
                                && st.ptr_origins[r.number()] != PtrOrigin::None
                            {
                                reads_t = true;
                            }
                            if frames::writes(u.access()) {
                                written.push(r.number());
                            }
                        }
                    }
                    (reads_t, written)
                };
                let apply_stack_ptr_update =
                    |st: &mut FlowState,
                     barriers: &mut Vec<MemoryBarrier>,
                     versions: &mut Vec<MemorySsaVersion>,
                     truncated: &mut bool,
                     obj_barrier_ids: &mut [BTreeSet<u32>],
                     obj_escape_sites: &mut [BTreeSet<u64>],
                     obj_escaped_sp: &mut [bool]| {
                        if reads_tainted_on_stack {
                            st.escaped_all = true;
                            let all: Vec<usize> = (0..n_obj).collect();
                            let bid = push_barrier(
                                va,
                                MemoryBarrierKind::EscapeSpCopy,
                                "stack pointer stored to or combined with stack slot".into(),
                                all.clone(),
                                Vec::new(),
                                barriers,
                                truncated,
                                is_record_pass,
                            );
                            if is_record_pass && let Some(id) = bid {
                                for &oi in &all {
                                    obj_barrier_ids[oi].insert(id);
                                    obj_escape_sites[oi].insert(va);
                                    obj_escaped_sp[oi] = true;
                                }
                            }
                            clobber_objs(&all, va, bid, st, versions, truncated);
                        }
                        for r in &written_gprs_on_stack {
                            st.ptr_origins[*r] = PtrOrigin::None;
                        }
                    };
                // Find exact object & any partial overlaps.
                let exact = obj_index.get(&(start, end)).copied();
                let partial: Vec<usize> = (0..n_obj)
                    .filter(|&i| {
                        overlaps(start, end, objects[i].start, objects[i].end)
                            && (objects[i].start, objects[i].end) != (start, end)
                    })
                    .collect();
                if !partial.is_empty() {
                    let mut affected = partial.clone();
                    if let Some(ei) = exact {
                        affected.push(ei);
                        affected.sort_unstable();
                        affected.dedup();
                    }
                    let surviving = surviving_except(&affected, is_record_pass);
                    let bid = push_barrier(
                        va,
                        MemoryBarrierKind::PartialOverlap,
                        format!("partial overlap on stack [{start:+}, {end:+}) ({width_bits}-bit)"),
                        affected.clone(),
                        surviving,
                        barriers,
                        truncated,
                        is_record_pass,
                    );
                    if is_record_pass && let Some(id) = bid {
                        for &oi in &affected {
                            obj_barrier_ids[oi].insert(id);
                            obj_overlapped[oi] = true;
                        }
                    }
                    if matches!(
                        kind,
                        StackAccessKind::Write | StackAccessKind::Rmw | StackAccessKind::ZeroFill
                    ) {
                        clobber_objs(&affected, va, bid, st, versions, truncated);
                    }
                    if let Some(ei) = exact
                        && matches!(kind, StackAccessKind::Read | StackAccessKind::Rmw)
                        && is_record_pass
                    {
                        obj_read_sites[ei].insert(va);
                        if uses.len() < MAX_MEMORY_SSA_USES {
                            uses.push(MemorySsaUse {
                                site: va,
                                block_va: bstart,
                                object_id: objects[ei].id.clone(),
                                offset: start,
                                width_bits,
                                reaching_version: st.versions[ei],
                                status: MemoryUseStatus::PartialOverlap,
                            });
                        } else {
                            *truncated = true;
                        }
                    }
                    apply_stack_ptr_update(
                        st,
                        barriers,
                        versions,
                        truncated,
                        obj_barrier_ids,
                        obj_escape_sites,
                        obj_escaped_sp,
                    );
                    continue;
                }
                if let Some(ei) = exact {
                    if matches!(kind, StackAccessKind::Read | StackAccessKind::Rmw)
                        && is_record_pass
                    {
                        obj_read_sites[ei].insert(va);
                        let reach = st.versions[ei];
                        let vkind = versions.get(reach as usize).map(|v| v.kind);
                        let status = if st.sp_unknown {
                            MemoryUseStatus::UnknownSp
                        } else if obj_overlapped[ei] {
                            MemoryUseStatus::PartialOverlap
                        } else if version_is_clobbered(reach, versions) {
                            MemoryUseStatus::Clobbered
                        } else if vkind == Some(MemoryVersionKind::LiveIn) {
                            MemoryUseStatus::LiveInUninitialized
                        } else {
                            MemoryUseStatus::Resolved
                        };
                        if uses.len() < MAX_MEMORY_SSA_USES {
                            uses.push(MemorySsaUse {
                                site: va,
                                block_va: bstart,
                                object_id: objects[ei].id.clone(),
                                offset: start,
                                width_bits,
                                reaching_version: reach,
                                status,
                            });
                        } else {
                            *truncated = true;
                        }
                    }
                    if matches!(
                        kind,
                        StackAccessKind::Write | StackAccessKind::Rmw | StackAccessKind::ZeroFill
                    ) {
                        if is_record_pass {
                            obj_def_sites[ei].insert(va);
                        }
                        if versions.len() < MAX_MEMORY_SSA_VERSIONS {
                            let prev = st.versions[ei];
                            let vid = versions.len() as u32;
                            let vkind = match kind {
                                StackAccessKind::Rmw => MemoryVersionKind::Rmw,
                                StackAccessKind::ZeroFill => MemoryVersionKind::ZeroFill,
                                _ => MemoryVersionKind::Store,
                            };
                            versions.push(MemorySsaVersion {
                                id: vid,
                                object_id: objects[ei].id.clone(),
                                block_va: bstart,
                                site: Some(va),
                                kind: vkind,
                                width_bits,
                                prev_version: Some(prev),
                                incoming: Vec::new(),
                                has_clobber_incoming: false,
                                barrier_id: None,
                            });
                            st.versions[ei] = vid;
                        } else {
                            *truncated = true;
                        }
                    }
                }
                apply_stack_ptr_update(
                    st,
                    barriers,
                    versions,
                    truncated,
                    obj_barrier_ids,
                    obj_escape_sites,
                    obj_escaped_sp,
                );
                continue;
            }

            // Non-stack, non-RIP memory write (`IndirectStore`).
            let info = factory.info(ins);
            let mems = info.used_memory();
            let is_indirect_write = mems.iter().any(|m| {
                frames::writes(m.access())
                    && m.base() != Register::RIP
                    && m.base() != Register::RSP
                    && !(bp_active && m.base() == Register::RBP)
            });
            if is_indirect_write && (st.escaped_all || st.escaped_min_offset.is_some()) {
                let invalidated: Vec<usize> = if st.escaped_all {
                    (0..n_obj).collect()
                } else if let Some(off) = st.escaped_min_offset {
                    (0..n_obj).filter(|&i| objects[i].end > off).collect()
                } else {
                    Vec::new()
                };
                let surviving = surviving_except(&invalidated, is_record_pass);
                let bid = push_barrier(
                    va,
                    MemoryBarrierKind::IndirectStore,
                    if st.escaped_all {
                        "indirect store after full-frame escape".into()
                    } else {
                        format!(
                            "indirect store may alias escaped stack >= {:+}",
                            st.escaped_min_offset.unwrap_or(0)
                        )
                    },
                    invalidated.clone(),
                    surviving,
                    barriers,
                    truncated,
                    is_record_pass,
                );
                if is_record_pass && let Some(id) = bid {
                    for &oi in &invalidated {
                        obj_barrier_ids[oi].insert(id);
                    }
                }
                if !invalidated.is_empty() {
                    clobber_objs(&invalidated, va, bid, st, versions, truncated);
                }
            }

            // M1: Propagate `ptr_origins` strictly and fail closed on ANY unsafe use
            // (downward/non-constant arithmetic, `lea rdi, [rax-8]`, narrowing `mov eax, eax`,
            // `xchg`, storing a tainted stack pointer to memory, etc.).
            let is_safe_mov64 = plain(ins)
                && matches!(ins.code(), Code::Mov_r64_rm64 | Code::Mov_rm64_r64)
                && ins.op0_kind() == OpKind::Register
                && ins.op0_register().is_gpr64()
                && ins.op1_kind() == OpKind::Register
                && ins.op1_register().is_gpr64();
            let is_safe_add_nonneg = plain(ins)
                && matches!(ins.code(), Code::Add_rm64_imm8 | Code::Add_rm64_imm32)
                && ins.op0_kind() == OpKind::Register
                && ins.op0_register().is_gpr64()
                && {
                    let imm = if ins.code() == Code::Add_rm64_imm8 {
                        ins.immediate8to64()
                    } else {
                        ins.immediate32to64()
                    };
                    imm >= 0
                };
            let is_safe_lea_nonneg = plain(ins)
                && ins.code() == Code::Lea_r64_m
                && ins.op0_kind() == OpKind::Register
                && ins.op0_register().is_gpr64()
                && ins.op0_register() != Register::RSP
                && ins.memory_index() == Register::None
                && ins.memory_base().is_gpr64()
                && (ins.memory_displacement64() as i64) >= 0;
            let is_safe_mem_base_nonneg = plain(ins)
                && !matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m)
                && ins.memory_index() == Register::None
                && ins.memory_base().is_gpr64()
                && (ins.memory_displacement64() as i64) >= 0
                && !info.used_registers().iter().any(|u| {
                    let r = u.register().full_register();
                    r.is_gpr()
                        && r.number() < 16
                        && st.ptr_origins[r.number()] != PtrOrigin::None
                        && r != ins.memory_base().full_register()
                        && reads_access(u.access())
                });
            let reads_tainted_ptr = info.used_registers().iter().any(|u| {
                let r = u.register().full_register();
                r.is_gpr()
                    && r.number() < 16
                    && st.ptr_origins[r.number()] != PtrOrigin::None
                    && reads_access(u.access())
            });
            let unsafe_tainted_use = reads_tainted_ptr
                && !(is_safe_mov64
                    || is_safe_add_nonneg
                    || is_safe_lea_nonneg
                    || is_safe_mem_base_nonneg);
            if unsafe_tainted_use {
                st.escaped_all = true;
                let all: Vec<usize> = (0..n_obj).collect();
                let bid = push_barrier(
                    va,
                    MemoryBarrierKind::EscapeSpCopy,
                    "unsafe arithmetic, truncation, or leak of stack pointer".into(),
                    all.clone(),
                    Vec::new(),
                    barriers,
                    truncated,
                    is_record_pass,
                );
                if is_record_pass && let Some(id) = bid {
                    for &oi in &all {
                        obj_barrier_ids[oi].insert(id);
                        obj_escape_sites[oi].insert(va);
                        obj_escaped_sp[oi] = true;
                    }
                }
                clobber_objs(&all, va, bid, st, versions, truncated);
            }

            if is_safe_mov64 {
                let dst = ins.op0_register().full_register().number();
                let src = ins.op1_register().full_register().number();
                if dst < 16 {
                    st.ptr_origins[dst] = if src < 16 {
                        st.ptr_origins[src]
                    } else {
                        PtrOrigin::None
                    };
                }
            } else if is_safe_add_nonneg {
                let dst = ins.op0_register().full_register().number();
                let imm = if ins.code() == Code::Add_rm64_imm8 {
                    ins.immediate8to64()
                } else {
                    ins.immediate32to64()
                };
                if dst < 16 {
                    st.ptr_origins[dst] = match st.ptr_origins[dst] {
                        PtrOrigin::Fixed(o) => {
                            if let Some(next) = i64::from(o).checked_add(imm)
                                && let Ok(n32) = i32::try_from(next)
                                && n32 < 0
                            {
                                PtrOrigin::Fixed(n32)
                            } else {
                                st.escaped_all = true;
                                PtrOrigin::UnknownStack
                            }
                        }
                        other => other,
                    };
                }
            } else if is_safe_lea_nonneg {
                let dst = ins.op0_register().full_register().number();
                let base = ins.memory_base().full_register().number();
                let disp = ins.memory_displacement64() as i64;
                if dst < 16 {
                    let base_origin = if base < 16 {
                        st.ptr_origins[base]
                    } else {
                        PtrOrigin::None
                    };
                    st.ptr_origins[dst] = match base_origin {
                        PtrOrigin::Fixed(o) => {
                            if let Some(next) = i64::from(o).checked_add(disp)
                                && let Ok(n32) = i32::try_from(next)
                                && n32 < 0
                            {
                                PtrOrigin::Fixed(n32)
                            } else {
                                st.escaped_all = true;
                                PtrOrigin::UnknownStack
                            }
                        }
                        other => other,
                    };
                }
            } else {
                for u in info.used_registers() {
                    if frames::writes(u.access()) && u.register().is_gpr() {
                        let r = u.register().full_register().number();
                        if r < 16 {
                            st.ptr_origins[r] = PtrOrigin::None;
                        }
                    }
                }
            }
        }
    }
}
