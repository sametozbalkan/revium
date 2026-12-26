use super::{
    MAX_VIEW_MEMORY_BARRIERS, MAX_VIEW_MEMORY_SSA, MAX_VIEW_STACK_OBJECTS, Record, instruction,
    native, truncate_text,
};
use revium_analysis::semantics::{
    MemoryBarrierKind, MemoryVersionKind, StackMemoryReport, StackObjectStatus,
};
use std::collections::BTreeSet;

fn stack_object_status_str(s: StackObjectStatus) -> &'static str {
    match s {
        StackObjectStatus::LocalPromoted => "local_promoted",
        StackObjectStatus::LocalTracked => "local_tracked",
        StackObjectStatus::Escaped => "escaped",
        StackObjectStatus::Overlapping => "overlapping",
        StackObjectStatus::BarrierInvalidated => "barrier_invalidated",
    }
}

fn memory_version_kind_str(k: MemoryVersionKind) -> &'static str {
    match k {
        MemoryVersionKind::LiveIn => "live_in",
        MemoryVersionKind::Store => "store",
        MemoryVersionKind::Rmw => "rmw",
        MemoryVersionKind::ZeroFill => "zero_fill",
        MemoryVersionKind::Phi => "phi",
        MemoryVersionKind::Clobber => "clobber",
    }
}

fn memory_barrier_kind_str(k: MemoryBarrierKind) -> &'static str {
    match k {
        MemoryBarrierKind::EscapeLea => "escape_lea",
        MemoryBarrierKind::EscapeSpCopy => "escape_sp_copy",
        MemoryBarrierKind::UnknownIndex => "unknown_index",
        MemoryBarrierKind::UnknownCall => "unknown_call",
        MemoryBarrierKind::IndirectStore => "indirect_store",
        MemoryBarrierKind::PartialOverlap => "partial_overlap",
        MemoryBarrierKind::UnknownSp => "unknown_sp",
    }
}

pub(super) fn stack_meta_reserve(sm: Option<&StackMemoryReport>) -> usize {
    let Some(sm) = sm else {
        return 0;
    };
    sm.objects.len().min(MAX_VIEW_STACK_OBJECTS)
        + sm.versions.len().min(MAX_VIEW_MEMORY_SSA)
        + sm.barriers.len().min(MAX_VIEW_MEMORY_BARRIERS)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn push_stack_memory_records(
    sm: &StackMemoryReport,
    root: u64,
    emitted_insns: &BTreeSet<u64>,
    records: &mut Vec<Record>,
    approx_bytes: &mut usize,
    row_limit: usize,
    byte_limit: usize,
) {
    let root_id = instruction(root);
    let mut emitted_ids: BTreeSet<String> = records.iter().map(|r| r.id.clone()).collect();
    let mut emitted_obj_ids: BTreeSet<String> = BTreeSet::new();
    let mut push = |mut r: Record| -> bool {
        if records.len() >= row_limit || r.id.is_empty() || r.id.len() > 128 {
            return false;
        }
        if r.kind.len() > 32 || emitted_ids.contains(&r.id) {
            return false;
        }
        r.parents.retain(|p| emitted_ids.contains(p));
        if r.parents.is_empty() {
            return false;
        }
        r.text = truncate_text(r.text, 4096);
        let Ok(encoded) = serde_json::to_vec(&r) else {
            return false;
        };
        if encoded.len() > 12_000 || *approx_bytes + encoded.len() + 1 > byte_limit {
            return false;
        }
        *approx_bytes += encoded.len() + 1;
        emitted_ids.insert(r.id.clone());
        records.push(r);
        true
    };

    // 1. Stack objects (prioritize escaped / overlapping / invalidated objects).
    let mut obj_indices: Vec<usize> = (0..sm.objects.len()).collect();
    obj_indices.sort_by_key(|&i| {
        let o = &sm.objects[i];
        let prio = match o.status {
            StackObjectStatus::Escaped => 0u8,
            StackObjectStatus::Overlapping => 1,
            StackObjectStatus::BarrierInvalidated => 2,
            StackObjectStatus::LocalTracked => 3,
            StackObjectStatus::LocalPromoted => 4,
        };
        (prio, o.start, i)
    });
    for idx in obj_indices.into_iter().take(MAX_VIEW_STACK_OBJECTS) {
        let obj = &sm.objects[idx];
        let rec_id = format!("stack_obj:{root:x}:{}", obj.id);
        let va = obj
            .escape_sites
            .first()
            .or_else(|| obj.def_sites.first())
            .or_else(|| obj.read_sites.first())
            .copied()
            .unwrap_or(root);
        let mut parents = Vec::new();
        let mut seen_p = BTreeSet::new();
        for &site in obj
            .escape_sites
            .iter()
            .chain(&obj.def_sites)
            .chain(&obj.read_sites)
        {
            if parents.len() >= 64 {
                break;
            }
            if emitted_insns.contains(&site) {
                let pid = instruction(site);
                if seen_p.insert(pid.clone()) {
                    parents.push(pid);
                }
            }
        }
        if parents.is_empty() && emitted_insns.contains(&root) {
            parents.push(root_id.clone());
        }
        let text = format!(
            "obj={} offset=[{},{}) width={} status={} provenance={} survives={}",
            obj.id,
            obj.start,
            obj.end,
            obj.width_bits,
            stack_object_status_str(obj.status),
            obj.provenance,
            obj.survives_barriers
        );
        if push(native(rec_id, "stack_object", text, va, parents)) {
            emitted_obj_ids.insert(obj.id.clone());
        }
    }

    // 2. Memory SSA versions (prioritize Phi / Clobber / barrier-linked versions).
    let mut ver_indices: Vec<usize> = (0..sm.versions.len()).collect();
    ver_indices.sort_by_key(|&i| {
        let v = &sm.versions[i];
        let prio = match v.kind {
            MemoryVersionKind::Phi => 0u8,
            MemoryVersionKind::Clobber => 1,
            _ if v.has_clobber_incoming || v.barrier_id.is_some() => 2,
            MemoryVersionKind::Store | MemoryVersionKind::Rmw | MemoryVersionKind::ZeroFill => 3,
            MemoryVersionKind::LiveIn => 4,
        };
        (prio, v.id, i)
    });
    for idx in ver_indices.into_iter().take(MAX_VIEW_MEMORY_SSA) {
        let ver = &sm.versions[idx];
        let rec_id = format!("mem_ssa:{root:x}:v{}", ver.id);
        let va = ver.site.unwrap_or(ver.block_va);
        let mut parents = Vec::new();
        if let Some(site) = ver.site
            && emitted_insns.contains(&site)
        {
            parents.push(instruction(site));
        }
        if emitted_obj_ids.contains(&ver.object_id) {
            let oid = format!("stack_obj:{root:x}:{}", ver.object_id);
            if !parents.contains(&oid) {
                parents.push(oid);
            }
        }
        if parents.is_empty() && emitted_insns.contains(&root) {
            parents.push(root_id.clone());
        }
        let text = format!(
            "obj={} v{} kind={} blk=0x{:x} clobber_in={}",
            ver.object_id,
            ver.id,
            memory_version_kind_str(ver.kind),
            ver.block_va,
            ver.has_clobber_incoming
        );
        let _ = push(native(rec_id, "memory_ssa", text, va, parents));
    }

    // 3. Memory barriers.
    for b in sm.barriers.iter().take(MAX_VIEW_MEMORY_BARRIERS) {
        let rec_id = format!("mem_barrier:{root:x}:{}", b.id);
        let mut parents = Vec::new();
        if emitted_insns.contains(&b.site) {
            parents.push(instruction(b.site));
        } else if emitted_insns.contains(&root) {
            parents.push(root_id.clone());
        }
        for obj_id in &b.invalidated_objects {
            if parents.len() >= 64 {
                break;
            }
            if emitted_obj_ids.contains(obj_id) {
                let oid = format!("stack_obj:{root:x}:{obj_id}");
                if !parents.contains(&oid) {
                    parents.push(oid);
                }
            }
        }
        let text = format!(
            "kind={} site=0x{:x} invalidated=[{}] surviving=[{}] detail={}",
            memory_barrier_kind_str(b.kind),
            b.site,
            b.invalidated_objects.join(","),
            b.surviving_objects.join(","),
            b.detail.replace(['\n', '\r'], " ")
        );
        let _ = push(native(rec_id, "memory_barrier", text, b.site, parents));
    }
}
