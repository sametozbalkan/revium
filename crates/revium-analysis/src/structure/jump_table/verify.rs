use super::{
    EntryKind, JumpTable, MAX_JUMP_TABLE_CASES, PROV_ABS64, PROV_PIC_REL32, PROV_RVA32,
    analyze_dispatch_pattern,
};
use crate::functions::BoundaryIndex;
use crate::structure::{Kind, Line, Structure};
use anyhow::{Result, bail, ensure};
use iced_x86::{Decoder, DecoderOptions};
use revium_core::{Backing, ByteSource, Resolution, Va, resolve};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::{Excluded, Included};

pub(crate) fn pe_image_base(image: &crate::Image<'_>) -> Option<u64> {
    if image.format() == "PE32+" {
        image.segments().first().map(|s| s.mapping.va_start().0)
    } else {
        None
    }
}

fn read_only_table_file_offset(
    image: &crate::Image<'_>,
    table_va: u64,
    byte_len: usize,
) -> Result<u64> {
    ensure!(byte_len > 0, "empty jump table");
    let table_end = table_va
        .checked_add(byte_len as u64)
        .ok_or_else(|| anyhow::anyhow!("jump table address overflow"))?;
    let Resolution::Unique((seg, Backing::File(start_file))) = resolve(
        image
            .segments()
            .iter()
            .filter_map(|s| s.mapping.backing(Va(table_va)).map(|b| (s, b))),
    ) else {
        bail!("jump table is not uniquely file-backed at {table_va:#x}");
    };
    ensure!(
        seg.read_only,
        "jump table at {table_va:#x} is not in a read-only segment"
    );
    let seg_start = seg.mapping.va_start().0;
    let seg_file_end = seg_start
        .checked_add(seg.mapping.file_size())
        .ok_or_else(|| anyhow::anyhow!("segment extent overflow"))?;
    ensure!(
        table_end <= seg_file_end,
        "jump table at {table_va:#x} exceeds file-backed segment"
    );
    for other in image.segments() {
        if std::ptr::eq(other, seg) || other.mapping.memory_size() == 0 {
            continue;
        }
        let o_start = other.mapping.va_start().0;
        let o_end = o_start.saturating_add(other.mapping.memory_size());
        ensure!(
            table_end <= o_start || table_va >= o_end,
            "jump table at {table_va:#x} overlaps another segment"
        );
    }
    Ok(start_file.0)
}

fn decode_target_entry(raw: &[u8], entry_kind: EntryKind, add_base_va: u64) -> Option<u64> {
    match entry_kind {
        EntryKind::SignedRel32 => {
            let off = i32::from_le_bytes(raw.try_into().ok()?) as i64 as u64;
            Some(add_base_va.wrapping_add(off))
        }
        EntryKind::UnsignedRel32 => {
            let rva = u32::from_le_bytes(raw.try_into().ok()?) as u64;
            Some(add_base_va.wrapping_add(rva))
        }
        EntryKind::Abs64 => Some(u64::from_le_bytes(raw.try_into().ok()?)),
    }
}

fn is_valid_code_target(
    image: &crate::Image<'_>,
    target: u64,
    owner: Option<u64>,
    boundaries: Option<&BoundaryIndex>,
) -> bool {
    let Ok((_, code_bytes)) = image.executable_bytes(Va(target)) else {
        return false;
    };
    let ins = Decoder::with_ip(64, code_bytes, target, DecoderOptions::NONE).decode();
    if ins.is_invalid() {
        return false;
    }
    if let (Some(owner_va), Some(b)) = (owner, boundaries) {
        if let Some((o_lo, o_hi)) = b.enclosing_unwind(owner_va) {
            if !(o_lo..o_hi).contains(&target) {
                return false;
            }
        } else if let Some((t_lo, _)) = b.enclosing_unwind(target)
            && t_lo != owner_va
        {
            return false;
        }
    }
    true
}

/// Attempt to recover a verified read-only jump table ending at `branch_va`,
/// checking unwind boundaries when `owner` and `boundaries` are supplied.
pub(crate) fn recover_jump_table_ctx(
    image: &crate::Image<'_>,
    branch_va: u64,
    lines: &BTreeMap<u64, Line>,
    owner: Option<u64>,
    boundaries: Option<&BoundaryIndex>,
) -> Option<JumpTable> {
    let is_pe = image.format() == "PE32+";
    let pe_base = pe_image_base(image);
    let m = analyze_dispatch_pattern(branch_va, lines, is_pe, pe_base, true)?;
    let entry_size = m.entry_kind.entry_size();
    let byte_len = (m.case_count as usize).checked_mul(usize::from(entry_size))?;
    let file_off = read_only_table_file_offset(image, m.table_va, byte_len).ok()?;
    let raw = image.bytes.get_slice(file_off, byte_len)?;
    let add_base_va = m.add_base_va.unwrap_or(0);
    let mut targets = Vec::with_capacity(m.case_count as usize);
    for chunk in raw.chunks_exact(usize::from(entry_size)) {
        let target = decode_target_entry(chunk, m.entry_kind, add_base_va)?;
        if !is_valid_code_target(image, target, owner, boundaries) {
            return None;
        }
        targets.push(target);
    }
    Some(JumpTable {
        branch_va,
        table_va: m.table_va,
        entry_size,
        case_count: m.case_count,
        base_key: m.base_key,
        default_va: m.default_va,
        targets,
        provenance: m.provenance.into(),
    })
}

/// Attempt to recover a verified read-only jump table ending at `branch_va`.
#[allow(dead_code)]
pub(crate) fn recover_jump_table(
    image: &crate::Image<'_>,
    branch_va: u64,
    lines: &BTreeMap<u64, Line>,
) -> Option<JumpTable> {
    recover_jump_table_ctx(image, branch_va, lines, None, None)
}

/// Re-verify a serialized [`JumpTable`] against immutable source bytes and the
/// image's read-only segment mappings.
pub(crate) fn verify_jump_table_bytes(
    image: &crate::Image<'_>,
    table: &JumpTable,
    source: &dyn ByteSource,
) -> Result<()> {
    ensure!(
        (2..=MAX_JUMP_TABLE_CASES as u32).contains(&table.case_count),
        "jump table case_count out of bounds: {}",
        table.case_count
    );
    ensure!(
        table.base_key.checked_add(table.case_count - 1).is_some(),
        "jump table base_key {} overflows case_count {}",
        table.base_key,
        table.case_count
    );
    ensure!(
        table.targets.len() == table.case_count as usize,
        "jump table target count mismatch"
    );
    let (entry_kind, expected_size) = match table.provenance.as_str() {
        PROV_PIC_REL32 => (EntryKind::SignedRel32, 4u8),
        PROV_RVA32 => {
            ensure!(
                image.format() == "PE32+",
                "ro_rva32 provenance requires PE32+ image"
            );
            (EntryKind::UnsignedRel32, 4u8)
        }
        PROV_ABS64 => (EntryKind::Abs64, 8u8),
        other => bail!("unknown jump table provenance: {other}"),
    };
    ensure!(
        table.entry_size == expected_size,
        "jump table entry_size mismatch for provenance {}",
        table.provenance
    );
    let byte_len = (table.case_count as usize)
        .checked_mul(usize::from(table.entry_size))
        .ok_or_else(|| anyhow::anyhow!("jump table byte size overflow"))?;
    let file_off = read_only_table_file_offset(image, table.table_va, byte_len)?;
    let raw = source.read_range(file_off, byte_len, 4096)?;
    ensure!(raw.len() == byte_len, "short jump table read");

    let candidate_bases: Vec<u64> = match entry_kind {
        EntryKind::SignedRel32 => vec![table.table_va],
        EntryKind::UnsignedRel32 => {
            let mut bases = Vec::with_capacity(2);
            if let Some(pe_base) = pe_image_base(image) {
                bases.push(pe_base);
            }
            if !bases.contains(&table.table_va) {
                bases.push(table.table_va);
            }
            bases
        }
        EntryKind::Abs64 => vec![0],
    };

    let matched = candidate_bases.iter().any(|&add_base| {
        raw.chunks_exact(usize::from(table.entry_size))
            .zip(table.targets.iter())
            .all(|(chunk, &expected)| {
                decode_target_entry(chunk, entry_kind, add_base) == Some(expected)
            })
    });
    ensure!(
        matched,
        "jump table bytes do not match recorded targets at {:#x}",
        table.table_va
    );

    for &target in &table.targets {
        ensure!(
            is_valid_code_target(image, target, None, None),
            "jump table target {target:#x} is not valid executable code"
        );
    }
    Ok(())
}

/// Returns `true` if any non-`Data` control-flow edge enters the interior of
/// `(bound_bias_va.unwrap_or(bound_cmp_va)..=branch_va)` bypassing the dominating
/// bias/`cmp`/`ja` check.
pub(crate) fn has_side_entry(
    graph: &Structure,
    bound_bias_va: Option<u64>,
    bound_cmp_va: u64,
    bound_jcc_va: u64,
    branch_va: u64,
) -> bool {
    if let Some(bias_va) = bound_bias_va {
        let mut prev_va = bias_va;
        for (&va, _) in graph
            .lines
            .range((Excluded(bias_va), Included(bound_cmp_va)))
        {
            let incoming: Vec<_> = graph
                .incoming(va)
                .filter(|e| e.kind != Kind::Data)
                .collect();
            if incoming.len() != 1
                || incoming[0].kind != Kind::Next
                || incoming[0].from != prev_va
                || incoming[0].to != Some(va)
            {
                return true;
            }
            prev_va = va;
        }
        if prev_va != bound_cmp_va {
            return true;
        }
    }
    let mut prev_va = bound_cmp_va;
    // 1. Any instruction strictly after `bound_cmp_va` up to and including `bound_jcc_va`
    //    must only be reached via fall-through from the preceding instruction in the sequence.
    for (&va, _) in graph
        .lines
        .range((Excluded(bound_cmp_va), Included(bound_jcc_va)))
    {
        let incoming: Vec<_> = graph
            .incoming(va)
            .filter(|e| e.kind != Kind::Data)
            .collect();
        if incoming.len() != 1
            || incoming[0].kind != Kind::Next
            || incoming[0].from != prev_va
            || incoming[0].to != Some(va)
        {
            return true;
        }
        prev_va = va;
    }
    if prev_va != bound_jcc_va {
        return true;
    }

    // 2. Every instruction strictly after `bound_jcc_va` up to and including `branch_va`
    //    must only be reached via fall-through from the immediately preceding instruction.
    //    (In particular, the first dispatch instruction's SOLE incoming non-Data edge must
    //    be `Kind::Next` from `bound_jcc_va`.)
    let mut prev_va = bound_jcc_va;
    for (&va, _) in graph
        .lines
        .range((Excluded(bound_jcc_va), Included(branch_va)))
    {
        let incoming: Vec<_> = graph
            .incoming(va)
            .filter(|e| e.kind != Kind::Data)
            .collect();
        if incoming.len() != 1
            || incoming[0].kind != Kind::Next
            || incoming[0].from != prev_va
            || incoming[0].to != Some(va)
        {
            return true;
        }
        prev_va = va;
    }
    prev_va != branch_va
}

/// Convenience check used by `structure.rs` post-walk validation and `verify_call_listing`.
pub(crate) fn has_side_entry_for_branch(
    graph: &Structure,
    branch_va: u64,
    is_pe: bool,
    pe_base: Option<u64>,
) -> bool {
    let Some(m) = analyze_dispatch_pattern(branch_va, &graph.lines, is_pe, pe_base, true) else {
        return true;
    };
    has_side_entry(
        graph,
        m.bound_bias_va,
        m.bound_cmp_va,
        m.bound_jcc_va,
        branch_va,
    )
}

/// Validate jump tables recorded in a [`Structure`] against immutable bytes,
/// dispatch syntax, side-entry absence, outgoing CFG edges, and unwind boundaries.
#[cfg(test)]
pub(crate) fn verify_structure_jump_tables(
    image: &crate::Image<'_>,
    graph: &Structure,
    source: &dyn ByteSource,
) -> Result<()> {
    let boundaries = BoundaryIndex::from_image(image);
    verify_structure_jump_tables_with_boundaries(image, graph, source, &boundaries)
}

pub(crate) fn verify_structure_jump_tables_with_boundaries(
    image: &crate::Image<'_>,
    graph: &Structure,
    source: &dyn ByteSource,
    boundaries: &BoundaryIndex,
) -> Result<()> {
    let is_pe = image.format() == "PE32+";
    let pe_base = pe_image_base(image);
    let mut seen_branches = BTreeSet::new();
    for table in &graph.jump_tables {
        ensure!(
            seen_branches.insert(table.branch_va),
            "duplicate jump table entry for branch {:#x}",
            table.branch_va
        );
        let branch_line = graph.lines.get(&table.branch_va).ok_or_else(|| {
            anyhow::anyhow!(
                "jump table branch {:#x} missing from graph lines",
                table.branch_va
            )
        })?;
        verify_jump_table_bytes(image, table, source)?;
        let m = analyze_dispatch_pattern(table.branch_va, &graph.lines, is_pe, pe_base, true)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "jump table dispatch pattern failed re-verification at {:#x}",
                    table.branch_va
                )
            })?;
        ensure!(
            m.table_va == table.table_va
                && m.case_count == table.case_count
                && m.base_key == table.base_key
                && m.default_va == table.default_va
                && m.provenance == table.provenance
                && m.entry_kind.entry_size() == table.entry_size,
            "jump table metadata mismatch at {:#x}",
            table.branch_va
        );
        ensure!(
            !has_side_entry(
                graph,
                m.bound_bias_va,
                m.bound_cmp_va,
                m.bound_jcc_va,
                table.branch_va
            ),
            "jump table at {:#x} has side-entry bypassing bound check",
            table.branch_va
        );
        let expected_targets: BTreeSet<u64> = table.targets.iter().copied().collect();
        let mut actual_targets = BTreeSet::new();
        for edge in graph.outgoing(table.branch_va) {
            if edge.kind == Kind::Jump {
                let dst = edge.to.ok_or_else(|| {
                    anyhow::anyhow!(
                        "jump table branch {:#x} has unresolved Kind::Jump edge",
                        table.branch_va
                    )
                })?;
                actual_targets.insert(dst);
            }
        }
        ensure!(
            actual_targets == expected_targets,
            "jump table outgoing Kind::Jump targets mismatch at {:#x}",
            table.branch_va
        );
        for &owner in &branch_line.owners {
            for &target in &table.targets {
                ensure!(
                    is_valid_code_target(image, target, Some(owner), Some(boundaries)),
                    "jump table target {target:#x} violates unwind boundary for owner {owner:#x}"
                );
            }
        }
    }
    Ok(())
}
