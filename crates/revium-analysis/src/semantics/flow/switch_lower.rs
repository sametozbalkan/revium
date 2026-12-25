//! Verified `JumpTable` lowering into `Exit::Switch` and structural validation (R4.18.7).
use crate::semantics::{Slot, Span};
use crate::structure::jump_table::{
    MAX_JUMP_TABLE_CASES, PROV_RVA32, analyze_dispatch_pattern, has_side_entry,
};
use crate::structure::{Kind, Structure};
use anyhow::{Context, Result, ensure};
use iced_x86::{Decoder, DecoderOptions, InstructionInfoFactory, OpAccess, Register};
use std::collections::BTreeSet;

pub(crate) struct LoweredSwitch {
    pub selector_reg: Slot,
    pub default: u64,
    pub cases: Vec<(u32, u64)>,
    pub table: Span,
    pub source: Span,
    /// Exact VAs inside `block_start`'s block belonging to the verified jump-table
    /// dispatch sequence (e.g. `lea`, `movsxd`/`mov`, `add`, `jmp`) that are subsumed
    /// by `Exit::Switch` and should NOT abort block lifting as opaque.
    pub dispatch_vas: BTreeSet<u64>,
    /// Bitmask of every GPR family (`0..16`) written by any instruction in `dispatch_vas`.
    pub clobbered_regs: u16,
    /// `true` if any instruction in `dispatch_vas` modifies RFLAGS.
    pub clobbers_flags: bool,
    /// If the unsigned bound check (`cmp idx, N; ja default`) lives in `block_start`
    /// itself or its immediate unique predecessor block, identify the predecessor VA
    /// if split across two blocks (so the builder knows where the selector came from).
    #[allow(dead_code)]
    pub bound_check_va: Option<u64>,
    /// VA of the verified index-bias instruction (`sub`/`add -imm`/`lea [src - imm]`)
    /// preceding `bound_cmp_va`, when `jt.base_key != 0`.
    pub bound_bias_va: Option<u64>,
    /// `true` when `selector_reg` already refers to the pre-bias source register
    /// (e.g. `lea dst, [src - bias]` with `src != dst`) and `cases` are already shifted.
    pub already_pre_bias: bool,
}

fn gpr_family(r: Register) -> Option<u8> {
    if r == Register::None || !r.is_gpr() {
        return None;
    }
    let full = r.full_register();
    if !full.is_gpr64() {
        return None;
    }
    let num = full.number();
    (num < 16).then_some(num as u8)
}

fn is_write_access(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn is_read_access(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

/// Validate switch case keys for `Program::validate()` and `validate_switch_exit()`.
/// Keys must be contiguous ascending `base..base + cases.len()` without duplicates
/// or `u32` overflow. When `graph` is supplied, `base` must also match the matching
/// verified `JumpTable.base_key` (or `0` when the selector remained post-bias).
pub(crate) fn validate_switch_keys(
    cases: &[(u32, u64)],
    graph: Option<&Structure>,
    node_start: u64,
) -> std::result::Result<(), String> {
    let Some(&(base_key, _)) = cases.first() else {
        return Err("switch case count out of bounds".into());
    };
    if cases.len() < 2 {
        return Err("switch case count out of bounds".into());
    }
    if base_key.checked_add((cases.len() - 1) as u32).is_none() {
        return Err("switch case keys overflow u32".into());
    }
    let mut seen_keys = BTreeSet::new();
    for (idx, &(k, _)) in cases.iter().enumerate() {
        let Some(expected) = base_key.checked_add(idx as u32) else {
            return Err("switch case keys overflow u32".into());
        };
        if k != expected || !seen_keys.insert(k) {
            return Err(format!(
                "non-sequential switch case label {k} at index {idx} (expected {expected})"
            ));
        }
    }
    if let Some(g) = graph {
        let targets: Vec<u64> = cases.iter().map(|&(_, t)| t).collect();
        let matched = g.jump_tables.iter().find(|jt| {
            jt.branch_va >= node_start
                && jt.case_count as usize == cases.len()
                && jt.targets == targets
        });
        if let Some(jt) = matched
            && base_key != jt.base_key
            && (jt.base_key != 0 || base_key != 0)
        {
            return Err(format!(
                "switch base key {base_key} disagrees with jump table base_key {}",
                jt.base_key
            ));
        }
    }
    Ok(())
}

/// Match a verified `JumpTable` in `graph.jump_tables` whose `branch_va` belongs to
/// the block starting at `block_start`. Re-verifies the selector register, side-entry
/// freedom, data evidence, register/flag clobbers, and dispatch instruction VAs.
pub(crate) fn match_block_switch(
    graph: &Structure,
    block_start: u64,
    block_vas: &[u64],
    max_cases: usize,
) -> Option<LoweredSwitch> {
    if block_vas.is_empty() || block_vas[0] != block_start {
        return None;
    }
    let branch_va = *block_vas.last()?;
    let jt = graph
        .jump_tables
        .iter()
        .find(|t| t.branch_va == branch_va)?;
    let case_cap = max_cases.min(MAX_JUMP_TABLE_CASES);
    if !(2..=case_cap).contains(&(jt.case_count as usize))
        || jt.targets.len() != jt.case_count as usize
    {
        return None;
    }

    let is_pe = jt.provenance == PROV_RVA32;
    let m = analyze_dispatch_pattern(branch_va, &graph.lines, is_pe, None, false)?;
    if m.table_va != jt.table_va
        || m.case_count != jt.case_count
        || m.base_key != jt.base_key
        || m.default_va != jt.default_va
        || m.provenance != jt.provenance
        || m.entry_kind.entry_size() != jt.entry_size
    {
        return None;
    }

    // M3: Entire dispatch sequence must belong to this single block (no split dispatch).
    let block_set: BTreeSet<u64> = block_vas.iter().copied().collect();
    if !m.dispatch_vas.iter().all(|va| block_set.contains(va)) {
        return None;
    }

    // M3: Reject any side-entry bypassing the dominating bias/`cmp`/`ja` check.
    if has_side_entry(
        graph,
        m.bound_bias_va,
        m.bound_cmp_va,
        m.bound_jcc_va,
        branch_va,
    ) {
        return None;
    }
    if block_start != m.bound_cmp_va {
        let incoming: Vec<_> = graph
            .incoming(block_start)
            .filter(|e| e.kind != Kind::Data)
            .collect();
        if incoming.len() != 1
            || incoming[0].kind != Kind::Next
            || incoming[0].from != m.bound_jcc_va
            || incoming[0].to != Some(block_start)
        {
            return None;
        }
    }

    // Verify every target has a recorded `Kind::Jump` edge from `branch_va`.
    let jump_targets: BTreeSet<u64> = graph
        .outgoing(branch_va)
        .filter_map(|e| (e.kind == Kind::Jump).then_some(e.to).flatten())
        .collect();
    if !jt.targets.iter().all(|t| jump_targets.contains(t)) {
        return None;
    }

    // S2: Require concrete table metadata in `graph.data` (no silent `file = 0` fallback).
    let data_line = graph.data.get(&jt.table_va)?;
    let branch_line = graph.lines.get(&branch_va)?;
    let source = Span {
        va: branch_va,
        file: branch_line.file,
        len: u8::try_from(branch_line.bytes.len()).ok()?,
    };
    let table_len = (jt.case_count as usize)
        .saturating_mul(usize::from(jt.entry_size))
        .min(usize::from(u8::MAX)) as u8;
    let table = Span {
        va: jt.table_va,
        file: data_line.file,
        len: table_len,
    };

    // M4: Compute exact GPR and RFLAGS clobbers across `dispatch_vas` and reject if
    // any non-dispatch instruction occurring after the first dispatch VA reads a
    // register or flag clobbered by earlier dispatch instructions.
    let dispatch_vas = m.dispatch_vas;
    let mut info_factory = InstructionInfoFactory::new();
    let mut clobbered_regs = 0u16;
    let mut clobbers_flags = false;
    let mut seen_dispatch = false;

    for &va in block_vas {
        let line = graph.lines.get(&va)?;
        let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
        if ins.is_invalid() {
            return None;
        }
        if dispatch_vas.contains(&va) {
            seen_dispatch = true;
            let info = info_factory.info(&ins);
            for ur in info.used_registers() {
                if is_write_access(ur.access())
                    && let Some(fam) = gpr_family(ur.register())
                {
                    clobbered_regs |= 1u16 << fam;
                }
            }
            if ins.rflags_modified() != 0 {
                clobbers_flags = true;
            }
        } else if seen_dispatch {
            let info = info_factory.info(&ins);
            for ur in info.used_registers() {
                if is_read_access(ur.access())
                    && let Some(fam) = gpr_family(ur.register())
                    && (clobbered_regs & (1u16 << fam)) != 0
                {
                    return None;
                }
            }
            if clobbers_flags && ins.rflags_read() != 0 {
                return None;
            }
        }
    }

    let bound_check_va = (!block_set.contains(&m.bound_cmp_va)).then_some(m.bound_cmp_va);
    // Use pre-bias selector + shifted case keys when the pre-bias register is distinct
    // from the biased register (e.g. `lea dst, [src - bias]` with `src != dst`, so `src`
    // remains live in `state` at `branch_va`). For in-place `sub reg, bias`, keep the
    // post-bias register in `state` with `0..N` keys so `switch (selector)` stays
    // mathematically sound and satisfies `validate.rs:613`.
    let use_shifted_keys = jt.base_key != 0
        && m.pre_bias_fam.is_some_and(|pre| {
            pre != m.selector_fam
                && (clobbered_regs & (1u16 << pre)) == 0
                && !dispatch_vas.iter().any(|&va| {
                    graph.lines.get(&va).is_some_and(|line| {
                        let ins =
                            Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
                        !ins.is_invalid()
                            && info_factory.info(&ins).used_registers().iter().any(|ur| {
                                is_write_access(ur.access())
                                    && gpr_family(ur.register()) == Some(pre)
                            })
                    })
                })
        });
    let (selector_reg, base_key, already_pre_bias) = if use_shifted_keys {
        (Slot(m.pre_bias_fam.unwrap()), jt.base_key, true)
    } else {
        (Slot(m.selector_fam), 0u32, false)
    };
    let bound_bias_va = (jt.base_key != 0).then_some(m.bound_bias_va).flatten();
    let cases = jt
        .targets
        .iter()
        .copied()
        .enumerate()
        .map(|(i, target)| base_key.checked_add(i as u32).map(|k| (k, target)))
        .collect::<Option<Vec<_>>>()?;

    Some(LoweredSwitch {
        selector_reg,
        default: jt.default_va,
        cases,
        table,
        source,
        dispatch_vas,
        clobbered_regs,
        clobbers_flags,
        bound_check_va,
        bound_bias_va,
        already_pre_bias,
    })
}

/// Validate an `Exit::Switch` against `graph.jump_tables`, node boundaries, and `max_cases`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_switch_exit(
    graph: &Structure,
    node_start: u64,
    default: u64,
    cases: &[(u32, u64)],
    table: Span,
    source: Span,
    blocks: &BTreeSet<u64>,
    max_cases: usize,
) -> Result<()> {
    let case_cap = max_cases.min(MAX_JUMP_TABLE_CASES);
    ensure!(
        blocks.contains(&node_start),
        "switch node start {node_start:#x} not in program blocks"
    );
    ensure!(
        (2..=case_cap).contains(&cases.len()),
        "switch case count {} out of bounds (2..={case_cap})",
        cases.len()
    );
    if let Err(msg) = validate_switch_keys(cases, Some(graph), node_start) {
        anyhow::bail!("{msg}");
    }

    let jt = graph
        .jump_tables
        .iter()
        .find(|t| t.branch_va == source.va)
        .context("switch exit missing verified jump table")?;
    ensure!(
        cases[0].0 == jt.base_key,
        "switch base key {} disagrees with verified jump table base_key {}",
        cases[0].0,
        jt.base_key
    );
    let branch_line = graph
        .lines
        .get(&source.va)
        .context("switch branch line missing from graph")?;
    ensure!(
        source.va >= node_start
            && source.len > 0
            && source.len <= 15
            && branch_line.file == source.file
            && branch_line.bytes.len() == usize::from(source.len),
        "switch source span mismatch"
    );
    ensure!(
        jt.case_count as usize == cases.len()
            && jt.targets.len() == cases.len()
            && jt.default_va == default
            && jt.table_va == table.va,
        "switch exit disagrees with verified jump table"
    );
    let expected_table_len = (jt.case_count as usize)
        .saturating_mul(usize::from(jt.entry_size))
        .min(usize::from(u8::MAX)) as u8;
    ensure!(
        table.len == expected_table_len && expected_table_len > 0,
        "switch table span length mismatch"
    );
    // S2: Require concrete table entry in `graph.data` and exact file offset match.
    let data_line = graph
        .data
        .get(&jt.table_va)
        .context("switch table missing from graph data")?;
    ensure!(
        table.file == data_line.file,
        "switch table span file offset mismatch"
    );

    ensure!(
        blocks.contains(&default),
        "switch default target {default:#x} missing from program blocks"
    );
    let jump_targets: BTreeSet<u64> = graph
        .outgoing(jt.branch_va)
        .filter_map(|e| (e.kind == Kind::Jump).then_some(e.to).flatten())
        .collect();
    for (i, &(_, target)) in cases.iter().enumerate() {
        ensure!(
            jt.targets[i] == target,
            "switch case {i} target {target:#x} disagrees with jump table target {:#x}",
            jt.targets[i]
        );
        ensure!(
            blocks.contains(&target),
            "switch case {i} target {target:#x} missing from program blocks"
        );
        ensure!(
            jump_targets.contains(&target),
            "switch case {i} target {target:#x} missing Kind::Jump edge from {:#x}",
            jt.branch_va
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Image;
    use revium_core::Va;

    fn build_switch_elf(text: &[u8], ro: &[u8], text_va: u64, ro_va: u64) -> Vec<u8> {
        let mut buf = vec![0u8; 0x3000];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&2u16.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[24..32].copy_from_slice(&text_va.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&2u16.to_le_bytes());
        let write_phdr = |b: &mut [u8], idx: usize, flags: u32, off: u64, va: u64, sz: u64| {
            let o = 64 + idx * 56;
            b[o..o + 4].copy_from_slice(&1u32.to_le_bytes());
            b[o + 4..o + 8].copy_from_slice(&flags.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&off.to_le_bytes());
            b[o + 16..o + 24].copy_from_slice(&va.to_le_bytes());
            b[o + 24..o + 32].copy_from_slice(&va.to_le_bytes());
            b[o + 32..o + 40].copy_from_slice(&sz.to_le_bytes());
            b[o + 40..o + 48].copy_from_slice(&sz.to_le_bytes());
            b[o + 48..o + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        };
        write_phdr(&mut buf, 0, 5, 0x1000, text_va, 0x1000);
        write_phdr(&mut buf, 1, 4, 0x2000, ro_va, 0x1000);
        buf[0x1000..0x1000 + text.len()].copy_from_slice(text);
        buf[0x2000..0x2000 + ro.len()].copy_from_slice(ro);
        buf
    }

    #[test]
    fn match_and_validate_pic_rel32_with_unrelated_insn_and_copy() -> Result<()> {
        let text_va = 0x401000u64;
        let ro_va = 0x402000u64;
        // cmp edi, 2; ja default; mov r8d, 7 (unrelated); mov eax, edi (copy + zero-ext);
        // lea rcx, [rip+tbl]; movsxd rdx, [rcx+rax*4]; add rdx, rcx; jmp rdx
        let mut text = vec![
            0x83, 0xff, 0x02, // 0x00: cmp edi, 2
            0x77, 0x1c, // 0x03: ja +0x1c -> 0x21 (default)
            0x41, 0xb8, 0x07, 0x00, 0x00, 0x00, // 0x05: mov r8d, 7
            0x89, 0xf8, // 0x0b: mov eax, edi
            0x48, 0x8d, 0x0d, 0x00, 0x00, 0x00, 0x00, // 0x0d: lea rcx, [rip+tbl] (next 0x14)
            0x48, 0x63, 0x14, 0x81, // 0x14: movsxd rdx, [rcx+rax*4]
            0x48, 0x01, 0xca, // 0x18: add rdx, rcx
            0xff, 0xe2, // 0x1b: jmp rdx
            0x90, 0x90, 0x90, 0x90, // 0x1d: pad to 0x21
        ];
        let lea_disp = (ro_va as i64 - (text_va + 0x14) as i64) as i32;
        text[0x10..0x14].copy_from_slice(&lea_disp.to_le_bytes());
        let def = text_va + text.len() as u64;
        assert_eq!(def, text_va + 0x21);
        text.extend_from_slice(&[0xb8, 99, 0, 0, 0, 0xc3]);
        let c0 = text_va + text.len() as u64;
        text.extend_from_slice(&[0xb8, 10, 0, 0, 0, 0xc3]);
        let c1 = text_va + text.len() as u64;
        text.extend_from_slice(&[0xb8, 11, 0, 0, 0, 0xc3]);
        let c2 = text_va + text.len() as u64;
        text.extend_from_slice(&[0xb8, 12, 0, 0, 0, 0xc3]);

        let mut ro = Vec::new();
        for t in [c0, c1, c2] {
            ro.extend_from_slice(&((t as i64 - ro_va as i64) as i32).to_le_bytes());
        }
        let buf = build_switch_elf(&text, &ro, text_va, ro_va);
        let image = Image::parse(&buf)?;
        let graph = image.function_structure(Some(Va(text_va)))?;
        let jt = &graph.jump_tables[0];
        let disp_block = graph
            .blocks
            .iter()
            .find(|b| b.last == jt.branch_va)
            .unwrap();
        let block_vas: Vec<u64> = graph
            .lines
            .range(disp_block.start..=disp_block.last)
            .map(|(&va, _)| va)
            .collect();
        let lowered = match_block_switch(&graph, disp_block.start, &block_vas, 64).unwrap();
        assert_eq!(lowered.selector_reg, Slot(7)); // traced back through `mov eax, edi` to RDI!
        assert_eq!(lowered.default, def);
        assert_eq!(lowered.cases, vec![(0, c0), (1, c1), (2, c2)]);
        assert_eq!(lowered.bound_check_va, Some(text_va));
        assert!(!lowered.dispatch_vas.contains(&(text_va + 0x05))); // unrelated mov r8d, 7
        assert!(lowered.dispatch_vas.contains(&(text_va + 0x0b))); // mov eax, edi
        assert!(lowered.dispatch_vas.contains(&(text_va + 0x0d))); // lea
        assert!(lowered.dispatch_vas.contains(&(text_va + 0x14))); // movsxd
        assert!(lowered.dispatch_vas.contains(&(text_va + 0x18))); // add
        assert!(lowered.dispatch_vas.contains(&(text_va + 0x1b))); // jmp
        // M4: RAX (0), RCX (1), RDX (2) clobbered; `add rdx, rcx` clobbers flags.
        assert_eq!(lowered.clobbered_regs, (1 << 0) | (1 << 1) | (1 << 2));
        assert!(lowered.clobbers_flags);

        let blocks: BTreeSet<u64> = graph.blocks.iter().map(|b| b.start).collect();
        validate_switch_exit(
            &graph,
            disp_block.start,
            lowered.default,
            &lowered.cases,
            lowered.table,
            lowered.source,
            &blocks,
            64,
        )?;
        // Reject tampered default VA.
        assert!(
            validate_switch_exit(
                &graph,
                disp_block.start,
                c0,
                &lowered.cases,
                lowered.table,
                lowered.source,
                &blocks,
                64,
            )
            .is_err()
        );
        // Reject non-sequential case labels.
        let bad_cases = vec![(0, c0), (2, c1), (3, c2)];
        assert!(
            validate_switch_exit(
                &graph,
                disp_block.start,
                lowered.default,
                &bad_cases,
                lowered.table,
                lowered.source,
                &blocks,
                64,
            )
            .is_err()
        );
        // S2: Reject missing table entry in graph.data.
        let disp_start = disp_block.start;
        let table_va = jt.table_va;
        let mut no_data = graph;
        no_data.data.remove(&table_va);
        assert!(match_block_switch(&no_data, disp_start, &block_vas, 64).is_none());
        assert!(
            validate_switch_exit(
                &no_data,
                disp_start,
                lowered.default,
                &lowered.cases,
                lowered.table,
                lowered.source,
                &blocks,
                64,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn match_block_switch_rejects_interleaved_read_of_clobbered_dispatch_reg() -> Result<()> {
        let text_va = 0x401000u64;
        let ro_va = 0x402000u64;
        // cmp edi, 1; ja default; lea rcx, [rip+tbl]; mov r8d, ecx (READS clobbered rcx!);
        // mov eax, edi; movsxd rdx, [rcx+rax*4]; add rdx, rcx; jmp rdx
        let mut text = vec![
            0x83, 0xff, 0x01, // 0x00: cmp edi, 1
            0x77, 0x19, // 0x03: ja +0x19 -> 0x1e
            0x48, 0x8d, 0x0d, 0x00, 0x00, 0x00, 0x00, // 0x05: lea rcx, [rip+tbl] (next 0x0c)
            0x41, 0x89, 0xc8, // 0x0c: mov r8d, ecx (non-dispatch read of rcx!)
            0x89, 0xf8, // 0x0f: mov eax, edi
            0x48, 0x63, 0x14, 0x81, // 0x11: movsxd rdx, [rcx+rax*4]
            0x48, 0x01, 0xca, // 0x15: add rdx, rcx
            0xff, 0xe2, // 0x18: jmp rdx
            0x90, 0x90, 0x90, 0x90, // 0x1a: pad to 0x1e
        ];
        let lea_disp = (ro_va as i64 - (text_va + 0x0c) as i64) as i32;
        text[0x08..0x0c].copy_from_slice(&lea_disp.to_le_bytes());
        text.extend_from_slice(&[0xb8, 99, 0, 0, 0, 0xc3]); // 0x1e: default
        let c0 = text_va + text.len() as u64;
        text.extend_from_slice(&[0xb8, 10, 0, 0, 0, 0xc3]);
        let c1 = text_va + text.len() as u64;
        text.extend_from_slice(&[0xb8, 11, 0, 0, 0, 0xc3]);
        let mut ro = Vec::new();
        for t in [c0, c1] {
            ro.extend_from_slice(&((t as i64 - ro_va as i64) as i32).to_le_bytes());
        }
        let buf = build_switch_elf(&text, &ro, text_va, ro_va);
        let image = Image::parse(&buf)?;
        let graph = image.function_structure(Some(Va(text_va)))?;
        let jt = &graph.jump_tables[0];
        let disp_block = graph
            .blocks
            .iter()
            .find(|b| b.last == jt.branch_va)
            .unwrap();
        let block_vas: Vec<u64> = graph
            .lines
            .range(disp_block.start..=disp_block.last)
            .map(|(&va, _)| va)
            .collect();
        assert!(match_block_switch(&graph, disp_block.start, &block_vas, 64).is_none());
        Ok(())
    }
}
