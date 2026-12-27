use super::extract::{summarize_callee, summarize_callee_cached};
use super::indirect::resolve_bounded_indirect_call_with_imports;
use super::store::{StagedSummaryCache, SummaryStore};
use super::types::{
    ANALYSIS_VERSION, CallSummary, InterproceduralReport, ProvenanceHop, ReturnEvidenceKind,
    ReturnKind, SummarizedCall, SummaryBudget, SummaryStatus, abi_argument_position, abi_name,
    masks_to_reg_names,
};
use crate::functions::{BoundaryIndex, SharedRetContext};
use crate::semantics::{Slot, display, llil};
use crate::{
    Image,
    structure::{Kind, Structure},
};
use anyhow::Result;
use iced_x86::{Decoder, DecoderOptions, InstructionInfoFactory, OpAccess};
use revium_core::Va;
use std::collections::{BTreeMap, BTreeSet};

/// Observe local caller block writes before a call site and first `eax`/`rax`
/// read in the continuation block.
fn caller_boundary_evidence(
    graph: &Structure,
    pe: bool,
) -> (BTreeMap<u64, BTreeMap<u8, u64>>, BTreeMap<u64, u64>) {
    let mut factory = InstructionInfoFactory::new();
    let call_sites: BTreeSet<u64> = graph
        .edges
        .iter()
        .filter(|e| e.kind == Kind::Call)
        .map(|e| e.from)
        .collect();
    let mut resumes = BTreeMap::new();
    for edge in graph.edges.iter().filter(|e| e.kind == Kind::Call) {
        if let Some(resume) = graph
            .outgoing(edge.from)
            .find(|e| e.kind == Kind::Next)
            .and_then(|e| e.to)
        {
            resumes.insert(resume, edge.from);
        }
    }

    let mut pre_writes: BTreeMap<u64, BTreeMap<u8, u64>> = BTreeMap::new();
    let mut resume_reads: BTreeMap<u64, u64> = BTreeMap::new();

    for block in &graph.blocks {
        let ends_call = call_sites.contains(&block.last);
        let mut after = resumes.get(&block.start).copied();
        if !ends_call && after.is_none() {
            continue;
        }
        let mut latest_writes: BTreeMap<u8, u64> = BTreeMap::new();
        for (&va, line) in graph.lines.range(block.start..=block.last) {
            if ends_call && va == block.last {
                break;
            }
            let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
            if ins.is_invalid() || ins.len() != line.bytes.len() {
                break;
            }
            let is_self_xor_eax = ins.mnemonic() == iced_x86::Mnemonic::Xor
                && ins.op_count() == 2
                && ins.op0_register() == ins.op1_register()
                && ins.op0_register().full_register() == iced_x86::Register::RAX;
            let mut reads_eax = false;
            let mut touches_eax = false;
            for usage in factory.info(&ins).used_registers() {
                let reg = usage.register();
                let full = reg.full_register();
                if !full.is_gpr64() {
                    continue;
                }
                let slot = full.number() as u8;
                let access = usage.access();
                if slot == 0 {
                    touches_eax = true;
                    if !is_self_xor_eax {
                        reads_eax |= matches!(access, OpAccess::Read | OpAccess::ReadWrite)
                            && (reg.is_gpr32() || reg.is_gpr64());
                    }
                }
                if ends_call {
                    match access {
                        OpAccess::Write | OpAccess::ReadWrite
                            if reg.is_gpr32() || reg.is_gpr64() =>
                        {
                            latest_writes.insert(slot, va);
                        }
                        OpAccess::Write
                        | OpAccess::ReadWrite
                        | OpAccess::CondWrite
                        | OpAccess::ReadCondWrite => {
                            latest_writes.remove(&slot);
                        }
                        _ => {}
                    }
                }
            }
            if touches_eax
                && let Some(site) = after.take()
                && reads_eax
            {
                resume_reads.insert(site, va);
            }
            if !ends_call && after.is_none() {
                break;
            }
        }
        if ends_call {
            let _ = pe;
            pre_writes.insert(block.last, latest_writes);
        }
    }

    (pre_writes, resume_reads)
}

fn op_reads_slot(op: &llil::LlilKind, target: u8) -> bool {
    use llil::{FloatOperand, LlilBinOp, LlilKind, LlilOperand};
    let is_reg = |o: &LlilOperand| matches!(o, LlilOperand::Reg(r) if r.slot == target);
    let addr_reads =
        |a: &llil::MemExpr| a.base == Some(target) || a.index.is_some_and(|(s, _)| s == target);
    match op {
        LlilKind::Move { src, .. }
        | LlilKind::ZeroExt { src, .. }
        | LlilKind::SignExt { src, .. }
        | LlilKind::UnaryOp { src, .. } => src.slot == target,
        LlilKind::CondMove { dst, src, .. } => dst.slot == target || src.slot == target,
        LlilKind::BinOp {
            op: bop, lhs, rhs, ..
        } => {
            let is_self_zero = matches!(bop, LlilBinOp::Xor | LlilBinOp::Sub)
                && matches!((lhs, rhs), (LlilOperand::Reg(a), LlilOperand::Reg(b)) if a.slot == b.slot && a.width_bits == b.width_bits);
            !is_self_zero && (is_reg(lhs) || is_reg(rhs))
        }
        LlilKind::Compare { lhs, rhs, .. } => is_reg(lhs) || is_reg(rhs),
        LlilKind::EffectiveAddr { addr, .. }
        | LlilKind::Load { addr, .. }
        | LlilKind::FloatLoad { addr, .. }
        | LlilKind::FloatStore { addr, .. }
        | LlilKind::VectorStore { addr, .. } => addr_reads(addr),
        LlilKind::Store { addr, src, .. }
        | LlilKind::MemTest { addr, rhs: src, .. }
        | LlilKind::MemBinOp { addr, rhs: src, .. }
        | LlilKind::MemCompare { addr, rhs: src, .. } => addr_reads(addr) || is_reg(src),
        LlilKind::BinOpFromMem { dst, addr, .. } => dst.slot == target || addr_reads(addr),
        LlilKind::CarryBinOp { dst, rhs, .. } => dst.slot == target || is_reg(rhs),
        LlilKind::SignExtSplit { .. } => target == 0,
        LlilKind::WideningMul { src, .. } => target == 0 || is_reg(src),
        LlilKind::DivRem { divisor, .. } => target == 0 || target == 2 || is_reg(divisor),
        LlilKind::BitTest { base, bit, .. } => is_reg(base) || is_reg(bit),
        LlilKind::Push { src, .. } | LlilKind::IntToFloat { src, .. } => is_reg(src),
        LlilKind::FloatBinOp {
            rhs: FloatOperand::Mem(addr),
            ..
        }
        | LlilKind::FloatCompare {
            rhs: FloatOperand::Mem(addr),
            ..
        }
        | LlilKind::FloatToIntTrunc {
            src: FloatOperand::Mem(addr),
            ..
        } => addr_reads(addr),
        _ => false,
    }
}

fn op_writes_full_slot(op: &llil::LlilKind, target: u8) -> bool {
    use llil::LlilKind;
    let is_wide = |w: u8| w == 32 || w == 64;
    match op {
        LlilKind::Const { dst, .. }
        | LlilKind::Move { dst, .. }
        | LlilKind::ZeroExt { dst, .. }
        | LlilKind::SignExt { dst, .. }
        | LlilKind::BinOp { dst, .. }
        | LlilKind::UnaryOp { dst, .. }
        | LlilKind::EffectiveAddr { dst, .. }
        | LlilKind::Load { dst, .. }
        | LlilKind::BinOpFromMem { dst, .. }
        | LlilKind::CarryBinOp { dst, .. }
        | LlilKind::Pop { dst, .. }
        | LlilKind::FloatToIntTrunc { dst, .. } => dst.slot == target && is_wide(dst.width_bits),
        LlilKind::WideningMul { width_bits, .. } | LlilKind::DivRem { width_bits, .. } => {
            (target == 0 || (target == 2 && *width_bits != 8)) && is_wide(*width_bits)
        }
        LlilKind::SignExtSplit { writes_rdx, .. } => {
            (*writes_rdx && target == 2) || (!*writes_rdx && target == 0)
        }
        _ => false,
    }
}

fn op_reads_xmm0(op: &llil::LlilKind) -> bool {
    use llil::{FloatOperand, LlilKind};
    match op {
        LlilKind::FloatMove { src_xmm, .. }
        | LlilKind::FloatStore { src_xmm, .. }
        | LlilKind::VectorStore { src_xmm, .. } => *src_xmm == 0,
        LlilKind::FloatBinOp { dst_xmm, rhs, .. } => {
            *dst_xmm == 0 || matches!(rhs, FloatOperand::Xmm(0))
        }
        LlilKind::FloatCompare { lhs_xmm, rhs, .. } => {
            *lhs_xmm == 0 || matches!(rhs, FloatOperand::Xmm(0))
        }
        LlilKind::FloatToIntTrunc { src, .. } => matches!(src, FloatOperand::Xmm(0)),
        _ => false,
    }
}

fn op_writes_xmm0(op: &llil::LlilKind) -> bool {
    use llil::LlilKind;
    matches!(
        op,
        LlilKind::FloatZero { dst_xmm: 0 }
            | LlilKind::FloatLoad { dst_xmm: 0, .. }
            | LlilKind::IntToFloat { dst_xmm: 0, .. }
            | LlilKind::FloatMove { dst_xmm: 0, .. }
    )
}

/// Bounded resume-path liveness trial: determines whether `rax` or `xmm0` may
/// be read (or forwarded at `ret` / another `call`) after returning to `resume`.
fn resume_consumption(
    graph: &Structure,
    llil_report: &llil::LlilReport,
    resume_start: u64,
) -> (bool, bool) {
    const MAX_RESUME_BLOCKS: usize = 4;
    let block_map: BTreeMap<u64, &llil::LlilBlock> =
        llil_report.blocks.iter().map(|b| (b.start, b)).collect();
    let block_last: BTreeMap<u64, u64> = graph.blocks.iter().map(|b| (b.start, b.last)).collect();
    let mut work = std::collections::VecDeque::from([(resume_start, None::<bool>, None::<bool>)]);
    let mut visited = BTreeSet::new();
    let mut rax_consumed = false;
    let mut xmm0_consumed = false;

    while let Some((bstart, mut rax_dec, mut xmm_dec)) = work.pop_front() {
        if rax_dec.is_some() && xmm_dec.is_some() {
            continue;
        }
        if !visited.insert((bstart, rax_dec, xmm_dec)) {
            continue;
        }
        if visited.len() > MAX_RESUME_BLOCKS * 4 {
            rax_consumed |= rax_dec.is_none();
            xmm0_consumed |= xmm_dec.is_none();
            break;
        }
        let Some(lb) = block_map.get(&bstart) else {
            rax_consumed |= rax_dec.is_none();
            xmm0_consumed |= xmm_dec.is_none();
            continue;
        };
        let mut terminated = false;
        for op in &lb.ops {
            if rax_dec.is_none() {
                if op_reads_slot(&op.kind, 0) {
                    rax_dec = Some(true);
                    rax_consumed = true;
                } else if op_writes_full_slot(&op.kind, 0) {
                    rax_dec = Some(false);
                }
            }
            if xmm_dec.is_none() {
                if op_reads_xmm0(&op.kind) {
                    xmm_dec = Some(true);
                    xmm0_consumed = true;
                } else if op_writes_xmm0(&op.kind) {
                    xmm_dec = Some(false);
                }
            }
            match op.kind {
                llil::LlilKind::Return => {
                    if rax_dec.is_none() {
                        rax_dec = Some(true);
                        rax_consumed = true;
                    }
                    if xmm_dec.is_none() {
                        // A caller that explicitly writes `eax`/`rax` before `ret`
                        // without touching `xmm0` is not forwarding an `xmm0` return.
                        if rax_dec == Some(false) {
                            xmm_dec = Some(false);
                        } else {
                            xmm_dec = Some(true);
                            xmm0_consumed = true;
                        }
                    }
                    terminated = true;
                    break;
                }
                llil::LlilKind::Call { .. }
                | llil::LlilKind::IndirectJump
                | llil::LlilKind::OpaqueEffect(_) => {
                    if rax_dec.is_none() {
                        rax_consumed = true;
                    }
                    if xmm_dec.is_none() {
                        xmm0_consumed = true;
                    }
                    terminated = true;
                    break;
                }
                _ => {}
            }
            if rax_dec.is_some() && xmm_dec.is_some() {
                terminated = true;
                break;
            }
        }
        if terminated {
            continue;
        }
        let Some(&last_va) = block_last.get(&bstart) else {
            rax_consumed |= rax_dec.is_none();
            xmm0_consumed |= xmm_dec.is_none();
            continue;
        };
        let succs: Vec<u64> = graph
            .outgoing(last_va)
            .filter(|e| matches!(e.kind, Kind::Next | Kind::Taken | Kind::Jump))
            .filter_map(|e| e.to)
            .collect();
        if succs.is_empty() {
            rax_consumed |= rax_dec.is_none();
            xmm0_consumed |= xmm_dec.is_none();
        } else {
            for s in succs {
                work.push_back((s, rax_dec, xmm_dec));
            }
        }
    }
    (rax_consumed, xmm0_consumed)
}

/// Apply caller-local Ghidra-style output-trial refinement WITHOUT mutating
/// the shared `SummaryStore`: for side-effecting `Verified` callees whose
/// candidate return register is never consumed across ANY call site in this
/// caller, refine the report-local copy to `ReturnKind::Void` while keeping
/// that register in `clobbered_regs`.
fn refine_report_summaries(
    graph: &Structure,
    llil_report: &llil::LlilReport,
    calls: &mut [SummarizedCall],
    summaries: &mut [CallSummary],
) {
    let mut consumption: BTreeMap<u64, (bool, bool)> = BTreeMap::new();
    for call in calls.iter() {
        let Some(target) = call.target else { continue };
        if !call.bounded_targets.is_empty() {
            continue;
        }
        let (rax_c, xmm_c) = call
            .resume
            .map_or((true, true), |r| resume_consumption(graph, llil_report, r));
        let entry = consumption.entry(target).or_insert((false, false));
        entry.0 |= rax_c;
        entry.1 |= xmm_c;
    }

    let mut stripped: BTreeSet<u64> = BTreeSet::new();
    for s in summaries.iter_mut() {
        if s.status != SummaryStatus::Verified {
            continue;
        }
        let has_proven_write = s.modref.ranges.iter().any(|r| r.kind.is_write());
        if !has_proven_write {
            continue;
        }
        let Some(&(rax_c, xmm_c)) = consumption.get(&s.callee) else {
            continue;
        };
        match s.return_kind {
            ReturnKind::Gpr { .. } if !rax_c => {
                s.return_kind = ReturnKind::Void;
                s.return_value = None;
                s.return_evidence = ReturnEvidenceKind::DefinedScratchConsumedInternally;
                s.scratch_return_reg = Some("rax".into());
                stripped.insert(s.callee);
            }
            ReturnKind::Xmm32 | ReturnKind::Xmm64 if !xmm_c => {
                s.return_kind = ReturnKind::Void;
                s.return_value = None;
                s.return_evidence = ReturnEvidenceKind::DefinedScratchConsumedInternally;
                s.scratch_return_reg = Some("xmm0".into());
                stripped.insert(s.callee);
            }
            _ => {}
        }
    }
    if !stripped.is_empty() {
        for call in calls.iter_mut() {
            if let Some(t) = call.target
                && stripped.contains(&t)
            {
                call.result = None;
            }
        }
    }
}

fn find_block_start(graph: &Structure, va: u64) -> Option<u64> {
    graph
        .blocks
        .iter()
        .find(|b| b.start <= va && va <= b.last)
        .map(|b| b.start)
}

fn build_direct_call_record(
    site: u64,
    callee_va: u64,
    resume: Option<u64>,
    reused: bool,
    summary: &CallSummary,
    writes_before: Option<&BTreeMap<u8, u64>>,
    resume_reads: &BTreeMap<u64, u64>,
) -> SummarizedCall {
    let verified = summary.status == SummaryStatus::Verified;
    let memory_barrier = summary.has_memory_write_barrier();
    let status_text = match summary.status {
        SummaryStatus::Verified => {
            if reused {
                "Verified summary (reused)".into()
            } else {
                "Verified summary".into()
            }
        }
        SummaryStatus::Recursive => "Recursive call".into(),
        SummaryStatus::BudgetExhausted => "Budget exhausted".into(),
        SummaryStatus::Unresolved => "Unresolved target".into(),
        SummaryStatus::Partial => summary
            .reason
            .clone()
            .unwrap_or_else(|| "Partial callee summary".into()),
    };

    let mut provenance = Vec::new();
    let mut arguments = Vec::new();

    if verified {
        for inp in &summary.inputs {
            let producer = if inp.reg_class == super::types::RegClass::Gpr {
                writes_before.and_then(|w| w.get(&inp.slot).copied())
            } else {
                None
            };
            if let Some(pva) = producer {
                provenance.push(ProvenanceHop {
                    role: "caller_arg_write".into(),
                    va: pva,
                    register: Some(inp.register.clone()),
                    detail: format!(
                        "Caller writes {} at {pva:#x} before call {site:#x}",
                        inp.register
                    ),
                });
            }
            let label = inp
                .argument_position
                .map_or_else(|| "live-in".into(), |p| format!("#{p}"));
            let origin = producer.map_or_else(|| "entry".into(), |a| format!("{a:#x}"));
            arguments.push(format!(
                "{label} {} from {origin} read at {:#x}",
                inp.register, inp.first_read
            ));
        }
    }

    provenance.push(ProvenanceHop {
        role: "call_site".into(),
        va: site,
        register: None,
        detail: format!(
            "Call {callee_va:#x} ({}{})",
            summary.status.as_str(),
            if reused { ", reused" } else { "" }
        ),
    });

    if verified {
        for inp in &summary.inputs {
            provenance.push(ProvenanceHop {
                role: "callee_arg_read".into(),
                va: inp.first_read,
                register: Some(inp.register.clone()),
                detail: format!(
                    "Callee {callee_va:#x} reads {} at {:#x}",
                    inp.register, inp.first_read
                ),
            });
        }
        for eff in &summary.memory.effects {
            if eff.direction != "read" {
                provenance.push(ProvenanceHop {
                    role: "callee_mem_write".into(),
                    va: eff.site,
                    register: Some(eff.base_register.clone()),
                    detail: format!(
                        "Callee writes [{} + {:#x}] ({} bits) at {:#x}",
                        eff.base_register, eff.offset, eff.width_bits, eff.site
                    ),
                });
            }
        }
        for &nested in &summary.nested_calls {
            provenance.push(ProvenanceHop {
                role: "nested_call".into(),
                va: nested,
                register: None,
                detail: format!("Composed nested summary {nested:#x}"),
            });
        }
        if let Some(ret) = &summary.return_value {
            for &wva in &ret.writers {
                provenance.push(ProvenanceHop {
                    role: "callee_return_write".into(),
                    va: wva,
                    register: Some(ret.register.clone()),
                    detail: format!("Callee writes return {} at {wva:#x}", ret.register),
                });
            }
            for &rva in &ret.return_sites {
                provenance.push(ProvenanceHop {
                    role: "callee_return".into(),
                    va: rva,
                    register: Some(ret.register.clone()),
                    detail: format!("Callee returns at {rva:#x}"),
                });
            }
        }
        if let Some(&use_va) = resume_reads.get(&site) {
            provenance.push(ProvenanceHop {
                role: "caller_resume_use".into(),
                va: use_va,
                register: Some(
                    summary
                        .return_value
                        .as_ref()
                        .map_or_else(|| "eax".into(), |r| r.register.clone()),
                ),
                detail: format!("Caller consumes return value at {use_va:#x}"),
            });
        }
    } else {
        provenance.push(ProvenanceHop {
            role: "barrier".into(),
            va: site,
            register: None,
            detail: format!(
                "{}: {}",
                summary.status.as_str(),
                summary.reason.as_deref().unwrap_or("conservative barrier")
            ),
        });
    }

    let result = summary.return_value.as_ref().map(|r| {
        let writer = r
            .writers
            .first()
            .map_or_else(|| "?".into(), |a| format!("{a:#x}"));
        let ret_va = r
            .return_sites
            .first()
            .map_or_else(|| "?".into(), |a| format!("{a:#x}"));
        format!("{} from {writer} via {ret_va}", r.register)
    });

    SummarizedCall {
        site,
        target: Some(callee_va),
        bounded_targets: Vec::new(),
        resume,
        status: status_text,
        verified,
        summary_status: Some(summary.status),
        summary_reused: reused,
        memory_barrier,
        clobbered_regs: summary.clobbered_regs.clone(),
        preserved_regs: summary.preserved_regs.clone(),
        arguments,
        result,
        provenance,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_indirect_call_record(
    site: u64,
    resume: Option<u64>,
    pe: bool,
    writes_before: Option<&BTreeMap<u8, u64>>,
    bounded_targets: Vec<u64>,
    complete: bool,
    reason: Option<String>,
    target_summaries: &[CallSummary],
) -> SummarizedCall {
    let mut provenance = Vec::new();
    if let Some(writes) = writes_before {
        for (&slot, &wva) in writes {
            if let Some(pos) = abi_argument_position(slot, pe) {
                provenance.push(ProvenanceHop {
                    role: "caller_arg_write".into(),
                    va: wva,
                    register: Some(display::slot(Slot(slot)).into()),
                    detail: format!(
                        "Nearby write to {} (possible #{pos}) before indirect call",
                        display::slot(Slot(slot))
                    ),
                });
            }
        }
    }

    if complete && !bounded_targets.is_empty() && target_summaries.len() == bounded_targets.len() {
        let all_verified = target_summaries
            .iter()
            .all(|s| s.status == SummaryStatus::Verified);
        if all_verified {
            let mut clob_gprs = 0u16;
            let mut clob_xmms = 0u16;
            let mut pres_gprs = !(1u16 << 4);
            let mut pres_xmms = !0u16;
            let mut memory_barrier = false;
            for s in target_summaries {
                clob_gprs |= s.clobbered_mask();
                clob_xmms |= s.clobbered_xmm_mask();
                pres_gprs &= s.preserved_mask();
                pres_xmms &= s.preserved_xmm_mask();
                memory_barrier |= s.has_memory_write_barrier() || s.modref.unknown_mem_ref;
                provenance.push(ProvenanceHop {
                    role: "bounded_indirect_target".into(),
                    va: s.callee,
                    register: None,
                    detail: format!("Verified bounded indirect target {:#x}", s.callee),
                });
            }
            pres_gprs &= !clob_gprs;
            pres_xmms &= !clob_xmms;
            let single = (bounded_targets.len() == 1).then_some(bounded_targets[0]);
            return SummarizedCall {
                site,
                target: single,
                bounded_targets,
                resume,
                status: if single.is_some() {
                    "Verified indirect call (bounded RO slot)".into()
                } else {
                    "Verified indirect call (bounded RO target set)".into()
                },
                verified: true,
                summary_status: Some(SummaryStatus::Verified),
                summary_reused: false,
                memory_barrier,
                clobbered_regs: masks_to_reg_names(clob_gprs, clob_xmms),
                preserved_regs: masks_to_reg_names(pres_gprs, pres_xmms),
                arguments: Vec::new(),
                result: None,
                provenance,
            };
        }
    }

    let detail = reason.unwrap_or_else(|| {
        if complete && !bounded_targets.is_empty() {
            "One or more bounded indirect targets could not be verified".into()
        } else {
            "Indirect call target unresolved; all registers and memory barriered".into()
        }
    });
    provenance.push(ProvenanceHop {
        role: "barrier".into(),
        va: site,
        register: None,
        detail: detail.clone(),
    });
    let status = if complete && !bounded_targets.is_empty() {
        target_summaries
            .iter()
            .find(|s| s.status != SummaryStatus::Verified)
            .map_or(SummaryStatus::Unresolved, |s| s.status)
    } else {
        SummaryStatus::Unresolved
    };
    SummarizedCall {
        site,
        target: None,
        bounded_targets,
        resume,
        status: "Indirect call (Unresolved)".into(),
        verified: false,
        summary_status: Some(status),
        summary_reused: false,
        memory_barrier: true,
        clobbered_regs: masks_to_reg_names(0xffff, 0xffff),
        preserved_regs: Vec::new(),
        arguments: Vec::new(),
        result: None,
        provenance,
    }
}

impl Image<'_> {
    /// Analyze using an atomic [`StagedSummaryCache`] and optional pre-built
    /// caller [`Structure`] / shared [`BoundaryIndex`] / returnability cache.
    ///
    /// Preserves exact isolated parity: `summary_reused` reflects only intra-root
    /// reuse (`seen_in_caller`), never cross-root cache warmth (Hazard D), and
    /// `max_callees` is enforced per root query rather than by total store size.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn analyze_interprocedural_staged(
        &self,
        seed: Option<Va>,
        prebuilt_graph: Option<&Structure>,
        budget: SummaryBudget,
        cache: &mut StagedSummaryCache<'_>,
        boundaries: Option<&BoundaryIndex>,
        ret_cache: &mut Option<&mut SharedRetContext<'_>>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<InterproceduralReport> {
        if cancelled() {
            anyhow::bail!("analysis cancelled");
        }
        let pe = self.header.is_none();
        let owned_graph;
        let graph = match prebuilt_graph.filter(|g| g.local_only) {
            Some(g) => g,
            None => {
                owned_graph = self.function_structure_with_shared_state(
                    seed,
                    crate::structure::ExpansionBudget::local_default(),
                    boundaries,
                    ret_cache,
                    cancelled,
                )?;
                &owned_graph
            }
        };
        let llil_report = llil::lift_graph(graph)?;
        let (pre_writes, resume_reads) = caller_boundary_evidence(graph, pe);
        let (_, import_slots) = crate::semantics::flow::abi_import_maps(self);

        let mut call_edges: Vec<_> = graph
            .edges
            .iter()
            .filter(|e| e.kind == Kind::Call)
            .collect();
        call_edges.sort_by_key(|e| e.from);

        let mut seen_in_caller = BTreeSet::new();
        let mut referenced_callees = BTreeSet::new();
        let mut query_summaries: BTreeMap<u64, CallSummary> = BTreeMap::new();
        let mut query_budget_used = BTreeSet::new();
        let mut ephemeral_summaries = BTreeMap::new();
        let mut calls = Vec::new();

        for edge in call_edges {
            if cancelled() {
                anyhow::bail!("analysis cancelled");
            }
            let site = edge.from;
            let resume = graph
                .outgoing(site)
                .find(|e| e.kind == Kind::Next)
                .and_then(|e| e.to);

            let Some(callee_va) = edge.to else {
                let bounded = find_block_start(graph, site)
                    .map(|bs| {
                        resolve_bounded_indirect_call_with_imports(
                            self,
                            graph,
                            &llil_report,
                            bs,
                            site,
                            &import_slots,
                        )
                    })
                    .unwrap_or_default();
                let mut t_sums = Vec::new();
                if bounded.complete {
                    for &t in &bounded.targets {
                        let mut visiting = vec![graph.root];
                        let mut recursive_nodes = BTreeSet::new();
                        let Some(outcome) = summarize_callee_cached(
                            self,
                            t,
                            pe,
                            budget,
                            cache,
                            boundaries,
                            ret_cache,
                            &mut ephemeral_summaries,
                            &mut query_budget_used,
                            &mut visiting,
                            &mut recursive_nodes,
                            1,
                            cancelled,
                        ) else {
                            anyhow::bail!("analysis cancelled");
                        };
                        let s = outcome.summary;
                        referenced_callees.insert(t);
                        referenced_callees.extend(s.dependencies.iter().copied());
                        query_summaries.insert(t, s.clone());
                        t_sums.push(s);
                    }
                }
                calls.push(build_indirect_call_record(
                    site,
                    resume,
                    pe,
                    pre_writes.get(&site),
                    bounded.targets,
                    bounded.complete,
                    bounded.reason,
                    &t_sums,
                ));
                continue;
            };

            let reused = !seen_in_caller.insert(callee_va);
            let mut visiting = vec![graph.root];
            let mut recursive_nodes = BTreeSet::new();
            let Some(outcome) = summarize_callee_cached(
                self,
                callee_va,
                pe,
                budget,
                cache,
                boundaries,
                ret_cache,
                &mut ephemeral_summaries,
                &mut query_budget_used,
                &mut visiting,
                &mut recursive_nodes,
                1,
                cancelled,
            ) else {
                anyhow::bail!("analysis cancelled");
            };
            let summary = outcome.summary;
            referenced_callees.insert(callee_va);
            referenced_callees.extend(summary.dependencies.iter().copied());
            query_summaries.insert(callee_va, summary.clone());

            calls.push(build_direct_call_record(
                site,
                callee_va,
                resume,
                reused,
                &summary,
                pre_writes.get(&site),
                &resume_reads,
            ));
        }

        let mut summaries: Vec<CallSummary> = referenced_callees
            .into_iter()
            .filter_map(|va| {
                query_summaries
                    .get(&va)
                    .cloned()
                    .or_else(|| {
                        cache
                            .peek(va, budget.max_blocks, budget.max_lines)
                            .map(|c| c.summary)
                    })
                    .or_else(|| ephemeral_summaries.get(&va).cloned())
            })
            .collect();
        refine_report_summaries(graph, &llil_report, &mut calls, &mut summaries);

        Ok(InterproceduralReport {
            root: graph.root,
            abi: abi_name(pe).into(),
            analysis_version: ANALYSIS_VERSION,
            llil: llil_report,
            summaries,
            calls,
        })
    }

    /// Analyze the selected root function with layered LLIL and bottom-up
    /// reusable interprocedural call summaries.
    pub fn analyze_interprocedural(
        &self,
        seed: Option<Va>,
        budget: SummaryBudget,
    ) -> Result<InterproceduralReport> {
        let pe = self.header.is_none();
        let mut store = SummaryStore::new("ephemeral", pe);
        self.analyze_interprocedural_with_store(seed, budget, &mut store)
    }

    /// Analyze with a caller-owned `SummaryStore` so summaries can be reused
    /// across roots and selectively invalidated when dependencies change.
    pub fn analyze_interprocedural_with_store(
        &self,
        seed: Option<Va>,
        budget: SummaryBudget,
        store: &mut SummaryStore,
    ) -> Result<InterproceduralReport> {
        let pe = self.header.is_none();
        let graph = self.function_structure(seed)?;
        let llil_report = llil::lift_graph(&graph)?;
        let (pre_writes, resume_reads) = caller_boundary_evidence(&graph, pe);
        let (_, import_slots) = crate::semantics::flow::abi_import_maps(self);

        let mut call_edges: Vec<_> = graph
            .edges
            .iter()
            .filter(|e| e.kind == Kind::Call)
            .collect();
        call_edges.sort_by_key(|e| e.from);

        let mut seen_in_caller = BTreeSet::new();
        let mut referenced_callees = BTreeSet::new();
        let mut ephemeral_summaries = BTreeMap::new();
        let mut calls = Vec::new();

        for edge in call_edges {
            let site = edge.from;
            let resume = graph
                .outgoing(site)
                .find(|e| e.kind == Kind::Next)
                .and_then(|e| e.to);

            let Some(callee_va) = edge.to else {
                let bounded = find_block_start(&graph, site)
                    .map(|bs| {
                        resolve_bounded_indirect_call_with_imports(
                            self,
                            &graph,
                            &llil_report,
                            bs,
                            site,
                            &import_slots,
                        )
                    })
                    .unwrap_or_default();
                let mut t_sums = Vec::new();
                if bounded.complete {
                    for &t in &bounded.targets {
                        let mut visiting = vec![graph.root];
                        let mut recursive_nodes = BTreeSet::new();
                        let s = summarize_callee(
                            self,
                            t,
                            pe,
                            budget,
                            store,
                            &mut ephemeral_summaries,
                            &mut visiting,
                            &mut recursive_nodes,
                            1,
                        );
                        referenced_callees.insert(t);
                        referenced_callees.extend(s.dependencies.iter().copied());
                        t_sums.push(s);
                    }
                }
                calls.push(build_indirect_call_record(
                    site,
                    resume,
                    pe,
                    pre_writes.get(&site),
                    bounded.targets,
                    bounded.complete,
                    bounded.reason,
                    &t_sums,
                ));
                continue;
            };

            let already_cached =
                store.get(callee_va).is_some() || seen_in_caller.contains(&callee_va);
            let mut visiting = vec![graph.root];
            let mut recursive_nodes = BTreeSet::new();
            let summary = summarize_callee(
                self,
                callee_va,
                pe,
                budget,
                store,
                &mut ephemeral_summaries,
                &mut visiting,
                &mut recursive_nodes,
                1,
            );
            let reused = already_cached || !seen_in_caller.insert(callee_va);
            referenced_callees.insert(callee_va);
            referenced_callees.extend(summary.dependencies.iter().copied());

            calls.push(build_direct_call_record(
                site,
                callee_va,
                resume,
                reused,
                &summary,
                pre_writes.get(&site),
                &resume_reads,
            ));
        }

        let mut summaries: Vec<CallSummary> = referenced_callees
            .into_iter()
            .filter_map(|va| {
                store
                    .get(va)
                    .or_else(|| ephemeral_summaries.get(&va))
                    .cloned()
            })
            .collect();
        refine_report_summaries(&graph, &llil_report, &mut calls, &mut summaries);

        Ok(InterproceduralReport {
            root: graph.root,
            abi: abi_name(pe).into(),
            analysis_version: ANALYSIS_VERSION,
            llil: llil_report,
            summaries,
            calls,
        })
    }
}
