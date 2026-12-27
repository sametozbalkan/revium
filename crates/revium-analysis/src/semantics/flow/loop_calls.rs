//! Bounded iterative fixed-point clobber and escape analysis for calls
//! inside natural loops (R4.18.7).
//!
//! Propagates caller-saved GPR/XMM clobbers, stack escapes, and memory write
//! effects across BOTH forward CFG edges and loop back-edges. Fails closed if
//! the fixed-point does not converge within `max_iters`.
use super::{Exit, Map, Node, Op, Set, cycle};
use anyhow::{Result, ensure};

/// Per-block summary of call clobbers and alias/escape side effects.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BlockEffect {
    /// Bitmask of GPR slots (`0..16`) clobbered by calls in this block
    /// (excluding a call's freshly defined return slot `rax`).
    pub gpr_clobbers: u16,
    /// Bitmask of XMM slots (`0..16`) clobbered by calls in this block
    /// (excluding a call's freshly defined return slot `xmm0`).
    pub xmm_clobbers: u16,
    /// True if any non-verified call with an escaped stack frame or escaping
    /// store executes in this block.
    pub stack_escape: bool,
    /// True if any call with possible memory side effects or unknown store
    /// executes in this block.
    pub mem_write: bool,
    /// True if this block contains at least one call instruction.
    pub has_call: bool,
    /// True if this block contains at least one non-verified call whose memory
    /// side effects are unknown (`provenance != VerifiedSummary`).
    pub has_unverified_call: bool,
    /// True if this block performs a memory write with unknown/unbounded footprint
    /// (unverified call, `unknown_mem_mod` barrier, or unresolved indirect call).
    pub has_unknown_mem_write: bool,
}

/// Aggregated clobber/escape facts for a single natural loop (keyed by header).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LoopCallSummary {
    pub gpr_clobbers: u16,
    pub xmm_clobbers: u16,
    pub stack_escaped: bool,
    pub mem_clobbered: bool,
    pub has_call: bool,
    pub has_unverified_call: bool,
    pub has_unknown_mem_write: bool,
}

/// True if `op` performs a non-stack memory/field load, store, RMW, compare,
/// test, or RIP-relative read through a pointer or writable global address
/// that may alias memory mutated by an unverified ABI call.
pub(crate) fn is_pointer_memory_op<T: Copy>(op: Op<T>) -> bool {
    matches!(
        op,
        Op::Field32 { .. }
            | Op::Field64 { .. }
            | Op::WriteField32 { .. }
            | Op::WriteField64 { .. }
            | Op::NarrowField { .. }
            | Op::SignedField { .. }
            | Op::SignedField32To64 { .. }
            | Op::FieldLoadSignedOff { .. }
            | Op::FieldLoadExt64 { .. }
            | Op::FieldWriteNarrow { .. }
            | Op::FieldWriteImm { .. }
            | Op::FieldRmw { .. }
            | Op::FieldEqualImm32 { .. }
            | Op::FieldEqualImm64 { .. }
            | Op::FieldEqualImmNarrow { .. }
            | Op::FieldUnsignedLtImm32 { .. }
            | Op::FieldEqualReg { .. }
            | Op::FieldBinOpReg { .. }
            | Op::IndexedLoad { .. }
            | Op::IndexedStore { .. }
            | Op::IndexedEqualImm { .. }
            | Op::IndexedEqualReg { .. }
            | Op::TestFieldImm { .. }
            | Op::TestFieldReg { .. }
            | Op::FloatFieldLoad { .. }
            | Op::FloatBinField { .. }
            | Op::FloatFieldStore { .. }
            | Op::ZeroFillField16 { .. }
            | Op::ReadRip64 { .. }
            | Op::ReadRip32 { .. }
            | Op::WriteRip32 { .. }
            | Op::WriteRip64 { .. }
            | Op::WriteFieldSignedOff { .. }
            | Op::FieldEqualImmSignedOff { .. }
            | Op::ReadLe32 { .. }
    )
}

/// Converged dataflow facts across a whole CFG, including loop back-edges.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LoopCallFixpoint {
    pub clobbered_gpr_in: Map<u64, u16>,
    pub clobbered_gpr_out: Map<u64, u16>,
    pub clobbered_xmm_in: Map<u64, u16>,
    pub clobbered_xmm_out: Map<u64, u16>,
    pub stack_escaped_in: Set<u64>,
    pub stack_escaped_out: Set<u64>,
    pub mem_clobbered_in: Set<u64>,
    pub mem_clobbered_out: Set<u64>,
    pub by_header: Map<u64, LoopCallSummary>,
    pub iterations: usize,
}

impl LoopCallFixpoint {
    /// Union of GPR clobbers reaching `header` along all back-edges from its latches.
    pub(crate) fn backedge_gpr_clobbers(&self, cycle: &cycle::Cycle) -> u16 {
        cycle.latches.iter().fold(0u16, |acc, latch| {
            acc | self.clobbered_gpr_out.get(latch).copied().unwrap_or(0)
        })
    }

    /// Union of XMM clobbers reaching `header` along all back-edges from its latches.
    pub(crate) fn backedge_xmm_clobbers(&self, cycle: &cycle::Cycle) -> u16 {
        cycle.latches.iter().fold(0u16, |acc, latch| {
            acc | self.clobbered_xmm_out.get(latch).copied().unwrap_or(0)
        })
    }

    /// True if any latch of `cycle` can reach `header` after a stack escape.
    pub(crate) fn backedge_stack_escaped(&self, cycle: &cycle::Cycle) -> bool {
        cycle
            .latches
            .iter()
            .any(|latch| self.stack_escaped_out.contains(latch))
    }

    /// True if any latch of `cycle` can reach `header` after a possible memory write.
    #[allow(dead_code)]
    pub(crate) fn backedge_mem_clobbered(&self, cycle: &cycle::Cycle) -> bool {
        cycle
            .latches
            .iter()
            .any(|latch| self.mem_clobbered_out.contains(latch))
    }
}

/// Run a bounded monotone fixed-point propagating call clobbers, stack escapes,
/// and memory writes across ALL CFG edges (`edges` MUST include loop back-edges).
///
/// Fails closed if `max_iters == 0` or if convergence is not reached within
/// `max_iters` iterations.
pub(crate) fn analyze(
    blocks: &Set<u64>,
    edges: &Map<u64, Vec<u64>>,
    cycles: &[cycle::Cycle],
    effects: &Map<u64, BlockEffect>,
    max_iters: usize,
) -> Result<LoopCallFixpoint> {
    ensure!(max_iters > 0, "loop-call fixpoint budget exhausted");

    let mut preds: Map<u64, Vec<u64>> = blocks.iter().map(|&b| (b, Vec::new())).collect();
    for (&src, outs) in edges {
        if !blocks.contains(&src) {
            continue;
        }
        for &dst in outs {
            if let Some(p) = preds.get_mut(&dst)
                && !p.contains(&src)
            {
                p.push(src);
            }
        }
    }

    let mut clobbered_gpr_in: Map<u64, u16> = blocks.iter().map(|&b| (b, 0)).collect();
    let mut clobbered_gpr_out: Map<u64, u16> = blocks.iter().map(|&b| (b, 0)).collect();
    let mut clobbered_xmm_in: Map<u64, u16> = blocks.iter().map(|&b| (b, 0)).collect();
    let mut clobbered_xmm_out: Map<u64, u16> = blocks.iter().map(|&b| (b, 0)).collect();
    let mut stack_escaped_in = Set::new();
    let mut stack_escaped_out = Set::new();
    let mut mem_clobbered_in = Set::new();
    let mut mem_clobbered_out = Set::new();

    let mut converged = false;
    let mut iterations = 0usize;

    for iter in 1..=max_iters {
        iterations = iter;
        let mut changed = false;

        for &b in blocks {
            let mut gpr_in = 0u16;
            let mut xmm_in = 0u16;
            let mut esc_in = false;
            let mut mem_in = false;

            if let Some(ps) = preds.get(&b) {
                for &p in ps {
                    gpr_in |= clobbered_gpr_out.get(&p).copied().unwrap_or(0);
                    xmm_in |= clobbered_xmm_out.get(&p).copied().unwrap_or(0);
                    esc_in |= stack_escaped_out.contains(&p);
                    mem_in |= mem_clobbered_out.contains(&p);
                }
            }

            let eff = effects.get(&b).copied().unwrap_or_default();
            let gpr_out = gpr_in | eff.gpr_clobbers;
            let xmm_out = xmm_in | eff.xmm_clobbers;
            let esc_out = esc_in || eff.stack_escape;
            let mem_out = mem_in || eff.mem_write;

            if clobbered_gpr_in[&b] != gpr_in {
                clobbered_gpr_in.insert(b, gpr_in);
                changed = true;
            }
            if clobbered_gpr_out[&b] != gpr_out {
                clobbered_gpr_out.insert(b, gpr_out);
                changed = true;
            }
            if clobbered_xmm_in[&b] != xmm_in {
                clobbered_xmm_in.insert(b, xmm_in);
                changed = true;
            }
            if clobbered_xmm_out[&b] != xmm_out {
                clobbered_xmm_out.insert(b, xmm_out);
                changed = true;
            }
            if esc_in && stack_escaped_in.insert(b) {
                changed = true;
            }
            if esc_out && stack_escaped_out.insert(b) {
                changed = true;
            }
            if mem_in && mem_clobbered_in.insert(b) {
                changed = true;
            }
            if mem_out && mem_clobbered_out.insert(b) {
                changed = true;
            }
        }

        if !changed {
            converged = true;
            break;
        }
    }

    ensure!(
        converged,
        "loop-call fixpoint did not converge within {max_iters} iterations"
    );

    let by_header = loop_clobbers(cycles, effects);
    Ok(LoopCallFixpoint {
        clobbered_gpr_in,
        clobbered_gpr_out,
        clobbered_xmm_in,
        clobbered_xmm_out,
        stack_escaped_in,
        stack_escaped_out,
        mem_clobbered_in,
        mem_clobbered_out,
        by_header,
        iterations,
    })
}

/// Compute per-loop-header union of all GPR/XMM clobbers, stack escapes, and
/// memory writes across the entire loop body (including nested loops, since
/// `cycle::Cycle::members` includes nested loop members).
pub(crate) fn loop_clobbers(
    cycles: &[cycle::Cycle],
    effects: &Map<u64, BlockEffect>,
) -> Map<u64, LoopCallSummary> {
    let mut out = Map::new();
    for c in cycles {
        let mut summary = LoopCallSummary::default();
        for &m in &c.members {
            if let Some(eff) = effects.get(&m) {
                summary.gpr_clobbers |= eff.gpr_clobbers;
                summary.xmm_clobbers |= eff.xmm_clobbers;
                summary.stack_escaped |= eff.stack_escape;
                summary.mem_clobbered |= eff.mem_write;
                summary.has_call |= eff.has_call;
                summary.has_unverified_call |= eff.has_unverified_call;
                summary.has_unknown_mem_write |= eff.has_unknown_mem_write;
            }
        }
        out.insert(c.header, summary);
    }
    out
}

/// Run fixed-point clobber analysis directly over a validated/constructed
/// SSA [`Node`] slice (used by `Program::validate()`).
pub(crate) fn analyze_program(
    nodes: &[Node],
    cycles: &[cycle::Cycle],
    max_iters: usize,
) -> Result<LoopCallFixpoint> {
    let mut blocks = Set::new();
    let mut edges = Map::new();
    let mut effects = Map::new();

    // Detect any stack-pointer escape represented inside the SSA `Program`
    // itself (any operand reading `Slot(4)` / `rsp` or `Op::PushArg` escaping a
    // stack slot). When no stack address escapes, private caller-local stack
    // spills (e.g. `mov [rsp+8], rbx` saved across a loop calling an unverified
    // ABI function and restored at epilogue) remain valid.
    let has_establish = nodes.iter().any(|n| {
        n.frame
            .iter()
            .any(|&(_, fop, _)| matches!(fop, super::super::FrameOp::Establish))
    });
    let bp_def_ids: Set<usize> = nodes
        .iter()
        .flat_map(|n| n.body.iter())
        .filter(|a| a.output.slot == super::Slot(5))
        .map(|a| a.output.id)
        .collect();
    let program_stack_escaped = nodes.iter().any(|n| {
        n.body.iter().any(|ins| {
            let mut escapes = false;
            ins.expr.map(|u| {
                if matches!(u, super::Use::Input(super::Slot(4))) {
                    escapes = true;
                }
                if has_establish
                    && (matches!(u, super::Use::Input(super::Slot(5)))
                        || matches!(u, super::Use::Def(id) if bp_def_ids.contains(&id)))
                {
                    escapes = true;
                }
            });
            if matches!(ins.expr, Op::StackAddr { .. }) {
                escapes = true;
            }
            escapes || ins.output.slot == super::Slot(4)
        })
    });

    for n in nodes {
        blocks.insert(n.start);
        edges.insert(n.start, n.exit.successors());
        let mut eff = BlockEffect::default();
        for ins in &n.body {
            match ins.expr {
                Op::CallResult { clobbered_mask, .. } => {
                    eff.has_call = true;
                    eff.gpr_clobbers |= clobbered_mask & !(1u16 << 0);
                }
                Op::AbiCall {
                    clobbered_mask,
                    xmm_clobbered_mask,
                    fp_return,
                    provenance,
                    is_void,
                    writes_memory,
                    unknown_mem_effects,
                    ..
                } => {
                    eff.has_call = true;
                    if is_void {
                        eff.gpr_clobbers |= clobbered_mask;
                        eff.xmm_clobbers |= xmm_clobbered_mask;
                    } else if fp_return.is_none() {
                        eff.gpr_clobbers |= clobbered_mask & !(1u16 << 0);
                        eff.xmm_clobbers |= xmm_clobbered_mask;
                    } else {
                        eff.gpr_clobbers |= clobbered_mask;
                        eff.xmm_clobbers |= xmm_clobbered_mask & !(1u16 << 0);
                    }
                    if provenance != super::super::CallProvenance::VerifiedSummary
                        || unknown_mem_effects
                    {
                        eff.mem_write = true;
                        eff.has_unverified_call = true;
                        eff.has_unknown_mem_write = true;
                        if program_stack_escaped {
                            eff.stack_escape = true;
                        }
                    } else if writes_memory {
                        eff.mem_write = true;
                        if program_stack_escaped {
                            eff.stack_escape = true;
                        }
                    }
                }
                Op::Mul64(..) | Op::Div64(..) | Op::Quotient32(..) => {
                    eff.gpr_clobbers |= 1u16 << 2;
                }
                op if op.is_memory_write() => {
                    eff.mem_write = true;
                    if program_stack_escaped && super::super::stack::stack_access_of(op).is_none() {
                        eff.stack_escape = true;
                    }
                }
                _ => {}
            }
        }
        if let Exit::Switch { clobbered_mask, .. } = &n.exit {
            eff.gpr_clobbers |= *clobbered_mask;
        }
        effects.insert(n.start, eff);
    }

    analyze(&blocks, &edges, cycles, &effects, max_iters)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loop_backedge_and_bypass_exit_propagate_clobbers() {
        // entry(0) -> header(1) -> exit(2), entry(0) -> exit(2), header(1) -> header(1)
        let blocks = Set::from([0, 1, 2]);
        let edges = Map::from([(0, vec![1, 2]), (1, vec![1, 2]), (2, vec![])]);
        let cycles = vec![cycle::Cycle {
            header: 1,
            latches: Set::from([1]),
            members: Set::from([1]),
        }];
        let effects = Map::from([(
            1,
            BlockEffect {
                gpr_clobbers: 1 << 1, // rcx
                xmm_clobbers: 1 << 5, // xmm5
                stack_escape: true,
                mem_write: true,
                has_call: true,
                has_unverified_call: true,
                has_unknown_mem_write: true,
            },
        )]);

        let fp = analyze(&blocks, &edges, &cycles, &effects, 16).unwrap();
        assert_eq!(fp.clobbered_gpr_in[&0], 0);
        assert_eq!(fp.clobbered_gpr_in[&1], 1 << 1);
        assert_eq!(fp.clobbered_gpr_in[&2], 1 << 1);
        assert_eq!(fp.clobbered_xmm_in[&1], 1 << 5);
        assert_eq!(fp.clobbered_xmm_in[&2], 1 << 5);
        assert!(fp.stack_escaped_in.contains(&1));
        assert!(fp.stack_escaped_in.contains(&2));
        assert!(fp.mem_clobbered_in.contains(&1));
        assert!(fp.mem_clobbered_in.contains(&2));
        assert_eq!(fp.by_header[&1].gpr_clobbers, 1 << 1);
        assert_eq!(fp.by_header[&1].xmm_clobbers, 1 << 5);
        assert!(fp.by_header[&1].has_unverified_call);
    }

    #[test]
    fn nested_loop_clobbers_propagate_to_outer_header() {
        let blocks = Set::from([0, 1, 2, 3, 4]);
        let edges = Map::from([
            (0, vec![1]),
            (1, vec![2, 4]),
            (2, vec![2, 3]),
            (3, vec![1]),
            (4, vec![]),
        ]);
        let cycles = vec![
            cycle::Cycle {
                header: 1,
                latches: Set::from([3]),
                members: Set::from([1, 2, 3]),
            },
            cycle::Cycle {
                header: 2,
                latches: Set::from([2]),
                members: Set::from([2]),
            },
        ];
        let effects = Map::from([(
            2,
            BlockEffect {
                gpr_clobbers: 1 << 8, // r8
                xmm_clobbers: 0,
                stack_escape: false,
                mem_write: true,
                has_call: true,
                has_unverified_call: false,
                has_unknown_mem_write: false,
            },
        )]);

        let fp = analyze(&blocks, &edges, &cycles, &effects, 16).unwrap();
        assert_eq!(fp.backedge_gpr_clobbers(&cycles[0]), 1 << 8);
        assert_eq!(fp.backedge_gpr_clobbers(&cycles[1]), 1 << 8);
        assert_eq!(fp.clobbered_gpr_in[&4], 1 << 8);
        assert_eq!(fp.by_header[&1].gpr_clobbers, 1 << 8);
    }

    #[test]
    fn exhausted_budget_fails_closed() {
        let blocks = Set::from([0, 1, 2]);
        let edges = Map::from([(0, vec![1]), (1, vec![2]), (2, vec![])]);
        let effects = Map::from([(
            0,
            BlockEffect {
                gpr_clobbers: 1 << 1,
                ..Default::default()
            },
        )]);
        assert!(analyze(&blocks, &edges, &[], &effects, 1).is_err());
    }
}
