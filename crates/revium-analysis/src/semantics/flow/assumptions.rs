//! Epistemic separation for calls, ABI assumptions, and return contracts (R4.18.14 B).
//!
//! Deterministically derives `ReturnEvidence` and `CallEvidence` directly from a
//! validated `Program` so machine observations, ABI assumptions, inferred FP
//! contracts, and unknown forwarded tail-call arguments can never be confused
//! with verified source signatures or forged by stale metadata.
use super::super::ir::CallProvenance;
use super::super::{Op, Slot, display, stack};
use super::{Assign, Binding, Exit, Program, Type, Use, fp_abi};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReturnContractKind {
    ObservedVoidNoExitWrite,
    ObservedExitRegUnverified,
    ObservedFpExitUnverified,
    TailCallForwardedUnknown,
    VerifiedSummary,
    ImportedSignature,
    MixedOrUnknown,
}

impl ReturnContractKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ObservedVoidNoExitWrite => "observed_void_no_exit_write",
            Self::ObservedExitRegUnverified => "observed_exit_reg_unverified",
            Self::ObservedFpExitUnverified => "observed_fp_exit_unverified",
            Self::TailCallForwardedUnknown => "tail_call_forwarded_unknown",
            Self::VerifiedSummary => "verified_summary",
            Self::ImportedSignature => "imported_signature",
            Self::MixedOrUnknown => "mixed_or_unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReturnEvidence {
    pub kind: ReturnContractKind,
    pub exit_register: Option<String>,
    pub exit_def_consumed_internally: bool,
    pub c99_placeholder_used: bool,
    pub exit_sites: Vec<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallEvidence {
    pub site: u64,
    pub target: u64,
    pub provenance: String,
    pub tail: bool,
    pub noreturn: bool,
    pub import_name: Option<String>,
    pub observed_int_args: Vec<String>,
    pub observed_fp_args: Vec<String>,
    pub ambiguous_positional_slots: Vec<u8>,
    pub forwarded_args_unknown: bool,
    pub assumed_clobbers: Vec<String>,
    pub unknown_memory_effects: bool,
    pub observed_return_consumers: Vec<String>,
    pub fp_return_source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CValidSyntheticDecl {
    pub c_name: String,
    pub original_name: Option<String>,
    pub va: Option<u64>,
    pub kind: String,
    pub provenance: String,
    pub assumed_signature: String,
    pub reason: String,
}

pub(in crate::semantics::flow) fn provenance_str(p: CallProvenance) -> &'static str {
    match p {
        CallProvenance::VerifiedSummary => "verified_summary",
        CallProvenance::ExternalAbiImport => "external_abi_import",
        CallProvenance::UnverifiedInternalAbi => "unverified_internal_abi",
    }
}

fn clobber_reg_names(gpr_mask: u16, xmm_mask: u16) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..16u8 {
        if (gpr_mask & (1u16 << i)) != 0 {
            out.push(display::slot(Slot(i)).to_owned());
        }
    }
    for x in 0..16u8 {
        if (xmm_mask & (1u16 << x)) != 0 {
            out.push(format!("xmm{x}"));
        }
    }
    out
}

fn is_ignored_dataflow_dep(expr: Op<Use>, dep_id: usize) -> bool {
    match expr {
        Op::Reload { source, .. } | Op::FloatReloadStack { source, .. } => {
            source == Use::Def(dep_id)
        }
        Op::StackLoadBarrier { barrier, .. } => barrier == Use::Def(dep_id),
        _ => false,
    }
}

fn collect_internal_def_uses(program: &Program) -> Map<usize, Vec<u64>> {
    let mut uses: Map<usize, Vec<u64>> = Map::new();
    for n in &program.nodes {
        for p in &n.phis {
            for v in p.incoming.values() {
                if let Use::Def(id) = *v {
                    uses.entry(id).or_default().push(n.start);
                }
            }
        }
        for a in &n.body {
            a.expr.map(|v| {
                if let Use::Def(id) = v
                    && !is_ignored_dataflow_dep(a.expr, id)
                {
                    uses.entry(id).or_default().push(a.source.va);
                }
            });
        }
        match n.exit {
            Exit::If { condition: v, .. } | Exit::Switch { selector: v, .. } => {
                if let Use::Def(id) = v {
                    uses.entry(id).or_default().push(n.end.va);
                }
            }
            Exit::Return(_) | Exit::Next(_) | Exit::NoReturn | Exit::Trap => {}
        }
    }
    for list in uses.values_mut() {
        list.sort_unstable();
        list.dedup();
    }
    uses
}

fn collect_non_tail_return_def_uses(
    program: &Program,
    def_exprs: &Map<usize, Op<Use>>,
) -> Set<usize> {
    let mut out = Set::new();
    for n in &program.nodes {
        if let Exit::Return(Some(Use::Def(id))) = n.exit {
            let is_tail = def_exprs
                .get(&id)
                .is_some_and(|op| matches!(op, Op::AbiCall { tail: true, .. }));
            if !is_tail {
                out.insert(id);
            }
        }
    }
    out
}

fn win64_arg_slots() -> [u8; 4] {
    [1, 2, 8, 9]
}

fn compute_ambiguous_win64_slots(program: &Program, pe: bool) -> Map<u64, Vec<u8>> {
    let mut out = Map::new();
    if !pe {
        return out;
    }
    let mut preds: Map<u64, Vec<u64>> = program
        .nodes
        .iter()
        .map(|n| (n.start, Vec::new()))
        .collect();
    for n in &program.nodes {
        for s in n.exit.successors() {
            if let Some(list) = preds.get_mut(&s) {
                list.push(n.start);
            }
        }
    }
    let mut gpr_def_out: Map<u64, u16> = Map::new();
    let mut gpr_live_in_read_out: Map<u64, u16> = Map::new();
    let mut xmm_fp_def_out: Map<u64, u16> = Map::new();
    let mut gpr_clob_out: Map<u64, u16> = Map::new();
    let mut xmm_clob_out: Map<u64, u16> = Map::new();
    let arg_slots = win64_arg_slots();

    // Bounded fixed-point iteration across CFG edges (including loop back-edges).
    const MAX_ITERS: usize = 16;
    for _ in 0..MAX_ITERS {
        let mut changed = false;
        for n in &program.nodes {
            let mut gpr_def = 0u16;
            let mut gpr_live_in_read = 0u16;
            let mut xmm_fp_def = 0u16;
            let mut clobbered = 0u16;
            let mut xmm_clobbered = 0u16;
            if let Some(ps) = preds.get(&n.start) {
                for p in ps {
                    gpr_def |= gpr_def_out.get(p).copied().unwrap_or(0);
                    gpr_live_in_read |= gpr_live_in_read_out.get(p).copied().unwrap_or(0);
                    xmm_fp_def |= xmm_fp_def_out.get(p).copied().unwrap_or(0);
                    clobbered |= gpr_clob_out.get(p).copied().unwrap_or(0);
                    xmm_clobbered |= xmm_clob_out.get(p).copied().unwrap_or(0);
                }
            }
            for phi in &n.phis {
                if phi.output.slot.0 < 16 {
                    gpr_def |= 1u16 << phi.output.slot.0;
                    clobbered &= !(1u16 << phi.output.slot.0);
                } else if stack::is_xmm(phi.output.slot)
                    && matches!(phi.output.ty, Type::Float32 | Type::Float64)
                {
                    let x = phi.output.slot.0 - stack::XMM_BASE;
                    xmm_fp_def |= 1u16 << x;
                    xmm_clobbered &= !(1u16 << x);
                }
            }
            for a in &n.body {
                if let Op::AbiCall {
                    provenance,
                    import_name,
                    clobbered_mask,
                    xmm_clobbered_mask,
                    fp_return,
                    is_void,
                    ..
                } = a.expr
                {
                    let known_fp_sig = import_name
                        .as_ref()
                        .and_then(|s| fp_abi::known_math_fp_arg_types(s.as_str()))
                        .is_some();
                    if provenance != CallProvenance::VerifiedSummary && !known_fp_sig {
                        let mut ambig = Vec::new();
                        for (pos, &gslot) in arg_slots.iter().enumerate() {
                            let bit = 1u16 << gslot;
                            let g_live = (clobbered & bit) == 0
                                && ((gpr_def & bit) != 0 || (gpr_live_in_read & bit) != 0);
                            let x_live = (xmm_clobbered & (1u16 << pos)) == 0
                                && (xmm_fp_def & (1u16 << pos)) != 0;
                            if g_live && x_live {
                                ambig.push(pos as u8);
                            }
                        }
                        if !ambig.is_empty() {
                            let entry = out.entry(a.source.va).or_default();
                            for p in ambig {
                                if !entry.contains(&p) {
                                    entry.push(p);
                                }
                            }
                            entry.sort_unstable();
                        }
                    }
                    clobbered |= clobbered_mask;
                    gpr_def &= !clobbered_mask;
                    gpr_live_in_read &= !clobbered_mask;
                    xmm_clobbered |= xmm_clobbered_mask;
                    xmm_fp_def &= !xmm_clobbered_mask;
                    if !is_void {
                        if fp_return.is_some() {
                            xmm_clobbered &= !(1u16 << 0);
                            xmm_fp_def |= 1u16 << 0;
                        } else {
                            clobbered &= !(1u16 << 0);
                            gpr_def |= 1u16 << 0;
                        }
                    }
                    continue;
                }
                if let Op::CallResult { clobbered_mask, .. } = a.expr {
                    clobbered |= clobbered_mask;
                    gpr_def &= !clobbered_mask;
                    gpr_live_in_read &= !clobbered_mask;
                    clobbered &= !(1u16 << 0);
                    gpr_def |= 1u16 << 0;
                    continue;
                }
                let is_self_zero = matches!(
                    a.expr,
                    Op::Xor32(x, y) | Op::Sub32(x, y) | Op::Xor64(x, y) | Op::Sub64(x, y) if x == y
                );
                if !is_self_zero {
                    a.expr.map(|u| {
                        if let Use::Input(s) = u
                            && s.0 < 16
                            && (clobbered & (1u16 << s.0)) == 0
                        {
                            gpr_live_in_read |= 1u16 << s.0;
                        }
                    });
                }
                if a.output.slot.0 < 16 {
                    clobbered &= !(1u16 << a.output.slot.0);
                    gpr_def |= 1u16 << a.output.slot.0;
                } else if stack::is_xmm(a.output.slot) {
                    let x = a.output.slot.0 - stack::XMM_BASE;
                    xmm_clobbered &= !(1u16 << x);
                    if matches!(a.output.ty, Type::Float32 | Type::Float64) {
                        xmm_fp_def |= 1u16 << x;
                    } else {
                        xmm_fp_def &= !(1u16 << x);
                    }
                }
            }
            if gpr_def_out.insert(n.start, gpr_def) != Some(gpr_def)
                || gpr_live_in_read_out.insert(n.start, gpr_live_in_read) != Some(gpr_live_in_read)
                || xmm_fp_def_out.insert(n.start, xmm_fp_def) != Some(xmm_fp_def)
                || gpr_clob_out.insert(n.start, clobbered) != Some(clobbered)
                || xmm_clob_out.insert(n.start, xmm_clobbered) != Some(xmm_clobbered)
            {
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    out
}

fn fp_return_source_for_call(
    call: &Assign,
    internal_uses: &Map<usize, Vec<u64>>,
    call_by_site: &Map<u64, &Assign>,
) -> &'static str {
    let Op::AbiCall {
        provenance,
        import_name,
        fp_return,
        ..
    } = call.expr
    else {
        return "none";
    };
    if fp_return.is_none() {
        return "none";
    }
    if provenance == CallProvenance::VerifiedSummary {
        return "verified_summary";
    }
    if provenance == CallProvenance::ExternalAbiImport
        && import_name
            .as_ref()
            .is_some_and(|s| fp_abi::known_math_fp_return(s.as_str()).is_some())
    {
        return "imported_signature";
    }
    // Check if the direct consumer of this call's `xmm0` output is a known FP-arg import call
    // (e.g. `exp@plt` consuming `luaL_checknumber`'s `xmm0` in `math_exp`).
    if let Some(sites) = internal_uses.get(&call.output.id) {
        for &site in sites {
            if let Some(consumer) = call_by_site.get(&site)
                && let Op::AbiCall {
                    import_name: Some(name),
                    args,
                    arg_count,
                    fp_args,
                    ..
                } = consumer.expr
                && fp_abi::known_math_fp_arg_types(name.as_str()).is_some()
                && (0..usize::from(arg_count).min(6)).any(|i| {
                    (fp_args & (1u8 << i)) != 0 && args[i] == Some(Use::Def(call.output.id))
                })
            {
                return "inferred_from_resume_call";
            }
        }
    }
    "inferred_from_resume_use"
}

impl Program {
    /// Derive strict per-call evidence and ABI assumptions from this `Program`.
    pub fn call_evidence(&self, pe: bool) -> Vec<CallEvidence> {
        let mut bindings: Map<usize, Binding> = Map::new();
        let mut def_exprs: Map<usize, Op<Use>> = Map::new();
        let mut call_by_site: Map<u64, &Assign> = Map::new();
        for n in &self.nodes {
            for p in &n.phis {
                bindings.insert(p.output.id, p.output);
            }
            for a in &n.body {
                bindings.insert(a.output.id, a.output);
                def_exprs.insert(a.output.id, a.expr);
                if matches!(a.expr, Op::AbiCall { .. } | Op::CallResult { .. }) {
                    call_by_site.insert(a.source.va, a);
                }
            }
        }
        let internal_uses = collect_internal_def_uses(self);
        let non_tail_ret_uses = collect_non_tail_return_def_uses(self, &def_exprs);
        let ambig_win64 = compute_ambiguous_win64_slots(self, pe);
        let mut out = Vec::new();

        for n in &self.nodes {
            for a in &n.body {
                match a.expr {
                    Op::AbiCall {
                        target,
                        args,
                        arg_count,
                        clobbered_mask,
                        provenance,
                        import_name,
                        tail,
                        noreturn,
                        fp_args,
                        fp_return,
                        xmm_clobbered_mask,
                        is_void,
                        unknown_mem_effects,
                        ..
                    } => {
                        let count = usize::from(arg_count).min(6);
                        let mut observed_int_args = Vec::new();
                        let mut observed_fp_args = Vec::new();
                        for (i, arg) in args.iter().enumerate().take(count) {
                            let Some(u) = arg else { continue };
                            let slot = match *u {
                                Use::Input(s) => s,
                                Use::Def(id) => bindings.get(&id).map_or(Slot(0), |b| b.slot),
                            };
                            if (fp_args & (1u8 << i)) != 0 || stack::is_xmm(slot) {
                                let name = if stack::is_xmm(slot) {
                                    format!("xmm{}", slot.0 - stack::XMM_BASE)
                                } else {
                                    format!("xmm{i}")
                                };
                                if !observed_fp_args.contains(&name) {
                                    observed_fp_args.push(name);
                                }
                            } else {
                                let name = display::slot(slot).to_owned();
                                if !observed_int_args.contains(&name) {
                                    observed_int_args.push(name);
                                }
                            }
                        }
                        let is_verified = provenance == CallProvenance::VerifiedSummary;
                        let forwarded_args_unknown = tail && !is_verified;
                        let assumed_clobbers =
                            clobber_reg_names(clobbered_mask, xmm_clobbered_mask);
                        let mut observed_return_consumers = Vec::new();
                        if !is_void {
                            let has_internal_use = internal_uses
                                .get(&a.output.id)
                                .is_some_and(|v| !v.is_empty());
                            let has_ret_use = non_tail_ret_uses.contains(&a.output.id);
                            if has_internal_use || has_ret_use {
                                observed_return_consumers.push(if fp_return.is_some() {
                                    "xmm0".to_owned()
                                } else {
                                    "rax".to_owned()
                                });
                            }
                        }
                        let fp_src = fp_return_source_for_call(a, &internal_uses, &call_by_site);
                        out.push(CallEvidence {
                            site: a.source.va,
                            target,
                            provenance: provenance_str(provenance).to_owned(),
                            tail,
                            noreturn,
                            import_name: import_name.map(|s| s.as_str().to_owned()),
                            observed_int_args,
                            observed_fp_args,
                            ambiguous_positional_slots: ambig_win64
                                .get(&a.source.va)
                                .cloned()
                                .unwrap_or_default(),
                            forwarded_args_unknown,
                            assumed_clobbers,
                            unknown_memory_effects: !is_verified || unknown_mem_effects,
                            observed_return_consumers,
                            fp_return_source: fp_src.to_owned(),
                        });
                    }
                    Op::CallResult {
                        target,
                        args,
                        arg_count,
                        ..
                    } => {
                        let count = usize::from(arg_count).min(4);
                        let mut observed_int_args = Vec::new();
                        for arg in args.iter().take(count) {
                            let Some(u) = arg else { continue };
                            let slot = match *u {
                                Use::Input(s) => s,
                                Use::Def(id) => bindings.get(&id).map_or(Slot(0), |b| b.slot),
                            };
                            let name = display::slot(slot).to_owned();
                            if !observed_int_args.contains(&name) {
                                observed_int_args.push(name);
                            }
                        }
                        let mut observed_return_consumers = Vec::new();
                        let has_internal_use = internal_uses
                            .get(&a.output.id)
                            .is_some_and(|v| !v.is_empty());
                        let has_ret_use = non_tail_ret_uses.contains(&a.output.id);
                        if has_internal_use || has_ret_use {
                            observed_return_consumers.push("rax".to_owned());
                        }
                        out.push(CallEvidence {
                            site: a.source.va,
                            target,
                            provenance: "verified_summary".to_owned(),
                            tail: false,
                            noreturn: false,
                            import_name: None,
                            observed_int_args,
                            observed_fp_args: Vec::new(),
                            ambiguous_positional_slots: Vec::new(),
                            forwarded_args_unknown: false,
                            assumed_clobbers: Vec::new(),
                            unknown_memory_effects: false,
                            observed_return_consumers,
                            fp_return_source: "none".to_owned(),
                        });
                    }
                    _ => {}
                }
            }
        }
        out.sort_by_key(|c| (c.site, c.target));
        out
    }

    /// Derive strict epistemic return-contract evidence from this `Program`.
    pub fn return_evidence(&self) -> ReturnEvidence {
        let mut bindings: Map<usize, Binding> = Map::new();
        let mut def_exprs: Map<usize, Op<Use>> = Map::new();
        for n in &self.nodes {
            for p in &n.phis {
                bindings.insert(p.output.id, p.output);
            }
            for a in &n.body {
                bindings.insert(a.output.id, a.output);
                def_exprs.insert(a.output.id, a.expr);
            }
        }
        let internal_uses = collect_internal_def_uses(self);

        let mut exit_sites = Vec::new();
        let mut void_count = 0usize;
        let mut gpr_count = 0usize;
        let mut fp_count = 0usize;
        let mut unverified_tail_target: Option<u64> = None;
        let mut unverified_tail_fp = false;
        let mut verified_ret_count = 0usize;
        let mut imported_ret_count = 0usize;
        let mut exit_consumed_sites: Vec<u64> = Vec::new();
        let mut exit_def_consumed = false;
        let mut noreturn_or_trap = 0usize;

        for n in &self.nodes {
            match n.exit {
                Exit::Return(None) => {
                    void_count += 1;
                    exit_sites.push(n.end.va);
                }
                Exit::Return(Some(v)) => {
                    exit_sites.push(n.end.va);
                    if let Use::Def(id) = v {
                        let expr = def_exprs.get(&id).copied();
                        let is_fp = bindings
                            .get(&id)
                            .is_some_and(|b| matches!(b.ty, Type::Float32 | Type::Float64));
                        match expr {
                            Some(Op::AbiCall {
                                provenance: CallProvenance::VerifiedSummary,
                                ..
                            })
                            | Some(Op::CallResult { .. }) => {
                                verified_ret_count += 1;
                                if is_fp {
                                    fp_count += 1;
                                } else {
                                    gpr_count += 1;
                                }
                            }
                            Some(Op::AbiCall {
                                target,
                                tail: true,
                                fp_return,
                                ..
                            }) => {
                                unverified_tail_target = Some(target);
                                unverified_tail_fp = fp_return.is_some();
                                if is_fp {
                                    fp_count += 1;
                                } else {
                                    gpr_count += 1;
                                }
                            }
                            Some(Op::AbiCall {
                                provenance: CallProvenance::ExternalAbiImport,
                                import_name: Some(sym),
                                ..
                            }) if fp_abi::known_math_fp_return(sym.as_str()).is_some() => {
                                imported_ret_count += 1;
                                if is_fp {
                                    fp_count += 1;
                                } else {
                                    gpr_count += 1;
                                }
                            }
                            _ => {
                                if is_fp {
                                    fp_count += 1;
                                } else {
                                    gpr_count += 1;
                                }
                                if let Some(sites) = internal_uses.get(&id)
                                    && !sites.is_empty()
                                {
                                    exit_def_consumed = true;
                                    exit_consumed_sites.extend_from_slice(sites);
                                }
                            }
                        }
                    } else {
                        gpr_count += 1;
                    }
                }
                Exit::NoReturn | Exit::Trap => {
                    noreturn_or_trap += 1;
                    exit_sites.push(n.end.va);
                }
                Exit::Next(_) | Exit::If { .. } | Exit::Switch { .. } => {}
            }
        }
        exit_sites.sort_unstable();
        exit_sites.dedup();
        exit_consumed_sites.sort_unstable();
        exit_consumed_sites.dedup();

        if let Some(target) = unverified_tail_target {
            let exit_reg = if unverified_tail_fp { "xmm0" } else { "rax" };
            return ReturnEvidence {
                kind: ReturnContractKind::TailCallForwardedUnknown,
                exit_register: Some(exit_reg.to_owned()),
                exit_def_consumed_internally: false,
                c99_placeholder_used: true,
                exit_sites,
                detail: format!(
                    "Tail-call forwards caller arguments untouched to {target:#x}; forwarded parameters and source return contract are unknown (C99 uses a {exit_reg} placeholder)"
                ),
            };
        }

        let total_returns = void_count + gpr_count + fp_count;
        if total_returns == 0 && noreturn_or_trap > 0 {
            return ReturnEvidence {
                kind: ReturnContractKind::MixedOrUnknown,
                exit_register: None,
                exit_def_consumed_internally: false,
                c99_placeholder_used: false,
                exit_sites,
                detail:
                    "Function exits only via noreturn call or trap; source return contract unknown"
                        .to_owned(),
            };
        }

        let verified_void_tail = self.nodes.iter().any(|n| {
            n.exit == Exit::Return(None)
                && n.body.iter().any(|a| {
                    matches!(
                        a.expr,
                        Op::AbiCall {
                            provenance: CallProvenance::VerifiedSummary,
                            tail: true,
                            is_void: true,
                            ..
                        }
                    )
                })
        });
        if void_count > 0 && gpr_count == 0 && fp_count == 0 {
            if verified_void_tail {
                return ReturnEvidence {
                    kind: ReturnContractKind::VerifiedSummary,
                    exit_register: None,
                    exit_def_consumed_internally: false,
                    c99_placeholder_used: false,
                    exit_sites,
                    detail: "Tail-call target verified as void".to_owned(),
                };
            }
            return ReturnEvidence {
                kind: ReturnContractKind::ObservedVoidNoExitWrite,
                exit_register: None,
                exit_def_consumed_internally: false,
                c99_placeholder_used: false,
                exit_sites,
                detail: "No return register written before ret".to_owned(),
            };
        }

        if gpr_count > 0 && void_count == 0 && fp_count == 0 {
            if verified_ret_count == gpr_count {
                return ReturnEvidence {
                    kind: ReturnContractKind::VerifiedSummary,
                    exit_register: Some("rax".to_owned()),
                    exit_def_consumed_internally: false,
                    c99_placeholder_used: false,
                    exit_sites,
                    detail: "Return value in rax comes from verified callee summary".to_owned(),
                };
            }
            if imported_ret_count == gpr_count {
                return ReturnEvidence {
                    kind: ReturnContractKind::ImportedSignature,
                    exit_register: Some("rax".to_owned()),
                    exit_def_consumed_internally: false,
                    c99_placeholder_used: false,
                    exit_sites,
                    detail: "Return value in rax comes from imported API signature".to_owned(),
                };
            }
            let detail = if exit_def_consumed {
                let sites = exit_consumed_sites
                    .iter()
                    .map(|v| format!("{v:#x}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "rax is live at ret, but the same definition is consumed internally at {sites}; source return contract unverified and source may be void"
                )
            } else {
                "rax is written before ret; source return contract unverified from callee alone"
                    .to_owned()
            };
            return ReturnEvidence {
                kind: ReturnContractKind::ObservedExitRegUnverified,
                exit_register: Some("rax".to_owned()),
                exit_def_consumed_internally: exit_def_consumed,
                c99_placeholder_used: false,
                exit_sites,
                detail,
            };
        }

        if fp_count > 0 && void_count == 0 && gpr_count == 0 {
            if verified_ret_count == fp_count {
                return ReturnEvidence {
                    kind: ReturnContractKind::VerifiedSummary,
                    exit_register: Some("xmm0".to_owned()),
                    exit_def_consumed_internally: false,
                    c99_placeholder_used: false,
                    exit_sites,
                    detail: "Return value in xmm0 comes from verified callee summary".to_owned(),
                };
            }
            if imported_ret_count == fp_count {
                return ReturnEvidence {
                    kind: ReturnContractKind::ImportedSignature,
                    exit_register: Some("xmm0".to_owned()),
                    exit_def_consumed_internally: false,
                    c99_placeholder_used: false,
                    exit_sites,
                    detail: "Return value in xmm0 comes from imported API signature".to_owned(),
                };
            }
            let detail = if exit_def_consumed {
                let sites = exit_consumed_sites
                    .iter()
                    .map(|v| format!("{v:#x}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "xmm0 is live at ret, but consumed internally at {sites}; source return contract unverified and source may be void"
                )
            } else {
                "xmm0 is written before ret; source return contract unverified from callee alone"
                    .to_owned()
            };
            return ReturnEvidence {
                kind: ReturnContractKind::ObservedFpExitUnverified,
                exit_register: Some("xmm0".to_owned()),
                exit_def_consumed_internally: exit_def_consumed,
                c99_placeholder_used: false,
                exit_sites,
                detail,
            };
        }

        ReturnEvidence {
            kind: ReturnContractKind::MixedOrUnknown,
            exit_register: if gpr_count > 0 {
                Some("rax".to_owned())
            } else if fp_count > 0 {
                Some("xmm0".to_owned())
            } else {
                None
            },
            exit_def_consumed_internally: exit_def_consumed,
            c99_placeholder_used: false,
            exit_sites,
            detail:
                "Exit paths disagree on written return registers; source return contract unknown"
                    .to_owned(),
        }
    }
}
