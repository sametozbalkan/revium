//! Row emission, phi lowering, structured fast paths, and explicit CFG fallback.
use super::*;

impl<'a> Emitter<'a> {
    pub(super) fn push_row(&mut self, depth: usize, origins: Vec<Span>, text: impl Into<String>) {
        let mut origins = origins;
        if origins.is_empty() {
            origins.push(Span {
                va: self.root_va,
                file: 0,
                len: 0,
            });
        }
        for s in &origins {
            self.covered_vas.insert(s.va);
        }
        self.rows.push(SourceRow {
            depth,
            origins,
            text: text.into(),
        });
    }

    pub(super) fn emit_body(&mut self, n: &Node, depth: usize) {
        if let Some(m) = n.marker {
            self.push_row(depth, vec![m], "/* entry marker */");
        }
        for a in &n.body {
            let id = a.output.id;
            if self.plan.dead_absorbed.contains(&id)
                || (self.plan.absorbed.contains(&id) && !self.read_defs.contains(&id))
            {
                continue;
            }
            let op = self.plan.exprs[&id];
            let mut sites = self.plan.evidence[&id].clone();
            if !sites.contains(&a.source) {
                sites.push(a.source);
            }
            sites.sort_unstable_by_key(|s| s.va);
            sites.dedup();
            let rhs = self.render_op(op);
            let is_void_call = match op {
                Op::AbiCall { target, .. } | Op::CallResult { target, .. } => self
                    .callees
                    .get(&target)
                    .is_some_and(|c| c.ret_ty == CType::Void),
                _ => false,
            };
            let call_note = if matches!(op, Op::AbiCall { .. })
                && let Some(ce) = self.call_evidence_by_site.get(&a.source.va)
            {
                let mut tags = Vec::new();
                if ce.tail && ce.forwarded_args_unknown {
                    tags.push("tail_call_forwarded_unknown".to_owned());
                }
                if ce.provenance != "verified_summary" {
                    tags.push(ce.provenance.clone());
                }
                if !ce.observed_int_args.is_empty() {
                    tags.push(format!("int_args=[{}]", ce.observed_int_args.join(",")));
                }
                if !ce.observed_fp_args.is_empty() {
                    tags.push(format!("fp_args=[{}]", ce.observed_fp_args.join(",")));
                }
                if !ce.ambiguous_positional_slots.is_empty() {
                    let s: Vec<String> = ce
                        .ambiguous_positional_slots
                        .iter()
                        .map(|n| n.to_string())
                        .collect();
                    tags.push(format!("ambiguous_win64_slots=[{}]", s.join(",")));
                }
                if ce.fp_return_source != "none" && ce.fp_return_source != "verified_summary" {
                    tags.push(format!("fp_ret={}", ce.fp_return_source));
                }
                if ce.unknown_memory_effects {
                    tags.push("mem=unknown".to_owned());
                }
                if tags.is_empty() {
                    String::new()
                } else {
                    format!(" /* {} */", sanitize_c_comment(&tags.join("; ")))
                }
            } else {
                String::new()
            };
            if op.is_memory_write() || is_void_call {
                let comment = if let Some((Use::Input(slot), off, _)) = op.field_signed()
                    && let Some(ov) = self.overlay.field_override(slot, i64::from(off), self.pe)
                {
                    format!(" /* {} */", ov.raw_spec)
                } else {
                    call_note
                };
                self.push_row(depth, sites, format!("{rhs};{comment}"));
            } else if self.used_defs.contains(&id) {
                let var = self.var_names[&id].clone();
                let target_ty = self.var_types[&id];
                let decl_ty = self.var_decl_tys[&id].clone();
                let cast_rhs = if decl_ty != target_ty.c_name() {
                    format!("({decl_ty})({rhs})")
                } else {
                    rhs
                };
                let comment = self.var_comments.get(&id).map_or_else(
                    || call_note.clone(),
                    |c| format!(" /* overlay: {c} */{call_note}"),
                );
                let barrier_note = if matches!(op, Op::StackLoadBarrier { .. }) {
                    " /* post-barrier stack reload */"
                } else {
                    ""
                };
                self.push_row(
                    depth,
                    sites,
                    format!("{var} = {cast_rhs};{comment}{barrier_note}"),
                );
            } else {
                // Side-effecting or unused expression (e.g., Store32/ReadStackCanary whose binding is never read).
                self.push_row(depth, sites, format!("(void)({rhs});{call_note}"));
            }
        }
        for &site in &n.padding {
            self.covered_vas.insert(site.va);
        }
        for &(site, _, _) in &n.frame {
            self.covered_vas.insert(site.va);
        }
    }

    pub(super) fn emit_return(&mut self, n: &Node, depth: usize) {
        match n.exit {
            Exit::Return(Some(v)) => {
                let expr = self.ret_ty.cast_expr(&self.raw(v), self.use_type(v));
                self.push_row(depth, vec![n.end], format!("return {expr};"));
            }
            Exit::Return(None) => {
                if self.ret_ty == CType::Void {
                    self.push_row(depth, vec![n.end], "return;");
                } else {
                    self.push_row(
                        depth,
                        vec![n.end],
                        format!("return {}; /* result unknown */", self.ret_ty.zero_lit()),
                    );
                }
            }
            _ => unreachable!(),
        }
    }

    pub(super) fn emit_trap_or_noreturn(&mut self, n: &Node, depth: usize, comment: &str) {
        let trap = self.use_helper(Helper::Trap);
        self.push_row(depth, vec![n.end], format!("{trap}(); /* {comment} */"));
        if self.ret_ty != CType::Void {
            self.push_row(
                depth,
                vec![n.end],
                format!("return {};", self.ret_ty.zero_lit()),
            );
        }
    }

    pub(super) fn emit_edge_phis(&mut self, from: u64, to: &Node, site: Span, depth: usize) {
        let phis: Vec<&Phi> = to
            .phis
            .iter()
            .filter(|phi| self.live_phis.contains(&phi.output.id))
            .collect();
        if phis.is_empty() {
            return;
        }
        let stage = phis.len() > 1
            && phis.iter().any(|p| {
                p.incoming
                    .get(&from)
                    .is_some_and(|v| phis.iter().any(|o| *v == Use::Def(o.output.id)))
            });
        if stage {
            for p in &phis {
                if let Some(&v) = p.incoming.get(&from) {
                    self.used_phi_temps.insert(p.output.id);
                    let target_ty = self.var_types[&p.output.id];
                    let rhs = target_ty.cast_expr(&self.raw(v), self.use_type(v));
                    let tmp = self.phi_temps[&p.output.id].clone();
                    self.push_row(depth, vec![site], format!("{tmp} = {rhs};"));
                }
            }
            for p in &phis {
                if p.incoming.contains_key(&from) {
                    let dst = self.var_names[&p.output.id].clone();
                    let tmp = self.phi_temps[&p.output.id].clone();
                    self.push_row(depth, vec![site], format!("{dst} = {tmp};"));
                }
            }
        } else {
            for p in &phis {
                if let Some(&v) = p.incoming.get(&from) {
                    let target_ty = self.var_types[&p.output.id];
                    let rhs = target_ty.cast_expr(&self.raw(v), self.use_type(v));
                    let dst = self.var_names[&p.output.id].clone();
                    self.push_row(depth, vec![site], format!("{dst} = {rhs};"));
                }
            }
        }
    }

    pub(super) fn signature_line(&self) -> String {
        let params = if self.params.is_empty() {
            "void".to_owned()
        } else {
            self.params
                .iter()
                .map(|p| {
                    let c = p
                        .overlay_comment
                        .as_deref()
                        .map_or_else(String::new, |s| format!(" /* overlay: {s} */"));
                    format!("{} {}{c}", p.decl_ty, p.name)
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!("{} {}({params})", self.ret_ty.c_name(), self.fn_name)
    }

    pub(super) fn try_emit_single_block(&mut self, p: &Program) -> bool {
        let [n] = p.nodes.as_slice() else {
            return false;
        };
        self.emit_body(n, 1);
        match n.exit {
            Exit::Return(_) => self.emit_return(n, 1),
            Exit::NoReturn => self.emit_trap_or_noreturn(n, 1, "noreturn"),
            Exit::Trap => self.emit_trap_or_noreturn(n, 1, "trap"),
            _ => return false,
        }
        true
    }

    pub(super) fn try_emit_diamond(&mut self, p: &Program) -> bool {
        let [head, a, b, join] = p.nodes.as_slice() else {
            return false;
        };
        let Exit::If { condition, yes, no } = head.exit else {
            return false;
        };
        let (yes_n, no_n) = if a.start == yes && b.start == no {
            (a, b)
        } else if a.start == no && b.start == yes {
            (b, a)
        } else {
            return false;
        };
        if yes_n.exit != Exit::Next(join.start)
            || no_n.exit != Exit::Next(join.start)
            || !yes_n.phis.is_empty()
            || !no_n.phis.is_empty()
            || !matches!(join.exit, Exit::Return(_) | Exit::NoReturn | Exit::Trap)
        {
            return false;
        }
        self.emit_body(head, 1);
        let cond = self.bool_val(condition);
        self.push_row(1, vec![head.end], format!("if ({cond}) {{"));
        self.emit_body(yes_n, 2);
        self.emit_edge_phis(yes_n.start, join, yes_n.end, 2);
        self.push_row(1, vec![head.end], "} else {");
        self.emit_body(no_n, 2);
        self.emit_edge_phis(no_n.start, join, no_n.end, 2);
        self.push_row(1, vec![join.end], "}");
        self.emit_body(join, 1);
        match join.exit {
            Exit::Return(_) => self.emit_return(join, 1),
            Exit::NoReturn => self.emit_trap_or_noreturn(join, 1, "noreturn"),
            Exit::Trap => self.emit_trap_or_noreturn(join, 1, "trap"),
            _ => unreachable!(),
        }
        true
    }

    pub(super) fn try_emit_early_returns(&mut self, p: &Program) -> bool {
        let [head, a, b] = p.nodes.as_slice() else {
            return false;
        };
        let Exit::If { condition, yes, no } = head.exit else {
            return false;
        };
        let (left, right) = if a.start == yes && b.start == no {
            (a, b)
        } else if a.start == no && b.start == yes {
            (b, a)
        } else {
            return false;
        };
        if !left.phis.is_empty()
            || !right.phis.is_empty()
            || !matches!(left.exit, Exit::Return(_) | Exit::NoReturn | Exit::Trap)
            || !matches!(right.exit, Exit::Return(_) | Exit::NoReturn | Exit::Trap)
        {
            return false;
        }
        self.emit_body(head, 1);
        let cond = self.bool_val(condition);
        self.push_row(1, vec![head.end], format!("if ({cond}) {{"));
        for (arm, is_yes) in [(left, true), (right, false)] {
            if !is_yes {
                self.push_row(1, vec![head.end], "} else {");
            }
            self.emit_body(arm, 2);
            match arm.exit {
                Exit::Return(_) => self.emit_return(arm, 2),
                Exit::NoReturn => self.emit_trap_or_noreturn(arm, 2, "noreturn"),
                Exit::Trap => self.emit_trap_or_noreturn(arm, 2, "trap"),
                _ => unreachable!(),
            }
        }
        self.push_row(1, vec![right.end], "}");
        true
    }

    pub(super) fn try_emit_single_arm_if(&mut self, p: &Program) -> bool {
        let [head, body, join] = p.nodes.as_slice() else {
            return false;
        };
        let Exit::If { condition, yes, no } = head.exit else {
            return false;
        };
        let (negate, _then_va) = if yes == body.start && no == join.start {
            (false, yes)
        } else if no == body.start && yes == join.start {
            (true, no)
        } else {
            return false;
        };
        if body.exit != Exit::Next(join.start)
            || !body.phis.is_empty()
            || !matches!(join.exit, Exit::Return(_) | Exit::NoReturn | Exit::Trap)
        {
            return false;
        }
        self.emit_body(head, 1);
        self.emit_edge_phis(head.start, join, head.end, 1);
        let cond = self.bool_val(condition);
        let guard = if negate { format!("!({cond})") } else { cond };
        self.push_row(1, vec![head.end], format!("if ({guard}) {{"));
        self.emit_body(body, 2);
        self.emit_edge_phis(body.start, join, body.end, 2);
        self.push_row(1, vec![body.end], "}");
        self.emit_body(join, 1);
        match join.exit {
            Exit::Return(_) => self.emit_return(join, 1),
            Exit::NoReturn => self.emit_trap_or_noreturn(join, 1, "noreturn"),
            Exit::Trap => self.emit_trap_or_noreturn(join, 1, "trap"),
            _ => unreachable!(),
        }
        true
    }

    pub(super) fn try_emit_simple_loop(&mut self, p: &Program) -> bool {
        let Some(lp) = p.loop_plan() else {
            return false;
        };
        let hdr = lp.before.unwrap_or(lp.body);
        self.emit_body(lp.entry, 1);
        self.emit_edge_phis(lp.entry.start, hdr, lp.entry.end, 1);
        self.push_row(1, vec![lp.entry.end], "for (;;) {");
        if let Some(before) = lp.before {
            self.emit_body(before, 2);
        }
        self.emit_body(lp.body, 2);
        let cond = self.bool_val(lp.condition);
        let exit_guard = if lp.exit_on_true {
            cond
        } else {
            format!("!({cond})")
        };
        self.push_row(2, vec![lp.body.end], format!("if ({exit_guard}) {{"));
        self.emit_edge_phis(lp.body.start, lp.tail, lp.body.end, 3);
        self.push_row(3, vec![lp.body.end], "break;");
        self.push_row(2, vec![lp.body.end], "}");
        if let Some(after) = lp.after {
            self.emit_body(after, 2);
        }
        let latch = lp.after.unwrap_or(lp.body);
        self.emit_edge_phis(latch.start, hdr, latch.end, 2);
        self.push_row(1, vec![latch.end], "}");
        self.emit_body(lp.tail, 1);
        match lp.tail.exit {
            Exit::Return(_) => self.emit_return(lp.tail, 1),
            Exit::NoReturn => self.emit_trap_or_noreturn(lp.tail, 1, "noreturn"),
            Exit::Trap => self.emit_trap_or_noreturn(lp.tail, 1, "trap"),
            _ => unreachable!(),
        }
        true
    }

    pub(super) fn emit_explicit_cfg(&mut self, p: &Program) {
        let by_va: Map<u64, &Node> = p.nodes.iter().map(|n| (n.start, n)).collect();
        // Only emit labels for blocks actually jumped to by a `goto` to avoid `-Wunused-label`.
        let mut targets = Set::new();
        for (idx, n) in p.nodes.iter().enumerate() {
            let next_block = p.nodes.get(idx + 1).map(|m| m.start);
            match &n.exit {
                Exit::Next(to) => {
                    if Some(*to) != next_block {
                        targets.insert(*to);
                    }
                }
                Exit::If { yes, no, .. } => {
                    targets.insert(*yes);
                    targets.insert(*no);
                }
                Exit::Switch { default, cases, .. } => {
                    targets.insert(*default);
                    for &(_, t) in cases {
                        targets.insert(t);
                    }
                }
                Exit::Return(_) | Exit::NoReturn | Exit::Trap => {}
            }
        }
        self.label_targets = targets.clone();

        for (idx, n) in p.nodes.iter().enumerate() {
            let need_label = targets.contains(&n.start);
            if need_label {
                self.push_row(0, vec![first_span(n)], format!("block_{:x}:", n.start));
            }
            let body_start = self.rows.len();
            self.emit_body(n, 1);
            let next_block = p.nodes.get(idx + 1).map(|m| m.start);
            match &n.exit {
                Exit::Return(_) => self.emit_return(n, 1),
                Exit::NoReturn => self.emit_trap_or_noreturn(n, 1, "noreturn"),
                Exit::Trap => self.emit_trap_or_noreturn(n, 1, "trap"),
                Exit::Next(to) => {
                    if let Some(dst) = by_va.get(to) {
                        self.emit_edge_phis(n.start, dst, n.end, 1);
                    }
                    if Some(*to) != next_block {
                        self.push_row(1, vec![n.end], format!("goto block_{to:x};"));
                    } else if need_label && self.rows.len() == body_start {
                        self.push_row(1, vec![n.end], ";");
                    }
                }
                Exit::If { condition, yes, no } => {
                    let cond = self.bool_val(*condition);
                    self.push_row(1, vec![n.end], format!("if ({cond}) {{"));
                    if let Some(dst) = by_va.get(yes) {
                        self.emit_edge_phis(n.start, dst, n.end, 2);
                    }
                    self.push_row(2, vec![n.end], format!("goto block_{yes:x};"));
                    self.push_row(1, vec![n.end], "} else {");
                    if let Some(dst) = by_va.get(no) {
                        self.emit_edge_phis(n.start, dst, n.end, 2);
                    }
                    self.push_row(2, vec![n.end], format!("goto block_{no:x};"));
                    self.push_row(1, vec![n.end], "}");
                }
                Exit::Switch {
                    selector,
                    default,
                    cases,
                    source,
                    ..
                } => {
                    let sel = self.word(*selector);
                    self.push_row(1, vec![*source], format!("switch ({sel}) {{"));
                    let mut by_target: Map<u64, Vec<u32>> = Map::new();
                    let mut target_order = Vec::new();
                    for &(val, target) in cases {
                        if !by_target.contains_key(&target) {
                            target_order.push(target);
                        }
                        by_target.entry(target).or_default().push(val);
                    }
                    let default_in_cases = by_target.contains_key(default);
                    for target in target_order {
                        for val in &by_target[&target] {
                            self.push_row(2, vec![*source], format!("case {val}u:"));
                        }
                        if target == *default {
                            self.push_row(2, vec![*source], "default:");
                        }
                        self.push_row(2, vec![*source], "{");
                        if let Some(dst) = by_va.get(&target) {
                            self.emit_edge_phis(n.start, dst, *source, 3);
                        }
                        self.push_row(3, vec![*source], format!("goto block_{target:x};"));
                        self.push_row(2, vec![*source], "}");
                    }
                    if !default_in_cases {
                        self.push_row(2, vec![*source], "default: {");
                        if let Some(dst) = by_va.get(default) {
                            self.emit_edge_phis(n.start, dst, *source, 3);
                        }
                        self.push_row(3, vec![*source], format!("goto block_{default:x};"));
                        self.push_row(2, vec![*source], "}");
                    }
                    self.push_row(1, vec![*source], "}");
                }
            }
            // C99 §6.8.1 guarantee: a label is always followed by a statement.
            if need_label && self.rows.len() == body_start {
                self.push_row(1, vec![n.end], ";");
            }
        }
    }
}
