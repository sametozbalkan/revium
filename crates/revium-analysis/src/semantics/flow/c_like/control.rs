//! Control-flow statement emission (returns, guards, loops, diamonds, explicit CFG).
use super::*;

impl View {
    pub(super) fn ret(&mut self, n: &Node, depth: usize) {
        if let Exit::Return(Some(v)) = n.exit {
            self.rows.push(SourceRow {
                depth,
                origins: self.sites(n.end, v),
                text: format!("return {};", self.raw(v)),
            });
        } else {
            self.push(depth, n.end, "return;  // result unknown");
        }
    }
    pub(super) fn guard(&mut self, n: &Node, depth: usize, v: Use, negate: bool) {
        self.guard_with_mode(n, depth, v, negate, false);
    }
    pub(super) fn guard_sese(&mut self, n: &Node, depth: usize, v: Use, negate: bool) {
        self.guard_with_mode(n, depth, v, negate, true);
    }
    pub(super) fn guard_with_mode(
        &mut self,
        n: &Node,
        depth: usize,
        v: Use,
        negate: bool,
        allow_equality: bool,
    ) {
        let text = self.render_cond_atom(v, negate, allow_equality);
        self.rows.push(SourceRow {
            depth,
            origins: self.sites(n.end, v),
            text: format!("if ({text}) {{"),
        });
    }
    pub(super) fn control(&mut self, p: &Program) {
        if let Some(rows) = p.case_rows(Some(&|v| self.word(v))) {
            self.rows.extend(rows);
            return;
        }
        if p.call.is_some() {
            let (pairs, tail) = p.nodes.as_chunks::<2>();
            for (call, [caller, leaf]) in p.calls().zip(pairs) {
                self.body(caller, 1);
                self.push(1, call.site, format!("// enter sub_{:x}", call.target));
                self.body(leaf, 1);
                self.push(1, call.leave, format!("// resume at {:#x}", call.resume));
            }
            self.body(&tail[0], 1);
            self.ret(&tail[0], 1);
            return;
        }
        if self.early_returns(p) || self.guard_chain(p) || self.guarded_loop(p).is_some() {
            return;
        }
        if let Some(mut d) = p.diamond() {
            d.copies
                .retain(|(b, _, _)| self.bindings.contains_key(&b.id));
            self.body(d.head, 1);
            for &(b, _, _) in &d.copies {
                self.push(1, d.head.end, format!("{} {};", ty(b.ty), self.var_name(b)));
            }
            self.guard(d.head, 1, d.condition, false);
            for (arm, yes) in [(d.yes, true), (d.no, false)] {
                if !yes {
                    self.push(1, d.head.end, "} else {");
                }
                self.body(arm, 2);
                for &(b, l, r) in &d.copies {
                    self.push(
                        2,
                        arm.end,
                        format!(
                            "{} = {};",
                            self.var_name(b),
                            self.raw(if yes { l } else { r })
                        ),
                    );
                }
                if d.copies.is_empty() {
                    self.push(2, arm.end, "// join");
                }
            }
            self.push(1, d.no.end, "}");
            self.body(d.join, 1);
            self.ret(d.join, 1);
            return;
        }
        if let Some(mut l) = p.loop_plan() {
            l.copies
                .retain(|(b, _, _)| self.bindings.contains_key(&b.id));
            self.body(l.entry, 1);
            let stage = l
                .copies
                .iter()
                .any(|(_, _, v)| l.copies.iter().any(|(b, _, _)| *v == Use::Def(b.id)));
            // Only move a pure, solitary comparison (or a single `u32` mem2reg
            // stack reload immediately feeding a pure comparison) into a pre-test.
            // A header with any other work must still run on the last visit.
            let solitary_pretest = if l.after.is_some()
                && l.body.marker.is_none()
                && l.body.padding.is_empty()
                && l.body.frame.is_empty()
            {
                match l.body.body.as_slice() {
                    [test]
                        if test.output.ty == Type::Bool
                            && l.condition == Use::Def(test.output.id)
                            && !matches!(test.expr, Op::Borrow32(..) | Op::IsZero(..))
                            && optimize::is_pure_op(self.plan.exprs[&test.output.id]) =>
                    {
                        Some((test, None))
                    }
                    [reload, test]
                        if test.output.ty == Type::Bool
                            && l.condition == Use::Def(test.output.id)
                            && optimize::is_pure_op(self.plan.exprs[&test.output.id])
                            && matches!(
                                reload.expr,
                                Op::Reload {
                                    source: Use::Def(_),
                                    base,
                                    offset,
                                    width: crate::semantics::Width::Word,
                                } if base == offset
                            )
                            && self
                                .uses
                                .get(&reload.output.id)
                                .is_some_and(|u| u.as_slice() == [Some(l.body.start)]) =>
                    {
                        let Op::Reload {
                            source: Use::Def(phi_id),
                            ..
                        } = reload.expr
                        else {
                            unreachable!()
                        };
                        Some((test, Some((reload, phi_id))))
                    }
                    _ => None,
                }
            } else {
                None
            };
            // Check canonical counted `for (init; cond; step)` on a solitary pre-test loop:
            // constant-initialized induction phi (register OR `mem2reg` stack local) +
            // ordering comparison + pure self-update step.
            let for_info = if let Some((test, hdr_reload)) = solitary_pretest
                && let Some(after) = l.after
                && !stage
                && after.marker.is_none()
                && after.frame.is_empty()
                && after.padding.is_empty()
                && is_ordering_pred(self.plan.exprs[&test.output.id])
            {
                let test_op = self.plan.exprs[&test.output.id];
                let mut found = None;
                for &(b, init, next) in &l.copies {
                    // Accept both pure register constants and `mem2reg` `StoreImm32` inits.
                    let (init_text, init_origins, init_stack_off) = match init {
                        Use::Def(id) => match self.plan.exprs.get(&id).copied() {
                            Some(Op::Constant32(_) | Op::Constant64(_)) => (
                                self.phi_value(b, init),
                                self.plan.evidence[&id].clone(),
                                None,
                            ),
                            Some(Op::StoreImm32 { offset, value }) if hdr_reload.is_some() => (
                                format!("{value}u"),
                                self.plan.evidence[&id].clone(),
                                Some(offset),
                            ),
                            _ => continue,
                        },
                        Use::Input(_) => continue,
                    };
                    let mut refs_b = false;
                    let reload_id =
                        hdr_reload.and_then(|(r, phi_id)| (phi_id == b.id).then_some(r.output.id));
                    test_op.map(|u| {
                        if u == Use::Def(b.id) || reload_id.is_some_and(|rid| u == Use::Def(rid)) {
                            refs_b = true;
                        }
                    });
                    if !refs_b {
                        continue;
                    }
                    let Use::Def(step_id) = next else {
                        continue;
                    };
                    if !after.body.iter().any(|a| a.output.id == step_id) {
                        continue;
                    }
                    let step_op = self.plan.exprs[&step_id];
                    let is_matching_stack_step = matches!(
                        step_op,
                        Op::StackRmwImm32 { offset, .. } if init_stack_off == Some(offset)
                    );
                    if init_stack_off.is_some() && !is_matching_stack_step {
                        continue;
                    }
                    if !is_matching_stack_step && !optimize::is_pure_op(step_op) {
                        continue;
                    }
                    // Ensure `step_id` has no other uses inside `after` or `body` or `tail`.
                    if self.uses.get(&step_id).is_some_and(|u| u.len() > 1) {
                        continue;
                    }
                    let mut loop_defs: Set<usize> =
                        after.body.iter().map(|a| a.output.id).collect();
                    loop_defs.extend(l.body.body.iter().map(|a| a.output.id));
                    if let Some(bf) = l.before {
                        loop_defs.extend(bf.body.iter().map(|a| a.output.id));
                    }
                    let hdr_phi_ids: Set<usize> = l.copies.iter().map(|(cb, _, _)| cb.id).collect();
                    if !step_rhs_is_loop_invariant(step_op, b.id, &loop_defs, &hdr_phi_ids) {
                        continue;
                    }
                    if let Some((assign_op, rhs)) =
                        fmt_step_rhs(step_op, b.id, |u| self.word(u), |u| self.raw(u))
                    {
                        let used_in_tail = match l.tail.exit {
                            Exit::Return(Some(u)) => u == Use::Def(b.id),
                            _ => false,
                        } || l.tail.body.iter().any(|a| {
                            let mut hit = false;
                            self.plan.exprs[&a.output.id].map(|u| {
                                if u == Use::Def(b.id) {
                                    hit = true;
                                }
                            });
                            hit
                        });
                        let mut extra_origins = self.plan.evidence[&step_id].clone();
                        extra_origins.extend(init_origins);
                        if let Some((r, _)) = hdr_reload {
                            extra_origins.extend_from_slice(&self.plan.evidence[&r.output.id]);
                        }
                        found = Some((
                            b,
                            init_text,
                            assign_op,
                            rhs,
                            step_id,
                            extra_origins,
                            used_in_tail,
                        ));
                        break;
                    }
                }
                found
            } else {
                None
            };

            if let Some((ind, init_text, assign_op, rhs, step_id, extra_origins, used_in_tail)) =
                for_info
                && let Some((test, hdr_reload)) = solitary_pretest
            {
                let ind_name = self.var_name(ind);
                for &(b, b_init, _) in &l.copies {
                    if b.id == ind.id && !used_in_tail {
                        continue;
                    }
                    self.push(
                        1,
                        l.entry.end,
                        format!(
                            "{} {} = {};",
                            ty(b.ty),
                            self.var_name(b),
                            self.phi_value(b, b_init)
                        ),
                    );
                }
                let pred_op = self.plan.exprs[&test.output.id];
                let reload_id =
                    hdr_reload.and_then(|(r, phi_id)| (phi_id == ind.id).then_some(r.output.id));
                let fmt_w = |v: Use| {
                    if reload_id.is_some_and(|rid| v == Use::Def(rid)) {
                        ind_name.clone()
                    } else {
                        self.word(v)
                    }
                };
                let fmt_r = |v: Use| {
                    if reload_id.is_some_and(|rid| v == Use::Def(rid)) {
                        ind_name.clone()
                    } else {
                        self.raw(v)
                    }
                };
                let cond_text = if l.exit_on_true {
                    expr::render_negated(pred_op, true, fmt_w, fmt_r)
                        .unwrap_or_else(|| format!("!{}", expr::render(pred_op, fmt_w, fmt_r)))
                } else {
                    expr::render(pred_op, fmt_w, fmt_r)
                };
                let init_part = if used_in_tail {
                    format!("{ind_name} = {init_text}")
                } else {
                    format!("{} {ind_name} = {init_text}", ty(ind.ty))
                };
                let back = l.after.unwrap_or(l.body).end;
                let mut origins = vec![l.body.end, test.source, l.entry.end, back];
                origins.extend(extra_origins);
                origins.sort_unstable_by_key(|s| s.va);
                origins.dedup();
                self.rows.push(SourceRow {
                    depth: 1,
                    origins,
                    text: format!(
                        "for ({init_part}; {cond_text}; {ind_name} {assign_op} {rhs}) {{"
                    ),
                });
                if let Some(n) = l.after {
                    self.body_skipping(n, 2, Some(step_id));
                }
                for &(b, _, v) in &l.copies {
                    if b.id == ind.id {
                        continue;
                    }
                    self.push(
                        2,
                        back,
                        format!("{} = {};", self.var_name(b), self.phi_value(b, v)),
                    );
                }
                self.push(1, back, "}");
                self.body(l.tail, 1);
                self.ret(l.tail, 1);
                return;
            }

            for &(b, init, _) in &l.copies {
                self.push(
                    1,
                    l.entry.end,
                    format!(
                        "{} {} = {};",
                        ty(b.ty),
                        self.var_name(b),
                        self.phi_value(b, init)
                    ),
                );
            }
            // Post-test loop (`do { ... } while (cond);`) when there is no `after`
            // block and `tail` is an empty return block.
            let can_do_while = l.after.is_none()
                && l.tail.body.is_empty()
                && l.tail.marker.is_none()
                && l.tail.padding.is_empty()
                && l.tail.frame.is_empty()
                && !stage;
            if can_do_while {
                let back = l.body.end;
                let phi_ids: Set<usize> = l.copies.iter().map(|(b, _, _)| b.id).collect();
                let mut body_defs: Set<usize> = l.body.body.iter().map(|a| a.output.id).collect();
                if let Some(n) = l.before {
                    body_defs.extend(n.body.iter().map(|a| a.output.id));
                }
                let saved_rows_len = self.rows.len();
                let mut body_rows = Vec::new();
                std::mem::swap(&mut self.rows, &mut body_rows);
                if let Some(n) = l.before {
                    self.body(n, 2);
                    self.push(2, n.end, "// fall through");
                }
                self.body(l.body, 2);
                std::mem::swap(&mut self.rows, &mut body_rows);
                let _ = saved_rows_len;
                let cond_refs_phi = self.use_refs_any_def(l.condition, &phi_ids);
                let cond_refs_local = matches!(l.condition, Use::Def(cid) if !self.inline.contains_key(&cid) && body_defs.contains(&cid));
                let cond_text = self.render_cond_atom(l.condition, l.exit_on_true, true);
                let needs_hoisted_cond = cond_refs_phi || cond_refs_local;
                let cond_var = format!("loop_cond{}", l.body.start);
                if needs_hoisted_cond {
                    self.push(1, l.entry.end, format!("bool {cond_var};"));
                }
                self.push(1, l.entry.end, "do {");
                self.rows.extend(body_rows);
                if needs_hoisted_cond {
                    self.rows.push(SourceRow {
                        depth: 2,
                        origins: self.sites(back, l.condition),
                        text: format!("{cond_var} = {cond_text};"),
                    });
                    for &(b, _, v) in &l.copies {
                        self.push(
                            2,
                            back,
                            format!("{} = {};", self.var_name(b), self.phi_value(b, v)),
                        );
                    }
                    self.push(1, back, format!("}} while ({cond_var});"));
                } else {
                    for &(b, _, v) in &l.copies {
                        self.push(
                            2,
                            back,
                            format!("{} = {};", self.var_name(b), self.phi_value(b, v)),
                        );
                    }
                    let mut origins = self.sites(back, l.condition);
                    origins.sort_unstable_by_key(|s| s.va);
                    origins.dedup();
                    self.rows.push(SourceRow {
                        depth: 1,
                        origins,
                        text: format!("}} while ({cond_text});"),
                    });
                }
                self.ret(l.tail, 1);
                return;
            }
            let pretest = if let Some((test, None)) = solitary_pretest {
                let predicate = self.plan.exprs[&test.output.id];
                let cond_text = if l.exit_on_true {
                    expr::render_negated(predicate, true, |v| self.word(v), |v| self.raw(v))
                        .unwrap_or_else(|| {
                            format!(
                                "!{}",
                                expr::render(predicate, |v| self.word(v), |v| self.raw(v))
                            )
                        })
                } else {
                    expr::render(predicate, |v| self.word(v), |v| self.raw(v))
                };
                self.rows.push(SourceRow {
                    depth: 1,
                    origins: vec![l.body.end, test.source, l.entry.end],
                    text: format!("while ({cond_text}) {{"),
                });
                true
            } else {
                self.push(1, l.entry.end, "for (;;) {");
                false
            };
            if let Some(n) = l.before {
                self.body(n, 2);
                self.push(2, n.end, "// fall through");
            }
            if !pretest {
                self.body(l.body, 2);
                self.guard(l.body, 2, l.condition, !l.exit_on_true);
                self.body(l.tail, 3);
                self.ret(l.tail, 3);
                self.push(2, l.body.end, "}");
            }
            if let Some(n) = l.after {
                self.body(n, 2);
            }
            let back = l.after.unwrap_or(l.body).end;
            // Direct assignments are safe if every RHS has its own SSA
            // temporary. Otherwise stage the parallel copy before any write.
            for &(b, _, v) in &l.copies {
                let name = if stage {
                    format!("{} next{}", ty(b.ty), b.id)
                } else {
                    self.var_name(b)
                };
                self.push(2, back, format!("{name} = {};", self.phi_value(b, v)));
            }
            if stage {
                for &(b, _, _) in &l.copies {
                    self.push(2, back, format!("{} = next{};", self.var_name(b), b.id));
                }
            }
            self.push(1, back, "}");
            if pretest {
                self.body(l.tail, 1);
                self.ret(l.tail, 1);
            }
            return;
        }
        if self.structured_sese(p) {
            return;
        }
        self.explicit(p);
    }
    pub(super) fn explicit(&mut self, p: &Program) {
        // General reducible graphs retain explicit labels and simultaneous
        // predecessor-indexed phi functions instead of guessed nesting.
        for n in &p.nodes {
            if p.nodes.len() > 1 {
                self.push(0, first(n), format!("block_{:x}:", n.start));
            }
            for phi in &n.phis {
                let b = phi.output;
                if !self.bindings.contains_key(&b.id) {
                    continue;
                }
                let arms = phi
                    .incoming
                    .iter()
                    .map(|(from, v)| format!("block_{from:x}: {}", self.raw(*v)))
                    .collect::<Vec<_>>()
                    .join(", ");
                let origins = p
                    .nodes
                    .iter()
                    .filter(|pred| phi.incoming.contains_key(&pred.start))
                    .map(|pred| pred.end)
                    .collect();
                self.rows.push(SourceRow {
                    depth: 1,
                    origins,
                    text: format!("{} {} = phi({arms});", ty(b.ty), self.var_name(b)),
                });
            }
            self.body(n, 1);
            match &n.exit {
                Exit::Return(_) => self.ret(n, 1),
                Exit::NoReturn => self.push(1, n.end, "/* noreturn */"),
                Exit::Trap => self.push(1, n.end, "trap();"),
                Exit::Next(to) => self.push(1, n.end, format!("goto block_{to:x};")),
                Exit::If { condition, yes, no } => {
                    self.guard(n, 1, *condition, false);
                    self.push(2, n.end, format!("goto block_{yes:x};"));
                    self.push(1, n.end, "}");
                    self.push(1, n.end, format!("goto block_{no:x};"));
                }
                Exit::Switch {
                    selector,
                    default,
                    cases,
                    source,
                    ..
                } => {
                    let sel = self.word(*selector);
                    self.push(1, *source, format!("switch ({sel}) {{"));
                    for &(val, target) in cases {
                        self.push(2, *source, format!("case {val}: goto block_{target:x};"));
                    }
                    self.push(2, *source, format!("default: goto block_{default:x};"));
                    self.push(1, *source, "}");
                }
            }
        }
    }
}
