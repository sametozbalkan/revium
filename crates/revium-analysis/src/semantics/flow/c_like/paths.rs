//! Closed guarded paths and a zero-trip guard with one back edge.
use super::*;

impl View {
    pub(super) fn early_returns(&mut self, p: &Program) -> bool {
        let [head, a, b] = p.nodes.as_slice() else {
            return false;
        };
        let Exit::If { condition, yes, no } = head.exit else {
            return false;
        };
        let (left, right) = if a.start == yes { (a, b) } else { (b, a) };
        if left.start != yes
            || right.start != no
            || [left, right]
                .iter()
                .any(|n| !n.phis.is_empty() || !matches!(n.exit, Exit::Return(Some(_))))
        {
            return false;
        }
        self.body(head, 1);
        self.guard(head, 1, condition, false);
        self.body(left, 2);
        self.ret(left, 2);
        self.push(1, head.end, "} else {");
        self.body(right, 2);
        self.ret(right, 2);
        self.push(1, head.end, "}");
        true
    }

    pub(super) fn guard_chain(&mut self, p: &Program) -> bool {
        if let Some(arm) = single_arm(p, &self.bindings) {
            self.body(arm.head, 1);
            for &(binding, bypass, _) in &arm.copies {
                self.push(
                    1,
                    arm.head.end,
                    format!(
                        "{} {} = {};",
                        ty(binding.ty),
                        variable(binding),
                        self.merge_value(binding, bypass)
                    ),
                );
            }
            self.guard(arm.head, 1, arm.condition, arm.negate);
            self.body(arm.body, 2);
            for &(binding, _, update) in &arm.copies {
                self.push(
                    2,
                    arm.body.end,
                    format!(
                        "{} = {};",
                        variable(binding),
                        self.merge_value(binding, update)
                    ),
                );
            }
            self.push(1, arm.body.end, "}");
            self.body(arm.join, 1);
            self.ret(arm.join, 1);
            return true;
        }
        let Some(chain) = return_chain(p, &self.bindings) else {
            return false;
        };
        let mut idx = 0usize;
        while idx < chain.guards.len() {
            let (node, condition, negate, value) = chain.guards[idx];
            self.body(node, 1);
            let mut combined = cond::Cond::atom(node.start, node.end, condition, negate);
            let mut end_idx = idx + 1;
            while end_idx < chain.guards.len() && combined.term_count() < cond::MAX_COND_TERMS {
                let (next_node, next_cond, next_neg, next_val) = chain.guards[end_idx];
                if next_val != value {
                    break;
                }
                let Some((extra_sites, inserted)) =
                    self.prepare_pure_cond_block(next_node, next_cond, false)
                else {
                    break;
                };
                let rhs = cond::Cond::atom(next_node.start, next_node.end, next_cond, next_neg)
                    .with_origins(&extra_sites);
                let candidate = cond::Cond::or(combined.clone(), rhs);
                if candidate.render(self, false).len() > cond::MAX_COND_LEN {
                    self.rollback_inline(&inserted);
                    break;
                }
                combined = candidate;
                end_idx += 1;
            }
            let mut hdr_origins = Vec::new();
            combined.collect_origins(self, &mut hdr_origins);
            hdr_origins.sort_unstable_by_key(|s| s.va);
            hdr_origins.dedup();
            self.rows.push(SourceRow {
                depth: 1,
                origins: hdr_origins,
                text: format!("if ({}) {{", combined.render(self, false)),
            });
            self.shared_return(chain.guards[end_idx - 1].0, chain.tail, 2, value);
            self.push(1, node.end, "}");
            idx = end_idx;
        }
        self.body(chain.last, 1);
        self.shared_return(chain.last, chain.tail, 1, chain.value);
        true
    }

    fn merge_value(&self, binding: Binding, value: Use) -> String {
        match binding.ty {
            Type::Word32 => self.word(value),
            _ => self.raw(value),
        }
    }

    fn shared_return(&mut self, from: &Node, tail: &Node, depth: usize, value: Use) {
        let mut origins = self.sites(tail.end, value);
        if !origins.contains(&from.end) {
            origins.push(from.end);
        }
        self.rows.push(SourceRow {
            depth,
            origins,
            text: format!("return {};", self.word(value)),
        });
    }

    pub(super) fn guarded_loop(&mut self, p: &Program) -> Option<()> {
        let Guarded {
            head,
            pad,
            body,
            tail,
            skip,
            done,
            bypass,
            updated,
            copies,
        } = guarded(p)?;
        self.body(head, 1);
        self.guard(head, 1, skip, false);
        self.push(2, tail.end, format!("return {};", self.word(bypass)));
        self.push(1, head.end, "}");
        self.body(pad, 1);
        for (name, init, _) in &copies {
            self.push(
                1,
                pad.end,
                format!("uint32_t {name} = {};", self.word(*init)),
            );
        }
        self.push(1, pad.end, "for (;;) {");
        self.body(body, 2);
        self.guard(body, 2, done, false);
        self.push(3, tail.end, format!("return {};", self.word(updated)));
        self.push(2, body.end, "}");
        for (name, _, next) in copies {
            self.push(2, body.end, format!("{name} = {};", self.word(next)));
        }
        self.push(1, body.end, "}");
        Some(())
    }
}

struct SingleArm<'a> {
    head: &'a Node,
    body: &'a Node,
    join: &'a Node,
    condition: Use,
    negate: bool,
    copies: Vec<(Binding, Use, Use)>,
}

// Each join input is an SSA value from its own predecessor. Initializing
// with the bypass values is safe before the test, and all updates consume
// values outside the join. No read, write or join body is moved into the arm.
fn single_arm<'a>(p: &'a Program, bindings: &Map<usize, Binding>) -> Option<SingleArm<'a>> {
    let [head, body, join] = p.nodes.as_slice() else {
        return None;
    };
    let (condition, negate) = branch_to(head, body.start, join.start)?;
    if body.exit != Exit::Next(join.start)
        || !body.phis.is_empty()
        || !matches!(join.exit, Exit::Return(Some(_)))
    {
        return None;
    }
    let mut copies = vec![];
    for phi in &join.phis {
        if bindings.contains_key(&phi.output.id) {
            copies.push((
                phi.output,
                *phi.incoming.get(&head.start)?,
                *phi.incoming.get(&body.start)?,
            ));
        }
    }
    Some(SingleArm {
        head,
        body,
        join,
        condition,
        negate,
        copies,
    })
}

struct ReturnChain<'a> {
    guards: Vec<(&'a Node, Use, bool, Use)>,
    last: &'a Node,
    tail: &'a Node,
    value: Use,
}

// Only a shared return without executable body can be projected onto each
// predecessor. Every other block continues to the next block or that exit.
fn return_chain<'a>(p: &'a Program, bindings: &Map<usize, Binding>) -> Option<ReturnChain<'a>> {
    let [guards @ .., last, tail] = p.nodes.as_slice() else {
        return None;
    };
    let Exit::Return(Some(Use::Def(result))) = tail.exit else {
        return None;
    };
    if guards.is_empty()
        || last.exit != Exit::Next(tail.start)
        || !last.phis.is_empty()
        || !tail.body.is_empty()
        || !tail.padding.is_empty()
        || tail.marker.is_some()
    {
        return None;
    }
    let mut live = tail
        .phis
        .iter()
        .filter(|p| bindings.contains_key(&p.output.id));
    let phi = live.next()?;
    if live.next().is_some() || phi.output.id != result || phi.output.ty != Type::Word32 {
        return None;
    }
    let mut chain = Vec::with_capacity(guards.len());
    for (node, next) in guards.iter().zip(guards.iter().skip(1).chain([last])) {
        if !node.phis.is_empty() {
            return None;
        }
        let (condition, negate) = branch_to(node, tail.start, next.start)?;
        chain.push((node, condition, negate, *phi.incoming.get(&node.start)?));
    }
    Some(ReturnChain {
        guards: chain,
        last,
        tail,
        value: *phi.incoming.get(&last.start)?,
    })
}

fn branch_to(node: &Node, taken: u64, continuation: u64) -> Option<(Use, bool)> {
    match node.exit {
        Exit::If { condition, yes, no } if yes == taken && no == continuation => {
            Some((condition, false))
        }
        Exit::If { condition, yes, no } if no == taken && yes == continuation => {
            Some((condition, true))
        }
        _ => None,
    }
}

pub(super) struct Guarded<'a> {
    head: &'a Node,
    pad: &'a Node,
    body: &'a Node,
    tail: &'a Node,
    skip: Use,
    done: Use,
    bypass: Use,
    updated: Use,
    copies: Vec<(String, Use, Use)>,
}
// The only live result at the exit must be a phi of the bypass and
// back-edge values. Both returns retain the actual shared return site.
pub(super) fn guarded(p: &Program) -> Option<Guarded<'_>> {
    let [head, pad, body, tail] = p.nodes.as_slice() else {
        return None;
    };
    let Exit::If {
        condition: skip,
        yes,
        no,
    } = head.exit
    else {
        return None;
    };
    let Exit::If {
        condition: done,
        yes: leave,
        no: again,
    } = body.exit
    else {
        return None;
    };
    let Exit::Return(Some(Use::Def(result))) = tail.exit else {
        return None;
    };
    if yes != tail.start
        || no != pad.start
        || pad.exit != Exit::Next(body.start)
        || leave != tail.start
        || again != body.start
        || !pad.body.is_empty()
        || !pad.phis.is_empty()
        || !tail.body.is_empty()
        || !tail.padding.is_empty()
        || tail.marker.is_some()
    {
        return None;
    }
    let ret = tail
        .phis
        .iter()
        .find(|phi| phi.output.id == result && phi.output.ty == Type::Word32)?;
    let bypass = *ret.incoming.get(&head.start)?;
    let updated = *ret.incoming.get(&body.start)?;
    let live = p.live_inputs();
    let mut copies = vec![];
    for phi in &body.phis {
        if !live.contains(&phi.output.id) {
            continue;
        }
        let init = *phi.incoming.get(&pad.start)?;
        let next = *phi.incoming.get(&body.start)?;
        // Only immutable temporaries computed this iteration may
        // supply parallel moves. Leave cycles between phis explicit.
        if phi.output.ty != Type::Word32 || !body.body.iter().any(|a| Use::Def(a.output.id) == next)
        {
            return None;
        }
        copies.push((variable(phi.output), init, next));
    }
    Some(Guarded {
        head,
        pad,
        body,
        tail,
        skip,
        done,
        bypass,
        updated,
        copies,
    })
}
