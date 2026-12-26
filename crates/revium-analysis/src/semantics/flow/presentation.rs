use super::*;

pub(super) fn name(value: Use) -> String {
    match value {
        Use::Input(s) => format!("in.{}", display::slot(s)),
        Use::Def(id) => format!("v{id}"),
    }
}
// An incoming register has only a word projection at a word join.
pub(super) fn incoming(value: Use) -> String {
    match value {
        Use::Input(_) => format!("low32({})", name(value)),
        Use::Def(_) => name(value),
    }
}
pub(super) fn label(b: Binding) -> String {
    let ty = match b.ty {
        Type::Word32 => "u32",
        Type::Wide64 => "u64",
        Type::Address64 => "address64",
        Type::Bool => "bool",
        Type::Float32 => "f32",
        Type::Float64 => "f64",
    };
    format!("v{}: {ty}", b.id)
}
pub(super) fn row(depth: usize, source: Span, text: String) -> SourceRow {
    SourceRow {
        text,
        depth,
        origins: vec![source],
    }
}
struct Context<'a> {
    stores: &'a Map<usize, Span>,
    addresses: &'a Set<usize>,
    structured: bool,
}
impl Context<'_> {
    fn assignments(&self, out: &mut Vec<SourceRow>, n: &Node, depth: usize) {
        let start = out.len();
        if let Some(span) = n.marker {
            out.push(row(depth, span, "entry_marker()".into()));
        }

        for (index, a) in n.body.iter().enumerate() {
            let word = |v| match v {
                Use::Def(id) if !self.addresses.contains(&id) => name(v),
                _ => format!("low32({})", name(v)),
            };
            let expr = if self.structured {
                match a.expr {
                    Op::Test32(x, y) if x == y => format!("{} == 0", word(x)),
                    Op::Xor32(x, y) if x == y => "0u32".into(),
                    Op::ScaledAdd(x, y, 1, 0) => format!("wrap_add32({}, {})", word(x), word(y)),
                    Op::ScaledAdd(x, y, k, 0) if x == y => {
                        format!("wrap_mul32({}, {}u32)", word(x), k + 1)
                    }
                    Op::ScaledAdd(x, y, k, 0) => {
                        format!("wrap_add32({}, wrap_mul32({}, {k}u32))", word(x), word(y))
                    }
                    expr => display::expression_with(expr, name, word),
                }
            } else {
                display::expression(a.expr, name)
            };
            let mut line = row(depth, a.source, format!("{} = {expr}", label(a.output)));

            if matches!(a.expr, Op::Borrow32(..) | Op::ScaledRemainder32(..)) && index > 0 {
                line.origins.push(n.body[index - 1].source);
            }
            // A result branch projects the preceding arithmetic result and its guard.
            if let Op::IsZero(Use::Def(id)) = a.expr
                && index > 0
                && n.body[index - 1].output.id == id
            {
                line.origins.push(n.body[index - 1].source);
            }
            if let Op::Reload {
                source: Use::Def(id),
                ..
            }
            | Op::StackBinOp32 {
                source: Use::Def(id),
                ..
            }
            | Op::StackRmw32 {
                prev: Use::Def(id), ..
            }
            | Op::StackRmwImm32 {
                prev: Use::Def(id), ..
            }
            | Op::StackLoadBarrier {
                barrier: Use::Def(id),
                ..
            } = a.expr
                && let Some(span) = self.stores.get(&id)
            {
                line.origins.push(*span);
            }
            out.push(line);
        }
        if !n.padding.is_empty() || !n.frame.is_empty() {
            out.extend(
                n.frame
                    .iter()
                    .map(|&(s, op, sp)| row(depth, s, op.label(sp))),
            );
            out.extend(n.padding.iter().map(|&s| row(depth, s, "nop()".into())));
            out[start..].sort_by_key(|r| r.origins[0].va);
        }
    }
}
fn exit(n: &Node, addresses: &Set<usize>, floats: &Set<usize>) -> SourceRow {
    let text = match &n.exit {
        Exit::If { condition, yes, no } => {
            format!("if {} goto {yes:#x} else goto {no:#x}", name(*condition))
        }
        Exit::Switch {
            selector, default, ..
        } => {
            format!("switch {} default goto {default:#x}", name(*selector))
        }
        Exit::Next(v) => format!("goto {v:#x}"),
        Exit::Return(None) => "return".into(),
        Exit::Return(Some(v)) => {
            let v = *v;
            let reg = if matches!(v, Use::Def(id) if floats.contains(&id)) {
                "xmm0"
            } else if matches!(v, Use::Def(id) if addresses.contains(&id)) {
                "rax"
            } else {
                "eax"
            };
            format!("return    // {reg} at exit = {}", name(v))
        }
        Exit::NoReturn => "noreturn".into(),
        Exit::Trap => "trap()".into(),
    };
    row(0, n.end, text)
}

/// Only fold a proven two-arm diamond with a single immediate common exit.
/// Assign merged values on their own branch, before leaving its scope.
pub(super) struct Diamond<'a> {
    pub head: &'a Node,
    pub condition: Use,
    pub yes: &'a Node,
    pub no: &'a Node,
    pub join: &'a Node,
    pub copies: Vec<(Binding, Use, Use)>,
}

pub(super) struct Loop<'a> {
    pub entry: &'a Node,
    pub before: Option<&'a Node>,
    pub after: Option<&'a Node>,
    pub body: &'a Node,
    pub tail: &'a Node,
    pub condition: Use,
    pub exit_on_true: bool,
    pub copies: Vec<(Binding, Use, Use)>,
}

impl Program {
    pub(super) fn loop_plan(&self) -> Option<Loop<'_>> {
        let entry = self.nodes.first()?;
        let Exit::Next(head) = entry.exit else {
            return None;
        };
        let node = |va| self.nodes.iter().find(|n| n.start == va);
        let header = node(head)?;
        let (before, body) = match header.exit {
            Exit::Next(next) => (Some(header), node(next)?),
            Exit::If { .. } => (None, header),
            _ => return None,
        };
        let Exit::If { condition, yes, no } = body.exit else {
            return None;
        };
        let (tail, other) = if matches!(node(yes)?.exit, Exit::Return(_)) {
            (node(yes)?, no)
        } else {
            (node(no)?, yes)
        };
        if !matches!(tail.exit, Exit::Return(_)) {
            return None;
        }
        let after = if other == head {
            None
        } else {
            Some(node(other)?)
        };
        if after.is_some_and(|n| n.exit != Exit::Next(head))
            || (before.is_some() && after.is_some())
        {
            return None;
        }
        let latch = after.unwrap_or(body);
        let mut seen = Set::new();
        for n in [Some(entry), before, Some(body), after, Some(tail)]
            .into_iter()
            .flatten()
        {
            if !seen.insert(n.start) || (n.start != head && !n.phis.is_empty()) {
                return None;
            }
        }
        if seen.len() != self.nodes.len() {
            return None;
        }
        let mut copies = vec![];
        for p in &header.phis {
            copies.push((
                p.output,
                *p.incoming.get(&entry.start)?,
                *p.incoming.get(&latch.start)?,
            ));
        }
        Some(Loop {
            entry,
            before,
            body,
            after,
            tail,
            condition,
            exit_on_true: yes == tail.start,
            copies,
        })
    }
    pub fn has_loop(&self) -> bool {
        self.nodes.iter().any(|n| {
            n.exit
                .successors()
                .iter()
                .any(|to| n.dominators.contains(to))
        })
    }
    pub fn loop_kind(&self) -> Option<&'static str> {
        if let Some(plan) = self.loop_plan() {
            Some(if plan.after.is_some() {
                "Pre-test loop"
            } else {
                "Post-test loop"
            })
        } else {
            self.has_loop().then_some("Loop with explicit edges")
        }
    }

    pub(super) fn diamond(&self) -> Option<Diamond<'_>> {
        let [head, _, _, join] = self.nodes.as_slice() else {
            return None;
        };
        let Exit::If { condition, yes, no } = head.exit else {
            return None;
        };
        let yes = self.nodes.iter().find(|n| n.start == yes)?;
        let no = self.nodes.iter().find(|n| n.start == no)?;
        if yes.exit != Exit::Next(join.start)
            || no.exit != Exit::Next(join.start)
            || !matches!(join.exit, Exit::Return(_))
        {
            return None;
        }
        let mut copies = vec![];
        for phi in &join.phis {
            copies.push((
                phi.output,
                *phi.incoming.get(&yes.start)?,
                *phi.incoming.get(&no.start)?,
            ));
        }
        Some(Diamond {
            head,
            condition,
            yes,
            no,
            join,
            copies,
        })
    }

    pub fn rows(&self, structured: bool) -> Vec<SourceRow> {
        if structured && let Some(rows) = self.switch_rows() {
            return rows;
        }
        let mut out = vec![];
        let stores = self
            .nodes
            .iter()
            .flat_map(|n| &n.body)
            .filter(|a| {
                matches!(
                    a.expr,
                    Op::Store32 { .. }
                        | Op::Store64 { .. }
                        | Op::StoreImm32 { .. }
                        | Op::StackRmw32 { .. }
                        | Op::StackRmwImm32 { .. }
                )
            })
            .map(|a| (a.output.id, a.source))
            .collect();
        let addresses = self
            .nodes
            .iter()
            .flat_map(|n| {
                n.phis
                    .iter()
                    .map(|p| p.output)
                    .chain(n.body.iter().map(|a| a.output))
            })
            .filter_map(|b| matches!(b.ty, Type::Address64 | Type::Wide64).then_some(b.id))
            .collect();
        let floats = self
            .nodes
            .iter()
            .flat_map(|n| {
                n.phis
                    .iter()
                    .map(|p| p.output)
                    .chain(n.body.iter().map(|a| a.output))
            })
            .filter_map(|b| matches!(b.ty, Type::Float32 | Type::Float64).then_some(b.id))
            .collect();
        let context = Context {
            stores: &stores,
            addresses: &addresses,
            structured,
        };
        if structured && self.call.is_some() && self.nodes.len() == 2 * self.calls().count() + 1 {
            let (pairs, tail) = self.nodes.as_chunks::<2>();
            for (call, [caller, leaf]) in self.calls().zip(pairs) {
                context.assignments(&mut out, caller, 0);
                out.push(row(0, call.site, format!("call {:#x} {{", call.target)));
                context.assignments(&mut out, leaf, 1);
                out.push(row(
                    0,
                    call.leave,
                    format!("}}    // resume at {:#x}", call.resume),
                ));
            }
            context.assignments(&mut out, &tail[0], 0);
            out.push(exit(&tail[0], &addresses, &floats));
            return out;
        }
        if structured && let Some(plan) = self.loop_plan() {
            context.assignments(&mut out, plan.entry, 0);
            for (b, init, _) in &plan.copies {
                let source = plan
                    .entry
                    .body
                    .iter()
                    .find(|a| Use::Def(a.output.id) == *init)
                    .map_or(plan.entry.end, |a| a.source);
                out.push(row(
                    0,
                    source,
                    format!("let mut {} = {}", label(*b), incoming(*init)),
                ));
            }
            out.push(row(0, plan.body.end, "loop {".into()));
            if let Some(before) = plan.before {
                context.assignments(&mut out, before, 1);
            }
            context.assignments(&mut out, plan.body, 1);
            let neg = if plan.exit_on_true { "" } else { "!" };
            out.push(row(
                1,
                plan.body.end,
                format!("if {neg}{} {{", name(plan.condition)),
            ));
            context.assignments(&mut out, plan.tail, 2);
            let mut ret = exit(plan.tail, &addresses, &floats);
            ret.depth = 2;
            out.push(ret);
            out.push(row(1, plan.body.end, "}".into()));
            if let Some(after) = plan.after {
                context.assignments(&mut out, after, 1);
            }
            let back = plan.after.unwrap_or(plan.body).end;
            if !plan.copies.is_empty() {
                let lhs = plan
                    .copies
                    .iter()
                    .map(|(b, _, _)| format!("v{}", b.id))
                    .collect::<Vec<_>>()
                    .join(", ");
                let rhs = plan
                    .copies
                    .iter()
                    .map(|(_, _, next)| name(*next))
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push(row(1, back, format!("({lhs}) = ({rhs})")));
            }
            out.push(row(0, back, "}".into()));
            return out;
        }
        if structured && let Some(d) = self.diamond() {
            context.assignments(&mut out, d.head, 0);
            for (b, _, _) in &d.copies {
                out.push(SourceRow {
                    depth: 0,
                    origins: vec![d.yes.end, d.no.end],
                    text: format!("let {}", label(*b)),
                });
            }
            out.push(row(0, d.head.end, format!("if {} {{", name(d.condition))));
            for (arm, is_yes) in [(d.yes, true), (d.no, false)] {
                if !is_yes {
                    out.push(row(0, d.head.end, "} else {".into()));
                }
                context.assignments(&mut out, arm, 1);
                for (b, a, c) in &d.copies {
                    out.push(row(
                        1,
                        arm.end,
                        format!("v{} = {}", b.id, incoming(if is_yes { *a } else { *c })),
                    ));
                }
            }
            out.push(SourceRow {
                depth: 0,
                origins: vec![d.yes.end, d.no.end],
                text: "}".into(),
            });
            context.assignments(&mut out, d.join, 0);
            out.push(exit(d.join, &addresses, &floats));
            return out;
        }
        let used = structured.then(|| self.live_inputs());
        for n in &self.nodes {
            if self.nodes.len() > 1 {
                out.push(row(
                    0,
                    n.marker
                        .into_iter()
                        .chain(n.frame.first().map(|(s, _, _)| *s))
                        .chain(n.padding.first().copied())
                        .chain(n.body.first().map(|a| a.source))
                        .min_by_key(|s| s.va)
                        .unwrap_or(n.end),
                    format!("block {:#x}", n.start),
                ));
            }
            for phi in &n.phis {
                if used.as_ref().is_some_and(|u| !u.contains(&phi.output.id)) {
                    continue;
                }
                let args = phi
                    .incoming
                    .iter()
                    .map(|(p, v)| format!("{p:#x} -> {}", incoming(*v)))
                    .collect::<Vec<_>>()
                    .join(", ");
                let origins = self
                    .nodes
                    .iter()
                    .filter(|p| phi.incoming.contains_key(&p.start))
                    .map(|p| p.end)
                    .collect();
                out.push(SourceRow {
                    depth: 0,
                    origins,
                    text: format!("{} = phi({args})", label(phi.output)),
                });
            }
            context.assignments(&mut out, n, 0);
            out.push(exit(n, &addresses, &floats));
        }
        out
    }
}
