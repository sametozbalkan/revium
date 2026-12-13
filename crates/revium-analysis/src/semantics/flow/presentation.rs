use super::*;

fn name(value: Use) -> String {
    match value {
        Use::Input(s) => format!("in.{}", display::slot(s)),
        Use::Def(id) => format!("v{id}"),
    }
}
// An incoming register has only a word projection at a word join.
fn incoming(value: Use) -> String {
    match value {
        Use::Input(_) => format!("low32({})", name(value)),
        Use::Def(_) => name(value),
    }
}
fn label(b: Binding) -> String {
    let ty = match b.ty {
        Type::Word32 => "u32",
        Type::Address64 => "address64",
        Type::Bool => "bool",
    };
    format!("v{}: {ty}", b.id)
}
fn row(depth: usize, source: Span, text: String) -> SourceRow {
    SourceRow {
        text,
        depth,
        origins: vec![source],
    }
}
fn assignments(out: &mut Vec<SourceRow>, n: &Node, depth: usize) {
    let start = out.len();
    if let Some(span) = n.marker {
        out.push(row(depth, span, "entry_marker()".into()));
    }
    let mut stores = Map::new();
    for a in &n.body {
        let expr = display::expression(a.expr, name);
        let mut line = row(depth, a.source, format!("{} = {expr}", label(a.output)));
        if matches!(a.expr, Op::Store32 { .. }) {
            stores.insert(a.output.id, a.source);
        }
        if let Op::Reload {
            source: Use::Def(id),
            ..
        } = a.expr
            && let Some(span) = stores.get(&id)
        {
            line.origins.push(*span);
        }
        out.push(line);
    }
    if !n.padding.is_empty() {
        out.extend(n.padding.iter().map(|&s| row(depth, s, "nop()".into())));
        out[start..].sort_by_key(|r| r.origins[0].va);
    }
}
fn exit(n: &Node, addresses: &Set<usize>) -> SourceRow {
    let text = match n.exit {
        Exit::If { condition, yes, no } => {
            format!("if {} goto {yes:#x} else goto {no:#x}", name(condition))
        }
        Exit::Next(v) => format!("goto {v:#x}"),
        Exit::Return(None) => "return".into(),
        Exit::Return(Some(v)) => {
            let reg = if matches!(v, Use::Def(id) if addresses.contains(&id)) {
                "rax"
            } else {
                "eax"
            };
            format!("return    // {reg} at exit = {}", name(v))
        }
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
    pub body: &'a Node,
    pub tail: &'a Node,
    pub condition: Use,
    pub exit_on_true: bool,
    pub copies: Vec<(Binding, Use, Use)>,
}

impl Program {
    pub(super) fn post_test(&self) -> Option<Loop<'_>> {
        let [entry, body, tail] = self.nodes.as_slice() else {
            return None;
        };
        let Exit::If { condition, yes, no } = body.exit else {
            return None;
        };
        if entry.exit != Exit::Next(body.start)
            || !matches!(tail.exit, Exit::Return(_))
            || !((yes == tail.start && no == body.start) || (yes == body.start && no == tail.start))
        {
            return None;
        }
        let mut copies = vec![];
        for p in &body.phis {
            copies.push((
                p.output,
                *p.incoming.get(&entry.start)?,
                *p.incoming.get(&body.start)?,
            ));
        }
        Some(Loop {
            entry,
            body,
            tail,
            condition,
            exit_on_true: yes == tail.start,
            copies,
        })
    }
    pub fn has_loop(&self) -> bool {
        self.nodes
            .iter()
            .any(|n| matches!(n.exit,Exit::If{yes,no,..} if yes==n.start || no==n.start))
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
        let mut out = vec![];
        let addresses = self
            .nodes
            .iter()
            .flat_map(|n| {
                n.phis
                    .iter()
                    .map(|p| p.output)
                    .chain(n.body.iter().map(|a| a.output))
            })
            .filter_map(|b| (b.ty == Type::Address64).then_some(b.id))
            .collect();
        if structured && let Some(plan) = self.post_test() {
            assignments(&mut out, plan.entry, 0);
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
            assignments(&mut out, plan.body, 1);
            let neg = if plan.exit_on_true { "" } else { "!" };
            out.push(row(
                1,
                plan.body.end,
                format!("if {neg}{} {{", name(plan.condition)),
            ));
            assignments(&mut out, plan.tail, 2);
            let mut ret = exit(plan.tail, &addresses);
            ret.depth = 2;
            out.push(ret);
            out.push(row(1, plan.body.end, "}".into()));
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
                out.push(row(1, plan.body.end, format!("({lhs}) = ({rhs})")));
            }
            out.push(row(0, plan.body.end, "}".into()));
            return out;
        }
        if structured && let Some(d) = self.diamond() {
            assignments(&mut out, d.head, 0);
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
                assignments(&mut out, arm, 1);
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
            assignments(&mut out, d.join, 0);
            out.push(exit(d.join, &addresses));
            return out;
        }
        for n in &self.nodes {
            if self.nodes.len() > 1 {
                out.push(row(
                    0,
                    n.marker
                        .into_iter()
                        .chain(n.padding.first().copied())
                        .chain(n.body.first().map(|a| a.source))
                        .min_by_key(|s| s.va)
                        .unwrap_or(n.end),
                    format!("block {:#x}", n.start),
                ));
            }
            for phi in &n.phis {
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
            assignments(&mut out, n, 0);
            out.push(exit(n, &addresses));
        }
        out
    }
}
