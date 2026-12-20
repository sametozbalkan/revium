//! Closed paths with two returns, or a zero-trip guard and one back edge.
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
