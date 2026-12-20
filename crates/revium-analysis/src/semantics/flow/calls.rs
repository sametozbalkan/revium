//! Expand exactly one direct, register-only leaf while preserving original graph edges.
use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Call {
    pub site: Span,
    pub target: u64,
    pub resume: u64,
    pub leave: Span,
}

fn pure(raw: Op<Slot>, output: Option<Slot>) -> bool {
    let mut allowed = output != Some(Slot(4))
        && !matches!(
            raw,
            Op::Store32 { .. }
                | Op::Reload { .. }
                | Op::StackInput { .. }
                | Op::Field32 { .. }
                | Op::NarrowField { .. }
                | Op::TableByte { .. }
                | Op::Quotient32(..)
                | Op::ReadLe32 { .. }
                | Op::Address64(_)
                | Op::Opaque(_)
                | Op::Jump(_)
                | Op::Branch { .. }
                | Op::ResultBranch { .. }
        );
    raw.map(|s| allowed &= s != Slot(4));
    allowed
}

pub(super) fn identify(graph: &Structure, traces: &Map<u64, Trace>) -> Result<Option<Call>> {
    let mut calls = graph.edges.iter().filter(|e| e.kind == Kind::Call);
    let Some(edge) = calls.next() else {
        ensure!(graph.functions.len() == 1, "multiple candidates");
        return Ok(None);
    };
    ensure!(
        calls.next().is_none() && graph.functions.len() == 2 && graph.blocks.len() == 3,
        "requires one direct arithmetic leaf"
    );
    let target = edge.to.context("indirect call")?;
    let caller = traces.get(&graph.root).context("no caller")?;
    let last = caller.steps.last().context("empty caller")?;
    ensure!(
        last.source.va == edge.from && last.raw == Op::DirectCall(target),
        "invalid direct call"
    );
    let resume = edge
        .from
        .checked_add(last.source.len.into())
        .context("invalid continuation")?;
    ensure!(
        target != graph.root && target != resume && graph.functions.contains_key(&target),
        "recursive or shared call"
    );
    for b in &graph.blocks {
        let owner = if b.start == target {
            target
        } else {
            graph.root
        };
        ensure!(
            b.owners == Set::from([owner]),
            "ambiguous function ownership"
        );
        let t = traces.get(&b.start).context("no trace")?;
        ensure!(
            t.skipped == 0 && t.steps.iter().all(|s| pure(s.raw, s.destination)),
            "callee or caller has unknown, stack or memory effects"
        );
        if b.start != graph.root {
            ensure!(
                t.steps.last().is_some_and(|s| s.raw == Op::Return),
                "nonlinear call region"
            );
        }
    }
    let leaf = traces.get(&target).context("missing leaf")?;
    ensure!(
        leaf.steps.iter().any(|s| s.destination == Some(Slot(0))),
        "no observed leaf result"
    );
    ensure!(traces.contains_key(&resume), "missing continuation");
    Ok(Some(Call {
        site: last.source,
        target,
        resume,
        leave: leaf.steps.last().context("empty leaf")?.source,
    }))
}

impl Program {
    pub(super) fn validate_call(&self) -> Result<()> {
        let Some(call) = self.call else { return Ok(()) };
        let [caller, leaf, tail] = self.nodes.as_slice() else {
            bail!("invalid call shape")
        };
        ensure!(
            caller.end == call.site
                && caller.exit == Exit::Next(call.target)
                && leaf.start == call.target
                && leaf.end == call.leave
                && leaf.exit == Exit::Next(call.resume)
                && tail.start == call.resume
                && call.site.va.checked_add(call.site.len.into()) == Some(call.resume)
                && matches!(tail.exit, Exit::Return(Some(_)))
                && leaf.body.iter().any(|a| a.output.slot == Slot(0)),
            "invalid call boundaries"
        );
        let defs: Map<_, _> = self
            .nodes
            .iter()
            .flat_map(|n| &n.body)
            .map(|a| (a.output.id, a.output.slot))
            .collect();
        for a in self.nodes.iter().flat_map(|n| &n.body) {
            let raw = a.expr.map(|v| match v {
                Use::Input(r) => r,
                Use::Def(i) => defs[&i],
            });
            ensure!(pure(raw, Some(a.output.slot)), "unexpected call effect");
        }
        Ok(())
    }
}
