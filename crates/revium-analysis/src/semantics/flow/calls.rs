//! Expand a straight-line sequence of direct, register-only leaves while
//! preserving the listing's original edges.
use super::*;

const MAX_CALLS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Call {
    pub site: Span,
    pub target: u64,
    pub resume: u64,
    pub leave: Span,
}

fn pure(raw: Op<Slot>, output: Option<Slot>) -> bool {
    let register = |s: Slot| s.0 <= ZF.0 && s != Slot(4);
    let mut allowed = output.is_none_or(register)
        && !matches!(
            raw,
            Op::Store32 { .. }
                | Op::Reload { .. }
                | Op::StackInput { .. }
                | Op::Field64 { .. }
                | Op::WriteField64 { .. }
                | Op::WriteField32 { .. }
                | Op::Field32 { .. }
                | Op::NarrowField { .. }
                | Op::TableByte { .. }
                | Op::TableWord { .. }
                | Op::SignedField { .. }
                | Op::Quotient32(..)
                | Op::ScaleRemainder(..)
                | Op::BorrowBranch { .. }
                | Op::ReadLe32 { .. }
                | Op::ReadRip32 { .. }
                | Op::ReadRip64 { .. }
                | Op::FieldEqualImmSignedOff { .. }
                | Op::Address64(_)
                | Op::Opaque(_)
                | Op::Jump(_)
                | Op::Branch { .. }
                | Op::ResultBranch { .. }
        );
    raw.map(|s| allowed &= register(s));
    allowed
}

pub(super) fn identify(graph: &Structure, traces: &Map<u64, Trace>) -> Result<Vec<Call>> {
    let count = graph.edges.iter().filter(|e| e.kind == Kind::Call).count();
    if count == 0 {
        ensure!(graph.functions.len() == 1, "multiple candidates");
        return Ok(vec![]);
    }
    ensure!(count <= MAX_CALLS, "at most four direct arithmetic leaves");
    ensure!(
        graph.functions.len() == count + 1
            && graph.functions.contains_key(&graph.root)
            && graph.blocks.len() == 2 * count + 1,
        "requires distinct direct arithmetic leaves in a straight-line caller"
    );
    let blocks: Map<_, _> = graph.blocks.iter().map(|b| (b.start, b)).collect();
    let mut visited = Set::new();
    let mut visit = |start, owner| -> Result<&Trace> {
        if !visited.insert(start) {
            return Err(diagnostics::stop_at(
                start,
                "recursive or shared call block",
            ));
        }
        let b = blocks
            .get(&start)
            .ok_or_else(|| diagnostics::stop_at(start, "missing call block"))?;
        if b.owners != Set::from([owner]) {
            return Err(diagnostics::stop_at(start, "ambiguous function ownership"));
        }
        let t = traces
            .get(&start)
            .ok_or_else(|| diagnostics::stop_at(start, "no call trace"))?;
        if t.skipped != 0
            || !t.steps.last().is_some_and(|s| s.source.va == b.last)
            || !contiguous(start, t.steps.iter().map(|s| s.source))
        {
            return Err(diagnostics::stop_at(
                start,
                "callee or caller has unknown, stack or memory effects",
            ));
        }
        if let Some(bad) = t.steps.iter().find(|s| !pure(s.raw, s.destination)) {
            return Err(diagnostics::stop_at(
                bad.source.va,
                "callee or caller has unknown, stack or memory effects",
            ));
        }
        Ok(t)
    };
    let mut calls = Vec::with_capacity(count);
    let mut start = graph.root;
    for _ in 0..count {
        let caller = visit(start, graph.root)?;
        let last = caller
            .steps
            .last()
            .ok_or_else(|| diagnostics::stop_at(start, "empty caller"))?;
        let Op::DirectCall(target) = last.raw else {
            return Err(diagnostics::stop_at(
                last.source.va,
                "nonlinear caller or indirect call",
            ));
        };
        let resume = last
            .source
            .va
            .checked_add(last.source.len.into())
            .ok_or_else(|| diagnostics::stop_at(last.source.va, "invalid continuation"))?;
        if target == resume || !graph.functions.contains_key(&target) {
            return Err(diagnostics::stop_at(last.source.va, "invalid leaf entry"));
        }
        let leaf = visit(target, target)?;
        let leave = leaf
            .steps
            .last()
            .ok_or_else(|| diagnostics::stop_at(target, "empty leaf"))?;
        if leave.raw != Op::Return {
            return Err(diagnostics::stop_at(
                leave.source.va,
                "callee is not a returning leaf",
            ));
        }
        if !leaf.steps.iter().any(|s| s.destination == Some(Slot(0))) {
            return Err(diagnostics::stop_at(
                leave.source.va,
                "no observed leaf result",
            ));
        }
        calls.push(Call {
            site: last.source,
            target,
            resume,
            leave: leave.source,
        });
        start = resume;
    }
    let tail = visit(start, graph.root)?;
    if !tail.steps.last().is_some_and(|s| s.raw == Op::Return) {
        let site = tail.steps.last().map_or(start, |s| s.source.va);
        return Err(diagnostics::stop_at(site, "missing caller return"));
    }
    Ok(calls)
}

fn contiguous(start: u64, spans: impl IntoIterator<Item = Span>) -> bool {
    let mut next = start;
    for span in spans {
        if span.va != next || !(1..=15).contains(&span.len) {
            return false;
        }
        let Some(end) = next.checked_add(span.len.into()) else {
            return false;
        };
        next = end;
    }
    true
}

impl Program {
    /// Direct calls in execution order in the verified region.
    pub fn calls(&self) -> impl Iterator<Item = &Call> {
        self.call.iter().chain(&self.extra_calls)
    }

    pub(super) fn validate_call(&self) -> Result<()> {
        if self.call.is_none() {
            ensure!(self.extra_calls.is_empty(), "missing first call");
            return Ok(());
        }
        let count = self.calls().count();
        ensure!(
            count <= MAX_CALLS && self.nodes.len() == 2 * count + 1,
            "invalid call shape"
        );
        for (i, call) in self.calls().enumerate() {
            let caller = &self.nodes[2 * i];
            let leaf = &self.nodes[2 * i + 1];
            let next = &self.nodes[2 * i + 2];
            ensure!(
                caller.end == call.site
                    && caller.exit == Exit::Next(call.target)
                    && leaf.start == call.target
                    && leaf.end == call.leave
                    && leaf.exit == Exit::Next(call.resume)
                    && next.start == call.resume
                    && call.site.va.checked_add(call.site.len.into()) == Some(call.resume)
                    && leaf.body.iter().any(|a| a.output.slot == Slot(0)),
                "invalid call boundaries"
            );
        }
        ensure!(
            matches!(self.nodes.last().unwrap().exit, Exit::Return(Some(_))),
            "missing caller result"
        );
        let mut ends = Map::new();
        for n in &self.nodes {
            let mut spans: Vec<_> = n
                .marker
                .into_iter()
                .chain(n.padding.iter().copied())
                .chain(n.frame.iter().map(|(s, _, _)| *s))
                .chain(n.body.iter().map(|a| a.source))
                .collect();
            spans.sort_unstable_by_key(|s| s.va);
            spans.push(n.end);
            ensure!(
                n.phis.is_empty()
                    && n.marker.is_none_or(|s| s.va == n.start)
                    && contiguous(n.start, spans),
                "invalid straight-line call block"
            );
            ends.insert(n.start, n.end.va + u64::from(n.end.len));
        }
        ensure!(
            ends.iter()
                .zip(ends.keys().skip(1))
                .all(|((_, end), next)| end <= next),
            "overlapping call blocks"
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
