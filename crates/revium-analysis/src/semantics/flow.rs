//! Source-linked SSA for a closed region with at most one post-test loop. Retain local traces
//! on every failure. In particular a missing path is never a constant.
use super::{
    Op, Slot, Span, Trace, display,
    ir::ZF,
    stack::{COUNT, Slots},
};
use crate::structure::{Kind, Structure};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Flow {
    Ready(Program),
    Partial(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Type {
    Word32,
    Bool,
    Address64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Use {
    Input(Slot),
    Def(usize),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub id: usize,
    pub ty: Type,
    pub slot: Slot,
}
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Phi {
    pub output: Binding,
    pub incoming: Map<u64, Use>,
}
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assign {
    pub output: Binding,
    pub source: Span,
    pub expr: Op<Use>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Exit {
    Next(u64),
    If { condition: Use, yes: u64, no: u64 },
    Return(Option<Use>),
}
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub padding: Vec<Span>,
    pub marker: Option<Span>,
    pub start: u64,
    pub dominators: Set<u64>,
    pub phis: Vec<Phi>,
    pub body: Vec<Assign>,
    pub exit: Exit,
    pub end: Span,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    pub nodes: Vec<Node>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SourceRow {
    pub text: String,
    pub origins: Vec<Span>,
    pub depth: usize,
}

impl Flow {
    pub(super) fn derive(graph: &Structure, traces: &Map<u64, Trace>) -> Self {
        match Program::build(graph, traces) {
            Ok(program) => Self::Ready(program),
            Err(reason) => Self::Partial(reason.to_string()),
        }
    }
}

impl Exit {
    fn successors(self) -> Vec<u64> {
        match self {
            Self::Next(va) => vec![va],
            Self::If { yes, no, .. } => vec![yes, no],
            Self::Return(_) => vec![],
        }
    }
}

fn intersection(parents: &Set<u64>, nodes: &[Node], index: &Map<u64, usize>) -> Result<Set<u64>> {
    let mut common = None::<Set<u64>>;
    for p in parents {
        let dom = &nodes[*index.get(p).context("predecessor not resolved")?].dominators;
        if let Some(ref mut set) = common {
            set.retain(|va| dom.contains(va));
        } else {
            common = Some(dom.clone())
        }
    }
    Ok(common.unwrap_or_default())
}

fn infer(expr: Op<Use>) -> Result<Type> {
    match expr {
        Op::Equal32(..) | Op::MaskedZero(..) => Ok(Type::Bool),
        Op::ScaledAdd(_, _, 1 | 2 | 4 | 8, _) => Ok(Type::Word32),
        Op::Address64(_) => Ok(Type::Address64),
        Op::ReadLe32 { .. }
        | Op::Copy32(_)
        | Op::Constant32(_)
        | Op::Add32(..)
        | Op::AddImmediate(..)
        | Op::Store32 { .. }
        | Op::Reload { .. }
        | Op::Sub32(..)
        | Op::Xor32(..) => Ok(Type::Word32),
        _ => bail!("unsupported value expression"),
    }
}

// Removing a self edge for scheduling is sound only after proving this shape.
// The removed edge still participates in every loop-carried value check.
fn loop_header(parents: &mut Map<u64, Set<u64>>, root: u64) -> Result<Option<u64>> {
    let Some(header) = parents
        .iter()
        .find_map(|(&v, p)| p.contains(&v).then_some(v))
    else {
        return Ok(None);
    };
    ensure!(
        root != header
            && parents[&header].len() >= 2
            && parents.iter().all(|(&v, p)| v == header || !p.contains(&v))
            && parents
                .iter()
                .any(|(&v, p)| v != header && p.contains(&header)),
        "unsupported cyclic region"
    );
    parents.get_mut(&header).unwrap().remove(&header);
    Ok(Some(header))
}

impl Program {
    fn build(graph: &Structure, traces: &Map<u64, Trace>) -> Result<Self> {
        ensure!(
            graph.blocks.len() <= 128 && graph.lines.len() <= 512,
            "region exceeds 128 blocks or 512 instructions"
        );
        ensure!(graph.gaps.is_empty(), "missing target");
        ensure!(graph.functions.len() == 1, "multiple candidates or calls");
        let mut parents: Map<_, Set<u64>> =
            graph.blocks.iter().map(|b| (b.start, Set::new())).collect();
        let mut children = Map::new();
        for b in &graph.blocks {
            let t = traces.get(&b.start).context("trace missing")?;
            ensure!(t.valid(), "invalid trace");
            let last = t.steps.last().context("empty trace")?;
            ensure!(
                !matches!(last.raw, Op::Opaque(_)),
                "opaque effect at {:#x}",
                last.source.va
            );
            let edges = graph
                .outgoing(b.last)
                .filter(|e| e.kind != Kind::Data)
                .map(|e| (e.kind, e.to))
                .collect::<Vec<_>>();
            let expected = match last.raw {
                Op::Return => vec![],
                Op::Jump(v) => vec![(Kind::Jump, Some(v))],
                Op::Branch { taken, other, .. } => {
                    ensure!(taken != other, "both guarded edges target the same block");
                    vec![(Kind::Taken, Some(taken)), (Kind::Next, Some(other))]
                }
                _ => vec![(Kind::Next, b.last.checked_add(last.source.len as u64))],
            };
            ensure!(
                expected.len() == edges.len() && expected.iter().all(|pair| edges.contains(pair)),
                "control edges disagree with block terminator"
            );
            let mut targets = vec![];
            for (_, dst) in expected {
                let va = dst.context("unresolved destination")?;
                parents
                    .get_mut(&va)
                    .context("target is not a leader")?
                    .insert(b.start);
                targets.push(va);
            }
            children.insert(b.start, targets);
        }
        ensure!(
            parents.get(&graph.root).is_some_and(Set::is_empty),
            "cycle at entry"
        );
        let header = loop_header(&mut parents, graph.root)?;
        let mut todo = Set::from([graph.root]);
        let mut nodes = vec![];
        let mut index = Map::new();
        let mut outputs = Map::<u64, [Use; COUNT]>::new();
        let mut bindings = Vec::<Binding>::new();
        while let Some(start) = todo.pop_first() {
            let preds = &parents[&start];
            let mut dominators = intersection(preds, &nodes, &index)?;
            dominators.insert(start);
            let mut state: [Use; COUNT] = std::array::from_fn(|i| Use::Input(Slot(i as u8)));
            let mut phis = vec![];
            let carried = |i: usize| {
                header == Some(start)
                    && traces[&start]
                        .steps
                        .iter()
                        .any(|s| s.destination == Some(Slot(i as u8)))
            };
            for (i, value) in state.iter_mut().enumerate().take(16) {
                let incoming: Map<_, _> = preds.iter().map(|p| (*p, outputs[p][i])).collect();
                let Some(&first) = incoming.values().next() else {
                    continue;
                };
                if !carried(i) && incoming.values().all(|v| *v == first) {
                    *value = first;
                    continue;
                }
                let ty = |v: &Use| match v {
                    Use::Input(_) => Type::Word32,
                    Use::Def(id) => bindings[*id].ty,
                };
                ensure!(
                    incoming.values().all(|v| ty(v) == ty(&first)),
                    "incompatible join types"
                );
                ensure!(
                    header != Some(start) || ty(&first) == Type::Word32,
                    "unsupported address recurrence"
                );
                let output = Binding {
                    id: bindings.len(),
                    slot: Slot(i as u8),
                    ty: ty(&first),
                };
                *value = Use::Def(output.id);
                bindings.push(output);
                phis.push(Phi { output, incoming });
            }
            let mut flag = None;
            let mut body = vec![];
            let mut marker = None;
            let mut padding = vec![];
            let trace = &traces[&start];
            let end = trace.steps.last().context("missing terminator")?.source;
            let mut exit = None;
            for step in &trace.steps {
                match step.raw {
                    Op::Padding => padding.push(step.source),
                    Op::EntryMarker => {
                        ensure!(step.source.va == graph.root, "unexpected entry");
                        marker = Some(step.source);
                    }
                    Op::Branch {
                        taken,
                        other,
                        on_equal,
                        ..
                    } => {
                        let (yes, no) = if on_equal {
                            (taken, other)
                        } else {
                            (other, taken)
                        };
                        exit = Some(Exit::If {
                            condition: flag.context("unknown zero flag")?,
                            yes,
                            no,
                        });
                    }
                    Op::Return => {
                        exit = Some(Exit::Return(match state[0] {
                            Use::Input(_) => None,
                            v => Some(v),
                        }))
                    }
                    Op::Jump(va) => exit = Some(Exit::Next(va)),
                    Op::Opaque(_) => bail!("opaque path"),
                    raw => {
                        let slot = step.destination.context("missing output")?;
                        let mut valid = true;
                        let expr = raw.map(|s| {
                            state.get(s.0 as usize).copied().unwrap_or_else(|| {
                                valid = false;
                                Use::Input(s)
                            })
                        });
                        ensure!(valid, "unknown register");
                        let output = Binding {
                            id: bindings.len(),
                            slot,
                            ty: infer(expr)?,
                        };
                        let value = Use::Def(output.id);
                        if raw.flags_unknown() {
                            flag = None;
                        }
                        if slot == ZF {
                            flag = Some(value)
                        } else {
                            *state
                                .get_mut(slot.0 as usize)
                                .context("invalid destination")? = value;
                        }
                        bindings.push(output);
                        body.push(Assign {
                            output,
                            source: step.source,
                            expr,
                        });
                    }
                }
            }
            let exit = exit
                .or_else(|| children[&start].first().copied().map(Exit::Next))
                .context("missing exit")?;
            if header == Some(start) {
                for phi in &mut phis {
                    phi.incoming
                        .insert(start, state[phi.output.slot.0 as usize]);
                }
            }
            outputs.insert(start, state);
            index.insert(start, nodes.len());
            nodes.push(Node {
                padding,
                marker,
                start,
                dominators,
                phis,
                body,
                exit,
                end,
            });
            for next in &children[&start] {
                if *next != start && parents[next].iter().all(|p| index.contains_key(p)) {
                    todo.insert(*next);
                }
            }
        }
        ensure!(nodes.len() == parents.len(), "cycle or disconnected region");
        let result = Self { nodes };
        result.validate()?;
        Ok(result)
    }

    // Check uses independently against the end of their predecessor, never
    // against a sibling branch or a future definition in the current block.
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.nodes.is_empty(), "empty program");
        let mut parents: Map<_, Set<u64>> =
            self.nodes.iter().map(|n| (n.start, Set::new())).collect();
        ensure!(parents.len() == self.nodes.len(), "duplicate block");
        for n in &self.nodes {
            for to in n.exit.successors() {
                ensure!(
                    parents
                        .get_mut(&to)
                        .context("missing successor")?
                        .insert(n.start),
                    "duplicate predecessor"
                );
            }
        }
        let header = loop_header(&mut parents, self.nodes[0].start)?;
        let mut definitions = Map::<usize, (u64, Binding)>::new();
        let mut outputs = Map::<u64, [Use; COUNT]>::new();
        let mut index = Map::new();
        for (i, n) in self.nodes.iter().enumerate() {
            let pred = &parents[&n.start];
            ensure!(pred.is_empty() == (i == 0), "bad entry");
            let mut dom = intersection(pred, &self.nodes, &index)?;
            dom.insert(n.start);
            ensure!(dom == n.dominators, "invalid dominators");
            let check = |v: Use,
                         at: &Set<u64>,
                         defs: &Map<usize, (u64, Binding)>|
             -> Result<(Slot, Type)> {
                match v {
                    Use::Input(r) => {
                        ensure!(r.0 < 16, "invalid input");
                        Ok((r, Type::Word32))
                    }
                    Use::Def(id) => {
                        let (owner, def) = defs.get(&id).context("undefined value")?;
                        ensure!(at.contains(owner), "non-dominating definition");
                        Ok((def.slot, def.ty))
                    }
                }
            };
            let mut state: [Use; COUNT] = std::array::from_fn(|i| Use::Input(Slot(i as u8)));
            if let Some(first) = pred.first() {
                state = outputs[first];
            }
            let mut slots = Set::new();
            let recurring = Some(n.start) == header;
            let mut all_pred = pred.clone();
            if recurring {
                all_pred.insert(n.start);
            }
            let entry_state = state;
            for p in &n.phis {
                ensure!(
                    p.output.slot.0 < 16
                        && slots.insert(p.output.slot.0)
                        && all_pred.len() >= 2
                        && p.incoming.keys().eq(all_pred.iter()),
                    "invalid phi predecessors"
                );
                let slot = p.output.slot.0 as usize;
                for (from, v) in &p.incoming {
                    if *from == n.start {
                        continue;
                    }
                    ensure!(outputs[from][slot] == *v, "stale phi input");
                    ensure!(
                        check(*v, &self.nodes[index[from]].dominators, &definitions)?
                            == (p.output.slot, p.output.ty),
                        "invalid phi type or slot"
                    );
                }
                state[slot] = Use::Def(p.output.id);
                ensure!(
                    definitions
                        .insert(p.output.id, (n.start, p.output))
                        .is_none(),
                    "duplicate definition"
                );
            }
            for parent in pred {
                for (i, item) in outputs[parent].iter().enumerate() {
                    ensure!(
                        slots.contains(&(i as u8)) || *item == state[i],
                        "missing merge"
                    );
                }
            }
            let mut zf = None;
            let mut stack = Slots::default();
            for ins in &n.body {
                let mut operands = vec![];
                ins.expr.map(|v| operands.push(v));
                for v in operands {
                    let (slot, ty) = check(v, &dom, &definitions)?;
                    ensure!(
                        ty != Type::Bool && state.get(slot.0 as usize) == Some(&v),
                        "stale or non-word operand"
                    );
                }
                let raw = ins.expr.map(|v| match v {
                    Use::Input(r) => r,
                    Use::Def(id) => definitions[&id].1.slot,
                });
                ensure!(
                    self.nodes.len() == 1 || !matches!(raw, Op::Store32 { .. } | Op::Reload { .. }),
                    "stack state outside a single block"
                );
                ensure!(
                    stack.accept(raw, Some(ins.output.slot), ins.output.id),
                    "invalid memory use"
                );
                ensure!(
                    infer(ins.expr)? == ins.output.ty
                        && (ins.output.slot == ZF) == (ins.output.ty == Type::Bool),
                    "incorrect type"
                );
                let value = Use::Def(ins.output.id);
                if ins.expr.flags_unknown() {
                    zf = None;
                }
                if ins.output.slot == ZF {
                    zf = Some(value);
                } else {
                    *state
                        .get_mut(ins.output.slot.0 as usize)
                        .context("invalid slot")? = value;
                }
                ensure!(
                    definitions
                        .insert(ins.output.id, (n.start, ins.output))
                        .is_none(),
                    "duplicate definition"
                );
            }
            if recurring {
                for (i, current) in state.iter().enumerate().take(16) {
                    ensure!(
                        *current == entry_state[i] || slots.contains(&(i as u8)),
                        "missing recurrence"
                    );
                }
                for phi in &n.phis {
                    let out = phi.output;
                    let v = state[out.slot.0 as usize];
                    ensure!(
                        v == phi.incoming[&n.start]
                            && v != Use::Def(out.id)
                            && check(v, &dom, &definitions)? == (out.slot, Type::Word32)
                            && out.ty == Type::Word32,
                        "invalid loop input"
                    );
                }
            }
            match n.exit {
                Exit::If { condition, .. } => ensure!(
                    Some(condition) == zf
                        && check(condition, &dom, &definitions)? == (ZF, Type::Bool),
                    "invalid condition"
                ),
                Exit::Return(Some(v)) => ensure!(
                    v == state[0] && check(v, &dom, &definitions)?.0 == Slot(0),
                    "invalid exit observation"
                ),
                _ => (),
            }
            outputs.insert(n.start, state);
            index.insert(n.start, i);
        }
        Ok(())
    }
}

mod presentation;
#[cfg(test)]
mod tests;
