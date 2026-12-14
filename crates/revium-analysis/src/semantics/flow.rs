//! Source-linked SSA for a closed region with at most one natural loop. Retain local traces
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
        Op::Equal32(..) | Op::MaskedZero(..) | Op::Test32(..) | Op::IsZero(..) => Ok(Type::Bool),
        Op::ScaledAdd(_, _, 1 | 2 | 4 | 8, _) => Ok(Type::Word32),
        Op::Address64(_) => Ok(Type::Address64),
        Op::ReadLe32 { .. }
        | Op::Copy32(_)
        | Op::Constant32(_)
        | Op::Add32(..)
        | Op::AddImmediate(..)
        | Op::SubImmediate(..)
        | Op::Multiply(..)
        | Op::AndImmediate(..)
        | Op::ShiftLeft(_, 0..=31)
        | Op::ShiftRight(_, 0..=31)
        | Op::Store32 { .. }
        | Op::Reload { .. }
        | Op::Sub32(..)
        | Op::Xor32(..) => Ok(Type::Word32),
        _ => bail!("unsupported value expression"),
    }
}

mod cycle;
mod inputs;
pub use inputs::InputHint;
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
                Op::Branch { taken, other, .. } | Op::ResultBranch { taken, other, .. } => {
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
        let cycle = cycle::schedule(&mut parents, graph.root)?;
        let header = cycle.as_ref().map(|c| c.header);
        let mut written = Set::new();
        if let Some(c) = &cycle {
            for start in &c.members {
                written.extend(
                    traces[start]
                        .steps
                        .iter()
                        .filter_map(|s| s.destination.map(|r| r.0)),
                );
            }
        }
        let mut todo = Set::from([graph.root]);
        let mut nodes = vec![];
        let mut index = Map::new();
        let mut outputs = Map::<u64, [Use; COUNT]>::new();
        let mut memory = Map::new();
        let mut bindings = Vec::<Binding>::new();
        while let Some(start) = todo.pop_first() {
            let preds = &parents[&start];
            let mut dominators = intersection(preds, &nodes, &index)?;
            dominators.insert(start);
            let mut state: [Use; COUNT] = std::array::from_fn(|i| Use::Input(Slot(i as u8)));
            let mut stack = Slots::merge(preds.iter().map(|p| &memory[p]));
            if let Some(first) = preds.first() {
                state[17..].copy_from_slice(&outputs[first][17..]);
            }
            let mut phis = vec![];
            let carried = |i: usize| header == Some(start) && written.contains(&(i as u8));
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
                    Op::ResultBranch {
                        word,
                        taken,
                        other,
                        on_equal,
                    } => {
                        let output = Binding {
                            id: bindings.len(),
                            slot: ZF,
                            ty: Type::Bool,
                        };
                        let condition = Use::Def(output.id);
                        bindings.push(output);
                        body.push(Assign {
                            output,
                            source: step.source,
                            expr: Op::IsZero(state[word.0 as usize]),
                        });
                        let (yes, no) = if on_equal {
                            (taken, other)
                        } else {
                            (other, taken)
                        };
                        exit = Some(Exit::If { condition, yes, no });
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
                        let raw = match raw {
                            Op::StackInput { offset, width } => {
                                let (base, _) = stack
                                    .load(offset, width)
                                    .context("no common stack definition")?;
                                Op::Reload {
                                    offset,
                                    width,
                                    base,
                                    source: super::stack::slot(base)
                                        .context("invalid stack offset")?,
                                }
                            }
                            other => other,
                        };
                        ensure!(
                            cycle.is_none()
                                || !matches!(raw, Op::Store32 { .. } | Op::Reload { .. }),
                            "stack state in a loop region"
                        );
                        ensure!(
                            stack.accept(raw, Some(slot), bindings.len()),
                            "ambiguous stack access"
                        );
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
            memory.insert(start, stack);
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
                if !index.contains_key(next) && parents[next].iter().all(|p| index.contains_key(p))
                {
                    todo.insert(*next);
                }
            }
        }
        ensure!(nodes.len() == parents.len(), "cycle or disconnected region");
        if let Some(c) = cycle {
            for phi in &mut nodes[index[&c.header]].phis {
                phi.incoming
                    .insert(c.latch, outputs[&c.latch][phi.output.slot.0 as usize]);
            }
        }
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
        let cycle = cycle::schedule(&mut parents, self.nodes[0].start)?;
        let mut definitions = Map::<usize, (u64, Binding)>::new();
        let mut outputs = Map::<u64, [Use; COUNT]>::new();
        let mut index = Map::new();
        let mut memory = Map::new();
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
            let back = cycle
                .as_ref()
                .filter(|c| c.header == n.start)
                .map(|c| c.latch);
            let mut all_pred = pred.clone();
            all_pred.extend(back);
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
                    if Some(*from) == back {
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
                for (i, item) in outputs[parent].iter().take(16).enumerate() {
                    ensure!(
                        slots.contains(&(i as u8)) || *item == state[i],
                        "missing merge"
                    );
                }
            }
            let mut zf = None;
            let mut stack = Slots::merge(pred.iter().map(|p| &memory[p]));
            for (pos, ins) in n.body.iter().enumerate() {
                if let Op::IsZero(v) = ins.expr {
                    ensure!(
                        pos > 0
                            && pos + 1 == n.body.len()
                            && matches!(n.body[pos - 1].expr, Op::SubImmediate(..))
                            && v == Use::Def(n.body[pos - 1].output.id)
                            && matches!(n.exit,Exit::If{condition,..} if condition==Use::Def(ins.output.id)),
                        "invalid arithmetic guard"
                    );
                }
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
                    cycle.is_none() || !matches!(raw, Op::Store32 { .. } | Op::Reload { .. }),
                    "stack state in a loop region"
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
            memory.insert(n.start, stack);
            outputs.insert(n.start, state);
            index.insert(n.start, i);
        }
        if let Some(c) = cycle {
            let header = &self.nodes[index[&c.header]];
            let latch = &self.nodes[index[&c.latch]];
            ensure!(
                latch.dominators.contains(&c.header),
                "non-dominating header"
            );
            let phis: Set<_> = header.phis.iter().map(|p| p.output.slot.0).collect();
            for n in self.nodes.iter().filter(|n| c.members.contains(&n.start)) {
                for ins in &n.body {
                    ensure!(
                        ins.output.slot == ZF || phis.contains(&ins.output.slot.0),
                        "missing recurrence"
                    );
                }
            }
            for phi in &header.phis {
                let out = phi.output;
                let v = outputs[&c.latch][out.slot.0 as usize];
                let Use::Def(id) = v else {
                    bail!("missing loop definition")
                };
                let (owner, b) = definitions.get(&id).context("missing loop value")?;
                ensure!(
                    v == phi.incoming[&c.latch]
                        && id != out.id
                        && latch.dominators.contains(owner)
                        && b.slot == out.slot
                        && b.ty == Type::Word32
                        && out.ty == Type::Word32,
                    "invalid loop input"
                );
            }
        }
        Ok(())
    }
}

mod presentation;
#[cfg(test)]
mod tests;
