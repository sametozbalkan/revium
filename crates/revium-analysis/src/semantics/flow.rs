//! Source-linked SSA for a closed region with reducible control flow. Retain local traces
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
    Wide64,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frame: Vec<(Span, super::FrameOp, i64)>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<Call>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    extra_calls: Vec<Call>,
    pub nodes: Vec<Node>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SourceRow {
    pub text: String,
    pub origins: Vec<Span>,
    pub depth: usize,
}

impl Flow {
    #[allow(dead_code)]
    pub(super) fn derive(graph: &Structure, traces: &Map<u64, Trace>) -> Self {
        match Program::build(graph, traces) {
            Ok(program) => Self::Ready(program),
            Err(reason) => Self::Partial(reason.to_string()),
        }
    }

    pub(super) fn derive_with_image(
        image: &crate::Image<'_>,
        graph: &Structure,
        traces: &Map<u64, Trace>,
    ) -> Self {
        match Program::build(graph, traces) {
            Ok(program) => Self::Ready(program),
            Err(reason) => match summary_bridge::build_with_summaries(image, graph, traces) {
                Ok(program) => Self::Ready(program),
                Err(_) => Self::Partial(reason.to_string()),
            },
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
        Op::Test64(..)
        | Op::Equal64(..)
        | Op::SignedLt64(..)
        | Op::SignedLe64(..)
        | Op::UnsignedLt64(..)
        | Op::UnsignedLe64(..)
        | Op::EqualImm64(..)
        | Op::SignedLtImm64(..)
        | Op::SignedLeImm64(..)
        | Op::UnsignedLtImm64(..)
        | Op::UnsignedLeImm64(..)
        | Op::FieldEqualImm32 { .. }
        | Op::FieldEqualImm64 { .. }
        | Op::TestImm32(..)
        | Op::Equal32(..)
        | Op::SignedLt32(..)
        | Op::SignedLe32(..)
        | Op::UnsignedLtImmediate(..)
        | Op::UnsignedLeImmediate(..)
        | Op::SignedLtImmediate(..)
        | Op::SignedLeImmediate(..)
        | Op::UnsignedLt32(..)
        | Op::UnsignedLe32(..)
        | Op::EqualImmediate(..)
        | Op::MaskedZero(..)
        | Op::Test32(..)
        | Op::Borrow32(..)
        | Op::IsZero(..) => Ok(Type::Bool),
        Op::ScaledAdd(_, _, 1 | 2 | 4 | 8, _) => Ok(Type::Word32),
        Op::ScaledAdd64(_, _, 1 | 2 | 4 | 8, _) => Ok(Type::Wide64),
        Op::CallResult { wide_return, .. } => Ok(if wide_return {
            Type::Wide64
        } else {
            Type::Word32
        }),
        Op::Move64(..)
        | Op::Constant64(..)
        | Op::Add64(..)
        | Op::Sub64(..)
        | Op::AddImm64(..)
        | Op::SubImm64(..)
        | Op::ShiftLeft64(_, 0..=63)
        | Op::ShiftRight64(_, 0..=63)
        | Op::ShiftArith64(_, 0..=63)
        | Op::And64(..)
        | Op::Or64(..)
        | Op::Xor64(..)
        | Op::AndImm64(..)
        | Op::OrImm64(..)
        | Op::XorImm64(..)
        | Op::Not64(..)
        | Op::Neg64(..)
        | Op::SignExtend32To64(..)
        | Op::Select64(..)
        | Op::Field64 { .. }
        | Op::WriteField64 { .. }
        | Op::CopyWide(..)
        | Op::Product64(..) => Ok(Type::Wide64),
        Op::Address64(_) => Ok(Type::Address64),
        Op::ReadLe32 { .. }
        | Op::TableWord { .. }
        | Op::SignedField { .. }
        | Op::SignExtend(..)
        | Op::InsertLow(..)
        | Op::TableByte { .. }
        | Op::ScaledRemainder32(..)
        | Op::Quotient32(..)
        | Op::And32(..)
        | Op::Or32(..)
        | Op::Not32(..)
        | Op::Neg32(..)
        | Op::Multiply32(..)
        | Op::RotateLeft32(..)
        | Op::RotateRight32(..)
        | Op::ByteLogic32(..)
        | Op::SelectBelow32(..)
        | Op::Select32(..)
        | Op::Upper32(..)
        | Op::XorImmediate(..)
        | Op::OrImmediate(..)
        | Op::Field32 { .. }
        | Op::NarrowField { .. }
        | Op::RotateImmediate(..)
        | Op::ZeroExtend(..)
        | Op::Copy32(_)
        | Op::Constant32(_)
        | Op::Add32(..)
        | Op::AddImmediate(..)
        | Op::SubImmediate(..)
        | Op::Multiply(..)
        | Op::AndImmediate(..)
        | Op::ShiftLeft(_, 0..=31)
        | Op::ShiftRight(_, 0..=31)
        | Op::ShiftArith32(_, 0..=31)
        | Op::WriteField32 { .. }
        | Op::Store32 { .. }
        | Op::Reload { .. }
        | Op::Sub32(..)
        | Op::Xor32(..) => Ok(Type::Word32),
        _ => bail!("unsupported value expression"),
    }
}

mod bounds;
mod c_like;
mod calls;
mod optimize;
mod overlay;
mod reduce;
mod summary_bridge;
pub use calls::Call;
pub use optimize::OptimizeMetrics;
pub use overlay::AnalystOverlay;
mod cases;
mod cycle;
mod dependencies;
mod inputs;
pub use inputs::{FieldHint, InputHint};
impl Program {
    fn build(graph: &Structure, traces: &Map<u64, Trace>) -> Result<Self> {
        ensure!(
            graph.blocks.len() <= 128 && graph.lines.len() <= 512,
            "region exceeds 128 blocks or 512 instructions"
        );
        ensure!(
            !graph.local_only,
            "local listing only, callees not expanded"
        );
        ensure!(graph.gaps.is_empty(), "missing target");
        let calls = calls::identify(graph, traces)?;
        let by_site: Map<_, _> = calls.iter().map(|c| (c.site.va, c)).collect();
        let by_target: Map<_, _> = calls.iter().map(|c| (c.target, c)).collect();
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
            let call = by_site.get(&b.last);
            let expected = match last.raw {
                Op::DirectCall(target) => vec![
                    (Kind::Call, Some(target)),
                    (Kind::Next, Some(call.context("unproven call")?.resume)),
                ],
                Op::Return => vec![],
                Op::Jump(v) => vec![(Kind::Jump, Some(v))],
                Op::Branch { taken, other, .. }
                | Op::BorrowBranch { taken, other, .. }
                | Op::ResultBranch { taken, other, .. } => {
                    ensure!(taken != other, "both guarded edges target the same block");
                    vec![(Kind::Taken, Some(taken)), (Kind::Next, Some(other))]
                }
                _ => vec![(Kind::Next, b.last.checked_add(last.source.len as u64))],
            };
            ensure!(
                expected.len() == edges.len() && expected.iter().all(|pair| edges.contains(pair)),
                "control edges disagree with block terminator"
            );
            // The listing retains the call and fall-through edges. The value
            // schedule follows the leaf first and resumes at its unique return.
            let expected = if let Some(c) = call {
                vec![(Kind::Call, Some(c.target))]
            } else if let Some(c) = by_target.get(&b.start) {
                vec![(Kind::Next, Some(c.resume))]
            } else {
                expected
            };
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
        let cycles = cycle::schedule(&mut parents, graph.root)?;
        let mut written = Map::<u64, Set<u8>>::new();
        for c in &cycles {
            let slots = written.entry(c.header).or_default();
            for start in &c.members {
                slots.extend(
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
            let carried = |i: usize| written.get(&start).is_some_and(|s| s.contains(&(i as u8)));
            let remainder_unknown = preds.iter().any(|va| {
                traces[va]
                    .steps
                    .iter()
                    .any(|s| matches!(s.raw, Op::Quotient32(..)))
            });
            for (i, value) in state.iter_mut().enumerate().take(16) {
                if i == 2 && remainder_unknown {
                    continue;
                }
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
                    !written.contains_key(&start) || ty(&first) == Type::Word32,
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
            let mut body: Vec<Assign> = vec![];
            let mut marker = None;
            let mut frame = vec![];
            let mut padding = vec![];
            let trace = &traces[&start];
            let end = trace.steps.last().context("missing terminator")?.source;
            let mut exit = None;
            for step in &trace.steps {
                match step.raw {
                    Op::Frame {
                        action,
                        after,
                        closed,
                        ..
                    } => {
                        ensure!(
                            closed && (graph.blocks.len() == 1 || !calls.is_empty()),
                            "frame evidence only at {:#x}",
                            step.source.va
                        );
                        frame.push((step.source, action, after));
                    }
                    Op::Padding => padding.push(step.source),
                    Op::EntryMarker => {
                        ensure!(
                            graph.functions.contains_key(&step.source.va),
                            "unexpected entry"
                        );
                        marker = Some(step.source);
                    }
                    Op::BorrowBranch {
                        word,
                        taken,
                        other,
                        on_borrow: on_equal,
                    }
                    | Op::ResultBranch {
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
                            expr: if matches!(step.raw, Op::BorrowBranch { .. }) {
                                let Some(Op::Sub32(x, y)) = body.last().map(|a| a.expr) else {
                                    bail!("missing subtraction")
                                };
                                Op::Borrow32(state[word.0 as usize], x, y)
                            } else {
                                Op::IsZero(state[word.0 as usize])
                            },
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
                    Op::DirectCall(target) => exit = Some(Exit::Next(target)),
                    Op::Return => {
                        exit = Some(if let Some(c) = by_target.get(&start) {
                            Exit::Next(c.resume)
                        } else {
                            Exit::Return(match state[0] {
                                Use::Input(_) => None,
                                v => Some(v),
                            })
                        })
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
                        check_loop_write(&cycles, start, raw, slot)?;
                        ensure!(
                            stack.accept(raw, Some(slot), bindings.len()),
                            "ambiguous stack access"
                        );
                        let mut valid = true;
                        let expr = raw.map(|s| {
                            if s == ZF && matches!(raw, Op::Select32(..) | Op::Select64(..)) {
                                return flag.unwrap_or_else(|| {
                                    valid = false;
                                    Use::Input(s)
                                });
                            }
                            state.get(s.0 as usize).copied().unwrap_or_else(|| {
                                valid = false;
                                Use::Input(s)
                            })
                        });
                        ensure!(valid, "unknown register");
                        let expr = if let Op::ScaleRemainder(q, k) = expr {
                            let Some(Op::Quotient32(x, _, y)) = body.last().map(|a| a.expr) else {
                                bail!("missing division")
                            };
                            Op::ScaledRemainder32(q, x, y, k)
                        } else {
                            expr
                        };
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
                frame,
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
        for c in &cycles {
            for phi in &mut nodes[index[&c.header]].phis {
                for &latch in &c.latches {
                    phi.incoming
                        .insert(latch, outputs[&latch][phi.output.slot.0 as usize]);
                }
            }
        }
        let mut calls = calls.into_iter();
        let result = Self {
            nodes,
            call: calls.next(),
            extra_calls: calls.collect(),
        };
        result.validate()?;
        Ok(result)
    }

    // Check uses independently against the end of their predecessor, never
    // against a sibling branch or a future definition in the current block.
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.nodes.is_empty(), "empty program");
        ensure!(
            self.nodes.len() <= 128
                && self.nodes.iter().map(|n| n.body.len()).sum::<usize>() <= 512,
            "program exceeds region limits"
        );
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
        let cycles = cycle::schedule(&mut parents, self.nodes[0].start)?;
        let mut definitions = Map::<usize, (u64, Binding)>::new();
        let mut outputs = Map::<u64, [Use; COUNT]>::new();
        let mut clobbered_out = Map::<u64, u16>::new();
        let mut index = Map::new();
        let mut memory = Map::new();
        let has_region_writes = self.nodes.iter().flat_map(|b| &b.body).any(|a| {
            matches!(
                a.expr,
                Op::WriteField32 { .. }
                    | Op::WriteField64 { .. }
                    | Op::Store32 { .. }
                    | Op::ReadLe32 { .. }
                    | Op::TableByte { .. }
                    | Op::TableWord { .. }
                    | Op::CallResult { .. }
            )
        });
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
            let mut clobbered = pred.iter().fold(0u16, |acc, p| {
                acc | clobbered_out.get(p).copied().unwrap_or(0)
            });
            if let Some(first) = pred.first() {
                state = outputs[first];
            }
            let mut slots = Set::new();
            let mut all_pred = pred.clone();
            if let Some(c) = cycles.iter().find(|c| c.header == n.start) {
                all_pred.extend(&c.latches);
            }
            for p in &n.phis {
                ensure!(
                    p.output.slot.0 < 16
                        && slots.insert(p.output.slot.0)
                        && all_pred.len() >= 2
                        && p.incoming.keys().eq(all_pred.iter()),
                    "invalid phi predecessors"
                );
                ensure!(p.output.id == definitions.len(), "noncanonical merge id");
                let slot = p.output.slot.0 as usize;
                for (from, v) in &p.incoming {
                    if !pred.contains(from) {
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
            let mut remainder_unknown = pred.iter().any(|p| {
                let node: &Node = &self.nodes[index[p]];
                node.body
                    .iter()
                    .any(|a| matches!(a.expr, Op::Quotient32(..)))
            });
            ensure!(
                !remainder_unknown || !slots.contains(&2),
                "unmodeled remainder merge"
            );
            for parent in pred {
                for (i, item) in outputs[parent].iter().take(16).enumerate() {
                    ensure!(
                        (remainder_unknown && i == 2)
                            || (clobbered & (1u16 << i)) != 0
                            || slots.contains(&(i as u8))
                            || *item == state[i],
                        "missing merge"
                    );
                }
            }
            let mut zf = None;
            let mut stack = Slots::merge(pred.iter().map(|p| &memory[p]));
            for (pos, ins) in n.body.iter().enumerate() {
                ensure!(
                    ins.output.id == definitions.len(),
                    "noncanonical definition id"
                );
                ensure!(
                    ins.source.len > 0
                        && ins.source.len <= 15
                        && ins.source.va >= n.start
                        && ins.source.va <= n.end.va
                        && (pos == 0 || n.body[pos - 1].source.va < ins.source.va),
                    "invalid instruction order"
                );
                if let Op::IsZero(v) = ins.expr {
                    ensure!(
                        pos > 0
                            && pos + 1 == n.body.len()
                            && matches!(
                                n.body[pos - 1].expr,
                                Op::SubImmediate(..) | Op::AndImmediate(..)
                            )
                            && v == Use::Def(n.body[pos - 1].output.id)
                            && matches!(n.exit,Exit::If{condition,..} if condition==Use::Def(ins.output.id)),
                        "invalid arithmetic guard"
                    );
                }
                // These derived values may refer to the overwritten input of
                // the producer, but only through its exact checked operands.
                if let Op::Borrow32(d, x, y) | Op::ScaledRemainder32(d, x, y, _) = ins.expr {
                    let prev = pos
                        .checked_sub(1)
                        .map(|i| &n.body[i])
                        .context("missing paired operation")?;
                    ensure!(
                        d == Use::Def(prev.output.id)
                            && prev.source.va.checked_add(u64::from(prev.source.len))
                                == Some(ins.source.va),
                        "nonadjacent paired operation"
                    );
                    match ins.expr {
                        Op::Borrow32(..) => ensure!(
                            prev.expr == Op::Sub32(x, y)
                                && pos + 1 == n.body.len()
                                && matches!(n.exit,Exit::If{condition,..} if condition==Use::Def(ins.output.id)),
                            "invalid borrow predicate"
                        ),
                        Op::ScaledRemainder32(_, _, _, k) => ensure!(
                            ins.output.slot == Slot(2)
                                && matches!(k, 2 | 3 | 5 | 9)
                                && matches!(prev.expr,Op::Quotient32(a,_,b) if a==x && b==y),
                            "invalid remainder projection"
                        ),
                        _ => unreachable!(),
                    }
                }
                let mut operands = vec![];
                ins.expr.map(|v| operands.push(v));
                for (i, v) in operands.into_iter().enumerate() {
                    let (slot, ty) = check(v, &dom, &definitions)?;
                    if i > 0 && matches!(ins.expr, Op::Borrow32(..) | Op::ScaledRemainder32(..)) {
                        continue;
                    }
                    ensure!(
                        !remainder_unknown || slot != Slot(2),
                        "unmodeled division remainder"
                    );
                    ensure!(
                        slot.0 >= 16 || (clobbered & (1u16 << slot.0)) == 0,
                        "use of call-clobbered register"
                    );
                    if i == 0 && matches!(ins.expr, Op::Select32(..) | Op::Select64(..)) {
                        ensure!(
                            ty == Type::Bool && slot == ZF && zf == Some(v),
                            "stale select condition"
                        );
                        continue;
                    }
                    if matches!(ins.expr, Op::Upper32(..) | Op::CopyWide(..)) {
                        ensure!(ty == Type::Wide64, "missing wide product");
                    }
                    ensure!(
                        ty != Type::Bool && state.get(slot.0 as usize) == Some(&v),
                        "stale or non-word operand"
                    );
                }
                if matches!(ins.expr, Op::ScaledRemainder32(..)) {
                    remainder_unknown = false;
                }
                remainder_unknown |= matches!(ins.expr, Op::Quotient32(..));
                let raw = ins.expr.map(|v| match v {
                    Use::Input(r) => r,
                    Use::Def(id) => definitions[&id].1.slot,
                });
                if let Op::SelectBelow32(x, y, _, old) = ins.expr {
                    let prev = pos
                        .checked_sub(1)
                        .map(|i| &n.body[i])
                        .context("missing previous selection")?;
                    ensure!(
                        matches!(prev.expr,Op::Select32(Use::Def(c),_,_) if n.body[..pos-1].iter().any(|a|a.output.id==c && a.expr==Op::UnsignedLe32(x,y)))
                            && prev.output.slot != ins.output.slot
                            && state.get(ins.output.slot.0 as usize) == Some(&old),
                        "invalid second comparison consumer"
                    );
                }
                if let Op::InsertLow(dst, ..) = raw {
                    ensure!(dst == ins.output.slot, "invalid partial write");
                }
                if let Op::Quotient32(lo, hi, d) = raw {
                    ensure!(
                        lo == Slot(0) && hi == Slot(2) && !matches!(d.0, 0 | 2 | 4 | 16..),
                        "invalid division operands"
                    );
                }
                check_loop_write(&cycles, n.start, raw, ins.output.slot)?;
                // One terminal word copy on an unchanged incoming base. No
                // independent pointer can alias the source or destination.
                if let Op::WriteField32 {
                    base,
                    offset,
                    source,
                } = ins.expr
                {
                    ensure!(
                        self.nodes.len() == 1
                            && pos == 1
                            && n.body.len() == 2
                            && matches!(n.exit, Exit::Return(_))
                            && matches!(base, Use::Input(_))
                            && source == Use::Def(n.body[0].output.id)
                            && matches!(n.body[0].expr,Op::Field32{base:b,offset:o} if b==base && o.abs_diff(offset)>=4),
                        "unproven field copy"
                    );
                }
                if let Op::CallResult { arg_count, .. } = ins.expr {
                    ensure!(
                        ins.output.slot == Slot(0)
                            && arg_count <= 4
                            && !cycles.iter().any(|c| c.members.contains(&n.start)),
                        "invalid summarized call"
                    );
                }
                if let Some((base, offset, bits)) = ins.expr.field() {
                    let max_offset = 4096 - (bits / 8).max(4);
                    ensure!(
                        matches!(base, Use::Input(Slot(0..=3 | 6..=15)))
                            && offset <= max_offset
                            && (!has_region_writes
                                || (self.nodes.len() == 1
                                    && !n.body.iter().any(|a| matches!(
                                        a.expr,
                                        Op::Store32 { .. }
                                            | Op::ReadLe32 { .. }
                                            | Op::TableByte { .. }
                                            | Op::TableWord { .. }
                                            | Op::CallResult { .. }
                                    )))),
                        "field base changed or memory conflicts"
                    );
                }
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
                if let Op::CallResult { clobbered_mask, .. } = ins.expr {
                    clobbered = (clobbered | clobbered_mask) & !(1u16 << 0);
                } else if ins.output.slot.0 < 16 {
                    clobbered &= !(1u16 << ins.output.slot.0);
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
                    matches!(v, Use::Def(_))
                        && v == state[0]
                        && check(v, &dom, &definitions)?.0 == Slot(0),
                    "invalid exit observation"
                ),
                Exit::Return(None) => ensure!(
                    matches!(state[0], Use::Input(_)),
                    "missing exit observation"
                ),
                _ => (),
            }
            memory.insert(n.start, stack);
            outputs.insert(n.start, state);
            clobbered_out.insert(n.start, clobbered);
            index.insert(n.start, i);
        }
        self.validate_bounded_reads_and_division()?;
        self.validate_call()?;
        for c in &cycles {
            let header = &self.nodes[index[&c.header]];
            let phis: Set<_> = header.phis.iter().map(|p| p.output.slot.0).collect();
            for n in self.nodes.iter().filter(|n| c.members.contains(&n.start)) {
                for ins in &n.body {
                    ensure!(
                        ins.output.slot == ZF || phis.contains(&ins.output.slot.0),
                        "missing recurrence"
                    );
                }
            }
            for &last in &c.latches {
                let latch = &self.nodes[index[&last]];
                ensure!(
                    latch.dominators.contains(&c.header),
                    "non-dominating header"
                );
                for phi in &header.phis {
                    let out = phi.output;
                    let v = outputs[&last][out.slot.0 as usize];
                    let Use::Def(id) = v else {
                        bail!("missing loop definition")
                    };
                    let (owner, b) = definitions.get(&id).context("missing loop value")?;
                    ensure!(
                        v == phi.incoming[&last]
                            && latch.dominators.contains(owner)
                            && b.slot == out.slot
                            && b.ty == Type::Word32
                            && out.ty == Type::Word32,
                        "invalid loop input"
                    );
                }
            }
        }
        Ok(())
    }
}

// A value written before a loop is invariant only if no path around the
// back edge can change its storage or the stack base.
fn check_loop_write(cycles: &[cycle::Cycle], start: u64, raw: Op<Slot>, slot: Slot) -> Result<()> {
    ensure!(
        !(slot == Slot(4) || matches!(raw, Op::Store32 { .. }))
            || !cycles.iter().any(|c| c.members.contains(&start)),
        "stack mutation inside loop"
    );
    Ok(())
}
mod presentation;
#[cfg(test)]
mod tests;
