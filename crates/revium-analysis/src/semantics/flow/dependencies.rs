//! Transitive backward data dependencies over the verified SSA program.
//!
//! The result is a backward slice of source spans: the seed instruction
//! (when `va` is its start), every producer reached through explicit SSA
//! operands, phi incoming values and their predecessor-block ends, and
//! exit operands. Phi predecessor ends are included as slice spans; a
//! predecessor's own exit operand is followed only when that end is the
//! seed. Nothing is executed.

use super::*;

fn operands(expr: Op<Use>, pending: &mut Vec<Use>) {
    if !matches!(expr,Op::Xor32(x,y) if x==y) {
        expr.map(|value| pending.push(value));
    }
}

impl Program {
    /// Default focus for an unsaved data-flow view.
    pub fn return_site(&self) -> Option<Span> {
        self.nodes
            .iter()
            .find(|node| matches!(node.exit, Exit::Return(_)))
            .map(|node| node.end)
    }

    /// Sorted, unique source spans that the instruction at `va` depends on,
    /// including the seed itself. An unknown (or mid-instruction) `va`
    /// yields an empty slice.
    pub fn dependencies(&self, va: u64) -> Vec<Span> {
        let mut nodes_by_start = Map::new();
        let mut assigns = Map::new();
        let mut comparisons = Map::new();
        let mut phis = Map::new();
        for node in &self.nodes {
            nodes_by_start.insert(node.start, node);
            for assign in &node.body {
                assigns.insert(assign.output.id, assign);
            }
            for pair in node.body.windows(2) {
                if let (Op::Select32(c, ..), Op::SelectBelow32(..)) = (pair[0].expr, pair[1].expr) {
                    comparisons.insert(pair[1].output.id, c);
                }
            }
            for phi in &node.phis {
                phis.insert(phi.output.id, phi);
            }
        }
        // Each SSA definition enters the work list expansion at most once.
        let mut spans = std::collections::BTreeSet::new();
        let mut pending: Vec<Use> = Vec::new();
        let mut visited = Set::new();
        let mut found = false;

        for node in &self.nodes {
            if let Some(span) = node.marker
                && span.va == va
            {
                found = true;
                spans.insert(span_key(span));
            }
            for &span in &node.padding {
                if span.va == va {
                    found = true;
                    spans.insert(span_key(span));
                }
            }
            for assign in &node.body {
                if assign.source.va == va {
                    found = true;
                    spans.insert(span_key(assign.source));
                    visited.insert(assign.output.id);
                    operands(assign.expr, &mut pending);
                    pending.extend(comparisons.get(&assign.output.id).copied());
                }
            }
            if node.end.va == va {
                found = true;
                spans.insert(span_key(node.end));
                match node.exit {
                    Exit::If { condition, .. } => pending.push(condition),
                    Exit::Switch { selector, .. } => pending.push(selector),
                    Exit::Return(Some(value)) => pending.push(value),
                    _ => {}
                }
            }
            if let Exit::Switch {
                selector, source, ..
            } = node.exit
                && source.va == va
                && node.end.va != va
            {
                found = true;
                spans.insert(span_key(source));
                pending.push(selector);
            }
        }
        if !found {
            return Vec::new();
        }

        for c in self.calls().filter(|c| va == c.site.va || va == c.leave.va) {
            if let Some(leaf) = nodes_by_start.get(&c.target)
                && let Some(last) = leaf.body.iter().rev().find(|a| a.output.slot == Slot(0))
            {
                pending.push(Use::Def(last.output.id));
            }
        }
        while let Some(value) = pending.pop() {
            let Use::Def(id) = value else {
                continue;
            };
            if !visited.insert(id) {
                continue;
            }
            if let Some(assign) = assigns.get(&id) {
                spans.insert(span_key(assign.source));
                // Op::map exposes Reload's source operand, which is the
                // defining Store32 in a verified program, so a load
                // follows its store instead of treating memory as opaque.
                operands(assign.expr, &mut pending);
                pending.extend(comparisons.get(&assign.output.id).copied());
            } else if let Some(phi) = phis.get(&id) {
                for (pred, incoming) in &phi.incoming {
                    pending.push(*incoming);
                    if let Some(pred_node) = nodes_by_start.get(pred) {
                        spans.insert(span_key(pred_node.end));
                    }
                }
            }
        }

        for c in self.calls() {
            if let Some(leaf) = nodes_by_start.get(&c.target)
                && leaf.body.iter().any(|a| visited.contains(&a.output.id))
            {
                spans.insert(span_key(c.site));
                spans.insert(span_key(c.leave));
            }
        }
        spans
            .into_iter()
            .map(|(source_va, file, len)| Span {
                va: source_va,
                file,
                len,
            })
            .collect()
    }
}

fn span_key(span: Span) -> (u64, u64, u8) {
    (span.va, span.file, span.len)
}

#[cfg(test)]
mod tests {
    use super::super::{Flow, Program};
    use crate::Image;
    use crate::semantics::support::preview::{arithmetic, countdown, saved_word};

    fn ready(bytes: &[u8]) -> Program {
        let report = Image::parse(bytes)
            .expect("parse fixture")
            .explain(None)
            .expect("explain fixture");
        match report.flow {
            Flow::Ready(program) => program,
            flow => panic!("fixture flow is not ready: {flow:?}"),
        }
    }

    fn root(program: &Program) -> u64 {
        program.nodes.first().expect("fixture program").start
    }

    fn offsets(program: &Program, at: u64) -> Vec<u64> {
        let root = root(program);
        program
            .dependencies(root + at)
            .iter()
            .map(|span| span.va - root)
            .collect()
    }

    #[test]
    fn saved_word_load_and_phi_dependencies() {
        for pe in [false, true] {
            let program = ready(&saved_word(pe));
            // ret: return operand is the add; the add reads the join phi
            // and the reload, the reload reads the store at the root, and
            // the phi reads both arms plus their block ends (the jmp).
            assert_eq!(offsets(&program, 22), vec![0, 8, 10, 12, 14, 16, 20, 22]);
            assert_eq!(offsets(&program, 20), vec![0, 8, 10, 12, 14, 16, 20]);
            // The reload's only producer is the store.
            assert_eq!(offsets(&program, 16), vec![0, 16]);
            assert_eq!(offsets(&program, 0), vec![0]);
            // Conditional exit: the jne reads the compare definition.
            assert_eq!(offsets(&program, 6), vec![4, 6]);
            assert_eq!(offsets(&program, 4), vec![4]);
            // Taken arm: xor reads the preceding mov.
            assert_eq!(offsets(&program, 14), vec![12, 14]);
        }
    }

    #[test]
    fn countdown_loop_dependencies_break_cycles() {
        for pe in [false, true] {
            let program = ready(&countdown(pe));
            // ret: operand is the header eax phi (mov at 0, add at 9, the
            // latch's jmp end at 14); the add also consumes the decremented counter.
            assert_eq!(offsets(&program, 16), vec![0, 6, 9, 11, 14, 16]);
            // je: condition is the test, which reads the header esi phi
            // (entry input, sub at 11, predecessor ends 0 and 14).
            assert_eq!(offsets(&program, 4), vec![0, 2, 4, 11, 14]);
            // add reads the multiply and the esi phi; the multiply reads
            // the eax phi, whose latch input is the add itself.
            assert_eq!(offsets(&program, 9), vec![0, 6, 9, 11, 14]);
            assert_eq!(offsets(&program, 6), vec![0, 6, 9, 11, 14]);
            assert_eq!(offsets(&program, 11), vec![0, 11, 14]);
            assert_eq!(offsets(&program, 2), vec![0, 2, 11, 14]);
            assert_eq!(offsets(&program, 0), vec![0]);
            assert_eq!(offsets(&program, 14), vec![14]);
        }
    }

    #[test]
    fn pure_arithmetic_and_unknown_vas() {
        // mov eax, edi; add eax, esi; ret.
        let program = ready(&arithmetic(false, &[0x89, 0xf8, 0x01, 0xf0, 0xc3]));
        assert_eq!(offsets(&program, 0), vec![0]);
        assert_eq!(offsets(&program, 2), vec![0, 2]);
        assert_eq!(offsets(&program, 4), vec![0, 2, 4]);
        let root = root(&program);
        assert!(program.dependencies(root + 0x3e8).is_empty());
        // Inside the first instruction, not at an instruction start.
        assert!(program.dependencies(root + 1).is_empty());
    }

    #[test]
    fn switch_exit_dependencies_follow_phi_selector() {
        use super::super::{Assign, Binding, Exit, Node, Op, Phi, Program, Span, Type, Use};
        use crate::semantics::Slot;
        use std::collections::{BTreeMap, BTreeSet};

        let sp = |va: u64, len: u8| Span { va, file: va, len };
        let program = Program {
            call: None,
            extra_calls: vec![],
            ro_strings: BTreeMap::new(),
            nodes: vec![
                Node {
                    padding: vec![],
                    frame: vec![],
                    marker: None,
                    start: 0x100,
                    dominators: BTreeSet::from([0x100]),
                    phis: vec![],
                    body: vec![],
                    exit: Exit::If {
                        condition: Use::Input(Slot(16)),
                        yes: 0x110,
                        no: 0x120,
                    },
                    end: sp(0x104, 2),
                },
                Node {
                    padding: vec![],
                    frame: vec![],
                    marker: None,
                    start: 0x110,
                    dominators: BTreeSet::from([0x100, 0x110]),
                    phis: vec![],
                    body: vec![Assign {
                        output: Binding {
                            id: 0,
                            ty: Type::Word32,
                            slot: Slot(7),
                        },
                        source: sp(0x110, 5),
                        expr: Op::Constant32(1),
                    }],
                    exit: Exit::Next(0x120),
                    end: sp(0x115, 2),
                },
                Node {
                    padding: vec![],
                    frame: vec![],
                    marker: None,
                    start: 0x120,
                    dominators: BTreeSet::from([0x100, 0x120]),
                    phis: vec![Phi {
                        output: Binding {
                            id: 1,
                            ty: Type::Word32,
                            slot: Slot(7),
                        },
                        incoming: BTreeMap::from([
                            (0x100, Use::Input(Slot(7))),
                            (0x110, Use::Def(0)),
                        ]),
                    }],
                    body: vec![],
                    exit: Exit::Switch {
                        selector: Use::Def(1),
                        default: 0x130,
                        cases: vec![(0, 0x140), (1, 0x150)],
                        table: sp(0x2000, 8),
                        source: sp(0x128, 2),
                        clobbered_mask: 0,
                        default_edge: false,
                    },
                    end: sp(0x128, 2),
                },
            ],
        };
        let vas: Vec<u64> = program
            .dependencies(0x128)
            .into_iter()
            .map(|s| s.va)
            .collect();
        assert_eq!(vas, vec![0x104, 0x110, 0x115, 0x128]);
    }
}
