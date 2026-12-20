//! Conservative switch recognition for a proven chain of equality tests.
//!
//! Only one exact shape is folded: two to eight `EqualImmediate` tests of
//! the same entry input against distinct constants, each test branching
//! directly to its own arm, a final test falling through to a default arm,
//! and every arm consisting solely of loading EAX with a constant and
//! returning. An entry marker is the only other instruction allowed, either
//! on the first test or on an empty block that only falls through to it.
//! Anything else -- extra assignments, phis, padding, a shared or indirect
//! successor, a cycle, or any node not accounted for by the shape -- returns
//! `None`, leaving the ordinary listing to preserve every reachable block.

use super::*;

use super::presentation::{incoming as word, label, name, row as single};

fn row(depth: usize, origins: Vec<Span>, text: String) -> SourceRow {
    SourceRow {
        text,
        depth,
        origins,
    }
}

struct Case<'a> {
    selector: u32,
    head: &'a Node,
    head_source: Span,
    arm: &'a Node,
    assign: &'a Assign,
    value: u32,
}

/// The sole assignment of a test block: `input == selector` written to ZF,
/// branching with equality (`yes`) to an arm and inequality to the next test
/// or to the default arm (`no`). Returns the tested value, the constant, the
/// assignment span, and both successors.
fn comparison(node: &Node) -> Option<(Use, u32, Span, u64, u64)> {
    if !node.phis.is_empty() || !node.padding.is_empty() {
        return None;
    }
    let [assign] = node.body.as_slice() else {
        return None;
    };
    if assign.output.slot != ZF || assign.output.ty != Type::Bool {
        return None;
    }
    let Op::EqualImmediate(input, selector) = assign.expr else {
        return None;
    };
    let Exit::If { condition, yes, no } = node.exit else {
        return None;
    };
    if condition != Use::Def(assign.output.id) || yes == no {
        return None;
    }
    Some((input, selector, assign.source, yes, no))
}

/// An arm that only loads a constant into EAX and returns that definition.
fn constant_arm(node: &Node) -> Option<(u32, &Assign)> {
    if !node.phis.is_empty() || !node.padding.is_empty() || node.marker.is_some() {
        return None;
    }
    let [assign] = node.body.as_slice() else {
        return None;
    };
    let Op::Constant32(value) = assign.expr else {
        return None;
    };
    if assign.output.slot != Slot(0) || assign.output.ty != Type::Word32 {
        return None;
    }
    if node.exit != Exit::Return(Some(Use::Def(assign.output.id))) {
        return None;
    }
    Some((value, assign))
}

fn predecessors(program: &Program) -> Option<Map<u64, Set<u64>>> {
    let mut parents: Map<u64, Set<u64>> = program
        .nodes
        .iter()
        .map(|node| (node.start, Set::new()))
        .collect();
    if parents.len() != program.nodes.len() {
        return None;
    }
    for node in &program.nodes {
        for successor in node.exit.successors() {
            if !parents.get_mut(&successor)?.insert(node.start) {
                return None;
            }
        }
    }
    Some(parents)
}

impl Program {
    pub(super) fn switch_rows(&self) -> Option<Vec<SourceRow>> {
        self.case_rows(None)
    }

    pub(super) fn case_rows(
        &self,
        c_name: Option<&dyn Fn(Use) -> String>,
    ) -> Option<Vec<SourceRow>> {
        if self.nodes.is_empty() {
            return None;
        }
        let mut by_start: Map<u64, &Node> = Map::new();
        for node in &self.nodes {
            if by_start.insert(node.start, node).is_some() {
                return None;
            }
        }
        let entry = &self.nodes[0];
        // The first test is either the entry block itself or the sole
        // successor of an empty entry block carrying only the marker.
        let (first, preamble) = if comparison(entry).is_some() {
            (entry.start, None)
        } else if entry.marker == Some(entry.end)
            && entry.body.is_empty()
            && entry.phis.is_empty()
            && entry.padding.is_empty()
        {
            let Exit::Next(next) = entry.exit else {
                return None;
            };
            if !by_start.contains_key(&next) {
                return None;
            }
            (next, Some(entry.start))
        } else {
            return None;
        };

        let mut cases: Vec<Case<'_>> = vec![];
        let mut seen_heads = Set::new();
        let mut seen_arms = Set::new();
        let mut selectors = Set::new();
        let mut input: Option<Use> = None;
        let mut current = first;
        let (default_arm, default_assign, default_value) = loop {
            if cases.len() >= 8 || !seen_heads.insert(current) {
                return None;
            }
            let head = *by_start.get(&current)?;
            if head.start != entry.start && head.marker.is_some() {
                return None;
            }
            let (tested, selector, head_source, yes, no) = comparison(head)?;
            if !selectors.insert(selector) {
                return None;
            }
            match input {
                None => {
                    let Use::Input(slot) = tested else {
                        return None;
                    };
                    if slot == ZF || slot.0 >= 16 {
                        return None;
                    }
                    input = Some(tested);
                }
                Some(previous) if previous != tested => return None,
                _ => {}
            }
            let arm = *by_start.get(&yes)?;
            if seen_heads.contains(&arm.start) || !seen_arms.insert(arm.start) {
                return None;
            }
            let (value, assign) = constant_arm(arm)?;
            cases.push(Case {
                selector,
                head,
                head_source,
                arm,
                assign,
                value,
            });
            let next = *by_start.get(&no)?;
            if let Some((value, assign)) = constant_arm(next) {
                break (next, assign, value);
            }
            if !matches!(next.exit, Exit::If { .. }) {
                return None;
            }
            current = no;
        };

        if cases.len() < 2
            || seen_arms.contains(&default_arm.start)
            || seen_heads.contains(&default_arm.start)
        {
            return None;
        }
        // Every node in the program must be accounted for by the chain: the
        // tests, their arms, the default arm, and an optional empty entry.
        let expected = cases.len() * 2 + 1 + usize::from(preamble.is_some());
        if self.nodes.len() != expected {
            return None;
        }
        // The chain is a tree: each block has exactly the one predecessor the
        // shape predicts, so no reachable flow can be hidden by folding it.
        let parents = predecessors(self)?;
        if !parents[&entry.start].is_empty() {
            return None;
        }
        if let Some(start) = preamble
            && parents[&first] != Set::from([start])
        {
            return None;
        }
        for (index, case) in cases.iter().enumerate() {
            if index > 0 && parents[&case.head.start] != Set::from([cases[index - 1].head.start]) {
                return None;
            }
            if parents[&case.arm.start] != Set::from([case.head.start])
                || !case.arm.dominators.contains(&case.head.start)
            {
                return None;
            }
        }
        let last = cases.last()?;
        if parents[&default_arm.start] != Set::from([last.head.start])
            || !default_arm.dominators.contains(&last.head.start)
        {
            return None;
        }
        let input = input?;

        let mut rows = vec![];
        if let Some(name) = c_name {
            if let Some(site) = entry.marker {
                rows.push(single(1, site, "// entry marker".into()));
            }
            rows.push(single(
                1,
                cases[0].head_source,
                format!("switch ({}) {{", name(input)),
            ));
            for case in &cases {
                rows.push(row(
                    2,
                    vec![
                        case.head_source,
                        case.head.end,
                        case.assign.source,
                        case.arm.end,
                    ],
                    format!("case {}u: return {}u;", case.selector, case.value),
                ));
            }
            rows.push(row(
                2,
                vec![last.head.end, default_assign.source, default_arm.end],
                format!("default: return {default_value}u;"),
            ));
            rows.push(single(1, default_arm.end, "}".into()));
            return Some(rows);
        }
        if let Some(span) = entry.marker {
            rows.push(single(0, span, "entry_marker()".into()));
        }
        let mut origins = vec![];
        for case in &cases {
            origins.push(case.head_source);
            origins.push(case.head.end);
        }
        rows.push(row(0, origins, format!("switch {} {{", word(input))));
        for case in &cases {
            rows.push(row(
                1,
                vec![case.head_source, case.head.end],
                format!("case {}u32:", case.selector),
            ));
            rows.push(single(
                2,
                case.assign.source,
                format!("{} = {}u32", label(case.assign.output), case.value),
            ));
            rows.push(single(
                2,
                case.arm.end,
                format!(
                    "return    // eax at exit = {}",
                    name(Use::Def(case.assign.output.id))
                ),
            ));
        }
        rows.push(row(
            1,
            vec![last.head_source, last.head.end],
            "default:".into(),
        ));
        rows.push(single(
            2,
            default_assign.source,
            format!("{} = {}u32", label(default_assign.output), default_value),
        ));
        rows.push(single(
            2,
            default_arm.end,
            format!(
                "return    // eax at exit = {}",
                name(Use::Def(default_assign.output.id))
            ),
        ));
        let mut exits: Vec<Span> = cases.iter().map(|case| case.arm.end).collect();
        exits.push(default_arm.end);
        rows.push(row(0, exits, "}".into()));
        Some(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Image;
    use crate::semantics::support::preview::arithmetic;

    /// cmp ecx,1 / je case1 / cmp ecx,2 / je case2 / cmp ecx,3 / je case3 /
    /// default: mov eax,99 / ret / case1: mov eax,10 / ret /
    /// case2: mov eax,20 / ret / case3: mov eax,30 / ret
    const CODE: &[u8] = &[
        0x81, 0xf9, 1, 0, 0, 0, 0x74, 22, 0x81, 0xf9, 2, 0, 0, 0, 0x74, 20, 0x81, 0xf9, 3, 0, 0, 0,
        0x74, 18, 0xb8, 99, 0, 0, 0, 0xc3, 0xb8, 10, 0, 0, 0, 0xc3, 0xb8, 20, 0, 0, 0, 0xc3, 0xb8,
        30, 0, 0, 0, 0xc3,
    ];

    fn analyzed(pe: bool, code: &[u8]) -> (Vec<u8>, crate::semantics::Report) {
        let bytes = arithmetic(pe, code);
        let report = Image::parse(&bytes)
            .expect("parse fixture")
            .explain(None)
            .expect("explain fixture");
        (bytes, report)
    }

    #[test]
    fn proven_chain_renders_switch_on_both_formats() {
        for pe in [false, true] {
            let (bytes, report) = analyzed(pe, CODE);
            report.verify_sources(&bytes).expect("source links");
            let Flow::Ready(program) = &report.flow else {
                panic!("fixture flow is not ready: {:?}", report.flow)
            };
            let root = program.nodes[0].start;
            let mut offsets: Vec<u64> = program.nodes.iter().map(|n| n.start - root).collect();
            offsets.sort_unstable();
            assert_eq!(offsets, vec![0, 8, 16, 24, 30, 36, 42]);
            let rows = program.switch_rows().expect("proven switch chain");
            assert_eq!(rows.len(), 14);
            assert_eq!(rows[0].text, "switch low32(in.rcx) {");
            assert_eq!(rows[0].depth, 0);
            assert_eq!(rows[0].origins.len(), 6);
            assert_eq!(rows[1].text, "case 1u32:");
            assert_eq!(rows[1].depth, 1);
            assert!(rows[2].text.ends_with("= 10u32"), "{}", rows[2].text);
            assert_eq!(rows[2].depth, 2);
            assert!(rows[3].text.contains("eax at exit = v"), "{}", rows[3].text);
            assert_eq!(rows[4].text, "case 2u32:");
            assert!(rows[5].text.ends_with("= 20u32"), "{}", rows[5].text);
            assert_eq!(rows[7].text, "case 3u32:");
            assert!(rows[8].text.ends_with("= 30u32"), "{}", rows[8].text);
            assert_eq!(rows[10].text, "default:");
            assert_eq!(rows[10].depth, 1);
            assert!(rows[11].text.ends_with("= 99u32"), "{}", rows[11].text);
            assert!(
                rows[12].text.contains("eax at exit = v"),
                "{}",
                rows[12].text
            );
            assert_eq!(rows[13].text, "}");
            assert_eq!(rows[13].depth, 0);
            // Every instruction span is linked from some row and slices back
            // to the exact graph line bytes.
            let mut linked = Set::new();
            for row in &rows {
                assert!(!row.origins.is_empty());
                for origin in &row.origins {
                    linked.insert(origin.va);
                    assert_eq!(
                        origin.slice(&bytes),
                        Some(report.graph.lines[&origin.va].bytes.as_slice())
                    );
                }
            }
            let mut covered = Set::new();
            for node in &program.nodes {
                if let Some(marker) = node.marker {
                    covered.insert(marker.va);
                }
                for assign in &node.body {
                    covered.insert(assign.source.va);
                }
                covered.insert(node.end.va);
            }
            assert_eq!(linked, covered);
        }
    }

    #[test]
    fn entry_marker_before_the_first_test_is_preserved() {
        // endbr64 / cmp ecx,1 / je case1 / cmp ecx,2 / je case2 /
        // default: mov eax,99 / ret / case1: mov eax,10 / ret /
        // case2: mov eax,20 / ret
        let code: &[u8] = &[
            0xf3, 0x0f, 0x1e, 0xfa, 0x81, 0xf9, 1, 0, 0, 0, 0x74, 14, 0x81, 0xf9, 2, 0, 0, 0, 0x74,
            12, 0xb8, 99, 0, 0, 0, 0xc3, 0xb8, 10, 0, 0, 0, 0xc3, 0xb8, 20, 0, 0, 0, 0xc3,
        ];
        for pe in [false, true] {
            let (bytes, report) = analyzed(pe, code);
            report.verify_sources(&bytes).expect("source links");
            let Flow::Ready(program) = &report.flow else {
                panic!("fixture flow is not ready: {:?}", report.flow)
            };
            assert!(program.nodes[0].marker.is_some());
            let rows = program.switch_rows().expect("proven switch chain");
            assert_eq!(rows[0].text, "entry_marker()");
            assert_eq!(rows[0].origins.len(), 1);
            assert_eq!(rows[0].origins[0], program.nodes[0].marker.unwrap());
            assert_eq!(rows[1].text, "switch low32(in.rcx) {");
            assert!(rows.iter().any(|r| r.text == "case 2u32:"));
            assert!(rows.iter().any(|r| r.text == "default:"));
            assert_eq!(rows.last().unwrap().text, "}");
        }
    }

    #[test]
    fn single_comparison_is_not_a_switch() {
        // cmp ecx,1 / je case1 / default: mov eax,99 / ret /
        // case1: mov eax,10 / ret
        let code: &[u8] = &[
            0x81, 0xf9, 1, 0, 0, 0, 0x74, 6, 0xb8, 99, 0, 0, 0, 0xc3, 0xb8, 10, 0, 0, 0, 0xc3,
        ];
        for pe in [false, true] {
            let (bytes, report) = analyzed(pe, code);
            report.verify_sources(&bytes).expect("source links");
            let Flow::Ready(program) = &report.flow else {
                panic!("fixture flow is not ready: {:?}", report.flow)
            };
            assert!(program.switch_rows().is_none());
        }
    }

    #[test]
    fn different_input_and_duplicate_selector_are_rejected() {
        // The second test compares edx instead of ecx.
        let mut different = CODE.to_vec();
        different[9] = 0xfa;
        // The third test repeats the first selector.
        let mut duplicate = CODE.to_vec();
        duplicate[18] = 1;
        for code in [different.as_slice(), duplicate.as_slice()] {
            let (bytes, report) = analyzed(false, code);
            report.verify_sources(&bytes).expect("source links");
            let Flow::Ready(program) = &report.flow else {
                panic!("fixture flow is not ready: {:?}", report.flow)
            };
            assert!(program.switch_rows().is_none());
        }
    }

    #[test]
    fn non_constant_arm_and_shared_successor_are_rejected() {
        let (bytes, report) = analyzed(false, CODE);
        report.verify_sources(&bytes).expect("source links");
        let Flow::Ready(mut program) = report.flow else {
            panic!("fixture flow is not ready")
        };
        let arm = program
            .nodes
            .iter_mut()
            .find(|n| matches!(n.body.first().map(|a| a.expr), Some(Op::Constant32(10))))
            .expect("constant arm");
        arm.body[0].expr = Op::Copy32(Use::Input(Slot(1)));
        assert!(program.switch_rows().is_none());

        let (bytes, report) = analyzed(false, CODE);
        report.verify_sources(&bytes).expect("source links");
        let Flow::Ready(mut program) = report.flow else {
            panic!("fixture flow is not ready")
        };
        let head = program
            .nodes
            .iter_mut()
            .find(|n| matches!(n.body.first().map(|a| a.expr), Some(Op::EqualImmediate(..))))
            .expect("comparison head");
        if let Exit::If { yes, no, .. } = &mut head.exit {
            *no = *yes;
        }
        assert!(program.switch_rows().is_none());
    }
}
