use super::*;

fn projection(pe: bool, code: &[u8]) -> (Program, Vec<SourceRow>) {
    let bytes = arithmetic(pe, code);
    let report = Image::parse(&bytes).unwrap().explain(None).unwrap();
    report.verify_sources(&bytes).unwrap();
    let Flow::Ready(p) = report.flow else {
        panic!("{:?}", report.flow);
    };
    let ssa = p.rows(false);
    let rows = p.c_like(pe).unwrap();
    assert_eq!(p.rows(false), ssa);
    let mut coverage = Set::new();
    for site in rows.iter().flat_map(|r| &r.origins) {
        coverage.insert(site.va);
        assert_eq!(
            site.slice(&bytes),
            Some(report.graph.lines[&site.va].bytes.as_slice())
        );
    }
    assert_eq!(coverage, report.graph.lines.keys().copied().collect());
    (p, rows)
}

fn assert_structured(rows: &[SourceRow]) {
    assert!(rows.iter().all(|r| {
        !r.text.starts_with("block_") && !r.text.starts_with("goto ") && !r.text.contains("phi(")
    }));
}

fn chain(pe: bool) -> Vec<u8> {
    let (test, cmp) = if pe { (0xd2, 0xfa) } else { (0xf6, 0xfe) };
    vec![
        0xb8, 10, 0, 0, 0, // mov eax,10
        0x85, test, // test arg2,arg2
        0x74, 15, // jz exit
        0xb8, 20, 0, 0, 0, // mov eax,20
        0x83, cmp, 1, // cmp arg2,1
        0x75, 5, // jnz exit
        0xb8, 30, 0, 0, 0, // mov eax,30
        0xc3,
    ]
}

#[test]
fn repeated_guards_keep_each_phi_edge_and_the_actual_return() {
    for pe in [false, true] {
        let (p, rows) = projection(pe, &chain(pe));
        assert_structured(&rows);
        let [first, second, last, tail] = p.nodes.as_slice() else {
            panic!("{:?}", p.nodes);
        };
        let branches = rows
            .iter()
            .filter(|r| r.text.starts_with("if ("))
            .collect::<Vec<_>>();
        assert_eq!(branches.len(), 2);
        assert_eq!(branches[0].text, "if ((arg2 == 0u)) {");
        assert_eq!(branches[1].text, "if (!(arg2 == 1u)) {");
        let returns = rows
            .iter()
            .filter(|r| r.text.starts_with("return "))
            .collect::<Vec<_>>();
        assert_eq!(returns.len(), 3);
        let phi = &tail.phis[0];
        for ((row, from), value) in returns
            .into_iter()
            .zip([first, second, last])
            .zip([10, 20, 30])
        {
            let Use::Def(id) = phi.incoming[&from.start] else {
                panic!("{:?}", phi);
            };
            assert_eq!(row.text, format!("return value{id};"));
            assert_eq!(row.origins, [tail.end, from.end]);
            assert_eq!(row.depth, if from.start == last.start { 1 } else { 2 });
            assert!(
                rows.iter()
                    .any(|r| r.text == format!("uint32_t value{id} = {value}u;"))
            );
        }
        for (b, expected) in [(0, 10), (1, 30), (2, 20), (u32::MAX, 20)] {
            assert_eq!(global(&p, 0, b), Some(expected));
        }
    }
}

#[test]
fn one_arm_keeps_guarded_division_and_the_shared_body_in_scope() {
    for pe in [false, true] {
        let (lo, divisor) = if pe { (0xc8, 0xd1) } else { (0xf8, 0xf1) };
        let (p, rows) = projection(
            pe,
            &[
                0x89, lo, // mov eax,arg1
                0x89, divisor, // mov ecx,arg2
                0x85, 0xc9, // test ecx,ecx
                0x74, 4, // jz join
                0x31, 0xd2, // xor edx,edx
                0xf7, 0xf1, // div ecx
                0x83, 0xc0, 3, // add eax,3
                0xc3,
            ],
        );
        assert_structured(&rows);
        let [head, body, join] = p.nodes.as_slice() else {
            panic!("{:?}", p.nodes);
        };
        let phi = &join.phis[0];
        let id = phi.output.id;
        let text = |prefix: &str| {
            rows.iter()
                .position(|r| r.text.starts_with(prefix))
                .unwrap()
        };
        let declare = text(&format!("uint32_t value{id} = "));
        let guard = text("if (!(");
        let divide = rows.iter().position(|r| r.text.contains("div32(")).unwrap();
        let update = text(&format!("value{id} = "));
        let ret = text("return ");
        assert!(declare < guard && guard < divide && divide < update && update < ret);
        assert_eq!(rows[declare].origins, [head.end]);
        assert_eq!(rows[update].origins, [body.end]);
        assert_eq!(rows[divide].depth, 2);
        assert_eq!(rows.iter().filter(|r| r.text.contains("div32(")).count(), 1);
        assert_eq!(rows[ret].depth, 1);
        assert_eq!(rows[ret].text, format!("return (value{id} + 3u);"));
        assert!(rows[ret].origins.contains(&join.body[0].source));
        assert_eq!(global(&p, 42, 0), Some(45));
        assert_eq!(global(&p, 42, 2), Some(24));
    }
}

#[test]
fn one_arm_materializes_all_live_merge_inputs() {
    for pe in [false, true] {
        let (first, second) = if pe { (0xc8, 0xd1) } else { (0xf8, 0xf1) };
        let (p, rows) = projection(
            pe,
            &[
                0x89, first, // mov eax,arg1
                0x89, second, // mov ecx,arg2
                0x85, 0xc9, // test ecx,ecx
                0x74, 6, // jz join
                0x83, 0xc0, 1, // add eax,1
                0x83, 0xc1, 2, // add ecx,2
                0x01, 0xc8, // join: add eax,ecx
                0xc3,
            ],
        );
        assert_structured(&rows);
        let [head, arm, join] = p.nodes.as_slice() else {
            panic!("{:?}", p.nodes);
        };
        assert_eq!(join.phis.len(), 2);
        let mut merged = Vec::new();
        for phi in &join.phis {
            let id = phi.output.id;
            let name = format!("value{id}");
            let (Use::Def(bypass), Use::Def(update)) =
                (phi.incoming[&head.start], phi.incoming[&arm.start])
            else {
                panic!("{phi:?}");
            };
            assert!(
                rows.iter()
                    .any(|r| r.text == format!("uint32_t {name} = value{bypass};")
                        && r.depth == 1
                        && r.origins == [head.end])
            );
            assert!(
                rows.iter()
                    .any(|r| r.text == format!("{name} = value{update};")
                        && r.depth == 2
                        && r.origins == [arm.end])
            );
            merged.push(name);
        }
        assert!(
            rows.iter()
                .any(|r| r.text == format!("return ({} + {});", merged[0], merged[1]))
        );
        for (a, b) in [(19u32, 0u32), (32, 7), (u32::MAX, 1), (1, u32::MAX)] {
            assert_eq!(
                global(&p, a, b),
                Some(a.wrapping_add(b).wrapping_add(if b == 0 { 0 } else { 3 }))
            );
        }
    }
}

#[test]
fn inline_arithmetic_guard_links_each_source_span_once() {
    for pe in [false, true] {
        let (src, reg) = if pe { (0xc8, 0xea) } else { (0xf8, 0xee) };
        let (p, rows) = projection(
            pe,
            &[
                0x89, src, // mov eax,arg1
                0x83, reg, 1, // sub arg2,1
                0x74, 3, // jz join
                0x83, 0xc0, 3, // add eax,3
                0xc3,
            ],
        );
        assert_structured(&rows);
        let head = &p.nodes[0];
        let guard = rows.iter().find(|r| r.text.starts_with("if (")).unwrap();
        assert_eq!(guard.origins, [head.end, head.body[1].source]);
    }
}

#[test]
fn extra_shared_body_or_non_chain_edge_keeps_explicit_flow() {
    for pe in [false, true] {
        let mut shared_body = chain(pe);
        shared_body.splice(24..24, [0x83, 0xc0, 3]); // add eax,3 at exit
        let mut bypass = chain(pe);
        bypass[8] = 10; // first guard jumps over the second guard to the last body
        for code in [shared_body, bypass] {
            let (_, rows) = projection(pe, &code);
            assert!(rows.iter().any(|r| r.text.starts_with("goto block_")));
            assert!(rows.iter().any(|r| r.text.starts_with("block_")));
        }
    }
}
