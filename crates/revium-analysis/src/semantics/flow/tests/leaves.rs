use super::*;
use crate::structure::Kind;

fn rel32(code: &mut [u8], site: usize, target: usize) {
    let displacement = i32::try_from(target).unwrap() - i32::try_from(site + 5).unwrap();
    code[site + 1..site + 5].copy_from_slice(&displacement.to_le_bytes());
}

fn chain(pe: bool, count: usize) -> (Vec<u8>, Vec<usize>) {
    let (arg1, change_arg2, mul_arg2) = if pe {
        (0xc8, 0xc2, 0xc2) // ECX, EDX
    } else {
        (0xf8, 0xc6, 0xc6) // EDI, ESI
    };
    let leaves: &[&[u8]] = &[
        &[0x83, 0xc0, 3, 0x83, change_arg2, 5, 0xc3],
        &[0x0f, 0xaf, mul_arg2, 0xc3],
        &[0x83, 0xf0, 0x55, 0xc3],
        &[0x83, 0xe8, 7, 0xc3],
        &[0x83, 0xc0, 1, 0xc3],
    ];
    let mut code = vec![0x89, arg1]; // mov eax, arg1
    for _ in 0..count {
        code.extend([0xe8, 0, 0, 0, 0]);
    }
    code.extend([0x83, 0xc0, 9, 0xc3]);
    let mut targets = vec![0; count];
    // Lay the leaves out in reverse execution order.
    for i in (0..count).rev() {
        let target = code.len();
        targets[i] = target;
        rel32(&mut code, 2 + 5 * i, target);
        code.extend_from_slice(leaves[i]);
    }
    (code, targets)
}

#[test]
fn distinct_leaf_calls_preserve_values_edges_and_source_rows_in_both_abis() -> Result<()> {
    for pe in [false, true] {
        for count in 2..=4 {
            let (code, targets) = chain(pe, count);
            let bytes = arithmetic(pe, &code);
            let report = Image::parse(&bytes)?.explain(None)?;
            report.verify_sources(&bytes)?;
            let Flow::Ready(p) = &report.flow else {
                panic!("{:?}", report.flow);
            };
            let root = p.nodes[0].start;
            let calls: Vec<_> = p.calls().collect();
            let explicit = p.rows(false);
            let structured = p.rows(true);
            let c_like = p.c_like(pe)?;
            assert_eq!(calls.len(), count);
            assert_eq!(p.call.as_ref(), calls.first().copied());
            assert_eq!(p.nodes.len(), 2 * count + 1);
            assert_eq!(
                p.signature_hint(pe),
                "fn(#1 word32, #2 word32) -> eax word32"
            );
            for (i, call) in calls.iter().enumerate() {
                assert_eq!(call.target, root + targets[i] as u64);
                assert_eq!(call.site.va, root + 2 + 5 * i as u64);
                assert_eq!(call.resume, call.site.va + 5);
                let exact = report
                    .graph
                    .outgoing(call.site.va)
                    .map(|edge| (edge.kind, edge.to))
                    .collect::<Vec<_>>();
                assert!(exact.contains(&(Kind::Call, Some(call.target))));
                assert!(exact.contains(&(Kind::Next, Some(call.resume))));
                assert_eq!(exact.len(), 2);
                for (rows, at, text) in [
                    (&explicit, call.site, format!("goto {:#x}", call.target)),
                    (&explicit, call.leave, format!("goto {:#x}", call.resume)),
                    (
                        &structured,
                        call.site,
                        format!("call {:#x} {{", call.target),
                    ),
                    (
                        &structured,
                        call.leave,
                        format!("}}    // resume at {:#x}", call.resume),
                    ),
                    (
                        &c_like,
                        call.site,
                        format!("// enter sub_{:x}", call.target),
                    ),
                    (
                        &c_like,
                        call.leave,
                        format!("// resume at {:#x}", call.resume),
                    ),
                ] {
                    assert!(
                        rows.iter().any(|r| r.origins == [at] && r.text == text),
                        "{text}"
                    );
                }
            }
            for row in explicit.iter().chain(&structured).chain(&c_like) {
                assert!(!row.origins.is_empty());
                for s in &row.origins {
                    assert_eq!(
                        s.slice(&bytes),
                        Some(report.graph.lines[&s.va].bytes.as_slice())
                    );
                }
            }
            // The second leaf must consume both definitions made in the first leaf.
            let first = &p.nodes[1];
            let product = &p.nodes[3].body[0];
            let lhs = first.body[0].output.id;
            let rhs = first.body[1].output.id;
            assert_eq!(product.expr, Op::Multiply32(Use::Def(lhs), Use::Def(rhs)));
            for (rows, text) in [
                (
                    &explicit,
                    format!("wrap_mul32(low32(v{lhs}), low32(v{rhs}))"),
                ),
                (&structured, format!("wrap_mul32(v{lhs}, v{rhs})")),
                (&c_like, format!("(value{lhs} * value{rhs})")),
            ] {
                assert!(
                    rows.iter()
                        .any(|r| { r.origins.contains(&product.source) && r.text.contains(&text) })
                );
            }
            let second_call_deps = p.dependencies(calls[1].site.va);
            assert!(second_call_deps.contains(&calls[0].site));
            assert!(second_call_deps.contains(&first.body[1].source));
            let exit = p.return_site().unwrap();
            let deps = p.dependencies(exit.va);
            for c in calls {
                assert!(deps.contains(&c.site) && deps.contains(&c.leave));
            }
            assert!(deps.contains(&first.body[1].source));
            for a in [0, 1, 3, 17, 0x8000_0000, u32::MAX] {
                for b in [0, 1, 3, 17, 0x8000_0000, u32::MAX] {
                    let mut expected = a.wrapping_add(3).wrapping_mul(b.wrapping_add(5));
                    if count >= 3 {
                        expected ^= 0x55;
                    }
                    if count == 4 {
                        expected = expected.wrapping_sub(7);
                    }
                    assert_eq!(global(p, a, b), Some(expected.wrapping_add(9)));
                }
            }
        }
    }
    Ok(())
}

#[test]
fn call_chains_stop_on_ambiguous_control_or_unmodeled_effects() -> Result<()> {
    type Mutation<'a> = (&'static str, &'a dyn Fn(&mut [u8]));
    for pe in [false, true] {
        let (code, targets) = chain(pe, 2);
        let cases: &[Mutation<'_>] = &[
            ("recursive caller", &|code| rel32(code, 2, 0)),
            ("repeated target", &|code| rel32(code, 7, targets[0])),
            ("shared continuation", &|code| rel32(code, 7, 12)),
            ("nested call", &|code| {
                code[targets[0]] = 0xe8;
                rel32(code, targets[0], targets[1]);
            }),
            ("indirect call", &|code| {
                code[2..7].copy_from_slice(&[0xff, 0xd0, 0x90, 0x90, 0x90])
            }),
            ("conditional continuation", &|code| {
                code[7..9].copy_from_slice(&[0x74, 0x03])
            }),
            ("unknown leaf instruction", &|code| {
                // `cpuid` (0x0f 0xa2): unmodeled non-trap instruction (unlike `ud2`, which
                // R4.18.5 models as a proven hardware trap exit).
                code[targets[0]..][..2].copy_from_slice(&[0x0f, 0xa2])
            }),
            ("leaf stack read", &|code| {
                code[targets[0]..][..3].copy_from_slice(&[0x8b, 0x04, 0x24])
            }),
            ("caller stack read", &|code| {
                code[12..15].copy_from_slice(&[0x8b, 0x04, 0x24])
            }),
            ("stack pointer as argument", &|code| code[1] = 0xe0), // mov eax, esp
            ("leaf memory read", &|code| {
                code[targets[0]..][..3].copy_from_slice(&[0x8b, 0x40, 0x04])
            }),
            ("leaf with no accumulator result", &|code| {
                code[targets[0] + 1] = 0xc3
            }),
            ("return adjusting stack", &|code| {
                code[targets[0] + 3..][..3].copy_from_slice(&[0xc2, 8, 0])
            }),
        ];
        for (case, mutate) in cases {
            let mut changed = code.clone();
            mutate(&mut changed);
            let bytes = arithmetic(pe, &changed);
            let report = Image::parse(&bytes)?.explain(None)?;
            assert!(
                matches!(report.flow, Flow::Partial(_)),
                "{case}: {:?}",
                report.flow
            );
            assert!(!report.graph.lines.is_empty(), "{case}");
            report.verify_sources(&bytes)?;
        }
        let bytes = arithmetic(pe, &chain(pe, 5).0);
        assert!(matches!(
            Image::parse(&bytes)?.explain(None)?.flow,
            Flow::Partial(_)
        ));
    }
    Ok(())
}

#[test]
fn serialized_calls_preserve_old_shape_and_reject_stale_later_boundaries() -> Result<()> {
    let single = crate::semantics::support::preview::leaf(false);
    let Flow::Ready(p) = Image::parse(&single)?.explain(None)?.flow else {
        panic!("expected the existing single-call fixture");
    };
    let json = serde_json::to_value(&p)?;
    assert!(json.get("call").is_some() && json.get("extra_calls").is_none());
    assert_eq!(serde_json::from_value::<Program>(json)?, p);

    let (code, _) = chain(false, 3);
    let bytes = arithmetic(false, &code);
    let Flow::Ready(p) = Image::parse(&bytes)?.explain(None)?.flow else {
        panic!("expected three verified calls");
    };
    let json = serde_json::to_value(&p)?;
    assert_eq!(serde_json::from_value::<Program>(json.clone())?, p);
    let mut malformed: Program = serde_json::from_value(json.clone())?;
    malformed.extra_calls[0].resume += 1;
    assert!(malformed.validate().is_err());
    let mut malformed: Program = serde_json::from_value(json.clone())?;
    malformed.extra_calls.swap(0, 1);
    assert!(malformed.validate().is_err());
    let mut malformed: Program = serde_json::from_value(json.clone())?;
    malformed.call = None;
    assert!(malformed.validate().is_err());
    let mut malformed: Program = serde_json::from_value(json)?;
    let first_arg = Use::Input(Slot(6));
    let Op::Multiply32(_, rhs) = &mut malformed.nodes[3].body[0].expr else {
        panic!("expected product with the clobbered register");
    };
    *rhs = first_arg;
    assert!(malformed.validate().is_err());
    Ok(())
}
