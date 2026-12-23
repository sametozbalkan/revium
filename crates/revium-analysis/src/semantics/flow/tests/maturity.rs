use super::super::super::support::preview::{self, arithmetic};
use super::*;
use crate::semantics::Report;

fn analyze(bytes: &[u8]) -> Report {
    let report = Image::parse(bytes).unwrap().explain(None).unwrap();
    report.verify_sources(bytes).unwrap();
    report
}

fn ready(bytes: &[u8]) -> Program {
    let r = analyze(bytes);
    let Flow::Ready(p) = r.flow else {
        panic!("{:?}", r.flow)
    };
    p
}

#[test]
fn argument_and_return_in_a_narrow_leaf() {
    for pe in [false, true] {
        let p = ready(&preview::halves(pe));
        let call = p.call.unwrap();
        assert_eq!(call.resume, call.site.va + 5);
        assert_eq!(call.target, call.site.va + 11);
        for x in [0, 255, 65535, 65536, u32::MAX] {
            for y in [0, 1, u32::MAX] {
                assert_eq!(global(&p, x, y), Some(((x % 65536) * 32).wrapping_add(y)));
            }
        }
        let rows = p.c_like(pe).unwrap();
        assert!(
            rows.iter().any(
                |r| r.text.contains("0xffffu") && r.origins.iter().any(|s| s.va == call.target)
            )
        );
    }
}

#[test]
fn rotate_counts_low_aliases_and_flags() {
    for count in [0u8, 1, 31, 32, 33, 255] {
        for (op, right) in [(0xc0, false), (0xc8, true)] {
            let p = ready(&arithmetic(false, &[0x89, 0xf8, 0xc1, op, count, 0xc3]));
            for x in [0x12345678u32, 0, 1, 0x80000000, u32::MAX] {
                let n = u32::from(count) % 32;
                let k = if right { (32 - n) % 32 } else { n };
                let pair = (u64::from(x) << 32) | u64::from(x);
                assert_eq!(global(&p, x, 0), Some((pair >> (32 - k)) as u32));
            }
        }
    }
    // DIL is encoded with REX. Without it the same number is BH.
    let p = ready(&arithmetic(
        false,
        &[0x40, 0x0f, 0xb6, 0xc7, 0xd1, 0xc0, 0xc3],
    ));
    assert_eq!(global(&p, 0xffff_abcd, 0), Some(410));
    for code in [
        &[0x0f, 0xb6, 0xc7, 0xc3][..],
        &[0x0f, 0xb7, 0xc7, 0x74, 1, 0xc3, 0xc3],
        &[0x89, 0xf8, 0xd1, 0xc8, 0x74, 1, 0xc3, 0xc3],
    ] {
        assert!(matches!(
            analyze(&arithmetic(false, code)).flow,
            Flow::Partial(_)
        ));
    }
}

#[test]
fn field_widths_sources_and_invalid_bases() {
    for pe in [false, true] {
        let bytes = preview::record(pe);
        let p = ready(&bytes);
        let fields = p.field_hints();
        assert_eq!(
            fields
                .iter()
                .map(|h| (h.offset, h.bits))
                .collect::<Vec<_>>(),
            [(10, 8), (12, 16)]
        );
        let rows = p.c_like(pe).unwrap();
        for field in fields {
            assert!(
                rows.iter()
                    .any(|r| r.text.contains(&format!("read_le{}(", field.bits))
                        && r.origins == field.sites)
            );
        }
    }
    for code in [
        &[0x89, 0xf7, 0x0f, 0xb6, 0x07, 0xc3][..], // 32-bit truncated base
        &[0x64, 0x0f, 0xb6, 0x07, 0xc3],           // fs: segment override
        &[0x0f, 0xb6, 0x07, 0x89, 0x04, 0x24, 0xc3], // unframed [rsp+0] store
    ] {
        assert!(matches!(
            analyze(&arithmetic(false, code)).flow,
            Flow::Partial(_)
        ));
    }
}

#[test]
fn retry_leaves_large_callee_unresolved_and_preserves_limit() {
    let mut code = vec![0xe8, 1, 0, 0, 0, 0xc3];
    code.extend([0x90; 2048]);
    code.push(0xc3);
    let bytes = arithmetic(false, &code);
    let r = analyze(&bytes);
    assert_eq!(r.graph.lines.len(), 2);
    assert!(r.graph.symbols.contains("local listing"));
    assert!(
        r.graph
            .outgoing(r.graph.root)
            .any(|e| r.graph.unresolved(e))
    );
    if let Flow::Ready(p) = &r.flow {
        assert!(p.call.is_none());
        assert!(p.nodes.iter().flat_map(|n| &n.body).any(|a| matches!(
            a.expr,
            Op::AbiCall {
                provenance: crate::semantics::CallProvenance::UnverifiedInternalAbi,
                ..
            }
        )));
    }
    let large = arithmetic(false, &code[6..]);
    assert!(Image::parse(&large).unwrap().structure(None).is_err());
}

#[test]
fn early_returns_keep_distinct_edges_and_sites() {
    let p = ready(&arithmetic(
        false,
        &[0x39, 0xf7, 0x72, 3, 0x89, 0xf0, 0xc3, 0x89, 0xf8, 0xc3],
    ));
    let rows = p.c_like(false).unwrap();
    assert!(rows.iter().any(|r| r.text == "} else {"));
    assert!(!rows.iter().any(|r| r.text.contains("goto")));
    assert_eq!(
        rows.iter()
            .filter(|r| r.text.starts_with("return "))
            .count(),
        2
    );
    for (x, y) in [(1, 2), (2, 1), (0, u32::MAX)] {
        assert_eq!(global(&p, x, y), Some(x.min(y)));
    }
}
