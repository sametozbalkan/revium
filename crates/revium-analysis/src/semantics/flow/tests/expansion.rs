use super::*;
use crate::semantics::support::preview::{countdown, saved_word};

fn sweep(r: &super::super::super::Report, pe: bool) -> Result<()> {
    let Flow::Ready(p) = &r.flow else {
        panic!("{:?}", r.flow)
    };
    let hints = p.input_hints(pe);
    assert_eq!(hints.iter().map(|h| h.position).collect::<Vec<_>>(), [1, 2]);
    let plan = p.loop_plan();
    for seed in (0..=255u32).chain([u32::MAX, u32::MAX - 1, 0x80000000, 0x01020304, 0x12345678]) {
        for count in 0..=64 {
            let reference = (1..=count).rev().fold(u64::from(seed), |acc, k| {
                (acc * 37 + u64::from(k)) & 0xffff_ffff
            });
            let expected = Some(reference as u32);
            assert_eq!(local(r, seed, count, false), expected, "PE={pe}");
            assert_eq!(local(r, seed, count, true), expected);
            assert_eq!(global(p, seed, count), expected);
            if let Some(plan) = &plan {
                assert_eq!(projected_loop(plan, seed, count), expected);
            }
        }
    }
    Ok(())
}

#[test]
fn zero_trip_loop_across_two_blocks() -> Result<()> {
    for pe in [false, true] {
        let bytes = countdown(pe);
        let r = Image::parse(&bytes)?.explain(None)?;
        r.verify_sources(&bytes)?;
        assert_eq!(r.covered(), 8);
        sweep(&r, pe)?;
        let Flow::Ready(mut p) = r.flow else { panic!() };
        assert_eq!(p.loop_kind(), Some("Pre-test loop"));
        let plan = p.loop_plan().unwrap();
        assert!(plan.after.is_some());
        let latch = plan.after.unwrap().start;
        let header = plan.body.start;
        let n = p.nodes.iter_mut().find(|n| n.start == header).unwrap();
        let stale = n.phis[0].incoming.values().next().copied().unwrap();
        n.phis[0].incoming.insert(latch, stale);
        assert!(p.validate().is_err());
    }
    Ok(())
}

#[test]
fn separate_latch_and_exit_mutation() -> Result<()> {
    // mov eax,edi / multiply and add / jump to latch / sub esi,1 / jne body / ret
    let bytes = arithmetic(
        false,
        &[
            0x89, 0xf8, 0x6b, 0xc0, 37, 1, 0xf0, 0xeb, 0, 0x83, 0xee, 1, 0x75, 0xf4, 0xc3,
        ],
    );
    let r = Image::parse(&bytes)?.explain(None)?;
    r.verify_sources(&bytes)?;
    let Flow::Ready(p) = r.flow else { panic!() };
    let plan = p.loop_plan().unwrap();
    assert_eq!(p.loop_kind(), Some("Post-test loop"));
    assert!(plan.before.is_some());
    for n in 1..=64 {
        let expected = Some(
            (1..=n)
                .rev()
                .fold(7u32, |acc, k| acc.wrapping_mul(37).wrapping_add(k)),
        );
        assert_eq!(global(&p, 7, n), expected);
        assert_eq!(projected_loop(&plan, 7, n), expected);
    }
    // Only the exit writes eax after entry. It must not become a recurrence.
    let bytes = arithmetic(
        false,
        &[
            0x89, 0xf8, 0x85, 0xf6, 0x74, 5, 0x83, 0xee, 1, 0xeb, 0xf7, 0xff, 0xc0, 0xc3,
        ],
    );
    let Flow::Ready(p) = Image::parse(&bytes)?.explain(None)?.flow else {
        panic!()
    };
    assert_eq!(p.loop_plan().unwrap().copies.len(), 1);
    assert_eq!(global(&p, 7, 0), Some(8));
    assert_eq!(global(&p, 7, 3), Some(8));
    Ok(())
}

#[test]
fn merged_word_needs_the_same_store_on_every_path() -> Result<()> {
    for pe in [false, true] {
        let bytes = saved_word(pe);
        let r = Image::parse(&bytes)?.explain(None)?;
        r.verify_sources(&bytes)?;
        let Flow::Ready(p) = &r.flow else {
            panic!("{:?}", r.flow)
        };
        assert_eq!(r.covered(), 10);
        for structured_view in [true, false] {
            let rows = p.rows(structured_view);
            let row = rows.iter().find(|r| r.text.contains("read_u32")).unwrap();
            assert_eq!(row.origins.len(), 2);
            assert_eq!(row.origins[1].va, r.graph.root);
        }
        let plan = p.diamond().unwrap();
        for a in (0..=255u32).chain([u32::MAX, 0x80000000]) {
            for b in (0..=255u32).chain([u32::MAX, 0x80000000]) {
                let expected = Some(a.wrapping_add(if a == b { b } else { a ^ b }));
                assert_eq!(global(p, a, b), expected);
                assert_eq!(structured(&plan, a, b), expected);
            }
        }
    }
    Ok(())
}

#[test]
fn reject_one_path_clobbers_and_loop_memory() -> Result<()> {
    let store = [0x89, 0x7c, 0x24, 0xf8];
    let load = [0x8b, 0x44, 0x24, 0xf8, 0xc3];
    for arm in [
        &[0x89, 0x74, 0x24, 0xfa][..],
        &[0x89, 0xfc],
        &[0x8b, 0x05, 0xf2, 0xff, 0xff, 0xff],
    ] {
        let code = [
            store.as_slice(),
            &[0x39, 0xf7, 0x75, arm.len() as u8],
            arm,
            &load,
        ]
        .concat();
        let bytes = arithmetic(false, &code);
        let r = Image::parse(&bytes)?.explain(None)?;
        r.verify_sources(&bytes)?;
        assert!(matches!(r.flow, Flow::Partial(_)));
    }
    // Since R4.18.9 mem2reg promotes non-escaped uniform-width diamond stack slots,
    // verify the same-offset `[rsp-8]` branch store now yields Ready with a stack Phi.
    {
        let arm = &[0x89, 0x74, 0x24, 0xf8][..];
        let code = [
            store.as_slice(),
            &[0x39, 0xf7, 0x75, arm.len() as u8],
            arm,
            &load,
        ]
        .concat();
        let bytes = arithmetic(false, &code);
        let r = Image::parse(&bytes)?.explain(None)?;
        r.verify_sources(&bytes)?;
        assert!(matches!(r.flow, Flow::Ready(_)));
    }
    for code in [
        [
            store.as_slice(),
            &[0x85, 0xf6, 0x74, 8],
            &[0x89, 0x74, 0x24, 0xfa],
            &store,
            &[0xeb, 0xf4],
            &load,
        ]
        .concat(),
        [
            store.as_slice(),
            &[0xeb, 0, 0x8b, 0x05, 0xf4, 0xff, 0xff, 0xff, 0xc3],
        ]
        .concat(),
        [
            &[0x8b, 0x05, 0xfa, 0xff, 0xff, 0xff, 0xeb, 0][..],
            &store,
            &load,
        ]
        .concat(),
        [&[0xeb, 0][..], &load].concat(),
    ] {
        let bytes = arithmetic(false, &code);
        assert!(matches!(
            Image::parse(&bytes)?.explain(None)?.flow,
            Flow::Partial(_)
        ));
    }
    Ok(())
}

#[test]
fn compiler_controls_gcc_countdown_and_rust_channel() -> Result<()> {
    let head = [0xf3, 0x0f, 0x1e, 0xfa, 0x89, 0xf8, 0x85, 0xf6, 0x74];
    let end = [
        0x8d, 0x14, 0xc0, 0x8d, 0x04, 0x90, 0x01, 0xf0, 0x83, 0xee, 1, 0x75, 0xf3, 0xc3,
    ];
    for mid in [
        &[0x16, 0x66, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0][..],
        &[0x13, 0x66, 0x0f, 0x1f, 0x44, 0, 0],
    ] {
        let bytes = arithmetic(false, &[head.as_slice(), mid, &end].concat());
        let r = Image::parse(&bytes)?.explain(None)?;
        r.verify_sources(&bytes)?;
        assert_eq!(r.covered(), 11);
        sweep(&r, false)?;
        let Flow::Ready(p) = &r.flow else { panic!() };
        assert!(
            p.rows(true)
                .iter()
                .any(|row| row.text.ends_with(" == 0") && row.origins.len() == 2)
        );
        assert!(
            p.rows(true)
                .iter()
                .filter(|r| r.text.contains("phi("))
                .count()
                < p.rows(false)
                    .iter()
                    .filter(|r| r.text.contains("phi("))
                    .count()
        );
    }
    let bytes = arithmetic(
        false,
        &[
            0xc1, 0xef, 9, 0x81, 0xe7, 0xff, 3, 0, 0, 0xc1, 0xe6, 10, 0x8d, 4, 0x3e, 0xc3,
        ],
    );
    let r = Image::parse(&bytes)?.explain(None)?;
    r.verify_sources(&bytes)?;
    let Flow::Ready(p) = &r.flow else { panic!() };
    for channel in 0..1024 {
        for other in (0..=63u32).chain([u32::MAX, 0x80000000]) {
            let pixel = 0xfff801ff | (channel << 9);
            let expected = Some(channel | other << 10);
            assert_eq!(local(&r, pixel, other, false), expected);
            assert_eq!(local(&r, pixel, other, true), expected);
            assert_eq!(global(p, pixel, other), expected);
        }
    }
    Ok(())
}

#[test]
fn immediate_words_cover_wrapping_negative_factors_and_masked_shifts() -> Result<()> {
    for (code, expected) in [
        (&[0x6b, 0xc7, 0xff, 0xc3][..], 0x7fff_ffff),
        (&[0x69, 0xc7, 0x01, 0, 1, 0, 0xc3], 0x8001_0001),
        (&[0x89, 0xf8, 0xc1, 0xe0, 33, 0xc3], 2),
        (&[0x89, 0xf8, 0xc1, 0xe8, 32, 0xc3], 0x8000_0001),
        (&[0x89, 0xf8, 0x83, 0xe0, 0x80, 0xc3], 0x8000_0000),
        (&[0x89, 0xf8, 0x83, 0xe8, 0xff, 0xc3], 0x8000_0002),
    ] {
        let bytes = arithmetic(false, code);
        let r = Image::parse(&bytes)?.explain(None)?;
        let Flow::Ready(p) = &r.flow else { panic!() };
        assert_eq!(global(p, 0x8000_0001, 0), Some(expected));
        assert_eq!(local(&r, 0x8000_0001, 0, true), Some(expected));
    }
    Ok(())
}

#[test]
fn stack_same_store_across_a_jump_preserves_byte_lane_and_origin() -> Result<()> {
    let bytes = arithmetic(
        false,
        &[
            0x89, 0x7c, 0x24, 0xf8, 0xeb, 0, 0x0f, 0xbe, 0x44, 0x24, 0xfa, 0xc3,
        ],
    );
    let r = Image::parse(&bytes)?.explain(None)?;
    r.verify_sources(&bytes)?;
    let Flow::Ready(p) = &r.flow else { panic!() };
    assert_eq!(global(p, 0x0080_0000, 0), Some((-128i32) as u32));
    assert_eq!(
        p.rows(true)
            .iter()
            .find(|row| row.text.contains("sign_extend_i8"))
            .unwrap()
            .origins[1]
            .va,
        r.graph.root
    );
    Ok(())
}
