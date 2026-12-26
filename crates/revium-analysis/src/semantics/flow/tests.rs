mod boundaries4185;
mod bridge418;
mod control_flow4187;
mod diagnostics4184;
mod frames414;
mod semantics4186;
mod wide415;
use super::super::support::preview::{arithmetic, diamond, local_word, sum_loop};
use super::*;
use crate::Image;

fn check_diamond(mut run: impl FnMut(u32, u32) -> Option<u32>) {
    let reference = |a: u32, b: u32| -> u32 {
        let v = if a == b {
            a as i64 + b as i64
        } else {
            a as i64 - b as i64
        };
        (v ^ (b as i64)).rem_euclid(1_i64 << 32) as u32
    };
    let mut check = |a: u32, b: u32| {
        let expected = reference(a, b);
        let got = run(a, b);
        assert_eq!(
            got,
            Some(expected),
            "a={a} ({a:#010x}) b={b} ({b:#010x}) expected={expected} ({expected:#010x}) got={got:?}"
        );
    };
    for a in 0..256 {
        for b in 0..256 {
            check(a, b);
        }
    }
    let bounds = [
        0,
        1,
        2,
        255,
        256,
        32_767,
        32_768,
        65_535,
        65_536,
        i32::MAX as u32,
        i32::MIN as u32,
        i32::MIN as u32 + 1,
        u32::MAX - 1,
        u32::MAX,
    ];
    for &a in &bounds {
        for &b in &bounds {
            check(a, b);
        }
    }
    let mut state = 0x9e37_79b9_u32;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state
    };
    for i in 0..512 {
        let a = next();
        let b = if i % 4 == 3 { a } else { next() };
        check(a, b);
    }
}

#[test]
fn shape_and_sources() -> Result<()> {
    for pe in [false, true] {
        let bytes = diamond(pe);
        let r = Image::parse(&bytes)?.explain(None)?;
        r.verify_sources(&bytes)?;
        let Flow::Ready(p) = &r.flow else {
            panic!("{:?}", r.flow)
        };
        assert_eq!(p.nodes.len(), 4);
        assert_eq!(r.covered(), 8);
        let d = p.diamond().unwrap();
        assert_eq!(d.yes.start, d.head.start + 6);
        assert_eq!(d.no.start, d.head.start + 10);
        assert_eq!(d.join.dominators, Set::from([d.head.start, d.join.start]));
        assert_eq!(d.join.phis.len(), 1);
        assert_eq!(d.join.phis[0].incoming.len(), 2);
        for row in p.rows(false).into_iter().chain(p.rows(true)) {
            assert!(!row.origins.is_empty());
            for s in row.origins {
                assert_eq!(s.slice(&bytes), Some(r.graph.lines[&s.va].bytes.as_slice()));
            }
        }
    }
    Ok(())
}
fn eval(op: Op<u32>) -> Option<u32> {
    Some(match op {
        Op::ByteLogic32(x, m, n) => (x & m) ^ n,
        Op::Copy32(n) | Op::Constant32(n) => n,
        Op::MaskedZero(x, mask) => u32::from(x & u32::from(mask) == 0),
        Op::ScaledAdd(a, b, scale, offset) => {
            a.wrapping_add(b.wrapping_mul(scale)).wrapping_add(offset)
        }
        Op::Test32(a, b) => u32::from(a & b == 0),
        Op::Borrow32(_, x, y) => u32::from(x < y),
        Op::ScaledRemainder32(q, x, y, k) => x.wrapping_sub(q.wrapping_mul(y)).wrapping_mul(k),
        Op::IsZero(a) => u32::from(a == 0),
        Op::SubImmediate(a, b) => a.wrapping_sub(b),
        Op::Multiply(a, b) => a.wrapping_mul(b),
        Op::Quotient32(a, 0, b) => a.checked_div(b)?,
        Op::RotateImmediate(a, n) => a.rotate_left(n.into()),
        Op::Address64(va) => va as u32,
        Op::TableWord {
            index, words, add, ..
        } => words.get(index as usize)?.wrapping_add(add.unwrap_or(0)),
        Op::InsertLow(x, y, w) => (x & !w.mask()) | (y & w.mask()),
        Op::InsertLane64 {
            dst,
            src,
            dst_shift,
            src_shift,
            bits,
        } => {
            let lane_mask = (1u32 << bits) - 1;
            let dst_mask = lane_mask << dst_shift;
            (dst & !dst_mask) | (((src >> src_shift) & lane_mask) << dst_shift)
        }
        Op::SignExtend(x, w) => {
            if w.bits() == 8 {
                x as i8 as u32
            } else {
                x as i16 as u32
            }
        }
        Op::ZeroExtend(x, w) => x & w.mask(),
        Op::RotateLeft32(a, b) => a.rotate_left(b),
        Op::RotateRight32(a, b) => a.rotate_right(b),
        Op::Select32(c, x, y) => {
            if c != 0 {
                x
            } else {
                y
            }
        }
        Op::SelectBelow32(a, b, x, y) => {
            if a < b {
                x
            } else {
                y
            }
        }
        Op::SignedLe32(x, y) => u32::from((x as i32) <= (y as i32)),
        Op::SignedLt32(x, y) => u32::from((x as i32) < (y as i32)),
        Op::UnsignedLtImmediate(x, y) | Op::UnsignedLt32(x, y) => u32::from(x < y),
        Op::UnsignedLe32(x, y) => u32::from(x <= y),
        Op::AndImmediate(a, b) => a & b,
        Op::ShiftLeft(a, b) => a.wrapping_shl(u32::from(b)),
        Op::ShiftRight(a, b) => a.wrapping_shr(u32::from(b)),
        Op::EqualImmediate(x, y) => u32::from(x == y),
        Op::Neg32(x) => x.wrapping_neg(),
        Op::Not32(x) => !x,
        Op::Or32(x, y) | Op::OrImmediate(x, y) => x | y,
        Op::And32(x, y) => x & y,
        Op::XorImmediate(x, y) => x ^ y,
        Op::Multiply32(x, y) => x.wrapping_mul(y),
        Op::Equal32(x, y) => u32::from(x == y),
        Op::Add32(x, y) | Op::AddImmediate(x, y) => x.wrapping_add(y),
        Op::Store32 { source, .. } => source,
        Op::Reload {
            offset,
            base,
            source,
            width,
        } => {
            use super::super::Width::*;
            let part = source >> ((offset - base) * 8);
            match width {
                Word => part,
                U8 => part & 255,
                I8 => part as i8 as u32,
                U16 => part & 65535,
                I16 => part as i16 as u32,
                Qword => part,
            }
        }
        Op::Sub32(x, y) => x.wrapping_sub(y),
        Op::Xor32(x, y) => x ^ y,
        _ => return None,
    })
}

// Test builds only. Interpret the owned pure math nodes, never execute input bytes.
fn local(r: &super::super::Report, a: u32, b: u32, ssa: bool) -> Option<u32> {
    use super::super::Value;
    let mut state = [0; COUNT];
    // Mirror arguments into both fixture ABIs. Test hints separately.
    state[1] = a;
    state[2] = b;
    state[7] = a;
    state[6] = b;
    let mut pc = r.graph.root;
    for _ in 0..(r.traces.len() + 512) {
        let t = r.traces.get(&pc)?;
        let entry = state;
        let mut defs = [0; 16];
        let mut next = None;
        for (i, s) in t.steps.iter().enumerate() {
            let op = if ssa {
                s.ssa.map(|v| match v {
                    Value::Input(slot) => entry[slot.0 as usize],
                    Value::Definition(d) => defs[d],
                })
            } else {
                s.raw.map(|reg| state[reg.0 as usize])
            };
            match op {
                Op::EntryMarker | Op::Padding | Op::Frame { .. } => continue,
                Op::ResultBranch {
                    word,
                    on_equal,
                    taken,
                    other,
                } => {
                    next = Some(if (word == 0) == on_equal {
                        taken
                    } else {
                        other
                    })
                }
                Op::Branch {
                    zero,
                    on_equal,
                    taken,
                    other,
                } => {
                    next = Some(if (zero != 0) == on_equal {
                        taken
                    } else {
                        other
                    })
                }
                Op::Jump(to) => next = Some(to),
                Op::Return => return Some(state[0]),
                _ => {
                    defs[i] = eval(op)?;
                    state[s.destination?.0 as usize] = defs[i];
                }
            }
        }
        let last = t.steps.last()?.source;
        pc = next.unwrap_or(last.va + last.len as u64);
    }
    None
}

fn get(v: Use, values: &[u32], a: u32, b: u32) -> u32 {
    match v {
        Use::Input(Slot(1)) => a,
        Use::Input(Slot(2)) => b,
        Use::Input(Slot(7)) => a,
        Use::Input(Slot(6)) => b,
        Use::Input(Slot(0 | 3 | 8)) => 0,
        Use::Input(_) => panic!("unexpected input"),
        Use::Def(i) => values[i],
    }
}

fn body(n: &Node, values: &mut [u32], a: u32, b: u32) -> Option<()> {
    for line in &n.body {
        values[line.output.id] = eval(line.expr.map(|v| get(v, values, a, b)))?;
    }
    Some(())
}

pub(super) fn global(p: &Program, a: u32, b: u32) -> Option<u32> {
    let mut values = [0; 32];
    let mut pred = None;
    let mut pc = p.nodes.first()?.start;
    for _ in 0..(p.nodes.len() + 512) {
        let n = p.nodes.iter().find(|n| n.start == pc)?;
        let previous = values;
        for phi in &n.phis {
            values[phi.output.id] = get(*phi.incoming.get(&pred?)?, &previous, a, b);
        }
        body(n, &mut values, a, b)?;
        pred = Some(pc);
        pc = match &n.exit {
            Exit::Next(to) => *to,
            Exit::If { condition, yes, no } => {
                if get(*condition, &values, a, b) != 0 {
                    *yes
                } else {
                    *no
                }
            }
            Exit::Switch {
                selector,
                default,
                cases,
                ..
            } => {
                let key = get(*selector, &values, a, b);
                cases
                    .iter()
                    .find_map(|&(k, target)| (k == key).then_some(target))
                    .unwrap_or(*default)
            }
            Exit::Return(v) => return Some(get((*v)?, &values, a, b)),
            Exit::NoReturn | Exit::Trap => return None,
        }
    }
    None
}

fn structured(d: &presentation::Diamond<'_>, a: u32, b: u32) -> Option<u32> {
    let mut values = [0; 32];
    body(d.head, &mut values, a, b)?;
    let yes = get(d.condition, &values, a, b) != 0;
    body(if yes { d.yes } else { d.no }, &mut values, a, b)?;
    for (out, l, r) in &d.copies {
        values[out.id] = get(if yes { *l } else { *r }, &values, a, b);
    }
    body(d.join, &mut values, a, b)?;
    let Exit::Return(Some(v)) = d.join.exit else {
        return None;
    };
    Some(get(v, &values, a, b))
}

#[test]
fn independent_oracle_matches_all_four_stages_on_both_formats() -> Result<()> {
    for pe in [false, true] {
        let report = Image::parse(&diamond(pe))?.explain(None)?;
        let Flow::Ready(p) = &report.flow else {
            panic!()
        };
        let d = p.diamond().unwrap();
        check_diamond(|a, b| {
            let raw = local(&report, a, b, false);
            assert_eq!(raw, local(&report, a, b, true));
            assert_eq!(raw, global(p, a, b));
            assert_eq!(raw, structured(&d, a, b));
            raw
        });
    }
    Ok(())
}

#[test]
fn bad_phi_predecessors_missing_arms_and_sibling_uses_fail() -> Result<()> {
    let bytes = diamond(false);
    let mut report = Image::parse(&bytes)?.explain(None)?;
    let Flow::Ready(p) = &mut report.flow else {
        panic!()
    };
    let main = p.nodes[0].start;
    let l = main + 6;
    let r = main + 10;
    let args = &mut p.nodes[3].phis[0].incoming;
    let a = args[&l];
    let b = args[&r];
    args.insert(l, b);
    args.insert(r, a);
    assert!(p.validate().is_err());
    p.nodes[3].phis[0].incoming.remove(&r);
    assert!(p.validate().is_err());
    p.nodes[3].phis[0].incoming = Map::from([(r, b), (l, a)]);
    p.validate()?;
    p.nodes[3].dominators.insert(l);
    assert!(p.validate().is_err());
    assert!(report.verify_sources(&bytes).is_err());
    Ok(())
}

#[test]
fn unproven_guards_opaque_paths_and_cycles_preserve_the_listing() -> Result<()> {
    for (at, change) in [
        (2, &[1, 0xf7][..]),
        (5, &[0]),
        (6, &[0xf8, 0x90]),
        (8, &[0xeb, 0xf6]),
    ] {
        let mut bytes = diamond(false);
        bytes[0x100 + at..0x100 + at + change.len()].copy_from_slice(change);
        let r = Image::parse(&bytes)?.explain(None)?;
        assert!(matches!(r.flow, Flow::Partial(_)), "case {at}");
        assert!(!r.graph.lines.is_empty());
        r.verify_sources(&bytes)?;
    }
    Ok(())
}

#[test]
fn compare_is_bound_to_the_correct_result_after_overflow() -> Result<()> {
    let mut bytes = diamond(false);
    // Increase the first operand by one before comparing the wrapped result with b.
    let mut code = bytes.split_off(0x100);
    code[2..4].copy_from_slice(&[0x39, 0xf0]);
    code.splice(2..2, [0xb9, 1, 0, 0, 0, 0x01, 0xc8]);
    for at in [96, 104] {
        bytes[at..at + 8].copy_from_slice(&(code.len() as u64).to_le_bytes());
    }
    bytes.extend(code);
    let r = Image::parse(&bytes)?.explain(None)?;
    let Flow::Ready(p) = &r.flow else { panic!() };
    for (a, b) in [(u32::MAX, 0), (u32::MAX, 1), (0, 1), (0, 2)] {
        let x = a.wrapping_add(1);
        let expected = Some(
            (if x == b {
                x.wrapping_add(b)
            } else {
                x.wrapping_sub(b)
            }) ^ b,
        );
        assert_eq!(global(p, a, b), expected);
        assert_eq!(structured(&p.diamond().unwrap(), a, b), expected);
    }
    Ok(())
}
#[test]
fn missing_merge_and_stale_incoming_values_are_rejected() -> Result<()> {
    let Flow::Ready(mut p) = Image::parse(&diamond(false))?.explain(None)?.flow else {
        panic!()
    };
    let stale = Use::Def(p.nodes[0].body[0].output.id);
    let first = p.nodes[1].start;
    p.nodes[3].phis[0].incoming.insert(first, stale);
    assert!(p.validate().is_err());
    p.nodes[3].phis.clear();
    assert!(p.validate().is_err());
    Ok(())
}

#[test]
fn equal_branch_inverts_the_two_paths() -> Result<()> {
    let mut bytes = diamond(false);
    bytes[0x104] = 0x74;
    let r = Image::parse(&bytes)?.explain(None)?;
    let Flow::Ready(p) = &r.flow else { panic!() };
    let d = p.diamond().unwrap();
    assert_eq!(d.yes.start, 0x200a);
    for (a, b) in [(10u32, 10u32), (0, 1), (5, 7)] {
        let expected = Some(
            (if a == b {
                a.wrapping_sub(b)
            } else {
                a.wrapping_add(b)
            }) ^ b,
        );
        assert_eq!(structured(&d, a, b), expected);
        assert_eq!(global(p, a, b), expected);
    }
    Ok(())
}
#[test]
fn compiler_control_projections_match_the_word_formula() -> Result<()> {
    // Only the bytes of the owned functions in word.c and word.rs.
    let gcc: &[u8] = &[
        0xf3, 0x0f, 0x1e, 0xfa, 0x29, 0xf7, 0x89, 0xf8, 0x31, 0xf0, 0xc3,
    ];
    let rust: &[u8] = &[0x89, 0xf8, 0x29, 0xf0, 0x31, 0xf0, 0xc3];
    for (code, count) in [(gcc, 5), (rust, 4)] {
        let mut bytes = diamond(false);
        bytes.truncate(0x100);
        bytes.extend_from_slice(code);
        for at in [96, 104] {
            bytes[at..at + 8].copy_from_slice(&(code.len() as u64).to_le_bytes());
        }
        let r = Image::parse(&bytes)?.explain(None)?;
        r.verify_sources(&bytes)?;
        assert_eq!(r.covered(), count);
        let Flow::Ready(p) = &r.flow else { panic!() };
        assert_eq!(p.rows(true).len(), count);
        for a in (0u32..256).chain([u32::MAX]) {
            for b in (0u32..256).chain([u32::MAX]) {
                let expected = Some(((a as i64 - b as i64) ^ (b as i64)) as u32);
                assert_eq!(local(&r, a, b, false), expected);
                assert_eq!(local(&r, a, b, true), expected);
                assert_eq!(global(p, a, b), expected);
            }
        }
    }
    Ok(())
}

#[test]
fn a_partial_word_merge_does_not_claim_the_upper_half_at_exit() -> Result<()> {
    for untouched in [0x107, 0x10b] {
        let mut bytes = diamond(false);
        // Leave the incoming accumulator intact on exactly one arm.
        bytes[0x101] = 0xff;
        bytes[untouched] = 0xf7;
        bytes[0x10c] = 0xc3;
        let Flow::Ready(p) = Image::parse(&bytes)?.explain(None)?.flow else {
            panic!()
        };
        for structured in [false, true] {
            let rows = p.rows(structured);
            assert!(rows.iter().any(|r| r.text.contains("low32(in.rax)")));
            assert!(rows.last().unwrap().text.contains("eax at exit"));
        }
    }
    let mut bytes = diamond(false);
    bytes[0x100..0x108].copy_from_slice(&[0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3]);
    let Flow::Ready(p) = Image::parse(&bytes)?.explain(None)?.flow else {
        panic!()
    };
    assert!(p.rows(true).last().unwrap().text.contains("rax at exit"));
    Ok(())
}

#[test]
fn mixed_arm_with_no_write_uses_the_correct_entry_version() -> Result<()> {
    let mut bytes = diamond(false);
    // The false branch changes EDI instead of EAX. EAX keeps its prior definition.
    bytes[0x10b] = 0xf7;
    let r = Image::parse(&bytes)?.explain(None)?;
    let Flow::Ready(p) = &r.flow else { panic!() };
    let d = p.diamond().unwrap();
    assert_eq!(d.copies.len(), 2);
    for (a, b) in [(3u32, 5u32), (u32::MAX, 1), (8, 8)] {
        let expected = Some((if a == b { a.wrapping_add(b) } else { a }) ^ b);
        assert_eq!(structured(&d, a, b), expected);
        assert_eq!(global(p, a, b), expected);
    }
    Ok(())
}

fn check_sum_loop(mut run: impl FnMut(u32, u32) -> Option<u32>) {
    let extra = [
        u32::MAX,
        u32::MAX - 1,
        0x8000_0000,
        0xFFFF_FF00,
        u32::MAX - 32_639,
    ];
    for seed in (0..=255u32).chain(extra) {
        for n in 1..=256u32 {
            let expected = seed.wrapping_add((n as u64 * (n as u64 - 1) / 2) as u32);
            assert_eq!(run(seed, n), Some(expected), "seed={seed} n={n}");
        }
    }
}

fn projected_loop(plan: &presentation::Loop<'_>, a: u32, b: u32) -> Option<u32> {
    let mut values = [0; 32];
    body(plan.entry, &mut values, a, b)?;
    for (dst, init, _) in &plan.copies {
        values[dst.id] = get(*init, &values, a, b)
    }
    for _ in 0..257 {
        if let Some(before) = plan.before {
            body(before, &mut values, a, b)?;
        }
        body(plan.body, &mut values, a, b)?;
        if (get(plan.condition, &values, a, b) != 0) == plan.exit_on_true {
            body(plan.tail, &mut values, a, b)?;
            let Exit::Return(Some(v)) = plan.tail.exit else {
                return None;
            };
            return Some(get(v, &values, a, b));
        }
        if let Some(after) = plan.after {
            body(after, &mut values, a, b)?;
        }
        let before = values;
        for (dst, _, next) in &plan.copies {
            values[dst.id] = get(*next, &before, a, b)
        }
    }
    None
}

#[test]
fn post_test_loop_agrees_with_closed_form_at_every_stage() -> Result<()> {
    for pe in [false, true] {
        let bytes = sum_loop(pe);
        let r = Image::parse(&bytes)?.explain(None)?;
        r.verify_sources(&bytes)?;
        assert_eq!(r.covered(), 7);
        let Flow::Ready(p) = &r.flow else { panic!() };
        let plan = p.loop_plan().unwrap();
        assert_eq!(plan.copies.len(), 2);
        let rows = p.rows(true);
        assert!(rows.iter().any(|r| r.text.contains("(v2, v3) = (v4, v5)")));
        for row in rows.into_iter().chain(p.rows(false)) {
            assert!(!row.origins.is_empty());
            for s in row.origins {
                assert_eq!(s.slice(&bytes), Some(r.graph.lines[&s.va].bytes.as_slice()));
            }
        }
        assert_eq!(projected_loop(&plan, 7, 0), None);
        check_sum_loop(|seed, n| {
            let raw = local(&r, seed, n, false);
            assert_eq!(raw, local(&r, seed, n, true));
            assert_eq!(raw, global(p, seed, n));
            assert_eq!(raw, projected_loop(&plan, seed, n));
            raw
        });
    }
    Ok(())
}

#[test]
fn loop_rejects_missing_self_and_wrong_versions_and_handles_reverse_guard() -> Result<()> {
    let mut bytes = sum_loop(false);
    let Flow::Ready(mut p) = Image::parse(&bytes)?.explain(None)?.flow else {
        panic!()
    };
    let header = p.nodes[1].start;
    let other = p.nodes[1].phis[1].incoming[&header];
    let prev = p.nodes[1].phis[0].incoming.remove(&header).unwrap();
    assert!(p.validate().is_err());
    p.nodes[1].phis[0].incoming.insert(header, other);
    assert!(p.validate().is_err());
    p.nodes[1].phis[0].incoming.insert(header, prev);
    p.validate()?;
    p.nodes[1].phis.clear();
    assert!(p.validate().is_err());
    bytes[0x10e] = 0x74;
    let Flow::Ready(p) = Image::parse(&bytes)?.explain(None)?.flow else {
        panic!()
    };
    let plan = p.loop_plan().unwrap();
    assert!(!plan.exit_on_true);
    assert_eq!(projected_loop(&plan, 123, 1), Some(124));
    assert_eq!(projected_loop(&plan, 123, 2), Some(123));
    Ok(())
}

#[test]
fn local_lane_width_and_signedness_agree_with_bytes() -> Result<()> {
    for pe in [false, true] {
        let bytes = local_word(pe);
        let r = Image::parse(&bytes)?.explain(None)?;
        r.verify_sources(&bytes)?;
        let Flow::Ready(p) = &r.flow else { panic!() };
        let rows = p.rows(true);
        assert_eq!(rows[1].origins[1], rows[0].origins[0]);
        assert_eq!(rows[2].origins[1], rows[0].origins[0]);
        for lo in 0..=255u8 {
            for hi in 0..=255u8 {
                let word = u32::from_le_bytes([lo, 42, hi, hi]);
                let reference = Some(
                    (i32::from(i8::from_le_bytes([lo])) + i32::from(u16::from_le_bytes([hi, hi])))
                        as u32,
                );
                assert_eq!(local(&r, word, 0, false), reference);
                assert_eq!(local(&r, word, 0, true), reference);
                assert_eq!(global(p, word, 0), reference);
            }
        }
    }
    Ok(())
}

#[test]
fn uninitialized_clobbered_or_aliased_stack_is_not_forwarded() -> Result<()> {
    let store = [0x89, 0x7c, 0x24, 0xf8];
    let read = [0x8b, 0x44, 0x24, 0xf8, 0xc3];
    let analyze =
        |parts: &[&[u8]]| Image::parse(&arithmetic(false, &parts.concat()))?.explain(None);
    for case in [
        analyze(&[&read])?,
        analyze(&[&store, &[0x89, 0x74, 0x24, 0xfa], &read])?,
        analyze(&[&store, &[0x89, 0xfc], &read])?,
        analyze(&[&store, &[0x0f, 0xb7, 0x44, 0x24, 0xfb, 0xc3]])?,
        analyze(&[&store, &[0xeb, 0, 0x89, 0xfc], &read])?,
        analyze(&[&store, &[0x8b, 0x05, 0xf6, 0xff, 0xff, 0xff, 0xc3]])?,
    ] {
        assert!(matches!(case.flow, Flow::Partial(_)));
        assert!(!case.graph.lines.is_empty());
    }
    let r = analyze(&[&store, &[0x89, 0x74, 0x24, 0xf8], &read])?;
    let Flow::Ready(mut p) = r.flow else { panic!() };
    assert_eq!(global(&p, 2, 99), Some(99));
    if let Op::Reload { source, .. } = &mut p.nodes[0].body[2].expr {
        *source = Use::Def(0)
    }
    assert!(p.validate().is_err());
    Ok(())
}

#[test]
fn gcc_series_variants_match_the_same_reference() -> Result<()> {
    // preview_series from tests/support/regions.c, GCC 15.2 -O1 / -O2.
    let simple = [
        0xf3, 0x0f, 0x1e, 0xfa, 0x89, 0xf8, 0xba, 0, 0, 0, 0, 0x0f, 0x1f, 0x44, 0, 0, 0x01, 0xd0,
        0x83, 0xc2, 1, 0x39, 0xf2, 0x75, 0xf7, 0xc3,
    ];
    let paired = [
        0xf3, 0x0f, 0x1e, 0xfa, 0x89, 0xf8, 0x31, 0xd2, 0x40, 0xf6, 0xc6, 1, 0x74, 0x12, 0xba, 1,
        0, 0, 0, 0x39, 0xf2, 0x74, 0x15, 0x66, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0, 0x8d, 0x44, 0x50,
        1, 0x83, 0xc2, 2, 0x39, 0xf2, 0x75, 0xf5, 0xc3, 0xc3,
    ];
    for (code, count) in [(simple.as_slice(), 9), (paired.as_slice(), 15)] {
        let bytes = arithmetic(false, code);
        let r = Image::parse(&bytes)?.explain(None)?;
        r.verify_sources(&bytes)?;
        assert_eq!(r.covered(), count, "{:?}", r.flow);
        let Flow::Ready(p) = &r.flow else {
            panic!("{:?}", r.flow)
        };
        assert!(p.has_loop());
        assert_eq!(p.loop_plan().is_some(), count == 9);
        check_sum_loop(|a, b| {
            let got = global(p, a, b);
            assert_eq!(got, local(&r, a, b, false));
            assert_eq!(got, local(&r, a, b, true));
            got
        });
    }
    Ok(())
}

#[test]
fn narrow_loads_distinguish_signed_halfword_and_unsigned_byte() -> Result<()> {
    let code = [
        0x89, 0x7c, 0x24, 0xfc, // one word
        0x0f, 0xbf, 0x44, 0x24, 0xfc, // signed low half
        0x0f, 0xb6, 0x4c, 0x24, 0xff, // unsigned upper byte
        0x01, 0xc8, 0xc3,
    ];
    let bytes = arithmetic(false, &code);
    let r = Image::parse(&bytes)?.explain(None)?;
    let Flow::Ready(p) = &r.flow else { panic!() };
    for half in [0i16, 1, -1, i16::MIN, i16::MAX] {
        for high in [0u8, 1, 127, 128, 255] {
            let [lo, hi] = half.to_le_bytes();
            let input = u32::from_le_bytes([lo, hi, 42, high]);
            let expected = Some((i32::from(half) + i32::from(high)) as u32);
            assert_eq!(global(p, input, 0), expected);
            assert_eq!(local(&r, input, 0, true), expected);
        }
    }
    Ok(())
}

#[test]
fn byte_test_does_not_guess_high_registers_or_reuse_clobbered_flags() -> Result<()> {
    // INC overwrites ZF — must stay Partial.
    let code = &[0x40, 0xf6, 0xc6, 1, 0xff, 0xc0, 0x74, 1, 0xc3, 0xc3][..];
    let bytes = arithmetic(false, code);
    let r = Image::parse(&bytes)?.explain(None)?;
    r.verify_sources(&bytes)?;
    assert!(matches!(r.flow, Flow::Partial(_)));
    // R4.18.17: `test ah, 1; je` is now modeled accurately via `Op::TestHighByteImm`.
    let tah_bytes = arithmetic(false, &[0xf6, 0xc4, 1, 0x74, 1, 0xc3, 0xc3]);
    let tah = Image::parse(&tah_bytes)?.explain(None)?;
    tah.verify_sources(&tah_bytes)?;
    assert!(matches!(tah.flow, Flow::Ready(_)));
    assert!(matches!(
        tah.traces[&tah.graph.root].steps[0].raw,
        Op::TestHighByteImm(_, 1)
    ));
    Ok(())
}

mod arithmetic49;
mod decompiler;
mod depth;
mod expansion;
mod index412;
mod integrity;
mod leaves;
mod maturity;
mod paths413;
mod values413;
mod widths;
