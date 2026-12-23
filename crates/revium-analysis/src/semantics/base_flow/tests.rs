use super::*;
use crate::semantics::support::preview;

#[test]
fn exhausted_work_and_copy_limits_never_publish_a_prefix_as_complete() {
    let bytes = preview::ledger(false);
    let report = Image::parse(&bytes).unwrap().explain(None).unwrap();
    let accesses = report.memory_accesses();
    let limited = report.base_flow_with_budget(&accesses, 1, None);
    assert_eq!(limited.len(), 2);
    assert!(
        limited
            .values()
            .all(|r| r.stop.as_deref() == Some("Base flow work limit") && r.origin.is_none())
    );
    let mut code = [0x48, 0x89, 0xff].repeat(33);
    code.extend([0x8b, 0x47, 8, 0xc3]);
    assert_eq!(flow(&code)[0].stop.as_deref(), Some("Copy evidence limit"));
}

fn flow(code: &[u8]) -> Vec<BaseFlow> {
    let bytes = preview::arithmetic(false, code);
    let report = Image::parse(&bytes).unwrap().explain(None).unwrap();
    report.verify_sources(&bytes).unwrap();
    let rows = report.memory_accesses();
    let map = report.base_flow(&rows);
    assert_eq!(rows.len(), map.len());
    map.into_values().collect()
}

#[test]
fn copies_preserve_the_old_value_and_read_before_the_destination_write() {
    let rows = flow(&[
        0x48, 0x89, 0xf9, // rcx = rdi
        0x48, 0x89, 0xc8, // rax = rcx
        0x31, 0xff, // edi = 0
        0x48, 0x8b, 0x40, 8, // rax = [rax + 8]
        0x8b, 0x40, 8, 0xc3,
    ]);
    assert_eq!(rows[0].origin.as_deref(), Some("rdi"));
    assert_eq!(rows[0].copies, [0x2000, 0x2003]);
    assert_eq!(rows[1].stop_site, Some(0x2008));
    assert_eq!(rows[1].stop.as_deref(), Some("Register reassigned"));
}

#[test]
fn aliases_are_conservative_even_when_base_registers_differ() {
    for (base, offset, blocked) in [(0x47, 12, false), (0x47, 10, true), (0x46, 12, true)] {
        let rows = flow(&[0x89, 0x47, 8, 0x8b, base, offset, 0xc3]);
        assert_eq!(rows[0].origin.as_deref(), Some("rdi"));
        assert_eq!(rows[1].stop_site, blocked.then_some(0x2000));
        assert_eq!(rows[1].origin.is_none(), blocked);
    }
    let rows = flow(&[0x89, 0x04, 0xf7, 0x8b, 0x47, 16, 0xc3]);
    assert_eq!(rows[1].stop_site, Some(0x2000));
}

#[test]
fn the_first_width_loss_survives_later_clobbers_and_copies() {
    for mutation in [&[0xb4, 1][..], &[0x66, 0x89, 0xf8], &[0x89, 0xc0]] {
        let code = [
            &[0x48, 0x89, 0xf8][..],
            mutation,
            &[0x48, 0xff, 0xc0, 0x48, 0x89, 0xc1, 0x8b, 0x41, 8, 0xc3],
        ]
        .concat();
        let row = flow(&code).pop().unwrap();
        assert_eq!(row.stop_site, Some(0x2003));
        assert_eq!(row.stop.as_deref(), Some("Partial or width-changing write"));
        assert!(row.origin.is_none() && row.copies.is_empty());
    }
    let rows = flow(&[0x48, 0x0f, 0x44, 0xfe, 0x8b, 0x47, 8, 0xc3]); // cmove rdi,rsi
    assert_eq!(rows[0].stop_site, Some(0x2000));
}

#[test]
fn calls_and_overlapping_instructions_cannot_supply_an_entry_value() {
    for code in [
        &[0xff, 0xd0, 0x8b, 0x47, 8, 0xc3][..], // call rax
        &[0x74, 1, 0x48, 0x8b, 0x47, 8, 0xc3],  // branch into a prefix
    ] {
        let rows = flow(code);
        assert!(!rows.is_empty());
        assert!(
            rows.iter()
                .all(|r| r.origin.is_none() && r.stop_site.is_some()),
            "{rows:?}"
        );
    }
}

#[test]
fn back_edges_preserve_only_stable_bases_and_revoke_earlier_answers() {
    let stable = flow(&[0x85, 0xc0, 0x75, 0xfc, 0x8b, 0x47, 8, 0xc3]);
    assert_eq!(stable[0].origin.as_deref(), Some("rdi"));
    // The first pass reads the incoming rdi. Every subsequent pass may differ.
    let clobber = flow(&[0x8b, 0x47, 8, 0x48, 0x89, 0xf7, 0x75, 0xf8, 0xc3]);
    assert_eq!(
        clobber[0].stop.as_deref(),
        Some("Conflicting incoming bases")
    );
    let alias = flow(&[0x8b, 0x47, 8, 0x89, 0x46, 8, 0x75, 0xf8, 0xc3]);
    assert_eq!(alias[0].stop_site, Some(0x2003));
    assert!(alias[0].origin.is_none());
}

#[test]
fn local_status_is_distinct_from_a_register_origin() {
    // `add dword ptr [rdi+0x18000], 1` (disp > 65536) stays opaque while `mov eax, [rdi+8]` is skipped.
    let rows = flow(&[0x83, 0x87, 0x00, 0x80, 0x01, 0x00, 1, 0x8b, 0x47, 8, 0xc3]);
    assert_eq!(rows[0].status, "Opaque");
    assert_eq!(rows[1].status, "Skipped");
    assert!(rows.iter().all(|r| r.origin.as_deref() == Some("rdi")));
    assert_eq!(flow(&[0x8b, 0x47, 8, 0xc3])[0].status, "Modeled");
    for pe in [false, true] {
        for conflict in [false, true] {
            let bytes = preview::base_flow(pe, conflict);
            let r = Image::parse(&bytes).unwrap().explain(None).unwrap();
            let rows = r.memory_accesses();
            assert_eq!(rows.len(), 1);
            assert!(rows[0].verified);
            let row = &r.base_flow(&rows)[&rows[0].site];
            assert_eq!(row.status, "Modeled");
            assert_eq!(row.stop.is_some(), conflict);
            assert_eq!(row.copies.len(), if conflict { 0 } else { 2 });
        }
    }
}
