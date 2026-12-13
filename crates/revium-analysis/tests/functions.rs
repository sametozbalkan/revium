#[allow(dead_code)]
mod support;
use anyhow::Result;
use revium_analysis::{Image, semantics::Flow};
use revium_core::Va;
use support::preview::*;

#[test]
fn elf_detached_definition_can_be_selected_without_changing_the_initial_graph() -> Result<()> {
    let mut b = elf_specimen();
    b[0x1100] = 0xc3;
    let img = Image::parse(&b)?;
    let graph = img.structure(None)?;
    let catalog = img.functions(None)?;
    assert_eq!(graph.lines.len(), 1);
    assert_eq!(catalog.rows.len(), 2);
    assert_eq!(catalog.rows[&0x3ff110].names, ["player::draw"]);
    assert!(catalog.rows[&0x3ff110].calls.is_empty());
    assert!(catalog.rows[&0x3ff100].entry);
    assert!(img.functions(Some(Va(0x400108))).is_err());
    assert_eq!(img.structure(None)?, graph);
    b[24..32].fill(0);
    let img = Image::parse(&b)?;
    assert_eq!(img.functions(None)?.rows.len(), 2);
    assert!(img.explain(Some(Va(0x3ff110))).is_ok());
    Ok(())
}

fn pe_table() -> Vec<u8> {
    let mut b = pe_specimen();
    let put =
        |b: &mut [u8], at: usize, value: u32| b[at..at + 4].copy_from_slice(&value.to_le_bytes());
    // Two sorted runtime ranges. Only the first is reachable from the entry.
    for (at, value) in [
        (0x120, 0x2040),
        (0x124, 24),
        (0x440, 0x1010),
        (0x444, 0x101f),
        (0x448, 0x2080),
        (0x44c, 0x1060),
        (0x450, 0x1063),
        (0x454, 0x2080),
    ] {
        put(&mut b, at, value);
    }
    b[0x480] = 1;
    b[0x260..0x263].copy_from_slice(&[0x89, 0xf8, 0xc3]);
    b
}
#[test]
fn pe_merges_direct_call_evidence_and_supports_detached_runtime_start() -> Result<()> {
    let b = pe_table();
    let img = Image::parse(&b)?;
    let list = img.functions(None)?;
    assert_eq!(list.rows.len(), 3);
    let called = &list.rows[&0x140001010];
    assert_eq!(called.calls, [0x140001000]);
    assert_eq!(called.runtime_end, Some(0x14000101f));
    assert!(!img.structure(None)?.lines.contains_key(&0x140001060));
    assert!(matches!(
        img.explain(Some(Va(0x140001060)))?.flow,
        Flow::Ready(_)
    ));
    Ok(())
}

#[test]
fn bad_runtime_tables_cannot_donate_even_the_first_row() -> Result<()> {
    for (offset, bad) in [
        (0x120, 0x21f8u32),
        (0x124, 23),
        (0x124, u32::MAX),
        (0x44c, 0x1012),
        (0x450, 0x1061),
        (0x450, 0x3001),
        (0x454, 0x2220),
    ] {
        let mut b = pe_table();
        b[offset..offset + 4].copy_from_slice(&bad.to_le_bytes());
        let catalog = Image::parse(&b)?.functions(None)?;
        assert_eq!(catalog.rows.len(), 2);
        assert!(catalog.rows.values().all(|c| c.runtime_end.is_none()));
        assert_eq!(catalog.rows[&0x140001010].calls.len(), 1);
        assert!(!catalog.diagnostics.is_empty());
    }
    Ok(())
}
#[test]
fn stripped_entry_needs_no_external_metadata() -> Result<()> {
    for pe in [true, false] {
        let b = sum_loop(pe);
        let img = Image::parse(&b)?;
        let catalog = img.functions(None)?;
        assert_eq!(catalog.rows.len(), 1);
        assert!(catalog.rows[&img.entry().unwrap().0].entry);
    }
    Ok(())
}
