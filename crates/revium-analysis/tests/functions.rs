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
const EXP_RVA: u32 = 0x2080;
const EXP_FILE: usize = 0x480;
const EXP_FUNCS: usize = EXP_FILE + 0x28;
const EXP_NAMES: usize = EXP_FILE + 0x40;
const EXP_ORDS: usize = EXP_FILE + 0x54;

/// pe_table plus an export directory in .rdata (file 0x480). Slots:
/// 0 runtime code, 1-2 detached code (aliases), 3 data, 4 forwarder,
/// 5 ordinal-only code with no name.
fn pe_exports() -> Vec<u8> {
    let mut b = pe_table();
    let put =
        |b: &mut [u8], at: usize, value: u32| b[at..at + 4].copy_from_slice(&value.to_le_bytes());
    b[0x280..0x283].copy_from_slice(&[0x89, 0xf8, 0xc3]);
    b[0x290..0x293].copy_from_slice(&[0x89, 0xf8, 0xc3]);
    let mut at = EXP_FILE + 0x60;
    let mut rvas = Vec::new();
    for text in [
        b"Preview\0".as_slice(),
        b"runtime_exported\0".as_slice(),
        b"detached_export\0".as_slice(),
        b"detached_alias\0".as_slice(),
        b"data_export\0".as_slice(),
        b"forwarded_export\0".as_slice(),
    ] {
        rvas.push(EXP_RVA + (at - EXP_FILE) as u32);
        b[at..at + text.len()].copy_from_slice(text);
        at += text.len();
    }
    let forwarder = EXP_RVA + (at - EXP_FILE) as u32;
    b[at..at + 14].copy_from_slice(b"Preview.Other\0");
    at += 14;
    put(&mut b, 0x108, EXP_RVA);
    put(&mut b, 0x10c, (at - EXP_FILE) as u32);
    put(&mut b, EXP_FILE + 12, rvas[0]);
    put(&mut b, EXP_FILE + 16, 1);
    put(&mut b, EXP_FILE + 20, 6);
    put(&mut b, EXP_FILE + 24, 5);
    put(&mut b, EXP_FILE + 28, EXP_RVA + 0x28);
    put(&mut b, EXP_FILE + 32, EXP_RVA + 0x40);
    put(&mut b, EXP_FILE + 36, EXP_RVA + 0x54);
    for (i, rva) in [0x1060, 0x1080, 0x1080, 0x2008, forwarder, 0x1090]
        .iter()
        .enumerate()
    {
        put(&mut b, EXP_FUNCS + i * 4, *rva);
    }
    for (i, rva) in rvas[1..].iter().enumerate() {
        put(&mut b, EXP_NAMES + i * 4, *rva);
    }
    for (i, ordinal) in [0u16, 1, 2, 3, 4].iter().enumerate() {
        b[EXP_ORDS + i * 2..EXP_ORDS + i * 2 + 2].copy_from_slice(&ordinal.to_le_bytes());
    }
    b
}
#[test]
fn pe_named_code_exports_merge_without_data_forwarders_or_ordinal_only() -> Result<()> {
    let bytes = pe_exports();
    let image = Image::parse(&bytes)?;
    let catalog = image.functions(None)?;
    let detached_graph = image.structure(Some(Va(0x140001080)))?;
    assert_eq!(
        detached_graph.functions[&0x140001080],
        ["detached_export", "detached_alias"]
    );
    assert!(!image.structure(None)?.functions.contains_key(&0x140001080));
    assert_eq!(catalog.rows.len(), 4);
    assert!(catalog.diagnostics.is_empty(), "{:?}", catalog.diagnostics);
    let runtime = &catalog.rows[&0x140001060];
    assert!(runtime.export);
    assert_eq!(runtime.names, ["runtime_exported"]);
    assert_eq!(runtime.runtime_end, Some(0x140001063));
    let detached = &catalog.rows[&0x140001080];
    assert!(detached.export);
    assert_eq!(detached.names, ["detached_export", "detached_alias"]);
    assert_eq!(detached.label(0x140001080), "detached_export");
    assert!(detached.evidence().contains("PE export"));
    assert!(detached.calls.is_empty() && detached.runtime_end.is_none());
    assert!(!catalog.rows.contains_key(&0x140002008));
    assert!(!catalog.rows.contains_key(&0x140001090));
    assert!(!catalog.rows[&0x140001000].export);
    let called = &catalog.rows[&0x140001010];
    assert!(!called.export && called.names.is_empty());
    assert_eq!(called.calls, [0x140001000]);
    assert_eq!(called.runtime_end, Some(0x14000101f));
    Ok(())
}
#[test]
fn absent_export_directory_is_silent() -> Result<()> {
    let catalog = Image::parse(&pe_table())?.functions(None)?;
    assert_eq!(catalog.rows.len(), 3);
    assert!(catalog.diagnostics.is_empty(), "{:?}", catalog.diagnostics);
    assert!(catalog.rows.values().all(|c| !c.export));
    Ok(())
}
#[test]
fn malformed_exports_donate_nothing_and_keep_runtime_and_entry() -> Result<()> {
    let put =
        |b: &mut [u8], at: usize, value: u32| b[at..at + 4].copy_from_slice(&value.to_le_bytes());
    for case in 0..10 {
        let mut b = pe_exports();
        match case {
            0 => put(&mut b, 0x10c, 39),
            1 => put(&mut b, EXP_FILE + 20, u32::MAX),
            2 => put(&mut b, EXP_FILE + 24, 513),
            3 => put(&mut b, EXP_FILE + 28, 0x2900),
            4 => b[EXP_ORDS + 2..EXP_ORDS + 4].copy_from_slice(&6u16.to_le_bytes()),
            5 => {
                b[0x5f0..0x600].fill(b'A');
                put(&mut b, EXP_NAMES, 0x21f0);
            }
            6 => put(&mut b, EXP_NAMES, 0x2900),
            7 => put(&mut b, EXP_FILE + 36, 0),
            8 => {
                b[0x5f0..0x600].fill(b'A');
                b.push(0);
                put(&mut b, EXP_NAMES, 0x21f0);
            }
            _ => put(&mut b, 0x108, 0x2900),
        }
        let catalog = Image::parse(&b)?.functions(None)?;
        assert_eq!(catalog.rows.len(), 3, "case {case}");
        assert!(
            catalog
                .rows
                .values()
                .all(|c| !c.export && c.names.is_empty()),
            "case {case}"
        );
        assert!(catalog.rows[&0x140001000].entry, "case {case}");
        assert_eq!(
            catalog.rows[&0x140001010].calls,
            [0x140001000],
            "case {case}"
        );
        assert_eq!(
            catalog.rows[&0x140001010].runtime_end,
            Some(0x14000101f),
            "case {case}"
        );
        assert_eq!(
            catalog.rows[&0x140001060].runtime_end,
            Some(0x140001063),
            "case {case}"
        );
        assert!(
            catalog
                .diagnostics
                .iter()
                .any(|d| d.starts_with("PE exports unavailable")),
            "case {case}: {:?}",
            catalog.diagnostics
        );
    }
    Ok(())
}
#[test]
fn malformed_runtime_does_not_discard_exports() -> Result<()> {
    let mut b = pe_exports();
    b[0x124..0x128].copy_from_slice(&23u32.to_le_bytes());
    let catalog = Image::parse(&b)?.functions(None)?;
    assert_eq!(catalog.rows.len(), 4);
    assert!(catalog.rows.values().all(|c| c.runtime_end.is_none()));
    assert_eq!(catalog.rows[&0x140001060].names, ["runtime_exported"]);
    assert!(catalog.rows[&0x140001080].export);
    assert!(
        catalog
            .diagnostics
            .iter()
            .any(|d| d.starts_with("PE runtime ranges unavailable"))
    );
    assert!(
        !catalog
            .diagnostics
            .iter()
            .any(|d| d.starts_with("PE exports unavailable"))
    );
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
