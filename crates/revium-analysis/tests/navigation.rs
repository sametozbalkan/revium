#[allow(dead_code)]
mod support;
use anyhow::Result;
use revium_analysis::{Image, structure::Kind};
use revium_core::{Backing, FileOffset, Resolution, Va};
use support::preview::*;

#[test]
fn pe_padding_and_zero_fill_are_distinct() -> Result<()> {
    let mut bytes = pe_specimen();
    let image = Image::parse(&bytes)?;
    assert_eq!(image.entry(), Some(Va(0x140001000)));
    assert_eq!(
        image.address(FileOffset(0x400)),
        Resolution::Unique(Va(0x140002000))
    );
    assert_eq!(
        image.backing(Va(0x140002200)),
        Resolution::Unique(Backing::ZeroFill)
    );
    assert_eq!(image.backing(Va(0x140002220)), Resolution::Unmapped);
    assert!(image.listing(Va(0x140002000), 1).is_err());
    bytes[0x1b8..0x1bc].copy_from_slice(&16u32.to_le_bytes());
    assert_eq!(
        Image::parse(&bytes)?.address(FileOffset(0x410)),
        Resolution::Unmapped
    );
    Ok(())
}

#[test]
fn invalid_pe_extents_machine_and_magic_are_rejected() {
    for (offset, value) in [(0x84, 0u8), (0x99, 1), (0xd5, 1), (0xd1, 0), (0x1bf, 0xff)] {
        let mut bytes = pe_specimen();
        bytes[offset] = value;
        assert!(Image::parse(&bytes).is_err(), "{offset:x}");
    }
    let mut bad = pe_specimen();
    bad[0xb0..0xb8].fill(0xff);
    assert!(Image::parse(&bad).is_err());
    assert!(Image::parse(&pe_specimen()[..0x5ff]).is_err());
}

#[test]
fn preview_navigation_matches_independent_offsets_in_both_formats() -> Result<()> {
    for (bytes, root, rich) in [
        (elf_specimen(), 0x3ff100, true),
        (pe_specimen(), 0x140001000, false),
    ] {
        let image = Image::parse(&bytes)?;
        let view = image.structure(None)?;
        assert_eq!(view.root, root);
        assert_eq!(
            (
                view.functions.len(),
                view.blocks.len(),
                view.lines.len(),
                view.data.len()
            ),
            (2, 5, 7, 2)
        );
        assert_eq!(
            view.functions[&(root + 16)].contains(&"player::draw".into()),
            rich
        );
        assert_eq!(view.data[&(root + 4096)].text, "\"Preview\"");
        assert!(view.data[&(root + 4104)].text.contains("40"));
        assert_eq!(view.blocks.last().unwrap().owners, [root, root + 16].into());
        assert_eq!(
            view.blocks
                .iter()
                .map(|b| (b.start - root, b.last - root))
                .collect::<Vec<_>>(),
            [(0, 0), (5, 5), (7, 7), (16, 29), (32, 32)]
        );
        assert_eq!(view.data[&(root + 4096)].bytes, b"Preview");
        assert_eq!(view.data[&(root + 4104)].bytes, 40u32.to_le_bytes());
        assert_eq!(view.edges.len(), 10);
        use Kind::*;
        for (from, kind, to) in [
            (0, Call, 16),
            (0, Next, 5),
            (5, Taken, 32),
            (5, Next, 7),
            (16, Data, 4096),
            (16, Next, 23),
            (23, Data, 4104),
            (23, Next, 29),
            (29, Jump, 32),
        ] {
            let edge = view.outgoing(root + from).find(|e| e.kind == kind).unwrap();
            assert_eq!(edge.to, Some(root + to));
            assert!(!view.unresolved(edge));
            assert!(view.incoming(root + to).any(|e| e == edge));
            let line = &view.lines[&(root + from)];
            assert_eq!(&bytes[line.file as usize..][..line.bytes.len()], line.bytes);
        }
        let tail = view.outgoing(root + 32).next().unwrap();
        assert!(view.unresolved(tail) && tail.to.is_none());
        assert_eq!(view, image.structure(Some(Va(root)))?);
    }
    Ok(())
}

#[test]
fn cycles_terminate_and_bad_targets_remain_visible() -> Result<()> {
    let mut b = elf_specimen();
    b[0x1100..0x1102].copy_from_slice(&[0xeb, 0xfe]);
    let graph = Image::parse(&b)?.structure(None)?;
    assert_eq!(graph.lines.len(), 1);
    assert_eq!(graph.incoming(graph.root).count(), 1);
    b[0x1101] = 64;
    let graph = Image::parse(&b)?.structure(None)?;
    assert_eq!(graph.gaps.len(), 1);
    assert!(graph.unresolved(&graph.edges[0]));
    Ok(())
}
#[test]
fn overlapping_pe_sections_keep_the_ambiguity() -> Result<()> {
    let mut b = pe_specimen();
    b[0x1bc..0x1c0].copy_from_slice(&0x1000u32.to_le_bytes());
    let image = Image::parse(&b)?;
    assert_eq!(image.backing(image.entry().unwrap()), Resolution::Ambiguous);
    assert!(image.structure(None).is_err());
    Ok(())
}

#[test]
fn a_missing_entry_requires_an_explicit_start_and_no_guess() {
    let b = support::stripped_specimen();
    let image = Image::parse(&b).unwrap();
    assert!(image.structure(None).is_err());
    let graph = image.structure(Some(Va(0x2000))).unwrap();
    assert_eq!(graph.lines.len(), 3);
    assert_eq!(graph.blocks.len(), 1);
}

#[test]
fn structure_budget_fails_without_claiming_complete_coverage() {
    let mut b = elf_specimen();
    b.resize(0x1100 + 2050, 0x90);
    b[0x1100..].fill(0x90);
    b[96..104].copy_from_slice(&2050u64.to_le_bytes());
    b[104..112].copy_from_slice(&2050u64.to_le_bytes());
    let err = Image::parse(&b).unwrap().structure(None).unwrap_err();
    assert!(err.to_string().contains("structure budget"));
}
fn assert_index_consistency(view: &revium_analysis::structure::Structure) {
    use std::collections::BTreeSet;

    let mut probes = BTreeSet::new();
    probes.insert(0u64);
    probes.insert(u64::MAX);
    for edge in view.edges.iter() {
        probes.insert(edge.from);
        if let Some(to) = edge.to {
            probes.insert(to);
        }
    }

    for va in probes {
        let expected_outgoing = view
            .edges
            .iter()
            .filter(|edge| edge.from == va)
            .collect::<Vec<_>>();
        let actual_outgoing = view.outgoing(va).collect::<Vec<_>>();
        assert_eq!(
            actual_outgoing, expected_outgoing,
            "outgoing({:#x}) disagrees with exhaustive scan",
            va
        );

        let expected_incoming = view
            .edges
            .iter()
            .filter(|edge| edge.to == Some(va))
            .collect::<Vec<_>>();
        let actual_incoming = view.incoming(va).collect::<Vec<_>>();
        assert_eq!(
            actual_incoming, expected_incoming,
            "incoming({:#x}) disagrees with exhaustive scan",
            va
        );
    }
}

#[test]
fn indexes_match_scan_before_and_after_round_trip() -> Result<()> {
    let mut cycle = elf_specimen();
    cycle[0x1100..0x1102].copy_from_slice(&[0xeb, 0xfe]);
    for bytes in [elf_specimen(), pe_specimen(), wide_specimen(64), cycle] {
        let graph = Image::parse(&bytes)?.structure(None)?;
        assert_index_consistency(&graph);
        let wire = serde_json::to_vec(&graph)?;
        let restored: revium_analysis::structure::Structure = serde_json::from_slice(&wire)?;
        assert_eq!(graph, restored);
        assert_index_consistency(&restored);
    }
    Ok(())
}

#[test]
fn near_limit_graph_retains_every_join_and_destination() -> Result<()> {
    let graph = Image::parse(&wide_specimen(1023))?.structure(None)?;
    assert_eq!(graph.lines.len(), 2047);
    assert_eq!(graph.blocks.len(), 2047);
    assert_eq!(graph.edges.len(), 3069);
    for i in 0..1023 {
        let a = graph.root + 3 * i;
        assert_eq!(
            graph.outgoing(a).map(|e| e.to).collect::<Vec<_>>(),
            [Some(a + 3), Some(a + 2)]
        );
        assert_eq!(
            graph.incoming(a + 3).map(|e| e.from).collect::<Vec<_>>(),
            [a, a + 2]
        );
    }
    assert!(graph.gaps.is_empty());
    Ok(())
}
