mod support;
use revium_analysis::Image;
use revium_core::{
    Backing, FileOffset,
    Resolution::{Ambiguous, Unique, Unmapped},
    Va,
};
use support::specimen;

#[test]
fn p01_boundaries_do_not_alias_trailing_metadata() {
    let bytes = specimen();
    let image = Image::parse(&bytes).unwrap();
    assert_eq!(
        image.sha256(),
        "333af69abf0bf1409072eddc235667eccd1ed79a8dcedbdf5b457a5587ffdd23"
    );
    for va in [0x400100, 0x40010f] {
        let file = FileOffset(va - 0x400000);
        assert_eq!(image.backing(Va(va)), Unique(Backing::File(file)));
        assert_eq!(image.address(file), Unique(Va(va)));
    }
    for va in [0x400110, 0x40011f] {
        assert_eq!(image.backing(Va(va)), Unique(Backing::ZeroFill));
    }
    assert_eq!(image.backing(Va(0x400120)), Unmapped);
    assert_eq!(image.address(FileOffset(0x111)), Unmapped);
    assert!(
        image
            .strings()
            .any(|(pos, s)| pos == FileOffset(0x100) && s == b"Preview")
    );
}

#[test]
fn p02_qualified_and_ambiguous_names() {
    let bytes = specimen();
    let image = Image::parse(&bytes).unwrap();
    let names = image.symbols("draw").unwrap();
    assert_eq!(names.len(), 2);
    assert_eq!(names[0].name, b"player::draw");
    assert_eq!(names[1].name, b"ui::draw");
    let qualified = image.symbols("ui::draw").unwrap();
    assert_eq!(qualified.len(), 1);
    assert_eq!(qualified[0].va, Va(0x400108));
    assert!(image.symbols("raw").unwrap().is_empty());
}

#[test]
fn missing_symbols_are_distinct_from_no_match() {
    let mut bytes = specimen();
    bytes[40..48].fill(0);
    bytes[58..64].fill(0);
    let image = Image::parse(&bytes).unwrap();
    assert!(image.symbols("draw").is_err());
    assert_eq!(image.address(FileOffset(0x100)), Unique(Va(0x400100)));
}

#[test]
fn malformed_symbol_data_does_not_break_other_projections() {
    let mut bytes = specimen();
    let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    bytes[shoff + 128 + 56..shoff + 128 + 64].fill(0);
    let image = Image::parse(&bytes).unwrap();
    assert!(image.symbols("draw").is_err());
    assert_eq!(image.address(FileOffset(0x108)), Unique(Va(0x400108)));
}

#[test]
fn rejects_all_truncations_before_end_of_file_backing() {
    let bytes = specimen();
    for length in 0..0x110 {
        assert!(
            Image::parse(&bytes[..length]).is_err(),
            "accepted length {length}"
        );
    }
}

#[test]
fn p02_stripped_arithmetic_keeps_a_byte_backed_listing_without_names() {
    let data = support::stripped_specimen();
    let image = Image::parse(&data).unwrap();
    assert_eq!(
        image.sha256(),
        "81d9b7b4f783ec2965a5a719ec712b789a9bf2443c70fbc7d1189793e172e642"
    );
    assert!(image.symbols("draw").is_err());
    let rows = image.listing(Va(0x2000), 8).unwrap();
    assert_eq!(
        rows.iter().map(|r| r.file.0).collect::<Vec<_>>(),
        [0x100, 0x102, 0x104]
    );
    assert_eq!(
        rows.iter()
            .flat_map(|r| r.bytes.iter().copied())
            .collect::<Vec<_>>(),
        data[0x100..0x105]
    );
}

#[test]
fn rejects_foreign_layout_and_bad_extents() {
    for (pos, value) in [
        (0, 0),
        (4, 1),
        (5, 2),
        (18, 0),
        (52, 0),
        (54, 1),
        (96, 33),
        (112, 3),
    ] {
        let mut bytes = specimen();
        bytes[pos] = value;
        assert!(
            Image::parse(&bytes).is_err(),
            "accepted changed byte at {pos}"
        );
    }
}

#[test]
fn duplicate_loads_do_not_resolve_by_order() {
    let mut bytes = specimen();
    bytes[56] = 2;
    bytes.copy_within(64..120, 120);
    let image = Image::parse(&bytes).unwrap();
    assert_eq!(image.backing(Va(0x400100)), Ambiguous);
    assert_eq!(image.address(FileOffset(0x100)), Ambiguous);
    assert!(image.listing(Va(0x400100), 1).is_err());
}

#[test]
fn listing_refuses_non_executable_and_virtual_only_data() {
    let bytes = specimen();
    let image = Image::parse(&bytes).unwrap();
    for va in [0x400100, 0x400110, 0x400120] {
        assert!(image.listing(Va(va), 1).is_err());
    }
}

#[test]
fn listing_uses_only_the_unique_mapped_instruction_bytes() {
    let mut bytes = specimen();
    bytes[68] = 5;
    bytes[0x100..0x110].fill(0x90); // synthetic NOPs, decoded only
    bytes[40..48].fill(0);
    bytes[58..64].fill(0);
    let image = Image::parse(&bytes).unwrap();
    let rows = image.listing(Va(0x40010f), 8).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].file, FileOffset(0x10f));
    assert_eq!(rows[0].instruction, "nop");
    assert_eq!(rows[0].bytes, [0x90]);
    assert!(image.listing(Va(0x400100), 65).is_err());

    bytes[0x10f] = 0x0f; // incomplete instruction at last file byte
    assert!(
        Image::parse(&bytes)
            .unwrap()
            .listing(Va(0x40010f), 1)
            .is_err()
    );
}
