use super::{BackingRef, Image, Le, Segment};
use anyhow::{Context, Result, ensure};
use object::{
    pe,
    read::pe::{ImageNtHeaders, ImageOptionalHeader},
};
use revium_core::{FileOffset, Mapping, Va};

impl<'a> Image<'a> {
    // Preferred-base projection only. Preserve overlaps for the resolver.
    pub(super) fn parse_pe(bytes: BackingRef<'a>) -> Result<Self> {
        let dos = pe::ImageDosHeader::parse(bytes)?;
        let mut offset = u64::from(dos.nt_headers_offset());
        ensure!(offset >= 64, "invalid PE header offset");
        let (nt, directories) =
            pe::ImageNtHeaders64::parse(bytes, &mut offset).context("expected PE32+")?;
        let coff = nt.file_header();
        ensure!(
            coff.machine.get(Le) == pe::IMAGE_FILE_MACHINE_AMD64,
            "expected x86-64 PE32+"
        );
        ensure!(
            coff.characteristics
                .get(Le)
                .contains(pe::IMAGE_FILE_EXECUTABLE_IMAGE),
            "expected PE executable image"
        );
        let count = coff.number_of_sections.get(Le);
        ensure!((1..=96).contains(&count), "unsupported PE section count");
        let h = nt.optional_header();
        let base = h.image_base();
        let size = u64::from(h.size_of_image());
        let headers = u64::from(h.size_of_headers());
        ensure!(
            base.checked_add(size).is_some()
                && (offset + 40 * u64::from(count)..=size).contains(&headers),
            "invalid PE extent"
        );
        let file_len = bytes.len();
        let mut segments = vec![Segment {
            mapping: Mapping::new(FileOffset(0), Va(base), headers, headers, file_len)
                .context("invalid PE headers")?,
            executable: false,
            read_only: false,
        }];
        for s in nt.sections(bytes, offset)?.iter() {
            let rva = u64::from(s.virtual_address.get(Le));
            let raw = u64::from(s.size_of_raw_data.get(Le));
            let file = u64::from(s.pointer_to_raw_data.get(Le));
            let mapped = match s.virtual_size.get(Le) {
                0 => raw,
                n => u64::from(n),
            };
            ensure!(
                rva + mapped <= size && file + raw <= file_len,
                "invalid PE section extent"
            );
            segments.push(Segment {
                mapping: Mapping::new(
                    FileOffset(file),
                    Va(base + rva),
                    raw.min(mapped),
                    mapped,
                    file_len,
                )
                .context("invalid PE mapping")?,
                read_only: s.characteristics.get(Le).contains(pe::IMAGE_SCN_MEM_READ)
                    && !s.characteristics.get(Le).contains(pe::IMAGE_SCN_MEM_WRITE),
                executable: s
                    .characteristics
                    .get(Le)
                    .contains(pe::IMAGE_SCN_MEM_EXECUTE),
            });
        }
        let rva = u64::from(h.address_of_entry_point());
        ensure!(rva < size, "invalid PE entry");
        Ok(Self {
            bytes,
            header: None,
            static_tables: directories
                .iter()
                .all(|d| d.virtual_address.get(Le) == 0 && d.size.get(Le) == 0),
            entry: (rva != 0).then_some(Va(base + rva)),
            segments,
        })
    }
}
