//! Bounded start evidence from the GNU ELF unwind search table.
use super::*;
use std::ops::Range;

const MAX_ROWS: usize = 16_384;
const MAX_HEADER_BYTES: usize = 20 + MAX_ROWS * 16;
const MAX_RECORD_BYTES: usize = 64 * 1024;

const UDATA4: u8 = 0x03;
const UDATA8: u8 = 0x04;
const SDATA4: u8 = 0x0b;
const SDATA8: u8 = 0x0c;
const PCREL: u8 = 0x10;
const DATAREL: u8 = 0x30;

pub(super) struct UnwindScan {
    pub ranges: Vec<(u64, u64)>,
    pub rejected: usize,
    pub duplicate_starts: usize,
}

impl Image<'_> {
    pub(super) fn elf_unwind_starts(&self, cancelled: &dyn Fn() -> bool) -> Result<UnwindScan> {
        let header = self.header.context("expected ELF64")?;
        let mut headers = header
            .program_headers(Le, self.bytes)?
            .iter()
            .filter(|ph| ph.p_type(Le) == elf::PT_GNU_EH_FRAME);
        let Some(ph) = headers.next() else {
            return Ok(UnwindScan {
                ranges: Vec::new(),
                rejected: 0,
                duplicate_starts: 0,
            });
        };
        ensure!(
            headers.next().is_none(),
            "multiple PT_GNU_EH_FRAME segments"
        );
        let va = ph.p_vaddr(Le);
        let len = usize::try_from(ph.p_filesz(Le))?;
        ensure!(
            (4..=MAX_HEADER_BYTES).contains(&len) && ph.p_filesz(Le) == ph.p_memsz(Le),
            "invalid or over-budget unwind header extent"
        );
        let (owner, data) = self.region_with_owner(va, len)?;
        let load = &owner.mapping;
        ensure!(
            owner.read_only && load.file_start().0 + (va - load.va_start().0) == ph.p_offset(Le),
            "unwind header disagrees with its read-only load mapping"
        );
        let range = va..va + len as u64;
        let [version, frame_encoding, count_encoding, table_encoding] = data[..4] else {
            unreachable!("header extent checked")
        };
        ensure!(version == 1, "unsupported unwind header version");
        let frame_format = relative_format(frame_encoding, PCREL)?;
        let table_format = relative_format(table_encoding, DATAREL)?;
        let mut fields = &data[4..];
        let frame = relative_address(&mut fields, frame_format, va + 4)?;
        let count = match count_encoding {
            UDATA4 => u64::from(u32::from_le_bytes(take(&mut fields, 4)?.try_into()?)),
            UDATA8 => u64::from_le_bytes(take(&mut fields, 8)?.try_into()?),
            _ => bail!("unsupported unwind row count encoding"),
        };
        ensure!(count <= MAX_ROWS as u64, "unwind row budget exceeded");
        let width = if table_format == SDATA4 { 4 } else { 8 };
        let rows = take(&mut fields, count as usize * width * 2)?;
        if count != 0 {
            ensure!(
                self.unwind_record(frame, &range, frame)?
                    .starts_with(&[0; 4]),
                ".eh_frame does not start with a CIE"
            );
        }

        // Validate every row before returning any of this table's evidence.
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        let mut previous = None;
        let mut rejected = 0;
        let mut duplicate_starts = 0;
        for (idx, row) in rows.chunks_exact(width * 2).enumerate() {
            if idx % 64 == 0 && cancelled() {
                bail!("analysis cancelled");
            }
            let mut row = row;
            let start = relative_address(&mut row, table_format, va)?;
            let fde = relative_address(&mut row, table_format, va)?;
            ensure!(
                previous.is_none_or(|last| last <= start),
                "unsorted unwind rows"
            );
            previous = Some(start);
            let length = self.fde_length(frame, &range, fde, start)?;
            if self.valid_unwind_code(start, length) {
                let end = start.checked_add(length).context("FDE range overflow")?;
                if let Some(last) = ranges.last_mut()
                    && last.0 == start
                {
                    duplicate_starts += 1;
                    last.1 = last.1.max(end);
                } else {
                    ranges.push((start, end));
                }
            } else {
                rejected += 1;
            }
        }
        Ok(UnwindScan {
            ranges,
            rejected,
            duplicate_starts,
        })
    }

    fn fde_length(&self, frame: u64, header: &Range<u64>, fde: u64, start: u64) -> Result<u64> {
        let mut record = self.unwind_record(frame, header, fde)?;
        // The 32-bit CIE reference is a backward displacement from its own field.
        let displacement = u32::from_le_bytes(take(&mut record, 4)?.try_into()?);
        ensure!(displacement != 0, "missing FDE CIE reference");
        let cie = (fde + 4)
            .checked_sub(u64::from(displacement))
            .context("FDE CIE reference overflow")?;
        let record_cie = self.unwind_record(frame, header, cie)?;
        ensure!(
            cie + 4 + record_cie.len() as u64 <= fde,
            "overlapping CIE and FDE"
        );
        let encoding = cie_format(record_cie)?;
        ensure!(
            relative_address(&mut record, encoding, fde + 8)? == start,
            "unwind row disagrees with FDE start"
        );
        let length = signed(&mut record, encoding)?;
        ensure!(length > 0, "invalid FDE address range");
        let augmentation = take(&mut record, 1)?[0];
        ensure!(augmentation < 0x80, "unsupported FDE augmentation length");
        take(&mut record, usize::from(augmentation))?;
        Ok(length as u64)
    }

    fn unwind_record(&self, frame: u64, header: &Range<u64>, at: u64) -> Result<&[u8]> {
        ensure!(at >= frame, "unwind record precedes .eh_frame");
        ensure!(
            frame >= header.end || at < header.start,
            "overlapping unwind header and records"
        );
        let (_, prefix) = self.region_with_owner(at, 4)?;
        let length = u32::from_le_bytes(prefix.try_into()?) as usize;
        ensure!(
            (4..=MAX_RECORD_BYTES).contains(&length),
            "invalid or over-budget unwind record"
        );
        let end = at
            .checked_add(4 + length as u64)
            .context("unwind record overflow")?;
        ensure!(
            frame >= header.end || end <= header.start,
            "overlapping unwind header and records"
        );
        let span = usize::try_from(end - frame)?;
        let (owner, data) = self.region_with_owner(frame, span)?;
        ensure!(
            owner.read_only,
            "unwind record is not in a read-only load mapping"
        );
        Ok(&data[span - length..])
    }

    fn valid_unwind_code(&self, va: u64, length: u64) -> bool {
        let Ok((_, code)) = self.executable_bytes(Va(va)) else {
            return false;
        };
        let Ok(length) = usize::try_from(length) else {
            return false;
        };
        let Some(code) = code.get(..length) else {
            return false;
        };
        !Decoder::with_ip(64, code, va, DecoderOptions::NONE)
            .decode()
            .is_invalid()
    }
}

fn relative_format(encoding: u8, relative: u8) -> Result<u8> {
    let format = encoding ^ relative;
    ensure!(
        matches!(format, SDATA4 | SDATA8),
        "unsupported unwind pointer encoding {encoding:#04x}"
    );
    Ok(format)
}

fn relative_address(data: &mut &[u8], format: u8, base: u64) -> Result<u64> {
    base.checked_add_signed(signed(data, format)?)
        .context("unwind pointer overflow")
}

fn signed(data: &mut &[u8], format: u8) -> Result<i64> {
    match format {
        SDATA4 => Ok(i64::from(i32::from_le_bytes(take(data, 4)?.try_into()?))),
        SDATA8 => Ok(i64::from_le_bytes(take(data, 8)?.try_into()?)),
        _ => bail!("unsupported unwind number format"),
    }
}

fn take<'a>(data: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (head, tail) = data
        .split_at_checked(len)
        .context("truncated unwind data")?;
    *data = tail;
    Ok(head)
}

fn skip_leb(data: &mut &[u8]) -> Result<()> {
    let len = data
        .iter()
        .take(10)
        .position(|b| b & 0x80 == 0)
        .context("invalid CIE alignment or return register")?
        + 1;
    take(data, len)?;
    Ok(())
}

fn cie_format(mut data: &[u8]) -> Result<u8> {
    ensure!(take(&mut data, 4)? == [0; 4], "invalid .eh_frame CIE ID");
    let version = take(&mut data, 1)?[0];
    ensure!(matches!(version, 1 | 3), "unsupported CIE version");
    let end = data
        .iter()
        .take(16)
        .position(|&b| b == 0)
        .context("invalid CIE augmentation")?;
    let augmentation = &take(&mut data, end + 1)?[..end];
    let fields = augmentation
        .strip_prefix(b"z")
        .context("unsupported CIE augmentation")?;
    skip_leb(&mut data)?; // Code alignment.
    skip_leb(&mut data)?; // Data alignment.
    if version == 1 {
        take(&mut data, 1)?; // Return register.
    } else {
        skip_leb(&mut data)?;
    }
    let length = take(&mut data, 1)?[0];
    ensure!(length < 0x80, "unsupported CIE augmentation length");
    let mut data = take(&mut data, usize::from(length))?;
    let mut format = None;
    for field in fields {
        match field {
            b'L' => {
                take(&mut data, 1)?;
            }
            b'P' => {
                // Consume a fixed-width personality pointer without dereferencing it.
                let encoding = take(&mut data, 1)?[0] & 0x7f;
                let width = match encoding {
                    0x00 | 0x1c => 8,
                    0x1b => 4,
                    _ => bail!("unsupported CIE personality encoding"),
                };
                take(&mut data, width)?;
            }
            b'R' if format.is_none() => {
                format = Some(relative_format(take(&mut data, 1)?[0], PCREL)?)
            }
            b'S' => (),
            _ => bail!("unsupported CIE augmentation field"),
        }
    }
    ensure!(data.is_empty(), "invalid CIE augmentation length");
    format.context("missing CIE FDE encoding")
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE_FILE: usize = 0x1000;
    const META_FILE: usize = 0x2000;
    const CODE: u64 = 0x401000;
    const META: u64 = 0x402000;
    const CIE: usize = 0x40;
    const FDE1: usize = 0x54;
    const FDE2: usize = 0x68;

    fn put32(b: &mut [u8], at: usize, value: u32) {
        b[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put64(b: &mut [u8], at: usize, value: u64) {
        b[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn delta(b: &mut [u8], at: usize, target: u64, base: u64) {
        let offset = i32::try_from(target as i64 - base as i64).unwrap();
        b[at..at + 4].copy_from_slice(&offset.to_le_bytes());
    }

    fn phdr(
        b: &mut [u8],
        index: usize,
        kind: elf::ProgramType,
        flags: elf::ProgramFlags,
        file: usize,
        va: u64,
        len: u64,
    ) {
        let at = 64 + index * 56;
        put32(b, at, kind.0);
        put32(b, at + 4, flags.0);
        put64(b, at + 8, file as u64);
        put64(b, at + 16, va);
        put64(b, at + 32, len);
        put64(b, at + 40, len);
        put64(b, at + 48, 1);
    }

    fn stripped() -> Vec<u8> {
        let mut b = vec![0; META_FILE + 0x200];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        b[16..20].copy_from_slice(&[2, 0, 62, 0]); // ET_EXEC, EM_X86_64.
        put32(&mut b, 20, 1);
        put64(&mut b, 24, CODE);
        put64(&mut b, 32, 64);
        b[52..58].copy_from_slice(&[64, 0, 56, 0, 3, 0]);
        phdr(
            &mut b,
            0,
            elf::PT_LOAD,
            elf::PF_R | elf::PF_X,
            CODE_FILE,
            CODE,
            0x200,
        );
        phdr(&mut b, 1, elf::PT_LOAD, elf::PF_R, META_FILE, META, 0x200);
        phdr(
            &mut b,
            2,
            elf::PT_GNU_EH_FRAME,
            elf::PF_R,
            META_FILE,
            META,
            28,
        );
        b[CODE_FILE] = 0xc3;
        b[CODE_FILE + 16] = 0xc3;
        let metadata = &mut b[META_FILE..];
        metadata[..4].copy_from_slice(&[1, 0x1b, 0x03, 0x3b]);
        delta(metadata, 4, META + CIE as u64, META + 4);
        put32(metadata, 8, 2);
        metadata[CIE..CIE + 20].copy_from_slice(&[
            16, 0, 0, 0, // CIE length.
            0, 0, 0, 0, // CIE ID.
            1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b, 0, 0, 0,
        ]);
        for (row, (start, fde)) in [(CODE, FDE1), (CODE + 16, FDE2)].into_iter().enumerate() {
            delta(metadata, 12 + 8 * row, start, META);
            delta(metadata, 16 + 8 * row, META + fde as u64, META);
            put32(metadata, fde, 16);
            put32(metadata, fde + 4, (fde + 4 - CIE) as u32);
            delta(metadata, fde + 8, start, META + (fde + 8) as u64);
            put32(metadata, fde + 12, 1);
        }
        b
    }

    #[test]
    fn stripped_elf_adds_only_unwind_start_evidence() -> Result<()> {
        let b = stripped();
        let image = Image::parse(&b)?;
        let graph = image.structure(None)?;
        let catalog = image.functions(None)?;
        let detached = &catalog.rows[&(CODE + 16)];
        assert_eq!(catalog.rows.len(), 2);
        assert!(catalog.rows[&CODE].entry && catalog.rows[&CODE].elf_unwind);
        assert!(detached.elf_unwind && !detached.elf && detached.runtime_end.is_none());
        assert!(detached.names.is_empty() && detached.calls.is_empty());
        assert_eq!(detached.evidence(), "ELF unwind start");
        assert_eq!(detached.label(CODE + 16), "sub_401010");
        assert!(!graph.lines.contains_key(&(CODE + 16)));
        assert_eq!(image.structure(None)?, graph);
        let selected = image.functions(Some(Va(CODE + 16)))?;
        assert!(selected.rows[&(CODE + 16)].selected);
        Ok(())
    }

    #[test]
    fn stripped_elf_accepts_wide_header_encodings() -> Result<()> {
        let mut b = stripped();
        phdr(
            &mut b,
            2,
            elf::PT_GNU_EH_FRAME,
            elf::PF_R,
            META_FILE,
            META,
            52,
        );
        let metadata = &mut b[META_FILE..];
        metadata[..4].copy_from_slice(&[1, 0x1c, 0x04, 0x3c]);
        put64(metadata, 4, CIE as u64 - 4);
        put64(metadata, 12, 2);
        for (i, (code, fde)) in [(CODE, FDE1), (CODE + 16, FDE2)].into_iter().enumerate() {
            let at = 20 + i * 16;
            put64(metadata, at, code.wrapping_sub(META));
            put64(metadata, at + 8, fde as u64);
        }
        let catalog = Image::parse(&b)?.functions(None)?;
        assert_eq!(catalog.rows.len(), 2);
        assert!(catalog.rows[&(CODE + 16)].elf_unwind);
        Ok(())
    }

    #[test]
    fn invalid_unwind_tables_donate_no_partial_evidence() -> Result<()> {
        for case in 0..12 {
            let mut b = stripped();
            match case {
                0 => b[META_FILE] = 2,
                1 => b[META_FILE + 3] = 0xbb, // Indirect table pointers.
                2 => put32(&mut b, META_FILE + 8, u32::MAX),
                3 => phdr(
                    &mut b,
                    2,
                    elf::PT_GNU_EH_FRAME,
                    elf::PF_R,
                    META_FILE,
                    META,
                    27,
                ),
                4 => phdr(
                    &mut b,
                    2,
                    elf::PT_GNU_EH_FRAME,
                    elf::PF_R,
                    META_FILE + 1,
                    META,
                    28,
                ),
                5 => delta(&mut b, META_FILE + 20, CODE - 1, META),
                6 => delta(&mut b, META_FILE + 20, CODE + 1, META),
                7 => put32(&mut b, META_FILE + FDE2, u32::MAX),
                8 => put32(&mut b, META_FILE + FDE2 + 4, u32::MAX),
                9 => phdr(
                    &mut b,
                    1,
                    elf::PT_LOAD,
                    elf::PF_R | elf::PF_W,
                    META_FILE,
                    META,
                    0x200,
                ),
                10 => {
                    b[56] = 4;
                    phdr(
                        &mut b,
                        3,
                        elf::PT_LOAD,
                        elf::PF_R,
                        META_FILE + 20,
                        META + 20,
                        2,
                    );
                }
                _ => {
                    b[56] = 4;
                    phdr(
                        &mut b,
                        3,
                        elf::PT_LOAD,
                        elf::PF_R,
                        META_FILE + FDE2 + 7,
                        META + FDE2 as u64 + 7,
                        2,
                    );
                }
            }
            let catalog = Image::parse(&b)?.functions(None)?;
            assert_eq!(catalog.rows.len(), 1, "case {case}");
            assert!(
                catalog.rows[&CODE].entry && !catalog.rows[&CODE].elf_unwind,
                "case {case}"
            );
            assert!(
                catalog
                    .diagnostics
                    .iter()
                    .any(|d| d.starts_with("ELF unwind starts unavailable")),
                "case {case}"
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_code_targets_do_not_erase_other_unwind_evidence() -> Result<()> {
        for case in 0..3 {
            let mut b = stripped();
            match case {
                0 => {
                    let start = META + 0x100;
                    delta(&mut b, META_FILE + 20, start, META);
                    delta(&mut b, META_FILE + FDE2 + 8, start, META + FDE2 as u64 + 8);
                }
                1 => b[CODE_FILE + 16] = 0x0f, // Incomplete instruction in the FDE range.
                _ => {
                    b[56] = 4;
                    phdr(
                        &mut b,
                        3,
                        elf::PT_LOAD,
                        elf::PF_R,
                        CODE_FILE + 16,
                        CODE + 16,
                        1,
                    );
                }
            }
            let catalog = Image::parse(&b)?.functions(None)?;
            assert_eq!(catalog.rows.len(), 1, "case {case}");
            assert!(catalog.rows[&CODE].elf_unwind, "case {case}");
            assert_eq!(catalog.rejected, 1, "case {case}");
        }
        Ok(())
    }
}
