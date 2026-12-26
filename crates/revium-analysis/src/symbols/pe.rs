//! PE32+ exports, imports (ILT/IAT), base relocations, and CodeView RSDS debug identity.
use super::{
    DebugIdentity, ImportEntry, MAX_IMPORTS, MAX_RELOCATIONS, MAX_SYMBOLS, RelocationEntry,
    SymbolRecord, SymbolsReport, escape_symbol_name, format_ms_guid, sanitize_metadata_path,
};
use crate::{Image, Le};
use anyhow::{Context, Result, ensure};
use object::{
    pe,
    read::pe::{ImageNtHeaders, ImageOptionalHeader},
};

const MAX_IMPORT_DLLS: usize = 256;
const MAX_TOTAL_IMPORT_THUNKS: usize = 32_768;
const MAX_IMPORT_NAME_BYTES: usize = 4096;
const MAX_DEBUG_DIRS: usize = 64;
const MAX_RELOC_BLOCKS: usize = 4096;

#[derive(Debug, Clone)]
pub(super) struct PeCodeView {
    pub guid_raw: [u8; 16],
    pub age: u32,
    pub path: String,
}

impl Image<'_> {
    pub(super) fn pe_symbols_report(&self) -> Result<SymbolsReport> {
        let mut report = SymbolsReport {
            format: "PE32+".into(),
            ..Default::default()
        };

        match self.pe_codeview_rsds() {
            Ok(Some(cv)) => {
                report.debug_identity = DebugIdentity {
                    pe_pdb_guid: Some(format_ms_guid(&cv.guid_raw)),
                    pe_pdb_age: Some(cv.age),
                    pe_pdb_path: Some(cv.path),
                    ..Default::default()
                };
            }
            Ok(None) => {}
            Err(e) => report
                .diagnostics
                .push(format!("PE debug directory unavailable: {e}")),
        }

        match self.pe_exports_cancellable(&|| false) {
            Ok((exports, _)) => {
                for (va, names) in exports {
                    for name in names {
                        if report.symbols.len() >= MAX_SYMBOLS {
                            report.truncated = true;
                            break;
                        }
                        report.symbols.push(SymbolRecord {
                            va,
                            name,
                            source: "pe_export".into(),
                            size: None,
                            binding: Some("export".into()),
                            truncated_name: false,
                        });
                    }
                }
            }
            Err(e) => report
                .diagnostics
                .push(format!("PE exports unavailable: {e}")),
        }

        match self.pe_imports() {
            Ok((dlls, imports, trunc)) => {
                report.needed_libraries = dlls;
                report.truncated |= trunc;
                for imp in imports {
                    if report.symbols.len() < MAX_SYMBOLS {
                        let raw_label = match (&imp.library, &imp.name, imp.ordinal) {
                            (Some(dll), Some(name), _) => format!("{dll}!{name}"),
                            (Some(dll), None, Some(ord)) => format!("{dll}!ordinal#{ord}"),
                            _ => imp.display_name(),
                        };
                        let (label, truncated_name) = escape_symbol_name(raw_label.as_bytes());
                        report.symbols.push(SymbolRecord {
                            va: imp.slot_va,
                            name: label,
                            source: "pe_import".into(),
                            size: Some(8),
                            binding: Some("import".into()),
                            truncated_name,
                        });
                    }
                    report.imports.push(imp);
                }
            }
            Err(e) => report
                .diagnostics
                .push(format!("PE imports unavailable: {e}")),
        }

        match self.pe_base_relocations() {
            Ok((relocs, trunc)) => {
                report.relocations = relocs;
                report.truncated |= trunc;
            }
            Err(e) => report
                .diagnostics
                .push(format!("PE base relocations unavailable: {e}")),
        }

        Ok(report)
    }

    pub(super) fn pe_codeview_rsds(&self) -> Result<Option<PeCodeView>> {
        let dos = pe::ImageDosHeader::parse(self.bytes)?;
        let mut offset = u64::from(dos.nt_headers_offset());
        let (nt, dirs) = pe::ImageNtHeaders64::parse(self.bytes, &mut offset)?;
        let Some(dir) = dirs.get(pe::IMAGE_DIRECTORY_ENTRY_DEBUG) else {
            return Ok(None);
        };
        let rva = dir.virtual_address.get(Le);
        let size = dir.size.get(Le);
        if rva == 0 || size == 0 {
            return Ok(None);
        }
        let base = nt.optional_header().image_base();
        let size_of_image = u64::from(nt.optional_header().size_of_image());
        ensure!(
            size.is_multiple_of(28)
                && (size as usize / 28) <= MAX_DEBUG_DIRS
                && u64::from(rva) + u64::from(size) <= size_of_image,
            "invalid debug directory extent"
        );
        let table = self.region(
            base.checked_add(u64::from(rva)).context("debug RVA")?,
            size as usize,
        )?;
        for chunk in table.as_chunks::<28>().0 {
            let (entry, _) = object::pod::from_bytes::<pe::ImageDebugDirectory>(chunk)
                .map_err(|_| anyhow::anyhow!("invalid debug directory entry"))?;
            if entry.typ.get(Le) != pe::IMAGE_DEBUG_TYPE_CODEVIEW {
                continue;
            }
            let data_len = entry.size_of_data.get(Le) as usize;
            if data_len < 4 {
                continue;
            }
            ensure!(data_len <= 4096, "invalid CodeView record size");
            let cv_data = if entry.address_of_raw_data.get(Le) != 0 {
                let cv_rva = u64::from(entry.address_of_raw_data.get(Le));
                self.region(base.checked_add(cv_rva).context("CodeView RVA")?, data_len)?
            } else {
                let file_off = u64::from(entry.pointer_to_raw_data.get(Le));
                self.bytes
                    .get_slice(file_off, data_len)
                    .context("truncated CodeView record")?
            };
            if &cv_data[..4] != b"RSDS" {
                continue;
            }
            ensure!(data_len >= 25, "truncated CodeView RSDS record");
            let guid_raw: [u8; 16] = cv_data[4..20].try_into()?;
            let age = u32::from_le_bytes(cv_data[20..24].try_into()?);
            let path_tail = &cv_data[24..];
            let nul = path_tail
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(path_tail.len());
            let path = sanitize_metadata_path(&path_tail[..nul]);
            return Ok(Some(PeCodeView {
                guid_raw,
                age,
                path,
            }));
        }
        Ok(None)
    }

    pub(super) fn pe_section_rvas(&self) -> Result<(u64, Vec<(u64, u64)>)> {
        let dos = pe::ImageDosHeader::parse(self.bytes)?;
        let mut offset = u64::from(dos.nt_headers_offset());
        let (nt, _) = pe::ImageNtHeaders64::parse(self.bytes, &mut offset)?;
        let base = nt.optional_header().image_base();
        let mut out = Vec::new();
        for s in nt.sections(self.bytes, offset)?.iter() {
            let rva = u64::from(s.virtual_address.get(Le));
            let vsize = match s.virtual_size.get(Le) {
                0 => u64::from(s.size_of_raw_data.get(Le)),
                n => u64::from(n),
            };
            out.push((rva, vsize));
        }
        Ok((base, out))
    }

    fn pe_imports(&self) -> Result<(Vec<String>, Vec<ImportEntry>, bool)> {
        let dos = pe::ImageDosHeader::parse(self.bytes)?;
        let mut offset = u64::from(dos.nt_headers_offset());
        let (nt, dirs) = pe::ImageNtHeaders64::parse(self.bytes, &mut offset)?;
        let Some(dir) = dirs.get(pe::IMAGE_DIRECTORY_ENTRY_IMPORT) else {
            return Ok((Vec::new(), Vec::new(), false));
        };
        let import_rva = dir.virtual_address.get(Le);
        let import_size = dir.size.get(Le);
        if import_rva == 0 || import_size == 0 {
            return Ok((Vec::new(), Vec::new(), false));
        }
        let optional = nt.optional_header();
        let base = optional.image_base();
        let size_of_image = u64::from(optional.size_of_image());
        let import_end = u64::from(import_rva)
            .checked_add(u64::from(import_size))
            .context("import directory overflow")?;
        ensure!(
            import_size >= 20
                && u64::from(import_rva) < size_of_image
                && import_end <= size_of_image,
            "import directory outside image"
        );
        let address = |rva: u32| {
            base.checked_add(u64::from(rva))
                .context("import RVA overflow")
        };
        let desc_bytes = self.region(address(import_rva)?, import_size as usize)?;
        let mut dlls = Vec::new();
        let mut imports = Vec::new();
        let mut truncated = false;
        let mut total_thunks = 0usize;

        'dlls: for (desc_idx, chunk) in desc_bytes.as_chunks::<20>().0.iter().enumerate() {
            ensure!(desc_idx < MAX_IMPORT_DLLS, "import DLL count exceeded");
            let (desc, _) = object::pod::from_bytes::<pe::ImageImportDescriptor>(chunk)
                .map_err(|_| anyhow::anyhow!("invalid import descriptor"))?;
            let ilt_rva = desc.original_first_thunk.get(Le);
            let name_rva = desc.name.get(Le);
            let iat_rva = desc.first_thunk.get(Le);
            if ilt_rva == 0 && name_rva == 0 && iat_rva == 0 {
                break;
            }
            ensure!(
                name_rva != 0 && iat_rva != 0,
                "incomplete import descriptor"
            );
            let raw_dll = self.pe_cstr(address(name_rva)?)?;
            let (dll_name, _) = escape_symbol_name(raw_dll);
            if !dlls.contains(&dll_name) {
                dlls.push(dll_name.clone());
            }
            let lookup_rva = if ilt_rva != 0 { ilt_rva } else { iat_rva };
            for slot_idx in 0..=MAX_IMPORTS {
                ensure!(slot_idx < MAX_IMPORTS, "unterminated import thunk array");
                let entry_rva = lookup_rva
                    .checked_add((slot_idx * 8) as u32)
                    .context("ILT RVA overflow")?;
                let slot_rva = iat_rva
                    .checked_add((slot_idx * 8) as u32)
                    .context("IAT RVA overflow")?;
                let thunk_bytes = self.region(address(entry_rva)?, 8)?;
                let thunk = u64::from_le_bytes(thunk_bytes.try_into()?);
                if thunk == 0 {
                    break;
                }
                if total_thunks >= MAX_TOTAL_IMPORT_THUNKS {
                    truncated = true;
                    break 'dlls;
                }
                total_thunks += 1;
                let slot_va = address(slot_rva)?;
                // Verify IAT slot itself is mapped inside image bounds.
                ensure!(
                    u64::from(slot_rva)
                        .checked_add(8)
                        .is_some_and(|e| e <= size_of_image),
                    "IAT slot outside image"
                );
                let (name, ordinal) = if (thunk & (1u64 << 63)) != 0 {
                    let ord = u16::try_from(thunk & 0xffff)?;
                    (None, Some(ord))
                } else {
                    let ibn_rva = u32::try_from(thunk).context("import-by-name RVA overflow")?;
                    ensure!(ibn_rva != 0, "null import-by-name RVA");
                    let name_va = address(ibn_rva)?
                        .checked_add(2)
                        .context("import hint overflow")?;
                    let raw_fn = self.pe_cstr(name_va)?;
                    (Some(escape_symbol_name(raw_fn).0), None)
                };
                if imports.len() < MAX_IMPORTS {
                    imports.push(ImportEntry {
                        library: Some(dll_name.clone()),
                        name,
                        ordinal,
                        slot_va,
                        thunk_va: None,
                        reloc_kind: "PE_IAT".into(),
                    });
                } else {
                    truncated = true;
                }
            }
        }
        Ok((dlls, imports, truncated))
    }

    fn pe_base_relocations(&self) -> Result<(Vec<RelocationEntry>, bool)> {
        let dos = pe::ImageDosHeader::parse(self.bytes)?;
        let mut offset = u64::from(dos.nt_headers_offset());
        let (nt, dirs) = pe::ImageNtHeaders64::parse(self.bytes, &mut offset)?;
        let Some(dir) = dirs.get(pe::IMAGE_DIRECTORY_ENTRY_BASERELOC) else {
            return Ok((Vec::new(), false));
        };
        let rva = dir.virtual_address.get(Le);
        let size = dir.size.get(Le);
        if rva == 0 || size == 0 {
            return Ok((Vec::new(), false));
        }
        let base = nt.optional_header().image_base();
        let size_of_image = u64::from(nt.optional_header().size_of_image());
        ensure!(
            u64::from(rva) + u64::from(size) <= size_of_image,
            "base relocation directory outside image"
        );
        let data = self.region(
            base.checked_add(u64::from(rva)).context("basereloc RVA")?,
            size as usize,
        )?;
        let mut relocs = Vec::new();
        let mut truncated = false;
        let mut pos = 0usize;
        let mut blocks = 0usize;
        'blocks: while pos < data.len() {
            blocks += 1;
            ensure!(
                blocks <= MAX_RELOC_BLOCKS,
                "base relocation block budget exceeded"
            );
            ensure!(
                pos + 8 <= data.len(),
                "truncated base relocation block header"
            );
            let page_rva = u32::from_le_bytes(data[pos..pos + 4].try_into()?);
            let block_size = u32::from_le_bytes(data[pos + 4..pos + 8].try_into()?) as usize;
            ensure!(
                block_size >= 8 && block_size.is_multiple_of(2) && pos + block_size <= data.len(),
                "invalid base relocation block size"
            );
            for entry in data[pos + 8..pos + block_size].as_chunks::<2>().0 {
                let raw = u16::from_le_bytes([entry[0], entry[1]]);
                let rtype = pe::BaseRelocationType(raw >> 12);
                let off = u64::from(raw & 0x0fff);
                if rtype == pe::IMAGE_REL_BASED_ABSOLUTE {
                    continue;
                }
                let kind = match rtype {
                    pe::IMAGE_REL_BASED_DIR64 => "IMAGE_REL_BASED_DIR64",
                    pe::IMAGE_REL_BASED_HIGHLOW => "IMAGE_REL_BASED_HIGHLOW",
                    pe::IMAGE_REL_BASED_HIGH => "IMAGE_REL_BASED_HIGH",
                    pe::IMAGE_REL_BASED_LOW => "IMAGE_REL_BASED_LOW",
                    _ => "IMAGE_REL_BASED_OTHER",
                };
                let target_rva = u64::from(page_rva)
                    .checked_add(off)
                    .context("reloc RVA overflow")?;
                ensure!(target_rva < size_of_image, "base relocation outside image");
                if relocs.len() < MAX_RELOCATIONS {
                    relocs.push(RelocationEntry {
                        va: base.checked_add(target_rva).context("reloc VA overflow")?,
                        kind: kind.into(),
                        symbol: None,
                        addend: 0,
                        section: ".reloc".into(),
                    });
                } else {
                    truncated = true;
                    break 'blocks;
                }
            }
            pos += block_size;
        }
        Ok((relocs, truncated))
    }

    fn pe_cstr(&self, va: u64) -> Result<&[u8]> {
        let mut hits = self.segments.iter().map(|s| &s.mapping).filter(|m| {
            let base = m.va_start().0;
            matches!(base.checked_add(m.file_size()), Some(end) if base <= va && va < end)
        });
        let m = hits
            .next()
            .context("PE string outside file-backed mapping")?;
        ensure!(hits.next().is_none(), "ambiguous PE string mapping");
        let file = m
            .file_start()
            .0
            .checked_add(va - m.va_start().0)
            .context("PE string overflow")?;
        let available = self.bytes.get_from(file).context("truncated PE string")?;
        let end = available
            .iter()
            .take(MAX_IMPORT_NAME_BYTES + 1)
            .position(|&b| b == 0)
            .context("unterminated or overlong PE string")?;
        ensure!(end > 0, "empty PE string");
        Ok(&self.region(va, end + 1)?[..end])
    }
}
