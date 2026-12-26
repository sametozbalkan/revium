//! ELF64 symbols, dynamic imports, relocations, PLT thunk matching, and debug identity.
use super::{
    DebugIdentity, ImportEntry, MAX_IMPORTS, MAX_RELOCATIONS, MAX_SYMBOLS, RelocationEntry,
    SymbolRecord, SymbolsReport, escape_symbol_name, format_hex_lower, sanitize_metadata_path,
};
use crate::{BackingRef, Image, Le};
use anyhow::{Context, Result, ensure};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind};
use object::{
    elf,
    read::elf::{FileHeader, ProgramHeader, Rela, SectionHeader, Sym},
};
use std::collections::{BTreeMap, BTreeSet};

const NT_GNU_BUILD_ID: u32 = 3;
const MAX_NEEDED: usize = 256;
const MAX_RELA_SECTIONS: usize = 64;
const MAX_PLT_BYTES: usize = 4 * 1024 * 1024;

impl Image<'_> {
    pub(super) fn elf_symbols_report(&self) -> Result<SymbolsReport> {
        let header = self.header.context("expected ELF64")?;
        let mut report = SymbolsReport {
            format: "ELF64".into(),
            ..Default::default()
        };

        report.debug_identity = extract_elf_debug_identity(header, self.bytes);

        match read_elf_needed(header, self.bytes) {
            Ok(libs) => report.needed_libraries = libs,
            Err(e) => report
                .diagnostics
                .push(format!("ELF DT_NEEDED unavailable: {e}")),
        }

        match read_elf_defined_symbols(header, self.bytes) {
            Ok((syms, truncated)) => {
                report.symbols.extend(syms);
                report.truncated |= truncated;
            }
            Err(e) => report
                .diagnostics
                .push(format!("ELF symbol tables unavailable: {e}")),
        }

        let (relocs, reloc_truncated, reloc_diags) = read_elf_relocations(header, self.bytes);
        report.relocations = relocs;
        report.truncated |= reloc_truncated;
        report.diagnostics.extend(reloc_diags);

        let plt_map = match scan_elf_plt_thunks(header, self.bytes) {
            Ok(map) => map,
            Err(e) => {
                report
                    .diagnostics
                    .push(format!("ELF PLT thunk scan unavailable: {e}"));
                BTreeMap::new()
            }
        };

        // Derive imports from validated JUMP_SLOT and GLOB_DAT relocations,
        // pairing each GOT slot with its matched PLT thunk when present.
        let mut seen_slots = BTreeSet::new();
        for rel in &report.relocations {
            if !matches!(
                rel.kind.as_str(),
                "R_X86_64_JUMP_SLOT" | "R_X86_64_GLOB_DAT"
            ) {
                continue;
            }
            let Some(sym_name) = &rel.symbol else {
                continue;
            };
            if sym_name.is_empty() || !seen_slots.insert(rel.va) {
                continue;
            }
            if report.imports.len() >= MAX_IMPORTS {
                report.truncated = true;
                break;
            }
            let thunk_va = plt_map.get(&rel.va).copied();
            if let Some(thunk) = thunk_va
                && report.symbols.len() < MAX_SYMBOLS
            {
                let (plt_name, truncated_name) =
                    escape_symbol_name(format!("{sym_name}@plt").as_bytes());
                report.symbols.push(SymbolRecord {
                    va: thunk,
                    name: plt_name,
                    source: "elf_plt_thunk".into(),
                    size: None,
                    binding: Some("external".into()),
                    truncated_name,
                });
            }
            report.imports.push(ImportEntry {
                library: None,
                name: Some(sym_name.clone()),
                ordinal: None,
                slot_va: rel.va,
                thunk_va,
                reloc_kind: rel.kind.clone(),
            });
        }

        Ok(report)
    }
}

pub(super) fn extract_elf_debug_identity(
    header: &elf::FileHeader64<Le>,
    bytes: BackingRef<'_>,
) -> DebugIdentity {
    let mut identity = DebugIdentity::default();

    // 1. Scan section headers for SHT_NOTE / .note.gnu.build-id and .gnu_debuglink.
    if let Ok(sections) = header.sections(Le, bytes) {
        for section in sections.iter() {
            if section.sh_type(Le) == elf::SHT_NOTE
                && identity.elf_build_id.is_none()
                && let Ok(data) = section.data(Le, bytes)
                && let Some(id) = parse_gnu_build_id_note(data)
            {
                identity.elf_build_id = Some(id);
            }
            if let Ok(name) = sections.section_name(Le, section)
                && name == b".gnu_debuglink"
                && identity.elf_debuglink.is_none()
                && let Ok(data) = section.data(Le, bytes)
                && let Some((link, crc)) = parse_gnu_debuglink(data)
            {
                identity.elf_debuglink = Some(link);
                identity.elf_debuglink_crc32 = Some(crc);
            }
        }
    }

    // 2. Fallback to PT_NOTE program headers when stripped of section headers.
    if identity.elf_build_id.is_none()
        && let Ok(phdrs) = header.program_headers(Le, bytes)
    {
        for ph in phdrs {
            if ph.p_type(Le) != elf::PT_NOTE {
                continue;
            }
            let off = ph.p_offset(Le);
            let Ok(len) = usize::try_from(ph.p_filesz(Le)) else {
                continue;
            };
            if let Some(data) = bytes.get_slice(off, len)
                && let Some(id) = parse_gnu_build_id_note(data)
            {
                identity.elf_build_id = Some(id);
                break;
            }
        }
    }

    identity
}

fn align4(n: usize) -> Option<usize> {
    n.checked_add(3).map(|v| v & !3)
}

fn parse_gnu_build_id_note(data: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while pos + 12 <= data.len() {
        let namesz = u32::from_le_bytes(data[pos..pos + 4].try_into().ok()?) as usize;
        let descsz = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().ok()?) as usize;
        let ntype = u32::from_le_bytes(data[pos + 8..pos + 12].try_into().ok()?);
        let name_start = pos + 12;
        let name_end = name_start.checked_add(namesz)?;
        let desc_start = name_start.checked_add(align4(namesz)?)?;
        let desc_end = desc_start.checked_add(descsz)?;
        let next = desc_start.checked_add(align4(descsz)?)?;
        if desc_end > data.len() {
            return None;
        }
        let name = &data[name_start..name_end];
        if ntype == NT_GNU_BUILD_ID
            && (name == b"GNU\0" || name == b"GNU")
            && (1..=64).contains(&descsz)
        {
            return Some(format_hex_lower(&data[desc_start..desc_end]));
        }
        pos = next;
    }
    None
}

fn parse_gnu_debuglink(data: &[u8]) -> Option<(String, u32)> {
    let nul = data.iter().take(4096).position(|&b| b == 0)?;
    if nul == 0 {
        return None;
    }
    let crc_off = align4(nul + 1)?;
    let crc_bytes: [u8; 4] = data.get(crc_off..crc_off + 4)?.try_into().ok()?;
    let link = sanitize_metadata_path(&data[..nul]);
    Some((link, u32::from_le_bytes(crc_bytes)))
}

fn read_elf_needed(header: &elf::FileHeader64<Le>, bytes: BackingRef<'_>) -> Result<Vec<String>> {
    let sections = header.sections(Le, bytes)?;
    let mut libs = Vec::new();
    for section in sections.iter() {
        if section.sh_type(Le) != elf::SHT_DYNAMIC {
            continue;
        }
        ensure!(
            section.sh_entsize(Le) == 16 && section.sh_size(Le).is_multiple_of(16),
            "invalid SHT_DYNAMIC record size"
        );
        let str_idx = object::SectionIndex(section.sh_link(Le) as usize);
        let strings = sections.section(str_idx)?.data(Le, bytes)?;
        let data = section.data(Le, bytes)?;
        let mut seen = BTreeSet::new();
        for chunk in data.as_chunks::<16>().0 {
            let tag = elf::DynamicTag(i64::from_le_bytes(chunk[0..8].try_into().unwrap()));
            let val = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
            if tag == elf::DT_NULL {
                break;
            }
            if tag == elf::DT_NEEDED {
                ensure!(libs.len() < MAX_NEEDED, "DT_NEEDED budget exceeded");
                let raw = cstr_bounded(strings, val as usize)?;
                let (name, _) = escape_symbol_name(raw);
                if !name.is_empty() && seen.insert(name.clone()) {
                    libs.push(name);
                }
            }
        }
        break;
    }
    Ok(libs)
}

fn elf_binding_name(bind: elf::SymbolBind) -> &'static str {
    match bind {
        elf::STB_LOCAL => "local",
        elf::STB_GLOBAL => "global",
        elf::STB_WEAK => "weak",
        elf::STB_GNU_UNIQUE => "unique",
        _ => "other",
    }
}

pub(super) fn read_elf_table_symbols(
    header: &elf::FileHeader64<Le>,
    bytes: BackingRef<'_>,
    kind: elf::SectionType,
    source_label: &str,
) -> Result<(Vec<SymbolRecord>, bool)> {
    let sections = header.sections(Le, bytes)?;
    ensure!(sections.len() <= 65536, "section budget exceeded");
    let mut matches = sections.iter().filter(|s| s.sh_type(Le) == kind);
    let Some(section) = matches.next() else {
        return Ok((Vec::new(), false));
    };
    ensure!(
        matches.next().is_none(),
        "multiple {source_label} sections are unsupported"
    );
    ensure!(
        section.sh_entsize(Le) == 24 && section.sh_size(Le).is_multiple_of(24),
        "invalid {source_label} record size"
    );
    let table = sections.symbols(Le, bytes, kind)?;
    if table.is_empty() {
        return Ok((Vec::new(), false));
    }
    let strings = sections.section(table.string_section())?.data(Le, bytes)?;
    let mut out = Vec::new();
    let mut truncated = false;
    for sym in table.iter().skip(1) {
        let st_type = sym.st_type();
        if !matches!(
            st_type,
            elf::STT_FUNC | elf::STT_OBJECT | elf::STT_GNU_IFUNC
        ) || sym.is_undefined(Le)
            || sym.st_shndx(Le).is_special()
        {
            continue;
        }
        let target = sections.section(object::SectionIndex(sym.st_shndx(Le).0 as usize))?;
        if !target.sh_flags(Le).contains(elf::SHF_ALLOC) {
            continue;
        }
        let raw = cstr_bounded(strings, sym.st_name(Le) as usize)?;
        if raw.is_empty() {
            continue;
        }
        if out.len() >= MAX_SYMBOLS {
            truncated = true;
            break;
        }
        let (name, truncated_name) = escape_symbol_name(raw);
        let size = sym.st_size(Le);
        out.push(SymbolRecord {
            va: sym.st_value(Le),
            name,
            source: source_label.into(),
            size: (size > 0).then_some(size),
            binding: Some(elf_binding_name(sym.st_bind()).into()),
            truncated_name,
        });
    }
    Ok((out, truncated))
}

fn read_elf_defined_symbols(
    header: &elf::FileHeader64<Le>,
    bytes: BackingRef<'_>,
) -> Result<(Vec<SymbolRecord>, bool)> {
    let mut out = Vec::new();
    let mut truncated = false;
    for (kind, label) in [
        (elf::SHT_SYMTAB, "elf_symtab"),
        (elf::SHT_DYNSYM, "elf_dynsym"),
    ] {
        let (syms, trunc) = read_elf_table_symbols(header, bytes, kind, label)?;
        truncated |= trunc;
        for sym in syms {
            if out.len() >= MAX_SYMBOLS {
                truncated = true;
                break;
            }
            out.push(sym);
        }
    }
    Ok((out, truncated))
}

fn rela_type_name(r_type: elf::RelocationType) -> String {
    match r_type {
        elf::R_X86_64_NONE => "R_X86_64_NONE".into(),
        elf::R_X86_64_64 => "R_X86_64_64".into(),
        elf::R_X86_64_COPY => "R_X86_64_COPY".into(),
        elf::R_X86_64_GLOB_DAT => "R_X86_64_GLOB_DAT".into(),
        elf::R_X86_64_JUMP_SLOT => "R_X86_64_JUMP_SLOT".into(),
        elf::R_X86_64_RELATIVE => "R_X86_64_RELATIVE".into(),
        elf::R_X86_64_IRELATIVE => "R_X86_64_IRELATIVE".into(),
        elf::R_X86_64_32 => "R_X86_64_32".into(),
        elf::R_X86_64_32S => "R_X86_64_32S".into(),
        other => format!("R_X86_64_{}", other.0),
    }
}

fn read_elf_relocations(
    header: &elf::FileHeader64<Le>,
    bytes: BackingRef<'_>,
) -> (Vec<RelocationEntry>, bool, Vec<String>) {
    let Ok(sections) = header.sections(Le, bytes) else {
        return (Vec::new(), false, Vec::new());
    };
    let mut all = Vec::new();
    let mut truncated = false;
    let mut diagnostics = Vec::new();
    let mut rela_sections = 0usize;

    for section in sections.iter() {
        if section.sh_type(Le) != elf::SHT_RELA {
            continue;
        }
        if rela_sections >= MAX_RELA_SECTIONS || all.len() >= MAX_RELOCATIONS {
            truncated = true;
            break;
        }
        rela_sections += 1;
        let remaining = MAX_RELOCATIONS - all.len();
        let sec_name = sections
            .section_name(Le, section)
            .ok()
            .map(|raw| escape_symbol_name(raw).0)
            .unwrap_or_else(|| ".rela".into());
        // Collect per section before merging: a malformed relocation section donates 0 rows.
        match parse_rela_section(&sections, section, &sec_name, bytes, remaining) {
            Ok((rows, trunc)) => {
                truncated |= trunc;
                all.extend(rows);
            }
            Err(e) => diagnostics.push(format!("ELF relocations in {sec_name} rejected: {e}")),
        }
    }
    (all, truncated, diagnostics)
}

fn parse_rela_section<'a>(
    sections: &object::read::elf::SectionTable<'a, elf::FileHeader64<Le>, BackingRef<'a>>,
    section: &elf::SectionHeader64<Le>,
    sec_name: &str,
    bytes: BackingRef<'a>,
    limit: usize,
) -> Result<(Vec<RelocationEntry>, bool)> {
    ensure!(
        section.sh_entsize(Le) == 24 && section.sh_size(Le).is_multiple_of(24),
        "invalid SHT_RELA record size"
    );
    let data = section.data(Le, bytes)?;
    let count = data.len() / 24;
    let truncated = count > limit;
    let sym_idx = object::SectionIndex(section.sh_link(Le) as usize);
    let sym_sec = sections.section(sym_idx)?;
    ensure!(
        matches!(sym_sec.sh_type(Le), elf::SHT_DYNSYM | elf::SHT_SYMTAB)
            && sym_sec.sh_entsize(Le) == 24
            && sym_sec.sh_size(Le).is_multiple_of(24),
        "invalid linked symbol table for {sec_name}"
    );
    let sym_data = sym_sec.data(Le, bytes)?;
    let sym_count = sym_data.len() / 24;
    let str_sec = sections.section(object::SectionIndex(sym_sec.sh_link(Le) as usize))?;
    let strings = str_sec.data(Le, bytes)?;

    let mut out = Vec::with_capacity(count.min(limit));
    for chunk in data.as_chunks::<24>().0.iter().take(limit) {
        let (rela, _) = object::pod::from_bytes::<elf::Rela64<Le>>(chunk)
            .map_err(|_| anyhow::anyhow!("invalid Rela64 entry"))?;
        let r_sym = rela.r_sym(Le, false) as usize;
        ensure!(r_sym < sym_count, "relocation symbol index out of range");
        let symbol = if r_sym == 0 {
            None
        } else {
            let sym_chunk = &sym_data[r_sym * 24..(r_sym + 1) * 24];
            let (sym, _) = object::pod::from_bytes::<elf::Sym64<Le>>(sym_chunk)
                .map_err(|_| anyhow::anyhow!("invalid linked Sym64 entry"))?;
            let raw = cstr_bounded(strings, sym.st_name(Le) as usize)?;
            if raw.is_empty() {
                None
            } else {
                Some(escape_symbol_name(raw).0)
            }
        };
        if out.len() < MAX_RELOCATIONS {
            out.push(RelocationEntry {
                va: rela.r_offset(Le),
                kind: rela_type_name(rela.r_type(Le, false)),
                symbol,
                addend: rela.r_addend(Le),
                section: sec_name.into(),
            });
        }
    }
    Ok((out, truncated))
}

/// Decode `.plt.sec` and `.plt` thunks via `iced-x86` to map `GOT slot VA -> thunk VA`.
/// Handles Intel CET (`endbr64; jmp [rip+disp32]`), `bnd jmp [rip+disp32]`, and classic `.plt`.
fn scan_elf_plt_thunks(
    header: &elf::FileHeader64<Le>,
    bytes: BackingRef<'_>,
) -> Result<BTreeMap<u64, u64>> {
    let sections = header.sections(Le, bytes)?;
    let mut slot_to_thunk = BTreeMap::new();
    // Prefer `.plt.sec` first, then `.plt` (without overwriting a `.plt.sec` match).
    for target_name in [b".plt.sec".as_slice(), b".plt".as_slice()] {
        for section in sections.iter() {
            if !section.sh_flags(Le).contains(elf::SHF_EXECINSTR) {
                continue;
            }
            let Ok(name) = sections.section_name(Le, section) else {
                continue;
            };
            if name != target_name {
                continue;
            }
            let data = section.data(Le, bytes)?;
            ensure!(data.len() <= MAX_PLT_BYTES, "PLT section exceeds budget");
            let base_va = section.sh_addr(Le);
            let entsize = usize::try_from(section.sh_entsize(Le)).unwrap_or(0);
            let stride = if (6..=64).contains(&entsize) {
                entsize
            } else {
                16usize
            };
            let mut offset = 0usize;
            while offset + 6 <= data.len() {
                let Some(thunk_va) = base_va.checked_add(offset as u64) else {
                    break;
                };
                if let Some(got_va) = decode_plt_thunk_target(&data[offset..], thunk_va) {
                    slot_to_thunk.entry(got_va).or_insert(thunk_va);
                }
                offset += stride;
            }
        }
    }
    Ok(slot_to_thunk)
}

fn decode_plt_thunk_target(slice: &[u8], thunk_va: u64) -> Option<u64> {
    let mut decoder = Decoder::with_ip(64, slice, thunk_va, DecoderOptions::NONE);
    let mut ins = decoder.decode();
    if ins.is_invalid() {
        return None;
    }
    if ins.mnemonic() == Mnemonic::Endbr64 {
        if !decoder.can_decode() {
            return None;
        }
        ins = decoder.decode();
        if ins.is_invalid() {
            return None;
        }
    }
    if ins.flow_control() == FlowControl::IndirectBranch
        && ins.mnemonic() == Mnemonic::Jmp
        && ins.op0_kind() == OpKind::Memory
        && ins.is_ip_rel_memory_operand()
    {
        return Some(ins.ip_rel_memory_address());
    }
    None
}

fn cstr_bounded(table: &[u8], offset: usize) -> Result<&[u8]> {
    let tail = table.get(offset..).context("string offset out of range")?;
    let end = tail
        .iter()
        .take(4097)
        .position(|&b| b == 0)
        .context("unterminated or overlong string")?;
    Ok(&tail[..end])
}
