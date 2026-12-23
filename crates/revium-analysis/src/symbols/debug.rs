//! Strict identity-checked external debug twin loader (ELF Build-ID/CRC32 & PE PDB GUID/Age).
//! Never reads the filesystem or follows embedded debuglink/PDB paths.
use super::{DebugIdentity, SymbolRecord, dwarf, elf, format_ms_guid, pdb};
use crate::{Image, Le};
use object::{elf as obj_elf, read::elf::FileHeader};

pub(super) enum DebugOutcome {
    Matched {
        status: &'static str,
        symbols: Vec<SymbolRecord>,
        diagnostics: Vec<String>,
    },
    RejectedMismatch(String),
    RejectedInvalid(String),
}

pub(super) fn verify_and_load_debug(
    image: &Image<'_>,
    identity: &DebugIdentity,
    debug_bytes: &[u8],
) -> DebugOutcome {
    if image.header.is_some() {
        verify_elf_debug(identity, debug_bytes)
    } else {
        verify_pe_pdb(image, debug_bytes)
    }
}

fn verify_elf_debug(identity: &DebugIdentity, debug_bytes: &[u8]) -> DebugOutcome {
    let header = match obj_elf::FileHeader64::<Le>::parse(debug_bytes) {
        Ok(h) => h,
        Err(e) => {
            return DebugOutcome::RejectedInvalid(format!("not a valid ELF64 debug file: {e}"));
        }
    };
    if header.endian().is_err() || header.e_machine(Le) != obj_elf::EM_X86_64 {
        return DebugOutcome::RejectedInvalid(
            "ELF64 debug twin must be little-endian x86-64".into(),
        );
    }
    let debug_id = elf::extract_elf_debug_identity(header, crate::BackingRef::Slice(debug_bytes));

    let status = if let Some(expected_bid) = &identity.elf_build_id {
        match &debug_id.elf_build_id {
            Some(actual_bid) if actual_bid == expected_bid => "matched_build_id",
            Some(actual_bid) => {
                return DebugOutcome::RejectedMismatch(format!(
                    "ELF Build-ID mismatch (expected {expected_bid}, got {actual_bid})"
                ));
            }
            None => {
                return DebugOutcome::RejectedMismatch(format!(
                    "ELF debug twin is missing Build-ID (expected {expected_bid})"
                ));
            }
        }
    } else if let Some(expected_crc) = identity.elf_debuglink_crc32 {
        let actual_crc = ieee_crc32(debug_bytes);
        if actual_crc == expected_crc {
            "matched_crc32"
        } else {
            return DebugOutcome::RejectedMismatch(format!(
                "ELF debuglink CRC32 mismatch (expected {expected_crc:#010x}, got {actual_crc:#010x})"
            ));
        }
    } else {
        return DebugOutcome::RejectedMismatch(
            "main ELF image carries neither Build-ID nor .gnu_debuglink CRC32".into(),
        );
    };

    let mut symbols = Vec::new();
    let mut diagnostics = Vec::new();

    match elf::read_elf_table_symbols(
        header,
        crate::BackingRef::Slice(debug_bytes),
        obj_elf::SHT_SYMTAB,
        "elf_debug_symtab",
    ) {
        Ok((syms, trunc)) => {
            symbols.extend(syms);
            if trunc {
                diagnostics.push("ELF debug .symtab reached symbol cap".into());
            }
        }
        Err(e) => diagnostics.push(format!("ELF debug .symtab unavailable: {e}")),
    }

    match dwarf::read_elf_dwarf_subprograms(header, debug_bytes) {
        Ok((syms, trunc)) => {
            symbols.extend(syms);
            if trunc {
                diagnostics.push("ELF DWARF subprogram scan reached budget cap".into());
            }
        }
        Err(e) => diagnostics.push(format!("ELF DWARF subprograms unavailable: {e}")),
    }

    DebugOutcome::Matched {
        status,
        symbols,
        diagnostics,
    }
}

fn verify_pe_pdb(image: &Image<'_>, debug_bytes: &[u8]) -> DebugOutcome {
    let cv = match image.pe_codeview_rsds() {
        Ok(Some(cv)) => cv,
        Ok(None) => {
            return DebugOutcome::RejectedMismatch(
                "main PE image carries no CodeView RSDS debug identity".into(),
            );
        }
        Err(e) => {
            return DebugOutcome::RejectedInvalid(format!(
                "main PE debug directory unreadable: {e}"
            ));
        }
    };

    if cv.guid_raw == [0; 16] {
        return DebugOutcome::RejectedMismatch(
            "main PE CodeView GUID is all-zero and cannot verify a PDB".into(),
        );
    }

    let parsed = match pdb::parse_msf7_pdb(debug_bytes) {
        Ok(p) => p,
        Err(e) => return DebugOutcome::RejectedInvalid(format!("invalid PDB container: {e}")),
    };

    if parsed.identity.guid_raw != cv.guid_raw || parsed.identity.age != cv.age {
        return DebugOutcome::RejectedMismatch(format!(
            "PE PDB identity mismatch (expected {} age {}, got {} age {})",
            format_ms_guid(&cv.guid_raw),
            cv.age,
            format_ms_guid(&parsed.identity.guid_raw),
            parsed.identity.age,
        ));
    }

    let (base, sections) = match image.pe_section_rvas() {
        Ok(v) => v,
        Err(e) => {
            return DebugOutcome::RejectedInvalid(format!("PE section table unreadable: {e}"));
        }
    };

    match parsed.public_symbols(base, &sections) {
        Ok((symbols, trunc)) => {
            let mut diagnostics = Vec::new();
            if trunc {
                diagnostics.push("PDB public symbol stream reached symbol cap".into());
            }
            DebugOutcome::Matched {
                status: "matched_pdb_guid_age",
                symbols,
                diagnostics,
            }
        }
        Err(e) => DebugOutcome::RejectedInvalid(format!("PDB public symbol stream invalid: {e}")),
    }
}

fn ieee_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}
