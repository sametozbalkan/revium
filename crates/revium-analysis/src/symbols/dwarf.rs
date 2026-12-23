//! Bounded pure-Rust DWARF v2–v5 `DW_TAG_subprogram` name + start VA reader.
use super::{MAX_SYMBOLS, SymbolRecord, escape_symbol_name};
use crate::Le;
use anyhow::{Context, Result, bail, ensure};
use object::{
    elf,
    read::elf::{FileHeader, SectionHeader},
};
use std::collections::BTreeMap;

const MAX_CUS: usize = 512;
const MAX_ABBREVS_PER_CU: usize = 4096;
const MAX_ATTRS_PER_ABBREV: usize = 256;
const MAX_TOTAL_ATTRS: usize = 65_536;
const MAX_DIES_TOTAL: usize = 131_072;

const DW_TAG_SUBPROGRAM: u64 = 0x2e;
const DW_AT_NAME: u64 = 0x03;
const DW_AT_LOW_PC: u64 = 0x11;
const DW_AT_LINKAGE_NAME: u64 = 0x6e;
const DW_AT_MIPS_LINKAGE_NAME: u64 = 0x2007;

// DWARF v2–v5 forms
const DW_FORM_ADDR: u64 = 0x01;
const DW_FORM_BLOCK2: u64 = 0x03;
const DW_FORM_BLOCK4: u64 = 0x04;
const DW_FORM_DATA2: u64 = 0x05;
const DW_FORM_DATA4: u64 = 0x06;
const DW_FORM_DATA8: u64 = 0x07;
const DW_FORM_STRING: u64 = 0x08;
const DW_FORM_BLOCK: u64 = 0x09;
const DW_FORM_BLOCK1: u64 = 0x0a;
const DW_FORM_DATA1: u64 = 0x0b;
const DW_FORM_FLAG: u64 = 0x0c;
const DW_FORM_SDATA: u64 = 0x0d;
const DW_FORM_STRP: u64 = 0x0e;
const DW_FORM_UDATA: u64 = 0x0f;
const DW_FORM_REF_ADDR: u64 = 0x10;
const DW_FORM_REF1: u64 = 0x11;
const DW_FORM_REF2: u64 = 0x12;
const DW_FORM_REF4: u64 = 0x13;
const DW_FORM_REF8: u64 = 0x14;
const DW_FORM_REF_UDATA: u64 = 0x15;
const DW_FORM_INDIRECT: u64 = 0x16;
const DW_FORM_SEC_OFFSET: u64 = 0x17;
const DW_FORM_EXPRLOC: u64 = 0x18;
const DW_FORM_FLAG_PRESENT: u64 = 0x19;
const DW_FORM_STRX: u64 = 0x1a;
const DW_FORM_ADDRX: u64 = 0x1b;
const DW_FORM_REF_SUP4: u64 = 0x1c;
const DW_FORM_STRP_SUP: u64 = 0x1d;
const DW_FORM_DATA16: u64 = 0x1e;
const DW_FORM_LINE_STRP: u64 = 0x1f;
const DW_FORM_REF_SIG8: u64 = 0x20;
const DW_FORM_IMPLICIT_CONST: u64 = 0x21;
const DW_FORM_LOCLISTX: u64 = 0x22;
const DW_FORM_RNGLISTX: u64 = 0x23;
const DW_FORM_REF_SUP8: u64 = 0x24;
const DW_FORM_STRX1: u64 = 0x25;
const DW_FORM_STRX2: u64 = 0x26;
const DW_FORM_STRX3: u64 = 0x27;
const DW_FORM_STRX4: u64 = 0x28;
const DW_FORM_ADDRX1: u64 = 0x29;
const DW_FORM_ADDRX2: u64 = 0x2a;
const DW_FORM_ADDRX3: u64 = 0x2b;
const DW_FORM_ADDRX4: u64 = 0x2c;

struct AbbrevAttr {
    name: u64,
    form: u64,
    implicit_const: i64,
}

struct Abbrev {
    tag: u64,
    attrs: Vec<AbbrevAttr>,
}

struct DwarfSections<'a> {
    info: &'a [u8],
    abbrev: &'a [u8],
    str_tab: &'a [u8],
    line_str: &'a [u8],
}

pub(super) fn read_elf_dwarf_subprograms(
    header: &elf::FileHeader64<Le>,
    bytes: &[u8],
) -> Result<(Vec<SymbolRecord>, bool)> {
    let sections = header.sections(Le, bytes)?;
    let find = |target: &[u8]| -> Option<&[u8]> {
        for s in sections.iter() {
            if sections.section_name(Le, s).ok() == Some(target) {
                return s.data(Le, bytes).ok();
            }
        }
        None
    };
    let (Some(info), Some(abbrev)) = (find(b".debug_info"), find(b".debug_abbrev")) else {
        return Ok((Vec::new(), false));
    };
    let dwarf = DwarfSections {
        info,
        abbrev,
        str_tab: find(b".debug_str").unwrap_or(&[]),
        line_str: find(b".debug_line_str").unwrap_or(&[]),
    };

    let mut out = Vec::new();
    let mut abbrev_cache: BTreeMap<usize, BTreeMap<u64, Abbrev>> = BTreeMap::new();
    let mut total_attrs = 0usize;
    let mut pos = 0usize;
    let mut cu_count = 0usize;
    let mut total_dies = 0usize;
    let mut truncated = false;

    while pos < dwarf.info.len() {
        if cu_count >= MAX_CUS || out.len() >= MAX_SYMBOLS || total_dies >= MAX_DIES_TOTAL {
            truncated = true;
            break;
        }
        cu_count += 1;
        ensure!(pos + 4 <= dwarf.info.len(), "truncated DWARF CU length");
        let raw_len = u32::from_le_bytes(dwarf.info[pos..pos + 4].try_into()?);
        if raw_len == 0 {
            break;
        }
        let (is_dwarf64, unit_len, hdr_start) = if raw_len == 0xffff_ffff {
            ensure!(pos + 12 <= dwarf.info.len(), "truncated DWARF64 CU length");
            let len64 = u64::from_le_bytes(dwarf.info[pos + 4..pos + 12].try_into()?);
            (true, usize::try_from(len64)?, pos + 12)
        } else {
            (false, raw_len as usize, pos + 4)
        };
        let cu_end = hdr_start
            .checked_add(unit_len)
            .context("DWARF CU length overflow")?;
        ensure!(cu_end <= dwarf.info.len(), "DWARF CU exceeds .debug_info");
        let mut cur = &dwarf.info[hdr_start..cu_end];
        let version = take_u16(&mut cur)?;
        ensure!(
            (2..=5).contains(&version),
            "unsupported DWARF version {version}"
        );
        let offset_size = if is_dwarf64 { 8usize } else { 4usize };
        let (addr_size, abbrev_off) = if version == 5 {
            let unit_type = take_u8(&mut cur)?;
            let addr_size = take_u8(&mut cur)?;
            let abbrev_off = take_offset(&mut cur, offset_size)?;
            // Type/skeleton/split units carry an extra 8-byte signature/dwo_id.
            if matches!(unit_type, 0x02 | 0x04 | 0x05 | 0x06) {
                take_bytes(&mut cur, 8)?;
                if unit_type == 0x02 || unit_type == 0x06 {
                    take_offset(&mut cur, offset_size)?;
                }
            }
            (addr_size, abbrev_off)
        } else {
            let abbrev_off = take_offset(&mut cur, offset_size)?;
            let addr_size = take_u8(&mut cur)?;
            (addr_size, abbrev_off)
        };
        ensure!(matches!(addr_size, 4 | 8), "unsupported DWARF address size");

        let abbrevs = match abbrev_cache.entry(abbrev_off) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => {
                let parsed = parse_abbrev_table(dwarf.abbrev, abbrev_off, &mut total_attrs)?;
                e.insert(parsed)
            }
        };
        while !cur.is_empty() {
            if total_dies >= MAX_DIES_TOTAL || out.len() >= MAX_SYMBOLS {
                truncated = true;
                break;
            }
            let code = read_uleb128(&mut cur)?;
            if code == 0 {
                continue;
            }
            total_dies += 1;
            let abbr = abbrevs
                .get(&code)
                .with_context(|| format!("unknown DWARF abbrev code {code}"))?;
            let is_subprogram = abbr.tag == DW_TAG_SUBPROGRAM;
            let mut name_str: Option<(String, bool)> = None;
            let mut linkage_str: Option<(String, bool)> = None;
            let mut low_pc: Option<u64> = None;

            for attr in &abbr.attrs {
                let mut form = attr.form;
                if form == DW_FORM_INDIRECT {
                    form = read_uleb128(&mut cur)?;
                }
                let val = read_attr_value(
                    &mut cur,
                    form,
                    attr.implicit_const,
                    addr_size,
                    offset_size,
                    version,
                    &dwarf,
                )?;
                if is_subprogram {
                    match (attr.name, val) {
                        (DW_AT_NAME, AttrVal::Str(raw)) if !raw.is_empty() => {
                            name_str = Some(escape_symbol_name(raw));
                        }
                        (DW_AT_LINKAGE_NAME | DW_AT_MIPS_LINKAGE_NAME, AttrVal::Str(raw))
                            if !raw.is_empty() =>
                        {
                            linkage_str = Some(escape_symbol_name(raw));
                        }
                        (DW_AT_LOW_PC, AttrVal::Addr(va)) if va != 0 => {
                            low_pc = Some(va);
                        }
                        _ => {}
                    }
                }
            }
            if is_subprogram
                && let Some(va) = low_pc
                && let Some((name, truncated_name)) = name_str.or(linkage_str)
            {
                out.push(SymbolRecord {
                    va,
                    name,
                    source: "elf_dwarf_subprogram".into(),
                    size: None,
                    binding: None,
                    truncated_name,
                });
            }
        }
        pos = cu_end;
    }

    Ok((out, truncated))
}

enum AttrVal<'a> {
    Addr(u64),
    Str(&'a [u8]),
    Other,
}

fn parse_abbrev_table(
    abbrev: &[u8],
    offset: usize,
    total_attrs: &mut usize,
) -> Result<BTreeMap<u64, Abbrev>> {
    let mut cur = abbrev
        .get(offset..)
        .context("DWARF abbrev offset out of range")?;
    let mut map = BTreeMap::new();
    while !cur.is_empty() {
        let code = read_uleb128(&mut cur)?;
        if code == 0 {
            break;
        }
        ensure!(
            map.len() < MAX_ABBREVS_PER_CU,
            "DWARF abbrev budget exceeded"
        );
        let tag = read_uleb128(&mut cur)?;
        let _has_children = take_u8(&mut cur)?;
        let mut attrs = Vec::new();
        loop {
            let name = read_uleb128(&mut cur)?;
            let form = read_uleb128(&mut cur)?;
            if name == 0 && form == 0 {
                break;
            }
            ensure!(
                attrs.len() < MAX_ATTRS_PER_ABBREV,
                "DWARF abbrev attribute budget exceeded"
            );
            *total_attrs = total_attrs
                .checked_add(1)
                .filter(|&n| n <= MAX_TOTAL_ATTRS)
                .context("DWARF total attribute budget exceeded")?;
            let implicit_const = if form == DW_FORM_IMPLICIT_CONST {
                read_sleb128(&mut cur)?
            } else {
                0
            };
            attrs.push(AbbrevAttr {
                name,
                form,
                implicit_const,
            });
        }
        map.insert(code, Abbrev { tag, attrs });
    }
    Ok(map)
}

fn read_attr_value<'a>(
    cur: &mut &'a [u8],
    form: u64,
    _implicit_const: i64,
    addr_size: u8,
    offset_size: usize,
    version: u16,
    dwarf: &DwarfSections<'a>,
) -> Result<AttrVal<'a>> {
    match form {
        DW_FORM_ADDR => {
            let va = if addr_size == 8 {
                u64::from_le_bytes(take_bytes(cur, 8)?.try_into()?)
            } else {
                u64::from(u32::from_le_bytes(take_bytes(cur, 4)?.try_into()?))
            };
            Ok(AttrVal::Addr(va))
        }
        DW_FORM_STRING => {
            let end = cur
                .iter()
                .take(4097)
                .position(|&b| b == 0)
                .context("unterminated DW_FORM_STRING")?;
            let raw = take_bytes(cur, end + 1)?;
            Ok(AttrVal::Str(&raw[..end]))
        }
        DW_FORM_STRP => {
            let off = take_offset(cur, offset_size)?;
            Ok(AttrVal::Str(read_cstr(dwarf.str_tab, off)?))
        }
        DW_FORM_LINE_STRP => {
            let off = take_offset(cur, offset_size)?;
            Ok(AttrVal::Str(read_cstr(dwarf.line_str, off)?))
        }
        DW_FORM_FLAG_PRESENT | DW_FORM_IMPLICIT_CONST => Ok(AttrVal::Other),
        DW_FORM_DATA1 | DW_FORM_FLAG | DW_FORM_REF1 | DW_FORM_STRX1 | DW_FORM_ADDRX1 => {
            take_bytes(cur, 1)?;
            Ok(AttrVal::Other)
        }
        DW_FORM_DATA2 | DW_FORM_REF2 | DW_FORM_STRX2 | DW_FORM_ADDRX2 => {
            take_bytes(cur, 2)?;
            Ok(AttrVal::Other)
        }
        DW_FORM_STRX3 | DW_FORM_ADDRX3 => {
            take_bytes(cur, 3)?;
            Ok(AttrVal::Other)
        }
        DW_FORM_DATA4 | DW_FORM_REF4 | DW_FORM_REF_SUP4 | DW_FORM_STRX4 | DW_FORM_ADDRX4 => {
            take_bytes(cur, 4)?;
            Ok(AttrVal::Other)
        }
        DW_FORM_DATA8 | DW_FORM_REF8 | DW_FORM_REF_SIG8 | DW_FORM_REF_SUP8 => {
            take_bytes(cur, 8)?;
            Ok(AttrVal::Other)
        }
        DW_FORM_DATA16 => {
            take_bytes(cur, 16)?;
            Ok(AttrVal::Other)
        }
        DW_FORM_SEC_OFFSET | DW_FORM_STRP_SUP => {
            take_bytes(cur, offset_size)?;
            Ok(AttrVal::Other)
        }
        DW_FORM_REF_ADDR => {
            let n = if version == 2 {
                usize::from(addr_size)
            } else {
                offset_size
            };
            take_bytes(cur, n)?;
            Ok(AttrVal::Other)
        }
        DW_FORM_UDATA | DW_FORM_REF_UDATA | DW_FORM_STRX | DW_FORM_ADDRX | DW_FORM_LOCLISTX
        | DW_FORM_RNGLISTX => {
            read_uleb128(cur)?;
            Ok(AttrVal::Other)
        }
        DW_FORM_SDATA => {
            read_sleb128(cur)?;
            Ok(AttrVal::Other)
        }
        DW_FORM_BLOCK1 => {
            let n = usize::from(take_u8(cur)?);
            take_bytes(cur, n)?;
            Ok(AttrVal::Other)
        }
        DW_FORM_BLOCK2 => {
            let n = usize::from(take_u16(cur)?);
            take_bytes(cur, n)?;
            Ok(AttrVal::Other)
        }
        DW_FORM_BLOCK4 => {
            let n = u32::from_le_bytes(take_bytes(cur, 4)?.try_into()?) as usize;
            take_bytes(cur, n)?;
            Ok(AttrVal::Other)
        }
        DW_FORM_BLOCK | DW_FORM_EXPRLOC => {
            let n = usize::try_from(read_uleb128(cur)?)?;
            take_bytes(cur, n)?;
            Ok(AttrVal::Other)
        }
        other => bail!("unsupported DWARF form {other:#x}"),
    }
}

fn read_cstr(table: &[u8], offset: usize) -> Result<&[u8]> {
    let tail = table
        .get(offset..)
        .context("DWARF string offset out of range")?;
    let end = tail
        .iter()
        .take(4097)
        .position(|&b| b == 0)
        .context("unterminated DWARF string")?;
    Ok(&tail[..end])
}

fn take_bytes<'a>(cur: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (head, tail) = cur
        .split_at_checked(len)
        .context("truncated DWARF stream")?;
    *cur = tail;
    Ok(head)
}

fn take_u8(cur: &mut &[u8]) -> Result<u8> {
    Ok(take_bytes(cur, 1)?[0])
}

fn take_u16(cur: &mut &[u8]) -> Result<u16> {
    Ok(u16::from_le_bytes(take_bytes(cur, 2)?.try_into()?))
}

fn take_offset(cur: &mut &[u8], offset_size: usize) -> Result<usize> {
    if offset_size == 8 {
        Ok(usize::try_from(u64::from_le_bytes(
            take_bytes(cur, 8)?.try_into()?,
        ))?)
    } else {
        Ok(u32::from_le_bytes(take_bytes(cur, 4)?.try_into()?) as usize)
    }
}

fn read_uleb128(cur: &mut &[u8]) -> Result<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = take_u8(cur)?;
        if shift == 63 {
            ensure!(byte <= 1, "ULEB128 overflow");
            result |= u64::from(byte) << 63;
            return Ok(result);
        }
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    bail!("overlong ULEB128")
}

fn read_sleb128(cur: &mut &[u8]) -> Result<i64> {
    let mut result = 0i64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = take_u8(cur)?;
        if shift == 63 {
            ensure!(byte == 0x00 || byte == 0x7f, "SLEB128 overflow");
            if byte == 0x7f {
                result |= i64::MIN;
            }
            return Ok(result);
        }
        result |= i64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && (byte & 0x40) != 0 {
                result |= !0i64 << shift;
            }
            return Ok(result);
        }
    }
    bail!("overlong SLEB128")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leb128_rejects_out_of_range_tenth_byte() {
        let max_u64 = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
        let mut s = max_u64.as_slice();
        assert_eq!(read_uleb128(&mut s).unwrap(), u64::MAX);
        let bad_u64 = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
        let mut s = bad_u64.as_slice();
        assert!(read_uleb128(&mut s).is_err());

        let min_i64 = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f];
        let mut s = min_i64.as_slice();
        assert_eq!(read_sleb128(&mut s).unwrap(), i64::MIN);
        let bad_i64 = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
        let mut s = bad_i64.as_slice();
        assert!(read_sleb128(&mut s).is_err());
    }

    #[test]
    fn abbrev_table_enforces_per_abbrev_attribute_budget() {
        let mut data = vec![1, 0x2e, 0];
        for _ in 0..(MAX_ATTRS_PER_ABBREV + 10) {
            data.extend_from_slice(&[1, 0x0b]);
        }
        data.extend_from_slice(&[0, 0, 0]);
        let mut total = 0;
        assert!(parse_abbrev_table(&data, 0, &mut total).is_err());
    }
}
