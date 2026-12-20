//! Metadata can suggest additional starts without changing the selected graph.
use super::*;
use object::{
    pe,
    read::pe::{ImageNtHeaders, ImageOptionalHeader},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod elf_unwind;

const MAX_CANDIDATES: usize = 512;
const MAX_EXPORTS: usize = 512;
const MAX_EXPORT_NAME_BYTES: usize = 4096;
#[derive(Default, Debug, Serialize, Deserialize)]
pub struct Catalog {
    pub rows: BTreeMap<u64, Candidate>,
    pub rejected: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
}
#[derive(Default, Debug, Serialize, Deserialize)]
pub struct Candidate {
    pub entry: bool,
    pub selected: bool,
    pub calls: Vec<u64>,
    pub names: Vec<String>,
    pub elf: bool,
    #[serde(default)]
    pub elf_unwind: bool,
    #[serde(default)]
    pub export: bool,
    pub runtime_end: Option<u64>,
}
impl Candidate {
    pub fn label(&self, va: u64) -> String {
        self.names
            .first()
            .cloned()
            .unwrap_or_else(|| format!("sub_{va:x}"))
    }
    pub fn evidence(&self) -> String {
        let mut v = vec![];
        if self.entry {
            v.push("entry".into())
        }
        if self.selected {
            v.push("selected".into())
        }
        if !self.calls.is_empty() {
            v.push(format!("direct calls {}", self.calls.len()))
        }
        if self.elf {
            v.push("ELF function".into())
        }
        if self.elf_unwind {
            v.push("ELF unwind start".into())
        }
        if self.export {
            v.push("PE export".into())
        }
        if let Some(end) = self.runtime_end {
            v.push(format!("PE range to {end:#x}"))
        }
        v.join("  /  ")
    }
}
impl Catalog {
    fn add(&mut self, image: &Image<'_>, va: u64) -> Option<&mut Candidate> {
        if !self.rows.contains_key(&va) {
            if self.rows.len() >= MAX_CANDIDATES {
                self.truncated = true;
                return None;
            }
            if image.listing(Va(va), 1).is_err() {
                self.rejected += 1;
                return None;
            }
        }
        Some(self.rows.entry(va).or_default())
    }
}

impl Image<'_> {
    pub fn functions(&self, seed: Option<Va>) -> Result<Catalog> {
        let mut out = Catalog::default();
        if let Some(addr) = self.entry()
            && let Some(c) = out.add(self, addr.0)
        {
            c.entry = true
        }
        if let Some(addr) = seed {
            out.add(self, addr.0)
                .context("invalid selected start")?
                .selected = true
        }
        if self.entry().is_some() || seed.is_some() {
            match self.structure(seed) {
                Ok(g) => {
                    for e in g.edges.iter() {
                        if e.kind == structure::Kind::Call
                            && let Some(dst) = e.to
                            && let Some(c) = out.add(self, dst)
                        {
                            c.calls.push(e.from);
                        }
                    }
                    if g.local_only {
                        out.diagnostics.push(
                            "Call expansion budget reached, direct calls from local listing only"
                                .into(),
                        );
                    }
                    if !g.gaps.is_empty() {
                        out.diagnostics
                            .push(format!("{} gaps in reachable code", g.gaps.len()))
                    }
                }
                Err(e) => out.diagnostics.push(e.to_string()),
            }
        } else {
            out.diagnostics
                .push("No entry point. Metadata only.".into())
        }
        // Collect before merging. A malformed table must never donate partial labels.
        if self.header.is_some() {
            let mut definitions = BTreeMap::<u64, Vec<String>>::new();
            let mut truncated = false;
            let result = self.visit_symbols(|sym, func| {
                if func {
                    if definitions.len() >= MAX_CANDIDATES && !definitions.contains_key(&sym.va.0) {
                        truncated = true;
                        return Ok(());
                    }
                    let names = definitions.entry(sym.va.0).or_default();
                    if !sym.name.is_empty() && names.len() < 4 {
                        let name = sym.name[..sym.name.len().min(96)]
                            .escape_ascii()
                            .to_string();
                        if !names.contains(&name) {
                            names.push(name)
                        }
                    }
                }
                Ok(())
            });
            match result {
                Err(e) => out.diagnostics.push(e.to_string()),
                Ok(()) => {
                    out.truncated |= truncated;
                    for (va, names) in definitions {
                        if let Some(c) = out.add(self, va) {
                            c.names = names;
                            c.elf = true
                        }
                    }
                }
            }
            match self.elf_unwind_starts() {
                Ok((starts, rejected)) => {
                    out.rejected += rejected;
                    for va in starts {
                        if let Some(c) = out.add(self, va) {
                            c.elf_unwind = true;
                        }
                    }
                }
                Err(e) => out
                    .diagnostics
                    .push(format!("ELF unwind starts unavailable: {e}")),
            }
        } else {
            match self.runtime_ranges() {
                Ok(ranges) => {
                    for (start, end) in ranges {
                        if let Some(c) = out.add(self, start) {
                            c.runtime_end = Some(end)
                        }
                    }
                }
                Err(e) => out
                    .diagnostics
                    .push(format!("PE runtime ranges unavailable: {e}")),
            }
            // Independent of the runtime table: a malformed export table is
            // discarded whole, never costing entry, call or runtime rows.
            match self.pe_exports() {
                Ok(definitions) => {
                    for (va, names) in definitions {
                        if let Some(c) = out.add(self, va) {
                            c.export = true;
                            for name in names {
                                if c.names.len() < 4 && !c.names.contains(&name) {
                                    c.names.push(name);
                                }
                            }
                        }
                    }
                }
                Err(e) => out.diagnostics.push(format!("PE exports unavailable: {e}")),
            }
        }
        Ok(out)
    }

    // Require a single unambiguous contiguous file interval, including its interior.
    fn region(&self, va: u64, len: usize) -> Result<&[u8]> {
        Ok(self.region_with_owner(va, len)?.1)
    }
    fn region_with_owner(&self, va: u64, len: usize) -> Result<(&Segment, &[u8])> {
        let end = va.checked_add(len as u64).context("range overflow")?;
        let mut hits = self.segments.iter().filter(|s| {
            let m = &s.mapping;
            let base = m.va_start().0;
            m.memory_size() != 0 && base < end && va < base + m.memory_size()
        });
        let segment = hits.next().context("missing mapping")?;
        let m = &segment.mapping;
        let base = m.va_start().0;
        ensure!(
            hits.next().is_none() && va >= base && end <= base + m.file_size(),
            "ambiguous or incomplete range"
        );
        let file = usize::try_from(m.file_start().0 + (va - base))?;
        let data = self
            .bytes
            .get(file..)
            .and_then(|s| s.get(..len))
            .context("truncated range")?;
        Ok((segment, data))
    }
    fn runtime_ranges(&self) -> Result<Vec<(u64, u64)>> {
        let dos = pe::ImageDosHeader::parse(self.bytes)?;
        let mut offset = u64::from(dos.nt_headers_offset());
        let (nt, dirs) = pe::ImageNtHeaders64::parse(self.bytes, &mut offset)?;
        let dir = dirs
            .get(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION)
            .context("no exception directory")?;
        let base = nt.optional_header().image_base();
        let address = |rva: u32| base.checked_add(u64::from(rva)).context("RVA overflow");
        let va = address(dir.virtual_address.get(Le))?;
        let len = dir.size.get(Le) as usize;
        ensure!(
            va.is_multiple_of(4) && (12..=12 * 16384).contains(&len) && len.is_multiple_of(12),
            "invalid directory size or alignment"
        );
        let data = self.region(va, len)?;
        let mut ranges = Vec::new();
        let mut previous = 0;
        for row in data.as_chunks::<12>().0 {
            let (entry, _) = object::pod::from_bytes::<pe::ImageRuntimeFunctionEntry>(row)
                .map_err(|_| anyhow::anyhow!("invalid runtime entry"))?;
            let start = address(entry.begin_address.get(Le))?;
            let end = address(entry.end_address.get(Le))?;
            let unwind = entry.unwind_info_address_or_data.get(Le);
            ensure!(
                start >= previous && end > start && unwind != 0 && unwind.is_multiple_of(4),
                "invalid runtime range"
            );
            self.region(address(unwind)?, 4)?;
            let (_, code) = self.executable_bytes(Va(start))?;
            ensure!(end - start <= code.len() as u64, "incomplete runtime range");
            let ins = Decoder::with_ip(64, code, start, DecoderOptions::NONE).decode();
            ensure!(
                !ins.is_invalid() && ins.len() as u64 <= end - start,
                "invalid runtime start"
            );
            ranges.push((start, end));
            previous = end;
        }
        Ok(ranges)
    }
    // Named PE exports only, collected before merging like the ELF table.
    // Structural defects (bounds, counts, strings, ordinals) return Err so
    // the caller discards the whole table. Empty slots, forwarders (targets
    // inside the export directory range) and non-code targets are valid
    // table entries pointing elsewhere, so they are filtered per entry.
    pub(super) fn pe_exports(&self) -> Result<BTreeMap<u64, Vec<String>>> {
        let mut definitions = BTreeMap::new();
        let dos = pe::ImageDosHeader::parse(self.bytes)?;
        let mut offset = u64::from(dos.nt_headers_offset());
        let (nt, dirs) = pe::ImageNtHeaders64::parse(self.bytes, &mut offset)?;
        let Some(dir) = dirs.get(pe::IMAGE_DIRECTORY_ENTRY_EXPORT) else {
            return Ok(definitions);
        };
        let export_rva = dir.virtual_address.get(Le);
        let export_size = dir.size.get(Le);
        if export_rva == 0 || export_size == 0 {
            return Ok(definitions);
        }
        let optional = nt.optional_header();
        let base = optional.image_base();
        let size_of_image = u64::from(optional.size_of_image());
        let export_end = u64::from(export_rva)
            .checked_add(u64::from(export_size))
            .context("export directory overflow")?;
        ensure!(
            export_size >= 40
                && u64::from(export_rva) < size_of_image
                && export_end <= size_of_image,
            "export directory outside image"
        );
        let address = |rva: u32| {
            base.checked_add(u64::from(rva))
                .context("export RVA overflow")
        };
        let directory = self.region(address(export_rva)?, export_size as usize)?;
        let (table, _) = object::pod::from_bytes::<pe::ImageExportDirectory>(directory)
            .map_err(|_| anyhow::anyhow!("invalid export directory"))?;
        let num_functions = table.number_of_functions.get(Le);
        let num_names = table.number_of_names.get(Le);
        ensure!(
            (num_names as usize) <= MAX_EXPORTS
                && (num_functions as usize) <= MAX_EXPORTS
                && (num_names == 0 || num_functions > 0),
            "invalid export counts"
        );
        if num_names == 0 {
            return Ok(definitions);
        }
        let addr_functions = table.address_of_functions.get(Le);
        let addr_names = table.address_of_names.get(Le);
        let addr_ordinals = table.address_of_name_ordinals.get(Le);
        ensure!(
            addr_functions != 0 && addr_names != 0 && addr_ordinals != 0,
            "missing export table"
        );
        // Counts are bounded before computing byte lengths.
        let functions = self
            .region(address(addr_functions)?, num_functions as usize * 4)?
            .as_chunks::<4>()
            .0;
        let names = self
            .region(address(addr_names)?, num_names as usize * 4)?
            .as_chunks::<4>()
            .0;
        let ordinals = self
            .region(address(addr_ordinals)?, num_names as usize * 2)?
            .as_chunks::<2>()
            .0;
        for (&name, &ordinal) in names.iter().zip(ordinals) {
            let name_rva = u32::from_le_bytes(name);
            let index = usize::from(u16::from_le_bytes(ordinal));
            let func_rva = u32::from_le_bytes(
                *functions
                    .get(index)
                    .context("export ordinal out of range")?,
            );
            ensure!(name_rva != 0, "missing export name");
            let raw_name = self.export_name(address(name_rva)?)?;
            let name = raw_name[..raw_name.len().min(96)]
                .escape_ascii()
                .to_string();
            if func_rva == 0
                || (u64::from(func_rva) >= u64::from(export_rva)
                    && u64::from(func_rva) < export_end)
            {
                continue;
            }
            let Some(func_va) = base.checked_add(u64::from(func_rva)) else {
                continue;
            };
            if !self.is_code_start(func_va) {
                continue;
            }
            let names = definitions.entry(func_va).or_default();
            if names.len() < 4 && !names.contains(&name) {
                names.push(name);
            }
        }
        Ok(definitions)
    }
    fn export_name(&self, va: u64) -> Result<&[u8]> {
        let mut hits = self.segments.iter().map(|s| &s.mapping).filter(|m| {
            let base = m.va_start().0;
            matches!(base.checked_add(m.file_size()), Some(end) if base <= va && va < end)
        });
        let m = hits
            .next()
            .context("export name outside file-backed mapping")?;
        ensure!(hits.next().is_none(), "ambiguous export name mapping");
        let file = m
            .file_start()
            .0
            .checked_add(va - m.va_start().0)
            .context("export name overflow")?;
        let file = usize::try_from(file)?;
        let available = self.bytes.get(file..).context("truncated export name")?;
        let end = available
            .iter()
            .take(MAX_EXPORT_NAME_BYTES + 1)
            .position(|b| *b == 0)
            .context("unterminated or overlong export name")?;
        ensure!(end > 0, "empty export name");
        Ok(&self.region(va, end + 1)?[..end])
    }
    fn is_code_start(&self, va: u64) -> bool {
        let Ok((_, code)) = self.executable_bytes(Va(va)) else {
            return false;
        };
        !Decoder::with_ip(64, code, va, DecoderOptions::NONE)
            .decode()
            .is_invalid()
    }
}
