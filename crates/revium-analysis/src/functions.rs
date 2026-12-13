//! Metadata can suggest additional starts without changing the selected graph.
use super::*;
use object::{
    pe,
    read::pe::{ImageNtHeaders, ImageOptionalHeader},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAX_CANDIDATES: usize = 512;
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
        }
        Ok(out)
    }

    // Require a single unambiguous contiguous file interval, including its interior.
    fn region(&self, va: u64, len: usize) -> Result<&[u8]> {
        let end = va.checked_add(len as u64).context("range overflow")?;
        let mut hits = self.segments.iter().map(|s| &s.mapping).filter(|m| {
            let base = m.va_start().0;
            m.memory_size() != 0 && base < end && va < base + m.memory_size()
        });
        let m = hits.next().context("missing mapping")?;
        let base = m.va_start().0;
        ensure!(
            hits.next().is_none() && va >= base && end <= base + m.file_size(),
            "ambiguous or incomplete range"
        );
        let file = usize::try_from(m.file_start().0 + (va - base))?;
        self.bytes
            .get(file..)
            .and_then(|s| s.get(..len))
            .context("truncated range")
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
}
