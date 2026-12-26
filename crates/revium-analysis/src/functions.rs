//! Metadata can suggest additional starts without changing the selected graph.
use super::*;
use object::{
    pe,
    read::pe::{ImageNtHeaders, ImageOptionalHeader},
};
use std::collections::{BTreeMap, BTreeSet};

mod boundaries;
mod catalog;
mod elf_unwind;
mod intervals;
mod noreturn;

pub use boundaries::{BoundaryIndex, BoundarySource, Returnability};
pub use catalog::{Candidate, Catalog, DiscoveryBudget, MAX_CANDIDATES, MAX_EXPORTS, PageQuery};
pub use intervals::{RangeEntry, RangeIndex};
pub(crate) use noreturn::{CachedReturnability, SharedRetContext};
pub use noreturn::{ReturnabilityProver, is_ambiguous_stop, is_hardware_trap};

const MAX_EXPORT_NAME_BYTES: usize = 4096;
const MAX_ESCAPED_NAME_BYTES: usize = 96;

pub(crate) fn escape_name(raw: &[u8]) -> String {
    let mut out = raw[..raw.len().min(MAX_ESCAPED_NAME_BYTES)]
        .escape_ascii()
        .to_string();
    if out.len() > MAX_ESCAPED_NAME_BYTES {
        out.truncate(MAX_ESCAPED_NAME_BYTES);
    }
    out
}

impl Catalog {
    fn add(
        &mut self,
        image: &Image<'_>,
        va: u64,
        limit: usize,
        count_dup: bool,
    ) -> Option<&mut Candidate> {
        if self.rows.contains_key(&va) {
            if count_dup {
                self.duplicate_starts += 1;
            }
        } else {
            if self.rows.len() >= limit {
                self.truncated = true;
                return None;
            }
            if !image.is_code_start(va) {
                self.rejected += 1;
                return None;
            }
        }
        Some(self.rows.entry(va).or_default())
    }

    fn add_verified(&mut self, va: u64, limit: usize) -> Option<&mut Candidate> {
        if self.rows.contains_key(&va) {
            self.duplicate_starts += 1;
        } else if self.rows.len() >= limit {
            self.truncated = true;
            return None;
        }
        Some(self.rows.entry(va).or_default())
    }
}

impl Image<'_> {
    pub fn functions(&self, seed: Option<Va>) -> Result<Catalog> {
        self.functions_with_budget(seed, DiscoveryBudget::default())
    }

    pub fn functions_with_budget(
        &self,
        seed: Option<Va>,
        budget: DiscoveryBudget,
    ) -> Result<Catalog> {
        self.functions_with_budget_cancellable(seed, budget, &|| false)
    }

    pub fn functions_page(
        &self,
        seed: Option<Va>,
        budget: DiscoveryBudget,
        page: &PageQuery,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Catalog> {
        page.validate()?;
        let catalog = self.functions_with_budget_cancellable(seed, budget, cancelled)?;
        catalog.paginate(page)
    }

    pub fn functions_with_budget_cancellable(
        &self,
        seed: Option<Va>,
        budget: DiscoveryBudget,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Catalog> {
        budget.validate()?;
        ensure!(!cancelled(), "analysis cancelled");
        let limit = budget.max_candidates;
        let mut out = Catalog::default();
        if let Some(addr) = self.entry()
            && let Some(c) = out.add(self, addr.0, limit, false)
        {
            c.entry = true;
        }
        if let Some(addr) = seed {
            out.add(self, addr.0, limit, false)
                .context("invalid selected start")?
                .selected = true;
        }
        if budget.include_calls && (self.entry().is_some() || seed.is_some()) {
            match self.structure_with_budget(seed, structure::ExpansionBudget::default(), cancelled)
            {
                Ok(g) => {
                    let mut seen_call_targets = BTreeSet::new();
                    for e in g.edges.iter() {
                        if e.kind == structure::Kind::Call
                            && let Some(dst) = e.to
                        {
                            let first_call_to_dst = seen_call_targets.insert(dst);
                            if let Some(c) = out.add(self, dst, limit, first_call_to_dst)
                                && !c.calls.contains(&e.from)
                            {
                                c.calls.push(e.from);
                            }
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
                Err(e) => {
                    if cancelled() {
                        return Err(e);
                    }
                    out.diagnostics.push(e.to_string());
                }
            }
        } else if !budget.include_calls {
            out.diagnostics
                .push("Metadata-only discovery (direct call walk skipped).".into());
        } else {
            out.diagnostics
                .push("No entry point. Metadata only.".into())
        }
        ensure!(!cancelled(), "analysis cancelled");
        // Collect before merging. A malformed table must never donate partial labels.
        if self.header.is_some() {
            let mut definitions = BTreeMap::<u64, (Vec<String>, usize)>::new();
            let mut truncated = false;
            let mut sym_steps = 0usize;
            let result = self.visit_symbols(|sym, func| {
                sym_steps += 1;
                if sym_steps.is_multiple_of(128) && cancelled() {
                    bail!("analysis cancelled");
                }
                if func {
                    let existing = definitions.contains_key(&sym.va.0);
                    if !existing && definitions.len() >= limit {
                        truncated = true;
                        return Ok(());
                    }
                    let (names, dups) = definitions.entry(sym.va.0).or_default();
                    if existing {
                        *dups += 1;
                    }
                    if !sym.name.is_empty() && names.len() < 4 {
                        let name = escape_name(sym.name);
                        if !names.contains(&name) {
                            names.push(name);
                        }
                    }
                }
                Ok(())
            });
            match result {
                Err(e) => {
                    if cancelled() {
                        return Err(e);
                    }
                    out.diagnostics.push(e.to_string());
                }
                Ok(()) => {
                    out.truncated |= truncated;
                    for (va, (names, dups)) in definitions {
                        if let Some(c) = out.add(self, va, limit, true) {
                            for name in names {
                                if c.names.len() < 4 && !c.names.contains(&name) {
                                    c.names.push(name);
                                }
                            }
                            c.elf = true;
                            out.duplicate_starts += dups;
                        }
                    }
                }
            }
            match self.elf_unwind_starts(cancelled) {
                Ok(scan) => {
                    out.rejected += scan.rejected;
                    out.duplicate_starts += scan.duplicate_starts;
                    for (va, end) in scan.ranges {
                        if let Some(c) = out.add_verified(va, limit) {
                            c.elf_unwind = true;
                            c.unwind_end = Some(c.unwind_end.map_or(end, |prev| prev.max(end)));
                        }
                    }
                }
                Err(e) => {
                    if cancelled() {
                        return Err(e);
                    }
                    out.diagnostics
                        .push(format!("ELF unwind starts unavailable: {e}"));
                }
            }
        } else {
            match self.runtime_ranges(cancelled) {
                Ok(ranges) => {
                    for (start, end) in ranges {
                        if let Some(c) = out.add_verified(start, limit) {
                            c.runtime_end = Some(c.runtime_end.map_or(end, |prev| prev.max(end)));
                        }
                    }
                }
                Err(e) => {
                    if cancelled() {
                        return Err(e);
                    }
                    out.diagnostics
                        .push(format!("PE runtime ranges unavailable: {e}"));
                }
            }
            // Independent of the runtime table: a malformed export table is
            // discarded whole, never costing entry, call or runtime rows.
            match self.pe_exports_cancellable(cancelled) {
                Ok((definitions, export_dups)) => {
                    out.duplicate_starts += export_dups;
                    for (va, names) in definitions {
                        if let Some(c) = out.add_verified(va, limit) {
                            c.export = true;
                            for name in names {
                                if c.names.len() < 4 && !c.names.contains(&name) {
                                    c.names.push(name);
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    if cancelled() {
                        return Err(e);
                    }
                    out.diagnostics.push(format!("PE exports unavailable: {e}"));
                }
            }
        }
        out.total = out.rows.len();
        out.next_after = None;
        Ok(out)
    }

    // Require a single unambiguous contiguous file interval, including its interior.
    pub(crate) fn region(&self, va: u64, len: usize) -> Result<&[u8]> {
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
        let file = m.file_start().0 + (va - base);
        let data = self.bytes.get_slice(file, len).context("truncated range")?;
        Ok((segment, data))
    }
    fn runtime_ranges(&self, cancelled: &dyn Fn() -> bool) -> Result<Vec<(u64, u64)>> {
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
        for (idx, row) in data.as_chunks::<12>().0.iter().enumerate() {
            if idx.is_multiple_of(64) && cancelled() {
                bail!("analysis cancelled");
            }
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
    pub(super) fn pe_exports_cancellable(
        &self,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(BTreeMap<u64, Vec<String>>, usize)> {
        let mut definitions = BTreeMap::new();
        let mut duplicate_starts = 0usize;
        let dos = pe::ImageDosHeader::parse(self.bytes)?;
        let mut offset = u64::from(dos.nt_headers_offset());
        let (nt, dirs) = pe::ImageNtHeaders64::parse(self.bytes, &mut offset)?;
        let Some(dir) = dirs.get(pe::IMAGE_DIRECTORY_ENTRY_EXPORT) else {
            return Ok((definitions, 0));
        };
        let export_rva = dir.virtual_address.get(Le);
        let export_size = dir.size.get(Le);
        if export_rva == 0 || export_size == 0 {
            return Ok((definitions, 0));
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
            return Ok((definitions, 0));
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
        for (idx, (&name, &ordinal)) in names.iter().zip(ordinals).enumerate() {
            if idx.is_multiple_of(64) && cancelled() {
                bail!("analysis cancelled");
            }
            let name_rva = u32::from_le_bytes(name);
            let index = usize::from(u16::from_le_bytes(ordinal));
            let func_rva = u32::from_le_bytes(
                *functions
                    .get(index)
                    .context("export ordinal out of range")?,
            );
            ensure!(name_rva != 0, "missing export name");
            let raw_name = self.export_name(address(name_rva)?)?;
            let name = escape_name(raw_name);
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
            if definitions.contains_key(&func_va) {
                duplicate_starts += 1;
            }
            let names = definitions.entry(func_va).or_default();
            if names.len() < 4 && !names.contains(&name) {
                names.push(name);
            }
        }
        Ok((definitions, duplicate_starts))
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
        let available = self.bytes.get_from(file).context("truncated export name")?;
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
