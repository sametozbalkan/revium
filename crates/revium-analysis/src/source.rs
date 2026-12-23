//! Bounded-range sparse image backing (`unsafe_code = "forbid"`).
//!
//! Reads only headers, executable code, and bounded metadata sections from a
//! [`ByteSource`] up to [`MAX_LARGE_FILE`] (512 MiB), preserving exact file
//! offsets while skipping large non-executable padding/data segments.

use anyhow::{Context, Result, ensure};
use object::{
    LittleEndian as Le, ReadRef, elf, pe,
    read::{
        elf::{FileHeader, ProgramHeader, SectionHeader},
        pe::{ImageNtHeaders, ImageOptionalHeader},
    },
};
use revium_core::{ByteSource, FileOffset, MAX_LARGE_FILE};
use sha2::{Digest, Sha256};

const HASH_CHUNK: usize = 256 * 1024;
const MAX_SPARSE_BUDGET: usize = 32 * 1024 * 1024;
const MAX_SMALL_SECTION: u64 = 2 * 1024 * 1024;
const MAX_META_SECTION: u64 = 16 * 1024 * 1024;
const MAX_HEADER_WINDOW: usize = 64 * 1024;
const MAX_PHDR_BYTES: usize = 1024 * 56;
const MAX_SHDR_BYTES: usize = 65536 * 64;

/// Streaming SHA-256 over a [`ByteSource`] using a fixed 256 KiB buffer.
pub fn stream_sha256(source: &dyn ByteSource, max_bytes: u64) -> Result<String> {
    let total = source.len();
    ensure!(
        total >= 1 && total <= max_bytes,
        "input length out of bounds"
    );
    if let Some(hex) = source.precomputed_sha256()? {
        ensure!(
            hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid precomputed sha256"
        );
        return Ok(hex);
    }
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_CHUNK];
    let mut offset = 0u64;
    while offset < total {
        let take = ((total - offset) as usize).min(buf.len());
        source.read_exact_at(offset, &mut buf[..take])?;
        hasher.update(&buf[..take]);
        offset += take as u64;
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Streaming printable ASCII string scanner over a [`ByteSource`] with fixed
/// 256 KiB memory usage (matches `Image::strings` exactly).
pub fn strings_from_source(
    source: &dyn ByteSource,
    limit: usize,
) -> Result<Vec<(FileOffset, Vec<u8>)>> {
    let total = source.len();
    ensure!(total <= MAX_LARGE_FILE, "input exceeds 512 MiB");
    let mut out = Vec::new();
    if limit == 0 || total == 0 {
        return Ok(out);
    }
    let mut buf = vec![0u8; HASH_CHUNK];
    let mut offset = 0u64;
    let mut run_start: Option<u64> = None;
    let mut current: Vec<u8> = Vec::new();
    const MAX_RUN_STORE: usize = 4096;

    while offset < total && out.len() < limit {
        let take = ((total - offset) as usize).min(buf.len());
        source.read_exact_at(offset, &mut buf[..take])?;
        for (i, &b) in buf[..take].iter().enumerate() {
            let pos = offset + i as u64;
            if (32..=126).contains(&b) {
                if run_start.is_none() {
                    run_start = Some(pos);
                }
                if current.len() < MAX_RUN_STORE {
                    current.push(b);
                }
            } else if let Some(start) = run_start.take() {
                if current.len() >= 4 {
                    out.push((FileOffset(start), std::mem::take(&mut current)));
                    if out.len() >= limit {
                        return Ok(out);
                    }
                } else {
                    current.clear();
                }
            }
        }
        offset += take as u64;
    }
    if out.len() < limit
        && let Some(start) = run_start
        && current.len() >= 4
    {
        out.push((FileOffset(start), current));
    }
    Ok(out)
}

/// Sparse in-memory view of selected bounded file ranges with exact file offsets.
#[derive(Debug)]
pub struct SparseBytes {
    total_len: u64,
    sha256: String,
    chunks: Vec<(u64, Vec<u8>)>,
}

impl SparseBytes {
    /// Load only headers, executable segments, and bounded metadata sections
    /// from `source` (up to `MAX_LARGE_FILE`).
    pub fn from_source(source: &dyn ByteSource) -> Result<Self> {
        let total_len = source.len();
        ensure!(total_len >= 1, "empty input");
        ensure!(total_len <= MAX_LARGE_FILE, "input exceeds 512 MiB");

        let sha256 = stream_sha256(source, MAX_LARGE_FILE)?;
        let probe_len = (total_len as usize).min(4096);
        let probe = source.read_range(0, probe_len, 4096)?;

        let mut ranges: Vec<(u64, u64)> = Vec::new();
        ranges.push((0, probe_len as u64));

        if probe.starts_with(b"MZ") {
            collect_pe_ranges(source, total_len, &mut ranges)?;
        } else {
            collect_elf_ranges(source, total_len, &probe, &mut ranges)?;
        }

        let merged = merge_ranges(ranges, total_len)?;
        let mut loaded_bytes = 0usize;
        let mut chunks = Vec::with_capacity(merged.len());
        for (start, end) in merged {
            let len = usize::try_from(end - start).context("sparse chunk length overflow")?;
            loaded_bytes = loaded_bytes
                .checked_add(len)
                .context("sparse budget overflow")?;
            ensure!(
                loaded_bytes <= MAX_SPARSE_BUDGET,
                "active code/metadata exceeds 32 MiB bounded window"
            );
            let data = source.read_range(start, len, MAX_SPARSE_BUDGET)?;
            chunks.push((start, data));
        }

        Ok(Self {
            total_len,
            sha256,
            chunks,
        })
    }

    pub fn len(&self) -> u64 {
        self.total_len
    }

    pub fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn loaded_bytes(&self) -> usize {
        self.chunks.iter().map(|(_, c)| c.len()).sum()
    }

    pub fn get_slice(&self, offset: u64, len: usize) -> Option<&[u8]> {
        let end = offset.checked_add(len as u64)?;
        if end > self.total_len {
            return None;
        }
        if len == 0 {
            return Some(&[]);
        }
        let idx = self.chunks.partition_point(|(start, _)| *start <= offset);
        let (chunk_start, data) = self.chunks.get(idx.checked_sub(1)?)?;
        let rel = usize::try_from(offset.checked_sub(*chunk_start)?).ok()?;
        let rel_end = rel.checked_add(len)?;
        data.get(rel..rel_end)
    }

    pub fn get_from(&self, offset: u64) -> Option<&[u8]> {
        if offset >= self.total_len {
            return None;
        }
        let idx = self.chunks.partition_point(|(start, _)| *start <= offset);
        let (chunk_start, data) = self.chunks.get(idx.checked_sub(1)?)?;
        let rel = usize::try_from(offset.checked_sub(*chunk_start)?).ok()?;
        (rel < data.len()).then(|| &data[rel..])
    }
}

/// Unified read-only byte backing for [`crate::Image`]: zero-copy `&[u8]` for
/// normal inputs or bounded [`SparseBytes`] for large files.
#[derive(Clone, Copy)]
pub enum BackingRef<'a> {
    Slice(&'a [u8]),
    Sparse(&'a SparseBytes),
}

impl<'a> BackingRef<'a> {
    pub fn len(self) -> u64 {
        match self {
            Self::Slice(b) => b.len() as u64,
            Self::Sparse(s) => s.len(),
        }
    }

    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    pub fn starts_with(self, prefix: &[u8]) -> bool {
        self.get_slice(0, prefix.len()) == Some(prefix)
    }

    pub fn get_slice(self, offset: u64, len: usize) -> Option<&'a [u8]> {
        match self {
            Self::Slice(b) => {
                let start = usize::try_from(offset).ok()?;
                let end = start.checked_add(len)?;
                b.get(start..end)
            }
            Self::Sparse(s) => s.get_slice(offset, len),
        }
    }

    pub fn get_from(self, offset: u64) -> Option<&'a [u8]> {
        match self {
            Self::Slice(b) => {
                let start = usize::try_from(offset).ok()?;
                b.get(start..)
            }
            Self::Sparse(s) => s.get_from(offset),
        }
    }

    pub fn byte_at(self, offset: u64) -> Option<u8> {
        self.get_slice(offset, 1).map(|s| s[0])
    }

    pub fn sha256(self) -> String {
        match self {
            Self::Slice(b) => format!("{:x}", Sha256::digest(b)),
            Self::Sparse(s) => s.sha256().to_owned(),
        }
    }

    pub fn as_contiguous(self) -> Option<&'a [u8]> {
        match self {
            Self::Slice(b) => Some(b),
            Self::Sparse(_) => None,
        }
    }
}

impl<'a> ReadRef<'a> for BackingRef<'a> {
    fn len(self) -> Result<u64, ()> {
        Ok(BackingRef::len(self))
    }

    fn read_bytes_at(self, offset: u64, size: u64) -> Result<&'a [u8], ()> {
        let len = usize::try_from(size).map_err(|_| ())?;
        self.get_slice(offset, len).ok_or(())
    }

    fn read_bytes_at_until(
        self,
        range: std::ops::Range<u64>,
        delimiter: u8,
    ) -> Result<&'a [u8], ()> {
        let tail = self.get_from(range.start).ok_or(())?;
        let max = usize::try_from(range.end.saturating_sub(range.start))
            .unwrap_or(tail.len())
            .min(tail.len());
        let slice = &tail[..max];
        let pos = slice.iter().position(|&b| b == delimiter).ok_or(())?;
        Ok(&slice[..pos])
    }
}

fn push_checked(ranges: &mut Vec<(u64, u64)>, start: u64, size: u64, total_len: u64) -> Result<()> {
    if size == 0 {
        return Ok(());
    }
    let end = start.checked_add(size).context("range overflow")?;
    ensure!(end <= total_len, "bounded range exceeds file length");
    ranges.push((start, end));
    Ok(())
}

fn merge_ranges(mut ranges: Vec<(u64, u64)>, total_len: u64) -> Result<Vec<(u64, u64)>> {
    ranges.retain(|(s, e)| s < e);
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (s, e) in ranges {
        ensure!(e <= total_len, "range extends past EOF");
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
            continue;
        }
        merged.push((s, e));
    }
    // Coalesce tiny gaps <= 4 KiB if too many fragments would cause excessive ranged reads.
    if merged.len() > 256 {
        let mut coalesced: Vec<(u64, u64)> = Vec::with_capacity(merged.len());
        for (s, e) in merged {
            if let Some(last) = coalesced.last_mut()
                && s.saturating_sub(last.1) <= 4096
            {
                last.1 = last.1.max(e);
                continue;
            }
            coalesced.push((s, e));
        }
        merged = coalesced;
    }
    ensure!(
        merged.len() <= 2048,
        "sparse active range count exceeds 2048 fragment budget"
    );
    Ok(merged)
}

fn collect_elf_ranges(
    source: &dyn ByteSource,
    total_len: u64,
    probe: &[u8],
    ranges: &mut Vec<(u64, u64)>,
) -> Result<()> {
    let header = elf::FileHeader64::<Le>::parse(probe).context("expected ELF64")?;
    let le = header.endian().context("expected little-endian ELF64")?;
    ensure!(header.e_machine(le) == elf::EM_X86_64, "expected x86-64");
    ensure!(
        matches!(header.e_type(le), elf::ET_EXEC | elf::ET_DYN),
        "expected an executable or shared image"
    );
    ensure!(
        header.e_ehsize(le) == 64 && header.e_version(le) == 1,
        "invalid ELF64 header"
    );

    // Program headers
    let phoff = header.e_phoff(le);
    let phnum = usize::from(header.e_phnum(le));
    let phentsize = usize::from(header.e_phentsize(le));
    ensure!(phnum <= 1024, "program header budget exceeded");
    if phnum > 0 {
        ensure!(
            phentsize == std::mem::size_of::<elf::ProgramHeader64<Le>>(),
            "invalid program header entry size"
        );
        let ph_bytes = phnum
            .checked_mul(phentsize)
            .context("program header size overflow")?;
        let ph_raw = source
            .read_range(phoff, ph_bytes, MAX_PHDR_BYTES)
            .context("truncated program headers")?;
        push_checked(ranges, phoff, ph_bytes as u64, total_len)?;
        let phdrs: &[elf::ProgramHeader64<Le>] = object::slice_from_bytes(&ph_raw, phnum)
            .map_err(|_| anyhow::anyhow!("invalid program header table"))?
            .0;
        for ph in phdrs {
            let ptype = ph.p_type(le);
            let off = ph.p_offset(le);
            let fsz = ph.p_filesz(le);
            if ptype == elf::PT_LOAD {
                let end = off.checked_add(fsz).context("PT_LOAD offset overflow")?;
                ensure!(end <= total_len, "PT_LOAD extends past EOF");
                if (ph.p_flags(le).contains(elf::PF_X) || fsz <= MAX_SMALL_SECTION)
                    && fsz <= MAX_META_SECTION
                {
                    push_checked(ranges, off, fsz, total_len)?;
                }
            } else if (matches!(ptype, elf::PT_GNU_EH_FRAME | elf::PT_NOTE)
                && fsz <= MAX_META_SECTION)
                || (ptype == elf::PT_DYNAMIC && fsz <= 4096)
            {
                let _ = push_checked(ranges, off, fsz, total_len);
            }
        }
    }

    // Section headers
    let shoff = header.e_shoff(le);
    let shnum = usize::from(header.e_shnum(le));
    let shentsize = usize::from(header.e_shentsize(le));
    if shoff == 0 {
        ensure!(
            shnum == 0 && header.e_shstrndx(le) == elf::SHN_UNDEF,
            "missing section table"
        );
        return Ok(());
    }
    ensure!((1..=65536).contains(&shnum), "invalid section count");
    ensure!(
        shentsize == std::mem::size_of::<elf::SectionHeader64<Le>>(),
        "invalid section header entry size"
    );
    let sh_bytes = shnum
        .checked_mul(shentsize)
        .context("section header size overflow")?;
    let sh_raw = source
        .read_range(shoff, sh_bytes, MAX_SHDR_BYTES)
        .context("truncated section table")?;
    push_checked(ranges, shoff, sh_bytes as u64, total_len)?;
    let shdrs: &[elf::SectionHeader64<Le>] = object::slice_from_bytes(&sh_raw, shnum)
        .map_err(|_| anyhow::anyhow!("invalid section header table"))?
        .0;

    // Load shstrtab if bounded and file-backed (never SHT_NOBITS).
    let shstrndx = usize::from(header.e_shstrndx(le).0);
    let shstrtab = if shstrndx < shdrs.len() {
        let s = &shdrs[shstrndx];
        let off = s.sh_offset(le);
        let sz = s.sh_size(le);
        if s.sh_type(le) != elf::SHT_NOBITS
            && sz > 0
            && sz <= MAX_SMALL_SECTION
            && off.checked_add(sz).is_some_and(|e| e <= total_len)
        {
            push_checked(ranges, off, sz, total_len)?;
            source
                .read_range(off, sz as usize, MAX_SMALL_SECTION as usize)
                .ok()
        } else {
            None
        }
    } else {
        None
    };

    for sh in shdrs {
        let shtype = sh.sh_type(le);
        if shtype == elf::SHT_NULL || shtype == elf::SHT_NOBITS {
            continue;
        }
        let off = sh.sh_offset(le);
        let sz = sh.sh_size(le);
        if sz == 0 || off.checked_add(sz).is_none_or(|e| e > total_len) {
            continue;
        }
        let name = shstrtab
            .as_deref()
            .and_then(|tab| tab.get(sh.sh_name(le) as usize..))
            .and_then(|tail| tail.split(|&b| b == 0).next())
            .and_then(|s| std::str::from_utf8(s).ok())
            .unwrap_or("");
        let is_meta = matches!(
            shtype,
            elf::SHT_SYMTAB
                | elf::SHT_DYNSYM
                | elf::SHT_STRTAB
                | elf::SHT_RELA
                | elf::SHT_DYNAMIC
                | elf::SHT_NOTE
        ) || sh.sh_flags(le).contains(elf::SHF_EXECINSTR)
            || matches!(
                name,
                ".eh_frame"
                    | ".eh_frame_hdr"
                    | ".gnu_debuglink"
                    | ".plt"
                    | ".plt.sec"
                    | ".got"
                    | ".got.plt"
            )
            || (matches!(name, ".rodata" | ".data.rel.ro") && sz <= MAX_SMALL_SECTION);

        if is_meta && sz <= MAX_META_SECTION {
            push_checked(ranges, off, sz, total_len)?;
        }
    }
    Ok(())
}

fn collect_pe_ranges(
    source: &dyn ByteSource,
    total_len: u64,
    ranges: &mut Vec<(u64, u64)>,
) -> Result<()> {
    let dos_raw = source
        .read_range(0, 64, 64)
        .context("truncated DOS header")?;
    let dos = pe::ImageDosHeader::parse(dos_raw.as_slice())?;
    let nt_off = u64::from(dos.nt_headers_offset());
    ensure!(
        nt_off >= 64 && nt_off < total_len,
        "invalid PE header offset"
    );

    let win_len = ((total_len - nt_off) as usize).min(MAX_HEADER_WINDOW);
    let hdr_win = source
        .read_range(nt_off, win_len, MAX_HEADER_WINDOW)
        .context("truncated PE headers")?;
    let mut rel_off = 0u64;
    let (nt, dirs) =
        pe::ImageNtHeaders64::parse(hdr_win.as_slice(), &mut rel_off).context("expected PE32+")?;
    let coff = nt.file_header();
    ensure!(
        coff.machine.get(Le) == pe::IMAGE_FILE_MACHINE_AMD64,
        "expected x86-64 PE32+"
    );
    let count = coff.number_of_sections.get(Le);
    ensure!((1..=96).contains(&count), "unsupported PE section count");
    let opt = nt.optional_header();
    let headers_size = u64::from(opt.size_of_headers());
    let size_of_image = u64::from(opt.size_of_image());
    ensure!(
        headers_size <= total_len && headers_size <= MAX_META_SECTION,
        "invalid PE header size"
    );
    push_checked(ranges, 0, headers_size, total_len)?;

    let sections = nt.sections(hdr_win.as_slice(), rel_off)?;
    let mut sec_meta: Vec<(u64, u64, u64, u64)> = Vec::new();
    for s in sections.iter() {
        let rva = u64::from(s.virtual_address.get(Le));
        let raw = u64::from(s.size_of_raw_data.get(Le));
        let file = u64::from(s.pointer_to_raw_data.get(Le));
        let mapped = match s.virtual_size.get(Le) {
            0 => raw,
            n => u64::from(n),
        };
        ensure!(
            rva.checked_add(mapped).is_some_and(|e| e <= size_of_image)
                && file.checked_add(raw).is_some_and(|e| e <= total_len),
            "invalid PE section extent"
        );
        sec_meta.push((rva, raw.min(mapped), file, mapped));
        let chars = s.characteristics.get(Le);
        let name = s.name.split(|&b| b == 0).next().unwrap_or(&[]);
        let keep = chars.contains(pe::IMAGE_SCN_MEM_EXECUTE)
            || matches!(
                name,
                b".pdata" | b".xdata" | b".edata" | b".idata" | b".reloc"
            )
            || (matches!(name, b".rdata") && raw <= MAX_SMALL_SECTION);
        if keep && raw <= MAX_META_SECTION {
            push_checked(ranges, file, raw, total_len)?;
        }
    }

    // Also include bounded data directories (exception, export, import, basereloc, debug).
    for dir_idx in [
        pe::IMAGE_DIRECTORY_ENTRY_EXPORT,
        pe::IMAGE_DIRECTORY_ENTRY_IMPORT,
        pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION,
        pe::IMAGE_DIRECTORY_ENTRY_BASERELOC,
        pe::IMAGE_DIRECTORY_ENTRY_DEBUG,
    ] {
        let Some(dir) = dirs.get(dir_idx) else {
            continue;
        };
        let rva = u64::from(dir.virtual_address.get(Le));
        let sz = u64::from(dir.size.get(Le));
        if rva == 0 || sz == 0 || sz > MAX_META_SECTION {
            continue;
        }
        for &(sec_rva, sec_raw, sec_file, _) in &sec_meta {
            if rva >= sec_rva && rva.saturating_add(sz) <= sec_rva.saturating_add(sec_raw) {
                let file_off = sec_file + (rva - sec_rva);
                let _ = push_checked(ranges, file_off, sz, total_len);
                break;
            }
        }
    }
    Ok(())
}
