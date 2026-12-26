//! Static, read-only projections over a single owned fixture.
pub mod batch;
pub mod functions;
mod pe;
pub mod semantics;
pub use semantics::{
    DataBacking, DataRef, GlobalProposal, ImportedCallSignature, ImportedParamSig, MemoryBarrier,
    MemoryBarrierKind, MemoryPhiIncoming, MemorySsaUse, MemorySsaVersion, MemoryUseStatus,
    MemoryVersionKind, ObservedCallArg, StackMemoryReport, StackObject, StackObjectStatus,
    StringProposal, SummaryPropagationStats,
};
pub mod source;
pub mod structure;
pub mod symbols;
use anyhow::{Context, Result, bail, ensure};
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};
use object::read::elf::{Dyn, FileHeader, ProgramHeader, SectionHeader, Sym};
use object::{LittleEndian as Le, elf};
use revium_core::{Backing, FileOffset, Mapping, Resolution, Va, resolve};
pub use source::{BackingRef, SparseBytes, stream_sha256, strings_from_source};

pub const MAX_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_LARGE_BYTES: u64 = revium_core::MAX_LARGE_FILE;
type Header = elf::FileHeader64<Le>;

#[derive(Debug)]
pub struct Segment {
    pub mapping: Mapping,
    pub executable: bool,
    pub read_only: bool,
}

pub struct Image<'a> {
    bytes: BackingRef<'a>,
    header: Option<&'a Header>,
    entry: Option<Va>,
    segments: Vec<Segment>,
    static_tables: bool,
}

#[derive(Debug)]
pub struct Symbol<'a> {
    pub name: &'a [u8],
    pub va: Va,
    pub table: &'static str,
}

#[derive(Debug)]
pub struct Row<'a> {
    pub va: Va,
    pub file: FileOffset,
    pub bytes: &'a [u8],
    pub instruction: String,
}

impl<'a> Image<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        ensure!(bytes.len() <= MAX_BYTES, "input exceeds 64 MiB");
        Self::parse_backing(BackingRef::Slice(bytes))
    }

    pub fn parse_sparse(sparse: &'a SparseBytes) -> Result<Self> {
        ensure!(sparse.len() <= MAX_LARGE_BYTES, "input exceeds 512 MiB");
        Self::parse_backing(BackingRef::Sparse(sparse))
    }

    fn parse_backing(bytes: BackingRef<'a>) -> Result<Self> {
        if bytes.starts_with(b"MZ") {
            return Self::parse_pe(bytes);
        }
        let header = Header::parse(bytes).context("expected ELF64")?;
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
        let headers = header.program_headers(le, bytes)?;
        ensure!(headers.len() <= 1024, "program header budget exceeded");
        // Stripped images can omit this table entirely. When advertised it must
        // fit, even when the requested projection uses only program headers.
        if header.e_shoff(le) == 0 {
            ensure!(
                header.e_shnum(le) == 0 && header.e_shstrndx(le) == elf::SHN_UNDEF,
                "missing section table"
            );
        } else {
            let sections = header
                .section_headers(le, bytes)
                .context("truncated section table")?;
            ensure!(
                (1..=65536).contains(&sections.len()),
                "invalid section count"
            );
        }
        // Restrict table evidence to small static images and metadata-only
        // shared objects. Unknown dynamic tags may describe loader writes.
        let mut dynamic = headers.iter().filter(|h| h.p_type(le) == elf::PT_DYNAMIC);
        let static_tables = dynamic.next().is_none_or(|h| {
            h.p_filesz(le) <= 4096
                && h.p_filesz(le) % 16 == 0
                && h.dynamic(le, bytes).ok().flatten().is_some_and(|entries| {
                    entries.last().is_some_and(|d| d.d_tag(le) == elf::DT_NULL)
                        && entries.iter().all(|d| {
                            matches!(
                                d.d_tag(le),
                                elf::DT_NULL
                                    | elf::DT_SYMTAB
                                    | elf::DT_SYMENT
                                    | elf::DT_STRTAB
                                    | elf::DT_STRSZ
                                    | elf::DT_GNU_HASH
                                    | elf::DT_HASH
                                    | elf::DT_FLAGS
                                    | elf::DT_FLAGS_1
                            )
                        })
                })
        }) && dynamic.next().is_none();
        let mut segments = Vec::new();
        for (index, p) in headers.iter().enumerate() {
            if p.p_type(le) != elf::PT_LOAD {
                continue;
            }
            let (offset, va, align) = (p.p_offset(le), p.p_vaddr(le), p.p_align(le));
            ensure!(
                align <= 1 || (align.is_power_of_two() && offset % align == va % align),
                "invalid alignment in segment {index}"
            );
            let mapping = Mapping::new(
                FileOffset(offset),
                Va(va),
                p.p_filesz(le),
                p.p_memsz(le),
                bytes.len(),
            )
            .with_context(|| format!("invalid extent in segment {index}"))?;
            segments.push(Segment {
                mapping,
                executable: p.p_flags(le).contains(elf::PF_X),
                read_only: p.p_flags(le).contains(elf::PF_R) && !p.p_flags(le).contains(elf::PF_W),
            });
        }
        ensure!(!segments.is_empty(), "no loadable segments");
        Ok(Self {
            bytes,
            header: Some(header),
            static_tables,
            entry: (header.e_entry(Le) != 0).then_some(Va(header.e_entry(Le))),
            segments,
        })
    }

    pub fn sha256(&self) -> String {
        self.bytes.sha256()
    }
    pub fn len(&self) -> u64 {
        self.bytes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }
    pub fn entry(&self) -> Option<Va> {
        self.entry
    }

    pub fn format(&self) -> &'static str {
        if self.header.is_some() {
            "ELF64"
        } else {
            "PE32+"
        }
    }

    pub fn backing(&self, va: Va) -> Resolution<Backing> {
        resolve(self.segments.iter().filter_map(|s| s.mapping.backing(va)))
    }

    pub fn address(&self, file: FileOffset) -> Resolution<Va> {
        resolve(self.segments.iter().filter_map(|s| s.mapping.address(file)))
    }

    /// Query section-backed function and object definitions only. Missing
    /// section headers leave address mapping and the listing usable.
    pub fn symbols(&self, query: &str) -> Result<Vec<Symbol<'a>>> {
        ensure!(!query.is_empty(), "empty symbol query");
        let mut results = Vec::new();
        self.visit_symbols(|symbol, _| {
            let name = symbol.name;
            let leaf = name
                .strip_suffix(query.as_bytes())
                .is_some_and(|prefix| prefix.ends_with(b"::"));
            if name == query.as_bytes() || (!query.contains("::") && leaf) {
                ensure!(
                    results.len() < 256,
                    "too many matches, use a qualified name"
                );
                results.push(symbol);
            }
            Ok(())
        })?;
        Ok(results)
    }

    fn visit_symbols(&self, mut visit: impl FnMut(Symbol<'a>, bool) -> Result<()>) -> Result<()> {
        let sections = self
            .header
            .context("unsupported: PE symbols are not indexed")?
            .sections(Le, self.bytes)?;
        ensure!(sections.len() <= 65536, "section budget exceeded");
        let mut remaining = 100_000usize;
        let mut available = false;
        for (kind, table) in [(elf::SHT_SYMTAB, "symtab"), (elf::SHT_DYNSYM, "dynsym")] {
            let mut matches = sections.iter().filter(|s| s.sh_type(Le) == kind);
            let Some(section) = matches.next() else {
                continue;
            };
            ensure!(
                matches.next().is_none(),
                "multiple {table} sections are unsupported"
            );
            ensure!(
                section.sh_entsize(Le) == 24 && section.sh_size(Le).is_multiple_of(24),
                "invalid {table} record size"
            );
            let symbols = sections.symbols(Le, self.bytes, kind)?;
            if symbols.is_empty() {
                continue;
            }
            available = true;
            let strings = sections
                .section(symbols.string_section())?
                .data(Le, self.bytes)?;
            for sym in symbols.iter().skip(1) {
                remaining = remaining.checked_sub(1).context("symbol budget exceeded")?;
                if !matches!(sym.st_type(), elf::STT_FUNC | elf::STT_OBJECT)
                    || sym.is_undefined(Le)
                    || sym.st_shndx(Le).is_special()
                {
                    continue;
                }
                let target = sections.section(object::SectionIndex(sym.st_shndx(Le).0 as usize))?;
                if !target.sh_flags(Le).contains(elf::SHF_ALLOC) {
                    continue;
                }
                let raw = strings
                    .get(sym.st_name(Le) as usize..)
                    .context("invalid name offset")?;
                let end = raw
                    .iter()
                    .take(4097)
                    .position(|b| *b == 0)
                    .context("missing terminator or name exceeds 4096 bytes")?;
                let name = &raw[..end];
                visit(
                    Symbol {
                        name,
                        va: Va(sym.st_value(Le)),
                        table,
                    },
                    sym.st_type() == elf::STT_FUNC
                        && target.sh_flags(Le).contains(elf::SHF_EXECINSTR)
                        && sym
                            .st_value(Le)
                            .checked_sub(target.sh_addr(Le))
                            .is_some_and(|d| d < target.sh_size(Le)),
                )?;
            }
        }
        ensure!(
            available,
            "unsupported: no section-backed symbol table available"
        );
        Ok(())
    }

    /// Short printable ASCII runs in file bytes. These are candidates, not references.
    pub fn strings(&self) -> impl Iterator<Item = (FileOffset, &'a [u8])> {
        let mut offset = 0usize;
        self.bytes
            .as_contiguous()
            .unwrap_or(&[])
            .split(|b| !(32..=126).contains(b))
            .filter_map(move |run| {
                let start = offset;
                offset += run.len() + 1;
                (run.len() >= 4).then_some((FileOffset(start as u64), run))
            })
    }

    /// Linear decoding is explicit and cannot cross a segment or a second mapping.
    pub fn listing(&self, start: Va, count: usize) -> Result<Vec<Row<'a>>> {
        ensure!((1..=64).contains(&count), "expected 1 to 64 instructions");
        let (file, bytes) = self.executable_bytes(start)?;
        let mut decoder = Decoder::with_ip(64, bytes, start.0, DecoderOptions::NONE);
        let mut formatter = IntelFormatter::new();
        let mut rows = Vec::new();
        while decoder.can_decode() && rows.len() < count {
            let pos = decoder.position();
            let ins = decoder.decode();
            ensure!(
                !ins.is_invalid(),
                "invalid or truncated instruction at VA {:#x}",
                ins.ip()
            );
            let mut instruction = String::new();
            formatter.format(&ins, &mut instruction);
            rows.push(Row {
                va: Va(ins.ip()),
                file: FileOffset(file.0 + pos as u64),
                bytes: &bytes[pos..decoder.position()],
                instruction,
            });
        }
        Ok(rows)
    }

    fn executable_bytes(&self, start: Va) -> Result<(FileOffset, &'a [u8])> {
        let Resolution::Unique((segment, Backing::File(file))) = resolve(
            self.segments
                .iter()
                .filter_map(|s| s.mapping.backing(start).map(|b| (s, b))),
        ) else {
            bail!("listing requires one file-backed mapping");
        };
        ensure!(segment.executable, "mapping is not executable");
        let map = &segment.mapping;
        let mut end = map.va_start().0 + map.file_size();
        for other in &self.segments {
            let va = other.mapping.va_start().0;
            if other.mapping.memory_size() != 0 && va > start.0 {
                end = end.min(va);
            }
        }
        let len = usize::try_from(end - start.0).context("executable range overflow")?;
        let bytes = self
            .bytes
            .get_slice(file.0, len)
            .context("executable range outside loaded window")?;
        Ok((file, bytes))
    }
}
