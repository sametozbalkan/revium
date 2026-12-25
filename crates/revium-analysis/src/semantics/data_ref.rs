//! Backing-checked data and read-only C-string reference provenance (R4.18.8).
//!
//! Enforces strict single-segment + file-range-disjointness checks (matching
//! `sse::rodata_bytes`) and never derives data/string references from plain
//! integer immediates (`Op::Constant32` / `Op::Constant64`).

use super::{Flow, Op, Span, Trace};
use crate::Image;
use revium_core::{Backing, ByteSource, FileOffset, Resolution, Va};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Default maximum payload length (excluding trailing `\0`) when decoding
/// read-only C strings.
pub const DEFAULT_CSTR_MAX_LEN: usize = 256;

/// Hard maximum payload length representable inside [`Span`] (`len: u8`, max 255
/// including the trailing `\0`).
const MAX_SPAN_CSTR_PAYLOAD: usize = (u8::MAX as usize) - 1;

/// Backing classification for a virtual address range within an [`Image`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DataBacking {
    RoFile,
    RwFile,
    ZeroFill,
    Executable,
    Ambiguous,
    Unmapped,
}

impl DataBacking {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RoFile => "ro_file",
            Self::RwFile => "rw_file",
            Self::ZeroFill => "zero_fill",
            Self::Executable => "executable",
            Self::Ambiguous => "ambiguous",
            Self::Unmapped => "unmapped",
        }
    }
}

/// Verified reference from an instruction site to a data/string virtual address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataRef {
    pub site: u64,
    pub target_va: u64,
    /// `"ro_string"` | `"ro_data"` | `"rw_global"` | `"bss_global"`.
    pub kind: String,
    /// `"ro_file"` | `"rw_file"` | `"zero_fill"`.
    pub backing: String,
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<Span>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub string_value: Option<String>,
    /// Payload byte length excluding the trailing `\0` byte for `ro_string`.
    /// When present, `span.len == byte_len + 1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_len: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminated: Option<bool>,
    /// `"address"` | `"read"` | `"write"`.
    pub access: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bits: Option<u32>,
}

/// Classify a `[va, va + len)` address range against the image's segment map.
///
/// Reuses the strict single-segment and file-range-disjointness discipline from
/// `sse::rodata_bytes`.
pub fn classify_va(image: &Image, va: u64, len: usize) -> (DataBacking, Option<Span>) {
    if va == 0 || len == 0 {
        return (DataBacking::Unmapped, None);
    }
    let Some(end) = va.checked_add(len as u64) else {
        return (DataBacking::Unmapped, None);
    };
    let mut touched = image.segments.iter().filter(|s| {
        let start = s.mapping.va_start().0;
        start < end && start.saturating_add(s.mapping.memory_size()) > va
    });
    let Some(seg) = touched.next() else {
        return (DataBacking::Unmapped, None);
    };
    if touched.next().is_some() {
        return (DataBacking::Ambiguous, None);
    }
    if seg.executable {
        return (DataBacking::Executable, None);
    }

    match image.backing(Va(va)) {
        Resolution::Unique(Backing::ZeroFill) => {
            for i in 1..(len as u64) {
                let Some(addr) = va.checked_add(i) else {
                    return (DataBacking::Unmapped, None);
                };
                if image.backing(Va(addr)) != Resolution::Unique(Backing::ZeroFill) {
                    return (DataBacking::Ambiguous, None);
                }
            }
            (DataBacking::ZeroFill, None)
        }
        Resolution::Unique(Backing::File(file)) => {
            let Some(end_file) = file.0.checked_add(len as u64) else {
                return (DataBacking::Ambiguous, None);
            };
            let mapping = &seg.mapping;
            let Some(seg_file_end) = mapping.file_start().0.checked_add(mapping.file_size()) else {
                return (DataBacking::Ambiguous, None);
            };
            if end_file > seg_file_end || image.bytes.get_slice(file.0, len).is_none() {
                return (DataBacking::Ambiguous, None);
            }
            let overlaps_other = image.segments.iter().map(|s| &s.mapping).any(|other| {
                let start = other.file_start().0;
                !std::ptr::eq(other, mapping)
                    && other.file_size() != 0
                    && start < end_file
                    && start.saturating_add(other.file_size()) > file.0
            });
            if overlaps_other {
                return (DataBacking::Ambiguous, None);
            }
            for i in 1..(len as u64) {
                let Some(addr) = va.checked_add(i) else {
                    return (DataBacking::Unmapped, None);
                };
                let Some(file_off) = file.0.checked_add(i) else {
                    return (DataBacking::Ambiguous, None);
                };
                if image.backing(Va(addr))
                    != Resolution::Unique(Backing::File(FileOffset(file_off)))
                {
                    return (DataBacking::Ambiguous, None);
                }
            }
            let span = u8::try_from(len).ok().map(|l| Span {
                va,
                file: file.0,
                len: l,
            });
            if seg.read_only {
                (DataBacking::RoFile, span)
            } else {
                (DataBacking::RwFile, span)
            }
        }
        Resolution::Ambiguous => (DataBacking::Ambiguous, None),
        Resolution::Unmapped => (DataBacking::Unmapped, None),
    }
}

/// Decode a null-terminated read-only C string at `va` up to `max_len` payload bytes.
///
/// Returns `(string_value, span, byte_len)` where `byte_len` excludes the trailing `\0`
/// and `span.len` equals `byte_len + 1` (including the trailing `\0`).
///
/// Because [`Span::len`] is `u8`, payloads are capped at 254 bytes so `span.len`
/// never truncates.
pub fn read_ro_cstr(image: &Image, va: u64, max_len: usize) -> Option<(String, Span, u32)> {
    let cap = max_len.min(MAX_SPAN_CSTR_PAYLOAD);
    if va == 0 || cap == 0 {
        return None;
    }
    let mut touched = image.segments.iter().filter(|s| {
        let start = s.mapping.va_start().0;
        start <= va && start.saturating_add(s.mapping.memory_size()) > va
    });
    let seg = touched.next()?;
    if !seg.read_only || seg.executable || touched.next().is_some() {
        return None;
    }
    let Resolution::Unique(Backing::File(start_file)) = image.backing(Va(va)) else {
        return None;
    };
    let seg_va_end = seg
        .mapping
        .va_start()
        .0
        .checked_add(seg.mapping.memory_size())?;
    let seg_file_end = seg
        .mapping
        .file_start()
        .0
        .checked_add(seg.mapping.file_size())?;

    for offset in 0..=cap {
        let cur_va = va.checked_add(offset as u64)?;
        let cur_file = start_file.0.checked_add(offset as u64)?;
        if cur_va >= seg_va_end || cur_file >= seg_file_end {
            return None;
        }
        if image.backing(Va(cur_va)) != Resolution::Unique(Backing::File(FileOffset(cur_file))) {
            return None;
        }
        let b = image.bytes.get_slice(cur_file, 1)?[0];
        if b == 0 {
            if offset == 0 {
                return None;
            }
            let total_len = offset + 1;
            let (backing, Some(span)) = classify_va(image, va, total_len) else {
                return None;
            };
            if backing != DataBacking::RoFile || usize::from(span.len) != total_len {
                return None;
            }
            let raw = image.bytes.get_slice(start_file.0, offset)?;
            let text = String::from_utf8(raw.to_vec()).ok()?;
            let byte_len = u32::try_from(offset).ok()?;
            return Some((text, span, byte_len));
        }
        if !matches!(b, 0x20..=0x7e | b'\t' | b'\n' | b'\r') {
            return None;
        }
    }
    None
}

/// Collect backing-checked [`DataRef`] entries from lifted traces and derived flow.
pub fn collect_data_refs(image: &Image, traces: &[Trace], flow: &Flow) -> Vec<DataRef> {
    collect_data_refs_iter(image, traces.iter(), flow)
}

/// Iterator variant avoiding `Trace` cloning when collecting from a `BTreeMap`.
pub(in crate::semantics) fn collect_data_refs_iter<'a>(
    image: &Image,
    traces: impl IntoIterator<Item = &'a Trace>,
    flow: &Flow,
) -> Vec<DataRef> {
    let mut out = Vec::new();
    for trace in traces {
        for step in &trace.steps {
            collect_op(image, step.source.va, step.raw, &mut out);
        }
    }
    if let Flow::Ready(program) = flow {
        for node in &program.nodes {
            for assign in &node.body {
                collect_op(image, assign.source.va, assign.expr, &mut out);
            }
        }
    }
    out.sort_by(|a, b| (a.site, a.target_va, &a.access).cmp(&(b.site, b.target_va, &b.access)));
    out.dedup_by(|a, b| a.site == b.site && a.target_va == b.target_va && a.access == b.access);
    out
}

fn collect_op<T: Copy>(image: &Image, site: u64, op: Op<T>, out: &mut Vec<DataRef>) {
    match op {
        Op::Address64(va) => {
            if let Some((text, span, byte_len)) = read_ro_cstr(image, va, DEFAULT_CSTR_MAX_LEN) {
                out.push(DataRef {
                    site,
                    target_va: va,
                    kind: "ro_string".into(),
                    backing: "ro_file".into(),
                    read_only: true,
                    span: Some(span),
                    string_value: Some(text),
                    byte_len: Some(byte_len),
                    terminated: Some(true),
                    access: "address".into(),
                    bits: None,
                });
            } else {
                let (backing, span) = classify_va(image, va, 1);
                match backing {
                    DataBacking::RoFile => out.push(DataRef {
                        site,
                        target_va: va,
                        kind: "ro_data".into(),
                        backing: "ro_file".into(),
                        read_only: true,
                        span,
                        string_value: None,
                        byte_len: None,
                        terminated: Some(false),
                        access: "address".into(),
                        bits: None,
                    }),
                    DataBacking::RwFile => out.push(DataRef {
                        site,
                        target_va: va,
                        kind: "rw_global".into(),
                        backing: "rw_file".into(),
                        read_only: false,
                        span,
                        string_value: None,
                        byte_len: None,
                        terminated: None,
                        access: "address".into(),
                        bits: None,
                    }),
                    DataBacking::ZeroFill => out.push(DataRef {
                        site,
                        target_va: va,
                        kind: "bss_global".into(),
                        backing: "zero_fill".into(),
                        read_only: false,
                        span: None,
                        string_value: None,
                        byte_len: None,
                        terminated: None,
                        access: "address".into(),
                        bits: None,
                    }),
                    DataBacking::Executable | DataBacking::Ambiguous | DataBacking::Unmapped => {}
                }
            }
        }
        Op::ReadLe32 { span, .. } => {
            let (backing, classified_span) = classify_va(image, span.va, 4);
            if let Some(dref) =
                data_ref_for_load(site, span.va, 32, backing, classified_span.or(Some(span)))
            {
                out.push(dref);
            }
        }
        Op::ReadRip32 { va } => {
            let (backing, span) = classify_va(image, va, 4);
            if let Some(dref) = data_ref_for_load(site, va, 32, backing, span) {
                out.push(dref);
            }
        }
        Op::ReadRip64 { va } => {
            let (backing, span) = classify_va(image, va, 8);
            if let Some(dref) = data_ref_for_load(site, va, 64, backing, span) {
                out.push(dref);
            }
        }
        Op::WriteRip32 { va, .. } => {
            let (backing, span) = classify_va(image, va, 4);
            if let Some(dref) = data_ref_for_store(site, va, 32, backing, span) {
                out.push(dref);
            }
        }
        Op::WriteRip64 { va, .. } => {
            let (backing, span) = classify_va(image, va, 8);
            if let Some(dref) = data_ref_for_store(site, va, 64, backing, span) {
                out.push(dref);
            }
        }
        _ => {}
    }
}

fn data_ref_for_load(
    site: u64,
    va: u64,
    bits: u32,
    backing: DataBacking,
    span: Option<Span>,
) -> Option<DataRef> {
    let byte_len = Some(bits / 8);
    match backing {
        DataBacking::RoFile => Some(DataRef {
            site,
            target_va: va,
            kind: "ro_data".into(),
            backing: "ro_file".into(),
            read_only: true,
            span,
            string_value: None,
            byte_len,
            terminated: None,
            access: "read".into(),
            bits: Some(bits),
        }),
        DataBacking::RwFile => Some(DataRef {
            site,
            target_va: va,
            kind: "rw_global".into(),
            backing: "rw_file".into(),
            read_only: false,
            span,
            string_value: None,
            byte_len,
            terminated: None,
            access: "read".into(),
            bits: Some(bits),
        }),
        DataBacking::ZeroFill => Some(DataRef {
            site,
            target_va: va,
            kind: "bss_global".into(),
            backing: "zero_fill".into(),
            read_only: false,
            span: None,
            string_value: None,
            byte_len,
            terminated: None,
            access: "read".into(),
            bits: Some(bits),
        }),
        DataBacking::Executable | DataBacking::Ambiguous | DataBacking::Unmapped => None,
    }
}

fn data_ref_for_store(
    site: u64,
    va: u64,
    bits: u32,
    backing: DataBacking,
    span: Option<Span>,
) -> Option<DataRef> {
    let byte_len = Some(bits / 8);
    match backing {
        DataBacking::RwFile => Some(DataRef {
            site,
            target_va: va,
            kind: "rw_global".into(),
            backing: "rw_file".into(),
            read_only: false,
            span,
            string_value: None,
            byte_len,
            terminated: None,
            access: "write".into(),
            bits: Some(bits),
        }),
        DataBacking::ZeroFill => Some(DataRef {
            site,
            target_va: va,
            kind: "bss_global".into(),
            backing: "zero_fill".into(),
            read_only: false,
            span: None,
            string_value: None,
            byte_len,
            terminated: None,
            access: "write".into(),
            bits: Some(bits),
        }),
        DataBacking::RoFile
        | DataBacking::Executable
        | DataBacking::Ambiguous
        | DataBacking::Unmapped => None,
    }
}

/// Independently verify persisted/cached [`DataRef`] records against raw image bytes.
pub fn verify_data_refs(
    source: &dyn ByteSource,
    image: &Image,
    traces: &[Trace],
    flow: &Flow,
    data_refs: &[DataRef],
) -> Result<(), String> {
    verify_data_refs_iter(source, image, traces.iter(), flow, data_refs)
}

/// Iterator variant avoiding `Trace` cloning when verifying a `BTreeMap`.
pub(in crate::semantics) fn verify_data_refs_iter<'a>(
    source: &dyn ByteSource,
    image: &Image,
    traces: impl IntoIterator<Item = &'a Trace>,
    flow: &Flow,
    data_refs: &[DataRef],
) -> Result<(), String> {
    let expected = collect_data_refs_iter(image, traces, flow);
    if data_refs != expected.as_slice() {
        return Err("data_refs disagree with source traces and image backing".into());
    }
    for d in data_refs {
        if let Some(span) = d.span {
            let raw = source
                .read_range(span.file, usize::from(span.len), 4096)
                .map_err(|e| format!("failed to read data_ref span at {:#x}: {e}", span.file))?;
            if raw.len() != usize::from(span.len) {
                return Err(format!("short read for data_ref span at {:#x}", span.file));
            }
            if d.kind == "ro_string" {
                let Some(byte_len) = d.byte_len else {
                    return Err(format!("ro_string missing byte_len at {:#x}", d.target_va));
                };
                let Some(ref val) = d.string_value else {
                    return Err(format!(
                        "ro_string missing string_value at {:#x}",
                        d.target_va
                    ));
                };
                if !d.read_only || d.backing != "ro_file" || d.terminated != Some(true) {
                    return Err(format!(
                        "ro_string provenance invalid at {:#x}",
                        d.target_va
                    ));
                }
                if usize::from(span.len) != (byte_len as usize) + 1 {
                    return Err(format!(
                        "ro_string span length mismatch at {:#x}",
                        d.target_va
                    ));
                }
                let mut want = Vec::with_capacity(val.len() + 1);
                want.extend_from_slice(val.as_bytes());
                want.push(0u8);
                if raw != want {
                    return Err(format!("ro_string bytes mismatch at {:#x}", d.target_va));
                }
            }
        } else if d.kind == "ro_string" {
            return Err(format!("ro_string missing span at {:#x}", d.target_va));
        }
    }
    if let Flow::Ready(prog) = flow
        && prog.ro_strings != ro_string_map(data_refs)
    {
        return Err("program ro_strings disagrees with verified data_refs".into());
    }
    Ok(())
}

/// Build a `target_va -> string_value` map for verified `ro_string` entries.
pub fn ro_string_map(data_refs: &[DataRef]) -> BTreeMap<u64, String> {
    let mut out = BTreeMap::new();
    for d in data_refs {
        if d.kind == "ro_string"
            && d.read_only
            && d.terminated == Some(true)
            && let Some(ref val) = d.string_value
        {
            out.entry(d.target_va).or_insert_with(|| val.clone());
        }
    }
    out
}
