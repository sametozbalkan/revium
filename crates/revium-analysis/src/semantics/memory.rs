//! Memory evidence for the listing. Decoder-only observations never feed SSA.
use super::*;
use iced_x86::{InstructionInfoFactory, Mnemonic, OpAccess};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryAccess {
    pub site: u64,
    pub kind: String,
    pub action: String,
    pub bits: u32,
    pub signed: bool,
    pub location: String,
    pub detail: String,
    pub data: Option<u64>,
    /// A closed flow justifies the expression, not the existence of runtime memory.
    pub verified: bool,
}

/// Encoded address components. No mapping or runtime pointer is assumed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AddressParts {
    pub base: Option<String>,
    pub index: Option<String>,
    pub scale: u32,
    pub displacement: i64,
    pub segment: Option<String>,
    pub bits: u32,
}

pub fn address_parts(line: &Line) -> Option<AddressParts> {
    let i = Decoder::with_ip(64, &line.bytes, line.va, DecoderOptions::NONE).decode();
    if i.is_invalid()
        || i.len() != line.bytes.len()
        || !i.op_kinds().any(|k| k == iced_x86::OpKind::Memory)
    {
        return None;
    }
    let bits = i.memory_size().size() as u32 * 8;
    if bits == 0 {
        return None;
    }
    let name = |r: Register| (r != Register::None).then(|| format!("{r:?}").to_ascii_lowercase());
    // iced resolves RIP-relative targets. Recover the signed encoded delta.
    let displacement = if i.is_ip_rel_memory_operand() {
        i.ip_rel_memory_address().wrapping_sub(i.next_ip()) as i32 as i64
    } else if i.memory_base().is_gpr32() || i.memory_index().is_gpr32() {
        i.memory_displacement64() as i32 as i64
    } else {
        i.memory_displacement64() as i64
    };
    Some(AddressParts {
        base: name(i.memory_base()),
        index: name(i.memory_index()),
        scale: i.memory_index_scale(),
        displacement,
        segment: name(i.segment_prefix()),
        bits,
    })
}

fn fmt_mem_offset(base: Slot, offset: i32) -> String {
    let b = display::slot(base);
    if offset < 0 {
        format!("{b} - {:#x}", offset.unsigned_abs())
    } else {
        format!("{b} + {offset:#x}")
    }
}

impl Report {
    pub fn memory_accesses(&self) -> Vec<MemoryAccess> {
        let mut rows = BTreeMap::new();
        let base_reg = if self
            .traces
            .values()
            .flat_map(|t| &t.steps)
            .any(|s| matches!(s.raw, Op::Frame { closed: true, .. }))
        {
            "entry rsp"
        } else {
            "rsp"
        };
        for step in self.traces.values().flat_map(|t| &t.steps) {
            let op = step.raw;
            // Without closed flow even the base may have been reassigned.
            // Keep the decoded operand below, without a symbolic field claim.
            if matches!(
                op,
                Op::Field64 { .. }
                    | Op::WriteField64 { .. }
                    | Op::WriteFieldSignedOff { .. }
                    | Op::FieldEqualImmSignedOff { .. }
                    | Op::FieldLoadSignedOff { .. }
                    | Op::FieldLoadExt64 { .. }
                    | Op::SignedField32To64 { .. }
                    | Op::FieldWriteNarrow { .. }
                    | Op::FieldWriteImm { .. }
                    | Op::FieldRmw { .. }
                    | Op::FloatFieldLoad { .. }
                    | Op::FloatFieldStore { .. }
                    | Op::FloatBinField { .. }
                    | Op::IndexedLoad { .. }
                    | Op::TestFieldImm { .. }
                    | Op::TestFieldReg { .. }
            ) && !matches!(self.flow, Flow::Ready(_))
            {
                continue;
            }
            let site = step.source.va;
            let mut data = None;
            let mut signed = false;
            let mut action = "Read";
            let (kind, bits, location, detail) = match op {
                Op::TableByte { span, index, .. } | Op::TableWord { span, index, .. } => {
                    data = Some(span.va);
                    let scale = if span.len == 64 { 4 } else { 1 };
                    (
                        "Table",
                        scale * 8,
                        format!("{:#x} + {} × {scale}", span.va, display::slot(index)),
                        format!(
                            "{} elements · {} file bytes at {:#x}",
                            u32::from(span.len) / scale,
                            span.len,
                            span.file
                        ),
                    )
                }
                Op::ReadLe32 { span, .. } => {
                    data = Some(span.va);
                    (
                        "Static",
                        32,
                        format!("{:#x}", span.va),
                        format!("Little-endian word at file offset {:#x}", span.file),
                    )
                }
                Op::ReadRip32 { va } => {
                    data = Some(va);
                    (
                        "Global",
                        32,
                        format!("{va:#x}"),
                        "RIP-relative 32-bit global load".into(),
                    )
                }
                Op::ReadRip64 { va } => {
                    data = Some(va);
                    (
                        "Global",
                        64,
                        format!("{va:#x}"),
                        "RIP-relative 64-bit global load".into(),
                    )
                }
                Op::WriteRip32 { va, src } => {
                    data = Some(va);
                    action = "Write";
                    (
                        "Global",
                        32,
                        format!("{va:#x}"),
                        format!("RIP-relative 32-bit store from {}", display::slot(src)),
                    )
                }
                Op::WriteRip64 { va, src } => {
                    data = Some(va);
                    action = "Write";
                    (
                        "Global",
                        64,
                        format!("{va:#x}"),
                        format!("RIP-relative 64-bit store from {}", display::slot(src)),
                    )
                }
                Op::FieldLoadSignedOff {
                    base,
                    offset,
                    bits,
                    signed: is_signed,
                } => {
                    signed = is_signed;
                    (
                        "Field",
                        u32::from(bits),
                        fmt_mem_offset(base, offset),
                        if is_signed {
                            format!("Sign-extended {bits}-bit field load")
                        } else {
                            format!("Symbolic {bits}-bit field load")
                        },
                    )
                }
                Op::WriteFieldSignedOff {
                    base,
                    offset,
                    bits,
                    src,
                } => {
                    action = "Write";
                    (
                        "Field",
                        bits,
                        fmt_mem_offset(base, offset),
                        format!("Symbolic {bits}-bit store from {}", display::slot(src)),
                    )
                }
                Op::FieldEqualImmSignedOff {
                    base,
                    offset,
                    bits,
                    imm,
                } => (
                    "Field",
                    bits,
                    fmt_mem_offset(base, offset),
                    format!("Compare {bits}-bit field with {imm:#x}"),
                ),
                Op::FieldLoadExt64 {
                    base,
                    offset,
                    bits,
                    signed: is_signed,
                } => {
                    signed = is_signed;
                    (
                        "Field",
                        u32::from(bits),
                        fmt_mem_offset(base, offset),
                        if is_signed {
                            format!("Sign-extended {bits}-bit load to 64 bits")
                        } else {
                            format!("Zero-extended {bits}-bit load to 64 bits")
                        },
                    )
                }
                Op::SignedField32To64 { base, offset } => {
                    signed = true;
                    (
                        "Field",
                        32,
                        fmt_mem_offset(base, offset),
                        "Sign-extended 32-bit load to 64 bits".into(),
                    )
                }
                Op::FieldWriteNarrow {
                    base,
                    offset,
                    width,
                    source,
                } => {
                    action = "Write";
                    (
                        "Field",
                        width.bits(),
                        fmt_mem_offset(base, offset),
                        format!("Narrow store from {}", display::slot(source)),
                    )
                }
                Op::FieldWriteImm {
                    base,
                    offset,
                    bits,
                    imm,
                } => {
                    action = "Write";
                    (
                        "Field",
                        u32::from(bits),
                        fmt_mem_offset(base, offset),
                        format!("Immediate {bits}-bit store of {imm:#x}"),
                    )
                }
                Op::FieldRmw {
                    base,
                    offset,
                    bits,
                    op: rmw,
                    ..
                } => {
                    action = "ReadWrite";
                    (
                        "Field",
                        u32::from(bits),
                        fmt_mem_offset(base, offset),
                        format!("{rmw:?} read-modify-write ({bits}-bit)"),
                    )
                }
                Op::FloatFieldLoad {
                    base,
                    offset,
                    double,
                } => {
                    let bits = if double { 64 } else { 32 };
                    (
                        "Field",
                        bits,
                        fmt_mem_offset(base, offset),
                        format!("Scalar f{bits} load"),
                    )
                }
                Op::FloatBinField {
                    base,
                    offset,
                    double,
                    ..
                } => {
                    let bits = if double { 64 } else { 32 };
                    (
                        "Field",
                        bits,
                        fmt_mem_offset(base, offset),
                        format!("Scalar f{bits} binary op field load"),
                    )
                }
                Op::IndexedLoad {
                    base,
                    index,
                    scale,
                    disp,
                    bits,
                    signed: is_signed,
                } => {
                    signed = is_signed;
                    let detail = if is_signed && bits == 32 {
                        "Sign-extended 32-bit indexed load to 64 bits".into()
                    } else if is_signed {
                        format!("Sign-extended {bits}-bit indexed load")
                    } else {
                        format!("Indexed {bits}-bit load")
                    };
                    (
                        "Field",
                        u32::from(bits),
                        format!(
                            "{} + {} × {scale} {disp:+#x}",
                            display::slot(base),
                            display::slot(index)
                        ),
                        detail,
                    )
                }
                Op::FloatFieldStore {
                    base,
                    offset,
                    source,
                    double,
                } => {
                    let bits = if double { 64 } else { 32 };
                    action = "Write";
                    (
                        "Field",
                        bits,
                        fmt_mem_offset(base, offset),
                        format!("Scalar f{bits} store from {}", display::slot(source)),
                    )
                }
                Op::TestFieldImm {
                    base, offset, bits, ..
                }
                | Op::TestFieldReg {
                    base, offset, bits, ..
                } => (
                    "Field",
                    u32::from(bits),
                    fmt_mem_offset(base, offset),
                    format!("Bitmask test on {bits}-bit field"),
                ),
                Op::WriteField64 {
                    base,
                    offset,
                    source,
                } => {
                    action = "Write";
                    (
                        "Field",
                        64,
                        format!("{} + {offset:#x}", display::slot(base)),
                        format!("Symbolic 64-bit store from {}", display::slot(source)),
                    )
                }
                Op::Field64 { base, offset } => (
                    "Field",
                    64,
                    format!("{} + {offset:#x}", display::slot(base)),
                    "Symbolic 64-bit load · extent unknown".into(),
                ),
                Op::WriteField32 {
                    base,
                    offset,
                    source,
                } => {
                    action = "Write";
                    (
                        "Field",
                        32,
                        format!("{} + {offset:#x}", display::slot(base)),
                        format!("Low word of {}", display::slot(source)),
                    )
                }
                Op::Store32 { offset, source } => {
                    action = "Write";
                    (
                        "Stack",
                        32,
                        format!("{base_reg} {offset:+}"),
                        format!("Low word of {}", display::slot(source)),
                    )
                }
                Op::ZeroFillField16 { base, offset } => {
                    action = "Write";
                    (
                        "Field",
                        128,
                        format!("{} + {offset:#x}", display::slot(base)),
                        "Zero-fill 16 bytes (SIMD)".into(),
                    )
                }
                Op::ZeroFillStack16 { offset } => {
                    action = "Write";
                    (
                        "Stack",
                        128,
                        format!("{base_reg} {offset:+}"),
                        "Zero-fill 16 bytes (SIMD)".into(),
                    )
                }
                Op::StackInput { offset, width } | Op::Reload { offset, width, .. } => {
                    signed = matches!(width, Width::I8 | Width::I16);
                    let detail = match op {
                        Op::Reload { base, .. } => {
                            format!("{} from {base_reg} {base:+}", width.operation())
                        }
                        _ => format!("{} from incoming stack state", width.operation()),
                    };
                    (
                        "Stack",
                        8 * width.size() as u32,
                        format!("{base_reg} {offset:+}"),
                        detail,
                    )
                }
                _ => {
                    let Some((base, offset, bits)) = op.field() else {
                        continue;
                    };
                    signed = matches!(op, Op::SignedField { .. });
                    let detail = if signed {
                        "Sign extension to 32 bits"
                    } else if bits < 32 {
                        "Zero extension to 32 bits"
                    } else {
                        "Symbolic word"
                    };
                    (
                        "Field",
                        bits,
                        format!("{} + {offset:#x}", display::slot(base)),
                        detail.to_string(),
                    )
                }
            };
            rows.insert(
                site,
                MemoryAccess {
                    site,
                    kind: kind.into(),
                    action: action.into(),
                    bits,
                    signed,
                    location,
                    detail,
                    data,
                    verified: matches!(self.flow, Flow::Ready(_)),
                },
            );
        }
        // A partial trace can stop well before the end of a block. Recover only
        // single, fixed-width accesses. An update is one observation and
        // never supplies a value for a later load.
        let mut factory = InstructionInfoFactory::new();
        for (&site, line) in &self.graph.lines {
            if rows.contains_key(&site) {
                continue;
            }
            let ins = Decoder::with_ip(64, &line.bytes, site, DecoderOptions::NONE).decode();
            if ins.is_invalid()
                || ins.len() != line.bytes.len()
                || !matches!(
                    ins.mnemonic(),
                    Mnemonic::Push
                        | Mnemonic::Pop
                        | Mnemonic::Mov
                        | Mnemonic::Movsx
                        | Mnemonic::Movzx
                        | Mnemonic::Movsxd
                        | Mnemonic::Cmp
                        | Mnemonic::Add
                )
                || ins.has_lock_prefix()
                || ins.has_rep_prefix()
                || ins.has_repne_prefix()
            {
                continue;
            }
            let [mem] = factory.info(&ins).used_memory() else {
                continue;
            };
            let action = match mem.access() {
                OpAccess::Read => "Read",
                OpAccess::Write => "Write",
                OpAccess::ReadWrite => "ReadWrite",
                _ => continue,
            };
            let bits = mem.memory_size().size() as u32 * 8;
            if !matches!(bits, 8 | 16 | 32 | 64) {
                continue;
            }
            let location = match ins.mnemonic() {
                Mnemonic::Push => format!("rsp - {}", bits / 8),
                Mnemonic::Pop => "rsp".into(),
                _ => line.text.clone(),
            };
            rows.insert(
                site,
                MemoryAccess {
                    site,
                    kind: "Decoded".into(),
                    action: action.into(),
                    bits,
                    signed: matches!(ins.mnemonic(), Mnemonic::Movsx | Mnemonic::Movsxd),
                    location,
                    detail: "Instruction only · no alias or lifetime proof".into(),
                    data: None,
                    verified: false,
                },
            );
        }
        rows.into_values().collect()
    }
}
