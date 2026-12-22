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
            if matches!(op, Op::Field64 { .. } | Op::WriteField64 { .. })
                && !matches!(self.flow, Flow::Ready(_))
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
