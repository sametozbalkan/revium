use super::{Op, Slot, Step, Value};

pub(super) fn slot(r: Slot) -> &'static str {
    if r == super::ir::ZF {
        return "zf";
    }
    const NAMES: [&str; 16] = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];
    NAMES.get(r.0 as usize).copied().unwrap_or("?")
}

pub(super) fn expression<T: Copy>(op: Op<T>, read: impl Fn(T) -> String) -> String {
    use Op::*;
    let word = |v| format!("low32({})", read(v));
    match op {
        EntryMarker => "entry_marker()".into(),
        Padding => "nop()".into(),
        Copy32(a) => word(a),
        Constant32(n) => format!("{n}u32"),
        Add32(a, b) => format!("wrap_add32({}, {})", word(a), word(b)),
        AddImmediate(a, b) => format!("wrap_add32({}, {b}u32)", word(a)),
        Store32 { offset, source } => format!("store_le32(rsp{offset:+}, {})", word(source)),
        Reload {
            offset,
            base,
            source,
            width,
        } => format!(
            "{}({}, byte {})",
            width.operation(),
            read(source),
            i64::from(offset) - i64::from(base)
        ),
        Sub32(a, b) => format!("wrap_sub32({}, {})", word(a), word(b)),
        Xor32(a, b) => format!("xor32({}, {})", word(a), word(b)),
        Address64(va) => format!("address64({va:#x})"),
        ReadLe32 { span, .. } => format!("read_le32({:#x})", span.va),
        MaskedZero(a, mask) => format!("({} & {mask}u32) == 0", word(a)),
        ScaledAdd(a, b, scale, offset) => format!(
            "wrap_add32({}, wrap_add32(wrap_mul32({}, {scale}u32), {offset}u32))",
            word(a),
            word(b)
        ),
        Equal32(a, b) => format!("{} == {}", word(a), word(b)),
        Branch {
            zero,
            on_equal,
            taken,
            other,
        } => format!(
            "if {}{} goto {taken:#x} else goto {other:#x}",
            if on_equal { "" } else { "!" },
            read(zero)
        ),
        Jump(va) => format!("goto {va:#x}"),
        Return => "return".into(),
        Opaque(reason) => format!("unknown effect ({reason:?})  /  stop"),
    }
}

impl Step {
    pub fn pseudocode(&self) -> String {
        let rhs = expression(self.ssa, |v| match v {
            Value::Input(r) => format!("in.{}", slot(r)),
            Value::Definition(i) => format!("v{i}"),
        });
        match self.definition {
            Some(id) => format!(
                "v{id}: {} = {rhs}",
                if matches!(self.raw, Op::Equal32(..) | Op::MaskedZero(..)) {
                    "bool"
                } else if matches!(self.raw, Op::Address64(_)) {
                    "u64"
                } else {
                    "u32"
                }
            ),
            None => rhs,
        }
    }

    pub fn effect(&self) -> String {
        if let Op::Reload { offset, width, .. } = self.raw
            && let Some(dst) = self.destination
        {
            return format!(
                "{} = zero_extend64({}(rsp{offset:+}))",
                slot(dst),
                width.operation()
            );
        }
        let rhs = expression(self.raw, |r| slot(r).into());
        match self.destination {
            Some(_) if matches!(self.raw, Op::Store32 { .. }) => rhs,
            Some(r)
                if matches!(
                    self.raw,
                    Op::Address64(_) | Op::Equal32(..) | Op::MaskedZero(..)
                ) =>
            {
                format!("{} = {rhs}", slot(r))
            }
            Some(r) => format!(
                "{} = zero_extend64({rhs}){}",
                slot(r),
                if self.raw.flags_unknown() {
                    "  /  flags unknown"
                } else {
                    ""
                }
            ),
            None => rhs,
        }
    }
    /// A presentation override on the observed file bytes only.
    pub fn observation(&self, signed: bool) -> Option<String> {
        let Op::ReadLe32 { span, bytes } = self.raw else {
            return None;
        };
        let value = if signed {
            format!("i32 {}", i32::from_le_bytes(bytes))
        } else {
            format!("u32 {}", u32::from_le_bytes(bytes))
        };
        Some(format!("File {:#x}   {value}   unit unknown", span.file))
    }
}
