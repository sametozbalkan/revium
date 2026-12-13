use super::{Op, Slot, Step, Value};

fn slot(r: Slot) -> &'static str {
    const NAMES: [&str; 16] = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];
    NAMES.get(r.0 as usize).copied().unwrap_or("?")
}

fn expression<T: Copy>(op: Op<T>, read: impl Fn(T) -> String) -> String {
    use Op::*;
    let word = |v| format!("low32({})", read(v));
    match op {
        Copy32(a) => word(a),
        Constant32(n) => format!("{n}u32"),
        Add32(a, b) => format!("wrap_add32({}, {})", word(a), word(b)),
        Sub32(a, b) => format!("wrap_sub32({}, {})", word(a), word(b)),
        Xor32(a, b) => format!("xor32({}, {})", word(a), word(b)),
        Address64(va) => format!("address64({va:#x})"),
        ReadLe32 { span, .. } => format!("read_le32({:#x})", span.va),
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
                if matches!(self.raw, Op::Address64(_)) {
                    "u64"
                } else {
                    "u32"
                }
            ),
            None => rhs,
        }
    }

    pub fn effect(&self) -> String {
        let rhs = expression(self.raw, |r| slot(r).into());
        match self.destination {
            Some(r) if matches!(self.raw, Op::Address64(_)) => format!("{} = {rhs}", slot(r)),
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
