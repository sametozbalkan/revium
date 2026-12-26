//! Additional verified x86-64 instruction lifters bridging R4.17 LLIL coverage
//! into the closed `Flow`/`Program` pipeline.
//!
//! Covers common real-world integer, shift, sign-extension, 64-bit LEA, and
//! bounded field-compare instructions while preserving strict proof boundaries.
use super::*;
use iced_x86::{ConditionCode as C, OpKind};

pub(super) fn lift(
    i: &Instruction,
    trace: &mut Trace,
    flag: Option<Value>,
) -> Option<(Option<Slot>, Op<Slot>)> {
    use Code::*;
    use Op::*;
    if i.has_lock_prefix() || i.has_segment_prefix() || i.has_rep_prefix() || i.has_repne_prefix() {
        return None;
    }
    let d = i.op0_register();
    let s = i.op1_register();
    let slot = |r: Register| Slot(r.number() as u8);
    let pair64 = d.is_gpr64() && s.is_gpr64();

    // Bounded non-stack, non-indexed field operand `[base + disp]`.
    let field_base = |max_disp: u64| {
        let r = i.memory_base();
        (r.is_gpr64()
            && !matches!(r, Register::RSP | Register::RBP)
            && i.memory_index() == Register::None
            && i.memory_displacement64() <= max_disp)
            .then(|| (slot(r), i.memory_displacement64() as u32))
    };

    // Memory-operand immediate comparisons (`cmp dword/qword [base+off], imm`).
    match i.code() {
        Cmp_rm32_imm8 | Cmp_rm32_imm32 if i.op0_kind() == OpKind::Memory => {
            let (base, offset) = field_base(4092)?;
            let imm = if i.code() == Cmp_rm32_imm8 {
                i.immediate8to32() as u32
            } else {
                i.immediate32()
            };
            return Some((Some(ir::ZF), FieldEqualImm32 { base, offset, imm }));
        }
        Cmp_rm64_imm8 | Cmp_rm64_imm32 if i.op0_kind() == OpKind::Memory => {
            let (base, offset) = field_base(4088)?;
            let imm = if i.code() == Cmp_rm64_imm8 {
                i.immediate8to64() as u64
            } else {
                i.immediate32to64() as u64
            };
            return Some((Some(ir::ZF), FieldEqualImm64 { base, offset, imm }));
        }
        _ => {}
    }

    // Immediate 64-bit register comparison and 32-bit bit-test.
    match i.code() {
        Cmp_rm64_imm8 if d.is_gpr64() => {
            return Some((Some(ir::ZF), EqualImm64(slot(d), i.immediate8to64() as u64)));
        }
        Cmp_rm64_imm32 | Cmp_RAX_imm32 if d.is_gpr64() => {
            return Some((
                Some(ir::ZF),
                EqualImm64(slot(d), i.immediate32to64() as u64),
            ));
        }
        Test_rm32_imm32 | Test_EAX_imm32 if d.is_gpr32() => {
            return Some((Some(ir::ZF), TestImm32(slot(d), i.immediate32())));
        }
        _ => {}
    }

    // Ordering conditional jumps / cmov64 consuming `EqualImm64`.
    if i.is_jcc_short_or_near()
        && !matches!(i.condition_code(), C::e | C::ne)
        && let Some(on_equal) = consume_imm64(i.condition_code(), trace, flag)
    {
        return Some((
            None,
            Branch {
                zero: ir::ZF,
                on_equal,
                taken: i.near_branch_target(),
                other: i.next_ip(),
            },
        ));
    }

    if d == Register::RSP {
        return None;
    }

    let op = match i.code() {
        // Arithmetic right shifts (32-bit and 64-bit).
        Sar_rm32_1 if d.is_gpr32() => ShiftArith32(slot(d), 1),
        Sar_rm32_imm8 if d.is_gpr32() => ShiftArith32(slot(d), i.immediate8() & 31),
        Sar_rm64_1 if d.is_gpr64() => ShiftArith64(slot(d), 1),
        Sar_rm64_imm8 if d.is_gpr64() => ShiftArith64(slot(d), i.immediate8() & 63),
        // 64-bit logical shifts.
        Shl_rm64_1 if d.is_gpr64() => ShiftLeft64(slot(d), 1),
        Shl_rm64_imm8 if d.is_gpr64() => ShiftLeft64(slot(d), i.immediate8() & 63),
        Shr_rm64_1 if d.is_gpr64() => ShiftRight64(slot(d), 1),
        Shr_rm64_imm8 if d.is_gpr64() && (i.immediate8() & 63) != 32 => {
            ShiftRight64(slot(d), i.immediate8() & 63)
        }
        // 64-bit bitwise and unary integer operations.
        And_r64_rm64 | And_rm64_r64 if pair64 => And64(slot(d), slot(s)),
        Or_r64_rm64 | Or_rm64_r64 if pair64 => Or64(slot(d), slot(s)),
        Xor_r64_rm64 | Xor_rm64_r64 if pair64 => Xor64(slot(d), slot(s)),
        And_rm64_imm8 if d.is_gpr64() => AndImm64(slot(d), i.immediate8to64() as u64),
        And_rm64_imm32 | And_RAX_imm32 if d.is_gpr64() => {
            AndImm64(slot(d), i.immediate32to64() as u64)
        }
        Or_rm64_imm8 if d.is_gpr64() => OrImm64(slot(d), i.immediate8to64() as u64),
        Or_rm64_imm32 | Or_RAX_imm32 if d.is_gpr64() => {
            OrImm64(slot(d), i.immediate32to64() as u64)
        }
        Xor_rm64_imm8 if d.is_gpr64() => XorImm64(slot(d), i.immediate8to64() as u64),
        Xor_rm64_imm32 | Xor_RAX_imm32 if d.is_gpr64() => {
            XorImm64(slot(d), i.immediate32to64() as u64)
        }
        Not_rm64 if d.is_gpr64() => Not64(slot(d)),
        Neg_rm64 if d.is_gpr64() => Neg64(slot(d)),
        // 2-operand 64-bit multiply (`imul r64, r64`; low 64 bits, preserves `rdx`).
        Imul_r64_rm64 if pair64 && s != Register::RSP => Imul64(slot(d), slot(s)),
        // 32-to-64 sign extension (`movsxd r64, r32`).
        Movsxd_r64_rm32 if d.is_gpr64() && s.is_gpr32() => SignExtend32To64(slot(s)),
        // 64-bit LEA (`lea r64, [base + disp]`, `[base + index*scale + disp]`, and `[index*scale + disp]`).
        Lea_r64_m
            if d.is_gpr64()
                && i.memory_base() == Register::None
                && i.memory_index().is_gpr64()
                && !matches!(i.memory_index(), Register::RSP) =>
        {
            ScaledIndex64(
                slot(i.memory_index()),
                i.memory_index_scale(),
                i.memory_displacement64(),
            )
        }
        Lea_r64_m
            if d.is_gpr64()
                && i.memory_base().is_gpr64()
                && !matches!(i.memory_base(), Register::RSP | Register::RIP)
                && i.memory_index() == Register::None =>
        {
            AddImm64(slot(i.memory_base()), i.memory_displacement64())
        }
        Lea_r64_m
            if d.is_gpr64()
                && i.memory_base().is_gpr64()
                && !matches!(i.memory_base(), Register::RSP | Register::RIP)
                && i.memory_index().is_gpr64()
                && !matches!(i.memory_index(), Register::RSP) =>
        {
            ScaledAdd64(
                slot(i.memory_base()),
                slot(i.memory_index()),
                i.memory_index_scale(),
                i.memory_displacement64(),
            )
        }
        _ => return None,
    };
    Some((Some(slot(d)), op))
}

fn consume_imm64(cc: C, t: &mut Trace, flag: Option<Value>) -> Option<bool> {
    use Op::*;
    let Value::Definition(id) = flag? else {
        return None;
    };
    let cmp = t.steps.get_mut(id)?;
    let (EqualImm64(x, k), EqualImm64(a, b)) = (cmp.raw, cmp.ssa) else {
        return None;
    };
    (cmp.raw, cmp.ssa) = match cc {
        C::l | C::ge => (SignedLtImm64(x, k), SignedLtImm64(a, b)),
        C::le | C::g => (SignedLeImm64(x, k), SignedLeImm64(a, b)),
        C::b | C::ae => (UnsignedLtImm64(x, k), UnsignedLtImm64(a, b)),
        C::be | C::a => (UnsignedLeImm64(x, k), UnsignedLeImm64(a, b)),
        _ => return None,
    };
    Some(matches!(cc, C::l | C::le | C::b | C::be))
}
