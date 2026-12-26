//! R4.18.6 extended integer, narrow `test`, `movzx`/`movsx` 64-bit,
//! variable shifts/rotates, and `bt` lifter.
use super::ir::{Narrow, ZF};
use super::{Op, Slot, Stop, Trace, Value, stack};
use crate::Image;
use iced_x86::{Code, Instruction, OpKind, Register};

fn slot(r: Register) -> Slot {
    Slot(r.full_register().number() as u8)
}

fn plain(i: &Instruction) -> bool {
    !i.has_lock_prefix() && !i.has_segment_prefix() && !i.has_rep_prefix() && !i.has_repne_prefix()
}

fn low_byte(r: Register) -> bool {
    r.is_gpr8() && !matches!(r, Register::AH | Register::BH | Register::CH | Register::DH)
}

/// Attempt to lift an R4.18.6 integer, extension, variable shift/rotate, or `bt` instruction.
/// Returns `None` when the instruction should fall through to legacy lifters.
#[allow(clippy::too_many_arguments)]
pub(super) fn lift(
    _image: &Image<'_>,
    ins: &Instruction,
    trace: &Trace,
    _words: &[bool; 16],
    flag: Option<Value>,
    _slots: &stack::Slots,
    _external_stack: bool,
    _allow_rbp_base: bool,
) -> Option<(Option<Slot>, Op<Slot>)> {
    if !plain(ins) {
        return None;
    }
    use Code::*;
    let dst = ins.op0_register();
    let src = ins.op1_register();

    // Flag consumers when the active flag was produced by `bt` (`CF` only, `ZF`/`SF`/`OF`/`PF`/`AF` undefined).
    if let Some(Value::Definition(id)) = flag
        && trace.steps.get(id).is_some_and(|s| s.raw.is_bit_test())
    {
        match ins.code() {
            Setb_rm8 | Setae_rm8 if ins.op0_kind() == OpKind::Register && low_byte(dst) => {
                return Some((
                    Some(slot(dst)),
                    Op::SetByte {
                        dst: slot(dst),
                        cond: ZF,
                        invert: ins.code() == Setae_rm8,
                        pred: None,
                    },
                ));
            }
            Jb_rel8_64 | Jb_rel32_64 | Jae_rel8_64 | Jae_rel32_64 => {
                return Some((
                    None,
                    Op::CarryBranch {
                        flag: ZF,
                        on_carry: matches!(ins.code(), Jb_rel8_64 | Jb_rel32_64),
                        taken: ins.near_branch_target(),
                        other: ins.next_ip(),
                    },
                ));
            }
            _ if ins.is_jcc_short_or_near() => {
                // `ZF`/`SF`/`OF`/`PF`/`AF` are undefined after `bt` — fail closed.
                return Some((None, Op::Opaque(Stop::UnknownFlags)));
            }
            Sete_rm8 | Setne_rm8 | Sets_rm8 | Setns_rm8 | Seta_rm8 | Setbe_rm8 | Setg_rm8
            | Setge_rm8 | Setl_rm8 | Setle_rm8
                if ins.op0_kind() == OpKind::Register =>
            {
                return Some((None, Op::Opaque(Stop::UnknownFlags)));
            }
            _ => {}
        }
    }

    // Group 1: Narrow (8/16-bit) and 32/64-bit immediate register `TEST`.
    if ins.op0_kind() == OpKind::Register {
        match ins.code() {
            Test_rm8_r8 if ins.op1_kind() == OpKind::Register && low_byte(dst) && low_byte(src) => {
                return Some((Some(ZF), Op::TestNarrow(slot(dst), slot(src), Narrow::Byte)));
            }
            Test_AL_imm8 | Test_rm8_imm8 if low_byte(dst) => {
                return Some((
                    Some(ZF),
                    Op::TestNarrowImm(slot(dst), u16::from(ins.immediate8()), Narrow::Byte),
                ));
            }
            Test_rm8_imm8
                if matches!(
                    dst,
                    Register::AH | Register::BH | Register::CH | Register::DH
                ) =>
            {
                return Some((Some(ZF), Op::TestHighByteImm(slot(dst), ins.immediate8())));
            }
            Test_rm16_r16
                if ins.op1_kind() == OpKind::Register && dst.is_gpr16() && src.is_gpr16() =>
            {
                return Some((Some(ZF), Op::TestNarrow(slot(dst), slot(src), Narrow::Half)));
            }
            Test_AX_imm16 | Test_rm16_imm16 if dst.is_gpr16() => {
                return Some((
                    Some(ZF),
                    Op::TestNarrowImm(slot(dst), ins.immediate16(), Narrow::Half),
                ));
            }
            Test_EAX_imm32 | Test_rm32_imm32 if dst.is_gpr32() => {
                return Some((Some(ZF), Op::TestImm32(slot(dst), ins.immediate32())));
            }
            Test_RAX_imm32 | Test_rm64_imm32 if dst.is_gpr64() => {
                return Some((
                    Some(ZF),
                    Op::TestImm64(slot(dst), ins.immediate32to64() as u64),
                ));
            }
            // Group 4: `BT` bit test (CF defined to tested bit, ZF undefined).
            Bt_rm32_imm8 if dst.is_gpr32() && dst != Register::ESP => {
                return Some((Some(ZF), Op::BitTestImm32(slot(dst), ins.immediate8() & 31)));
            }
            Bt_rm64_imm8 if dst.is_gpr64() && dst != Register::RSP => {
                return Some((Some(ZF), Op::BitTestImm64(slot(dst), ins.immediate8() & 63)));
            }
            Bt_rm32_r32
                if ins.op1_kind() == OpKind::Register
                    && dst.is_gpr32()
                    && src.is_gpr32()
                    && dst != Register::ESP
                    && src != Register::ESP =>
            {
                return Some((Some(ZF), Op::BitTestReg32(slot(dst), slot(src))));
            }
            Bt_rm64_r64
                if ins.op1_kind() == OpKind::Register
                    && dst.is_gpr64()
                    && src.is_gpr64()
                    && dst != Register::RSP
                    && src != Register::RSP =>
            {
                return Some((Some(ZF), Op::BitTestReg64(slot(dst), slot(src))));
            }
            _ => {}
        }
    }

    if ins.op0_kind() != OpKind::Register || dst.full_register() == Register::RSP {
        return None;
    }

    // Group 2: 64-bit register `MOVZX`/`MOVSX` extensions.
    if ins.op1_kind() == OpKind::Register && dst.is_gpr64() {
        match ins.code() {
            Movzx_r64_rm8 if low_byte(src) => {
                return Some((Some(slot(dst)), Op::ZeroExtend64(slot(src), Narrow::Byte)));
            }
            Movzx_r64_rm16 if src.is_gpr16() => {
                return Some((Some(slot(dst)), Op::ZeroExtend64(slot(src), Narrow::Half)));
            }
            Movsx_r64_rm8 if low_byte(src) => {
                return Some((Some(slot(dst)), Op::SignExtend64(slot(src), Narrow::Byte)));
            }
            Movsx_r64_rm16 if src.is_gpr16() => {
                return Some((Some(slot(dst)), Op::SignExtend64(slot(src), Narrow::Half)));
            }
            _ => {}
        }
    }

    // Group 3: Variable shifts and rotates by `cl` (32-bit and 64-bit; `flags_unknown` enforced by IR).
    match ins.code() {
        Shl_rm32_CL if dst.is_gpr32() => {
            Some((Some(slot(dst)), Op::ShiftLeftVar32(slot(dst), Slot(1))))
        }
        Shr_rm32_CL if dst.is_gpr32() => {
            Some((Some(slot(dst)), Op::ShiftRightVar32(slot(dst), Slot(1))))
        }
        Sar_rm32_CL if dst.is_gpr32() => {
            Some((Some(slot(dst)), Op::ShiftArithVar32(slot(dst), Slot(1))))
        }
        Sar_rm64_CL if dst.is_gpr64() => {
            Some((Some(slot(dst)), Op::ShiftArithVar64(slot(dst), Slot(1))))
        }
        Rol_rm64_CL if dst.is_gpr64() => {
            Some((Some(slot(dst)), Op::RotateLeftVar64(slot(dst), Slot(1))))
        }
        Ror_rm64_CL if dst.is_gpr64() => {
            Some((Some(slot(dst)), Op::RotateRightVar64(slot(dst), Slot(1))))
        }
        Rol_rm64_1 if dst.is_gpr64() => Some((Some(slot(dst)), Op::RotateLeftImm64(slot(dst), 1))),
        Ror_rm64_1 if dst.is_gpr64() => Some((Some(slot(dst)), Op::RotateRightImm64(slot(dst), 1))),
        Rol_rm64_imm8 if dst.is_gpr64() => Some((
            Some(slot(dst)),
            Op::RotateLeftImm64(slot(dst), ins.immediate8() & 63),
        )),
        Ror_rm64_imm8 if dst.is_gpr64() => Some((
            Some(slot(dst)),
            Op::RotateRightImm64(slot(dst), ins.immediate8() & 63),
        )),
        _ => None,
    }
}
