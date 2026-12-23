//! Layered pure-Rust low-level IR (LLIL) fed by `iced-x86` with non-fatal
//! `OpaqueEffect` barriers and exact byte `Span` attribution.
//!
//! Unlike the 1-to-1 `Trace`/`Step` layer that stops at the first opaque
//! instruction in a block, LLIL records conservative register, flag, and
//! memory barrier metadata for non-fatal opaque instructions and continues
//! lifting downstream instructions in the same basic block.
use super::{Span, Stop, display, frames};
use crate::structure::Structure;
use anyhow::{Result, ensure};
use iced_x86::{
    Code, ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory,
    Mnemonic, OpKind, Register,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// A specific register lane (full 64-bit, 32-bit, 16-bit, low 8-bit, or high 8-bit).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegLane {
    pub slot: u8,
    pub width_bits: u8,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub high_byte: bool,
}

impl RegLane {
    pub fn from_register(reg: Register) -> Option<Self> {
        if !reg.is_gpr() {
            return None;
        }
        let slot = reg.full_register().number() as u8;
        let high_byte = matches!(
            reg,
            Register::AH | Register::BH | Register::CH | Register::DH
        );
        let width_bits = if reg.is_gpr64() {
            64
        } else if reg.is_gpr32() {
            32
        } else if reg.is_gpr16() {
            16
        } else {
            8
        };
        Some(Self {
            slot,
            width_bits,
            high_byte,
        })
    }

    pub fn gpr64(slot: u8) -> Self {
        Self {
            slot,
            width_bits: 64,
            high_byte: false,
        }
    }

    pub fn gpr32(slot: u8) -> Self {
        Self {
            slot,
            width_bits: 32,
            high_byte: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SegReg {
    Fs,
    Gs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemExpr {
    pub base: Option<u8>,
    pub index: Option<(u8, u8)>,
    pub disp: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rip_target: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment: Option<SegReg>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LlilOperand {
    Reg(RegLane),
    Imm(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LlilBinOp {
    Add,
    Sub,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
    Imul,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LlilUnaryOp {
    Neg,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CondCode {
    E,
    Ne,
    B,
    Be,
    A,
    Ae,
    L,
    Le,
    G,
    Ge,
    S,
    Ns,
    O,
    No,
    P,
    Np,
}

impl CondCode {
    fn from_iced(cc: ConditionCode) -> Option<Self> {
        Some(match cc {
            ConditionCode::e => Self::E,
            ConditionCode::ne => Self::Ne,
            ConditionCode::b => Self::B,
            ConditionCode::be => Self::Be,
            ConditionCode::a => Self::A,
            ConditionCode::ae => Self::Ae,
            ConditionCode::l => Self::L,
            ConditionCode::le => Self::Le,
            ConditionCode::g => Self::G,
            ConditionCode::ge => Self::Ge,
            ConditionCode::s => Self::S,
            ConditionCode::ns => Self::Ns,
            ConditionCode::o => Self::O,
            ConditionCode::no => Self::No,
            ConditionCode::p => Self::P,
            ConditionCode::np => Self::Np,
            _ => return None,
        })
    }
}

/// Non-fatal (or fatal control) barrier emitted for an unmodeled instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueBarrier {
    pub va: u64,
    pub source: Span,
    pub mnemonic: String,
    pub stop: Stop,
    pub clobbered_regs: Vec<String>,
    pub clobbered_mask: u16,
    pub clobbers_flags: bool,
    pub memory_barrier: bool,
    pub writes_rsp: bool,
    pub fatal_control: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LlilKind {
    Nop,
    EntryMarker,
    Const {
        dst: RegLane,
        value: u64,
    },
    Move {
        dst: RegLane,
        src: RegLane,
    },
    ZeroExt {
        dst: RegLane,
        src: RegLane,
    },
    SignExt {
        dst: RegLane,
        src: RegLane,
    },
    BinOp {
        op: LlilBinOp,
        dst: RegLane,
        lhs: LlilOperand,
        rhs: LlilOperand,
        sets_flags: bool,
    },
    UnaryOp {
        op: LlilUnaryOp,
        dst: RegLane,
        src: RegLane,
        sets_flags: bool,
    },
    Compare {
        is_test: bool,
        lhs: LlilOperand,
        rhs: LlilOperand,
        width_bits: u8,
    },
    CondMove {
        cond: CondCode,
        dst: RegLane,
        src: RegLane,
    },
    EffectiveAddr {
        dst: RegLane,
        addr: MemExpr,
    },
    Load {
        dst: RegLane,
        addr: MemExpr,
        width_bits: u8,
        sign_extend: bool,
    },
    Store {
        addr: MemExpr,
        src: LlilOperand,
        width_bits: u8,
    },
    MemBinOp {
        op: LlilBinOp,
        addr: MemExpr,
        rhs: LlilOperand,
        width_bits: u8,
        sets_flags: bool,
    },
    MemCompare {
        addr: MemExpr,
        rhs: LlilOperand,
        width_bits: u8,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        reg_lhs: bool,
    },
    SetCond {
        cond: CondCode,
        dst: RegLane,
    },
    BitTest {
        base: LlilOperand,
        bit: LlilOperand,
        width_bits: u8,
    },
    Push {
        src: LlilOperand,
        width_bits: u8,
    },
    Pop {
        dst: RegLane,
        width_bits: u8,
    },
    CondBranch {
        cond: CondCode,
        taken: u64,
        fallthrough: u64,
    },
    Jump {
        target: u64,
    },
    IndirectJump,
    Call {
        target: Option<u64>,
        resume: u64,
    },
    Return,
    OpaqueEffect(OpaqueBarrier),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlilOp {
    pub source: Span,
    pub kind: LlilKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlilBlock {
    pub start: u64,
    pub ops: Vec<LlilOp>,
    pub total_instructions: usize,
    pub lifted_instructions: usize,
    pub opaque_instructions: usize,
    pub continued_after_opaque: usize,
    pub barriers: Vec<OpaqueBarrier>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LlilReport {
    pub blocks: Vec<LlilBlock>,
    pub total_instructions: usize,
    pub lifted_instructions: usize,
    pub opaque_instructions: usize,
    pub continued_after_opaque: usize,
    pub barriers: Vec<OpaqueBarrier>,
}

pub fn mask_to_reg_names(mask: u16) -> Vec<String> {
    (0..16u8)
        .filter(|&slot| (mask & (1u16 << slot)) != 0)
        .map(|slot| display::slot(super::Slot(slot)).to_owned())
        .collect()
}

fn mem_expr(ins: &Instruction) -> Option<MemExpr> {
    let segment = match ins.segment_prefix() {
        Register::None => None,
        Register::FS => Some(SegReg::Fs),
        Register::GS => Some(SegReg::Gs),
        _ => return None,
    };
    if ins.memory_base() == Register::RIP {
        return Some(MemExpr {
            base: None,
            index: None,
            disp: 0,
            rip_target: Some(ins.ip_rel_memory_address()),
            segment,
        });
    }
    let base = match ins.memory_base() {
        Register::None => None,
        r if r.is_gpr64() => Some(r.number() as u8),
        _ => return None,
    };
    let index = match ins.memory_index() {
        Register::None => None,
        r if r.is_gpr64() => Some((r.number() as u8, ins.memory_index_scale() as u8)),
        _ => return None,
    };
    let disp = ins.memory_displacement64() as i64;
    Some(MemExpr {
        base,
        index,
        disp,
        rip_target: None,
        segment,
    })
}

fn imm_operand(ins: &Instruction, op_index: u32) -> Option<u64> {
    Some(match ins.op_kind(op_index) {
        OpKind::Immediate8 => ins.immediate8() as u64,
        OpKind::Immediate16 => ins.immediate16() as u64,
        OpKind::Immediate32 => ins.immediate32() as u64,
        OpKind::Immediate64 => ins.immediate64(),
        OpKind::Immediate8to16 => ins.immediate8to16() as i64 as u64,
        OpKind::Immediate8to32 => ins.immediate8to32() as i64 as u64,
        OpKind::Immediate8to64 => ins.immediate8to64() as u64,
        OpKind::Immediate32to64 => ins.immediate32to64() as u64,
        _ => return None,
    })
}

fn read_operand(ins: &Instruction, op_index: u32) -> Option<LlilOperand> {
    match ins.op_kind(op_index) {
        OpKind::Register => RegLane::from_register(ins.op_register(op_index)).map(LlilOperand::Reg),
        _ => imm_operand(ins, op_index).map(LlilOperand::Imm),
    }
}

fn mem_width_bits(ins: &Instruction) -> Option<u8> {
    match ins.memory_size().size() {
        1 => Some(8),
        2 => Some(16),
        4 => Some(32),
        8 => Some(64),
        _ => None,
    }
}

fn opaque_barrier(
    ins: &Instruction,
    source: Span,
    stop: Stop,
    factory: &mut InstructionInfoFactory,
) -> OpaqueBarrier {
    let mnemonic = format!("{:?}", ins.mnemonic()).to_ascii_lowercase();
    let fatal_control = stop == Stop::AmbiguousCode
        || stop == Stop::MissingBytes
        || ins.is_invalid()
        || matches!(
            ins.mnemonic(),
            Mnemonic::Ud0
                | Mnemonic::Ud1
                | Mnemonic::Ud2
                | Mnemonic::Hlt
                | Mnemonic::Ret
                | Mnemonic::Retf
                | Mnemonic::Iret
                | Mnemonic::Iretd
                | Mnemonic::Iretq
                | Mnemonic::Sysret
                | Mnemonic::Sysexit
                | Mnemonic::Loop
                | Mnemonic::Loope
                | Mnemonic::Loopne
                | Mnemonic::Jrcxz
                | Mnemonic::Jecxz
                | Mnemonic::Jcxz
                | Mnemonic::Xbegin
        );
    let mut mask: u16 = 0;
    let mut memory_barrier =
        fatal_control || ins.has_lock_prefix() || ins.has_rep_prefix() || ins.has_repne_prefix();

    if fatal_control
        || matches!(
            ins.mnemonic(),
            Mnemonic::Syscall | Mnemonic::Sysenter | Mnemonic::Int | Mnemonic::Int3
        )
    {
        mask = 0xffff;
        memory_barrier = true;
    } else {
        let info = factory.info(ins);
        for used in info.used_registers() {
            let reg = used.register();
            if reg.is_gpr() && frames::writes(used.access()) {
                mask |= 1u16 << (reg.full_register().number() as u8);
            }
        }
        if info
            .used_memory()
            .iter()
            .any(|m| frames::writes(m.access()))
        {
            memory_barrier = true;
        }
        if matches!(
            ins.mnemonic(),
            Mnemonic::Cpuid
                | Mnemonic::Rdtsc
                | Mnemonic::Rdtscp
                | Mnemonic::Mfence
                | Mnemonic::Sfence
                | Mnemonic::Lfence
                | Mnemonic::Wrmsr
                | Mnemonic::Out
                | Mnemonic::Outsb
                | Mnemonic::Outsw
                | Mnemonic::Outsd
                | Mnemonic::Invlpg
                | Mnemonic::Clflush
                | Mnemonic::Clflushopt
                | Mnemonic::Swapgs
                | Mnemonic::Xrstor
                | Mnemonic::Fxrstor
                | Mnemonic::Xend
                | Mnemonic::Xabort
                | Mnemonic::Iret
                | Mnemonic::Iretd
                | Mnemonic::Iretq
                | Mnemonic::Sysret
                | Mnemonic::Vmcall
                | Mnemonic::Vmmcall
        ) {
            memory_barrier = true;
        }
    }

    // Conservatively invalidate flags across every opaque barrier so stale
    // pre-barrier predicates can never cross into downstream branches or cmovs.
    let clobbers_flags = true;
    let writes_rsp = (mask & (1u16 << 4)) != 0;
    OpaqueBarrier {
        va: source.va,
        source,
        mnemonic,
        stop,
        clobbered_regs: mask_to_reg_names(mask),
        clobbered_mask: mask,
        clobbers_flags,
        memory_barrier,
        writes_rsp,
        fatal_control,
    }
}

/// Lift one decoded x86-64 instruction into an LLIL operation with exact byte
/// `Span` attribution. Unmodeled or restricted encodings become an explicit
/// `OpaqueEffect` barrier instead of failing or dropping metadata.
pub fn lift_decoded(
    ins: &Instruction,
    source: Span,
    ambiguous: bool,
    factory: &mut InstructionInfoFactory,
) -> LlilOp {
    if ambiguous {
        return LlilOp {
            source,
            kind: LlilKind::OpaqueEffect(opaque_barrier(ins, source, Stop::AmbiguousCode, factory)),
        };
    }
    if ins.is_invalid() {
        return LlilOp {
            source,
            kind: LlilKind::OpaqueEffect(opaque_barrier(ins, source, Stop::MissingBytes, factory)),
        };
    }
    if ins.has_lock_prefix()
        || ins.has_rep_prefix()
        || ins.has_repne_prefix()
        || (ins.has_segment_prefix()
            && !matches!(ins.segment_prefix(), Register::FS | Register::GS)
            && !(ins.segment_prefix() == Register::CS
                && matches!(ins.code(), Code::Nop_rm16 | Code::Nop_rm32 | Code::Nop_rm64)))
    {
        return LlilOp {
            source,
            kind: LlilKind::OpaqueEffect(opaque_barrier(ins, source, Stop::Prefix, factory)),
        };
    }

    let kind = try_lift_kind(ins).unwrap_or_else(|| {
        LlilKind::OpaqueEffect(opaque_barrier(ins, source, Stop::Unsupported, factory))
    });
    LlilOp { source, kind }
}

/// Decode and lift a single instruction from raw bytes (used by tests and the
/// offline Wazabin/SLEIGH differential oracle). Rejects truncated or invalid
/// encodings explicitly.
pub fn lift_instruction(va: u64, file: u64, bytes: &[u8]) -> Result<LlilOp> {
    ensure!(!bytes.is_empty(), "empty instruction bytes");
    let ins = Decoder::with_ip(64, bytes, va, DecoderOptions::NONE).decode();
    ensure!(
        !ins.is_invalid() && ins.len() == bytes.len(),
        "invalid or truncated x86-64 encoding"
    );
    let source = Span {
        va,
        file,
        len: bytes.len() as u8,
    };
    let mut factory = InstructionInfoFactory::new();
    Ok(lift_decoded(&ins, source, false, &mut factory))
}

fn try_lift_kind(ins: &Instruction) -> Option<LlilKind> {
    use Mnemonic::*;

    let mnem = ins.mnemonic();
    if matches!(mnem, Nop) {
        return Some(LlilKind::Nop);
    }
    if ins.code() == Code::Endbr64 {
        return Some(LlilKind::EntryMarker);
    }
    if ins.code() == Code::Retnq {
        return Some(LlilKind::Return);
    }
    if ins.code() == Code::Call_rel32_64 {
        return Some(LlilKind::Call {
            target: Some(ins.near_branch_target()),
            resume: ins.next_ip(),
        });
    }
    if ins.mnemonic() == Mnemonic::Call && ins.flow_control() == FlowControl::IndirectCall {
        return Some(LlilKind::Call {
            target: None,
            resume: ins.next_ip(),
        });
    }
    if ins.flow_control() == FlowControl::UnconditionalBranch {
        return Some(LlilKind::Jump {
            target: ins.near_branch_target(),
        });
    }
    if ins.flow_control() == FlowControl::IndirectBranch {
        return Some(LlilKind::IndirectJump);
    }
    if ins.flow_control() == FlowControl::ConditionalBranch {
        let cond = CondCode::from_iced(ins.condition_code())?;
        return Some(LlilKind::CondBranch {
            cond,
            taken: ins.near_branch_target(),
            fallthrough: ins.next_ip(),
        });
    }

    match mnem {
        Push => {
            let src = read_operand(ins, 0)?;
            let width_bits = match src {
                LlilOperand::Reg(r) => r.width_bits,
                LlilOperand::Imm(_) => 64,
            };
            if width_bits != 64 {
                return None;
            }
            Some(LlilKind::Push { src, width_bits })
        }
        Pop => {
            let dst = RegLane::from_register(ins.op0_register())?;
            if dst.width_bits != 64 {
                return None;
            }
            Some(LlilKind::Pop {
                dst,
                width_bits: 64,
            })
        }
        Lea => {
            if ins.op_kind(1) != OpKind::Memory {
                return None;
            }
            let dst = RegLane::from_register(ins.op0_register())?;
            let addr = mem_expr(ins)?;
            Some(LlilKind::EffectiveAddr { dst, addr })
        }
        Mov => match (ins.op_kind(0), ins.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => Some(LlilKind::Move {
                dst: RegLane::from_register(ins.op0_register())?,
                src: RegLane::from_register(ins.op1_register())?,
            }),
            (OpKind::Register, OpKind::Memory) => Some(LlilKind::Load {
                dst: RegLane::from_register(ins.op0_register())?,
                addr: mem_expr(ins)?,
                width_bits: mem_width_bits(ins)?,
                sign_extend: false,
            }),
            (OpKind::Register, _) => Some(LlilKind::Const {
                dst: RegLane::from_register(ins.op0_register())?,
                value: imm_operand(ins, 1)?,
            }),
            (OpKind::Memory, _) => Some(LlilKind::Store {
                addr: mem_expr(ins)?,
                src: read_operand(ins, 1)?,
                width_bits: mem_width_bits(ins)?,
            }),
            _ => None,
        },
        Movzx => match (ins.op_kind(0), ins.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => Some(LlilKind::ZeroExt {
                dst: RegLane::from_register(ins.op0_register())?,
                src: RegLane::from_register(ins.op1_register())?,
            }),
            (OpKind::Register, OpKind::Memory) => Some(LlilKind::Load {
                dst: RegLane::from_register(ins.op0_register())?,
                addr: mem_expr(ins)?,
                width_bits: mem_width_bits(ins)?,
                sign_extend: false,
            }),
            _ => None,
        },
        Movsx | Movsxd => match (ins.op_kind(0), ins.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => Some(LlilKind::SignExt {
                dst: RegLane::from_register(ins.op0_register())?,
                src: RegLane::from_register(ins.op1_register())?,
            }),
            (OpKind::Register, OpKind::Memory) => Some(LlilKind::Load {
                dst: RegLane::from_register(ins.op0_register())?,
                addr: mem_expr(ins)?,
                width_bits: mem_width_bits(ins)?,
                sign_extend: true,
            }),
            _ => None,
        },
        Cmove | Cmovne | Cmovb | Cmovbe | Cmova | Cmovae | Cmovl | Cmovle | Cmovg | Cmovge
        | Cmovs | Cmovns | Cmovo | Cmovno | Cmovp | Cmovnp => {
            if ins.op_kind(0) != OpKind::Register || ins.op_kind(1) != OpKind::Register {
                return None;
            }
            let cond = CondCode::from_iced(ins.condition_code())?;
            Some(LlilKind::CondMove {
                cond,
                dst: RegLane::from_register(ins.op0_register())?,
                src: RegLane::from_register(ins.op1_register())?,
            })
        }
        Cmp | Test => {
            let is_test = mnem == Test;
            if ins.op_kind(0) == OpKind::Memory && !is_test {
                return Some(LlilKind::MemCompare {
                    addr: mem_expr(ins)?,
                    rhs: read_operand(ins, 1)?,
                    width_bits: mem_width_bits(ins)?,
                    reg_lhs: false,
                });
            }
            if ins.op_kind(0) == OpKind::Register && ins.op_kind(1) == OpKind::Memory && !is_test {
                let lhs_reg = RegLane::from_register(ins.op0_register())?;
                return Some(LlilKind::MemCompare {
                    addr: mem_expr(ins)?,
                    rhs: LlilOperand::Reg(lhs_reg),
                    width_bits: lhs_reg.width_bits,
                    reg_lhs: true,
                });
            }
            if ins.op_kind(0) == OpKind::Register && ins.op_kind(1) != OpKind::Memory {
                let lhs_reg = RegLane::from_register(ins.op0_register())?;
                let rhs = read_operand(ins, 1)?;
                return Some(LlilKind::Compare {
                    is_test,
                    lhs: LlilOperand::Reg(lhs_reg),
                    rhs,
                    width_bits: lhs_reg.width_bits,
                });
            }
            None
        }
        Sete | Setne | Setb | Setbe | Seta | Setae | Setl | Setle | Setg | Setge | Sets | Setns
        | Seto | Setno | Setp | Setnp => {
            if ins.op_kind(0) != OpKind::Register {
                return None;
            }
            let cond = CondCode::from_iced(ins.condition_code())?;
            let dst = RegLane::from_register(ins.op0_register())?;
            Some(LlilKind::SetCond { cond, dst })
        }
        Bt => {
            if ins.op_kind(0) != OpKind::Register || ins.op_kind(1) == OpKind::Memory {
                return None;
            }
            let base = RegLane::from_register(ins.op0_register())?;
            let bit = read_operand(ins, 1)?;
            Some(LlilKind::BitTest {
                base: LlilOperand::Reg(base),
                bit,
                width_bits: base.width_bits,
            })
        }
        Add | Sub | And | Or | Xor | Shl | Shr | Sar | Rol | Ror => {
            let op = match mnem {
                Add => LlilBinOp::Add,
                Sub => LlilBinOp::Sub,
                And => LlilBinOp::And,
                Or => LlilBinOp::Or,
                Xor => LlilBinOp::Xor,
                Shl => LlilBinOp::Shl,
                Shr => LlilBinOp::Shr,
                Sar => LlilBinOp::Sar,
                Rol => LlilBinOp::Rol,
                Ror => LlilBinOp::Ror,
                _ => return None,
            };
            match (ins.op_kind(0), ins.op_kind(1)) {
                (OpKind::Register, OpKind::Memory) => None,
                (OpKind::Register, _) => {
                    let dst = RegLane::from_register(ins.op0_register())?;
                    let rhs = read_operand(ins, 1)?;
                    Some(LlilKind::BinOp {
                        op,
                        dst,
                        lhs: LlilOperand::Reg(dst),
                        rhs,
                        sets_flags: true,
                    })
                }
                (OpKind::Memory, _) if matches!(mnem, Add | Sub | And | Or | Xor) => {
                    Some(LlilKind::MemBinOp {
                        op,
                        addr: mem_expr(ins)?,
                        rhs: read_operand(ins, 1)?,
                        width_bits: mem_width_bits(ins)?,
                        sets_flags: true,
                    })
                }
                _ => None,
            }
        }
        Imul => {
            if ins.op_count() == 2
                && ins.op_kind(0) == OpKind::Register
                && ins.op_kind(1) == OpKind::Register
            {
                let dst = RegLane::from_register(ins.op0_register())?;
                let rhs = LlilOperand::Reg(RegLane::from_register(ins.op1_register())?);
                return Some(LlilKind::BinOp {
                    op: LlilBinOp::Imul,
                    dst,
                    lhs: LlilOperand::Reg(dst),
                    rhs,
                    sets_flags: true,
                });
            }
            if ins.op_count() == 3
                && ins.op_kind(0) == OpKind::Register
                && ins.op_kind(1) == OpKind::Register
            {
                let dst = RegLane::from_register(ins.op0_register())?;
                let lhs = LlilOperand::Reg(RegLane::from_register(ins.op1_register())?);
                let rhs = read_operand(ins, 2)?;
                return Some(LlilKind::BinOp {
                    op: LlilBinOp::Imul,
                    dst,
                    lhs,
                    rhs,
                    sets_flags: true,
                });
            }
            None
        }
        Neg | Not => {
            if ins.op_kind(0) != OpKind::Register {
                return None;
            }
            let dst = RegLane::from_register(ins.op0_register())?;
            Some(LlilKind::UnaryOp {
                op: if mnem == Neg {
                    LlilUnaryOp::Neg
                } else {
                    LlilUnaryOp::Not
                },
                dst,
                src: dst,
                sets_flags: mnem == Neg,
            })
        }
        _ => None,
    }
}

/// Lift every basic block of `graph` into layered LLIL with exact byte `Span`s
/// and non-fatal `OpaqueEffect` continuation.
pub fn lift_graph(graph: &Structure) -> Result<LlilReport> {
    let ambiguous = frames::ambiguous_sites(graph);
    let mut factory = InstructionInfoFactory::new();
    let mut report = LlilReport::default();

    for block in &graph.blocks {
        let mut lb = LlilBlock {
            start: block.start,
            ops: Vec::new(),
            total_instructions: 0,
            lifted_instructions: 0,
            opaque_instructions: 0,
            continued_after_opaque: 0,
            barriers: Vec::new(),
        };
        let mut saw_opaque = false;
        let mut seen_vas = BTreeSet::new();
        for (&va, line) in graph.lines.range(block.start..=block.last) {
            if !seen_vas.insert(va) {
                continue;
            }
            lb.total_instructions += 1;
            let source = Span {
                va: line.va,
                file: line.file,
                len: line.bytes.len() as u8,
            };
            let ins = Decoder::with_ip(64, &line.bytes, line.va, DecoderOptions::NONE).decode();
            ensure!(
                !ins.is_invalid() && ins.len() == line.bytes.len(),
                "llil source width mismatch at {va:#x}"
            );
            let op = lift_decoded(&ins, source, ambiguous.contains(&va), &mut factory);
            match &op.kind {
                LlilKind::OpaqueEffect(barrier) => {
                    lb.opaque_instructions += 1;
                    lb.barriers.push(barrier.clone());
                    let fatal = barrier.fatal_control;
                    lb.ops.push(op);
                    saw_opaque = true;
                    if fatal {
                        break;
                    }
                }
                _ => {
                    lb.lifted_instructions += 1;
                    if saw_opaque {
                        lb.continued_after_opaque += 1;
                    }
                    lb.ops.push(op);
                }
            }
        }
        report.total_instructions += lb.total_instructions;
        report.lifted_instructions += lb.lifted_instructions;
        report.opaque_instructions += lb.opaque_instructions;
        report.continued_after_opaque += lb.continued_after_opaque;
        report.barriers.extend(lb.barriers.iter().cloned());
        report.blocks.push(lb);
    }

    Ok(report)
}

/// Offline concrete evaluator for verifying LLIL micro-ops against test
/// vectors and the out-of-tree Wazabin/SLEIGH differential oracle.
/// Never executes analyzed binaries.
pub mod eval {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Flags {
        pub cf: Option<bool>,
        pub pf: Option<bool>,
        pub zf: Option<bool>,
        pub sf: Option<bool>,
        pub of: Option<bool>,
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct EvalState {
        pub regs: [u64; 16],
        pub flags: Flags,
        pub fs_base: u64,
        pub gs_base: u64,
        pub mem: BTreeMap<u64, u8>,
        pub mem_reads: Vec<(u64, u8, u64)>,
        pub mem_writes: Vec<(u64, u8, u64)>,
        pub next_ip: Option<u64>,
    }

    impl EvalState {
        pub fn read_lane(&self, lane: RegLane) -> u64 {
            let v = self.regs[lane.slot as usize];
            if lane.high_byte {
                (v >> 8) & 0xff
            } else {
                match lane.width_bits {
                    8 => v & 0xff,
                    16 => v & 0xffff,
                    32 => v & 0xffff_ffff,
                    _ => v,
                }
            }
        }

        pub fn write_lane(&mut self, lane: RegLane, val: u64) {
            let slot = &mut self.regs[lane.slot as usize];
            if lane.high_byte {
                *slot = (*slot & !0xff00) | ((val & 0xff) << 8);
            } else {
                match lane.width_bits {
                    8 => *slot = (*slot & !0xff) | (val & 0xff),
                    16 => *slot = (*slot & !0xffff) | (val & 0xffff),
                    32 => *slot = val & 0xffff_ffff, // x86-64 zero-extends 32-bit writes
                    _ => *slot = val,
                }
            }
        }

        pub fn eval_operand(&self, op: LlilOperand) -> u64 {
            match op {
                LlilOperand::Reg(lane) => self.read_lane(lane),
                LlilOperand::Imm(v) => v,
            }
        }

        pub fn eval_addr(&self, addr: &MemExpr) -> u64 {
            self.eval_addr_with_segment(addr, true)
        }

        pub fn eval_addr_with_segment(&self, addr: &MemExpr, apply_segment: bool) -> u64 {
            let seg = if apply_segment {
                match addr.segment {
                    Some(SegReg::Fs) => self.fs_base,
                    Some(SegReg::Gs) => self.gs_base,
                    None => 0,
                }
            } else {
                0
            };
            if let Some(rip) = addr.rip_target {
                return seg.wrapping_add(rip);
            }
            let base = addr.base.map_or(0, |b| self.regs[b as usize]);
            let idx = addr
                .index
                .map_or(0, |(r, s)| self.regs[r as usize].wrapping_mul(s as u64));
            seg.wrapping_add(base)
                .wrapping_add(idx)
                .wrapping_add(addr.disp as u64)
        }

        pub fn read_mem(&mut self, addr: u64, width_bits: u8) -> u64 {
            let bytes = (width_bits / 8) as usize;
            let mut val = 0u64;
            for i in 0..bytes {
                let b = *self.mem.get(&addr.wrapping_add(i as u64)).unwrap_or(&0);
                val |= (b as u64) << (8 * i);
            }
            self.mem_reads.push((addr, width_bits, val));
            val
        }

        pub fn write_mem(&mut self, addr: u64, width_bits: u8, val: u64) {
            let bytes = (width_bits / 8) as usize;
            for i in 0..bytes {
                self.mem
                    .insert(addr.wrapping_add(i as u64), ((val >> (8 * i)) & 0xff) as u8);
            }
            self.mem_writes.push((addr, width_bits, val));
        }

        fn mask(width_bits: u8) -> u64 {
            if width_bits >= 64 {
                u64::MAX
            } else {
                (1u64 << width_bits) - 1
            }
        }

        fn sign_bit(width_bits: u8) -> u64 {
            1u64 << (width_bits - 1)
        }

        fn sign_extend(val: u64, from_bits: u8) -> u64 {
            match from_bits {
                8 => val as u8 as i8 as i64 as u64,
                16 => val as u16 as i16 as i64 as u64,
                32 => val as u32 as i32 as i64 as u64,
                _ => val,
            }
        }

        fn parity(val: u64) -> bool {
            ((val as u8).count_ones() & 1) == 0
        }

        fn eval_cond(&self, cond: CondCode) -> Option<bool> {
            let zf = self.flags.zf;
            let cf = self.flags.cf;
            let sf = self.flags.sf;
            let of = self.flags.of;
            let pf = self.flags.pf;
            match cond {
                CondCode::E => zf,
                CondCode::Ne => zf.map(|v| !v),
                CondCode::B => cf,
                CondCode::Ae => cf.map(|v| !v),
                CondCode::Be => Some(cf? || zf?),
                CondCode::A => Some(!cf? && !zf?),
                CondCode::L => Some(sf? != of?),
                CondCode::Ge => Some(sf? == of?),
                CondCode::Le => Some(zf? || (sf? != of?)),
                CondCode::G => Some(!zf? && (sf? == of?)),
                CondCode::S => sf,
                CondCode::Ns => sf.map(|v| !v),
                CondCode::O => of,
                CondCode::No => of.map(|v| !v),
                CondCode::P => pf,
                CondCode::Np => pf.map(|v| !v),
            }
        }

        fn set_szp(&mut self, res: u64, width_bits: u8) {
            let m = Self::mask(width_bits);
            let r = res & m;
            self.flags.zf = Some(r == 0);
            self.flags.sf = Some((r & Self::sign_bit(width_bits)) != 0);
            self.flags.pf = Some(Self::parity(r));
        }

        fn apply_binop(
            &mut self,
            op: LlilBinOp,
            lhs: u64,
            rhs: u64,
            width_bits: u8,
            sets_flags: bool,
        ) -> u64 {
            let m = Self::mask(width_bits);
            let a = lhs & m;
            let b = rhs & m;
            let sbit = Self::sign_bit(width_bits);
            match op {
                LlilBinOp::Add => {
                    let wide = (a as u128) + (b as u128);
                    let res = (wide as u64) & m;
                    if sets_flags {
                        self.set_szp(res, width_bits);
                        self.flags.cf = Some((wide >> width_bits) != 0);
                        self.flags.of = Some((((a ^ res) & (b ^ res)) & sbit) != 0);
                    }
                    res
                }
                LlilBinOp::Sub => {
                    let res = a.wrapping_sub(b) & m;
                    if sets_flags {
                        self.set_szp(res, width_bits);
                        self.flags.cf = Some(a < b);
                        self.flags.of = Some((((a ^ b) & (a ^ res)) & sbit) != 0);
                    }
                    res
                }
                LlilBinOp::And => {
                    let res = (a & b) & m;
                    if sets_flags {
                        self.set_szp(res, width_bits);
                        self.flags.cf = Some(false);
                        self.flags.of = Some(false);
                    }
                    res
                }
                LlilBinOp::Or => {
                    let res = (a | b) & m;
                    if sets_flags {
                        self.set_szp(res, width_bits);
                        self.flags.cf = Some(false);
                        self.flags.of = Some(false);
                    }
                    res
                }
                LlilBinOp::Xor => {
                    let res = (a ^ b) & m;
                    if sets_flags {
                        self.set_szp(res, width_bits);
                        self.flags.cf = Some(false);
                        self.flags.of = Some(false);
                    }
                    res
                }
                LlilBinOp::Shl => {
                    let count_mask = if width_bits == 64 { 63 } else { 31 };
                    let count = (rhs as u32) & count_mask;
                    if count == 0 {
                        return a;
                    }
                    let res = if count >= width_bits as u32 {
                        0
                    } else {
                        a.wrapping_shl(count) & m
                    };
                    if sets_flags {
                        self.set_szp(res, width_bits);
                        if count <= width_bits as u32 {
                            let cf = ((a >> (width_bits as u32 - count)) & 1) != 0;
                            self.flags.cf = Some(cf);
                            self.flags.of = if count == 1 {
                                Some(((res & sbit) != 0) ^ cf)
                            } else {
                                None
                            };
                        } else {
                            self.flags.cf = None;
                            self.flags.of = None;
                        }
                    }
                    res
                }
                LlilBinOp::Shr => {
                    let count_mask = if width_bits == 64 { 63 } else { 31 };
                    let count = (rhs as u32) & count_mask;
                    if count == 0 {
                        return a;
                    }
                    let res = if count >= width_bits as u32 {
                        0
                    } else {
                        (a >> count) & m
                    };
                    if sets_flags {
                        self.set_szp(res, width_bits);
                        if count <= width_bits as u32 {
                            self.flags.cf = Some(((a >> (count - 1)) & 1) != 0);
                            self.flags.of = if count == 1 {
                                Some((a & sbit) != 0)
                            } else {
                                None
                            };
                        } else {
                            self.flags.cf = None;
                            self.flags.of = None;
                        }
                    }
                    res
                }
                LlilBinOp::Sar => {
                    let count_mask = if width_bits == 64 { 63 } else { 31 };
                    let count = (rhs as u32) & count_mask;
                    if count == 0 {
                        return a;
                    }
                    let sa = Self::sign_extend(a, width_bits) as i64;
                    let shift = count.min(63);
                    let res = (sa >> shift) as u64 & m;
                    if sets_flags {
                        self.set_szp(res, width_bits);
                        if count <= width_bits as u32 {
                            self.flags.cf = Some(((sa >> (count - 1)) & 1) != 0);
                            self.flags.of = if count == 1 { Some(false) } else { None };
                        } else {
                            self.flags.cf = Some(sa < 0);
                            self.flags.of = None;
                        }
                    }
                    res
                }
                LlilBinOp::Rol => {
                    let count_mask = if width_bits == 64 { 63 } else { 31 };
                    let count = ((rhs as u32) & count_mask) % (width_bits as u32);
                    let res = if count == 0 {
                        a
                    } else {
                        ((a << count) | (a >> (width_bits as u32 - count))) & m
                    };
                    if sets_flags && ((rhs as u32) & count_mask) != 0 {
                        let cf = (res & 1) != 0;
                        self.flags.cf = Some(cf);
                        self.flags.of = if ((rhs as u32) & count_mask) == 1 {
                            Some(((res & sbit) != 0) ^ cf)
                        } else {
                            None
                        };
                    }
                    res
                }
                LlilBinOp::Ror => {
                    let count_mask = if width_bits == 64 { 63 } else { 31 };
                    let count = ((rhs as u32) & count_mask) % (width_bits as u32);
                    let res = if count == 0 {
                        a
                    } else {
                        ((a >> count) | (a << (width_bits as u32 - count))) & m
                    };
                    if sets_flags && ((rhs as u32) & count_mask) != 0 {
                        let cf = (res & sbit) != 0;
                        self.flags.cf = Some(cf);
                        self.flags.of = if ((rhs as u32) & count_mask) == 1 {
                            Some(cf ^ (((res >> (width_bits - 2)) & 1) != 0))
                        } else {
                            None
                        };
                    }
                    res
                }
                LlilBinOp::Imul => {
                    let sa = Self::sign_extend(a, width_bits) as i64 as i128;
                    let sb = Self::sign_extend(b, width_bits) as i64 as i128;
                    let prod = sa * sb;
                    let res = (prod as u64) & m;
                    if sets_flags {
                        let truncated = Self::sign_extend(res, width_bits) as i64 as i128;
                        let ov = prod != truncated;
                        self.flags.cf = Some(ov);
                        self.flags.of = Some(ov);
                        self.flags.sf = None;
                        self.flags.zf = None;
                        self.flags.pf = None;
                    }
                    res
                }
            }
        }

        /// Step one lifted LLIL operation. Returns `Ok(true)` if modeled and
        /// applied, `Ok(false)` if it is an `OpaqueEffect` barrier (which
        /// invalidates flags and leaves concrete opaque outputs undefined).
        pub fn step(&mut self, op: &LlilOp) -> Result<bool> {
            match &op.kind {
                LlilKind::Nop | LlilKind::EntryMarker => Ok(true),
                LlilKind::Const { dst, value } => {
                    self.write_lane(*dst, *value);
                    Ok(true)
                }
                LlilKind::Move { dst, src } => {
                    let v = self.read_lane(*src);
                    self.write_lane(*dst, v);
                    Ok(true)
                }
                LlilKind::ZeroExt { dst, src } => {
                    let v = self.read_lane(*src);
                    self.write_lane(*dst, v);
                    Ok(true)
                }
                LlilKind::SignExt { dst, src } => {
                    let v = Self::sign_extend(self.read_lane(*src), src.width_bits);
                    self.write_lane(*dst, v);
                    Ok(true)
                }
                LlilKind::BinOp {
                    op,
                    dst,
                    lhs,
                    rhs,
                    sets_flags,
                } => {
                    let a = self.eval_operand(*lhs);
                    let b = self.eval_operand(*rhs);
                    let res = self.apply_binop(*op, a, b, dst.width_bits, *sets_flags);
                    self.write_lane(*dst, res);
                    Ok(true)
                }
                LlilKind::UnaryOp {
                    op,
                    dst,
                    src,
                    sets_flags,
                } => {
                    let a = self.read_lane(*src);
                    let res = match op {
                        LlilUnaryOp::Neg => {
                            self.apply_binop(LlilBinOp::Sub, 0, a, dst.width_bits, *sets_flags)
                        }
                        LlilUnaryOp::Not => (!a) & Self::mask(dst.width_bits),
                    };
                    self.write_lane(*dst, res);
                    Ok(true)
                }
                LlilKind::Compare {
                    is_test,
                    lhs,
                    rhs,
                    width_bits,
                } => {
                    let a = self.eval_operand(*lhs);
                    let b = self.eval_operand(*rhs);
                    let bop = if *is_test {
                        LlilBinOp::And
                    } else {
                        LlilBinOp::Sub
                    };
                    let _ = self.apply_binop(bop, a, b, *width_bits, true);
                    Ok(true)
                }
                LlilKind::CondMove { cond, dst, src } => {
                    let taken = self
                        .eval_cond(*cond)
                        .ok_or_else(|| anyhow::anyhow!("undefined flag for cmov"))?;
                    if taken {
                        let v = self.read_lane(*src);
                        self.write_lane(*dst, v);
                    } else if dst.width_bits == 32 {
                        // Intel/AMD x86-64 architectural rule: 32-bit CMOVcc zeroes
                        // the upper 32 bits of the destination even when condition is false!
                        let cur = self.read_lane(*dst);
                        self.write_lane(*dst, cur);
                    }
                    Ok(true)
                }
                LlilKind::EffectiveAddr { dst, addr } => {
                    // x86-64 LEA computes the effective address ignoring segment bases.
                    let ea = self.eval_addr_with_segment(addr, false);
                    self.write_lane(*dst, ea);
                    Ok(true)
                }
                LlilKind::Load {
                    dst,
                    addr,
                    width_bits,
                    sign_extend,
                } => {
                    let ea = self.eval_addr(addr);
                    let raw = self.read_mem(ea, *width_bits);
                    let val = if *sign_extend {
                        Self::sign_extend(raw, *width_bits)
                    } else {
                        raw
                    };
                    self.write_lane(*dst, val);
                    Ok(true)
                }
                LlilKind::Store {
                    addr,
                    src,
                    width_bits,
                } => {
                    let ea = self.eval_addr(addr);
                    let val = self.eval_operand(*src) & Self::mask(*width_bits);
                    self.write_mem(ea, *width_bits, val);
                    Ok(true)
                }
                LlilKind::MemBinOp {
                    op,
                    addr,
                    rhs,
                    width_bits,
                    sets_flags,
                } => {
                    let ea = self.eval_addr(addr);
                    let cur = self.read_mem(ea, *width_bits);
                    let b = self.eval_operand(*rhs);
                    let res = self.apply_binop(*op, cur, b, *width_bits, *sets_flags);
                    self.write_mem(ea, *width_bits, res);
                    Ok(true)
                }
                LlilKind::MemCompare {
                    addr,
                    rhs,
                    width_bits,
                    reg_lhs,
                } => {
                    let ea = self.eval_addr(addr);
                    let cur = self.read_mem(ea, *width_bits);
                    let b = self.eval_operand(*rhs);
                    if *reg_lhs {
                        let _ = self.apply_binop(LlilBinOp::Sub, b, cur, *width_bits, true);
                    } else {
                        let _ = self.apply_binop(LlilBinOp::Sub, cur, b, *width_bits, true);
                    }
                    Ok(true)
                }
                LlilKind::SetCond { cond, dst } => {
                    let taken = self
                        .eval_cond(*cond)
                        .ok_or_else(|| anyhow::anyhow!("undefined flag for setcc"))?;
                    self.write_lane(*dst, u64::from(taken));
                    Ok(true)
                }
                LlilKind::BitTest {
                    base,
                    bit,
                    width_bits,
                } => {
                    let a = self.eval_operand(*base);
                    let b = self.eval_operand(*bit);
                    let idx = (b & u64::from(width_bits.saturating_sub(1))) as u32;
                    let cf = ((a >> idx) & 1) != 0;
                    self.flags.cf = Some(cf);
                    self.flags.of = None;
                    self.flags.sf = None;
                    self.flags.zf = None;
                    Ok(true)
                }
                LlilKind::Push { src, width_bits } => {
                    let val = self.eval_operand(*src);
                    let new_sp = self.regs[4].wrapping_sub((*width_bits / 8) as u64);
                    self.regs[4] = new_sp;
                    self.write_mem(new_sp, *width_bits, val);
                    Ok(true)
                }
                LlilKind::Pop { dst, width_bits } => {
                    let sp = self.regs[4];
                    let val = self.read_mem(sp, *width_bits);
                    self.regs[4] = sp.wrapping_add((*width_bits / 8) as u64);
                    self.write_lane(*dst, val);
                    Ok(true)
                }
                LlilKind::CondBranch {
                    cond,
                    taken,
                    fallthrough,
                } => {
                    let cond_val = self
                        .eval_cond(*cond)
                        .ok_or_else(|| anyhow::anyhow!("undefined flag for branch"))?;
                    self.next_ip = Some(if cond_val { *taken } else { *fallthrough });
                    Ok(true)
                }
                LlilKind::Jump { target } => {
                    self.next_ip = Some(*target);
                    Ok(true)
                }
                LlilKind::Call { target, .. } => {
                    self.next_ip = *target;
                    Ok(true)
                }
                LlilKind::Return | LlilKind::IndirectJump => Ok(true),
                LlilKind::OpaqueEffect(barrier) => {
                    if barrier.clobbers_flags {
                        self.flags = Flags::default();
                    }
                    Ok(false)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::eval::{EvalState, Flags};
    use super::*;
    use std::collections::BTreeMap;

    fn parse_hex_u64(s: &str) -> u64 {
        u64::from_str_radix(s.trim_start_matches("0x"), 16).expect("valid hex u64")
    }

    fn parse_hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("valid hex byte"))
            .collect()
    }

    fn slot_index(name: &str) -> usize {
        match name.to_ascii_uppercase().as_str() {
            "RAX" => 0,
            "RCX" => 1,
            "RDX" => 2,
            "RBX" => 3,
            "RSP" => 4,
            "RBP" => 5,
            "RSI" => 6,
            "RDI" => 7,
            "R8" => 8,
            "R9" => 9,
            "R10" => 10,
            "R11" => 11,
            "R12" => 12,
            "R13" => 13,
            "R14" => 14,
            "R15" => 15,
            other => panic!("unknown register {other}"),
        }
    }

    /// Differential check of Revium's native pure-Rust `iced-x86` -> LLIL lifter
    /// against all 40 frozen R4.15.6 controls (32 positive / 54 concrete vectors
    /// and 8 negative/truncated/illegal/opaque controls) that were cross-checked
    /// against the out-of-tree Wazabin + `icicle_ghidra` SLEIGH oracle.
    #[test]
    fn llil_matches_all_40_r4156_sleigh_oracle_controls() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../evaluation/r4156/controls.json");
        let raw = std::fs::read_to_string(&path).expect("r4156 controls.json present");
        let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid controls JSON");
        let cases = doc["cases"].as_array().expect("cases array");
        assert_eq!(cases.len(), 40);

        let mut positive_passed = 0usize;
        let mut vectors_passed = 0usize;
        let mut negative_passed = 0usize;

        for c in cases {
            let id = c["id"].as_str().unwrap();
            let va = parse_hex_u64(c["va"].as_str().unwrap());
            let bytes = parse_hex_bytes(c["bytes"].as_str().unwrap());
            let kind = c["kind"].as_str().unwrap();

            match kind {
                "reject_truncated" | "reject_invalid" | "reject_illegal" => {
                    match lift_instruction(va, 0x100, &bytes) {
                        Err(_) => negative_passed += 1,
                        Ok(op) => {
                            assert!(
                                matches!(op.kind, LlilKind::OpaqueEffect(_)),
                                "negative control {id} must fail decode or become OpaqueEffect, got {:?}",
                                op.kind
                            );
                            negative_passed += 1;
                        }
                    }
                }
                "opaque" | "opaque_trap" | "opaque_system" => {
                    let op = lift_instruction(va, 0x100, &bytes)
                        .unwrap_or_else(|e| panic!("opaque control {id} should decode: {e}"));
                    assert_eq!(op.source.len as usize, bytes.len(), "span len for {id}");
                    let LlilKind::OpaqueEffect(barrier) = op.kind else {
                        panic!(
                            "opaque control {id} must lift to OpaqueEffect, got {:?}",
                            op.kind
                        );
                    };
                    assert!(barrier.clobbers_flags, "{id} must clobber flags");
                    assert!(barrier.memory_barrier, "{id} must be memory barrier");
                    negative_passed += 1;
                }
                "semantic" => {
                    let op = lift_instruction(va, 0x100, &bytes)
                        .unwrap_or_else(|e| panic!("positive control {id} failed decode: {e}"));
                    assert_eq!(op.source.va, va, "span va for {id}");
                    assert_eq!(op.source.len as usize, bytes.len(), "span len for {id}");
                    assert!(
                        !matches!(op.kind, LlilKind::OpaqueEffect(_)),
                        "positive control {id} should be modeled in LLIL, got {:?}",
                        op.kind
                    );
                    let vectors = c["vectors"].as_array().unwrap();
                    for v in vectors {
                        let label = v["label"].as_str().unwrap();
                        let mut st = EvalState {
                            fs_base: parse_hex_u64(v["fs_base"].as_str().unwrap()),
                            flags: Flags {
                                cf: v["flags_in"]["CF"].as_u64().map(|x| x != 0),
                                zf: v["flags_in"]["ZF"].as_u64().map(|x| x != 0),
                                sf: v["flags_in"]["SF"].as_u64().map(|x| x != 0),
                                of: v["flags_in"]["OF"].as_u64().map(|x| x != 0),
                                pf: Some(false),
                            },
                            ..Default::default()
                        };
                        for (rname, rval) in v["regs_in"].as_object().unwrap() {
                            st.regs[slot_index(rname)] = parse_hex_u64(rval.as_str().unwrap());
                        }
                        for (addr_s, hex_b) in v["mem_in"].as_object().unwrap() {
                            let base = parse_hex_u64(addr_s);
                            for (i, b) in parse_hex_bytes(hex_b.as_str().unwrap())
                                .into_iter()
                                .enumerate()
                            {
                                st.mem.insert(base + i as u64, b);
                            }
                        }

                        let modeled = st
                            .step(&op)
                            .unwrap_or_else(|e| panic!("eval failed for {id}/{label}: {e}"));
                        assert!(modeled, "{id}/{label} must step as modeled");

                        let exp = &v["expected"];
                        for (rname, rval) in exp["regs"].as_object().unwrap() {
                            let want = parse_hex_u64(rval.as_str().unwrap());
                            let got = st.regs[slot_index(rname)];
                            assert_eq!(
                                got, want,
                                "{id}/{label} reg {rname}: got {got:#x}, want {want:#x}"
                            );
                        }
                        let exp_flags = exp["flags"].as_object().unwrap();
                        for (fname, fval) in exp_flags {
                            if let Some(want_n) = fval.as_u64() {
                                let want = want_n != 0;
                                let got = match fname.as_str() {
                                    "CF" => st.flags.cf,
                                    "ZF" => st.flags.zf,
                                    "SF" => st.flags.sf,
                                    "OF" => st.flags.of,
                                    _ => continue,
                                };
                                assert_eq!(
                                    got,
                                    Some(want),
                                    "{id}/{label} flag {fname}: got {got:?}, want Some({want})"
                                );
                            }
                        }
                        let exp_reads = exp["mem_reads"].as_array().unwrap();
                        assert_eq!(
                            st.mem_reads.len(),
                            exp_reads.len(),
                            "{id}/{label} mem_reads count (single-load RMW, no redundant loads)"
                        );
                        for (got, want) in st.mem_reads.iter().zip(exp_reads) {
                            let want_addr = parse_hex_u64(want["addr"].as_str().unwrap());
                            let want_size = want["size"].as_u64().unwrap() as u8 * 8;
                            let want_val = parse_hex_u64(want["value"].as_str().unwrap());
                            assert_eq!(
                                *got,
                                (want_addr, want_size, want_val),
                                "{id}/{label} mem_read mismatch"
                            );
                        }
                        let exp_writes = exp["mem_writes"].as_array().unwrap();
                        assert_eq!(
                            st.mem_writes.len(),
                            exp_writes.len(),
                            "{id}/{label} mem_writes count"
                        );
                        for (got, want) in st.mem_writes.iter().zip(exp_writes) {
                            let want_addr = parse_hex_u64(want["addr"].as_str().unwrap());
                            let want_size = want["size"].as_u64().unwrap() as u8 * 8;
                            let want_val = parse_hex_u64(want["value"].as_str().unwrap());
                            assert_eq!(
                                *got,
                                (want_addr, want_size, want_val),
                                "{id}/{label} mem_write mismatch"
                            );
                        }
                        let want_rip = parse_hex_u64(exp["next_rip"].as_str().unwrap());
                        let got_rip = st.next_ip.unwrap_or(va + bytes.len() as u64);
                        assert_eq!(
                            got_rip, want_rip,
                            "{id}/{label} next_rip: got {got_rip:#x}, want {want_rip:#x}"
                        );
                        vectors_passed += 1;
                    }
                    positive_passed += 1;
                }
                other => panic!("unexpected kind {other}"),
            }
        }

        assert_eq!(
            positive_passed, 32,
            "all 32 positive R4.15.6 cases must pass"
        );
        assert_eq!(vectors_passed, 54, "all 54 concrete vectors must pass");
        assert_eq!(
            negative_passed, 8,
            "all 8 negative/opaque controls must pass"
        );
        let _ = BTreeMap::<u64, u8>::new();
    }

    #[test]
    fn narrow_shift_over_width_and_lea_segment_override_are_sound() {
        // shl al, 9 (c0 e0 09): count 9 > 8 must not panic and must leave CF/OF undefined.
        let op = lift_instruction(0x1000, 0x100, &[0xc0, 0xe0, 0x09]).unwrap();
        let mut st = EvalState::default();
        st.regs[0] = 0x1122_3344_5566_77ff;
        st.flags.cf = Some(true);
        st.flags.of = Some(true);
        assert!(st.step(&op).unwrap());
        assert_eq!(st.regs[0] & 0xff, 0);
        assert_eq!(st.flags.cf, None);
        assert_eq!(st.flags.of, None);

        // lea rax, fs:[rdi + 8] (64 48 8d 47 08): x86-64 LEA ignores FS base.
        let lea = lift_instruction(0x1000, 0x100, &[0x64, 0x48, 0x8d, 0x47, 0x08]).unwrap();
        let mut st2 = EvalState {
            fs_base: 0xdead_beef_0000,
            ..Default::default()
        };
        st2.regs[7] = 0x2000;
        assert!(st2.step(&lea).unwrap());
        assert_eq!(st2.regs[0], 0x2008);
    }
}
