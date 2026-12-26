use crate::semantics::{Slot, Span, Stop, display};
use iced_x86::{ConditionCode, Register};
use serde::{Deserialize, Serialize};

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
pub enum CarryOp {
    Adc,
    Sbb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FloatBinOpKind {
    Add,
    Sub,
    Mul,
    Div,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FloatOperand {
    Xmm(u8),
    Mem(MemExpr),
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
    pub(super) fn from_iced(cc: ConditionCode) -> Option<Self> {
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
    FloatStore {
        addr: MemExpr,
        src_xmm: u8,
        width_bits: u8,
    },
    FloatLoad {
        dst_xmm: u8,
        addr: MemExpr,
        width_bits: u8,
    },
    FloatMove {
        dst_xmm: u8,
        src_xmm: u8,
        width_bits: u8,
    },
    FloatZero {
        dst_xmm: u8,
    },
    VectorStore {
        addr: MemExpr,
        src_xmm: u8,
        width_bits: u8,
        aligned: bool,
    },
    FloatBinOp {
        dst_xmm: u8,
        op: FloatBinOpKind,
        rhs: FloatOperand,
        width_bits: u8,
    },
    FloatCompare {
        lhs_xmm: u8,
        rhs: FloatOperand,
        width_bits: u8,
        ordered: bool,
    },
    IntToFloat {
        dst_xmm: u8,
        src: LlilOperand,
        src_width_bits: u8,
        dst_width_bits: u8,
    },
    FloatToIntTrunc {
        dst: RegLane,
        src: FloatOperand,
        src_width_bits: u8,
        dst_width_bits: u8,
    },
    BinOpFromMem {
        op: LlilBinOp,
        dst: RegLane,
        addr: MemExpr,
        width_bits: u8,
        sets_flags: bool,
    },
    CarryBinOp {
        op: CarryOp,
        dst: RegLane,
        rhs: LlilOperand,
        width_bits: u8,
    },
    SignExtSplit {
        src_width_bits: u8,
        writes_rdx: bool,
    },
    WideningMul {
        src: LlilOperand,
        signed: bool,
        width_bits: u8,
    },
    DivRem {
        divisor: LlilOperand,
        signed: bool,
        width_bits: u8,
    },
    MemTest {
        addr: MemExpr,
        rhs: LlilOperand,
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
        .map(|slot| display::slot(Slot(slot)).to_owned())
        .collect()
}
