//! Core SSA flow types, budget limits, and type-inference helpers.
use super::super::{Op, Slot, Span};
use super::Call;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

pub const DEFAULT_FLOW_BLOCKS: usize = 512;
pub const MAX_FLOW_BLOCKS: usize = 512;
pub const DEFAULT_FLOW_INSNS: usize = 2048;
pub const MAX_FLOW_INSNS: usize = 2048;
pub const MAX_LOOP_CALL_ITERS: usize = 32;
pub const MAX_JUMP_TABLE_CASES: usize = 64;

/// Explicit budget bounds for whole-function SSA flow derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowBudget {
    pub max_blocks: usize,
    pub max_insns: usize,
    pub max_fixpoint_iters: usize,
    pub max_jump_table_cases: usize,
}

impl Default for FlowBudget {
    fn default() -> Self {
        Self {
            max_blocks: DEFAULT_FLOW_BLOCKS,
            max_insns: DEFAULT_FLOW_INSNS,
            max_fixpoint_iters: MAX_LOOP_CALL_ITERS,
            max_jump_table_cases: MAX_JUMP_TABLE_CASES,
        }
    }
}

impl FlowBudget {
    pub fn clamped(self) -> Self {
        Self {
            max_blocks: self.max_blocks.clamp(1, MAX_FLOW_BLOCKS),
            max_insns: self.max_insns.clamp(1, MAX_FLOW_INSNS),
            max_fixpoint_iters: self.max_fixpoint_iters.clamp(1, 64),
            max_jump_table_cases: self.max_jump_table_cases.clamp(2, MAX_JUMP_TABLE_CASES),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Flow {
    Ready(Program),
    Partial(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Type {
    Word32,
    Bool,
    Address64,
    Wide64,
    Float32,
    Float64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Use {
    Input(Slot),
    Def(usize),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub id: usize,
    pub ty: Type,
    pub slot: Slot,
}
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Phi {
    pub output: Binding,
    pub incoming: Map<u64, Use>,
}
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assign {
    pub output: Binding,
    pub source: Span,
    pub expr: Op<Use>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Exit {
    Next(u64),
    If {
        condition: Use,
        yes: u64,
        no: u64,
    },
    Switch {
        selector: Use,
        default: u64,
        cases: Vec<(u32, u64)>,
        table: Span,
        source: Span,
        #[serde(default)]
        clobbered_mask: u16,
        #[serde(default)]
        default_edge: bool,
    },
    Return(Option<Use>),
    NoReturn,
    Trap,
}
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub padding: Vec<Span>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frame: Vec<(Span, super::super::FrameOp, i64)>,
    pub marker: Option<Span>,
    pub start: u64,
    pub dominators: Set<u64>,
    pub phis: Vec<Phi>,
    pub body: Vec<Assign>,
    pub exit: Exit,
    pub end: Span,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<Call>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::semantics::flow) extra_calls: Vec<Call>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub ro_strings: Map<u64, String>,
    pub nodes: Vec<Node>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRow {
    pub text: String,
    pub origins: Vec<Span>,
    pub depth: usize,
}

impl Exit {
    pub(in crate::semantics::flow) fn successors(&self) -> Vec<u64> {
        match self {
            Self::Next(va) => vec![*va],
            Self::If { yes, no, .. } => vec![*yes, *no],
            Self::Switch {
                default,
                cases,
                default_edge,
                ..
            } => {
                let mut out = Vec::with_capacity(cases.len() + usize::from(*default_edge));
                for &(_, target) in cases {
                    if !out.contains(&target) {
                        out.push(target);
                    }
                }
                if *default_edge && !out.contains(default) {
                    out.push(*default);
                }
                out
            }
            Self::Return(_) | Self::NoReturn | Self::Trap => vec![],
        }
    }
}

pub(in crate::semantics::flow) fn intersection(
    parents: &Set<u64>,
    nodes: &[Node],
    index: &Map<u64, usize>,
) -> Result<Set<u64>> {
    let mut common = None::<Set<u64>>;
    for p in parents {
        let dom = &nodes[*index.get(p).context("predecessor not resolved")?].dominators;
        if let Some(ref mut set) = common {
            set.retain(|va| dom.contains(va));
        } else {
            common = Some(dom.clone())
        }
    }
    Ok(common.unwrap_or_default())
}

pub(in crate::semantics::flow) fn infer(expr: Op<Use>) -> Result<Type> {
    match expr {
        Op::Test64(..)
        | Op::Equal64(..)
        | Op::SignedLt64(..)
        | Op::SignedLe64(..)
        | Op::UnsignedLt64(..)
        | Op::UnsignedLe64(..)
        | Op::EqualImm64(..)
        | Op::SignedLtImm64(..)
        | Op::SignedLeImm64(..)
        | Op::UnsignedLtImm64(..)
        | Op::UnsignedLeImm64(..)
        | Op::FieldEqualImm32 { .. }
        | Op::FieldEqualImm64 { .. }
        | Op::FieldEqualImmSignedOff { .. }
        | Op::FieldEqualImmNarrow { .. }
        | Op::FieldUnsignedLtImm32 { .. }
        | Op::FieldEqualReg { .. }
        | Op::IndexedEqualImm { .. }
        | Op::IndexedEqualReg { .. }
        | Op::SignLtZero32(..)
        | Op::SignLtZero64(..)
        | Op::SubSignLtZero32(..)
        | Op::SubSignLtZero64(..)
        | Op::CompareNarrow(..)
        | Op::UnsignedLtNarrow(..)
        | Op::CompareNarrowImm(..)
        | Op::TestByte(..)
        | Op::NotZero32(..)
        | Op::NotZero64(..)
        | Op::MulOverflow64(..)
        | Op::TestImm32(..)
        | Op::Equal32(..)
        | Op::SignedLt32(..)
        | Op::SignedLe32(..)
        | Op::UnsignedLtImmediate(..)
        | Op::UnsignedLeImmediate(..)
        | Op::SignedLtImmediate(..)
        | Op::SignedLeImmediate(..)
        | Op::UnsignedLt32(..)
        | Op::UnsignedLe32(..)
        | Op::EqualImmediate(..)
        | Op::MaskedZero(..)
        | Op::Test32(..)
        | Op::TestNarrow(..)
        | Op::TestNarrowSign(..)
        | Op::TestNarrowImm(..)
        | Op::TestNarrowImmSign(..)
        | Op::TestHighByteImm(..)
        | Op::TestImm32Sign(..)
        | Op::TestImm64(..)
        | Op::TestImm64Sign(..)
        | Op::TestFieldImm { .. }
        | Op::TestFieldReg { .. }
        | Op::BitTestImm32(..)
        | Op::BitTestImm64(..)
        | Op::BitTestReg32(..)
        | Op::BitTestReg64(..)
        | Op::FloatCmp32 { .. }
        | Op::FloatCmp64 { .. }
        | Op::FloatCmpConst32 { .. }
        | Op::FloatCmpConst64 { .. }
        | Op::Borrow32(..)
        | Op::IsZero(..) => Ok(Type::Bool),
        Op::FloatCopy32(..)
        | Op::FloatZero32
        | Op::FloatConst32 { .. }
        | Op::FloatBin32(..)
        | Op::FloatBinConst32 { .. }
        | Op::FloatFieldLoad { double: false, .. }
        | Op::FloatBinField { double: false, .. }
        | Op::FloatReloadStack { double: false, .. }
        | Op::FloatFromInt {
            dst_double: false, ..
        }
        | Op::FloatConvert {
            dst_double: false, ..
        } => Ok(Type::Float32),
        Op::FloatCopy64(..)
        | Op::FloatZero64
        | Op::FloatConst64 { .. }
        | Op::FloatBin64(..)
        | Op::FloatBinConst64 { .. }
        | Op::FloatFieldLoad { double: true, .. }
        | Op::FloatBinField { double: true, .. }
        | Op::FloatReloadStack { double: true, .. }
        | Op::FloatFromInt {
            dst_double: true, ..
        }
        | Op::FloatConvert {
            dst_double: true, ..
        } => Ok(Type::Float64),
        Op::ScaledAdd(_, _, 1 | 2 | 4 | 8, _) => Ok(Type::Word32),
        Op::ScaledAdd64(_, _, 1 | 2 | 4 | 8, _) => Ok(Type::Wide64),
        Op::CallResult { wide_return, .. } => Ok(if wide_return {
            Type::Wide64
        } else {
            Type::Word32
        }),
        Op::AbiCall {
            wide_return,
            fp_return,
            ..
        } => Ok(super::fp_abi::call_return_type(wide_return, fp_return)),
        Op::Move64(..)
        | Op::Constant64(..)
        | Op::Add64(..)
        | Op::Sub64(..)
        | Op::AddImm64(..)
        | Op::SubImm64(..)
        | Op::ShiftLeft64(_, 0..=63)
        | Op::ShiftRight64(_, 0..=63)
        | Op::ShiftArith64(_, 0..=63)
        | Op::ShiftRightVar64(..)
        | Op::ShiftLeftVar64(..)
        | Op::ShiftArithVar64(..)
        | Op::RotateLeftVar64(..)
        | Op::RotateRightVar64(..)
        | Op::ZeroExtend64(..)
        | Op::SignExtend64(..)
        | Op::FloatTruncToInt { dst_wide: true, .. }
        | Op::FloatFieldStore { double: true, .. }
        | Op::FloatStoreStack { double: true, .. }
        | Op::And64(..)
        | Op::Or64(..)
        | Op::Xor64(..)
        | Op::AndImm64(..)
        | Op::OrImm64(..)
        | Op::XorImm64(..)
        | Op::Not64(..)
        | Op::Neg64(..)
        | Op::SignExtend32To64(..)
        | Op::Select64(..)
        | Op::Field64 { .. }
        | Op::WriteField64 { .. }
        | Op::SignedField32To64 { .. }
        | Op::FieldLoadSignedOff { bits: 64, .. }
        | Op::FieldLoadExt64 { .. }
        | Op::FieldWriteImm { bits: 64, .. }
        | Op::FieldRmw { bits: 64, .. }
        | Op::FieldBinOpReg { bits: 64, .. }
        | Op::IndexedLoad { bits: 64, .. }
        | Op::IndexedLoad {
            bits: 32,
            signed: true,
            ..
        }
        | Op::InsertLane64 {
            dst_shift: 0 | 8,
            src_shift: 0 | 8,
            bits: 8,
            ..
        }
        | Op::InsertLane64 {
            dst_shift: 0,
            src_shift: 0,
            bits: 16,
            ..
        }
        | Op::RotateLeftImm64(_, 0..=63)
        | Op::RotateRightImm64(_, 0..=63)
        | Op::StaticTableQword { .. }
        | Op::ScaledIndex64(_, 1 | 2 | 4 | 8, _)
        | Op::Imul64(..)
        | Op::IndexedStore { bits: 64, .. }
        | Op::ReadRip64 { .. }
        | Op::WriteRip64 { .. }
        | Op::WriteFieldSignedOff { bits: 64, .. }
        | Op::Store64 { .. }
        | Op::StoreImm64 { .. }
        | Op::StackRmw64 { .. }
        | Op::StackBinOp64 { .. }
        | Op::ReadStackCanary
        | Op::SubStackCanary(..)
        | Op::XorStackCanary(..)
        | Op::PushArg { .. }
        | Op::SetByte { .. }
        | Op::SetByteCmp64 { .. }
        | Op::SelectCmp64 { .. }
        | Op::SelectNonZero64(..)
        | Op::BorrowMask64(..)
        | Op::Mul64(..)
        | Op::MulImm64(..)
        | Op::Div64(..)
        | Op::Reload {
            width: super::super::Width::Qword,
            ..
        }
        | Op::StackLoadBarrier {
            width: super::super::Width::Qword,
            ..
        }
        | Op::CopyWide(..)
        | Op::Product64(..) => Ok(Type::Wide64),
        Op::Address64(_) | Op::StackAddr { .. } => Ok(Type::Address64),
        Op::ReadLe32 { .. }
        | Op::ReadRip32 { .. }
        | Op::WriteRip32 { .. }
        | Op::WriteFieldSignedOff { .. }
        | Op::StaticTableWord { .. }
        | Op::FieldLoadSignedOff { .. }
        | Op::FieldWriteNarrow { .. }
        | Op::FieldWriteImm { .. }
        | Op::FieldRmw { .. }
        | Op::FieldBinOpReg { .. }
        | Op::IndexedLoad { .. }
        | Op::IndexedStore { .. }
        | Op::TableWord { .. }
        | Op::TableWord4 { .. }
        | Op::TableByte16 { .. }
        | Op::ShiftLeftVar32(..)
        | Op::ShiftRightVar32(..)
        | Op::ShiftArithVar32(..)
        | Op::FloatTruncToInt {
            dst_wide: false, ..
        }
        | Op::FloatFieldStore { double: false, .. }
        | Op::FloatStoreStack { double: false, .. }
        | Op::SignedField { .. }
        | Op::SignExtend(..)
        | Op::InsertLow(..)
        | Op::TableByte { .. }
        | Op::ScaledRemainder32(..)
        | Op::Quotient32(..)
        | Op::And32(..)
        | Op::Or32(..)
        | Op::Not32(..)
        | Op::Neg32(..)
        | Op::Multiply32(..)
        | Op::RotateLeft32(..)
        | Op::RotateRight32(..)
        | Op::ByteLogic32(..)
        | Op::SelectBelow32(..)
        | Op::Select32(..)
        | Op::Upper32(..)
        | Op::XorImmediate(..)
        | Op::OrImmediate(..)
        | Op::Field32 { .. }
        | Op::NarrowField { .. }
        | Op::RotateImmediate(..)
        | Op::ZeroExtend(..)
        | Op::Copy32(_)
        | Op::Constant32(_)
        | Op::Add32(..)
        | Op::AddImmediate(..)
        | Op::SubImmediate(..)
        | Op::Multiply(..)
        | Op::AndImmediate(..)
        | Op::ShiftLeft(_, 0..=31)
        | Op::ShiftRight(_, 0..=31)
        | Op::ShiftArith32(_, 0..=31)
        | Op::WriteField32 { .. }
        | Op::Store32 { .. }
        | Op::StoreImm32 { .. }
        | Op::StackRmw32 { .. }
        | Op::StackRmwImm32 { .. }
        | Op::StackBinOp32 { .. }
        | Op::ZeroFillField16 { .. }
        | Op::ZeroFillStack16 { .. }
        | Op::SelectPred32 { .. }
        | Op::SelectPredCmp32 { .. }
        | Op::SelectCmp32 { .. }
        | Op::Reload { .. }
        | Op::StackLoadBarrier { .. }
        | Op::Sub32(..)
        | Op::Xor32(..) => Ok(Type::Word32),
        _ => bail!("unsupported value expression"),
    }
}
