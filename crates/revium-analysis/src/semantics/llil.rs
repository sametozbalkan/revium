//! Layered pure-Rust low-level IR (LLIL) fed by `iced-x86` with non-fatal
//! `OpaqueEffect` barriers and exact byte `Span` attribution.
//!
//! Unlike the 1-to-1 `Trace`/`Step` layer that stops at the first opaque
//! instruction in a block, LLIL records conservative register, flag, and
//! memory barrier metadata for non-fatal opaque instructions and continues
//! lifting downstream instructions in the same basic block.
pub mod eval;
mod lift;
#[cfg(test)]
mod tests;
mod types;

pub use self::lift::{lift_decoded, lift_graph, lift_instruction};
pub use self::types::{
    CarryOp, CondCode, FloatBinOpKind, FloatOperand, LlilBinOp, LlilBlock, LlilKind, LlilOp,
    LlilOperand, LlilReport, LlilUnaryOp, MemExpr, OpaqueBarrier, RegLane, SegReg,
    mask_to_reg_names,
};
