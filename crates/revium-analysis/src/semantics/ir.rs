//! Block-local, fixed-width value flow. No implicit memory or flag propagation.
mod helpers;
mod map;
mod ops;
mod types;
mod validate;

pub use self::ops::Op;
pub(super) use self::types::ZF;
pub use self::types::{
    CallProvenance, CallSymbol, CmpPred, FloatBinOp, FloatPred, FpType, MemRmwOp, Narrow, Slot,
    Span, Step, Stop, Trace, Value,
};
#[cfg(test)]
pub(super) use self::validate::checks;
