use super::ops::Op;
use serde::{Deserialize, Serialize};

/// A slot in the incoming register file. Only the frontend assigns machine names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Slot(pub u8);

pub(in crate::semantics) const ZF: Slot = Slot(16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Value {
    Input(Slot),
    Definition(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub va: u64,
    pub file: u64,
    pub len: u8,
}

impl Span {
    pub fn slice(self, source: &[u8]) -> Option<&[u8]> {
        if self.len == 0 {
            return None;
        }
        let start = usize::try_from(self.file).ok()?;
        source.get(start..start.checked_add(self.len as usize)?)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stop {
    Unsupported,
    Prefix,
    MissingBytes,
    UnknownFlags,
    AmbiguousCode,
    UnknownStack,
    MemoryConflict,
    UnknownRemainder,
}

/// Provenance of a call lowered into a `Program`.
/// Strictly separates machine-verified summaries from ABI-contract calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallProvenance {
    VerifiedSummary,
    ExternalAbiImport,
    UnverifiedInternalAbi,
}

/// Fixed-capacity `Copy` UTF-8 symbol name (serialized as a plain JSON string).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CallSymbol {
    len: u8,
    bytes: [u8; 64],
}

impl CallSymbol {
    pub fn new(name: &str) -> Self {
        let mut bytes = [0u8; 64];
        let mut len = name.len().min(64);
        while len > 0 && !name.is_char_boundary(len) {
            len -= 1;
        }
        bytes[..len].copy_from_slice(&name.as_bytes()[..len]);
        Self {
            len: len as u8,
            bytes,
        }
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..usize::from(self.len)]).unwrap_or("")
    }
}

impl std::fmt::Debug for CallSymbol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.as_str(), f)
    }
}

impl Serialize for CallSymbol {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CallSymbol {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(Self::new(&s))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemRmwOp {
    Add,
    Sub,
    Xor,
    And,
    Or,
    Shr,
}

/// Canonical relational predicate derived from x86-64 integer comparison flags.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CmpPred {
    #[default]
    Eq,
    SignedLt,
    SignedLe,
    UnsignedLt,
    UnsignedLe,
    /// `SF == 1` after `cmp lhs, rhs` (i.e. `(intN_t)(lhs - rhs) < 0`).
    SubSignNeg,
}

/// Scalar floating-point value width used in R4.18.6 `Op::AbiCall` and `flow::Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FpType {
    Float32,
    Float64,
}

/// Scalar IEEE-754 floating-point binary arithmetic operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FloatBinOp {
    Add,
    Sub,
    Mul,
    Div,
}

/// IEEE-754 floating-point comparison predicate derived from `ucomiss`/`ucomisd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FloatPred {
    Gt,
    Ge,
    LtOrUnordered,
    LeOrUnordered,
    EqOrUnordered,
    NeOrOrdered,
    Unordered,
    Ordered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Narrow {
    Byte,
    Half,
}

impl Narrow {
    pub fn bits(self) -> u32 {
        match self {
            Self::Byte => 8,
            Self::Half => 16,
        }
    }
    pub fn mask(self) -> u32 {
        (1 << self.bits()) - 1
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub source: Span,
    pub destination: Option<Slot>,
    pub raw: Op<Slot>,
    pub ssa: Op<Value>,
    pub definition: Option<usize>,
}

#[derive(Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trace {
    pub steps: Vec<Step>,
    pub skipped: usize,
}
