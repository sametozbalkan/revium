//! Explicit budgets for on-demand region expansion.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_LINES: usize = 2048;
pub const DEFAULT_MAX_SEEN: usize = 8192;
pub const MAX_EXPANSION_LINES: usize = 16_384;
pub const MAX_EXPANSION_SEEN: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpansionBudget {
    pub max_lines: usize,
    pub max_seen: usize,
    pub follow_calls: bool,
}

impl Default for ExpansionBudget {
    fn default() -> Self {
        Self {
            max_lines: DEFAULT_MAX_LINES,
            max_seen: DEFAULT_MAX_SEEN,
            follow_calls: true,
        }
    }
}

impl ExpansionBudget {
    pub fn local_default() -> Self {
        Self {
            follow_calls: false,
            ..Self::default()
        }
    }

    pub fn validate(self) -> Result<()> {
        ensure!(
            (1..=MAX_EXPANSION_LINES).contains(&self.max_lines),
            "max_lines must be between 1 and {MAX_EXPANSION_LINES}"
        );
        ensure!(
            (1..=MAX_EXPANSION_SEEN).contains(&self.max_seen),
            "max_seen must be between 1 and {MAX_EXPANSION_SEEN}"
        );
        Ok(())
    }
}
