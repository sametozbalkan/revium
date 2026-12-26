use crate::parse_number;
use anyhow::Result;
use clap::Subcommand;
use std::path::PathBuf;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum DecompileMode {
    CLike,
    CValid,
    Ssa,
    Explain,
}

impl DecompileMode {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::CLike => "c-like",
            Self::CValid => "c-valid",
            Self::Ssa => "ssa",
            Self::Explain => "explain",
        }
    }
}

#[derive(Subcommand, serde::Serialize, serde::Deserialize)]
pub(crate) enum Query {
    /// Summarize the input and loadable mappings
    Info,
    /// Resolve a link-time VA or a file offset (decimal or 0x-prefixed hex)
    Map {
        #[arg(value_parser=parse_number)]
        value: u64,
        /// Interpret the argument as a file offset instead of a VA
        #[arg(long)]
        from_file: bool,
    },
    /// Find named object and function definitions by raw or leaf name
    Symbols {
        #[arg(default_value = "")]
        name: String,
        /// Emit structured JSON including symbols, imports, and needed libraries
        #[arg(long)]
        #[serde(default)]
        json: bool,
    },
    /// Emit a compact read-only function summary with diagnostics, spans, and assumptions
    Summary {
        #[arg(long, value_parser = parse_number)]
        start: Option<u64>,
        /// Restrict traversal to the selected function and its call continuations
        #[arg(long)]
        #[serde(default)]
        local: bool,
        /// Emit structured `revium.summary/1` JSON output
        #[arg(long)]
        #[serde(default)]
        json: bool,
    },
    /// Look up exact function starts, containing `[start, end)` intervals, and xrefs at a VA
    Lookup {
        #[arg(long, value_parser = parse_number)]
        va: u64,
        #[arg(long, value_parser = parse_number)]
        start: Option<u64>,
        /// Cross-reference direction filter: `in`, `out`, or `both`
        #[arg(long, default_value = "both")]
        direction: String,
        /// Emit structured `revium.lookup/1` JSON output
        #[arg(long)]
        #[serde(default)]
        json: bool,
    },
    /// Inspect imports, relocations, symbol provenance, debug identity, and bidirectional cross-references
    Xrefs {
        #[arg(long, value_parser = parse_number)]
        start: Option<u64>,
        /// Restrict traversal to the selected function and its call continuations
        #[arg(long)]
        #[serde(default)]
        local: bool,
        /// Show incoming and outgoing cross-references for a specific VA
        #[arg(long, value_parser = parse_number)]
        #[serde(default)]
        va: Option<u64>,
        /// Explicit external debug twin (ELF .debug or PE .pdb); verified by Build-ID/CRC32 or GUID+Age
        #[arg(long)]
        #[serde(skip)]
        debug: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Discover function candidates from entry, calls, ELF definitions and PE runtime ranges
    Functions {
        #[arg(long,value_parser=parse_number)]
        start: Option<u64>,
        /// Maximum number of candidates to return on this page (1..=16384)
        #[arg(long,value_parser=clap::value_parser!(usize))]
        #[serde(default)]
        limit: Option<usize>,
        /// Exclusive VA cursor from a previous page (`next_after`)
        #[arg(long,value_parser=parse_number)]
        #[serde(default)]
        after: Option<u64>,
        /// Filter candidates by evidence kind (e.g. "ELF unwind start", "ELF function", "PE export")
        #[arg(long)]
        #[serde(default)]
        evidence: Option<String>,
        /// Skip entry/seed direct-call graph traversal (metadata-only discovery)
        #[arg(long)]
        #[serde(default)]
        no_calls: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show printable ASCII file runs of at least four bytes
    Strings {
        #[arg(long,default_value_t=20,value_parser=clap::value_parser!(u16).range(1..=256))]
        limit: u16,
    },
    /// Show typed pseudocode or cross-block SSA for a closed arithmetic region
    Pseudocode {
        #[arg(long,value_parser=parse_number)]
        start: Option<u64>,
        #[arg(long)]
        ssa: bool,
        /// C-like arithmetic with typed names and source-preserving simplification
        #[arg(long,conflicts_with_all=["ssa","dependencies"])]
        c_like: bool,
        /// Include source-linked partial block listing when whole-function lifting is Partial
        #[arg(long,conflicts_with_all=["ssa","dependencies"])]
        #[serde(default)]
        partial: bool,
        /// Emit self-contained, syntactically valid C99 source for a closed Ready region
        #[arg(long,conflicts_with_all=["ssa","c_like","partial","dependencies"])]
        #[serde(default)]
        c_valid: bool,
        /// Emit structured JSON output (with `--c-valid`)
        #[arg(long, requires = "c_valid")]
        #[serde(default)]
        json: bool,
        /// List transitive producers of an instruction by link-time VA
        #[arg(long,value_parser=parse_number,conflicts_with="ssa")]
        dependencies: Option<u64>,
    },
    /// Inspect memory reads, writes, widths and the evidence for each access
    Memory {
        #[arg(long,value_parser=parse_number)]
        start: Option<u64>,
        #[arg(long)]
        local: bool,
        #[arg(long)]
        json: bool,
    },
    /// Recover candidate structures, arrays, pointers and function signatures
    Types {
        #[arg(long,value_parser=parse_number)]
        start: Option<u64>,
        #[arg(long)]
        local: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect direct and unresolved call sites, inputs and return evidence
    Calls {
        #[arg(long,value_parser=parse_number)]
        start: Option<u64>,
        /// Walk only the selected function, following call continuations
        #[arg(long)]
        local: bool,
        /// Compute reusable interprocedural summaries and layered LLIL barriers
        #[arg(long, conflicts_with = "local")]
        #[serde(default)]
        summaries: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show block-local value flow, source spans and unsupported effects
    Explain {
        #[arg(long,value_parser=parse_number)]
        start: Option<u64>,
        /// Restrict traversal to the selected function and its continuations
        #[arg(long)]
        #[serde(default)]
        local: bool,
        /// Show original register effects instead of SSA expressions
        #[arg(long, conflicts_with = "json")]
        effects: bool,
        /// Maximum blocks allowed in whole-function flow derivation (1..=512)
        #[arg(long, value_parser = clap::value_parser!(usize))]
        #[serde(default)]
        max_blocks: Option<usize>,
        /// Maximum instructions allowed in whole-function flow derivation (1..=2048)
        #[arg(long, value_parser = clap::value_parser!(usize))]
        #[serde(default)]
        max_insns: Option<usize>,
        /// Include both representations and the complete bounded listing
        #[arg(long)]
        json: bool,
    },
    /// Explore reachable blocks, references and data from the entry or a supplied VA
    Structure {
        #[arg(long,value_parser=parse_number)]
        start: Option<u64>,
        /// Restrict traversal to the selected function and its call continuations
        #[arg(long)]
        #[serde(default)]
        local: bool,
        /// Explicit instruction/gap budget for on-demand region expansion (1..=16384)
        #[arg(long,value_parser=clap::value_parser!(usize))]
        #[serde(default)]
        max_lines: Option<usize>,
        /// Explicit ownership-visit budget for on-demand region expansion (1..=65536)
        #[arg(long,value_parser=clap::value_parser!(usize))]
        #[serde(default)]
        max_seen: Option<usize>,
        #[arg(long)]
        json: bool,
    },
    /// Decode a bounded linear listing at a supplied executable VA
    Listing {
        #[arg(value_parser=parse_number)]
        va: u64,
        #[arg(long,default_value_t=8,value_parser=clap::value_parser!(u8).range(1..=64))]
        count: u8,
    },
    /// Analyze many function starts in one binary load with bounded JSON output
    DecompileAll {
        /// Comma-separated list of function start VAs (hex or decimal)
        #[arg(long, value_delimiter = ',', value_parser = parse_number, conflicts_with = "starts_file")]
        #[serde(default)]
        starts: Option<Vec<u64>>,
        /// UTF-8 file listing start VAs (newlines/commas, `#` comments allowed)
        #[arg(long, conflicts_with = "starts")]
        #[serde(skip)]
        starts_file: Option<PathBuf>,
        /// Output mode per entry
        #[arg(long, value_enum, default_value_t = DecompileMode::CLike)]
        mode: DecompileMode,
        /// Include source-linked partial block listing on Partial entries (`--mode c-like` only)
        #[arg(long)]
        #[serde(default)]
        partial: bool,
        /// Maximum blocks allowed in whole-function flow derivation (1..=512)
        #[arg(long, value_parser = clap::value_parser!(usize))]
        #[serde(default)]
        max_blocks: Option<usize>,
        /// Maximum instructions allowed in whole-function flow derivation (1..=2048)
        #[arg(long, value_parser = clap::value_parser!(usize))]
        #[serde(default)]
        max_insns: Option<usize>,
        /// Maximum number of entries to process (1..=16384; default 4096)
        #[arg(long, value_parser = clap::value_parser!(usize))]
        #[serde(default)]
        max_entries: Option<usize>,
        /// Maximum cumulative JSON entry bytes to emit (1..=67108864; default 33554432)
        #[arg(long, value_parser = clap::value_parser!(usize))]
        #[serde(default)]
        max_output_bytes: Option<usize>,
        /// Per-entry soft timeout in milliseconds (0 = none; max 600000)
        #[arg(long, default_value_t = 0)]
        #[serde(default)]
        timeout_ms: u64,
        /// Disable cross-entry shared SummaryStore reuse
        #[arg(long)]
        #[serde(default)]
        no_shared_summaries: bool,
        /// Emit structured `revium.decompile_all/1` JSON output
        #[arg(long)]
        json: bool,
    },
}

pub(crate) fn flow_budget_from_args(
    max_blocks: Option<usize>,
    max_insns: Option<usize>,
) -> Result<revium_analysis::semantics::FlowBudget> {
    if let Some(b) = max_blocks {
        anyhow::ensure!(
            (1..=revium_analysis::semantics::MAX_FLOW_BLOCKS).contains(&b),
            "--max-blocks must be between 1 and {}",
            revium_analysis::semantics::MAX_FLOW_BLOCKS
        );
    }
    if let Some(n) = max_insns {
        anyhow::ensure!(
            (1..=revium_analysis::semantics::MAX_FLOW_INSNS).contains(&n),
            "--max-insns must be between 1 and {}",
            revium_analysis::semantics::MAX_FLOW_INSNS
        );
    }
    let def = revium_analysis::semantics::FlowBudget::default();
    Ok(revium_analysis::semantics::FlowBudget {
        max_blocks: max_blocks.unwrap_or(def.max_blocks),
        max_insns: max_insns.unwrap_or(def.max_insns),
        ..def
    })
}
