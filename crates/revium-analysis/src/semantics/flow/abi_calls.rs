//! Caller-only ABI-contract and R4.18.2 import-bridged `Program` builder.
//!
//! Invoked only after both `Program::build` (zero-call / straight-line leaves)
//! and strict `summary_bridge::build_with_summaries` return `Err`.
//!
//! Soundness guarantees:
//! - Strictly separates `CallProvenance::VerifiedSummary` (R4.17 machine-verified),
//!   `CallProvenance::ExternalAbiImport` (R4.18.2 PLT/GOT/IAT), and
//!   `CallProvenance::UnverifiedInternalAbi` (other direct internal calls).
//! - Clobbers ALL platform-volatile registers (SysV AMD64 or Win64) across any
//!   non-verified call; reading a clobbered volatile register before redefinition
//!   fails closed (`Err`).
//! - Invalidates stack spill forwarding across calls whenever `stack_escaped`
//!   is true (`lea reg, [rsp+off]`).
//! - Rejects calls inside natural loops, indirect unresolved calls, segment
//!   prefixes (`fs:[28h]`), and null traps.
use super::super::int_bridge;
use super::super::ir::{CallProvenance, CallSymbol, CmpPred, FloatPred};
use super::super::sse;
use super::abi_frame::{AbiFramePlan, StackAction};
use super::*;
use crate::Image;
use crate::semantics::{SummaryBudget, SummaryStatus, Value, stack};
use iced_x86::{Code, ConditionCode, Decoder, DecoderOptions, Register};
use std::collections::VecDeque;

#[derive(Clone, Copy)]
enum FlagOrigin {
    Cmp64(Use, Use),
    Cmp32(Use, Use),
    CmpImm64(Use, u64),
    CmpImm32(Use, u32),
    CmpNarrow(Use, Use, super::super::ir::Narrow),
    CmpNarrowImm(Use, u16, super::super::ir::Narrow),
    Test64(Use, Use),
    Test32(Use, Use),
    TestImm64(Use, u64),
    TestImm32(Use, u32),
    TestNarrow(Use, Use, super::super::ir::Narrow),
    TestNarrowImm(Use, u16, super::super::ir::Narrow),
    MaskedZero(Use, u8),
    TestFieldImm {
        base: Use,
        offset: i32,
        bits: u8,
        imm: u64,
    },
    TestFieldReg {
        base: Use,
        offset: i32,
        bits: u8,
        reg: Use,
    },
    BitTestImm32(Use, u8),
    BitTestImm64(Use, u8),
    BitTestReg32(Use, Use),
    BitTestReg64(Use, Use),
    FloatCmp32(Use, Use),
    FloatCmp64(Use, Use),
    FieldReg {
        base: Use,
        offset: i32,
        bits: u8,
        reg: Use,
        mem_lhs: bool,
    },
    IndexedReg {
        base: Use,
        index: Use,
        scale: u8,
        disp: i32,
        bits: u8,
        reg: Use,
        mem_lhs: bool,
    },
}

fn flag_origin_from_expr(expr: Op<Use>) -> Option<FlagOrigin> {
    use Op::*;
    Some(match expr {
        Equal64(a, b)
        | SignedLt64(a, b)
        | SignedLe64(a, b)
        | UnsignedLt64(a, b)
        | UnsignedLe64(a, b)
        | SubSignLtZero64(a, b) => FlagOrigin::Cmp64(a, b),
        Equal32(a, b)
        | SignedLt32(a, b)
        | SignedLe32(a, b)
        | UnsignedLt32(a, b)
        | UnsignedLe32(a, b)
        | SubSignLtZero32(a, b) => FlagOrigin::Cmp32(a, b),
        EqualImm64(a, k)
        | SignedLtImm64(a, k)
        | SignedLeImm64(a, k)
        | UnsignedLtImm64(a, k)
        | UnsignedLeImm64(a, k) => FlagOrigin::CmpImm64(a, k),
        EqualImmediate(a, k)
        | SignedLtImmediate(a, k)
        | SignedLeImmediate(a, k)
        | UnsignedLtImmediate(a, k)
        | UnsignedLeImmediate(a, k) => FlagOrigin::CmpImm32(a, k),
        CompareNarrow(a, b, w) | UnsignedLtNarrow(a, b, w) => FlagOrigin::CmpNarrow(a, b, w),
        CompareNarrowImm(a, k, w) => FlagOrigin::CmpNarrowImm(a, k, w),
        Test64(a, b) => FlagOrigin::Test64(a, b),
        Test32(a, b) => FlagOrigin::Test32(a, b),
        SignLtZero32(a) => FlagOrigin::Test32(a, a),
        SignLtZero64(a) => FlagOrigin::Test64(a, a),
        TestByte(a, b) => FlagOrigin::TestNarrow(a, b, super::super::ir::Narrow::Byte),
        TestImm64(a, k) | TestImm64Sign(a, k) => FlagOrigin::TestImm64(a, k),
        TestImm32(a, k) | TestImm32Sign(a, k) => FlagOrigin::TestImm32(a, k),
        TestNarrow(a, b, w) | TestNarrowSign(a, b, w) => FlagOrigin::TestNarrow(a, b, w),
        TestNarrowImm(a, k, w) | TestNarrowImmSign(a, k, w) => FlagOrigin::TestNarrowImm(a, k, w),
        MaskedZero(a, m) => FlagOrigin::MaskedZero(a, m),
        TestFieldImm {
            base,
            offset,
            bits,
            imm,
            ..
        } => FlagOrigin::TestFieldImm {
            base,
            offset,
            bits,
            imm,
        },
        TestFieldReg {
            base,
            offset,
            bits,
            reg,
            ..
        } => FlagOrigin::TestFieldReg {
            base,
            offset,
            bits,
            reg,
        },
        BitTestImm32(a, bit) => FlagOrigin::BitTestImm32(a, bit),
        BitTestImm64(a, bit) => FlagOrigin::BitTestImm64(a, bit),
        BitTestReg32(a, bit) => FlagOrigin::BitTestReg32(a, bit),
        BitTestReg64(a, bit) => FlagOrigin::BitTestReg64(a, bit),
        FloatCmp32 { lhs, rhs, .. } => FlagOrigin::FloatCmp32(lhs, rhs),
        FloatCmp64 { lhs, rhs, .. } => FlagOrigin::FloatCmp64(lhs, rhs),
        FieldEqualReg {
            base,
            offset,
            bits,
            reg,
            mem_lhs,
            ..
        } => FlagOrigin::FieldReg {
            base,
            offset,
            bits,
            reg,
            mem_lhs,
        },
        IndexedEqualReg {
            base,
            index,
            scale,
            disp,
            bits,
            reg,
            mem_lhs,
            ..
        } => FlagOrigin::IndexedReg {
            base,
            index,
            scale,
            disp,
            bits,
            reg,
            mem_lhs,
        },
        _ => return None,
    })
}

fn materialize_pred(origin: FlagOrigin, pred: CmpPred) -> Option<Op<Use>> {
    use Op::*;
    Some(match origin {
        FlagOrigin::Cmp64(a, b) => match pred {
            CmpPred::Eq => Equal64(a, b),
            CmpPred::SignedLt => SignedLt64(a, b),
            CmpPred::SignedLe => SignedLe64(a, b),
            CmpPred::UnsignedLt => UnsignedLt64(a, b),
            CmpPred::UnsignedLe => UnsignedLe64(a, b),
            CmpPred::SubSignNeg => SubSignLtZero64(a, b),
        },
        FlagOrigin::Cmp32(a, b) => match pred {
            CmpPred::Eq => Equal32(a, b),
            CmpPred::SignedLt => SignedLt32(a, b),
            CmpPred::SignedLe => SignedLe32(a, b),
            CmpPred::UnsignedLt => UnsignedLt32(a, b),
            CmpPred::UnsignedLe => UnsignedLe32(a, b),
            CmpPred::SubSignNeg => SubSignLtZero32(a, b),
        },
        FlagOrigin::CmpImm64(a, k) => match pred {
            CmpPred::Eq => EqualImm64(a, k),
            CmpPred::SignedLt => SignedLtImm64(a, k),
            CmpPred::SignedLe => SignedLeImm64(a, k),
            CmpPred::UnsignedLt => UnsignedLtImm64(a, k),
            CmpPred::UnsignedLe => UnsignedLeImm64(a, k),
            CmpPred::SubSignNeg => return None,
        },
        FlagOrigin::CmpImm32(a, k) => match pred {
            CmpPred::Eq => EqualImmediate(a, k),
            CmpPred::SignedLt => SignedLtImmediate(a, k),
            CmpPred::SignedLe => SignedLeImmediate(a, k),
            CmpPred::UnsignedLt => UnsignedLtImmediate(a, k),
            CmpPred::UnsignedLe => UnsignedLeImmediate(a, k),
            CmpPred::SubSignNeg => return None,
        },
        FlagOrigin::CmpNarrow(a, b, w) => match pred {
            CmpPred::Eq => CompareNarrow(a, b, w),
            CmpPred::UnsignedLt => UnsignedLtNarrow(a, b, w),
            _ => return None,
        },
        FlagOrigin::CmpNarrowImm(a, k, w) => match pred {
            CmpPred::Eq => CompareNarrowImm(a, k, w),
            _ => return None,
        },
        FlagOrigin::Test64(a, b) if a == b => match pred {
            CmpPred::Eq => Test64(a, b),
            CmpPred::SubSignNeg | CmpPred::SignedLt => SignLtZero64(a),
            CmpPred::SignedLe => SignedLeImm64(a, 0),
            _ => return None,
        },
        FlagOrigin::Test32(a, b) if a == b => match pred {
            CmpPred::Eq => Test32(a, b),
            CmpPred::SubSignNeg | CmpPred::SignedLt => SignLtZero32(a),
            CmpPred::SignedLe => SignedLeImmediate(a, 0),
            _ => return None,
        },
        FlagOrigin::Test64(..) | FlagOrigin::Test32(..) => return None,
        FlagOrigin::TestImm64(a, k) => match pred {
            CmpPred::Eq => TestImm64(a, k),
            CmpPred::SubSignNeg | CmpPred::SignedLt => TestImm64Sign(a, k),
            _ => return None,
        },
        FlagOrigin::TestImm32(a, k) => match pred {
            CmpPred::Eq => TestImm32(a, k),
            CmpPred::SubSignNeg | CmpPred::SignedLt => TestImm32Sign(a, k),
            _ => return None,
        },
        FlagOrigin::TestNarrow(a, b, w) => match pred {
            CmpPred::Eq => TestNarrow(a, b, w),
            CmpPred::SubSignNeg | CmpPred::SignedLt => TestNarrowSign(a, b, w),
            _ => return None,
        },
        FlagOrigin::TestNarrowImm(a, k, w) => match pred {
            CmpPred::Eq => TestNarrowImm(a, k, w),
            CmpPred::SubSignNeg | CmpPred::SignedLt => TestNarrowImmSign(a, k, w),
            _ => return None,
        },
        FlagOrigin::MaskedZero(a, m) => match pred {
            CmpPred::Eq => MaskedZero(a, m),
            CmpPred::SubSignNeg | CmpPred::SignedLt => {
                TestNarrowImmSign(a, u16::from(m), super::super::ir::Narrow::Byte)
            }
            _ => return None,
        },
        FlagOrigin::TestFieldImm {
            base,
            offset,
            bits,
            imm,
        } => match pred {
            CmpPred::Eq => TestFieldImm {
                base,
                offset,
                bits,
                imm,
                sign: false,
            },
            CmpPred::SubSignNeg | CmpPred::SignedLt => TestFieldImm {
                base,
                offset,
                bits,
                imm,
                sign: true,
            },
            _ => return None,
        },
        FlagOrigin::TestFieldReg {
            base,
            offset,
            bits,
            reg,
        } => match pred {
            CmpPred::Eq => TestFieldReg {
                base,
                offset,
                bits,
                reg,
                sign: false,
            },
            CmpPred::SubSignNeg | CmpPred::SignedLt => TestFieldReg {
                base,
                offset,
                bits,
                reg,
                sign: true,
            },
            _ => return None,
        },
        FlagOrigin::BitTestImm32(a, bit) => match pred {
            CmpPred::UnsignedLt => BitTestImm32(a, bit),
            _ => return None,
        },
        FlagOrigin::BitTestImm64(a, bit) => match pred {
            CmpPred::UnsignedLt => BitTestImm64(a, bit),
            _ => return None,
        },
        FlagOrigin::BitTestReg32(a, bit) => match pred {
            CmpPred::UnsignedLt => BitTestReg32(a, bit),
            _ => return None,
        },
        FlagOrigin::BitTestReg64(a, bit) => match pred {
            CmpPred::UnsignedLt => BitTestReg64(a, bit),
            _ => return None,
        },
        FlagOrigin::FloatCmp32(..) | FlagOrigin::FloatCmp64(..) => return None,
        FlagOrigin::FieldReg {
            base,
            offset,
            bits,
            reg,
            mem_lhs,
        } => FieldEqualReg {
            base,
            offset,
            bits,
            reg,
            mem_lhs,
            cmp: pred,
        },
        FlagOrigin::IndexedReg {
            base,
            index,
            scale,
            disp,
            bits,
            reg,
            mem_lhs,
        } => IndexedEqualReg {
            base,
            index,
            scale,
            disp,
            bits,
            reg,
            mem_lhs,
            cmp: pred,
        },
    })
}

fn materialize_fp_pred(origin: FlagOrigin, pred: FloatPred) -> Option<Op<Use>> {
    match origin {
        FlagOrigin::FloatCmp32(lhs, rhs) => Some(Op::FloatCmp32 { pred, lhs, rhs }),
        FlagOrigin::FloatCmp64(lhs, rhs) => Some(Op::FloatCmp64 { pred, lhs, rhs }),
        _ => None,
    }
}

/// Volatile (caller-saved) register bitmasks (bit `i` = `Slot(i)`).
/// SysV AMD64: rax(0), rcx(1), rdx(2), rsi(6), rdi(7), r8(8), r9(9), r10(10), r11(11).
const SYSV_VOLATILE_MASK: u16 = (1 << 0)
    | (1 << 1)
    | (1 << 2)
    | (1 << 6)
    | (1 << 7)
    | (1 << 8)
    | (1 << 9)
    | (1 << 10)
    | (1 << 11);
/// Win64: rax(0), rcx(1), rdx(2), r8(8), r9(9), r10(10), r11(11).
const WIN64_VOLATILE_MASK: u16 =
    (1 << 0) | (1 << 1) | (1 << 2) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11);

const SYSV_ARGS: [u8; 6] = [7, 6, 2, 1, 8, 9];
const WIN64_ARGS: [u8; 4] = [1, 2, 8, 9];

fn volatile_mask(pe: bool) -> u16 {
    if pe {
        WIN64_VOLATILE_MASK
    } else {
        SYSV_VOLATILE_MASK
    }
}

fn abi_arg_slots(pe: bool) -> &'static [u8] {
    if pe { &WIN64_ARGS } else { &SYSV_ARGS }
}

struct ResolvedCall {
    target: u64,
    provenance: CallProvenance,
    import_name: Option<CallSymbol>,
    clobbered_mask: u16,
    required_input_mask: u16,
    wide_return: bool,
    arg_count: u8,
    wide_args: u8,
}

/// Extract R4.18.2 import maps:
/// - `plt_thunks`: PLT stub VA -> clean import name (e.g. `"free"`).
/// - `import_slots`: GOT/IAT slot VA -> clean import name (e.g. `"realloc"`, `"GetTickCount"`).
pub(crate) fn import_maps(image: &Image<'_>) -> (Map<u64, String>, Map<u64, String>) {
    let mut plt_thunks = Map::new();
    let mut import_slots = Map::new();
    if let Ok(report) = image.symbols_report() {
        for imp in &report.imports {
            let raw_name = imp
                .name
                .as_deref()
                .map(|s| s.strip_suffix("@plt").unwrap_or(s).to_owned())
                .unwrap_or_else(|| {
                    if let Some(ord) = imp.ordinal {
                        format!("ord_{ord}")
                    } else {
                        format!("import_{:x}", imp.slot_va)
                    }
                });
            if let Some(tva) = imp.thunk_va {
                plt_thunks.insert(tva, raw_name.clone());
            }
            if imp.slot_va != 0 {
                import_slots.insert(imp.slot_va, raw_name);
            }
        }
    }
    (plt_thunks, import_slots)
}

#[allow(dead_code)]
pub(super) fn build_abi_program(image: &Image<'_>, graph: &Structure) -> Result<Program> {
    build_abi_program_budget_cancellable(image, graph, FlowBudget::default(), &|| false)
}

pub(super) fn build_abi_program_budget_cancellable(
    image: &Image<'_>,
    graph: &Structure,
    budget: FlowBudget,
    cancelled: &dyn Fn() -> bool,
) -> Result<Program> {
    let budget = budget.clamped();
    if cancelled() {
        return Err(diagnostics::stop_no_site("analysis cancelled"));
    }
    let pe = image.header.is_none();
    let boundaries = crate::functions::BoundaryIndex::from_image(image);
    let mut prover = crate::functions::ReturnabilityProver::new(image, &boundaries);
    let plt_thunks = boundaries.plt_thunks();
    let import_slots = boundaries.import_slots();
    let block_map: Map<u64, &crate::structure::Block> =
        graph.blocks.iter().map(|b| (b.start, b)).collect();

    // 1. Collect caller-only blocks (stopping at proven noreturn calls, hardware traps,
    //    and verified PLT/GOT/IAT/sibling tail-calls while including cold fragments).
    let mut caller_set = Set::new();
    let mut switches: Map<u64, (switch_lower::LoweredSwitch, bool)> = Map::new();
    let mut tail_vas = Set::new();
    let mut noreturn_vas = Set::new();
    let mut trap_vas = Set::new();
    let mut tail_targets = Set::new();
    let mut queue = VecDeque::from([graph.root]);
    let mut total_insns = 0usize;

    while let Some(va) = queue.pop_front() {
        if caller_set.len() % 64 == 0 && cancelled() {
            return Err(diagnostics::stop_no_site("analysis cancelled"));
        }
        if !caller_set.insert(va) {
            continue;
        }
        let b = block_map
            .get(&va)
            .ok_or_else(|| diagnostics::stop_at(va, "missing caller block"))?;
        let count = graph.lines.range(b.start..=b.last).count();
        total_insns += count;
        if caller_set.len() > budget.max_blocks || total_insns > budget.max_insns {
            return Err(diagnostics::stop_at(
                va,
                format!(
                    "region exceeds {} blocks or {} instructions",
                    budget.max_blocks, budget.max_insns
                ),
            ));
        }
        if let Some((&gap_va, _)) = graph.gaps.range(b.start..=b.last).next() {
            return Err(diagnostics::stop_at(gap_va, "missing target in caller"));
        }

        let block_vas: Vec<u64> = graph
            .lines
            .range(b.start..=b.last)
            .map(|(&va, _)| va)
            .collect();
        let sw = if !graph.jump_tables.is_empty() {
            switch_lower::match_block_switch(
                graph,
                b.start,
                &block_vas,
                budget.max_jump_table_cases,
            )
        } else {
            None
        };
        if let Some(sw) = sw {
            let edges: Vec<_> = graph
                .outgoing(b.last)
                .filter(|e| e.kind != Kind::Data)
                .map(|e| (e.kind, e.to))
                .collect();
            let case_targets: Set<u64> = sw.cases.iter().map(|&(_, dst)| dst).collect();
            let mut allowed = case_targets.clone();
            allowed.insert(sw.default);
            if edges
                .iter()
                .any(|&(k, to)| k != Kind::Jump || to.is_none_or(|dst| !allowed.contains(&dst)))
                || !case_targets
                    .iter()
                    .all(|&dst| edges.contains(&(Kind::Jump, Some(dst))))
            {
                return Err(diagnostics::stop_at(
                    b.last,
                    "switch edges disagree with verified jump table",
                ));
            }
            let default_edge = edges.contains(&(Kind::Jump, Some(sw.default)))
                && !case_targets.contains(&sw.default);
            queue.push_back(sw.default);
            for &(_, dst) in &sw.cases {
                queue.push_back(dst);
            }
            switches.insert(va, (sw, default_edge));
            continue;
        }

        let last_line = &graph.lines[&b.last];
        let last_ins =
            Decoder::with_ip(64, &last_line.bytes, b.last, DecoderOptions::NONE).decode();
        if last_ins.is_invalid() {
            return Err(diagnostics::stop_at(b.last, "invalid terminator"));
        }

        // Architectural hardware trap (`ud2`, Win64 `int 0x29`).
        if crate::functions::is_hardware_trap(&last_ins, pe) {
            trap_vas.insert(b.last);
            continue;
        }
        // Ambiguous stop (`int3`, `hlt`) — fail closed immediately.
        if let Some(ambig) = crate::functions::is_ambiguous_stop(&last_ins) {
            return Err(diagnostics::stop_at(b.last, ambig));
        }

        // Check for cold fragment vs direct PLT/GOT/sibling tail-jump.
        // Always derive `is_cold` from `BoundaryIndex` (never trust serialized `graph.boundaries`).
        if matches!(last_ins.code(), Code::Jmp_rel8_64 | Code::Jmp_rel32_64) {
            let dst = last_ins.near_branch_target();
            let is_cold = boundaries
                .classify_cold_fragment(image, graph.root, dst, false)
                .is_some();
            if is_cold {
                queue.push_back(dst);
                continue;
            }
            if plt_thunks.contains_key(&dst)
                || boundaries.got_stub_import(image, dst).is_some()
                || is_got_tail_stub(graph, &block_map, dst, import_slots).is_some()
                || boundaries
                    .is_verified_sibling_entry(graph.root, dst)
                    .is_some()
            {
                let (ret, _) = prover.prove_direct_target(dst);
                tail_vas.insert(b.last);
                tail_targets.insert(dst);
                if matches!(
                    ret,
                    crate::functions::Returnability::ImportedKnownAbiNoReturn
                        | crate::functions::Returnability::ProvenBodyNoReturn
                ) {
                    noreturn_vas.insert(b.last);
                }
                continue;
            }
            queue.push_back(dst);
            continue;
        }
        if last_ins.code() == Code::Jmp_rm64
            && last_ins.memory_base() == Register::RIP
            && last_ins.memory_index() == Register::None
            && import_slots.contains_key(&last_ins.ip_rel_memory_address())
        {
            let slot = last_ins.ip_rel_memory_address();
            tail_vas.insert(b.last);
            if let Some((_, crate::functions::Returnability::ImportedKnownAbiNoReturn)) =
                prover.prove_import_slot(slot)
            {
                noreturn_vas.insert(b.last);
            }
            continue;
        }
        if last_ins.code() == Code::Retnq {
            continue;
        }
        if last_ins.code() == Code::Call_rel32_64 {
            let dst = last_ins.near_branch_target();
            let (ret, _) = prover.prove_direct_target(dst);
            if matches!(
                ret,
                crate::functions::Returnability::ImportedKnownAbiNoReturn
                    | crate::functions::Returnability::ProvenBodyNoReturn
            ) {
                noreturn_vas.insert(b.last);
                continue;
            }
            let resume = b
                .last
                .checked_add(last_line.bytes.len() as u64)
                .ok_or_else(|| diagnostics::stop_at(b.last, "call continuation overflow"))?;
            if !block_map.contains_key(&resume)
                && graph
                    .boundaries
                    .get(&b.last)
                    .is_some_and(|n| n.kind == crate::structure::BoundaryKind::AmbiguousExit)
            {
                return Err(diagnostics::stop_at(
                    b.last,
                    "uncertain call continuation crosses function boundary",
                ));
            }
            queue.push_back(resume);
            continue;
        }
        if last_ins.code() == Code::Call_rm64
            && last_ins.memory_base() == Register::RIP
            && last_ins.memory_index() == Register::None
            && import_slots.contains_key(&last_ins.ip_rel_memory_address())
        {
            let slot = last_ins.ip_rel_memory_address();
            if let Some((_, crate::functions::Returnability::ImportedKnownAbiNoReturn)) =
                prover.prove_import_slot(slot)
            {
                noreturn_vas.insert(b.last);
                continue;
            }
            let resume = b
                .last
                .checked_add(last_line.bytes.len() as u64)
                .ok_or_else(|| diagnostics::stop_at(b.last, "call continuation overflow"))?;
            if !block_map.contains_key(&resume)
                && graph
                    .boundaries
                    .get(&b.last)
                    .is_some_and(|n| n.kind == crate::structure::BoundaryKind::AmbiguousExit)
            {
                return Err(diagnostics::stop_at(
                    b.last,
                    "uncertain call continuation crosses function boundary",
                ));
            }
            queue.push_back(resume);
            continue;
        }
        for edge in graph.outgoing(b.last) {
            if matches!(edge.kind, Kind::Data | Kind::Call) {
                continue;
            }
            let dst = edge
                .to
                .ok_or_else(|| diagnostics::stop_at(b.last, "unresolved caller edge"))?;
            queue.push_back(dst);
        }
    }
    if let Some(&target) = tail_targets.iter().find(|t| caller_set.contains(t)) {
        return Err(diagnostics::stop_at(
            target,
            "tail-call target is also reachable inside caller",
        ));
    }

    // 2. Analyze caller-only ABI frame (balanced saves/restores + stack escape check).
    let frame = AbiFramePlan::analyze(graph, &caller_set, &tail_vas, &noreturn_vas, &trap_vas, pe);
    if !frame.balanced {
        let reason = frame
            .stop_reason
            .unwrap_or_else(|| "unbalanced caller frame".to_string());
        return Err(match frame.stop_site {
            Some(va) => diagnostics::stop_at(va, reason),
            None => diagnostics::stop_no_site(reason),
        });
    }
    fp_abi::check_xmm_callee_saves(graph, &caller_set, pe)?;

    // 3. Lift caller-only blocks using the normalized ABI frame plan.
    // Track single-block standalone `jcc` continuations (e.g. `cmp; jb; je` or `js; jg; jle`)
    // preserving their exact `ConditionCode` to materialize a fresh typed predicate.
    let mut traces = Map::new();
    let mut inherited_jcc: Map<u64, (Span, ConditionCode, u64, u64)> = Map::new();
    let mut call_targets = Set::new();
    for (lift_idx, &va) in caller_set.iter().enumerate() {
        if lift_idx.is_multiple_of(64) && cancelled() {
            return Err(diagnostics::stop_no_site("analysis cancelled"));
        }
        let block = block_map[&va];
        if block.start == block.last && !switches.contains_key(&va) {
            let line = &graph.lines[&block.start];
            let ins = Decoder::with_ip(64, &line.bytes, line.va, DecoderOptions::NONE).decode();
            if ins.is_jcc_short_or_near() {
                let cc = ins.condition_code();
                if int_bridge::cc_to_pred(cc).is_none() && sse::ucomi_cc_to_pred(cc).is_none() {
                    return Err(diagnostics::stop_at(
                        line.va,
                        format!("unsupported inherited jcc condition at {:#x}", line.va),
                    ));
                }
                inherited_jcc.insert(
                    va,
                    (
                        Span {
                            va: line.va,
                            file: line.file,
                            len: line.bytes.len() as u8,
                        },
                        cc,
                        ins.near_branch_target(),
                        ins.next_ip(),
                    ),
                );
                continue;
            }
        }
        let skip_vas = switches.get(&va).map(|(sw, _)| &sw.dispatch_vas);
        let trace = diagnostics::at_site(
            lift_caller_block(
                image,
                graph,
                block,
                &frame,
                import_slots,
                &tail_vas,
                skip_vas,
                pe,
            ),
            va,
        )?;
        if !trace.valid() {
            return Err(diagnostics::stop_at(va, "invalid caller trace"));
        }
        for step in &trace.steps {
            if matches!(step.raw, Op::Opaque(_)) {
                return Err(diagnostics::stop_at(
                    step.source.va,
                    format!("opaque effect at {:#x}", step.source.va),
                ));
            }
            if let Op::DirectCall(t) = step.raw {
                if caller_set.contains(&t) {
                    return Err(diagnostics::stop_at(
                        step.source.va,
                        format!("direct recursive call at {:#x}", step.source.va),
                    ));
                }
                call_targets.insert(t);
            }
        }
        traces.insert(va, trace);
    }

    // 4. Build caller-only predecessor/successor maps and check cycles.
    let mut parents: Map<u64, Set<u64>> = caller_set.iter().map(|&va| (va, Set::new())).collect();
    let mut children: Map<u64, Vec<u64>> = Map::new();
    for &va in &caller_set {
        let b = block_map[&va];
        let succs = if let Some((sw, default_edge)) = switches.get(&va) {
            let mut out = Vec::with_capacity(sw.cases.len() + usize::from(*default_edge));
            for &(_, dst) in &sw.cases {
                if !out.contains(&dst) {
                    out.push(dst);
                }
            }
            if *default_edge && !out.contains(&sw.default) {
                out.push(sw.default);
            }
            out
        } else if let Some(&(_, _, taken, other)) = inherited_jcc.get(&va) {
            if taken == other {
                return Err(diagnostics::stop_at(
                    va,
                    "both guarded edges target the same block",
                ));
            }
            vec![taken, other]
        } else {
            let last = traces[&va]
                .steps
                .last()
                .ok_or_else(|| diagnostics::stop_at(va, "empty trace"))?;
            match last.raw {
                Op::DirectCall(_) | Op::ImportCallSlot { .. } => {
                    if noreturn_vas.contains(&b.last) {
                        vec![]
                    } else {
                        vec![last.source.va + u64::from(last.source.len)]
                    }
                }
                Op::Return | Op::ImportTailSlot { .. } | Op::Trap => vec![],
                Op::Jump(dst) => {
                    if tail_vas.contains(&b.last) {
                        vec![]
                    } else {
                        vec![dst]
                    }
                }
                Op::Branch { taken, other, .. }
                | Op::CmpBranch { taken, other, .. }
                | Op::CarryBranch { taken, other, .. }
                | Op::FloatCmpBranch { taken, other, .. }
                | Op::BorrowBranch { taken, other, .. }
                | Op::OverflowBranch { taken, other, .. }
                | Op::ResultBranch { taken, other, .. }
                | Op::ResultBranch64 { taken, other, .. }
                | Op::SignBranch64 { taken, other, .. } => {
                    if taken == other {
                        return Err(diagnostics::stop_at(
                            last.source.va,
                            "both guarded edges target the same block",
                        ));
                    }
                    vec![taken, other]
                }
                _ => vec![b.last + u64::from(last.source.len)],
            }
        };
        for &dst in &succs {
            parents
                .get_mut(&dst)
                .ok_or_else(|| diagnostics::stop_at(va, "caller target not a leader"))?
                .insert(va);
        }
        children.insert(va, succs);
    }
    if !parents.get(&graph.root).is_some_and(Set::is_empty) {
        return Err(diagnostics::stop_at(graph.root, "cycle at entry"));
    }
    let cycles =
        cycle::schedule_cancellable(&mut parents, graph.root, budget.max_blocks, cancelled)?;

    // 5. Resolve each direct internal call target (PLT -> VerifiedSummary -> UnverifiedInternalAbi).
    let mut resolved_targets = Map::new();
    for &target in &call_targets {
        let resolved = resolve_direct_target(image, target, pe, plt_thunks);
        resolved_targets.insert(target, resolved);
    }

    // Build per-block call clobber/escape effects and run bounded fixed-point
    // propagation across forward edges AND loop back-edges.
    // Note: `AbiFramePlan::analyze` already enforces exact `FrameState` equality
    // (including zero `sp` drift and balanced saves) across every loop back-edge.
    let mut block_effects: Map<u64, loop_calls::BlockEffect> = Map::new();
    for &va in &caller_set {
        let in_loop = cycles.iter().any(|c| c.members.contains(&va));
        let mut eff = loop_calls::BlockEffect::default();
        if let Some(tr) = traces.get(&va) {
            for step in &tr.steps {
                if in_loop && matches!(step.raw, Op::Frame { .. } | Op::PushArg { .. }) {
                    return Err(diagnostics::stop_at(
                        step.source.va,
                        "frame operation inside loop",
                    ));
                }
                match step.raw {
                    Op::DirectCall(target) => {
                        let info = &resolved_targets[&target];
                        eff.has_call = true;
                        eff.gpr_clobbers |= info.clobbered_mask & !(1u16 << 0);
                        eff.xmm_clobbers |= fp_abi::xmm_clobbered_mask(pe);
                        if info.provenance != CallProvenance::VerifiedSummary {
                            eff.mem_write = true;
                            eff.has_unverified_call = true;
                            if frame.stack_escaped {
                                eff.stack_escape = true;
                            }
                        }
                    }
                    Op::ImportCallSlot { .. } => {
                        eff.has_call = true;
                        eff.has_unverified_call = true;
                        eff.gpr_clobbers |= volatile_mask(pe) & !(1u16 << 0);
                        eff.xmm_clobbers |= fp_abi::xmm_clobbered_mask(pe);
                        eff.mem_write = true;
                        if frame.stack_escaped {
                            eff.stack_escape = true;
                        }
                    }
                    Op::Mul64(..) | Op::Div64(..) | Op::Quotient32(..) => {
                        eff.gpr_clobbers |= 1u16 << 2;
                    }
                    op if op.is_memory_write() => {
                        eff.mem_write = true;
                    }
                    _ => {}
                }
            }
        }
        if let Some((s, _)) = switches.get(&va) {
            eff.gpr_clobbers |= s.clobbered_regs;
        }
        block_effects.insert(va, eff);
    }
    let loop_fp = loop_calls::analyze(
        &caller_set,
        &children,
        &cycles,
        &block_effects,
        budget.max_fixpoint_iters,
    )?;

    // Fail closed if any natural loop containing an unverified ABI call
    // accesses non-stack pointer/field memory (or writable globals) that may
    // alias memory mutated by the call across iterations.
    for c in &cycles {
        if loop_fp
            .by_header
            .get(&c.header)
            .is_some_and(|s| s.has_unverified_call)
        {
            for &m in &c.members {
                if let Some(tr) = traces.get(&m) {
                    for step in &tr.steps {
                        if loop_calls::is_pointer_memory_op(step.raw) {
                            return Err(diagnostics::stop_at(
                                step.source.va,
                                "pointer memory access inside loop with unverified ABI call",
                            ));
                        }
                    }
                }
            }
        }
    }

    let mut written = Map::<u64, Set<u8>>::new();
    for c in &cycles {
        let slots = written.entry(c.header).or_default();
        for start in &c.members {
            if let Some(tr) = traces.get(start) {
                for s in &tr.steps {
                    if let Some(r) = s.destination
                        && r.0 < 16
                    {
                        slots.insert(r.0);
                    }
                    if matches!(s.raw, Op::DirectCall(_) | Op::ImportCallSlot { .. }) {
                        slots.insert(0);
                    }
                    if matches!(s.raw, Op::Mul64(..) | Op::Div64(..) | Op::Quotient32(..)) {
                        slots.insert(2);
                    }
                }
            }
            if let Some((s, _)) = switches.get(start) {
                for bit in 0..16u8 {
                    if (s.clobbered_regs & (1u16 << bit)) != 0 {
                        slots.insert(bit);
                    }
                }
            }
        }
    }

    // 6. Emit caller-only SSA nodes with strict clobber and stack-escape tracking.
    let mut todo = Set::from([graph.root]);
    let mut nodes = Vec::new();
    let mut index = Map::new();
    let mut outputs = Map::<u64, [Use; COUNT]>::new();
    let mut clobbered_out = Map::<u64, u16>::new();
    let mut xmm_clobbered_out = Map::<u64, u16>::new();
    let mut flag_out = Map::<u64, Option<Use>>::new();
    let mut flag_origin_out = Map::<u64, Option<FlagOrigin>>::new();
    let mut memory = Map::new();
    let mut bindings = Vec::<Binding>::new();
    let mut used_defs = Set::<usize>::new();

    let mut visited_steps = 0usize;
    while let Some(start) = todo.pop_first() {
        if visited_steps.is_multiple_of(64) && cancelled() {
            return Err(diagnostics::stop_no_site("analysis cancelled"));
        }
        visited_steps += 1;
        let preds = &parents[&start];
        let mut dominators = intersection(preds, &nodes, &index)?;
        dominators.insert(start);
        let mut state: [Use; COUNT] = std::array::from_fn(|i| Use::Input(Slot(i as u8)));
        let mut clobbered: u16 = preds.iter().fold(0u16, |acc, p| {
            acc | clobbered_out.get(p).copied().unwrap_or(0)
        });
        let mut xmm_clobbered: u16 = preds.iter().fold(0u16, |acc, p| {
            acc | xmm_clobbered_out.get(p).copied().unwrap_or(0)
        });
        let mut stack = Slots::merge(preds.iter().map(|p| &memory[p]));
        if let Some(c) = cycles.iter().find(|c| c.header == start) {
            clobbered |= loop_fp.backedge_gpr_clobbers(c);
            xmm_clobbered |= loop_fp.backedge_xmm_clobbers(c);
            if loop_fp.backedge_stack_escaped(c) {
                stack.invalidate_all();
            }
        }
        if let Some(first) = preds.first() {
            state[17..].copy_from_slice(&outputs[first][17..]);
            if preds.len() > 1 {
                for x in 0..16usize {
                    if (xmm_clobbered & (1u16 << x)) != 0 {
                        continue;
                    }
                    let slot = stack::XMM_BASE as usize + x;
                    let first_val = outputs[first][slot];
                    if preds.iter().any(|p| outputs[p][slot] != first_val) {
                        return Err(diagnostics::stop_at(
                            start,
                            "unsupported divergent XMM register merge",
                        ));
                    }
                }
            }
        }
        let mut phis = Vec::new();
        let carried = |i: usize| written.get(&start).is_some_and(|s| s.contains(&(i as u8)));
        for (i, value) in state.iter_mut().enumerate().take(16) {
            if (clobbered & (1u16 << i)) != 0 {
                continue;
            }
            let incoming: Map<_, _> = preds.iter().map(|p| (*p, outputs[p][i])).collect();
            let Some(&first) = incoming.values().next() else {
                continue;
            };
            if !carried(i) && incoming.values().all(|v| *v == first) {
                *value = first;
                continue;
            }
            let ty = |v: &Use| match v {
                Use::Input(_) => Type::Wide64,
                Use::Def(id) => bindings[*id].ty,
            };
            let chosen_ty = ty(&first);
            let all_same = incoming.values().all(|v| ty(v) == chosen_ty);
            let final_ty = if all_same {
                chosen_ty
            } else if incoming
                .values()
                .all(|v| matches!(ty(v), Type::Word32 | Type::Wide64))
            {
                Type::Wide64
            } else {
                return Err(diagnostics::stop_at(start, "incompatible join types"));
            };
            if written.contains_key(&start) && !matches!(final_ty, Type::Word32 | Type::Wide64) {
                return Err(diagnostics::stop_at(
                    start,
                    "unsupported address recurrence",
                ));
            }
            let output = Binding {
                id: bindings.len(),
                slot: Slot(i as u8),
                ty: final_ty,
            };
            *value = Use::Def(output.id);
            bindings.push(output);
            for v in incoming.values() {
                if let Use::Def(id) = *v {
                    used_defs.insert(id);
                }
            }
            phis.push(Phi { output, incoming });
        }

        let mut flag = if preds.len() == 1 {
            flag_out.get(preds.first().unwrap()).copied().flatten()
        } else {
            None
        };
        let mut flag_origin = if preds.len() == 1 {
            flag_origin_out
                .get(preds.first().unwrap())
                .copied()
                .flatten()
        } else {
            None
        };
        if let Some(&(jcc_span, cc, taken, other)) = inherited_jcc.get(&start) {
            let origin = flag_origin.ok_or_else(|| {
                diagnostics::stop_at(jcc_span.va, "unknown inherited branch condition")
            })?;
            let (expr, on_true) = if matches!(
                origin,
                FlagOrigin::FloatCmp32(..) | FlagOrigin::FloatCmp64(..)
            ) {
                let (pred, on_true) = sse::ucomi_cc_to_pred(cc).ok_or_else(|| {
                    diagnostics::stop_at(jcc_span.va, "unsupported inherited float condition")
                })?;
                let expr = materialize_fp_pred(origin, pred).ok_or_else(|| {
                    diagnostics::stop_at(jcc_span.va, "cannot materialize float branch predicate")
                })?;
                (expr, on_true)
            } else {
                let (pred, on_true) = int_bridge::cc_to_pred(cc).ok_or_else(|| {
                    diagnostics::stop_at(jcc_span.va, "unsupported inherited branch condition")
                })?;
                let expr = materialize_pred(origin, pred).ok_or_else(|| {
                    diagnostics::stop_at(
                        jcc_span.va,
                        "cannot materialize inherited branch predicate",
                    )
                })?;
                (expr, on_true)
            };
            let output = Binding {
                id: bindings.len(),
                slot: ZF,
                ty: diagnostics::at_site(infer(expr), jcc_span.va)?,
            };
            bindings.push(output);
            let cond = Use::Def(output.id);
            let (yes, no) = if on_true {
                (taken, other)
            } else {
                (other, taken)
            };
            index.insert(start, nodes.len());
            outputs.insert(start, state);
            clobbered_out.insert(start, clobbered);
            xmm_clobbered_out.insert(start, xmm_clobbered);
            flag_out.insert(start, Some(cond));
            flag_origin_out.insert(start, Some(origin));
            memory.insert(start, stack);
            nodes.push(Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start,
                dominators,
                phis,
                body: vec![Assign {
                    output,
                    source: jcc_span,
                    expr,
                }],
                exit: Exit::If {
                    condition: cond,
                    yes,
                    no,
                },
                end: jcc_span,
            });
            for &next in &children[&start] {
                if !index.contains_key(&next)
                    && parents[&next].iter().all(|p| index.contains_key(p))
                {
                    todo.insert(next);
                }
            }
            continue;
        }
        let mut body: Vec<Assign> = Vec::new();
        let mut marker = None;
        let mut frame_rows = Vec::new();
        let mut padding = Vec::new();
        let trace = &traces[&start];
        let sw = switches.get(&start);
        let end = sw.map(|(s, _)| s.source).unwrap_or(
            trace
                .steps
                .last()
                .ok_or_else(|| diagnostics::stop_at(start, "missing terminator"))?
                .source,
        );
        let mut exit = None;

        for step in &trace.steps {
            diagnostics::at_site(
                (|| -> Result<()> {
                    match step.raw {
                        Op::Frame { action, after, .. } => {
                            ensure!(
                                !cycles.iter().any(|c| c.members.contains(&start)),
                                "frame operation inside loop"
                            );
                            match action {
                                super::super::FrameOp::Release => stack.invalidate_below(after),
                                super::super::FrameOp::Restore(r) => {
                                    if r < 16 {
                                        clobbered |= 1u16 << r;
                                    }
                                }
                                super::super::FrameOp::PopScratch(r) => {
                                    stack.invalidate_below(after);
                                    if r < 16 {
                                        clobbered |= 1u16 << r;
                                    }
                                }
                                _ => {}
                            }
                            flag = None;
                            flag_origin = None;
                            frame_rows.push((step.source, action, after));
                        }
                        Op::Padding => padding.push(step.source),
                        Op::EntryMarker => marker = Some(step.source),
                        Op::DirectCall(target) => {
                            let is_nr = noreturn_vas.contains(&step.source.va);
                            let resume = step.source.va + u64::from(step.source.len);
                            let info = &resolved_targets[&target];
                            let mut expr = build_abi_call_expr(
                                info,
                                false,
                                is_nr,
                                pe,
                                &state,
                                clobbered,
                                xmm_clobbered,
                                &bindings,
                            )?;
                            if !is_nr
                                && info.provenance != CallProvenance::VerifiedSummary
                                && let Op::AbiCall { fp_return, .. } = &mut expr
                                && fp_return.is_none()
                            {
                                *fp_return = infer_fp_return_from_resume(&traces, resume);
                            }
                            if matches!(
                                expr,
                                Op::AbiCall {
                                    fp_return: Some(_),
                                    ..
                                }
                            ) && cycles.iter().any(|c| c.members.contains(&start))
                            {
                                bail!("unsupported XMM write in loop");
                            }
                            let (ret_slot, next_clob, next_xmm_clob) = match expr {
                                Op::AbiCall {
                                    fp_return,
                                    xmm_clobbered_mask,
                                    ..
                                } if fp_return.is_some() => (
                                    Slot(stack::XMM_BASE),
                                    clobbered | info.clobbered_mask,
                                    (xmm_clobbered | xmm_clobbered_mask) & !(1u16 << 0),
                                ),
                                Op::AbiCall {
                                    xmm_clobbered_mask, ..
                                } => (
                                    Slot(0),
                                    (clobbered | info.clobbered_mask) & !(1u16 << 0),
                                    xmm_clobbered | xmm_clobbered_mask,
                                ),
                                _ => unreachable!(),
                            };
                            let output = Binding {
                                id: bindings.len(),
                                slot: ret_slot,
                                ty: infer(expr)?,
                            };
                            bindings.push(output);
                            expr.map(|v| {
                                if let Use::Def(id) = v {
                                    used_defs.insert(id);
                                }
                            });
                            body.push(Assign {
                                output,
                                source: step.source,
                                expr,
                            });
                            state[ret_slot.0 as usize] = Use::Def(output.id);
                            clobbered = next_clob;
                            xmm_clobbered = next_xmm_clob;
                            flag = None;
                            flag_origin = None;
                            if frame.stack_escaped
                                && info.provenance != CallProvenance::VerifiedSummary
                            {
                                stack.invalidate_all();
                            }
                            exit = Some(if is_nr {
                                Exit::NoReturn
                            } else {
                                Exit::Next(resume)
                            });
                        }
                        Op::ImportCallSlot {
                            slot_va,
                            import_name,
                        } => {
                            let is_nr = noreturn_vas.contains(&step.source.va);
                            let resume = step.source.va + u64::from(step.source.len);
                            let info = ResolvedCall {
                                target: slot_va,
                                provenance: CallProvenance::ExternalAbiImport,
                                import_name: Some(import_name),
                                clobbered_mask: volatile_mask(pe),
                                required_input_mask: 0,
                                wide_return: true,
                                arg_count: abi_arg_slots(pe).len() as u8,
                                wide_args: 0x3f,
                            };
                            let mut expr = build_abi_call_expr(
                                &info,
                                false,
                                is_nr,
                                pe,
                                &state,
                                clobbered,
                                xmm_clobbered,
                                &bindings,
                            )?;
                            if !is_nr
                                && info.provenance != CallProvenance::VerifiedSummary
                                && let Op::AbiCall { fp_return, .. } = &mut expr
                                && fp_return.is_none()
                            {
                                *fp_return = infer_fp_return_from_resume(&traces, resume);
                            }
                            if matches!(
                                expr,
                                Op::AbiCall {
                                    fp_return: Some(_),
                                    ..
                                }
                            ) && cycles.iter().any(|c| c.members.contains(&start))
                            {
                                bail!("unsupported XMM write in loop");
                            }
                            let (ret_slot, next_clob, next_xmm_clob) = match expr {
                                Op::AbiCall {
                                    fp_return,
                                    xmm_clobbered_mask,
                                    ..
                                } if fp_return.is_some() => (
                                    Slot(stack::XMM_BASE),
                                    clobbered | info.clobbered_mask,
                                    (xmm_clobbered | xmm_clobbered_mask) & !(1u16 << 0),
                                ),
                                Op::AbiCall {
                                    xmm_clobbered_mask, ..
                                } => (
                                    Slot(0),
                                    (clobbered | info.clobbered_mask) & !(1u16 << 0),
                                    xmm_clobbered | xmm_clobbered_mask,
                                ),
                                _ => unreachable!(),
                            };
                            let output = Binding {
                                id: bindings.len(),
                                slot: ret_slot,
                                ty: infer(expr)?,
                            };
                            bindings.push(output);
                            expr.map(|v| {
                                if let Use::Def(id) = v {
                                    used_defs.insert(id);
                                }
                            });
                            body.push(Assign {
                                output,
                                source: step.source,
                                expr,
                            });
                            state[ret_slot.0 as usize] = Use::Def(output.id);
                            clobbered = next_clob;
                            xmm_clobbered = next_xmm_clob;
                            flag = None;
                            flag_origin = None;
                            if frame.stack_escaped {
                                stack.invalidate_all();
                            }
                            exit = Some(if is_nr {
                                Exit::NoReturn
                            } else {
                                Exit::Next(resume)
                            });
                        }
                        Op::ImportTailSlot {
                            slot_va,
                            import_name,
                        } => {
                            let is_nr = noreturn_vas.contains(&step.source.va);
                            let info = ResolvedCall {
                                target: slot_va,
                                provenance: CallProvenance::ExternalAbiImport,
                                import_name: Some(import_name),
                                clobbered_mask: volatile_mask(pe),
                                required_input_mask: 0,
                                wide_return: true,
                                arg_count: abi_arg_slots(pe).len() as u8,
                                wide_args: 0x3f,
                            };
                            let expr = build_abi_call_expr(
                                &info,
                                true,
                                is_nr,
                                pe,
                                &state,
                                clobbered,
                                xmm_clobbered,
                                &bindings,
                            )?;
                            let ret_slot = match expr {
                                Op::AbiCall { fp_return, .. } if fp_return.is_some() => {
                                    Slot(stack::XMM_BASE)
                                }
                                _ => Slot(0),
                            };
                            let output = Binding {
                                id: bindings.len(),
                                slot: ret_slot,
                                ty: infer(expr)?,
                            };
                            bindings.push(output);
                            expr.map(|v| {
                                if let Use::Def(id) = v {
                                    used_defs.insert(id);
                                }
                            });
                            body.push(Assign {
                                output,
                                source: step.source,
                                expr,
                            });
                            exit = Some(if is_nr {
                                Exit::NoReturn
                            } else {
                                Exit::Return(Some(Use::Def(output.id)))
                            });
                        }
                        Op::Jump(dst) if tail_vas.contains(&step.source.va) => {
                            let is_nr = noreturn_vas.contains(&step.source.va);
                            let info = if let Some(name) = plt_thunks
                                .get(&dst)
                                .cloned()
                                .or_else(|| boundaries.got_stub_import(image, dst).map(|(_, n)| n))
                                .or_else(|| is_got_tail_stub(graph, &block_map, dst, import_slots))
                            {
                                ResolvedCall {
                                    target: dst,
                                    provenance: CallProvenance::ExternalAbiImport,
                                    import_name: Some(CallSymbol::new(&name)),
                                    clobbered_mask: volatile_mask(pe),
                                    required_input_mask: 0,
                                    wide_return: true,
                                    arg_count: abi_arg_slots(pe).len() as u8,
                                    wide_args: 0x3f,
                                }
                            } else {
                                resolve_direct_target(image, dst, pe, plt_thunks)
                            };
                            let expr = build_abi_call_expr(
                                &info,
                                true,
                                is_nr,
                                pe,
                                &state,
                                clobbered,
                                xmm_clobbered,
                                &bindings,
                            )?;
                            let ret_slot = match expr {
                                Op::AbiCall { fp_return, .. } if fp_return.is_some() => {
                                    Slot(stack::XMM_BASE)
                                }
                                _ => Slot(0),
                            };
                            let output = Binding {
                                id: bindings.len(),
                                slot: ret_slot,
                                ty: infer(expr)?,
                            };
                            bindings.push(output);
                            expr.map(|v| {
                                if let Use::Def(id) = v {
                                    used_defs.insert(id);
                                }
                            });
                            body.push(Assign {
                                output,
                                source: step.source,
                                expr,
                            });
                            exit = Some(if is_nr {
                                Exit::NoReturn
                            } else {
                                Exit::Return(Some(Use::Def(output.id)))
                            });
                        }
                        Op::Jump(dst) => exit = Some(Exit::Next(dst)),
                        Op::Trap => exit = Some(Exit::Trap),
                        Op::Return => {
                            let gpr_live =
                                !matches!(state[0], Use::Input(_)) && (clobbered & 1) == 0;
                            let xmm_live =
                                !matches!(state[stack::XMM_BASE as usize], Use::Input(_))
                                    && (xmm_clobbered & 1) == 0;
                            let gpr_consumed =
                                matches!(state[0], Use::Def(id) if used_defs.contains(&id));
                            exit = Some(if xmm_live && (!gpr_live || gpr_consumed) {
                                Exit::Return(Some(state[stack::XMM_BASE as usize]))
                            } else if gpr_live {
                                Exit::Return(Some(state[0]))
                            } else {
                                Exit::Return(None)
                            });
                        }
                        Op::Branch {
                            on_equal,
                            taken,
                            other,
                            ..
                        } => {
                            let (yes, no) = if on_equal {
                                (taken, other)
                            } else {
                                (other, taken)
                            };
                            exit = Some(Exit::If {
                                condition: flag.context("unknown zero flag")?,
                                yes,
                                no,
                            });
                        }
                        Op::CarryBranch {
                            on_carry,
                            taken,
                            other,
                            ..
                        } => {
                            let (yes, no) = if on_carry {
                                (taken, other)
                            } else {
                                (other, taken)
                            };
                            exit = Some(Exit::If {
                                condition: flag.context("unknown carry flag")?,
                                yes,
                                no,
                            });
                        }
                        Op::FloatCmpBranch {
                            pred,
                            on_true,
                            taken,
                            other,
                            ..
                        } => {
                            let condition = if let Some(origin) = flag_origin
                                && let Some(expr) = materialize_fp_pred(origin, pred)
                            {
                                if let Some(Use::Def(fid)) = flag
                                    && !used_defs.contains(&fid)
                                    && let Some(idx) = body.iter().position(|a| a.output.id == fid)
                                    && matches!(
                                        body[idx].expr,
                                        Op::FloatCmp32 { .. } | Op::FloatCmp64 { .. }
                                    )
                                {
                                    body[idx].expr = expr;
                                    Use::Def(fid)
                                } else {
                                    let output = Binding {
                                        id: bindings.len(),
                                        slot: ZF,
                                        ty: Type::Bool,
                                    };
                                    bindings.push(output);
                                    body.push(Assign {
                                        output,
                                        source: step.source,
                                        expr,
                                    });
                                    let cond = Use::Def(output.id);
                                    flag = Some(cond);
                                    cond
                                }
                            } else {
                                flag.context("unknown float flag")?
                            };
                            if let Use::Def(id) = condition {
                                used_defs.insert(id);
                            }
                            let (yes, no) = if on_true {
                                (taken, other)
                            } else {
                                (other, taken)
                            };
                            exit = Some(Exit::If { condition, yes, no });
                        }
                        Op::CmpBranch {
                            pred,
                            on_true,
                            taken,
                            other,
                            ..
                        } => {
                            let origin = flag_origin.context("unknown comparison origin")?;
                            let expr = materialize_pred(origin, pred)
                                .context("cannot materialize derived branch predicate")?;
                            let output = Binding {
                                id: bindings.len(),
                                slot: ZF,
                                ty: infer(expr)?,
                            };
                            bindings.push(output);
                            expr.map(|v| {
                                if let Use::Def(id) = v {
                                    used_defs.insert(id);
                                }
                            });
                            body.push(Assign {
                                output,
                                source: step.source,
                                expr,
                            });
                            let cond = Use::Def(output.id);
                            flag = Some(cond);
                            let (yes, no) = if on_true {
                                (taken, other)
                            } else {
                                (other, taken)
                            };
                            exit = Some(Exit::If {
                                condition: cond,
                                yes,
                                no,
                            });
                        }
                        Op::ResultBranch {
                            word,
                            on_equal,
                            taken,
                            other,
                        } => {
                            ensure!(
                                (clobbered & (1u16 << word.0)) == 0,
                                "use of call-clobbered register"
                            );
                            let output = Binding {
                                id: bindings.len(),
                                slot: ZF,
                                ty: Type::Bool,
                            };
                            bindings.push(output);
                            body.push(Assign {
                                output,
                                source: step.source,
                                expr: Op::IsZero(state[word.0 as usize]),
                            });
                            flag = None;
                            flag_origin = None;
                            let (yes, no) = if on_equal {
                                (taken, other)
                            } else {
                                (other, taken)
                            };
                            exit = Some(Exit::If {
                                condition: Use::Def(output.id),
                                yes,
                                no,
                            });
                        }
                        Op::ResultBranch64 {
                            word,
                            on_equal,
                            taken,
                            other,
                        } => {
                            ensure!(
                                (clobbered & (1u16 << word.0)) == 0,
                                "use of call-clobbered register"
                            );
                            let output = Binding {
                                id: bindings.len(),
                                slot: ZF,
                                ty: Type::Bool,
                            };
                            bindings.push(output);
                            body.push(Assign {
                                output,
                                source: step.source,
                                expr: Op::EqualImm64(state[word.0 as usize], 0),
                            });
                            flag = None;
                            flag_origin = None;
                            let (yes, no) = if on_equal {
                                (taken, other)
                            } else {
                                (other, taken)
                            };
                            exit = Some(Exit::If {
                                condition: Use::Def(output.id),
                                yes,
                                no,
                            });
                        }
                        Op::SignBranch64 {
                            word,
                            on_negative,
                            taken,
                            other,
                        } => {
                            ensure!(
                                (clobbered & (1u16 << word.0)) == 0,
                                "use of call-clobbered register"
                            );
                            let output = Binding {
                                id: bindings.len(),
                                slot: ZF,
                                ty: Type::Bool,
                            };
                            bindings.push(output);
                            body.push(Assign {
                                output,
                                source: step.source,
                                expr: Op::SignLtZero64(state[word.0 as usize]),
                            });
                            flag = None;
                            flag_origin = None;
                            let (yes, no) = if on_negative {
                                (taken, other)
                            } else {
                                (other, taken)
                            };
                            exit = Some(Exit::If {
                                condition: Use::Def(output.id),
                                yes,
                                no,
                            });
                        }
                        Op::OverflowBranch {
                            on_overflow,
                            taken,
                            other,
                            ..
                        } => {
                            let Some(prev) = body.last() else {
                                bail!("missing multiplication");
                            };
                            let Op::Mul64(a, b) = prev.expr else {
                                bail!("missing Mul64 before overflow branch");
                            };
                            let output = Binding {
                                id: bindings.len(),
                                slot: ZF,
                                ty: Type::Bool,
                            };
                            bindings.push(output);
                            body.push(Assign {
                                output,
                                source: step.source,
                                expr: Op::MulOverflow64(a, b),
                            });
                            flag = None;
                            flag_origin = None;
                            let (yes, no) = if on_overflow {
                                (taken, other)
                            } else {
                                (other, taken)
                            };
                            exit = Some(Exit::If {
                                condition: Use::Def(output.id),
                                yes,
                                no,
                            });
                        }
                        Op::BorrowBranch {
                            on_borrow,
                            taken,
                            other,
                            ..
                        } => {
                            let Some(prev) = body.last() else {
                                bail!("missing subtraction");
                            };
                            let Op::Sub32(x, y) = prev.expr else {
                                bail!("missing subtraction");
                            };
                            let output = Binding {
                                id: bindings.len(),
                                slot: ZF,
                                ty: Type::Bool,
                            };
                            bindings.push(output);
                            body.push(Assign {
                                output,
                                source: step.source,
                                expr: Op::Borrow32(Use::Def(prev.output.id), x, y),
                            });
                            flag = None;
                            flag_origin = None;
                            let (yes, no) = if on_borrow {
                                (taken, other)
                            } else {
                                (other, taken)
                            };
                            exit = Some(Exit::If {
                                condition: Use::Def(output.id),
                                yes,
                                no,
                            });
                        }
                        Op::Opaque(_) => bail!("opaque path"),
                        raw => {
                            let slot = step.destination.context("missing output")?;
                            let raw = match raw {
                                Op::StackInput { offset, width } => {
                                    let (base, _) = stack
                                        .load(offset, width)
                                        .context("no common stack definition")?;
                                    let source =
                                        stack::slot(base).context("invalid stack offset")?;
                                    if stack::is_xmm(slot) {
                                        Op::FloatReloadStack {
                                            offset,
                                            base,
                                            source,
                                            double: width == super::super::Width::Qword,
                                        }
                                    } else {
                                        Op::Reload {
                                            offset,
                                            base,
                                            source,
                                            width,
                                        }
                                    }
                                }
                                other => other,
                            };
                            check_loop_write(&cycles, start, raw, slot)?;
                            ensure!(
                                stack.accept(raw, Some(slot), bindings.len()),
                                "ambiguous stack access"
                            );
                            let self_zero_32 =
                                matches!(raw, Op::Xor32(a, b) | Op::Sub32(a, b) if a == b);
                            let self_zero_64 =
                                matches!(raw, Op::Xor64(a, b) | Op::Sub64(a, b) if a == b);
                            let self_zero = self_zero_32 || self_zero_64;
                            let mut valid = true;
                            let mut clobbered_use = false;
                            let expr = if let Op::SetByte {
                                dst,
                                cond: ZF,
                                invert,
                                pred: Some(pred),
                            } = raw
                            {
                                let cmp = flag.context("missing comparison for derived setcc")?;
                                let Some(FlagOrigin::Cmp64(lhs, rhs)) = flag_origin else {
                                    bail!("derived setcc requires 64-bit register comparison");
                                };
                                if dst.0 < 16 && (clobbered & (1u16 << dst.0)) != 0 {
                                    bail!("use of call-clobbered register");
                                }
                                let dst_use = state
                                    .get(dst.0 as usize)
                                    .copied()
                                    .context("unknown register")?;
                                Op::SetByteCmp64 {
                                    dst: dst_use,
                                    cmp,
                                    lhs,
                                    rhs,
                                    pred,
                                    invert,
                                }
                            } else if let Op::SelectPred64 {
                                cond: ZF,
                                pred,
                                invert,
                                yes,
                                no,
                            } = raw
                            {
                                let cmp = flag.context("missing comparison for derived cmov")?;
                                let Some(FlagOrigin::Cmp64(lhs, rhs)) = flag_origin else {
                                    bail!("derived cmov requires 64-bit register comparison");
                                };
                                if (yes.0 < 16 && (clobbered & (1u16 << yes.0)) != 0)
                                    || (no.0 < 16 && (clobbered & (1u16 << no.0)) != 0)
                                {
                                    bail!("use of call-clobbered register");
                                }
                                let yes_use = state
                                    .get(yes.0 as usize)
                                    .copied()
                                    .context("unknown register")?;
                                let no_use = state
                                    .get(no.0 as usize)
                                    .copied()
                                    .context("unknown register")?;
                                Op::SelectCmp64 {
                                    cmp,
                                    lhs,
                                    rhs,
                                    pred,
                                    invert,
                                    yes: yes_use,
                                    no: no_use,
                                }
                            } else if self_zero
                                && slot.0 < 16
                                && (clobbered & (1u16 << slot.0)) != 0
                            {
                                if self_zero_64 {
                                    Op::Constant64(0)
                                } else {
                                    Op::Constant32(0)
                                }
                            } else {
                                raw.map(|s| {
                                    if s == ZF
                                        && matches!(
                                            raw,
                                            Op::Select32(..)
                                                | Op::Select64(..)
                                                | Op::SetByte { .. }
                                                | Op::BorrowMask64(..)
                                        )
                                    {
                                        return flag.unwrap_or_else(|| {
                                            valid = false;
                                            Use::Input(s)
                                        });
                                    }
                                    if !self_zero && s.0 < 16 && (clobbered & (1u16 << s.0)) != 0 {
                                        clobbered_use = true;
                                    }
                                    if stack::is_xmm(s)
                                        && (xmm_clobbered & (1u16 << (s.0 - stack::XMM_BASE))) != 0
                                    {
                                        clobbered_use = true;
                                    }
                                    state.get(s.0 as usize).copied().unwrap_or_else(|| {
                                        valid = false;
                                        Use::Input(s)
                                    })
                                })
                            };
                            ensure!(!clobbered_use, "use of call-clobbered register");
                            ensure!(valid, "unknown register");
                            let output = Binding {
                                id: bindings.len(),
                                slot,
                                ty: infer(expr)?,
                            };
                            let value = Use::Def(output.id);
                            if raw.flags_unknown()
                                && !(matches!(raw, Op::Select32(..))
                                    && body.last().is_some_and(|prev| {
                                        matches!(prev.expr, Op::IndexedEqualReg { .. })
                                    }))
                            {
                                flag = None;
                                flag_origin = None;
                            }
                            if slot == ZF {
                                flag = Some(value);
                                flag_origin = flag_origin_from_expr(expr);
                            } else {
                                if slot.0 < 16 {
                                    clobbered &= !(1u16 << slot.0);
                                } else if stack::is_xmm(slot) {
                                    xmm_clobbered &= !(1u16 << (slot.0 - stack::XMM_BASE));
                                }
                                if matches!(
                                    expr,
                                    Op::Mul64(..) | Op::Div64(..) | Op::Quotient32(..)
                                ) {
                                    clobbered |= 1u16 << 2;
                                }
                                *state
                                    .get_mut(slot.0 as usize)
                                    .context("invalid destination")? = value;
                            }
                            if frame.stack_escaped && raw.is_memory_write() {
                                stack.invalidate_all();
                            }
                            bindings.push(output);
                            expr.map(|v| {
                                if let Use::Def(id) = v {
                                    used_defs.insert(id);
                                }
                            });
                            body.push(Assign {
                                output,
                                source: step.source,
                                expr,
                            });
                        }
                    }
                    Ok(())
                })(),
                step.source.va,
            )?;
        }

        let exit = if let Some((s, default_edge)) = sw {
            ensure!(
                s.selector_reg.0 < 16 && (clobbered & (1u16 << s.selector_reg.0)) == 0,
                "invalid or clobbered switch selector register"
            );
            let selector = state[s.selector_reg.0 as usize];
            if let Use::Def(id) = selector {
                used_defs.insert(id);
            }
            clobbered |= s.clobbered_regs;
            if s.clobbers_flags {
                flag = None;
                flag_origin = None;
            }
            Exit::Switch {
                selector,
                default: s.default,
                cases: s.cases.clone(),
                table: s.table,
                source: s.source,
                clobbered_mask: s.clobbered_regs,
                default_edge: *default_edge,
            }
        } else {
            exit.or_else(|| children[&start].first().copied().map(Exit::Next))
                .ok_or_else(|| diagnostics::stop_at(end.va, "missing block exit"))?
        };
        index.insert(start, nodes.len());
        outputs.insert(start, state);
        clobbered_out.insert(start, clobbered);
        xmm_clobbered_out.insert(start, xmm_clobbered);
        flag_out.insert(start, flag);
        flag_origin_out.insert(start, flag_origin);
        memory.insert(start, stack);
        nodes.push(Node {
            padding,
            frame: frame_rows,
            marker,
            start,
            dominators,
            phis,
            body,
            exit,
            end,
        });
        for &next in &children[&start] {
            if !index.contains_key(&next) && parents[&next].iter().all(|p| index.contains_key(p)) {
                todo.insert(next);
            }
        }
    }

    if nodes.len() != caller_set.len() {
        let missing = caller_set
            .iter()
            .find(|va| !index.contains_key(*va))
            .copied();
        return Err(match missing {
            Some(va) => diagnostics::stop_at(va, "unreachable caller block"),
            None => diagnostics::stop_no_site("unreachable caller block"),
        });
    }
    let mut program = Program {
        call: None,
        extra_calls: vec![],
        nodes,
    };
    for c in &cycles {
        let header = &mut program.nodes[index[&c.header]];
        for phi in &mut header.phis {
            for &latch in &c.latches {
                phi.incoming
                    .insert(latch, outputs[&latch][phi.output.slot.0 as usize]);
            }
        }
    }
    program.validate()?;
    if !switches.is_empty() {
        for n in &program.nodes {
            if let Exit::Switch {
                default,
                cases,
                table,
                source,
                ..
            } = &n.exit
            {
                switch_lower::validate_switch_exit(
                    graph,
                    n.start,
                    *default,
                    cases,
                    *table,
                    *source,
                    &caller_set,
                    budget.max_jump_table_cases,
                )?;
            }
        }
    }
    Ok(program)
}

fn is_got_tail_stub(
    graph: &Structure,
    block_map: &Map<u64, &crate::structure::Block>,
    dst: u64,
    import_slots: &Map<u64, String>,
) -> Option<String> {
    let b = block_map.get(&dst)?;
    let lines: Vec<_> = graph.lines.range(b.start..=b.last).collect();
    if lines.is_empty() || lines.len() > 2 {
        return None;
    }
    let last = lines.last()?.1;
    let ins = Decoder::with_ip(64, &last.bytes, last.va, DecoderOptions::NONE).decode();
    if ins.code() == Code::Jmp_rm64
        && ins.memory_base() == Register::RIP
        && ins.memory_index() == Register::None
    {
        return import_slots.get(&ins.ip_rel_memory_address()).cloned();
    }
    None
}

fn resolve_direct_target(
    image: &Image<'_>,
    target: u64,
    pe: bool,
    plt_thunks: &Map<u64, String>,
) -> ResolvedCall {
    if let Some(name) = plt_thunks.get(&target) {
        return ResolvedCall {
            target,
            provenance: CallProvenance::ExternalAbiImport,
            import_name: Some(CallSymbol::new(name)),
            clobbered_mask: volatile_mask(pe),
            required_input_mask: 0,
            wide_return: true,
            arg_count: abi_arg_slots(pe).len() as u8,
            wide_args: 0x3f,
        };
    }
    // Check if the internal callee is small and machine-verified via R4.17 CallSummary
    // (proving exact preserved/clobbered registers, e.g. GCC IPA-RA state checks).
    if let Ok(callee_graph) = image.function_structure(Some(revium_core::Va(target)))
        && callee_graph.lines.len() <= 64
    {
        let summary = crate::semantics::summaries::summarize_single_callee(
            image,
            target,
            SummaryBudget::default(),
        );
        let is_read_only_mem = summary.memory.kind == "None"
            || (summary.memory.kind == "Proven"
                && summary.memory.effects.iter().all(|e| e.direction == "read"));
        let has_verified_return = summary.return_value.as_ref().is_some_and(|r| r.verified);
        let reads_rsp = crate::semantics::llil::lift_graph(&callee_graph)
            .ok()
            .is_none_or(|llil| summary_bridge::llil_reads_rsp(&llil));
        let nested_clean = if summary.nested_calls.is_empty() {
            true
        } else if let Ok(ip) =
            image.analyze_interprocedural(Some(revium_core::Va(target)), SummaryBudget::default())
        {
            let by_callee: Map<u64, _> = ip.summaries.iter().map(|s| (s.callee, s)).collect();
            let mut verified_clean = Set::new();
            summary_bridge::callee_tree_is_pure(
                image,
                target,
                &by_callee,
                &mut verified_clean,
                target,
            )
            .is_ok()
        } else {
            false
        };
        if summary.status == SummaryStatus::Verified
            && summary.rsp_delta == Some(0)
            && is_read_only_mem
            && has_verified_return
            && !reads_rsp
            && nested_clean
        {
            let arg_slots = abi_arg_slots(pe);
            let mut arg_count = 0u8;
            let mut wide_args = 0u8;
            let mut required_input_mask = 0u16;
            for inp in &summary.inputs {
                if inp.slot < 16 {
                    required_input_mask |= 1u16 << inp.slot;
                }
            }
            for (i, &reg_slot) in arg_slots.iter().enumerate() {
                let name = display::slot(Slot(reg_slot));
                if let Some(inp) = summary.inputs.iter().find(|x| x.register == name) {
                    arg_count = (i as u8) + 1;
                    if inp.width_bits == 64 {
                        wide_args |= 1u8 << i;
                    }
                }
            }
            return ResolvedCall {
                target,
                provenance: CallProvenance::VerifiedSummary,
                import_name: None,
                clobbered_mask: summary.clobbered_mask(),
                required_input_mask,
                wide_return: summary
                    .return_value
                    .as_ref()
                    .is_some_and(|r| r.width_bits == 64),
                arg_count,
                wide_args,
            };
        }
    }
    ResolvedCall {
        target,
        provenance: CallProvenance::UnverifiedInternalAbi,
        import_name: None,
        clobbered_mask: volatile_mask(pe),
        required_input_mask: 0,
        wide_return: true,
        arg_count: abi_arg_slots(pe).len() as u8,
        wide_args: 0x3f,
    }
}

fn infer_fp_return_from_resume(
    traces: &Map<u64, Trace>,
    resume: u64,
) -> Option<super::super::ir::FpType> {
    use super::super::ir::FpType;
    let xmm0 = Slot(stack::XMM_BASE);
    let trace = traces.get(&resume)?;
    for step in &trace.steps {
        let mut reads_xmm0 = false;
        step.raw.map(|s| reads_xmm0 |= s == xmm0);
        if reads_xmm0 {
            return Some(match step.raw {
                Op::FloatCopy32(..)
                | Op::FloatBin32(..)
                | Op::FloatBinConst32 { .. }
                | Op::FloatFieldStore { double: false, .. }
                | Op::FloatStoreStack { double: false, .. }
                | Op::FloatTruncToInt {
                    src_double: false, ..
                }
                | Op::FloatConvert {
                    dst_double: true, ..
                }
                | Op::FloatCmp32 { .. } => FpType::Float32,
                _ => FpType::Float64,
            });
        }
        if step.destination == Some(xmm0) {
            return None;
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn build_abi_call_expr(
    info: &ResolvedCall,
    tail: bool,
    noreturn: bool,
    pe: bool,
    state: &[Use; COUNT],
    clobbered: u16,
    xmm_clobbered: u16,
    bindings: &[Binding],
) -> Result<Op<Use>> {
    // For machine-verified summaries, fail closed if any proven callee input
    // register was clobbered by an earlier call and never reloaded.
    if info.provenance == CallProvenance::VerifiedSummary {
        ensure!(
            (clobbered & info.required_input_mask) == 0,
            "clobbered verified call argument"
        );
    }
    let arg_slots = abi_arg_slots(pe);
    let mut args = [None; 6];
    let mut wide_args = info.wide_args;
    let max_args = usize::from(info.arg_count).min(arg_slots.len());
    let mut actual_count = if info.provenance == CallProvenance::VerifiedSummary {
        for (i, &slot) in arg_slots.iter().take(max_args).enumerate() {
            if (clobbered & (1u16 << slot)) != 0 {
                continue;
            }
            let val = state[slot as usize];
            args[i] = Some(val);
            if let Use::Def(id) = val {
                if matches!(bindings[id].ty, Type::Wide64 | Type::Address64) {
                    wide_args |= 1u8 << i;
                } else {
                    wide_args &= !(1u8 << i);
                }
            }
        }
        max_args as u8
    } else {
        // For external/unverified calls, find the highest argument register explicitly
        // written in the caller and preserve EVERY earlier positional slot `0..=highest_def`
        // (never compacting or shifting arguments leftward into wrong positions!).
        let highest_def = arg_slots
            .iter()
            .take(max_args)
            .enumerate()
            .rev()
            .find(|&(_, &slot)| {
                (clobbered & (1u16 << slot)) == 0 && matches!(state[slot as usize], Use::Def(_))
            })
            .map(|(i, _)| i);
        if let Some(hi) = highest_def {
            for (i, &slot) in arg_slots.iter().take(hi + 1).enumerate() {
                if (clobbered & (1u16 << slot)) != 0 {
                    // Leave `args[i] = None` (rendered as positional placeholder, never compacted).
                    continue;
                }
                let val = state[slot as usize];
                args[i] = Some(val);
                if let Use::Def(id) = val {
                    if matches!(bindings[id].ty, Type::Wide64 | Type::Address64) {
                        wide_args |= 1u8 << i;
                    } else {
                        wide_args &= !(1u8 << i);
                    }
                }
            }
            (hi + 1) as u8
        } else {
            0
        }
    };
    let fp_info = fp_abi::resolve_call_fp(
        info.target,
        info.import_name.as_ref().map(|s| s.as_str()),
        pe,
        state,
        xmm_clobbered,
        bindings,
    );
    let mut fp_args = 0u8;
    if pe {
        for i in 0..4usize {
            if (fp_info.fp_args & (1u8 << i)) == 0 {
                continue;
            }
            let xmm_val = state[stack::XMM_BASE as usize + i];
            let use_xmm = match (args[i], xmm_val) {
                (Some(Use::Def(gpr_id)), Use::Def(xmm_id)) => xmm_id > gpr_id,
                (Some(Use::Def(_)), _) => false,
                _ => true,
            };
            if use_xmm {
                args[i] = Some(xmm_val);
                fp_args |= 1u8 << i;
                actual_count = actual_count.max((i + 1) as u8);
            }
        }
    } else {
        let int_count = usize::from(actual_count);
        let mut fp_count = 0usize;
        for pos in 0..6usize {
            if (fp_info.fp_args & (1u8 << pos)) == 0 {
                continue;
            }
            let idx = int_count + fp_count;
            ensure!(
                idx < 6,
                "ABI call exceeds 6 combined integer and FP arguments"
            );
            args[idx] = Some(state[stack::XMM_BASE as usize + pos]);
            fp_args |= 1u8 << idx;
            fp_count += 1;
        }
        actual_count = (int_count + fp_count) as u8;
    }
    Ok(Op::AbiCall {
        target: info.target,
        args,
        arg_count: actual_count,
        wide_args,
        wide_return: info.wide_return,
        clobbered_mask: info.clobbered_mask,
        provenance: info.provenance,
        import_name: info.import_name,
        tail,
        noreturn,
        fp_args,
        fp_return: fp_info.fp_return,
        xmm_clobbered_mask: fp_info.xmm_clobbered_mask,
    })
}

#[allow(clippy::too_many_arguments)]
fn lift_caller_block(
    image: &Image<'_>,
    graph: &Structure,
    block: &crate::structure::Block,
    frame: &AbiFramePlan,
    import_slots: &Map<u64, String>,
    tail_vas: &Set<u64>,
    skip_vas: Option<&Set<u64>>,
    pe: bool,
) -> Result<Trace> {
    let mut trace = Trace::default();
    let mut last = [None; stack::COUNT];
    let mut words = [false; 16];
    let mut remainder_unknown = false;
    let mut slots = stack::Slots::default();
    let external_stack = block.start != graph.root;

    for (_, line) in graph.lines.range(block.start..=block.last) {
        if skip_vas.is_some_and(|set| set.contains(&line.va)) {
            continue;
        }
        if trace.steps.last().is_some_and(|s| s.raw.ends_region()) {
            trace.skipped += 1;
            continue;
        }
        let source = Span {
            va: line.va,
            file: line.file,
            len: line.bytes.len() as u8,
        };
        let mut ins = Decoder::with_ip(64, &line.bytes, line.va, DecoderOptions::NONE).decode();
        if ins.is_invalid() || ins.len() != line.bytes.len() {
            return Err(diagnostics::stop_at(line.va, "source width mismatch"));
        }
        let (destination, raw) =
            if ins.code() == Code::Endbr64 && line.bytes == [0xf3, 0x0f, 0x1e, 0xfa] {
                if graph.functions.contains_key(&line.va) {
                    (None, Op::EntryMarker)
                } else {
                    (None, Op::Padding)
                }
            } else if let Some(&act) = frame.actions.get(&line.va) {
                match act {
                    StackAction::Frame {
                        action,
                        before,
                        after,
                    } => (
                        None,
                        Op::Frame {
                            action,
                            before,
                            after,
                            closed: true,
                        },
                    ),
                    StackAction::PushArg { .. } => {
                        let op = if ins.code() == Code::Push_r64 {
                            Op::PushArg {
                                source: Some(Slot(ins.op0_register().number() as u8)),
                                imm: None,
                            }
                        } else {
                            let imm = if ins.code() == Code::Pushq_imm8 {
                                ins.immediate8to64() as u64
                            } else {
                                ins.immediate32to64() as u64
                            };
                            Op::PushArg {
                                source: None,
                                imm: Some(imm),
                            }
                        };
                        (Some(stack::FIELD_WRITE), op)
                    }
                    StackAction::PopCleanup { reg, before, after } => (
                        None,
                        Op::Frame {
                            action: super::super::FrameOp::PopScratch(reg.number() as u8),
                            before,
                            after,
                            closed: true,
                        },
                    ),
                }
            } else if !frame.normalize(line.va, &mut ins) {
                (None, Op::Opaque(super::super::Stop::UnknownStack))
            } else if matches!(ins.code(), Code::Nopd | Code::Nopq | Code::Nopw)
                && !ins.has_lock_prefix()
                && !ins.has_segment_prefix()
                && !ins.has_rep_prefix()
                && !ins.has_repne_prefix()
            {
                (None, Op::Padding)
            } else if crate::functions::is_hardware_trap(&ins, pe) {
                (None, Op::Trap)
            } else if tail_vas.contains(&line.va)
                && matches!(ins.code(), Code::Jmp_rel8_64 | Code::Jmp_rel32_64)
            {
                (None, Op::Jump(ins.near_branch_target()))
            } else {
                image.lift_step_extended(
                    &ins,
                    &mut trace,
                    &words,
                    last[16],
                    &slots,
                    external_stack,
                    true,
                    true,
                    import_slots,
                )
            };

        let self_zero_rem = matches!(
            raw,
            Op::Xor32(a, b) | Op::Sub32(a, b) | Op::Xor64(a, b) | Op::Sub64(a, b)
                if a == b && a == Slot(2)
        );
        let mut reads_remainder = false;
        if !self_zero_rem {
            raw.map(|s| reads_remainder |= s == Slot(2));
        }
        let (destination, raw) = if remainder_unknown && reads_remainder {
            (None, Op::Opaque(super::super::Stop::UnknownRemainder))
        } else {
            (destination, raw)
        };
        if matches!(raw, Op::Quotient32(..) | Op::Mul64(..) | Op::Div64(..)) {
            remainder_unknown = true;
            words[2] = false;
        } else if matches!(raw, Op::ScaleRemainder(..)) || destination == Some(Slot(2)) {
            remainder_unknown = false;
        }
        let (destination, raw) = if slots.accept(raw, destination, trace.steps.len()) {
            (destination, raw)
        } else {
            (None, Op::Opaque(super::super::Stop::MemoryConflict))
        };
        let ssa = raw.map(|r| last[r.0 as usize].unwrap_or(Value::Input(r)));
        if raw.flags_unknown() {
            last[16] = None;
        }
        let definition = destination.map(|slot| {
            let i = trace.steps.len();
            if slot.0 < 16 {
                words[slot.0 as usize] =
                    ins.op0_register().is_gpr32() || matches!(raw, Op::Upper32(_));
            }
            last[slot.0 as usize] = Some(Value::Definition(i));
            i
        });
        trace.steps.push(super::super::Step {
            source,
            destination,
            raw,
            ssa,
            definition,
        });
    }
    Ok(trace)
}
