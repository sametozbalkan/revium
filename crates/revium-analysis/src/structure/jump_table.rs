//! Verified read-only jump table recovery and byte-level validation.
//!
//! Only read-only tables backed by unique file bytes are accepted.
//! Mutable tables, ambiguous segments, and unbounded dispatches fail closed.
use crate::functions::BoundaryIndex;
use crate::structure::{Line, Structure};
use anyhow::{Result, bail, ensure};
use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, OpAccess,
    OpKind, Register,
};
use revium_core::{Backing, ByteSource, Resolution, Va, resolve};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_JUMP_TABLE_CASES: usize = 64;
pub const PROV_PIC_REL32: &str = "ro_pic_rel32";
pub const PROV_RVA32: &str = "ro_rva32";
pub const PROV_ABS64: &str = "ro_abs64";

const MAX_BACKTRACK_INSNS: usize = 16;

/// Verified read-only indirect jump table recovered from executable code and
/// read-only section bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpTable {
    pub branch_va: u64,
    pub table_va: u64,
    pub entry_size: u8,
    pub case_count: u32,
    pub default_va: u64,
    pub targets: Vec<u64>,
    pub provenance: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EntryKind {
    SignedRel32,
    UnsignedRel32,
    Abs64,
}

impl EntryKind {
    pub(crate) fn entry_size(self) -> u8 {
        match self {
            Self::SignedRel32 | Self::UnsignedRel32 => 4,
            Self::Abs64 => 8,
        }
    }
}

/// Result of matching a bounded jump-table dispatch sequence against decoded lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DispatchMatch {
    pub bound_cmp_va: u64,
    pub bound_jcc_va: u64,
    pub selector_fam: u8,
    pub case_count: u32,
    pub default_va: u64,
    pub table_va: u64,
    pub add_base_va: Option<u64>,
    pub entry_kind: EntryKind,
    pub provenance: &'static str,
    pub dispatch_vas: BTreeSet<u64>,
}

#[derive(Clone)]
struct BaseVal {
    va: u64,
    vas: BTreeSet<u64>,
}

#[derive(Clone)]
struct LoadedEntry {
    table_va: u64,
    entry_kind: EntryKind,
    vas: BTreeSet<u64>,
}

#[derive(Clone)]
struct ComputedTarget {
    table_va: u64,
    add_base_va: u64,
    entry_kind: EntryKind,
    provenance: &'static str,
    vas: BTreeSet<u64>,
}

#[derive(Clone)]
struct CmpOrigin {
    zero_ext64: bool,
    vas: BTreeSet<u64>,
}

fn is_high_byte_reg(r: Register) -> bool {
    matches!(r, Register::AH | Register::BH | Register::CH | Register::DH)
}

fn is_write_access(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn gpr_family(r: Register) -> Option<u8> {
    if r == Register::None || !r.is_gpr() {
        return None;
    }
    let full = r.full_register();
    if !full.is_gpr64() {
        return None;
    }
    let num = full.number();
    (num < 16).then_some(num as u8)
}

fn is_harmless_pad(ins: &Instruction) -> bool {
    matches!(
        ins.code(),
        Code::Nopw | Code::Nopd | Code::Nopq | Code::Endbr64 | Code::Endbr32
    )
}

fn parse_unsigned_cmp_imm(ins: &Instruction) -> Option<(u8, bool, u64)> {
    if ins.op0_kind() != OpKind::Register {
        return None;
    }
    let reg = ins.op0_register();
    let fam = gpr_family(reg)?;
    let imm = match (ins.code(), ins.op1_kind()) {
        (Code::Cmp_rm32_imm8, OpKind::Immediate8to32) if reg.is_gpr32() => {
            u64::from(ins.immediate8to32() as u32)
        }
        (Code::Cmp_rm32_imm32 | Code::Cmp_EAX_imm32, OpKind::Immediate32) if reg.is_gpr32() => {
            u64::from(ins.immediate32())
        }
        (Code::Cmp_rm64_imm8, OpKind::Immediate8to64) if reg.is_gpr64() => {
            ins.immediate8to64() as u64
        }
        (Code::Cmp_rm64_imm32 | Code::Cmp_RAX_imm32, OpKind::Immediate32to64) if reg.is_gpr64() => {
            ins.immediate32to64() as u64
        }
        _ => return None,
    };
    Some((fam, reg.is_gpr64(), imm))
}

fn parse_unsigned_bound_jcc(ins: &Instruction) -> Option<(bool, u64)> {
    // STRICT: unsigned upper-bound branches ONLY (`ja` => max_case + 1, `jae` => limit).
    // Signed branches (`jg`, `jge`, `jl`, `jle`) and other predicates are rejected.
    match ins.code() {
        Code::Ja_rel8_64 | Code::Ja_rel32_64 => Some((true, ins.near_branch_target())),
        Code::Jae_rel8_64 | Code::Jae_rel32_64 => Some((false, ins.near_branch_target())),
        _ => None,
    }
}

fn decode_line(va: u64, line: &Line) -> Option<Instruction> {
    if line.bytes.is_empty() || line.bytes.len() > 16 {
        return None;
    }
    let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
    (!ins.is_invalid()).then_some(ins)
}

pub(crate) fn pe_image_base(image: &crate::Image<'_>) -> Option<u64> {
    if image.format() == "PE32+" {
        image.segments().first().map(|s| s.mapping.va_start().0)
    } else {
        None
    }
}

fn merge_vas(a: &BTreeSet<u64>, b: &BTreeSet<u64>, extra: u64) -> BTreeSet<u64> {
    let mut out = a.clone();
    out.extend(b.iter().copied());
    out.insert(extra);
    out
}

fn clear_reg(
    fam: usize,
    base_vals: &mut [Option<BaseVal>; 16],
    loaded: &mut [Option<LoadedEntry>; 16],
    computed: &mut [Option<ComputedTarget>; 16],
    origins: &mut [Option<CmpOrigin>; 16],
) {
    base_vals[fam] = None;
    loaded[fam] = None;
    computed[fam] = None;
    origins[fam] = None;
}

/// Analyze a contiguous instruction chain ending at `branch_va` inside `lines`
/// for a verified unsigned-bounded jump-table dispatch sequence.
///
/// When `pe_image_base` is `Some(base)`, PE32+ `ro_rva32` strictly requires
/// `add_base_va == base || add_base_va == table_va`. When `require_strict_base`
/// is `false` (used by `switch_lower` re-matching an already-verified `JumpTable`),
/// any base matching `expected_table_va`/`expected_provenance` is accepted.
pub(crate) fn analyze_dispatch_pattern(
    branch_va: u64,
    lines: &BTreeMap<u64, Line>,
    is_pe: bool,
    pe_base: Option<u64>,
    require_strict_base: bool,
) -> Option<DispatchMatch> {
    let branch_line = lines.get(&branch_va)?;
    let branch_ins = decode_line(branch_va, branch_line)?;
    if branch_ins.flow_control() != FlowControl::IndirectBranch {
        return None;
    }

    // Collect contiguous predecessors backwards from `branch_va`.
    // Allow crossing at most one conditional branch (`ja`/`jae`) to reach its `cmp`.
    let mut rev_chain: Vec<(u64, Instruction)> = vec![(branch_va, branch_ins)];
    let mut cur_va = branch_va;
    let mut bound_jcc_pos: Option<usize> = None;

    while rev_chain.len() < MAX_BACKTRACK_INSNS {
        let Some((&prev_va, prev_line)) = lines.range(..cur_va).next_back() else {
            break;
        };
        if prev_va.checked_add(prev_line.bytes.len() as u64) != Some(cur_va) {
            break;
        }
        let Some(prev_ins) = decode_line(prev_va, prev_line) else {
            break;
        };
        match prev_ins.flow_control() {
            FlowControl::Next => {
                let idx = rev_chain.len();
                rev_chain.push((prev_va, prev_ins));
                cur_va = prev_va;
                // Stop once we have the `cmp` immediately before our `ja`/`jae`.
                if let Some(jcc_pos) = bound_jcc_pos
                    && idx > jcc_pos
                    && !is_harmless_pad(&prev_ins)
                {
                    break;
                }
            }
            FlowControl::ConditionalBranch if bound_jcc_pos.is_none() => {
                parse_unsigned_bound_jcc(&prev_ins)?;
                bound_jcc_pos = Some(rev_chain.len());
                rev_chain.push((prev_va, prev_ins));
                cur_va = prev_va;
            }
            _ => break,
        }
    }

    let jcc_rev_idx = bound_jcc_pos?;
    // Find the `cmp` strictly preceding the `ja`/`jae` (skipping only harmless nop/endbr).
    let mut cmp_rev_idx = None;
    for (idx, (_, ins)) in rev_chain.iter().enumerate().skip(jcc_rev_idx + 1) {
        if is_harmless_pad(ins) {
            continue;
        }
        cmp_rev_idx = Some(idx);
        break;
    }
    let cmp_rev_idx = cmp_rev_idx?;
    let (bound_cmp_va, cmp_ins) = rev_chain[cmp_rev_idx];
    let (bound_jcc_va, jcc_ins) = rev_chain[jcc_rev_idx];

    let (selector_fam, selector_is_64, imm) = parse_unsigned_cmp_imm(&cmp_ins)?;
    let (is_ja, default_va) = parse_unsigned_bound_jcc(&jcc_ins)?;
    let case_count_u64 = if is_ja { imm.checked_add(1)? } else { imm };
    if !(2..=MAX_JUMP_TABLE_CASES as u64).contains(&case_count_u64) {
        return None;
    }
    let case_count = case_count_u64 as u32;

    // Dispatch instructions lie strictly after `ja`/`jae` up to and including `branch_va`.
    let dispatch: Vec<(u64, Instruction)> =
        rev_chain[..jcc_rev_idx].iter().copied().rev().collect();
    if dispatch.is_empty() {
        return None;
    }

    let mut base_vals: [Option<BaseVal>; 16] = std::array::from_fn(|_| None);
    let mut loaded: [Option<LoadedEntry>; 16] = std::array::from_fn(|_| None);
    let mut computed: [Option<ComputedTarget>; 16] = std::array::from_fn(|_| None);
    let mut origins: [Option<CmpOrigin>; 16] = std::array::from_fn(|_| None);
    let mut info_factory = InstructionInfoFactory::new();
    origins[selector_fam as usize] = Some(CmpOrigin {
        zero_ext64: selector_is_64,
        vas: BTreeSet::new(),
    });

    for &(va, ins) in &dispatch[..dispatch.len() - 1] {
        if is_harmless_pad(&ins) {
            continue;
        }
        if ins.has_lock_prefix() || ins.has_segment_prefix() {
            return None;
        }
        match ins.code() {
            // `lea base_reg, [rip + disp]`
            Code::Lea_r64_m
                if ins.op0_kind() == OpKind::Register
                    && ins.is_ip_rel_memory_operand()
                    && ins.memory_index() == Register::None =>
            {
                let dst = gpr_family(ins.op0_register())? as usize;
                let target_va = ins.ip_rel_memory_address();
                clear_reg(
                    dst,
                    &mut base_vals,
                    &mut loaded,
                    &mut computed,
                    &mut origins,
                );
                base_vals[dst] = Some(BaseVal {
                    va: target_va,
                    vas: BTreeSet::from([va]),
                });
            }
            // `lea dst, [base + disp]` (no index)
            Code::Lea_r64_m
                if ins.op0_kind() == OpKind::Register
                    && ins.memory_base() != Register::None
                    && ins.memory_index() == Register::None =>
            {
                let dst = gpr_family(ins.op0_register())? as usize;
                let bfam = gpr_family(ins.memory_base())? as usize;
                let new_base = base_vals[bfam].as_ref().map(|b| BaseVal {
                    va: b.va.wrapping_add(ins.memory_displacement64()),
                    vas: {
                        let mut v = b.vas.clone();
                        v.insert(va);
                        v
                    },
                });
                clear_reg(
                    dst,
                    &mut base_vals,
                    &mut loaded,
                    &mut computed,
                    &mut origins,
                );
                base_vals[dst] = new_base;
            }
            // `lea dst, [base + off]` (target = base + loaded_entry)
            Code::Lea_r64_m
                if ins.op0_kind() == OpKind::Register
                    && ins.memory_base() != Register::None
                    && ins.memory_index() != Register::None
                    && ins.memory_index_scale() == 1
                    && ins.memory_displacement64() == 0 =>
            {
                let dst = gpr_family(ins.op0_register())? as usize;
                let f0 = gpr_family(ins.memory_base())? as usize;
                let f1 = gpr_family(ins.memory_index())? as usize;
                let ct = try_combine_add(
                    va,
                    f0,
                    f1,
                    &base_vals,
                    &loaded,
                    is_pe,
                    pe_base,
                    require_strict_base,
                );
                clear_reg(
                    dst,
                    &mut base_vals,
                    &mut loaded,
                    &mut computed,
                    &mut origins,
                );
                computed[dst] = ct;
            }
            // `movsxd dst64, dword ptr [base + idx*4 + disp]`
            Code::Movsxd_r64_rm32
                if ins.op0_kind() == OpKind::Register
                    && ins.op1_kind() == OpKind::Memory
                    && ins.memory_index() != Register::None
                    && ins.memory_index_scale() == 4 =>
            {
                let dst = gpr_family(ins.op0_register())? as usize;
                let idx = gpr_family(ins.memory_index())? as usize;
                let entry =
                    try_load_entry(va, &ins, idx, EntryKind::SignedRel32, &base_vals, &origins);
                clear_reg(
                    dst,
                    &mut base_vals,
                    &mut loaded,
                    &mut computed,
                    &mut origins,
                );
                loaded[dst] = entry;
            }
            // `movsxd r64, r32` (preserves value since selector <= 63 < 2^31)
            Code::Movsxd_r64_rm32
                if ins.op0_kind() == OpKind::Register && ins.op1_kind() == OpKind::Register =>
            {
                let dst = gpr_family(ins.op0_register())? as usize;
                let src = gpr_family(ins.op1_register())? as usize;
                let new_origin = origins[src].as_ref().map(|o| CmpOrigin {
                    zero_ext64: true,
                    vas: {
                        let mut v = o.vas.clone();
                        v.insert(va);
                        v
                    },
                });
                clear_reg(
                    dst,
                    &mut base_vals,
                    &mut loaded,
                    &mut computed,
                    &mut origins,
                );
                origins[dst] = new_origin;
            }
            // `mov dst32, dword ptr [base + idx*4 + disp]`
            Code::Mov_r32_rm32
                if ins.op0_kind() == OpKind::Register
                    && ins.op1_kind() == OpKind::Memory
                    && ins.memory_index() != Register::None
                    && ins.memory_index_scale() == 4 =>
            {
                let dst = gpr_family(ins.op0_register())? as usize;
                let idx = gpr_family(ins.memory_index())? as usize;
                let entry = try_load_entry(
                    va,
                    &ins,
                    idx,
                    EntryKind::UnsignedRel32,
                    &base_vals,
                    &origins,
                );
                clear_reg(
                    dst,
                    &mut base_vals,
                    &mut loaded,
                    &mut computed,
                    &mut origins,
                );
                loaded[dst] = entry;
            }
            // `mov dst64, qword ptr [base + idx*8 + disp]`
            Code::Mov_r64_rm64
                if ins.op0_kind() == OpKind::Register
                    && ins.op1_kind() == OpKind::Memory
                    && ins.memory_index() != Register::None
                    && ins.memory_index_scale() == 8 =>
            {
                let dst = gpr_family(ins.op0_register())? as usize;
                let idx = gpr_family(ins.memory_index())? as usize;
                let entry = try_load_entry(va, &ins, idx, EntryKind::Abs64, &base_vals, &origins);
                clear_reg(
                    dst,
                    &mut base_vals,
                    &mut loaded,
                    &mut computed,
                    &mut origins,
                );
                loaded[dst] = entry;
            }
            // Exact register-to-register copies (32-bit zero-ext or 64-bit full).
            Code::Mov_r32_rm32 | Code::Mov_rm32_r32 | Code::Mov_r64_rm64 | Code::Mov_rm64_r64
                if ins.op0_kind() == OpKind::Register && ins.op1_kind() == OpKind::Register =>
            {
                let dst = gpr_family(ins.op0_register())? as usize;
                let src = gpr_family(ins.op1_register())? as usize;
                let is_64 = matches!(ins.code(), Code::Mov_r64_rm64 | Code::Mov_rm64_r64);
                let new_origin = origins[src].as_ref().map(|o| CmpOrigin {
                    // Any 32-bit GPR write implicitly zero-extends to 64 bits on x86-64.
                    zero_ext64: !is_64 || o.zero_ext64,
                    vas: {
                        let mut v = o.vas.clone();
                        v.insert(va);
                        v
                    },
                });
                let new_base = if is_64 {
                    base_vals[src].as_ref().map(|b| BaseVal {
                        va: b.va,
                        vas: {
                            let mut v = b.vas.clone();
                            v.insert(va);
                            v
                        },
                    })
                } else {
                    None
                };
                let new_loaded = if is_64 {
                    loaded[src].as_ref().map(|l| LoadedEntry {
                        table_va: l.table_va,
                        entry_kind: l.entry_kind,
                        vas: {
                            let mut v = l.vas.clone();
                            v.insert(va);
                            v
                        },
                    })
                } else {
                    None
                };
                let new_computed = if is_64 {
                    computed[src].as_ref().map(|c| ComputedTarget {
                        table_va: c.table_va,
                        add_base_va: c.add_base_va,
                        entry_kind: c.entry_kind,
                        provenance: c.provenance,
                        vas: {
                            let mut v = c.vas.clone();
                            v.insert(va);
                            v
                        },
                    })
                } else {
                    None
                };
                clear_reg(
                    dst,
                    &mut base_vals,
                    &mut loaded,
                    &mut computed,
                    &mut origins,
                );
                origins[dst] = new_origin;
                base_vals[dst] = new_base;
                loaded[dst] = new_loaded;
                computed[dst] = new_computed;
            }
            // `movzx dst, src8/src16` preserves value because selector <= 63 <= 255.
            // Reject high-byte registers (AH/BH/CH/DH) whose gpr_family aliases AL/BL/CL/DL.
            Code::Movzx_r32_rm8
            | Code::Movzx_r64_rm8
            | Code::Movzx_r32_rm16
            | Code::Movzx_r64_rm16
                if ins.op0_kind() == OpKind::Register && ins.op1_kind() == OpKind::Register =>
            {
                let dst = gpr_family(ins.op0_register())? as usize;
                let src_reg = ins.op1_register();
                if is_high_byte_reg(src_reg) {
                    clear_reg(
                        dst,
                        &mut base_vals,
                        &mut loaded,
                        &mut computed,
                        &mut origins,
                    );
                    continue;
                }
                let src = gpr_family(src_reg)? as usize;
                let new_origin = origins[src].as_ref().map(|o| CmpOrigin {
                    zero_ext64: true,
                    vas: {
                        let mut v = o.vas.clone();
                        v.insert(va);
                        v
                    },
                });
                clear_reg(
                    dst,
                    &mut base_vals,
                    &mut loaded,
                    &mut computed,
                    &mut origins,
                );
                origins[dst] = new_origin;
            }
            // `add dst64, src64` (loaded + base, or commuted base + loaded).
            Code::Add_r64_rm64 | Code::Add_rm64_r64
                if ins.op0_kind() == OpKind::Register && ins.op1_kind() == OpKind::Register =>
            {
                let dst = gpr_family(ins.op0_register())? as usize;
                let src = gpr_family(ins.op1_register())? as usize;
                let ct = try_combine_add(
                    va,
                    dst,
                    src,
                    &base_vals,
                    &loaded,
                    is_pe,
                    pe_base,
                    require_strict_base,
                );
                clear_reg(
                    dst,
                    &mut base_vals,
                    &mut loaded,
                    &mut computed,
                    &mut origins,
                );
                computed[dst] = ct;
            }
            // Conservatively invalidate EVERY GPR written by unrelated instructions
            // (catches xchg, xadd, mul, div, cdq/cqo, cmpxchg, string ops, etc.).
            _ => {
                let info = info_factory.info(&ins);
                for ur in info.used_registers() {
                    if is_write_access(ur.access())
                        && let Some(dst) = gpr_family(ur.register())
                    {
                        clear_reg(
                            dst as usize,
                            &mut base_vals,
                            &mut loaded,
                            &mut computed,
                            &mut origins,
                        );
                    }
                }
            }
        }
    }

    // Match the terminating indirect jump.
    if branch_ins.code() != Code::Jmp_rm64 {
        return None;
    }
    match branch_ins.op0_kind() {
        OpKind::Register => {
            let reg = gpr_family(branch_ins.op0_register())? as usize;
            if let Some(ct) = computed[reg].clone() {
                let mut dispatch_vas = ct.vas;
                dispatch_vas.insert(branch_va);
                return Some(DispatchMatch {
                    bound_cmp_va,
                    bound_jcc_va,
                    selector_fam,
                    case_count,
                    default_va,
                    table_va: ct.table_va,
                    add_base_va: Some(ct.add_base_va),
                    entry_kind: ct.entry_kind,
                    provenance: ct.provenance,
                    dispatch_vas,
                });
            }
            if let Some(le) = loaded[reg].clone()
                && le.entry_kind == EntryKind::Abs64
            {
                let mut dispatch_vas = le.vas;
                dispatch_vas.insert(branch_va);
                return Some(DispatchMatch {
                    bound_cmp_va,
                    bound_jcc_va,
                    selector_fam,
                    case_count,
                    default_va,
                    table_va: le.table_va,
                    add_base_va: None,
                    entry_kind: EntryKind::Abs64,
                    provenance: PROV_ABS64,
                    dispatch_vas,
                });
            }
            None
        }
        OpKind::Memory
            if branch_ins.memory_index() != Register::None
                && branch_ins.memory_index_scale() == 8 =>
        {
            let idx = gpr_family(branch_ins.memory_index())? as usize;
            let le = try_load_entry(
                branch_va,
                &branch_ins,
                idx,
                EntryKind::Abs64,
                &base_vals,
                &origins,
            )?;
            Some(DispatchMatch {
                bound_cmp_va,
                bound_jcc_va,
                selector_fam,
                case_count,
                default_va,
                table_va: le.table_va,
                add_base_va: None,
                entry_kind: EntryKind::Abs64,
                provenance: PROV_ABS64,
                dispatch_vas: le.vas,
            })
        }
        _ => None,
    }
}

fn try_load_entry(
    va: u64,
    ins: &Instruction,
    idx: usize,
    entry_kind: EntryKind,
    base_vals: &[Option<BaseVal>; 16],
    origins: &[Option<CmpOrigin>; 16],
) -> Option<LoadedEntry> {
    let origin = origins[idx].as_ref()?;
    // A 32-bit `cmp r32, imm` does not bound the upper 32 bits of a 64-bit index
    // register; require either a 64-bit compare or an explicit zero/sign-ext.
    if !origin.zero_ext64 {
        return None;
    }
    // Reject 32-bit address-size override (`0x67`) memory operands.
    if !ins.memory_index().is_gpr64() {
        return None;
    }
    let base_reg = ins.memory_base();
    if base_reg != Register::None && !base_reg.is_gpr64() {
        return None;
    }
    if base_reg == Register::None {
        let disp = ins.memory_displacement64();
        if disp == 0 {
            return None;
        }
        let mut vas = origin.vas.clone();
        vas.insert(va);
        return Some(LoadedEntry {
            table_va: disp,
            entry_kind,
            vas,
        });
    }
    let bfam = gpr_family(base_reg)? as usize;
    let base = base_vals[bfam].as_ref()?;
    let table_va = base.va.wrapping_add(ins.memory_displacement64());
    let mut vas = merge_vas(&base.vas, &origin.vas, va);
    vas.insert(va);
    Some(LoadedEntry {
        table_va,
        entry_kind,
        vas,
    })
}

#[allow(clippy::too_many_arguments)]
fn try_combine_add(
    va: u64,
    reg_a: usize,
    reg_b: usize,
    base_vals: &[Option<BaseVal>; 16],
    loaded: &[Option<LoadedEntry>; 16],
    is_pe: bool,
    pe_base: Option<u64>,
    require_strict_base: bool,
) -> Option<ComputedTarget> {
    let pair = match (&loaded[reg_a], &base_vals[reg_b]) {
        (Some(le), Some(base)) => Some((le, base)),
        _ => match (&loaded[reg_b], &base_vals[reg_a]) {
            (Some(le), Some(base)) => Some((le, base)),
            _ => None,
        },
    }?;
    let (le, base) = pair;
    let provenance = match le.entry_kind {
        EntryKind::SignedRel32 => {
            if is_pe && pe_base == Some(base.va) {
                // On PE32+, image-base relative jump table must use unsigned RVA32.
                return None;
            }
            if require_strict_base && base.va != le.table_va {
                return None;
            }
            PROV_PIC_REL32
        }
        EntryKind::UnsignedRel32 => {
            if !is_pe {
                return None;
            }
            if require_strict_base {
                let matches_pe_base = pe_base == Some(base.va);
                let matches_table = base.va == le.table_va;
                if !matches_pe_base && !matches_table {
                    return None;
                }
            }
            PROV_RVA32
        }
        EntryKind::Abs64 => return None,
    };
    Some(ComputedTarget {
        table_va: le.table_va,
        add_base_va: base.va,
        entry_kind: le.entry_kind,
        provenance,
        vas: merge_vas(&le.vas, &base.vas, va),
    })
}

fn read_only_table_file_offset(
    image: &crate::Image<'_>,
    table_va: u64,
    byte_len: usize,
) -> Result<u64> {
    ensure!(byte_len > 0, "empty jump table");
    let table_end = table_va
        .checked_add(byte_len as u64)
        .ok_or_else(|| anyhow::anyhow!("jump table address overflow"))?;
    let Resolution::Unique((seg, Backing::File(start_file))) = resolve(
        image
            .segments()
            .iter()
            .filter_map(|s| s.mapping.backing(Va(table_va)).map(|b| (s, b))),
    ) else {
        bail!("jump table is not uniquely file-backed at {table_va:#x}");
    };
    ensure!(
        seg.read_only,
        "jump table at {table_va:#x} is not in a read-only segment"
    );
    let seg_start = seg.mapping.va_start().0;
    let seg_file_end = seg_start
        .checked_add(seg.mapping.file_size())
        .ok_or_else(|| anyhow::anyhow!("segment extent overflow"))?;
    ensure!(
        table_end <= seg_file_end,
        "jump table at {table_va:#x} exceeds file-backed segment"
    );
    for other in image.segments() {
        if std::ptr::eq(other, seg) || other.mapping.memory_size() == 0 {
            continue;
        }
        let o_start = other.mapping.va_start().0;
        let o_end = o_start.saturating_add(other.mapping.memory_size());
        ensure!(
            table_end <= o_start || table_va >= o_end,
            "jump table at {table_va:#x} overlaps another segment"
        );
    }
    Ok(start_file.0)
}

fn decode_target_entry(raw: &[u8], entry_kind: EntryKind, add_base_va: u64) -> Option<u64> {
    match entry_kind {
        EntryKind::SignedRel32 => {
            let off = i32::from_le_bytes(raw.try_into().ok()?) as i64 as u64;
            Some(add_base_va.wrapping_add(off))
        }
        EntryKind::UnsignedRel32 => {
            let rva = u32::from_le_bytes(raw.try_into().ok()?) as u64;
            Some(add_base_va.wrapping_add(rva))
        }
        EntryKind::Abs64 => Some(u64::from_le_bytes(raw.try_into().ok()?)),
    }
}

fn is_valid_code_target(
    image: &crate::Image<'_>,
    target: u64,
    owner: Option<u64>,
    boundaries: Option<&BoundaryIndex>,
) -> bool {
    let Ok((_, code_bytes)) = image.executable_bytes(Va(target)) else {
        return false;
    };
    let ins = Decoder::with_ip(64, code_bytes, target, DecoderOptions::NONE).decode();
    if ins.is_invalid() {
        return false;
    }
    if let (Some(owner_va), Some(b)) = (owner, boundaries) {
        if let Some((o_lo, o_hi)) = b.enclosing_unwind(owner_va) {
            if !(o_lo..o_hi).contains(&target) {
                return false;
            }
        } else if let Some((t_lo, _)) = b.enclosing_unwind(target)
            && t_lo != owner_va
        {
            return false;
        }
    }
    true
}

/// Attempt to recover a verified read-only jump table ending at `branch_va`,
/// checking unwind boundaries when `owner` and `boundaries` are supplied.
pub(crate) fn recover_jump_table_ctx(
    image: &crate::Image<'_>,
    branch_va: u64,
    lines: &BTreeMap<u64, Line>,
    owner: Option<u64>,
    boundaries: Option<&BoundaryIndex>,
) -> Option<JumpTable> {
    let is_pe = image.format() == "PE32+";
    let pe_base = pe_image_base(image);
    let m = analyze_dispatch_pattern(branch_va, lines, is_pe, pe_base, true)?;
    let entry_size = m.entry_kind.entry_size();
    let byte_len = (m.case_count as usize).checked_mul(usize::from(entry_size))?;
    let file_off = read_only_table_file_offset(image, m.table_va, byte_len).ok()?;
    let raw = image.bytes.get_slice(file_off, byte_len)?;
    let add_base_va = m.add_base_va.unwrap_or(0);
    let mut targets = Vec::with_capacity(m.case_count as usize);
    for chunk in raw.chunks_exact(usize::from(entry_size)) {
        let target = decode_target_entry(chunk, m.entry_kind, add_base_va)?;
        if !is_valid_code_target(image, target, owner, boundaries) {
            return None;
        }
        targets.push(target);
    }
    Some(JumpTable {
        branch_va,
        table_va: m.table_va,
        entry_size,
        case_count: m.case_count,
        default_va: m.default_va,
        targets,
        provenance: m.provenance.into(),
    })
}

/// Attempt to recover a verified read-only jump table ending at `branch_va`.
#[allow(dead_code)]
pub(crate) fn recover_jump_table(
    image: &crate::Image<'_>,
    branch_va: u64,
    lines: &BTreeMap<u64, Line>,
) -> Option<JumpTable> {
    recover_jump_table_ctx(image, branch_va, lines, None, None)
}

/// Re-verify a serialized [`JumpTable`] against immutable source bytes and the
/// image's read-only segment mappings.
pub(crate) fn verify_jump_table_bytes(
    image: &crate::Image<'_>,
    table: &JumpTable,
    source: &dyn ByteSource,
) -> Result<()> {
    ensure!(
        (2..=MAX_JUMP_TABLE_CASES as u32).contains(&table.case_count),
        "jump table case_count out of bounds: {}",
        table.case_count
    );
    ensure!(
        table.targets.len() == table.case_count as usize,
        "jump table target count mismatch"
    );
    let (entry_kind, expected_size) = match table.provenance.as_str() {
        PROV_PIC_REL32 => (EntryKind::SignedRel32, 4u8),
        PROV_RVA32 => {
            ensure!(
                image.format() == "PE32+",
                "ro_rva32 provenance requires PE32+ image"
            );
            (EntryKind::UnsignedRel32, 4u8)
        }
        PROV_ABS64 => (EntryKind::Abs64, 8u8),
        other => bail!("unknown jump table provenance: {other}"),
    };
    ensure!(
        table.entry_size == expected_size,
        "jump table entry_size mismatch for provenance {}",
        table.provenance
    );
    let byte_len = (table.case_count as usize)
        .checked_mul(usize::from(table.entry_size))
        .ok_or_else(|| anyhow::anyhow!("jump table byte size overflow"))?;
    let file_off = read_only_table_file_offset(image, table.table_va, byte_len)?;
    let raw = source.read_range(file_off, byte_len, 4096)?;
    ensure!(raw.len() == byte_len, "short jump table read");

    let candidate_bases: Vec<u64> = match entry_kind {
        EntryKind::SignedRel32 => vec![table.table_va],
        EntryKind::UnsignedRel32 => {
            let mut bases = Vec::with_capacity(2);
            if let Some(pe_base) = pe_image_base(image) {
                bases.push(pe_base);
            }
            if !bases.contains(&table.table_va) {
                bases.push(table.table_va);
            }
            bases
        }
        EntryKind::Abs64 => vec![0],
    };

    let matched = candidate_bases.iter().any(|&add_base| {
        raw.chunks_exact(usize::from(table.entry_size))
            .zip(table.targets.iter())
            .all(|(chunk, &expected)| {
                decode_target_entry(chunk, entry_kind, add_base) == Some(expected)
            })
    });
    ensure!(
        matched,
        "jump table bytes do not match recorded targets at {:#x}",
        table.table_va
    );

    for &target in &table.targets {
        ensure!(
            is_valid_code_target(image, target, None, None),
            "jump table target {target:#x} is not valid executable code"
        );
    }
    Ok(())
}

/// Returns `true` if any non-`Data` control-flow edge enters the interior of
/// `(bound_cmp_va..=branch_va)` bypassing the dominating `cmp`/`ja` check.
pub(crate) fn has_side_entry(
    graph: &Structure,
    bound_cmp_va: u64,
    bound_jcc_va: u64,
    branch_va: u64,
) -> bool {
    use crate::structure::Kind;
    use std::ops::Bound::{Excluded, Included};

    let mut prev_va = bound_cmp_va;
    // 1. Any instruction strictly after `bound_cmp_va` up to and including `bound_jcc_va`
    //    must only be reached via fall-through from the preceding instruction in the sequence.
    for (&va, _) in graph
        .lines
        .range((Excluded(bound_cmp_va), Included(bound_jcc_va)))
    {
        let incoming: Vec<_> = graph
            .incoming(va)
            .filter(|e| e.kind != Kind::Data)
            .collect();
        if incoming.len() != 1
            || incoming[0].kind != Kind::Next
            || incoming[0].from != prev_va
            || incoming[0].to != Some(va)
        {
            return true;
        }
        prev_va = va;
    }
    if prev_va != bound_jcc_va {
        return true;
    }

    // 2. Every instruction strictly after `bound_jcc_va` up to and including `branch_va`
    //    must only be reached via fall-through from the immediately preceding instruction.
    //    (In particular, the first dispatch instruction's SOLE incoming non-Data edge must
    //    be `Kind::Next` from `bound_jcc_va`.)
    let mut prev_va = bound_jcc_va;
    for (&va, _) in graph
        .lines
        .range((Excluded(bound_jcc_va), Included(branch_va)))
    {
        let incoming: Vec<_> = graph
            .incoming(va)
            .filter(|e| e.kind != Kind::Data)
            .collect();
        if incoming.len() != 1
            || incoming[0].kind != Kind::Next
            || incoming[0].from != prev_va
            || incoming[0].to != Some(va)
        {
            return true;
        }
        prev_va = va;
    }
    prev_va != branch_va
}

/// Convenience check used by `structure.rs` post-walk validation and `verify_call_listing`.
pub(crate) fn has_side_entry_for_branch(
    graph: &Structure,
    branch_va: u64,
    is_pe: bool,
    pe_base: Option<u64>,
) -> bool {
    let Some(m) = analyze_dispatch_pattern(branch_va, &graph.lines, is_pe, pe_base, true) else {
        return true;
    };
    has_side_entry(graph, m.bound_cmp_va, m.bound_jcc_va, branch_va)
}

/// Validate jump tables recorded in a [`Structure`] against immutable bytes,
/// dispatch syntax, side-entry absence, outgoing CFG edges, and unwind boundaries.
pub(crate) fn verify_structure_jump_tables(
    image: &crate::Image<'_>,
    graph: &Structure,
    source: &dyn ByteSource,
) -> Result<()> {
    use crate::structure::Kind;
    let is_pe = image.format() == "PE32+";
    let pe_base = pe_image_base(image);
    let boundaries = BoundaryIndex::from_image(image);
    let mut seen_branches = BTreeSet::new();
    for table in &graph.jump_tables {
        ensure!(
            seen_branches.insert(table.branch_va),
            "duplicate jump table entry for branch {:#x}",
            table.branch_va
        );
        let branch_line = graph.lines.get(&table.branch_va).ok_or_else(|| {
            anyhow::anyhow!(
                "jump table branch {:#x} missing from graph lines",
                table.branch_va
            )
        })?;
        verify_jump_table_bytes(image, table, source)?;
        let m = analyze_dispatch_pattern(table.branch_va, &graph.lines, is_pe, pe_base, true)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "jump table dispatch pattern failed re-verification at {:#x}",
                    table.branch_va
                )
            })?;
        ensure!(
            m.table_va == table.table_va
                && m.case_count == table.case_count
                && m.default_va == table.default_va
                && m.provenance == table.provenance
                && m.entry_kind.entry_size() == table.entry_size,
            "jump table metadata mismatch at {:#x}",
            table.branch_va
        );
        ensure!(
            !has_side_entry(graph, m.bound_cmp_va, m.bound_jcc_va, table.branch_va),
            "jump table at {:#x} has side-entry bypassing bound check",
            table.branch_va
        );
        let expected_targets: BTreeSet<u64> = table.targets.iter().copied().collect();
        let mut actual_targets = BTreeSet::new();
        for edge in graph.outgoing(table.branch_va) {
            if edge.kind == Kind::Jump {
                let dst = edge.to.ok_or_else(|| {
                    anyhow::anyhow!(
                        "jump table branch {:#x} has unresolved Kind::Jump edge",
                        table.branch_va
                    )
                })?;
                actual_targets.insert(dst);
            }
        }
        ensure!(
            actual_targets == expected_targets,
            "jump table outgoing Kind::Jump targets mismatch at {:#x}",
            table.branch_va
        );
        for &owner in &branch_line.owners {
            for &target in &table.targets {
                ensure!(
                    is_valid_code_target(image, target, Some(owner), Some(&boundaries)),
                    "jump table target {target:#x} violates unwind boundary for owner {owner:#x}"
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Image;
    use crate::structure::Kind;
    use revium_core::SliceSource;

    fn build_elf(
        text_va: u64,
        text: &[u8],
        rodata_va: u64,
        rodata: &[u8],
        data_va: u64,
        data: &[u8],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 0x4000];
        // ELF64 header
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        buf[24..32].copy_from_slice(&text_va.to_le_bytes()); // e_entry
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&3u16.to_le_bytes()); // e_phnum

        let write_phdr = |b: &mut [u8], idx: usize, flags: u32, off: u64, va: u64, sz: u64| {
            let o = 64 + idx * 56;
            b[o..o + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
            b[o + 4..o + 8].copy_from_slice(&flags.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&off.to_le_bytes());
            b[o + 16..o + 24].copy_from_slice(&va.to_le_bytes());
            b[o + 24..o + 32].copy_from_slice(&va.to_le_bytes());
            b[o + 32..o + 40].copy_from_slice(&sz.to_le_bytes());
            b[o + 40..o + 48].copy_from_slice(&sz.to_le_bytes());
            b[o + 48..o + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        };
        write_phdr(&mut buf, 0, 5, 0x1000, text_va, 0x1000); // PF_R | PF_X
        write_phdr(&mut buf, 1, 4, 0x2000, rodata_va, 0x1000); // PF_R
        write_phdr(&mut buf, 2, 6, 0x3000, data_va, 0x1000); // PF_R | PF_W

        buf[0x1000..0x1000 + text.len()].copy_from_slice(text);
        buf[0x2000..0x2000 + rodata.len()].copy_from_slice(rodata);
        buf[0x3000..0x3000 + data.len()].copy_from_slice(data);
        buf
    }

    fn build_pe(code: &[u8], rdata: &[u8], data: &[u8]) -> (u64, Vec<u8>) {
        let base = 0x1_4000_0000u64;
        let mut buf = vec![0u8; 0x1000];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let pe = 0x80;
        buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
        buf[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        buf[pe + 6..pe + 8].copy_from_slice(&3u16.to_le_bytes()); // 3 sections
        buf[pe + 20..pe + 22].copy_from_slice(&0xf0u16.to_le_bytes()); // SizeOfOptionalHeader
        buf[pe + 22..pe + 24].copy_from_slice(&0x0022u16.to_le_bytes()); // EXECUTABLE | LARGE_ADDR

        let opt = pe + 24;
        buf[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
        buf[opt + 24..opt + 32].copy_from_slice(&base.to_le_bytes()); // ImageBase
        buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
        buf[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes()); // SizeOfImage
        buf[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

        let sh = opt + 0xf0;
        let write_sec =
            |b: &mut [u8], idx: usize, name: &[u8; 8], rva: u32, raw_off: u32, chars: u32| {
                let o = sh + idx * 40;
                b[o..o + 8].copy_from_slice(name);
                b[o + 8..o + 12].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
                b[o + 12..o + 16].copy_from_slice(&rva.to_le_bytes());
                b[o + 16..o + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
                b[o + 20..o + 24].copy_from_slice(&raw_off.to_le_bytes());
                b[o + 36..o + 40].copy_from_slice(&chars.to_le_bytes());
            };
        write_sec(&mut buf, 0, b".text\0\0\0", 0x1000, 0x400, 0x6000_0020);
        write_sec(&mut buf, 1, b".rdata\0\0", 0x2000, 0x600, 0x4000_0040);
        write_sec(&mut buf, 2, b".data\0\0\0", 0x3000, 0x800, 0xC000_0040);

        buf[0x400..0x400 + code.len()].copy_from_slice(code);
        buf[0x600..0x600 + rdata.len()].copy_from_slice(rdata);
        buf[0x800..0x800 + data.len()].copy_from_slice(data);
        (base, buf)
    }

    #[test]
    fn elf_ro_pic_rel32_recovers_verifies_and_lowers() -> Result<()> {
        let text_va = 0x401000u64;
        let ro_va = 0x402000u64;
        let data_va = 0x403000u64;
        // cmp edi, 3; ja +0x20(default); mov r8d, 7 (unrelated); mov edi, edi (zero-ext);
        // lea rax, [rip+tbl]; movsxd rcx, [rax+rdi*4]; add rcx, rax; jmp rcx
        let mut text = vec![
            0x83, 0xff, 0x03, // 0x00: cmp edi, 3
            0x77, 0x1f, // 0x03: ja +0x1f -> 0x24 (default)
            0x41, 0xb8, 0x07, 0x00, 0x00, 0x00, // 0x05: mov r8d, 7
            0x89, 0xff, // 0x0b: mov edi, edi (zero-ext 32->64)
            0x48, 0x8d, 0x05, 0x00, 0x00, 0x00,
            0x00, // 0x0d: lea rax, [rip + disp] (len 7, next 0x14)
            0x48, 0x63, 0x0c, 0xb8, // 0x14: movsxd rcx, dword ptr [rax + rdi*4]
            0x48, 0x01, 0xc1, // 0x18: add rcx, rax
            0xff, 0xe1, // 0x1b: jmp rcx
        ];
        let lea_disp = (ro_va as i64 - (text_va + 0x14) as i64) as i32;
        text[0x10..0x14].copy_from_slice(&lea_disp.to_le_bytes());
        // Pad to 0x1e then case stubs + default:
        while text.len() < 0x1e {
            text.push(0x90);
        }
        // case 0 @ 0x1e: mov eax, 10; ret
        let c0 = text_va + text.len() as u64;
        text.extend_from_slice(&[0xb8, 10, 0, 0, 0, 0xc3]);
        // default @ 0x24: mov eax, 99; ret
        let def = text_va + text.len() as u64;
        assert_eq!(def, text_va + 0x24);
        text.extend_from_slice(&[0xb8, 99, 0, 0, 0, 0xc3]);
        // case 1 @ 0x2a: mov eax, 11; ret
        let c1 = text_va + text.len() as u64;
        text.extend_from_slice(&[0xb8, 11, 0, 0, 0, 0xc3]);
        // case 2 @ 0x30: mov eax, 12; ret
        let c2 = text_va + text.len() as u64;
        text.extend_from_slice(&[0xb8, 12, 0, 0, 0, 0xc3]);
        // case 3 @ 0x36: mov eax, 13; ret
        let c3 = text_va + text.len() as u64;
        text.extend_from_slice(&[0xb8, 13, 0, 0, 0, 0xc3]);

        let mut ro = Vec::new();
        for t in [c0, c1, c2, c3] {
            let rel = (t as i64 - ro_va as i64) as i32;
            ro.extend_from_slice(&rel.to_le_bytes());
        }

        let elf = build_elf(text_va, &text, ro_va, &ro, data_va, &[]);
        let image = Image::parse(&elf)?;
        let graph = image.function_structure(Some(Va(text_va)))?;
        image.verify_call_listing(&graph)?;
        verify_structure_jump_tables(&image, &graph, &SliceSource(&elf))?;

        assert_eq!(graph.jump_tables.len(), 1);
        let jt = &graph.jump_tables[0];
        assert_eq!(jt.branch_va, text_va + 0x1b);
        assert_eq!(jt.table_va, ro_va);
        assert_eq!(jt.entry_size, 4);
        assert_eq!(jt.case_count, 4);
        assert_eq!(jt.default_va, def);
        assert_eq!(jt.targets, vec![c0, c1, c2, c3]);
        assert_eq!(jt.provenance, PROV_PIC_REL32);
        assert!(!graph.boundaries.contains_key(&jt.branch_va));

        // Tamper test: mutating a target byte fails verify_jump_table_bytes.
        let mut tampered = elf.clone();
        tampered[0x2000] ^= 0x01;
        assert!(verify_jump_table_bytes(&image, jt, &SliceSource(&tampered)).is_err());
        // Tamper test: mutating target vector fails verify_jump_table_bytes.
        let mut bad_jt = jt.clone();
        bad_jt.targets[0] = c1;
        assert!(verify_jump_table_bytes(&image, &bad_jt, &SliceSource(&elf)).is_err());
        // Tamper test: verify_call_listing rejects forged jump table.
        let mut bad_graph = graph;
        bad_graph.jump_tables[0].targets[0] = c1;
        assert!(image.verify_call_listing(&bad_graph).is_err());
        Ok(())
    }

    #[test]
    fn elf_signed_bound_writable_table_and_bad_target_fail_closed() -> Result<()> {
        let text_va = 0x401000u64;
        let ro_va = 0x402000u64;
        let data_va = 0x403000u64;

        // 1. Signed `jg` instead of unsigned `ja` MUST fail closed.
        let mut signed_text = vec![
            0x83, 0xff, 0x02, // cmp edi, 2
            0x7f, 0x10, // jg +0x10 -> 0x15 (SIGNED!)
            0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, // lea rax, [rip+ro]
            0x48, 0x63, 0x0c, 0xb8, // movsxd rcx, [rax+rdi*4]
            0x48, 0x01, 0xc1, // add rcx, rax
            0xff, 0xe1, // jmp rcx
            0xc3, // 0x15: ret
        ];
        let disp = (ro_va as i64 - (text_va + 0x0c) as i64) as i32;
        signed_text[0x08..0x0c].copy_from_slice(&disp.to_le_bytes());
        let rel = ((text_va + 0x15) as i64 - ro_va as i64) as i32;
        let mut ro = Vec::new();
        for _ in 0..3 {
            ro.extend_from_slice(&rel.to_le_bytes());
        }
        let elf = build_elf(text_va, &signed_text, ro_va, &ro, data_va, &[]);
        let g = Image::parse(&elf)?.function_structure(Some(Va(text_va)))?;
        assert!(g.jump_tables.is_empty());
        assert!(
            g.boundaries
                .get(&(text_va + 0x13))
                .is_some_and(|b| b.provenance == "unresolved_indirect_jump")
        );

        // 2. Writable `.data` table MUST fail closed.
        let mut wr_text = signed_text.clone();
        wr_text[0x03] = 0x77; // ja (unsigned)
        let wr_disp = (data_va as i64 - (text_va + 0x0c) as i64) as i32;
        wr_text[0x08..0x0c].copy_from_slice(&wr_disp.to_le_bytes());
        let wr_rel = ((text_va + 0x15) as i64 - data_va as i64) as i32;
        let mut wr_data = Vec::new();
        for _ in 0..3 {
            wr_data.extend_from_slice(&wr_rel.to_le_bytes());
        }
        let elf = build_elf(text_va, &wr_text, ro_va, &[], data_va, &wr_data);
        let g = Image::parse(&elf)?.function_structure(Some(Va(text_va)))?;
        assert!(g.jump_tables.is_empty());

        // 3. Single invalid/non-executable target rejects the entire table.
        let mut ok_text = signed_text;
        ok_text[0x03] = 0x77; // ja
        let mut bad_ro = Vec::new();
        bad_ro.extend_from_slice(&rel.to_le_bytes());
        bad_ro.extend_from_slice(&rel.to_le_bytes());
        bad_ro.extend_from_slice(&(0x1000i32).to_le_bytes()); // points into .rodata (non-exec!)
        let elf = build_elf(text_va, &ok_text, ro_va, &bad_ro, data_va, &[]);
        let g = Image::parse(&elf)?.function_structure(Some(Va(text_va)))?;
        assert!(g.jump_tables.is_empty());
        Ok(())
    }

    #[test]
    fn pe_ro_rva32_recovers_and_verifies() -> Result<()> {
        // cmp ecx, 2; jae default; mov ecx, ecx; lea rdx, [rip + image_base];
        // mov eax, [rdx + rcx*4 + 0x2000]; add rax, rdx; jmp rax
        let base = 0x1_4000_0000u64;
        let text_va = base + 0x1000;
        let mut code = vec![
            0x83, 0xf9, 0x02, // 0x00: cmp ecx, 2
            0x73, 0x17, // 0x03: jae +0x17 -> 0x1c (case_count = 2)
            0x89, 0xc9, // 0x05: mov ecx, ecx (zero-ext 32->64)
            0x48, 0x8d, 0x15, 0x00, 0x00, 0x00, 0x00, // 0x07: lea rdx, [rip+disp] (next 0x0e)
            0x8b, 0x84, 0x8a, 0x00, 0x20, 0x00,
            0x00, // 0x0e: mov eax, dword ptr [rdx+rcx*4+0x2000]
            0x48, 0x01, 0xd0, // 0x15: add rax, rdx
            0xff, 0xe0, // 0x18: jmp rax
            0x90, 0x90, // 0x1a: pad
            0xb8, 0x00, 0x00, 0x00, 0x00, 0xc3, // 0x1c: default
            0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // 0x22: case 0
            0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3, // 0x28: case 1
        ];
        let base_disp = (base as i64 - (text_va + 0x0e) as i64) as i32;
        code[0x0a..0x0e].copy_from_slice(&base_disp.to_le_bytes());

        let mut rdata = Vec::new();
        rdata.extend_from_slice(&0x1022u32.to_le_bytes());
        rdata.extend_from_slice(&0x1028u32.to_le_bytes());

        let (parsed_base, pe) = build_pe(&code, &rdata, &[]);
        assert_eq!(parsed_base, base);
        let image = Image::parse(&pe)?;
        let graph = image.function_structure(Some(Va(text_va)))?;
        image.verify_call_listing(&graph)?;
        verify_structure_jump_tables(&image, &graph, &SliceSource(&pe))?;

        assert_eq!(graph.jump_tables.len(), 1);
        let jt = &graph.jump_tables[0];
        assert_eq!(jt.provenance, PROV_RVA32);
        assert_eq!(jt.entry_size, 4);
        assert_eq!(jt.case_count, 2);
        assert_eq!(jt.table_va, base + 0x2000);
        assert_eq!(jt.default_va, text_va + 0x1c);
        assert_eq!(jt.targets, vec![text_va + 0x22, text_va + 0x28]);
        Ok(())
    }

    #[test]
    fn elf_ro_abs64_and_unresolved_indirect_call_boundary() -> Result<()> {
        let text_va = 0x401000u64;
        let ro_va = 0x402000u64;
        let data_va = 0x403000u64;
        // cmp rdi, 1; ja default; lea rax, [rip+tbl]; jmp qword ptr [rax+rdi*8]
        let mut text = vec![
            0x48, 0x83, 0xff, 0x01, // 0x00: cmp rdi, 1 (64-bit bound)
            0x77, 0x0a, // 0x04: ja +0x0a -> 0x10
            0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, // 0x06: lea rax, [rip+tbl] (next 0x0d)
            0xff, 0x24, 0xf8, // 0x0d: jmp qword ptr [rax + rdi*8]
            0xff, 0xd0, // 0x10: default: call rax (unresolved indirect call!)
            0xc3, // 0x12: ret
            0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // 0x13: case 0
            0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3, // 0x19: case 1
        ];
        let disp = (ro_va as i64 - (text_va + 0x0d) as i64) as i32;
        text[0x09..0x0d].copy_from_slice(&disp.to_le_bytes());

        let mut ro = Vec::new();
        ro.extend_from_slice(&(text_va + 0x13).to_le_bytes());
        ro.extend_from_slice(&(text_va + 0x19).to_le_bytes());

        let elf = build_elf(text_va, &text, ro_va, &ro, data_va, &[]);
        let image = Image::parse(&elf)?;
        let graph = image.function_structure(Some(Va(text_va)))?;
        image.verify_call_listing(&graph)?;
        verify_structure_jump_tables(&image, &graph, &SliceSource(&elf))?;

        assert_eq!(graph.jump_tables.len(), 1);
        let jt = &graph.jump_tables[0];
        assert_eq!(jt.provenance, PROV_ABS64);
        assert_eq!(jt.entry_size, 8);
        assert_eq!(jt.case_count, 2);
        assert_eq!(jt.targets, vec![text_va + 0x13, text_va + 0x19]);

        // Unresolved `call rax` at 0x10 must record AmbiguousExit "unresolved_indirect_call"
        let call_note = graph
            .boundaries
            .get(&(text_va + 0x10))
            .expect("unresolved indirect call must record boundary");
        assert_eq!(
            call_note.kind,
            crate::structure::BoundaryKind::AmbiguousExit
        );
        assert_eq!(call_note.target, None);
        assert_eq!(call_note.provenance, "unresolved_indirect_call");
        assert!(
            graph
                .outgoing(text_va + 0x10)
                .any(|e| e.kind == Kind::Call && e.to.is_none())
        );
        assert!(
            graph
                .outgoing(text_va + 0x10)
                .any(|e| e.kind == Kind::Next && e.to == Some(text_va + 0x12))
        );
        Ok(())
    }

    #[test]
    fn reject_unextended_32bit_cmp_movzx_high_byte_xchg_and_side_entry() -> Result<()> {
        let text_va = 0x401000u64;
        let ro_va = 0x402000u64;
        let data_va = 0x403000u64;

        let make_ro = |target: u64, count: usize| -> Vec<u8> {
            let rel = (target as i64 - ro_va as i64) as i32;
            let mut ro = Vec::new();
            for _ in 0..count {
                ro.extend_from_slice(&rel.to_le_bytes());
            }
            ro
        };

        // (a) `cmp edi, 3; ja default; lea rax, [rip+ro]; movsxd rcx, [rax+rdi*4]; add rcx, rax; jmp rcx`
        // WITHOUT zero-extension of edi -> MUST be rejected (upper 32 bits of rdi unconstrained).
        let mut unext = vec![
            0x83, 0xff, 0x03, // 0x00: cmp edi, 3
            0x77, 0x10, // 0x03: ja +0x10 -> 0x15
            0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, // 0x05: lea rax, [rip+ro] (next 0x0c)
            0x48, 0x63, 0x0c, 0xb8, // 0x0c: movsxd rcx, [rax+rdi*4]
            0x48, 0x01, 0xc1, // 0x10: add rcx, rax
            0xff, 0xe1, // 0x13: jmp rcx
            0xc3, // 0x15: ret
        ];
        let d = (ro_va as i64 - (text_va + 0x0c) as i64) as i32;
        unext[0x08..0x0c].copy_from_slice(&d.to_le_bytes());
        let elf = build_elf(
            text_va,
            &unext,
            ro_va,
            &make_ro(text_va + 0x15, 4),
            data_va,
            &[],
        );
        let g = Image::parse(&elf)?.function_structure(Some(Va(text_va)))?;
        assert!(
            g.jump_tables.is_empty(),
            "unextended 32-bit cmp must be rejected"
        );

        // (b) `cmp eax, 2; ja default; movzx eax, ah; lea rdx, [rip+ro]; movsxd rcx, [rdx+rax*4]; add rcx, rdx; jmp rcx`
        // High-byte `ah` must NOT alias `al`/`eax` origin.
        let mut movzx_ah = vec![
            0x83, 0xf8, 0x02, // 0x00: cmp eax, 2
            0x77, 0x13, // 0x03: ja +0x13 -> 0x18
            0x0f, 0xb6, 0xc4, // 0x05: movzx eax, ah
            0x48, 0x8d, 0x15, 0x00, 0x00, 0x00, 0x00, // 0x08: lea rdx, [rip+ro] (next 0x0f)
            0x48, 0x63, 0x0c, 0x82, // 0x0f: movsxd rcx, [rdx+rax*4]
            0x48, 0x01, 0xd1, // 0x13: add rcx, rdx
            0xff, 0xe1, // 0x16: jmp rcx
            0xc3, // 0x18: ret
        ];
        let d = (ro_va as i64 - (text_va + 0x0f) as i64) as i32;
        movzx_ah[0x0b..0x0f].copy_from_slice(&d.to_le_bytes());
        let elf = build_elf(
            text_va,
            &movzx_ah,
            ro_va,
            &make_ro(text_va + 0x18, 3),
            data_va,
            &[],
        );
        let g = Image::parse(&elf)?.function_structure(Some(Va(text_va)))?;
        assert!(g.jump_tables.is_empty(), "movzx eax, ah must be rejected");

        // (c) `xchg r8, rdi` clobbers `rdi` inside dispatch -> MUST be rejected.
        let mut xchg = vec![
            0x48, 0x83, 0xff, 0x02, // 0x00: cmp rdi, 2
            0x77, 0x13, // 0x04: ja +0x13 -> 0x19
            0x49, 0x87, 0xf8, // 0x06: xchg r8, rdi
            0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, // 0x09: lea rax, [rip+ro] (next 0x10)
            0x48, 0x63, 0x0c, 0xb8, // 0x10: movsxd rcx, [rax+rdi*4]
            0x48, 0x01, 0xc1, // 0x14: add rcx, rax
            0xff, 0xe1, // 0x17: jmp rcx
            0xc3, // 0x19: ret
        ];
        let d = (ro_va as i64 - (text_va + 0x10) as i64) as i32;
        xchg[0x0c..0x10].copy_from_slice(&d.to_le_bytes());
        let elf = build_elf(
            text_va,
            &xchg,
            ro_va,
            &make_ro(text_va + 0x19, 3),
            data_va,
            &[],
        );
        let g = Image::parse(&elf)?.function_structure(Some(Va(text_va)))?;
        assert!(
            g.jump_tables.is_empty(),
            "xchg clobbering selector must be rejected"
        );

        // (d) Side-entry bypassing `cmp rdi, 2; ja default`:
        // 0x00: test esi, esi; 0x02: jne 0x0a (jumps straight into `lea rax, [rip+ro]`!)
        // 0x04: cmp rdi, 2; 0x08: ja 0x1a; 0x0a: lea rax, [rip+ro]; ...; 0x18: jmp rcx; 0x1a: ret
        let mut side = vec![
            0x85, 0xf6, // 0x00: test esi, esi
            0x75, 0x06, // 0x02: jne +0x06 -> 0x0a (side entry bypassing cmp/ja!)
            0x48, 0x83, 0xff, 0x02, // 0x04: cmp rdi, 2
            0x77, 0x10, // 0x08: ja +0x10 -> 0x1a
            0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, // 0x0a: lea rax, [rip+ro] (next 0x11)
            0x48, 0x63, 0x0c, 0xb8, // 0x11: movsxd rcx, [rax+rdi*4]
            0x48, 0x01, 0xc1, // 0x15: add rcx, rax
            0xff, 0xe1, // 0x18: jmp rcx
            0xc3, // 0x1a: ret
        ];
        let d = (ro_va as i64 - (text_va + 0x11) as i64) as i32;
        side[0x0d..0x11].copy_from_slice(&d.to_le_bytes());
        let elf = build_elf(
            text_va,
            &side,
            ro_va,
            &make_ro(text_va + 0x1a, 3),
            data_va,
            &[],
        );
        let image = Image::parse(&elf)?;
        let g = image.function_structure(Some(Va(text_va)))?;
        assert!(
            g.jump_tables.is_empty(),
            "side-entry into dispatch must revert jump table"
        );
        assert!(
            g.boundaries
                .get(&(text_va + 0x18))
                .is_some_and(|b| b.provenance == "unresolved_indirect_jump")
        );
        image.verify_call_listing(&g)?;
        Ok(())
    }
}
