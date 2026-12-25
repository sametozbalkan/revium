use super::{
    DispatchMatch, EntryKind, MAX_JUMP_TABLE_CASES, PROV_ABS64, PROV_PIC_REL32, PROV_RVA32,
};
use crate::structure::Line;
use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, OpAccess,
    OpKind, Register,
};
use std::collections::{BTreeMap, BTreeSet};

const MAX_BACKTRACK_INSNS: usize = 16;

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
