//! Calling-convention constants, `AbiCall` expression construction, and call-step emission.
use super::super::super::ir::{CallProvenance, CallSymbol, FpType};
use super::super::super::stack::{self, COUNT};
use super::super::super::{Op, Slot, Span, Trace};
use super::super::{Assign, Binding, Exit, Type, Use, fp_abi, infer};
use super::trials::pack_verified_args;
use crate::semantics::{ModRefSummary, RegClass, ReturnKind};
use anyhow::{Result, ensure};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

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

pub(super) fn volatile_mask(pe: bool) -> u16 {
    if pe {
        WIN64_VOLATILE_MASK
    } else {
        SYSV_VOLATILE_MASK
    }
}

pub(super) fn abi_arg_slots(pe: bool) -> &'static [u8] {
    if pe { &WIN64_ARGS } else { &SYSV_ARGS }
}

#[derive(Clone, Debug)]
pub(super) struct VerifiedInputSpec {
    pub(super) slot: u8,
    pub(super) reg_class: RegClass,
    pub(super) width_bits: u8,
    pub(super) pointer: bool,
}

#[derive(Clone, Debug)]
pub(super) struct ResolvedCall {
    pub(super) target: u64,
    pub(super) provenance: CallProvenance,
    pub(super) import_name: Option<CallSymbol>,
    pub(super) clobbered_mask: u16,
    pub(super) xmm_clobbered_mask: u16,
    pub(super) required_input_mask: u16,
    pub(super) required_xmm_input_mask: u16,
    pub(super) verified_inputs: Vec<VerifiedInputSpec>,
    pub(super) return_kind: ReturnKind,
    pub(super) wide_return: bool,
    pub(super) fp_return: Option<FpType>,
    pub(super) is_void: bool,
    pub(super) arg_count: u8,
    pub(super) wide_args: u8,
    pub(super) modref: ModRefSummary,
}

impl ResolvedCall {
    pub(super) fn external_import(target: u64, name: CallSymbol, pe: bool) -> Self {
        Self {
            target,
            provenance: CallProvenance::ExternalAbiImport,
            import_name: Some(name),
            clobbered_mask: volatile_mask(pe),
            xmm_clobbered_mask: fp_abi::xmm_clobbered_mask(pe),
            required_input_mask: 0,
            required_xmm_input_mask: 0,
            verified_inputs: Vec::new(),
            return_kind: ReturnKind::Unresolved,
            wide_return: true,
            fp_return: None,
            is_void: false,
            arg_count: abi_arg_slots(pe).len() as u8,
            wide_args: 0x3f,
            modref: ModRefSummary::conservative_unknown(vec![target], "External import ABI call"),
        }
    }

    pub(super) fn unverified_internal(target: u64, pe: bool) -> Self {
        Self {
            target,
            provenance: CallProvenance::UnverifiedInternalAbi,
            import_name: None,
            clobbered_mask: volatile_mask(pe),
            xmm_clobbered_mask: fp_abi::xmm_clobbered_mask(pe),
            required_input_mask: 0,
            required_xmm_input_mask: 0,
            verified_inputs: Vec::new(),
            return_kind: ReturnKind::Unresolved,
            wide_return: true,
            fp_return: None,
            is_void: false,
            arg_count: abi_arg_slots(pe).len() as u8,
            wide_args: 0x3f,
            modref: ModRefSummary::conservative_unknown(
                vec![target],
                "Unverified internal ABI call",
            ),
        }
    }
}

pub(super) fn infer_fp_return_from_resume(
    traces: &Map<u64, Trace>,
    resume: u64,
    plt_thunks: &Map<u64, String>,
) -> Option<FpType> {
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
                | Op::FloatCmp32 { .. }
                | Op::FloatCmpConst32 { .. } => FpType::Float32,
                _ => FpType::Float64,
            });
        }
        // Check direct calls or tail jumps to known FP-arg libm/imported functions (e.g. `exp@plt`
        // consuming `xmm0` right after `luaL_checknumber`).
        let import_name = match &step.raw {
            Op::DirectCall(dst) | Op::Jump(dst) => plt_thunks.get(dst).map(String::as_str),
            Op::ImportCallSlot { import_name, .. } | Op::ImportTailSlot { import_name, .. } => {
                Some(import_name.as_str())
            }
            _ => None,
        };
        if let Some(name) = import_name
            && let Some(arg_tys) = fp_abi::known_math_fp_arg_types(name)
            && let Some(&first_ty) = arg_tys.first()
        {
            return Some(match first_ty {
                Type::Float32 => FpType::Float32,
                _ => FpType::Float64,
            });
        }
        if matches!(
            step.raw,
            Op::DirectCall(_) | Op::Jump(_) | Op::ImportCallSlot { .. } | Op::ImportTailSlot { .. }
        ) {
            return None;
        }
        if step.destination == Some(xmm0) {
            return None;
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_abi_call_expr(
    info: &ResolvedCall,
    tail: bool,
    noreturn: bool,
    pe: bool,
    state: &[Use; COUNT],
    clobbered: u16,
    xmm_clobbered: u16,
    read_gpr_inputs: u16,
    bindings: &[Binding],
) -> Result<Op<Use>> {
    // Fail closed if any proven callee input register was clobbered by an earlier
    // call and never reloaded (also guards custom-ABI callees kept unverified).
    if info.required_input_mask != 0 {
        ensure!(
            (clobbered & info.required_input_mask) == 0,
            "clobbered verified call argument"
        );
    }
    if info.provenance == CallProvenance::VerifiedSummary {
        ensure!(
            (xmm_clobbered & info.required_xmm_input_mask) == 0,
            "clobbered verified XMM call argument"
        );
        let packed = pack_verified_args(
            &info.verified_inputs,
            pe,
            state,
            clobbered,
            xmm_clobbered,
            bindings,
        )?;
        let (wide_return, fp_return, is_void) = match info.return_kind {
            ReturnKind::Void => (false, None, true),
            ReturnKind::Gpr { width_bits } => (width_bits == 64, None, false),
            ReturnKind::Xmm32 => (false, Some(FpType::Float32), false),
            ReturnKind::Xmm64 => (false, Some(FpType::Float64), false),
            ReturnKind::Unresolved => (info.wide_return, info.fp_return, info.is_void),
        };
        return Ok(Op::AbiCall {
            target: info.target,
            args: packed.args,
            arg_count: packed.arg_count,
            wide_args: packed.wide_args,
            wide_return,
            clobbered_mask: info.clobbered_mask,
            provenance: info.provenance,
            import_name: info.import_name,
            tail,
            noreturn,
            fp_args: packed.fp_args,
            fp_return,
            xmm_clobbered_mask: info.xmm_clobbered_mask,
            is_void,
            fp_single_mask: packed.fp_single_mask,
            pointer_args: packed.pointer_args,
            writes_memory: info.modref.unknown_mem_mod || !info.modref.is_read_only(),
            unknown_mem_effects: info.modref.unknown_mem_mod,
        });
    }

    let arg_slots = abi_arg_slots(pe);
    let mut args = [None; 6];
    let mut wide_args = info.wide_args;
    let max_args = usize::from(info.arg_count).min(arg_slots.len());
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
    let mut actual_count = if let Some(hi) = highest_def {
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
    let mut fp_single_mask = 0u8;
    if pe {
        let known_fp_tys = info
            .import_name
            .as_ref()
            .and_then(|s| fp_abi::known_math_fp_arg_types(s.as_str()));
        for (i, &gpr_slot) in arg_slots.iter().take(4).enumerate() {
            if (fp_info.fp_args & (1u8 << i)) == 0 {
                continue;
            }
            let xmm_val = state[stack::XMM_BASE as usize + i];
            let force_fp = known_fp_tys.is_some_and(|tys| i < tys.len());
            let use_xmm = if force_fp {
                true
            } else {
                match (args[i], xmm_val) {
                    // Preserve a back-filled `Use::Input(gpr)` if that live-in GPR was
                    // actually read earlier (let `assumptions.rs` flag the ambiguity);
                    // otherwise let defined `xmm{i}` win the untouched positional gap
                    // (e.g. `rdx` between `ecx` and `r8d` in `win64_mixed`).
                    (Some(Use::Input(s)), Use::Def(_)) if s == Slot(gpr_slot) => {
                        (read_gpr_inputs & (1u16 << gpr_slot)) == 0
                    }
                    (Some(Use::Input(_)), _) => false,
                    (Some(Use::Def(gpr_id)), Use::Def(xmm_id)) => xmm_id > gpr_id,
                    (Some(Use::Def(_)), _) => false,
                    _ => true,
                }
            };
            if use_xmm {
                args[i] = Some(xmm_val);
                fp_args |= 1u8 << i;
                if matches!(xmm_val, Use::Def(id) if bindings[id].ty == Type::Float32)
                    || known_fp_tys.is_some_and(|tys| tys.get(i) == Some(&Type::Float32))
                {
                    fp_single_mask |= 1u8 << i;
                }
                actual_count = actual_count.max((i + 1) as u8);
            }
        }
    } else {
        let int_count = usize::from(actual_count);
        let max_xmm_pos = (0..8usize)
            .rev()
            .find(|&pos| (fp_info.fp_args & (1u8 << pos)) != 0)
            .map_or(0, |pos| pos + 1);
        ensure!(
            int_count + max_xmm_pos <= 6,
            "ABI call exceeds 6 combined integer and FP arguments"
        );
        for pos in 0..max_xmm_pos {
            let idx = int_count + pos;
            fp_args |= 1u8 << idx;
            if (fp_info.fp_args & (1u8 << pos)) != 0 {
                let xmm_val = state[stack::XMM_BASE as usize + pos];
                args[idx] = Some(xmm_val);
                if matches!(xmm_val, Use::Def(id) if bindings[id].ty == Type::Float32) {
                    fp_single_mask |= 1u8 << idx;
                }
            }
        }
        actual_count = (int_count + max_xmm_pos) as u8;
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
        is_void: false,
        fp_single_mask,
        pointer_args: 0,
        writes_memory: true,
        unknown_mem_effects: true,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_non_tail_call(
    info: &ResolvedCall,
    source: Span,
    is_nr: bool,
    pe: bool,
    in_loop: bool,
    traces: &Map<u64, Trace>,
    plt_thunks: &Map<u64, String>,
    state: &mut [Use; COUNT],
    clobbered: &mut u16,
    xmm_clobbered: &mut u16,
    read_gpr_inputs: u16,
    escaped_all: bool,
    escaped_min_offset: Option<i32>,
    stack: &mut stack::Slots,
    bindings: &mut Vec<Binding>,
    used_defs: &mut Set<usize>,
    body: &mut Vec<Assign>,
) -> Result<Exit> {
    let resume = source.va + u64::from(source.len);
    let mut expr = build_abi_call_expr(
        info,
        false,
        is_nr,
        pe,
        state,
        *clobbered,
        *xmm_clobbered,
        read_gpr_inputs,
        bindings,
    )?;
    if !is_nr
        && info.provenance != CallProvenance::VerifiedSummary
        && let Op::AbiCall { fp_return, .. } = &mut expr
        && fp_return.is_none()
    {
        *fp_return = infer_fp_return_from_resume(traces, resume, plt_thunks);
    }
    if matches!(
        expr,
        Op::AbiCall {
            fp_return: Some(_),
            ..
        }
    ) && in_loop
        && info.provenance != CallProvenance::VerifiedSummary
    {
        anyhow::bail!("unsupported XMM write in loop");
    }
    let (ret_slot, is_void_call, next_clob, next_xmm_clob) = match expr {
        Op::AbiCall {
            is_void: true,
            xmm_clobbered_mask,
            ..
        } => (
            Slot(0),
            true,
            *clobbered | info.clobbered_mask,
            *xmm_clobbered | xmm_clobbered_mask,
        ),
        Op::AbiCall {
            fp_return,
            xmm_clobbered_mask,
            ..
        } if fp_return.is_some() => (
            Slot(stack::XMM_BASE),
            false,
            *clobbered | info.clobbered_mask,
            (*xmm_clobbered | xmm_clobbered_mask) & !(1u16 << 0),
        ),
        Op::AbiCall {
            xmm_clobbered_mask, ..
        } => (
            Slot(0),
            false,
            (*clobbered | info.clobbered_mask) & !(1u16 << 0),
            *xmm_clobbered | xmm_clobbered_mask,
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
        source,
        expr,
    });
    if !is_void_call {
        state[ret_slot.0 as usize] = Use::Def(output.id);
    }
    *clobbered = next_clob;
    *xmm_clobbered = next_xmm_clob;

    // Mod/Ref-aware stack invalidation:
    // - Preserve ALL stack slots across verified read-only calls.
    // - For verified writing calls, honor negative/inexact ModRef write offsets
    //   so writes below `escaped_min_offset` cannot leave stale slots live.
    let must_invalidate = info.provenance != CallProvenance::VerifiedSummary
        || info.modref.unknown_mem_mod
        || !info.modref.is_read_only();
    if must_invalidate {
        if escaped_all {
            stack.invalidate_all();
            stack.set_barrier_def(output.id);
        } else if let Some(min_off) = escaped_min_offset {
            let has_inexact_write = info.provenance == CallProvenance::VerifiedSummary
                && info
                    .modref
                    .ranges
                    .iter()
                    .any(|r| r.kind.is_write() && !r.exact);
            let neg_delta = if info.provenance == CallProvenance::VerifiedSummary {
                info.modref
                    .ranges
                    .iter()
                    .filter(|r| r.kind.is_write() && r.offset_lo < 0)
                    .map(|r| r.offset_lo)
                    .min()
            } else {
                None
            };
            if has_inexact_write {
                stack.invalidate_all();
            } else {
                match neg_delta {
                    Some(neg) => match i64::from(min_off)
                        .checked_add(neg)
                        .and_then(|v| i32::try_from(v).ok())
                    {
                        Some(adjusted) => stack.invalidate_from(adjusted),
                        None => stack.invalidate_all(),
                    },
                    None => stack.invalidate_from(min_off),
                }
            }
            stack.set_barrier_def(output.id);
        }
    }
    Ok(if is_nr {
        Exit::NoReturn
    } else {
        Exit::Next(resume)
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_tail_call(
    info: &ResolvedCall,
    source: Span,
    is_nr: bool,
    pe: bool,
    state: &[Use; COUNT],
    clobbered: u16,
    xmm_clobbered: u16,
    read_gpr_inputs: u16,
    bindings: &mut Vec<Binding>,
    used_defs: &mut Set<usize>,
    body: &mut Vec<Assign>,
) -> Result<Exit> {
    let expr = build_abi_call_expr(
        info,
        true,
        is_nr,
        pe,
        state,
        clobbered,
        xmm_clobbered,
        read_gpr_inputs,
        bindings,
    )?;
    let (ret_slot, is_void_call) = match expr {
        Op::AbiCall { is_void: true, .. } => (Slot(0), true),
        Op::AbiCall { fp_return, .. } if fp_return.is_some() => (Slot(stack::XMM_BASE), false),
        _ => (Slot(0), false),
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
        source,
        expr,
    });
    Ok(if is_nr {
        Exit::NoReturn
    } else if is_void_call {
        Exit::Return(None)
    } else {
        Exit::Return(Some(Use::Def(output.id)))
    })
}
