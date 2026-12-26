//! Calling-convention constants, `AbiCall` expression construction, and call-step emission.
use super::super::super::ir::{CallProvenance, CallSymbol, FpType};
use super::super::super::stack::{self, COUNT};
use super::super::super::{Op, Slot, Span, Trace};
use super::super::{Assign, Binding, Exit, Type, Use, fp_abi, infer};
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

pub(super) struct ResolvedCall {
    pub(super) target: u64,
    pub(super) provenance: CallProvenance,
    pub(super) import_name: Option<CallSymbol>,
    pub(super) clobbered_mask: u16,
    pub(super) required_input_mask: u16,
    pub(super) wide_return: bool,
    pub(super) arg_count: u8,
    pub(super) wide_args: u8,
}

impl ResolvedCall {
    pub(super) fn external_import(target: u64, name: CallSymbol, pe: bool) -> Self {
        Self {
            target,
            provenance: CallProvenance::ExternalAbiImport,
            import_name: Some(name),
            clobbered_mask: volatile_mask(pe),
            required_input_mask: 0,
            wide_return: true,
            arg_count: abi_arg_slots(pe).len() as u8,
            wide_args: 0x3f,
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
                actual_count = actual_count.max((i + 1) as u8);
            }
        }
    } else {
        let int_count = usize::from(actual_count);
        let mut fp_count = 0usize;
        for pos in 0..8usize {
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
    {
        anyhow::bail!("unsupported XMM write in loop");
    }
    let (ret_slot, next_clob, next_xmm_clob) = match expr {
        Op::AbiCall {
            fp_return,
            xmm_clobbered_mask,
            ..
        } if fp_return.is_some() => (
            Slot(stack::XMM_BASE),
            *clobbered | info.clobbered_mask,
            (*xmm_clobbered | xmm_clobbered_mask) & !(1u16 << 0),
        ),
        Op::AbiCall {
            xmm_clobbered_mask, ..
        } => (
            Slot(0),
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
    state[ret_slot.0 as usize] = Use::Def(output.id);
    *clobbered = next_clob;
    *xmm_clobbered = next_xmm_clob;
    if info.provenance != CallProvenance::VerifiedSummary {
        if escaped_all {
            stack.invalidate_all();
            stack.set_barrier_def(output.id);
        } else if let Some(min_off) = escaped_min_offset {
            stack.invalidate_from(min_off);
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
    let ret_slot = match expr {
        Op::AbiCall { fp_return, .. } if fp_return.is_some() => Slot(stack::XMM_BASE),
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
        source,
        expr,
    });
    Ok(if is_nr {
        Exit::NoReturn
    } else {
        Exit::Return(Some(Use::Def(output.id)))
    })
}
