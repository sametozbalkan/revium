//! Verified ABI argument packing over Revium call/CFG state.
//!
//! Independently implemented in safe Rust (design reference: Ghidra `fspec.cc`
//! active/inactive/no-use trial concepts and SysV/Win64 `.cspec` argument groups).
//! Hard invariants:
//! - SysV AMD64 (`!pe`) keeps integer (`rdi..r9`) and FP (`xmm0..xmm7`) sequences
//!   independent and preserves `None` placeholders for sparse intermediate XMM
//!   slots (never compacting `xmm1` into `xmm0`).
//! - Win64 (`pe`) enforces coupled positional `<group>` slots
//!   (`(rcx|xmm0), (rdx|xmm1), (r8|xmm2), (r9|xmm3)`).
//! - An ABI slot alone never establishes a parameter or return type.
use super::super::super::stack::{self, COUNT};
use super::super::{Binding, Type, Use};
use super::args::{VerifiedInputSpec, abi_arg_slots};
use crate::semantics::RegClass;
use anyhow::{Result, ensure};

pub(super) struct PackedVerifiedArgs {
    pub(super) args: [Option<Use>; 6],
    pub(super) arg_count: u8,
    pub(super) wide_args: u8,
    pub(super) fp_args: u8,
    pub(super) fp_single_mask: u8,
    pub(super) pointer_args: u8,
}

/// Assemble exact `Op::AbiCall` argument slots for a machine-verified callee.
pub(super) fn pack_verified_args(
    verified_inputs: &[VerifiedInputSpec],
    pe: bool,
    state: &[Use; COUNT],
    clobbered: u16,
    xmm_clobbered: u16,
    bindings: &[Binding],
) -> Result<PackedVerifiedArgs> {
    let mut args = [None; 6];
    let mut wide_args = 0u8;
    let mut fp_args = 0u8;
    let mut fp_single_mask = 0u8;
    let mut pointer_args = 0u8;

    let gpr_order = abi_arg_slots(pe);

    let set_gpr_flags = |idx: usize,
                         val: Use,
                         spec: &VerifiedInputSpec,
                         wide_args: &mut u8,
                         pointer_args: &mut u8| {
        if spec.pointer {
            *pointer_args |= 1u8 << idx;
            *wide_args |= 1u8 << idx;
        } else if spec.width_bits == 64
            || matches!(
                val,
                Use::Def(id) if matches!(bindings[id].ty, Type::Wide64 | Type::Address64)
            )
        {
            *wide_args |= 1u8 << idx;
        }
    };

    let set_xmm_flags = |idx: usize,
                         val: Use,
                         spec: &VerifiedInputSpec,
                         fp_args: &mut u8,
                         fp_single_mask: &mut u8| {
        *fp_args |= 1u8 << idx;
        let is_f32 = spec.width_bits == 32
            || matches!(val, Use::Def(id) if bindings[id].ty == Type::Float32);
        if is_f32 {
            *fp_single_mask |= 1u8 << idx;
        }
    };

    if pe {
        // Win64 coupled `<group>` slots 0..4: (rcx|xmm0), (rdx|xmm1), (r8|xmm2), (r9|xmm3).
        let mut arg_count = 0u8;
        for (pos, &gpr_slot) in gpr_order.iter().take(4).enumerate() {
            let gpr_spec = verified_inputs
                .iter()
                .find(|inp| inp.reg_class == RegClass::Gpr && inp.slot == gpr_slot);
            let xmm_spec = verified_inputs
                .iter()
                .find(|inp| inp.reg_class == RegClass::Xmm && inp.slot == pos as u8);
            match (gpr_spec, xmm_spec) {
                (Some(gs), None) => {
                    ensure!(
                        (clobbered & (1u16 << gpr_slot)) == 0,
                        "clobbered verified call argument"
                    );
                    let val = state[usize::from(gpr_slot)];
                    args[pos] = Some(val);
                    set_gpr_flags(pos, val, gs, &mut wide_args, &mut pointer_args);
                    arg_count = (pos as u8) + 1;
                }
                (None, Some(xs)) => {
                    ensure!(
                        (xmm_clobbered & (1u16 << pos)) == 0,
                        "clobbered verified XMM call argument"
                    );
                    let val = state[usize::from(stack::XMM_BASE) + pos];
                    args[pos] = Some(val);
                    set_xmm_flags(pos, val, xs, &mut fp_args, &mut fp_single_mask);
                    arg_count = (pos as u8) + 1;
                }
                (Some(_), Some(_)) => {
                    anyhow::bail!("Win64 verified callee conflicts on coupled slot {pos}");
                }
                (None, None) => {}
            }
        }
        Ok(PackedVerifiedArgs {
            args,
            arg_count,
            wide_args,
            fp_args,
            fp_single_mask,
            pointer_args,
        })
    } else {
        // SysV AMD64: independent GPR sequence (`rdi..r9`) then independent XMM
        // sequence (`xmm0..xmm7`), preserving sparse positional placeholders (`None`).
        let mut max_gpr_pos = 0usize;
        for (pos, &gpr_slot) in gpr_order.iter().enumerate() {
            if verified_inputs
                .iter()
                .any(|inp| inp.reg_class == RegClass::Gpr && inp.slot == gpr_slot)
            {
                max_gpr_pos = pos + 1;
            }
        }
        let max_xmm_pos = verified_inputs
            .iter()
            .filter(|inp| inp.reg_class == RegClass::Xmm && inp.slot < 8)
            .map(|inp| usize::from(inp.slot) + 1)
            .max()
            .unwrap_or(0);
        ensure!(
            max_gpr_pos + max_xmm_pos <= 6,
            "ABI call exceeds 6 combined integer and FP arguments"
        );

        let mut idx = 0usize;
        for &gpr_slot in gpr_order.iter().take(max_gpr_pos) {
            if let Some(gs) = verified_inputs
                .iter()
                .find(|inp| inp.reg_class == RegClass::Gpr && inp.slot == gpr_slot)
            {
                ensure!(
                    (clobbered & (1u16 << gpr_slot)) == 0,
                    "clobbered verified call argument"
                );
                let val = state[usize::from(gpr_slot)];
                args[idx] = Some(val);
                set_gpr_flags(idx, val, gs, &mut wide_args, &mut pointer_args);
            }
            // Leave `None` if an intermediate positional GPR slot is unused by callee.
            idx += 1;
        }
        for pos in 0..max_xmm_pos {
            fp_args |= 1u8 << idx;
            if let Some(xs) = verified_inputs
                .iter()
                .find(|inp| inp.reg_class == RegClass::Xmm && inp.slot == pos as u8)
            {
                ensure!(
                    (xmm_clobbered & (1u16 << pos)) == 0,
                    "clobbered verified XMM call argument"
                );
                let val = state[usize::from(stack::XMM_BASE) + pos];
                args[idx] = Some(val);
                set_xmm_flags(idx, val, xs, &mut fp_args, &mut fp_single_mask);
            }
            // Leave `args[idx] = None` with `fp_args` bit set for sparse intermediate XMM slots.
            idx += 1;
        }
        Ok(PackedVerifiedArgs {
            args,
            arg_count: idx as u8,
            wide_args,
            fp_args,
            fp_single_mask,
            pointer_args,
        })
    }
}
