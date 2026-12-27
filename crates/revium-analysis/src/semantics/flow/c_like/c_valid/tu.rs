//! Translation unit assembly: headers, helpers, stack buffer, strings, tables, globals, prototypes.
use super::*;

impl<'a> Emitter<'a> {
    pub(super) fn emit(&mut self, p: &Program) -> Result<CValidOutput> {
        let sig = self.signature_line();
        let entry_span = first_span(&p.nodes[0]);
        let exit_span = p.nodes.last().unwrap().end;

        // Emit body rows into a temporary buffer so we know every helper/header/stack
        // requirement before assembling the final TU header, AND so we can hoist all
        // actually-used locals to function scope.
        let mut body_rows = Vec::new();
        std::mem::swap(&mut self.rows, &mut body_rows);

        if !(self.try_emit_single_block(p)
            || self.try_emit_diamond(p)
            || self.try_emit_early_returns(p)
            || self.try_emit_single_arm_if(p)
            || self.try_emit_simple_loop(p))
        {
            self.emit_explicit_cfg(p);
        }

        // Record any modeled VA not yet attached to a row (e.g., absorbed pure ops)
        // on the first body row or exit row so provenance is 100% complete.
        let mut missing_spans = Vec::new();
        for n in &p.nodes {
            if let Some(m) = n.marker
                && !self.covered_vas.contains(&m.va)
            {
                missing_spans.push(m);
            }
            for a in &n.body {
                if !self.covered_vas.contains(&a.source.va) {
                    missing_spans.push(a.source);
                }
            }
            if !self.covered_vas.contains(&n.end.va) {
                missing_spans.push(n.end);
            }
        }
        missing_spans.sort_unstable_by_key(|s| s.va);
        missing_spans.dedup_by_key(|s| s.va);

        let emitted_body = std::mem::take(&mut self.rows);

        // Build final `rows`: signature + hoisted decls + body + closing brace.
        self.push_row(0, vec![entry_span], format!("{sig} {{"));

        // Unused parameter silencers (`-Wunused-parameter`).
        for p_spec in self.params.clone() {
            if !p_spec.used {
                self.push_row(1, vec![entry_span], format!("(void){};", p_spec.name));
            }
        }

        // Local stack backing buffer when any stack op is emitted (bounded, S6).
        if self.has_stack_ops {
            let base_raw = 0i64
                .saturating_sub(self.stack_min_off)
                .max(0)
                .saturating_add(16);
            let base_off = (base_raw.saturating_add(15) / 16).saturating_mul(16);
            let size_raw = base_off
                .saturating_add(self.stack_max_off.max(0))
                .saturating_add(32);
            let frame_size = size_raw.max(512);
            ensure!(
                frame_size <= MAX_C_VALID_STACK_BYTES,
                "c_valid stack frame extent ({frame_size} bytes) exceeds {MAX_C_VALID_STACK_BYTES}-byte limit"
            );
            self.push_row(
                1,
                vec![entry_span],
                format!("uint8_t revium_stack[{frame_size}] = {{0}};"),
            );
            self.push_row(
                1,
                vec![entry_span],
                format!("uintptr_t entry_rsp = (uintptr_t)(revium_stack + {base_off});"),
            );
        }

        // Hoist ALL used locals to function scope (zero C99 §6.8.1 or scope-escape issues).
        let mut decl_ids: Vec<usize> = self.used_defs.iter().copied().collect();
        decl_ids.sort_unstable();
        for id in decl_ids {
            let var = self.var_names[&id].clone();
            let decl_ty = self.var_decl_tys[&id].clone();
            let base_ty = self.var_types[&id];
            let init = if decl_ty == base_ty.c_name() {
                base_ty.zero_lit().to_owned()
            } else {
                format!("({decl_ty})0")
            };
            self.push_row(1, vec![entry_span], format!("{decl_ty} {var} = {init};"));
        }

        // Hoist staged phi temporaries actually emitted via explicit tracking (S2).
        let phi_tmp_list: Vec<(usize, String)> = self
            .used_phi_temps
            .iter()
            .filter_map(|id| self.phi_temps.get(id).map(|name| (*id, name.clone())))
            .collect();
        for (id, tmp) in phi_tmp_list {
            let ty = self.var_types[&id];
            self.push_row(
                1,
                vec![entry_span],
                format!("{} {tmp} = {};", ty.c_name(), ty.zero_lit()),
            );
        }

        // Append emitted body rows.
        self.rows.extend(emitted_body);

        // Attach any remaining absorbed spans onto closing `}` row so 100% of
        // modeled instruction VAs are linked without altering code text.
        let mut close_origins = vec![exit_span];
        for s in missing_spans {
            if !close_origins.iter().any(|o| o.va == s.va) {
                close_origins.push(s);
            }
        }
        self.push_row(0, close_origins, "}");

        // Assemble minimal self-contained C99 translation unit (`source`).
        let mut src = String::new();
        src.push_str("#include <stdint.h>\n");
        if self.needs_stdbool {
            src.push_str("#include <stdbool.h>\n");
        }
        if self.needs_stddef {
            src.push_str("#include <stddef.h>\n");
        }
        if self.needs_string {
            src.push_str("#include <string.h>\n");
        }
        if self.needs_math {
            src.push_str("#include <math.h>\n");
        }
        src.push('\n');

        let mut helper_names = Vec::new();
        let mut emitted_canary_extern = false;
        for &h in &self.helpers {
            helper_names.push(h.name().to_owned());
            let def = h.definition();
            if matches!(
                h,
                Helper::ReadStackCanary | Helper::SubStackCanary | Helper::XorStackCanary
            ) {
                if emitted_canary_extern {
                    if let Some((_, rest)) = def.split_once('\n') {
                        src.push_str(rest);
                        src.push('\n');
                        continue;
                    }
                } else {
                    emitted_canary_extern = true;
                }
            }
            src.push_str(def);
            src.push('\n');
        }
        if !self.helpers.is_empty() {
            src.push('\n');
        }

        // Emit read-only string constants.
        for (&va, s) in &self.ro_strings_used {
            src.push_str(&format!(
                "static const char revium_str_{va:x}[] = {};\n",
                c99_escape_bytes(s)
            ));
        }
        if !self.ro_strings_used.is_empty() {
            src.push('\n');
        }

        // Emit verified static lookup tables (M12).
        for (&va, tbl) in &self.static_tables {
            match tbl {
                StaticTable::Bytes(bs) => {
                    let elems = bs
                        .iter()
                        .map(|b| format!("{b:#x}u"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    src.push_str(&format!(
                        "static const uint8_t revium_tbl_{va:x}[] = {{ {elems} }};\n"
                    ));
                }
                StaticTable::Words(ws) => {
                    let elems = ws
                        .iter()
                        .map(|w| format!("{w:#x}u"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    src.push_str(&format!(
                        "static const uint32_t revium_tbl_{va:x}[] = {{ {elems} }};\n"
                    ));
                }
            }
        }
        if !self.static_tables.is_empty() {
            src.push('\n');
        }

        // Emit extern RIP-relative globals.
        let mut synthetic_decls = Vec::new();
        let mut assumptions = Vec::new();
        let forwarded_tail_call = self.return_evidence.kind
            == ReturnContractKind::TailCallForwardedUnknown
            || self.call_evidence.iter().any(|c| c.tail);

        let mut globals_src = String::new();
        for (&va, &gty) in &self.globals {
            let gname = format!("g_{va:x}");
            let decl = format!("extern {} {gname};", gty.c_name());
            globals_src.push_str(
                "/* synthetic global declaration: ABI-assumed type, unverified source signature */\n",
            );
            globals_src.push_str(&decl);
            globals_src.push('\n');
            synthetic_decls.push(CValidSyntheticDecl {
                c_name: gname,
                original_name: None,
                va: Some(va),
                kind: "extern_global".to_owned(),
                provenance: "rip_relative_global".to_owned(),
                assumed_signature: decl,
                reason: "External global inferred from RIP-relative access; source type unverified"
                    .to_owned(),
            });
        }
        if !self.globals.is_empty() {
            globals_src.push('\n');
        }

        // Emit extern callee prototypes (skip matching self-recursive call, S1).
        let mut callee_list = Vec::new();
        let mut callees_src = String::new();
        for spec in self.callees.values() {
            if self.self_recursive_va == Some(spec.va) {
                continue;
            }
            let pstr = if spec.params.is_empty() {
                if spec.tail
                    && spec.provenance != crate::semantics::ir::CallProvenance::VerifiedSummary
                {
                    "void /* forwarded args unknown */".to_owned()
                } else {
                    "void".to_owned()
                }
            } else {
                spec.params
                    .iter()
                    .map(|t| t.c_name())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let sig_decl = format!("{} {}({pstr})", spec.ret_ty.c_name(), spec.name);
            let prov_str = super::super::assumptions::provenance_str(spec.provenance);
            let is_renamed_stdlib = spec
                .original_name
                .as_deref()
                .is_some_and(|orig| orig != spec.name);
            let (kind, reason) = if is_renamed_stdlib {
                let orig = spec.original_name.as_deref().unwrap_or("");
                let stripped = orig.strip_suffix("@plt").unwrap_or(orig);
                let orig_safe = sanitize_c_comment(orig);
                if overlay::is_c99_keyword_or_reserved(stripped) {
                    (
                        "renamed_stdlib_import",
                        format!(
                            "Renamed from import \"{orig_safe}\" to {} to avoid C standard library collision; ABI-assumed prototype, unverified source signature",
                            spec.name
                        ),
                    )
                } else {
                    (
                        "sanitized_import",
                        format!(
                            "Sanitized/deduplicated import identifier from \"{orig_safe}\" to {}; ABI-assumed prototype, unverified source signature",
                            spec.name
                        ),
                    )
                }
            } else if spec.tail
                && spec.provenance != crate::semantics::ir::CallProvenance::VerifiedSummary
            {
                (
                    "extern_callee",
                    format!(
                        "Synthetic prototype for tail-call target {:#x} ({prov_str}); forwarded arguments and return contract unknown",
                        spec.va
                    ),
                )
            } else {
                (
                    "extern_callee",
                    format!(
                        "Synthetic prototype for {:#x} ({prov_str}); ABI-assumed, unverified source signature",
                        spec.va
                    ),
                )
            };
            callees_src.push_str(&format!(
                "/* synthetic prototype: {} */\n",
                sanitize_c_comment(&reason)
            ));
            callees_src.push_str(&format!("extern {sig_decl};\n"));
            synthetic_decls.push(CValidSyntheticDecl {
                c_name: spec.name.clone(),
                original_name: spec.original_name.clone(),
                va: Some(spec.va),
                kind: kind.to_owned(),
                provenance: prov_str.to_owned(),
                assumed_signature: sig_decl,
                reason,
            });
            callee_list.push(CValidCallee {
                name: spec.name.clone(),
                va: spec.va,
            });
        }
        if !callee_list.is_empty() {
            callees_src.push('\n');
        }

        // Collect human-readable disclosure assumptions.
        match self.return_evidence.kind {
            ReturnContractKind::TailCallForwardedUnknown => {
                assumptions.push(self.return_evidence.detail.clone());
            }
            ReturnContractKind::ObservedExitRegUnverified
            | ReturnContractKind::ObservedFpExitUnverified
            | ReturnContractKind::MixedOrUnknown => {
                assumptions.push(self.return_evidence.detail.clone());
            }
            ReturnContractKind::ObservedVoidNoExitWrite
            | ReturnContractKind::VerifiedSummary
            | ReturnContractKind::ImportedSignature => {}
        }
        for ce in &self.call_evidence {
            if ce.tail && ce.forwarded_args_unknown {
                assumptions.push(format!(
                    "Call at {:#x} -> {:#x} is an unverified tail-call; forwarded arguments and return contract are unknown",
                    ce.site, ce.target
                ));
            }
            if !ce.ambiguous_positional_slots.is_empty() {
                for &slot in &ce.ambiguous_positional_slots {
                    let gpr = match slot {
                        0 => "rcx",
                        1 => "rdx",
                        2 => "r8",
                        _ => "r9",
                    };
                    assumptions.push(format!(
                        "Win64 call at {:#x} -> {:#x} slot {slot} is ambiguous between {gpr} and xmm{slot}",
                        ce.site, ce.target
                    ));
                }
            }
            if ce.fp_return_source.starts_with("inferred_") {
                assumptions.push(format!(
                    "Call at {:#x} -> {:#x} FP return type inferred ({})",
                    ce.site, ce.target, ce.fp_return_source
                ));
            }
            if ce.provenance != "verified_summary" {
                assumptions.push(format!(
                    "Call at {:#x} -> {:#x} uses {} with assumed volatile clobbers and unknown memory effects",
                    ce.site, ce.target, ce.provenance
                ));
            }
        }
        for sd in &synthetic_decls {
            if sd.kind == "renamed_stdlib_import" {
                assumptions.push(sd.reason.clone());
            }
        }

        if self.has_stack_escape_or_barrier {
            assumptions.push(
                "stack memory: address-taken objects or post-barrier reloads present; disjoint non-escaped objects assume C object separation"
                    .to_owned(),
            );
        }

        let is_reconstruction = forwarded_tail_call
            || self.has_stack_escape_or_barrier
            || !synthetic_decls.is_empty()
            || !assumptions.is_empty()
            || matches!(
                self.return_evidence.kind,
                ReturnContractKind::ObservedExitRegUnverified
                    | ReturnContractKind::ObservedFpExitUnverified
                    | ReturnContractKind::TailCallForwardedUnknown
                    | ReturnContractKind::MixedOrUnknown
            )
            || self.call_evidence.iter().any(|c| {
                c.provenance != "verified_summary"
                    || c.unknown_memory_effects
                    || c.forwarded_args_unknown
                    || !c.ambiguous_positional_slots.is_empty()
                    || c.fp_return_source.starts_with("inferred_")
            });

        // Assemble final TU with reconstruction banner & return qualification comments.
        let mut final_src = String::new();
        if is_reconstruction {
            let abi_label = if self.pe {
                "Windows x64"
            } else {
                "System V AMD64"
            };
            final_src.push_str(&format!(
                "/* Revium C99 reconstruction — NOT proven original source. ABI: {abi_label}. */\n\n"
            ));
        }
        final_src.push_str(&src);
        final_src.push_str(&globals_src);
        final_src.push_str(&callees_src);
        match self.return_evidence.kind {
            ReturnContractKind::TailCallForwardedUnknown => {
                final_src.push_str(&format!(
                    "/* Return contract & params unknown: {} */\n",
                    sanitize_c_comment(&self.return_evidence.detail)
                ));
            }
            ReturnContractKind::ObservedExitRegUnverified
            | ReturnContractKind::ObservedFpExitUnverified
            | ReturnContractKind::MixedOrUnknown => {
                final_src.push_str(&format!(
                    "/* Unverified return contract: {} */\n",
                    sanitize_c_comment(&self.return_evidence.detail)
                ));
            }
            ReturnContractKind::ObservedVoidNoExitWrite
            | ReturnContractKind::VerifiedSummary
            | ReturnContractKind::ImportedSignature => {}
        }

        // Append function rows verbatim.
        for row in &self.rows {
            final_src.push_str(&"    ".repeat(row.depth));
            final_src.push_str(&row.text);
            final_src.push('\n');
        }

        Ok(CValidOutput {
            signature: sig,
            source: final_src,
            rows: std::mem::take(&mut self.rows),
            helpers: helper_names,
            callees: callee_list,
            is_reconstruction,
            forwarded_tail_call,
            return_evidence: self.return_evidence.clone(),
            call_evidence: self.call_evidence.clone(),
            synthetic_decls,
            assumptions,
        })
    }
}
