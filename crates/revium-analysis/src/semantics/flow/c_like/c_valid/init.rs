//! `Emitter::new` symbol, callee, ABI parameter, stack-range, and overlay collection.
use super::*;

impl<'a> Emitter<'a> {
    pub(super) fn new(p: &Program, pe: bool, overlay: &'a AnalystOverlay) -> Self {
        let plan = Plan::build(p);
        let root_va = p.nodes[0].start;
        let live = p.live_inputs();
        let wide_inputs = p.wide_inputs();
        let f32_inputs = p.float32_only_inputs();
        let mut bindings = Map::new();
        let mut observed_inputs = Set::<u8>::new();
        let mut pointers = Set::<u8>::new();
        let mut used_defs = Set::<usize>::new();
        let mut read_defs = Set::<usize>::new();
        let mut has_stack_ops = false;
        let mut has_stack_escape_or_barrier = false;
        let mut stack_min_off = 0i64;
        let mut stack_max_off = 0i64;

        let mut note_input = |u: Use| {
            if let Use::Input(r) = u {
                observed_inputs.insert(r.0);
            }
        };

        // First pass: collect body bindings/read_defs (ignoring stack reload/RMW/binop
        // `source`/`prev` links so unused store helpers stay unassigned).
        for n in &p.nodes {
            for phi in &n.phis {
                bindings.insert(phi.output.id, phi.output);
            }
            for a in &n.body {
                let id = a.output.id;
                bindings.insert(id, a.output);
                if let Some(r) = is_pointer_base_op(a.expr) {
                    pointers.insert(r.0);
                }
                if plan.dead_absorbed.contains(&id) {
                    a.expr.map(&mut note_input);
                    continue;
                }
                let op = plan.exprs[&id];
                if let Some(r) = is_pointer_base_op(op) {
                    pointers.insert(r.0);
                }
                if let Some((lo, hi)) = stack_op_range(op) {
                    has_stack_ops = true;
                    stack_min_off = stack_min_off.min(lo);
                    stack_max_off = stack_max_off.max(hi);
                }
                if matches!(op, Op::StackAddr { .. } | Op::StackLoadBarrier { .. }) {
                    has_stack_escape_or_barrier = true;
                }
                op.map(|v| {
                    note_input(v);
                    if let Use::Def(dep) = v {
                        // Stack reload/RMW ops read from `entry_rsp`, never from the C99
                        // variable holding the previous store helper's return value.
                        let ignored = match op {
                            Op::Reload { source, .. }
                            | Op::FloatReloadStack { source, .. }
                            | Op::StackBinOp32 { source, .. }
                            | Op::StackBinOp64 { source, .. } => source == Use::Def(dep),
                            Op::StackRmw32 { prev, .. } | Op::StackRmwImm32 { prev, .. } => {
                                prev == Use::Def(dep)
                            }
                            Op::StackLoadBarrier { barrier, .. } => barrier == Use::Def(dep),
                            _ => false,
                        };
                        if !ignored {
                            read_defs.insert(dep);
                        }
                    }
                });
            }
            if let Exit::If { condition: v, .. }
            | Exit::Switch { selector: v, .. }
            | Exit::Return(Some(v)) = n.exit
            {
                note_input(v);
                if let Use::Def(dep) = v {
                    read_defs.insert(dep);
                }
            }
        }

        // Mark emitted non-absorbed defs as used.
        for n in &p.nodes {
            for a in &n.body {
                let id = a.output.id;
                if plan.dead_absorbed.contains(&id)
                    || (plan.absorbed.contains(&id) && !read_defs.contains(&id))
                {
                    continue;
                }
                if read_defs.contains(&id) {
                    used_defs.insert(id);
                }
            }
        }
        // Any def referenced by a read must be marked used even if absorbed
        // (defensive: if read_defs contains it, we emit its assignment).
        for &id in &read_defs {
            if bindings.contains_key(&id) {
                used_defs.insert(id);
            }
        }

        // Live phis set (S2): backward reachability from `read_defs` (which excludes
        // stack reload/RMW/binop IR `source`/`prev` links) so stack-only promoted phis
        // never trigger `-Wunused-but-set-variable`.
        let mut phi_map: Map<usize, &Phi> = Map::new();
        for n in &p.nodes {
            for phi in &n.phis {
                phi_map.insert(phi.output.id, phi);
            }
        }
        let mut live_phis = Set::new();
        let mut work: Vec<usize> = read_defs.iter().copied().collect();
        while let Some(id) = work.pop() {
            if let Some(phi) = phi_map.get(&id)
                && live_phis.insert(id)
            {
                for v in phi.incoming.values() {
                    if let Use::Def(dep) = *v {
                        work.push(dep);
                    }
                }
            }
        }
        let _ = live;
        // Now collect bindings, incoming inputs, and read_defs strictly from `live_phis`.
        for n in &p.nodes {
            for phi in &n.phis {
                if !live_phis.contains(&phi.output.id) {
                    continue;
                }
                bindings.insert(phi.output.id, phi.output);
                used_defs.insert(phi.output.id);
                for v in phi.incoming.values() {
                    note_input(*v);
                    if let Use::Def(dep) = *v {
                        read_defs.insert(dep);
                        used_defs.insert(dep);
                    }
                }
            }
        }

        // Collect file-scope symbols (`g_<va>`, `revium_str_<va>`, `revium_tbl_<va>`) FIRST
        // and reserve them in `used_names` so no analyst rename can collide or shadow them (M11).
        let mut ro_strings_used = Map::new();
        let mut globals = Map::<u64, CType>::new();
        let mut static_tables = Map::<u64, StaticTable>::new();
        for n in &p.nodes {
            for a in &n.body {
                if plan.dead_absorbed.contains(&a.output.id) {
                    continue;
                }
                match plan.exprs[&a.output.id] {
                    Op::Address64(va) => {
                        if let Some(s) = p.ro_strings.get(&va) {
                            ro_strings_used.insert(va, s.clone());
                        }
                    }
                    Op::ReadRip32 { va } | Op::WriteRip32 { va, .. } => {
                        globals.entry(va).or_insert(CType::U32);
                    }
                    Op::ReadRip64 { va } | Op::WriteRip64 { va, .. } => {
                        globals.insert(va, CType::U64);
                    }
                    Op::TableByte { span, bytes, .. } => {
                        static_tables
                            .entry(span.va)
                            .or_insert_with(|| StaticTable::Bytes(bytes.to_vec()));
                    }
                    Op::TableByte16 { span, bytes, .. } => {
                        static_tables
                            .entry(span.va)
                            .or_insert_with(|| StaticTable::Bytes(bytes.to_vec()));
                    }
                    Op::TableWord { span, words, .. } => {
                        static_tables
                            .entry(span.va)
                            .or_insert_with(|| StaticTable::Words(words.to_vec()));
                    }
                    Op::TableWord4 { span, words, .. } => {
                        static_tables
                            .entry(span.va)
                            .or_insert_with(|| StaticTable::Words(words.to_vec()));
                    }
                    _ => {}
                }
            }
        }

        // Reserve global/function identifier namespace FIRST so locals and params
        // never collide with globals, strings, tables, root function name, or callees.
        let mut used_names = Set::new();
        used_names.insert("revium_stack".to_owned());
        used_names.insert("entry_rsp".to_owned());
        for &va in globals.keys() {
            used_names.insert(format!("g_{va:x}"));
        }
        for &va in ro_strings_used.keys() {
            used_names.insert(format!("revium_str_{va:x}"));
        }
        for &va in static_tables.keys() {
            used_names.insert(format!("revium_tbl_{va:x}"));
        }
        let fn_name = alloc_unique(&overlay.c99_function_name(root_va), &mut used_names);

        // Collect and sanitize callees deterministically by VA.
        let mut callees = Map::<u64, CalleeSpec>::new();
        for n in &p.nodes {
            for a in &n.body {
                if plan.dead_absorbed.contains(&a.output.id) {
                    continue;
                }
                let op = plan.exprs[&a.output.id];
                match op {
                    Op::CallResult {
                        target,
                        arg_count,
                        wide_args,
                        wide_return,
                        ..
                    } => {
                        let count = usize::from(arg_count).min(4);
                        let ret_ty = if wide_return { CType::U64 } else { CType::U32 };
                        let mut params = Vec::with_capacity(count);
                        for i in 0..count {
                            params.push(if (wide_args & (1u8 << i)) != 0 {
                                CType::U64
                            } else {
                                CType::U32
                            });
                        }
                        let raw_name = overlay.c99_function_name(target);
                        let entry = callees.entry(target).or_insert_with(|| CalleeSpec {
                            va: target,
                            name: raw_name,
                            original_name: None,
                            provenance: crate::semantics::ir::CallProvenance::VerifiedSummary,
                            tail: false,
                            ret_ty,
                            params: params.clone(),
                            noreturn: false,
                        });
                        entry.ret_ty = entry.ret_ty.unify(ret_ty);
                        if params.len() > entry.params.len() {
                            entry.params.resize(params.len(), CType::U32);
                        }
                        for (i, pt) in params.into_iter().enumerate() {
                            entry.params[i] = entry.params[i].unify(pt);
                        }
                    }
                    Op::AbiCall {
                        target,
                        args,
                        arg_count,
                        wide_args,
                        fp_args,
                        fp_return,
                        wide_return,
                        provenance,
                        tail,
                        import_name,
                        noreturn,
                        is_void,
                        fp_single_mask,
                        pointer_args,
                        ..
                    } => {
                        let count = usize::from(arg_count).min(6);
                        let ret_ty = if is_void {
                            CType::Void
                        } else {
                            match fp_return {
                                Some(crate::semantics::FpType::Float32) => CType::F32,
                                Some(crate::semantics::FpType::Float64) => CType::F64,
                                None if noreturn && !read_defs.contains(&a.output.id) => {
                                    CType::Void
                                }
                                None if wide_return => CType::U64,
                                None => CType::U32,
                            }
                        };
                        let known_fp_tys = import_name.as_ref().and_then(|s| {
                            super::super::fp_abi::known_math_fp_arg_types(s.as_str())
                        });
                        let mut params = Vec::with_capacity(count);
                        for (i, arg) in args.iter().enumerate().take(count) {
                            let pt = if (fp_args & (1u8 << i)) != 0 {
                                if (fp_single_mask & (1u8 << i)) != 0 {
                                    CType::F32
                                } else {
                                    match arg {
                                        Some(Use::Def(id))
                                            if bindings
                                                .get(id)
                                                .is_some_and(|b| b.ty == Type::Float32) =>
                                        {
                                            CType::F32
                                        }
                                        Some(Use::Input(r)) => {
                                            let from_sig = known_fp_tys.and_then(|tys| {
                                                if crate::semantics::stack::is_xmm(*r) {
                                                    let idx = usize::from(
                                                        r.0 - crate::semantics::stack::XMM_BASE,
                                                    );
                                                    tys.get(idx).copied()
                                                } else {
                                                    None
                                                }
                                            });
                                            if from_sig == Some(Type::Float32)
                                                || f32_inputs.contains(&r.0)
                                            {
                                                CType::F32
                                            } else {
                                                CType::F64
                                            }
                                        }
                                        _ => CType::F64,
                                    }
                                }
                            } else if (pointer_args & (1u8 << i)) != 0 {
                                if let Some(Use::Input(r)) = arg {
                                    pointers.insert(r.0);
                                }
                                CType::Uptr
                            } else if (wide_args & (1u8 << i)) != 0 {
                                CType::U64
                            } else {
                                CType::U32
                            };
                            params.push(pt);
                        }
                        let raw_name = match import_name {
                            Some(sym) => overlay.c99_import_name(sym.as_str(), target),
                            None => overlay.c99_function_name(target),
                        };
                        let orig_name = import_name.map(|s| s.as_str().to_owned());
                        let entry = callees.entry(target).or_insert_with(|| CalleeSpec {
                            va: target,
                            name: raw_name,
                            original_name: orig_name,
                            provenance,
                            tail,
                            ret_ty,
                            params: params.clone(),
                            noreturn,
                        });
                        entry.tail |= tail;
                        if entry.ret_ty == CType::Void && ret_ty != CType::Void {
                            entry.ret_ty = ret_ty;
                        } else if ret_ty != CType::Void {
                            entry.ret_ty = entry.ret_ty.unify(ret_ty);
                        }
                        entry.noreturn |= noreturn;
                        if params.len() > entry.params.len() {
                            entry.params.resize(params.len(), CType::U32);
                        }
                        for (i, pt) in params.into_iter().enumerate() {
                            entry.params[i] = entry.params[i].unify(pt);
                        }
                    }
                    _ => {}
                }
            }
        }
        // Build positional ABI parameter list (filling skipped intermediate slots!).
        let int_abi = abi_int_slots(pe);
        let fp_base = crate::semantics::stack::XMM_BASE;
        let fp_cap = abi_fp_count(pe);

        let max_int_pos = int_abi
            .iter()
            .enumerate()
            .filter_map(|(i, s)| observed_inputs.contains(s).then_some(i + 1))
            .max()
            .unwrap_or(0);
        let max_fp_pos = (0..fp_cap)
            .filter_map(|i| {
                observed_inputs
                    .contains(&(fp_base + i as u8))
                    .then_some(i + 1)
            })
            .max()
            .unwrap_or(0);

        let input_ctype = |slot: u8| -> CType {
            if crate::semantics::stack::is_xmm(Slot(slot)) {
                if f32_inputs.contains(&slot) {
                    CType::F32
                } else {
                    CType::F64
                }
            } else if pointers.contains(&slot) {
                CType::Uptr
            } else if wide_inputs.contains(&slot) {
                CType::U64
            } else {
                CType::U32
            }
        };

        let mut params = Vec::new();
        let mut param_by_slot = Map::new();

        let push_param = |slot: Option<Slot>,
                          pos: Option<usize>,
                          default_name: String,
                          default_ty: CType,
                          used: bool,
                          params: &mut Vec<ParamSpec>,
                          param_by_slot: &mut Map<u8, usize>,
                          used_names: &mut Set<String>,
                          needs_stdbool: &mut bool,
                          needs_stddef: &mut bool| {
            let ov = slot.and_then(|s| overlay.param_override(s, pos, pe));
            let (ov_ty, ov_name, mut ov_comment) = match ov {
                Some(ref o) => overlay_scalar_and_name(&o.raw_spec),
                None => (None, None, None),
            };
            let decl_ty = match ov_ty {
                Some(t) if is_compatible_c99_overlay_type(&t, default_ty) => t,
                Some(_) => {
                    if let Some(ref o) = ov {
                        ov_comment = Some(o.raw_spec.clone());
                    }
                    default_ty.c_name().to_owned()
                }
                None => default_ty.c_name().to_owned(),
            };
            if decl_ty == "bool" {
                *needs_stdbool = true;
            }
            if decl_ty == "size_t" {
                *needs_stddef = true;
            }
            let preferred = ov_name.unwrap_or(default_name);
            let name = alloc_unique(&preferred, used_names);
            let idx = params.len();
            if let Some(s) = slot {
                param_by_slot.insert(s.0, idx);
            }
            params.push(ParamSpec {
                name,
                c_ty: default_ty,
                decl_ty,
                overlay_comment: ov_comment,
                used,
            });
        };

        let mut needs_stdbool = false;
        let mut needs_stddef = false;

        if pe {
            // Win64 coupled `<group>` positional slots 0..4: (rcx|xmm0), (rdx|xmm1), (r8|xmm2), (r9|xmm3).
            let max_win_pos = max_int_pos.max(max_fp_pos).min(int_abi.len());
            for pos in 1..=max_win_pos {
                let gpr_slot = int_abi[pos - 1];
                let xmm_slot = fp_base + (pos - 1) as u8;
                let gpr_used = observed_inputs.contains(&gpr_slot);
                let xmm_used = observed_inputs.contains(&xmm_slot);
                match (gpr_used, xmm_used) {
                    (true, false) => push_param(
                        Some(Slot(gpr_slot)),
                        Some(pos),
                        format!("arg{pos}"),
                        input_ctype(gpr_slot),
                        true,
                        &mut params,
                        &mut param_by_slot,
                        &mut used_names,
                        &mut needs_stdbool,
                        &mut needs_stddef,
                    ),
                    (false, true) => push_param(
                        Some(Slot(xmm_slot)),
                        Some(pos),
                        format!("fp_arg{pos}"),
                        input_ctype(xmm_slot),
                        true,
                        &mut params,
                        &mut param_by_slot,
                        &mut used_names,
                        &mut needs_stdbool,
                        &mut needs_stddef,
                    ),
                    (true, true) => {
                        push_param(
                            Some(Slot(gpr_slot)),
                            Some(pos),
                            format!("arg{pos}"),
                            input_ctype(gpr_slot),
                            true,
                            &mut params,
                            &mut param_by_slot,
                            &mut used_names,
                            &mut needs_stdbool,
                            &mut needs_stddef,
                        );
                        push_param(
                            Some(Slot(xmm_slot)),
                            Some(pos),
                            format!("fp_arg{pos}"),
                            input_ctype(xmm_slot),
                            true,
                            &mut params,
                            &mut param_by_slot,
                            &mut used_names,
                            &mut needs_stdbool,
                            &mut needs_stddef,
                        );
                    }
                    (false, false) => push_param(
                        Some(Slot(gpr_slot)),
                        Some(pos),
                        format!("arg{pos}"),
                        input_ctype(gpr_slot),
                        false,
                        &mut params,
                        &mut param_by_slot,
                        &mut used_names,
                        &mut needs_stdbool,
                        &mut needs_stddef,
                    ),
                }
            }
        } else {
            for pos in 1..=max_int_pos {
                let slot = int_abi[pos - 1];
                let used = observed_inputs.contains(&slot);
                push_param(
                    Some(Slot(slot)),
                    Some(pos),
                    format!("arg{pos}"),
                    input_ctype(slot),
                    used,
                    &mut params,
                    &mut param_by_slot,
                    &mut used_names,
                    &mut needs_stdbool,
                    &mut needs_stddef,
                );
            }
            for pos in 1..=max_fp_pos {
                let slot = fp_base + (pos - 1) as u8;
                let used = observed_inputs.contains(&slot);
                push_param(
                    Some(Slot(slot)),
                    Some(pos),
                    format!("fp_arg{pos}"),
                    input_ctype(slot),
                    used,
                    &mut params,
                    &mut param_by_slot,
                    &mut used_names,
                    &mut needs_stdbool,
                    &mut needs_stddef,
                );
            }
        }
        // Any remaining non-ABI live-in register inputs (e.g., rax/rbx/r12).
        for &slot in &observed_inputs {
            if param_by_slot.contains_key(&slot) {
                continue;
            }
            let reg = display::slot(Slot(slot));
            push_param(
                Some(Slot(slot)),
                None,
                format!("in_{reg}"),
                input_ctype(slot),
                true,
                &mut params,
                &mut param_by_slot,
                &mut used_names,
                &mut needs_stdbool,
                &mut needs_stddef,
            );
        }

        // Infer return type deterministically (never "unknown").
        let mut ret_ty_opt: Option<CType> = None;
        for n in &p.nodes {
            if let Exit::Return(Some(v)) = n.exit {
                let t = match v {
                    Use::Def(id) => CType::from_ir(bindings[&id].ty),
                    Use::Input(r) => input_ctype(r.0),
                };
                ret_ty_opt = Some(ret_ty_opt.map_or(t, |prev| prev.unify(t)));
            }
        }
        let ret_ty = ret_ty_opt.unwrap_or(CType::Void);
        if ret_ty == CType::Bool {
            needs_stdbool = true;
        }

        // Bind callee names now that `params` and `ret_ty` are finalized, reusing
        // `fn_name` directly for matching self-recursive calls (S1).
        let mut callee_name_by_va = Map::new();
        let mut self_recursive_va = None;
        for (&va, spec) in &mut callees {
            let matches_self = va == root_va
                && spec.ret_ty == ret_ty
                && spec.params.len() == params.len()
                && params.iter().zip(&spec.params).all(|(p, sp)| p.c_ty == *sp);
            if matches_self {
                spec.name = fn_name.clone();
                callee_name_by_va.insert(va, fn_name.clone());
                self_recursive_va = Some(va);
            } else {
                let unique = alloc_unique(&spec.name, &mut used_names);
                spec.name = unique.clone();
                callee_name_by_va.insert(va, unique);
            }
        }

        // Pre-allocate unique C99 names for all used local bindings.
        let mut var_names = Map::new();
        let mut var_types = Map::new();
        let mut var_decl_tys = Map::new();
        let mut var_comments = Map::new();
        for (&id, &b) in &bindings {
            if !used_defs.contains(&id) {
                continue;
            }
            let base_ty = CType::from_ir(b.ty);
            if base_ty == CType::Bool {
                needs_stdbool = true;
            }
            // Check for field overlay rename on the defining op.
            let mut preferred = default_var_name(b);
            let mut decl_ty = base_ty.c_name().to_owned();
            let mut comment = None;
            if let Some(op) = plan.exprs.get(&id)
                && !op.is_predicate()
                && let Some((Use::Input(slot), off, _)) = op.field_signed()
                && let Some(ov) = overlay.field_override(slot, i64::from(off), pe)
            {
                let (ov_ty, ov_name, mut ov_comment) = overlay_scalar_and_name(&ov.raw_spec);
                if let Some(n) = ov_name {
                    preferred = n;
                }
                if let Some(t) = ov_ty {
                    if is_compatible_c99_overlay_type(&t, base_ty) {
                        if t == "bool" {
                            needs_stdbool = true;
                        }
                        if t == "size_t" {
                            needs_stddef = true;
                        }
                        decl_ty = t;
                    } else {
                        ov_comment = Some(ov.raw_spec.clone());
                    }
                }
                comment = ov_comment;
            }
            let name = alloc_unique(&preferred, &mut used_names);
            var_names.insert(id, name);
            var_types.insert(id, base_ty);
            var_decl_tys.insert(id, decl_ty);
            if let Some(c) = comment {
                var_comments.insert(id, c);
            }
        }

        // Pre-allocate parallel-copy staging temporaries for phis.
        let mut phi_temps = Map::new();
        for &id in &live_phis {
            let tmp = alloc_unique(&format!("next_{id}"), &mut used_names);
            phi_temps.insert(id, tmp);
        }

        let call_evidence = p.call_evidence(pe);
        let call_evidence_by_site: Map<u64, CallEvidence> =
            call_evidence.iter().map(|c| (c.site, c.clone())).collect();
        let return_evidence = p.return_evidence();

        Self {
            pe,
            overlay,
            plan,
            root_va,
            fn_name,
            ret_ty,
            params,
            param_by_slot,
            var_names,
            var_types,
            var_decl_tys,
            var_comments,
            call_evidence_by_site,
            return_evidence,
            call_evidence,
            used_defs,
            read_defs,
            live_phis,
            phi_temps,
            used_phi_temps: Set::new(),
            helpers: Set::new(),
            needs_stdbool,
            needs_stddef,
            needs_string: false,
            needs_math: false,
            ro_strings_used,
            globals,
            static_tables,
            callees,
            callee_name_by_va,
            self_recursive_va,
            has_stack_ops,
            has_stack_escape_or_barrier,
            stack_min_off,
            stack_max_off,
            label_targets: Set::new(),
            rows: Vec::new(),
            covered_vas: Set::new(),
        }
    }
}
