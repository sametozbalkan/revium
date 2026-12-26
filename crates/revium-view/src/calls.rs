use super::{
    MAX_VIEW, Record, View, addr, approx_record_json_bytes, instruction, native, truncate_text,
};
use revium_analysis::semantics::{Flow, InterproceduralReport, Report};
use std::collections::BTreeSet;

impl View {
    /// Project interprocedural call summaries, caller↔callee provenance,
    /// proven memory effects, and layered LLIL non-fatal opaque barriers as
    /// bounded, parent-cited native records without altering default R4 views.
    pub fn project_calls(
        report: &Report,
        interprocedural: &InterproceduralReport,
        snapshot: String,
        revision: i64,
    ) -> Self {
        let call_assumptions = match &report.flow {
            Flow::Ready(program) => {
                let is_pe = interprocedural.abi.contains("win");
                program.call_evidence(is_pe)
            }
            Flow::Partial(_) => Vec::new(),
        };
        let mut reserve = 1usize; // llil_summary
        reserve += interprocedural.llil.barriers.len();
        for s in &interprocedural.summaries {
            reserve += 1 + s.memory.effects.len();
        }
        reserve += interprocedural.calls.len();
        reserve += call_assumptions.len();
        let reserve = reserve.min(10_000);

        let mut view = Self::project_rows_with_reserve(report, snapshot, revision, None, reserve);
        let has_line = |va: u64| report.graph.lines.contains_key(&va);
        let insn_parents = |sites: &[u64]| -> Vec<String> {
            let mut ids = BTreeSet::new();
            for &va in sites {
                if has_line(va) {
                    ids.insert(instruction(va));
                }
            }
            if ids.is_empty() && has_line(interprocedural.root) {
                ids.insert(instruction(interprocedural.root));
            }
            ids.into_iter().collect()
        };

        let mut emitted: BTreeSet<String> = view.records.iter().map(|r| r.id.clone()).collect();
        let mut approx_bytes: usize = 512
            + view
                .records
                .iter()
                .map(|r| approx_record_json_bytes(r) + 1)
                .sum::<usize>();
        let mut push_record = |mut r: Record| -> bool {
            if view.records.len() >= 19_998 || r.id.is_empty() || r.id.len() > 128 {
                return false;
            }
            if r.kind.len() > 32 || emitted.contains(&r.id) {
                return false;
            }
            r.parents.retain(|p| emitted.contains(p));
            r.text = truncate_text(r.text, 4096);
            let Ok(encoded) = serde_json::to_vec(&r) else {
                return false;
            };
            if encoded.len() > 12_000 || approx_bytes + encoded.len() + 1 > MAX_VIEW - 1024 {
                return false;
            }
            approx_bytes += encoded.len() + 1;
            emitted.insert(r.id.clone());
            view.records.push(r);
            true
        };

        // 1. Layered LLIL coverage summary and non-fatal opaque barriers
        push_record(native(
            format!("llil_summary:{:x}", interprocedural.root),
            "llil_summary",
            format!(
                "abi={} version={} total={} lifted={} opaque={} continued_after_opaque={}",
                interprocedural.abi,
                interprocedural.analysis_version,
                interprocedural.llil.total_instructions,
                interprocedural.llil.lifted_instructions,
                interprocedural.llil.opaque_instructions,
                interprocedural.llil.continued_after_opaque
            ),
            interprocedural.root,
            insn_parents(&[interprocedural.root]),
        ));

        for (idx, b) in interprocedural.llil.barriers.iter().enumerate() {
            push_record(native(
                format!("llil_barrier:{:x}:{idx}", b.va),
                "llil_barrier",
                format!(
                    "{} ({:?}) clobbers=[{}] flags={} mem_barrier={} fatal={}",
                    b.mnemonic,
                    b.stop,
                    b.clobbered_regs.join(","),
                    b.clobbers_flags,
                    b.memory_barrier,
                    b.fatal_control
                ),
                b.va,
                insn_parents(&[b.va]),
            ));
        }

        // 2. Reusable callee summaries
        let mut emitted_summaries = BTreeSet::new();
        for s in &interprocedural.summaries {
            let mut cite_sites: Vec<u64> = interprocedural
                .calls
                .iter()
                .filter(|c| c.target == Some(s.callee))
                .map(|c| c.site)
                .collect();
            if has_line(s.callee) {
                cite_sites.push(s.callee);
            }
            let summary_id = format!("call_summary:{:x}", s.callee);
            let nested = if s.nested_calls.is_empty() {
                "none".to_owned()
            } else {
                s.nested_calls
                    .iter()
                    .map(|va| addr(*va))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let ret = s.return_value.as_ref().map_or_else(
                || "none".to_owned(),
                |r| format!("{}:{}b", r.register, r.width_bits),
            );
            let pushed = push_record(native(
                summary_id.clone(),
                "call_summary",
                format!(
                    "callee={} status={} ret={} preserved=[{}] clobbers=[{}] mem={} nested=[{}]",
                    addr(s.callee),
                    s.status.as_str(),
                    ret,
                    s.preserved_regs.join(","),
                    s.clobbered_regs.join(","),
                    s.memory.kind,
                    nested
                ),
                s.callee,
                insn_parents(&cite_sites),
            ));
            if pushed {
                emitted_summaries.insert(s.callee);
            }

            for (midx, eff) in s.memory.effects.iter().enumerate() {
                let mut mparents = insn_parents(&cite_sites);
                if pushed {
                    mparents.push(summary_id.clone());
                }
                let off_fmt = if eff.offset < 0 {
                    format!("-0x{:x}", eff.offset.unsigned_abs())
                } else {
                    format!("+0x{:x}", eff.offset)
                };
                push_record(native(
                    format!("call_memory:{:x}:{midx}", s.callee),
                    "call_memory_effect",
                    format!(
                        "{} [{}{}] ({}b) at {} verified={}",
                        eff.direction,
                        eff.base_register,
                        off_fmt,
                        eff.width_bits,
                        addr(eff.site),
                        eff.verified
                    ),
                    eff.site,
                    mparents,
                ));
            }
        }

        // 3. Per-site caller↔callee provenance records (bounded text length)
        for c in &interprocedural.calls {
            let mut sites = vec![c.site];
            for hop in &c.provenance {
                if has_line(hop.va) {
                    sites.push(hop.va);
                }
            }
            let mut parents = insn_parents(&sites);
            if let Some(t) = c.target
                && emitted_summaries.contains(&t)
            {
                parents.push(format!("call_summary:{t:x}"));
            }
            const MAX_INLINE_HOPS: usize = 24;
            let mut hops: Vec<String> = c
                .provenance
                .iter()
                .take(MAX_INLINE_HOPS)
                .map(|h| format!("{}@{}", h.role, addr(h.va)))
                .collect();
            if c.provenance.len() > MAX_INLINE_HOPS {
                hops.push(format!("(+{} more)", c.provenance.len() - MAX_INLINE_HOPS));
            }
            let target_str = c.target.map_or_else(|| "unknown".into(), addr);
            let mut text = format!(
                "site={} target={} status={} verified={} reused={} mem_barrier={} hops=[{}]",
                addr(c.site),
                target_str,
                c.status,
                c.verified,
                c.summary_reused,
                c.memory_barrier,
                hops.join(" -> ")
            );
            if text.len() > 4000 {
                text.truncate(3997);
                text.push_str("...");
            }
            push_record(native(
                format!("call_provenance:{:x}", c.site),
                "call_provenance",
                text,
                c.site,
                parents,
            ));
        }

        // 4. R4.18.14 B call-assumption records derived from Flow::Ready Program.
        for (idx, ce) in call_assumptions.into_iter().enumerate() {
            push_record(native(
                format!("call_assumption:{:x}:{idx}", ce.site),
                "call_assumption",
                format!(
                    "site={} target={} provenance={} tail={} forwarded_args_unknown={} int_args=[{}] fp_args=[{}] ambig_slots=[{}] fp_ret_src={} mem_unknown={} consumers=[{}]",
                    addr(ce.site),
                    addr(ce.target),
                    ce.provenance,
                    ce.tail,
                    ce.forwarded_args_unknown,
                    ce.observed_int_args.join(","),
                    ce.observed_fp_args.join(","),
                    ce.ambiguous_positional_slots
                        .iter()
                        .map(|n| n.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                    ce.fp_return_source,
                    ce.unknown_memory_effects,
                    ce.observed_return_consumers.join(",")
                ),
                ce.site,
                insn_parents(&[ce.site]),
            ));
        }

        view
    }
}
