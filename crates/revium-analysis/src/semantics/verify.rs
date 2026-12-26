//! Parent-side report verification against immutable bytes and derived facts.
use super::*;

/// Parent-side reusable verification context holding immutable parent-parsed
/// `Image`, `BoundaryIndex`, and staged-commit summary/returnability caches.
///
/// Every admitted report is still independently verified from parent-owned
/// bytes and parent-computed facts; staged verifier cache entries are only
/// committed when verification succeeds cleanly.
pub struct BatchVerifyContext<'a> {
    source: &'a dyn revium_core::ByteSource,
    image: &'a Image<'a>,
    boundaries: crate::functions::BoundaryIndex,
    summaries: SummaryStore,
    returnability: BTreeMap<u64, crate::functions::CachedReturnability>,
    returnability_order: std::collections::VecDeque<u64>,
}

impl<'a> BatchVerifyContext<'a> {
    pub fn new(source: &'a dyn revium_core::ByteSource, image: &'a Image<'a>) -> Self {
        let sha256 = image.sha256();
        let pe = image.header.is_none();
        let boundaries = crate::functions::BoundaryIndex::from_image(image);
        let summaries =
            SummaryStore::with_max_entries(&sha256, pe, crate::batch::DEFAULT_BATCH_CACHE_ENTRIES);
        Self {
            source,
            image,
            boundaries,
            summaries,
            returnability: BTreeMap::new(),
            returnability_order: std::collections::VecDeque::new(),
        }
    }

    pub fn verify_report(&mut self, report: &Report, budget: FlowBudget) -> Result<()> {
        let mut ret_ctx = crate::functions::SharedRetContext::new(&self.returnability);
        let mut sum_ctx =
            crate::semantics::summaries::StagedSummaryCache::new(Some(&self.summaries));
        {
            let mut ret_opt = Some(&mut ret_ctx);
            let mut sum_opt = Some(&mut sum_ctx);
            report.verify_sources_with_shared(
                self.source,
                self.image,
                &self.boundaries,
                budget,
                &mut ret_opt,
                &mut sum_opt,
            )?;
        }
        let (staged_sums, staged_roots, _, _) = sum_ctx.into_staged_all();
        for ((_, max_blocks, max_lines), entry) in staged_sums {
            self.summaries.insert_budgeted(
                max_blocks,
                max_lines,
                entry.summary,
                entry.subtree_depth,
            );
        }
        for (root_key, summary) in staged_roots {
            self.summaries.insert_root(root_key, summary);
        }
        for (va, ret) in ret_ctx.staged {
            if self.returnability.contains_key(&va) {
                continue;
            }
            while self.returnability.len() >= crate::batch::DEFAULT_RETURNABILITY_CACHE_ENTRIES {
                let Some(oldest) = self.returnability_order.pop_front() else {
                    break;
                };
                self.returnability.remove(&oldest);
            }
            self.returnability_order.push_back(va);
            self.returnability.insert(va, ret);
        }
        Ok(())
    }
}

impl Report {
    /// Check the result against immutable bytes after the worker round trip.
    pub fn verify_sources(&self, bytes: &[u8]) -> Result<()> {
        self.verify_sources_with(&revium_core::SliceSource(bytes))
    }

    /// Check the result against a bounded [`revium_core::ByteSource`] without
    /// loading the full file into memory.
    pub fn verify_sources_with(&self, source: &dyn revium_core::ByteSource) -> Result<()> {
        self.verify_sources_with_budget(source, FlowBudget::default())
    }

    /// Check the result against a bounded [`revium_core::ByteSource`] using an
    /// explicit [`FlowBudget`] matching the run that produced this report.
    pub fn verify_sources_with_budget(
        &self,
        source: &dyn revium_core::ByteSource,
        budget: FlowBudget,
    ) -> Result<()> {
        let owned_sparse = match source.as_slice() {
            Some(_) => None,
            None => Some(crate::SparseBytes::from_source(source)?),
        };
        let image = match (source.as_slice(), owned_sparse.as_ref()) {
            (Some(slice), _) => Image::parse(slice)?,
            (None, Some(sparse)) => Image::parse_sparse(sparse)?,
            (None, None) => unreachable!(),
        };
        let boundaries = crate::functions::BoundaryIndex::from_image(&image);
        static EMPTY_RET: BTreeMap<u64, crate::functions::CachedReturnability> = BTreeMap::new();
        let mut local_ret = crate::functions::SharedRetContext::new(&EMPTY_RET);
        let mut local_sum = crate::semantics::summaries::StagedSummaryCache::new(None);
        let mut ret_opt = Some(&mut local_ret);
        let mut sum_opt = Some(&mut local_sum);
        self.verify_sources_with_shared(
            source,
            &image,
            &boundaries,
            budget,
            &mut ret_opt,
            &mut sum_opt,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_sources_with_shared(
        &self,
        source: &dyn revium_core::ByteSource,
        image: &Image<'_>,
        expected_boundaries: &crate::functions::BoundaryIndex,
        budget: FlowBudget,
        ret_opt: &mut Option<&mut crate::functions::SharedRetContext<'_>>,
        sum_opt: &mut Option<&mut crate::semantics::summaries::StagedSummaryCache<'_>>,
    ) -> Result<()> {
        let read_span =
            |file: u64, len: usize| -> Option<Vec<u8>> { source.read_range(file, len, 4096).ok() };
        ensure!(
            self.traces.len() == self.graph.blocks.len(),
            "block count mismatch"
        );
        ensure!(
            self.graph.lines.contains_key(&self.graph.root),
            "missing entry"
        );
        for (&va, line) in self.graph.lines.iter().chain(self.graph.data.iter()) {
            ensure!(
                line.va == va
                    && !line.bytes.is_empty()
                    && line.bytes.len() <= 16
                    && read_span(line.file, line.bytes.len()).as_deref()
                        == Some(line.bytes.as_slice()),
                "invalid listing span"
            );
        }
        let mut entries = self.graph.lines.keys();
        for block in &self.graph.blocks {
            ensure!(
                block.start <= block.last
                    && self.graph.lines.contains_key(&block.start)
                    && self.graph.lines.contains_key(&block.last),
                "invalid block interval"
            );
            for (&addr, _) in self.graph.lines.range(block.start..=block.last) {
                ensure!(
                    entries.next() == Some(&addr),
                    "instruction partition mismatch"
                );
            }
            let Some(trace) = self.traces.get(&block.start) else {
                anyhow::bail!("missing trace")
            };
            ensure!(trace.valid(), "invalid value flow");
            let mut lines = self.graph.lines.range(block.start..=block.last);
            for step in &trace.steps {
                let Some((&va, line)) = lines.next() else {
                    anyhow::bail!("missing source instruction")
                };
                ensure!(
                    step.source.va == va
                        && step.source.file == line.file
                        && usize::from(step.source.len) == line.bytes.len()
                        && read_span(step.source.file, usize::from(step.source.len)).as_deref()
                            == Some(line.bytes.as_slice()),
                    "instruction evidence mismatch"
                );
                if let Op::TableByte {
                    span, bytes: data, ..
                } = step.raw
                {
                    ensure!(
                        read_span(span.file, usize::from(span.len)).as_deref()
                            == Some(data.as_slice())
                            && self.graph.data.get(&span.va).is_some_and(|line| line.file
                                == span.file
                                && line.bytes.starts_with(&data)),
                        "table evidence mismatch"
                    );
                }
                if let Op::TableWord { span, words, .. } = step.raw {
                    ensure!(
                        read_span(span.file, usize::from(span.len)).is_some_and(|b| b
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .zip(words)
                            .all(|(raw, value)| *raw == value.to_le_bytes()))
                            && self
                                .graph
                                .data
                                .get(&span.va)
                                .is_some_and(|line| line.file == span.file
                                    && line.bytes.starts_with(&words[0].to_le_bytes())),
                        "word table evidence mismatch"
                    );
                }
                if let Op::TableByte16 {
                    span, bytes: data, ..
                } = step.raw
                {
                    ensure!(
                        span.len == 16
                            && read_span(span.file, 16).as_deref() == Some(data.as_slice())
                            && self
                                .graph
                                .data
                                .get(&span.va)
                                .is_some_and(|line| line.file == span.file
                                    && line.bytes.starts_with(&data[..4])),
                        "table16 evidence mismatch"
                    );
                }
                if let Op::TableWord4 { span, words, .. } = step.raw {
                    ensure!(
                        span.len == 16
                            && read_span(span.file, 16).is_some_and(|b| b.len() == 16
                                && b.as_chunks::<4>()
                                    .0
                                    .iter()
                                    .zip(words)
                                    .all(|(raw, value)| *raw == value.to_le_bytes()))
                            && self
                                .graph
                                .data
                                .get(&span.va)
                                .is_some_and(|line| line.file == span.file
                                    && line.bytes.starts_with(&words[0].to_le_bytes())),
                        "word table4 evidence mismatch"
                    );
                }
                if let Op::FloatConst32 { span, bits } | Op::FloatBinConst32 { span, bits, .. } =
                    step.raw
                {
                    let expected = bits.to_le_bytes();
                    ensure!(
                        span.len == 4
                            && read_span(span.file, 4).as_deref() == Some(expected.as_slice())
                            && self
                                .graph
                                .data
                                .get(&span.va)
                                .is_some_and(|line| line.file == span.file
                                    && line.bytes.starts_with(&expected)),
                        "float32 constant evidence mismatch"
                    );
                }
                if let Op::FloatCmpConst32 { span, bits, .. } = step.raw {
                    let expected = bits.to_le_bytes();
                    ensure!(
                        span.len == 4
                            && read_span(span.file, 4).as_deref() == Some(expected.as_slice())
                            && self
                                .graph
                                .data
                                .get(&span.va)
                                .is_none_or(|line| line.file == span.file
                                    && line.bytes.starts_with(&expected)),
                        "float32 cmp constant evidence mismatch"
                    );
                }
                if let Op::FloatConst64 { span, bits } | Op::FloatBinConst64 { span, bits, .. } =
                    step.raw
                {
                    let expected = bits.to_le_bytes();
                    ensure!(
                        span.len == 8
                            && read_span(span.file, 8).as_deref() == Some(expected.as_slice())
                            && self
                                .graph
                                .data
                                .get(&span.va)
                                .is_some_and(|line| line.file == span.file
                                    && line.bytes.starts_with(&expected[..4])),
                        "float64 constant evidence mismatch"
                    );
                }
                if let Op::FloatCmpConst64 { span, bits, .. } = step.raw {
                    let expected = bits.to_le_bytes();
                    ensure!(
                        span.len == 8
                            && read_span(span.file, 8).as_deref() == Some(expected.as_slice())
                            && self
                                .graph
                                .data
                                .get(&span.va)
                                .is_none_or(|line| line.file == span.file
                                    && line.bytes.starts_with(&expected[..4])),
                        "float64 cmp constant evidence mismatch"
                    );
                }
                if let Op::ReadLe32 { span, bytes: word } = step.raw {
                    ensure!(
                        read_span(span.file, usize::from(span.len)).as_deref()
                            == Some(word.as_slice())
                            && self
                                .graph
                                .data
                                .get(&span.va)
                                .is_some_and(|d| d.file == span.file && d.bytes.starts_with(&word))
                            && self
                                .graph
                                .outgoing(va)
                                .any(|e| e.kind == crate::structure::Kind::Data
                                    && e.to == Some(span.va)),
                        "data evidence mismatch"
                    );
                }
            }
            ensure!(lines.count() == trace.skipped, "missing instruction count");
        }
        ensure!(entries.next().is_none(), "unassigned instruction");
        for step in self.traces.values().flat_map(|t| &t.steps) {
            match step.raw {
                Op::ReadRip32 { va } => {
                    let (backing, _) = data_ref::classify_va(image, va, 4);
                    ensure!(
                        matches!(
                            backing,
                            DataBacking::RoFile | DataBacking::RwFile | DataBacking::ZeroFill
                        ),
                        "ReadRip32 target is not readable data"
                    );
                }
                Op::ReadRip64 { va } => {
                    let (backing, _) = data_ref::classify_va(image, va, 8);
                    ensure!(
                        matches!(
                            backing,
                            DataBacking::RoFile | DataBacking::RwFile | DataBacking::ZeroFill
                        ),
                        "ReadRip64 target is not readable data"
                    );
                }
                Op::WriteRip32 { va, .. } => {
                    let (backing, _) = data_ref::classify_va(image, va, 4);
                    ensure!(
                        matches!(backing, DataBacking::RwFile | DataBacking::ZeroFill),
                        "WriteRip32 target is not writable data"
                    );
                }
                Op::WriteRip64 { va, .. } => {
                    let (backing, _) = data_ref::classify_va(image, va, 8);
                    ensure!(
                        matches!(backing, DataBacking::RwFile | DataBacking::ZeroFill),
                        "WriteRip64 target is not writable data"
                    );
                }
                Op::ReadStackCanary | Op::SubStackCanary(..) | Op::XorStackCanary(..) => {
                    let pe = image.header.is_none();
                    let raw_bytes = read_span(step.source.file, usize::from(step.source.len))
                        .ok_or_else(|| anyhow::anyhow!("missing stack canary source bytes"))?;
                    let ins =
                        Decoder::with_ip(64, &raw_bytes, step.source.va, DecoderOptions::NONE)
                            .decode();
                    let expected_code = match step.raw {
                        Op::ReadStackCanary => Code::Mov_r64_rm64,
                        Op::SubStackCanary(..) => Code::Sub_r64_rm64,
                        Op::XorStackCanary(..) => Code::Xor_r64_rm64,
                        _ => unreachable!(),
                    };
                    ensure!(
                        !pe && !ins.is_invalid()
                            && ins.len() == raw_bytes.len()
                            && mem_ops::is_elf64_stack_canary_insn(&ins, pe)
                            && ins.code() == expected_code,
                        "invalid or tampered stack canary instruction at {:#x}",
                        step.source.va
                    );
                }
                _ => {}
            }
        }
        let pe = image.header.is_none();
        image.verify_call_listing_with_boundaries(&self.graph, expected_boundaries)?;
        crate::structure::jump_table::verify_structure_jump_tables_with_boundaries(
            image,
            &self.graph,
            source,
            expected_boundaries,
        )?;
        // Unconditionally replay lifting from checked bytes so no basic op or
        // opaque barrier can be forged in serialized/cached reports.
        ensure!(
            image.lift_graph_cancellable_with_imports(
                &self.graph,
                Some(expected_boundaries.import_slots()),
                &|| false,
            )? == self.traces,
            "instruction evidence mismatch"
        );
        let (mut expected_flow, expected_diagnostics) = Flow::derive_with_shared_state(
            &self.graph,
            &self.traces,
            Some(image),
            budget,
            SummaryBudget::default(),
            Some(expected_boundaries),
            ret_opt,
            sum_opt,
            &|| false,
        );
        let expected_data_refs =
            data_ref::collect_data_refs_iter(image, self.traces.values(), &expected_flow);
        if let Flow::Ready(ref mut prog) = expected_flow {
            prog.ro_strings = data_ref::ro_string_map(&expected_data_refs);
        }
        ensure!(
            self.flow == expected_flow,
            "derived flow disagrees with source traces"
        );
        data_ref::verify_data_refs_iter(
            source,
            image,
            self.traces.values(),
            &self.flow,
            &self.data_refs,
        )
        .map_err(|e| anyhow::anyhow!(e))?;
        ensure!(
            self.diagnostics.as_ref() == Some(&expected_diagnostics),
            "derived flow diagnostics disagree with source traces"
        );
        if matches!(self.flow, Flow::Ready(_)) {
            ensure!(
                self.partial_pseudocode.is_none(),
                "Ready report must not contain partial_pseudocode"
            );
        } else if let Some(pp) = &self.partial_pseudocode {
            ensure!(
                pp.entry == self.graph.root,
                "partial pseudocode entry mismatch"
            );
            ensure!(
                pp.rows.len() <= MAX_PARTIAL_ROWS,
                "partial pseudocode exceeds row cap"
            );
            for site in &pp.unresolved_sites {
                if let Some(va) = site.va {
                    ensure!(
                        self.graph.lines.contains_key(&va) || self.graph.gaps.contains_key(&va),
                        "partial pseudocode unresolved site {va:#x} not in graph"
                    );
                }
            }
            for row in &pp.rows {
                if row.kind == PartialRowKind::Notice {
                    ensure!(
                        row.origins.is_empty() && row.scope == PartialRowScope::Notice,
                        "partial pseudocode notice row must have empty origins and notice scope"
                    );
                } else {
                    ensure!(
                        !row.origins.is_empty(),
                        "partial pseudocode row missing source origin"
                    );
                    for span in &row.origins {
                        let Some(line) = self.graph.lines.get(&span.va) else {
                            anyhow::bail!("partial pseudocode origin mismatch");
                        };
                        ensure!(
                            span.len > 0
                                && line.file == span.file
                                && usize::from(span.len) == line.bytes.len(),
                            "partial pseudocode origin mismatch"
                        );
                        ensure!(
                            row.scope
                                == flow::partial::scope_for_owners(&line.owners, self.graph.root),
                            "partial pseudocode row scope mismatch at {:#x}",
                            span.va
                        );
                    }
                }
            }
            let expected_pp = PartialPseudocode::derive(
                &self.graph,
                &self.traces,
                &self.flow,
                &expected_diagnostics,
            );
            ensure!(
                self.partial_pseudocode == expected_pp,
                "partial pseudocode disagrees with source traces"
            );
        } else {
            let expected_pp = PartialPseudocode::derive(
                &self.graph,
                &self.traces,
                &self.flow,
                &expected_diagnostics,
            );
            ensure!(expected_pp.is_none(), "missing required partial pseudocode");
        }
        let expected_stack_memory = stack_ssa::analyze_with_shared_state(
            &self.graph,
            image,
            expected_boundaries,
            &self.flow,
            pe,
            ret_opt,
            sum_opt,
            &|| false,
        )?;
        ensure!(
            self.stack_memory == expected_stack_memory,
            "derived stack memory SSA disagrees with source traces"
        );
        Ok(())
    }
}
