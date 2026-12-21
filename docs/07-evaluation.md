# Evaluation protocol

All thresholds are provisional engineering or pilot targets. No user study or comparison benchmark exists. [R1 checks](15-r1.md) cover synthetic fixtures, recovery, resource controls and Windows/Linux parity. macOS testing remains open. Register the corpus, exclusions, hardware, baselines, thresholds and analysis plan before running a comparison. Publish failures, unsupported cases and raw denominators. Revise targets with a dated rationale before the next run.

## Evidence ladder

1. Freeze the [P01–P10 expectations](09-review-cases.md) and specify controls for one program at a time. No pair data, saved third-party database or network service may be needed.
2. Use redistributable owned sources in C and Rust, then C++. Record compiler, flags, artifact hashes and truth manifests. Include stripped and debug-rich inputs, multiple optimization levels, layout variation and incomplete metadata. Isolate truth from the analyzer.
3. Separate development and evaluation by project family. Hold out an unrelated library and extend to a second held-out family before generalizing. Mark ambiguous ground truth explicitly. Measure ordinary outcomes separately from provider-assisted results.
4. Ask experienced users to complete comparable tasks on fresh artifacts in Revium and their usual tool. Counterbalance tool order and include familiarization. Never require disclosure of private projects.

## Platform experiments and exit criteria

| Experiment | What to measure | Proposed gate |
|---|---|---|
| E0 · Define scope | R0 paper walkthrough, starting environments, reference workflows and truth access | Every P case has a known expected outcome or explicit ambiguity, a negative case and a planned measurement. No runtime claim |
| E1 · Read and recover | P01–P03, coordinate checks, deterministic replay, resource cleanup and recovery | Zero invented file spans or lost committed edits. Three clean runs agree across supported hosts. Partial work is labeled |
| E2 · Recover and navigate | P04–P06, direct reference and boundary precision and recall, coverage, edits and index updates | All labeled edges in the supported small fixtures resolve both ways. Unknowns stay explicit. Clean and incremental results agree. Publish counts by format and symbol availability |
| E3 · Interpret | P07–P08, reference evaluator versus each semantic stage, source spans and unsupported effects | Zero known mismatches in the declared subset. Every displayed expression resolves to evidence or an explicit unknown. Report coverage against a fixed denominator |
| E4 · Extend | P09, SDK usability, real client behavior, isolation and page consistency | Two providers, one independently authored from public docs, two actual MCP clients, identical authorized records and no forbidden reads |
| E5 · Ship independently | P10 and all earlier cases on packaged hosts, with optional modules absent | Complete the offline task, undo, reopen and export on every claimed host. Verify keyboard and screen-reader paths, project recovery and isolation. Publish limits |

The [R4.10 study](26-r410.md) measures symbol-free discovery on two complete ELF images. Retain the original classified precision and report matches divided by all candidates alongside it. Record missing labels, budget fallback and unverified printed outcomes independently. Both images are now known controls.

The [R4.11 study](27-r411.md) separates local navigation, verified register flow and printed correctness. Keep repeated observations distinct from unique addresses. Preserve both historical collection denominators when adding focused controls.

The [R4.12 study](28-r412.md) compares each previously modeled local address and every verified compiler row. Separate decoded access observations, modeled instructions, linked projections and expression checks. Record the fixed printed grammar score before including any additional rows verified by the [independent table checker](../evaluation/r412/check_tables.py).

The [R4.13 study](29-r413.md) applies the same focused readers to both versions. Track label, jump and merge counts alongside complete source coverage and behavior on frozen vectors. Separately measure human comprehension. Keep transport checks, printed agreement and agent task completion distinct.

The [R4.14 study](30-r414.md) distinguishes local changes to the stack pointer, matched restore sites, balanced frames under ABI assumptions and complete value flow. Record the next opaque instruction for each affected selection and keep unknown joins in the denominator.

The [R4.15 study](31-r415.md) checks wide values in SSA and independently reads the printed arithmetic, casts and memory effects. Keep unresolved indexed operands in a separate category. An encoded scale gives no array bound. Record per-site transitions and report deferred memory effects separately from modeled instructions and fully linked selections.

For function and reference recovery, precision is correct reported items divided by all reported items. Recall is correct recovered items divided by all known eligible items. Report guessed, ambiguous and unscored items as separate counts. Freeze eligibility before evaluation. A result of 98 correct items among 100 proposed with 200 expected yields 98% precision and 49% recall. A narrow correct subset is not evidence of broad coverage.

The [R3 result](19-r3-gate.md) records the exact E3 subset, denominators, independent arithmetic controls and unsupported cases. The two formats share a calculation and the compiler controls share a source formula. They do not represent independent project families.

The [R4 record](20-r4.md) reports a technical P09 pass with two actual client libraries. The external author trial in E4 remains open. Separate cold worker launch costs from warm page latency and record each independently.

The [R4.5 follow-up](21-r45.md) reuses E2 and E3 with detached definitions, a post-test sum and byte lanes within a stored word. Compare compiler outputs at two optimization levels with their stripped copies. Report structured and explicit-control results separately. Repeat P09 with both clients for new source links. This is a development control on owned inputs.

The [R4.6 controls](22-r46.md) add an independent Rust bit-field example and GCC arithmetic alongside generated ELF and PE samples. Check both zero and positive trip counts. Force one-path stack invalidation and reject ambiguous loops. Check the desktop links by dispatching pointer events to rendered labels. Record warm in-process analysis separately from projection time. The measurements exclude worker startup and UI painting.

The [R4.7 controls](23-r47.md) compare caller and helper arithmetic, nested recurrences, two latch updates, invariant stack reads and equality chains with reference values. Replace a back-edge value or continuation with a stale one and require rejection. Preserve repeated field sites. Check source links through a saved project, keyboard and pointer navigation, and both MCP clients. The [R4.8 record](24-r48.md) compares two executables on the [frozen corpus](../evaluation/r48/README.md) and checks the printed C-like output separately. Only the first R4.7 run had unseen programs. The [R4.9 evaluation](25-r49.md) retains the first blind baseline on three new families and scores both collections with matched release CLIs. Both collections are now known. Reserve fresh families before estimating generalization. Keep desktop reuse timings separate from CLI invocations and end-to-end performance budgets.

## Controls and fairness

- Run [issue-derived tests](11-user-needs.md) at the assigned stage. Compare equivalent tasks with Ghidra, Rizin or an available licensed workflow. Use identical inputs, time budgets per tool and declared availability of symbols. Keep source-based controls where the user normally has source.
- Measure preparation, analysis, navigation, annotation, verification, export and total time. Compare verified correct completions, wrong confident answers, unsupported regions, abandonment and ability to resume. Compare identical engine results across interfaces to isolate UX.
- Seek at least six pilot participants and twelve matched tasks per participant. Report per-participant medians, raw counts and repeat use on a different program. A small pilot is directional. If no participants are available, mark user value unverified.
- Compare MCP-assisted and unassisted results including time to verify citations, data disclosed and whether the evidence actually supports the answer. Keep external engines and models outside the clean-host baseline.
- Run [V1–V3](12-comparison.md) independently. Matching precision, annotation transfer and cross-release savings cannot substitute for the platform gates.

## Initial performance budgets

Use a named reference machine with roughly eight CPU cores, 16 GiB RAM and local SSD. Record actual hardware, OS, available memory, power profile, build flags and thermal conditions. Choose a 20 MiB native artifact with recorded function and reference counts plus a 200 MiB stress case. File size alone does not predict analysis cost.

| Measurement | Proposed budget on the reference workload | If missed |
|---|---|---|
| Cold open to first usable symbol or listing page, including import | p95 ≤2 s for 20 MiB | Profile hashing, startup and eager parsing before adding threads |
| Warm navigation to a visible indexed row during background work | p95 ≤75 ms | Bound the query and virtualize rendering. Inspect lock contention |
| Cancel to visible acknowledgement, then worker quiescence | p95 ≤100 ms, then ≤2 s | Separate UI scheduling and add smaller work units |
| Warm name edit to refreshed indexed view | p95 ≤150 ms, zero decoding work | Audit invalidation dependencies |
| Peak combined resident memory for one open project | ≤1 GiB on 20 MiB. Stress case must respect configured quotas or stop cleanly | Measure per-fact footprint, cache and worker overlap |
| Provenance overhead | Compare compact and full trace. Aim for ≤2× peak memory versus facts-only mode | Retain dependency edges and reconstruct detailed traces on demand |
| Component overhead on 100,000 typed rows | Warm elapsed time ≤3× equivalent native routine, including marshaling. Report cold startup separately | Batch and project columns, then reconsider the boundary |
| MCP warm page of 25 records | p95 ≤200 ms excluding model time, within response cap | Profile serialization, authorization and index use |

Use an optimized build. Run at least 30 independent launches and 100 warm interactions per configuration. Report median, p95 using nearest rank, worst case, sample size, failures, peak resident memory across processes, bytes written and cache state. Separate fresh-project, warm-project and true cold filesystem conditions. If the OS cache cannot be controlled, label the result accurately. For small samples retain every timing.

## Stop rules

A missing host, unsupported case or unknown result remains visible. An observed wrong semantic result cannot be counted as supported. Stop the affected release on a lost revision or permission violation. Profile missed budgets before selecting a different implementation. Report every scope reduction against the original corpus.

For each run retain an experiment ID, hypothesis, commit, environment, corpus digest, recipe, raw observations, baseline, exclusions, result, uncertainty, decision and reproducer. Publish only material approved for redistribution. Link evidence from [STATE.md](../STATE.md). Never replace a failed run with a cleaner rerun.

## MCP-only agent trials

At R5.5, run the same permitted tasks on identical input hashes, host images, resource limits and symbol settings. Record exact decompiler, backend, bridge, plugin, model and reasoning versions. Verify installations and tool discovery first. List unavailable combinations and the reason for each omission. Keep a fresh set of programs separate from R4.19.

1. Freeze reference answers, acceptable evidence, scoring rules, task order randomization, repetitions, time, call and token budgets before opening the evaluation set. Start each attempt with a clean project and agent context. Record import and indexing time separately and include it in end-to-end time.
2. Give the agent the same prompt and only the designated MCP connection. Disable shell, direct file access, unrelated tools, other agents and human corrections. Record preparation, permissions, data exposure and any backend-specific intervention. Separate default configurations from tuned trials.
3. **Primary outcome** is verified task success. Divide attempts with both a correct answer and independently checked supporting evidence by all scheduled attempts for each participating configuration. Count an incorrect claim, unsupported task, citation failure, timeout, crash, budget exhaustion or abstention as an unsuccessful attempt. Retain a breakdown by cause. Publish per-task counts, uncertainty and paired differences.
4. Report native semantic accuracy, function discovery precision and recall, unresolved coverage, blinded readability, desktop usability, latency distributions, CPU and peak memory independently. For agents include confident errors, citation accuracy, verification effort, tool calls, tokens, and total cost divided by verified successes, including failed attempts. Mark cost per success undefined when none succeed. Keep version comparison separate. Show trade-offs even when the primary outcome improves.
