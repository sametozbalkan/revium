# The independent analysis engine

The goal is a native engine that can justify its own output. A third-party decompiler may enrich a project. It must never be needed to open a project, inspect original bytes, review a decision or export user work.

## Earn trust from the bottom up

| Layer | First useful result | Failure to expose |
|---|---|---|
| Container and mapping | Identify an image, occupied file ranges, mapped memory and entry metadata | Truncation, ambiguous overlays, unsupported relocations and bytes without a file backing |
| Symbols and debug | Raw and demangled names, source spans, ranges and origin | Mismatched or missing debug identity, multiple ranges, aliases and inline frames |
| Listing | Byte-aligned instructions at explicitly supported starts with references to original bytes | Invalid instructions, gaps, mode ambiguity and unknown control transfers |
| Structure | Candidate function boundaries, basic blocks, edges and data references | Conflicting boundaries, shared blocks, unresolved indirect edges and incomplete coverage |
| Data and types | Referenced objects, use sites, inferred widths and type constraints | Overlap, incompatible observations, unknown aliasing and unsupported layouts |
| Semantics | Small verified expression subset with explicit effects and source spans | Unsupported instructions, unknown memory effects and assumptions about calls |
| Presentation | Structured pseudocode for the verified subset, linked to the listing | Lost structure, unresolved types and opaque operations |

Try [object](https://github.com/gimli-rs/object) for container metadata and [iced-x86](https://github.com/icedland/iced/blob/master/src/rust/iced-x86/README.md) for x86 decoding. Compare low-level format access against the unified reader where information is lost. Evaluate [gimli](https://github.com/gimli-rs/gimli) for DWARF and [symbolic](https://github.com/getsentry/symbolic) for multi-format debug support. Record a dependency's maintenance status, license, unsafe boundaries, input limits and exact version before adoption. A candidate library's format list does not define Revium support.

Start from symbol-backed ranges on owned fixtures. Retain original names, aliases and source identity. Associate local sidecars only after checking the applicable build or debug identifier and recording their digest. Never fetch source or symbols implicitly. Later, represent stripped function discovery as hypotheses with explicit coverage. A guessed start must remain distinguishable from a debug-backed start. A function may own multiple ranges, and a range can participate in multiple interpretations.

## Native analysis path

Separate the loader, instruction set, calling convention and program model. A file format maps regions. A decoder produces architecture-specific instructions. An ABI describes conventions for a given platform. A host OS has no implicit authority to decide an input's ABI.

**R1 — Mapping and decoding.** Preserve exact bytes and mapping provenance. Treat virtual-only ranges as a distinct case. Keep disassembly separate from presentation syntax. Show available symbols, imports, exports, strings and relocations with their sources. An absent symbol table is a supported state for navigation.

**R2 — Structure and navigation.** Combine supported entry metadata, verified ranges and observed direct targets into function candidates. Track the origin of every boundary. Preserve shared blocks, ambiguous code and data, and unresolved successors. Maintain separate incoming and outgoing indexes for control, call and data references. Resolve a selection to its containing ranges without assuming a unique function. Provide text and graph projections of the same records.

**R2–R3 — Data and interpretation.** Give data objects ranges, width, encoding and source. Keep raw and interpreted values side by side. Support named types, signatures and comments as reversible overlays. Preserve conflicting imported types, inferred constraints and explicit choices. A display rename refreshes the index. A type used by inference creates a new derived result with the original still inspectable.

**Independence gate.** Run an owned fixture on a clean host with no external analysis tools, comparison provider, debug sidecar or network. Repeat with verified symbols and explain which conclusions changed. Record the stripped result separately.

## R3 — Native semantics and decompilation

The [R3 implementation](19-r3-gate.md) extends [local effects](18-r3.md) to one closed acyclic region. It checks dominance, incoming values for each predecessor, evidence spans and the projected types of definitions. Structured output covers a four-block conditional with a common return. Other accepted regions retain explicit edges. A field's signed display choice is separate from the inferred word width. The following is the broader design target.

Keep the evidence model independent from the intermediate representation (IR). Imported summaries may lack executable semantics. The first native IR should represent bit widths, signed operations, endianness, memory reads and writes, flags, branches, calls, returns and explicit unknown effects. Preserve one-to-many source mappings throughout. Specify overflow, shifts, exceptional cases and undefined values before simplifying them.

Build a small, versioned sequence of transformations.

- **Instruction effects.** Translate only a declared subset needed by fixture functions. An opaque operation conservatively clobbers all potentially affected state or ends the supported region.
- **Control flow and SSA.** Check edge consistency, dominance, definition use and join arity. Preserve incomplete edges and memory effects. Restrict optimizations when aliasing is unknown.
- **Typed expressions.** Model inferred types as constraints with sources. Keep incompatible interpretations visible. A user override is a separate input that can be removed and recomputed.
- **Structured output.** Prefer explicit branches when loops or conditionals cannot be recovered faithfully. Link every meaningful expression to its source spans, assumptions and producing pass. Offer an unsimplified view and show why a transformation was applied.

When available, compare a narrow native lifter with imported Ghidra p-code on the same owned corpus as a secondary control. The independent reference evaluator determines the release gate. [Ghidra's p-code reference](https://ghidra.re/ghidra_docs/languages/html/pcoderef.html) provides a useful semantic vocabulary. An adapter reduces initial coverage work but brings a second runtime and version coupling. A native subset gives tighter control over traceability and unknown effects. Investigate LLVM-based lowering only after demonstrating that machine-specific effects and source attribution survive a round trip.

Use generated, pure arithmetic and control-flow fixtures. Compare a reference evaluator with each IR stage across exhaustive small domains and seeded larger domains. Verify memory effects and termination bounds. Offline researchers can run their own known source fixtures in the test build. Opening a project never executes the supplied binary. Preserve every minimized mismatch. Track unsupported coverage separately so dropping a difficult case cannot improve the published result.

## R4.5 — Extend the accepted regions

[Function discovery](21-r45.md) separates starts suggested by metadata from the graph reachable under a specific query. Selection triggers a fresh bounded report. A malformed table cannot contribute partial metadata. No catalog operation grants access to a different region in an existing projection.

The SSA builder schedules a region with at most one conditional self-edge by excluding that edge from the forward order. The validator independently checks the incoming definitions on every edge, including the final write on the back edge. The simple three-block case can use a structured loop. Multiple paths into the body remain explicit. A separate single-block model links narrow stack reads to the last covering word store. Only the observed extension operation supplies signedness.

## R4.6 — Follow values across blocks

The [R4.6 record](22-r46.md) broadens the previous one-block loop to a single natural loop with one returning edge. Validate the latch definition and header dominance after the forward pass. For acyclic memory joins, intersect available stores by offset and SSA definition. A possible barrier on any incoming path prevents a read from relying on that store. Keep loop memory out of this subset.

Use named code exports as additional PE evidence. Derive possible input positions from the file format and the live entry registers in a verified region. Keep these hints separate from saved type decisions. Show the source sites and preserve the unsimplified SSA view.

## R4.7 — Trace values across a call and multiple cycles

The [R4.7 record](23-r47.md) defines the accepted shapes. Keep structural call and fall-through edges intact. A separate value graph enters one verified register-only helper and returns to its continuation. Every use must refer to the current version of its register. A backward query visits each contributing definition once and includes source evidence for merges and calls.

Find back edges using dominance on the original graph. Group latches by header. Solve the forward graph after removing those edges, then check each recurrence against its actual predecessor. A pre-loop stack word can survive only when every path preserves its storage and the stack base. Symbolic pointer reads have their own single-block rule. Treat displacement groups and ABI signatures as hypotheses.

## R4.8 — Simplify a checked program

[The C-like projection](24-r48.md) validates the SSA program first. Preserve the graph, perform wrapping word reductions in a separate plan, carry the removed instructions into each consuming row and keep memory operations explicit. Inline pure, short expressions with one use in their defining block. Never propagate an assignment across a merge by guessing which edge ran. Small branch and loop shapes can use structured syntax. Keep predecessor labels on remaining merges.

The desktop may reuse a verified report from the same snapshot, root and analysis version. Verify source bytes again before display. A cache miss or rejected payload takes the fresh path. The project journal and prepared views remain independent of that cache.

## R4.9 — Check conditions, width and memory evidence

The [R4.9 engine](25-r49.md) tracks one unsigned predicate from a live comparison. It separates byte writes from word writes, guards high products with zero-extension evidence, and requires a nonzero divisor and a dead remainder for division. Read a four-byte table only under the declared mapping and mask checks. Replay the relevant instruction translations when verifying a contextual report.

## How to expand

Prioritize the first missing capability that blocks repeated user tasks. A PE loader tests portability of mappings. AArch64 tests whether the IR encodes x86 assumptions. Mach-O slices test the artifact model. Rust generics, C++ templates, identical code folding, inlining and split debug files test many-to-many relationships. Each new provider needs a maintainer, declared coverage, malformed and valid fixtures, a performance ceiling, explanation examples and a retirement path.

Longer-term research can connect compiler output to source optimizations, import user-produced execution profiles as time-scoped evidence, or compare two analyzers on the same input. Keep observed execution distinct from static possibility. Plan debugging as a separate workspace after reviewing its authority and host requirements. Version matching operates above these layers through the [comparison contract](12-comparison.md). No engine stage requires a comparison ID.
