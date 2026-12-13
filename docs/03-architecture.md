# Architecture and provisional decisions

**R4 implementation.** [revium-view](../crates/revium-view) owns an immutable projection and a per-launch query session. The CLI prepares the projection from a verified worker report and optional provider results. The desktop review window, CLI reader and local MCP server consume the same bytes. Only preparation needs the project. See [data flow and limits](20-r4.md).

Revium is a standalone analysis application with a Rust engine. One input is sufficient for every core operation. The durable boundary is a versioned description of observations and decisions. Rust types, UI components, storage tables and protocol SDKs may evolve behind it. The design below is the target. [R1](15-r1.md) implements the command-line slice with an analysis subprocess and a single SQLite project. The R1 process is not an OS sandbox.

## System shape

```mermaid
flowchart TD
  CLI[CLI and batch] --> API
  UI[Desktop shell] --> API
  MCP[Local MCP adapter] --> API
  API[Use cases and policy] --> Q[Snapshot queries]
  API --> R[Annotation and type transactions]
  API --> M[Optional modules]
  M --> Q
  M --> R
  API --> J[Bounded job supervisor]
  J --> W[Isolated Rust analysis worker]
  W --> L[Load and decode]
  L --> F[Functions, graphs and references]
  F --> T[IR, types and pseudocode]
  J --> P[Isolated Wasm host]
  L --> V[Validate staged results]
  F --> V
  T --> V
  P --> V
  V --> S[Single project writer]
  R --> S
  S --> D[(Local SQLite project)]
  S --> B[Immutable private blobs]
  Q --> D
  Q --> B
```

Start with a Cargo workspace and a modular application. A CLI opens a project for a bounded operation. A desktop can own a long-lived writer. One exclusive project writer lease prevents two supervisors publishing concurrently. Independent read-only clients consume committed revisions through short reads or an explicitly exported read-only view. A busy writer produces a clear error or a read-only choice. No permanent daemon, TCP listener or distributed scheduler is needed.

Use four initial compilation boundaries. Keep internal modules private until there is a demonstrated second consumer.

| Boundary | Owns | Forbidden dependencies |
|---|---|---|
| Domain | Typed coordinates, entities, facts, coverage, annotations and validation | SQL, GUI, MCP, Wasmtime, filesystem |
| Analysis worker | Format adapters, decoding, derived facts and diagnostics, worker executable | Project writer, user configuration, UI |
| Application | Policy, scheduling, import, query, persistence and revision transactions | Desktop and MCP SDK types in its public interface |
| Entrypoints | CLI first, early desktop, then MCP and component host binaries | Direct SQL writes, independent analysis or authorization rules |

Plugin and worker messages are bounded, versioned records. The parent validates them as untrusted input. Rust trait objects can connect in-tree modules built together. Never expose Rust layout as a third-party binary ABI.

## Dependency rules

**Core.** The domain stands alone. Native analysis and the application depend on the domain. The supervisor invokes worker executables via a versioned contract. Entrypoints consume application services. Native readers, decoders and semantic passes ship with Revium. The project service owns all durable mutations. None of these boundaries imports a version matcher or requires a third-party analysis suite.

**Read path.** A query identifies a project, immutable snapshot, user revision, subjects and a projection. Offer paged lookup by coordinate, symbol, reference, graph neighborhood, expression, source span and producer. Every projection carries coverage and diagnostics. A listing can be complete while types remain partial. A view uses one snapshot by default. Changes to display state never select a new input implicitly.

**Write path.** A rename, comment, type override or provider suggestion names its target, base revision, expected prior value, author and evidence. The application validates grants, scope and preconditions before committing an atomic event. A conflict writes nothing. Undo appends a compensating event. Reanalysis creates a new snapshot without rewriting a user's earlier interpretation.

**Modules.** Comparison, runtime context and interchange use application contracts. The [comparison module](12-comparison.md) owns all two-view operations and its own storage namespace. A module can propose an ordinary scoped edit. Its presence cannot change the native recipe or require a core schema migration for a private index. Imported evidence retains its origin and cannot silently earn native status.

**Removal test.** Create and annotate a project with only the core. Enable comparison, import one explicitly accepted name, disable comparison and reopen. The name, its provenance summary and ordinary navigation survive. Only pair-specific views become unavailable. Separately run the single-input workflow from a clean build without optional adapters. Confirm that the CLI, desktop, MCP queries and reference plugins can consume one project independently.

## Identity and storage

| Object | Identity and lifetime |
|---|---|
| Artifact | SHA-256 of the exact imported bytes with a separate length. Source path is private metadata. A selected archive member or architecture slice has its own digest and parent coordinates. |
| Mapping | Artifact, slice, loader version, image, space and range. Store file offsets separately from virtual and image-relative coordinates. Preserve zero-fill, ambiguity and unmapped ranges. |
| Recipe | Canonical input digests, target format, ISA, ABI, semantic engine version, pass versions, debug sources, relevant options, schema versions and determinism profile. Record host-specific executable digests separately on the run. An enabled provider derives its own manifest from a native snapshot and the provider digest. |
| Snapshot | Immutable digest of the recipe and sorted validated output manifests including coverage. A run ID records attempts, timing and diagnostics outside the semantic digest. |
| Entity and fact | Stable local key within one snapshot, qualified by snapshot when referenced externally. Fact includes kind, typed value, producer, supporting spans or parent facts, uncertainty and coverage. |
| Optional module record | For comparison only, an ordered pair of snapshots, matcher recipe, explicit influence of any selected revisions and ordered output digest. Holds alternatives, supporting and opposing evidence. |
| Revision | Append-only project decision history with parent, scoped edits, author, rationale and preconditions. Separate from computed facts. A standard view binds one snapshot and a revision. A module may compose separately authorized views. |

Use local keys inside manifests to avoid a hash referring to itself. Canonicalize strings and bytes explicitly, sort sets, ban non-finite scores, define integer widths and preserve raw symbol bytes separately from display text. Serialize 64-bit offsets as tagged strings across JSON boundaries. No host paths, elapsed times, locale-dependent sorting or random IDs in semantic output. Keep sensitive hashes out of public reports unless selected.

Start with SQLite tables for manifests, relationships, typed fact indexes, decisions and jobs. Index by snapshot and entity, by normalized symbol, by source and target of references, and by the dependencies of derived facts. Keep dense listings and original bytes in content-addressed, project-private chunks when measurements justify it. A future version may offer a reference-only import with digest revalidation and a clear loss-of-replay warning. No global artifact deduplication across users.

### Publish and recover

1. Import from a stable handle into a private staging area with size quotas. Hash what will actually be analyzed. Give workers only scoped, read-only input and bounded output channels.
2. Validate offsets, counts, references, producer identity and aggregate sizes. Close, flush, verify and publish immutable chunks on the same volume before referencing them. Follow platform durability rules and test failure at every boundary.
3. In one database transaction, record a complete manifest, dependencies and status, then update the visible pointer. An interruption leaves the previous pointer readable. A partial result is a separately labeled manifest with explicit gaps. Never reinterpret it as complete.
4. On reopen, validate referenced chunks and quarantine incomplete staging. Preserve the decision log on damage. Collect unreachable chunks only after accounting for pinned views, backups, active readers and a grace period.
5. Back up through a consistent database snapshot plus its referenced chunks. Verify restoration in a new directory before migration. A newer unsupported schema opens only through a compatible reader or export. Never migrate the only copy in place without a recovery path.

Use [SQLite WAL](https://www.sqlite.org/wal.html) only on a local filesystem with a verified patched library. Check checkpoint backlog and long readers. The SQLite documentation records a WAL-reset defect and fixes. Verify the linked runtime against the current advisory before distribution. Use rollback journaling for the initial single-owner prototype if simpler. Do not put a live database in a synced folder or use it as the interchange format.

### Incrementality and scheduling

A cache key includes pass implementation, relevant configuration, declared input shards and schema. Start with whole-pass keys within a snapshot. Restrict reuse across builds to fully identical, dependency-complete inputs. Similarity never authorizes cache reuse. A new title changes a revision, search index and rendered view. A new type used by analysis creates an explicit input overlay and derived snapshot. An updated decoder invalidates its downstream products. Changed table data invalidates dependent value interpretations even when code bytes are stable.

Reserve foreground capacity for navigation. Use bounded work queues, backpressure, cancellation and monotonic generation numbers. Drop stale completions. Stabilize output order independently of parallel execution. Persist compact reasons and dependencies, compute detailed traces on demand with pinned producers. If a producer is unavailable, report “recorded only”. A clean rebuild must agree with an incremental one before enabling any new reuse rule.

Following the [source review](10-source-review.md), require a coverage manifest per output kind and range, including producer, declared scope, completed shards, truncation and missing reasons. Absence is meaningful only inside a complete scope. A provider declares effects and required inputs. Only fully bound, pure queries may share a running job within one project and policy scope. Authorize and filter each subscriber independently, detach canceled subscribers and stop work when the last subscriber leaves. Test publication after project close and record invalidation reasons.

## Decisions and reversal conditions

| ID | Starting position | Alternative and trigger |
|---|---|---|
| A1 | Rust core with synchronous domain functions and explicit process boundaries for untrusted work | Split out a service only if independent clients require concurrent writes and a local owner cannot meet measured demand |
| A2 | Relational indexes and immutable files | Try a columnar projection for scans or a specialized graph index only after profiling a representative slow query. Retain one authoritative store |
| A3 | Explicit pass graph, coarse invalidation | Prototype a query engine such as Salsa when edit latency is dominated by avoidable recomputation. Compare memory and clean-run parity first |
| A4 | Independent native analysis through pseudocode with optional result import | Trial an additional provider when it improves a measured analysis task. Preserve original evidence and provenance instead of pretending providers have identical semantics |
| A5 | Portable components for untrusted extensions and tightly reviewed native code in tree | Add a separate process SDK for trusted local integrations if component throughput or language support fails the [extension test](07-evaluation.md) |
| A6 | Prototype a Tauri desktop with typed messages and a virtualized listing | Compare one identical interaction against a Rust-native option such as egui. Choose by input latency, accessibility, resident memory, packaging and maintenance burden |
| A7 | One local writer and explicit change sets | Explore shared review via exported patches and three-way merge before considering hosted accounts, CRDTs or simultaneous editing |

[Tauri webviews](https://v2.tauri.app/reference/webview-versions/) differ across hosts. Test selection, fonts, large lists, IME and assistive technology on each host. Treat any webview as a restricted renderer with a small allowlisted command set. A native UI remains a real option. No frontend stack has been selected permanently.

## Host and target are independent

The initial host matrix is Windows x86-64, Linux x86-64 and macOS arm64. Validate the same checked-in recipes and canonical results across all three. The first input is a little-endian ELF64 x86-64 executable built from owned source, usable on any host. Add PE32+ x86-64 next to test another address model early. Introduce Mach-O and AArch64 separately so failures can be attributed to one change. Compilation, local execution, packaged distribution and accessible desktop support require separate evidence for each host.
