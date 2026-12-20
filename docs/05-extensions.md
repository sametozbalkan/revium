# MCP and plugins as product contracts

**Implementation status · 20 December 2026.** See the [R4 guide](20-r4.md) for actual commands and the [SDK](../sdk/README.md) for the WIT contract. The rest of this document describes product goals. R4 limits guests to numeric classes, uses an explicit projection file with a launch digest and serves a single local stdio process. Installation, live sessions and broader guest inputs remain design work.

[R4.8](24-r48.md) adds `prepare --c-like` to select the pseudocode text before review. It uses the existing record kind, provider inputs and read permissions. Review the resulting digest. Both SDK clients now follow every listing page and compare the ordered rows against the prepared file.

The base contract is a single-program view. Both integrations are mandatory for the first public preview. They serve different users. A plugin contributes bounded computation. An MCP client consumes approved project information. Neither owns the project or gains the other's privileges.

## Model Context Protocol

Begin with an opt-in local stdio server using the [official Rust SDK](https://github.com/modelcontextprotocol/rust-sdk) behind an adapter. Target the [2026-07-28 protocol](https://blog.modelcontextprotocol.io/posts/2026-07-28/) and test an explicit 2025-11-25 compatibility profile where required by named clients. Recheck the protocol, selected crate version and clients when implementation starts.

The current [transport specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports) describes self-contained requests. Bind authorization to a locally granted project view and enforce it on every call. Never depend on a current selection, connection history or a protocol session. Use the SDK for metadata, discovery, version behavior and framing. Keep diagnostics on stderr. Legacy initialization belongs only in the compatibility adapter. A legacy connection never receives broader access.

### Small initial catalog

Launch from the desktop or CLI with a short-lived grant to a single prepared read-only view. The grant lives outside model-supplied arguments. Initial clients cannot open arbitrary paths, switch projects, run commands, install plugins, read raw source files or apply edits.

| Proposed tool | Required business inputs | Result and limit |
|---|---|---|
| `describe_view` | None beyond launch grant | Approved view ID, pinned snapshot, revision, capabilities, coverage and expiry. No host paths |
| `list_entities` | View, snapshot, filters | Stable ordered page of typed records. Prefix and kind filters initially |
| `get_evidence` | View, scoped fact ID | Typed observation, permitted spans, assumptions, producer and immediate parents |
| `get_listing` | View, qualified span or entity, representation | Bounded instructions or supported pseudocode with source links, gaps and diagnostics |
| `list_references` | View, entity, direction and kind | Incoming or outgoing references with qualified targets, confidence basis and scan coverage |

Comparison adds a separate [two-view catalog](12-comparison.md) when enabled and authorized. Ordinary calls never require a comparison field. The core tool set must pass conformance on a one-file project without this module.

Every page binds the view, normalized query, policy version and last sort key into an authenticated opaque cursor. Expired or revoked grants fail closed. Reject cursors from other queries. Proposed defaults are 25 rows, a maximum of 100 rows, 64 KiB per serialized response and a bounded query deadline. Include truncation, continuation and omitted fields explicitly. Never silently cut a value into invalid JSON.

Use versioned JSON Schema for input and output with bounded lengths and explicit enums. Follow the [tool specification](https://modelcontextprotocol.io/specification/2026-07-28/server/tools) for structured results, tool errors and transport errors. The following is an illustrative application payload, omitting JSON-RPC and protocol metadata. IDs are shortened for readability.

```json
{
  "schema": "revium.evidence/0.1",
  "view": "v8",
  "snapshot": "A",
  "revision": "r7",
  "fact": "data7",
  "kind": "field_read",
  "value": {"encoding": "u32le", "integer": 40, "unit": null},
  "producer": "native.data",
  "span": {"space": "file", "offset": "0x00001400", "length": 4},
  "coverage": "partial",
  "citations": [{"snapshot": "A", "fact": "read17"}],
  "limitations": ["The stored number does not establish a unit."],
  "truncated": false,
  "next_cursor": null
}
```

Separate protocol errors from application errors such as `VIEW_EXPIRED`, `STALE_REVISION`, `UNSUPPORTED`, `BUDGET_EXCEEDED` and `OUT_OF_SCOPE`. Avoid revealing whether inaccessible resources exist. A newer project revision does not change a pinned view. A missing pinned view requires explicit reselection. Clients can verify each citation through the same policy. Reference resolution establishes the observation's existence. It cannot establish the truth of arbitrary model prose.

Later, trial a single proposal operation with a base revision, idempotency key, allowed edit type and evidence references. Store a draft in a separate inbox. A human reviews its diff in the local application. The server has no implicit commit operation. Expose long-running jobs only when cancellation, quotas and progress semantics work on supported clients. Defer network transport until there is a separate authorization and deployment review.

### Conformance proof

Run golden queries through the application API, CLI and MCP, compare normalized results and resolve every permitted citation. Test both protocol profiles with a reference harness and record actual client names, versions and transcripts for two independent clients. Include mixed views, expired grants, invalid cursors, cancellation, Unicode, oversized data, misleading embedded instructions and a reconnect. Preserve redacted test outputs. Mocked tests cannot establish client interoperability.

## Portable plugin model

Prefer [WebAssembly components with WIT worlds](https://component-model.bytecodealliance.org/design/worlds.html) running inside a supervised [Wasmtime](https://docs.wasmtime.dev/security.html) process. WIT describes an import/export contract. The host enforces authority. No automatic WASI, network, filesystem, environment, wall clock, random source, subprocess or UI privileges. Use a fresh instance per invocation initially.

### First extension point

A user enables a **symbol-origin grouper**. It consumes authorized batches of names, provenance and opaque entity handles from a single snapshot. It proposes groups for debug-backed, imported and inferred names. A second provider summarizes data-field widths and unresolved reads for the selected function. Both produce typed records with citations. Neither can modify input, supply trusted UI markup or register a new MCP tool. The host validates references and types and controls presentation.

| Contract element | Initial proposal |
|---|---|
| Package | Local component bytes, manifest, content digest, license, origin, documentation and sample fixture. No installation scripts |
| Manifest | Stable publisher and package IDs, semantic version, component digest, required host world, input kinds, output namespace, requested capabilities, quotas and determinism declaration |
| Invocation | Host validates package and grant, selects view and rows, sends bounded batches, receives typed proposals and diagnostics, validates the aggregate, then publishes all or nothing |
| Limits | Initial experimental ceiling of 64 MiB guest memory, 1 MiB serialized batch, 10,000 proposed records per job and a host-enforced deadline. Tune against fixtures. Compilation and host-side allocations have separate process budgets |
| Reproducibility | Record component digest, configuration, input manifest, world and runtime version. Declared deterministic results qualify for cache trials only after replay tests |
| Evolution | Freeze an experimental world per minor series. Reject incompatible required features before execution. Pin installed versions per project. Preview permission changes before upgrades |

Start the SDK with a template, one complete provider, generated bindings, fixture runner and negative conformance cases. Use the data-field summary as the second example. Let an external author implement it from public documentation. Compare native and component throughput on identical data. Use batch operations before expanding permissions. Do not pass one instruction per host call.

Reserve dedicated provider contracts for architecture and ABI descriptions once native semantics are stable. Future extension points may include isolated format readers, derived reference providers, UI table schemas and export serializers. Each needs separate input authority, output validation and cost accounting. Permit declarative UI contributions only through host-rendered primitives. A trusted out-of-process integration with a user-installed tool must be clearly labeled and manually configured. A separate process by itself provides no guarantee of confinement.

### Lifecycle and failure

Install locally, inspect the manifest, grant the minimum subset, pin the digest, run, review, then disable or remove. Updates require renewed consent for new powers. Keep prior results readable with producer and replay availability shown. Quarantine repeated crashes. A failed plugin leaves no partial decisions and cannot prevent the base project from opening. A shared project may reference a missing plugin but cannot install or enable it.

See [security boundaries](06-security.md) and [performance tests](07-evaluation.md) before approving either integration.
