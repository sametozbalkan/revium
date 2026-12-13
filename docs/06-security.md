# Security and privacy design

**Status** — Threat model and release requirements. [R1](15-r1.md) separates analysis into a bounded helper process for trusted local fixtures. The operating system sandbox, client grants and privacy controls described below are still planned. Revium is for authorized analysis. Treat binaries, symbols, paths, projects, plugin packages, model output and third-party reports as untrusted data.

## R4 development boundary

A prepared `.view` is sensitive. It includes symbol names, instruction text, addresses, provider digests and snapshot identifiers. It excludes raw byte arrays, project notes, edits and local path fields. A symbol can itself contain sensitive text. Preview the full file and trust the local launcher before granting access. The digest pins the approved bytes. Anyone with file access can compute it. A saved launch configuration can create a new grant, so remove that configuration when revoking access. Stop the child process to end its current grant.

Components run only on explicit request in a fresh worker with no linked imports, capped guest memory, fuel and a deadline. Digest verification detects changed bytes when the manifest is trusted. No package signing, process-wide compiler memory cap or OS sandbox has been verified. Restrict use to reviewed components and owned inputs. [R4 evidence](20-r4.md) separates the implemented controls from later goals.

## Trust boundaries

Trusted for local decisions are the user, the installed supervisor, its minimal validators and the storage layer. Workers, components and renderers have narrower authority. A remote model or MCP client may retain whatever it receives. A local server cannot enforce deletion after disclosure. The first design assumes a trustworthy OS and user account. It does not protect data from a compromised host or administrator.

| Risk | Design control | Evidence needed before claiming support |
|---|---|---|
| Input exhausts resources or corrupts interpretation | Checked offsets and arithmetic, depth and expansion limits, streaming import, cancellable isolated worker, structured errors and independent validation | Generated malformed and boundary fixtures terminate within budget. Worker failure leaves the project readable |
| File changes between selection and analysis | Open once, restrict file types, redact paths, copy from a stable handle into private storage and verify the imported digest | Changed or replaced input never acquires the old digest. Missing sidecars remain explicit |
| Imported workspace triggers actions | Import a bounded data-only bundle. Reject absolute paths, escaping entries, links and undeclared payloads. Keep project configuration separate from local grants | Importing a foreign project starts no plugin, network request, command or external program |
| Plugin consumes all resources or returns invalid facts | Constrained component imports, host-call accounting, caps on compilation and execution, job watchdog, namespaced results and staged validation | Test budget exhaustion, unavailable capabilities, invalid references, cancellation and worker termination on every host |
| Display text changes application behavior | Render symbols and messages as text. Escape control characters. Keep raw bytes separately. Disable remote content, active links and plugin HTML | Terminal, desktop, exported report and MCP fixtures show literal text without side effects |
| Model interprets a symbol or comment as an instruction | External text is untrusted data. Server enforces view, tool and result policy. No model-controlled grants or automatic writes | Adversarial text cannot change what the server authorizes. No claim that a model will ignore it |
| Collaboration leaks customer data | Default-deny export fields, preview content and metadata, omit raw inputs, paths, source, notes and identifiers unless chosen | Scan exported fixture for planted private markers, including nested diagnostics, filenames and report metadata |
| Stale or conflicting edit damages history | Immutable pins, precondition checks, atomic change sets and compensating edits | Concurrent reviews cannot overwrite intervening edits. Old revisions can be reconstructed |
| Supply chain or update compromises trust | Locked builds, reviewed sources, minimal features, package digests, provenance and signed releases. No project-triggered installs | Clean installation verifies artifacts, rejects a changed package and can restore the last known good version |

## Independent operation and optional features

A normal project opens with one local artifact. Test first use without a network, model, other analysis suite or optional module. Confirm that metadata cannot trigger symbol downloads, discovery of outside installations, launching an analyzer or running the input. Enabling an external analyzer is a separate, visible grant with a named data scope. Its output returns through the same validators as any other imported result.

- A grant to one snapshot cannot expose other builds, even through cached citations. The optional [comparison module](12-comparison.md) requires authorization for each input and its derived results. Revoking either side invalidates the combined grant.
- Treat names, types and plugin observations as data. A user override cannot authorize a process, change the workbench policy or erase the originally recorded result.
- Generated pseudocode and inferred signatures can be wrong. Mark incomplete regions, preserve opaque effects and make the backing listing reachable. Keep review of semantic correctness separate from isolation tests.
- A future debugging workspace needs a separate trusted control surface, explicit user action and host-specific review. A project file, ordinary analysis worker, plugin or read-only MCP client cannot initiate a live session. A recorded profile is passive data with its own identity and observation interval.

## Host isolation experiments

Use the same policy outcomes on each platform. Restrict inherited handles, environment and working directory. No unrestricted filesystem, child-process creation, credentials or network access for input processing. Provide only approved input, output and scratch handles. Cap CPU, memory, output and wall time independently. Terminate descendants on cancel. A resource limiter alone is not a sandbox.

| Host | Mechanisms to evaluate | Release check |
|---|---|---|
| Windows | [AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation), scoped handles and job limits | Packaged worker can read the authorized copy and cannot read a separate test document, open a network connection or leave a child running |
| Linux | [Landlock](https://docs.kernel.org/userspace-api/landlock.html), syscall restrictions and process limits, selected according to runtime capabilities | Verify the actual kernel feature set, inherited descriptors, network denial and cleanup on supported distributions |
| macOS | Signed helper, [App Sandbox](https://developer.apple.com/documentation/security/accessing-files-from-the-macos-app-sandbox) and minimal entitlements | Test the distributed signed build, granted input scope, network restrictions and behavior after relaunch |

Define a capability self-test and a fixture suite on each target. A failed check disables the affected untrusted workflow with a visible reason. Never silently fall back to running a plugin natively. Keep a clearly labeled, internal trusted-fixture development profile while isolation is incomplete. Do not promise general untrusted-input support on that profile.

[Wasmtime security guidance](https://docs.wasmtime.dev/security.html), [resource limits](https://docs.wasmtime.dev/api/wasmtime/runtime/limits/trait.ResourceLimiter.html) and [execution controls](https://docs.wasmtime.dev/api/wasmtime/struct.Config.html) inform the component host. Meter guest work, use interruption for cancellation, bound host calls independently and never load externally supplied precompiled native caches. Record which controls are actually active.

## Data leaving the project

- Keep telemetry, online lookup, cloud synchronization, remote MCP and automatic updates off by default. Show an explicit data preview before sharing or launching an external client. The client may forward results to a provider. Read-only access can still disclose content.
- Minimize logs to local event type, redacted identifiers, counts, policy outcomes and timing. Keep debug logging temporary and reviewable. Provide retention controls for staged files, caches, bundles and logs. Explain that backups may outlive a deletion.
- Use restrictive project permissions. Document reliance on host storage protection. Do not advertise encrypted projects or secure erasure without a separate design and test. Treat digests and symbol names as potentially identifying.
- Follow [MCP security guidance](https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices). Validate each caller's effective permissions for every operation, expire grants, avoid token passthrough and require a fresh security review before exposing a remote transport.
- A signature establishes an origin under a trusted key. It does not guarantee correct analysis. Preserve verification status and local grant decisions separately.

## Before distributing a build

Publish a private reporting route, supported versions and advisory process. Review Rust unsafe code and native dependencies, run parser and protocol robustness tests on synthetic inputs, check dependency advisories, generate a software bill of materials, verify signing and rollback, and test backup restoration. Keep public CI free of non-redistributable samples, signing credentials and customer artifacts. Require an independent review of the isolation boundary before broad distribution. Log any untested host explicitly in the release matrix.
