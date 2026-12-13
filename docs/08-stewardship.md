# Open-source stewardship

## Keep the essential workflow open

Recommend [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) for the engine, desktop, CLI, server, reference plugins and SDK. Its explicit patent terms and single license make it a reasonable starting point for downstream integrators. Dual MIT/Apache licensing is a familiar Rust alternative with extra choice and record keeping. Copyleft would put greater weight on reciprocal distribution obligations. Choose intentionally before accepting external code. This document grants no license.

Confirm project name, registry and namespace availability before announcing a release. Keep a dependency and data register with source, exact version, license, notices, modification status, redistribution permission and reviewer. Review tool SDKs, copied test vectors, processor descriptions, icons, fonts, documentation and generated artifacts separately. Process separation does not settle license compatibility. Require appropriate review for unclear terms. Do not redistribute vendor databases or customer binaries.

Prefer the [Developer Certificate of Origin](https://developercertificate.org/) with sign-off and an explicit contribution policy over a bespoke assignment agreement unless a concrete legal need emerges. Ask contributors to identify generated material, its provenance and their validation. The submitting human remains accountable. Decide documentation and fixture licensing explicitly before publishing either.

## Independent core and module ownership

Keep loading, navigation, native analysis and decompilation, annotations, project recovery, desktop, CLI, MCP and the plugin SDK available in the open distribution. A clean build and the standard test set must work without a commercial SDK or comparison engine. Publish support as a matrix of host, format, instruction set, ABI and capability. Distinguish “loads”, “decodes”, “recovers structure” and “verified semantic subset”.

A module proposal needs an owner, fixture, public contract, authority budget, expected maintenance cost and disablement test. Version comparison is the first major example. Maintain its own release notes and compatibility table. A delayed comparison release must leave single-input projects usable. External engine adapters remain optional and carry their own dependency notices.

## One maintainer can operate this

- Maintain one active delivery milestone and one research question. Reserve approximately one day per five for reviews, compatibility, documentation, security and releases. If maintenance exceeds that allocation for two cycles, reduce supported scope before adding a platform.
- Use a short public decision record for breaking changes, new capabilities, new storage formats and long-term dependencies. State the problem, affected users, alternatives, migration, test and reversal trigger. Leave a review window for non-urgent changes and record dissent. Ordinary fixes need a focused change and a test.
- Start with a maintainer-led project. Publish ownership, conduct expectations, private reporting contact, decision log and release checklist before inviting broad contributions. Add area maintainers after sustained review and release work. Seek a second release operator and test account recovery before declaring 1.0.
- Prefer small contributions with a visible result. A first contribution can add a Unicode symbol fixture, accessibility check, documentation correction, benchmark recipe or typed plugin. Each issue should name the expected output, sample and reviewer. Do not require an entire new architecture backend to get involved.
- Track time to first response, age of pending reviews, independent authors who return, plugin compatibility after upgrades, repeat use across releases and project restoration success. Stars and raw download totals are secondary.

## Compatibility and releases

| Surface | Proposed promise |
|---|---|
| Rust internals and database tables | Private. No downstream dependency on layout |
| JSON exports and review bundles | Versioned readers, explicit unknown fields and migration diagnostics. Keep a documented extract of user decisions readable independently of the engine |
| Plugin worlds and SDK | Experimental before stabilization. Publish a support matrix. After 1.0 give at least two minor releases of deprecation notice for routine removals and an upgrade guide |
| MCP | Pin tested protocol and client versions per release. Track tool schemas separately. Do not silently change a field's meaning |
| Project upgrades | Verify restore to a new location, test the previous supported release and keep original data recoverable. Document any downgrade limit |

Use a development channel for pinned experiments and a stable channel only after clean-install and restore tests. Ship per-host checksums, signatures, dependency inventory, release notes, known limits and exact build recipes. Security emergencies may require disabling a component sooner. Publish the impact, migration and recovery steps. Defer a plugin registry until a maintainer can review submissions, handle revocation and fund ongoing operations.

## Sustainable incentives

Make offline analysis, decision history, export, MCP and the plugin SDK usable without payment or registration. Seek sponsorship for public fixtures, cross-platform CI and accessibility work first. Paid support, training, deployment help or optional organizational hosting could fund maintenance if demand appears. Track infrastructure cost per release, signing and hardware renewals, dependencies without maintainers and time per supported target. Never require customer samples as the price of support.

An interoperability demonstration is a better launch asset than a feature count. Publish one owned program with a reproducible navigation and pseudocode walkthrough, raw benchmark methodology, a plugin tutorial and a guide to leaving with your annotations. Add a second release for a separate comparison demonstration. Invite one external analyst and one plugin author to reproduce the workflow before expanding promotion.
