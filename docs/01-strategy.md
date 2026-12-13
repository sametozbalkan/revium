# Where Revium could win

Research cut — 13 December 2026. This is a review of published project documentation and repositories. Feature descriptions indicate what projects document. They do not establish usability, accuracy, speed, license compatibility or the absence of unlisted capabilities. No competitive benchmark or user interview has been conducted.

## Product mandate

Revium is a general-purpose reverse engineering platform for understanding authorized software on Windows, Linux and macOS. The engine, analysis model and project lifecycle must stand on their own. A focused first target makes accuracy measurable while the architecture supports additional formats, processors, ABIs and providers.

The first user is an analyst or maintainer facing one unfamiliar native program. They need to answer **where does this behavior come from, how strong is the evidence, and what can I safely conclude?** The first success is an accurate, reusable answer on a clean host without another analyzer. A secondary audience automates the same questions in batch. A third builds providers using a documented SDK.

### What could earn a switch

1. **Trace a conclusion back to bytes.** Let a user move from a pseudocode expression to its control flow, operands, assumptions and source bytes. Measure time to identify an incorrect interpretation.
2. **Keep interacting during analysis.** Make results progressively available with coverage and remaining work visible. Measure foreground navigation while background jobs run.
3. **Make disagreement useful.** Let symbols, an inference pass, a plugin and the user disagree without destroying earlier interpretations. Measure correction and undo time.
4. **Reuse one analysis everywhere.** Provide equivalent answers and citations through desktop, CLI and MCP. Let contributors reach each surface through one provider contract.
5. **Preserve knowledge between builds.** Develop [version comparison](12-comparison.md) as a substantial extension of ordinary projects. Its success is measured independently.

## Competitive evidence and implications

The [source review](10-source-review.md) and [issue sample](11-user-needs.md) inform the plan. Use Ghidra, Rizin or the analyst's usual licensed suite for general tasks. Use REA and ReVa for assisted workflows and specialist comparison tools for the version module.

| Published capability | Implication for Revium | Head-to-head test or integration |
|---|---|---|
| [ReVa](https://github.com/cyberkaida/reverse-engineering-assistant) combines a Ghidra MCP server with typed differences, analysis transfer and asynchronous work. | Even selective cross-build markup through an agent has precedent. | Compare a changed data dependency against an experienced ReVa user with full access to Ghidra, including ordinary manual checks. |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) provides a broad analysis suite. Its [Version Tracking code](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/VersionTracking/src/main/java/ghidra/feature/vt/gui/actions/AutoVersionTrackingTask.java) applies markup through correlators. [BSim](https://ghidra.re/ghidra_docs/GhidraClass/BSim/BSimTutorial_Intro.html) finds similar functions. | Matching and transferring labels are established workflows. A free, capable incumbent is the primary comparison. | Compare navigation, function recovery and checking pseudocode against the listing. Evaluate Version Tracking separately for the module. |
| [IDA Pro and idalib](https://docs.hex-rays.com/9.0sp1/release-notes/9_0) support library automation alongside the desktop. [Lumina](https://hex-rays.com/products/ida/support/prodoc/lumina_admin_guide.pdf) associates metadata with functions. | Automation and reusable knowledge already coexist. Years of analyst muscle memory create a high switching cost. | Start alongside the user's installed tools. Compare with an existing licensed workflow when available. Never make a commercial SDK part of the default build. |
| [Binary Ninja IL](https://docs.binary.ninja/dev/bnil-overview.html) exposes multiple abstraction levels and SSA. [Workflows](https://docs.binary.ninja/dev/workflows.html) allow customized analysis activities. [WARP](https://docs.binary.ninja/dev/archplatform-platform.html) supports signature generation. | Serious extension authors need structured input and a way to inspect intermediate results. | Publish one operation end to end, measure how much undocumented state a plugin needs and trace a displayed expression to input spans. |
| [Reverse Engineer Anything](https://github.com/wolfcatalyst/reverse-engineer-anything) connects local engines and application formats through agents and CLI. [rea-rust](https://github.com/nanashili/rea-rust) documents shared Rust CLI/MCP tooling and a Ghidra worker. A separate [Reverse Engineering Assistant](https://github.com/mytechnotalent/rea) describes offline Rust analysis and provenance. | “REA” is ambiguous. Local Rust, evidence and MCP already appear in this field. A long tool list offers little protection from competition. | Compare verified answers per minute and context bytes per correct answer. Let an agent consume the same decision record that a human can reopen. |
| [BinDiff](https://github.com/google/bindiff) explicitly supports porting symbols and comments. [Diaphora](https://github.com/joxeankoret/diaphora) provides IDA-based program diffing. [QBinDiff](https://github.com/quarkslab/qbindiff) explores network alignment. | The comparison module competes with specialist tools. Matching quality and review UX must be reported separately. | Try a simple baseline and an imported match set through the same review queue. If imported matches win, support that input. |
| [BinSync](https://github.com/binsync/binsync) uses Git for cross-decompiler collaboration. [GTIRB](https://github.com/GrammaTech/gtirb) offers an interchange representation. | Portability can be built on existing exchanges. A private project format alone impedes adoption. | Test a versioned, minimal decision export with explicit losses. Evaluate a GTIRB projection before proposing a general interchange standard. |
| [rev.ng](https://docs.rev.ng/what-is-revng/) invalidates and recomputes artifacts after model changes. [angr](https://docs.angr.io/en/latest/analyses/decompiler.html) documents a staged decompiler. | Incrementality and multi-stage lifting have precedents. The research question is how much explanation a user needs and what it costs. | Compare whole-pass recomputation with a bounded dependency index. Evaluate pseudocode separately from matching. |
| [radare2](https://book.rada.re/plugins/intro.html) exposes plugins throughout its libraries. [Cutter](https://github.com/rizinorg/cutter) combines a Rizin desktop with native and Python plugins. [Fugue](https://github.com/fugue-re/fugue-core) offers Rust binary analysis components. | A standalone shell, language choice and plugin support each have precedent. | Compare extension author effort and inspect reusable components before writing new infrastructure. |
| [diffoscope](https://diffoscope.org/) compares many kinds of artifacts. [SizeBench](https://github.com/microsoft/SizeBench/blob/main/README.md) supports binary and PDB comparisons. | Some teams only need package differences or size accounting. Those users may never need a disassembler. | Include source, linker maps and ordinary build reports as a control. Stop pursuing teams whose questions these already answer. |

## Investment order

| Choice | Why now | What would change the implementation |
|---|---|---|
| Native analysis first | Control over correctness, coverage, latency and portability | Replace an individual library if it loses required information or exceeds costs |
| Desktop slice alongside headless analysis | Expose data-model problems while they are cheap to fix | Change the renderer if keyboard access, selection or latency suffers |
| Limited native semantic subset before preview | Makes the hardest uncertainty visible early | Narrow advertised semantics after a mismatch and retain the listing fallback |
| Built-in extensibility and MCP | Analysts and developers can work from the same facts | Reduce surface area or batch data if the boundary costs too much |
| Optional comparison and interchange | Builds on reusable records while keeping the first session simple | Improve or defer a weak provider independently |

## Discovery and decision rules

Observe at least five practitioners using a sanitized program in their normal tool. Include a maintainer, a frequent analyst and an integration author. Ask for the last task that required switching tools, how they decided a result was trustworthy, where navigation broke down and what they needed to retain. Record actual steps before discussing features.

Test an unfamiliar single input first. Separate initial setup, analysis, verification and reopening. Repeat on an unrelated program. If users prefer another tool, locate the specific loss in coverage, accuracy, latency or ergonomics. Reprioritize the failing workflow without surrendering native engine ownership. Only ask participants with repeated releases to evaluate the comparison module. Include check authoring and maintenance in that study.

A defensible advantage would be reproducible correctness cases, transparent reasoning and a contributor ecosystem able to extend the engine without private APIs. Avoid claims of superiority until [the evaluation protocol](07-evaluation.md) yields reproducible results.
