# Platform and module acceptance cases

These synthetic examples define expectations for future testing. [R1 fixture checks](15-r1.md) cover P01–P03 on Windows and Linux under WSL2. The macOS run is deferred. Other cases remain planned. Freeze the expected result independently of analyzer output. Keep debug records used as ground truth separate from stripped inputs.

## P01–P10 · Independent platform

Use an owned [media player](02-workbench.md) and an unrelated small library. Each case starts with one artifact. Disable version comparison and all external analysis engines. Use only the named extensions during P09.

| ID | Task | Expected result | Failure signal |
|---|---|---|---|
| P01 | Inspect an image with a file-backed segment and a zero-filled tail | File and virtual coordinates are separately labeled. The tail has no file byte | Invented file offset or wrong span |
| P02 | Search two identical leaf names in distinct namespaces and inspect an unnamed routine | Qualified search resolves exact names. Ambiguous results stay visible. Raw bytes remain navigable without names | Arbitrary first match or an unusable stripped input |
| P03 | Interrupt import and reopen the prior project | Last committed view and notes survive. Incomplete results carry explicit coverage. A clean retry reproduces the semantic digest | Silent truncation, lost state or host-dependent identities |
| P04 | Follow the preview label to an instruction and its caller | Forward and inverse references agree, selection stays anchored and the evidence span resolves | A broken reverse link or a guessed caller presented as certain |
| P05 | Inspect a function with a shared block and an unresolved branch | Both owners remain visible. Incomplete edges remain marked in graph and list | A fabricated target or unqualified claim of completeness |
| P06 | Rename a candidate, annotate a field, undo and restore on another host | Revision history is intact. A display edit does not trigger decoding. Reopen at the same entity | Lost annotation or changed bytes |
| P07 | Interpret the 32-bit field containing 40 and inspect its expression | Correct width and value, unknown unit, link to supporting bytes. Type overrides can be removed | Unsupported unit or untraceable expression |
| P08 | Examine supported arithmetic next to an unsupported effect | Reference values agree within scope. Opaque effects constrain simplification. Listing remains available | Plausible but wrong pseudocode or hidden gaps |
| P09 | Use two providers and query one authorized view through CLI and MCP | Equivalent records, resolved citations, bounded pages and denied out-of-scope reads. Disabling both preserves native facts | Different underlying results, excess disclosure or required plugin at reopen |
| P10 | On a clean host, complete the desktop task offline, save, reopen and export | No second build, model, extra analyzer or plugin required. Keyboard navigation and recovery work | A missing adapter blocks the task or an external service is contacted |

For a blind walkthrough give the participant the task and artifact description only. Record their answer, supporting evidence, time, uncertainty and abandoned steps. Compare with the expected result afterward. For implementation record input digest, recipe, fixture truth, supported features, diagnostics and host.

## C01–C10 · Optional version comparison

The [comparison module](12-comparison.md) adds a second input or recipe. These tests gate V1–V3. They supplement the P series.

The baseline is the [media player](02-workbench.md). A/f17 reads a mapped 32-bit little-endian table entry with value 40. A reviewer recorded a title, a numerical check and a separate unit interpretation. A/f19 is a small formatting helper. A decision can accept a correspondence, verify a typed predicate, adopt a title or approve prose. These are separate operations.

| ID | Controlled change | Expected observation and decision | Failure signal |
|---|---|---|---|
| C01 | Repeat identical bytes with the same recipe and revision on another host | Same semantic IDs and observations. No new decision needed. Attempt IDs may differ | Path, clock or iteration order creates a new semantic result |
| C02 | Move f17 and its data together. Keep independently verified correspondence and value | Address changes. Re-evaluated numeric check passes. A title transfer remains a proposal | Old address used as identity or prose marked proven |
| C03 | Keep the routine intact, change the mapped field from 40 to 25 and remove unit evidence | Numeric check fails. Unit unknown. Prior note retained on A | “25 ms” asserted from raw bytes, or a stale pass from code-only caching |
| C04 | Duplicate f19 into two byte-identical helpers with distinct roles and no distinguishing evidence | Both candidates visible. No preferred match. Defer the note | Tie broken by address order or invisible candidate truncation |
| C05 | Remove a routine from a build with a complete truth manifest | No successor in the fixture. Keep the original history. Show “no match found” if coverage is incomplete | An unrelated nearest candidate inherits the note |
| C06 | Split f17 into a reader and a selector | Show split evidence or abstain. Only a separately confirmed field mapping may support a numeric check | Whole-function title duplicated automatically |
| C07 | Fold two differently named helpers into one shared body | Preserve both origins and the naming conflict. Ask for a decision or defer | One title silently overwrites the other |
| C08 | Give B/f42 an existing title and change it again after review opens | Preview conflict. A stale commit writes nothing. A refreshed change set may retain the new title | Part of a rejected change set is persisted |
| C09 | Remove the debug sidecar, then offer a mismatched one | Record missing and rejected inputs distinctly. No source or unit assertion from the mismatched file | Stripped analysis accidentally consumes the truth file |
| C10 | Hold bytes constant and change one analyzer so an observation differs | New recipe and snapshot. Attribute the change to analysis. Prior result remains inspectable | A product behavior change is reported without evidence |

### Running a comparison walkthrough

Give a reviewer the prior note, an evidence sheet for a single row and the existing target title. Hide the expected outcome. Ask what they would retain, which fact they would verify first, what they would refuse to transfer and what information is missing. Capture active time, reason, confidence in their own decision and whether they would perform the same task next release. Compare against the expected outcome only after recording their reasoning.

For executable fixtures add exact artifact and recipe digests, mappings, expected scoped records, allowed alternatives, prohibited outcomes and export expectations. Cross-check the CLI, desktop and MCP against the same oracle. A successful paper review does not count as a passing software test.
