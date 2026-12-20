# The Revium workbench

The [R2 native prototype](16-r2.md) implements the outline, listing, graph, references, byte evidence and display journal. The [R3 workbench](19-r3-gate.md) adds local expressions and register effects (**B**), typed pseudocode and joined SSA (**P**), and persistent signedness decisions in Evidence. Select an address to check its bytes. Incomplete regions offer a reason and a route back to the listing. The remaining interaction design below is a longer-term target.

The [R4 review window](20-r4.md) opens a separate, prepared projection with `preview --desktop`. Select a provider proposal and follow its source record. Filters affect only the display. The footer shows the digest of the complete projection. The window can copy that digest but cannot launch MCP, run a component or edit the project.

The [R4.5 Functions tab](21-r45.md) opens with **F**. Its search covers names, addresses and evidence. Move with **Up** and **Down**, then press **Enter** to request the selected region. The old graph stays in place until the new report passes verification and draft checks. A successful switch resets local navigation history and retains the snapshot journal. Refresh discovery to collect direct calls from the new root.

The [R4.6 pseudocode view](22-r46.md) links possible input registers to their first reads or incoming edges. Multiple sites for one register open a selection menu. Follow a link and use **Back** to return. The header distinguishes pre-test loops, post-test loops and explicit edges. A reload can link to both the load and a store in an earlier block.

The [R4.7 Data flow view](23-r47.md) opens with **D** on a verified program. Select a contributing instruction to trace that value, then press **Left** to return. The signature hint summarizes observed input positions and the common exit register. Possible fields point at symbolic reads. Repeated sites and large groups open in a scrollable menu. These hints never write to the project journal.

Press **C** in [R4.8](24-r48.md) to read a simplified expression beside its assembly. Select **×N** to inspect any contributing site. Hover over a temporary for local line references. The optional assembly pane collapses when the center panel is narrow. **Recent** reopens roots from this window. Save or clear a draft before switching functions.

[R4.9](25-r49.md) wraps long expressions and keeps conditional selections and address assignments visible. On a partial result, **First unknown instruction** jumps to the lowest opaque instruction address in the listing. Return with **Left**. This shortcut is available only when there is a matching instruction.

## First session on one program

An analyst opens an owned media-player executable without its source. They want to understand where the preview interval comes from and leave a useful note for tomorrow. This example is hypothetical.

1. **Orient.** Inspect format, architecture, mapped ranges, entry metadata, symbols and analysis progress. Unsupported regions remain visible. Opening a file never runs it.
2. **Navigate.** Search for the preview label, follow a reference into the listing and inspect the surrounding function and callers. Show when a name comes from a symbol, a heuristic or an analyst. An incomplete reference scan must never look like an empty result.
3. **Understand.** Select a read in the listing. Highlight the corresponding bytes and data field. Open the graph and, for covered expressions, inspect pseudocode linked to those instructions. Explain why the field was interpreted as a little-endian integer.
4. **Challenge.** The field contains 40. A value alone cannot establish milliseconds. Keep the unit unknown unless independent evidence supports it. Let the analyst propose a type, inspect its effect and undo the change without destroying the original observation.
5. **Retain.** Rename the routine, attach a note and bookmark the field. Save, close and reopen at the same selection. Export chosen records and their origin without sending the input file.

### Proposed workspace

```text
Player    ELF64 · x86-64     Analysis  Partial     Offline    MCP  Off
Search symbols, addresses, strings and notes                      Ctrl+P

Outline           Listing | Graph | Pseudocode       Evidence
  Overview        Select preview interval            Field read
  Functions       Selected instruction               Value      40
  Strings         ↳ Mapped data field                Encoding   u32 LE
  Imports                                            Unit       Unknown
  Types           Hex | Data | References            Origin     Inferred
  Bookmarks       Selected bytes and incoming uses   Show basis

Back    Forward    Rename    Add note    Undo        Pending work  2
```

A selection contains a pinned snapshot, revision, entity and optional qualified span. Navigation history, saved tabs, bookmarks and MCP citations resolve the same coordinates. If an object is missing, show why and offer manual reselection. Links cannot start jobs, launch programs or import paths.

## Interaction decisions

**Reading.** Put the listing in the center, a collapsible outline on the left and a contextual evidence panel on the right. A second build temporarily splits the center. Keep hex, references, control flow and later pseudocode synchronized by selection, with a pin for independent navigation. Display file offsets and virtual addresses with explicit space labels. Use virtual rows and stable anchors so analysis arriving in the background cannot displace the line being read.

**Editing.** Search and navigation must be keyboard accessible. Provide command search, familiar back/forward, jump to symbol or qualified address, rename, comment and “show why”. Keep draft proposals separate from saved decisions. Preview affected fields, stale inputs and conflicts before applying. A rejected proposal should remain rejected for the same evidence and become eligible again only after a material change. No bulk acceptance of ambiguous candidates.

**Accessibility.** Pair color with text and shapes. Support adjustable density, font size, high contrast, reduced motion, platform shortcuts, screen-reader labels and a table alternative to every graph. Test an entire review with the mouse unplugged, then with a screen reader on each claimed desktop. Localize interface strings independently from stable machine identifiers. Include long Unicode labels and right-to-left text in layout tests.

**Trust.** Show whether a result was observed, inferred, imported or asserted. Display producer, limitations, evidence and conflicting interpretations before any confidence score. Keep model prose visually separate. Distinguish cached results from fresh execution. Show what an external client can read and allow immediate revocation.


## Additional workspaces

- **Headless and batch.** Use the same fields, diagnostics and selection identifiers from the CLI. Distinguish the job exit state from coverage of each requested answer.
- **Extension results.** Present provider findings alongside native facts with provenance and a way to hide the provider. A missing plugin must never prevent project opening.
- **Compare versions.** Open the [optional comparison workspace](12-comparison.md) explicitly. It pins two selections and adds a review queue without changing ordinary navigation.
- **Runtime context.** A future debugging workspace must distinguish a recorded observation from an inference about the binary. Opening an ordinary project stays passive.

## Interoperability and exit

Trial a versioned Ghidra names and comments export. Bind each record to the artifact digest and address space. Preview unmapped, conflicting and unsupported records. Round-trip Unicode and duplicate names, preserve unknown fields where safe and report conversion loss. Never modify the originating project. A user can take their own notes and references away in a documented format.

The first-session acceptance test is [P10](09-review-cases.md). Completing it requires no external engine, model, version pair or optional plugin.
