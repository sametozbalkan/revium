# Version comparison module

Help an analyst carry knowledge between releases while preserving provenance and disagreement. This is a substantial optional product capability. It can ship separately and has no authority over native analysis.

## Boundary and delivery

The module consumes two read-only versioned views, requested annotation revisions, coverage and a matcher recipe. It owns pair indexes, candidate rankings, checks and review state. The project service alone commits a validated change set. Compare releases or compare two analysis recipes on identical input and label the distinction.

| Stage | Depends on | Gate |
|---|---|---|
| V1 · Explain correspondence | R2 stable entities and revisions | Test only the correspondence aspects of C01–C07 with aligned listings, alternatives and uncertainty. Measure matching independently of presentation |
| V2 · Check and transfer | V1 and shared revision transactions | Complete C01–C10, recover from stale commits and undo. A changed data dependency cannot pass on code similarity alone |
| V3 · Integrate and evaluate | V2 plus the relevant desktop or R4 adapter | Optional comparison screens, plugin checks and scoped MCP tools agree on citations. Compare cost and accuracy with existing workflows |

If unavailable, hide module commands and retain saved records. The standard project reader still understands committed names, comments and qualified evidence links. A missing peer snapshot makes the external link unavailable without invalidating the local record.

## Match entities, then check claims

Consider each direction independently. A proposed correspondence is a relation between scoped records. It can be one-to-one, one-to-many, many-to-one, missing or unresolved. A reviewer may choose a correspondence without accepting a single annotation.

1. **Generate candidates cheaply.** Begin with verified debug associations and unique byte-identical ranges. Index by artifact-local feature buckets. Count duplicates and record whether a candidate list was truncated. Keep an exact-symbol baseline independent of the experimental matcher.
2. **Add evidence progressively.** Compare normalized instruction sequences, structural summaries, referenced data and already verified neighbors only when needed. Preserve raw details. Separating layout-sensitive operands must never erase a changed literal from the evidence view. Avoid circular reinforcement from other uncertain matches.
3. **Explain the ranking.** Retain the strongest alternative and conflicting facts. Initially use ordered, versioned rules with stable tie-breaking for display. Never infer certainty from sort order. Distinguish an evidence class from a calibrated probability. Withhold a preferred result on ties, missing coverage or unresolved contradictions.
4. **Evaluate each check independently.** Rebind operands through accepted or explicitly provisional mappings. Label provisional results. Missing, multiple or incompatible mappings yield unknown. Even a unique match can have a failed assertion. Free text can only be proposed for review.
5. **Commit a reviewed change set.** Validate the base revision, target, source, evidence digest and per-field precondition atomically. On conflict apply nothing. Record rejected and deferred items alongside accepted ones. Never silently carry an annotation through a chain A → B → C.

A simple control is a byte-identical routine whose read-only table changed. A second control contains identical helper bodies with different roles. A third recompiles the same source with different optimization and no true business change. The first tests dependencies, the second ambiguity, the third excessive review noise. Evaluate each with and without debug information. See the worked review below.


## A concrete review

All names, labels and values below are synthetic. They define a design test. A small, owned media player has builds A and B. A reviewer previously named a routine “Select preview interval” and wrote “The default preview interval is 40 ms.” The body reads a setting from a table. The routine moves, its instructions remain equivalent in this example, and the new table contains 25. Its name can still be useful while the numerical note needs review.

A fixture author knows that the setting is in milliseconds. Reading 25 alone cannot establish its unit. The reviewer recorded the unit as a separate interpretation supported by a source reference. In the stripped variant that reference is unavailable.

| Record | Build A | Build B | Revium should do |
|---|---|---|---|
| Routine | A/f17, named by reviewer | B/f42, unique candidate supported by a verified symbol and corresponding body | Offer the name with reasons. Require a decision. |
| Table entry | A/data7, unsigned value 40 | B/data3, unsigned value 25 | Show both values, widths and mapped spans. Flag the old claim as contradicted under the same interpretation. |
| Unit | Source reference says ms | No unit evidence in the stripped variant | Mark the unit unresolved there. Never manufacture “25 ms” from the integer. |
| Formatting helper | A/f19 | Two indistinguishable candidates | Show both. Leave its note on A. |
| Existing local title | No competing title | Reviewer already wrote “Preview timing” | Show a conflict. Keep B's title until explicitly resolved. |

### What counts as evidence

A user may attach a **check** to a note, such as “this mapped field, read as an unsigned little-endian 32-bit value, equals 40.” Store its typed operands, evidence IDs and comparison rule. A check can pass, fail or return unknown. It tests only its declared condition. Plain prose stays unverified even when a related check passes. Missing input, an uncertain mapping or unsupported interpretation yields unknown. No automatic extraction of executable rules from prose.

The proposed queue for this case looks like this.

```text
Player     A → B      2 decisions open       1 unresolved         Offline
Review     [All]  [Changed evidence]  [Conflicts]  [Unresolved]

Prior note                          Evidence in B                 Action
Default preview interval is 40 ms   Table value 40 → 25           Inspect
Select preview interval             Title already exists          Resolve
Format label                        Two candidate routines        Defer

A/f17  ── candidate ──  B/f42       Why this match?  Why this note?
  Both read a table entry           Field check  Failed
  Same verified symbol              Unit         Unknown in stripped B
  Address changed                   [Open A] [Open B] [Show alternatives]

[Keep B title] [Draft revised note] [Leave unresolved]    Nothing applied
```

Open a candidate to see aligned listings, the exact table spans, the producer and the assumption that connects the entry to the routine. Choose “Keep B title”, then draft “The referenced entry now contains 25. Unit unverified.” Preview a two-item change set. Committing it creates a new revision with the old and new values, reviewer and rationale. Reopening A still shows the original. Undo appends a compensating decision. If a different edit intervened, show a conflict.

**Acceptance test** — An independent reader can reconstruct which routine was proposed, why the numeric statement failed, which part remains unknown and who made each decision. An MCP response for the same pinned review must agree. A second run with B's symbols removed must expose weaker support. Re-running the old review with a newer analyzer must produce a separate comparison.


## Module evaluation

Use the [ten C cases](09-review-cases.md) and the [cost model](11-user-needs.md). Start with unique symbols and unique identical ranges. Compare with Ghidra Version Tracking, ReVa, REA evidence comparison and specialist tools where available. Feed identical candidates into alternative interfaces to separate matching quality from review quality.

Provisional targets are ≥98% precision for preferred one-to-one proposals and ≥60% coverage of eligible pairs on a held-out corpus. Publish counts, uncertainty, top-three recall, false preferences on ambiguous pairs and separate results for splits and merges. Zero silent transfers, false passes on changed-dependency controls or lost edits are allowed in the test suite.

Grow toward three unrelated histories with ten adjacent pairs each and 200 labeled decisions. Keep ground truth separate and hold out a project family. Compare median time per correct decision including setup, repeated checks, error correction and export. Aim for a 25% reduction without sacrificing correctness or completion.

Optional tools named `list_changes` and `explain_match` require a comparison grant covering both views and the pair. A grant for one input cannot reveal the other. A table-check component may propose checks through the normal validated extension boundary. The module never grants raw path access or applies model suggestions autonomously.
