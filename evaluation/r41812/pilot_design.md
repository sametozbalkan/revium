# R4.18.12 Development Agent Pilot Design

Frozen protocol derived from [docs/53-architecture-review.md#agent-trials](../../docs/53-architecture-review.md#agent-trials).
The pilot has **not** run yet; this document freezes tasks, tracks, budgets,
answer-key isolation, and grading rules before the first trial.

## Task Structure (12 Questions, 3 per Category)

| Category | IDs | Focus |
|---|---|---|
| Locate | `L1`, `L2`, `L3` | Selected entry + file span, referenced string, caller of shared/cold block |
| Explain a value | `V1`, `V2`, `V3` | Branch condition origin, forwarded argument / unverified ABI, FP/opaque producer |
| Explain a change | `C1`, `C2`, `C3` | Struct field write (base/disp/width/order), stack spill vs escape, call invalidation |
| Challenge a claim | `K1`, `K2`, `K3` | Proposed `void` return, guessed argument count, first unresolved dependency in large Partial |

Inputs mix stripped **ELF64 SysV** and **PE32+ Win64** owned synthetic fixtures from
`evaluation/r41812/fixtures.py` plus permitted development cases (`lua`, `minigzip`
from `target/r410/` with exact SHA-256 identity). Source truth and
[pilot_answer_key.json](pilot_answer_key.json) are **strictly excluded** from the
agent workspace and prompt context.

## Configurations & Access Tracks

| Track | Interface | Status on Current Host |
|---|---|---|
| `revium-cli` | Standalone Revium CLI (`explain`, `pseudocode`, `decompile-all`) + controlled read-only output directory & search | Available |
| `revium-mcp` | Live stdio MCP using **only** the 5 granted tools (`describe_view`, `list_entities`, `get_evidence`, `get_listing`, `list_references`) | Requires `--features extensions` build |
| `kuna-cli` | External Kuna CLI baseline | `unavailable` (not installed / not part of MCP track) |
| `kuna-mcp` | External Kuna MCP track | `unavailable` (no MCP integration) |
| `ghidra-reva` | Ghidra + ReVa MCP workflow | `unavailable` (record explicitly if not installed at trial time) |

Unavailable configurations are recorded explicitly as `unavailable` — never omitted,
skipped silently, or imputed.

## Trial Execution Protocol

- **Repetitions:** 3 independent runs per question per available configuration (**36 attempts** per configuration), preserving the 12 paired task IDs.
- **Isolation:** Fresh conversation/context per attempt; `pilot_answer_key.json` and unstripped `.nm` / source archives never mounted or readable.
- **Controls:** Fixed model ID and reasoning settings across tracks, randomized question order, matched wall-clock time cap and token budget declared before run 1.
- **Record per attempt:** Outcome (`pass` | `fail` | `unsupported` | `timeout` | `abstain`), confident-error flag, wall time to checked answer, verification effort, tool calls, output bytes, input/output tokens, and total cost per verified success.
- **Setup accounting:** Record prior knowledge / steps required to select or prepare the view separately from question execution.

## Grading Rules

1. **Success** requires both (a) a correct conclusion (or required explicit explanation of uncertainty on deliberately ambiguous items) **and** (b) valid, independently reproducible evidence citations (image SHA-256, entry VA, instruction VA/file span, and assumptions/stops).
2. Count **all 36 scheduled attempts** in the denominator (including failures, unsupported tasks, timeouts, and abstentions).
3. On deliberately uncertain questions (e.g., `K1`, `K2`, `V3`), an unsupported definite claim fails as a **confident error**.
4. Truncation notices (`kind == "notice"` / `partial_notice`) never count as valid instruction or ABI stop evidence.
5. Keep native engine behavior checks separate from agent trial scores.

## Post-Pilot Decision Gate

- If agents miss facts already present in Revium output: test a compact function summary with evidence links against searchable offline export over the same facts.
- If facts are absent: prioritize the corresponding analysis work.
- If reviewers cannot reproduce answers offline: prioritize stable citations and snapshot checks.
- Do not add a new writable agent interface unless a measured failure requires it.
