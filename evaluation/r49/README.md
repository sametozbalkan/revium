# R4.9 compiler evaluation

Keep two independent ledgers. The [R4.8 collection](../r48/README.md) at revision `b8da0fa` has 24 previously seen rows and 361 input pairs per row. Preserve its files and original straight-line score. Run the extended evaluator on both versions of Revium as a separate comparison. A newly scoreable result alone is insufficient evidence of an engine improvement.

The new ledger has four two-word functions in each of C, C++ and Rust, each at optimization levels 1 and 2 on Linux x86-64. Treat all 24 rows as the denominator. Record identical function bodies across builds separately. The independent author has no access to analysis results while writing the examples and expected formulas. Freeze inputs, oracle, vectors and rules before the first measurement. Keep the blind run even when results are poor. All reruns involving these samples are regression evidence.

## Scoring rules

- Visit the named export in a static ELF specimen. Never load or execute it. Check the entry address, instruction spans and tool status. A tool or malformed report failure fails the measurement.
- Bind the low words of RDI and RSI to the 900 ordered pairs in [vectors.py](vectors.py). Each case returns the low unsigned word in EAX. Arithmetic wraps at the declared width. Follow a maximum of 128 blocks per pair with simultaneous predecessor-based merge inputs. Unsupported interpreter features or exhausted bounds count as unscored.
- A partial report stays unsupported. A disagreement on any pair counts as incorrect. A correct row requires every pair to agree with the source formula. Record the first contrary example. Count the printed projection separately and disclose unsupported syntax.
- Retain compiler and CLI identities, input hashes, repeated JSON agreement, first invocation, median of three further invocations and peak resident memory. Use matched release builds, host, feature sets and executable locations. Fresh processes may benefit from operating-system caching.
- A change to the inputs or scoring policy requires a new revision. Document scorer fixes and re-score both builds. Report the old and new ledgers independently.

## R4.10 scorer revision

The [whole-program study](../r410/README.md) also rechecks these known controls. The SSA visitor now handles low-byte and low-half zero extension plus normalized immediate rotates. The printed checker adds two narrow grammars, a guard with two direct returns and a zero-trip guard before a post-test loop. It interprets statements in display order, rejects unsupported copy patterns and stops after 64 iterations. No corpus sources, reference formulas or vectors changed. Compare both CLIs using this same revision. Historical [R4.9 results](../../docs/25-r49.md) used the earlier straight-line checker.

## R4.12 scorer revision

The SSA interpreter now handles signed low lanes, partial writes, proven wide copies and indexed word reads. Repeat both releases using the same visitor. The historical printed grammar stays fixed. The [R4.12 checks](../r412/README.md) report the two additional C++ palette results separately and compare the printed expressions against independently mapped file bytes.
