# R4.15 acceptance controls

Freeze before coding. Compare against published R4.14 at `323388f` with both compiler sets, unchanged vectors, focused printed readers, all 64 selections, frame examples and the truncation control. Record the next blocker for the 12 register moves, one memory move, two segment-relative moves and four wide tests. Count local modeling separately from linked results.

* Check both calling conventions using passive arithmetic and memory fixtures. Cover zero, extrema, sign boundaries, truncation, wrap, register copies, mixed-width writes, signed and unsigned decisions and flag invalidation. Compare SSA and printed text against independent reference calculations.
* Keep 64-bit values separate from addresses. Check base changes, overlap, indexed and segment-relative addressing and invalid extents. Never substitute a possible pointer target or silently forward a store to an uncertain read. Verify instruction links and address components in Memory.
* Check saved project replay, desktop navigation and cache freshness, both providers and MCP clients. Preserve earlier negative controls and keep R4.19 and R5.5 material unseen.
