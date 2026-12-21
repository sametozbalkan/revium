# R4.14 acceptance controls

Freeze before implementation. Use the published R4.13 release at `34eee74` as the baseline. Keep input identities, 64 selected roots, both 24-row compiler collections and their independent printed readers fixed.

* On System V AMD64 and Windows x64 check entry-relative offsets, matched saves and restores, omitted and explicit frame pointers, leaf and non-leaf cases, call alignment, outgoing shadow space, the red zone and multiple exits. Force conflicting merges, unsupported stack writes, partial overlaps and wrong restores. Never infer preserved values from a mnemonic alone.
* Require the Memory view and CLI to show the instruction behind each frame observation. Keep ABI assumptions and local frame evidence distinct from verified SSA. Verify project replay and cache invalidation. Exercise both SDK providers and clients.
* For each selection whose first opaque instruction is a push, record frame progress, the next unsupported effect and whether output actually links. Keep SSA coverage, frame evidence and interpreter correctness separate. Retain all previously correct projections. Do not touch the R4.19 or R5.5 samples.
