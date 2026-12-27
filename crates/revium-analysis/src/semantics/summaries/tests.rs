use super::*;
use crate::Image;
use crate::semantics::support::preview::arithmetic;
use std::collections::BTreeMap;

#[test]
fn summary_store_reuses_and_transitively_invalidates_dependents() {
    // caller (0x2000) -> mid (0x2006) -> leaf (0x2010)
    // 0x2000: call +1 (0x2006); ret
    // 0x2006: call +5 (0x2010); add eax, 3; ret
    // 0x2010: mov eax, edi; add eax, 7; ret
    let code: Vec<u8> = vec![
        0xe8, 0x01, 0x00, 0x00, 0x00, // 0x2000: call 0x2006
        0xc3, // 0x2005: ret
        0xe8, 0x05, 0x00, 0x00, 0x00, // 0x2006: call 0x2010
        0x83, 0xc0, 0x03, // 0x200b: add eax, 3
        0xc3, // 0x200e: ret
        0x90, // 0x200f: nop pad
        0x89, 0xf8, // 0x2010: mov eax, edi
        0x83, 0xc0, 0x07, // 0x2012: add eax, 7
        0xc3, // 0x2015: ret
    ];
    let bytes = arithmetic(false, &code);
    let image = Image::parse(&bytes).unwrap();
    let entry = image.entry().unwrap().0;
    let mid = entry + 6;
    let leaf = entry + 16;

    let mut store = SummaryStore::new("snap-v1", false);
    let first = image
        .analyze_interprocedural_with_store(None, SummaryBudget::default(), &mut store)
        .unwrap();
    assert_eq!(first.summaries.len(), 2);
    let mid_sum = store.get(mid).unwrap();
    assert_eq!(mid_sum.status, SummaryStatus::Verified);
    assert_eq!(mid_sum.nested_calls, vec![leaf]);
    assert_eq!(mid_sum.dependencies, vec![leaf]);

    // Invalidating `leaf` must transitively evict both `leaf` and `mid`.
    let evicted = store.invalidate(leaf);
    assert!(evicted.contains(&leaf));
    assert!(evicted.contains(&mid));
    assert!(store.is_empty());

    // Reanalysis after invalidation must match a completely clean run.
    let reanalyzed = image
        .analyze_interprocedural_with_store(None, SummaryBudget::default(), &mut store)
        .unwrap();
    let clean = image
        .analyze_interprocedural(None, SummaryBudget::default())
        .unwrap();
    assert_eq!(reanalyzed, clean);
    assert_eq!(first, clean);

    // Changing snapshot or ABI clears the store.
    assert!(!store.ensure_context("snap-v2", false));
    assert!(store.is_empty());
}

#[test]
fn base_flow_with_summaries_preserves_rbx_but_barriers_competing_alias_write() {
    // Test 1: callee preserves rbx (push rbx; mov eax, edi; pop rbx; ret)
    // caller: mov rbx, rdi; call helper; mov eax, [rbx+4]; ret
    let preserve_code: Vec<u8> = vec![
        0x48, 0x89, 0xfb, // +0: mov rbx, rdi
        0xe8, 0x04, 0x00, 0x00, 0x00, // +3: call +12 (0x200c)
        0x8b, 0x43, 0x04, // +8: mov eax, [rbx+4]
        0xc3, // +11: ret
        // helper at +12:
        0x53, // push rbx
        0x89, 0xf8, // mov eax, edi
        0x5b, // pop rbx
        0xc3, // ret
    ];
    let bytes = arithmetic(false, &preserve_code);
    let image = Image::parse(&bytes).unwrap();
    let report = image.explain_local(None).unwrap();
    let ip = image
        .analyze_interprocedural(None, SummaryBudget::default())
        .unwrap();
    let table: BTreeMap<u64, CallSummary> =
        ip.summaries.iter().map(|s| (s.callee, s.clone())).collect();
    let accesses = report.memory_accesses();
    let bf = report.base_flow_with_summaries(&accesses, &table);
    let load_va = report.graph.root + 8;
    assert_eq!(bf[&load_va].origin.as_deref(), Some("rdi"));
    assert!(bf[&load_va].stop.is_none());

    // Test 2: callee preserves rbx BUT writes through rsi (`mov [rsi+4], edx`),
    // which may alias rbx (= rdi)! BaseFlow MUST raise an alias barrier!
    let alias_code: Vec<u8> = vec![
        0x48, 0x89, 0xfb, // +0: mov rbx, rdi
        0xe8, 0x04, 0x00, 0x00, 0x00, // +3: call +12
        0x8b, 0x43, 0x04, // +8: mov eax, [rbx+4]
        0xc3, // +11: ret
        // writer at +12:
        0x89, 0x56, 0x04, // mov [rsi+4], edx
        0xc3, // ret
    ];
    let bytes2 = arithmetic(false, &alias_code);
    let image2 = Image::parse(&bytes2).unwrap();
    let report2 = image2.explain_local(None).unwrap();
    let ip2 = image2
        .analyze_interprocedural(None, SummaryBudget::default())
        .unwrap();
    assert_eq!(
        ip2.summaries[0].status,
        SummaryStatus::Verified,
        "writer summary: {:?}",
        ip2.summaries[0]
    );
    let table2: BTreeMap<u64, CallSummary> = ip2
        .summaries
        .iter()
        .map(|s| (s.callee, s.clone()))
        .collect();
    let accesses2 = report2.memory_accesses();
    let bf2 = report2.base_flow_with_summaries(&accesses2, &table2);
    let load_va2 = report2.graph.root + 8;
    assert!(
        bf2[&load_va2].origin.is_none(),
        "callee pointer write must alias-barrier preserved rbx"
    );
    assert_eq!(
        bf2[&load_va2].stop.as_deref(),
        Some("Earlier write may alias this access")
    );
}

#[test]
fn review_regressions_save_depth_alias_32bit_rsp_joins_and_budget_poisoning() {
    // 1. Mismatched push/pop depth (`push rbx; sub rsp, 8; pop rbx; add rsp, 8; ret`)
    //    MUST NOT report rbx as preserved.
    let bad_depth = arithmetic(
        false,
        &[
            0xe8, 0x01, 0x00, 0x00, 0x00, // call callee
            0xc3, // ret
            0x53, // push rbx
            0x48, 0x83, 0xec, 0x08, // sub rsp, 8
            0x5b, // pop rbx (wrong slot!)
            0x48, 0x83, 0xc4, 0x08, // add rsp, 8
            0xc3, // ret
        ],
    );
    let ip = Image::parse(&bad_depth)
        .unwrap()
        .analyze_interprocedural(None, SummaryBudget::default())
        .unwrap();
    assert!(!ip.summaries[0].preserved_regs.iter().any(|r| r == "rbx"));

    // 2. Unproven stack-alias store (`push rbx; lea rax, [rsp]; mov qword [rax], 0; pop rbx; ret`)
    //    MUST invalidate save_stack so rbx is NOT preserved.
    let alias_save = arithmetic(
        false,
        &[
            0xe8, 0x01, 0x00, 0x00, 0x00, // call callee
            0xc3, // ret
            0x53, // push rbx
            0x48, 0x8d, 0x04, 0x24, // lea rax, [rsp]
            0x48, 0xc7, 0x00, 0x00, 0x00, 0x00, 0x00, // mov qword [rax], 0
            0x5b, // pop rbx
            0xc3, // ret
        ],
    );
    let ip2 = Image::parse(&alias_save)
        .unwrap()
        .analyze_interprocedural(None, SummaryBudget::default())
        .unwrap();
    assert!(!ip2.summaries[0].preserved_regs.iter().any(|r| r == "rbx"));
    assert_eq!(ip2.summaries[0].memory.kind, "UnknownBarrier");

    // 3. 32-bit `sub esp, 8; add esp, 8; ret` zeroes upper 32 bits of RSP -> MUST be Partial!
    let esp32 = arithmetic(
        false,
        &[
            0xe8, 0x01, 0x00, 0x00, 0x00, // call callee
            0xc3, // ret
            0x83, 0xec, 0x08, // sub esp, 8
            0x83, 0xc4, 0x08, // add esp, 8
            0xc3, // ret
        ],
    );
    let ip3 = Image::parse(&esp32)
        .unwrap()
        .analyze_interprocedural(None, SummaryBudget::default())
        .unwrap();
    assert_eq!(ip3.summaries[0].status, SummaryStatus::Partial);
    assert_eq!(ip3.summaries[0].rsp_delta, None);

    // 4. Diamond where only one arm writes `edi` MUST retain `rdi` as live-in,
    //    and one-arm `eax` write MUST NOT claim verified return value.
    let diamond = arithmetic(
        false,
        &[
            0xe8, 0x01, 0x00, 0x00, 0x00, // call callee
            0xc3, // ret
            0x85, 0xf6, // test esi, esi
            0x74, 0x07, // jz +7 -> skip mov edi,1 and mov eax,edi
            0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
            0x89, 0xf8, // mov eax, edi
            0x01, 0xf8, // add eax, edi (reads edi on both arms!)
            0xc3, // ret
        ],
    );
    let ip4 = Image::parse(&diamond)
        .unwrap()
        .analyze_interprocedural(None, SummaryBudget::default())
        .unwrap();
    assert_eq!(ip4.summaries[0].status, SummaryStatus::Verified);
    assert!(
        ip4.summaries[0].inputs.iter().any(|i| i.register == "rdi"),
        "rdi live-in must survive one-arm write"
    );

    // 5. `push rax; mov eax, 5; pop rax; ret` MUST NOT report return_value from `mov eax, 5`.
    let push_pop_rax = arithmetic(
        false,
        &[
            0xe8, 0x01, 0x00, 0x00, 0x00, // call callee
            0xc3, // ret
            0x50, // push rax
            0xb8, 0x05, 0x00, 0x00, 0x00, // mov eax, 5
            0x58, // pop rax
            0xc3, // ret
        ],
    );
    let ip5 = Image::parse(&push_pop_rax)
        .unwrap()
        .analyze_interprocedural(None, SummaryBudget::default())
        .unwrap();
    assert_eq!(ip5.summaries[0].status, SummaryStatus::Verified);
    assert!(ip5.summaries[0].preserved_regs.iter().any(|r| r == "rax"));
    assert!(ip5.summaries[0].return_value.is_none());

    // 6. Local frame stack store `[rsp+0]` inside `sub rsp, 16` stays `None` memory,
    //    while negative `[rsp-8]` at `rsp_delta == 0` becomes `UnknownBarrier`.
    let local_frame = arithmetic(
        false,
        &[
            0xe8, 0x01, 0x00, 0x00, 0x00, // call callee
            0xc3, // ret
            0x48, 0x83, 0xec, 0x10, // sub rsp, 16
            0x89, 0x04, 0x24, // mov [rsp], eax
            0x48, 0x83, 0xc4, 0x10, // add rsp, 16
            0xc3, // ret
        ],
    );
    let ip6 = Image::parse(&local_frame)
        .unwrap()
        .analyze_interprocedural(None, SummaryBudget::default())
        .unwrap();
    assert_eq!(ip6.summaries[0].memory.kind, "None");

    let bad_neg_stack = arithmetic(
        false,
        &[
            0xe8, 0x01, 0x00, 0x00, 0x00, // call callee
            0xc3, // ret
            0x89, 0x44, 0x24, 0xf8, // mov [rsp-8], eax
            0xc3, // ret
        ],
    );
    let ip6b = Image::parse(&bad_neg_stack)
        .unwrap()
        .analyze_interprocedural(None, SummaryBudget::default())
        .unwrap();
    assert_eq!(ip6b.summaries[0].memory.kind, "UnknownBarrier");

    // 7. MemCompare with index register (`cmp dword [rdi+rsi*4], eax; ret`) records `rsi`.
    let memcmp_idx = arithmetic(
        false,
        &[
            0xe8, 0x01, 0x00, 0x00, 0x00, // call callee
            0xc3, // ret
            0x39, 0x04, 0xb7, // cmp [rdi + rsi*4], eax
            0xc3, // ret
        ],
    );
    let ip7 = Image::parse(&memcmp_idx)
        .unwrap()
        .analyze_interprocedural(None, SummaryBudget::default())
        .unwrap();
    assert!(ip7.summaries[0].inputs.iter().any(|i| i.register == "rsi"));

    // 8. Depth-dependent BudgetExhausted MUST NOT poison SummaryStore for shallower calls.
    // caller: call mid (depth 1 -> leaf at depth 2 > max_depth=1); call leaf (depth 1 <= max_depth=1); ret
    let depth_code = arithmetic(
        false,
        &[
            0xe8, 0x06, 0x00, 0x00, 0x00, // +0: call mid (+11)
            0xe8, 0x07, 0x00, 0x00, 0x00, // +5: call leaf (+17)
            0xc3, // +10: ret
            // mid (+11):
            0xe8, 0x01, 0x00, 0x00, 0x00, // +11: call leaf (+17)
            0xc3, // +16: ret
            // leaf (+17):
            0xb8, 0x2a, 0x00, 0x00, 0x00, // +17: mov eax, 42
            0xc3, // +22: ret
        ],
    );
    let img8 = Image::parse(&depth_code).unwrap();
    let mut store = SummaryStore::new("depth-test", false);
    let tight = SummaryBudget {
        max_depth: 1,
        ..SummaryBudget::default()
    };
    let ip8 = img8
        .analyze_interprocedural_with_store(None, tight, &mut store)
        .unwrap();
    assert_eq!(
        ip8.calls[0].summary_status,
        Some(SummaryStatus::BudgetExhausted)
    );
    assert_eq!(
        ip8.calls[1].summary_status,
        Some(SummaryStatus::Verified),
        "depth-2 BudgetExhausted must not poison later depth-1 call to same leaf"
    );

    // 9. CallSummary JSON round-trip retains exact clobbered_mask() and preserved_mask().
    let leaf_sum = &ip8
        .summaries
        .iter()
        .find(|s| s.status == SummaryStatus::Verified)
        .unwrap();
    let json = serde_json::to_string(leaf_sum).unwrap();
    let decoded: CallSummary = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.clobbered_mask(), leaf_sum.clobbered_mask());
    assert_eq!(decoded.preserved_mask(), leaf_sum.preserved_mask());
    assert_ne!(decoded.clobbered_mask(), 0);
    assert_ne!(decoded.preserved_mask(), 0);
}

#[test]
fn movsd_store_callee_is_verified_with_modref_and_xmm_input() {
    // caller: call store_double; ret
    // store_double: movsd [rdi], xmm0; ret
    let code: Vec<u8> = vec![
        0xe8, 0x01, 0x00, 0x00, 0x00, // +0: call +6
        0xc3, // +5: ret
        0xf2, 0x0f, 0x11, 0x07, // +6: movsd qword ptr [rdi], xmm0
        0xc3, // +10: ret
    ];
    let bytes = arithmetic(false, &code);
    let image = Image::parse(&bytes).unwrap();
    let entry = image.entry().unwrap().0;
    let callee = entry + 6;
    let ip = image
        .analyze_interprocedural(None, SummaryBudget::default())
        .unwrap();
    let sum = ip
        .summaries
        .iter()
        .find(|s| s.callee == callee)
        .expect("callee summary present");
    assert_eq!(sum.status, SummaryStatus::Verified);
    assert_eq!(sum.return_kind, ReturnKind::Void);
    assert_eq!(
        sum.return_evidence,
        ReturnEvidenceKind::NoExitWritesReturnReg
    );
    assert!(sum.return_value.is_none());
    assert!(
        sum.inputs
            .iter()
            .any(|i| i.reg_class == RegClass::Gpr && i.register == "rdi")
    );
    assert!(
        sum.inputs
            .iter()
            .any(|i| i.reg_class == RegClass::Xmm && i.register == "xmm0")
    );
    assert_eq!(sum.memory.kind, "Proven");
    assert!(sum.has_memory_write_barrier());
    assert!(!sum.modref.unknown_mem_mod);
    assert!(sum.modref.may_modify_arg(7, 0, 64));
    assert!(!sum.modref.may_modify_arg(7, 8, 64));
}

#[test]
fn m6_win64_nested_call_invalidates_shadow_space_saved_rbx() {
    // Win64 (pe = true):
    // root (+0x00): call mid (+0x06); ret
    // mid (+0x06): sub rsp, 0x20; mov [rsp], rbx; call leaf (+0x1a); mov rbx, [rsp]; add rsp, 0x20; ret
    // leaf (+0x1a): mov eax, ecx; ret
    let code: Vec<u8> = vec![
        0xe8, 0x01, 0x00, 0x00, 0x00, // +0x00: call +0x06
        0xc3, // +0x05: ret
        0x48, 0x83, 0xec, 0x20, // +0x06: sub rsp, 0x20
        0x48, 0x89, 0x1c, 0x24, // +0x0a: mov [rsp], rbx (inside callee's shadow space!)
        0xe8, 0x09, 0x00, 0x00, 0x00, // +0x0e: call +0x1c (leaf)
        0x48, 0x8b, 0x1c, 0x24, // +0x13: mov rbx, [rsp]
        0x48, 0x83, 0xc4, 0x20, // +0x17: add rsp, 0x20
        0xc3, // +0x1b: ret
        0x89, 0xc8, // +0x1c: mov eax, ecx
        0xc3, // +0x1e: ret
    ];
    let bytes = arithmetic(true, &code);
    let image = Image::parse(&bytes).unwrap();
    let entry = image.entry().unwrap().0;
    let mid = entry + 6;
    let ip = image
        .analyze_interprocedural(None, SummaryBudget::default())
        .unwrap();
    let sum = ip.summaries.iter().find(|s| s.callee == mid).unwrap();
    assert_eq!(
        sum.preserved_gprs & (1 << 3),
        0,
        "Win64 nested call shadow space [rsp, rsp+32) must invalidate saved rbx at [rsp]"
    );
}
