use crate::{
    Image,
    semantics::{
        FrameAnalysis, FrameEvent,
        support::preview::{arithmetic, frame, frame_call},
    },
};

fn analyze(pe: bool, bytes: &[u8]) -> (u64, FrameAnalysis) {
    let report = Image::parse(bytes).unwrap().explain(None).unwrap();
    report.verify_sources(bytes).unwrap();
    let analysis = report.frame_analysis(pe);
    for event in &analysis.events {
        assert!(report.graph.lines.contains_key(&event.site), "{event:?}");
        if let Some(save) = event.save {
            assert!(report.graph.lines.contains_key(&save), "{event:?}");
        }
    }
    (report.graph.root, analysis)
}

fn event<'a>(analysis: &'a FrameAnalysis, site: u64, action: &str) -> &'a FrameEvent {
    analysis
        .events
        .iter()
        .find(|event| event.site == site && event.action == action)
        .unwrap_or_else(|| panic!("missing {action} at {site:#x} in {analysis:?}"))
}

#[test]
fn explicit_frame_tracks_entry_relative_slots_and_matched_save() {
    let mut abis = Vec::new();
    for pe in [false, true] {
        let (root, analysis) = analyze(pe, &frame(pe));
        assert_eq!(root, if pe { 0x140001000 } else { 0x2000 });
        assert!(analysis.balanced, "{analysis:?}");

        let save = event(&analysis, root, "Save");
        assert_eq!(save.register.as_deref(), Some("rbp"));
        assert_eq!(
            (save.before, save.after, save.slot),
            (Some(0), Some(-8), Some(-8))
        );
        event(&analysis, root + 1, "Establish");
        let allocation = event(&analysis, root + 4, "Allocate");
        assert_eq!((allocation.before, allocation.after), (Some(-8), Some(-24)));
        for (site, action) in [(root + 8, "Write"), (root + 11, "Read")] {
            let access = event(&analysis, site, action);
            assert_eq!(access.slot, Some(-12));
        }
        let release = event(&analysis, root + 14, "Release");
        assert_eq!((release.before, release.after), (Some(-24), Some(-8)));
        let restore = event(&analysis, root + 18, "Restore");
        assert_eq!(restore.register.as_deref(), Some("rbp"));
        assert_eq!(
            (restore.before, restore.after, restore.slot),
            (Some(-8), Some(0), Some(-8))
        );
        assert_eq!(restore.save, Some(root));
        assert_eq!(event(&analysis, root + 19, "Return").before, Some(0));
        assert!(!analysis.abi.is_empty());
        abis.push(analysis.abi);
    }
    assert_ne!(abis[0], abis[1]);
}

#[test]
fn omitted_frame_pointer_tracks_call_and_preserves_caller_depth() {
    for pe in [false, true] {
        let (root, analysis) = analyze(pe, &frame_call(pe));
        assert!(analysis.balanced, "{analysis:?}");
        assert!(
            !analysis
                .events
                .iter()
                .any(|event| event.action == "Establish")
        );
        let (call_site, depth, restore_site) = if pe { (5, -40, 14) } else { (1, -8, 6) };
        let call = event(&analysis, root + call_site, "Call");
        assert_eq!((call.before, call.after), (Some(depth), Some(depth)));
        let restore = event(&analysis, root + restore_site, "Restore");
        assert_eq!(restore.register.as_deref(), Some("rbx"));
        assert_eq!((restore.slot, restore.save), (Some(-8), Some(root)));
        assert_eq!(
            event(&analysis, root + restore_site + 1, "Return").before,
            Some(0)
        );
    }
}

#[test]
fn every_reachable_return_must_balance_individually() {
    for pe in [false, true] {
        // push rbx; test eax,eax; je +7; pop rbx; ret; pop rbx; ret
        let mut code = [0x53, 0x85, 0xc0, 0x74, 2, 0x5b, 0xc3, 0x5b, 0xc3];
        let (root, analysis) = analyze(pe, &arithmetic(pe, &code));
        assert!(analysis.balanced, "{analysis:?}");
        for (restore, ret) in [(5, 6), (7, 8)] {
            assert_eq!(event(&analysis, root + restore, "Restore").save, Some(root));
            assert_eq!(event(&analysis, root + ret, "Return").before, Some(0));
        }

        code[7] = 0x90;
        let (_, analysis) = analyze(pe, &arithmetic(pe, &code));
        assert!(!analysis.balanced, "{analysis:?}");
    }
}

#[test]
fn conflicting_depth_or_saved_register_at_join_cannot_prove_a_restore() {
    for pe in [false, true] {
        // test eax,eax; je +7; push rbx; jmp +8; nop/push rbp; pop rbx; ret
        for other_path in [0x90, 0x55] {
            let code = [0x85, 0xc0, 0x74, 3, 0x53, 0xeb, 1, other_path, 0x5b, 0xc3];
            let (root, analysis) = analyze(pe, &arithmetic(pe, &code));
            assert!(!analysis.balanced, "{analysis:?}");
            assert!(
                !analysis
                    .events
                    .iter()
                    .any(|e| e.site == root + 8 && e.save.is_some()),
                "{analysis:?}"
            );
        }

        // Both incoming paths keep the same save from before the branch.
        let code = [0x53, 0x85, 0xc0, 0x74, 1, 0x90, 0x5b, 0xc3];
        let (root, analysis) = analyze(pe, &arithmetic(pe, &code));
        assert!(analysis.balanced, "{analysis:?}");
        assert_eq!(event(&analysis, root + 6, "Restore").save, Some(root));
    }
}

#[test]
fn dynamic_stack_adjustment_cannot_leave_a_known_depth() {
    for pe in [false, true] {
        let code = [0x48, 0x29, 0xc4, 0xc3]; // sub rsp,rax; ret
        let (root, analysis) = analyze(pe, &arithmetic(pe, &code));
        assert!(!analysis.balanced, "{analysis:?}");
        assert_eq!(event(&analysis, root, "Unknown").after, None);
    }
}

#[test]
fn pop_mnemonic_does_not_prove_preservation_after_slot_damage() {
    for pe in [false, true] {
        // push rbx; xor ebx,ebx; pop rbx; ret
        let good = [0x53, 0x31, 0xdb, 0x5b, 0xc3];
        let (root, analysis) = analyze(pe, &arithmetic(pe, &good));
        assert!(analysis.balanced, "{analysis:?}");
        assert_eq!(event(&analysis, root + 3, "Restore").save, Some(root));

        for (code, pop) in [
            // mov byte ptr [rsp+7],0 overwrites only the last byte of the save.
            (
                &[0x53, 0x31, 0xdb, 0xc6, 0x44, 0x24, 7, 0, 0x5b, 0xc3][..],
                8,
            ),
            // mov [rsp+rax],ecx may alias the save at an unknown offset.
            (&[0x53, 0x31, 0xdb, 0x89, 0x0c, 0x04, 0x5b, 0xc3][..], 6),
            // pop rbp reads the RBX slot into the wrong register.
            (&[0x53, 0x31, 0xdb, 0x5d, 0xc3][..], 3),
        ] {
            let (root, analysis) = analyze(pe, &arithmetic(pe, code));
            assert!(!analysis.balanced, "{analysis:?}");
            assert!(
                !analysis
                    .events
                    .iter()
                    .any(|e| e.site == root + pop && e.save.is_some()),
                "{analysis:?}"
            );
        }
    }
}

#[test]
fn leaf_red_zone_requires_system_v_and_respects_the_full_extent() {
    // mov [rsp-128],eax; mov eax,[rsp-128]; ret
    let red_zone = [0x89, 0x44, 0x24, 0x80, 0x8b, 0x44, 0x24, 0x80, 0xc3];
    for pe in [false, true] {
        let (root, analysis) = analyze(pe, &arithmetic(pe, &red_zone));
        assert_eq!(analysis.balanced, !pe, "{analysis:?}");
        if !pe {
            assert_eq!(event(&analysis, root, "Write").slot, Some(-128));
            assert_eq!(event(&analysis, root + 4, "Read").slot, Some(-128));
        }

        // mov [rsp-129],eax starts outside the red zone.
        let outside = [0x89, 0x84, 0x24, 0x7f, 0xff, 0xff, 0xff, 0xc3];
        let (_, analysis) = analyze(pe, &arithmetic(pe, &outside));
        assert!(!analysis.balanced, "{analysis:?}");
    }
}

#[test]
fn alignment_and_windows_shadow_space_are_independent_obligations() {
    for pe in [false, true] {
        // push rbx; call local leaf; pop rbx; ret; leaf: ret
        let aligned = [0x53, 0xe8, 2, 0, 0, 0, 0x5b, 0xc3, 0xc3];
        let (_, analysis) = analyze(pe, &arithmetic(pe, &aligned));
        assert_eq!(analysis.balanced, !pe, "{analysis:?}");

        // All 32 shadow bytes are available, but RSP is misaligned before call.
        let misaligned = [
            0x48, 0x83, 0xec, 32, 0xe8, 5, 0, 0, 0, 0x48, 0x83, 0xc4, 32, 0xc3, 0xc3,
        ];
        let (_, analysis) = analyze(pe, &arithmetic(pe, &misaligned));
        assert!(!analysis.balanced, "{analysis:?}");

        // A save occupies part of the would-be shadow space at the call site.
        let overlap = [
            0x48, 0x83, 0xec, 32, 0x53, 0xe8, 6, 0, 0, 0, 0x5b, 0x48, 0x83, 0xc4, 32, 0xc3, 0xc3,
        ];
        let (_, analysis) = analyze(pe, &arithmetic(pe, &overlap));
        assert_eq!(analysis.balanced, !pe, "{analysis:?}");
    }
}

#[test]
fn frame_claims_require_a_literal_supported_address_and_preserved_registers() {
    for pe in [false, true] {
        let (_, vector) = analyze(pe, &arithmetic(pe, &[0x66, 0x0f, 0xef, 0xf6, 0xc3])); // pxor xmm6,xmm6
        assert_eq!(vector.balanced, !pe);
        for bytes in [
            &[
                0x48, 0x83, 0xec, 40, 0xff, 0x54, 0x24, 0xf0, 0x48, 0x83, 0xc4, 40, 0xc3,
            ][..],
            &[0x89, 0x01, 0xc3],
            &[0x8b, 0x45, 0xfc, 0xc3],
            &[0x48, 0x89, 0x04, 0x24, 0xc3],
        ] {
            let (_, a) = analyze(pe, &arithmetic(pe, bytes));
            assert!(!a.balanced, "{a:?}");
        }
    }
}

#[test]
fn matched_frames_preserve_word_results_and_all_source_sites() {
    use crate::semantics::Flow;
    for pe in [false, true] {
        for bytes in [frame(pe), frame_call(pe)] {
            let mut r = Image::parse(&bytes).unwrap().explain(None).unwrap();
            r.verify_sources(&bytes).unwrap();
            let Flow::Ready(p) = &r.flow else {
                panic!("{:?}", r.flow)
            };
            let rows = p.c_like(pe).unwrap();
            assert_eq!(rows[0].origins[0].va, r.graph.root);
            assert_eq!(
                rows.iter()
                    .flat_map(|r| r.origins.iter().map(|s| s.va))
                    .collect::<std::collections::BTreeSet<_>>(),
                r.graph.lines.keys().copied().collect()
            );
            for x in [0, 1, 0x8000_0000, u32::MAX] {
                assert_eq!(super::global(p, x, 0), Some(x));
            }
            let first = &mut r.traces.get_mut(&r.graph.root).unwrap().steps[0];
            if let crate::semantics::Op::Frame { before, .. } = &mut first.raw {
                *before = 8
            }
            if let crate::semantics::Op::Frame { before, .. } = &mut first.ssa {
                *before = 8
            }
            assert!(r.verify_sources(&bytes).is_err());
        }
    }
}

#[test]
fn teardown_and_nested_reuse_cannot_forward_expired_words() {
    use crate::semantics::Flow;
    for pe in [false, true] {
        // Allocate, write, release, then allocate the same range and read it.
        let b = arithmetic(
            pe,
            &[
                0x48, 0x83, 0xec, 8, 0x89, 0x04, 0x24, 0x48, 0x83, 0xc4, 8, 0x48, 0x83, 0xec, 8,
                0x8b, 0x04, 0x24, 0x48, 0x83, 0xc4, 8, 0xc3,
            ],
        );
        let r = Image::parse(&b).unwrap().explain(None).unwrap();
        assert!(r.frame_analysis(pe).balanced);
        assert!(matches!(r.flow, Flow::Partial(_)));
    }
}

#[test]
fn windows_preserves_rsi_while_system_v_allows_it_to_change() {
    for pe in [false, true] {
        let clobber = [0x31, 0xf6, 0xc3]; // xor esi,esi; ret
        let (_, analysis) = analyze(pe, &arithmetic(pe, &clobber));
        assert_eq!(analysis.balanced, !pe, "{analysis:?}");
    }
}
