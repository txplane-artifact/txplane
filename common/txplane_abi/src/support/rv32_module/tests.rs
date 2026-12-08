use super::*;

std::thread_local! {
    static REFERENCE_COVERAGE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn reference_coverage_enabled() -> bool {
    REFERENCE_COVERAGE.with(std::cell::Cell::get)
}

fn with_reference_coverage<T>(run: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            REFERENCE_COVERAGE.with(|value| value.set(self.0));
        }
    }
    let restore = Restore(REFERENCE_COVERAGE.with(|value| value.replace(true)));
    let result = run();
    drop(restore);
    result
}

fn compare_coverage_analysis<T: PartialEq + core::fmt::Debug>(mut run: impl FnMut() -> T) -> T {
    if reference_coverage_enabled() {
        return run();
    }
    let actual = run();
    let reference = with_reference_coverage(&mut run);
    assert_eq!(
        actual, reference,
        "coverage predicate changed the full proof or error"
    );
    actual
}

const RET: u32 = 0x00008067;
const NOP: u32 = 0x13;

#[test]
fn multiple_entry_contracts_keep_permissions_and_leaf_summaries_separate() {
    // Two exports may call the same leaf with identical abstract arguments but different write permissions.
    let words = [
        jal(5, 16),
        RET,
        jal(5, 8),
        RET,
        store(0, 10, 0, 2),
        0x00028067,
    ];
    let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let executable = [ExecutableRegion {
        address: 0,
        bytes: &bytes,
        memory_size: bytes.len() as u32,
    }];
    let input = ModuleInput {
        executable: &executable,
        readonly: &[],
        entries: &[0, 8],
        declared_stack: 16,
    };
    let writable = [EntryRegion {
        register: 10,
        bytes: 4,
        writable: true,
    }];
    let readonly = [EntryRegion {
        writable: false,
        ..writable[0]
    }];
    let first = EntryContract {
        entry: 0,
        regions: &writable,
        host_hcalls: &[],
        lengths: &[],
        stable_v1_host: false,
        function_user_buffers: false,
        constants: &[],
    };
    let second = EntryContract { entry: 8, ..first };
    let proof = analyze_with_entry_contracts(input, &[first, second]).unwrap();
    assert_eq!(proof.leaf_cache_hits, 0);
    // Share the total work budget across exports.
    let single = analyze_with_entry_contracts(
        ModuleInput {
            entries: &[0],
            ..input
        },
        &[first],
    )
    .unwrap();
    assert!(proof.transfer_steps > single.transfer_steps);
    assert!(
        analyze_with_entry_contracts(
            input,
            &[
                first,
                EntryContract {
                    regions: &readonly,
                    ..second
                }
            ],
        )
        .is_err()
    );
    assert!(analyze_with_entry_contracts(input, &[first]).is_err());
    assert!(matches!(
        analyze_with_entry_contracts(input, &[first, first]),
        Err(ModuleError::Layout)
    ));
    assert!(matches!(
        analyze_with_entry_contracts(input, &[EntryContract { entry: 4, ..first }]),
        Err(ModuleError::Layout)
    ));
    assert!(matches!(
        analyze_with_entry_contracts(input, &vec![first; MAX_FUNCTIONS + 1]),
        Err(ModuleError::Limit)
    ));
}

#[test]
fn uncontracted_export_does_not_inherit_another_exports_host_profile() {
    // An unassigned ECALL in the second export is terminating only under trusted default host assumptions.
    let words: [u32; 5] = [RET, 0x850008b7, 0xffe88893, 0x73, 0];
    let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let executable = [ExecutableRegion {
        address: 0,
        bytes: &bytes,
        memory_size: bytes.len() as u32,
    }];
    let input = ModuleInput {
        executable: &executable,
        readonly: &[],
        entries: &[0, 4],
        declared_stack: 16,
    };
    let first = EntryContract {
        entry: 0,
        regions: &[],
        host_hcalls: &[],
        lengths: &[],
        stable_v1_host: true,
        function_user_buffers: false,
        constants: &[],
    };
    assert!(
        analyze_with_entry_contracts(input, &[first, EntryContract { entry: 4, ..first }]).is_ok()
    );
    assert!(matches!(
        analyze_with_entry_contract(input, Some(first)),
        Err(ModuleError::UnsupportedEcall { pc: 12 })
    ));
}

#[test]
fn cfg_edges_attempts_and_retired_pending_ids_have_independent_bounds() {
    let mut work = Work::default();
    for source in 0..MAX_EDGES {
        work.edge(AnalysisEdgeKind::Local, Some(source as u32), Some(0))
            .unwrap();
    }
    work.edge(AnalysisEdgeKind::Local, Some(0), Some(0))
        .unwrap();
    assert_eq!(work.cfg.len(), MAX_EDGES);
    assert_eq!(
        work.edge(AnalysisEdgeKind::Call, Some(0), Some(0)),
        Err(ModuleError::CfgLimit { edges: MAX_EDGES })
    );
    let mut work = Work::default();
    let mut states = BTreeMap::new();
    let mut queue = VecDeque::new();
    for index in 0..MAX_QUEUED_IDS / 2 {
        let pc = index as u32 * 4;
        let mut narrow = State::entry();
        narrow.registers[10] = Value::number(0);
        enqueue(None, pc, narrow, &mut states, &mut queue, &mut work).unwrap();
        enqueue(None, pc, State::entry(), &mut states, &mut queue, &mut work).unwrap();
    }
    assert_eq!(work.live_state_units, MAX_QUEUED_IDS / 2);
    assert_eq!(queue.len(), MAX_QUEUED_IDS);
    assert_eq!(work.queued_ids, MAX_QUEUED_IDS);
    assert_eq!(
        enqueue(
            None,
            u32::MAX,
            State::entry(),
            &mut states,
            &mut queue,
            &mut work
        ),
        Err(ModuleError::QueueLimit {
            queued_ids: MAX_QUEUED_IDS
        })
    );
    assert_eq!(work.enqueue_attempts, MAX_QUEUED_IDS + 1);

    // Sequential transfer into another root is a real predecessor Local
    // edge, not a fabricated instruction PC taken from work.current.
    let proof = analyze(&[NOP, RET], &[0, 4], &[], 16).unwrap();
    assert_eq!(
        proof
            .cfg_edge_counts
            .iter()
            .find(|(kind, _)| *kind == AnalysisEdgeKind::Local)
            .unwrap()
            .1,
        1
    );
    assert_eq!(
        proof
            .cfg_edge_counts
            .iter()
            .find(|(kind, _)| *kind == AnalysisEdgeKind::Entry)
            .unwrap()
            .1,
        2
    );
    assert_eq!(
        proof
            .cfg_edge_counts
            .iter()
            .find(|(kind, _)| *kind == AnalysisEdgeKind::ReturnToContext)
            .unwrap()
            .1,
        1
    );
}

#[test]
fn dead_temporary_projection_uses_exact_sources_and_control_flow_barriers() {
    let words: BTreeMap<_, _> = [
        (0, NOP),
        (4, addi(10, 11, 0)),
        (8, addi(11, 0, 1)),
        (12, store(11, 10, 0, 2)),
        (16, RET),
        (20, addi(28, 28, 1)),
        (24, jal(1, 4)),
        (28, addi(5, 0, 0)),
        (32, addi(1, 0, 0)),
        (36, RET),
        (40, (12 << 7) | 0x37),
        (44, (13 << 7) | 0x17),
        (48, 0x73),
    ]
    .into_iter()
    .collect();
    let masks = definite_dead_temporaries(&words, &[0].into_iter().collect());
    assert_eq!(masks.get(&0), None);
    assert_eq!(masks[&4], 1 << 10); // old a1 is read before its later overwrite
    assert_eq!(masks[&8], 1 << 11);
    assert_eq!(masks.get(&12), None); // store reads address AND value
    for pc in [16, 20, 24, 28, 32, 36, 48] {
        assert_eq!(masks.get(&pc), None);
    }
    assert_eq!(masks[&40], (1 << 12) | (1 << 13));
    assert_eq!(masks[&44], 1 << 13);
}

#[test]
fn dead_temporaries_across_diamonds_require_every_path_and_a_fixed_point() {
    let roots = BTreeSet::from([0]);
    let mut words = BTreeMap::from([
        (0, NOP),
        (4, branch(12)),
        (8, addi(11, 0, 1)),
        (12, jal(0, 8)),
        (16, addi(11, 0, 2)),
        (20, RET),
    ]);
    let masks = definite_dead_temporaries(&words, &roots);
    assert_eq!(masks[&4] & (1 << 11), 1 << 11);
    assert_eq!(masks[&4] & (1 << 10), 0); // The branch reads a0 first.
    words.insert(8, NOP);
    assert_eq!(
        definite_dead_temporaries(&words, &roots)
            .get(&4)
            .copied()
            .unwrap_or(0)
            & (1 << 11),
        0
    );
    words.insert(8, addi(12, 11, 0));
    assert_eq!(
        definite_dead_temporaries(&words, &roots)
            .get(&4)
            .copied()
            .unwrap_or(0)
            & (1 << 11),
        0
    );
    words.insert(8, NOP);
    words.insert(12, jal(0, -8));
    // A potentially infinite back edge prevents one overwrite on the exit path from proving every prefix.
    assert_eq!(
        definite_dead_temporaries(&words, &roots)
            .get(&4)
            .copied()
            .unwrap_or(0)
            & (1 << 11),
        0
    );
    words.insert(8, addi(11, 0, 1));
    assert_eq!(
        definite_dead_temporaries(&words, &roots)[&4] & (1 << 11),
        1 << 11
    );
    // Calls and new function roots still stop propagation.
    words.insert(8, jal(1, 8));
    assert_eq!(
        definite_dead_temporaries(&words, &roots)
            .get(&4)
            .copied()
            .unwrap_or(0)
            & (1 << 11),
        0
    );
}

#[test]
fn bounded_forward_joins_preserve_provenance_and_schedule_cover() {
    let mut work = Work::default();
    let mut states = BTreeMap::new();
    let mut queue = VecDeque::new();
    for number in 0..=MAX_VALUES {
        let mut state = State::entry();
        state.registers[5] = Value::number(number as u32);
        enqueue(None, 32, state, &mut states, &mut queue, &mut work).unwrap();
    }
    assert_eq!(states.len(), 1);
    let (id, (_, cover)) = states.first_key_value().unwrap();
    assert_eq!(queue.back(), Some(id));
    assert_eq!(cover.registers[5], Value::Unknown);
    assert!(cover.registers[5].numbers().is_none());
    cover.restored(32, &State::entry(), 1).unwrap();
    assert_eq!(work.live_state_units, 1);
    for index in 0..=MAX_VALUES {
        let mut state = State::entry();
        state.registers[5] = Value::atom(Atom::Stack(-(index as i32) * 4));
        enqueue(None, 64, state, &mut states, &mut queue, &mut work).unwrap();
    }
    assert_eq!(
        states.values().filter(|(pc, _)| *pc == 64).count(),
        MAX_VALUES + 1
    );
    let mut moved_sp = State::entry();
    moved_sp.registers[2] = Value::atom(Atom::Stack(-16));
    assert_eq!(
        enqueue(None, 64, moved_sp, &mut states, &mut queue, &mut work),
        Err(ModuleError::Stack { pc: 64 })
    );
    let original = State::entry();
    let mut changed = original.clone();
    changed.registers[1] = Value::number(0);
    assert!(!original.same_provenance_partition(&changed));
    changed = original.clone();
    changed.minimum[0] = 1;
    assert!(!original.same_provenance_partition(&changed));
    changed = original.clone();
    changed.slots.insert(-4, Value::atom(Atom::Saved(0, 8)));
    assert!(!original.same_provenance_partition(&changed));
}

#[test]
fn module_join_precision_and_kernel_join_precision_share_sound_value_union() {
    for kernel in [false, true] {
        let mut work = Work {
            kernel,
            ..Work::default()
        };
        let mut states = BTreeMap::new();
        let mut queue = VecDeque::new();
        for value in 0..=MAX_MODULE_DISJUNCTS {
            let mut state = State::entry();
            state.registers[10] = Value::number(value as u32);
            enqueue(None, 4, state, &mut states, &mut queue, &mut work).unwrap();
        }
        if kernel {
            assert_eq!(states.len(), MAX_MODULE_DISJUNCTS + 1);
        } else {
            assert_eq!(states.len(), 1);
            assert_eq!(
                states.values().next().unwrap().1.registers[10].numbers(),
                Some(vec![0, 1, 2])
            );
        }
    }
}

#[test]
fn nonleaf_memo_preserves_complete_graph_stack_and_host_dependencies() {
    let count = 40;
    for host_call in [false, true] {
        let mut words = vec![addi(2, 2, -16), store(1, 2, 12, 2)];
        if host_call {
            words.extend([
                addi(12, 2, -48),
                addi(13, 0, 32),
                0x830008b7,
                addi(17, 17, 1),
            ]);
        }
        let first_call = words.len();
        let target = ((first_call + count + 3) * 4) as u32;
        for _ in 0..count {
            words.push(jal(1, target as i32 - words.len() as i32 * 4));
        }
        words.extend([i(3, 1, 2, 2, 12), addi(2, 2, 16), RET]);
        if host_call {
            words.extend([
                addi(2, 2, -48),
                store(1, 2, 44, 2),
                0x73,
                i(3, 1, 2, 2, 44),
                addi(2, 2, 48),
                RET,
            ]);
        } else {
            words.extend([
                addi(2, 2, -16),
                store(1, 2, 12, 2),
                jal(1, 16),
                i(3, 1, 2, 2, 12),
                addi(2, 2, 16),
                RET,
                addi(2, 2, -32),
                NOP,
                addi(2, 2, 32),
                RET,
            ]);
        }
        let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let executable = [ExecutableRegion {
            address: 0,
            bytes: &bytes,
            memory_size: bytes.len() as u32,
        }];
        let input = ModuleInput {
            executable: &executable,
            readonly: &[],
            entries: &[0],
            declared_stack: 64,
        };
        let contract = EntryContract {
            entry: 0,
            regions: &[],
            host_hcalls: if host_call { &[HOST_SHA256] } else { &[] },
            lengths: &[],
            stable_v1_host: host_call,
            function_user_buffers: false,
            constants: &[],
        };
        let run = |disable| {
            analyze_image_with_memo(
                input,
                &[contract],
                None,
                KernelHostProfile::Unbound,
                &[],
                disable,
            )
        };
        let cached = run(false).unwrap();
        let cold = run(true).unwrap();
        assert!(cached.call_cache_hits > 0);
        assert_eq!(cold.call_cache_hits + cold.leaf_cache_hits, 0);
        assert!(cached.transfer_steps < cold.transfer_steps);
        assert_eq!(cached.functions, cold.functions);
        assert_eq!(cached.calls, cold.calls);
        assert_eq!(cached.required_hcalls, cold.required_hcalls);
        assert_eq!(cached.helper_hcalls, cold.helper_hcalls);
        assert_eq!(cached.scan, cold.scan);
        assert_eq!(
            cached
                .functions
                .iter()
                .find(|f| f.entry == 0)
                .unwrap()
                .peak_stack,
            64
        );
        assert_eq!(
            cached.required_hcalls,
            if host_call { vec![HOST_SHA256] } else { vec![] }
        );
        for disable in [false, true] {
            assert!(matches!(
                analyze_image_with_memo(
                    ModuleInput {
                        declared_stack: 63,
                        ..input
                    },
                    &[contract],
                    None,
                    KernelHostProfile::Unbound,
                    &[],
                    disable,
                ),
                Err(ModuleError::Budget { required: 64, .. })
            ));
        }
    }
}

#[test]
fn cached_tail_closure_cannot_hide_a_cycle_from_final_scc_validation() {
    // First call B -> A with a0=0. Then A tail-calls cached B with a0=0. A hit avoids recursive expansion, but the
    // final SCC check must reject A -> B -> A.
    let words = [
        addi(2, 2, -16),
        store(1, 2, 12, 2),
        addi(10, 0, 0),
        jal(1, 24),
        addi(10, 0, 1),
        jal(1, 20),
        i(3, 1, 2, 2, 12),
        addi(2, 2, 16),
        RET,
        jal(0, 4),
        0x00050663,
        addi(10, 0, 0),
        jal(0, -12),
        RET,
    ];
    let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let executable = [ExecutableRegion {
        address: 0,
        bytes: &bytes,
        memory_size: bytes.len() as u32,
    }];
    let input = ModuleInput {
        executable: &executable,
        readonly: &[],
        entries: &[0],
        declared_stack: 16,
    };
    let code = words
        .iter()
        .enumerate()
        .map(|(i, &word)| (i as u32 * 4, word))
        .collect();
    let roots = BTreeSet::from([0, 36, 40]);
    let mut work = Work {
        dead_temporaries: definite_dead_temporaries(&code, &roots),
        ..Work::default()
    };
    let (mut calls, mut functions) = (Vec::new(), Vec::new());
    analyze_function(
        0,
        &code,
        &input,
        &roots,
        &mut roots.clone(),
        &mut calls,
        &mut work,
        None,
        &mut BTreeSet::new(),
        State::entry(),
        &mut Vec::new(),
        &mut functions,
        1,
    )
    .unwrap();
    assert!(work.call_cache_hits > 0);
    assert!(matches!(
        finish_graph(&mut functions, &calls, 16),
        Err(ModuleError::Recursion { .. })
    ));
    for disable in [false, true] {
        assert!(matches!(
            analyze_image_with_memo(input, &[], None, KernelHostProfile::Unbound, &[], disable),
            Err(ModuleError::Recursion { .. })
        ));
    }
}

#[test]
fn nonleaf_results_keep_destructive_memory_effects_after_token_renaming() {
    let mut initial = State::entry();
    initial.registers[1] = Value::atom(Atom::Return(17));
    initial.slots.insert(-4, Value::atom(Atom::Return(17)));
    initial.bytes.insert(-4, 42);
    let mut output = initial.clone();
    output.slots.remove(&-4);
    output.bytes.clear();
    output.registers[10] = Value::Unknown;
    let mut work = Work::default();
    work.remember_function(16, 1, &initial, &[output], 32, false);
    let mut renamed = initial.clone();
    renamed.registers[1] = Value::atom(Atom::Return(999));
    renamed.slots.insert(-4, Value::atom(Atom::Return(999)));
    let (results, peak, leaf) = work.reuse_function(16, 1, &renamed).unwrap();
    assert!(!leaf);
    assert_eq!(peak, 32);
    assert_eq!(work.call_cache_hits, 1);
    assert_eq!(work.leaf_cache_hits, 0);
    assert_eq!(results[0].registers[1], renamed.registers[1]);
    assert!(!results[0].slots.contains_key(&-4));
    assert!(results[0].bytes.is_empty());
    // A cached result must propagate destruction of a saved slot.
    let mut changed = renamed;
    changed.bytes.insert(-4, 43);
    assert!(work.reuse_function(16, 1, &changed).is_none());
}

#[test]
fn leaf_memo_renames_tokens_but_preserves_all_input_facts_and_budget() {
    let mut work = Work::default();
    let mut initial = State::entry();
    initial.registers[1] = Value::atom(Atom::Return(17));
    initial.registers[8] = Value::atom(Atom::Saved(17, 8));
    initial.slots.insert(-12, Value::atom(Atom::Saved(17, 9)));
    initial.slots.insert(-4, Value::atom(Atom::Return(17)));
    initial.bytes.insert(-8, 7);
    work.remember_leaf(16, 1, &initial, &[initial.clone()], 16);
    assert_eq!(work.live_state_units, 2);
    let mut renamed = initial.clone();
    renamed.registers[1] = Value::atom(Atom::Return(999));
    renamed.registers[8] = Value::atom(Atom::Saved(999, 8));
    renamed.slots.insert(-12, Value::atom(Atom::Saved(999, 9)));
    renamed.slots.insert(-4, Value::atom(Atom::Return(999)));
    let (outputs, peak) = work.reuse_leaf(16, 1, &renamed).unwrap();
    assert_eq!(outputs, vec![renamed.clone()]);
    assert_eq!(peak, 16);
    assert!(work.reuse_leaf(16, 5, &renamed).is_none());
    let mut changed = renamed.clone();
    changed.slots.insert(-4, Value::atom(Atom::Return(998)));
    assert!(work.reuse_leaf(16, 1, &changed).is_none());
    changed = renamed.clone();
    changed.bytes.insert(-8, 8);
    assert!(work.reuse_leaf(16, 1, &changed).is_none());
    changed = renamed.clone();
    changed.minimum[0] = 1;
    assert!(work.reuse_leaf(16, 1, &changed).is_none());
    changed = renamed.clone();
    changed.maximum[0] = 7;
    assert!(work.reuse_leaf(16, 1, &changed).is_none());
    changed = renamed.clone();
    changed.registers[5] = Value::number(16);
    assert!(work.reuse_leaf(16, 1, &changed).is_none());
    changed = renamed.clone();
    changed.registers[8] = Value::atom(Atom::Saved(998, 8));
    assert!(work.reuse_leaf(16, 1, &changed).is_none());
    changed = renamed.clone();
    changed.registers[2] = Value::atom(Atom::Stack(-16));
    assert!(work.reuse_leaf(16, 1, &changed).is_none());
    for entry in 0..40 {
        work.remember_leaf(entry, 1, &initial, &[initial.clone()], 0);
    }
    assert_eq!(work.function_memo.len(), 32);
    assert_eq!(work.live_state_units, 64);
    let mut full = Work {
        live_state_units: MAX_STATES,
        ..Work::default()
    };
    full.remember_leaf(0, 1, &initial, &[initial.clone()], 0);
    assert!(full.function_memo.is_empty());
    assert_eq!(full.live_state_units, MAX_STATES);
}

#[test]
#[cfg(feature = "stable-v1")]
fn helper_set_proves_one_image_and_composes_every_called_helper() {
    use crate::suite::stable_v1::{hook::*, layout::KERNEL_BASE};
    let entries = [
        KERNEL_BASE + SECURITY_HELPER_REF_LEN_OFFSET_V2,
        KERNEL_BASE + SECURITY_HELPER_REF_READ_OFFSET_V2,
        KERNEL_BASE + SECURITY_HELPER_AUTHORITY_LOOKUP_OFFSET_V2,
        KERNEL_BASE + SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2,
    ];
    let mut kernel = vec![0u8; 0xe0];
    for (index, &entry) in entries.iter().enumerate() {
        let stack = (index as i32 + 1) * 16;
        let code = if index == 3 {
            vec![
                addi(2, 2, -stack),
                0x00058463,
                store(0, 10, 0, 0),
                addi(2, 2, stack),
                RET,
            ]
        } else {
            vec![
                addi(2, 2, -stack),
                store(0, if index == 1 { 13 } else { 12 }, 0, 2),
                addi(2, 2, stack),
                RET,
            ]
        };
        for (word_index, word) in code.iter().enumerate() {
            let at = (entry - entries[0]) as usize + word_index * 4;
            kernel[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
    }
    let regions = [ExecutableRegion {
        address: entries[0],
        bytes: &kernel,
        memory_size: kernel.len() as u32,
    }];
    let image = ModuleInput {
        executable: &regions,
        readonly: &[],
        entries: &entries,
        declared_stack: 1024,
    };
    let host = KernelHostProfile::StableV1Production;
    let helpers = prove_security_helpers(image, &[], &entries, host).unwrap();
    assert_eq!(
        helpers.entries().collect::<Vec<_>>(),
        entries
            .iter()
            .enumerate()
            .map(|(i, &entry)| (entry, (i as u32 + 1) * 16))
            .collect::<Vec<_>>()
    );
    for invalid in [
        &[][..],
        &[entries[0], entries[0]],
        &[entries[0]; 5],
        &[entries[0] + 4],
    ] {
        assert!(prove_security_helpers(image, &[], invalid, host).is_err());
    }
    assert!(prove_security_helpers(image, &[], &entries, KernelHostProfile::Unbound).is_err());
    let mut code = vec![addi(2, 2, -64), store(1, 2, 60, 2)];
    for (index, &entry) in entries.iter().enumerate() {
        code.push(addi(
            if index == 1 {
                13
            } else if index == 3 {
                10
            } else {
                12
            },
            2,
            0,
        ));
        if index == 3 {
            code.push(addi(11, 0, 3));
        }
        code.extend([
            (entry & 0xfffff000) | (16 << 7) | 0x37,
            addi(16, 16, (entry & 0xfff) as i32),
            i(0x67, 1, 0, 16, 0),
        ]);
    }
    code.extend([i(3, 1, 2, 2, 60), addi(2, 2, 64), RET]);
    let bytes: Vec<_> = code.iter().flat_map(|word| word.to_le_bytes()).collect();
    let executable = [ExecutableRegion {
        address: 0,
        bytes: &bytes,
        memory_size: bytes.len() as u32,
    }];
    let caller = ModuleInput {
        executable: &executable,
        readonly: &[],
        entries: &[0],
        declared_stack: 128,
    };
    let analysis = helpers
        .analyze_caller_with_entry_contracts(caller, &[])
        .unwrap();
    assert_eq!(
        analysis
            .functions
            .iter()
            .find(|f| f.entry == 0)
            .unwrap()
            .peak_stack,
        128
    );
    for entry in entries {
        assert!(analysis.calls.iter().any(|call| call.target == entry));
    }
    assert!(matches!(
        helpers.analyze_caller_with_entry_contracts(
            ModuleInput {
                declared_stack: 127,
                ..caller
            },
            &[]
        ),
        Err(ModuleError::Budget { required: 128, .. })
    ));
    let incomplete = prove_security_helpers(image, &[], &entries[..3], host).unwrap();
    assert!(
        matches!(incomplete.analyze_caller_with_entry_contracts(caller, &[]), Err(ModuleError::Target { target, .. }) if target == entries[3])
    );
    let overlapping = [ExecutableRegion {
        address: entries[0],
        ..executable[0]
    }];
    assert!(matches!(
        helpers.analyze_caller_with_entry_contracts(
            ModuleInput {
                executable: &overlapping,
                entries: &[entries[0]],
                ..caller
            },
            &[]
        ),
        Err(ModuleError::Layout)
    ));
    // The last helper violates return discipline. Do not return a partial success set for the first three.
    let mut bad_kernel = kernel.clone();
    let at = (entries[3] - entries[0]) as usize;
    bad_kernel[at + 8..at + 12].copy_from_slice(&addi(1, 0, 0).to_le_bytes());
    let bad_regions = [ExecutableRegion {
        bytes: &bad_kernel,
        ..regions[0]
    }];
    assert!(matches!(
        prove_security_helpers(
            ModuleInput {
                executable: &bad_regions,
                ..image
            },
            &[],
            &entries,
            host
        ),
        Err(ModuleError::Return { .. })
    ));
}

#[test]
#[cfg(feature = "stable-v1")]
fn proved_helper_invalidates_caller_slots_and_charges_actual_guest_peak() {
    use crate::suite::stable_v1::{hook::SECURITY_HELPER_REF_LEN_OFFSET_V2, layout::KERNEL_BASE};
    let entry = KERNEL_BASE + SECURITY_HELPER_REF_LEN_OFFSET_V2;
    let kernel: Vec<_> = [addi(2, 2, -16), store(0, 12, 0, 2), addi(2, 2, 16), RET]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let regions = [ExecutableRegion {
        address: entry,
        bytes: &kernel,
        memory_size: kernel.len() as u32,
    }];
    let input = ModuleInput {
        executable: &regions,
        readonly: &[],
        entries: &[entry],
        declared_stack: 1024,
    };
    assert!(prove_security_helper(input, &[], entry, KernelHostProfile::Unbound).is_err());
    let helper =
        prove_security_helper(input, &[], entry, KernelHostProfile::StableV1Production).unwrap();
    assert_eq!(helper.peak_stack(), 16);
    let run = |offset, budget| {
        let code: Vec<_> = [
            addi(2, 2, -16),
            store(1, 2, 12, 2),
            addi(12, 2, offset),
            (entry & 0xfffff000) | (5 << 7) | 0x37,
            addi(5, 5, (entry & 0xfff) as i32),
            i(0x67, 1, 0, 5, 0),
            i(3, 1, 2, 2, 12),
            addi(2, 2, 16),
            RET,
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        helper.analyze_caller(
            ModuleInput {
                executable: &[ExecutableRegion {
                    address: 0,
                    bytes: &code,
                    memory_size: code.len() as u32,
                }],
                readonly: &[],
                entries: &[0],
                declared_stack: budget,
            },
            None,
        )
    };
    let good = run(0, 32).unwrap();
    assert_eq!(
        good.functions
            .iter()
            .find(|f| f.entry == 0)
            .unwrap()
            .peak_stack,
        32
    );
    assert!(matches!(
        run(0, 31),
        Err(ModuleError::Budget { required: 32, .. })
    ));
    assert!(matches!(run(12, 32), Err(ModuleError::Return { .. })));
    assert!(matches!(run(11, 32), Err(ModuleError::Return { .. })));
    assert!(matches!(
        run(-4, 32),
        Err(ModuleError::UnsupportedMemory { .. })
    ));
    assert!(matches!(
        run(16, 32),
        Err(ModuleError::UnsupportedMemory { .. })
    ));
}

#[test]
fn small_unsigned_guards_preserve_dynamic_capacity_correlations() {
    let branch_regs = |lhs: u32, rhs: u32, kind: u32, offset: u32| {
        ((offset >> 12) << 31)
            | (((offset >> 5) & 63) << 25)
            | (rhs << 20)
            | (lhs << 15)
            | (kind << 12)
            | (((offset >> 1) & 15) << 8)
            | (((offset >> 11) & 1) << 7)
            | 0x63
    };
    let run = |offset, endpoint_guard| {
        let words = if endpoint_guard {
            [
                addi(5, 0, 1),
                branch_regs(11, 5, 6, 20), // capacity < 1: return
                branch_regs(11, 5, 0, 16), // capacity == 1: return
                addi(0, 0, 0),
                store(0, 10, offset, 0),
                RET,
                RET,
            ]
        } else {
            [
                addi(5, 0, 3),
                branch_regs(5, 11, 6, 20),
                branch_regs(11, 14, 6, 16),
                branch_regs(14, 0, 0, 8),
                store(0, 10, offset, 0),
                RET,
                RET,
            ]
        };
        let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        analyze_with_entry_contract(
            ModuleInput {
                executable: &[ExecutableRegion {
                    address: 0,
                    bytes: &bytes,
                    memory_size: bytes.len() as u32,
                }],
                readonly: &[],
                entries: &[0],
                declared_stack: 16,
            },
            Some(EntryContract {
                entry: 0,
                regions: &[EntryRegion {
                    register: 10,
                    bytes: 0,
                    writable: true,
                }],
                host_hcalls: &[],
                lengths: &[EntryLength {
                    register: 11,
                    region: 0,
                }],
                stable_v1_host: false,
                function_user_buffers: false,
                constants: &[],
            }),
        )
    };
    assert!(run(0, false).is_ok());
    assert!(matches!(
        run(3, false),
        Err(ModuleError::UnsupportedMemory { .. })
    ));
    assert!(run(1, true).is_ok());
    assert!(matches!(
        run(2, true),
        Err(ModuleError::UnsupportedMemory { .. })
    ));
    let mut left = State::entry();
    left.maximum[0] = 3;
    let mut right = State::entry();
    right.maximum[0] = 7;
    assert!(!left.subsumes(&right));
    assert!(right.subsumes(&left));
    left.join(&right, 0).unwrap();
    assert_eq!(left.maximum[0], 7);
    left.registers[5] = Value::Unknown;
    left.registers[6] = Value::number(0);
    assert!(!refine_branch(&mut left, 5, 6, 6, true)); // unsigned x < 0 impossible
    assert_eq!(left.registers[5], Value::Unknown);

    // LLVM folds a second unsigned capacity guard into != the previous
    // endpoint. Preserve precisely the interval hull of all remaining values,
    // including swapped operands and both branch encodings of inequality.
    for (lower, upper) in [
        (0, 0),
        (0, 32),
        (1, 32),
        (31, 32),
        (u32::MAX - 2, u32::MAX),
        (u32::MAX, u32::MAX),
    ] {
        for excluded in [0, 1, 2, 16, 31, 32, u32::MAX - 1, u32::MAX] {
            let remaining: Vec<_> = (lower..=upper).filter(|n| *n != excluded).collect();
            for (kind, taken) in [(0, false), (1, true)] {
                for (lhs, rhs) in [(5, 6), (6, 5)] {
                    let mut state = State::entry();
                    state.minimum[0] = lower;
                    state.maximum[0] = upper;
                    state.registers[5] = Value::atom(Atom::Length(0));
                    state.registers[6] = Value::number(excluded);
                    assert_eq!(
                        refine_branch(&mut state, lhs, rhs, kind, taken),
                        !remaining.is_empty()
                    );
                    if let (Some(first), Some(last)) = (remaining.first(), remaining.last()) {
                        assert_eq!(
                            (state.minimum[0], state.maximum[0]),
                            (*first, *last),
                            "interval={lower}..={upper}, excluded={excluded}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[cfg(feature = "stable-v1")]
fn kernel_effect_observe_bounds_writes_and_has_no_guest_frame() {
    use crate::suite::stable_v1::hcall::HCALL_EFFECT_OBSERVE;
    let run = |offset, capacity, host| {
        let words = [
            addi(2, 2, -64),
            store(1, 2, 60, 2),
            addi(12, 2, offset),
            addi(13, 0, capacity),
            0x8400_08b7,
            addi(17, 17, 3),
            0x73,
            i(3, 1, 2, 2, 60),
            addi(2, 2, 64),
            RET,
        ];
        let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        analyze_kernel_closure(
            ModuleInput {
                executable: &[ExecutableRegion {
                    address: 0,
                    bytes: &bytes,
                    memory_size: bytes.len() as u32,
                }],
                readonly: &[],
                entries: &[0],
                declared_stack: 64,
            },
            &[],
            Some(EntryContract {
                entry: 0,
                regions: &[],
                host_hcalls: &[HCALL_EFFECT_OBSERVE],
                lengths: &[],
                stable_v1_host: true,
                function_user_buffers: false,
                constants: &[],
            }),
            host,
        )
    };
    let proof = run(8, 32, KernelHostProfile::StableV1Production).unwrap();
    assert_eq!(proof.analysis.functions[0].peak_stack, 64);
    assert_eq!(proof.analysis.required_hcalls, [HCALL_EFFECT_OBSERVE]);
    // 64 candidates produce at most 8 bitmap bytes. Keep the previous 32-byte
    // output capacity, but move the output so those actual bytes overlap RA.
    assert!(run(32, 32, KernelHostProfile::StableV1Production).is_ok());
    assert!(matches!(
        run(56, 32, KernelHostProfile::StableV1Production),
        Err(ModuleError::Return { .. })
    ));
    assert!(matches!(
        run(57, 32, KernelHostProfile::StableV1Production),
        Err(ModuleError::UnsupportedMemory { .. })
    ));
    // A zero-capacity request cannot write even with arbitrary object_count.
    assert!(run(12, 0, KernelHostProfile::StableV1Production).is_ok());
    assert!(matches!(
        run(8, 3, KernelHostProfile::Unbound),
        Err(ModuleError::Layout)
    ));
}

#[test]
#[cfg(feature = "stable-v1")]
fn production_kernel_non_hcall_termination_requires_explicit_host_binding() {
    let words = [addi(17, 0, 0), 0x73, rv32_verify::LLVM_ABORT_SENTINEL];
    let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let executable = [ExecutableRegion {
        address: 0,
        bytes: &bytes,
        memory_size: bytes.len() as u32,
    }];
    let input = ModuleInput {
        executable: &executable,
        readonly: &[],
        entries: &[0],
        declared_stack: 16,
    };
    assert!(matches!(
        analyze_module(input),
        Err(ModuleError::UnsupportedEcall { pc: 4 })
    ));
    assert!(matches!(
        analyze_kernel_closure(input, &[], None, KernelHostProfile::Unbound),
        Err(ModuleError::UnsupportedEcall { pc: 4 })
    ));
    let result =
        analyze_kernel_closure(input, &[], None, KernelHostProfile::StableV1Production).unwrap();
    assert_eq!(result.analysis.transfer_steps, 2);
    // Being in Kernel mode does not make assigned HCALLs terminal.
    let words = [0x8300_08b7, addi(17, 17, 1), 0x73, RET];
    let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let executable = [ExecutableRegion {
        address: 0,
        bytes: &bytes,
        memory_size: bytes.len() as u32,
    }];
    assert!(matches!(
        analyze_kernel_closure(
            ModuleInput {
                executable: &executable,
                ..input
            },
            &[],
            None,
            KernelHostProfile::StableV1Production
        ),
        Err(ModuleError::UnsupportedEcall { pc: 8 })
    ));
}

#[test]
fn kernel_closure_keeps_unknown_globals_and_member_permissions_separate() {
    let run = |words: &[u32], writable: &[KernelWritableRegion]| {
        let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        analyze_kernel_closure(
            ModuleInput {
                executable: &[ExecutableRegion {
                    address: 0,
                    bytes: &bytes,
                    memory_size: bytes.len() as u32,
                }],
                readonly: &[],
                entries: &[0],
                declared_stack: 1024,
            },
            writable,
            None,
            KernelHostProfile::Unbound,
        )
    };
    let writable = [KernelWritableRegion {
        address: 1024,
        memory_size: 16,
    }];
    // Unreachable unrelated Kernel instructions do not become proof roots.
    let result = run(&[RET, 0xffff_ffff], &[]).unwrap();
    assert_eq!(result.analysis.scan.instructions, 1);
    assert!(matches!(
        analyze(&[RET, 0xffff_ffff], &[0], &[], 16),
        Err(ModuleError::Code(_))
    ));
    assert!(matches!(
        run(&[0xffff_ffff], &[]),
        Err(ModuleError::Code(_))
    ));
    let store_global = [addi(10, 0, 1024), store(0, 10, 0, 2), RET];
    assert!(run(&store_global, &writable).is_ok());
    assert!(matches!(
        run(&store_global, &[]),
        Err(ModuleError::UnsupportedMemory { .. })
    ));
    assert!(matches!(
        analyze(&store_global, &[0], &[], 16),
        Err(ModuleError::UnsupportedMemory { .. })
    ));
    assert!(matches!(
        run(&[addi(10, 0, 1040), store(0, 10, 0, 2), RET], &writable),
        Err(ModuleError::UnsupportedMemory { .. })
    ));
    assert!(matches!(
        run(&[store(0, 10, 0, 2), RET], &writable),
        Err(ModuleError::UnsupportedMemory { .. })
    ));
    assert!(matches!(
        run(
            &[RET],
            &[KernelWritableRegion {
                address: 0,
                memory_size: 4
            }]
        ),
        Err(ModuleError::Layout)
    ));
    // A previously stored number is NOT a trusted global target invariant.
    assert!(matches!(
        run(
            &[
                addi(10, 0, 1024),
                store(0, 10, 0, 2),
                i(3, 5, 2, 10, 0),
                i(0x67, 0, 0, 5, 0)
            ],
            &writable
        ),
        Err(ModuleError::UnknownTarget { .. })
    ));
    // Even a statically untaken branch must have a valid structural target.
    assert!(matches!(
        run(&[0x0000_1463, RET, 0], &[]),
        Err(ModuleError::Code(
            rv32_verify::VerificationError::DirectEdge { .. }
        ))
    ));
}

fn contracted(
    words: &[u32],
    regions: &[EntryRegion],
    host_hcalls: &[u32],
) -> Result<ModuleAnalysis, ModuleError> {
    contracted_constants(words, regions, host_hcalls, &[])
}

fn contracted_constants(
    words: &[u32],
    regions: &[EntryRegion],
    host_hcalls: &[u32],
    constants: &[EntryBytes<'_>],
) -> Result<ModuleAnalysis, ModuleError> {
    let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    compare_coverage_analysis(|| {
        analyze_with_entry_contract(
            ModuleInput {
                executable: &[ExecutableRegion {
                    address: 0,
                    bytes: &bytes,
                    memory_size: bytes.len() as u32,
                }],
                readonly: &[],
                entries: &[0],
                declared_stack: 1024,
            },
            Some(EntryContract {
                entry: 0,
                regions,
                host_hcalls,
                lengths: &[],
                stable_v1_host: false,
                function_user_buffers: false,
                constants,
            }),
        )
    })
}

#[test]
fn alternate_link_outline_preserves_caller_return_discipline() {
    let jr_t0 = i(0x67, 0, 0, 5, 0);
    assert!(analyze(&[jal(5, 8), RET, jr_t0], &[0], &[], 16).is_ok());
    // A numeric value equal to the continuation is not the dynamic token.
    assert!(matches!(
        analyze(&[jal(5, 8), RET, addi(5, 0, 4), jr_t0], &[0], &[], 16),
        Err(ModuleError::Return { .. })
    ));
    // The t0-linked outline can change scratch registers, but caller RA
    // corruption is propagated and rejected at the enclosing ABI return.
    assert!(matches!(
        analyze(&[jal(5, 8), RET, addi(1, 0, 4), jr_t0], &[0], &[], 16),
        Err(ModuleError::Return { .. })
    ));
    assert!(matches!(
        analyze(&[jal(6, 8), RET, jr_t0], &[0], &[], 16),
        Err(ModuleError::UnsupportedLinkRegister { .. })
    ));
    let words = [
        addi(2, 2, -16),
        store(8, 2, 12, 2),
        jal(5, 16),
        i(3, 8, 2, 2, 12),
        addi(2, 2, 16),
        RET,
        addi(8, 0, 7),
        jr_t0,
    ];
    assert!(analyze(&words, &[0], &[], 16).is_ok());
}

#[test]
fn pic_root_hints_do_not_replace_indirect_target_provenance() {
    let words = [
        addi(2, 2, -16),
        store(1, 2, 12, 2),
        (1 << 7) | 0x17,
        i(0x67, 1, 0, 1, 20),
        i(3, 1, 2, 2, 12),
        addi(2, 2, 16),
        RET,
        RET,
    ];
    let code: BTreeMap<_, _> = words
        .iter()
        .enumerate()
        .map(|(n, &w)| (n as u32 * 4, w))
        .collect();
    let mut roots = BTreeSet::from([0]);
    seed_pic_call_roots(&code, &mut roots);
    assert_eq!(roots, BTreeSet::from([0, 28]));
    let good = analyze(&words, &[0], &[], 16).unwrap();
    assert!(
        good.calls
            .iter()
            .any(|edge| edge.pc == 12 && edge.target == 28)
    );
    // Entering at the second instruction lacks the AUIPC precondition. The hint cannot give an unknown ra a numeric
    // target.
    assert!(matches!(
        analyze(&words, &[12], &[], 16),
        Err(ModuleError::UnknownTarget { pc: 12 })
    ));
    assert!(analyze(&words, &[0, 12], &[], 16).is_err());
    let mut mismatch = code.clone();
    mismatch.insert(8, (6 << 7) | 0x17);
    let mut roots = BTreeSet::from([0]);
    seed_pic_call_roots(&mismatch, &mut roots);
    assert_eq!(roots, BTreeSet::from([0]));
    // Add the high 20 and signed low 12 bits using RV32 address arithmetic. Adjacent instructions alone prove
    // nothing.
    let mut negative = code.clone();
    negative.insert(8, (1 << 12) | (1 << 7) | 0x17);
    negative.insert(12, i(0x67, 5, 0, 1, -4));
    negative.insert(4100, RET);
    let mut roots = BTreeSet::from([0]);
    seed_pic_call_roots(&negative, &mut roots);
    assert!(roots.contains(&4100));
    // The executed path skips the adjacent AUIPC and proves a different target. The hint must neither invent a call
    // edge to 40 nor miss target 48, which still undergoes discovery and recomputation.
    let alternate = [
        addi(2, 2, -16),
        store(1, 2, 12, 2),
        addi(1, 0, 24),
        jal(0, 8),
        (1 << 7) | 0x17,
        i(0x67, 1, 0, 1, 24),
        i(3, 1, 2, 2, 12),
        addi(2, 2, 16),
        RET,
        NOP,
        RET,
        NOP,
        RET,
    ];
    let actual = analyze(&alternate, &[0], &[], 16).unwrap();
    assert!(
        actual
            .calls
            .iter()
            .any(|edge| edge.pc == 20 && edge.target == 48)
    );
    assert!(!actual.calls.iter().any(|edge| edge.target == 40));
}

#[test]
fn alternate_link_prologue_keeps_stack_delta_and_caller_obligations() {
    let jr_t0 = i(0x67, 0, 0, 5, 0);
    let words = [
        addi(2, 2, -16),
        store(1, 2, 12, 2),
        jal(5, 20),
        addi(2, 2, 16),
        i(3, 1, 2, 2, 12),
        addi(2, 2, 16),
        RET,
        addi(2, 2, -16),
        store(1, 2, 12, 2),
        jr_t0,
    ];
    let proof = analyze(&words, &[0], &[], 32).unwrap();
    assert_eq!(
        proof
            .functions
            .iter()
            .find(|f| f.entry == 0)
            .unwrap()
            .peak_stack,
        32
    );
    assert!(matches!(
        analyze(&words, &[0], &[], 31),
        Err(ModuleError::Budget { .. })
    ));
    let mut bad = words;
    bad[3] = NOP; // The shared prologue has not restored the frame it allocated for the caller.
    assert!(analyze(&bad, &[0], &[], 32).is_err());
    bad = words;
    bad[8] = addi(5, 0, 12); // A numerically identical address cannot stand in for a return token.
    assert!(matches!(
        analyze(&bad, &[0], &[], 32),
        Err(ModuleError::Return { .. })
    ));
    bad = words;
    bad[8] = store(0, 2, 28, 2); // Propagate an overwritten caller-saved ra to the enclosing return.
    assert!(matches!(
        analyze(&bad, &[0], &[], 32),
        Err(ModuleError::Return { .. })
    ));
    bad = words;
    bad[7] = addi(2, 2, 16); // Never free a preexisting caller frame.
    assert!(analyze(&bad, &[0], &[], 32).is_err());
    bad = words;
    bad[2] = jal(1, 20); // An ordinary ra function cannot inherit the t0 prologue rules.
    bad[9] = RET;
    assert!(matches!(
        analyze(&bad, &[0], &[], 32),
        Err(ModuleError::Return { .. })
    ));
    // Indirect and fall-through tail calls still require restoration of the original stack. Allocated frames cannot
    // count as zero retained stack.
    let tail = [jal(5, 8), RET, addi(2, 2, -16), jal(0, 4), jr_t0];
    assert!(analyze(&tail, &[0, 16], &[], 32).is_err());
}

#[test]
fn immutable_source_bytes_survive_copy_but_not_unknown_partial_overwrite() {
    let mut words = vec![addi(2, 2, -16)];
    for byte in 0..4 {
        words.push(i(3, 6, 4, 10, byte));
        words.push(store(6, 2, byte, 0));
    }
    words.extend([i(3, 5, 2, 2, 0), addi(2, 2, 16), i(0x67, 0, 0, 5, 0), RET]);
    let regions = [EntryRegion {
        register: 10,
        bytes: 4,
        writable: false,
    }];
    let target = 48u32.to_le_bytes();
    let constants = [EntryBytes {
        region: 0,
        offset: 0,
        bytes: &target,
    }];
    assert!(contracted_constants(&words, &regions, &[], &constants).is_ok());
    assert!(matches!(
        contracted(&words, &regions, &[]),
        Err(ModuleError::UnknownTarget { .. })
    ));
    words[1] = addi(6, 11, 0); // unknown byte replacement erases old fact
    assert!(matches!(
        contracted_constants(&words, &regions, &[], &constants),
        Err(ModuleError::UnknownTarget { .. })
    ));
    let writable = [EntryRegion {
        writable: true,
        ..regions[0]
    }];
    assert!(matches!(
        contracted_constants(&words, &writable, &[], &constants),
        Err(ModuleError::Layout)
    ));
}

#[test]
fn entry_regions_require_actual_bounds_permissions_and_no_callee_inheritance() {
    let regions = [
        EntryRegion {
            register: 10,
            bytes: 52,
            writable: false,
        },
        EntryRegion {
            register: 11,
            bytes: 12,
            writable: true,
        },
    ];
    assert!(contracted(&[store(0, 11, 8, 2), RET], &regions, &[]).is_ok());
    for instruction in [
        store(0, 10, 0, 2),
        store(0, 11, 12, 2),
        store(0, 11, -4, 2),
        store(0, 12, 0, 2),
    ] {
        assert!(matches!(
            contracted(&[instruction, RET], &regions, &[]),
            Err(ModuleError::UnsupportedMemory { .. })
        ));
    }
    // Loaded external words are data, not trusted pointers or target entries.
    assert!(
        contracted(
            &[i(3, 12, 2, 10, 0), store(0, 12, 0, 2), RET],
            &regions,
            &[]
        )
        .is_err()
    );
    // Proven arguments propagate; overwritten arguments do not acquire the
    // root's ABI premises merely because a callee uses the same register.
    assert!(contracted(&[jal(1, 8), 0, store(0, 11, 0, 2), RET], &regions, &[]).is_ok());
    assert!(matches!(
        contracted(
            &[addi(11, 0, 0), jal(1, 8), 0, store(0, 11, 0, 2), RET],
            &regions,
            &[]
        ),
        Err(ModuleError::UnsupportedMemory { .. })
    ));
    // Even a local caller of the externally contracted root needs argument
    // substitution; a root-local self-call is rejected (also recursive).
    assert!(contracted(&[jal(1, 0), 0], &regions, &[]).is_err());
}

#[test]
fn host_sha256_short_capacity_preserves_saved_return_and_unknown_output() {
    for capacity in [0, 1, 31] {
        for output in [addi(12, 2, 44), addi(12, 10, 0)] {
            let words = [
                addi(2, 2, -48),
                store(1, 2, 44, 2),
                output,
                addi(13, 0, capacity),
                0x830008b7,
                addi(17, 17, 1),
                0x73,
                i(3, 1, 2, 2, 44),
                addi(2, 2, 48),
                RET,
            ];
            let proof = contracted(&words, &[], &[HOST_SHA256]).unwrap();
            assert_eq!(proof.required_hcalls, vec![HOST_SHA256]);
            assert_eq!(proof.functions[0].peak_stack, 48);
            let mut writable = words;
            writable[3] = addi(13, 0, 32);
            assert!(contracted(&writable, &[], &[HOST_SHA256]).is_err());
        }
    }
}

fn function_host_contract(
    words: &[u32],
    user_buffers: bool,
) -> Result<ModuleAnalysis, ModuleError> {
    let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let regions = [
        EntryRegion {
            register: 10,
            bytes: 0,
            writable: false,
        },
        EntryRegion {
            register: 12,
            bytes: 0,
            writable: true,
        },
    ];
    let lengths = [
        EntryLength {
            register: 11,
            region: 0,
        },
        EntryLength {
            register: 13,
            region: 1,
        },
    ];
    analyze_with_entry_contracts(
        ModuleInput {
            executable: &[ExecutableRegion {
                address: 0,
                bytes: &bytes,
                memory_size: bytes.len() as u32,
            }],
            readonly: &[],
            entries: &[0],
            declared_stack: 64,
        },
        &[EntryContract {
            entry: 0,
            regions: &regions,
            lengths: &lengths,
            host_hcalls: &[HOST_SHA256],
            stable_v1_host: true,
            function_user_buffers: user_buffers,
            constants: &[],
        }],
    )
}

fn guarded_function_hcall(id: u32, output_offset: i32) -> [u32; 8] {
    [
        addi(5, 0, 32),
        // bltu a3,t0,+24 returns if actual capacity is insufficient.
        (branch(24) & !(31 << 15)) | (13 << 15) | (5 << 20) | (6 << 12),
        addi(12, 12, output_offset),
        (id & 0xfffff000) | (17 << 7) | 0x37,
        addi(17, 17, (id & 0xfff) as i32),
        0x73,
        RET,
        RET,
    ]
}

#[test]
fn function_sha256_requires_nonempty_user_buffer_provenance() {
    for offset in [0, 1, 31] {
        let words = guarded_function_hcall(HOST_SHA256, offset);
        assert!(function_host_contract(&words, true).is_ok());
        if offset != 0 {
            assert!(function_host_contract(&words, false).is_err());
        }
    }
    for offset in [-1, 32, 1024] {
        assert!(
            function_host_contract(&guarded_function_hcall(HOST_SHA256, offset), true).is_err()
        );
    }
    let mut words = guarded_function_hcall(HOST_SHA256, 1);
    words[1] = NOP; // A zero-length pointer acquires no USER provenance.
    assert!(function_host_contract(&words, true).is_err());
    words = guarded_function_hcall(HOST_SHA256, 1);
    words[2] = addi(12, 14, 0); // An arbitrary register may point to the saved return address.
    assert!(function_host_contract(&words, true).is_err());
}

#[test]
fn function_forbidden_services_require_positive_user_output_length() {
    for id in [0x81000001, 0x82000001, 0x84000001] {
        let mut words = guarded_function_hcall(id, 0);
        assert!(
            function_host_contract(&words, true)
                .unwrap()
                .required_hcalls
                .is_empty()
        );
        assert!(function_host_contract(&words, false).is_err());
        words[1] = NOP;
        assert!(function_host_contract(&words, true).is_err());
        words = guarded_function_hcall(id, 0);
        words[2] = addi(13, 0, 0); // An empty range cannot prove that kernel-only validation will fail.
        assert!(function_host_contract(&words, true).is_err());
    }
    // CONTEXT has its own validation and commit protocol.
    assert!(function_host_contract(&guarded_function_hcall(0x80000001, 0), true).is_err());
}

#[test]
fn function_sha256_dynamic_capacity_still_invalidates_stack_returns() {
    let words = [
        addi(2, 2, -48),
        store(1, 2, 44, 2),
        addi(12, 2, 16),
        0x830008b7,
        addi(17, 17, 1),
        0x73,
        i(3, 1, 2, 2, 44),
        addi(2, 2, 48),
        RET,
    ];
    assert!(matches!(
        function_host_contract(&words, true),
        Err(ModuleError::Return { .. }) | Err(ModuleError::UnknownTarget { .. })
    ));
}

#[test]
fn function_hcall_union_checks_every_service_and_keeps_returning_paths() {
    let mut words = [
        addi(5, 0, 32),
        (branch(32) & !(31 << 15)) | (13 << 15) | (5 << 20) | (6 << 12),
        i(0x13, 6, 7, 14, 3), // Mask an unknown input with 3 and enumerate all four services.
        i(0x13, 6, 1, 6, 24),
        0x810008b7,
        (6 << 20) | (17 << 15) | (17 << 7) | 0x33,
        addi(17, 17, 1),
        0x73,
        RET,
        RET,
    ];
    assert_eq!(
        function_host_contract(&words, true)
            .unwrap()
            .required_hcalls,
        vec![HOST_SHA256]
    );
    words[4] = 0x800008b7; // One path leads to CONTEXT. Proofs for the other paths cannot authorize it.
    assert!(matches!(
        function_host_contract(&words, true),
        Err(ModuleError::UnsupportedEcall { .. })
    ));
    words[4] = 0x810008b7;
    words[8] = addi(1, 0, 0); // The SHA256 return path must still prove the return token.
    assert!(matches!(
        function_host_contract(&words, true),
        Err(ModuleError::Return { .. })
    ));
}

#[test]
fn host_sha256_has_explicit_memory_effect_and_no_guest_stack_charge() {
    let mut words = [
        addi(2, 2, -48),
        store(1, 2, 44, 2),
        addi(12, 2, 0),
        addi(13, 0, 32),
        0x830008b7, // lui a7, 0x83000
        addi(17, 17, 1),
        0x73,
        i(3, 1, 2, 2, 44),
        addi(2, 2, 48),
        RET,
    ];
    let proof = contracted(&words, &[], &[HOST_SHA256]).unwrap();
    assert_eq!(proof.required_hcalls, vec![HOST_SHA256]);
    assert_eq!(proof.functions[0].peak_stack, 48);
    assert!(matches!(
        contracted(&words, &[], &[]),
        Err(ModuleError::UnsupportedEcall { .. })
    ));
    words[2] = addi(12, 2, 16); // output destroys saved return address
    assert!(matches!(
        contracted(&words, &[], &[HOST_SHA256]),
        Err(ModuleError::Return { .. }) | Err(ModuleError::UnknownTarget { .. })
    ));
    words[2] = addi(12, 10, 0); // unknown output can alias caller's frame
    assert!(matches!(
        contracted(&words, &[], &[HOST_SHA256]),
        Err(ModuleError::UnsupportedMemory { .. })
    ));
    words[2] = addi(12, 2, 0);
    words[5] = addi(17, 17, 2); // no family-range whitelist
    assert!(matches!(
        contracted(&words, &[], &[HOST_SHA256]),
        Err(ModuleError::UnsupportedEcall { .. })
    ));
}

#[test]
fn compiler_copy_loop_carries_arguments_and_invalidates_caller_slots() {
    // The loop words are the actual merkle_verify final ELF's memcpy body,
    // including its end-pointer comparison. No symbol name enters analysis.
    let mut words = vec![
        addi(2, 2, -48),
        store(1, 2, 44, 2),
        addi(11, 10, 0),
        addi(10, 2, 0),
        addi(12, 0, 32),
        jal(1, 20),
        i(3, 1, 2, 2, 44),
        addi(2, 2, 48),
        RET,
        0,
        0x02060063,
        0x00c58633,
        0x00050693,
        0x0005c703,
        0x00158593,
        0x00e68023,
        0x00168693,
        0xfec598e3,
        RET,
    ];
    let regions = [EntryRegion {
        register: 10,
        bytes: 64,
        writable: false,
    }];
    let result = contracted(&words, &regions, &[]).unwrap();
    assert_eq!(result.functions[0].peak_stack, 48);
    words[4] = addi(12, 0, 48); // callee overwrites caller RA at +44
    assert!(contracted(&words, &regions, &[]).is_err());
    words[4] = addi(12, 0, 49); // callee crosses the whole caller allocation
    assert!(matches!(
        contracted(&words, &regions, &[]),
        Err(ModuleError::Stack { .. })
    ));
    words[4] = addi(12, 0, 32);
    words[15] = store(14, 13, 44, 0); // shifted destination is not a copy proof
    assert!(contracted(&words, &regions, &[]).is_err());
    // Actual argument_constraint_guard's counter-decrement compiler variant.
    words[10..].copy_from_slice(&[
        0x00050693, 0x00060e63, 0x0005c703, 0x00158593, 0x00e68023, 0x00168693, 0xfff60613,
        0xfe0616e3, RET,
    ]);
    assert!(contracted(&words, &regions, &[]).is_ok());
    // Its memset uses the same bounded counter but a byte value, not a source
    // pointer. Again, only the machine code is used to establish effects.
    words.truncate(10);
    words.extend([
        0x00050693, 0x00060a63, 0x00b68023, 0x00168693, 0xfff60613, 0xfe061ae3, RET,
    ]);
    assert!(contracted(&words, &regions, &[]).is_ok());
}
fn i(op: u32, rd: u32, f3: u32, rs: u32, imm: i32) -> u32 {
    ((imm as u32 & 0xfff) << 20) | rs << 15 | f3 << 12 | rd << 7 | op
}
fn addi(rd: u32, rs: u32, imm: i32) -> u32 {
    i(0x13, rd, 0, rs, imm)
}
fn store(rs: u32, base: u32, offset: i32, f3: u32) -> u32 {
    let n = offset as u32 & 0xfff;
    (n >> 5) << 25 | rs << 20 | base << 15 | f3 << 12 | (n & 31) << 7 | 0x23
}
fn jal(rd: u32, offset: i32) -> u32 {
    let n = offset as u32;
    ((n >> 20) & 1) << 31
        | ((n >> 1) & 0x3ff) << 21
        | ((n >> 11) & 1) << 20
        | ((n >> 12) & 0xff) << 12
        | rd << 7
        | 0x6f
}
fn branch(offset: i32) -> u32 {
    let n = offset as u32;
    ((n >> 12) & 1) << 31
        | ((n >> 5) & 0x3f) << 25
        | 10 << 15
        | ((n >> 1) & 15) << 8
        | ((n >> 11) & 1) << 7
        | 0x63
}
fn analyze(
    words: &[u32],
    entries: &[u32],
    readonly: &[ReadOnlyRegion<'_>],
    budget: u32,
) -> Result<ModuleAnalysis, ModuleError> {
    let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    compare_coverage_analysis(|| {
        analyze_module(ModuleInput {
            executable: &[ExecutableRegion {
                address: 0,
                bytes: &bytes,
                memory_size: bytes.len() as u32,
            }],
            readonly,
            entries,
            declared_stack: budget,
        })
    })
}

#[test]
fn frames_calls_returns_and_callsite_peak() {
    assert_eq!(
        analyze(&[RET], &[0], &[], 16).unwrap().functions[0].peak_stack,
        0
    );
    let words = [
        addi(2, 2, -16),
        store(1, 2, 12, 2),
        jal(1, 20),
        i(3, 1, 2, 2, 12),
        addi(2, 2, 16),
        RET,
        0,
        addi(2, 2, -32),
        addi(2, 2, 32),
        RET,
    ];
    let result = analyze(&words, &[0], &[], 48).unwrap();
    assert_eq!(result.functions.len(), 2);
    assert_eq!(result.functions[0].peak_stack, 48);
    assert_eq!(result.calls[0].retained_stack, 16);
    assert!(matches!(
        analyze(&words, &[0], &[], 47),
        Err(ModuleError::Budget { required: 48, .. })
    ));
    let mut bad = words;
    bad[3] = addi(1, 0, 20); // A numeric return-site address is not the dynamic caller's return token.
    let actual = analyze(&bad, &[0], &[], 48);
    assert!(
        matches!(actual, Err(ModuleError::Return { .. })),
        "actual={actual:?}"
    );
    bad = words;
    bad[8] = addi(2, 2, 16);
    assert!(matches!(
        analyze(&bad, &[0], &[], 48),
        Err(ModuleError::Return { .. })
    ));
    // Take the maximum for a tail call after releasing the frame, without adding both frames.
    let tail = [
        addi(2, 2, -16),
        addi(2, 2, 16),
        jal(0, 4),
        addi(2, 2, -32),
        addi(2, 2, 32),
        RET,
    ];
    assert_eq!(
        analyze(&tail, &[0, 12], &[], 32).unwrap().functions[0].peak_stack,
        32
    );
}

#[test]
fn pic_provenance_survives_distance_but_not_overwrite_or_alternate_entry() {
    let mut words = vec![addi(2, 2, -16), store(1, 2, 12, 2), 0x297]; // auipc t0,0
    words.extend([NOP; 14]);
    let call = words.len();
    words.extend([0, i(3, 1, 2, 2, 12), addi(2, 2, 16), RET]);
    let target = words.len() as u32 * 4;
    words[call] = i(0x67, 1, 0, 5, target as i32 - 8);
    words.push(RET);
    assert!(analyze(&words, &[0], &[], 16).is_ok());
    let mut overwritten = words.clone();
    overwritten[call - 1] = addi(5, 10, 0);
    assert!(matches!(
        analyze(&overwritten, &[0], &[], 16),
        Err(ModuleError::UnknownTarget { .. })
    ));
    assert!(matches!(
        analyze(&words, &[0, call as u32 * 4], &[], 16),
        Err(ModuleError::Return { .. }) | Err(ModuleError::UnknownTarget { .. })
    ));
    // When JALR has rd == rs1, read the old address before updating the link register.
    assert!(analyze(&[0x97, i(0x67, 1, 0, 1, 12), 0, RET], &[0], &[], 16).is_ok());
    // At a two-block join one predecessor overwrites the target. The nearest AUIPC alone is insufficient.
    let merged = [0x297, branch(8), addi(5, 10, 0), i(0x67, 0, 0, 5, 16), RET];
    assert!(matches!(
        analyze(&merged, &[0, 16], &[], 16),
        Err(ModuleError::UnknownTarget { .. })
    ));
    // A valid PIC call with rd == rs1 uses the old RA as its base, then restores the saved return token.
    let aliased_link = [
        addi(2, 2, -16),
        store(1, 2, 12, 2),
        0x97,
        i(0x67, 1, 0, 1, 20),
        i(3, 1, 2, 2, 12),
        addi(2, 2, 16),
        RET,
        RET,
    ];
    assert!(analyze(&aliased_link, &[0], &[], 16).is_ok());
    // PIC discovery at root 0 finds 32. Reclassify the previous local jump at root 28 as a tail call in the next
    // round.
    let discovered_tail = [
        addi(2, 2, -16),
        store(1, 2, 12, 2),
        0x297,
        i(0x67, 1, 0, 5, 24),
        i(3, 1, 2, 2, 12),
        addi(2, 2, 16),
        RET,
        jal(0, 4),
        RET,
    ];
    let result = analyze(&discovered_tail, &[0, 28], &[], 16).unwrap();
    assert!(
        result
            .calls
            .iter()
            .any(|edge| edge.caller == 28 && edge.target == 32 && edge.tail)
    );
}

#[test]
fn finite_readonly_table_requires_complete_provenance_and_in_bounds_targets() {
    let words = [
        i(0x13, 5, 7, 10, 1),
        i(0x13, 5, 1, 5, 2),
        0x1337,
        6 << 20 | 5 << 15 | 5 << 7 | 0x33,
        i(3, 5, 2, 5, 0),
        i(0x67, 0, 0, 5, 0),
        0,
        0,
        RET,
        RET,
    ];
    let table: Vec<_> = [32u32, 36].into_iter().flat_map(u32::to_le_bytes).collect();
    let ro = [ReadOnlyRegion {
        address: 0x1000,
        bytes: &table,
    }];
    let result = analyze(&words, &[0, 32, 36], &ro, 16).unwrap();
    assert_eq!(result.calls.len(), 2);
    let mut unknown = words;
    unknown[0] = addi(5, 10, 0);
    assert!(matches!(
        analyze(&unknown, &[0, 32, 36], &ro, 16),
        Err(ModuleError::UnknownTarget { .. })
    ));
    let short = [ReadOnlyRegion {
        address: 0x1000,
        bytes: &table[..4],
    }];
    assert!(matches!(
        analyze(&words, &[0, 32, 36], &short, 16),
        Err(ModuleError::UnknownTarget { .. })
    ));
    let bad: Vec<_> = [32u32, 0x1000]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    assert!(matches!(
        analyze(
            &words,
            &[0, 32, 36],
            &[ReadOnlyRegion {
                address: 0x1000,
                bytes: &bad
            }],
            16
        ),
        Err(ModuleError::Target { .. })
    ));
    assert!(matches!(
        analyze(
            &[RET],
            &[0],
            &[ReadOnlyRegion {
                address: 0,
                bytes: &table
            }],
            16
        ),
        Err(ModuleError::Layout)
    ));
}

#[test]
fn recursion_stack_cycles_and_unproven_memory_fail_closed() {
    let recursion = [
        addi(2, 2, -16),
        store(1, 2, 12, 2),
        jal(1, -8),
        i(3, 1, 2, 2, 12),
        addi(2, 2, 16),
        RET,
    ];
    assert!(matches!(
        analyze(&recursion, &[0], &[], 64),
        Err(ModuleError::Recursion { .. })
    ));
    let mut mutual = recursion.to_vec();
    mutual[2] = jal(1, 16); // The second function starts at 24.
    mutual.extend(recursion);
    mutual[8] = jal(1, -32);
    assert!(matches!(
        analyze(&mutual, &[0], &[], 64),
        Err(ModuleError::Recursion { .. })
    ));
    assert!(matches!(
        analyze(&[jal(0, 0)], &[0], &[], 16),
        Err(ModuleError::Recursion { .. })
    ));
    assert!(analyze(&[NOP, branch(0), RET], &[0], &[], 16).is_ok());
    let actual = analyze(&[addi(2, 2, -16), branch(-4), RET], &[0], &[], 64);
    assert!(
        matches!(actual, Err(ModuleError::Stack { .. })),
        "actual={actual:?}"
    );
    assert!(matches!(
        analyze(&[addi(2, 10, 0), RET], &[0], &[], 64),
        Err(ModuleError::Stack { .. })
    ));
    let alias = [
        addi(2, 2, -16),
        store(1, 2, 12, 2),
        store(0, 10, 0, 2),
        i(3, 1, 2, 2, 12),
        addi(2, 2, 16),
        RET,
    ];
    assert!(matches!(
        analyze(&alias, &[0], &[], 16),
        Err(ModuleError::UnsupportedMemory { .. })
    ));
    let mut partial = alias;
    partial[2] = store(0, 2, 13, 0);
    assert!(matches!(
        analyze(&partial, &[0], &[], 16),
        Err(ModuleError::UnknownTarget { .. }) | Err(ModuleError::Return { .. })
    ));
    assert!(matches!(
        analyze(&[0x73, RET], &[0], &[], 16),
        Err(ModuleError::UnsupportedEcall { .. })
    ));
    let borrowed_stack = [
        addi(2, 2, -16),
        store(1, 2, 12, 2),
        addi(10, 2, 0),
        jal(1, 16),
        i(3, 1, 2, 2, 12),
        addi(2, 2, 16),
        RET,
        store(0, 10, 12, 2),
        RET,
    ];
    assert!(matches!(
        analyze(&borrowed_stack, &[0], &[], 16),
        Err(ModuleError::Return { .. }) | Err(ModuleError::UnknownTarget { .. })
    ));
    for register in SAVED {
        assert!(matches!(
            analyze(&[addi(register as u32, 0, 0), RET], &[0], &[], 16),
            Err(ModuleError::Return { .. })
        ));
    }
}

#[test]
fn deterministic_limits_and_branch_merge() {
    assert!(matches!(
        analyze(&[RET], &[0], &[], 0),
        Err(ModuleError::Limit)
    ));
    assert!(matches!(
        analyze(&[RET], &vec![0; MAX_FUNCTIONS + 1], &[], 16),
        Err(ModuleError::Limit)
    ));
    assert!(matches!(
        analyze(&vec![RET; MAX_WORDS + 1], &[0], &[], 16),
        Err(ModuleError::Limit)
    ));
    let mut a = State::entry();
    let mut b = State::entry();
    a.registers[5] = Value::number(4);
    b.registers[5] = Value::number(8);
    assert!(a.join(&b, 0).unwrap());
    assert_eq!(a.registers[5].numbers(), Some(vec![4, 8]));
    b.registers[5] = Value::Unknown;
    a.join(&b, 0).unwrap();
    assert_eq!(a.registers[5], Value::Unknown);
    // Summary joins retain only facts valid on every exit, including byte
    // contents, capacity lower bounds and caller return-address slots.
    a.bytes.insert(-4, 0x12);
    a.minimum[0] = 32;
    a.slots.insert(-8, Value::atom(Atom::Return(0)));
    b.bytes.insert(-4, 0x34);
    b.minimum[0] = 1;
    b.slots.insert(-8, Value::Unknown);
    a.join(&b, 0).unwrap();
    assert!(!a.bytes.contains_key(&-4));
    assert!(!a.slots.contains_key(&-8));
    assert_eq!(a.minimum[0], 1);
    assert!(a.subsumes(&b));
    assert!(!b.subsumes(&a));
    let mut work = Work {
        steps: MAX_STEPS,
        enqueue_attempts: MAX_ENQUEUE_ATTEMPTS,
        ..Work::default()
    };
    assert_eq!(
        work.step(),
        Err(ModuleError::TransferLimit {
            entry: 0,
            steps: MAX_STEPS + 1,
            edges: 0,
            enqueue_attempts: MAX_ENQUEUE_ATTEMPTS,
            contexts: 0,
            leaf_cache_hits: 0,
            call_cache_hits: 0,
            functions: vec![],
        })
    );
    assert_eq!(
        work.attempt(),
        Err(ModuleError::TransferLimit {
            entry: 0,
            steps: MAX_STEPS + 1,
            edges: 0,
            enqueue_attempts: MAX_ENQUEUE_ATTEMPTS + 1,
            contexts: 0,
            leaf_cache_hits: 0,
            call_cache_hits: 0,
            functions: vec![],
        })
    );
    let mut states = (0..MAX_STATES)
        .map(|i| (i, (i as u32 * 4, State::entry())))
        .collect();
    let mut queue = VecDeque::new();
    let mut work = Work {
        states: MAX_STATES,
        live_state_units: MAX_STATES,
        ..Work::default()
    };
    assert!(matches!(
        enqueue(
            None,
            MAX_STATES as u32 * 4,
            State::entry(),
            &mut states,
            &mut queue,
            &mut work
        ),
        Err(ModuleError::StateLimit {
            states: MAX_STATES,
            ..
        })
    ));
}

#[test]
fn unknown_forward_exit_and_backward_jump_require_a_sound_loop_invariant() {
    // beqz a0,exit; srli a0,a0,1; j head; ret. Unknown input, not a finite
    // sample execution. Widened register values must still preserve return.
    assert!(
        analyze(
            &[NOP, branch(12), i(0x13, 10, 5, 10, 1), jal(0, -8), RET],
            &[0],
            &[],
            16
        )
        .is_ok()
    );
    let ra_write = [
        addi(2, 2, -16),
        store(1, 2, 12, 2),
        branch(16),
        store(0, 2, 12, 2),
        i(0x13, 10, 5, 10, 1),
        jal(0, -12),
        i(3, 1, 2, 2, 12),
        addi(2, 2, 16),
        RET,
    ];
    assert!(matches!(
        analyze(&ra_write, &[0], &[], 16),
        Err(ModuleError::Return { .. })
    ));
    let target_write = [
        addi(5, 0, 24),
        branch(16),
        addi(5, 11, 0),
        i(0x13, 10, 5, 10, 1),
        jal(0, -12),
        i(0x67, 0, 0, 5, 0),
        RET,
    ];
    assert!(matches!(
        analyze(&target_write, &[0], &[], 16),
        Err(ModuleError::UnknownTarget { .. })
    ));
}

#[test]
fn released_contexts_do_not_consume_live_budget_but_nested_states_do() {
    let calls = 200usize;
    let target = ((calls + 5) * 4) as i32;
    let mut words = vec![addi(2, 2, -16), store(1, 2, 12, 2)];
    for index in 0..calls {
        words.push(jal(1, target - ((index + 2) * 4) as i32));
    }
    words.extend([i(3, 1, 2, 2, 12), addi(2, 2, 16), RET]);
    words.extend(vec![NOP; 64]);
    words.push(RET);
    let result = analyze(&words, &[0], &[], 16).unwrap();
    assert_eq!(result.leaf_cache_hits, calls - 1);
    assert!(result.allocated_states < MAX_STATES);
    assert!(result.peak_state_units < MAX_STATES);

    // Distinct complete argument states cannot share a leaf proof. This
    // still exercises cumulative allocations beyond the resident-state cap.
    let target = ((calls * 2 + 5) * 4) as i32;
    let mut distinct = vec![addi(2, 2, -16), store(1, 2, 12, 2)];
    for index in 0..calls {
        distinct.push(addi(10, 0, index as i32));
        distinct.push(jal(1, target - (distinct.len() * 4) as i32));
    }
    distinct.extend([i(3, 1, 2, 2, 12), addi(2, 2, 16), RET]);
    distinct.extend(vec![NOP; 64]);
    distinct.push(RET);
    let result = analyze(&distinct, &[0], &[], 16).unwrap();
    assert_eq!(result.leaf_cache_hits, 0);
    assert!(result.allocated_states > MAX_STATES);
    assert!(result.peak_state_units < MAX_STATES);

    let mut nested = vec![addi(2, 2, -16), store(1, 2, 12, 2)];
    nested.extend(vec![NOP; 5000]);
    nested.extend([jal(1, 16), i(3, 1, 2, 2, 12), addi(2, 2, 16), RET]);
    nested.extend(vec![NOP; 4000]);
    nested.push(RET);
    assert!(matches!(
        analyze(&nested, &[0], &[], 16),
        Err(ModuleError::StateLimit {
            live_state_units: MAX_STATES,
            ..
        })
    ));
}

#[test]
fn covered_state_retirement_never_reuses_a_pending_queue_id() {
    let mut states = BTreeMap::new();
    let mut queue = VecDeque::new();
    let mut work = Work::default();
    let mut narrow = State::entry();
    narrow.registers[10] = Value::number(7);
    enqueue(None, 4, narrow, &mut states, &mut queue, &mut work).unwrap();
    let old = queue[0];
    enqueue(None, 4, State::entry(), &mut states, &mut queue, &mut work).unwrap();
    let new = queue[1];
    assert_ne!(old, new);
    assert!(!states.contains_key(&old));
    assert!(states.contains_key(&new));
    assert_eq!(work.states, 2);
    assert_eq!(work.live_state_units, 1);
    assert_eq!(queue.pop_front(), Some(old));
    assert_eq!(queue.pop_front(), Some(new));
    let mut wrong_sp = State::entry();
    wrong_sp.registers[2] = Value::atom(Atom::Stack(-16));
    assert!(matches!(
        enqueue(None, 4, wrong_sp, &mut states, &mut queue, &mut work),
        Err(ModuleError::Stack { pc: 4 })
    ));
}

#[test]
#[cfg(feature = "stable-v1")]
fn coverage_reference_replays_existing_admission_cases() {
    let cases: &[fn()] = &[
        multiple_entry_contracts_keep_permissions_and_leaf_summaries_separate,
        uncontracted_export_does_not_inherit_another_exports_host_profile,
        cfg_edges_attempts_and_retired_pending_ids_have_independent_bounds,
        dead_temporary_projection_uses_exact_sources_and_control_flow_barriers,
        dead_temporaries_across_diamonds_require_every_path_and_a_fixed_point,
        bounded_forward_joins_preserve_provenance_and_schedule_cover,
        module_join_precision_and_kernel_join_precision_share_sound_value_union,
        nonleaf_memo_preserves_complete_graph_stack_and_host_dependencies,
        cached_tail_closure_cannot_hide_a_cycle_from_final_scc_validation,
        nonleaf_results_keep_destructive_memory_effects_after_token_renaming,
        leaf_memo_renames_tokens_but_preserves_all_input_facts_and_budget,
        helper_set_proves_one_image_and_composes_every_called_helper,
        proved_helper_invalidates_caller_slots_and_charges_actual_guest_peak,
        small_unsigned_guards_preserve_dynamic_capacity_correlations,
        kernel_effect_observe_bounds_writes_and_has_no_guest_frame,
        production_kernel_non_hcall_termination_requires_explicit_host_binding,
        kernel_closure_keeps_unknown_globals_and_member_permissions_separate,
        alternate_link_outline_preserves_caller_return_discipline,
        pic_root_hints_do_not_replace_indirect_target_provenance,
        alternate_link_prologue_keeps_stack_delta_and_caller_obligations,
        immutable_source_bytes_survive_copy_but_not_unknown_partial_overwrite,
        entry_regions_require_actual_bounds_permissions_and_no_callee_inheritance,
        host_sha256_short_capacity_preserves_saved_return_and_unknown_output,
        function_sha256_requires_nonempty_user_buffer_provenance,
        function_forbidden_services_require_positive_user_output_length,
        function_sha256_dynamic_capacity_still_invalidates_stack_returns,
        function_hcall_union_checks_every_service_and_keeps_returning_paths,
        host_sha256_has_explicit_memory_effect_and_no_guest_stack_charge,
        compiler_copy_loop_carries_arguments_and_invalidates_caller_slots,
        frames_calls_returns_and_callsite_peak,
        pic_provenance_survives_distance_but_not_overwrite_or_alternate_entry,
        finite_readonly_table_requires_complete_provenance_and_in_bounds_targets,
        recursion_stack_cycles_and_unproven_memory_fail_closed,
        deterministic_limits_and_branch_merge,
        unknown_forward_exit_and_backward_jump_require_a_sound_loop_invariant,
        released_contexts_do_not_consume_live_budget_but_nested_states_do,
        covered_state_retirement_never_reuses_a_pending_queue_id,
    ];
    for case in cases {
        with_reference_coverage(case);
    }
    assert!(!reference_coverage_enabled());
}

fn coverage_values() -> Vec<Value> {
    let atoms = [
        Atom::Number(0),
        Atom::Number(u32::MAX),
        Atom::Stack(-4),
        Atom::Stack(0),
        Atom::External {
            region: 0,
            offset: 4,
        },
        Atom::Length(1),
        Atom::Return(0),
        Atom::Saved(1, 8),
    ];
    let mut values = vec![Value::Unknown];
    for when_true in [0, 1, 3, u8::MAX] {
        for when_false in [0, 1, 3, u8::MAX] {
            values.push(Value::Condition {
                when_true,
                when_false,
            });
        }
    }
    for mask in 0..(1 << atoms.len()) {
        values.push(Value::Set(
            atoms
                .iter()
                .enumerate()
                .filter(|(index, _)| mask & (1 << index) != 0)
                .map(|(_, atom)| *atom)
                .collect(),
        ));
    }
    for len in [MAX_VALUES - 1, MAX_VALUES, MAX_VALUES + 1] {
        let canonical: Vec<_> = (0..len).map(|n| Atom::Number(n as u32)).collect();
        values.push(Value::Set(canonical.clone()));
        values.push(Value::Set(canonical.iter().rev().copied().collect()));
        let mut duplicate = canonical;
        duplicate.push(Atom::Number(0));
        values.push(Value::Set(duplicate));
    }
    values
}

#[test]
fn coverage_value_predicate_matches_join_for_all_variants_and_set_boundaries() {
    let values = coverage_values();
    for left in &values {
        for right in &values {
            assert_eq!(
                left.covers(right),
                left.join(right) == *left,
                "left={left:?}, right={right:?}"
            );
        }
    }
    std::println!("COVERAGE_VALUE_PAIRS={}", values.len() * values.len());
}

#[test]
fn coverage_state_predicate_preserves_slots_bytes_and_capacity_bounds() {
    let values = coverage_values();
    let mut states = Vec::new();
    for (index, value) in values.iter().enumerate() {
        let mut state = State::entry();
        state.registers[10] = value.clone();
        if index % 3 != 0 {
            state.slots.insert(-4, value.clone());
        }
        if index % 4 == 0 {
            state.slots.insert(-8, Value::Unknown);
        }
        if index % 5 != 0 {
            state.bytes.insert(-12, (index % 256) as u8);
        }
        state.minimum[0] = (index % 4) as u32;
        state.maximum[0] = (index % 8 + 4) as u32;
        states.push(state);
    }
    for left in &states {
        for right in &states {
            assert_eq!(
                left.subsumes(right),
                with_reference_coverage(|| left.subsumes(right))
            );
        }
    }
    std::println!("COVERAGE_STATE_PAIRS={}", states.len() * states.len());
}

#[test]
fn coverage_reference_scope_restores_after_unwind() {
    let result = std::panic::catch_unwind(|| with_reference_coverage(|| panic!("test unwind")));
    assert!(result.is_err());
    assert!(!reference_coverage_enabled());
}

#[test]
#[cfg(feature = "stable-v1")]
fn coverage_reference_matches_role_and_kernel_proofs_and_errors() {
    for words in [vec![RET], vec![NOP, RET], vec![u32::MAX], vec![0x0006_8067]] {
        let bytes: Vec<_> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let executable = [ExecutableRegion {
            address: 0,
            bytes: &bytes,
            memory_size: bytes.len() as u32,
        }];
        let input = ModuleInput {
            executable: &executable,
            readonly: &[],
            entries: &[0],
            declared_stack: 16,
        };
        for role in [
            StableModuleRole::Policy,
            StableModuleRole::Security,
            StableModuleRole::Function,
            StableModuleRole::FunctionServices,
        ] {
            let _ = compare_coverage_analysis(|| analyze_stable_module(input, role, None));
        }
        for host in [
            KernelHostProfile::Unbound,
            KernelHostProfile::StableV1Production,
        ] {
            let _ = compare_coverage_analysis(|| analyze_kernel_closure(input, &[], None, host));
        }
    }
}

#[test]
#[cfg(feature = "stable-v1")]
fn coverage_reference_real_coin_source_final_image_and_rejections() {
    use sha2::Digest;
    let name = "typed-v2";
    let artifact = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/coin-typed-v2.txar"
    ));
    let expected_sha256 = "193104e14f7ad826498bc3bf6ed5c3aac0d34438007547858a3c58609595510f";
    let expected_steps = 30_896;
    let digest = sha2::Sha256::digest(artifact)
        .iter()
        .map(|byte| std::format!("{byte:02x}"))
        .collect::<std::string::String>();
    assert_eq!(digest, expected_sha256, "{name}");
    std::println!("COVERAGE_COIN_FIXTURE_SHA256={expected_sha256} fixture={name}");
    let a_word = |at| u32::from_le_bytes(artifact[at..at + 4].try_into().unwrap()) as usize;
    let elf = &artifact[a_word(28)..a_word(28) + a_word(32)];
    let word = |at| u32::from_le_bytes(elf[at..at + 4].try_into().unwrap()) as usize;
    let short = |at| u16::from_le_bytes(elf[at..at + 2].try_into().unwrap()) as usize;
    assert_eq!(&elf[..4], b"\x7fELF");
    let mut entries = Vec::new();
    let shoff = word(32);
    assert_eq!(short(46), 40);
    for index in 0..short(48) {
        let at = shoff + index * 40;
        if word(at + 4) != 11 {
            continue;
        }
        let names_at = shoff + word(at + 24) * 40;
        let names = &elf[word(names_at + 16)..word(names_at + 16) + word(names_at + 20)];
        assert_eq!(word(at + 36), 16);
        for row in elf[word(at + 16)..word(at + 16) + word(at + 20)].chunks_exact(16) {
            let offset = u32::from_le_bytes(row[..4].try_into().unwrap()) as usize;
            let name = names[offset..].split(|b| *b == 0).next().unwrap();
            if name.starts_with(b"tx_coin_") && row[14..16] != [0, 0] {
                entries.push(u32::from_le_bytes(row[4..8].try_into().unwrap()));
            }
        }
    }
    entries.sort_unstable();
    entries.dedup();
    assert_eq!(entries.len(), 10);
    let mut executable = Vec::new();
    let mut readonly = Vec::new();
    let mut segments = Vec::new();
    for index in 0..short(44) {
        let at = word(28) + index * 32;
        if word(at) != 1 || word(at + 20) == 0 {
            continue;
        }
        let offset = word(at + 4);
        let address = word(at + 8);
        let filesz = word(at + 16);
        let memsz = word(at + 20);
        let flags = word(at + 24);
        let bytes = &elf[offset..offset + filesz];
        assert_eq!(flags & 2, 0);
        segments.push((address, memsz, flags, bytes));
        if flags & 1 != 0 {
            executable.push(ExecutableRegion {
                address: address as u32,
                bytes,
                memory_size: memsz as u32,
            });
        } else {
            readonly.push(ReadOnlyRegion {
                address: address as u32,
                bytes,
            });
        }
    }
    let source = ModuleInput {
        executable: &executable,
        readonly: &readonly,
        entries: &entries,
        declared_stack: 1024,
    };
    let proof = compare_coverage_analysis(|| {
        analyze_stable_module(source, StableModuleRole::FunctionServices, None)
    })
    .unwrap();
    assert_eq!(proof.transfer_steps, expected_steps, "{name}");
    std::println!("COVERAGE_COIN_SOURCE={proof:?} fixture={name}");
    let length = segments
        .iter()
        .map(|(address, memsz, _, _)| address + memsz)
        .max()
        .unwrap();
    let mut image = vec![0; length];
    let mut pages = vec![false; (length + 4095) / 4096];
    for (address, memsz, flags, bytes) in segments {
        image[address..address + bytes.len()].copy_from_slice(bytes);
        if flags & 1 != 0 {
            pages[address / 4096..(address + memsz + 4095) / 4096].fill(true);
        }
    }
    let check_final = |image: &[u8], entries: &[u32], stack| {
        let mut executable = Vec::new();
        let mut readonly = Vec::new();
        let mut page = 0;
        while page < pages.len() {
            let first = page;
            if pages[page] {
                while page < pages.len() && pages[page] {
                    page += 1;
                }
                executable.push(ExecutableRegion {
                    address: (first * 4096) as u32,
                    bytes: &image[first * 4096..(page * 4096).min(image.len())],
                    memory_size: ((page - first) * 4096) as u32,
                });
            } else {
                page += 1;
                readonly.push(ReadOnlyRegion {
                    address: (first * 4096) as u32,
                    bytes: &image[first * 4096..(page * 4096).min(image.len())],
                });
            }
        }
        let input = ModuleInput {
            executable: &executable,
            readonly: &readonly,
            entries,
            declared_stack: stack,
        };
        compare_coverage_analysis(|| {
            analyze_stable_module(input, StableModuleRole::FunctionServices, None)
        })
    };
    let proof = check_final(&image, &entries, 1024).unwrap();
    assert_eq!(proof.transfer_steps, expected_steps, "{name}");
    std::println!("COVERAGE_COIN_FINAL={proof:?} fixture={name}");
    assert!(
        check_final(&image, &entries, 16).is_err(),
        "{name}: undersized stack"
    );
    let mut bad = image.clone();
    let secondary = entries[entries.len() - 1] as usize;
    bad[secondary..secondary + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(
        check_final(&bad, &entries, 1024).is_err(),
        "{name}: malformed secondary export"
    );
    let mut invalid_entries = entries.clone();
    invalid_entries.push(image.len() as u32 + 4);
    assert!(
        check_final(&image, &invalid_entries, 1024).is_err(),
        "{name}: out-of-bounds entry"
    );
}
