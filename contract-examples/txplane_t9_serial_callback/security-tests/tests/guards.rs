//! Execute the actual Rust guard ELFs through the existing VM instruction API.
//! This is an SDK/module component test, NOT a chain deployment/activation test.
use riscv32_vm::core::{
    BaseVM, BaseVMImpl, CallGateConfig, ExecutionStrategy, MemoryRange,
    elf_loader::{ElfParser, materialize_position_independent_module},
    memory_view::{MemoryBackendConfig, MemoryViewMetadata, bootstrap_identity_pages},
};
use txplane_abi::suite::stable_v1::{
    core::{PAGE_R, PAGE_W, PAGE_X, TXPLANE_ABI_V1},
    entry::KernelEntryConfigV1,
};
use txplane_security_sdk::typed;

const CODE: u32 = 0x1000;
const CONTROL: u32 = 0x12000;
const INPUT: u32 = 0x13000;
const CONFIG: u32 = 0x14000;
const CONFIG_REF: u32 = 4;
const HELPERS: u32 = 0x15000;
const OUTPUT: u32 = 0x16000;
const STACK: u32 = 0x22000;
// The fixture TXARs declare this stack budget, even though VM pages are larger.
const STACK_BYTES: u32 = 1024;
const RETURN: u32 = 0x10ffc;

#[test]
fn real_grant_shape_artifact_has_static_stack_proof() {
    let directory = std::env::var_os("T9_SECURITY_OUT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../security-modules/out")
        });
    let artifact = std::fs::read(directory.join("grant_shape_guard.txar"))
        .expect("build security modules first");
    txplane_kernel_module::module_analysis::analyze_security_artifact_with_helper(&artifact, None)
        .expect("GrantShape must satisfy the production static stack contract");
}

fn words(values: &[u32]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

fn packet(event: u32, payload: &[u8], extra: &[u8], config: &[u8]) -> Vec<u8> {
    let header = typed::SecurityHookInputHeaderV1 {
        event_kind: event,
        binding_id: 0,
        current_frame_id: typed::FRAME_ID_ROOT,
        scope_root_frame_id: typed::FRAME_ID_NONE,
        payload_offset: typed::SecurityHookInputHeaderV1::BYTE_LEN as u32,
        payload_length: payload.len() as u32,
        metadata_base: CONFIG,
        config_ref: if config.is_empty() { 0 } else { CONFIG_REF },
        config_length: config.len() as u32,
        total_length: (typed::SecurityHookInputHeaderV1::BYTE_LEN + payload.len() + extra.len())
            as u32,
        ..Default::default()
    };
    [header.to_le_bytes().as_slice(), payload, extra].concat()
}

fn run(module: &str, input: &[u8], config: &[u8]) -> (u32, Vec<u8>) {
    let directory = std::env::var_os("T9_SECURITY_OUT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../security-modules/out")
        });
    let bytes = std::fs::read(directory.join(format!("{module}.elf")))
        .expect("build security modules first");
    txplane_kernel_module::validate_suite4_module_elf(&bytes, &[]).unwrap();
    let (image, entry) =
        materialize_position_independent_module(&ElfParser::parse_data(&bytes).unwrap(), 0x10000)
            .unwrap();
    let mut vm = BaseVMImpl::new(
        "sdk-guard".into(),
        "1".into(),
        "typed Rust guard component test".into(),
        ExecutionStrategy::PerformanceOptimized,
        0x40000,
    );
    vm.get_state_mut()
        .memory_views
        .configure(MemoryBackendConfig {
            backend_page_count: 0x40,
            alloc_base_page: 0x40,
            alloc_limit_page: 0x40,
            user_arena_base: 0x30000,
            slot_span: 0x10000,
            max_slots: 1,
        });
    let views = &mut vm.get_state_mut().memory_views;
    bootstrap_identity_pages(views, CODE, 16, PAGE_R | PAGE_X, None).unwrap();
    views.mark_kernel_code(CODE, 16).unwrap();
    for (base, count, rights) in [
        (CONTROL, 1, PAGE_R | PAGE_W),
        (INPUT, 3, PAGE_R),
        (OUTPUT, 1, PAGE_R | PAGE_W),
        (0x20000, 2, PAGE_R | PAGE_W),
    ] {
        bootstrap_identity_pages(views, base, count, rights, None).unwrap();
        views.mark_kernel_only(base, count).unwrap();
    }
    let view = views
        .create_view(MemoryViewMetadata::kernel_boot())
        .unwrap();
    vm.get_state_mut().pc = CODE + entry;
    vm.enable_call_gate(CallGateConfig {
        kernel_entry: KernelEntryConfigV1 {
            abi_version: TXPLANE_ABI_V1,
            entry_pc: CODE + entry,
            stack_top: STACK,
            control_page_va: CONTROL,
        },
        initial_memory_view: view,
        user_slot_span: 0x10000,
        user_range: MemoryRange::new(0x30000, 0x40000),
        kernel_range: MemoryRange::new(0, 0x30000),
        initial_gas: 5_000_000,
    })
    .unwrap();
    let helpers = typed::SecurityModuleHelperTableV2::canonical();
    vm.get_state_mut().memory.write_bytes(CODE, &image).unwrap();
    vm.get_state_mut().memory.write_bytes(INPUT, input).unwrap();
    vm.get_state_mut()
        .memory
        .write_bytes(CONFIG + CONFIG_REF, config)
        .unwrap();
    vm.get_state_mut()
        .memory
        .write_bytes(HELPERS, &helpers.to_le_bytes())
        .unwrap();
    vm.get_state_mut()
        .memory
        .write_bytes(OUTPUT, &[0xa5; 8])
        .unwrap();
    for (register, value) in [
        (1, RETURN),
        (2, STACK),
        (10, INPUT),
        (11, OUTPUT),
        (12, HELPERS),
    ] {
        vm.get_state_mut().set_register(register, value);
    }
    for _ in 0..200_000 {
        if vm.get_state_mut().pc == RETURN {
            return (
                vm.get_state_mut().get_register(10),
                vm.get_state_mut().memory.read_bytes(OUTPUT, 8).unwrap(),
            );
        }
        if vm.get_state_mut().pc == typed::KERNEL_BASE + helpers.observe_effect_writes_offset {
            let output_ptr = vm.get_state_mut().get_register(10);
            let output_capacity = vm.get_state_mut().get_register(11);
            assert_eq!(output_capacity, 3, "unexpected Observe output capacity");
            vm.get_state_mut()
                .memory
                .write_bytes(output_ptr, &[0; 3])
                .unwrap();
            let return_pc = vm.get_state_mut().get_register(1);
            // RV32 returns the packed u64 as a0=status and a1=output length.
            vm.get_state_mut().set_register(10, 0);
            vm.get_state_mut().set_register(11, 3);
            vm.get_state_mut().pc = return_pc;
            continue;
        }
        let (instruction, compressed) = vm.get_state_mut().fetch_instruction().unwrap();
        // No fixture is allowed to replace the configured return with an ecall.
        assert_ne!(instruction, 0x73, "unexpected ecall in SDK guard");
        vm.execute_instruction(instruction, compressed).unwrap();
        let sp = vm.get_state_mut().get_register(2);
        assert!(
            (STACK - STACK_BYTES..=STACK).contains(&sp),
            "guard stack escaped: {sp:x}"
        );
    }
    panic!(
        "{module} did not return within instruction budget: pc={:#x}",
        vm.get_state_mut().pc
    );
}

fn decision(module: &str, input: &[u8], config: &[u8], allowed: bool) {
    let (status, output) = run(module, input, config);
    assert_eq!(status, 0, "unexpected ABI fault for {module}");
    assert_eq!(
        typed::decode_output(&output),
        Some(if allowed {
            typed::allow()
        } else {
            // Independent wire oracle: GrantShape must not masquerade as Topology.
            typed::deny(match module {
                "grant_shape_guard" => 78,
                "effect_commitment_guard" => 81,
                _ => 77,
            })
        })
    );
}

fn abi_fault(module: &str, input: &[u8], config: &[u8]) {
    let (status, output) = run(module, input, config);
    assert_eq!(
        status, 1,
        "malformed invocation reached the guard: {module}"
    );
    assert_eq!(output, [0xa5; 8], "ABI failure must leave output untouched");
}

fn input(rows: &[[u32; 4]], caller: u32, domain: u32, target: [u32; 3], config: &[u8]) -> Vec<u8> {
    let extra = words(&rows.iter().flatten().copied().collect::<Vec<_>>());
    let payload = typed::CallEnterPayloadV1 {
        source_domain_id: domain,
        caller_contract_handle: caller,
        callee_contract_handle: target[0],
        entry_id: target[1],
        destination_domain_id: target[2],
        ancestors_offset: if rows.is_empty() {
            0
        } else {
            (typed::SecurityHookInputHeaderV1::BYTE_LEN + typed::CallEnterPayloadV2::BYTE_LEN)
                as u32
        },
        ancestor_count: rows.len() as u32,
        ..Default::default()
    };
    packet(
        typed::SECURITY_EVENT_CALL_ENTER,
        &typed::CallEnterPayloadV2::new(payload).to_le_bytes(),
        &extra,
        config,
    )
}
const A: [u32; 4] = [0, 91, 10, 0];

#[test]
fn real_elf_grant_count_and_each_row_rights() {
    fn grant_input(rights: &[u32], config: &[u8]) -> Vec<u8> {
        let offset =
            typed::SecurityHookInputHeaderV1::BYTE_LEN + typed::CallEnterPayloadV2::BYTE_LEN;
        let payload = typed::CallEnterPayloadV1 {
            proposed_grants_offset: if rights.is_empty() { 0 } else { offset as u32 },
            proposed_grant_count: rights.len() as u32,
            ..Default::default()
        };
        let rows: Vec<u8> = rights
            .iter()
            .enumerate()
            .flat_map(|(i, rights)| {
                typed::ProposedGrantViewV2 {
                    grant: typed::ProposedGrantViewV1 {
                        object_id: 100 + i as u32,
                        rights: *rights,
                        ..Default::default()
                    },
                    object_type_id: 59011 + i as u32,
                }
                .to_le_bytes()
            })
            .collect();
        packet(
            typed::SECURITY_EVENT_CALL_ENTER,
            &typed::CallEnterPayloadV2::new(payload).to_le_bytes(),
            &rows,
            config,
        )
    }
    let config = words(&[1, 2, 3, 1]);
    for (rights, allow) in [
        (vec![3, 1], true),
        (vec![1, 1], true),
        (vec![3, 1, 1], false), // N05a: count only; all existing rows unchanged.
        (vec![3, 3], false),    // N05b: count/identity unchanged, row 1 escalates.
        (vec![4, 1], false),
        (vec![3, 0], false),
        (vec![3], false),
    ] {
        decision(
            "grant_shape_guard",
            &grant_input(&rights, &config),
            &config,
            allow,
        );
    }
    // Prove the first row is checked too, not just the callback input row.
    let read_only = words(&[1, 2, 1, 1]);
    decision(
        "grant_shape_guard",
        &grant_input(&[3, 1], &read_only),
        &read_only,
        false,
    );
    for config in [
        vec![],
        words(&[2, 2, 3, 1]),
        words(&[1, 2, 3]),
        words(&[1, 2, 3, 1, 0]),
        words(&[1, 33]),
    ] {
        decision(
            "grant_shape_guard",
            &grant_input(&[3, 1], &config),
            &config,
            false,
        );
    }
    let mut truncated = grant_input(&[3, 1], &config);
    truncated.truncate(truncated.len() - 4);
    // Keep envelope internally valid but make the declared rows exceed it.
    let mut header = typed::SecurityHookInputHeaderV1::from_le_bytes(
        &truncated[..typed::SecurityHookInputHeaderV1::BYTE_LEN],
    )
    .unwrap();
    header.total_length = truncated.len() as u32;
    truncated[..typed::SecurityHookInputHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
    abi_fault("grant_shape_guard", &truncated, &config);

    // Same authority rows; only the declared nominal type differs.
    for (second_type, expected) in [(59012, typed::allow()), (59013, typed::deny(80))] {
        let typed_config = words(&[2, 2, 59011, 3, second_type, 1]);
        let (status, output) = run(
            "grant_shape_guard",
            &grant_input(&[3, 1], &typed_config),
            &typed_config,
        );
        assert_eq!(status, 0);
        assert_eq!(typed::decode_output(&output), Some(expected));
    }
    // An old V2 invocation cannot masquerade as a typed V3 projection.
    let legacy = packet(
        typed::SECURITY_EVENT_CALL_ENTER,
        &typed::CallEnterPayloadV1::default().to_le_bytes(),
        &[],
        &config,
    );
    abi_fault("grant_shape_guard", &legacy, &config);
}

#[test]
fn real_elf_effect_commitment_checks_objects_operations_and_scoped_events() {
    fn effect_decision(input: &[u8], config: &[u8], expected_error: Option<u32>) {
        let (status, output) = run("effect_commitment_guard", input, config);
        assert_eq!(status, 0);
        assert_eq!(
            typed::decode_output(&output),
            Some(expected_error.map_or_else(typed::allow, typed::deny))
        );
    }

    fn effect_input(
        objects: &[(u32, u32)],
        event_sources: &[u32],
        scope_root_frame_id: u32,
        frame_parents: &[u32],
        config: &[u8],
    ) -> Vec<u8> {
        let materials: Vec<_> = objects
            .iter()
            .map(|(object_id, operation)| typed::effect::ObjectMaterialV1 {
                object_id: *object_id,
                operation: *operation,
                object_type_id: 59012,
                materialization_ref: 1,
                logical_length: 4,
                lifecycle_grant_id: typed::effect::INVALID_GRANT_ID,
                lifecycle_frame_id: typed::effect::INVALID_FRAME_ID,
                ..Default::default()
            })
            .collect();
        let events: Vec<_> = event_sources
            .iter()
            .map(|source_frame_id| typed::effect::EventMaterialV1 {
                source_frame_id: *source_frame_id,
                emitter_contract_handle: 1,
                event_type: 1,
                ..Default::default()
            })
            .collect();
        let mut stage = vec![0; 2048];
        let length = typed::effect::encode_effect_stage_into(
            &mut stage,
            &materials,
            &[],
            &events,
            typed::effect::RootResultMaterialV1::default(),
            &[],
        )
        .unwrap();
        stage.truncate(length as usize);
        let frame_history: Vec<u8> = frame_parents
            .iter()
            .flat_map(|parent_frame_id| {
                typed::FrameHistoryViewV1 {
                    parent_frame_id: *parent_frame_id,
                    domain_id: 91,
                    entry_contract_handle: 10,
                    entry_id: 0,
                    final_state: 1,
                }
                .to_le_bytes()
            })
            .collect();
        let fixed_end =
            typed::SecurityHookInputHeaderV1::BYTE_LEN + typed::TxEffectCheckPayloadV1::BYTE_LEN;
        let payload = typed::TxEffectCheckPayloadV1 {
            effect_material_offset: (fixed_end + frame_history.len()) as u32,
            effect_material_length: length,
            frame_history_offset: fixed_end as u32,
            frame_history_count: frame_parents.len() as u32,
            ..Default::default()
        };
        let extra = [frame_history, stage].concat();
        let mut input = packet(
            typed::SECURITY_EVENT_TX_EFFECT_CHECK,
            &payload.to_le_bytes(),
            &extra,
            config,
        );
        let mut header = typed::SecurityHookInputHeaderV1::from_le_bytes(
            &input[..typed::SecurityHookInputHeaderV1::BYTE_LEN],
        )
        .unwrap();
        header.scope_root_frame_id = scope_root_frame_id;
        input[..typed::SecurityHookInputHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        input
    }

    fn root_effect_input(objects: &[(u32, u32)], event_count: usize, config: &[u8]) -> Vec<u8> {
        effect_input(
            objects,
            &vec![typed::FRAME_ID_ROOT; event_count],
            typed::FRAME_ID_ROOT,
            &[typed::FRAME_ID_NONE],
            config,
        )
    }

    // V1: two allowed UPDATE rows and at most three events.
    let config = words(&[
        1,
        2,
        3,
        59001,
        typed::effect::LEDGER_UPDATE,
        59002,
        typed::effect::LEDGER_UPDATE,
    ]);
    for (objects, events, error) in [
        (vec![(59001, typed::effect::LEDGER_UPDATE)], 3, None),
        (
            vec![
                (59001, typed::effect::LEDGER_UPDATE),
                (59002, typed::effect::LEDGER_UPDATE),
            ],
            3,
            None,
        ),
        (
            vec![
                (59001, typed::effect::LEDGER_UPDATE),
                (59002, typed::effect::LEDGER_UPDATE),
                (59006, typed::effect::LEDGER_UPDATE),
            ],
            3,
            Some(83),
        ),
        (vec![(59001, typed::effect::LEDGER_UPDATE)], 4, Some(82)),
    ] {
        effect_decision(
            &root_effect_input(&objects, events, &config),
            &config,
            error,
        );
    }
    let wrong_operation_config = words(&[1, 1, 3, 59001, typed::effect::LEDGER_DELETE]);
    effect_decision(
        &root_effect_input(
            &[(59001, typed::effect::LEDGER_UPDATE)],
            3,
            &wrong_operation_config,
        ),
        &wrong_operation_config,
        Some(83),
    );
    for malformed in [
        vec![],
        words(&[2, 0, 0]),
        words(&[1, 1, 3, 59001]),
        words(&[1, 33, 3]),
    ] {
        effect_decision(&root_effect_input(&[], 0, &malformed), &malformed, Some(81));
    }

    // Event limits belong to the activated entry's call subtree. F1 and F2
    // are siblings and F3 is a child of F1.
    let one_event = words(&[1, 0, 1]);
    let parents = [typed::FRAME_ID_NONE, 0, 0, 1];
    effect_decision(
        &effect_input(&[], &[1, 2], 1, &parents, &one_event),
        &one_event,
        None,
    );
    effect_decision(
        &effect_input(&[], &[1, 3], 1, &parents, &one_event),
        &one_event,
        Some(82),
    );
    effect_decision(
        &effect_input(&[], &[1, 2], 0, &parents, &one_event),
        &one_event,
        Some(82),
    );

    // An invalid source, scope, root parent, cycle/forward link or missing
    // parent is malformed trusted input and must use the existing deny code.
    for input in [
        effect_input(&[], &[4], 1, &parents, &one_event),
        effect_input(&[], &[1], 4, &parents, &one_event),
        effect_input(&[], &[1], 1, &[0, 0], &one_event),
        effect_input(&[], &[1], 1, &[typed::FRAME_ID_NONE, 1], &one_event),
        effect_input(&[], &[2], 1, &[typed::FRAME_ID_NONE, 0, 3], &one_event),
    ] {
        effect_decision(&input, &one_event, Some(81));
    }
}
const B: [u32; 4] = [1, 92, 20, 0];
#[test]
fn real_elf_topology_caller_ancestor_depth() {
    let config = words(&[1, 7, 20, 0, 92, 10, 0, 3]);
    for (rows, caller, domain, allow) in [
        (vec![B, A], 20, 92, true),
        (vec![B], 20, 92, false),
        (vec![[1, 92, 21, 0], A], 21, 92, false),
        (vec![[1, 92, 20, 1], A], 20, 92, false),
        (vec![B, A, B, A], 20, 92, false),
        (vec![], 20, 92, false),
    ] {
        decision(
            "callback_topology_guard",
            &input(&rows, caller, domain, [10, 1, 91], &config),
            &config,
            allow,
        );
    }
    let domain_only = words(&[1, 4, 0, 0, 92, 10, 0, 3]);
    for (row, domain, allow) in [(B, 92, true), ([1, 93, 30, 0], 93, false)] {
        decision(
            "callback_topology_guard",
            &input(&[row, A], row[2], domain, [10, 1, 91], &domain_only),
            &domain_only,
            allow,
        );
    }
}
#[test]
fn real_elf_nr_scope_matrix() {
    for (scope, target, allow) in [
        (1, [10, 0, 91], false),
        (1, [10, 2, 91], true),
        (2, [10, 2, 91], false),
        (2, [11, 2, 91], true),
        (3, [11, 2, 91], false),
        (3, [30, 2, 93], true),
    ] {
        let config = words(&[1, scope]);
        decision(
            "no_reentry",
            &input(&[B, A], 20, 92, target, &config),
            &config,
            allow,
        );
    }
    let config = words(&[1, 3]);
    decision(
        "no_reentry",
        &input(&[], u32::MAX, u32::MAX, [10, 0, 91], &config),
        &config,
        true,
    );
}
#[test]
fn real_elf_invalid_configuration_and_truncated_rows() {
    for config in [vec![], words(&[2, 3]), words(&[1, 4]), words(&[1, 3, 0])] {
        decision(
            "no_reentry",
            &input(&[B, A], 20, 92, [10, 1, 91], &config),
            &config,
            false,
        );
    }
    let config = words(&[1, 3]);
    let mut bytes = input(&[B, A], 20, 92, [10, 1, 91], &config);
    // Declared ancestor table extends past the complete envelope.
    let offset = typed::SecurityHookInputHeaderV1::BYTE_LEN + 44;
    bytes[offset..offset + 4].copy_from_slice(&3u32.to_le_bytes());
    abi_fault("no_reentry", &bytes, &config);
    let invalid = words(&[1, 8, 20, 0, 92, 10, 0, 3]);
    decision(
        "callback_topology_guard",
        &input(&[B, A], 20, 92, [10, 1, 91], &invalid),
        &invalid,
        false,
    );
}
