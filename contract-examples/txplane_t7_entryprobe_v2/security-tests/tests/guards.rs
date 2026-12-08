//! Execute the actual Rust guard ELFs through the existing VM instruction API.
//! This is an SDK/module component test, NOT a chain deployment/activation test.
use riscv32_vm::core::{
    elf_loader::{materialize_position_independent_module, ElfParser},
    memory_view::{bootstrap_identity_pages, MemoryBackendConfig, MemoryViewMetadata},
    BaseVM, BaseVMImpl, CallGateConfig, ExecutionStrategy, MemoryRange,
};
use txplane_abi::suite::stable_v1::{
    core::{PAGE_R, PAGE_W, PAGE_X, TXPLANE_ABI_V1},
    entry::KernelEntryConfigV1,
};
use txplane_security_sdk::typed::{self, effect};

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
    let directory = std::env::var_os("T7_SECURITY_OUT")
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
    panic!("guard did not return within instruction budget");
}

fn decision(module: &str, input: &[u8], config: &[u8], allowed: bool) {
    let (status, output) = run(module, input, config);
    assert_eq!(status, 0, "unexpected ABI fault for {module}");
    assert_eq!(
        typed::decode_output(&output),
        Some(if allowed {
            typed::allow()
        } else {
            typed::deny(77)
        })
    );
}

fn call_input(argument: &[u8], config: &[u8]) -> Vec<u8> {
    let payload = typed::CallEnterPayloadV1 {
        argument_offset: if argument.is_empty() {
            0
        } else {
            (typed::SecurityHookInputHeaderV1::BYTE_LEN + typed::CallEnterPayloadV2::BYTE_LEN)
                as u32
        },
        argument_length: argument.len() as u32,
        ..Default::default()
    };
    packet(
        typed::SECURITY_EVENT_CALL_ENTER,
        &typed::CallEnterPayloadV2::new(payload).to_le_bytes(),
        argument,
        config,
    )
}

#[test]
fn argument_guard_enforces_exact_configuration_and_inclusive_bounds() {
    let config = words(&[10, 20]);
    for (value, allowed) in [
        (9, false),
        (10, true),
        (20, true),
        (21, false),
        (u32::MAX, false),
    ] {
        decision(
            "argument_constraint_guard",
            &call_input(&words(&[value]), &config),
            &config,
            allowed,
        );
    }
    for bad in [
        vec![],
        config[..7].to_vec(),
        [config.clone(), vec![0]].concat(),
        words(&[20, 10]),
    ] {
        decision(
            "argument_constraint_guard",
            &call_input(&words(&[15]), &bad),
            &bad,
            false,
        );
    }
    for bad in [vec![], vec![1; 3], vec![1; 5]] {
        decision(
            "argument_constraint_guard",
            &call_input(&bad, &config),
            &config,
            false,
        );
    }
    let limits = words(&[0, u32::MAX]);
    decision(
        "argument_constraint_guard",
        &call_input(&words(&[u32::MAX]), &limits),
        &limits,
        true,
    );
}

#[test]
fn kcall_guard_handles_config_and_projection_boundaries() {
    let config = words(&[100, 4]);
    let offset = (typed::SecurityHookInputHeaderV1::BYTE_LEN
        + typed::KCallRequestPayloadV1::BYTE_LEN) as u32;
    let base = typed::KCallRequestPayloadV1 {
        kcall_id: 100,
        kcall_abi_ref: 4,
        kcall_abi_length: 16,
        input_offset: offset,
        input_length: 4,
        ..Default::default()
    };
    for (length, allowed) in [(0, true), (4, true), (5, false)] {
        let payload = typed::KCallRequestPayloadV1 {
            input_length: length,
            input_offset: if length == 0 { 0 } else { offset },
            ..base
        };
        let input = packet(
            typed::SECURITY_EVENT_KCALL_REQUEST,
            &payload.to_le_bytes(),
            &vec![0; length as usize],
            &config,
        );
        decision("kcall_request_guard", &input, &config, allowed);
    }
    for payload in [
        typed::KCallRequestPayloadV1 {
            kcall_id: 101,
            ..base
        },
        typed::KCallRequestPayloadV1 {
            kcall_abi_ref: 0,
            ..base
        },
        typed::KCallRequestPayloadV1 {
            kcall_abi_ref: 3,
            ..base
        },
        typed::KCallRequestPayloadV1 {
            kcall_abi_length: 0,
            ..base
        },
        typed::KCallRequestPayloadV1 {
            input_offset: offset - 4,
            ..base
        },
        typed::KCallRequestPayloadV1 {
            input_offset: u32::MAX,
            ..base
        },
        typed::KCallRequestPayloadV1 {
            input_length: 0,
            ..base
        },
        typed::KCallRequestPayloadV1 {
            input_length: 5,
            ..base
        },
        typed::KCallRequestPayloadV1 {
            candidate_offset: offset + 3,
            candidate_length: 2,
            ..base
        },
        typed::KCallRequestPayloadV1 {
            candidate_offset: offset,
            candidate_length: 4,
            ..base
        },
    ] {
        decision(
            "kcall_request_guard",
            &packet(
                typed::SECURITY_EVENT_KCALL_REQUEST,
                &payload.to_le_bytes(),
                &[0; 4],
                &config,
            ),
            &config,
            false,
        );
    }
    for bad in [
        vec![],
        config[..7].to_vec(),
        [config.clone(), vec![0]].concat(),
    ] {
        decision(
            "kcall_request_guard",
            &packet(
                typed::SECURITY_EVENT_KCALL_REQUEST,
                &base.to_le_bytes(),
                &[0; 4],
                &bad,
            ),
            &bad,
            false,
        );
    }
    decision(
        "kcall_request_guard",
        &call_input(&[0; 4], &config),
        &config,
        false,
    );
    for (id, max_bytes, length, allowed) in [
        (100, 0, 0, true),
        (100, 0, 4, false),
        (u32::MAX, u32::MAX, 4, true),
    ] {
        let config = words(&[id, max_bytes]);
        let payload = typed::KCallRequestPayloadV1 {
            kcall_id: id,
            input_offset: if length == 0 { 0 } else { offset },
            input_length: length,
            ..base
        };
        decision(
            "kcall_request_guard",
            &packet(
                typed::SECURITY_EVENT_KCALL_REQUEST,
                &payload.to_le_bytes(),
                &vec![0; length as usize],
                &config,
            ),
            &config,
            allowed,
        );
    }
}

#[test]
fn effect_guard_validates_config_and_event_count() {
    let config = words(&[1]);
    for count in [0, 1, 2] {
        let mut stage = vec![0; 512];
        let events = vec![
            effect::EventMaterialV1 {
                source_frame_id: 0,
                emitter_contract_handle: 0,
                event_type: 1,
                ..Default::default()
            };
            count
        ];
        let length = effect::encode_effect_stage_into(
            &mut stage,
            &[],
            &[],
            &events,
            effect::RootResultMaterialV1::default(),
            &[],
        )
        .unwrap();
        stage.truncate(length as usize);
        assert!(
            effect::validate_effect_stage_request(&stage).is_ok(),
            "fixture must be canonical: {:?}",
            effect::validate_effect_stage_request(&stage).err()
        );
        let payload = typed::TxEffectCheckPayloadV1 {
            effect_material_offset: (typed::SecurityHookInputHeaderV1::BYTE_LEN
                + typed::TxEffectCheckPayloadV1::BYTE_LEN)
                as u32,
            effect_material_length: length,
            frame_history_offset: (typed::SecurityHookInputHeaderV1::BYTE_LEN
                + typed::TxEffectCheckPayloadV1::BYTE_LEN
                + stage.len()) as u32,
            frame_history_count: 1,
            ..Default::default()
        };
        // A TX_EFFECT_CHECK always includes the real root frame projection.
        stage.extend_from_slice(
            &typed::FrameHistoryViewV1 {
                parent_frame_id: typed::FRAME_ID_NONE,
                ..Default::default()
            }
            .to_le_bytes(),
        );
        decision(
            "effect_commitment_guard",
            &packet(
                typed::SECURITY_EVENT_TX_EFFECT_CHECK,
                &payload.to_le_bytes(),
                &stage,
                &config,
            ),
            &config,
            count <= 1,
        );
        for bad in [vec![], vec![0; 3], vec![0; 5]] {
            decision(
                "effect_commitment_guard",
                &packet(
                    typed::SECURITY_EVENT_TX_EFFECT_CHECK,
                    &payload.to_le_bytes(),
                    &stage,
                    &bad,
                ),
                &bad,
                false,
            );
        }
    }
}

#[test]
fn malformed_header_returns_abi_fault_without_output() {
    let config = words(&[0, 100]);
    let mut input = call_input(&words(&[50]), &config);
    input[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
    let (status, output) = run("argument_constraint_guard", &input, &config);
    assert_ne!(status, 0);
    assert_eq!(output, [0xa5; 8]);
}

// SECURITY ABI4 uses borrowed immutable descriptors, not the legacy V3 packet.
// These tests call the real separately built FUNCTION guard ELF and retain run's
// 1 KiB stack bound and read-only input/config mappings. The governance probe
// itself only checks configuration admission/activation and supplies config 0.
fn function_hook_input(selector: u32, input: &[u8], config: &[u8]) -> Vec<u8> {
    use txplane_abi::suite::stable_v1::{
        execution_profile::FunctionKCallAbiV1,
        hook::borrowed::{
            BorrowedHookHeaderV4, ByteSpanV4, KCallFactsV4, FACT_KCALL_ABI, FACT_KCALL_INPUT,
            SECURITY_HOOK_ABI_V4,
        },
    };
    let abi = FunctionKCallAbiV1 {
        request_layout_ref: 1,
        result_layout_ref: 1,
        max_request_bytes: 96,
        max_result_bytes: 1,
        error_list_first: 0,
        error_list_count: 0,
    }
    .to_le_bytes();
    let facts_address = INPUT + BorrowedHookHeaderV4::BYTE_LEN as u32;
    let abi_address = facts_address + KCallFactsV4::BYTE_LEN as u32;
    let facts = KCallFactsV4 {
        caller_domain_id: 1,
        caller_contract_handle: 0,
        kcall_id: selector,
        output_capacity: 1,
        kcall_abi: ByteSpanV4 {
            guest_va: abi_address,
            byte_len: abi.len() as u32,
        },
        input: if input.is_empty() {
            ByteSpanV4::default()
        } else {
            ByteSpanV4 {
                guest_va: abi_address + abi.len() as u32,
                byte_len: input.len() as u32,
            }
        },
        candidate: ByteSpanV4::default(),
    };
    let header = BorrowedHookHeaderV4 {
        abi_version: SECURITY_HOOK_ABI_V4,
        descriptor_size: BorrowedHookHeaderV4::BYTE_LEN as u32,
        event_kind: typed::SECURITY_EVENT_KCALL_REQUEST,
        binding_id: 0,
        current_frame_id: 0,
        scope_root_frame_id: typed::FRAME_ID_NONE,
        fact_mask: FACT_KCALL_ABI | FACT_KCALL_INPUT,
        facts: ByteSpanV4 {
            guest_va: facts_address,
            byte_len: KCallFactsV4::BYTE_LEN as u32,
        },
        config: if config.is_empty() {
            ByteSpanV4::default()
        } else {
            ByteSpanV4 {
                guest_va: CONFIG + CONFIG_REF,
                byte_len: config.len() as u32,
            }
        },
        reserved: 0,
    };
    assert!(header.valid_geometry());
    [
        header.to_le_bytes().as_slice(),
        facts.to_le_bytes().as_slice(),
        &abi,
        input,
    ]
    .concat()
}

#[test]
fn borrowed_function_guard_executes_config_selector_and_size_boundaries() {
    use txplane_abi::suite::stable_v1::hook::borrowed::{
        BorrowedHookHeaderV4, KCallFactsV4, FACT_KCALL_CANDIDATE,
    };
    let config = words(&[100, 96]);
    for (selector, length, allowed) in [
        (100, 0, true),
        (100, 95, true),
        (100, 96, true),
        (100, 97, false),
        (99, 96, false),
        (101, 96, false),
    ] {
        decision(
            "kcall_function_guard",
            &function_hook_input(selector, &vec![3; length], &config),
            &config,
            allowed,
        );
    }
    let empty_only = words(&[100, 0]);
    for (input, allowed) in [(&[][..], true), (&[3][..], false)] {
        decision(
            "kcall_function_guard",
            &function_hook_input(100, input, &empty_only),
            &empty_only,
            allowed,
        );
    }
    for bad_config in [vec![], vec![0; 7], vec![0; 9]] {
        decision(
            "kcall_function_guard",
            &function_hook_input(100, &[3; 96], &bad_config),
            &bad_config,
            false,
        );
    }
    let canonical = function_hook_input(100, &[3; 96], &config);
    let facts_offset = BorrowedHookHeaderV4::BYTE_LEN;
    let facts_end = facts_offset + KCallFactsV4::BYTE_LEN;
    for length in [0, 23, 25] {
        let mut input = canonical.clone();
        let mut facts = KCallFactsV4::from_le_bytes(&input[facts_offset..facts_end]).unwrap();
        facts.kcall_abi.byte_len = length;
        if length == 0 {
            facts.kcall_abi.guest_va = 0;
        }
        input[facts_offset..facts_end].copy_from_slice(&facts.to_le_bytes());
        decision("kcall_function_guard", &input, &config, false);
    }
    // Even present-but-empty candidate facts are forbidden for this FUNCTION
    // guard. FACT_KCALL_CANDIDATE must not be inherited from the V3 path.
    for present_bytes in [false, true] {
        let mut input = canonical.clone();
        let mut header = BorrowedHookHeaderV4::from_le_bytes(&input[..facts_offset]).unwrap();
        header.fact_mask |= FACT_KCALL_CANDIDATE;
        let mut facts = KCallFactsV4::from_le_bytes(&input[facts_offset..facts_end]).unwrap();
        if present_bytes {
            facts.candidate = facts.input;
        }
        input[..facts_offset].copy_from_slice(&header.to_le_bytes());
        input[facts_offset..facts_end].copy_from_slice(&facts.to_le_bytes());
        decision("kcall_function_guard", &input, &config, false);
    }
}

#[test]
fn borrowed_function_guard_rejects_wrong_event_and_missing_facts_before_output() {
    use txplane_abi::suite::stable_v1::hook::borrowed::{
        BorrowedHookHeaderV4, FACT_KCALL_ABI, FACT_KCALL_INPUT,
    };
    let config = words(&[100, 96]);
    let canonical = function_hook_input(100, &[3; 96], &config);
    let size = BorrowedHookHeaderV4::BYTE_LEN;
    let header = BorrowedHookHeaderV4::from_le_bytes(&canonical[..size]).unwrap();
    let mut wrong_event = header;
    wrong_event.event_kind = typed::SECURITY_EVENT_CALL_ENTER;
    let mut missing_abi = header;
    missing_abi.fact_mask &= !FACT_KCALL_ABI;
    let mut missing_input = header;
    missing_input.fact_mask &= !FACT_KCALL_INPUT;
    let mut wrong_abi = header;
    wrong_abi.abi_version = 3;
    let mut reserved = header;
    reserved.reserved = 1;
    for malformed in [wrong_event, missing_abi, missing_input, wrong_abi, reserved] {
        let mut input = canonical.clone();
        input[..size].copy_from_slice(&malformed.to_le_bytes());
        let (status, output) = run("kcall_function_guard", &input, &config);
        assert_ne!(
            status, 0,
            "malformed borrowed input must return an ABI fault"
        );
        assert_eq!(output, [0xa5; 8], "ABI faults must not publish a decision");
    }
}
