//! Stable ABI V1 object services on both byte backends. Boot instructions and Kernel
//! authority snapshots are explicit fixtures; all HCALLs and ledger material
//! reads are production. This is not a real Kernel/security-module acceptance.
use super::*;
use crate::abi::{
    AccessMode, ArtifactFormat, ArtifactKind, BoundStateAccess, Environment, ExecutionProfile,
    GasPayment, LedgerOperation, ObjectImport, ObjectRights, ObjectSnapshot, OwnerIdentity,
    OwnershipRecipient,
};
use riscv32_vm::core::{object_plane::materialize_objects, module_runtime::RuntimeImageRef};
use txplane_abi::suite::stable_v1::{
    core::{HCALL_INVALID_ARGUMENT, HCALL_INVALID_HANDLE, HCALL_OK, PAGE_SIZE},
    effect::{
        INVALID_FRAME_ID, INVALID_GRANT_ID, LEDGER_CREATE, LEDGER_DELETE, LEDGER_UPDATE,
        ObjectMaterialV1, OwnershipMaterialV1, RECIPIENT_ADDRESS, RECIPIENT_CONTRACT,
        WriteEpochMaterialV1,
    },
    entry_abi::{EntryAbiAccessPlanV1, EntryAbiRecordV1},
    frame_history::{
        FRAME_HISTORY_MAGIC, FRAME_HISTORY_SLOT_CAP, FRAME_HISTORY_VERSION, FRAME_STATE_RETURNED,
        FrameHistoryV2,
    },
    hcall::{
        HCALL_EFFECT_OBSERVE, HCALL_MEMORY_ALLOC_ZERO, HCALL_MEMORY_BIND_GLOBAL,
        HCALL_MEMORY_CLONE_SPAN, HCALL_MEMORY_ZERO_SPAN, HCALL_STATE_IMPORT_TX,
    },
    hook::{ENTRY_VISIBILITY_PUBLIC, EntryMetadataBundleHeaderV1, EntryMetadataRecordV1},
    layout::{ADDRESS_SPACE_PROFILE_V1, KERNEL_BASE, KERNEL_METADATA_PAGE_VA},
    ledger::{
        GRANT_AUTHORITY_SNAPSHOT_MAGIC, GRANT_AUTHORITY_SNAPSHOT_VERSION, GRANT_STATUS_ACTIVE,
        GRANT_STATUS_CONSUMED, GRANT_SUBJECT_FRAME, GrantAuthoritySnapshotV4,
        validate_tx_execution_input_ready,
    },
    memory::{MemoryOpV1, MemorySingleRequestV1, MemorySingleResponseV1},
    resource_budget::ACTIVE_SLOTS,
};

const CODE: u32 = KERNEL_BASE;
const INPUT: u32 = KERNEL_BASE + 0x2000;
const OUTPUT: u32 = KERNEL_BASE + 0x3000;
const OBJECT: u32 = ADDRESS_SPACE_PROFILE_V1.object_arena_base;
const OBJECT_LEN: u32 = 4100;
const BUDGET: u64 = 100_000;

fn isolated(name: &str) -> bool {
    const FLAG: &str = "TXPLANE_HOST_OBJECT_EFFECT_CHILD";
    if std::env::var(FLAG).as_deref() == Ok(name) {
        return true;
    }
    let module = module_path!().strip_prefix("txplane_chain::").unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("{module}::{name}"), "--nocapture"])
        .env(FLAG, name)
        .status()
        .unwrap();
    assert!(status.success(), "{name}: {status}");
    false
}

fn entry_metadata() -> Vec<u8> {
    let rows = EntryMetadataBundleHeaderV1::BYTE_LEN as u32;
    let abi_at = rows + EntryMetadataRecordV1::BYTE_LEN as u32;
    let plan_at = abi_at + EntryAbiRecordV1::BYTE_LEN;
    let size = plan_at + EntryAbiAccessPlanV1::BYTE_LEN;
    let abi = EntryAbiRecordV1::demo_u32_in_u32_out(0, 0);
    let header = EntryMetadataBundleHeaderV1 {
        header_size: rows,
        total_size: size,
        entry_records_offset: rows,
        entry_record_count: 1,
        bindings_offset: 0,
        binding_count: 0,
        caller_handles_offset: 0,
        caller_handle_count: 0,
    };
    let record = EntryMetadataRecordV1 {
        entry_id: 0,
        external_entry_offset: 4,
        visibility: ENTRY_VISIBILITY_PUBLIC,
        caller_first: 0,
        caller_count: 0,
        entry_abi_offset: abi_at,
        entry_abi_length: EntryAbiRecordV1::BYTE_LEN,
        access_plan_offset: plan_at,
        access_plan_length: EntryAbiAccessPlanV1::BYTE_LEN,
        binding_first: 0,
        binding_count: 0,
        reserved: 0,
    };
    [
        header.to_le_bytes().to_vec(),
        record.to_le_bytes().to_vec(),
        abi.to_le_bytes().to_vec(),
        EntryAbiAccessPlanV1::derive(&abi)
            .unwrap()
            .to_le_bytes()
            .to_vec(),
    ]
    .concat()
}

fn package(suite: u32, budget: u64) -> ExecutionPackage {
    ExecutionPackage {
        transaction_id: 17,
        caller: 1,
        abi_suite_id: suite,
        kernel_config: None,
        profile: ExecutionProfile::default(),
        kernel_artifact: None,
        entry_artifact: Artifact::new(
            1,
            ArtifactKind::UserContract,
            ArtifactFormat::FakeBytesV1,
            vec![],
        ),
        referenced_artifacts: vec![],
        domain_load_plans: vec![],
        contract_manifests: vec![ContractManifest {
            contract_artifact_id: 1,
            ..Default::default()
        }],
        contract_imports: vec![crate::abi::ContractImport {
            host_contract_record_handle: 31,
            domain_id: 0,
            member_index: 0,
            domain_load_handle: 1,
            entry_first: 0,
            call_binding_first: 0,
            create_type_set_ref: 1,
            bound_state_key_set_ref: 1,
            member_base_offset: 0,
            initial_sp_offset: 4096,
        }],
        object_inputs: [OBJECT_LEN, 4]
            .into_iter()
            .enumerate()
            .map(|(i, length)| ObjectSnapshot {
                id: 100 + i as u64,
                version: 1,
                owner: OwnerIdentity::Account(1),
                data: vec![0x2A + i as u8; length as usize].into(),
                access_mode: AccessMode::WriteDelete,
            })
            .collect(),
        object_imports: [OBJECT_LEN, 4]
            .into_iter()
            .enumerate()
            .map(|(i, length)| ObjectImport {
                host_object_handle: 41 + i as u32,
                ledger_object_id: 100 + i as u64,
                input_version: 1,
                page_span_handle: 0,
                object_type_id: 7,
                object_layout_ref: 1,
                logical_length: length,
            })
            .collect(),
        bound_state_access: (0..2)
            .map(|i| BoundStateAccess {
                object_import_ref: i,
                contract_handle: 0,
                bound_state_key: 5 + i,
                rights: ObjectRights(3),
            })
            .collect(),
        call_binding_imports: vec![],
        entry_runtime_records: vec![],
        entry_metadata: entry_metadata(),
        root_argument_access: vec![],
        environment: Environment::default(),
        gas_payment: Some(GasPayment {
            host_gas_object_handle: 9,
            gas_object_id: 90,
            gas_limit: budget,
            fee_terms_handle: 1,
        }),
        arguments: 0u32.to_le_bytes().to_vec(),
        resource_limit: budget,
    }
}

fn words(values: &[u32]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

struct Fixture {
    vm: BaseVMImpl,
    ledger: Rc<RefCell<LedgerHcallRuntime>>,
    spans: [u32; 2],
    budget: u64,
}

impl Fixture {
    fn new(host: bool, suite: u32) -> Self {
        Self::with_budget(host, suite, BUDGET)
    }

    fn with_budget(host: bool, suite: u32, budget: u64) -> Self {
        let package = package(suite, budget);
        let ledger = Rc::new(RefCell::new(
            LedgerHcallRuntime::from_package(&package).unwrap(),
        ));
        let output_pages = ledger.borrow().tx_input_len().div_ceil(PAGE_SIZE);
        assert!(output_pages > 0);
        let control = OUTPUT
            .checked_add(output_pages.checked_mul(PAGE_SIZE).unwrap())
            .unwrap();
        assert!(INPUT.checked_add(PAGE_SIZE).unwrap() <= OUTPUT);
        assert!(control.checked_add(PAGE_SIZE).unwrap() <= KERNEL_METADATA_PAGE_VA);
        let mut vm = BaseVMImpl::new(
            "object-effects".into(),
            "1".into(),
            "Stable ABI V1 formal object services".into(),
            ExecutionStrategy::ComplianceFocused,
            0x1_0000_0000,
        );
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let state = vm.get_state_mut();
        state
            .memory_views
            .configure_with_profile(
                MemoryBackendConfig {
                    backend_page_count: 1 << 20,
                    alloc_base_page: 16,
                    alloc_limit_page: 256,
                    user_arena_base: profile.user_arena_base,
                    slot_span: profile.slot_span,
                    // Address-space geometry also contains inactive slots.
                    max_slots: profile.max_slots().min(ACTIVE_SLOTS),
                },
                profile,
            )
            .unwrap();
        bootstrap_identity_pages(&mut state.memory_views, CODE, 1, PAGE_R | PAGE_X, None).unwrap();
        state.memory_views.mark_kernel_code(CODE, 1).unwrap();
        // Reserve the actual canonical import response, keeping both the input
        // page and sealed control page outside the writable output extent.
        for (address, count) in [
            (INPUT, 1),
            (OUTPUT, output_pages),
            (control, 1),
            (KERNEL_METADATA_PAGE_VA, 4),
        ] {
            bootstrap_identity_pages(
                &mut state.memory_views,
                address,
                count,
                PAGE_R | PAGE_W,
                None,
            )
            .unwrap();
            state.memory_views.mark_kernel_only(address, count).unwrap();
        }
        state
            .memory_views
            .seal_kernel_read_only(control, 1)
            .unwrap();
        let view = state
            .memory_views
            .create_view(MemoryViewMetadata::kernel_boot())
            .unwrap();
        state.pc = CODE;
        state.memory.store_word(CODE, 0x0000_0073).unwrap(); // ecall
        state.memory.store_word(CODE + 4, 0x0053_2023).unwrap(); // sw t0, 0(t1)
        let frame = FrameHistoryV2::metadata_page_address();
        state
            .memory
            .write_bytes(
                frame,
                &words(&[
                    FRAME_HISTORY_MAGIC,
                    FRAME_HISTORY_VERSION,
                    1,
                    1,
                    0,
                    FrameHistoryV2::encoded_len(1).unwrap(),
                ]),
            )
            .unwrap();
        state
            .memory
            .write_bytes(
                frame + 24,
                &words(&[INVALID_FRAME_ID; FRAME_HISTORY_SLOT_CAP]),
            )
            .unwrap();
        state
            .memory
            .write_bytes(
                frame + FrameHistoryV2::HEADER_LEN as u32,
                &words(&[INVALID_FRAME_ID, 0, 0, FRAME_STATE_RETURNED]),
            )
            .unwrap();
        let grant = GrantAuthoritySnapshotV4::metadata_page_address();
        state
            .memory
            .write_bytes(
                grant,
                &words(&[
                    GRANT_AUTHORITY_SNAPSHOT_MAGIC,
                    GRANT_AUTHORITY_SNAPSHOT_VERSION,
                    3,
                    GrantAuthoritySnapshotV4::encoded_len(3).unwrap(),
                ]),
            )
            .unwrap();
        for (id, length) in [OBJECT_LEN, 4, 4].into_iter().enumerate() {
            state
                .memory
                .write_bytes(
                    grant + 16 + id as u32 * 32,
                    &words(&[
                        INVALID_GRANT_ID,
                        id as u32,
                        GRANT_SUBJECT_FRAME,
                        0,
                        0,
                        length,
                        3,
                        GRANT_STATUS_ACTIVE,
                    ]),
                )
                .unwrap();
        }
        state.ledger = Some(Box::new(
            LedgerBridge::new(Rc::clone(&ledger), 17, 90).with_contract_domains(vec![0]),
        ));
        let imported = materialize_objects(state).unwrap();
        assert!(ledger.borrow().can_import());
        // Derive a sealed Profile V2 through the Chain's production encoder.
        let mut candidate =
            super::super::super::execution_profile_builder::tests::candidate_fixture(&[], false);
        let types = candidate
            .config
            .referenced_objects
            .iter_mut()
            .find(|o| o.object_id == 32)
            .unwrap();
        let mut object_type =
            txplane_abi::suite::stable_v1::execution_profile::ObjectTypeRuntimeEntryV1::from_le_bytes(
                &types.data,
            )
            .unwrap();
        object_type.max_logical_length = 8192;
        object_type.capacity_length = 8192;
        types.data = object_type.to_le_bytes().to_vec();
        let runtime = super::super::super::execution_image::derive_runtime(
            &candidate.config,
            &candidate.kernel_artifact,
            &[],
        )
        .unwrap()
        .vm_image();
        vm.publish_runtime_for_validation(RuntimeImageRef::Raw(&runtime))
            .unwrap();
        let config = CallGateConfig {
            kernel_entry: KernelEntryConfigV1 {
                abi_version: TXPLANE_ABI_V1,
                entry_pc: CODE,
                stack_top: control,
                control_page_va: control,
            },
            initial_memory_view: view,
            user_slot_span: profile.slot_span,
            user_range: MemoryRange::new(profile.user_arena_base, profile.kernel_base),
            kernel_range: MemoryRange::new(profile.kernel_base, u32::MAX),
            initial_gas: budget,
        };
        if host {
            vm.activate_host_mmu_for_validation(config).unwrap();
        } else {
            vm.enable_call_gate(config).unwrap();
        }
        if host {
            // Both object clone source and authority reads must ignore these stale software pages.
            vm.get_state_mut()
                .memory
                .fill_bytes(KERNEL_METADATA_PAGE_VA, 4096, 0xEE)
                .unwrap();
            for object in &imported {
                let page = vm
                    .get_state()
                    .memory_views
                    .span_backend_page(object.span)
                    .unwrap()
                    .0;
                vm.get_state_mut()
                    .memory
                    .fill_bytes(page * 4096, object.page_count as usize * 4096, 0xEE)
                    .unwrap();
            }
        }
        let mut fixture = Self {
            vm,
            ledger,
            spans: [0; 2],
            budget,
        };
        let size = fixture.ledger.borrow().tx_input_len();
        assert!(OUTPUT.checked_add(size).is_some_and(|end| end <= control));
        fixture
            .call(HCALL_STATE_IMPORT_TX, [0, 0, OUTPUT, size])
            .unwrap();
        fixture.ok();
        let input = fixture.read(OUTPUT, size);
        let decoded = validate_tx_execution_input_ready(&input).unwrap();
        assert_eq!(decoded.object_import(0).unwrap().host_object_handle, 41);
        for (i, object) in imported.into_iter().enumerate() {
            assert_eq!(
                decoded.object_import(i as u32).unwrap().page_span_handle,
                object.span
            );
            let span = fixture.memory(
                HCALL_MEMORY_CLONE_SPAN,
                MemoryOpV1::clone_span(object.span, 0, object.page_count),
            );
            fixture.spans[i] = span;
            fixture.memory(
                HCALL_MEMORY_BIND_GLOBAL,
                MemoryOpV1 {
                    perm: PAGE_R | PAGE_W,
                    ..MemoryOpV1::bind_global_span(
                        0,
                        OBJECT + i as u32 * 0x2000,
                        object.page_count,
                        span,
                        0,
                    )
                },
            );
        }
        assert_eq!(
            fixture.read(OBJECT, OBJECT_LEN),
            vec![0x2A; OBJECT_LEN as usize]
        );
        assert_eq!(
            fixture.observe(),
            0,
            "import and clone are baselines, not execution writes"
        );
        fixture
    }

    fn read(&mut self, address: u32, length: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.vm
            .get_state_mut()
            .load_bytes(&mut bytes, address, length)
            .unwrap();
        bytes
    }
    fn call(&mut self, id: u32, args: [u32; 4]) -> Result<(), String> {
        let state = self.vm.get_state_mut();
        state.pc = CODE;
        for (i, value) in args.into_iter().enumerate() {
            state.set_register(10 + i, value);
        }
        state.set_register(17, id);
        self.vm.run_execution_loop_quiet(1)
    }
    fn ok(&self) {
        assert_eq!(self.vm.get_state().get_register(10), HCALL_OK);
    }
    fn memory(&mut self, id: u32, op: MemoryOpV1) -> u32 {
        let bytes = MemorySingleRequestV1::new(op).to_le_bytes();
        self.vm
            .get_state_mut()
            .store_bytes(&bytes, INPUT, bytes.len() as u32)
            .unwrap();
        self.call(
            id,
            [
                INPUT,
                bytes.len() as u32,
                OUTPUT,
                MemorySingleResponseV1::BYTE_LEN,
            ],
        )
        .unwrap();
        self.ok();
        MemorySingleResponseV1::from_le_bytes(&self.read(OUTPUT, MemorySingleResponseV1::BYTE_LEN))
            .unwrap()
            .created_span_handle
    }
    fn observe(&mut self) -> u8 {
        self.vm
            .get_state_mut()
            .store_bytes(&words(&[0, 1]), INPUT, 8)
            .unwrap();
        let before = self.vm.get_state().gas_left();
        self.call(HCALL_EFFECT_OBSERVE, [INPUT, 2, OUTPUT, 1])
            .unwrap();
        self.ok();
        assert_eq!(before - self.vm.get_state().gas_left(), 1 + 64 + 2 * 8 + 4);
        self.read(OUTPUT, 1)[0]
    }
    fn write(&mut self, address: u32, word: u32) {
        let state = self.vm.get_state_mut();
        state.pc = CODE + 4;
        state.set_register(5, word);
        state.set_register(6, address);
        self.vm.run_execution_loop_quiet(1).unwrap();
    }
    fn grant_word(&mut self, id: u32, field: u32, value: u32) {
        self.write(
            GrantAuthoritySnapshotV4::metadata_page_address() + 16 + id * 32 + field * 4,
            value,
        );
    }
    fn stage(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.vm
            .get_state_mut()
            .store_bytes(bytes, INPUT, bytes.len() as u32)?;
        self.call(HCALL_EFFECT_STAGE, [INPUT, bytes.len() as u32, 0, 0])
    }
    fn finish(self) -> TerminalResult {
        let result = self.ledger.borrow().terminal_result().unwrap().clone();
        let TerminalResult::Success(staged) = &result else {
            panic!("{result:?}");
        };
        assert_eq!(
            staged.fee_settlement.gas_used,
            self.budget - self.vm.get_state().gas_left()
        );
        assert_eq!(
            self.vm.get_state().guest_termination,
            Some(VmExitClass::Completed)
        );
        assert!(self.vm.get_state().reclaim_permit.is_some());
        super::reclaim(self.vm, &self.ledger);
        result
    }
}

fn update(id: u32, span: u32, length: u32) -> ObjectMaterialV1 {
    ObjectMaterialV1 {
        object_id: id,
        operation: LEDGER_UPDATE,
        object_type_id: 7,
        materialization_ref: span,
        logical_length: length,
        write_epoch_first: 0,
        write_epoch_count: 1,
        ownership_ref: 0,
        lifecycle_grant_id: INVALID_GRANT_ID,
        lifecycle_frame_id: INVALID_FRAME_ID,
    }
}

fn encode(
    objects: &[ObjectMaterialV1],
    epochs: &[WriteEpochMaterialV1],
    owners: &[OwnershipMaterialV1],
    recipients: &[&[u8]],
) -> Vec<u8> {
    let mut bytes = vec![0; 2048];
    let len = encode_effect_stage_with_ownership_into(
        &mut bytes,
        objects,
        epochs,
        owners,
        recipients,
        &[],
        RootResultMaterialV1::default(),
        &[],
    )
    .unwrap();
    bytes.truncate(len as usize);
    bytes
}

fn epoch(id: u32) -> WriteEpochMaterialV1 {
    WriteEpochMaterialV1 {
        grant_id: id,
        source_frame_id: 0,
    }
}

#[test]
fn stable_import_clone_observe_stage_preserves_written_and_filters_clean_updates() {
    if !isolated("stable_import_clone_observe_stage_preserves_written_and_filters_clean_updates") {
        return;
    }
    let before = host_reclaim_snapshot();
    for suite in [txplane_abi::suite::stable_v1::SUITE_ID] {
        for written in [false, true] {
            let mut results = Vec::new();
            for host in [false, true] {
                let mut f = Fixture::new(host, suite);
                if written {
                    f.write(OBJECT + 4096, 0x2A2A_2A2A); // same-value write on second page
                    f.write(OBJECT, 7);
                    f.write(OBJECT, 0x2A2A_2A2A); // restoring bytes does not clear wrote
                }
                assert_eq!(f.observe(), u8::from(written));
                assert_eq!(f.observe(), u8::from(written));
                let mut second = update(1, f.spans[1], 4);
                second.write_epoch_first = 1;
                let bytes = encode(
                    &[update(0, f.spans[0], OBJECT_LEN), second],
                    &[epoch(0), epoch(1)],
                    &[],
                    &[],
                );
                let left = f.vm.get_state().gas_left();
                f.stage(&bytes).unwrap();
                assert_eq!(
                    left - f.vm.get_state().gas_left(),
                    1 + 256 + bytes.len().div_ceil(4) as u64 + 1 + u64::from(OBJECT_LEN) + 4,
                    "quote both declared bodies before filtering; charge each only once"
                );
                let result = f.finish();
                let TerminalResult::Success(staged) = &result else {
                    unreachable!()
                };
                assert_eq!(staged.object_materials.len(), usize::from(written));
                if written {
                    assert_eq!(
                        staged.object_materials[0].data,
                        vec![0x2A; OBJECT_LEN as usize]
                    );
                }
                results.push(result);
                assert_host_reclaim_boundary(before);
            }
            assert_eq!(results[0], results[1]);
        }
    }
}

#[test]
fn stable_stage_rejects_bad_authority_before_filtering_clean_updates() {
    if !isolated("stable_stage_rejects_bad_authority_before_filtering_clean_updates") {
        return;
    }
    let before = host_reclaim_snapshot();
    for suite in [txplane_abi::suite::stable_v1::SUITE_ID] {
        for host in [false, true] {
            for bad_span in [false, true] {
                let mut f = Fixture::new(host, suite);
                let span = if bad_span {
                    f.spans[1]
                } else {
                    f.grant_word(0, 1, 1);
                    f.spans[0]
                };
                let bytes = encode(&[update(0, span, OBJECT_LEN)], &[epoch(0)], &[], &[]);
                f.stage(&bytes).unwrap();
                assert_eq!(
                    f.vm.get_state().get_register(10),
                    if bad_span {
                        HCALL_INVALID_HANDLE
                    } else {
                        HCALL_INVALID_ARGUMENT
                    }
                );
                assert!(f.ledger.borrow().terminal_result().is_none());
                assert!(f.vm.get_state().reclaim_permit.is_none());
                assert_eq!(f.observe(), 0);
                super::reclaim(f.vm, &f.ledger);
                assert_host_reclaim_boundary(before);
            }
        }
    }
}

#[test]
fn stable_create_delete_transfer_and_length_change_survive_clean_watches() {
    if !isolated("stable_create_delete_transfer_and_length_change_survive_clean_watches") {
        return;
    }
    let before = host_reclaim_snapshot();
    for suite in [txplane_abi::suite::stable_v1::SUITE_ID] {
        for operation in ["create", "delete", "transfer", "length"] {
            let mut results = Vec::new();
            for host in [false, true] {
                let mut f = Fixture::new(host, suite);
                let mut object = update(0, f.spans[0], OBJECT_LEN);
                object.write_epoch_count = 0;
                let mut owners = Vec::new();
                let mut recipient = Vec::new();
                match operation {
                    "create" => {
                        object.object_id = 2;
                        object.operation = LEDGER_CREATE;
                        object.materialization_ref =
                            f.memory(HCALL_MEMORY_ALLOC_ZERO, MemoryOpV1::alloc_zero(1));
                        object.logical_length = 4;
                        object.ownership_ref = 1;
                        recipient = 0u32.to_le_bytes().to_vec();
                        owners.push(OwnershipMaterialV1 {
                            source_grant_id: 2,
                            source_frame_id: 0,
                            bound_state_key: 0,
                            recipient_form: RECIPIENT_CONTRACT,
                            recipient_offset: 0,
                            recipient_length: 4,
                        });
                    }
                    "delete" => {
                        f.grant_word(0, 7, GRANT_STATUS_CONSUMED);
                        object.operation = LEDGER_DELETE;
                        object.materialization_ref = 0;
                        object.logical_length = 0;
                        object.lifecycle_grant_id = 0;
                        object.lifecycle_frame_id = 0;
                    }
                    "transfer" => {
                        f.grant_word(0, 7, GRANT_STATUS_CONSUMED);
                        object.ownership_ref = 1;
                        recipient = vec![0x5A; 32];
                        owners.push(OwnershipMaterialV1 {
                            source_grant_id: 0,
                            source_frame_id: 0,
                            bound_state_key: 0,
                            recipient_form: RECIPIENT_ADDRESS,
                            recipient_offset: 0,
                            recipient_length: 32,
                        });
                    }
                    "length" => {
                        object.logical_length -= 1;
                    }
                    _ => unreachable!(),
                }
                assert_eq!(f.observe(), 0);
                let recipients = if recipient.is_empty() {
                    vec![]
                } else {
                    vec![recipient.as_slice()]
                };
                f.stage(&encode(&[object], &[], &owners, &recipients))
                    .unwrap();
                let result = f.finish();
                let TerminalResult::Success(staged) = &result else {
                    unreachable!()
                };
                assert_eq!(staged.object_materials.len(), 1, "{operation}");
                assert_eq!(
                    staged.object_materials[0].logical_length,
                    object.logical_length
                );
                assert_eq!(
                    staged.object_materials[0].data.len(),
                    object.logical_length as usize
                );
                let material = &staged.object_materials[0];
                assert_eq!(material.object_id, object.object_id);
                assert_eq!(material.object_type_id, Some(7));
                assert!(material.write_epochs.is_empty());
                match operation {
                    "create" => {
                        assert_eq!(material.operation, LedgerOperation::Create);
                        assert_eq!(material.data, vec![0; 4]);
                        let ownership = material.ownership.as_ref().unwrap();
                        assert_eq!(ownership.recipient, OwnershipRecipient::Contract(0));
                        assert_eq!(ownership.source_grant_status, Some(GRANT_STATUS_ACTIVE));
                    }
                    "delete" => {
                        assert_eq!(material.operation, LedgerOperation::Delete);
                        assert!(material.ownership.is_none());
                    }
                    "transfer" => {
                        assert_eq!(material.operation, LedgerOperation::Update);
                        assert_eq!(material.data, vec![0x2A; OBJECT_LEN as usize]);
                        let ownership = material.ownership.as_ref().unwrap();
                        assert_eq!(
                            ownership.recipient,
                            OwnershipRecipient::Encoded(vec![0x5A; 32])
                        );
                        assert_eq!(ownership.source_grant_status, Some(GRANT_STATUS_CONSUMED));
                    }
                    "length" => {
                        assert_eq!(material.operation, LedgerOperation::Update);
                        assert_eq!(material.data, vec![0x2A; OBJECT_LEN as usize - 1]);
                        assert!(material.ownership.is_none());
                    }
                    _ => unreachable!(),
                }
                results.push(result);
                assert_host_reclaim_boundary(before);
            }
            assert_eq!(
                results[0], results[1],
                "suite={suite} operation={operation}"
            );
        }
    }
}

#[test]
fn stable_memory_zero_is_execution_write_not_clone_baseline() {
    if !isolated("stable_memory_zero_is_execution_write_not_clone_baseline") {
        return;
    }
    let before = host_reclaim_snapshot();
    for suite in [txplane_abi::suite::stable_v1::SUITE_ID] {
        let mut results = Vec::new();
        for host in [false, true] {
            let mut f = Fixture::new(host, suite);
            f.memory(
                HCALL_MEMORY_ZERO_SPAN,
                MemoryOpV1::zero_span(f.spans[0], 1, 1),
            );
            assert_eq!(f.observe(), 1);
            f.stage(&encode(
                &[update(0, f.spans[0], OBJECT_LEN)],
                &[epoch(0)],
                &[],
                &[],
            ))
            .unwrap();
            let result = f.finish();
            let TerminalResult::Success(staged) = &result else {
                unreachable!()
            };
            let expected = [vec![0x2A; 4096], vec![0; 4]].concat();
            assert_eq!(staged.object_materials[0].data, expected);
            results.push(result);
            assert_host_reclaim_boundary(before);
        }
        assert_eq!(results[0], results[1]);
    }
}

#[test]
fn stable_object_oog_precedes_authority_and_body_reads() {
    if !isolated("stable_object_oog_precedes_authority_and_body_reads") {
        return;
    }
    let before = host_reclaim_snapshot();
    for suite in [txplane_abi::suite::stable_v1::SUITE_ID] {
        for host in [false, true] {
            let probe = Fixture::new(host, suite);
            let setup_cost = BUDGET - probe.vm.get_state().gas_left();
            let bytes = encode(
                &[update(0, probe.spans[0], OBJECT_LEN)],
                &[epoch(0)],
                &[],
                &[],
            );
            super::reclaim(probe.vm, &probe.ledger);
            // Leave enough for the actual instruction, frozen gate price and ledger
            // entry, but not the declared body. An invalid authority snapshot would
            // reject the stage if any authority/material read happened prematurely.
            let budget = setup_cost + 1 + 256 + bytes.len().div_ceil(4) as u64 + 1;
            let mut f = Fixture::with_budget(host, suite, budget);
            f.vm.get_state_mut()
                .store_bytes(
                    &0u32.to_le_bytes(),
                    GrantAuthoritySnapshotV4::metadata_page_address(),
                    4,
                )
                .unwrap();
            f.stage(&bytes).unwrap();
            assert_eq!(
                f.vm.get_state().guest_termination,
                Some(VmExitClass::OutOfGas)
            );
            assert_eq!(f.vm.get_state().gas_left(), 0);
            assert!(f.vm.get_state().reclaim_permit.is_none());
            assert_eq!(
                f.ledger.borrow().terminal_result(),
                Some(&TerminalResult::OutOfGas)
            );
            super::reclaim(f.vm, &f.ledger);
            assert_host_reclaim_boundary(before);
        }
    }
}

#[test]
fn stable_unpublished_object_span_is_host_fault_without_software_fallback() {
    if !isolated("stable_unpublished_object_span_is_host_fault_without_software_fallback") {
        return;
    }
    let before = host_reclaim_snapshot();
    for suite in [txplane_abi::suite::stable_v1::SUITE_ID] {
        let mut f = Fixture::new(true, suite);
        // Deliberate internal damage, not a supported MEMORY operation: a live
        // logical span and readable software bytes with no candidate publication.
        let state = f.vm.get_state_mut();
        let (span, _) = state.memory_views.alloc_zero_span(1).unwrap();
        let page = state.memory_views.span_backend_page(span).unwrap().0;
        state.memory.fill_bytes(page * 4096, 4096, 0xDD).unwrap();
        let object = ObjectMaterialV1 {
            operation: LEDGER_CREATE,
            write_epoch_count: 0,
            ownership_ref: 1,
            ..update(2, span, 4)
        };
        let owner = OwnershipMaterialV1 {
            source_grant_id: 2,
            source_frame_id: 0,
            bound_state_key: 0,
            recipient_form: RECIPIENT_CONTRACT,
            recipient_offset: 0,
            recipient_length: 4,
        };
        let bytes = encode(&[object], &[], &[owner], &[&0u32.to_le_bytes()]);
        let left = f.vm.get_state().gas_left();
        let error = f.stage(&bytes).unwrap_err();
        assert_eq!(
            riscv32_vm::core::VmExitStatus::from_error(error).class,
            VmExitClass::HostFault
        );
        assert!(f.ledger.borrow().terminal_result().is_none());
        assert!(f.vm.get_state().reclaim_permit.is_none());
        assert!(f.vm.get_state().termination.is_none());
        assert_eq!(
            f.vm.get_state().gas_left(),
            left,
            "an unpublished span faults before any effect charge or ledger work"
        );
        assert!(f.vm.get_state_mut().load_word(OBJECT).is_err());
        super::reclaim(f.vm, &f.ledger);
        assert_host_reclaim_boundary(before);
    }
}
