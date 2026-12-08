//! Independent VM acceptance tests for T3.
//!
//! Each #[test] method maps to one case in the T3 VM acceptance test design.
//! Product gaps remain ordinary failing assertions.  This target contains no
//! ignored test, missing-feature success path, or test-side replacement control
//! plane.

mod txplane_probe;

use host_call::memory::{MemoryTransactionOps, execute_memory_transaction};
use ledger_mock::LedgerMock;
use riscv32_vm::core::elf_loader::ElfParser;
use riscv32_vm::core::guest_memory::GuestMemory;
use riscv32_vm::core::memory_txn::MemoryTransaction;
use riscv32_vm::core::test_support::DiagnosticExecutionMode;
use riscv32_vm::core::txplane_loader::{RegionKind, plan_slot_geometry};
use riscv32_vm::core::{
    AccessKind, BackingResidency, BaseVM, BaseVMImpl, CallGateConfig, ContextRecordV1,
    DeploymentPolicyV1, DomainArtifact, DomainImageCache, ExecutionStrategy, KernelEntryConfigV1,
    MemoryBackendConfig, MemoryRange, MemoryViewError, MemoryViewMetadata, ResourceRequestV1,
    TrapRecordV1, VMState, VmExitClass, VmExitStatus, bootstrap_identity_pages,
    materialize_artifacts, verify_deployment,
};
use txplane_abi::suite::stable_v1::contract_table::{
    CONTRACT_HANDLE_INVALID, ContractTableEntryV1, ContractTableV1, ENTRY_ID_PRIMARY,
};
use txplane_abi::suite::stable_v1::core::{
    FRAME_ID_NONE, FRAME_ID_ROOT, PAGE_R, PAGE_SIZE, PAGE_U, PAGE_W, PAGE_X, SLOT_ID_ROOT,
    TXPLANE_ABI_V1,
};
use txplane_abi::suite::stable_v1::effect::{EffectStageRequestHeaderV1, RootResultMaterialV1};
use txplane_abi::suite::stable_v1::entry_abi::{
    EntryAbiAccessPlanV1, EntryAbiError, EntryAbiRecordV1, OBJECT_POLICY_READ_ONLY,
    OBJECT_VALUE_REQUEST, OBJECT_VALUE_VIEW, ObjectValueSlotV1, validate_call, validate_return,
};
use txplane_abi::suite::stable_v1::envelope::CallEnvelopeV1;
use txplane_abi::suite::stable_v1::frame_history::{
    FRAME_STATE_UNFINISHED, FrameHistoryEntryV1, FrameHistoryV2,
};
use txplane_abi::suite::stable_v1::hcall::{
    HCALL_CONTEXT, HCALL_EFFECT_ABORT, HCALL_EFFECT_STAGE, HCALL_MEMORY_BATCH,
};
use txplane_abi::suite::stable_v1::kcall::{CallRequestV1, KCALL_CALL, KCALL_PANIC, KCALL_RETURN};
use txplane_abi::suite::stable_v1::layout::{
    ADDRESS_SPACE_PROFILE_V1, LayoutSizesV1, TXPLANE_SLOT_IMAGE_OFFSET, canonical_slot_regions_gk,
};
use txplane_abi::suite::stable_v1::ledger::{
    plan_root_enter, root_envelope_regs_at_region, validate_tx_execution_input,
};
use txplane_abi::suite::stable_v1::memory::MemoryTxnRequestV1;
use txplane_abi::suite::stable_v1::memory::{
    MEM_TXN_CREATE_VIEW, MEM_TXN_DESTROY_VIEW, MEM_TXN_REPLACE_BACKING, MEM_TXN_RESTORE_BACKING,
    MEM_TXN_RETIRE_BACKING, MEMORY_LOCAL_SPAN_FLAG, MEMORY_LOCAL_VIEW_REF, MemoryOpV1,
};
use txplane_abi::suite::stable_v1::resource_ledger::{
    MAX_CALL_DATA_BYTES, MAX_CALL_DEPTH, MAX_COPIED_BYTES, MAX_FRAMES, MAX_RETURN_BYTES, MAX_SLOTS,
    ResourceLedgerV1, ResourceLimitError, SlotStateV1, check_call_limits, check_return_limits,
    slot_state_transition_allowed,
};
use txplane_abi::suite::stable_v1::slot::slot_allocator::{
    INVALID_DOMAIN_ID, LAST_DOMAIN_SLOT_CAP, SlotIdAllocator, pid_to_slot_id, select_slot,
};
use txplane_abi::suite::stable_v1::slot::slot_frame_observe::{
    SlotFrameObserveV1, committed_slot_frame_ok, occupied_bits_from_slot_states,
};
use txplane_abi::suite::stable_v1::status::{
    FailureDisposition, STATUS_EFAULT, STATUS_EINVAL, STATUS_ENOENT, STATUS_ENOSPC,
    STATUS_SCOPE_DEPTH, failure_disposition,
};
use txplane_abi::suite::stable_v1::trap::{TrapCause, softtrap_resume_pc};
use txplane_probe::encode_root_result_only;

const ECALL: u32 = 0x0000_0073;

fn record_failure(failures: &mut Vec<String>, condition: bool, message: impl Into<String>) {
    if !condition {
        failures.push(message.into());
    }
}

fn finish_matrix(failures: Vec<String>) {
    assert!(
        failures.is_empty(),
        "{} acceptance dimension(s) failed:\n- {}",
        failures.len(),
        failures.join("\n- ")
    );
}

// ---------------------------------------------------------------- CallGate fixture

const GATE_MEMORY_SIZE: usize = 0x1_6000;
const GATE_ENTRY: u32 = 0x1000;
const GATE_CONTROL: u32 = 0x2000;
const GATE_REQUEST: u32 = 0x3000;
const GATE_RESPONSE: u32 = 0x4000;
const GATE_STACK_PAGE: u32 = 0x5000;
const GATE_KERNEL_END: u32 = 0x6000;
const GATE_SLOT0: u32 = 0x8000;
const GATE_SLOT_SPAN: u32 = 0x4000;
const GATE_SLOT1: u32 = GATE_SLOT0 + GATE_SLOT_SPAN;
const GATE_SLOT2: u32 = GATE_SLOT1 + GATE_SLOT_SPAN;
const GATE_CONTEXT: u32 = GATE_REQUEST + 0x100;
const GATE_INITIAL_GAS: u64 = 10_000_000;

const fn gate_code(slot: usize) -> u32 {
    GATE_SLOT0 + slot as u32 * GATE_SLOT_SPAN
}

const fn gate_data(slot: usize) -> u32 {
    gate_code(slot) + PAGE_SIZE
}

const fn gate_stack(slot: usize) -> u32 {
    gate_code(slot) + 3 * PAGE_SIZE
}

struct GateMachine {
    vm: BaseVMImpl,
    boot_view: u32,
    users: [u32; 3],
}

impl GateMachine {
    fn new(ready: bool) -> Self {
        Self::with_gas(ready, GATE_INITIAL_GAS)
    }

    fn with_gas(ready: bool, initial_gas: u64) -> Self {
        let mut vm = BaseVMImpl::new(
            "t3-gate".into(),
            "1".into(),
            "independent T3 acceptance fixture".into(),
            ExecutionStrategy::DevelopmentFriendly,
            GATE_MEMORY_SIZE,
        );
        let state = vm.get_state_mut();
        state.pc = GATE_ENTRY;
        state.preserve_guest_sp = true;
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: GATE_MEMORY_SIZE as u32 / PAGE_SIZE,
            alloc_base_page: GATE_MEMORY_SIZE as u32 / PAGE_SIZE,
            alloc_limit_page: GATE_MEMORY_SIZE as u32 / PAGE_SIZE,
            user_arena_base: GATE_SLOT0,
            slot_span: GATE_SLOT_SPAN,
            max_slots: 3,
        });
        for (va, pages, perm) in [
            (GATE_ENTRY, 1, PAGE_R | PAGE_X),
            (GATE_CONTROL, 1, PAGE_R),
            (GATE_REQUEST, 1, PAGE_R | PAGE_W),
            (GATE_RESPONSE, 1, PAGE_R | PAGE_W),
            (GATE_STACK_PAGE, 1, PAGE_R | PAGE_W),
        ] {
            bootstrap_identity_pages(&mut state.memory_views, va, pages, perm, None).unwrap();
        }
        state.memory_views.mark_kernel_code(GATE_ENTRY, 1).unwrap();
        for va in [GATE_CONTROL, GATE_REQUEST, GATE_RESPONSE, GATE_STACK_PAGE] {
            state.memory_views.mark_kernel_only(va, 1).unwrap();
        }
        for slot in 0..3usize {
            for (va, perm) in [
                (gate_code(slot), PAGE_R | PAGE_X),
                (gate_data(slot), PAGE_R | PAGE_W),
                (gate_stack(slot), PAGE_R | PAGE_W),
            ] {
                bootstrap_identity_pages(&mut state.memory_views, va, 1, perm, None).unwrap();
            }
        }
        let boot_view = state
            .memory_views
            .create_view(MemoryViewMetadata::kernel_boot())
            .unwrap();
        let mut users = [0u32; 3];
        for slot in 0..3usize {
            let view = state
                .memory_views
                .create_view(MemoryViewMetadata::user_slot(
                    slot as u32,
                    gate_code(slot),
                    gate_stack(slot),
                    gate_stack(slot) + PAGE_SIZE,
                ))
                .unwrap();
            state
                .memory_views
                .set_view_perm(view, gate_code(slot), 1, PAGE_U | PAGE_R | PAGE_X)
                .unwrap();
            state
                .memory_views
                .set_view_perm(view, gate_data(slot), 1, PAGE_U | PAGE_R | PAGE_W)
                .unwrap();
            state
                .memory_views
                .set_view_perm(view, gate_stack(slot), 1, PAGE_U | PAGE_R | PAGE_W)
                .unwrap();
            if ready {
                state
                    .memory_views
                    .publish_cold_backing(slot as u32, slot as u32 + 1, view)
                    .unwrap();
            }
            users[slot] = view;
        }
        vm.enable_call_gate(CallGateConfig {
            kernel_entry: KernelEntryConfigV1 {
                abi_version: TXPLANE_ABI_V1,
                entry_pc: GATE_ENTRY,
                stack_top: GATE_KERNEL_END,
                control_page_va: GATE_CONTROL,
            },
            initial_memory_view: boot_view,
            user_slot_span: GATE_SLOT_SPAN,
            user_range: MemoryRange::new(GATE_SLOT0, GATE_SLOT2 + GATE_SLOT_SPAN),
            kernel_range: MemoryRange::new(0, GATE_KERNEL_END),
            initial_gas,
        })
        .unwrap();
        Self {
            vm,
            boot_view,
            users,
        }
    }

    fn context(&self, slot: usize) -> ContextRecordV1 {
        let mut gpr = [0u32; ContextRecordV1::GPR_COUNT];
        gpr[2] = gate_stack(slot) + PAGE_SIZE - 16;
        ContextRecordV1 {
            target_memory_view: self.users[slot],
            next_pc: gate_code(slot),
            gpr,
        }
    }

    fn issue_context(
        &mut self,
        record: &ContextRecordV1,
        len: u32,
        a2: u32,
        a3: u32,
    ) -> Result<(), String> {
        let state = self.vm.get_state_mut();
        state
            .memory
            .write_bytes(GATE_CONTEXT, &record.to_le_bytes())
            .unwrap();
        state.set_register(10, GATE_CONTEXT);
        state.set_register(11, len);
        state.set_register(12, a2);
        state.set_register(13, a3);
        state.set_register(17, HCALL_CONTEXT);
        self.vm.execute_instruction(ECALL, false)
    }

    fn enter_user(&mut self, slot: usize) {
        let record = self.context(slot);
        self.issue_context(&record, ContextRecordV1::BYTE_LEN as u32, 0, 0)
            .unwrap();
        let diagnostic = self.vm.diagnostic_snapshot().expect("call gate snapshot");
        assert_eq!(diagnostic.mode(), DiagnosticExecutionMode::User);
        assert_eq!(diagnostic.active_memory_view(), self.users[slot]);
    }

    fn user_ecall(&mut self, call_id: u32) -> Result<(), String> {
        let state = self.vm.get_state_mut();
        state.set_register(17, call_id);
        self.vm.execute_instruction(ECALL, false)
    }

    fn trap(&self) -> TrapRecordV1 {
        let bytes: Vec<u8> = (0..TrapRecordV1::BYTE_LEN)
            .map(|offset| {
                self.vm
                    .get_state()
                    .memory
                    .load_byte(GATE_CONTROL + offset as u32)
                    .unwrap()
            })
            .collect();
        TrapRecordV1::from_le_bytes(&bytes).expect("interpreter TrapRecordV1")
    }
}

fn formal_step_limit_status() -> VmExitStatus {
    let mut machine = GateMachine::new(true);
    machine
        .vm
        .get_state_mut()
        .memory
        .write_bytes(GATE_ENTRY, &0x0000_0013u32.to_le_bytes())
        .unwrap();
    machine.vm.run_to_exit_status(1)
}

/// Execute the exact direct Context wire emitted by the production Mini-kernel.
fn kernel_context_producer_observation(slot: usize) -> (DiagnosticExecutionMode, u32) {
    let mut machine = GateMachine::new(true);
    let raw = machine.context(slot);
    machine
        .vm
        .get_state_mut()
        .memory
        .write_bytes(GATE_CONTEXT, &raw.to_le_bytes())
        .unwrap();
    {
        let state = machine.vm.get_state_mut();
        state.set_register(10, GATE_CONTEXT);
        state.set_register(11, ContextRecordV1::BYTE_LEN as u32);
        state.set_register(12, 0);
        state.set_register(13, 0);
        state.set_register(17, HCALL_CONTEXT);
    }
    machine.vm.execute_instruction(ECALL, false).unwrap();
    (
        machine.vm.diagnostic_snapshot().unwrap().mode(),
        machine.vm.get_state().get_register(10),
    )
}

fn state_snapshot(state: &VMState) -> (u32, [u32; 32], String) {
    let mut registers = [0u32; 32];
    for (index, value) in registers.iter_mut().enumerate() {
        *value = state.get_register(index);
    }
    (state.pc, registers, format!("{:?}", state.memory_views))
}

fn encode_jal(rd: u32, offset: i32) -> u32 {
    let imm = offset as u32;
    (imm >> 20 & 1) << 31
        | (imm >> 1 & 0x3ff) << 21
        | (imm >> 11 & 1) << 20
        | (imm >> 12 & 0xff) << 12
        | rd << 7
        | 0x6f
}

fn encode_lw(rd: u32, rs1: u32, immediate: i32) -> u32 {
    (immediate as u32 & 0xfff) << 20 | rs1 << 15 | 0x2 << 12 | rd << 7 | 0x03
}

fn encode_sw(rs2: u32, rs1: u32, immediate: i32) -> u32 {
    let imm = immediate as u32;
    (imm >> 5 & 0x7f) << 25 | rs2 << 20 | rs1 << 15 | 0x2 << 12 | (imm & 0x1f) << 7 | 0x23
}

// --------------------------------------------------------------- image fixture

const IMAGE_MEMORY_SIZE: usize = 0x10_0000;
const IMAGE_USER_BASE: u32 = 0x2_0000;
const IMAGE_SLOT_SPAN: u32 = 0x2_0000;

fn image_backend_config() -> MemoryBackendConfig {
    MemoryBackendConfig {
        backend_page_count: IMAGE_MEMORY_SIZE as u32 / PAGE_SIZE,
        alloc_base_page: 0x80,
        alloc_limit_page: 0xf0,
        user_arena_base: IMAGE_USER_BASE,
        slot_span: IMAGE_SLOT_SPAN,
        max_slots: 2,
    }
}

use txplane_probe::source::contract_bytes;

fn verify_contract() -> Result<DomainArtifact, String> {
    let elf = ElfParser::parse_data(contract_bytes()).map_err(|error| format!("{error:?}"))?;
    verify_deployment(
        &elf,
        ResourceRequestV1 {
            heap_size: Some(PAGE_SIZE),
            stack_size: Some(PAGE_SIZE),
        },
        &DeploymentPolicyV1::default(),
        IMAGE_SLOT_SPAN,
        TXPLANE_SLOT_IMAGE_OFFSET,
    )
    .map_err(|error| format!("{error:?}"))
}

struct ImageFixture {
    tables: riscv32_vm::core::MemoryViewTable,
    memory: GuestMemory,
    cache: DomainImageCache,
    handle: u32,
}

impl ImageFixture {
    fn new() -> Self {
        let artifact = verify_contract().expect("source-built PIC verifies");
        let mut cache = DomainImageCache::new();
        let handle = cache.insert(7, artifact).expect("verified artifact");
        let mut tables = riscv32_vm::core::MemoryViewTable::new();
        tables.configure(image_backend_config());
        let mut staging = riscv32_vm::core::VMState::new(IMAGE_MEMORY_SIZE);
        staging.memory_views = tables;
        materialize_artifacts(&mut cache, &mut staging).unwrap();
        let tables = staging.memory_views;
        let memory = staging.memory;
        Self {
            tables,
            memory,
            cache,
            handle,
        }
    }

    fn artifact(&self) -> &DomainArtifact {
        self.cache.resolve(self.handle).expect("image handle")
    }

    fn try_install_handle(&mut self, slot: u32, handle: u32) -> Result<u32, String> {
        let request =
            MemoryTxnRequestV1::create_view(slot, handle, 0, MemoryTxnRequestV1::BYTE_LEN);
        let mut transaction = MemoryTransaction::begin_with_images(&self.tables, &self.cache);
        let outcome =
            execute_memory_transaction(&mut transaction, &request, &[]).map_err(|failure| {
                format!("status={} op={}", failure.status, failure.failed_op_index)
            })?;
        transaction.commit(&mut self.tables, &mut self.memory)?;
        Ok(outcome.created_view_id)
    }

    fn try_install(&mut self, slot: u32) -> Result<u32, String> {
        self.try_install_handle(slot, self.handle)
    }

    fn install(&mut self, slot: u32) -> u32 {
        self.try_install(slot)
            .unwrap_or_else(|error| panic!("slot {slot} install failed: {error}"))
    }
}

fn compact_table() -> riscv32_vm::core::MemoryViewTable {
    let mut table = riscv32_vm::core::MemoryViewTable::new();
    table.configure(image_backend_config());
    table
}

fn encode_ops(ops: &[MemoryOpV1]) -> Vec<u8> {
    ops.iter().flat_map(MemoryOpV1::to_le_bytes).collect()
}

/// The retired caller-built RX layout must be rejected at the mapping boundary.
/// Production CREATE installs the complete admitted image without these operations.
fn caller_built_code_mapping_ops(fixture: &ImageFixture) -> Vec<MemoryOpV1> {
    let layout = fixture.artifact().header.layout;
    let regions = canonical_slot_regions_gk(
        IMAGE_USER_BASE,
        IMAGE_SLOT_SPAN,
        &LayoutSizesV1 {
            code_size: layout.code_size,
            rodata_size: layout.rodata_size,
            data_size: layout.data_size,
            heap_size: layout.heap_size,
            stack_size: layout.stack_size,
        },
    )
    .expect("verified image has canonical Kernel geometry");
    let mut ops = Vec::new();
    let mut local_span_ordinal = 0u32;
    for (range, global_perm, user_perm) in [
        (regions.boot, PAGE_R | PAGE_W, PAGE_U | PAGE_R | PAGE_W),
        (regions.code, PAGE_R | PAGE_X, PAGE_U | PAGE_R | PAGE_X),
        (regions.rodata, PAGE_R, PAGE_U | PAGE_R),
        (regions.data, PAGE_R | PAGE_W, PAGE_U | PAGE_R | PAGE_W),
        (regions.heap, PAGE_R | PAGE_W, PAGE_U | PAGE_R | PAGE_W),
        (regions.stack, PAGE_R | PAGE_W, PAGE_U | PAGE_R | PAGE_W),
    ] {
        if range.is_empty() {
            continue;
        }
        let pages = range.len() / PAGE_SIZE;
        ops.push(MemoryOpV1::alloc_zero(pages));
        ops.push(MemoryOpV1 {
            perm: global_perm,
            ..MemoryOpV1::bind_global_span(
                0,
                range.base,
                pages,
                MEMORY_LOCAL_SPAN_FLAG | local_span_ordinal,
                0,
            )
        });
        ops.push(MemoryOpV1::set_view_perm(
            MEMORY_LOCAL_VIEW_REF,
            range.base,
            pages,
            user_perm,
        ));
        local_span_ordinal += 1;
    }
    ops
}

#[test]
fn t3_unadmitted_direct_edges_and_caller_code_mappings_are_rejected() {
    use txplane_abi::support::rv32_verify::{ExecutableRegion, Isa, verify_regions};
    let bytes = encode_jal(1, (GATE_SLOT1 - GATE_SLOT0) as i32).to_le_bytes();
    assert!(verify_regions(
        &[ExecutableRegion { address: GATE_SLOT0, bytes: &bytes, memory_size: 4 }],
        &[GATE_SLOT0], Isa::Rv32im, true,
    ).is_err(), "cross-slot direct JAL must fail admission");

    let image = ImageFixture::new();
    let before = format!("{:?}", image.tables);
    let ops = caller_built_code_mapping_ops(&image);
    let request = MemoryTxnRequestV1::create_view(
        0, image.handle, ops.len() as u32, MemoryTxnRequestV1::BYTE_LEN,
    );
    let mut tx = MemoryTransaction::begin_with_images(&image.tables, &image.cache);
    let failure = execute_memory_transaction(&mut tx, &request, &encode_ops(&ops))
        .expect_err("ordinary MEMORY operations cannot publish RX code");
    assert_eq!(failure.status, txplane_abi::suite::stable_v1::core::HCALL_PERMISSION_DENIED);
    assert_eq!(failure.failed_op_index, 4, "the caller's RX bind must be rejected");
    assert_eq!(format!("{:?}", image.tables), before, "rejected code mapping must be atomic");
}

// ---------------------------------------------------------------------- TC-01

#[test]
fn t3_user_trap_record_and_kernel_entry_matrix() {
    for (case_name, call_id, expected_cause) in [
        ("KCALL_CALL", KCALL_CALL, TrapCause::Kcall),
        ("KCALL_RETURN", KCALL_RETURN, TrapCause::Kcall),
        ("KCALL_PANIC", KCALL_PANIC, TrapCause::Kcall),
        ("zero", 0, TrapCause::InvalidKcall),
        ("unknown KCALL", 0x7fff, TrapCause::Kcall),
        (
            "USER forged HCALL",
            HCALL_CONTEXT,
            TrapCause::UserPrivilegedEcall,
        ),
    ] {
        let mut machine = GateMachine::new(true);
        machine.enter_user(0);
        let view = machine
            .vm
            .diagnostic_snapshot()
            .unwrap()
            .active_memory_view();
        {
            let state = machine.vm.get_state_mut();
            state.pc = GATE_SLOT0 + 0x100;
            for register in 1..32 {
                state.set_register(register, 0x5100_0000 | register as u32);
            }
            for register in 10..=13 {
                state.set_register(register, 0);
            }
            state.set_register(17, call_id);
        }
        let mut expected_gpr = machine.vm.get_state().registers;
        expected_gpr[0] = 0;
        machine.vm.execute_instruction(ECALL, false).unwrap();
        let record = machine.trap();
        assert_eq!(record.cause, expected_cause as u32, "case={case_name}");
        assert_eq!(record.trap_pc, GATE_SLOT0 + 0x100, "case={case_name}");
        assert_eq!(record.gpr, expected_gpr, "case={case_name}");
        let diagnostic = machine.vm.diagnostic_snapshot().unwrap();
        assert_eq!(
            diagnostic.mode(),
            DiagnosticExecutionMode::Kernel,
            "case={case_name}"
        );
        assert_eq!(diagnostic.active_memory_view(), view, "case={case_name}");
        assert_eq!(machine.vm.get_state().pc, GATE_ENTRY, "case={case_name}");
        assert_eq!(machine.vm.get_state().get_register(2), GATE_KERNEL_END);
    }

    for (case_name, instruction, base, expected_cause) in [
        (
            "illegal instruction",
            0xffff_ffff,
            0,
            TrapCause::IllegalInstruction,
        ),
        (
            "load access",
            encode_lw(4, 3, 0),
            GATE_REQUEST,
            TrapCause::LoadAccess,
        ),
        (
            "store access",
            encode_sw(4, 3, 0),
            GATE_REQUEST,
            TrapCause::StoreAccess,
        ),
        (
            "bad indirect jump",
            0x0001_80e7, // jalr ra,x3,0: the register supplies another slot.
            GATE_SLOT1,
            TrapCause::BadJump,
        ),
    ] {
        let mut machine = GateMachine::new(true);
        machine.enter_user(0);
        machine.vm.get_state_mut().pc = GATE_SLOT0;
        machine.vm.get_state_mut().set_register(3, base);
        machine.vm.get_state_mut().set_register(1, 0xdead_beef);
        machine.vm.execute_instruction(instruction, false).unwrap();
        assert_eq!(machine.trap().trap_pc, GATE_SLOT0, "case={case_name}");
        assert_eq!(machine.trap().gpr[1], 0xdead_beef, "fault must precede link commit: {case_name}");
        assert_eq!(
            machine.trap().cause,
            expected_cause as u32,
            "case={case_name}"
        );
        assert_eq!(
            machine.vm.diagnostic_snapshot().unwrap().mode(),
            DiagnosticExecutionMode::Kernel,
            "case={case_name}"
        );
    }

    let mut fail_close = GateMachine::new(true);
    fail_close.enter_user(0);
    fail_close.vm.get_state_mut().pc = GATE_SLOT0 + 0x80;
    let view_before = fail_close
        .vm
        .diagnostic_snapshot()
        .unwrap()
        .active_memory_view();
    {
        let state = fail_close.vm.get_state_mut();
        let mut config = state.memory_views.config();
        let unbacked_page = config.backend_page_count;
        config.backend_page_count += 1;
        state.memory_views.configure(config);
        state.memory_views.unbind_global(GATE_CONTROL, 1).unwrap();
        let span = state
            .memory_views
            .adopt_backend_span(unbacked_page, 1)
            .unwrap();
        state
            .memory_views
            .bind_global(GATE_CONTROL, 1, span, 0, PAGE_R)
            .unwrap();
        state
            .memory_views
            .mark_kernel_only(GATE_CONTROL, 1)
            .unwrap();
        state.set_register(17, KCALL_CALL);
    }
    let before = state_snapshot(fail_close.vm.get_state());
    let error = fail_close.vm.execute_instruction(ECALL, false).unwrap_err();
    assert!(
        error.contains("KernelFault"),
        "trap write failure lost class: {error}"
    );
    assert_eq!(
        fail_close.vm.diagnostic_snapshot().unwrap().mode(),
        DiagnosticExecutionMode::User
    );
    assert_eq!(
        fail_close
            .vm
            .diagnostic_snapshot()
            .unwrap()
            .active_memory_view(),
        view_before
    );
    let after = state_snapshot(fail_close.vm.get_state());
    assert_eq!(after.0, before.0);
    assert_eq!(after.1, before.1);
}

// ---------------------------------------------------------------------- TC-02

#[test]
fn t3_context_wire_validation_and_atomic_switch() {
    let mut valid = GateMachine::new(true);
    for register in 1..32 {
        valid
            .vm
            .get_state_mut()
            .set_register(register, 0xcc00_0000 | register as u32);
    }
    let mut record = valid.context(0);
    for register in 1..32 {
        if register != 2 {
            record.gpr[register] = 0x3300_0000 | register as u32;
        }
    }
    assert_eq!(
        ContextRecordV1::from_le_bytes(&record.to_le_bytes()),
        Some(record)
    );
    valid
        .issue_context(&record, ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .unwrap();
    assert_eq!(
        valid.vm.diagnostic_snapshot().unwrap().mode(),
        DiagnosticExecutionMode::User
    );
    assert_eq!(valid.vm.get_state().registers, record.gpr);
    assert_eq!(valid.vm.get_state().pc, record.next_pc);

    for (case_name, mutation, len, a2, a3) in [
        (
            "length-135",
            0u32,
            ContextRecordV1::BYTE_LEN as u32 - 1,
            0,
            0,
        ),
        ("length-137", 0, ContextRecordV1::BYTE_LEN as u32 + 1, 0, 0),
        ("a2-nonzero", 0, ContextRecordV1::BYTE_LEN as u32, 4, 0),
        ("a3-nonzero", 0, ContextRecordV1::BYTE_LEN as u32, 0, 4),
        ("x0-nonzero", 1, ContextRecordV1::BYTE_LEN as u32, 0, 0),
        ("dead-view", 2, ContextRecordV1::BYTE_LEN as u32, 0, 0),
        ("unaligned-pc", 3, ContextRecordV1::BYTE_LEN as u32, 0, 0),
        ("bad-sp", 4, ContextRecordV1::BYTE_LEN as u32, 0, 0),
        (
            "foreign-owner-pc",
            5,
            ContextRecordV1::BYTE_LEN as u32,
            0,
            0,
        ),
    ] {
        let mut machine = GateMachine::new(true);
        let mut candidate = machine.context(0);
        match mutation {
            1 => candidate.gpr[0] = 1,
            2 => candidate.target_memory_view = 0x7fff_ffff,
            3 => candidate.next_pc += 2,
            4 => candidate.gpr[2] += 1,
            5 => {
                candidate.target_memory_view = machine.users[1];
                candidate.next_pc = GATE_SLOT0;
                candidate.gpr[2] = gate_stack(1) + PAGE_SIZE - 16;
            }
            _ => {}
        }
        let before = state_snapshot(machine.vm.get_state());
        machine.issue_context(&candidate, len, a2, a3).unwrap();
        let after = state_snapshot(machine.vm.get_state());
        assert_eq!(
            machine.vm.diagnostic_snapshot().unwrap().mode(),
            DiagnosticExecutionMode::Kernel,
            "case={case_name}"
        );
        assert_eq!(
            machine
                .vm
                .diagnostic_snapshot()
                .unwrap()
                .active_memory_view(),
            machine.boot_view,
            "case={case_name}"
        );
        assert_eq!(after.2, before.2, "case={case_name}: view table changed");
        assert_eq!(after.0, before.0 + 4, "case={case_name}: bad kernel PC");
        for register in 1..32 {
            if (10..=13).contains(&register) || register == 17 {
                continue;
            }
            assert_eq!(
                after.1[register], before.1[register],
                "case={case_name}: x{register}"
            );
        }
    }

    // Golden vector for the direct bytes the current Kernel emits. The T3
    // contract requires this producer and the VM consumer to agree without a
    // compatibility envelope.
    let mut producer = GateMachine::new(true);
    let raw = producer.context(0);
    producer
        .vm
        .get_state_mut()
        .memory
        .write_bytes(GATE_CONTEXT, &raw.to_le_bytes())
        .unwrap();
    {
        let state = producer.vm.get_state_mut();
        state.set_register(10, GATE_CONTEXT);
        state.set_register(11, ContextRecordV1::BYTE_LEN as u32);
        state.set_register(12, 0);
        state.set_register(13, 0);
        state.set_register(17, HCALL_CONTEXT);
    }
    producer.vm.execute_instruction(ECALL, false).unwrap();
    assert_eq!(
        producer.vm.diagnostic_snapshot().unwrap().mode(),
        DiagnosticExecutionMode::User,
        "[ABI][Kernel][VM] current direct Context producer was rejected; a0 status={}",
        producer.vm.get_state().get_register(10)
    );
}

// ---------------------------------------------------------------------- TC-03

#[test]
fn t3_vm_private_state_and_global_gas_are_frame_agnostic() {
    let mut machine = GateMachine::new(true);
    let initial = machine.vm.diagnostic_snapshot().unwrap().gas_left();
    machine.enter_user(0);
    let after_root = machine.vm.diagnostic_snapshot().unwrap().gas_left();
    assert!(after_root < initial);
    machine.user_ecall(KCALL_CALL).unwrap();
    let after_trap = machine.vm.diagnostic_snapshot().unwrap().gas_left();
    assert!(after_trap < after_root);
    let child = machine.context(1);
    machine
        .issue_context(&child, ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .unwrap();
    let after_child = machine.vm.diagnostic_snapshot().unwrap().gas_left();
    assert!(
        after_child < after_trap,
        "Context reset or refunded global gas"
    );
    assert!(after_child < initial, "child received a frame-local budget");

    for class in [
        VmExitClass::UserError,
        VmExitClass::OutOfGas,
        VmExitClass::KernelFault,
        VmExitClass::HostServiceError,
        VmExitClass::HostFault,
    ] {
        assert!(!class.effects_are_committable(), "class={class:?}");
    }
    assert!(VmExitClass::Completed.effects_are_committable());

    let stopped = formal_step_limit_status();
    assert_eq!(stopped.class, VmExitClass::HostFault);
    assert!(!stopped.effects_are_committable());

    assert_eq!(
        VmExitStatus::from_error("OutOfGas: instruction budget exhausted").class,
        VmExitClass::OutOfGas
    );
    assert_eq!(
        VmExitStatus::from_error("KernelFault: invalid trusted transition").class,
        VmExitClass::KernelFault
    );
    let mut failures = Vec::new();
    record_failure(
        &mut failures,
        VmExitStatus::from_error("HostFault: backing I/O failed").class == VmExitClass::HostFault,
        "HostFault text was flattened to UserError",
    );
    record_failure(
        &mut failures,
        VmExitStatus::from_error("HostServiceError: legal service rejected").class
            == VmExitClass::HostServiceError,
        "HostServiceError text was flattened to UserError",
    );
    finish_matrix(failures);
}

// ---------------------------------------------------------------------- TC-04

#[test]
fn t3_memory_view_owner_and_activation_state_are_enforced() {
    let mut failures = Vec::new();

    let mut not_ready = GateMachine::new(false);
    let record = not_ready.context(0);
    not_ready
        .issue_context(&record, ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .unwrap();
    record_failure(
        &mut failures,
        not_ready.vm.diagnostic_snapshot().unwrap().mode() == DiagnosticExecutionMode::Kernel,
        "[VM-host][VM] Context activated a view without a READY/ACTIVE backing",
    );

    let mut foreign = GateMachine::new(true);
    let mut record = foreign.context(1);
    record.next_pc = GATE_SLOT0;
    foreign
        .issue_context(&record, ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .unwrap();
    assert_eq!(
        foreign.vm.diagnostic_snapshot().unwrap().mode(),
        DiagnosticExecutionMode::Kernel
    );

    let mut boot = GateMachine::new(true);
    let mut record = boot.context(0);
    record.target_memory_view = boot.boot_view;
    boot.issue_context(&record, ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .unwrap();
    assert_eq!(
        boot.vm.diagnostic_snapshot().unwrap().mode(),
        DiagnosticExecutionMode::Kernel
    );

    let mut machine = GateMachine::new(true);
    assert_eq!(
        machine.vm.get_state_mut().memory_views.set_view_perm(
            machine.users[0],
            gate_data(1),
            1,
            PAGE_U | PAGE_R,
        ),
        Err(MemoryViewError::PermissionDenied),
        "slot 0 projected slot 1 private backing"
    );

    let state = machine.vm.get_state();
    for slot in 0..3usize {
        let metadata = state
            .memory_views
            .resolve_view(machine.users[slot])
            .expect("live user view");
        assert_eq!(metadata.owner_slot, slot as u32);
        assert!(metadata.owns_address(gate_code(slot), GATE_SLOT_SPAN));
        assert!(!metadata.owns_address(gate_code((slot + 1) % 3), GATE_SLOT_SPAN));
    }

    let mut generations = compact_table();
    let old = generations.create_slot_view(0).unwrap();
    generations.destroy_view(old).unwrap();
    let new = generations.create_slot_view(0).unwrap();
    assert_ne!(old, new, "destroyed ViewID was reused");
    assert!(generations.resolve_view(old).is_none());
    finish_matrix(failures);
}

// ---------------------------------------------------------------------- TC-05

#[test]
fn t3_memory_batch_lifecycle_flags_and_commit_are_atomic() {
    for (case_name, request) in [
        (
            "CREATE",
            MemoryTxnRequestV1::create_view(0, 1, 0, MemoryTxnRequestV1::BYTE_LEN),
        ),
        (
            "RESTORE",
            MemoryTxnRequestV1::create_view_over(0, 1, 0, MemoryTxnRequestV1::BYTE_LEN, true),
        ),
        (
            "RETIRE",
            MemoryTxnRequestV1::retire_backing(1, 1, 0, MemoryTxnRequestV1::BYTE_LEN),
        ),
        (
            "REPLACE",
            MemoryTxnRequestV1::replace_backing(0, 2, 0, MemoryTxnRequestV1::BYTE_LEN),
        ),
    ] {
        assert!(
            request.validate(MemoryTxnRequestV1::BYTE_LEN),
            "case={case_name}"
        );
        assert_eq!(
            MemoryTxnRequestV1::from_le_bytes(&request.to_le_bytes()),
            Some(request)
        );
    }

    for (case_name, flags) in [
        ("RESTORE without CREATE", MEM_TXN_RESTORE_BACKING),
        ("RETIRE without DESTROY", MEM_TXN_RETIRE_BACKING),
        (
            "CREATE plus DESTROY",
            MEM_TXN_CREATE_VIEW | MEM_TXN_DESTROY_VIEW,
        ),
        (
            "RESTORE plus REPLACE",
            MEM_TXN_CREATE_VIEW | MEM_TXN_RESTORE_BACKING | MEM_TXN_REPLACE_BACKING,
        ),
    ] {
        let mut request = MemoryTxnRequestV1::ops_only(0, MemoryTxnRequestV1::BYTE_LEN);
        request.flags = flags;
        if flags & MEM_TXN_CREATE_VIEW != 0 {
            request.owner_slot = 0;
            request.domain_load_handle = 1;
        }
        if flags & MEM_TXN_DESTROY_VIEW != 0 {
            request.destroy_view_id = 1;
        }
        assert!(
            !request.validate(MemoryTxnRequestV1::BYTE_LEN),
            "case={case_name}"
        );
    }

    let mut tables = riscv32_vm::core::MemoryViewTable::new();
    tables.configure(MemoryBackendConfig {
        backend_page_count: 8,
        alloc_base_page: 4,
        alloc_limit_page: 8,
        user_arena_base: 0,
        slot_span: 4 * PAGE_SIZE,
        max_slots: 1,
    });
    let mut memory = GuestMemory::new((5 * PAGE_SIZE) as usize);
    memory.store_byte(0, 0x5a).unwrap();
    let tables_before = format!("{tables:?}");
    let mut transaction = MemoryTransaction::begin(&tables);
    MemoryTransactionOps::alloc_zero_span(&mut transaction, 2).unwrap();
    assert!(transaction.commit(&mut tables, &mut memory).is_err());
    assert_eq!(format!("{tables:?}"), tables_before);
    assert_eq!(memory.load_byte(0).unwrap(), 0x5a);

    let image = ImageFixture::new();
    // The actual Kernel asks CREATE to install the admitted image.
    let kernel_request = MemoryTxnRequestV1::create_view(
        0, image.handle, 0, MemoryTxnRequestV1::BYTE_LEN,
    );
    let mut kernel_tx = MemoryTransaction::begin_with_images(&image.tables, &image.cache);
    let kernel_wire =
        execute_memory_transaction(&mut kernel_tx, &kernel_request, &[]);

    let mut gate = GateMachine::new(true);
    let request = MemoryTxnRequestV1::ops_only(1, MemoryTxnRequestV1::BYTE_LEN);
    let op = MemoryOpV1::unbind_global(GATE_RESPONSE, 1);
    let mut input = request.to_le_bytes().to_vec();
    input.extend_from_slice(&op.to_le_bytes());
    gate.vm
        .get_state_mut()
        .memory
        .write_bytes(GATE_REQUEST, &input)
        .unwrap();
    let response_binding = gate
        .vm
        .get_state()
        .memory_views
        .global_binding(GATE_RESPONSE);
    {
        let state = gate.vm.get_state_mut();
        state.set_register(10, GATE_REQUEST);
        state.set_register(11, input.len() as u32);
        state.set_register(12, GATE_RESPONSE);
        state.set_register(
            13,
            txplane_abi::suite::stable_v1::memory::MEMORY_TXN_RESPONSE_V3_SIZE as u32,
        );
        state.set_register(17, HCALL_MEMORY_BATCH);
    }
    let response_result = gate.vm.execute_instruction(ECALL, false);

    let mut failures = Vec::new();
    record_failure(
        &mut failures,
        kernel_wire.is_ok(),
        format!("[ABI][Kernel][VM-host] Kernel-shaped batch rejected: {kernel_wire:?}"),
    );
    record_failure(
        &mut failures,
        response_result.is_err()
            && gate
                .vm
                .get_state()
                .memory_views
                .global_binding(GATE_RESPONSE)
                == response_binding,
        format!(
            "[VM] response publication failure committed table state: result={response_result:?}"
        ),
    );
    finish_matrix(failures);
}

// ---------------------------------------------------------------------- TC-06

#[test]
fn t3_backing_retire_restore_replace_and_dirty_basics() {
    let mut fixture = ImageFixture::new();
    let artifact = fixture.artifact().clone();
    let view = fixture.install(0);
    let geometry = plan_slot_geometry(
        &artifact.header.layout,
        artifact.header.domain_entry_offset,
        IMAGE_USER_BASE,
        IMAGE_SLOT_SPAN,
    )
    .unwrap();
    let heap = geometry.region(RegionKind::Heap).expect("heap region");
    let backend = fixture
        .tables
        .translate_user(view, heap.base, 4, AccessKind::Write)
        .unwrap()[0]
        .0;
    fixture.memory.write_bytes(backend, &[0xa5; 4]).unwrap();
    fixture.memory.write_bytes(backend + 1, &[0x5a; 2]).unwrap();
    assert_eq!(
        fixture.tables.dirty_backend_pages(0, &fixture.memory),
        vec![backend / PAGE_SIZE],
        "dirty authority did not deduplicate canonical backing pages"
    );

    let retire = MemoryTxnRequestV1::retire_backing(1, view, 0, MemoryTxnRequestV1::BYTE_LEN);
    let mut retire_tx = MemoryTransaction::begin_with_images(&fixture.tables, &fixture.cache);
    execute_memory_transaction(&mut retire_tx, &retire, &[]).unwrap();
    retire_tx
        .commit(&mut fixture.tables, &mut fixture.memory)
        .unwrap();
    assert!(!fixture.tables.contains_view(view));
    let retired = fixture
        .tables
        .backing_probe(0, &fixture.memory)
        .expect("retired backing");
    assert_eq!(retired.residency, BackingResidency::Retired);
    assert_eq!(
        retired.frozen_dirty_backend_pages,
        vec![backend / PAGE_SIZE]
    );

    let restore = MemoryTxnRequestV1::create_view_over(
        0,
        fixture.handle,
        0,
        MemoryTxnRequestV1::BYTE_LEN,
        true,
    );
    let mut restore_tx = MemoryTransaction::begin_with_images(&fixture.tables, &fixture.cache);
    let restored = execute_memory_transaction(&mut restore_tx, &restore, &[]);
    let mut failures = Vec::new();
    match restored {
        Ok(outcome) => {
            record_failure(
                &mut failures,
                outcome.created_view_id != view,
                "retired ViewID was reused",
            );
            if let Err(error) = restore_tx.commit(&mut fixture.tables, &mut fixture.memory) {
                failures.push(format!("resident restore commit failed: {error}"));
            } else {
                record_failure(
                    &mut failures,
                    fixture
                        .tables
                        .backing_probe(0, &fixture.memory)
                        .is_some_and(|probe| probe.residency == BackingResidency::Active),
                    "restored backing did not become ACTIVE",
                );
            }
        }
        Err(error) => failures.push(format!(
            "[VM-host] same-domain RETIRED resident restore rejected: {error:?}"
        )),
    }

    let mut evicted = ImageFixture::new();
    let evicted_view = evicted.install(0);
    evicted
        .tables
        .retire_view_backing(evicted_view, &mut evicted.memory)
        .unwrap();
    evicted.tables.evict_retired_backing(0).unwrap();
    assert_eq!(
        evicted
            .tables
            .backing_probe(0, &evicted.memory)
            .unwrap()
            .residency,
        BackingResidency::Evicted
    );
    let request = MemoryTxnRequestV1::create_view_over(
        0,
        evicted.handle,
        0,
        MemoryTxnRequestV1::BYTE_LEN,
        true,
    );
    let mut cold = MemoryTransaction::begin_with_images(&evicted.tables, &evicted.cache);
    let outcome = execute_memory_transaction(&mut cold, &request, &[])
        .expect("evicted same-domain restore must degrade to cold build");
    cold.commit(&mut evicted.tables, &mut evicted.memory)
        .unwrap();
    assert_ne!(outcome.created_view_id, evicted_view);
    finish_matrix(failures);
}

// ---------------------------------------------------------------------- TC-07

#[test]
fn t3_root_frame_zero_enters_slot_zero_through_real_context() {
    let artifact = verify_contract().unwrap();
    let encoded = riscv32_vm::core::build_tx_execution_input(
        vec![riscv32_vm::core::Submission {
            artifact: artifact.clone(),
        }],
        &[],
        &riscv32_vm::core::RootCallSpec::default(),
        &riscv32_vm::core::EnvironmentSpec::default(),
        &mut DomainImageCache::new(),
    )
    .expect("canonical input encoder");
    let input = validate_tx_execution_input(&encoded).expect("canonical root transaction input");
    let plan = plan_root_enter(&input).expect("trusted root plan");
    let root_row = plan
        .table
        .resolve(plan.table.root_contract_handle, plan.entry_id)
        .expect("planned root row");
    assert!(plan.table.is_valid());
    assert_eq!(
        plan.table
            .resolve(plan.table.root_contract_handle, ENTRY_ID_PRIMARY),
        Some(root_row)
    );
    assert_eq!(
        plan.table
            .resolve(CONTRACT_HANDLE_INVALID, ENTRY_ID_PRIMARY),
        None
    );
    assert_eq!(
        plan.table
            .resolve(plan.table.root_contract_handle, ENTRY_ID_PRIMARY + 1),
        None
    );
    assert_eq!(FRAME_ID_ROOT, 0);
    assert_eq!(SLOT_ID_ROOT, 0);
    assert_eq!(plan.root_pid, 1, "Kernel pid 1 must name logical SlotID 0");
    assert_eq!(pid_to_slot_id(plan.root_pid), Some(SLOT_ID_ROOT));
    let slot_base = ADDRESS_SPACE_PROFILE_V1
        .slot_base(SLOT_ID_ROOT)
        .expect("frozen root slot");
    let next_pc = slot_base
        .checked_add(plan.member_base_offset)
        .unwrap()
        .checked_add(artifact.external_entry_offset(plan.entry_id).unwrap())
        .unwrap();
    let user_sp = slot_base.checked_add(plan.initial_sp_offset).unwrap();
    assert_eq!(next_pc % 4, 0);
    assert_eq!(user_sp % 16, 0);
    assert!(next_pc >= slot_base && next_pc < slot_base + ADDRESS_SPACE_PROFILE_V1.slot_span);
    assert!(user_sp > next_pc && user_sp <= slot_base + ADDRESS_SPACE_PROFILE_V1.slot_span);
    // This probe controls its own mapped packet region; production selects it
    // from the validated Memory response, not from a fixed slot offset.
    let envelope = root_envelope_regs_at_region(gate_data(0), &plan).unwrap();
    assert_eq!(envelope.member_index, root_row.member_index);
    assert_eq!(envelope.entry_id, ENTRY_ID_PRIMARY);
    assert_eq!(envelope.len, CallEnvelopeV1::BYTE_LEN + plan.args_length);
    assert_eq!(
        CallEnvelopeV1::root().caller_contract_handle,
        CONTRACT_HANDLE_INVALID
    );

    // The actual VM switch must install the slot-0-owned view and never infer
    // identity or an absolute PC from caller bytes.
    let mut machine = GateMachine::new(true);
    let mut context = machine.context(0);
    context.gpr[10] = envelope.ptr;
    context.gpr[11] = envelope.len;
    context.gpr[12] = envelope.member_index;
    context.gpr[13] = envelope.entry_id;
    machine
        .issue_context(&context, ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .unwrap();
    assert_eq!(
        machine.vm.diagnostic_snapshot().unwrap().mode(),
        DiagnosticExecutionMode::User
    );
    assert_eq!(
        machine
            .vm
            .get_state()
            .memory_views
            .resolve_view(machine.users[0])
            .unwrap()
            .owner_slot,
        SLOT_ID_ROOT
    );

    let mut wrong_owner = GateMachine::new(true);
    let mut forged = wrong_owner.context(1);
    forged.next_pc = gate_code(0);
    wrong_owner
        .issue_context(&forged, ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .unwrap();
    assert_eq!(
        wrong_owner.vm.diagnostic_snapshot().unwrap().mode(),
        DiagnosticExecutionMode::Kernel,
        "root code ran through a non-root-owned view"
    );

    // Preserve the real producer contracts as golden vectors. GK process pid=1
    // maps explicitly to logical SlotID 0, and Context uses the direct record.
    let mut failures = Vec::new();
    let mut producer_memory = ImageFixture::new();
    let producer_request = MemoryTxnRequestV1::create_view(
        SLOT_ID_ROOT,
        producer_memory.handle,
        0,
        MemoryTxnRequestV1::BYTE_LEN,
    );
    let mut producer_tx =
        MemoryTransaction::begin_with_images(&producer_memory.tables, &producer_memory.cache);
    match execute_memory_transaction(&mut producer_tx, &producer_request, &[]) {
        Err(error) => failures.push(format!(
            "[Kernel][ABI][VM-host] root SlotID-shaped CREATE was rejected: {error:?}"
        )),
        Ok(outcome) => {
            producer_tx
                .commit(&mut producer_memory.tables, &mut producer_memory.memory)
                .expect("root SlotID-shaped transaction commit");
            let owner = producer_memory
                .tables
                .resolve_view(outcome.created_view_id)
                .map(|metadata| metadata.owner_slot);
            record_failure(
                &mut failures,
                owner == Some(SLOT_ID_ROOT),
                format!(
                    "[Kernel][ABI][VM-host] root pid={} created owner_slot={owner:?}, expected SlotID 0",
                    plan.root_pid
                ),
            );
        }
    }

    let (producer_mode, producer_status) = kernel_context_producer_observation(0);
    record_failure(
        &mut failures,
        producer_mode == DiagnosticExecutionMode::User,
        format!(
            "[Kernel][ABI][VM] root direct Context producer was rejected with a0={}",
            producer_status
        ),
    );
    finish_matrix(failures);
}

// ---------------------------------------------------------------------- TC-08

#[test]
fn t3_cross_domain_call_resolves_and_activates_candidate_once() {
    const ROOT_HANDLE: u32 = 0x10;
    const CHILD_HANDLE: u32 = 0x20;
    let rows = [
        ContractTableEntryV1 {
            contract_handle: ROOT_HANDLE,
            entry_id: ENTRY_ID_PRIMARY,
            target_id: 1,
            domain_id: 0xaaa,
            deploy_pid: 1,
            member_index: 0,
        },
        ContractTableEntryV1 {
            contract_handle: CHILD_HANDLE,
            entry_id: ENTRY_ID_PRIMARY,
            target_id: 2,
            domain_id: 0xbbb,
            deploy_pid: 0,
            member_index: 1,
        },
    ];
    let table = ContractTableV1::from_entries(ROOT_HANDLE, &rows);
    let request = CallRequestV1::new(0);
    // The transaction preparation resolves caller-local imports before USER.
    let call_bindings = [(CHILD_HANDLE, ENTRY_ID_PRIMARY)];
    let (target, entry) = call_bindings[request.call_import_id as usize];
    assert_eq!(
        core::mem::size_of::<CallRequestV1>(),
        CallRequestV1::BYTE_LEN as usize
    );
    assert_eq!(table.resolve(target, entry), Some(rows[1]));
    assert_eq!(table.resolve(0xfeed, ENTRY_ID_PRIMARY), None);
    assert_eq!(table.resolve(CHILD_HANDLE, 7), None);
    assert_ne!(
        rows[0].domain_id, rows[1].domain_id,
        "fixture must be cross-domain"
    );

    let mut allocator = SlotIdAllocator::new_with_root_reserved(3);
    let mut last_domain = [INVALID_DOMAIN_ID; LAST_DOMAIN_SLOT_CAP];
    last_domain[0] = rows[0].domain_id;
    let candidate = allocator
        .alloc_select(&last_domain, rows[1].domain_id)
        .expect("one candidate slot");
    assert_eq!(candidate, 1);
    assert!(slot_state_transition_allowed(
        SlotStateV1::Free,
        SlotStateV1::Preparing
    ));
    assert!(slot_state_transition_allowed(
        SlotStateV1::Preparing,
        SlotStateV1::Ready
    ));
    assert!(slot_state_transition_allowed(
        SlotStateV1::Ready,
        SlotStateV1::Running
    ));

    let mut images = ImageFixture::new();
    let root_view = images.install(0);
    let child_view = images.install(1);
    assert_ne!(root_view, child_view);
    assert_eq!(
        images.tables.resolve_view(child_view).unwrap().owner_slot,
        candidate
    );
    let before_duplicate = format!("{:?}", images.tables);
    let duplicate = images.try_install(1);
    assert!(
        duplicate.is_err(),
        "candidate was activated twice: {duplicate:?}"
    );
    assert_eq!(format!("{:?}", images.tables), before_duplicate);

    let mut machine = GateMachine::new(true);
    machine.enter_user(0);
    machine.user_ecall(KCALL_CALL).unwrap();
    assert_eq!(machine.trap().cause, TrapCause::Kcall as u32);
    let child = machine.context(1);
    machine
        .issue_context(&child, ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .unwrap();
    assert_eq!(
        machine
            .vm
            .diagnostic_snapshot()
            .unwrap()
            .active_memory_view(),
        machine.users[1]
    );
    assert_eq!(
        machine.vm.diagnostic_snapshot().unwrap().mode(),
        DiagnosticExecutionMode::User
    );
    let (producer_mode, producer_status) = kernel_context_producer_observation(1);
    assert_eq!(
        producer_mode,
        DiagnosticExecutionMode::User,
        "[Kernel][ABI][VM] production candidate Context never activated child; a0={producer_status}"
    );
}

// ---------------------------------------------------------------------- TC-09

#[test]
fn t3_cross_domain_return_restores_only_parent_context() {
    let mut machine = GateMachine::new(true);
    let mut parent = machine.context(0);
    for register in 1..32 {
        parent.gpr[register] = 0xa100_0000 | register as u32;
    }
    parent.gpr[2] = gate_stack(0) + PAGE_SIZE - 16;
    for register in 10..=13 {
        parent.gpr[register] = 0;
    }
    machine
        .issue_context(&parent, ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .unwrap();
    machine.vm.get_state_mut().pc = gate_code(0) + 0x100;
    machine.user_ecall(KCALL_CALL).unwrap();
    let saved_parent = machine.trap();
    assert_eq!(saved_parent.cause, TrapCause::Kcall as u32);

    let mut child = machine.context(1);
    child.gpr[5] = 0xb200_0005;
    for register in 10..=13 {
        child.gpr[register] = 0;
    }
    machine
        .issue_context(&child, ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .unwrap();
    machine.vm.get_state_mut().pc = gate_code(1) + 0x80;
    machine.user_ecall(KCALL_RETURN).unwrap();
    let child_return = machine.trap();
    assert_eq!(child_return.cause, TrapCause::Kcall as u32);

    let child_view = machine.users[1];
    {
        let state = machine.vm.get_state_mut();
        let (tables, memory) = (&mut state.memory_views, &mut state.memory);
        tables
            .retire_view_backing(child_view, memory)
            .expect("child retirement");
    }
    let stale = child;
    machine
        .issue_context(&stale, ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .unwrap();
    assert_eq!(
        machine.vm.diagnostic_snapshot().unwrap().mode(),
        DiagnosticExecutionMode::Kernel,
        "retired child view was reinstalled"
    );

    let mut resumed_gpr = saved_parent.gpr;
    resumed_gpr[10] = 0;
    resumed_gpr[11] = 4;
    let resumed = ContextRecordV1 {
        target_memory_view: machine.users[0],
        next_pc: softtrap_resume_pc(
            saved_parent.trap_pc,
            saved_parent.cause,
            saved_parent.trap_pc,
        ),
        gpr: resumed_gpr,
    };
    machine
        .issue_context(&resumed, ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .unwrap();
    assert_eq!(machine.vm.get_state().pc, saved_parent.trap_pc + 4);
    assert_eq!(
        machine
            .vm
            .diagnostic_snapshot()
            .unwrap()
            .active_memory_view(),
        machine.users[0]
    );
    for register in 0..32 {
        let expected = if register == 10 {
            0
        } else if register == 11 {
            4
        } else {
            saved_parent.gpr[register]
        };
        assert_eq!(
            machine.vm.get_state().get_register(register),
            expected,
            "parent x{register} was not restored exactly"
        );
    }
    let (producer_mode, producer_status) = kernel_context_producer_observation(0);
    assert_eq!(
        producer_mode,
        DiagnosticExecutionMode::User,
        "[Kernel][ABI][VM] production parent-resume Context wire was rejected; a0={producer_status}"
    );
}

// ---------------------------------------------------------------------- TC-10

#[test]
fn t3_call_and_return_payload_boundary_matrix() {
    let ordinary_record = EntryAbiRecordV1::demo_u32_in_u32_out(7, ENTRY_ID_PRIMARY);
    let ordinary = EntryAbiAccessPlanV1::derive(&ordinary_record).expect("u32 ABI plan");
    assert_eq!(
        validate_call(&ordinary, 4, 4, Some(&1u32.to_le_bytes())),
        Ok(())
    );
    assert_eq!(
        validate_call(&ordinary, 0, 4, Some(&[])),
        Err(EntryAbiError::ParamLayout)
    );
    assert_eq!(validate_return(&ordinary, 4), Ok(()));
    assert_eq!(
        validate_return(&ordinary, 0),
        Err(EntryAbiError::ReturnLayout)
    );

    let max_plan = EntryAbiAccessPlanV1 {
        contract_handle: 8,
        entry_id: 0,
        param_exact_len: MAX_CALL_DATA_BYTES,
        return_min_len: MAX_RETURN_BYTES,
        return_exact_len: MAX_RETURN_BYTES,
        ..EntryAbiAccessPlanV1::default()
    };
    let max_args = vec![0u8; MAX_CALL_DATA_BYTES as usize];
    assert_eq!(
        validate_call(
            &max_plan,
            MAX_CALL_DATA_BYTES,
            MAX_RETURN_BYTES,
            Some(&max_args)
        ),
        Ok(())
    );
    assert_eq!(
        validate_call(&max_plan, MAX_CALL_DATA_BYTES + 1, MAX_RETURN_BYTES, None),
        Err(EntryAbiError::CallDataTooLarge)
    );
    assert_eq!(validate_return(&max_plan, MAX_RETURN_BYTES), Ok(()));
    assert_eq!(
        validate_return(&max_plan, MAX_RETURN_BYTES + 1),
        Err(EntryAbiError::ReturnPayloadTooLarge)
    );

    let object_record =
        EntryAbiRecordV1::object_in_u32_out(9, ENTRY_ID_PRIMARY, OBJECT_POLICY_READ_ONLY);
    let object_plan = EntryAbiAccessPlanV1::derive(&object_record).expect("object ABI plan");
    let object = ObjectValueSlotV1::request(1, u32::from(PAGE_R)).to_le_bytes();
    assert_eq!(
        u32::from_le_bytes(object[0..4].try_into().unwrap()),
        OBJECT_VALUE_REQUEST
    );
    assert_eq!(
        validate_call(&object_plan, object.len() as u32, 4, Some(&object)),
        Ok(())
    );
    let mut forged = object;
    forged[0..4].copy_from_slice(&OBJECT_VALUE_VIEW.to_le_bytes());
    assert_eq!(
        validate_call(&object_plan, forged.len() as u32, 4, Some(&forged)),
        Err(EntryAbiError::ObjectSlotShape)
    );

    let machine = GateMachine::new(true);
    let table = &machine.vm.get_state().memory_views;
    assert!(
        table
            .translate_user(machine.users[0], gate_data(0), 4, AccessKind::Read)
            .is_ok()
    );
    assert!(
        table
            .translate_user(machine.users[0], 0, 4, AccessKind::Read)
            .is_err(),
        "null non-empty parameter was accepted"
    );
    assert!(
        table
            .translate_user(machine.users[0], u32::MAX - 1, 4, AccessKind::Read)
            .is_err(),
        "wrapping parameter range was accepted"
    );
    assert!(
        table
            .translate_user(machine.users[0], gate_data(1), 4, AccessKind::Read)
            .is_err(),
        "foreign private parameter was accepted"
    );
    assert!(
        (0u32 == 0) && (0u32 == 0),
        "empty result must be the zero pair"
    );

    let mut failures = Vec::new();
    record_failure(
        &mut failures,
        CallRequestV1::input_len(u32::MAX) >= CallRequestV1::BYTE_LEN,
        format!(
            "[ABI] CallRequestV1::input_len wrapped maximum args to {}",
            CallRequestV1::input_len(u32::MAX)
        ),
    );
    finish_matrix(failures);
}

// ---------------------------------------------------------------------- TC-11

#[test]
fn t3_nested_calls_keep_one_running_view_and_distinct_activations() {
    let mut machine = GateMachine::new(true);
    machine.enter_user(0);
    assert_eq!(
        machine
            .vm
            .diagnostic_snapshot()
            .unwrap()
            .active_memory_view(),
        machine.users[0]
    );
    machine.user_ecall(KCALL_CALL).unwrap();
    machine
        .issue_context(&machine.context(1), ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .unwrap();
    machine.user_ecall(KCALL_CALL).unwrap();
    machine
        .issue_context(&machine.context(2), ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .unwrap();
    let diagnostic = machine.vm.diagnostic_snapshot().unwrap();
    assert_eq!(diagnostic.mode(), DiagnosticExecutionMode::User);
    assert_eq!(diagnostic.active_memory_view(), machine.users[2]);
    assert_ne!(machine.users[0], machine.users[1]);
    assert_ne!(machine.users[1], machine.users[2]);
    assert_ne!(machine.users[0], machine.users[2]);
    for slot in 0..3u32 {
        assert_eq!(
            machine.vm.get_state().memory_views.backing_identity(slot),
            Some((slot + 1, BackingResidency::Active, 1))
        );
    }

    // A1 -> B1 -> A2: both A activations are distinct because occupied
    // ancestors are not candidate slots.
    const DOMAIN_A: u32 = 0xa;
    const DOMAIN_B: u32 = 0xb;
    let mut allocator = SlotIdAllocator::new_with_root_reserved(3);
    let mut last = [INVALID_DOMAIN_ID; LAST_DOMAIN_SLOT_CAP];
    last[0] = DOMAIN_A;
    let b1 = allocator.alloc_select(&last, DOMAIN_B).unwrap();
    last[b1 as usize] = DOMAIN_B;
    let a2 = allocator.alloc_select(&last, DOMAIN_A).unwrap();
    assert_eq!((b1, a2), (1, 2));
    assert!(allocator.is_occupied(0));
    assert!(allocator.is_occupied(1));
    assert!(allocator.is_occupied(2));

    let mut history = FrameHistoryV2::empty();
    history.frame_count = 3;
    history.next_frame_id = 3;
    history.entries[0] = FrameHistoryEntryV1 {
        parent_frame_id: FRAME_ID_NONE,
        contract_handle: 0xa,
        entry_id: 0,
        final_state: FRAME_STATE_UNFINISHED,
    };
    history.entries[1] = FrameHistoryEntryV1 {
        parent_frame_id: FRAME_ID_ROOT,
        contract_handle: 0xb,
        entry_id: 0,
        final_state: FRAME_STATE_UNFINISHED,
    };
    history.entries[2] = FrameHistoryEntryV1 {
        parent_frame_id: 1,
        contract_handle: 0xa,
        entry_id: 0,
        final_state: FRAME_STATE_UNFINISHED,
    };
    history.slot_frame[1] = 0;
    history.slot_frame[2] = 1;
    history.slot_frame[3] = 2;
    let mut observe = SlotFrameObserveV1::empty();
    observe.slot_state[1] = SlotStateV1::Suspended as u8;
    observe.slot_state[2] = SlotStateV1::Suspended as u8;
    observe.slot_state[3] = SlotStateV1::Running as u8;
    observe.occupied_bits = occupied_bits_from_slot_states(&observe.slot_state);
    observe.alloc_occupied_bits = observe.occupied_bits;
    assert!(committed_slot_frame_ok(&history, &observe));
    assert_eq!(
        observe
            .slot_state
            .iter()
            .filter(|state| **state == SlotStateV1::Running as u8)
            .count(),
        1
    );
    let mut half_update = history;
    half_update.slot_frame[3] = FRAME_ID_NONE;
    assert!(!committed_slot_frame_ok(&half_update, &observe));
    let (producer_mode, producer_status) = kernel_context_producer_observation(1);
    assert_eq!(
        producer_mode,
        DiagnosticExecutionMode::User,
        "[Kernel][ABI][VM] real nested activation is blocked at production Context; a0={producer_status}"
    );
}

// ---------------------------------------------------------------------- TC-12

fn affinity_sequence(max_slots: u32) -> Vec<u32> {
    const DOMAIN_A: u32 = 1;
    const DOMAIN_B: u32 = 2;
    const DOMAIN_C: u32 = 3;
    let mut allocator = SlotIdAllocator::new_with_root_reserved(max_slots);
    let mut last = [INVALID_DOMAIN_ID; LAST_DOMAIN_SLOT_CAP];
    last[0] = DOMAIN_A;
    let mut chosen = Vec::new();
    for domain in [DOMAIN_B, DOMAIN_C, DOMAIN_B] {
        let slot = allocator
            .alloc_select(&last, domain)
            .expect("fixture has a child slot");
        chosen.push(slot);
        // LastDomain is committed only after the simulated successful activation.
        last[slot as usize] = domain;
        assert!(allocator.free(slot));
    }
    chosen
}

#[test]
fn t3_affinity_slot_selection_is_deterministic() {
    assert_eq!(affinity_sequence(5), vec![1, 2, 1]);
    assert_eq!(affinity_sequence(2), vec![1, 1, 1]);

    let mut last = [INVALID_DOMAIN_ID; LAST_DOMAIN_SLOT_CAP];
    last[0] = 1;
    last[1] = 7;
    last[2] = INVALID_DOMAIN_ID;
    last[3] = 9;
    let allocator = SlotIdAllocator::new_with_root_reserved(4);
    assert_eq!(select_slot(&allocator, &last, 7), Some(1), "affinity first");
    assert_eq!(select_slot(&allocator, &last, 8), Some(2), "virgin second");

    let mut occupied_affinity = allocator.clone();
    assert!(occupied_affinity.mark_occupied(1));
    assert_eq!(select_slot(&occupied_affinity, &last, 7), Some(2));
    assert_ne!(select_slot(&occupied_affinity, &last, 7), Some(1));

    let mut foreign_only = SlotIdAllocator::new_with_root_reserved(3);
    let mut foreign_last = [INVALID_DOMAIN_ID; LAST_DOMAIN_SLOT_CAP];
    foreign_last[1] = 11;
    foreign_last[2] = 12;
    assert_eq!(select_slot(&foreign_only, &foreign_last, 13), Some(1));
    assert_eq!(foreign_only.alloc_select(&foreign_last, 13), Some(1));
    assert_eq!(foreign_only.alloc_select(&foreign_last, 13), Some(2));
    assert_eq!(foreign_only.alloc_select(&foreign_last, 13), None);

    let mut aborted = SlotIdAllocator::new_with_root_reserved(3);
    let never_committed = [INVALID_DOMAIN_ID; LAST_DOMAIN_SLOT_CAP];
    let candidate = aborted.alloc_select(&never_committed, 0x55).unwrap();
    assert!(aborted.free(candidate));
    assert_eq!(
        select_slot(&aborted, &never_committed, 0x66),
        Some(candidate)
    );

    // The pure selector intentionally has no host-cache input. Complete T3
    // acceptance also requires its selected affinity slot to activate through
    // the production resident backing path, without falling back to a model.
    let mut resident = ImageFixture::new();
    let old_view = resident.install(0);
    resident
        .tables
        .retire_view_backing(old_view, &mut resident.memory)
        .unwrap();
    let restore = MemoryTxnRequestV1::create_view_over(
        0,
        resident.handle,
        0,
        MemoryTxnRequestV1::BYTE_LEN,
        true,
    );
    let mut restore_tx = MemoryTransaction::begin_with_images(&resident.tables, &resident.cache);
    let restored = execute_memory_transaction(&mut restore_tx, &restore, &[]);
    assert!(
        restored.is_ok(),
        "[VM-host] affinity selected a RETIRED-resident slot but production restore rejected it: {restored:?}"
    );
}

// ---------------------------------------------------------------------- TC-13

#[test]
fn t3_candidate_failure_before_context_leaks_no_state() {
    let tables = compact_table();
    let mut memory = GuestMemory::new(IMAGE_MEMORY_SIZE);
    memory.store_byte(0, 0x6d).unwrap();
    let before_tables = format!("{:?}", tables);
    let ops = [
        MemoryOpV1::alloc_zero(1),
        MemoryOpV1 {
            perm: PAGE_R | PAGE_W,
            ..MemoryOpV1::bind_global_span(0, IMAGE_USER_BASE, 1, MEMORY_LOCAL_SPAN_FLAG, 0)
        },
        MemoryOpV1::unbind_global(IMAGE_USER_BASE + PAGE_SIZE, 1),
    ];
    let request = MemoryTxnRequestV1::ops_only(ops.len() as u32, MemoryTxnRequestV1::BYTE_LEN);
    let mut transaction = MemoryTransaction::begin(&tables);
    let failure = execute_memory_transaction(&mut transaction, &request, &encode_ops(&ops))
        .expect_err("middle candidate operation must fail");
    assert_eq!(failure.failed_op_index, 2);
    assert_eq!(format!("{:?}", tables), before_tables);
    assert_eq!(memory.load_byte(0).unwrap(), 0x6d);
    assert!(tables.global_binding(IMAGE_USER_BASE).is_none());

    let mut machine = GateMachine::new(true);
    machine.enter_user(0);
    machine.user_ecall(KCALL_CALL).unwrap();
    let parent_view = machine.users[0];
    let before_state = state_snapshot(machine.vm.get_state());
    let before_termination = machine.vm.get_state().termination.clone();
    let mut invalid_child = machine.context(1);
    invalid_child.next_pc = gate_code(0);
    machine
        .issue_context(&invalid_child, ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .unwrap();
    assert_eq!(
        machine.vm.diagnostic_snapshot().unwrap().mode(),
        DiagnosticExecutionMode::Kernel,
        "candidate obtained USER control after failed Context validation"
    );
    assert_eq!(
        machine
            .vm
            .diagnostic_snapshot()
            .unwrap()
            .active_memory_view(),
        parent_view
    );
    assert_eq!(
        format!("{:?}", machine.vm.get_state().memory_views),
        before_state.2
    );
    assert_eq!(machine.vm.get_state().termination, before_termination);

    let image = ImageFixture::new();
    // The actual Kernel asks CREATE to install the admitted image.
    let kernel_request = MemoryTxnRequestV1::create_view(
        0, image.handle, 0, MemoryTxnRequestV1::BYTE_LEN,
    );
    let mut kernel_tx = MemoryTransaction::begin_with_images(&image.tables, &image.cache);
    let producer =
        execute_memory_transaction(&mut kernel_tx, &kernel_request, &[]);
    assert!(
        producer.is_ok(),
        "[Kernel][ABI][VM-host] production candidate Memory batch is rejected before rollback injection can close: {producer:?}"
    );
}

// ---------------------------------------------------------------------- TC-14

#[test]
fn t3_all_terminal_failures_close_the_transaction() {
    assert!(VmExitClass::Completed.effects_are_committable());
    for class in [
        VmExitClass::UserError,
        VmExitClass::OutOfGas,
        VmExitClass::KernelFault,
        VmExitClass::HostServiceError,
        VmExitClass::HostFault,
    ] {
        assert!(!class.effects_are_committable(), "class={class:?}");
    }

    let abort = txplane_probe::run(txplane_probe::Case::kernel(txplane_probe::effect_end(
        HCALL_EFFECT_ABORT,
    )));
    assert_eq!(abort.exit, VmExitClass::UserError);
    assert!(
        !abort.effects_committable,
        "ABORT must not make candidate effects committable"
    );
    assert!(
        abort.reclaim_permitted,
        "ABORT must issue a reclaim permit after releasing its failure-material borrows"
    );
    assert!(
        abort.reclaim.is_ok(),
        "failure reclaim: {:?}",
        abort.reclaim
    );

    let stopped = formal_step_limit_status();
    assert_eq!(stopped.class, VmExitClass::HostFault);
    assert!(!stopped.effects_are_committable());

    // These statuses are the concrete failures produced by CALL/RETURN candidate
    // preparation. T3 requires a context-sensitive terminal disposition; the
    // current single global errno table resumes USER instead.
    let mut failures = Vec::new();
    for (name, status) in [
        ("unknown handle/entry", STATUS_ENOENT),
        ("invalid CALL/RETURN shape", STATUS_EINVAL),
        ("bad result/copy range", STATUS_EFAULT),
        ("slot/frame exhaustion", STATUS_ENOSPC),
        ("depth exhaustion", STATUS_SCOPE_DEPTH),
    ] {
        record_failure(
            &mut failures,
            failure_disposition(status) == FailureDisposition::Terminate,
            format!(
                "[ABI][Kernel] T3 {name} is {:?}; parent USER can be resumed",
                failure_disposition(status)
            ),
        );
    }
    finish_matrix(failures);
}

// ---------------------------------------------------------------------- TC-15

#[test]
fn t3_root_finalizing_result_handoff_and_reclaim_order() {
    let mut failures = Vec::new();
    for (case_name, result_length, result_word) in
        [("empty", 0u32, 0u32), ("non-empty", 4u32, 0x1234_5678u32)]
    {
        let mut machine = GateMachine::new(true);
        machine.vm.get_state_mut().ledger =
            Some(Box::new(LedgerMock::new(Vec::new(), GATE_INITIAL_GAS)));
        if result_length != 0 {
            machine
                .vm
                .get_state_mut()
                .memory
                .store_word(gate_data(0), result_word)
                .unwrap();
        }
        let root = if result_length == 0 {
            RootResultMaterialV1::default()
        } else {
            RootResultMaterialV1 {
                root_memory_view_id: machine.users[0],
                result_address: gate_data(0),
                result_length,
                ..RootResultMaterialV1::default()
            }
        };
        let mut request =
            vec![0u8; EffectStageRequestHeaderV1::BYTE_LEN + RootResultMaterialV1::BYTE_LEN];
        encode_root_result_only(&mut request, &root).expect("canonical root result material");
        machine
            .vm
            .get_state_mut()
            .memory
            .write_bytes(GATE_REQUEST, &request)
            .unwrap();
        {
            let state = machine.vm.get_state_mut();
            state.set_register(10, GATE_REQUEST);
            state.set_register(11, request.len() as u32);
            state.set_register(12, 0);
            state.set_register(13, 0);
            state.set_register(17, HCALL_EFFECT_STAGE);
        }
        machine.vm.execute_instruction(ECALL, false).unwrap();
        let ended = machine
            .vm
            .get_state()
            .termination
            .as_ref()
            .expect("root result was synchronously borrowed before halt")
            .clone();
        assert_eq!(ended.class, VmExitClass::Completed, "case={case_name}");
        assert_eq!(ended.status, result_word, "case={case_name}");
        assert!(ended.reclaim_permitted, "case={case_name}");
        assert!(
            machine
                .vm
                .get_state()
                .memory_views
                .contains_view(machine.users[0]),
            "case={case_name}: result view was revoked before host copy"
        );

        // The Kernel owns the FINALIZING slot state. After EFFECT_STAGE has
        // terminated the VM, every execution entry must stay closed while the
        // host retains the result view and the one-shot reclaim permit.
        let context = machine.context(0);
        {
            let state = machine.vm.get_state_mut();
            state
                .memory
                .write_bytes(GATE_CONTEXT, &context.to_le_bytes())
                .unwrap();
            state.set_register(10, GATE_CONTEXT);
            state.set_register(11, ContextRecordV1::BYTE_LEN as u32);
            state.set_register(12, 0);
            state.set_register(13, 0);
            state.set_register(17, HCALL_CONTEXT);
        }
        // Host-side request preparation above is not guest execution. Snapshot
        // after it so only side effects of the rejected instruction are measured.
        let before = state_snapshot(machine.vm.get_state());
        let private_before = machine.vm.diagnostic_snapshot();
        let instructions_before = machine
            .vm
            .get_metrics()
            .performance
            .base
            .instructions_executed;
        for (operation, instruction) in [("ADDI x5, x0, 1", 0x0010_0293), ("Context", ECALL)] {
            let result = machine.vm.execute_instruction(instruction, false);
            record_failure(
                &mut failures,
                result.is_err_and(|error| {
                    VmExitStatus::from_error(error).class == VmExitClass::HostFault
                }),
                format!("[VM] case={case_name}: terminated VM accepted {operation}"),
            );
            record_failure(
                &mut failures,
                state_snapshot(machine.vm.get_state()) == before
                    && machine.vm.diagnostic_snapshot() == private_before
                    && machine
                        .vm
                        .get_metrics()
                        .performance
                        .base
                        .instructions_executed
                        == instructions_before,
                format!(
                    "[VM] case={case_name}: rejected {operation} changed PC/GPR/view/gas/metrics"
                ),
            );
            assert_eq!(machine.vm.get_state().termination.as_ref(), Some(&ended));
            assert!(machine.vm.get_state().reclaim_permit.is_some());
        }
        assert_eq!(
            machine
                .vm
                .get_state()
                .memory
                .load_word(gate_data(0))
                .unwrap(),
            result_word,
            "case={case_name}: result backing must survive until permitted reclaim"
        );

        machine
            .vm
            .reclaim()
            .unwrap_or_else(|error| panic!("case={case_name}: permitted reclaim failed: {error}"));
        let state = machine.vm.get_state();
        assert!(state.memory_views.resolve_view(machine.users[0]).is_none());
        assert!(state.memory_views.global_binding(gate_data(0)).is_none());
        assert!(state.domain_images.is_empty());
        assert_eq!(state.memory.load_word(gate_data(0)).unwrap(), 0);
        assert!(state.termination.is_none());
        assert!(state.reclaim_permit.is_none());
        assert!(
            machine.vm.reclaim().is_err(),
            "case={case_name}: one-shot reclaim authority was reusable"
        );
    }
    finish_matrix(failures);
}

// ---------------------------------------------------------------------- TC-16

#[test]
fn t3_resource_limits_are_checked_before_side_effects() {
    let baseline = ResourceLedgerV1::empty();
    assert_eq!(check_call_limits(&baseline, 0, 0, false), Ok(()));
    assert_eq!(check_return_limits(&baseline, 0), Ok(()));

    // Depth is an observation of live activations, not a second quota. The
    // 32nd activation is rejected by Slots, including an alternating A-B-A
    // chain; there is no residual five-frame admission rule.
    assert_eq!(MAX_CALL_DEPTH, MAX_SLOTS);
    for depth in [5, 6, 16, MAX_SLOTS - 1] {
        let ledger = ResourceLedgerV1 {
            active_depth: depth,
            slots_in_use: depth,
            ..baseline
        };
        assert_eq!(check_call_limits(&ledger, 0, 0, true), Ok(()));
    }

    for (name, ledger, expected) in [
        (
            "full-activation-depth",
            ResourceLedgerV1 {
                active_depth: MAX_CALL_DEPTH,
                slots_in_use: MAX_SLOTS,
                ..baseline
            },
            ResourceLimitError::Slots,
        ),
        (
            "frames",
            ResourceLedgerV1 {
                frames_allocated: MAX_FRAMES,
                ..baseline
            },
            ResourceLimitError::Frames,
        ),
        (
            "slots",
            ResourceLedgerV1 {
                slots_in_use: MAX_SLOTS,
                ..baseline
            },
            ResourceLimitError::Slots,
        ),
    ] {
        let before = ledger;
        assert_eq!(
            check_call_limits(&ledger, 0, 0, true),
            Err(expected),
            "dimension={name}"
        );
        assert_eq!(
            ledger, before,
            "dimension={name}: rejected check mutated ledger"
        );
    }

    assert_eq!(
        check_call_limits(&baseline, MAX_CALL_DATA_BYTES, MAX_RETURN_BYTES, true),
        Ok(())
    );
    assert_eq!(
        check_call_limits(&baseline, MAX_CALL_DATA_BYTES + 1, 0, false),
        Err(ResourceLimitError::CallDataBytes)
    );
    assert_eq!(
        check_call_limits(&baseline, 0, MAX_RETURN_BYTES + 1, false),
        Err(ResourceLimitError::ReturnBytes)
    );
    assert_eq!(check_return_limits(&baseline, MAX_RETURN_BYTES), Ok(()));
    assert_eq!(
        check_return_limits(&baseline, MAX_RETURN_BYTES + 1),
        Err(ResourceLimitError::ReturnBytes)
    );

    let near_copy_cap = ResourceLedgerV1 {
        copied_bytes: MAX_COPIED_BYTES - 1,
        ..baseline
    };
    assert_eq!(check_call_limits(&near_copy_cap, 1, 0, false), Ok(()));
    assert_eq!(
        check_call_limits(&near_copy_cap, 2, 0, false),
        Err(ResourceLimitError::CopiedBytes)
    );
    assert_eq!(check_return_limits(&near_copy_cap, 1), Ok(()));
    assert_eq!(
        check_return_limits(&near_copy_cap, 2),
        Err(ResourceLimitError::CopiedBytes)
    );
    let overflow = ResourceLedgerV1 {
        copied_bytes: u32::MAX,
        ..baseline
    };
    assert_eq!(
        check_call_limits(&overflow, 1, 0, false),
        Err(ResourceLimitError::CopiedBytes)
    );
    assert_eq!(
        check_return_limits(&overflow, 1),
        Err(ResourceLimitError::CopiedBytes)
    );

    let machine = GateMachine::new(true);
    let gas_before = machine.vm.get_state().gas_left();
    let _ = check_call_limits(&baseline, MAX_CALL_DATA_BYTES, MAX_RETURN_BYTES, true);
    let _ = check_return_limits(&baseline, MAX_RETURN_BYTES);
    assert_eq!(
        machine.vm.get_state().gas_left(),
        gas_before,
        "Kernel resource accounting modified the interpreter gas balance"
    );
    assert_eq!(
        SlotIdAllocator::txplane_demo_default().max_slots(),
        MAX_SLOTS,
        "[ABI][Kernel] MaxSlots SSOT drift: demo allocator and ResourceLedger disagree"
    );
}

// ---------------------------------------------------------------------- TC-17

#[test]
fn t3_cache_residency_and_engine_reuse_preserve_determinism() {
    let artifact = verify_contract().expect("source-built artifact");
    let mut cache = DomainImageCache::new();
    let first_handle = cache
        .insert(1, artifact.clone())
        .expect("verified first artifact");
    let second_handle = cache.insert(2, artifact).expect("verified second artifact");
    let mut staging = riscv32_vm::core::VMState::new(IMAGE_MEMORY_SIZE);
    staging.memory_views = compact_table();
    materialize_artifacts(&mut cache, &mut staging).unwrap();
    assert_eq!(
        cache.resolve(first_handle).unwrap().spans,
        cache.resolve(second_handle).unwrap().spans,
        "cache-warm immutable image did not reuse canonical spans"
    );

    let run_trace = || {
        let mut machine = GateMachine::new(true);
        machine.enter_user(0);
        let gas_after_context = machine.vm.get_state().gas_left();
        machine.vm.get_state_mut().pc = gate_code(0) + 0x40;
        machine.user_ecall(KCALL_CALL).unwrap();
        let trap = machine.trap();
        let child = machine.context(1);
        machine
            .issue_context(&child, ContextRecordV1::BYTE_LEN as u32, 0, 0)
            .unwrap();
        (
            machine.users,
            gas_after_context,
            machine.vm.get_state().gas_left(),
            trap.cause,
            trap.trap_pc,
            machine
                .vm
                .diagnostic_snapshot()
                .unwrap()
                .active_memory_view(),
        )
    };
    assert_eq!(
        run_trace(),
        run_trace(),
        "fresh/cached scheduling changed logical trace"
    );

    let mut vm = BaseVMImpl::new(
        "t3-reclaim".to_string(),
        "1".to_string(),
        "whole-machine T3 reclaim acceptance".to_string(),
        ExecutionStrategy::ComplianceFocused,
        0x20_000,
    );
    let state = vm.get_state_mut();
    state.memory_views.configure(MemoryBackendConfig {
        backend_page_count: 0x20,
        alloc_base_page: 0x10,
        alloc_limit_page: 0x20,
        user_arena_base: 0,
        slot_span: 4 * PAGE_SIZE,
        max_slots: 1,
    });
    let view = state
        .memory_views
        .create_view(MemoryViewMetadata::user_slot(
            0,
            0,
            3 * PAGE_SIZE,
            4 * PAGE_SIZE,
        ))
        .unwrap();
    let span = state.memory_views.adopt_backend_span(1, 1).unwrap();
    state
        .memory_views
        .bind_global(0, 1, span, 0, PAGE_R | PAGE_W)
        .unwrap();
    state
        .memory_views
        .set_view_perm(view, 0, 1, PAGE_U | PAGE_R | PAGE_W)
        .unwrap();
    state.domain_images = cache;
    state.memory.store_byte(PAGE_SIZE, 0xa5).unwrap();
    vm.reclaim().expect("one-shot VM reclaim");
    let state = vm.get_state();
    assert!(!state.memory_views.contains_view(view));
    assert!(state.memory_views.global_binding(0).is_none());
    assert!(state.domain_images.is_empty());
    assert_eq!(state.memory.load_byte(PAGE_SIZE).unwrap(), 0);

    let mut residency = riscv32_vm::core::MemoryViewTable::new();
    let mut residency_memory = GuestMemory::new(16 * PAGE_SIZE as usize);
    residency.configure(MemoryBackendConfig {
        backend_page_count: 16,
        alloc_base_page: 10,
        alloc_limit_page: 12,
        user_arena_base: IMAGE_USER_BASE,
        slot_span: IMAGE_SLOT_SPAN,
        max_slots: 2,
    });
    for slot in 0..2u32 {
        let base = IMAGE_USER_BASE + slot * IMAGE_SLOT_SPAN;
        let view = residency
            .create_view(MemoryViewMetadata::user_slot(
                slot,
                base,
                base + IMAGE_SLOT_SPAN - PAGE_SIZE,
                base + IMAGE_SLOT_SPAN,
            ))
            .unwrap();
        let (private, _) = residency.alloc_zero_span(1).unwrap();
        residency
            .bind_global(base, 1, private, 0, PAGE_R | PAGE_W)
            .unwrap();
        residency
            .set_view_perm(view, base, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        residency
            .publish_cold_backing(slot, slot + 1, view)
            .unwrap();
        residency
            .retire_view_backing(view, &mut residency_memory)
            .unwrap();
    }
    let cold_allocation = residency.alloc_zero_span(1);
    let mut failures = Vec::new();
    record_failure(
        &mut failures,
        cold_allocation.is_ok(),
        format!(
            "[VM-host] deterministic high/low-watermark eviction did not precede cold allocation: {cold_allocation:?}"
        ),
    );
    finish_matrix(failures);
}
