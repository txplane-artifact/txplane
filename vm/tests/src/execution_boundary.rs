//! Independent acceptance probes for the uncovered parts of T1.
//!
//! The existing L1/L2/L3/L4/L6 suites remain valuable regression evidence.  This
//! target deliberately concentrates on dimensions that those suites do not close:
//! failed bootstrap publication, permanent page classification, TrapRecord failure
//! atomicity, the executable HCALL contract, Context charging order, rejected-effect
//! settlement, precise faults, fail-closed termination, and the shipped kernel image.
//!
//! A failed assertion is an acceptance result, not an invitation to relax the test.
//! In particular, known implementation gaps are ordinary `#[test]` cases rather than
//! `#[ignore]`/`should_panic`, so the T1 runner can report their real failure reasons.

mod txplane_probe;
use txplane_probe::encode_root_result_only;

use std::cell::Cell;
use std::rc::Rc;

use ledger_interface::{
    EffectOutcome, EffectSink, GasCursor, HcallStatus, ImportOutcome, MaterialResolver,
    ObjectMaterial, ObjectPlane, PortFault, ReclaimPermit, TerminalSignals, TransactionImport,
    VmReclaim, Waterline,
};
use ledger_mock::LedgerMock;
use riscv32_vm::core::{
    AccessKind, CallGate, CallGateConfig, ContextRecordV1, EcallDispatcher, EcallOutcome,
    KernelEntryConfigV1, KernelPageClass, MemoryBackendConfig, MemoryRange, MemoryViewError,
    MemoryViewMetadata, TXPLANE_ABI_V1, TXPLANE_GAS_SCHEDULE_V1, VMState, VmExitClass,
    VmExitStatus, bootstrap_identity_pages, is_fixed_hcall, kernel_image_shape_ok,
};
use txplane_abi::suite::stable_v1::core::{
    HCALL_INVALID_ARGUMENT, HCALL_PERMISSION_DENIED, PAGE_R, PAGE_U, PAGE_W, PAGE_X,
};
use txplane_abi::suite::stable_v1::effect::{EffectStageRequestHeaderV1, RootResultMaterialV1};
use txplane_abi::suite::stable_v1::hcall::{
    HCALL_COMPUTE_BLAKE2S_256, HCALL_COMPUTE_BLS12381_G2_VERIFY, HCALL_COMPUTE_ED25519_VERIFY,
    HCALL_COMPUTE_SHA256, HCALL_CONTEXT, HCALL_CONTEXT_GET_GAS_LEFT, HCALL_EFFECT_ABORT,
    HCALL_EFFECT_OBSERVE, HCALL_EFFECT_STAGE, HCALL_MEMORY_ALLOC_ZERO, HCALL_MEMORY_BATCH,
    HCALL_MEMORY_BIND_GLOBAL, HCALL_MEMORY_CLEAR_VIEW_PERM, HCALL_MEMORY_CLONE_SPAN,
    HCALL_MEMORY_CREATE_VIEW, HCALL_MEMORY_DESTROY_VIEW, HCALL_MEMORY_DROP_SPAN,
    HCALL_MEMORY_SET_VIEW_PERM, HCALL_MEMORY_UNBIND_GLOBAL, HCALL_MEMORY_ZERO_SPAN,
    HCALL_STATE_IMPORT_TX, is_assigned_hcall, is_non_returning_hcall,
};
use txplane_abi::suite::stable_v1::kcall::KCALL_RETURN;
use txplane_abi::suite::stable_v1::memory::{
    MemoryOpV1, MemorySingleRequestV1, MemorySingleResponseV1,
};
use txplane_abi::suite::stable_v1::trap::TrapCause;
use txplane_probe::{
    Case, T2, T3, USER_CODE, X0, assert_user_trap, install_formal_slot_backing, jal, jalr, li,
    probe_contract, run,
};

const MEMORY_SIZE: usize = 0x80000;
const KERNEL_RANGE: MemoryRange = MemoryRange::new(0x0000, 0x4000);
const USER_RANGE: MemoryRange = MemoryRange::new(0x4000, 0x24000);
const ENTRY_PC: u32 = 0x1000;
const CONTROL_PAGE: u32 = 0x2000;
const KERNEL_DATA: u32 = 0x3000;
const CONTEXT_PTR: u32 = KERNEL_DATA + 0x100;
const KERNEL_STACK_TOP: u32 = 0x4000;
const USER_SLOT_BASE: u32 = 0x4000;
const USER_SLOT_SPAN: u32 = 0x20000;
const DIRECT_USER_CODE: u32 =
    USER_SLOT_BASE + txplane_abi::suite::stable_v1::layout::TXPLANE_SLOT_IMAGE_OFFSET;
const USER_DATA: u32 = DIRECT_USER_CODE + 2 * txplane_abi::suite::stable_v1::core::PAGE_SIZE;
const USER_STACK_BASE: u32 =
    USER_SLOT_BASE + USER_SLOT_SPAN - txplane_abi::suite::stable_v1::core::PAGE_SIZE;
const USER_STACK_TOP: u32 = USER_SLOT_BASE + USER_SLOT_SPAN;
const USER_PC: u32 = DIRECT_USER_CODE + 0x100;
const USER_SP: u32 = USER_STACK_TOP - 0x100;
const INITIAL_GAS: u64 = 20_000;

/// A small CallGate machine assembled only through public production APIs.
///
/// This is intentionally separate from the full execution-loop probe.  It lets a
/// test stop exactly at a gate transition and compare public state before/after,
/// without reaching into `VmPrivateStateV1` or reusing the implementation's private
/// unit-test helpers.
struct DirectGateFixture {
    gate: CallGate,
    state: VMState,
    boot_view: u32,
    user_view: u32,
}

impl DirectGateFixture {
    fn new(initial_gas: u64) -> Self {
        Self::with_gate_setup(initial_gas, |_| {})
    }

    fn with_gate_setup(initial_gas: u64, setup: impl FnOnce(&mut CallGate)) -> Self {
        let (mut state, boot_view, user_view) = bootstrapped_state();
        let mut gate = CallGate::unconfigured();
        setup(&mut gate);
        gate.enable(gate_config(initial_gas, boot_view), &mut state)
            .expect("the independent fixture must satisfy the production gate");
        Self {
            gate,
            state,
            boot_view,
            user_view,
        }
    }

    fn context(&self) -> ContextRecordV1 {
        let mut gpr = [0u32; ContextRecordV1::GPR_COUNT];
        for (index, value) in gpr.iter_mut().enumerate().skip(1) {
            *value = 0xA500_0000 | index as u32;
        }
        gpr[ContextRecordV1::GPR_SP] = USER_SP;
        ContextRecordV1 {
            target_memory_view: self.user_view,
            next_pc: USER_PC,
            gpr,
        }
    }

    fn issue_context(
        &mut self,
        context: &ContextRecordV1,
        record_len: u32,
        a2: u32,
        a3: u32,
    ) -> Result<EcallOutcome, String> {
        self.state
            .memory
            .write_bytes(CONTEXT_PTR, &context.to_le_bytes())
            .expect("the fixture's context record is physically backed");
        self.state.set_register(10, CONTEXT_PTR);
        self.state.set_register(11, record_len);
        self.state.set_register(12, a2);
        self.state.set_register(13, a3);
        self.state.set_register(17, HCALL_CONTEXT);
        self.gate.handle_ecall(&mut self.state)
    }

    fn enter_user(&mut self) {
        let context = self.context();
        let outcome = self
            .issue_context(&context, ContextRecordV1::BYTE_LEN as u32, 0, 0)
            .expect("the fixture's default context must install");
        assert_eq!(
            outcome,
            EcallOutcome::Redirect,
            "default Context rejected with status a0={} a1={}",
            self.state.get_register(10),
            self.state.get_register(11),
        );
        assert!(self.gate.is_user_mode(&self.state));
    }
}

fn gate_config(initial_gas: u64, boot_view: u32) -> CallGateConfig {
    CallGateConfig {
        kernel_entry: KernelEntryConfigV1 {
            abi_version: TXPLANE_ABI_V1,
            entry_pc: ENTRY_PC,
            stack_top: KERNEL_STACK_TOP,
            control_page_va: CONTROL_PAGE,
        },
        initial_memory_view: boot_view,
        user_slot_span: USER_SLOT_SPAN,
        user_range: USER_RANGE,
        kernel_range: KERNEL_RANGE,
        initial_gas,
    }
}

fn bootstrapped_state() -> (VMState, u32, u32) {
    let mut state = VMState::new(MEMORY_SIZE);
    state.pc = ENTRY_PC;
    state.preserve_guest_sp = true;
    state.memory_views.configure(MemoryBackendConfig {
        backend_page_count: (MEMORY_SIZE as u32) / txplane_abi::suite::stable_v1::core::PAGE_SIZE,
        alloc_base_page: 0x40000 / txplane_abi::suite::stable_v1::core::PAGE_SIZE,
        alloc_limit_page: (MEMORY_SIZE as u32) / txplane_abi::suite::stable_v1::core::PAGE_SIZE,
        user_arena_base: USER_SLOT_BASE,
        slot_span: USER_SLOT_SPAN,
        max_slots: 1,
    });

    // Keep interpreter mailbox and kernel-owned writable data on separate pages.
    bootstrap_identity_pages(&mut state.memory_views, ENTRY_PC, 1, PAGE_R | PAGE_X, None).unwrap();
    bootstrap_identity_pages(&mut state.memory_views, CONTROL_PAGE, 1, PAGE_R, None).unwrap();
    bootstrap_identity_pages(
        &mut state.memory_views,
        KERNEL_DATA,
        1,
        PAGE_R | PAGE_W,
        None,
    )
    .unwrap();
    state.memory_views.mark_kernel_code(ENTRY_PC, 1).unwrap();
    state
        .memory_views
        .mark_kernel_only(CONTROL_PAGE, 1)
        .unwrap();
    state.memory_views.mark_kernel_only(KERNEL_DATA, 1).unwrap();

    let boot_view = state
        .memory_views
        .create_view(MemoryViewMetadata::kernel_boot())
        .unwrap();
    let backing = install_formal_slot_backing(
        &mut state,
        0,
        3 * txplane_abi::suite::stable_v1::core::PAGE_SIZE,
        txplane_abi::suite::stable_v1::core::PAGE_SIZE,
        None,
    )
    .expect("DirectGateFixture must create its ACTIVE backing through Memory batch");
    assert_eq!(backing.code_base, DIRECT_USER_CODE);
    assert_eq!(backing.heap_base, USER_DATA);
    assert_eq!(backing.stack_base, USER_STACK_BASE);
    assert_eq!(backing.stack_top, USER_STACK_TOP);
    let user_view = backing.view_id;
    (state, boot_view, user_view)
}

fn exact_gas(cost: riscv32_vm::core::GasCost) -> u64 {
    match cost {
        riscv32_vm::core::GasCost::Exact(value) => value,
        riscv32_vm::core::GasCost::Unaffordable => {
            panic!("the acceptance vector must have a representable gas price")
        }
    }
}

fn classify(error: String) -> VmExitStatus {
    VmExitStatus::from_error(error)
}

fn words_to_le_bytes<const N: usize>(words: [u32; N]) -> Vec<u8> {
    words
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>()
}

#[test]
fn t1_failed_gate_enable_does_not_publish_partial_state() {
    let (mut state, boot_view, _) = bootstrapped_state();
    let original = state
        .memory_views
        .global_binding(CONTROL_PAGE)
        .expect("the real control page is bound");

    // Make the logical view table accept one page that GuestMemory does not own.
    // Validation reaches the interpreter's initial TrapRecord clear, and that write
    // is the deliberately injected failure.
    let mut backend = state.memory_views.config();
    let unbacked_page = backend.backend_page_count;
    backend.backend_page_count += 1;
    state.memory_views.configure(backend);
    state.memory_views.unbind_global(CONTROL_PAGE, 1).unwrap();
    let unbacked_span = state
        .memory_views
        .adopt_backend_span(unbacked_page, 1)
        .unwrap();
    state
        .memory_views
        .bind_global(CONTROL_PAGE, 1, unbacked_span, 0, PAGE_R)
        .unwrap();
    state
        .memory_views
        .mark_kernel_only(CONTROL_PAGE, 1)
        .unwrap();

    let mut gate = CallGate::unconfigured();
    let error = gate
        .enable(gate_config(INITIAL_GAS, boot_view), &mut state)
        .expect_err("an unbacked interpreter mailbox must reject gate enable");
    assert!(error.contains("out of bounds"), "unexpected error: {error}");
    assert!(gate.ensure_execution_ready().is_err());
    assert_eq!(state.gas_left(), 0, "failed enable published private Gas");

    // The same gate may be retried after the host repairs the failed publication.
    state.memory_views.unbind_global(CONTROL_PAGE, 1).unwrap();
    state
        .memory_views
        .bind_global(CONTROL_PAGE, 1, original.span, original.span_page, PAGE_R)
        .unwrap();
    state
        .memory_views
        .mark_kernel_only(CONTROL_PAGE, 1)
        .unwrap();
    gate.enable(gate_config(INITIAL_GAS, boot_view), &mut state)
        .expect("failed installation must leave the lifecycle retryable");
    assert_eq!(state.gas_left(), INITIAL_GAS);
}

#[test]
fn t1_entry_config_mailbox_and_metadata_permissions() {
    let fixture = DirectGateFixture::new(INITIAL_GAS);
    let table = &fixture.state.memory_views;

    assert_eq!(
        table.global_binding(CONTROL_PAGE).unwrap().perm,
        PAGE_R,
        "the interpreter mailbox must be KERNEL read-only"
    );
    assert_eq!(
        table.global_binding(CONTROL_PAGE).unwrap().kernel_page,
        Some(KernelPageClass::Data)
    );
    assert!(
        table
            .validate_kernel_only_range(CONTROL_PAGE, 4, AccessKind::Read)
            .is_ok()
    );
    assert!(
        table
            .validate_kernel_range(CONTROL_PAGE, 4, AccessKind::Write)
            .is_err()
    );
    assert!(
        table
            .validate_user_range(fixture.user_view, CONTROL_PAGE, 4, AccessKind::Read)
            .is_err()
    );
    assert!(
        table
            .validate_kernel_only_range(KERNEL_DATA, 4, AccessKind::Write)
            .is_ok(),
        "kernel metadata must use its distinct writable page"
    );
    assert_eq!(fixture.boot_view, 1, "the boot view is an opaque live id");
}

#[test]
fn t1_synchronous_hcall_state_and_dispatcher_freeze_matrix() {
    let mut fixture = DirectGateFixture::with_gate_setup(INITIAL_GAS, |gate| {
        gate.register_ecall(HCALL_COMPUTE_SHA256, |state| {
            state.pc = 0xDEAD_BEEF;
            state.set_register(5, 0xA5A5_A5A5);
            state.exit_code = Some(7);
            state.guest_termination = Some(VmExitClass::Completed);
            Ok(EcallOutcome::Continue)
        })
        .unwrap();
    });

    assert!(
        fixture
            .gate
            .register_ecall(HCALL_COMPUTE_SHA256, |_| Ok(EcallOutcome::Continue))
            .is_err(),
        "register/overwrite after enable must be rejected"
    );
    assert!(
        fixture
            .gate
            .dispatcher_mut()
            .unregister(HCALL_COMPUTE_SHA256)
            .is_err(),
        "a mutable dispatcher handle must not bypass the freeze"
    );

    fixture.state.set_register(10, 0);
    fixture.state.set_register(11, 0);
    fixture.state.set_register(12, 0);
    fixture.state.set_register(13, 0);
    fixture.state.set_register(17, HCALL_COMPUTE_SHA256);
    let pc_before = fixture.state.pc;
    let registers_before = fixture.state.registers;
    let gas_before = fixture.state.gas_left();
    let price = exact_gas(TXPLANE_GAS_SCHEDULE_V1.hcall_cost(HCALL_COMPUTE_SHA256, 0, 0));

    let status = classify(
        fixture
            .gate
            .handle_ecall(&mut fixture.state)
            .expect_err("protected-state mutation must fail closed"),
    );
    assert_eq!(status.class, VmExitClass::KernelFault);
    assert_eq!(fixture.state.pc, pc_before);
    assert_eq!(fixture.state.registers, registers_before);
    assert_eq!(fixture.state.exit_code, None);
    assert_eq!(fixture.state.guest_termination, None);
    assert_eq!(fixture.state.gas_left(), gas_before - price);
}

#[test]
fn t1_kernel_only_classification_is_required_for_kernel_buffers() {
    let calls = Rc::new(Cell::new(0u32));
    let observed = Rc::clone(&calls);
    let mut fixture = DirectGateFixture::with_gate_setup(INITIAL_GAS, move |gate| {
        gate.register_ecall(HCALL_COMPUTE_SHA256, move |_| {
            observed.set(observed.get() + 1);
            Ok(EcallOutcome::Continue)
        })
        .unwrap();
    });

    fixture
        .state
        .memory_views
        .clear_view_perm(fixture.user_view, USER_DATA, 1)
        .unwrap();
    assert!(
        fixture
            .state
            .memory_views
            .validate_kernel_range(USER_DATA, 4, AccessKind::Read)
            .is_ok(),
        "the control vector is globally readable"
    );
    assert_eq!(
        fixture
            .state
            .memory_views
            .validate_kernel_only_range(USER_DATA, 4, AccessKind::Read),
        Err(MemoryViewError::PermissionDenied),
        "being temporarily unprojected is not KERNEL authority"
    );

    fixture.state.set_register(10, USER_DATA);
    fixture.state.set_register(11, 4);
    fixture.state.set_register(12, 0);
    fixture.state.set_register(13, 0);
    fixture.state.set_register(17, HCALL_COMPUTE_SHA256);
    let status = classify(
        fixture
            .gate
            .handle_ecall(&mut fixture.state)
            .expect_err("a user/object page cannot masquerade as an HCALL buffer"),
    );
    assert_eq!(status.class, VmExitClass::KernelFault);
    assert_eq!(
        calls.get(),
        0,
        "the host handler ran before page-class rejection"
    );
}

#[test]
fn t1_memory_view_and_valid_range_matrix() {
    let mut fixture = DirectGateFixture::new(INITIAL_GAS);
    let table = &fixture.state.memory_views;

    assert!(
        table
            .validate_user_range(fixture.user_view, USER_PC, 4, AccessKind::Execute)
            .is_ok()
    );
    assert!(
        table
            .validate_user_range(fixture.user_view, USER_PC, 4, AccessKind::Write)
            .is_err(),
        "the executable page became writable"
    );
    assert!(
        table
            .validate_user_range(fixture.user_view, USER_DATA, 4, AccessKind::Write)
            .is_ok()
    );
    assert!(
        table
            .validate_user_range(fixture.user_view, USER_DATA, 4, AccessKind::Execute)
            .is_err(),
        "the writable page became executable"
    );
    assert!(
        table
            .validate_user_range(
                fixture.user_view,
                DIRECT_USER_CODE + txplane_abi::suite::stable_v1::core::PAGE_SIZE - 4,
                8,
                AccessKind::Execute,
            )
            .is_err(),
        "a range crossing from RX into RW must fail as a whole"
    );
    assert!(
        table
            .validate_user_range(fixture.user_view, u32::MAX, 0, AccessKind::Read)
            .is_ok(),
        "zero length must not dereference or wrap its address"
    );
    assert!(
        table
            .validate_kernel_only_range(KERNEL_DATA, 4, AccessKind::Write)
            .is_ok()
    );

    fixture.enter_user();
    assert!(
        fixture
            .gate
            .user_address_is_executable(&fixture.state, USER_PC, 4),
        "CallGate and MemoryView disagree on the active USER executable page"
    );
    assert!(
        !fixture
            .gate
            .user_address_is_executable(&fixture.state, USER_DATA, 4),
        "CallGate and MemoryView disagree on the active USER data page"
    );
}

#[test]
fn t1_kernel_page_class_survives_unbind_rebind() {
    let (mut state, _, user_view) = bootstrapped_state();
    let original = state
        .memory_views
        .global_binding(CONTROL_PAGE)
        .expect("control page binding");
    assert_eq!(original.kernel_page, Some(KernelPageClass::Data));

    // Either pinning the permanent binding or retaining the class on its physical
    // span is valid.  What is not valid is a successful laundering rebind.
    if state.memory_views.unbind_global(CONTROL_PAGE, 1).is_err() {
        assert_eq!(
            state
                .memory_views
                .global_binding(CONTROL_PAGE)
                .unwrap()
                .kernel_page,
            Some(KernelPageClass::Data)
        );
        return;
    }

    state
        .memory_views
        .bind_global(CONTROL_PAGE, 1, original.span, original.span_page, PAGE_R)
        .unwrap();
    assert_eq!(
        state
            .memory_views
            .global_binding(CONTROL_PAGE)
            .unwrap()
            .kernel_page,
        Some(KernelPageClass::Data),
        "unbind/rebind erased the permanent KERNEL page class"
    );
    assert_eq!(
        state
            .memory_views
            .set_view_perm(user_view, CONTROL_PAGE, 1, PAGE_U | PAGE_R),
        Err(MemoryViewError::PermissionDenied),
        "a rebound interpreter page became USER-projectable"
    );
}

#[test]
fn t1_trap_record_publish_is_atomic_and_fail_closed() {
    let mut fixture = DirectGateFixture::new(INITIAL_GAS);
    fixture.enter_user();

    let mut backend = fixture.state.memory_views.config();
    let unbacked_page = backend.backend_page_count;
    backend.backend_page_count += 1;
    fixture.state.memory_views.configure(backend);
    fixture
        .state
        .memory_views
        .unbind_global(CONTROL_PAGE, 1)
        .unwrap();
    let unbacked_span = fixture
        .state
        .memory_views
        .adopt_backend_span(unbacked_page, 1)
        .unwrap();
    fixture
        .state
        .memory_views
        .bind_global(CONTROL_PAGE, 1, unbacked_span, 0, PAGE_R)
        .unwrap();
    fixture
        .state
        .memory_views
        .mark_kernel_only(CONTROL_PAGE, 1)
        .unwrap();

    fixture.state.pc = USER_PC + 0x40;
    fixture.state.set_register(10, 0);
    fixture.state.set_register(11, 0);
    fixture.state.set_register(12, 0);
    fixture.state.set_register(13, 0);
    fixture.state.set_register(17, KCALL_RETURN);
    let pc_before = fixture.state.pc;
    let registers_before = fixture.state.registers;

    let status = classify(
        fixture
            .gate
            .handle_ecall(&mut fixture.state)
            .expect_err("TrapRecord backend failure must stop the transition"),
    );
    assert_eq!(status.class, VmExitClass::KernelFault);
    assert!(
        fixture.gate.is_user_mode(&fixture.state),
        "mode flipped before the TrapRecord became durable"
    );
    assert_eq!(fixture.state.pc, pc_before);
    assert_eq!(fixture.state.registers, registers_before);
    assert!(
        fixture
            .gate
            .user_address_is_executable(&fixture.state, USER_PC, 4),
        "the failed delivery changed the active user view"
    );
}

#[test]
fn t1_executable_hcall_surface_matches_dispatcher_and_handlers() {
    const EXECUTABLE: &[u32] = &[
        HCALL_CONTEXT,
        HCALL_MEMORY_BATCH,
        HCALL_MEMORY_CREATE_VIEW,
        HCALL_MEMORY_DESTROY_VIEW,
        HCALL_MEMORY_ALLOC_ZERO,
        HCALL_MEMORY_CLONE_SPAN,
        HCALL_MEMORY_BIND_GLOBAL,
        HCALL_MEMORY_SET_VIEW_PERM,
        HCALL_MEMORY_CLEAR_VIEW_PERM,
        HCALL_MEMORY_UNBIND_GLOBAL,
        HCALL_MEMORY_ZERO_SPAN,
        HCALL_MEMORY_DROP_SPAN,
        HCALL_STATE_IMPORT_TX,
        HCALL_COMPUTE_SHA256,
        HCALL_COMPUTE_ED25519_VERIFY,
        HCALL_EFFECT_STAGE,
        HCALL_EFFECT_ABORT,
        HCALL_EFFECT_OBSERVE,
    ];
    const RESERVED_NOT_EXECUTABLE: &[u32] = &[
        HCALL_CONTEXT_GET_GAS_LEFT,
        HCALL_COMPUTE_BLAKE2S_256,
        HCALL_COMPUTE_BLS12381_G2_VERIFY,
    ];

    let dispatcher = EcallDispatcher::with_defaults();
    for &call_id in EXECUTABLE {
        assert!(
            is_assigned_hcall(call_id),
            "0x{call_id:08X} is not assigned"
        );
        assert!(is_fixed_hcall(call_id), "0x{call_id:08X} is not executable");
        assert!(
            dispatcher.contains(call_id),
            "executable HCALL 0x{call_id:08X} has no production handler"
        );
        let _ = exact_gas(TXPLANE_GAS_SCHEDULE_V1.hcall_cost(call_id, 0, 0));
    }
    for &call_id in RESERVED_NOT_EXECUTABLE {
        assert!(
            is_assigned_hcall(call_id),
            "reserved id 0x{call_id:08X} lost its assignment"
        );
        assert!(
            !is_fixed_hcall(call_id),
            "reserved HCALL 0x{call_id:08X} is advertised executable without a handler"
        );
        assert!(
            !dispatcher.contains(call_id),
            "reserved HCALL 0x{call_id:08X} unexpectedly dispatches"
        );
    }
    for &call_id in EXECUTABLE.iter().chain(RESERVED_NOT_EXECUTABLE) {
        assert_eq!(
            is_non_returning_hcall(call_id),
            matches!(
                call_id,
                HCALL_CONTEXT | HCALL_EFFECT_STAGE | HCALL_EFFECT_ABORT
            ),
            "non-returning classification drifted for 0x{call_id:08X}"
        );
    }
}

#[test]
fn t1_frozen_memory_wire_is_accepted_and_legacy_kernel_wire_is_rejected() {
    const RESPONSE: u32 = KERNEL_DATA + 0x200;
    // Frozen V1 golden bytes, independent of the Rust encoder.
    let wire = words_to_le_bytes([1, 36, 1, 0, 0, 1, 0, 0, 0]);
    assert_eq!(
        wire,
        MemorySingleRequestV1::new(MemoryOpV1::alloc_zero(1)).to_le_bytes()
    );
    let mut fixture = DirectGateFixture::new(INITIAL_GAS);
    fixture
        .state
        .store_bytes(&wire, CONTEXT_PTR, wire.len() as u32)
        .unwrap();
    fixture.state.set_register(10, CONTEXT_PTR);
    fixture.state.set_register(11, 36);
    fixture.state.set_register(12, RESPONSE);
    fixture.state.set_register(13, 24);
    fixture.state.set_register(17, HCALL_MEMORY_ALLOC_ZERO);
    assert_eq!(
        fixture.gate.handle_ecall(&mut fixture.state).unwrap(),
        EcallOutcome::Continue
    );
    assert_eq!(
        fixture.state.get_register(10),
        txplane_abi::suite::stable_v1::core::HCALL_OK
    );
    assert_eq!(
        fixture.state.get_register(11),
        24,
        "a1 is the response length, not a span"
    );
    let mut bytes = Vec::new();
    fixture.state.load_bytes(&mut bytes, RESPONSE, 24).unwrap();
    let response = MemorySingleResponseV1::from_le_bytes(&bytes).unwrap();
    assert_eq!(
        response.header,
        txplane_abi::suite::stable_v1::core::AbiHeaderV1::v1(24)
    );
    assert_ne!(response.created_span_handle, 0);
    assert_eq!(
        (response.created_view_id, response.detail, response.reserved),
        (0, 0, 0)
    );

    // Current Kernel's old 32-byte producer is a migration dependency, NOT a
    // second supported protocol. Reject it through the actual production gate.
    let wire = words_to_le_bytes([
        0x3052_4B48, // retired envelope magic, rejection-only fixture
        1,
        HCALL_MEMORY_ALLOC_ZERO,
        0,
        0,
        1,
        0,
        0,
    ]);
    for output_capacity in [0, 24] {
        let mut fixture = DirectGateFixture::new(INITIAL_GAS);
        fixture
            .state
            .store_bytes(&wire, CONTEXT_PTR, wire.len() as u32)
            .unwrap();
        let before = fixture.state.memory_views.clone();
        fixture.state.set_register(10, CONTEXT_PTR);
        fixture.state.set_register(11, 32);
        fixture
            .state
            .set_register(12, if output_capacity == 0 { 0 } else { RESPONSE });
        fixture.state.set_register(13, output_capacity);
        fixture.state.set_register(17, HCALL_MEMORY_ALLOC_ZERO);
        assert_eq!(
            fixture.gate.handle_ecall(&mut fixture.state).unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(fixture.state.get_register(10), HCALL_INVALID_ARGUMENT);
        assert_eq!(fixture.state.get_register(11), 0);
        assert_eq!(
            format!("{:?}", fixture.state.memory_views),
            format!("{before:?}")
        );
    }
}

#[test]
fn t1_context_wire_from_kernel_is_accepted_by_vm() {
    // kernel/src/hcall/context.rs sends the canonical raw ContextRecordV1:
    // A0=&record, A1=136, A2=A3=0.
    let mut fixture = DirectGateFixture::new(INITIAL_GAS);
    let context = fixture.context();
    let outcome = fixture
        .issue_context(&context, ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .expect("the current Kernel Context wire must not fault the VM");
    assert_eq!(
        outcome,
        EcallOutcome::Redirect,
        "the current Kernel Context wire did not enter USER; returned status a0={} a1={}",
        fixture.state.get_register(10),
        fixture.state.get_register(11),
    );
    assert!(fixture.gate.is_user_mode(&fixture.state));
    assert_eq!(fixture.state.pc, context.next_pc);

    // The superseded 16-byte HcallContextReqV1 envelope must not be accepted
    // accidentally as another Context wire shape.
    let mut legacy = DirectGateFixture::new(INITIAL_GAS);
    let context = legacy.context();
    legacy
        .state
        .memory
        .write_bytes(CONTEXT_PTR, &context.to_le_bytes())
        .unwrap();
    let envelope = words_to_le_bytes([0x3052_4B48, 1, CONTEXT_PTR, 0]);
    legacy
        .state
        .memory
        .write_bytes(KERNEL_DATA, &envelope)
        .unwrap();
    legacy.state.set_register(10, KERNEL_DATA);
    legacy.state.set_register(11, 16);
    legacy.state.set_register(12, 0);
    legacy.state.set_register(13, 0);
    legacy.state.set_register(17, HCALL_CONTEXT);
    let pc_before = legacy.state.pc;
    let gas_before = legacy.state.gas_left();

    let outcome = legacy
        .gate
        .handle_ecall(&mut legacy.state)
        .expect("the legacy Context envelope must be rejected synchronously");
    assert_eq!(outcome, EcallOutcome::Continue);
    assert_eq!(legacy.state.get_register(10), HCALL_INVALID_ARGUMENT);
    assert_eq!(legacy.state.get_register(11), 0);
    assert!(!legacy.gate.is_user_mode(&legacy.state));
    assert_eq!(legacy.state.pc, pc_before);
    assert_eq!(
        legacy.state.gas_left(),
        gas_before,
        "the rejected legacy envelope consumed a Context service fee"
    );
}

#[test]
fn t1_context_rejection_is_state_and_service_fee_neutral() {
    enum InvalidContext {
        WrongLength,
        NonZeroX0,
        NonExecutablePc,
    }

    for vector in [
        InvalidContext::WrongLength,
        InvalidContext::NonZeroX0,
        InvalidContext::NonExecutablePc,
    ] {
        let mut fixture = DirectGateFixture::new(INITIAL_GAS);
        let mut context = fixture.context();
        let mut record_len = ContextRecordV1::BYTE_LEN as u32;
        let expected_status = match vector {
            InvalidContext::WrongLength => {
                record_len -= 4;
                HCALL_INVALID_ARGUMENT
            }
            InvalidContext::NonZeroX0 => {
                context.gpr[0] = 1;
                HCALL_INVALID_ARGUMENT
            }
            InvalidContext::NonExecutablePc => {
                context.next_pc = USER_DATA;
                HCALL_PERMISSION_DENIED
            }
        };

        let pc_before = fixture.state.pc;
        let gas_before = fixture.state.gas_left();
        let outcome = fixture
            .issue_context(&context, record_len, 0, 0)
            .expect("an invalid Context returns a status to KERNEL");
        assert_eq!(outcome, EcallOutcome::Continue);
        assert_eq!(fixture.state.get_register(10), expected_status);
        assert_eq!(fixture.state.get_register(11), 0);
        assert!(!fixture.gate.is_user_mode(&fixture.state));
        assert_eq!(fixture.state.pc, pc_before);
        assert_eq!(
            fixture.state.gas_left(),
            gas_before,
            "invalid Context consumed a service fee before validation"
        );
    }
}

#[test]
fn t1_context_success_charges_once_and_commits_atomically() {
    let context_price = exact_gas(TXPLANE_GAS_SCHEDULE_V1.hcall_cost(
        HCALL_CONTEXT,
        ContextRecordV1::BYTE_LEN as u32,
        0,
    ));
    let mut fixture = DirectGateFixture::new(context_price);
    let context = fixture.context();
    let outcome = fixture
        .issue_context(&context, ContextRecordV1::BYTE_LEN as u32, 0, 0)
        .expect("an exact Context budget must install");
    assert_eq!(outcome, EcallOutcome::Redirect);
    assert_eq!(fixture.state.gas_left(), 0);
    assert!(fixture.gate.is_user_mode(&fixture.state));
    assert_eq!(fixture.state.pc, context.next_pc);
    assert_eq!(fixture.state.registers, context.gpr);
    assert!(
        fixture
            .gate
            .user_address_is_executable(&fixture.state, context.next_pc, 4)
    );

    let mut short = DirectGateFixture::new(context_price - 1);
    let context = short.context();
    let pc_before = short.state.pc;
    let mut registers_at_ecall = short.state.registers;
    registers_at_ecall[10] = CONTEXT_PTR;
    registers_at_ecall[11] = ContextRecordV1::BYTE_LEN as u32;
    registers_at_ecall[12] = 0;
    registers_at_ecall[13] = 0;
    registers_at_ecall[17] = HCALL_CONTEXT;
    let status = classify(
        short
            .issue_context(&context, ContextRecordV1::BYTE_LEN as u32, 0, 0)
            .expect_err("one-short Context must stop before installing state"),
    );
    assert_eq!(status.class, VmExitClass::OutOfGas);
    assert_eq!(short.state.gas_left(), 0);
    assert!(!short.gate.is_user_mode(&short.state));
    assert_eq!(short.state.pc, pc_before);
    assert_eq!(
        short.state.registers, registers_at_ecall,
        "one-short Context changed registers after reaching the ECALL boundary"
    );
}

#[test]
fn t1_charge_before_effect_matrix_includes_memory_and_effect() {
    for call_id in [HCALL_MEMORY_BATCH, HCALL_EFFECT_STAGE] {
        let service = exact_gas(TXPLANE_GAS_SCHEDULE_V1.hcall_cost(call_id, 0, 0));
        assert!(service > 0, "the one-short vector needs a non-zero price");
        let calls = Rc::new(Cell::new(0u32));
        let observed = Rc::clone(&calls);
        let mut fixture = DirectGateFixture::with_gate_setup(service - 1, move |gate| {
            gate.register_ecall(call_id, move |_| {
                observed.set(observed.get() + 1);
                Ok(EcallOutcome::Continue)
            })
            .unwrap();
        });
        for register in 10..=13 {
            fixture.state.set_register(register, 0);
        }
        fixture.state.set_register(17, call_id);

        let status = classify(
            fixture
                .gate
                .handle_ecall(&mut fixture.state)
                .expect_err("one-short HCALL must stop before its host operation"),
        );
        assert_eq!(status.class, VmExitClass::OutOfGas, "0x{call_id:08X}");
        assert_eq!(
            calls.get(),
            0,
            "0x{call_id:08X} ran a host effect before charge"
        );
        assert_eq!(fixture.state.gas_left(), 0, "0x{call_id:08X}");
        assert_eq!(fixture.state.termination, None, "0x{call_id:08X}");
        assert_eq!(
            fixture.state.guest_termination,
            Some(VmExitClass::OutOfGas),
            "0x{call_id:08X} must record resource termination without running the handler",
        );
        assert!(!fixture.gate.is_user_mode(&fixture.state));
    }
}

/// Ledger adapter that rejects a valid effect after accounting for `spent`.
/// Every unrelated port operation delegates to the repository's normal mock, so
/// this double only varies the outcome under test.
#[derive(Debug)]
struct RejectingLedger {
    inner: LedgerMock,
    spent: GasCursor,
}

impl RejectingLedger {
    fn new(spent: u64) -> Self {
        Self {
            inner: LedgerMock::new(Vec::new(), u64::MAX),
            spent: GasCursor(spent),
        }
    }

    fn rejection(&self) -> EffectOutcome {
        EffectOutcome::Rejected {
            status: HcallStatus::Conflict,
            spent: self.spent,
        }
    }
}

impl TransactionImport for RejectingLedger {
    fn tx_input_len(&self) -> u32 {
        self.inner.tx_input_len()
    }

    fn can_import(&self) -> bool {
        self.inner.can_import()
    }

    fn import_tx(&mut self, output_capacity: u32) -> ImportOutcome {
        self.inner.import_tx(output_capacity)
    }
}

impl ObjectPlane for RejectingLedger {
    fn object_count(&self) -> u32 {
        self.inner.object_count()
    }

    fn materialize_object(&self, index: u32) -> Result<ObjectMaterial<'_>, PortFault> {
        self.inner.materialize_object(index)
    }

    fn bind_object_span(&mut self, index: u32, span: u32) -> Result<(), PortFault> {
        self.inner.bind_object_span(index, span)
    }

    fn bound_object_span(&self, index: u32) -> Option<u32> {
        self.inner.bound_object_span(index)
    }
}

impl EffectSink for RejectingLedger {
    fn stage(
        &mut self,
        _available: Waterline,
        _request: &[u8],
        _resolver: &dyn MaterialResolver,
    ) -> Result<EffectOutcome, PortFault> {
        Ok(self.rejection())
    }

    fn abort(
        &mut self,
        _available: Waterline,
        _request: &[u8],
        _resolver: &dyn MaterialResolver,
    ) -> Result<EffectOutcome, PortFault> {
        Ok(self.rejection())
    }
}

impl TerminalSignals for RejectingLedger {
    fn interpreter_out_of_gas(&mut self) -> Result<(), PortFault> {
        self.inner.interpreter_out_of_gas()
    }

    fn terminate_on_fault(&mut self) {
        self.inner.terminate_on_fault();
    }
}

impl VmReclaim for RejectingLedger {
    fn begin_vm_reclaim(&mut self, permit: &ReclaimPermit) -> Result<(), PortFault> {
        self.inner.begin_vm_reclaim(permit)
    }

    fn begin_direct_reclaim(&mut self) -> Result<(), PortFault> {
        self.inner.begin_direct_reclaim()
    }

    fn finish_vm_reclaim(&mut self) -> Result<(), PortFault> {
        self.inner.finish_vm_reclaim()
    }
}

#[test]
fn t1_rejected_effect_settles_spent_without_staging() {
    const LEDGER_SPENT: u64 = 37;
    let mut fixture = DirectGateFixture::new(INITIAL_GAS);
    fixture.state.ledger = Some(Box::new(RejectingLedger::new(LEDGER_SPENT)));

    let root = RootResultMaterialV1::default();
    let mut request =
        vec![0u8; EffectStageRequestHeaderV1::BYTE_LEN + RootResultMaterialV1::BYTE_LEN];
    encode_root_result_only(&mut request, &root).expect("canonical empty effect request");
    fixture
        .state
        .memory
        .write_bytes(KERNEL_DATA, &request)
        .unwrap();
    fixture.state.set_register(10, KERNEL_DATA);
    fixture.state.set_register(11, request.len() as u32);
    fixture.state.set_register(12, 0);
    fixture.state.set_register(13, 0);
    fixture.state.set_register(17, HCALL_EFFECT_STAGE);

    let gas_before = fixture.state.gas_left();
    let service =
        exact_gas(TXPLANE_GAS_SCHEDULE_V1.hcall_cost(HCALL_EFFECT_STAGE, request.len() as u32, 0));
    let outcome = fixture
        .gate
        .handle_ecall(&mut fixture.state)
        .expect("ledger rejection is a synchronous status");
    assert_eq!(outcome, EcallOutcome::Continue);
    assert_eq!(
        fixture.state.get_register(10),
        HcallStatus::Conflict.as_u32()
    );
    assert_eq!(fixture.state.termination, None);
    assert_eq!(fixture.state.guest_termination, None);
    assert_eq!(
        fixture.state.gas_left(),
        gas_before - service - LEDGER_SPENT,
        "EffectOutcome::Rejected.spent was not settled"
    );
}

#[test]
fn t1_fault_mode_matrix_preserves_precise_state() {
    const SENTINEL: u32 = 0x51A7_E123;
    let mut body = Vec::new();
    body.extend(li(T3, SENTINEL));
    body.extend(li(T2, USER_CODE + 2));
    body.push(jalr(T3, T2, 0));
    let (contract, fault_pc) = probe_contract(&body);

    let probe = run(Case::user(contract));
    assert_user_trap(
        &probe,
        TrapCause::InstructionAccess,
        fault_pc,
        USER_CODE + 2,
        0,
    );
    assert_eq!(
        probe.record_word(3 + T3),
        SENTINEL,
        "a rejected jalr committed rd before validating its target"
    );
}

#[test]
fn t1_no_terminal_and_step_limit_are_not_completed() {
    // The boot body never reaches the probe's Effect Stage epilogue.  Hitting the
    // execution bound is therefore not a successful guest terminal event.
    let probe = run(Case::kernel(vec![jal(X0, 0)]));
    assert_ne!(
        probe.exit,
        VmExitClass::Completed,
        "step limit/no terminal was classified as a committable completion"
    );
    assert!(!probe.exit.effects_are_committable());
    assert!(!probe.effects_committable);
    assert!(!probe.reclaim_permitted);
}

#[test]
fn t1_typed_failure_classification_matrix() {
    let mut mismatches = Vec::new();
    for (encoded, expected) in [
        (
            "HostServiceError: service refused",
            VmExitClass::HostServiceError,
        ),
        ("HostFault: backend unavailable", VmExitClass::HostFault),
    ] {
        let status = VmExitStatus::from_error(encoded);
        if status.class != expected {
            mismatches.push(format!(
                "{encoded:?} became {:?}, expected {expected:?}",
                status.class
            ));
        }
    }
    assert!(
        mismatches.is_empty(),
        "typed host failures were flattened at the interpreter boundary:\n  - {}",
        mismatches.join("\n  - ")
    );
}

#[test]
fn t1_kernel_artifact_matches_frozen_profile() {
    let path = std::env::var("TXPLANE_KERNEL_ELF")
        .unwrap_or_else(|_| format!("{}/../../kernel/kernel.elf", env!("CARGO_MANIFEST_DIR")));
    assert!(
        std::path::Path::new(&path).is_file(),
        "required T1 kernel artifact is missing: {path}"
    );
    kernel_image_shape_ok(&path).unwrap_or_else(|error| {
        panic!("required T1 kernel artifact violates the profile: {error}")
    });
}
