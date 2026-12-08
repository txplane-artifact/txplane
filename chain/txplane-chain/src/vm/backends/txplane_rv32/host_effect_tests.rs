//! Real RV32 ECALL -> CallGate -> LedgerBridge -> reclaim, with synthetic boot
//! mappings. This is deliberately not evidence of Kernel ELF/factory admission.
use super::*;

#[path = "host_object_effect_tests.rs"]
mod objects;
use crate::ledger_runtime::TerminalResult;
use riscv32_vm::core::{
    CallGateConfig, MemoryBackendConfig, MemoryRange, MemoryViewMetadata, VmExitClass,
    bootstrap_identity_pages, host_mmu,
};
use txplane_abi::suite::stable_v1::{
    core::{PAGE_R, PAGE_U, PAGE_W, PAGE_X, TXPLANE_ABI_V1},
    effect::{FAILURE_USER_PANIC, FailureMaterialV1, RootResultMaterialV1},
    entry::KernelEntryConfigV1,
    hcall::{HCALL_EFFECT_ABORT, HCALL_EFFECT_STAGE},
    ledger::encode_effect_stage_with_ownership_into,
};

const REQUEST: u32 = 0x2000;
const BODY: u32 = 0x2400;
const GAS: u64 = 10_000;

type HostResourceSnapshot = (
    host_mmu::resources::ResourceUsage,
    host_mmu::resources::ResourceUsage,
);

/// Successful reclaim may retain only P4's bounded process cache of detached
/// `PROT_NONE` reservations.  It must not retain transaction backing, pages,
/// aliases, authority, leases, or evidence.  Record both sides so a test does
/// not accidentally mistake an address-space cache for a canonical leak.
fn host_reclaim_snapshot() -> HostResourceSnapshot {
    (
        host_mmu::resources::process_usage().unwrap(),
        host_mmu::state::process_empty_window_cache_usage(),
    )
}

fn assert_host_reclaim_boundary((before, cached_before): HostResourceSnapshot) {
    let after = host_mmu::resources::process_usage().unwrap();
    let cached_after = host_mmu::state::process_empty_window_cache_usage();
    assert_eq!(
        after.stores, before.stores,
        "canonical store escaped reclaim"
    );
    assert_eq!(after.pages, before.pages, "canonical page escaped reclaim");
    assert_eq!(after.aliases, before.aliases, "Host alias escaped reclaim");
    assert_eq!(
        after.windows + cached_before.windows,
        before.windows + cached_after.windows,
        "only bounded empty Host-window caches may retain reservations"
    );
    assert_eq!(
        after.reserved_bytes + cached_before.reserved_bytes,
        before.reserved_bytes + cached_after.reserved_bytes,
        "only bounded empty Host-window caches may retain reserved bytes"
    );
}

fn child(name: &str) -> bool {
    const FLAG: &str = "TXPLANE_HOST_EFFECT_CHILD";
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

fn fixture(host: bool, gas: u64) -> (BaseVMImpl, Rc<RefCell<LedgerHcallRuntime>>) {
    let mut vm = BaseVMImpl::new(
        "effect-ecall-fixture".into(),
        "1".into(),
        "real effect service".into(),
        ExecutionStrategy::ComplianceFocused,
        0x8000,
    );
    let state = vm.get_state_mut();
    state.memory_views.configure(MemoryBackendConfig {
        backend_page_count: 8,
        alloc_base_page: 8,
        alloc_limit_page: 8,
        user_arena_base: 0x4000,
        slot_span: 0x4000,
        max_slots: 1,
    });
    bootstrap_identity_pages(&mut state.memory_views, 0x1000, 1, PAGE_R | PAGE_X, None).unwrap();
    bootstrap_identity_pages(&mut state.memory_views, 0x2000, 2, PAGE_R | PAGE_W, None).unwrap();
    bootstrap_identity_pages(&mut state.memory_views, 0x4000, 1, PAGE_R | PAGE_W, None).unwrap();
    state.memory_views.mark_kernel_code(0x1000, 1).unwrap();
    state.memory_views.mark_kernel_only(0x2000, 2).unwrap();
    state.memory_views.seal_kernel_read_only(0x3000, 1).unwrap();
    let view = state
        .memory_views
        .create_view(MemoryViewMetadata::kernel_boot())
        .unwrap();
    let user = state.memory_views.create_slot_view(0).unwrap();
    assert_eq!(user, 2);
    state
        .memory_views
        // This fixture has no SlotBacking: the page exercises only the user
        // read projection while requests and results use the kernel-owned
        // material pages below.  A writable Host projection must instead be
        // created by the candidate/backing path, which pre-binds evidence.
        .set_view_perm(user, 0x4000, 1, PAGE_U | PAGE_R)
        .unwrap();
    state.memory.store_word(0x1000, 0x0000_0073).unwrap(); // ECALL, fetched normally
    state.pc = 0x1000;
    state
        .memory
        .write_bytes(BODY, b"\x2a\0\0\0canonical result")
        .unwrap();
    state
        .memory
        .write_bytes(0x4400, b"\x2a\0\0\0canonical result")
        .unwrap();
    let config = CallGateConfig {
        kernel_entry: KernelEntryConfigV1 {
            abi_version: TXPLANE_ABI_V1,
            entry_pc: 0x1000,
            stack_top: 0x3000,
            control_page_va: 0x3000,
        },
        initial_memory_view: view,
        user_slot_span: 0x4000,
        user_range: MemoryRange::new(0x4000, 0x8000),
        kernel_range: MemoryRange::new(0, 0x4000),
        initial_gas: gas,
    };
    if host {
        vm.activate_host_mmu_for_validation(config).unwrap();
        // The request and result MUST come from canonical storage, not this stale copy.
        vm.get_state_mut()
            .memory
            .write_bytes(BODY, &[0xEE; 20])
            .unwrap();
        vm.get_state_mut()
            .memory
            .write_bytes(0x4400, &[0xEE; 20])
            .unwrap();
    } else {
        vm.enable_call_gate(config).unwrap();
    }
    let ledger = Rc::new(RefCell::new(LedgerHcallRuntime::new(Vec::new(), gas)));
    vm.get_state_mut().ledger = Some(Box::new(LedgerBridge::new(Rc::clone(&ledger), 1, 9)));
    (vm, ledger)
}

fn request(address: u32, length: u32) -> Vec<u8> {
    let mut bytes = vec![0; 256];
    let len = encode_effect_stage_with_ownership_into(
        &mut bytes,
        &[],
        &[],
        &[],
        &[],
        &[],
        RootResultMaterialV1 {
            root_memory_view_id: 0,
            result_address: address,
            result_length: length,
            ..Default::default()
        },
        &[],
    )
    .unwrap();
    bytes.truncate(len as usize);
    bytes
}

fn invoke(vm: &mut BaseVMImpl, call: u32, request: &[u8]) -> Result<(), String> {
    let state = vm.get_state_mut();
    state.store_bytes(request, REQUEST, request.len() as u32)?;
    state.pc = 0x1000;
    for (reg, value) in [
        (10, REQUEST),
        (11, request.len() as u32),
        (12, 0),
        (13, 0),
        (17, call),
    ] {
        state.set_register(reg, value);
    }
    vm.run_execution_loop_quiet(1)
}

fn reclaim(mut vm: BaseVMImpl, ledger: &Rc<RefCell<LedgerHcallRuntime>>) {
    vm.reclaim().unwrap();
    assert!(ledger.borrow().is_reusable_for_test());
    vm.release_reclaimed_session().unwrap();
}

#[test]
fn host_effect_stage_matches_software_result_fee_and_reclaim() {
    if !child("host_effect_stage_matches_software_result_fee_and_reclaim") {
        return;
    }
    let before = host_reclaim_snapshot();
    let mut results = Vec::new();
    for host in [false, true] {
        let (mut vm, ledger) = fixture(host, GAS);
        invoke(&mut vm, HCALL_EFFECT_STAGE, &request(BODY, 20)).unwrap();
        let state = vm.get_state();
        assert_eq!(state.guest_termination, Some(VmExitClass::Completed));
        assert_eq!(state.termination.as_ref().unwrap().status, 42);
        assert!(state.reclaim_permit.is_some());
        let terminal = ledger.borrow().terminal_result().unwrap().clone();
        let TerminalResult::Success(result) = &terminal else {
            panic!("{terminal:?}");
        };
        let crate::abi::ExecutionOutcome::Return(root) = &result.outcome else {
            panic!("not return");
        };
        assert_eq!(root.bytes, b"\x2a\0\0\0canonical result");
        assert_eq!(result.fee_settlement.gas_used, GAS - state.gas_left());
        results.push((terminal, state.gas_left()));
        reclaim(vm, &ledger);
        assert_host_reclaim_boundary(before);
    }
    assert_eq!(results[0], results[1]);
}

#[test]
fn host_effect_oog_does_not_read_unaffordable_root_material() {
    if !child("host_effect_oog_does_not_read_unaffordable_root_material") {
        return;
    }
    // Enough for the actual ECALL + gate + ledger entry, but not its borrowed
    // body. An unreadable root must therefore produce OOG, not Kernel/HostFault.
    let bytes = request(0x7000, 1024);
    let gas = 1 + 256 + bytes.len().div_ceil(4) as u64 + 1;
    let before = host_reclaim_snapshot();
    for host in [false, true] {
        let (mut vm, ledger) = fixture(host, gas);
        invoke(&mut vm, HCALL_EFFECT_STAGE, &bytes).unwrap();
        assert_eq!(
            vm.get_state().guest_termination,
            Some(VmExitClass::OutOfGas)
        );
        assert_eq!(vm.get_state().gas_left(), 0);
        assert!(vm.get_state().reclaim_permit.is_none());
        assert_eq!(
            ledger.borrow().terminal_result(),
            Some(&TerminalResult::OutOfGas)
        );
        reclaim(vm, &ledger);
        assert_host_reclaim_boundary(before);
    }
}

#[test]
fn host_effect_abort_matches_software_message_fee_and_reclaim() {
    if !child("host_effect_abort_matches_software_message_fee_and_reclaim") {
        return;
    }
    let mut results = Vec::new();
    let before = host_reclaim_snapshot();
    for host in [false, true] {
        let (mut vm, ledger) = fixture(host, GAS);
        let bytes = FailureMaterialV1 {
            kind: FAILURE_USER_PANIC,
            error_code: 17,
            source_frame_id: 0,
            source_contract_handle: 1,
            message_memory_view_id: 2,
            message_address: 0x4400,
            message_length: 20,
            reserved: 0,
        }
        .to_le_bytes();
        invoke(&mut vm, HCALL_EFFECT_ABORT, &bytes).unwrap();
        assert_eq!(
            vm.get_state().guest_termination,
            Some(VmExitClass::UserError)
        );
        assert!(vm.get_state().reclaim_permit.is_some());
        let terminal = ledger.borrow().terminal_result().unwrap().clone();
        let TerminalResult::Failure(result) = &terminal else {
            panic!("{terminal:?}");
        };
        assert_eq!(result.failure.message, b"\x2a\0\0\0canonical result");
        assert_eq!(
            result.fee_settlement.gas_used,
            GAS - vm.get_state().gas_left()
        );
        results.push(terminal);
        reclaim(vm, &ledger);
        assert_host_reclaim_boundary(before);
    }
    assert_eq!(results[0], results[1]);
}

#[test]
fn host_effect_missing_canonical_view_preserves_host_fault_without_fee_or_permit() {
    if !child("host_effect_missing_canonical_view_preserves_host_fault_without_fee_or_permit") {
        return;
    }
    let before = host_reclaim_snapshot();
    for call in [HCALL_EFFECT_STAGE, HCALL_EFFECT_ABORT] {
        let (mut vm, ledger) = fixture(true, GAS);
        // Deliberate internal divergence: logical view exists but no Host window was
        // published for it. This is not an ordinary invalid Guest pointer.
        let state = vm.get_state_mut();
        let view = state
            .memory_views
            .create_view(MemoryViewMetadata::user_slot(0, 0x4000, 0x4000, 0x8000))
            .unwrap();
        state
            .memory_views
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R)
            .unwrap();
        let mut bytes = vec![0; 256];
        let len = encode_effect_stage_with_ownership_into(
            &mut bytes,
            &[],
            &[],
            &[],
            &[],
            &[],
            RootResultMaterialV1 {
                root_memory_view_id: view,
                result_address: 0x4000,
                result_length: 4,
                ..Default::default()
            },
            &[],
        )
        .unwrap();
        bytes.truncate(len as usize);
        if call == HCALL_EFFECT_ABORT {
            bytes = FailureMaterialV1 {
                kind: FAILURE_USER_PANIC,
                error_code: 17,
                source_frame_id: 0,
                source_contract_handle: 1,
                message_memory_view_id: view,
                message_address: 0x4000,
                message_length: 4,
                reserved: 0,
            }
            .to_le_bytes()
            .to_vec();
        }
        let error = invoke(&mut vm, call, &bytes).unwrap_err();
        assert_eq!(
            riscv32_vm::core::VmExitStatus::from_error(error).class,
            VmExitClass::HostFault
        );
        assert!(
            ledger.borrow().terminal_result().is_none(),
            "no fee-bearing terminal result"
        );
        assert!(vm.get_state().reclaim_permit.is_none());
        assert!(vm.get_state().termination.is_none());
        let left = vm.get_state().gas_left();
        assert_eq!(
            left, GAS,
            "an unpublished logical view faults before any effect charge or ledger work"
        );
        assert!(
            vm.get_state_mut().load_word(BODY).is_err(),
            "poisoned runtime cannot fall back"
        );
        reclaim(vm, &ledger);
        assert_host_reclaim_boundary(before);
    }
}

#[test]
fn host_effect_rejection_then_stage_settles_only_new_ledger_work() {
    if !child("host_effect_rejection_then_stage_settles_only_new_ledger_work") {
        return;
    }
    let before = host_reclaim_snapshot();
    let mut results = Vec::new();
    for host in [false, true] {
        let (mut vm, ledger) = fixture(host, GAS);
        invoke(&mut vm, HCALL_EFFECT_STAGE, &request(0x7000, 20)).unwrap();
        assert_ne!(vm.get_state().get_register(10), 0);
        assert!(vm.get_state().termination.is_none());
        assert!(vm.get_state().reclaim_permit.is_none());
        assert!(ledger.borrow().terminal_result().is_none());
        // Exercise the port's per-call cursor after a rejected service. This
        // is a host component test, not permission for Kernel to resume USER.
        invoke(&mut vm, HCALL_EFFECT_STAGE, &request(BODY, 20)).unwrap();
        let terminal = ledger.borrow().terminal_result().unwrap().clone();
        let TerminalResult::Success(result) = &terminal else {
            panic!("{terminal:?}");
        };
        assert_eq!(
            result.fee_settlement.gas_used,
            GAS - vm.get_state().gas_left()
        );
        results.push((terminal, vm.get_state().gas_left()));
        reclaim(vm, &ledger);
        assert_host_reclaim_boundary(before);
    }
    assert_eq!(results[0], results[1]);
}

#[test]
fn host_effect_abort_oog_never_reads_message_or_issues_permit() {
    if !child("host_effect_abort_oog_never_reads_message_or_issues_permit") {
        return;
    }
    let bytes = FailureMaterialV1 {
        kind: FAILURE_USER_PANIC,
        error_code: 17,
        source_frame_id: 0,
        source_contract_handle: 1,
        message_memory_view_id: 2,
        message_address: 0x7000,
        message_length: 1024,
        reserved: 0,
    }
    .to_le_bytes();
    let gas = 1 + 256 + bytes.len().div_ceil(4) as u64 + 1;
    let before = host_reclaim_snapshot();
    for host in [false, true] {
        let (mut vm, ledger) = fixture(host, gas);
        invoke(&mut vm, HCALL_EFFECT_ABORT, &bytes).unwrap();
        assert_eq!(
            vm.get_state().guest_termination,
            Some(VmExitClass::OutOfGas)
        );
        assert_eq!(vm.get_state().gas_left(), 0);
        assert!(vm.get_state().reclaim_permit.is_none());
        assert_eq!(
            ledger.borrow().terminal_result(),
            Some(&TerminalResult::OutOfGas)
        );
        reclaim(vm, &ledger);
        assert_host_reclaim_boundary(before);
    }
}
