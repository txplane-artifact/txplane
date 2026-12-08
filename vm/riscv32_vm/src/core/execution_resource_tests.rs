use super::super::exit_classification_tests::{g7_boundary_vm, g7_boundary_vm_with_program};
use super::super::{CallGateConfig, FormalLoop, GuestMemory, MemoryRange};
use super::*;
use crate::core::ExecutionStrategy;
use crate::core::memory_view::{MemoryBackendConfig, MemoryViewMetadata, bootstrap_identity_pages};
use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_W, PAGE_X};

fn g7_projection_context() -> (BaseVMImpl, crate::core::call_gate::ValidatedUserContext) {
    use crate::core::call_gate::ExecutionHandoff;
    use crate::core::execution_boundary::{ExecutionBoundary, ExecutionStepBudget};
    let mut vm = g7_boundary_vm();
    let mut budget = ExecutionStepBudget::new(100);
    assert!(matches!(
        vm.run_until_execution_boundary(&mut budget),
        ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(_))
    ));
    let ExecutionBoundary::Handoff(ExecutionHandoff::UserContext(context)) =
        vm.run_until_execution_boundary(&mut budget)
    else {
        panic!("missing validated context");
    };
    (vm, context)
}

fn g7_projection_entry() -> txplane_abi::suite::stable_v1::entry::KernelEntryConfigV1 {
    txplane_abi::suite::stable_v1::entry::KernelEntryConfigV1 {
        abi_version: txplane_abi::suite::stable_v1::core::TXPLANE_ABI_V1,
        entry_pc: 0x1000,
        stack_top: 0x4000,
        control_page_va: 0x2000,
    }
}

#[test]
fn g7_projection_preserves_permissions_and_rejects_cross_transaction_context() {
    use crate::core::memory_view::{AccessKind, MemoryViewTable};
    let (vm, context) = g7_projection_context();
    let view = context.record().target_memory_view;
    let mut local = MemoryViewTable::new();
    let binding = local
        .bind_user_execution(
            &vm.state.memory_views,
            &context,
            g7_projection_entry(),
            None,
        )
        .unwrap();
    assert_eq!(binding.view(), view);
    assert_eq!(binding.metadata(), context.metadata());
    for address in [0x1000, 0x2000, 0x4004, 0x5000, 0x7ffc, 0x7ffe, 0x8000] {
        for access in [AccessKind::Read, AccessKind::Write, AccessKind::Execute] {
            assert_eq!(
                local.translate_user(view, address, 4, access),
                vm.state
                    .memory_views
                    .translate_user(view, address, 4, access),
                "address={address:x}, access={access:?}"
            );
        }
    }
    assert!(
        local.resolve_view(1).is_none(),
        "Kernel boot View must not be cloned"
    );
    let revision = local.access_revision();
    let binding = local
        .bind_user_execution(
            &vm.state.memory_views,
            &context,
            g7_projection_entry(),
            Some(binding),
        )
        .unwrap();
    assert_eq!(
        local.access_revision(),
        revision,
        "unchanged mapping must be reusable"
    );
    let (other, other_context) = g7_projection_context();
    assert_eq!(context.metadata(), other_context.metadata());
    assert_eq!(view, other_context.record().target_memory_view);
    assert!(
        local
            .bind_user_execution(
                &other.state.memory_views,
                &context,
                g7_projection_entry(),
                Some(binding)
            )
            .is_err(),
        "matching numeric View/epoch must not authorize another transaction"
    );
    assert_eq!(
        local.access_revision(),
        revision,
        "rejection must preserve the prior binding"
    );
}

#[test]
fn g7_projection_returns_private_write_evidence_without_rebinding() {
    use crate::core::memory_view::{MemoryViewTable, WriteIntent};
    let (mut vm, context) = g7_projection_context();
    let view = context.record().target_memory_view;
    let mut local = MemoryViewTable::new();
    let binding = local
        .bind_user_execution(
            &vm.state.memory_views,
            &context,
            g7_projection_entry(),
            None,
        )
        .unwrap();
    let owner = *vm.state.memory_views.private_owner(7).unwrap();
    for page in [5, 6, 7] {
        let permit = local.write_permit(view, page).unwrap();
        local
            .record_write_evidence(&permit, WriteIntent::Execution)
            .unwrap();
    }
    assert!(
        local
            .bind_user_execution(
                &vm.state.memory_views,
                &context,
                g7_projection_entry(),
                None
            )
            .is_err(),
        "rebinding must not discard unreturned writes"
    );
    assert!(
        vm.state
            .memory_views
            .dirty_page_snapshot_for_member(owner.backing_id, owner.member_index)
            .unwrap_or_default()
            .is_empty()
    );
    vm.state
        .memory_views
        .absorb_user_execution_writes(&mut local, &binding)
        .unwrap();
    assert_eq!(
        vm.state
            .memory_views
            .dirty_page_snapshot_for_member(owner.backing_id, owner.member_index)
            .unwrap(),
        vec![5, 6, 7]
    );
    assert!(
        local
            .dirty_pages_for_member(owner.backing_id, owner.member_index)
            .unwrap()
            .is_empty()
    );
    let revision = local.access_revision();
    local
        .bind_user_execution(
            &vm.state.memory_views,
            &context,
            g7_projection_entry(),
            Some(binding),
        )
        .unwrap();
    assert_eq!(revision, local.access_revision());
}

#[test]
fn g7_projection_rejects_stale_mapping_before_any_evidence_publication() {
    use crate::core::memory_view::{MemoryViewTable, WriteIntent};
    use txplane_abi::suite::stable_v1::core::PAGE_U;
    for change_canonical in [false, true] {
        let (mut vm, context) = g7_projection_context();
        let view = context.record().target_memory_view;
        let mut local = MemoryViewTable::new();
        let binding = local
            .bind_user_execution(
                &vm.state.memory_views,
                &context,
                g7_projection_entry(),
                None,
            )
            .unwrap();
        let owner = *vm.state.memory_views.private_owner(5).unwrap();
        let permit = local.write_permit(view, 5).unwrap();
        local
            .record_write_evidence(&permit, WriteIntent::Execution)
            .unwrap();
        let table = if change_canonical {
            &mut vm.state.memory_views
        } else {
            &mut local
        };
        table
            .set_view_perm(view, 0x5000, 1, PAGE_U | PAGE_R)
            .unwrap();
        assert!(
            vm.state
                .memory_views
                .absorb_user_execution_writes(&mut local, &binding)
                .is_err()
        );
        assert!(
            vm.state
                .memory_views
                .dirty_page_snapshot_for_member(owner.backing_id, owner.member_index)
                .unwrap_or_default()
                .is_empty()
        );
        assert_eq!(
            local
                .dirty_page_snapshot_for_member(owner.backing_id, owner.member_index)
                .unwrap(),
            vec![5]
        );
        if change_canonical {
            let mut fresh = MemoryViewTable::new();
            assert!(
                fresh
                    .bind_user_execution(
                        &vm.state.memory_views,
                        &context,
                        g7_projection_entry(),
                        None
                    )
                    .is_err()
            );
        }
    }
}

#[test]
fn g7_separate_user_instance_matches_canonical_execution_and_returns_arena() {
    use crate::core::call_gate::ExecutionHandoff;
    use crate::core::execution_boundary::{ExecutionBoundary, ExecutionStepBudget};
    for program in [
        [0x00000073, 0x00128293, 0xff9ff0ef],
        [0x00000073, 0xfe512e23, 0xff9ff0ef],
    ] {
        let mut expected = g7_boundary_vm_with_program(program);
        let status = expected.run_to_exit_status_with_loop(40, FormalLoop::ReferenceQuiet);
        let mut actual = g7_boundary_vm_with_program(program);
        let mut instance = UserExecutionInstance::new();
        let mut budget = ExecutionStepBudget::new(40);
        let mut activations = 0;
        let status_actual = loop {
            match actual.run_until_execution_boundary(&mut budget) {
                ExecutionBoundary::Terminated(status) => break status,
                ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(_)) => {}
                ExecutionBoundary::Handoff(ExecutionHandoff::UserContext(context)) => {
                    activations += 1;
                    let revision = actual.state.memory_views.access_revision();
                    match instance.run(&mut actual, context, &mut budget) {
                        ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(_)) => {}
                        ExecutionBoundary::Terminated(status) => break status,
                        _ => panic!("USER instance entered Kernel instructions"),
                    }
                    assert_eq!(actual.state.memory_views.access_revision(), revision);
                    assert_eq!(actual.state.memory.logical_len(), 0x20000);
                }
            }
        };
        assert!(activations >= 3);
        assert_eq!(status_actual, status);
        assert_eq!(budget.consumed(), 40);
        assert_eq!(actual.state.pc, expected.state.pc);
        assert_eq!(actual.state.registers, expected.state.registers);
        assert_eq!(actual.state.gas_left(), expected.state.gas_left());
        assert_eq!(actual.state.csrs.cycle, expected.state.csrs.cycle);
        assert_eq!(actual.state.csrs.instret, expected.state.csrs.instret);
        assert_eq!(actual.state.user_kcalls(), expected.state.user_kcalls());
        assert_eq!(
            actual.state.memory.read_bytes(0, 0x20000).unwrap(),
            expected.state.memory.read_bytes(0, 0x20000).unwrap()
        );
        if program[1] == 0xfe512e23 {
            assert_eq!(actual.state.memory.load_word(0x7ffc).unwrap(), 0x1234_5678);
        }
        let owner = *actual.state.memory_views.private_owner(7).unwrap();
        assert_eq!(
            actual
                .state
                .memory_views
                .dirty_page_snapshot_for_member(owner.backing_id, owner.member_index),
            expected
                .state
                .memory_views
                .dirty_page_snapshot_for_member(owner.backing_id, owner.member_index)
        );
    }
}

#[test]
fn g7_separate_user_instance_returns_oog_session_and_can_bind_a_new_transaction() {
    use crate::core::call_gate::{ExecutionHandoff, VmPrivateStateV1};
    use crate::core::execution_boundary::{ExecutionBoundary, ExecutionStepBudget};
    let (mut vm, context) = g7_projection_context();
    let view = context.record().target_memory_view;
    let mut private = VmPrivateStateV1::new(0, view);
    private.enter_user_mode();
    vm.state.install_private_state(private);
    let mut instance = UserExecutionInstance::new();
    let mut budget = ExecutionStepBudget::new(10);
    let ExecutionBoundary::Terminated(status) = instance.run(&mut vm, context, &mut budget) else {
        panic!("OOG did not terminate");
    };
    assert_eq!(status.class, VmExitClass::OutOfGas);
    assert_eq!(vm.state.memory.logical_len(), 0x20000);
    assert_eq!(vm.state.gas_left(), 0);
    assert_eq!(budget.consumed(), 0);
    // The same executor accepts a fresh transaction context without keeping
    // the failed transaction's Gas, physical pages or request proof.
    let (mut fresh, context) = g7_projection_context();
    let mut fresh_budget = ExecutionStepBudget::new(10);
    assert!(matches!(
        instance.run(&mut fresh, context, &mut fresh_budget),
        ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(_))
    ));
    assert_eq!(fresh_budget.consumed(), 3);
    assert!(fresh.state.gas_left() > 0);
    assert_eq!(fresh.state.memory.logical_len(), 0x20000);
}

#[test]
fn g7_separate_user_instance_object_writes_and_revocation_use_canonical_pages() {
    use crate::core::call_gate::{CONTEXT_RECORD_V1_SIZE, ExecutionHandoff};
    use crate::core::domain_image::{self, DeploymentPolicyV1, ResourceRequestV1};
    use crate::core::execution_boundary::{ExecutionBoundary, ExecutionStepBudget};
    use txplane_abi::suite::stable_v1::{
        core::PAGE_U,
        entry::KernelEntryConfigV1,
        kcall::KCALL_RETURN,
        layout::AddressSpaceProfileV1,
        trap::{TRAP_KCALL, TRAP_STORE_ACCESS},
    };
    // A real frozen address profile: slot 0 at 0x4000, objects at 0x8000,
    // trusted Kernel at 0xc000. The object has separate physical page 16.
    // Like the canonical software oracle, construct the software backend
    // explicitly even when the test executable selects Host by default.
    let mut vm = BaseVMImpl::with_executor(
        "g7-object".into(),
        "1".into(),
        "mapping fixture".into(),
        0x20000,
        crate::core::instruction_executor::BaseInstructionExecutor::new(
            ExecutionStrategy::ComplianceFocused,
        ),
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        crate::core::memory_backend::MemoryBackendKind::SoftwareMmu,
    );
    vm.state.memory = GuestMemory::new_sparse(0x20000);
    vm.state
        .memory_views
        .configure_with_profile(
            MemoryBackendConfig {
                backend_page_count: 32,
                alloc_base_page: 8,
                alloc_limit_page: 12,
                user_arena_base: 0x4000,
                slot_span: 0x4000,
                max_slots: 1,
            },
            AddressSpaceProfileV1 {
                version: AddressSpaceProfileV1::VERSION,
                user_arena_base: 0x4000,
                slot_span: 0x4000,
                object_arena_base: 0x8000,
                kernel_base: 0xc000,
            },
        )
        .unwrap();
    bootstrap_identity_pages(&mut vm.state.memory_views, 0xc000, 1, PAGE_R | PAGE_X, None).unwrap();
    bootstrap_identity_pages(&mut vm.state.memory_views, 0xd000, 2, PAGE_R | PAGE_W, None).unwrap();
    vm.state.memory_views.mark_kernel_code(0xc000, 1).unwrap();
    vm.state.memory_views.mark_kernel_only(0xd000, 2).unwrap();
    let boot = vm
        .state
        .memory_views
        .create_view(MemoryViewMetadata::kernel_boot())
        .unwrap();
    vm.state.pc = 0xc000;
    vm.enable_call_gate(CallGateConfig {
        kernel_entry: KernelEntryConfigV1 {
            abi_version: txplane_abi::suite::stable_v1::core::TXPLANE_ABI_V1,
            entry_pc: 0xc000,
            stack_top: 0xf000,
            control_page_va: 0xd000,
        },
        initial_memory_view: boot,
        user_slot_span: 0x4000,
        user_range: MemoryRange::new(0x4000, 0xc000),
        kernel_range: MemoryRange::new(0xc000, 0xf000),
        initial_gas: 100_000,
    })
    .unwrap();
    let mut elf = domain_image::pie_submission(&[], &[]);
    elf.data[44..46].copy_from_slice(&1u16.to_le_bytes());
    let offset = elf.program_headers[0].offset as usize;
    for (index, word) in [0x0054a023u32, 0x00000073, 0xff9ff06f]
        .into_iter()
        .enumerate()
    {
        elf.data[offset + index * 4..offset + index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    let elf = crate::core::elf_loader::ElfParser::parse_data(&elf.data).unwrap();
    let artifact = domain_image::verify_deployment(
        &elf,
        ResourceRequestV1 {
            heap_size: Some(0),
            stack_size: Some(0x1000),
        },
        &DeploymentPolicyV1::default(),
        0x4000,
        0,
    )
    .unwrap();
    let handle = vm.state.domain_images.insert(7, artifact).unwrap();
    domain_image::materialize_registered_artifacts(&mut vm.state).unwrap();
    let code = vm.state.domain_images.resolve(handle).unwrap().spans.code;
    vm.state
        .memory_views
        .bind_global(0x4000, 1, code, 0, PAGE_R | PAGE_X)
        .unwrap();
    bootstrap_identity_pages(&mut vm.state.memory_views, 0x5000, 3, PAGE_R | PAGE_W, None).unwrap();
    let object = vm.state.memory_views.adopt_backend_span(16, 1).unwrap();
    vm.state
        .memory_views
        .bind_global(0x9000, 1, object, 0, PAGE_R | PAGE_W)
        .unwrap();
    vm.state
        .memory_views
        .register_object_watch_pages(0x55, [16])
        .unwrap();
    let view = vm.state.memory_views.create_slot_view(0).unwrap();
    vm.state
        .memory_views
        .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
        .unwrap();
    vm.state
        .memory_views
        .set_view_perm(view, 0x5000, 3, PAGE_U | PAGE_R | PAGE_W)
        .unwrap();
    vm.state
        .memory_views
        .set_view_perm(view, 0x9000, 1, PAGE_U | PAGE_R | PAGE_W)
        .unwrap();
    vm.state
        .memory_views
        .publish_cold_backing(0, handle, view)
        .unwrap();
    for (index, word) in [
        0x0000d537,
        0x10050513,
        (CONTEXT_RECORD_V1_SIZE << 20) | 0x00000593,
        0x00000613,
        0x00000693,
        0x800008b7,
        0x00188893,
        0x00000073,
    ]
    .into_iter()
    .enumerate()
    {
        vm.state
            .memory
            .store_word(0xc000 + index as u32 * 4, word)
            .unwrap();
    }
    vm.state.memory.store_word(0xd100, view).unwrap();
    vm.state.memory.store_word(0xd104, 0x4000).unwrap();
    vm.state.memory.store_word(0xd108 + 2 * 4, 0x8000).unwrap();
    vm.state.memory.store_word(0xd108 + 9 * 4, 0x9000).unwrap();
    vm.state
        .memory
        .store_word(0xd108 + 17 * 4, KCALL_RETURN)
        .unwrap();
    vm.state.preserve_guest_sp = true;
    let mut instance = UserExecutionInstance::new();
    let mut budget = ExecutionStepBudget::new(100);
    for (writable, proposed, expected, cause) in [
        (true, 0x1234_5678, 0x1234_5678, TRAP_KCALL),
        (false, 0x8765_4321, 0x1234_5678, TRAP_STORE_ACCESS),
        (true, 0xdead_beef, 0xdead_beef, TRAP_KCALL),
    ] {
        vm.state
            .memory_views
            .set_view_perm(
                view,
                0x9000,
                1,
                PAGE_U | PAGE_R | if writable { PAGE_W } else { 0 },
            )
            .unwrap();
        vm.state
            .memory
            .store_word(0xd108 + 5 * 4, proposed)
            .unwrap();
        let ExecutionBoundary::Handoff(ExecutionHandoff::UserContext(context)) =
            vm.run_until_execution_boundary(&mut budget)
        else {
            panic!("missing object context");
        };
        let ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(trap)) =
            instance.run(&mut vm, context, &mut budget)
        else {
            panic!("missing USER object trap");
        };
        assert_eq!(trap.record().cause, cause);
        assert_eq!(vm.state.memory.load_word(0x10000).unwrap(), expected);
        assert_eq!(
            vm.state
                .memory_views
                .object_watch_dirty_page_snapshot(0x55)
                .unwrap(),
            vec![16]
        );
        assert_eq!(vm.state.memory.logical_len(), 0x20000);
    }
}

#[test]
fn g7_separate_user_instance_rejects_foreign_context_before_execution() {
    let (mut canonical, _) = g7_projection_context();
    let (_, foreign) = g7_projection_context();
    let before = (
        canonical.state.pc,
        canonical.state.registers,
        canonical.state.gas_left(),
        canonical.state.csrs.cycle,
        canonical.state.memory_views.access_revision(),
    );
    let mut instance = UserExecutionInstance::new();
    let mut budget = ExecutionStepBudget::new(10);
    let ExecutionBoundary::Terminated(status) = instance.run(&mut canonical, foreign, &mut budget)
    else {
        panic!("foreign context executed");
    };
    assert_eq!(status.class, VmExitClass::HostFault);
    assert_eq!(budget.consumed(), 0);
    assert_eq!(
        before,
        (
            canonical.state.pc,
            canonical.state.registers,
            canonical.state.gas_left(),
            canonical.state.csrs.cycle,
            canonical.state.memory_views.access_revision()
        )
    );
    assert_eq!(canonical.state.memory.logical_len(), 0x20000);
    assert_eq!(instance.vm.state.memory.logical_len(), 0);
    assert!(instance.vm.state.private_state().is_none());
}

#[test]
fn g7_separate_user_instance_cannot_dispatch_user_hcall() {
    use crate::core::syscall::HCALL_CONTEXT;
    use txplane_abi::suite::stable_v1::trap::TRAP_USER_PRIVILEGED_ECALL;
    let mut canonical = g7_boundary_vm_with_program([0x00000073, 0x00000073, 0xff9ff0ef]);
    canonical
        .state
        .memory
        .store_word(0x2108 + 17 * 4, HCALL_CONTEXT)
        .unwrap();
    let mut budget = ExecutionStepBudget::new(100);
    assert!(matches!(
        canonical.run_until_execution_boundary(&mut budget),
        ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(_))
    ));
    let ExecutionBoundary::Handoff(ExecutionHandoff::UserContext(context)) =
        canonical.run_until_execution_boundary(&mut budget)
    else {
        panic!("missing validated context");
    };
    let mut instance = UserExecutionInstance::new();
    let ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(trap)) =
        instance.run(&mut canonical, context, &mut budget)
    else {
        panic!("USER HCALL did not trap");
    };
    assert_eq!(trap.record().cause, TRAP_USER_PRIVILEGED_ECALL);
    assert_eq!(trap.record().trap_value, HCALL_CONTEXT);
    assert_eq!(canonical.state.pc, 0x1000);
    assert_eq!(instance.vm.state.pc, 0x4004);
    assert_eq!(instance.vm.state.registers[2], 0x8000);
    assert_eq!(instance.vm.state.memory.logical_len(), 0);
    assert!(instance.vm.state.private_state().is_none());
}

#[test]
fn g7_host_frame_context_feeds_cpu_and_rejects_wrong_view_before_overwrite() {
    let (mut canonical, context) = g7_projection_context();
    let mut frame = UserFrameContext::new(&context);
    let mut instance = UserExecutionInstance::new();
    let mut budget = ExecutionStepBudget::new(10);
    let ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(trap)) =
        instance.run_with_frame(&mut canonical, context, &mut budget, &mut frame)
    else {
        panic!("frame did not execute");
    };
    assert_eq!(frame.pc, trap.record().trap_pc);
    assert_eq!(frame.registers, trap.record().gpr);
    assert_eq!(frame.registers[5], 0x1234_5679);
    let (mut next, context) = g7_projection_context();
    frame.view = u32::MAX;
    let before = (frame.pc, frame.registers, next.state.gas_left());
    let mut budget = ExecutionStepBudget::new(10);
    let ExecutionBoundary::Terminated(status) =
        instance.run_with_frame(&mut next, context, &mut budget, &mut frame)
    else {
        panic!("wrong frame binding executed");
    };
    assert_eq!(status.class, VmExitClass::HostFault);
    assert_eq!(budget.consumed(), 0);
    assert_eq!((frame.pc, frame.registers, next.state.gas_left()), before);
}

#[test]
fn g7_user_resource_sanitization_revokes_frame_state_without_reclaiming_kernel() {
    let (mut canonical, context) = g7_projection_context();
    let view = context.record().target_memory_view;
    let mut instance = UserExecutionInstance::new();
    let mut budget = ExecutionStepBudget::new(10);
    assert!(matches!(
        instance.run(&mut canonical, context, &mut budget),
        ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(_))
    ));
    instance.sanitize().unwrap();
    assert!(instance.binding.is_none());
    assert!(instance.vm.state.memory_views.resolve_view(view).is_none());
    assert!(!instance.vm.instruction_executor.call_gate_enabled());
    assert_eq!(instance.vm.state.registers, [0; 32]);
    assert_eq!(instance.vm.state.pc, 0);
    assert_eq!(canonical.state.memory.logical_len(), 0x20000);
    assert!(canonical.state.memory_views.resolve_view(view).is_some());
    let (mut fresh, context) = g7_projection_context();
    let mut fresh_budget = ExecutionStepBudget::new(10);
    assert!(matches!(
        instance.run(&mut fresh, context, &mut fresh_budget),
        ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(_))
    ));
}

/// Only a terminal signal is expected; any material/commit request is a test
/// failure. The port remains exclusively attached to the canonical VM.
#[derive(Debug)]
struct OogLedger(std::rc::Rc<std::cell::Cell<u32>>);
impl ledger_interface::TransactionImport for OogLedger {
    fn tx_input_len(&self) -> u32 {
        0
    }
    fn can_import(&self) -> bool {
        false
    }
    fn import_tx(&mut self, _: u32) -> ledger_interface::ImportOutcome {
        panic!("unexpected import")
    }
}
impl ledger_interface::ObjectPlane for OogLedger {
    fn object_count(&self) -> u32 {
        0
    }
    fn materialize_object(
        &self,
        _: u32,
    ) -> Result<ledger_interface::ObjectMaterial<'_>, ledger_interface::PortFault> {
        panic!("unexpected object read")
    }
    fn bind_object_span(&mut self, _: u32, _: u32) -> Result<(), ledger_interface::PortFault> {
        panic!("unexpected object bind")
    }
    fn bound_object_span(&self, _: u32) -> Option<u32> {
        None
    }
}
impl ledger_interface::EffectSink for OogLedger {
    fn stage(
        &mut self,
        _: ledger_interface::Waterline,
        _: &[u8],
        _: &dyn ledger_interface::MaterialResolver,
    ) -> Result<ledger_interface::EffectOutcome, ledger_interface::PortFault> {
        panic!("OOG must not stage")
    }
    fn abort(
        &mut self,
        _: ledger_interface::Waterline,
        _: &[u8],
        _: &dyn ledger_interface::MaterialResolver,
    ) -> Result<ledger_interface::EffectOutcome, ledger_interface::PortFault> {
        panic!("OOG must bypass guest abort")
    }
}
impl ledger_interface::TerminalSignals for OogLedger {
    fn interpreter_out_of_gas(&mut self) -> Result<(), ledger_interface::PortFault> {
        self.0.set(self.0.get() + 1);
        Ok(())
    }
    fn terminate_on_fault(&mut self) {
        panic!("OOG must retain its resource classification")
    }
}
impl ledger_interface::VmReclaim for OogLedger {
    fn begin_vm_reclaim(
        &mut self,
        _: &ledger_interface::ReclaimPermit,
    ) -> Result<(), ledger_interface::PortFault> {
        panic!("OOG has no permit")
    }
    fn begin_direct_reclaim(&mut self) -> Result<(), ledger_interface::PortFault> {
        Ok(())
    }
    fn finish_vm_reclaim(&mut self) -> Result<(), ledger_interface::PortFault> {
        Ok(())
    }
}

#[test]
fn g7_user_oog_notifies_canonical_ledger_exactly_once_and_cannot_resume() {
    let (mut canonical, context) = g7_projection_context();
    let notifications = std::rc::Rc::new(std::cell::Cell::new(0));
    canonical.state.ledger = Some(Box::new(OogLedger(notifications.clone())));
    let mut private =
        crate::core::call_gate::VmPrivateStateV1::new(0, context.record().target_memory_view);
    private.enter_user_mode();
    canonical.state.install_private_state(private);
    let mut instance = UserExecutionInstance::new();
    let mut budget = ExecutionStepBudget::new(100);
    let result = instance.run(&mut canonical, context, &mut budget);
    assert!(
        matches!(result, ExecutionBoundary::Terminated(status) if status.class == VmExitClass::OutOfGas)
    );
    assert_eq!(notifications.get(), 1);
    assert!(instance.vm.state.ledger.is_none());
    assert!(canonical.state.ledger.is_some());
    assert_eq!(canonical.state.gas_left(), 0);
    let before = (
        canonical.state.pc,
        canonical.state.registers,
        budget.consumed(),
    );
    assert!(
        matches!(canonical.run_until_execution_boundary(&mut budget), ExecutionBoundary::Terminated(status) if status.class == VmExitClass::OutOfGas)
    );
    assert_eq!(notifications.get(), 1);
    assert_eq!(
        (
            canonical.state.pc,
            canonical.state.registers,
            budget.consumed()
        ),
        before
    );
    instance.sanitize().unwrap();
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[test]
fn g7_host_separate_execution_preserves_native_bytes_dirty_evidence_and_faults() {
    use super::super::exit_classification_tests::g7_host_boundary_vm;
    use crate::core::call_gate::ExecutionHandoff;
    use crate::core::memory_backend::MemoryBackendKind;
    for program in [
        [0x00000073, 0x00128293, 0xff9ff0ef],
        [0x00000073, 0xfe512e23, 0xff9ff0ef],
        [0x00000073, 0x00002283, 0xff9ff0ef],
    ] {
        let mut expected = g7_host_boundary_vm(program);
        let status = expected.run_to_exit_status_with_loop(40, FormalLoop::ReferenceQuiet);
        let mut actual = g7_host_boundary_vm(program);
        let mut instance = UserExecutionInstance::new();
        let mut budget = ExecutionStepBudget::new(40);
        let mut activations = 0;
        let actual_status = loop {
            match actual.run_until_execution_boundary(&mut budget) {
                ExecutionBoundary::Terminated(status) => break status,
                ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(_)) => {}
                ExecutionBoundary::Handoff(ExecutionHandoff::UserContext(context)) => {
                    activations += 1;
                    let revision = actual.state.memory_views.access_revision();
                    let publication = actual
                        .state
                        .host_mmu_runtime
                        .as_ref()
                        .unwrap()
                        .publication_id();
                    let boundary = instance.run(&mut actual, context, &mut budget);
                    assert_eq!(
                        actual.active_memory_backend().unwrap(),
                        MemoryBackendKind::HostMmu
                    );
                    assert_eq!(actual.state.memory_views.access_revision(), revision);
                    assert_eq!(
                        actual
                            .state
                            .host_mmu_runtime
                            .as_ref()
                            .unwrap()
                            .publication_id(),
                        publication
                    );
                    assert!(instance.vm.state.host_mmu_runtime.is_none());
                    assert!(
                        actual
                            .state
                            .host_mmu_runtime
                            .as_ref()
                            .unwrap()
                            .matches_publication(&actual.state.memory_views)
                    );
                    match boundary {
                        ExecutionBoundary::Terminated(status) => break status,
                        ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(_)) => {}
                        _ => panic!("USER executor ran a Kernel context transition"),
                    }
                }
            }
        };
        assert!(activations > 0);
        assert_eq!(actual_status, status);
        assert_eq!(actual.state.pc, expected.state.pc);
        assert_eq!(actual.state.registers, expected.state.registers);
        assert_eq!(actual.state.gas_left(), expected.state.gas_left());
        assert_eq!(actual.state.csrs.instret, expected.state.csrs.instret);
        let owner = *actual.state.memory_views.private_owner(7).unwrap();
        let expected_owner = *expected.state.memory_views.private_owner(7).unwrap();
        assert_eq!(
            actual
                .state
                .memory_views
                .dirty_page_snapshot_for_member(owner.backing_id, owner.member_index),
            expected.state.memory_views.dirty_page_snapshot_for_member(
                expected_owner.backing_id,
                expected_owner.member_index
            )
        );
        // Read through Host canonical owner, never the stale software bootstrap.
        assert_eq!(
            actual
                .state
                .host_mmu_runtime
                .as_ref()
                .unwrap()
                .canonical()
                .read::<4>(0x7ffc)
                .unwrap(),
            expected
                .state
                .host_mmu_runtime
                .as_ref()
                .unwrap()
                .canonical()
                .read::<4>(0x7ffc)
                .unwrap()
        );
    }
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[test]
fn g7_host_projection_rejects_changed_authority_and_preserves_original_publication() {
    use super::super::exit_classification_tests::g7_host_boundary_vm;
    use crate::core::call_gate::ExecutionHandoff;
    use crate::core::memory_view::MemoryViewTable;
    use txplane_abi::suite::stable_v1::core::PAGE_U;
    let mut vm = g7_host_boundary_vm([0x00000073, 0xfe512e23, 0xff9ff0ef]);
    let mut budget = ExecutionStepBudget::new(100);
    assert!(matches!(
        vm.run_until_execution_boundary(&mut budget),
        ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(_))
    ));
    let ExecutionBoundary::Handoff(ExecutionHandoff::UserContext(context)) =
        vm.run_until_execution_boundary(&mut budget)
    else {
        panic!("USER context missing")
    };
    let view = context.record().target_memory_view;
    let mut local = MemoryViewTable::new();
    local
        .bind_user_execution(
            &vm.state.memory_views,
            &context,
            g7_projection_entry(),
            None,
        )
        .unwrap();
    local
        .validate_user_execution_projection(&vm.state.memory_views, view)
        .unwrap();
    // Reusing the original D window after narrowing W would allow a stale
    // hardware write. The publication loan must reject even a narrower map.
    local
        .set_view_perm(view, 0x7000, 1, PAGE_U | PAGE_R)
        .unwrap();
    let runtime = vm.state.host_mmu_runtime.as_mut().unwrap();
    let original = runtime.publication_id();
    assert!(
        runtime
            .lend_user_publication(&vm.state.memory_views, &mut local, view)
            .is_err()
    );
    assert_eq!(runtime.publication_id(), original);
    assert!(runtime.matches_publication(&vm.state.memory_views));
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[test]
fn g7_host_dirty_evidence_must_return_before_projection_reset() {
    use super::super::exit_classification_tests::g7_host_boundary_vm;
    use crate::core::call_gate::ExecutionHandoff;
    use crate::core::memory_view::{MemoryViewTable, WriteIntent};
    let mut vm = g7_host_boundary_vm([0x00000073, 0xfe512e23, 0xff9ff0ef]);
    let mut budget = ExecutionStepBudget::new(100);
    let _ = vm.run_until_execution_boundary(&mut budget);
    let ExecutionBoundary::Handoff(ExecutionHandoff::UserContext(context)) =
        vm.run_until_execution_boundary(&mut budget)
    else {
        panic!("USER context missing")
    };
    let view = context.record().target_memory_view;
    let mut local = MemoryViewTable::new();
    let binding = local
        .bind_user_execution(
            &vm.state.memory_views,
            &context,
            g7_projection_entry(),
            None,
        )
        .unwrap();
    let owner = *vm.state.memory_views.private_owner(7).unwrap();
    let permit = local.write_permit(view, 7).unwrap();
    local
        .record_write_evidence(&permit, WriteIntent::Execution)
        .unwrap();
    assert!(local.clear_user_execution().is_err());
    assert!(
        local
            .bind_user_execution(
                &vm.state.memory_views,
                &context,
                g7_projection_entry(),
                None
            )
            .is_err()
    );
    vm.state
        .memory_views
        .absorb_user_execution_writes(&mut local, &binding)
        .unwrap();
    assert_eq!(
        vm.state
            .memory_views
            .dirty_page_snapshot_for_member(owner.backing_id, owner.member_index)
            .unwrap(),
        vec![7]
    );
    assert!(
        local
            .dirty_page_snapshot_for_member(owner.backing_id, owner.member_index)
            .unwrap()
            .is_empty()
    );
    local.clear_user_execution().unwrap();
}
