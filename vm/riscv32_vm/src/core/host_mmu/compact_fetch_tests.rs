//! Regression coverage for compact F-window fault attribution. These tests use
//! real published windows; a smaller Host reservation must not change Guest
//! permissions or turn a broken Host mapping into an ordinary Guest exception.

use super::super as mmu;
use super::*;
use mmu::mapping::MappingPlan;
use std::cell::RefCell;
use std::rc::Rc;

const KERNEL_CODE: u32 = 0x2000;
const USER_CODE: u32 = 0x5000;
const OUTSIDE: u32 = 0x1000;
const NOP: [u8; 4] = [0x13, 0, 0, 0];

struct ExecutionThread;

impl ExecutionThread {
    fn register() -> Self {
        mmu::register_execution_thread().unwrap();
        Self
    }
}

impl Drop for ExecutionThread {
    fn drop(&mut self) {
        mmu::unregister_execution_thread().unwrap();
    }
}

#[derive(Clone, Copy, Debug)]
enum Consumer {
    Dynamic,
    Bound,
    Batch,
    Scoped,
}

const CONSUMERS: [Consumer; 4] = [
    Consumer::Dynamic,
    Consumer::Bound,
    Consumer::Batch,
    Consumer::Scoped,
];

fn user_context(
    tables: &MemoryViewTable,
    runtime: &HostMmuRuntime,
    view: u32,
) -> HostAccessContext {
    HostAccessContext::User {
        publication_id: runtime.publication_id(),
        view_id: view,
        execution_epoch: tables.resolve_view(view).unwrap().execution_epoch,
        canonical_generation: runtime.canonical().generation(),
        source_guest_pc: USER_CODE,
    }
}

fn kernel_context(runtime: &HostMmuRuntime) -> HostAccessContext {
    HostAccessContext::Kernel {
        publication_id: runtime.publication_id(),
        active_view_id: 0,
        active_view_epoch: 0,
        canonical_generation: runtime.canonical().generation(),
        source_guest_pc: KERNEL_CODE,
    }
}

fn fetch(
    consumer: Consumer,
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    context: HostAccessContext,
    address: u32,
) -> AccessOutcome<[u8; 4]> {
    match consumer {
        Consumer::Dynamic => read::<4>(runtime, tables, context, address, true),
        Consumer::Batch => FetchBatchLease::acquire(runtime, tables, context, address)?.fetch(
            runtime,
            tables,
            address,
            context.source_pc(),
        ),
        Consumer::Bound => {
            let binding = bind_instruction_access(runtime, tables, context)?;
            let _scope = mmu::platform::begin_instruction_access_scope(
                Arc::clone(binding.mapping_barrier()),
                binding.data_window_range().unwrap(),
                binding.fetch_window_range().unwrap(),
            )
            .unwrap();
            read_bound::<4>(
                runtime,
                tables,
                &binding,
                address,
                true,
                context.source_pc(),
            )
        }
        Consumer::Scoped => {
            let binding = bind_instruction_access(runtime, tables, context)?;
            let slot = Rc::new(RefCell::new(None));
            let marker = Rc::new(Cell::new(None));
            let scope =
                mmu::begin_instruction_access_scope(binding, Rc::clone(&slot), marker).unwrap();
            let binding_ref = slot.borrow();
            read_bound_fetch_in_scope::<4>(
                runtime,
                tables,
                binding_ref.as_ref().unwrap(),
                &scope,
                &slot,
                address,
                context.source_pc(),
            )
        }
    }
}

fn expected_request(binding: &InstructionAccessBinding, address: u32) -> AccessRequest {
    let context = binding.context;
    let (user, view_id, view_epoch) = match context {
        HostAccessContext::User {
            view_id,
            execution_epoch,
            ..
        } => (true, view_id, execution_epoch),
        HostAccessContext::Kernel {
            active_view_id,
            active_view_epoch,
            ..
        } => (false, active_view_id, active_view_epoch),
    };
    AccessRequest {
        user,
        kind: AccessKind::Execute,
        guest_address: address,
        width: 4,
        source_pc: context.source_pc(),
        target_pc: Some(address),
        publication_id: context.publication_id(),
        engine_id: binding.engine_id,
        authorization_revision: binding.authorization_revision,
        canonical_generation: context.canonical_generation(),
        view_id,
        view_epoch,
        window_id: binding.fetch_window.window_id(),
        evidence_version: context.publication_id(),
    }
}

fn assert_fault(fault: AccessFault, class: AccessFaultClass, request: AccessRequest) {
    let AccessFault::Detected(fault) = fault else {
        panic!("expected a structured compact-window fault");
    };
    assert_eq!(fault.class, class);
    assert_eq!(fault.request, request);
    assert!(
        fault.recovered.is_none(),
        "no Host address was dereferenced"
    );
}

#[test]
fn compact_fetch_outside_user_is_guest_access_on_all_consumers() {
    let _thread = ExecutionThread::register();
    for consumer in CONSUMERS {
        let (tables, runtime, view) = super::tests::user_denial_fixture();
        let context = user_context(&tables, &runtime, view);
        let binding = bind_instruction_access(&runtime, &tables, context).unwrap();
        // Both sides of the compact range, high object/kernel addresses, and
        // the final aligned RV32 word remain distinct denied Guest addresses.
        for address in [
            OUTSIDE,
            USER_CODE + MEMORY_PAGE_SIZE,
            0xF800_0000,
            0xFC00_0000,
            0xFFFF_FFFC,
        ] {
            assert!(binding.fetch_window.host_address(address, 4).is_err());
            assert_fault(
                fetch(consumer, &runtime, &tables, context, address).unwrap_err(),
                AccessFaultClass::GuestAccess,
                expected_request(&binding, address),
            );
            assert!(!runtime.is_poisoned(), "{consumer:?}, address={address:#x}");
            assert_eq!(
                fetch(consumer, &runtime, &tables, context, USER_CODE).unwrap(),
                NOP
            );
        }
    }
}

#[test]
fn compact_fetch_outside_kernel_is_kernel_fault_on_all_consumers() {
    let _thread = ExecutionThread::register();
    for consumer in CONSUMERS {
        let (tables, runtime) = super::tests::kernel_fetch_fixture();
        let context = kernel_context(&runtime);
        let binding = bind_instruction_access(&runtime, &tables, context).unwrap();
        assert!(binding.fetch_window.host_address(OUTSIDE, 4).is_err());
        assert_fault(
            fetch(consumer, &runtime, &tables, context, OUTSIDE).unwrap_err(),
            AccessFaultClass::KernelFault,
            expected_request(&binding, OUTSIDE),
        );
        assert!(runtime.is_poisoned());
    }
}

#[test]
fn compact_fetch_authorized_range_omission_is_host_fault() {
    let _thread = ExecutionThread::register();
    for bound in [false, true] {
        let (tables, runtime, view) = super::tests::user_denial_fixture();
        let context = user_context(&tables, &runtime, view);
        assert!(
            tables
                .translate_user_one(view, USER_CODE, 4, AccessKind::Execute)
                .is_ok()
        );
        // Deliberately substitute an owned but incomplete physical envelope.
        // The authoritative permission snapshot still permits USER_CODE.
        let wrong =
            MappingPlan::new_at_guest_base(USER_CODE + MEMORY_PAGE_SIZE, MEMORY_PAGE_SIZE as usize)
                .unwrap()
                .prepare()
                .unwrap()
                .publish();
        let mut binding = bind_instruction_access(&runtime, &tables, context).unwrap();
        binding.fetch_window = wrong.scalar_binding();
        let request = expected_request(&binding, USER_CODE);
        let fault = if bound {
            let _scope = mmu::platform::begin_instruction_access_scope(
                Arc::clone(binding.mapping_barrier()),
                binding.data_window_range().unwrap(),
                binding.fetch_window_range().unwrap(),
            )
            .unwrap();
            read_bound::<4>(&runtime, &tables, &binding, USER_CODE, true, USER_CODE).unwrap_err()
        } else {
            let mut lease = AccessLease::acquire(
                &runtime,
                &tables,
                context,
                USER_CODE,
                4,
                AccessKind::Execute,
            )
            .unwrap();
            lease.window = &wrong;
            lease.request.window_id = wrong.window_id();
            lease.fault_context.window_id = wrong.window_id();
            lease.classify(wrong.direct_read::<4>(USER_CODE).unwrap_err())
        };
        assert_fault(fault, AccessFaultClass::HostFault, request);
        assert!(runtime.is_poisoned(), "bound={bound}");
    }
}

fn unrelated_error(binding: &InstructionAccessBinding, case: usize) -> std::io::Error {
    match case {
        0 => std::io::Error::other("invalid bound direct-window scalar range"),
        1 => std::io::Error::from_raw_os_error(libc::ENOMEM),
        2..=4 => {
            // Produce genuine typed errors from a different live reservation;
            // no production error fields or constructors need to be exposed.
            let (base, len) = match case {
                2 => (USER_CODE, MEMORY_PAGE_SIZE),
                3 => (USER_CODE + MEMORY_PAGE_SIZE, MEMORY_PAGE_SIZE),
                _ => (USER_CODE, MEMORY_PAGE_SIZE * 2),
            };
            let other = MappingPlan::new_at_guest_base(base, len as usize)
                .unwrap()
                .prepare()
                .unwrap()
                .publish();
            other.scalar_binding().host_address(OUTSIDE, 4).unwrap_err()
        }
        5 => binding
            .fetch_window
            .host_address(OUTSIDE + 4, 4)
            .unwrap_err(),
        6 => binding.fetch_window.host_address(OUTSIDE, 2).unwrap_err(),
        _ => unreachable!(),
    }
}

#[test]
fn compact_fetch_untyped_and_forged_range_errors_are_host_faults() {
    let _thread = ExecutionThread::register();
    for bound in [false, true] {
        for case in 0..7 {
            let (tables, runtime, view) = super::tests::user_denial_fixture();
            let context = user_context(&tables, &runtime, view);
            let binding = bind_instruction_access(&runtime, &tables, context).unwrap();
            assert!(runtime.publication().unwrap().denied(
                context,
                OUTSIDE,
                4,
                AccessKind::Execute
            ));
            let error = unrelated_error(&binding, case);
            let fault = if bound {
                classify_bound_scalar::<4>(
                    &runtime,
                    &tables,
                    &binding,
                    OUTSIDE,
                    AccessKind::Execute,
                    USER_CODE,
                    error,
                )
            } else {
                AccessLease::acquire(&runtime, &tables, context, OUTSIDE, 4, AccessKind::Execute)
                    .unwrap()
                    .classify(error)
            };
            assert_fault(
                fault,
                AccessFaultClass::HostFault,
                expected_request(&binding, OUTSIDE),
            );
            assert!(runtime.is_poisoned(), "bound={bound}, case={case}");
        }
    }
}

#[test]
fn compact_fetch_stale_publication_precedes_range_denial() {
    let _thread = ExecutionThread::register();
    for consumer in CONSUMERS {
        let (tables, runtime, view) = super::tests::user_denial_fixture();
        let context = user_context(&tables, &runtime, view);
        let binding = bind_instruction_access(&runtime, &tables, context).unwrap();
        let batch = FetchBatchLease::acquire(&runtime, &tables, context, USER_CODE).unwrap();
        runtime.publication().unwrap().invalidate();
        let fault = match consumer {
            Consumer::Dynamic => read::<4>(&runtime, &tables, context, OUTSIDE, true).unwrap_err(),
            Consumer::Batch => batch
                .fetch(&runtime, &tables, OUTSIDE, USER_CODE)
                .unwrap_err(),
            Consumer::Bound => {
                read_bound::<4>(&runtime, &tables, &binding, OUTSIDE, true, USER_CODE).unwrap_err()
            }
            Consumer::Scoped => {
                // Exercise the cold classifier independently of the caller's
                // early liveness guard: stale authority cannot excuse a miss.
                let error = binding.fetch_window.host_address(OUTSIDE, 4).unwrap_err();
                classify_bound_scalar::<4>(
                    &runtime,
                    &tables,
                    &binding,
                    OUTSIDE,
                    AccessKind::Execute,
                    USER_CODE,
                    error,
                )
            }
        };
        let AccessFault::Detected(fault) = fault else {
            panic!("expected stale-authority Host fault");
        };
        assert_eq!(fault.class, AccessFaultClass::HostFault);
        assert_eq!(fault.request.guest_address, OUTSIDE);
        assert_eq!(fault.request.source_pc, USER_CODE);
        assert_eq!(fault.request.kind, AccessKind::Execute);
        assert!(fault.recovered.is_none());
        assert!(runtime.is_poisoned(), "{consumer:?}");
    }
}

#[test]
fn compact_fetch_stale_context_precedes_range_denial() {
    let _thread = ExecutionThread::register();
    for consumer in CONSUMERS {
        for case in 0..4 {
            let (tables, runtime, view) = super::tests::user_denial_fixture();
            let mut context = user_context(&tables, &runtime, view);
            let HostAccessContext::User {
                publication_id,
                view_id,
                execution_epoch,
                canonical_generation,
                ..
            } = &mut context
            else {
                unreachable!()
            };
            match case {
                0 => *publication_id += 1,
                1 => *view_id += 1,
                2 => *execution_epoch += 1,
                3 => *canonical_generation += 1,
                _ => unreachable!(),
            }
            let fault = fetch(consumer, &runtime, &tables, context, OUTSIDE).unwrap_err();
            let AccessFault::Detected(fault) = fault else {
                panic!("expected mismatched-context Host fault");
            };
            assert_eq!(fault.class, AccessFaultClass::HostFault);
            assert!(fault.recovered.is_none());
            assert!(runtime.is_poisoned(), "{consumer:?}, case={case}");
        }
    }
}

#[derive(Clone, Copy)]
enum SessionChange {
    Quarantine,
    InvalidateCredential,
}

impl SessionChange {
    fn apply(self, runtime: &HostMmuRuntime, tables: &MemoryViewTable) {
        match self {
            Self::Quarantine => mmu::platform::quarantine_execution_thread(),
            Self::InvalidateCredential => mmu::platform::invalidate_execution_session(),
        }
        // Deliberately invalidate only the thread's execution authority. A
        // still-live VM publication must not conceal a broken signal session.
        assert!(!runtime.is_poisoned());
        let publication = runtime.publication().unwrap();
        assert!(publication.valid());
        assert!(publication.matches(tables));
    }
}

fn fetch_after_session_change(consumer: Consumer, change: SessionChange) {
    let _thread = ExecutionThread::register();
    let (tables, runtime, view) = super::tests::user_denial_fixture();
    let context = user_context(&tables, &runtime, view);
    let binding = bind_instruction_access(&runtime, &tables, context).unwrap();
    let request = expected_request(&binding, OUTSIDE);
    assert!(binding.fetch_window.host_address(OUTSIDE, 4).is_err());
    assert!(
        runtime
            .publication()
            .unwrap()
            .denied(context, OUTSIDE, 4, AccessKind::Execute)
    );

    let fault = match consumer {
        Consumer::Dynamic => {
            assert_eq!(
                read::<4>(&runtime, &tables, context, USER_CODE, true).unwrap(),
                NOP
            );
            change.apply(&runtime, &tables);
            read::<4>(&runtime, &tables, context, OUTSIDE, true).unwrap_err()
        }
        Consumer::Batch => {
            let batch = FetchBatchLease::acquire(&runtime, &tables, context, USER_CODE).unwrap();
            assert_eq!(
                batch
                    .fetch(&runtime, &tables, USER_CODE, USER_CODE)
                    .unwrap(),
                NOP
            );
            change.apply(&runtime, &tables);
            batch
                .fetch(&runtime, &tables, OUTSIDE, USER_CODE)
                .unwrap_err()
        }
        Consumer::Bound => {
            let _scope = mmu::platform::begin_instruction_access_scope(
                Arc::clone(binding.mapping_barrier()),
                binding.data_window_range().unwrap(),
                binding.fetch_window_range().unwrap(),
            )
            .unwrap();
            assert_eq!(
                read_bound::<4>(&runtime, &tables, &binding, USER_CODE, true, USER_CODE).unwrap(),
                NOP
            );
            change.apply(&runtime, &tables);
            read_bound::<4>(&runtime, &tables, &binding, OUTSIDE, true, USER_CODE).unwrap_err()
        }
        Consumer::Scoped => {
            let slot = Rc::new(RefCell::new(None));
            let marker = Rc::new(Cell::new(None));
            let scope =
                mmu::begin_instruction_access_scope(binding, Rc::clone(&slot), marker).unwrap();
            let binding_ref = slot.borrow();
            let binding = binding_ref.as_ref().unwrap();
            assert_eq!(
                read_bound_fetch_in_scope::<4>(
                    &runtime, &tables, binding, &scope, &slot, USER_CODE, USER_CODE,
                )
                .unwrap(),
                NOP
            );
            change.apply(&runtime, &tables);
            read_bound_fetch_in_scope::<4>(
                &runtime, &tables, binding, &scope, &slot, OUTSIDE, USER_CODE,
            )
            .unwrap_err()
        }
    };
    assert_fault(fault, AccessFaultClass::HostFault, request);
    assert!(runtime.is_poisoned(), "{consumer:?}");
}

#[test]
fn compact_fetch_quarantined_thread_precedes_range_denial_on_all_consumers() {
    for consumer in CONSUMERS {
        fetch_after_session_change(consumer, SessionChange::Quarantine);
    }
}

#[test]
fn compact_fetch_invalidated_scope_credential_precedes_range_denial() {
    // Dynamic maintenance accesses can legitimately revalidate an invalidated
    // credential. A lexical scope, however, retains its original generation;
    // it cannot keep executing across an invalidating callback boundary.
    for consumer in [Consumer::Bound, Consumer::Scoped] {
        fetch_after_session_change(consumer, SessionChange::InvalidateCredential);
    }
}
