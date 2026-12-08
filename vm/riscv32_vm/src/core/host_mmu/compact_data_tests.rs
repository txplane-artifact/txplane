//! Compact D windows retain Guest addresses, write evidence and failure classes.
//! These tests drive real publications and all scalar consumers, including the
//! prepared-address path. Geometry itself is tested in mapping/execution.

use super::super as mmu;
use super::*;
use crate::core::guest_memory::GuestMemory;
use crate::core::memory_txn::MemoryTransaction;
use crate::core::memory_view::MemoryBackendConfig;
use mmu::mapping::{MappingPlan, PublishedWindow};
use std::cell::RefCell;
use std::rc::Rc;
use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_U, PAGE_W, PAGE_X};

const DATA: u32 = 0x4000;
const CODE: u32 = 0x5000;
const HIGH_READ: u32 = 0xF800_1000;
const KERNEL_CODE: u32 = 0xFC00_2000;
// Synthetic USER windows retain their whole slot and any extra authorized
// pages. Their low hole is outside; the Kernel's shortest circular envelope
// instead includes low addresses and excludes the large middle gap.
const OUTSIDE: u32 = 0x1000;
const KERNEL_OUTSIDE: u32 = 0x8000_0000;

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

fn fixture() -> (MemoryViewTable, HostMmuRuntime, GuestMemory, u32, u32) {
    let mut tables = MemoryViewTable::new();
    tables.configure(MemoryBackendConfig {
        backend_page_count: 16,
        alloc_base_page: 1,
        alloc_limit_page: 16,
        user_arena_base: DATA,
        slot_span: 0x4000,
        max_slots: 1,
    });
    let mut memory = GuestMemory::new(16 * MEMORY_PAGE_SIZE as usize);
    let mut data_page = 0;
    for (address, permission, fill) in [
        (DATA, PAGE_R | PAGE_W, 0xA5),
        (CODE, PAGE_R | PAGE_X, 0),
        (HIGH_READ, PAGE_R, 0xC3),
        (KERNEL_CODE, PAGE_R | PAGE_X, 0),
    ] {
        let (span, _) = tables.alloc_zero_span(1).unwrap();
        let page = tables.span_backend_page(span).unwrap().0;
        tables.bind_global(address, 1, span, 0, permission).unwrap();
        memory
            .write_bytes(page * MEMORY_PAGE_SIZE, &[fill; MEMORY_PAGE_SIZE as usize])
            .unwrap();
        if permission & PAGE_X != 0 {
            memory
                .write_bytes(page * MEMORY_PAGE_SIZE, &[0x13, 0, 0, 0])
                .unwrap();
        }
        memory.clear_dirty_pages([page]);
        if address == DATA {
            data_page = page;
            tables.mark_slot_private(DATA, 1, 0).unwrap();
        }
    }
    tables.mark_kernel_code(KERNEL_CODE, 1).unwrap();
    let view = tables.create_slot_view(0).unwrap();
    tables
        .set_view_perm(view, DATA, 1, PAGE_U | PAGE_R | PAGE_W)
        .unwrap();
    tables
        .set_view_perm(view, CODE, 1, PAGE_U | PAGE_R | PAGE_X)
        .unwrap();
    // This no-profile embedding legally projects a high read-only page. It
    // tests the generic consumer without inventing object ownership metadata.
    tables
        .set_view_perm(view, HIGH_READ, 1, PAGE_U | PAGE_R)
        .unwrap();
    tables.publish_cold_backing(0, 7, view).unwrap();
    let mut runtime = HostMmuRuntime::new(memory.logical_len()).unwrap();
    let candidate = runtime
        .prepare_transaction(
            MemoryTransaction::begin(&tables),
            &mut tables,
            &memory,
            Some(view),
        )
        .unwrap();
    runtime.install(candidate).unwrap();
    (tables, runtime, memory, view, data_page)
}

fn context(
    tables: &MemoryViewTable,
    runtime: &HostMmuRuntime,
    view: u32,
    user: bool,
) -> HostAccessContext {
    let epoch = tables.resolve_view(view).unwrap().execution_epoch;
    if user {
        HostAccessContext::User {
            publication_id: runtime.publication_id(),
            view_id: view,
            execution_epoch: epoch,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: CODE,
        }
    } else {
        HostAccessContext::Kernel {
            publication_id: runtime.publication_id(),
            active_view_id: view,
            active_view_epoch: epoch,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: KERNEL_CODE,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Consumer {
    Dynamic,
    Bound,
    AfterProof,
    Scoped,
    Prepared,
}
const CONSUMERS: [Consumer; 5] = [
    Consumer::Dynamic,
    Consumer::Bound,
    Consumer::AfterProof,
    Consumer::Scoped,
    Consumer::Prepared,
];

#[derive(Clone, Copy)]
enum Change {
    Publication,
    ThreadQuarantine,
    ScopeCredential,
}
impl Change {
    fn apply(self, runtime: &HostMmuRuntime, tables: &MemoryViewTable) {
        assert!(!runtime.is_poisoned());
        match self {
            Self::Publication => {
                runtime.publication().unwrap().invalidate();
                // state() reports HostFaulted as soon as the publication seal
                // is revoked, even before a scalar quarantines the raw state.
                assert!(!runtime.publication().unwrap().valid());
                assert!(runtime.is_poisoned());
                assert!(runtime.is_active_for_bound_access());
            }
            Self::ThreadQuarantine => mmu::platform::quarantine_execution_thread(),
            Self::ScopeCredential => mmu::platform::invalidate_execution_session(),
        }
        if !matches!(self, Self::Publication) {
            assert!(!runtime.is_poisoned());
            assert!(runtime.publication().unwrap().valid());
            assert!(runtime.publication().unwrap().matches(tables));
        }
    }
}

fn scalar<const N: usize>(
    consumer: Consumer,
    runtime: &mut HostMmuRuntime,
    tables: &mut MemoryViewTable,
    context: HostAccessContext,
    address: u32,
    input: Option<&[u8; N]>,
    change: Option<Change>,
    replacement: Option<&PublishedWindow>,
) -> AccessOutcome<[u8; N]> {
    let kind = if input.is_some() {
        AccessKind::Write
    } else {
        AccessKind::Read
    };
    let pc = context.source_pc();
    if matches!(consumer, Consumer::Dynamic) {
        if let Some(change) = change {
            read::<4>(runtime, tables, context, pc, false).unwrap();
            change.apply(runtime, tables);
        }
        if let Some(wrong) = replacement {
            // Only fault injection substitutes the owned physical envelope;
            // snapshot permissions, context and actual error remain genuine.
            let mut lease = AccessLease::acquire(runtime, tables, context, address, N, kind)?;
            lease.window = wrong;
            lease.request.window_id = wrong.window_id();
            lease.fault_context.window_id = wrong.window_id();
            let error = match input {
                Some(bytes) => wrong.direct_write(address, bytes).unwrap_err(),
                None => wrong.direct_read::<N>(address).unwrap_err(),
            };
            return Err(lease.classify(error));
        }
        return match input {
            Some(bytes) => write(runtime, tables, context, address, bytes).map(|()| *bytes),
            None => read(runtime, tables, context, address, false),
        };
    }
    let mut binding = bind_instruction_access(runtime, tables, context)?;
    if let Some(wrong) = replacement {
        binding.data_window = wrong.scalar_binding();
    }
    if matches!(consumer, Consumer::Bound) {
        let _scope = mmu::platform::begin_instruction_access_scope(
            Arc::clone(binding.mapping_barrier()),
            binding.data_window_range().unwrap(),
            binding.fetch_window_range().unwrap(),
        )
        .unwrap();
        if let Some(change) = change {
            read_bound::<4>(runtime, tables, &binding, pc, false, pc).unwrap();
            change.apply(runtime, tables);
        }
        return match input {
            Some(bytes) => {
                write_bound(runtime, tables, &binding, address, bytes, pc).map(|()| *bytes)
            }
            None => read_bound(runtime, tables, &binding, address, false, pc),
        };
    }
    let slot = Rc::new(RefCell::new(None));
    let marker = Rc::new(Cell::new(None));
    let scope = mmu::begin_instruction_access_scope(binding, Rc::clone(&slot), marker).unwrap();
    let proof = scope.prove_cached_block(&slot).unwrap();
    let guard = proof.begin_execution(&slot, pc).unwrap();
    let binding_ref = slot.borrow();
    let binding = binding_ref.as_ref().unwrap();
    if let Some(change) = change {
        read_bound_in_scope::<4>(runtime, tables, binding, &guard, pc, pc).unwrap();
        change.apply(runtime, tables);
    }
    match (consumer, input) {
        (Consumer::AfterProof, Some(bytes)) => {
            write_bound_after_instruction_proof(runtime, tables, binding, address, bytes, pc)
                .map(|()| *bytes)
        }
        (Consumer::AfterProof, None) => {
            read_bound_after_instruction_proof(runtime, tables, binding, address, pc)
        }
        (Consumer::Scoped, Some(bytes)) => {
            write_bound_in_scope(runtime, tables, binding, &guard, address, bytes, pc)
                .map(|()| *bytes)
        }
        (Consumer::Scoped, None) => {
            read_bound_in_scope(runtime, tables, binding, &guard, address, pc)
        }
        (Consumer::Prepared, bytes) => {
            let prepared = prepare_bound_data_scalar::<N>(
                runtime,
                tables,
                binding,
                &guard,
                address,
                bytes.is_some(),
                pc,
            )?;
            match bytes {
                Some(bytes) => {
                    write_bound_prepared(runtime, tables, binding, prepared, bytes).map(|()| *bytes)
                }
                None => read_bound_prepared(runtime, tables, binding, prepared),
            }
        }
        _ => unreachable!(),
    }
}

fn request(
    binding: &InstructionAccessBinding,
    address: u32,
    width: usize,
    write: bool,
) -> AccessRequest {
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
        kind: if write {
            AccessKind::Write
        } else {
            AccessKind::Read
        },
        guest_address: address,
        width: width as u32,
        source_pc: context.source_pc(),
        target_pc: None,
        publication_id: context.publication_id(),
        engine_id: binding.engine_id,
        authorization_revision: binding.authorization_revision,
        canonical_generation: context.canonical_generation(),
        view_id,
        view_epoch,
        window_id: binding.data_window.window_id(),
        evidence_version: context.publication_id(),
    }
}

fn assert_fault(fault: AccessFault, class: AccessFaultClass, expected: AccessRequest) {
    let AccessFault::Detected(fault) = fault else {
        panic!("expected attributed D-window fault");
    };
    assert_eq!(fault.class, class);
    assert_eq!(fault.request, expected);
    assert!(
        fault.recovered.is_none(),
        "a range rejection never dereferenced Host memory"
    );
}

fn evidence(binding: &InstructionAccessBinding) -> (Arc<AtomicU64>, u64) {
    let WriteTarget::Tracked { word, mask } = binding.write_directory.target(DATA) else {
        panic!("fixture must track writes");
    };
    (Arc::clone(word), *mask)
}

#[test]
fn compact_data_consumers_preserve_values_addresses_and_write_evidence() {
    fn check<const N: usize>(consumer: Consumer, user: bool) {
        let (mut tables, mut runtime, memory, view, page) = fixture();
        let context = context(&tables, &runtime, view, user);
        let binding = bind_instruction_access(&runtime, &tables, context).unwrap();
        let (word, mask) = evidence(&binding);
        assert_eq!(word.load(Ordering::Relaxed) & mask, 0);
        assert_eq!(
            scalar::<N>(
                consumer,
                &mut runtime,
                &mut tables,
                context,
                HIGH_READ + 32,
                None,
                None,
                None
            )
            .unwrap(),
            [0xC3; N]
        );
        assert_eq!(
            scalar::<N>(
                consumer,
                &mut runtime,
                &mut tables,
                context,
                DATA + 32,
                None,
                None,
                None
            )
            .unwrap(),
            [0xA5; N]
        );
        assert_eq!(
            word.load(Ordering::Relaxed) & mask,
            0,
            "reads must not record writes"
        );
        scalar(
            consumer,
            &mut runtime,
            &mut tables,
            context,
            DATA + 32,
            Some(&[0x5A; N]),
            None,
            None,
        )
        .unwrap();
        assert_eq!(word.load(Ordering::Relaxed) & mask, mask);
        assert_eq!(
            scalar::<N>(
                consumer,
                &mut runtime,
                &mut tables,
                context,
                DATA + 32,
                None,
                None,
                None
            )
            .unwrap(),
            [0x5A; N]
        );
        assert_eq!(
            runtime
                .canonical()
                .read::<N>(page * MEMORY_PAGE_SIZE + 32)
                .unwrap(),
            [0x5A; N]
        );
        assert_eq!(
            memory.read_bytes(page * MEMORY_PAGE_SIZE + 32, N).unwrap(),
            vec![0xA5; N],
            "canonical aliases remain the only Host byte truth"
        );
        assert!(!runtime.is_poisoned());
    }
    let _thread = ExecutionThread::register();
    for consumer in CONSUMERS {
        for user in [false, true] {
            check::<1>(consumer, user);
            check::<2>(consumer, user);
            check::<4>(consumer, user);
        }
    }
}

#[test]
fn compact_data_outside_user_and_kernel_preserve_faults_without_stores() {
    let _thread = ExecutionThread::register();
    for consumer in CONSUMERS {
        for user in [true, false] {
            for store in [false, true] {
                let (mut tables, mut runtime, _, view, page) = fixture();
                let context = context(&tables, &runtime, view, user);
                let binding = bind_instruction_access(&runtime, &tables, context).unwrap();
                let (word, mask) = evidence(&binding);
                let outside = if user { OUTSIDE } else { KERNEL_OUTSIDE };
                assert!(binding.data_window.host_address(outside, 4).is_err());
                let fault = scalar::<4>(
                    consumer,
                    &mut runtime,
                    &mut tables,
                    context,
                    outside,
                    store.then_some(&[0xFF; 4]),
                    None,
                    None,
                )
                .unwrap_err();
                assert_fault(
                    fault,
                    if user {
                        AccessFaultClass::GuestAccess
                    } else {
                        AccessFaultClass::KernelFault
                    },
                    request(&binding, outside, 4, store),
                );
                assert_eq!(word.load(Ordering::Relaxed) & mask, 0);
                assert_eq!(
                    runtime
                        .canonical()
                        .read::<4>(page * MEMORY_PAGE_SIZE)
                        .unwrap(),
                    [0xA5; 4]
                );
                assert_eq!(runtime.is_poisoned(), !user, "{consumer:?}, write={store}");
                if user {
                    assert_eq!(
                        scalar::<4>(
                            consumer,
                            &mut runtime,
                            &mut tables,
                            context,
                            DATA,
                            None,
                            None,
                            None
                        )
                        .unwrap(),
                        [0xA5; 4]
                    );
                }
            }
        }
    }
}

#[test]
fn compact_data_authorized_range_omission_remains_host_fault() {
    let _thread = ExecutionThread::register();
    for consumer in CONSUMERS {
        for store in [false, true] {
            let (mut tables, mut runtime, _, view, _) = fixture();
            let context = context(&tables, &runtime, view, true);
            assert!(
                tables
                    .translate_user_one(
                        view,
                        DATA,
                        4,
                        if store {
                            AccessKind::Write
                        } else {
                            AccessKind::Read
                        }
                    )
                    .is_ok()
            );
            let wrong = MappingPlan::new_circular_at_guest_base(OUTSIDE, MEMORY_PAGE_SIZE as usize)
                .unwrap()
                .prepare()
                .unwrap()
                .publish();
            let mut binding = bind_instruction_access(&runtime, &tables, context).unwrap();
            let (word, mask) = evidence(&binding);
            binding.data_window = wrong.scalar_binding();
            let fault = scalar::<4>(
                consumer,
                &mut runtime,
                &mut tables,
                context,
                DATA,
                store.then_some(&[0xFF; 4]),
                None,
                Some(&wrong),
            )
            .unwrap_err();
            assert_fault(
                fault,
                AccessFaultClass::HostFault,
                request(&binding, DATA, 4, store),
            );
            assert_eq!(word.load(Ordering::Relaxed) & mask, 0);
            assert!(runtime.is_poisoned(), "{consumer:?}");
        }
    }
}

#[test]
fn compact_data_untyped_and_forged_range_errors_remain_host_faults() {
    let _thread = ExecutionThread::register();
    for bound in [false, true] {
        for store in [false, true] {
            for case in 0..5 {
                let (tables, runtime, _, view, _) = fixture();
                let context = context(&tables, &runtime, view, true);
                let binding = bind_instruction_access(&runtime, &tables, context).unwrap();
                let kind = if store {
                    AccessKind::Write
                } else {
                    AccessKind::Read
                };
                assert!(
                    runtime
                        .publication()
                        .unwrap()
                        .denied(context, OUTSIDE, 4, kind)
                );
                let error = match case {
                    0 => std::io::Error::other("invalid bound direct-window scalar range"),
                    1 => std::io::Error::from_raw_os_error(libc::ENOMEM),
                    2 => {
                        let other = MappingPlan::new_circular_at_guest_base(
                            DATA,
                            MEMORY_PAGE_SIZE as usize,
                        )
                        .unwrap()
                        .prepare()
                        .unwrap()
                        .publish();
                        other.scalar_binding().host_address(OUTSIDE, 4).unwrap_err()
                    }
                    3 => binding
                        .data_window
                        .host_address(OUTSIDE + 4, 4)
                        .unwrap_err(),
                    4 => binding.data_window.host_address(OUTSIDE, 2).unwrap_err(),
                    _ => unreachable!(),
                };
                let fault = if bound {
                    let _scope = mmu::platform::begin_instruction_access_scope(
                        Arc::clone(binding.mapping_barrier()),
                        binding.data_window_range().unwrap(),
                        binding.fetch_window_range().unwrap(),
                    )
                    .unwrap();
                    classify_bound_scalar::<4>(
                        &runtime, &tables, &binding, OUTSIDE, kind, CODE, error,
                    )
                } else {
                    AccessLease::acquire(&runtime, &tables, context, OUTSIDE, 4, kind)
                        .unwrap()
                        .classify(error)
                };
                assert_fault(
                    fault,
                    AccessFaultClass::HostFault,
                    request(&binding, OUTSIDE, 4, store),
                );
                assert!(runtime.is_poisoned());
            }
        }
    }
}

#[test]
fn compact_data_stale_context_and_publication_precede_range_denial() {
    let _thread = ExecutionThread::register();
    for consumer in CONSUMERS {
        for store in [false, true] {
            for case in 0..5 {
                let (mut tables, mut runtime, _, view, _) = fixture();
                let mut context = context(&tables, &runtime, view, true);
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
                    4 => {}
                    _ => unreachable!(),
                }
                let fault = scalar::<4>(
                    consumer,
                    &mut runtime,
                    &mut tables,
                    context,
                    OUTSIDE,
                    store.then_some(&[0xFF; 4]),
                    (case == 4).then_some(Change::Publication),
                    None,
                )
                .unwrap_err();
                let AccessFault::Detected(fault) = fault else {
                    panic!("stale authority must remain a Host fault");
                };
                assert_eq!(
                    fault.class,
                    AccessFaultClass::HostFault,
                    "{consumer:?}, case={case}"
                );
                // Bound consumers reject a stale context while binding the
                // instruction scope, before issuing the requested data access.
                // Publication revocation (case 4) happens after a valid bind.
                let binding_rejection = case < 4 && !matches!(consumer, Consumer::Dynamic);
                assert_eq!(
                    fault.request.guest_address,
                    if binding_rejection { CODE } else { OUTSIDE }
                );
                assert_eq!(fault.request.source_pc, CODE);
                assert_eq!(
                    fault.request.kind,
                    if binding_rejection {
                        AccessKind::Execute
                    } else if store {
                        AccessKind::Write
                    } else {
                        AccessKind::Read
                    }
                );
                assert_eq!(fault.request.target_pc, binding_rejection.then_some(CODE));
                if binding_rejection {
                    assert!(fault.request.user);
                    assert_eq!(fault.request.publication_id, context.publication_id());
                    assert_eq!(fault.request.evidence_version, context.publication_id());
                    assert_eq!(
                        fault.request.canonical_generation,
                        context.canonical_generation()
                    );
                    assert_eq!(fault.request.engine_id, 0);
                    assert_eq!(fault.request.authorization_revision, 0);
                    assert_eq!(fault.request.view_id, 0);
                    assert_eq!(fault.request.view_epoch, 0);
                    assert_eq!(fault.request.window_id, 0);
                }
                assert_eq!(fault.request.width, 4);
                assert!(fault.recovered.is_none());
                assert!(runtime.is_poisoned());
            }
        }
    }
}

#[test]
fn compact_data_signal_session_failure_precedes_range_denial() {
    for consumer in CONSUMERS {
        for store in [false, true] {
            for change in [Change::ThreadQuarantine, Change::ScopeCredential] {
                let _thread = ExecutionThread::register();
                let (mut tables, mut runtime, _, view, _) = fixture();
                let context = context(&tables, &runtime, view, true);
                let binding = bind_instruction_access(&runtime, &tables, context).unwrap();
                let (word, mask) = evidence(&binding);
                let fault = scalar::<4>(
                    consumer,
                    &mut runtime,
                    &mut tables,
                    context,
                    OUTSIDE,
                    store.then_some(&[0xFF; 4]),
                    Some(change),
                    None,
                )
                .unwrap_err();
                // Dynamic maintenance legitimately revalidates an invalidated session;
                // lexical scopes cannot resurrect the generation captured at entry.
                let dynamic_revalidation = matches!(
                    (consumer, change),
                    (Consumer::Dynamic, Change::ScopeCredential)
                );
                assert_fault(
                    fault,
                    if dynamic_revalidation {
                        AccessFaultClass::GuestAccess
                    } else {
                        AccessFaultClass::HostFault
                    },
                    request(&binding, OUTSIDE, 4, store),
                );
                assert_eq!(runtime.is_poisoned(), !dynamic_revalidation);
                assert_eq!(word.load(Ordering::Relaxed) & mask, 0);
            }
        }
    }
}

#[test]
fn compact_data_bulk_rejects_cross_page_write_and_rv32_wrap_before_mutation() {
    let _thread = ExecutionThread::register();
    let (mut tables, mut runtime, _, view, page) = fixture();
    let context = context(&tables, &runtime, view, true);
    let binding = bind_instruction_access(&runtime, &tables, context).unwrap();
    let (word, mask) = evidence(&binding);
    let edge = DATA + MEMORY_PAGE_SIZE - 2;
    assert_eq!(
        mmu::access::read_bytes(&runtime, &tables, context, edge, 4).unwrap(),
        [0xA5, 0xA5, 0x13, 0]
    );
    for address in [edge, u32::MAX - 1] {
        assert!(matches!(
            mmu::access::write_bytes(&mut runtime, &mut tables, context, address, &[1, 2, 3, 4]),
            Err(AccessFault::GuestAccess(_))
        ));
        assert_eq!(
            runtime
                .canonical()
                .read::<2>(page * MEMORY_PAGE_SIZE + MEMORY_PAGE_SIZE - 2)
                .unwrap(),
            [0xA5; 2]
        );
        assert_eq!(word.load(Ordering::Relaxed) & mask, 0);
        assert!(!runtime.is_poisoned());
    }
    assert!(matches!(
        mmu::access::read_bytes(&runtime, &tables, context, u32::MAX - 1, 4),
        Err(AccessFault::GuestAccess(_))
    ));
    assert_eq!(
        mmu::access::read_bytes(&runtime, &tables, context, HIGH_READ + 1, 7).unwrap(),
        vec![0xC3; 7]
    );
    mmu::access::write_bytes(&mut runtime, &mut tables, context, DATA + 1, &[9, 8, 7, 6]).unwrap();
    assert_eq!(
        mmu::access::read_bytes(&runtime, &tables, context, DATA + 1, 4).unwrap(),
        [9, 8, 7, 6]
    );
    assert_eq!(word.load(Ordering::Relaxed) & mask, mask);
}

#[test]
fn compact_data_prepared_wrong_pc_is_host_fault_but_guest_shape_stays_guest_fault() {
    let _thread = ExecutionThread::register();
    for wrong_pc in [false, true] {
        for store in [false, true] {
            let (tables, runtime, _, view, _) = fixture();
            let context = context(&tables, &runtime, view, true);
            let binding = bind_instruction_access(&runtime, &tables, context).unwrap();
            let (word, mask) = evidence(&binding);
            let slot = Rc::new(RefCell::new(None));
            let scope = mmu::begin_instruction_access_scope(
                binding,
                Rc::clone(&slot),
                Rc::new(Cell::new(None)),
            )
            .unwrap();
            let proof = scope.prove_cached_block(&slot).unwrap();
            let guard = proof.begin_execution(&slot, CODE).unwrap();
            let binding_ref = slot.borrow();
            let binding = binding_ref.as_ref().unwrap();
            let (address, pc) = if wrong_pc {
                (DATA, CODE + 4)
            } else {
                (DATA + 1, CODE)
            };
            let fault = match prepare_bound_data_scalar::<4>(
                &runtime, &tables, binding, &guard, address, store, pc,
            ) {
                Err(fault) => fault,
                Ok(_) => panic!("mismatched PC or misaligned address must be rejected"),
            };
            let mut expected = request(binding, address, 4, store);
            expected.source_pc = pc;
            assert_fault(
                fault,
                if wrong_pc {
                    AccessFaultClass::HostFault
                } else {
                    AccessFaultClass::GuestAccess
                },
                expected,
            );
            assert_eq!(runtime.is_poisoned(), wrong_pc);
            assert_eq!(word.load(Ordering::Relaxed) & mask, 0);
        }
    }
}
