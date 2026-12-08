//! Linux/x86-64 fault recovery for fixed-width Host mapping access shims.
//!
//! No Rust reference points into a Host mapping. Scope-bound interpreter
//! scalars execute one fixed assembly load/store under a segment-level D/F
//! envelope; a synchronous fault is identified by a static PC table and
//! returns through one common anchor. Maintenance/range copies retain the
//! narrower legacy per-chunk record. Every non-matching signal is forwarded to
//! the process handler that existed before TxPlane installed its handler. A
//! verified signal session is invalidated around callbacks, mapping changes,
//! registration changes and thread handoff.

use std::cell::{Cell, RefCell};
use std::io;
use std::mem::MaybeUninit;
use std::ptr;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
#[cfg(feature = "host-mmu-diagnostics")]
use std::time::Instant;

use super::{MappingAccessKind, MappingFaultContext, RawFaultSite, RawMappingFault, RecoveredHostFault};
#[cfg(feature = "host-mmu-diagnostics")]
use crate::core::host_mmu::diagnostics;
use crate::core::host_mmu::{HOST_PAGE_SIZE, HostMmuWindow, HostPageProtection, resources};

std::arch::global_asm!(
    r#"
    .text
    .p2align 4
    .global txplane_host_mmu_scalar_region_start
txplane_host_mmu_scalar_region_start:
    .global txplane_host_mmu_read_u8
    .global txplane_host_mmu_read_u8_fault
    .global txplane_host_mmu_read_u8_recover
    .type txplane_host_mmu_read_u8,@function
txplane_host_mmu_read_u8:
    xor eax, eax
txplane_host_mmu_read_u8_fault:
    mov al, byte ptr [rdi]
    ret
txplane_host_mmu_read_u8_recover:
    mov rax, 0x100000000
    ret
    .size txplane_host_mmu_read_u8, .-txplane_host_mmu_read_u8

    .p2align 4
    .global txplane_host_mmu_write_u8
    .global txplane_host_mmu_write_u8_fault
    .global txplane_host_mmu_write_u8_recover
    .type txplane_host_mmu_write_u8,@function
txplane_host_mmu_write_u8:
    xor eax, eax
txplane_host_mmu_write_u8_fault:
    mov byte ptr [rdi], sil
    ret
txplane_host_mmu_write_u8_recover:
    mov eax, 1
    ret
    .size txplane_host_mmu_write_u8, .-txplane_host_mmu_write_u8

    .p2align 4
    .global txplane_host_mmu_read_u16
    .global txplane_host_mmu_read_u16_fault
    .global txplane_host_mmu_read_u16_recover
    .type txplane_host_mmu_read_u16,@function
txplane_host_mmu_read_u16:
    xor eax, eax
txplane_host_mmu_read_u16_fault:
    movzx eax, word ptr [rdi]
    ret
txplane_host_mmu_read_u16_recover:
    mov rax, 0x100000000
    ret
    .size txplane_host_mmu_read_u16, .-txplane_host_mmu_read_u16

    .p2align 4
    .global txplane_host_mmu_write_u16
    .global txplane_host_mmu_write_u16_fault
    .global txplane_host_mmu_write_u16_recover
    .type txplane_host_mmu_write_u16,@function
txplane_host_mmu_write_u16:
    xor eax, eax
txplane_host_mmu_write_u16_fault:
    mov word ptr [rdi], si
    ret
txplane_host_mmu_write_u16_recover:
    mov eax, 1
    ret
    .size txplane_host_mmu_write_u16, .-txplane_host_mmu_write_u16

    .p2align 4
    .global txplane_host_mmu_read_u32
    .global txplane_host_mmu_read_u32_fault
    .global txplane_host_mmu_read_u32_recover
    .type txplane_host_mmu_read_u32,@function
txplane_host_mmu_read_u32:
    xor eax, eax
txplane_host_mmu_read_u32_fault:
    mov eax, dword ptr [rdi]
    ret
txplane_host_mmu_read_u32_recover:
    mov rax, 0x100000000
    ret
    .size txplane_host_mmu_read_u32, .-txplane_host_mmu_read_u32

    .p2align 4
    .global txplane_host_mmu_write_u32
    .global txplane_host_mmu_write_u32_fault
    .global txplane_host_mmu_write_u32_recover
    .type txplane_host_mmu_write_u32,@function
txplane_host_mmu_write_u32:
    xor eax, eax
txplane_host_mmu_write_u32_fault:
    mov dword ptr [rdi], esi
    ret
txplane_host_mmu_write_u32_recover:
    mov eax, 1
    ret
    .size txplane_host_mmu_write_u32, .-txplane_host_mmu_write_u32

    .global txplane_host_mmu_scalar_region_end
txplane_host_mmu_scalar_region_end:

    // Full maintenance-page copy.  The caller has already proved that this
    // exact page is one authorised alias; one dynamic fault record covers the
    // whole `rep movsb`, and a fault returns to the ordinary registered-access
    // recovery path.  No Rust reference is ever formed to the source mapping.
    .p2align 4
    .global txplane_host_mmu_copy_page_from
    .global txplane_host_mmu_copy_page_from_fault
    .global txplane_host_mmu_copy_page_from_recover
    .type txplane_host_mmu_copy_page_from,@function
txplane_host_mmu_copy_page_from:
    mov rcx, rdx
    xchg rdi, rsi
    cld
    xor eax, eax
txplane_host_mmu_copy_page_from_fault:
    rep movsb
    ret
txplane_host_mmu_copy_page_from_recover:
    mov eax, 1
    ret
    .size txplane_host_mmu_copy_page_from, .-txplane_host_mmu_copy_page_from

    .p2align 4
    .global txplane_host_mmu_raw_fault_return
    .type txplane_host_mmu_raw_fault_return,@function
txplane_host_mmu_raw_fault_return:
    mov eax, 1
    ret
    .size txplane_host_mmu_raw_fault_return, .-txplane_host_mmu_raw_fault_return

    .p2align 4
    .global txplane_host_mmu_read_fault_return
    .type txplane_host_mmu_read_fault_return,@function
txplane_host_mmu_read_fault_return:
    mov rax, 0x100000000
    ret
    .size txplane_host_mmu_read_fault_return, .-txplane_host_mmu_read_fault_return

"#
);

unsafe extern "C" {
    fn txplane_host_mmu_read_u8(address: *const u8) -> u64;
    static txplane_host_mmu_read_u8_fault: u8;
    static txplane_host_mmu_read_u8_recover: u8;

    fn txplane_host_mmu_write_u8(address: *mut u8, value: u8) -> libc::c_int;
    static txplane_host_mmu_write_u8_fault: u8;
    static txplane_host_mmu_write_u8_recover: u8;

    fn txplane_host_mmu_read_u16(address: *const u8) -> u64;
    static txplane_host_mmu_read_u16_fault: u8;
    static txplane_host_mmu_read_u16_recover: u8;
    fn txplane_host_mmu_write_u16(address: *mut u8, value: u16) -> libc::c_int;
    static txplane_host_mmu_write_u16_fault: u8;
    static txplane_host_mmu_write_u16_recover: u8;

    fn txplane_host_mmu_read_u32(address: *const u8) -> u64;
    static txplane_host_mmu_read_u32_fault: u8;
    static txplane_host_mmu_read_u32_recover: u8;
    fn txplane_host_mmu_write_u32(address: *mut u8, value: u32) -> libc::c_int;
    static txplane_host_mmu_write_u32_fault: u8;
    static txplane_host_mmu_write_u32_recover: u8;

    fn txplane_host_mmu_copy_page_from(
        source: *const u8,
        output: *mut u8,
        length: usize,
    ) -> libc::c_int;
    static txplane_host_mmu_copy_page_from_fault: u8;
    static txplane_host_mmu_copy_page_from_recover: u8;

    static txplane_host_mmu_raw_fault_return: u8;
    static txplane_host_mmu_read_fault_return: u8;
    static txplane_host_mmu_scalar_region_start: u8;
    static txplane_host_mmu_scalar_region_end: u8;
}

#[derive(Clone, Copy)]
struct StaticFaultSite {
    fault_pc: usize,
    site: RawFaultSite,
}

#[derive(Clone, Copy)]
struct StaticAccessScope {
    active: bool,
    data_start: usize,
    data_end: usize,
    fetch_start: usize,
    fetch_end: usize,
    alt_stack_start: usize,
    alt_stack_end: usize,
    signal_session_generation: u64,
}

impl StaticAccessScope {
    const EMPTY: Self = Self {
        active: false,
        data_start: 0,
        data_end: 0,
        fetch_start: 0,
        fetch_end: 0,
        alt_stack_start: 0,
        alt_stack_end: 0,
        signal_session_generation: 0,
    };

    fn contains(self, address: usize, width: usize, write: bool) -> bool {
        let Some(end) = address.checked_add(width) else {
            return false;
        };
        let in_data = address >= self.data_start && end <= self.data_end;
        let in_fetch = address >= self.fetch_start && end <= self.fetch_end;
        if write { in_data } else { in_data || in_fetch }
    }
}

#[derive(Clone, Copy)]
struct RawFaultRecord {
    ready: bool,
    handling: bool,
    signal: libc::c_int,
    si_code: libc::c_int,
    fault_address: usize,
    fault_pc: usize,
    access_address: usize,
    fault_site: RawFaultSite,
}

impl RawFaultRecord {
    const EMPTY: Self = Self {
        ready: false,
        handling: false,
        signal: 0,
        si_code: 0,
        fault_address: 0,
        fault_pc: 0,
        access_address: 0,
        fault_site: RawFaultSite::Read8,
    };
}

#[derive(Clone, Copy)]
struct AccessRecord {
    active: bool,
    handling: bool,
    faulted: bool,
    fault_signal: libc::c_int,
    fault_code: libc::c_int,
    fault_address: usize,
    sequence: u64,
    address_start: usize,
    address_end: usize,
    fault_pc: usize,
    recovery_pc: usize,
    alt_stack_start: usize,
    alt_stack_end: usize,
    mapping_context: Option<MappingFaultContext>,
}

impl AccessRecord {
    const EMPTY: Self = Self {
        active: false,
        handling: false,
        faulted: false,
        fault_signal: 0,
        fault_code: 0,
        fault_address: 0,
        sequence: 0,
        address_start: 0,
        address_end: 0,
        fault_pc: 0,
        recovery_pc: 0,
        alt_stack_start: 0,
        alt_stack_end: 0,
        mapping_context: None,
    };
}

thread_local! {
    // Const initialization is important: the signal handler never invokes a
    // lazy allocator or destructor registration while consulting this record.
    static ACCESS: Cell<AccessRecord> = const { Cell::new(AccessRecord::EMPTY) };
    static ACCESS_SEQUENCE: Cell<u64> = const { Cell::new(0) };
    static MAPPING_CONTEXT: Cell<Option<MappingFaultContext>> = const { Cell::new(None) };
    static ALT_STACK: RefCell<Option<AltSignalStack>> = const { RefCell::new(None) };
    static ACCESS_LEASE_DEPTH: Cell<u32> = const { Cell::new(0) };
    // Non-zero only while ACCESS_LEASE_DEPTH is non-zero.  A nested or bound
    // access must reuse the exact same engine barrier; a depth bit by itself
    // must not let one engine borrow another engine's mapping exclusion.
    static ACCESS_LEASE_BARRIER: Cell<usize> = const { Cell::new(0) };
    static THREAD_REJECTED: Cell<bool> = const { Cell::new(false) };
    // Session ownership is separate from active access depth. Several engines
    // on this OS thread share one stack, but none may unregister another's stack.
    static THREAD_LEASES: Cell<u32> = const { Cell::new(0) };
    static EXPLICIT_THREAD_OWNER: Cell<bool> = const { Cell::new(false) };
    // A thread-local proof that handler ownership, mask and alternate stack
    // were fully checked after the current trusted boundary. It must not cross
    // an untrusted callback, mapping change, registration change, close or
    // thread handoff.
    static VERIFIED_SIGNAL_SESSION: Cell<Option<VerifiedSignalSession>> = const { Cell::new(None) };
    static NEXT_SIGNAL_SESSION_GENERATION: Cell<u64> = const { Cell::new(0) };
    // Initialized on first controlled session entry, then written only by the
    // signal handler and consumed only after the common anchor returns failure.
    static RAW_FAULT: Cell<RawFaultRecord> = const { Cell::new(RawFaultRecord::EMPTY) };
    // Stable for one execution segment. It is updated only at segment
    // boundaries, never before or after an individual scalar access.
    static STATIC_ACCESS_SCOPE: Cell<StaticAccessScope> = const { Cell::new(StaticAccessScope::EMPTY) };
}

/// Per-runtime reader/writer exclusion for Host alias lifetime.  A token owns
/// an `Arc`, not a borrowed lock guard, so an instruction scope can retain it
/// independently of the mutable runtime borrow.  The process-global fallback
/// remains only for owner-less maintenance probes; normal engine execution
/// always supplies its own barrier.
#[derive(Debug, Default)]
pub(crate) struct MappingBarrier {
    state: Mutex<MappingBarrierState>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct MappingBarrierState {
    readers: usize,
    writer: bool,
    /// Threads currently suspended in `changed.wait`.  Registration and the
    /// state predicate use the same mutex, so a releaser cannot miss a waiter
    /// between its predicate check and the atomic unlock-and-wait operation.
    /// This intentionally does not introduce writer preference: readers still
    /// admit whenever no writer is active, exactly as before.
    waiters: usize,
    #[cfg(test)]
    notifications: usize,
}

struct MappingReadLease {
    barrier: Arc<MappingBarrier>,
}

struct MappingWriteLease {
    barrier: Arc<MappingBarrier>,
}

impl MappingBarrier {
    fn wait_for_change<'a>(
        &self,
        mut state: std::sync::MutexGuard<'a, MappingBarrierState>,
    ) -> io::Result<std::sync::MutexGuard<'a, MappingBarrierState>> {
        state.waiters = state
            .waiters
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Host-MMU mapping waiter count overflow"))?;
        match self.changed.wait(state) {
            Ok(mut state) => {
                debug_assert!(state.waiters != 0);
                state.waiters = state.waiters.saturating_sub(1);
                Ok(state)
            }
            Err(poisoned) => {
                let mut state = poisoned.into_inner();
                debug_assert!(state.waiters != 0);
                state.waiters = state.waiters.saturating_sub(1);
                drop(state);
                Err(io::Error::other("Host-MMU mapping barrier is poisoned"))
            }
        }
    }

    /// Wake all waiters only after a state transition that can make a blocked
    /// reader or writer progress.  `Condvar::notify_all` reaches the Linux
    /// futex wake path even when it wakes nobody, so the waiters count avoids
    /// that fixed cost for normal uncontended segment exits.
    fn notify_waiters(&self, state: &mut MappingBarrierState) {
        if state.waiters != 0 {
            #[cfg(test)]
            {
                state.notifications = state.notifications.saturating_add(1);
            }
            self.changed.notify_all();
        }
    }

    #[cfg(test)]
    fn waiter_count_for_test(&self) -> usize {
        self.state
            .lock()
            .expect("test mapping barrier mutex poisoned")
            .waiters
    }

    #[cfg(test)]
    fn notification_count_for_test(&self) -> usize {
        self.state
            .lock()
            .expect("test mapping barrier mutex poisoned")
            .notifications
    }

    fn read(self: Arc<Self>) -> io::Result<MappingReadLease> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("Host-MMU mapping barrier is poisoned"))?;
        while state.writer {
            state = self.wait_for_change(state)?;
        }
        state.readers = state
            .readers
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Host-MMU mapping reader count overflow"))?;
        // End the interior borrow at the original unlock boundary, then move
        // the caller's existing strong reference into the lease. No temporary
        // clone/drop pair is needed to keep this same barrier alive.
        drop(state);
        Ok(MappingReadLease { barrier: self })
    }

    fn write(self: &Arc<Self>) -> io::Result<MappingWriteLease> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("Host-MMU mapping barrier is poisoned"))?;
        while state.writer || state.readers != 0 {
            state = self.wait_for_change(state)?;
        }
        state.writer = true;
        Ok(MappingWriteLease {
            barrier: Arc::clone(self),
        })
    }
}

impl Drop for MappingReadLease {
    fn drop(&mut self) {
        #[cfg(feature = "mmu-flow-profile")]
        let _probe = crate::core::mmu_flow_profile::host_boundary_probe(
            crate::core::mmu_flow_profile::Counter::HostLoopScopeLeaseReleaseSamples,
            crate::core::mmu_flow_profile::Counter::HostLoopScopeLeaseReleaseSampleNs,
        );
        if let Ok(mut state) = self.barrier.state.lock() {
            debug_assert!(state.readers != 0);
            state.readers = state.readers.saturating_sub(1);
            // A writer can advance only after the final active reader leaves.
            // Earlier reader exits cannot satisfy either wait predicate.
            if state.readers == 0 {
                self.barrier.notify_waiters(&mut state);
            }
        }
    }
}

impl Drop for MappingWriteLease {
    fn drop(&mut self) {
        if let Ok(mut state) = self.barrier.state.lock() {
            debug_assert!(state.writer);
            state.writer = false;
            // Both reader and writer wait predicates may become true; retain
            // notify_all because the two classes share one Condvar.
            self.barrier.notify_waiters(&mut state);
        }
    }
}

pub(super) fn new_mapping_barrier() -> Arc<MappingBarrier> {
    Arc::new(MappingBarrier::default())
}

fn global_mapping_barrier() -> Arc<MappingBarrier> {
    static GLOBAL: OnceLock<Arc<MappingBarrier>> = OnceLock::new();
    Arc::clone(GLOBAL.get_or_init(new_mapping_barrier))
}

// `libc` deliberately exposes `si_code` only as an integer on this target.
// These values are the Linux UAPI values for SIGSEGV and are fixed for the
// Linux/x86-64-only Host-MMU backend.
const LINUX_SEGV_MAPERR: libc::c_int = 1;
const LINUX_SEGV_ACCERR: libc::c_int = 2;

struct AccessLease {
    _guard: Option<MappingReadLease>,
    #[cfg(feature = "host-mmu-diagnostics")]
    read_lock_started: Option<Instant>,
}

impl AccessLease {
    fn new(barrier: Arc<MappingBarrier>) -> io::Result<Self> {
        let barrier_id = Arc::as_ptr(&barrier) as usize;
        ACCESS_LEASE_DEPTH
            .try_with(|depth| {
                let current = depth.get();
                let current_barrier = ACCESS_LEASE_BARRIER
                    .try_with(Cell::get)
                    .map_err(|_| io::Error::other("Host-MMU access lease TLS is unavailable"))?;
                if current != 0 && current_barrier != barrier_id {
                    return Err(io::Error::other(
                        "Host-MMU access lease belongs to another mapping barrier",
                    ));
                }
                let next = current
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("Host-MMU access lease depth overflow"))?;
                #[cfg(feature = "host-mmu-diagnostics")]
                let waiting_since = Instant::now();
                let guard = if current == 0 {
                    Some(barrier.read()?)
                } else {
                    None
                };
                #[cfg(feature = "host-mmu-diagnostics")]
                diagnostics::mapping_access_lease(current == 0, waiting_since.elapsed());
                if current == 0 {
                    ACCESS_LEASE_BARRIER
                        .try_with(|owner| owner.set(barrier_id))
                        .map_err(|_| {
                            io::Error::other("Host-MMU access lease TLS is unavailable")
                        })?;
                }
                depth.set(next);
                Ok(Self {
                    _guard: guard,
                    #[cfg(feature = "host-mmu-diagnostics")]
                    read_lock_started: (current == 0).then(Instant::now),
                })
            })
            .map_err(|_| io::Error::other("Host-MMU access lease TLS is unavailable"))?
    }

    /// A public publication access already owns this lease while it installs
    /// `MAPPING_CONTEXT` and calls the guarded copy.  The copy must reuse that
    /// protection instead of creating a second TLS depth frame.  Owner-less
    /// maintenance copies have no such outer scope and still acquire their
    /// own lease below.
    fn active_on_current_thread() -> io::Result<bool> {
        ACCESS_LEASE_DEPTH
            .try_with(|depth| depth.get() != 0)
            .map_err(|_| io::Error::other("Host-MMU access lease TLS is unavailable"))
    }
}

impl Drop for AccessLease {
    fn drop(&mut self) {
        #[cfg(feature = "mmu-flow-profile")]
        let _probe = crate::core::mmu_flow_profile::host_boundary_probe(
            crate::core::mmu_flow_profile::Counter::HostLoopScopeLeaseDepthClearSamples,
            crate::core::mmu_flow_profile::Counter::HostLoopScopeLeaseDepthClearSampleNs,
        );
        #[cfg(feature = "host-mmu-diagnostics")]
        if let Some(started) = self.read_lock_started {
            diagnostics::mapping_read_lock_hold(started.elapsed());
        }
        let _ = ACCESS_LEASE_DEPTH.try_with(|depth| {
            let current = depth.get();
            debug_assert!(current > 0);
            let next = current.saturating_sub(1);
            depth.set(next);
            if next == 0 {
                let _ = ACCESS_LEASE_BARRIER.try_with(|owner| owner.set(0));
            }
        });
    }
}

struct MappingContextGuard {
    _lease: Option<AccessLease>,
}

impl Drop for MappingContextGuard {
    fn drop(&mut self) {
        MAPPING_CONTEXT.with(|slot| slot.set(None));
    }
}

#[cfg(test)]
pub(super) fn with_mapping_fault_context<T>(
    context: MappingFaultContext,
    operation: impl FnOnce() -> T,
) -> io::Result<T> {
    with_mapping_fault_context_for(context, &global_mapping_barrier(), operation)
}

pub(super) fn with_mapping_fault_context_for<T>(
    context: MappingFaultContext,
    barrier: &Arc<MappingBarrier>,
    operation: impl FnOnce() -> T,
) -> io::Result<T> {
    // An instruction-level execution scope may already own the read lease.
    // Keep the dynamic fault context per scalar, but do not add a second TLS
    // depth frame or take a second lock for it.
    let lease = (!AccessLease::active_on_current_thread()?)
        .then(|| AccessLease::new(Arc::clone(barrier)))
        .transpose()?;
    with_mapping_fault_context_and_lease(context, lease, operation)
}

fn with_mapping_fault_context_and_lease<T>(
    context: MappingFaultContext,
    lease: Option<AccessLease>,
    operation: impl FnOnce() -> T,
) -> io::Result<T> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::mapping_context_scope();
    #[cfg(feature = "mmu-flow-profile")]
    crate::core::mmu_flow_profile::increment(
        crate::core::mmu_flow_profile::Counter::MappingContextScopes,
    );
    MAPPING_CONTEXT.with(|slot| {
        if slot.get().is_some() {
            return Err(io::Error::other("nested Host-MMU mapping fault context"));
        }
        slot.set(Some(context));
        let guard = MappingContextGuard { _lease: lease };
        let result = operation();
        drop(guard);
        Ok(result)
    })
}

/// One short, interruptible Host execution segment. It owns the mapping read
/// lease and publishes stable D/F envelopes plus the verified signal-session
/// identity for the static fault handler. Callers must drop it before any
/// HCALL/callback/mapping mutation rather than attempting lock upgrade.
pub(super) struct ExecutionAccessScope {
    _lease: AccessLease,
    installed: bool,
}

impl ExecutionAccessScope {
    /// Execute a scalar read after the caller derived the address from the D/F
    /// binding owned by this live scope. Scope entry performed the user-space
    /// TLS/session/lease admission once; a fault still revalidates the full
    /// handler-side recovery envelope.
    #[inline(always)]
    pub(super) fn read_bound_scalar<const N: usize>(&self, address: usize) -> io::Result<[u8; N]> {
        debug_assert!(self.installed);
        read_bound_scalar_from_scoped_mapping(address)
    }

    #[inline(always)]
    pub(super) fn write_bound_scalar<const N: usize>(
        &self,
        address: usize,
        input: &[u8; N],
    ) -> io::Result<()> {
        debug_assert!(self.installed);
        write_bound_scalar_to_scoped_mapping(address, input)
    }
}

#[cfg(test)]
pub(super) fn begin_execution_access_scope() -> io::Result<ExecutionAccessScope> {
    begin_execution_access_scope_for(global_mapping_barrier())
}

#[cfg(test)]
pub(super) fn begin_execution_access_scope_for(
    barrier: Arc<MappingBarrier>,
) -> io::Result<ExecutionAccessScope> {
    ensure_access_scope_idle()?;
    Ok(ExecutionAccessScope {
        _lease: AccessLease::new(barrier)?,
        installed: false,
    })
}

pub(super) fn begin_execution_access_scope_for_windows(
    barrier: Arc<MappingBarrier>,
    data_window: (usize, usize),
    fetch_window: (usize, usize),
) -> io::Result<ExecutionAccessScope> {
    #[cfg(feature = "mmu-flow-profile")]
    let _probe = crate::core::mmu_flow_profile::host_boundary_probe(
        crate::core::mmu_flow_profile::Counter::HostLoopScopeSignalPrepareSamples,
        crate::core::mmu_flow_profile::Counter::HostLoopScopeSignalPrepareSampleNs,
    );
    ensure_access_scope_idle()?;
    if data_window.0 >= data_window.1 || fetch_window.0 >= fetch_window.1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Host-MMU instruction scope requires non-empty D/F windows",
        ));
    }
    let session = verified_signal_session()?;
    RAW_FAULT
        .try_with(|slot| {
            if slot.get().ready || slot.get().handling {
                return Err(io::Error::other(
                    "Host-MMU instruction scope found an unconsumed raw fault",
                ));
            }
            // Preinitialize the handler-owned slot before entering the segment.
            slot.set(RawFaultRecord::EMPTY);
            Ok(())
        })
        .map_err(|_| io::Error::other("Host-MMU raw-fault TLS is unavailable"))??;
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::execution_access_scope();
    #[cfg(feature = "mmu-flow-profile")]
    drop(_probe);
    let lease = {
        #[cfg(feature = "mmu-flow-profile")]
        let _probe = crate::core::mmu_flow_profile::host_boundary_probe(
            crate::core::mmu_flow_profile::Counter::HostLoopScopeLeaseAcquireSamples,
            crate::core::mmu_flow_profile::Counter::HostLoopScopeLeaseAcquireSampleNs,
        );
        AccessLease::new(barrier)?
    };
    STATIC_ACCESS_SCOPE
        .try_with(|slot| {
            slot.set(StaticAccessScope {
                active: true,
                data_start: data_window.0,
                data_end: data_window.1,
                fetch_start: fetch_window.0,
                fetch_end: fetch_window.1,
                alt_stack_start: session.alt_stack_start,
                alt_stack_end: session.alt_stack_end,
                signal_session_generation: session.generation,
            });
        })
        .map_err(|_| io::Error::other("Host-MMU static access TLS is unavailable"))?;
    Ok(ExecutionAccessScope {
        _lease: lease,
        installed: true,
    })
}

fn ensure_access_scope_idle() -> io::Result<()> {
    let armed = ACCESS
        .try_with(|slot| slot.get().active)
        .map_err(|_| io::Error::other("Host-MMU access TLS is unavailable"))?;
    let contextual = MAPPING_CONTEXT
        .try_with(|slot| slot.get().is_some())
        .map_err(|_| io::Error::other("Host-MMU context TLS is unavailable"))?;
    let static_active = STATIC_ACCESS_SCOPE
        .try_with(|slot| slot.get().active)
        .map_err(|_| io::Error::other("Host-MMU static access TLS is unavailable"))?;
    if armed || contextual || static_active || AccessLease::active_on_current_thread()? {
        return Err(io::Error::other(
            "Host-MMU instruction scope requires an idle access/context/lease state",
        ));
    }
    Ok(())
}

impl Drop for ExecutionAccessScope {
    fn drop(&mut self) {
        #[cfg(feature = "mmu-flow-profile")]
        let _probe = crate::core::mmu_flow_profile::host_boundary_probe(
            crate::core::mmu_flow_profile::Counter::HostLoopScopeSignalClearSamples,
            crate::core::mmu_flow_profile::Counter::HostLoopScopeSignalClearSampleNs,
        );
        if self.installed {
            let _ = STATIC_ACCESS_SCOPE.try_with(|slot| slot.set(StaticAccessScope::EMPTY));
            // A correctly returned fault was consumed by its wrapper. Clear on
            // abnormal unwinding so no stale reason can cross a segment.
            let _ = RAW_FAULT.try_with(|slot| slot.set(RawFaultRecord::EMPTY));
            self.installed = false;
        }
    }
}

pub(super) struct MappingChangeGuard {
    _guard: MappingWriteLease,
}

#[cfg(test)]
pub(super) fn begin_mapping_change() -> io::Result<MappingChangeGuard> {
    begin_mapping_change_for(&global_mapping_barrier())
}

pub(super) fn begin_mapping_change_for(
    barrier: &Arc<MappingBarrier>,
) -> io::Result<MappingChangeGuard> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::mapping_change_attempt();
    let armed = ACCESS
        .try_with(|slot| slot.get().active)
        .map_err(|_| io::Error::other("Host-MMU access TLS is unavailable"))?;
    let contextual = MAPPING_CONTEXT
        .try_with(|slot| slot.get().is_some())
        .map_err(|_| io::Error::other("Host-MMU context TLS is unavailable"))?;
    let leased = ACCESS_LEASE_DEPTH
        .try_with(|depth| depth.get() != 0)
        .map_err(|_| io::Error::other("Host-MMU access lease TLS is unavailable"))?;
    let static_active = STATIC_ACCESS_SCOPE
        .try_with(|slot| slot.get().active)
        .map_err(|_| io::Error::other("Host-MMU static access TLS is unavailable"))?;
    if armed || contextual || static_active || leased {
        return Err(io::Error::other(
            "Host-MMU mapping access is still active on this execution thread",
        ));
    }
    invalidate_verified_signal_session();
    let guard = barrier.write()?;
    Ok(MappingChangeGuard { _guard: guard })
}

#[derive(Clone, Copy)]
struct VerifiedSignalSession {
    generation: u64,
    alt_stack_start: usize,
    alt_stack_end: usize,
}

struct AltSignalStack {
    memory: Option<HostMmuWindow>,
    page_charge: Option<resources::Charge>,
    start: usize,
    size: usize,
    previous: libc::stack_t,
    installed: bool,
}

impl AltSignalStack {
    fn install() -> io::Result<Self> {
        let previous = query_alt_stack()?;
        // A pre-existing plain stack (including Rust's overflow stack) is
        // borrowed, not owned. The embedding contract keeps it alive through
        // unregister. Never replace a currently executing or AUTODISARM stack.
        if !matches!(previous.ss_flags, 0 | libc::SS_DISABLE) {
            return Err(io::Error::other(
                "Host-MMU cannot replace an active or AUTODISARM alternate stack",
            ));
        }
        let size = (libc::SIGSTKSZ as usize)
            .max(64 * 1024)
            .div_ceil(HOST_PAGE_SIZE)
            * HOST_PAGE_SIZE;
        let page_charge = resources::claim(resources::ResourceUsage {
            pages: size / HOST_PAGE_SIZE,
            ..resources::ResourceUsage::default()
        })
        .map_err(io::Error::other)?;
        let memory = HostMmuWindow::reserve(size).map_err(io::Error::other)?;
        let start = memory.checked_address(0, size).map_err(io::Error::other)?;
        let mut stack = Self {
            memory: Some(memory),
            page_charge: Some(page_charge),
            start,
            size,
            previous,
            installed: false,
        };
        // The window's two guards remain PROT_NONE. Keep the page charge with
        // the owner even if protection setup and its fallback close both fail.
        super::protect(start, size, HostPageProtection::ReadWrite)?;
        let requested = libc::stack_t {
            ss_sp: start as *mut libc::c_void,
            ss_flags: 0,
            ss_size: size,
        };
        set_alt_stack(&requested, false)?;
        stack.installed = true;
        Ok(stack)
    }

    fn verify(&self) -> io::Result<()> {
        let current = query_alt_stack()?;
        if !self.installed
            || current.ss_sp as usize != self.start
            || current.ss_size != self.size
            || current.ss_flags != 0
        {
            return Err(io::Error::other(
                "Host-MMU alternate stack was replaced, disabled or is active",
            ));
        }
        Ok(())
    }

    /// Return whether an external owner already detached our stack. Rust may
    /// disable its overflow stack before TLS destructors run: in that case do
    /// not resurrect the saved stack (its original allocation may be gone).
    fn close(&mut self) -> io::Result<bool> {
        let mut displaced = false;
        if self.installed {
            let current = query_alt_stack()?;
            if current.ss_flags == 0
                && current.ss_sp as usize == self.start
                && current.ss_size == self.size
            {
                set_alt_stack(&self.previous, true)?;
            } else {
                let start = current.ss_sp as usize;
                let end = start
                    .checked_add(current.ss_size)
                    .ok_or_else(|| io::Error::other("external signal stack range overflow"))?;
                let disjoint = end <= self.start - HOST_PAGE_SIZE
                    || start >= self.start + self.size + HOST_PAGE_SIZE;
                if current.ss_flags & libc::SS_ONSTACK != 0
                    || (current.ss_flags != libc::SS_DISABLE && !disjoint)
                {
                    return Err(io::Error::other(
                        "Host-MMU stack still has an active or overlapping OS reference",
                    ));
                }
                // OS names no bytes in our reservation; free ours, never reset
                // someone else's stack. Explicit unregister reports violation.
                displaced = true;
            }
            self.installed = false;
        }
        if let Some(memory) = self.memory.as_mut() {
            memory.close().map_err(io::Error::other)?;
        }
        self.memory = None;
        self.page_charge = None;
        Ok(displaced)
    }
}

impl Drop for AltSignalStack {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            // sigaltstack may still name these bytes. Freeing on failed restore
            // would give the kernel a dangling stack. Keep both owner and quota;
            // the node must recycle this quarantined worker/process, not reuse it.
            eprintln!("HOST-MMU QUARANTINE: signal stack cleanup failed: {error}");
            if let Some(memory) = self.memory.take() {
                std::mem::forget(memory);
            }
            if let Some(charge) = self.page_charge.take() {
                std::mem::forget(charge);
            }
        }
    }
}

#[derive(Clone, Copy)]
struct InstallError {
    operation: &'static str,
    errno: i32,
    rollback_errno: Option<i32>,
}

static INSTALL_RESULT: OnceLock<Result<(), InstallError>> = OnceLock::new();
static OLD_SIGSEGV: OnceLock<libc::sigaction> = OnceLock::new();
static OLD_SIGBUS: OnceLock<libc::sigaction> = OnceLock::new();

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy)]
enum TestFailure {
    InstallStack,
    RestoreStack,
    #[cfg(test)]
    InstallBus,
    RestoreSegv = 3,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static TEST_FAILURES: Cell<[u32; 4]> = const { Cell::new([0; 4]) };
}

#[cfg(test)]
thread_local! {
    // Per-thread deterministic evidence, not release-path instrumentation or
    // a throughput claim. Indexes are successful arms of width 1, 2 and 4.
    static TEST_ACCESS_WIDTHS: Cell<[usize; 3]> = const { Cell::new([0; 3]) };
    static TEST_RUNTIME_CHECKS: Cell<usize> = const { Cell::new(0) };
    static TEST_STATIC_SCOPE_VALIDATIONS: Cell<usize> = const { Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
fn fail_for_test(point: TestFailure) -> bool {
    TEST_FAILURES.with(|slot| {
        let mut remaining = slot.get();
        let index = point as usize;
        if remaining[index] == 0 {
            return false;
        }
        remaining[index] -= 1;
        slot.set(remaining);
        true
    })
}

#[cfg(feature = "test-support")]
pub(super) fn fail_thread_close_for_validation(count: u32) {
    TEST_FAILURES.with(|slot| {
        let mut remaining = slot.get();
        remaining[TestFailure::RestoreStack as usize] = count;
        slot.set(remaining);
    });
}

pub(super) fn quarantine_thread() {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::thread_quarantine_call();
    THREAD_REJECTED.with(|flag| flag.set(true));
    invalidate_verified_signal_session();
}

struct CheckedSignalRuntime {
    // `with_mapping_fault_context` already owns the mapping lease for normal
    // scalar publication access. Keep a lease only for a standalone checked
    // maintenance copy, where no outer mapping context exists.
    _lease: Option<AccessLease>,
    alt_stack_start: usize,
    alt_stack_end: usize,
}

impl CheckedSignalRuntime {
    /// Borrow the already verified execution-session credential for one
    /// synchronous copy. If a controlled boundary invalidated the credential,
    /// re-establish it before the first guarded access. The read lease still
    /// covers every guarded chunk, so a mapping change cannot interleave with
    /// an armed access.
    fn acquire() -> io::Result<Self> {
        #[cfg(feature = "host-mmu-diagnostics")]
        diagnostics::checked_runtime_acquire();
        let lease = (!AccessLease::active_on_current_thread()?)
            .then(|| AccessLease::new(global_mapping_barrier()))
            .transpose()?;
        let session = verified_signal_session()?;
        Ok(Self {
            _lease: lease,
            alt_stack_start: session.alt_stack_start,
            alt_stack_end: session.alt_stack_end,
        })
    }
}

struct ArmedAccess {
    _lease: Option<AccessLease>,
    sequence: u64,
    // finish clears the record before classifying the outcome. Drop still
    // disarms abandoned/unwinding guards, without clearing completed ones twice.
    needs_disarm: bool,
}

impl ArmedAccess {
    #[cfg(test)]
    fn new(
        address_start: usize,
        len: usize,
        fault_pc: usize,
        recovery_pc: usize,
    ) -> io::Result<Self> {
        let lease = AccessLease::new(global_mapping_barrier())?;
        let (alt_stack_start, alt_stack_end) = ensure_signal_runtime()?;
        Self::arm(
            address_start,
            len,
            fault_pc,
            recovery_pc,
            alt_stack_start,
            alt_stack_end,
            Some(lease),
        )
    }

    fn new_in_checked_runtime(
        runtime: &CheckedSignalRuntime,
        address_start: usize,
        len: usize,
        fault_pc: usize,
        recovery_pc: usize,
    ) -> io::Result<Self> {
        Self::arm(
            address_start,
            len,
            fault_pc,
            recovery_pc,
            runtime.alt_stack_start,
            runtime.alt_stack_end,
            None,
        )
    }

    fn arm(
        address_start: usize,
        len: usize,
        fault_pc: usize,
        recovery_pc: usize,
        alt_stack_start: usize,
        alt_stack_end: usize,
        lease: Option<AccessLease>,
    ) -> io::Result<Self> {
        let address_end = address_start
            .checked_add(len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Host address overflow"))?;
        ACCESS.with(|cell| {
            if cell.get().active {
                return Err(io::Error::other("nested Host-MMU guarded access"));
            }
            let sequence = ACCESS_SEQUENCE.with(|counter| {
                let next = counter
                    .get()
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("Host-MMU access sequence exhausted"))?;
                counter.set(next);
                Ok::<_, io::Error>(next)
            })?;
            cell.set(AccessRecord {
                active: true,
                handling: false,
                faulted: false,
                fault_signal: 0,
                fault_code: 0,
                fault_address: 0,
                sequence,
                address_start,
                address_end,
                fault_pc,
                recovery_pc,
                alt_stack_start,
                alt_stack_end,
                mapping_context: MAPPING_CONTEXT.with(Cell::get),
            });
            #[cfg(feature = "host-mmu-diagnostics")]
            diagnostics::armed_access_record();
            #[cfg(test)]
            TEST_ACCESS_WIDTHS.with(|counts| {
                let mut current = counts.get();
                if let Some(index) = match len {
                    1 => Some(0),
                    2 => Some(1),
                    4 => Some(2),
                    // Complete maintenance-page copies deliberately use one
                    // dynamic guard rather than the scalar-width telemetry.
                    _ => None,
                } {
                    current[index] += 1;
                }
                counts.set(current);
            });
            Ok(Self {
                _lease: lease,
                sequence,
                needs_disarm: true,
            })
        })
    }

    fn finish(mut self, shim_status: libc::c_int) -> io::Result<()> {
        // The success path needs only identity and fault status, not the full
        // recovery payload. Keep the record layout and complete disarm intact;
        // every other outcome still captures the old record before clearing it.
        if shim_status == 0
            && ACCESS.with(|cell| {
                let record = cell.get();
                if record.sequence != self.sequence || record.faulted {
                    return false;
                }
                cell.set(AccessRecord::EMPTY);
                true
            })
        {
            self.needs_disarm = false;
            return Ok(());
        }
        let record = ACCESS.with(|cell| cell.replace(AccessRecord::EMPTY));
        // No callback or fallible operation between the clear and this update.
        // Keep _lease's ordinary field destruction on every return path.
        self.needs_disarm = false;
        if record.sequence != self.sequence {
            return Err(io::Error::other(
                "Host-MMU recovered access sequence mismatch",
            ));
        }
        if shim_status == 0 && !record.faulted {
            Ok(())
        } else if shim_status != 0 && record.faulted && record.handling {
            Err(io::Error::other(RecoveredHostFault {
                signal: record.fault_signal,
                si_code: record.fault_code,
                fault_address: record.fault_address,
                fault_pc: record.fault_pc,
                recovery_pc: record.recovery_pc,
                access_start: record.address_start,
                access_end: record.address_end,
                sequence: record.sequence,
                context: record.mapping_context,
            }))
        } else {
            Err(io::Error::other("Host-MMU inconsistent shim/fault record"))
        }
    }
}

impl Drop for ArmedAccess {
    fn drop(&mut self) {
        if self.needs_disarm {
            ACCESS.with(|cell| cell.set(AccessRecord::EMPTY));
        }
    }
}

pub(super) fn copy_from_mapping(address: usize, output: &mut [u8]) -> io::Result<()> {
    if output.is_empty() {
        return Ok(());
    }
    #[cfg(feature = "mmu-flow-profile")]
    {
        crate::core::mmu_flow_profile::increment(
            crate::core::mmu_flow_profile::Counter::GuardedReadCalls,
        );
        crate::core::mmu_flow_profile::increment_by(
            crate::core::mmu_flow_profile::Counter::GuardedReadBytes,
            output.len() as u64,
        );
    }
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::copy_operation();
    validate_copy_range(address, output.len())?;
    let runtime = CheckedSignalRuntime::acquire()?;
    let mut offset = 0;
    while offset < output.len() {
        #[cfg(feature = "host-mmu-diagnostics")]
        diagnostics::copy_chunk();
        let source = address
            .checked_add(offset)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Host address overflow"))?;
        let width = copy_access_width(source, output.len() - offset);
        match width {
            4 => {
                output[offset..offset + 4].copy_from_slice(&guarded_read_word_in(&runtime, source)?)
            }
            2 => {
                output[offset..offset + 2].copy_from_slice(&guarded_read_half_in(&runtime, source)?)
            }
            _ => output[offset] = guarded_read_byte_in(&runtime, source)?,
        }
        offset += width;
    }
    Ok(())
}

/// Copy one complete maintenance alias with one checked fault envelope instead
/// of 1,024 independently armed scalar shims.  This is deliberately not a
/// generic range primitive: the caller must prove that the source is exactly
/// one page-aligned, authorised alias and must scrub the destination if the
/// copy reports a fault after a partial prefix.
pub(super) fn copy_page_from_mapping(
    address: usize,
    output: &mut [u8; HOST_PAGE_SIZE],
) -> io::Result<()> {
    if address % HOST_PAGE_SIZE != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Host-MMU page copy source is not page aligned",
        ));
    }
    #[cfg(feature = "mmu-flow-profile")]
    {
        crate::core::mmu_flow_profile::increment(
            crate::core::mmu_flow_profile::Counter::GuardedReadCalls,
        );
        crate::core::mmu_flow_profile::increment_by(
            crate::core::mmu_flow_profile::Counter::GuardedReadBytes,
            HOST_PAGE_SIZE as u64,
        );
    }
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::copy_operation();
    validate_copy_range(address, HOST_PAGE_SIZE)?;
    let runtime = CheckedSignalRuntime::acquire()?;
    let guard = ArmedAccess::new_in_checked_runtime(
        &runtime,
        address,
        HOST_PAGE_SIZE,
        &raw const txplane_host_mmu_copy_page_from_fault as usize,
        &raw const txplane_host_mmu_copy_page_from_recover as usize,
    )?;
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::guarded_shim_call();
    // SAFETY: the source is a page-aligned alias whose range was authorised by
    // the caller; the assembly performs the sole mapping read under the exact
    // dynamic fault PC above. `output` is ordinary Rust-owned storage.
    let status = unsafe {
        txplane_host_mmu_copy_page_from(address as *const u8, output.as_mut_ptr(), HOST_PAGE_SIZE)
    };
    guard.finish(status)
}

pub(super) fn copy_to_mapping(address: usize, input: &[u8]) -> io::Result<()> {
    if input.is_empty() {
        return Ok(());
    }
    #[cfg(feature = "mmu-flow-profile")]
    {
        crate::core::mmu_flow_profile::increment(
            crate::core::mmu_flow_profile::Counter::GuardedWriteCalls,
        );
        crate::core::mmu_flow_profile::increment_by(
            crate::core::mmu_flow_profile::Counter::GuardedWriteBytes,
            input.len() as u64,
        );
    }
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::copy_operation();
    validate_copy_range(address, input.len())?;
    let runtime = CheckedSignalRuntime::acquire()?;
    let mut offset = 0;
    while offset < input.len() {
        #[cfg(feature = "host-mmu-diagnostics")]
        diagnostics::copy_chunk();
        let destination = address
            .checked_add(offset)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Host address overflow"))?;
        let width = copy_access_width(destination, input.len() - offset);
        match width {
            4 => guarded_write_word_in(
                &runtime,
                destination,
                input[offset..offset + 4].try_into().expect("four bytes"),
            )?,
            2 => guarded_write_half_in(
                &runtime,
                destination,
                input[offset..offset + 2].try_into().expect("two bytes"),
            )?,
            _ => guarded_write_byte_in(&runtime, destination, input[offset])?,
        }
        offset += width;
    }
    Ok(())
}

/// Read one already-authorized RV32 scalar without entering the generic range
/// copy loop.  The caller has validated its Guest window and alignment; this
/// boundary still proves that the Host access is one page-contained 1/2/4-byte
/// chunk, borrows the verified signal runtime, arms the exact fault scene and
/// executes the same guarded assembly shim as `copy_from_mapping`.
#[cfg(test)]
#[inline]
pub(super) fn read_scalar_from_mapping<const N: usize>(address: usize) -> io::Result<[u8; N]> {
    #[cfg(feature = "mmu-flow-profile")]
    {
        crate::core::mmu_flow_profile::increment(
            crate::core::mmu_flow_profile::Counter::GuardedReadCalls,
        );
        crate::core::mmu_flow_profile::increment_by(
            crate::core::mmu_flow_profile::Counter::GuardedReadBytes,
            N as u64,
        );
    }
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::copy_operation();
    validate_scalar_chunk(address, N)?;
    let runtime = CheckedSignalRuntime::acquire()?;
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::copy_chunk();
    let mut output = [0; N];
    match N {
        1 => output[0] = guarded_read_byte_in(&runtime, address)?,
        2 => output.copy_from_slice(&guarded_read_half_in(&runtime, address)?),
        4 => output.copy_from_slice(&guarded_read_word_in(&runtime, address)?),
        _ => unreachable!("validated RV32 scalar width"),
    }
    Ok(output)
}

/// Write one already-authorized RV32 scalar through the same exact guarded
/// shim and fault record used by the generic range copy, but without its
/// offset loop, page-width selection or dynamic slice chunking.
#[cfg(test)]
#[inline]
pub(super) fn write_scalar_to_mapping<const N: usize>(
    address: usize,
    input: &[u8; N],
) -> io::Result<()> {
    #[cfg(feature = "mmu-flow-profile")]
    {
        crate::core::mmu_flow_profile::increment(
            crate::core::mmu_flow_profile::Counter::GuardedWriteCalls,
        );
        crate::core::mmu_flow_profile::increment_by(
            crate::core::mmu_flow_profile::Counter::GuardedWriteBytes,
            N as u64,
        );
    }
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::copy_operation();
    validate_scalar_chunk(address, N)?;
    let runtime = CheckedSignalRuntime::acquire()?;
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::copy_chunk();
    match N {
        1 => guarded_write_byte_in(&runtime, address, input[0]),
        2 => guarded_write_half_in(
            &runtime,
            address,
            input
                .as_slice()
                .try_into()
                .expect("validated two-byte scalar"),
        ),
        4 => guarded_write_word_in(
            &runtime,
            address,
            input
                .as_slice()
                .try_into()
                .expect("validated four-byte scalar"),
        ),
        _ => unreachable!("validated RV32 scalar width"),
    }
}

/// Read one scalar under the segment-level static fault envelope. The success
/// path performs no MappingContext write, runtime acquisition, ArmedAccess
/// construction or fault-slot read/clear.
#[cfg(test)]
#[inline]
pub(super) fn read_bound_scalar_from_mapping<const N: usize>(
    address: usize,
) -> io::Result<[u8; N]> {
    validate_scalar_chunk(address, N)?;
    read_bound_scalar_from_verified_mapping(address)
}

/// Execute a scalar whose width, alignment, reservation range and protection
/// page containment were proven by `BoundHostScalar` at the mapping boundary.
/// The static signal scope remains independently checked here immediately
/// before the shim; only duplicated pure arithmetic is omitted.
pub(super) fn read_bound_scalar_from_verified_mapping<const N: usize>(
    address: usize,
) -> io::Result<[u8; N]> {
    validate_static_access_scope(address, N, false)?;
    read_bound_scalar_from_scoped_mapping(address)
}

/// Execute the fixed-RIP read while a borrowed `ExecutionAccessScope` retains
/// the mapping lease and static fault envelope. This function is deliberately
/// private to the scope method above; callers without that lexical capability
/// must use `read_bound_scalar_from_verified_mapping` and its complete gate.
#[inline(always)]
fn read_bound_scalar_from_scoped_mapping<const N: usize>(address: usize) -> io::Result<[u8; N]> {
    record_bound_scalar(false, N);
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::guarded_shim_call();
    let packed = match N {
        1 => {
            // SAFETY: the segment owns the mapping lease and the static signal
            // handler accepts only this shim's fixed fault PC and address.
            unsafe { txplane_host_mmu_read_u8(address as *const u8) }
        }
        2 => {
            // SAFETY: same static x86-64 shim contract as the byte path.
            unsafe { txplane_host_mmu_read_u16(address as *const u8) }
        }
        4 => {
            // SAFETY: same static x86-64 shim contract as the byte path.
            unsafe { txplane_host_mmu_read_u32(address as *const u8) }
        }
        _ => unreachable!("validated RV32 scalar width"),
    };
    let value = finish_static_scalar_read(packed)?;
    let mut output = [0; N];
    output.copy_from_slice(&value.to_le_bytes()[..N]);
    Ok(output)
}

/// Write one scalar under the segment-level static fault envelope. Evidence
/// publication remains above this boundary and therefore happens only after a
/// zero status has returned.
#[cfg(test)]
#[inline]
pub(super) fn write_bound_scalar_to_mapping<const N: usize>(
    address: usize,
    input: &[u8; N],
) -> io::Result<()> {
    validate_scalar_chunk(address, N)?;
    write_bound_scalar_to_verified_mapping(address, input)
}

/// See [`read_bound_scalar_from_verified_mapping`].
pub(super) fn write_bound_scalar_to_verified_mapping<const N: usize>(
    address: usize,
    input: &[u8; N],
) -> io::Result<()> {
    validate_static_access_scope(address, N, true)?;
    write_bound_scalar_to_scoped_mapping(address, input)
}

/// Write through the D window retained by a borrowed execution scope. Evidence
/// publication stays above this layer and still occurs only after zero status.
#[inline(always)]
fn write_bound_scalar_to_scoped_mapping<const N: usize>(
    address: usize,
    input: &[u8; N],
) -> io::Result<()> {
    record_bound_scalar(true, N);
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::guarded_shim_call();
    let status = match N {
        1 => {
            // SAFETY: the segment owns the mapping lease and the handler
            // accepts only the fixed write-u8 instruction.
            unsafe { txplane_host_mmu_write_u8(address as *mut u8, input[0]) }
        }
        2 => {
            let value = u16::from_le_bytes(input.as_slice().try_into().expect("two-byte scalar"));
            // SAFETY: same static x86-64 shim contract as the byte path.
            unsafe { txplane_host_mmu_write_u16(address as *mut u8, value) }
        }
        4 => {
            let value = u32::from_le_bytes(input.as_slice().try_into().expect("four-byte scalar"));
            // SAFETY: same static x86-64 shim contract as the byte path.
            unsafe { txplane_host_mmu_write_u32(address as *mut u8, value) }
        }
        _ => unreachable!("validated RV32 scalar width"),
    };
    finish_static_scalar(status)
}

#[inline]
fn record_bound_scalar(write: bool, width: usize) {
    #[cfg(feature = "mmu-flow-profile")]
    {
        crate::core::mmu_flow_profile::increment(if write {
            crate::core::mmu_flow_profile::Counter::GuardedWriteCalls
        } else {
            crate::core::mmu_flow_profile::Counter::GuardedReadCalls
        });
        crate::core::mmu_flow_profile::increment_by(
            if write {
                crate::core::mmu_flow_profile::Counter::GuardedWriteBytes
            } else {
                crate::core::mmu_flow_profile::Counter::GuardedReadBytes
            },
            width as u64,
        );
    }
    #[cfg(feature = "host-mmu-diagnostics")]
    {
        let _ = (write, width);
        diagnostics::copy_operation();
        diagnostics::copy_chunk();
    }
    #[cfg(not(any(feature = "mmu-flow-profile", feature = "host-mmu-diagnostics")))]
    let _ = (write, width);
}

// Every bound fetch/load/store reaches this gate. Keep all checks here, but
// move error allocation out of line so constant widths and read/write modes
// can specialize in the caller without duplicating cold construction code.
#[inline(always)]
fn validate_static_access_scope(address: usize, width: usize, write: bool) -> io::Result<()> {
    #[cfg(feature = "mmu-flow-profile")]
    crate::core::mmu_flow_profile::increment(if write {
        crate::core::mmu_flow_profile::Counter::HostStaticScopeWriteChecks
    } else {
        crate::core::mmu_flow_profile::Counter::HostStaticScopeReadChecks
    });
    #[cfg(test)]
    TEST_STATIC_SCOPE_VALIDATIONS.with(|count| count.set(count.get() + 1));
    thread_owns_signal_session()?;
    let session = VERIFIED_SIGNAL_SESSION
        .try_with(Cell::get)
        .map_err(|_| static_access_error("Host-MMU signal-session TLS is unavailable"))?
        .ok_or_else(|| static_access_error("Host-MMU static scalar has no verified session"))?;
    let scope = STATIC_ACCESS_SCOPE
        .try_with(Cell::get)
        .map_err(|_| static_access_error("Host-MMU static access TLS is unavailable"))?;
    if !scope.active
        || scope.signal_session_generation == 0
        || scope.signal_session_generation != session.generation
        || scope.alt_stack_start != session.alt_stack_start
        || scope.alt_stack_end != session.alt_stack_end
        || !scope.contains(address, width, write)
        || !AccessLease::active_on_current_thread()?
    {
        return Err(static_access_error(
            "Host-MMU bound scalar is outside its stable execution scope",
        ));
    }
    Ok(())
}

/// A compact D/F-window rejection happens before the guarded shim, so it must
/// still pass the signal-session gate before becoming a Guest denial. Static
/// callers must retain their original scope credential; dynamic callers may
/// revalidate after a controlled boundary just like a checked mapping copy.
/// No Host memory is accessed and no recovery record is manufactured here.
#[cold]
pub(super) fn validate_rejected_access_session(
    scoped_window: Option<(usize, usize)>,
    kind: MappingAccessKind,
) -> io::Result<()> {
    let (fetch, write) = match kind {
        MappingAccessKind::DataRead => (false, false),
        MappingAccessKind::DataWrite => (false, true),
        MappingAccessKind::InstructionFetch => (true, false),
        MappingAccessKind::HostControlWrite => {
            return Err(static_access_error(
                "Host control writes cannot use compact execution-window rejection",
            ));
        }
    };
    if let Some((start, end)) = scoped_window {
        // Use an in-envelope address only to reuse the credential/lease gate;
        // the caller separately proves the original Guest range rejection.
        validate_static_access_scope(start, 1, write)?;
        let scope = STATIC_ACCESS_SCOPE
            .try_with(Cell::get)
            .map_err(|_| static_access_error("Host-MMU static access TLS is unavailable"))?;
        let expected = if fetch {
            (scope.fetch_start, scope.fetch_end)
        } else {
            (scope.data_start, scope.data_end)
        };
        if start >= end || expected != (start, end) {
            return Err(static_access_error(
                "Host-MMU rejected access does not belong to its stable D/F window",
            ));
        }
    } else {
        let _runtime = CheckedSignalRuntime::acquire()?;
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn static_access_error(message: &'static str) -> io::Error {
    io::Error::other(message)
}

// Every successful bound fetch/load/store reaches this gate. Keep only the
// exceptional record handling cold: marking the entire function cold forces
// even status=0 through an out-of-line call in the production Host loop.
#[inline(always)]
fn finish_static_scalar(status: libc::c_int) -> io::Result<()> {
    if status == 0 {
        // The no-fault path intentionally never reads or clears RAW_FAULT.
        return Ok(());
    }
    finish_static_scalar_fault(
        status,
        &raw const txplane_host_mmu_raw_fault_return as usize,
    )
}

#[inline(always)]
fn finish_static_scalar_read(packed: u64) -> io::Result<u32> {
    let status = (packed >> 32) as libc::c_int;
    if status == 0 {
        return Ok(packed as u32);
    }
    finish_static_scalar_fault(
        status,
        &raw const txplane_host_mmu_read_fault_return as usize,
    )?;
    unreachable!("fault completion always returns an error")
}

#[cold]
#[inline(never)]
fn finish_static_scalar_fault(status: libc::c_int, recovery_pc: usize) -> io::Result<()> {
    let record = RAW_FAULT
        .try_with(|slot| slot.replace(RawFaultRecord::EMPTY))
        .map_err(|_| io::Error::other("Host-MMU raw-fault TLS is unavailable"))?;
    if status != 1 || !record.ready || !record.handling {
        return Err(io::Error::other(
            "Host-MMU inconsistent static shim/fault record",
        ));
    }
    Err(io::Error::other(RawMappingFault {
        signal: record.signal,
        si_code: record.si_code,
        fault_address: record.fault_address,
        fault_pc: record.fault_pc,
        recovery_pc,
        access_address: record.access_address,
        fault_site: record.fault_site,
    }))
}

#[cfg(test)]
#[inline]
fn validate_scalar_chunk(address: usize, width: usize) -> io::Result<()> {
    if !matches!(width, 1 | 2 | 4) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported Host-MMU scalar width",
        ));
    }
    validate_copy_range(address, width)?;
    if copy_access_width(address, width) != width {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Host-MMU scalar is unaligned or crosses a protection page",
        ));
    }
    Ok(())
}

/// Reject invalid ranges before taking a mapping lease or checking signal
/// state. This keeps logical caller errors ahead of Host runtime failures and
/// ensures an overflowing request never arms a shim.
fn validate_copy_range(address: usize, len: usize) -> io::Result<()> {
    debug_assert!(len != 0);
    address
        // AccessRecord stores an exclusive end address, so the whole range
        // must fit in that representation before we acquire a runtime scope.
        .checked_add(len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Host address overflow"))
        .map(|_| ())
}

fn copy_access_width(address: usize, remaining: usize) -> usize {
    // Never touch bytes outside the caller's range or combine bytes across
    // protection pages. An unaligned prefix/tail uses narrower shims. Keeping
    // accesses page-contained preserves the completed prefix on a later fault.
    let available = remaining.min(HOST_PAGE_SIZE - address % HOST_PAGE_SIZE);
    if address % 4 == 0 && available >= 4 {
        4
    } else if address % 2 == 0 && available >= 2 {
        2
    } else {
        1
    }
}

#[cfg(test)]
pub(super) fn read_with_expected_address_for_test(
    address: usize,
    expected_address: usize,
) -> io::Result<u8> {
    guarded_read_byte_with_expected_address(address, expected_address)
}

#[cfg(test)]
pub(super) fn read_while_marked_handling_for_test(address: usize) -> io::Result<u8> {
    let guard = ArmedAccess::new(
        address,
        1,
        &raw const txplane_host_mmu_read_u8_fault as usize,
        &raw const txplane_host_mmu_read_u8_recover as usize,
    )?;
    ACCESS.with(|cell| {
        let mut record = cell.get();
        record.handling = true;
        cell.set(record);
    });
    // SAFETY: identical to guarded_read_byte; the test deliberately makes the
    // TLS re-entry guard reject recovery before this shim can return.
    let packed = unsafe { txplane_host_mmu_read_u8(address as *const u8) };
    guard.finish((packed >> 32) as libc::c_int)?;
    Ok(packed as u8)
}

#[cfg(test)]
fn guarded_read_byte(address: usize) -> io::Result<u8> {
    guarded_read_byte_with_expected_address(address, address)
}

#[cfg(test)]
fn guarded_read_byte_with_expected_address(
    address: usize,
    expected_address: usize,
) -> io::Result<u8> {
    let guard = ArmedAccess::new(
        expected_address,
        1,
        &raw const txplane_host_mmu_read_u8_fault as usize,
        &raw const txplane_host_mmu_read_u8_recover as usize,
    )?;
    // SAFETY: the assembly shim creates no reference to the Host mapping. Its
    // only faulting instruction has the exact PC registered above; output is
    // written only after the Host byte was read successfully.
    let packed = unsafe { txplane_host_mmu_read_u8(address as *const u8) };
    guard.finish((packed >> 32) as libc::c_int)?;
    Ok(packed as u8)
}

fn guarded_read_byte_in(runtime: &CheckedSignalRuntime, address: usize) -> io::Result<u8> {
    let guard = ArmedAccess::new_in_checked_runtime(
        runtime,
        address,
        1,
        &raw const txplane_host_mmu_read_u8_fault as usize,
        &raw const txplane_host_mmu_read_u8_recover as usize,
    )?;
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::guarded_shim_call();
    // SAFETY: the assembly shim creates no reference to the Host mapping. Its
    // only faulting instruction has the exact PC registered above; output is
    // written only after the Host byte was read successfully.
    let packed = unsafe { txplane_host_mmu_read_u8(address as *const u8) };
    guard.finish((packed >> 32) as libc::c_int)?;
    Ok(packed as u8)
}

fn guarded_write_byte_in(
    runtime: &CheckedSignalRuntime,
    address: usize,
    value: u8,
) -> io::Result<()> {
    let guard = ArmedAccess::new_in_checked_runtime(
        runtime,
        address,
        1,
        &raw const txplane_host_mmu_write_u8_fault as usize,
        &raw const txplane_host_mmu_write_u8_recover as usize,
    )?;
    // SAFETY: the assembly shim creates no Rust reference and its sole Host
    // store has the exact fault/recovery PCs registered above.
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::guarded_shim_call();
    let status = unsafe { txplane_host_mmu_write_u8(address as *mut u8, value) };
    guard.finish(status)
}

fn guarded_read_half_in(runtime: &CheckedSignalRuntime, address: usize) -> io::Result<[u8; 2]> {
    let guard = ArmedAccess::new_in_checked_runtime(
        runtime,
        address,
        2,
        &raw const txplane_host_mmu_read_u16_fault as usize,
        &raw const txplane_host_mmu_read_u16_recover as usize,
    )?;
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::guarded_shim_call();
    // SAFETY: only the registered assembly load touches the Host mapping. The
    // output is ordinary live Rust storage and is written only after success.
    let packed = unsafe { txplane_host_mmu_read_u16(address as *const u8) };
    guard.finish((packed >> 32) as libc::c_int)?;
    Ok((packed as u16).to_le_bytes())
}

fn guarded_read_word_in(runtime: &CheckedSignalRuntime, address: usize) -> io::Result<[u8; 4]> {
    let guard = ArmedAccess::new_in_checked_runtime(
        runtime,
        address,
        4,
        &raw const txplane_host_mmu_read_u32_fault as usize,
        &raw const txplane_host_mmu_read_u32_recover as usize,
    )?;
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::guarded_shim_call();
    // SAFETY: same narrow boundary as guarded_read_half; no Rust reference
    // points into the mapping, and only its exact load PC may recover.
    let packed = unsafe { txplane_host_mmu_read_u32(address as *const u8) };
    guard.finish((packed >> 32) as libc::c_int)?;
    Ok((packed as u32).to_le_bytes())
}

fn guarded_write_half_in(
    runtime: &CheckedSignalRuntime,
    address: usize,
    bytes: [u8; 2],
) -> io::Result<()> {
    let guard = ArmedAccess::new_in_checked_runtime(
        runtime,
        address,
        2,
        &raw const txplane_host_mmu_write_u16_fault as usize,
        &raw const txplane_host_mmu_write_u16_recover as usize,
    )?;
    // SAFETY: the sole Host store has the exact registered PC/address range.
    // Production callers select an aligned, page-contained chunk.
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::guarded_shim_call();
    let status =
        unsafe { txplane_host_mmu_write_u16(address as *mut u8, u16::from_le_bytes(bytes)) };
    guard.finish(status)
}

fn guarded_write_word_in(
    runtime: &CheckedSignalRuntime,
    address: usize,
    bytes: [u8; 4],
) -> io::Result<()> {
    let guard = ArmedAccess::new_in_checked_runtime(
        runtime,
        address,
        4,
        &raw const txplane_host_mmu_write_u32_fault as usize,
        &raw const txplane_host_mmu_write_u32_recover as usize,
    )?;
    // SAFETY: same exact-PC/range boundary as guarded_write_half; no Rust
    // reference to Host storage is formed and the store does not cross a page.
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::guarded_shim_call();
    let status =
        unsafe { txplane_host_mmu_write_u32(address as *mut u8, u32::from_le_bytes(bytes)) };
    guard.finish(status)
}

#[inline(always)]
fn thread_owns_signal_session() -> io::Result<()> {
    if THREAD_REJECTED.with(Cell::get) {
        return Err(static_access_error(
            "Host-MMU execution thread is quarantined; explicit unregister required",
        ));
    }
    if THREAD_LEASES.with(Cell::get) == 0 && !EXPLICIT_THREAD_OWNER.with(Cell::get) {
        return Err(static_access_error(
            "Host-MMU execution thread has no registered owner or session lease",
        ));
    }
    Ok(())
}

fn record_verified_signal_session(
    alt_stack_start: usize,
    alt_stack_end: usize,
) -> io::Result<VerifiedSignalSession> {
    NEXT_SIGNAL_SESSION_GENERATION.with(|counter| {
        let generation = counter
            .get()
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Host-MMU signal session generation exhausted"))?;
        let session = VerifiedSignalSession {
            generation,
            alt_stack_start,
            alt_stack_end,
        };
        counter.set(generation);
        VERIFIED_SIGNAL_SESSION.with(|slot| slot.set(Some(session)));
        RAW_FAULT.with(|slot| slot.set(RawFaultRecord::EMPTY));
        Ok(session)
    })
}

/// Return a credential that was fully validated after the current controlled
/// boundary. The fast path intentionally performs only thread-local ownership
/// and generation checks; a boundary invalidation makes the next access call
/// the complete OS verification below.
fn verified_signal_session() -> io::Result<VerifiedSignalSession> {
    thread_owns_signal_session()?;
    if let Some(session) = VERIFIED_SIGNAL_SESSION.with(Cell::get) {
        if session.generation != 0 {
            #[cfg(feature = "host-mmu-diagnostics")]
            diagnostics::signal_session_credential_hit();
            return Ok(session);
        }
    }

    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::signal_session_revalidation();
    let (alt_stack_start, alt_stack_end) = ensure_signal_runtime()?;
    record_verified_signal_session(alt_stack_start, alt_stack_end)
}

/// Delimit an untrusted callback, mapping mutation or ownership transition.
/// This does not attempt an OS query while a caller is unwinding; the next
/// guarded access or explicit lease revalidation performs that query and
/// quarantines on failure.
pub(super) fn invalidate_verified_signal_session() {
    let _ = VERIFIED_SIGNAL_SESSION.try_with(|slot| {
        if slot.replace(None).is_some() {
            #[cfg(feature = "host-mmu-diagnostics")]
            diagnostics::signal_session_invalidation();
        }
    });
}

/// Revalidate a lease at a controlled execution entry. This is a cheap
/// credential read within a segment and a full OS check after invalidation.
pub(super) fn revalidate_thread_lease() -> io::Result<()> {
    ensure_thread_idle()?;
    let _ = verified_signal_session()?;
    Ok(())
}

/// Whether this OS thread already has an explicit worker registration or a
/// VM-held execution lease. This is only an ownership query; callers still
/// obtain the verified credential through `CheckedSignalRuntime` before a
/// guarded access is armed.
pub(super) fn thread_has_execution_owner() -> bool {
    THREAD_LEASES
        .try_with(|leases| leases.get() != 0)
        .unwrap_or(false)
        || EXPLICIT_THREAD_OWNER.try_with(Cell::get).unwrap_or(false)
}

fn ensure_signal_runtime() -> io::Result<(usize, usize)> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::signal_runtime_acquire();
    #[cfg(test)]
    TEST_RUNTIME_CHECKS.with(|count| count.set(count.get() + 1));
    if THREAD_REJECTED.with(Cell::get) {
        return Err(io::Error::other(
            "Host-MMU execution thread is quarantined; explicit unregister required",
        ));
    }
    match INSTALL_RESULT.get_or_init(install_process_handlers) {
        Ok(()) => {
            let result = verify_process_handlers()
                .and_then(|()| verify_fault_signals_unblocked())
                .and_then(|()| ensure_alt_stack());
            if result.is_err() {
                THREAD_REJECTED.with(|slot| slot.set(true));
            }
            result
        }
        Err(error) => Err(install_error_to_io(*error)),
    }
}

/// Staging worker API; registration and removal always concern this OS thread.
/// Process handlers are installed once and remain until process exit. External
/// sigaction changes, stack changes while registered, and fork-without-exec are
/// unsupported. Checking the OS state detects violations, not external races.
pub(super) fn register_current_thread() -> io::Result<()> {
    ensure_thread_idle()?;
    let (alt_stack_start, alt_stack_end) = ensure_signal_runtime()?;
    EXPLICIT_THREAD_OWNER.with(|owner| owner.set(true));
    record_verified_signal_session(alt_stack_start, alt_stack_end)?;
    Ok(())
}

pub(super) fn unregister_current_thread() -> io::Result<()> {
    if THREAD_LEASES.with(Cell::get) != 0 {
        return Err(io::Error::other(
            "Host-MMU execution thread still has session leases",
        ));
    }
    close_current_thread()?;
    EXPLICIT_THREAD_OWNER.with(|owner| owner.set(false));
    Ok(())
}

pub(super) fn acquire_thread_lease() -> io::Result<()> {
    #[cfg(feature = "host-mmu-diagnostics")]
    let _diagnostics_timer = diagnostics::LifecycleTimer::session_acquire();
    ensure_thread_idle()?;
    let next = THREAD_LEASES
        .with(Cell::get)
        .checked_add(1)
        .ok_or_else(|| io::Error::other("Host-MMU thread lease count overflow"))?;
    let (alt_stack_start, alt_stack_end) = ensure_signal_runtime()?;
    record_verified_signal_session(alt_stack_start, alt_stack_end)?;
    THREAD_LEASES.with(|count| count.set(next));
    Ok(())
}

pub(super) fn release_thread_lease() -> io::Result<()> {
    #[cfg(feature = "host-mmu-diagnostics")]
    let _diagnostics_timer = diagnostics::LifecycleTimer::session_close();
    ensure_thread_idle()?;
    let count = THREAD_LEASES.with(Cell::get);
    if count == 0 {
        return Err(io::Error::other("Host-MMU thread lease is not owned"));
    }
    if count == 1 && !EXPLICIT_THREAD_OWNER.with(Cell::get) {
        // Keep ownership on failure: retry reaches this same close, and no
        // sibling/explicit unregister can falsely declare the thread reusable.
        close_current_thread()?;
    }
    THREAD_LEASES.with(|leases| leases.set(count - 1));
    // A nested release is still an ownership transition. A later engine on
    // this thread must enter a fresh controlled segment before it can borrow
    // the signal-runtime proof.
    invalidate_verified_signal_session();
    Ok(())
}

fn close_current_thread() -> io::Result<()> {
    ensure_thread_idle()?;
    invalidate_verified_signal_session();
    ALT_STACK
        .try_with(|slot| {
            let mut slot = slot
                .try_borrow_mut()
                .map_err(|_| io::Error::other("Host-MMU signal stack cleanup re-entered"))?;
            if let Some(stack) = slot.as_mut() {
                let result = stack.close().and_then(|displaced| if displaced {
                    Err(io::Error::other("Host-MMU stack ownership changed; own mapping detached without replacing external stack"))
                } else { Ok(()) });
                if let Err(error) = result {
                    THREAD_REJECTED.with(|flag| flag.set(true));
                    return Err(error);
                }
            }
            *slot = None;
            THREAD_REJECTED.with(|flag| flag.set(false));
            Ok(())
        })
        .map_err(|_| io::Error::other("Host-MMU signal stack TLS is unavailable"))?
}

fn ensure_thread_idle() -> io::Result<()> {
    if ACCESS.with(|slot| slot.get().active)
        || MAPPING_CONTEXT.with(|slot| slot.get().is_some())
        || STATIC_ACCESS_SCOPE.with(|slot| slot.get().active)
        || ACCESS_LEASE_DEPTH.with(|slot| slot.get() != 0)
    {
        return Err(io::Error::other(
            "Host-MMU execution thread still has an active access",
        ));
    }
    Ok(())
}

fn verify_fault_signals_unblocked() -> io::Result<()> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::signal_mask_query();
    let mut mask = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: null set is a read-only thread mask query; success initializes mask.
    let result = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, ptr::null(), mask.as_mut_ptr()) };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result));
    }
    // SAFETY: successful query above initialized the sigset_t.
    let mask = unsafe { mask.assume_init() };
    // SAFETY: mask is initialized and these are valid Linux signal numbers.
    if unsafe {
        libc::sigismember(&mask, libc::SIGSEGV) != 0 || libc::sigismember(&mask, libc::SIGBUS) != 0
    } {
        return Err(io::Error::other(
            "Host-MMU fault signals must be unblocked on the execution thread",
        ));
    }
    Ok(())
}

fn verify_process_handlers() -> io::Result<()> {
    let old_segv = OLD_SIGSEGV
        .get()
        .ok_or_else(|| io::Error::other("previous SIGSEGV action is unavailable"))?;
    let old_bus = OLD_SIGBUS
        .get()
        .ok_or_else(|| io::Error::other("previous SIGBUS action is unavailable"))?;
    verify_installed_action(
        libc::SIGSEGV,
        old_segv.sa_flags,
        "query installed SIGSEGV handler",
        "installed SIGSEGV handler was replaced",
    )?;
    verify_installed_action(
        libc::SIGBUS,
        old_bus.sa_flags,
        "query installed SIGBUS handler",
        "installed SIGBUS handler was replaced",
    )
}

fn verify_installed_action(
    signal: libc::c_int,
    previous_flags: libc::c_int,
    query_operation: &'static str,
    replaced_message: &'static str,
) -> io::Result<()> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::handler_query();
    let action = query_action(signal, query_operation).map_err(install_error_to_io)?;
    let required_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
    let restart_matches =
        (action.sa_flags & libc::SA_RESTART != 0) == (previous_flags & libc::SA_RESTART != 0);
    if action.sa_sigaction != host_signal_handler as *const () as libc::sighandler_t
        || action.sa_flags & required_flags != required_flags
        || action.sa_flags & (libc::SA_RESETHAND | libc::SA_NODEFER) != 0
        || !restart_matches
        || !signal_mask_is_empty(&action.sa_mask)
    {
        return Err(io::Error::other(replaced_message));
    }
    Ok(())
}

fn install_error_to_io(error: InstallError) -> io::Error {
    let source = io::Error::from_raw_os_error(error.errno);
    let rollback = error
        .rollback_errno
        .map(|errno| {
            format!(
                "; rollback SIGSEGV failed: {}; process signal ownership quarantined",
                io::Error::from_raw_os_error(errno)
            )
        })
        .unwrap_or_default();
    io::Error::new(
        source.kind(),
        format!("{}: {source}{rollback}", error.operation),
    )
}

fn ensure_alt_stack() -> io::Result<(usize, usize)> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::alt_stack_check();
    ALT_STACK
        .try_with(|slot| {
            let mut slot = slot
                .try_borrow_mut()
                .map_err(|_| io::Error::other("Host-MMU signal stack setup re-entered"))?;
            if slot.is_none() {
                *slot = Some(AltSignalStack::install()?);
            }
            let stack = slot.as_ref().expect("installed above");
            stack.verify()?;
            Ok((stack.start, stack.start + stack.size))
        })
        .map_err(|_| io::Error::other("Host-MMU signal stack TLS is unavailable"))?
}

fn query_alt_stack() -> io::Result<libc::stack_t> {
    let mut current = MaybeUninit::<libc::stack_t>::uninit();
    // SAFETY: null new stack requests a read-only query; success initializes current.
    if unsafe { libc::sigaltstack(ptr::null(), current.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful sigaltstack initialized current.
    Ok(unsafe { current.assume_init() })
}

fn set_alt_stack(stack: &libc::stack_t, _restoring: bool) -> io::Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    if fail_for_test(if _restoring {
        TestFailure::RestoreStack
    } else {
        TestFailure::InstallStack
    }) {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
    // SAFETY: installation names owned mapped storage; restoration names the
    // stack captured at registration and retained by the embedding contract.
    // Caller keeps owned storage on failure.
    if unsafe { libc::sigaltstack(stack, ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn install_process_handlers() -> Result<(), InstallError> {
    let old_segv = query_action(libc::SIGSEGV, "query previous SIGSEGV handler")?;
    let old_bus = query_action(libc::SIGBUS, "query previous SIGBUS handler")?;
    validate_previous_action(
        &old_segv,
        "previous SIGSEGV handler has unsupported signal semantics",
    )?;
    validate_previous_action(
        &old_bus,
        "previous SIGBUS handler has unsupported signal semantics",
    )?;
    let _ = OLD_SIGSEGV.set(old_segv);
    let _ = OLD_SIGBUS.set(old_bus);

    install_action(libc::SIGSEGV, old_segv.sa_flags, "install SIGSEGV handler")?;
    if let Err(mut error) = install_action(libc::SIGBUS, old_bus.sa_flags, "install SIGBUS handler")
    {
        // SAFETY: restore the exact action queried before our partial install.
        #[cfg(any(test, feature = "test-support"))]
        let injected = fail_for_test(TestFailure::RestoreSegv);
        #[cfg(not(any(test, feature = "test-support")))]
        let injected = false;
        if injected {
            error.rollback_errno = Some(libc::EPERM);
        } else if unsafe { libc::sigaction(libc::SIGSEGV, &old_segv, ptr::null_mut()) } != 0 {
            error.rollback_errno = Some(
                io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO),
            );
        }
        return Err(error);
    }
    Ok(())
}

fn query_action(
    signal: libc::c_int,
    operation: &'static str,
) -> Result<libc::sigaction, InstallError> {
    let mut old = MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: a null new action requests a read-only query and old is writable.
    if unsafe { libc::sigaction(signal, ptr::null(), old.as_mut_ptr()) } != 0 {
        return Err(InstallError {
            operation,
            rollback_errno: None,
            errno: io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO),
        });
    }
    // SAFETY: successful sigaction initialized old.
    Ok(unsafe { old.assume_init() })
}

fn validate_previous_action(
    action: &libc::sigaction,
    operation: &'static str,
) -> Result<(), InstallError> {
    if matches!(action.sa_sigaction, libc::SIG_DFL | libc::SIG_IGN) {
        return Ok(());
    }
    if action.sa_flags & (libc::SA_RESETHAND | libc::SA_NODEFER) != 0
        || !signal_mask_is_empty(&action.sa_mask)
    {
        return Err(InstallError {
            operation,
            errno: libc::ENOTSUP,
            rollback_errno: None,
        });
    }
    Ok(())
}

fn signal_mask_is_empty(mask: &libc::sigset_t) -> bool {
    // Linux signal numbers are in the inclusive range 1..=64. glibc reserves
    // 32 and 33, for which sigismember returns EINVAL; those numbers cannot be
    // members of a published mask and are skipped. Only an explicit member
    // result makes the old action incompatible.
    (1..=64).all(|signal| {
        // SAFETY: mask was returned by sigaction and each queried Linux signal
        // number is either supported or a glibc-reserved slot described above.
        unsafe { libc::sigismember(mask, signal) != 1 }
    })
}

fn install_action(
    signal: libc::c_int,
    previous_flags: libc::c_int,
    operation: &'static str,
) -> Result<(), InstallError> {
    #[cfg(test)]
    if signal == libc::SIGBUS && fail_for_test(TestFailure::InstallBus) {
        return Err(InstallError {
            operation,
            errno: libc::EPERM,
            rollback_errno: None,
        });
    }
    // SAFETY: zero is a valid starting representation for sigaction and the
    // mask is initialized immediately below.
    let mut action = unsafe { MaybeUninit::<libc::sigaction>::zeroed().assume_init() };
    action.sa_sigaction = host_signal_handler as *const () as libc::sighandler_t;
    action.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
    if previous_flags & libc::SA_RESTART != 0 {
        action.sa_flags |= libc::SA_RESTART;
    }
    // SAFETY: action owns a valid sigset_t field.
    unsafe {
        libc::sigemptyset(&mut action.sa_mask);
    }
    // SAFETY: action remains live for the call and the old action was already
    // saved before this process-wide handler is published.
    if unsafe { libc::sigaction(signal, &action, ptr::null_mut()) } != 0 {
        Err(InstallError {
            operation,
            rollback_errno: None,
            errno: io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO),
        })
    } else {
        Ok(())
    }
}

extern "C" fn host_signal_handler(
    signal: libc::c_int,
    info: *mut libc::siginfo_t,
    context: *mut libc::c_void,
) {
    // SAFETY: Linux invokes SA_SIGINFO handlers with these pointers valid for
    // the handler duration. We only inspect si_addr and x86-64 REG_RIP.
    let handled = unsafe { recover_static_scalar_access(signal, info, context) }
        || unsafe { recover_registered_access(signal, info, context) };
    if !handled {
        // SAFETY: forwarding obeys the exact ABI selected by the saved flags.
        unsafe { forward_to_previous(signal, info, context) };
    }
}

#[inline]
fn static_fault_site(rip: usize) -> Option<StaticFaultSite> {
    let region_start = &raw const txplane_host_mmu_scalar_region_start as usize;
    let region_end = &raw const txplane_host_mmu_scalar_region_end as usize;
    if rip < region_start || rip >= region_end {
        return None;
    }
    [
        StaticFaultSite {
            fault_pc: &raw const txplane_host_mmu_read_u8_fault as usize,
            site: RawFaultSite::Read8,
        },
        StaticFaultSite {
            fault_pc: &raw const txplane_host_mmu_write_u8_fault as usize,
            site: RawFaultSite::Write8,
        },
        StaticFaultSite {
            fault_pc: &raw const txplane_host_mmu_read_u16_fault as usize,
            site: RawFaultSite::Read16,
        },
        StaticFaultSite {
            fault_pc: &raw const txplane_host_mmu_write_u16_fault as usize,
            site: RawFaultSite::Write16,
        },
        StaticFaultSite {
            fault_pc: &raw const txplane_host_mmu_read_u32_fault as usize,
            site: RawFaultSite::Read32,
        },
        StaticFaultSite {
            fault_pc: &raw const txplane_host_mmu_write_u32_fault as usize,
            site: RawFaultSite::Write32,
        },
    ]
    .into_iter()
    .find(|site| site.fault_pc == rip)
}

/// Recover a fault from the scope-bound scalar path without consulting or
/// mutating the legacy per-access record. Only fixed-size POD TLS and ucontext
/// registers are touched in this async signal context.
unsafe fn recover_static_scalar_access(
    signal: libc::c_int,
    info: *mut libc::siginfo_t,
    context: *mut libc::c_void,
) -> bool {
    if !matches!(signal, libc::SIGSEGV | libc::SIGBUS) || info.is_null() || context.is_null() {
        return false;
    }
    // SAFETY: Linux supplied non-null SA_SIGINFO data, checked above.
    let fault_code = unsafe { (*info).si_code };
    if !supported_fault_source(signal, fault_code) {
        return false;
    }
    // SAFETY: target is fixed to Linux/x86-64 and context is non-null.
    let ucontext = unsafe { &mut *context.cast::<libc::ucontext_t>() };
    let rip = ucontext.uc_mcontext.gregs[libc::REG_RIP as usize] as usize;
    let Some(site) = static_fault_site(rip) else {
        return false;
    };
    let access_address = ucontext.uc_mcontext.gregs[libc::REG_RDI as usize] as usize;
    let Some(access_end) = access_address.checked_add(site.site.width()) else {
        return false;
    };
    // SAFETY: Linux supplied non-null siginfo, checked above.
    let fault_address = unsafe { (*info).si_addr() as usize };
    if !(access_address..access_end).contains(&fault_address) {
        return false;
    }
    let stack_marker = 0u8;
    let handler_stack_address = &stack_marker as *const u8 as usize;

    let owned = THREAD_REJECTED
        .try_with(Cell::get)
        .is_ok_and(|value| !value)
        && (THREAD_LEASES
            .try_with(Cell::get)
            .is_ok_and(|count| count != 0)
            || EXPLICIT_THREAD_OWNER.try_with(Cell::get).unwrap_or(false));
    let legacy_idle = ACCESS.try_with(|slot| !slot.get().active).unwrap_or(false)
        && MAPPING_CONTEXT
            .try_with(|slot| slot.get().is_none())
            .unwrap_or(false);
    if !owned || !legacy_idle {
        return false;
    }
    let Some(scope) = STATIC_ACCESS_SCOPE.try_with(Cell::get).ok() else {
        return false;
    };
    let Some(session) = VERIFIED_SIGNAL_SESSION.try_with(Cell::get).ok().flatten() else {
        return false;
    };
    if !scope.active
        || scope.signal_session_generation == 0
        || scope.signal_session_generation != session.generation
        || scope.alt_stack_start != session.alt_stack_start
        || scope.alt_stack_end != session.alt_stack_end
        || handler_stack_address < scope.alt_stack_start
        || handler_stack_address >= scope.alt_stack_end
        || !scope.contains(access_address, site.site.width(), site.site.is_write())
    {
        return false;
    }

    RAW_FAULT
        .try_with(|slot| {
            let current = slot.get();
            if current.ready || current.handling {
                return false;
            }
            // Publish handling first so SIGSEGV/SIGBUS cross-reentry cannot
            // consume a partially populated record. Publish ready last.
            slot.set(RawFaultRecord {
                handling: true,
                ..RawFaultRecord::EMPTY
            });
            slot.set(RawFaultRecord {
                ready: true,
                handling: true,
                signal,
                si_code: fault_code,
                fault_address,
                fault_pc: site.fault_pc,
                access_address,
                fault_site: site.site,
            });
            let recovery_pc = if site.site.is_write() {
                &raw const txplane_host_mmu_raw_fault_return as usize
            } else {
                &raw const txplane_host_mmu_read_fault_return as usize
            };
            ucontext.uc_mcontext.gregs[libc::REG_RIP as usize] = recovery_pc as libc::greg_t;
            true
        })
        .unwrap_or(false)
}

unsafe fn recover_registered_access(
    signal: libc::c_int,
    info: *mut libc::siginfo_t,
    context: *mut libc::c_void,
) -> bool {
    if !matches!(signal, libc::SIGSEGV | libc::SIGBUS) || info.is_null() || context.is_null() {
        return false;
    }
    // A matching shim PC and address alone are insufficient authority to
    // consume a process signal. Only synchronous Linux faults produced by a
    // memory reference may enter the Host-MMU recovery path. In particular,
    // SI_USER/SI_TKILL and every unknown code must continue through the saved
    // process handler: turning an externally injected signal into a Guest
    // trap would forge a Host access result.
    //
    // SEGV_MAPERR is accepted as a recovered Host fault, not as a page
    // permission denial. A published D/F alias should normally fault with
    // SEGV_ACCERR; MAPERR indicates that its host mapping disappeared or was
    // otherwise corrupted and is classified later as HostFault. Truncated
    // file-backed canonical storage commonly reports BUS_ADRERR. The other
    // listed BUS sources are synchronous memory-reference failures as well;
    // they retain their HostFault classification after recovery.
    let fault_code = unsafe { (*info).si_code };
    if !supported_fault_source(signal, fault_code) {
        return false;
    }
    // SAFETY: checked non-null above; Linux supplies the matching structures.
    let fault_address = unsafe { (*info).si_addr() as usize };
    // SAFETY: checked non-null and target is fixed to Linux/x86-64.
    let ucontext = unsafe { &mut *context.cast::<libc::ucontext_t>() };
    let rip = ucontext.uc_mcontext.gregs[libc::REG_RIP as usize] as usize;
    let stack_marker = 0u8;
    let handler_stack_address = &stack_marker as *const u8 as usize;

    ACCESS
        .try_with(|cell| {
            let mut record = cell.get();
            if !record.active
                || record.handling
                || rip != record.fault_pc
                || fault_address < record.address_start
                || fault_address >= record.address_end
                || handler_stack_address < record.alt_stack_start
                || handler_stack_address >= record.alt_stack_end
            {
                return false;
            }
            record.active = false;
            record.handling = true;
            record.faulted = true;
            record.fault_signal = signal;
            // SAFETY: Linux supplied non-null siginfo, checked above. Fixed
            // integer copies only; no allocation or permission lookup here.
            record.fault_code = fault_code;
            record.fault_address = fault_address;
            cell.set(record);
            ucontext.uc_mcontext.gregs[libc::REG_RIP as usize] = record.recovery_pc as libc::greg_t;
            true
        })
        .unwrap_or(false)
}

#[inline]
fn supported_fault_source(signal: libc::c_int, si_code: libc::c_int) -> bool {
    match signal {
        libc::SIGSEGV => matches!(si_code, LINUX_SEGV_MAPERR | LINUX_SEGV_ACCERR),
        libc::SIGBUS => matches!(
            si_code,
            libc::BUS_ADRALN | libc::BUS_ADRERR | libc::BUS_OBJERR
        ),
        _ => false,
    }
}

unsafe fn forward_to_previous(
    signal: libc::c_int,
    info: *mut libc::siginfo_t,
    context: *mut libc::c_void,
) {
    let previous = match signal {
        libc::SIGSEGV => OLD_SIGSEGV.get(),
        libc::SIGBUS => OLD_SIGBUS.get(),
        _ => None,
    };
    let handler = previous.map_or(libc::SIG_DFL, |action| action.sa_sigaction);
    if handler == libc::SIG_IGN {
        return;
    }
    if handler == libc::SIG_DFL {
        // SAFETY: reset and raise are async-signal-safe. The current signal is
        // blocked until this handler returns; _exit is the terminal fallback.
        unsafe {
            libc::signal(signal, libc::SIG_DFL);
            libc::raise(signal);
            libc::_exit(128 + signal);
        }
    }

    let Some(previous) = previous else {
        // No allocation or panic is permitted in the signal path. If handler
        // publication was externally corrupted, terminate with the original
        // signal rather than manufacturing a recoverable Host access.
        unsafe {
            libc::signal(signal, libc::SIG_DFL);
            libc::raise(signal);
            libc::_exit(128 + signal);
        }
    };
    if previous.sa_flags & libc::SA_SIGINFO != 0 {
        // SAFETY: SA_SIGINFO selects the three-argument POSIX handler ABI.
        let function: unsafe extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void) =
            unsafe { std::mem::transmute(handler) };
        unsafe { function(signal, info, context) };
    } else {
        // SAFETY: without SA_SIGINFO, POSIX uses the one-argument handler ABI.
        let function: unsafe extern "C" fn(libc::c_int) = unsafe { std::mem::transmute(handler) };
        unsafe { function(signal) };
    }
}

// Explicit opt-in release microprofile; never compiled into product binaries.
#[cfg(test)]
#[path = "signal_perf_a3.rs"]
mod perf_a3;

#[cfg(test)]
mod lifecycle_tests {
    use super::*;

    #[test]
    fn static_envelope_preserves_data_fetch_permissions_and_boundaries() {
        for (data_start, fetch_start) in [(0x1000, 0x3000), (0x3000, 0x1000)] {
            let scope = StaticAccessScope {
                data_start,
                data_end: data_start + 0x1000,
                fetch_start,
                fetch_end: fetch_start + 0x1000,
                ..StaticAccessScope::EMPTY
            };
            for width in [1, 2, 4] {
                for address in [data_start, data_start + 0x1000 - width] {
                    assert!(scope.contains(address, width, false));
                    assert!(scope.contains(address, width, true));
                }
                for address in [fetch_start, fetch_start + 0x1000 - width] {
                    assert!(scope.contains(address, width, false));
                    assert!(!scope.contains(address, width, true));
                }
                for address in [data_start - width, fetch_start - width, 0x2000, 0x4000] {
                    assert!(!scope.contains(address, width, false));
                    assert!(!scope.contains(address, width, true));
                }
                assert!(!scope.contains(usize::MAX, width, false));
                assert!(!scope.contains(usize::MAX, width, true));
            }
            for start in [data_start, fetch_start] {
                assert!(!scope.contains(start + 0xfff, 2, false));
                assert!(!scope.contains(start + 0xffe, 4, false));
                assert!(!scope.contains(start + 0xfff, 2, true));
            }
        }
        let overlapping = StaticAccessScope {
            data_start: 0x1000,
            data_end: 0x2000,
            fetch_start: 0x1800,
            fetch_end: 0x2800,
            ..StaticAccessScope::EMPTY
        };
        assert!(overlapping.contains(0x1900, 4, false));
        assert!(overlapping.contains(0x1900, 4, true));
        assert!(overlapping.contains(0x1ffe, 4, false));
        assert!(!overlapping.contains(0x1ffe, 4, true));
        // Membership requires a single envelope to contain the entire access,
        // even when the union of the two envelopes has no gap.
        assert!(!overlapping.contains(0x1000, 0x1800, false));
        assert!(!StaticAccessScope::EMPTY.contains(0, 1, false));
    }

    #[test]
    fn p4_success_does_not_consume_pending_fault_evidence() {
        let record = RawFaultRecord {
            ready: true,
            handling: true,
            signal: libc::SIGSEGV,
            si_code: LINUX_SEGV_ACCERR,
            fault_address: 0x1234,
            access_address: 0x1234,
            fault_pc: 0x5678,
            fault_site: RawFaultSite::Write32,
        };
        RAW_FAULT.with(|slot| slot.set(record));
        finish_static_scalar(0).unwrap();
        assert!(RAW_FAULT.with(|slot| slot.get().ready));
        let error = finish_static_scalar(1).unwrap_err();
        let raw = error
            .get_ref()
            .unwrap()
            .downcast_ref::<RawMappingFault>()
            .unwrap();
        assert_eq!(raw.fault_address, record.fault_address);
        assert_eq!(raw.access_address, record.access_address);
        assert_eq!(raw.fault_pc, record.fault_pc);
        assert_eq!(raw.fault_site, RawFaultSite::Write32);
        assert_eq!(raw.signal, libc::SIGSEGV);
        assert_eq!(raw.si_code, LINUX_SEGV_ACCERR);
        assert!(!RAW_FAULT.with(|slot| slot.get().ready));
        // A consumed record cannot authorize a second fault recovery.
        assert!(
            finish_static_scalar(1)
                .unwrap_err()
                .to_string()
                .contains("inconsistent")
        );
    }

    #[test]
    fn p4_fault_completion_rejects_invalid_status_and_incomplete_records() {
        for (status, ready, handling) in [
            (2, true, true),
            (-1, true, true),
            (1, false, true),
            (1, true, false),
            (1, false, false),
        ] {
            RAW_FAULT.with(|slot| {
                slot.set(RawFaultRecord {
                    ready,
                    handling,
                    ..RawFaultRecord::EMPTY
                })
            });
            let error = finish_static_scalar(status).unwrap_err();
            assert!(error.to_string().contains("inconsistent"));
            assert!(
                error
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<RawMappingFault>()
                    .is_none()
            );
            assert!(!RAW_FAULT.with(|slot| slot.get().ready));
        }
        finish_static_scalar(0).unwrap();
    }

    #[test]
    fn supported_fault_sources_are_only_synchronous_memory_faults() {
        for (signal, code) in [
            (libc::SIGSEGV, LINUX_SEGV_MAPERR),
            (libc::SIGSEGV, LINUX_SEGV_ACCERR),
            (libc::SIGBUS, libc::BUS_ADRALN),
            (libc::SIGBUS, libc::BUS_ADRERR),
            (libc::SIGBUS, libc::BUS_OBJERR),
        ] {
            assert!(supported_fault_source(signal, code), "{signal}/{code}");
        }
        for (signal, code) in [
            (libc::SIGSEGV, libc::SI_USER),
            (libc::SIGBUS, libc::SI_TKILL),
            (libc::SIGILL, LINUX_SEGV_ACCERR),
        ] {
            assert!(!supported_fault_source(signal, code), "{signal}/{code}");
        }
    }

    #[test]
    fn static_scalar_symbols_preserve_the_controlled_region_and_anchor_abi() {
        let sites = [
            (
                txplane_host_mmu_read_u8 as *const () as usize,
                &raw const txplane_host_mmu_read_u8_fault as usize,
                RawFaultSite::Read8,
            ),
            (
                txplane_host_mmu_write_u8 as *const () as usize,
                &raw const txplane_host_mmu_write_u8_fault as usize,
                RawFaultSite::Write8,
            ),
            (
                txplane_host_mmu_read_u16 as *const () as usize,
                &raw const txplane_host_mmu_read_u16_fault as usize,
                RawFaultSite::Read16,
            ),
            (
                txplane_host_mmu_write_u16 as *const () as usize,
                &raw const txplane_host_mmu_write_u16_fault as usize,
                RawFaultSite::Write16,
            ),
            (
                txplane_host_mmu_read_u32 as *const () as usize,
                &raw const txplane_host_mmu_read_u32_fault as usize,
                RawFaultSite::Read32,
            ),
            (
                txplane_host_mmu_write_u32 as *const () as usize,
                &raw const txplane_host_mmu_write_u32_fault as usize,
                RawFaultSite::Write32,
            ),
        ];
        let region_start = &raw const txplane_host_mmu_scalar_region_start as usize;
        let region_end = &raw const txplane_host_mmu_scalar_region_end as usize;
        assert!(region_start < region_end);
        for (entry, fault_pc, expected) in sites {
            // Every shim begins with the same two-byte `xor eax,eax` and has
            // no prologue, so RDI and the caller's return address are intact
            // at the fault instruction and at the common `ret` anchor.
            assert_eq!(fault_pc, entry + 2);
            assert!((region_start..region_end).contains(&fault_pc));
            assert_eq!(
                static_fault_site(fault_pc).map(|site| site.site),
                Some(expected)
            );
        }
        let anchor = &raw const txplane_host_mmu_raw_fault_return as usize;
        let read_anchor = &raw const txplane_host_mmu_read_fault_return as usize;
        assert!(sites.iter().all(|(_, fault_pc, _)| *fault_pc != anchor));
        assert!(
            sites
                .iter()
                .all(|(_, fault_pc, _)| *fault_pc != read_anchor)
        );
        // SAFETY: the global assembly defines a six-byte function containing
        // exactly `mov eax,1; ret`; this test is the ABI lock for that symbol.
        let bytes = unsafe { std::slice::from_raw_parts(anchor as *const u8, 6) };
        assert_eq!(bytes, [0xB8, 1, 0, 0, 0, 0xC3]);
        // `movabs rax, 1<<32; ret`: high 32 bits carry read status while the
        // successful ABI reserves them as zero and returns the value in EAX.
        let read_bytes = unsafe { std::slice::from_raw_parts(read_anchor as *const u8, 11) };
        assert_eq!(read_bytes, [0x48, 0xB8, 0, 0, 0, 0, 1, 0, 0, 0, 0xC3]);
    }

    fn child(name: &str) -> bool {
        const FLAG: &str = "TXPLANE_HOST_SIGNAL_LIFECYCLE_CHILD";
        if std::env::var(FLAG).as_deref() == Ok(name) {
            return true;
        }
        let test =
            format!("core::host_mmu::platform::linux_x86_64::signal::lifecycle_tests::{name}");
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test, "--nocapture"])
            .env(FLAG, name)
            .status()
            .unwrap();
        assert!(status.success(), "{test} failed: {status:?}");
        false
    }

    fn wait_for_registered_barrier_waiter(barrier: &Arc<MappingBarrier>) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while barrier.waiter_count_for_test() == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "barrier waiter did not register before timeout"
            );
            std::thread::yield_now();
        }
    }

    fn inject(point: TestFailure, count: u32) {
        TEST_FAILURES.with(|slot| {
            let mut values = slot.get();
            values[point as usize] = count;
            slot.set(values);
        });
    }

    fn assert_stack(expected: libc::stack_t) {
        let actual = query_alt_stack().unwrap();
        assert_eq!(actual.ss_flags, expected.ss_flags);
        if expected.ss_flags != libc::SS_DISABLE {
            assert_eq!(actual.ss_sp, expected.ss_sp);
            assert_eq!(actual.ss_size, expected.ss_size);
        }
    }

    fn stack_identity() -> libc::stack_t {
        ALT_STACK.with(|slot| {
            let slot = slot.borrow();
            let stack = slot.as_ref().unwrap();
            libc::stack_t {
                ss_sp: stack.start as *mut libc::c_void,
                ss_flags: 0,
                ss_size: stack.size,
            }
        })
    }

    fn reset_access_counts() {
        TEST_ACCESS_WIDTHS.with(|slot| slot.set([0; 3]));
        TEST_RUNTIME_CHECKS.with(|slot| slot.set(0));
        TEST_STATIC_SCOPE_VALIDATIONS.with(|slot| slot.set(0));
    }

    fn c1a_guard() -> ArmedAccess {
        // These lifecycle-only cases never call a shim at this placeholder
        // address. Real mapping accesses/faults are covered below and by the
        // short_access tests. Own the lease so both success/error drops test it.
        ArmedAccess::new(
            0x1000,
            1,
            &raw const txplane_host_mmu_read_u8_fault as usize,
            &raw const txplane_host_mmu_read_u8_recover as usize,
        )
        .unwrap()
    }

    fn c1a_assert_idle() {
        ACCESS.with(|slot| {
            let record = slot.get();
            assert!(!record.active && !record.handling && !record.faulted);
            assert_eq!(record.sequence, 0);
            assert_eq!(record.address_start, 0);
            assert!(record.mapping_context.is_none());
        });
        assert_eq!(ACCESS_LEASE_DEPTH.with(Cell::get), 0);
        // A leaked read lease would reject a same-thread writer here.
        drop(begin_mapping_change().unwrap());
    }

    #[test]
    fn c1a_unfinished_and_unwinding_guards_disarm_and_release_lease() {
        if !child("c1a_unfinished_and_unwinding_guards_disarm_and_release_lease") {
            return;
        }
        register_current_thread().unwrap();
        let guard = c1a_guard();
        assert!(ACCESS.with(|slot| slot.get().active));
        drop(guard);
        c1a_assert_idle();
        let result = std::panic::catch_unwind(|| {
            let _guard = c1a_guard();
            panic!("C1a unfinished access unwind");
        });
        assert!(result.is_err());
        c1a_assert_idle();
        unregister_current_thread().unwrap();
    }

    #[test]
    fn c1a_finish_success_and_invalid_records_clear_and_release_lease() {
        if !child("c1a_finish_success_and_invalid_records_clear_and_release_lease") {
            return;
        }
        register_current_thread().unwrap();
        c1a_guard().finish(0).unwrap();
        c1a_assert_idle();
        let guard = c1a_guard();
        ACCESS.with(|slot| {
            let mut record = slot.get();
            record.sequence += 1;
            slot.set(record);
        });
        assert!(
            guard
                .finish(0)
                .unwrap_err()
                .to_string()
                .contains("sequence mismatch")
        );
        c1a_assert_idle();
        assert!(
            c1a_guard()
                .finish(1)
                .unwrap_err()
                .to_string()
                .contains("inconsistent shim/fault")
        );
        c1a_assert_idle();
        unregister_current_thread().unwrap();
    }

    #[test]
    fn c1a_nested_rejection_preserves_outer_record_and_lease() {
        if !child("c1a_nested_rejection_preserves_outer_record_and_lease") {
            return;
        }
        register_current_thread().unwrap();
        let outer = c1a_guard();
        let sequence = outer.sequence;
        let rejected = ArmedAccess::new(0x2000, 1, 1, 2);
        assert!(rejected.is_err());
        assert_eq!(ACCESS_LEASE_DEPTH.with(Cell::get), 1);
        assert_eq!(ACCESS.with(|slot| slot.get().sequence), sequence);
        assert!(ACCESS.with(|slot| slot.get().active));
        drop(outer);
        c1a_assert_idle();
        unregister_current_thread().unwrap();
    }

    #[test]
    fn c1a_recovered_fault_keeps_full_record_after_disarm() {
        if !child("c1a_recovered_fault_keeps_full_record_after_disarm") {
            return;
        }
        register_current_thread().unwrap();
        let mut window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let address = window.checked_address(0, HOST_PAGE_SIZE).unwrap();
        // A real PROT_NONE access, not a synthetic fault flag or precheck.
        let error = guarded_read_byte(address).unwrap_err();
        let fault = error
            .get_ref()
            .unwrap()
            .downcast_ref::<RecoveredHostFault>()
            .unwrap();
        assert_eq!(fault.signal, libc::SIGSEGV);
        assert_eq!(fault.si_code, LINUX_SEGV_ACCERR);
        assert_eq!(fault.fault_address, address);
        assert_eq!(fault.access_start, address);
        assert_eq!(fault.access_end, address + 1);
        assert_eq!(
            fault.fault_pc,
            &raw const txplane_host_mmu_read_u8_fault as usize
        );
        assert_eq!(
            fault.recovery_pc,
            &raw const txplane_host_mmu_read_u8_recover as usize
        );
        assert_ne!(fault.sequence, 0);
        assert!(fault.context.is_none());
        c1a_assert_idle();
        window.close().unwrap();
        unregister_current_thread().unwrap();
    }

    #[test]
    fn c1b_finish_state_matrix_preserves_priority_and_complete_disarm() {
        if !child("c1b_finish_state_matrix_preserves_priority_and_complete_disarm") {
            return;
        }
        register_current_thread().unwrap();
        let mut cases = 0;
        for matching_sequence in [false, true] {
            for status in [-1, 0, 1] {
                for faulted in [false, true] {
                    for handling in [false, true] {
                        for active in [false, true] {
                            // Synthetic states isolate finish's existing decision
                            // table; real shim faults are exercised separately.
                            let guard = c1a_guard();
                            ACCESS.with(|slot| {
                                let mut record = slot.get();
                                if !matching_sequence {
                                    record.sequence += 1;
                                }
                                record.active = active;
                                record.faulted = faulted;
                                record.handling = handling;
                                record.fault_signal = libc::SIGBUS;
                                record.fault_code = libc::BUS_ADRERR;
                                record.fault_address = 0x1000;
                                slot.set(record);
                            });
                            let result = guard.finish(status);
                            if !matching_sequence {
                                assert!(
                                    result
                                        .unwrap_err()
                                        .to_string()
                                        .contains("sequence mismatch")
                                );
                            } else if status == 0 && !faulted {
                                result.unwrap();
                            } else if status != 0 && faulted && handling {
                                let error = result.unwrap_err();
                                let scene = error
                                    .get_ref()
                                    .unwrap()
                                    .downcast_ref::<RecoveredHostFault>()
                                    .unwrap();
                                assert_eq!(scene.signal, libc::SIGBUS);
                                assert_eq!(scene.si_code, libc::BUS_ADRERR);
                                assert_eq!(scene.fault_address, 0x1000);
                            } else {
                                assert!(
                                    result
                                        .unwrap_err()
                                        .to_string()
                                        .contains("inconsistent shim/fault")
                                );
                            }
                            c1a_assert_idle();
                            ACCESS.with(|slot| {
                                let record = slot.get();
                                assert_eq!((record.fault_signal, record.fault_code), (0, 0));
                                assert_eq!(record.fault_address, 0);
                                assert_eq!(record.address_end, 0);
                                assert_eq!((record.fault_pc, record.recovery_pc), (0, 0));
                                assert_eq!((record.alt_stack_start, record.alt_stack_end), (0, 0));
                            });
                            cases += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(cases, 48);
        unregister_current_thread().unwrap();
    }

    #[test]
    fn c1b_real_fault_preserves_nonempty_mapping_context_after_disarm() {
        if !child("c1b_real_fault_preserves_nonempty_mapping_context_after_disarm") {
            return;
        }
        register_current_thread().unwrap();
        let mut window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let address = window.checked_address(0, HOST_PAGE_SIZE).unwrap();
        let context = MappingFaultContext {
            publication_id: 17,
            window_id: address,
            access_kind: super::super::MappingAccessKind::InstructionFetch,
            source_guest_pc: 0x2000,
            target_guest_address: 0x3000,
            width: 1,
            view_id: 3,
            view_epoch: 19,
            canonical_generation: 23,
        };
        let error = with_mapping_fault_context(context, || guarded_read_byte(address))
            .unwrap()
            .unwrap_err();
        let scene = error
            .get_ref()
            .unwrap()
            .downcast_ref::<RecoveredHostFault>()
            .unwrap();
        let sequence = ACCESS_SEQUENCE.with(Cell::get);
        assert_ne!(sequence, 0);
        assert_eq!(
            *scene,
            RecoveredHostFault {
                signal: libc::SIGSEGV,
                si_code: LINUX_SEGV_ACCERR,
                fault_address: address,
                fault_pc: &raw const txplane_host_mmu_read_u8_fault as usize,
                recovery_pc: &raw const txplane_host_mmu_read_u8_recover as usize,
                access_start: address,
                access_end: address + 1,
                sequence,
                context: Some(context),
            }
        );
        c1a_assert_idle();
        assert!(MAPPING_CONTEXT.with(Cell::get).is_none());
        window.close().unwrap();
        unregister_current_thread().unwrap();
    }

    #[test]
    fn checked_access_rejects_unregistered_or_cross_thread_callers_before_deref() {
        if !child("checked_access_rejects_unregistered_or_cross_thread_callers_before_deref") {
            return;
        }
        let value = 0xA5u8;
        let address = &value as *const u8 as usize;
        let mut output = [0xCC];
        let error = copy_from_mapping(address, &mut output).unwrap_err();
        assert!(error.to_string().contains("no registered owner"), "{error}");
        assert_eq!(output, [0xCC]);

        register_current_thread().unwrap();
        let from_other_thread = std::thread::spawn(move || {
            let mut output = [0xCC];
            let error = copy_from_mapping(address, &mut output).unwrap_err();
            (error.to_string(), output)
        })
        .join()
        .unwrap();
        assert!(from_other_thread.0.contains("no registered owner"));
        assert_eq!(from_other_thread.1, [0xCC]);
        unregister_current_thread().unwrap();
    }

    #[test]
    fn host_callback_boundaries_revalidate_after_ok_error_and_unwind() {
        if !child("host_callback_boundaries_revalidate_after_ok_error_and_unwind") {
            return;
        }
        register_current_thread().unwrap();
        let value = 0xA5u8;
        let address = &value as *const u8 as usize;
        let mut output = [0u8];

        let callback_ok = || -> Result<(), ()> {
            let _boundary = crate::core::host_mmu::HostCallbackBoundary::enter();
            Ok(())
        };
        reset_access_counts();
        callback_ok().unwrap();
        copy_from_mapping(address, &mut output).unwrap();
        assert_eq!(output, [value]);
        assert_eq!(TEST_RUNTIME_CHECKS.with(Cell::get), 1);

        let callback_error = || -> Result<(), ()> {
            let _boundary = crate::core::host_mmu::HostCallbackBoundary::enter();
            Err(())
        };
        reset_access_counts();
        assert_eq!(callback_error(), Err(()));
        copy_from_mapping(address, &mut output).unwrap();
        assert_eq!(output, [value]);
        assert_eq!(TEST_RUNTIME_CHECKS.with(Cell::get), 1);

        reset_access_counts();
        let unwound = std::panic::catch_unwind(|| {
            let _boundary = crate::core::host_mmu::HostCallbackBoundary::enter();
            panic!("untrusted callback unwind");
        });
        assert!(unwound.is_err());
        copy_from_mapping(address, &mut output).unwrap();
        assert_eq!(output, [value]);
        assert_eq!(TEST_RUNTIME_CHECKS.with(Cell::get), 1);
        unregister_current_thread().unwrap();
    }

    #[test]
    fn short_access_scalar_widths_reuse_verified_session_within_a_segment() {
        if !child("short_access_scalar_widths_reuse_verified_session_within_a_segment") {
            return;
        }
        register_current_thread().unwrap();
        let mut window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let address = window.checked_address(0, HOST_PAGE_SIZE).unwrap();
        super::super::protect(address, HOST_PAGE_SIZE, HostPageProtection::ReadWrite).unwrap();
        // The mapping mutation deliberately invalidated the session. Revalidate
        // at the controlled boundary, then prove the scalar copies do not
        // repeat OS handler/mask/stack queries inside the segment.
        revalidate_thread_lease().unwrap();
        for (offset, width, expected) in [(9, 1, [2, 0, 0]), (10, 2, [0, 2, 0]), (12, 4, [0, 0, 2])]
        {
            let input = [0x12, 0x80, 0xEF, 0xA5];
            let mut output = [0u8; 4];
            reset_access_counts();
            copy_to_mapping(address + offset, &input[..width]).unwrap();
            copy_from_mapping(address + offset, &mut output[..width]).unwrap();
            assert_eq!(&output[..width], &input[..width]);
            assert_eq!(TEST_ACCESS_WIDTHS.with(Cell::get), expected);
            assert_eq!(TEST_RUNTIME_CHECKS.with(Cell::get), 0);
            assert!(!ACCESS.with(|slot| slot.get().active));
            assert_eq!(ACCESS_LEASE_DEPTH.with(Cell::get), 0);
        }
        window.close().unwrap();
        unregister_current_thread().unwrap();
    }

    #[test]
    fn bound_scalar_fast_path_preserves_widths_and_fault_recovery() {
        if !child("bound_scalar_fast_path_preserves_widths_and_fault_recovery") {
            return;
        }
        register_current_thread().unwrap();
        let mut window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let address = window.checked_address(0, HOST_PAGE_SIZE).unwrap();
        super::super::protect(address, HOST_PAGE_SIZE, HostPageProtection::ReadWrite).unwrap();
        revalidate_thread_lease().unwrap();

        reset_access_counts();
        write_scalar_to_mapping(address + 1, &[0xA5]).unwrap();
        write_scalar_to_mapping(address + 2, &[0x34, 0x12]).unwrap();
        write_scalar_to_mapping(address + 4, &[0x78, 0x56, 0x34, 0x12]).unwrap();
        assert_eq!(read_scalar_from_mapping::<1>(address + 1).unwrap(), [0xA5]);
        assert_eq!(
            read_scalar_from_mapping::<2>(address + 2).unwrap(),
            [0x34, 0x12]
        );
        assert_eq!(
            read_scalar_from_mapping::<4>(address + 4).unwrap(),
            [0x78, 0x56, 0x34, 0x12]
        );
        assert_eq!(TEST_ACCESS_WIDTHS.with(Cell::get), [2, 2, 2]);
        assert_eq!(TEST_RUNTIME_CHECKS.with(Cell::get), 0);

        assert!(read_scalar_from_mapping::<3>(address).is_err());
        assert!(write_scalar_to_mapping(address + 1, &[0; 2]).is_err());
        super::super::protect(address, HOST_PAGE_SIZE, HostPageProtection::None).unwrap();
        let error = read_scalar_from_mapping::<4>(address + 4).unwrap_err();
        assert!(error.to_string().contains("SIGSEGV"), "{error}");
        assert!(!ACCESS.with(|slot| slot.get().active));
        assert_eq!(ACCESS_LEASE_DEPTH.with(Cell::get), 0);

        window.close().unwrap();
        unregister_current_thread().unwrap();
    }

    #[test]
    fn static_bound_scalar_requires_the_lexical_instruction_scope() {
        if !child("static_bound_scalar_requires_the_lexical_instruction_scope") {
            return;
        }
        register_current_thread().unwrap();
        let mut window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let address = window.checked_address(0, HOST_PAGE_SIZE).unwrap();
        super::super::protect(address, HOST_PAGE_SIZE, HostPageProtection::ReadWrite).unwrap();
        revalidate_thread_lease().unwrap();
        let barrier = global_mapping_barrier();
        assert!(write_bound_scalar_to_mapping(address, &[0x78, 0x56, 0x34, 0x12]).is_err());

        let scope = begin_execution_access_scope_for_windows(
            Arc::clone(&barrier),
            (address, address + HOST_PAGE_SIZE),
            (address, address + HOST_PAGE_SIZE),
        )
        .unwrap();
        write_bound_scalar_to_mapping(address, &[0x78, 0x56, 0x34, 0x12]).unwrap();
        assert_eq!(
            read_bound_scalar_from_mapping::<4>(address).unwrap(),
            [0x78, 0x56, 0x34, 0x12]
        );
        assert!(MAPPING_CONTEXT.with(|slot| slot.get().is_none()));
        assert!(!ACCESS.with(|slot| slot.get().active));
        drop(scope);
        assert_eq!(ACCESS_LEASE_DEPTH.with(Cell::get), 0);

        window.close().unwrap();
        unregister_current_thread().unwrap();
    }

    #[test]
    fn lexical_scope_scalar_skips_user_gate_but_preserves_fault_recovery() {
        if !child("lexical_scope_scalar_skips_user_gate_but_preserves_fault_recovery") {
            return;
        }
        register_current_thread().unwrap();
        let mut window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let address = window.checked_address(0, HOST_PAGE_SIZE).unwrap();
        super::super::protect(address, HOST_PAGE_SIZE, HostPageProtection::ReadWrite).unwrap();
        revalidate_thread_lease().unwrap();
        let barrier = global_mapping_barrier();

        reset_access_counts();
        {
            let scope = begin_execution_access_scope_for_windows(
                Arc::clone(&barrier),
                (address, address + HOST_PAGE_SIZE),
                (address, address + HOST_PAGE_SIZE),
            )
            .unwrap();
            scope
                .write_bound_scalar(address + 4, &[0x78, 0x56, 0x34, 0x12])
                .unwrap();
            assert_eq!(
                scope.read_bound_scalar::<4>(address + 4).unwrap(),
                [0x78, 0x56, 0x34, 0x12]
            );
            assert_eq!(TEST_STATIC_SCOPE_VALIDATIONS.with(Cell::get), 0);
        }

        super::super::protect(address, HOST_PAGE_SIZE, HostPageProtection::None).unwrap();
        {
            let scope = begin_execution_access_scope_for_windows(
                barrier,
                (address, address + HOST_PAGE_SIZE),
                (address, address + HOST_PAGE_SIZE),
            )
            .unwrap();
            let error = scope.read_bound_scalar::<4>(address + 4).unwrap_err();
            assert!(error.to_string().contains("SIGSEGV"), "{error}");
            assert_eq!(TEST_STATIC_SCOPE_VALIDATIONS.with(Cell::get), 0);
            assert!(!RAW_FAULT.with(|slot| slot.get().ready));
        }

        assert!(read_bound_scalar_from_mapping::<4>(address + 4).is_err());
        assert_eq!(TEST_STATIC_SCOPE_VALIDATIONS.with(Cell::get), 1);
        window.close().unwrap();
        unregister_current_thread().unwrap();
    }

    #[test]
    fn scope_interval_rejects_environment_changes_and_releases_reader_on_unwind() {
        if !child("scope_interval_rejects_environment_changes_and_releases_reader_on_unwind") {
            return;
        }
        register_current_thread().unwrap();
        let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let address = window.checked_address(0, HOST_PAGE_SIZE).unwrap();
        let barrier = new_mapping_barrier();
        let range = (address, address + HOST_PAGE_SIZE);
        let generation = VERIFIED_SIGNAL_SESSION.with(|s| s.get().unwrap().generation);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _scope =
                begin_execution_access_scope_for_windows(Arc::clone(&barrier), range, range)
                    .unwrap();
            assert!(register_current_thread().is_err());
            assert!(unregister_current_thread().is_err());
            assert!(acquire_thread_lease().is_err());
            assert!(release_thread_lease().is_err());
            assert!(begin_mapping_change_for(&barrier).is_err());
            assert!(
                begin_execution_access_scope_for_windows(Arc::clone(&barrier), range, range)
                    .is_err()
            );
            assert_eq!(
                VERIFIED_SIGNAL_SESSION.with(|s| s.get().unwrap().generation),
                generation
            );
            assert_eq!(barrier.state.lock().unwrap().readers, 1);
            panic!("exercise lexical scope cleanup");
        }));
        assert!(outcome.is_err());
        assert_eq!(barrier.state.lock().unwrap().readers, 0);
        assert!(!STATIC_ACCESS_SCOPE.with(|s| s.get().active));
        assert!(!RAW_FAULT.with(|s| s.get().ready || s.get().handling));
        let writer = begin_mapping_change_for(&barrier).unwrap();
        drop(writer);
        unregister_current_thread().unwrap();
    }

    #[test]
    fn static_scalar_gate_rejects_stale_credentials_and_wrong_windows() {
        if !child("static_scalar_gate_rejects_stale_credentials_and_wrong_windows") {
            return;
        }
        register_current_thread().unwrap();
        let mut window = HostMmuWindow::reserve(2 * HOST_PAGE_SIZE).unwrap();
        let data = window.checked_address(0, 2 * HOST_PAGE_SIZE).unwrap();
        let fetch = data + HOST_PAGE_SIZE;
        let scope = begin_execution_access_scope_for_windows(
            global_mapping_barrier(),
            (data, fetch),
            (fetch, fetch + HOST_PAGE_SIZE),
        )
        .unwrap();

        // Check authorization without dereferencing these PROT_NONE mappings.
        for width in [1, 2, 4] {
            assert!(validate_static_access_scope(data, width, true).is_ok());
            assert!(validate_static_access_scope(data, width, false).is_ok());
            assert!(validate_static_access_scope(fetch, width, false).is_ok());
            assert!(validate_static_access_scope(fetch, width, true).is_err());
            assert!(validate_static_access_scope(data - 1, width, false).is_err());
            assert!(validate_static_access_scope(usize::MAX, width, false).is_err());
        }
        assert!(validate_static_access_scope(fetch - 2, 4, false).is_err());
        assert!(validate_static_access_scope(fetch - 2, 4, true).is_err());
        assert!(validate_static_access_scope(fetch + HOST_PAGE_SIZE - 2, 4, false).is_err());

        let rejected_accesses = [
            (MappingAccessKind::DataRead, (data, fetch)),
            (MappingAccessKind::DataWrite, (data, fetch)),
            (MappingAccessKind::InstructionFetch, (fetch, fetch + HOST_PAGE_SIZE)),
        ];
        for (kind, range) in rejected_accesses {
            assert!(validate_rejected_access_session(Some(range), kind).is_ok());
            let other = if kind == MappingAccessKind::InstructionFetch {
                (data, fetch)
            } else {
                (fetch, fetch + HOST_PAGE_SIZE)
            };
            assert!(validate_rejected_access_session(Some(other), kind).is_err());
            assert!(validate_rejected_access_session(Some((range.0, range.1 - 1)), kind).is_err());
        }
        assert!(validate_rejected_access_session(None, MappingAccessKind::HostControlWrite).is_err());
        let assert_rejections_fail = || {
            for (kind, range) in rejected_accesses {
                assert!(validate_rejected_access_session(Some(range), kind).is_err());
            }
        };

        let valid = STATIC_ACCESS_SCOPE.with(Cell::get);
        for invalid in [
            StaticAccessScope {
                active: false,
                ..valid
            },
            StaticAccessScope {
                signal_session_generation: 0,
                ..valid
            },
            StaticAccessScope {
                signal_session_generation: valid.signal_session_generation + 1,
                ..valid
            },
            StaticAccessScope {
                alt_stack_start: valid.alt_stack_start + 1,
                ..valid
            },
            StaticAccessScope {
                alt_stack_end: valid.alt_stack_end - 1,
                ..valid
            },
        ] {
            STATIC_ACCESS_SCOPE.with(|slot| slot.set(invalid));
            assert!(validate_static_access_scope(data, 4, false).is_err());
            assert_rejections_fail();
            STATIC_ACCESS_SCOPE.with(|slot| slot.set(valid));
        }
        let session = VERIFIED_SIGNAL_SESSION.with(|slot| slot.replace(None));
        assert!(validate_static_access_scope(data, 4, false).is_err());
        assert_rejections_fail();
        VERIFIED_SIGNAL_SESSION.with(|slot| slot.set(session));
        let depth = ACCESS_LEASE_DEPTH.with(|slot| slot.replace(0));
        assert!(validate_static_access_scope(data, 4, false).is_err());
        assert_rejections_fail();
        ACCESS_LEASE_DEPTH.with(|slot| slot.set(depth));
        let rejected = THREAD_REJECTED.with(|slot| slot.replace(true));
        assert!(validate_static_access_scope(data, 4, false).is_err());
        assert_rejections_fail();
        THREAD_REJECTED.with(|slot| slot.set(rejected));
        let leases = THREAD_LEASES.with(|slot| slot.replace(0));
        let owner = EXPLICIT_THREAD_OWNER.with(|slot| slot.replace(false));
        assert!(validate_static_access_scope(data, 4, false).is_err());
        assert_rejections_fail();
        EXPLICIT_THREAD_OWNER.with(|slot| slot.set(owner));
        THREAD_LEASES.with(|slot| slot.set(leases));
        assert!(validate_static_access_scope(data, 4, false).is_ok());

        drop(scope);
        assert!(validate_static_access_scope(data, 4, false).is_err());
        assert_rejections_fail();
        window.close().unwrap();
        unregister_current_thread().unwrap();
    }

    #[test]
    fn static_bound_scalar_uses_common_anchor_without_dynamic_fault_scene() {
        if !child("static_bound_scalar_uses_common_anchor_without_dynamic_fault_scene") {
            return;
        }
        register_current_thread().unwrap();
        let mut window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let address = window.checked_address(0, HOST_PAGE_SIZE).unwrap();
        super::super::protect(address, HOST_PAGE_SIZE, HostPageProtection::ReadWrite).unwrap();
        revalidate_thread_lease().unwrap();
        reset_access_counts();
        let sequence_before = ACCESS_SEQUENCE.with(Cell::get);
        {
            let _scope = begin_execution_access_scope_for_windows(
                global_mapping_barrier(),
                (address, address + HOST_PAGE_SIZE),
                (address, address + HOST_PAGE_SIZE),
            )
            .unwrap();
            write_bound_scalar_to_mapping(address + 1, &[0xA5]).unwrap();
            write_bound_scalar_to_mapping(address + 2, &[0x34, 0x12]).unwrap();
            write_bound_scalar_to_mapping(address + 4, &[0x78, 0x56, 0x34, 0x12]).unwrap();
            assert_eq!(
                read_bound_scalar_from_mapping::<1>(address + 1).unwrap(),
                [0xA5]
            );
            assert_eq!(
                read_bound_scalar_from_mapping::<2>(address + 2).unwrap(),
                [0x34, 0x12]
            );
            assert_eq!(
                read_bound_scalar_from_mapping::<4>(address + 4).unwrap(),
                [0x78, 0x56, 0x34, 0x12]
            );
            assert_eq!(ACCESS_SEQUENCE.with(Cell::get), sequence_before);
            assert_eq!(TEST_ACCESS_WIDTHS.with(Cell::get), [0, 0, 0]);
            assert_eq!(TEST_RUNTIME_CHECKS.with(Cell::get), 0);
            assert!(!ACCESS.with(|slot| slot.get().active));
            assert!(MAPPING_CONTEXT.with(|slot| slot.get().is_none()));
            assert!(!RAW_FAULT.with(|slot| slot.get().ready));
        }

        super::super::protect(address, HOST_PAGE_SIZE, HostPageProtection::None).unwrap();
        let _scope = begin_execution_access_scope_for_windows(
            global_mapping_barrier(),
            (address, address + HOST_PAGE_SIZE),
            (address, address + HOST_PAGE_SIZE),
        )
        .unwrap();
        let fault_address = address + 8;
        let faults = [
            (
                read_bound_scalar_from_mapping::<1>(fault_address).unwrap_err(),
                RawFaultSite::Read8,
            ),
            (
                write_bound_scalar_to_mapping(fault_address, &[0xA5]).unwrap_err(),
                RawFaultSite::Write8,
            ),
            (
                read_bound_scalar_from_mapping::<2>(fault_address).unwrap_err(),
                RawFaultSite::Read16,
            ),
            (
                write_bound_scalar_to_mapping(fault_address, &[0x34, 0x12]).unwrap_err(),
                RawFaultSite::Write16,
            ),
            (
                read_bound_scalar_from_mapping::<4>(fault_address).unwrap_err(),
                RawFaultSite::Read32,
            ),
            (
                write_bound_scalar_to_mapping(fault_address, &[0x78, 0x56, 0x34, 0x12])
                    .unwrap_err(),
                RawFaultSite::Write32,
            ),
        ];
        for (error, expected_site) in faults {
            let raw = error
                .get_ref()
                .and_then(|source| source.downcast_ref::<RawMappingFault>())
                .expect("static raw mapping fault");
            assert_eq!(raw.signal, libc::SIGSEGV);
            assert_eq!(raw.si_code, LINUX_SEGV_ACCERR);
            assert_eq!(raw.fault_address, fault_address);
            assert_eq!(raw.access_address, fault_address);
            assert_eq!(raw.fault_site, expected_site);
            assert_eq!(
                static_fault_site(raw.fault_pc).map(|site| site.site),
                Some(expected_site)
            );
            let expected_recovery = if expected_site.is_write() {
                &raw const txplane_host_mmu_raw_fault_return as usize
            } else {
                &raw const txplane_host_mmu_read_fault_return as usize
            };
            assert_eq!(raw.recovery_pc, expected_recovery);
            assert!(!RAW_FAULT.with(|slot| slot.get().ready));
        }
        assert!(!ACCESS.with(|slot| slot.get().active));
        assert!(MAPPING_CONTEXT.with(|slot| slot.get().is_none()));
        drop(_scope);
        window.close().unwrap();
        unregister_current_thread().unwrap();
    }

    #[cfg(feature = "host-mmu-diagnostics")]
    #[test]
    fn outer_mapping_context_reuses_its_access_lease_for_guarded_copy() {
        let _diagnostic_guard = crate::core::host_mmu::diagnostics::snapshot_test_guard();
        if !child("outer_mapping_context_reuses_its_access_lease_for_guarded_copy") {
            return;
        }
        register_current_thread().unwrap();
        let mut window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let address = window.checked_address(0, HOST_PAGE_SIZE).unwrap();
        super::super::protect(address, HOST_PAGE_SIZE, HostPageProtection::ReadWrite).unwrap();
        revalidate_thread_lease().unwrap();
        crate::core::host_mmu::diagnostics::reset_for_test();

        let scope = begin_execution_access_scope().unwrap();
        assert!(
            begin_mapping_change().is_err(),
            "a mapping writer must not upgrade while this instruction scope is live"
        );

        let context = MappingFaultContext {
            publication_id: 0,
            window_id: address,
            access_kind: super::super::MappingAccessKind::DataRead,
            source_guest_pc: 0,
            target_guest_address: 0,
            width: 1,
            view_id: 0,
            view_epoch: 0,
            canonical_generation: 0,
        };
        let mut output = [0u8];
        with_mapping_fault_context(context, || {
            copy_to_mapping(address, &[0xA5])?;
            copy_from_mapping(address, &mut output)?;
            Ok::<(), io::Error>(())
        })
        .unwrap()
        .unwrap();
        assert_eq!(output, [0xA5]);
        let snapshot = crate::core::host_mmu::diagnostics::snapshot();
        assert_eq!(snapshot.copy_operations, 2);
        assert_eq!(snapshot.mapping_context_scopes, 1);
        // The test helper owns only a barrier lease (installed=false), not a
        // D/F instruction envelope. Only the window-bound entry counts scopes.
        assert_eq!(snapshot.execution_access_scopes, 0);
        assert_eq!(snapshot.mapping_access_leases, 1);
        assert_eq!(snapshot.mapping_read_lock_acquires, 1);

        drop(scope);
        let mapping_change = begin_mapping_change().unwrap();
        drop(mapping_change);
        window.close().unwrap();
        unregister_current_thread().unwrap();
    }

    #[test]
    fn instruction_scope_delays_cross_thread_mapping_change_until_release() {
        if !child("instruction_scope_delays_cross_thread_mapping_change_until_release") {
            return;
        }
        let (scope_ready_tx, scope_ready_rx) = std::sync::mpsc::channel();
        let (release_scope_tx, release_scope_rx) = std::sync::mpsc::channel();
        let (writer_done_tx, writer_done_rx) = std::sync::mpsc::channel();

        std::thread::scope(|threads| {
            let reader = threads.spawn(move || {
                let scope = begin_execution_access_scope().unwrap();
                scope_ready_tx.send(()).unwrap();
                release_scope_rx.recv().unwrap();
                drop(scope);
            });
            scope_ready_rx.recv().unwrap();

            let writer = threads.spawn(move || {
                let acquired = match begin_mapping_change() {
                    Ok(change) => {
                        writer_done_tx.send(true).unwrap();
                        drop(change);
                        true
                    }
                    Err(_) => {
                        writer_done_tx.send(false).unwrap();
                        false
                    }
                };
                acquired
            });
            assert!(
                writer_done_rx
                    .recv_timeout(std::time::Duration::from_millis(50))
                    .is_err(),
                "mapping writer completed while another thread held an instruction scope"
            );

            release_scope_tx.send(()).unwrap();
            assert!(
                writer_done_rx
                    .recv_timeout(std::time::Duration::from_secs(2))
                    .expect("mapping writer did not resume after instruction scope release"),
                "mapping writer was rejected after the instruction scope released"
            );
            reader.join().unwrap();
            assert!(writer.join().unwrap());
        });
    }

    #[test]
    fn arc1_owned_reader_preserves_nested_ownership_and_rejects_other_barriers() {
        let barrier = new_mapping_barrier();
        let other = new_mapping_barrier();
        assert_eq!(Arc::strong_count(&barrier), 1);
        let outer = AccessLease::new(Arc::clone(&barrier)).unwrap();
        assert_eq!(Arc::strong_count(&barrier), 2);
        assert_eq!(barrier.state.lock().unwrap().readers, 1);
        let inner = AccessLease::new(Arc::clone(&barrier)).unwrap();
        assert_eq!(Arc::strong_count(&barrier), 2);
        assert_eq!(barrier.state.lock().unwrap().readers, 1);
        assert!(AccessLease::new(Arc::clone(&other)).is_err());
        assert_eq!(Arc::strong_count(&other), 1);
        drop(inner);
        assert!(AccessLease::active_on_current_thread().unwrap());
        drop(outer);
        assert!(!AccessLease::active_on_current_thread().unwrap());
        assert_eq!(Arc::strong_count(&barrier), 1);
        assert_eq!(barrier.state.lock().unwrap().readers, 0);
    }

    #[test]
    fn arc1_poisoned_reader_releases_input_without_installing_tls_ownership() {
        let barrier = new_mapping_barrier();
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _locked = barrier.state.lock().unwrap();
            panic!("inject poisoned barrier before owned read");
        }));
        assert!(poisoned.is_err());
        assert!(AccessLease::new(Arc::clone(&barrier)).is_err());
        assert_eq!(Arc::strong_count(&barrier), 1);
        assert!(!AccessLease::active_on_current_thread().unwrap());
        assert_eq!(barrier.state.lock().unwrap_err().into_inner().readers, 0);
    }

    #[test]
    fn uncontended_reader_release_skips_empty_mapping_notification() {
        let barrier = new_mapping_barrier();
        for _ in 0..4 {
            drop(begin_execution_access_scope_for(Arc::clone(&barrier)).unwrap());
        }
        assert_eq!(barrier.waiter_count_for_test(), 0);
        assert_eq!(barrier.notification_count_for_test(), 0);
    }

    #[test]
    fn final_reader_notifies_a_registered_mapping_writer() {
        let barrier = new_mapping_barrier();
        let reader = begin_execution_access_scope_for(Arc::clone(&barrier)).unwrap();
        let (writer_started_tx, writer_started_rx) = std::sync::mpsc::channel();
        let (writer_done_tx, writer_done_rx) = std::sync::mpsc::channel();

        std::thread::scope(|threads| {
            let writer_barrier = Arc::clone(&barrier);
            let writer = threads.spawn(move || {
                writer_started_tx.send(()).unwrap();
                let change = begin_mapping_change_for(&writer_barrier).unwrap();
                writer_done_tx.send(()).unwrap();
                drop(change);
            });
            writer_started_rx.recv().unwrap();
            wait_for_registered_barrier_waiter(&barrier);
            assert_eq!(barrier.notification_count_for_test(), 0);

            drop(reader);
            writer_done_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("registered mapping writer did not resume after final reader release");
            writer.join().unwrap();
        });

        assert_eq!(barrier.waiter_count_for_test(), 0);
        assert_eq!(barrier.notification_count_for_test(), 1);
    }

    #[test]
    fn writer_release_notifies_a_registered_mapping_reader() {
        let barrier = new_mapping_barrier();
        let writer = begin_mapping_change_for(&barrier).unwrap();
        let (reader_started_tx, reader_started_rx) = std::sync::mpsc::channel();
        let (reader_done_tx, reader_done_rx) = std::sync::mpsc::channel();

        std::thread::scope(|threads| {
            let reader_barrier = Arc::clone(&barrier);
            let reader = threads.spawn(move || {
                reader_started_tx.send(()).unwrap();
                let scope = begin_execution_access_scope_for(reader_barrier).unwrap();
                reader_done_tx.send(()).unwrap();
                drop(scope);
            });
            reader_started_rx.recv().unwrap();
            wait_for_registered_barrier_waiter(&barrier);
            assert_eq!(barrier.notification_count_for_test(), 0);

            drop(writer);
            reader_done_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("registered mapping reader did not resume after writer release");
            reader.join().unwrap();
        });

        assert_eq!(barrier.waiter_count_for_test(), 0);
        assert_eq!(barrier.notification_count_for_test(), 1);
    }

    #[test]
    fn only_final_reader_notifies_a_registered_mapping_writer() {
        let barrier = new_mapping_barrier();
        let (first_ready_tx, first_ready_rx) = std::sync::mpsc::channel();
        let (second_ready_tx, second_ready_rx) = std::sync::mpsc::channel();
        let (release_first_tx, release_first_rx) = std::sync::mpsc::channel();
        let (release_second_tx, release_second_rx) = std::sync::mpsc::channel();
        let (writer_done_tx, writer_done_rx) = std::sync::mpsc::channel();

        std::thread::scope(|threads| {
            let first_barrier = Arc::clone(&barrier);
            let first_reader = threads.spawn(move || {
                let scope = begin_execution_access_scope_for(first_barrier).unwrap();
                first_ready_tx.send(()).unwrap();
                release_first_rx.recv().unwrap();
                drop(scope);
            });
            first_ready_rx.recv().unwrap();

            let second_barrier = Arc::clone(&barrier);
            let second_reader = threads.spawn(move || {
                let scope = begin_execution_access_scope_for(second_barrier).unwrap();
                second_ready_tx.send(()).unwrap();
                release_second_rx.recv().unwrap();
                drop(scope);
            });
            second_ready_rx.recv().unwrap();

            let writer_barrier = Arc::clone(&barrier);
            let writer = threads.spawn(move || {
                let change = begin_mapping_change_for(&writer_barrier).unwrap();
                writer_done_tx.send(()).unwrap();
                drop(change);
            });
            wait_for_registered_barrier_waiter(&barrier);

            release_first_tx.send(()).unwrap();
            assert!(
                writer_done_rx
                    .recv_timeout(std::time::Duration::from_millis(50))
                    .is_err(),
                "writer advanced before the final reader released its mapping scope"
            );
            assert_eq!(barrier.notification_count_for_test(), 0);

            release_second_tx.send(()).unwrap();
            writer_done_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("writer did not resume after the final reader released its mapping scope");
            first_reader.join().unwrap();
            second_reader.join().unwrap();
            writer.join().unwrap();
        });

        assert_eq!(barrier.waiter_count_for_test(), 0);
        assert_eq!(barrier.notification_count_for_test(), 1);
    }

    #[test]
    fn spurious_mapping_notification_rechecks_the_wait_predicate() {
        let barrier = new_mapping_barrier();
        let writer = begin_mapping_change_for(&barrier).unwrap();
        let (reader_done_tx, reader_done_rx) = std::sync::mpsc::channel();

        std::thread::scope(|threads| {
            let reader_barrier = Arc::clone(&barrier);
            let reader = threads.spawn(move || {
                let scope = begin_execution_access_scope_for(reader_barrier).unwrap();
                reader_done_tx.send(()).unwrap();
                drop(scope);
            });
            wait_for_registered_barrier_waiter(&barrier);

            // Deliberately wake without changing `writer`.  The reader must
            // return to `Condvar::wait`, not enter a scope while a writer owns
            // the barrier.
            barrier.changed.notify_all();
            assert!(
                reader_done_rx
                    .recv_timeout(std::time::Duration::from_millis(50))
                    .is_err(),
                "reader advanced after a spurious notification while writer stayed active"
            );

            drop(writer);
            reader_done_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("reader did not resume after the writer released its mapping scope");
            reader.join().unwrap();
        });

        assert_eq!(barrier.waiter_count_for_test(), 0);
        assert_eq!(barrier.notification_count_for_test(), 1);
    }

    #[test]
    fn poisoned_mapping_wait_clears_waiter_registration_before_failing_closed() {
        let barrier = new_mapping_barrier();
        {
            let mut state = barrier.state.lock().unwrap();
            state.writer = true;
        }
        let (reader_done_tx, reader_done_rx) = std::sync::mpsc::channel();

        std::thread::scope(|threads| {
            let reader_barrier = Arc::clone(&barrier);
            let reader = threads.spawn(move || {
                reader_done_tx
                    .send(begin_execution_access_scope_for(reader_barrier))
                    .unwrap();
            });
            wait_for_registered_barrier_waiter(&barrier);

            let poison_barrier = Arc::clone(&barrier);
            let poisoner = threads.spawn(move || {
                let _state = poison_barrier.state.lock().unwrap();
                panic!("inject mapping barrier mutex poison while a reader waits");
            });
            assert!(poisoner.join().is_err());
            barrier.changed.notify_all();

            let result = reader_done_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("poisoned mapping reader did not return");
            assert!(
                matches!(result, Err(ref error) if error.to_string().contains("poisoned")),
                "poisoned mapping barrier unexpectedly admitted a reader"
            );
            reader.join().unwrap();
        });

        let state = barrier
            .state
            .lock()
            .expect_err("injected mapping barrier poison was lost")
            .into_inner();
        assert_eq!(state.waiters, 0);
    }

    #[test]
    fn unwinding_reader_scope_releases_the_mapping_barrier() {
        let barrier = new_mapping_barrier();
        let unwound = std::panic::catch_unwind({
            let barrier = Arc::clone(&barrier);
            move || {
                let _scope = begin_execution_access_scope_for(barrier).unwrap();
                panic!("inject unwind while an instruction scope owns a mapping reader");
            }
        });
        assert!(unwound.is_err());

        drop(begin_mapping_change_for(&barrier).expect("unwound reader leaked its mapping lease"));
        assert_eq!(barrier.waiter_count_for_test(), 0);
    }

    #[test]
    fn independent_engine_barrier_does_not_wait_for_another_engines_scope() {
        let first = new_mapping_barrier();
        let second = new_mapping_barrier();
        let (scope_ready_tx, scope_ready_rx) = std::sync::mpsc::channel();
        let (release_scope_tx, release_scope_rx) = std::sync::mpsc::channel();
        let (same_engine_done_tx, same_engine_done_rx) = std::sync::mpsc::channel();

        std::thread::scope(|threads| {
            let reader_barrier = Arc::clone(&first);
            let reader = threads.spawn(move || {
                let scope = begin_execution_access_scope_for(reader_barrier).unwrap();
                scope_ready_tx.send(()).unwrap();
                release_scope_rx.recv().unwrap();
                drop(scope);
            });
            scope_ready_rx.recv().unwrap();

            // A mapping operation on another engine obtains its own writer
            // token immediately; no process-global access lock is involved.
            drop(begin_mapping_change_for(&second).unwrap());

            let writer_barrier = Arc::clone(&first);
            let writer = threads.spawn(move || {
                let change = begin_mapping_change_for(&writer_barrier).unwrap();
                same_engine_done_tx.send(()).unwrap();
                drop(change);
            });
            assert!(
                same_engine_done_rx
                    .recv_timeout(std::time::Duration::from_millis(50))
                    .is_err(),
                "same-engine mutation must wait for its live instruction scope"
            );

            release_scope_tx.send(()).unwrap();
            same_engine_done_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("same-engine writer did not resume after scope release");
            reader.join().unwrap();
            writer.join().unwrap();
        });
    }

    #[test]
    fn short_access_bulk_copy_preserves_unaligned_edges_and_page_boundaries() {
        if !child("short_access_bulk_copy_preserves_unaligned_edges_and_page_boundaries") {
            return;
        }
        register_current_thread().unwrap();
        let mut window = HostMmuWindow::reserve(2 * HOST_PAGE_SIZE).unwrap();
        let address = window.checked_address(0, 2 * HOST_PAGE_SIZE).unwrap();
        super::super::protect(address, 2 * HOST_PAGE_SIZE, HostPageProtection::ReadWrite).unwrap();
        for start in (0..8).chain(HOST_PAGE_SIZE - 4..HOST_PAGE_SIZE + 4) {
            for length in 0..20 {
                let input: Vec<_> = (0..length).map(|n| (n * 31 + 7) as u8).collect();
                let sentinel_start = address + start;
                copy_to_mapping(sentinel_start, &[0xCC; 22]).unwrap();
                copy_to_mapping(sentinel_start + 1, &input).unwrap();
                let mut actual = vec![0; length + 2];
                copy_from_mapping(sentinel_start, &mut actual).unwrap();
                assert_eq!(actual[0], 0xCC);
                assert_eq!(actual[length + 1], 0xCC);
                assert_eq!(&actual[1..length + 1], input.as_slice());
            }
        }
        let input = [0xA5; HOST_PAGE_SIZE];
        let mut output = [0; HOST_PAGE_SIZE];
        revalidate_thread_lease().unwrap();
        reset_access_counts();
        copy_to_mapping(address, &input).unwrap();
        copy_from_mapping(address, &mut output).unwrap();
        assert_eq!(output, input);
        assert_eq!(
            TEST_ACCESS_WIDTHS.with(Cell::get),
            [0, 0, HOST_PAGE_SIZE / 2]
        );
        assert_eq!(
            TEST_RUNTIME_CHECKS.with(Cell::get),
            0,
            "a verified session covers public copies and all four-byte shims until a boundary"
        );
        window.close().unwrap();
        unregister_current_thread().unwrap();
    }

    #[test]
    fn short_access_protected_scalars_recover_without_changing_output_or_bytes() {
        if !child("short_access_protected_scalars_recover_without_changing_output_or_bytes") {
            return;
        }
        register_current_thread().unwrap();
        let mut window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let address = window.checked_address(0, HOST_PAGE_SIZE).unwrap();
        for width in [1, 2, 4] {
            super::super::protect(address, HOST_PAGE_SIZE, HostPageProtection::ReadWrite).unwrap();
            copy_to_mapping(address, &[0xA5; 4]).unwrap();
            super::super::protect(address, HOST_PAGE_SIZE, HostPageProtection::Read).unwrap();
            let error = copy_to_mapping(address, &[0xFF; 4][..width]).unwrap_err();
            assert!(error.to_string().contains("SIGSEGV"), "{error}");
            let mut actual = [0; 4];
            copy_from_mapping(address, &mut actual).unwrap();
            assert_eq!(actual, [0xA5; 4]);
            super::super::protect(address, HOST_PAGE_SIZE, HostPageProtection::None).unwrap();
            let mut output = [0xCC; 4];
            let error = copy_from_mapping(address, &mut output[..width]).unwrap_err();
            assert!(error.to_string().contains("SIGSEGV"), "{error}");
            assert_eq!(output, [0xCC; 4]);
            assert!(!ACCESS.with(|slot| slot.get().active));
            assert_eq!(ACCESS_LEASE_DEPTH.with(Cell::get), 0);
        }
        window.close().unwrap();
        unregister_current_thread().unwrap();
    }

    #[test]
    fn short_access_cross_page_copy_stops_at_first_protected_page() {
        if !child("short_access_cross_page_copy_stops_at_first_protected_page") {
            return;
        }
        register_current_thread().unwrap();
        let mut window = HostMmuWindow::reserve(2 * HOST_PAGE_SIZE).unwrap();
        let address = window.checked_address(0, 2 * HOST_PAGE_SIZE).unwrap();
        super::super::protect(address, HOST_PAGE_SIZE, HostPageProtection::ReadWrite).unwrap();
        let start = address + HOST_PAGE_SIZE - 3;
        copy_to_mapping(start, &[1, 2, 3]).unwrap();
        let mut output = [0xCC; 8];
        reset_access_counts();
        let error = copy_from_mapping(start, &mut output).unwrap_err();
        assert!(error.to_string().contains("SIGSEGV"), "{error}");
        assert_eq!(output, [1, 2, 3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC]);
        assert_eq!(TEST_ACCESS_WIDTHS.with(Cell::get), [1, 1, 1]);
        let error = copy_to_mapping(start, &[4, 5, 6, 7, 8, 9, 10, 11]).unwrap_err();
        assert!(error.to_string().contains("SIGSEGV"), "{error}");
        super::super::protect(
            address + HOST_PAGE_SIZE,
            HOST_PAGE_SIZE,
            HostPageProtection::Read,
        )
        .unwrap();
        copy_from_mapping(start, &mut output).unwrap();
        assert_eq!(output, [4, 5, 6, 0, 0, 0, 0, 0]);
        assert!(!ACCESS.with(|slot| slot.get().active));
        assert_eq!(ACCESS_LEASE_DEPTH.with(Cell::get), 0);
        window.close().unwrap();
        unregister_current_thread().unwrap();
    }

    #[test]
    fn short_access_wide_sigbus_recovers_from_truncated_backing() {
        if !child("short_access_wide_sigbus_recovers_from_truncated_backing") {
            return;
        }
        use crate::core::host_mmu::SharedPageStore;
        register_current_thread().unwrap();
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let backing = store.allocate_page().unwrap();
        let mut window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let mut alias = backing
            .map(&window, 0, HostPageProtection::ReadWrite)
            .unwrap();
        store.truncate_for_test(0).unwrap();
        for width in [2, 4] {
            let mut output = [0xCC; 4];
            let error = alias.read_bytes(0, &mut output[..width]).unwrap_err();
            assert!(error.to_string().contains("SIGBUS"), "{error}");
            assert_eq!(output, [0xCC; 4]);
            let error = alias.write_bytes(0, &[0xFF; 4][..width]).unwrap_err();
            assert!(error.to_string().contains("SIGBUS"), "{error}");
        }
        alias.detach().unwrap();
        window.close().unwrap();
        unregister_current_thread().unwrap();
    }

    #[test]
    fn short_access_wide_read_rechecks_signal_mask_after_untrusted_boundary() {
        if !child("short_access_wide_read_rechecks_signal_mask_after_untrusted_boundary") {
            return;
        }
        register_current_thread().unwrap();
        let value = 0x1234_5678u32;
        let address = &value as *const u32 as usize;
        let mut output = [0; 4];
        copy_from_mapping(address, &mut output).unwrap();
        assert_eq!(output, value.to_le_bytes());
        // SAFETY: valid masks; restore the original mask before unregistering.
        let mut mask = unsafe { MaybeUninit::<libc::sigset_t>::zeroed().assume_init() };
        let mut previous = MaybeUninit::<libc::sigset_t>::uninit();
        unsafe {
            assert_eq!(libc::sigemptyset(&mut mask), 0);
            assert_eq!(libc::sigaddset(&mut mask, libc::SIGSEGV), 0);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, &mask, previous.as_mut_ptr()),
                0
            );
        }
        // External thread signal mutation is only admitted at a declared
        // boundary. Invalidate first so the next Host access performs the
        // full mask/handler/stack verification instead of touching memory.
        invalidate_verified_signal_session();
        reset_access_counts();
        let result = copy_from_mapping(address, &mut output);
        // SAFETY: successful pthread_sigmask above initialized previous.
        unsafe {
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_SETMASK, previous.as_ptr(), ptr::null_mut()),
                0
            );
        }
        assert!(result.unwrap_err().to_string().contains("unblocked"));
        assert_eq!(TEST_ACCESS_WIDTHS.with(Cell::get), [0; 3]);
        assert_eq!(TEST_RUNTIME_CHECKS.with(Cell::get), 1);
        assert!(THREAD_REJECTED.with(Cell::get));
        unregister_current_thread().unwrap();
    }

    #[test]
    fn short_access_empty_and_overflow_ranges_never_arm_a_shim() {
        if !child("short_access_empty_and_overflow_ranges_never_arm_a_shim") {
            return;
        }
        register_current_thread().unwrap();
        reset_access_counts();
        copy_from_mapping(usize::MAX, &mut []).unwrap();
        copy_to_mapping(usize::MAX, &[]).unwrap();
        assert_eq!(TEST_RUNTIME_CHECKS.with(Cell::get), 0);
        let mut output = [0xCC];
        assert!(copy_from_mapping(usize::MAX, &mut output).is_err());
        assert!(copy_to_mapping(usize::MAX, &[1]).is_err());
        assert_eq!(output, [0xCC]);
        // Access records use an exclusive end, so even this one-byte request
        // overflows their representable range and must not enter a shim.
        assert_eq!(TEST_RUNTIME_CHECKS.with(Cell::get), 0);
        assert_eq!(TEST_ACCESS_WIDTHS.with(Cell::get), [0; 3]);

        reset_access_counts();
        let mut overflow_output = [0xCC; 2];
        assert!(copy_from_mapping(usize::MAX, &mut overflow_output).is_err());
        assert!(copy_to_mapping(usize::MAX, &[1, 2]).is_err());
        assert_eq!(overflow_output, [0xCC; 2]);
        assert_eq!(TEST_RUNTIME_CHECKS.with(Cell::get), 0);
        assert_eq!(TEST_ACCESS_WIDTHS.with(Cell::get), [0; 3]);
        assert!(!ACCESS.with(|slot| slot.get().active));
        assert_eq!(ACCESS_LEASE_DEPTH.with(Cell::get), 0);
        unregister_current_thread().unwrap();
    }

    #[test]
    fn session_leases_share_stack_and_prevent_premature_unregister() {
        if !child("session_leases_share_stack_and_prevent_premature_unregister") {
            return;
        }
        let before = resources::process_usage().unwrap();
        let mut first = crate::core::host_mmu::ExecutionThreadLease::acquire().unwrap();
        let stack = stack_identity();
        let mut second = crate::core::host_mmu::ExecutionThreadLease::acquire().unwrap();
        assert_eq!(THREAD_LEASES.with(Cell::get), 2);
        assert!(unregister_current_thread().is_err());
        first.close().unwrap();
        first.close().unwrap();
        assert_stack(stack);
        assert_eq!(THREAD_LEASES.with(Cell::get), 1);
        second.close().unwrap();
        assert_eq!(THREAD_LEASES.with(Cell::get), 0);
        assert_eq!(resources::process_usage().unwrap(), before);
    }

    #[test]
    fn session_close_does_not_unregister_explicit_worker_owner() {
        if !child("session_close_does_not_unregister_explicit_worker_owner") {
            return;
        }
        let before = resources::process_usage().unwrap();
        register_current_thread().unwrap();
        let registered = resources::process_usage().unwrap();
        let mut lease = crate::core::host_mmu::ExecutionThreadLease::acquire().unwrap();
        assert!(unregister_current_thread().is_err());
        lease.close().unwrap();
        assert_eq!(resources::process_usage().unwrap(), registered);
        unregister_current_thread().unwrap();
        assert_eq!(resources::process_usage().unwrap(), before);
    }

    #[test]
    fn failed_final_session_close_keeps_count_and_retries_original_owner() {
        if !child("failed_final_session_close_keeps_count_and_retries_original_owner") {
            return;
        }
        let before = resources::process_usage().unwrap();
        let mut lease = crate::core::host_mmu::ExecutionThreadLease::acquire().unwrap();
        let stack = stack_identity();
        inject(TestFailure::RestoreStack, 1);
        assert!(lease.close().is_err());
        assert_eq!(THREAD_LEASES.with(Cell::get), 1);
        assert_stack(stack);
        assert!(crate::core::host_mmu::ExecutionThreadLease::acquire().is_err());
        assert!(unregister_current_thread().is_err());
        lease.close().unwrap();
        assert_eq!(resources::process_usage().unwrap(), before);
        let retry = crate::core::host_mmu::ExecutionThreadLease::acquire().unwrap();
        drop(retry);
        assert_eq!(resources::process_usage().unwrap(), before);
    }

    #[test]
    fn abandoned_failed_session_lease_quarantines_worker_during_unwind() {
        if !child("abandoned_failed_session_lease_quarantines_worker_during_unwind") {
            return;
        }
        let before = resources::process_usage().unwrap();
        let outcome = std::panic::catch_unwind(|| {
            let _lease = crate::core::host_mmu::ExecutionThreadLease::acquire().unwrap();
            inject(TestFailure::RestoreStack, 1);
            panic!("abandoned session");
        });
        assert!(outcome.is_err());
        assert_eq!(THREAD_LEASES.with(Cell::get), 1);
        assert!(THREAD_REJECTED.with(Cell::get));
        assert!(crate::core::host_mmu::ExecutionThreadLease::acquire().is_err());
        assert!(unregister_current_thread().is_err());
        assert_eq!(
            resources::process_usage().unwrap().windows,
            before.windows + 1
        );
    }

    #[test]
    fn register_unregister_restores_prior_stack_guards_and_budget() {
        if !child("register_unregister_restores_prior_stack_guards_and_budget") {
            return;
        }
        let previous = query_alt_stack().unwrap();
        let baseline = resources::process_usage().unwrap();
        for _ in 0..3 {
            register_current_thread().unwrap();
            let stack = stack_identity();
            assert!(stack.ss_size >= 64 * 1024);
            let usage = resources::process_usage().unwrap();
            assert_eq!(usage.windows, baseline.windows + 1);
            assert_eq!(
                usage.reserved_bytes,
                baseline.reserved_bytes + stack.ss_size + 2 * HOST_PAGE_SIZE
            );
            assert_eq!(usage.pages, baseline.pages + stack.ss_size / HOST_PAGE_SIZE);
            register_current_thread().unwrap();
            assert_eq!(resources::process_usage().unwrap(), usage);
            // Both real guard faults recover on our registered alternate stack.
            for address in [
                stack.ss_sp as usize - 1,
                stack.ss_sp as usize + stack.ss_size,
            ] {
                assert!(
                    guarded_read_byte(address)
                        .unwrap_err()
                        .to_string()
                        .contains("SIGSEGV")
                );
            }
            unregister_current_thread().unwrap();
            assert_stack(previous);
            assert_eq!(resources::process_usage().unwrap(), baseline);
            unregister_current_thread().unwrap();
            verify_process_handlers().unwrap(); // Lifetime is process, not worker.
        }
    }

    #[test]
    fn unregister_rejects_active_access_and_nested_registration() {
        if !child("unregister_rejects_active_access_and_nested_registration") {
            return;
        }
        register_current_thread().unwrap();
        let current = query_alt_stack().unwrap();
        let lease = AccessLease::new(global_mapping_barrier()).unwrap();
        assert!(
            unregister_current_thread()
                .unwrap_err()
                .to_string()
                .contains("active access")
        );
        assert!(register_current_thread().is_err());
        assert_stack(current);
        drop(lease);
        unregister_current_thread().unwrap();
    }

    #[test]
    fn external_stack_replacement_is_detected_and_cleanup_does_not_clobber_it() {
        if !child("external_stack_replacement_is_detected_and_cleanup_does_not_clobber_it") {
            return;
        }
        let previous = query_alt_stack().unwrap();
        let baseline = resources::process_usage().unwrap();
        register_current_thread().unwrap();
        let mut external = vec![0u8; 64 * 1024];
        let replacement = libc::stack_t {
            ss_sp: external.as_mut_ptr().cast(),
            ss_flags: 0,
            ss_size: external.len(),
        };
        set_alt_stack(&replacement, false).unwrap();
        let value = 1u8;
        let error = guarded_read_byte(&value as *const u8 as usize).unwrap_err();
        assert!(error.to_string().contains("replaced"), "{error}");
        assert!(
            guarded_read_byte(&value as *const u8 as usize)
                .unwrap_err()
                .to_string()
                .contains("quarantined")
        );
        assert!(
            unregister_current_thread()
                .unwrap_err()
                .to_string()
                .contains("ownership changed")
        );
        assert_stack(replacement);
        assert_eq!(resources::process_usage().unwrap(), baseline);
        unregister_current_thread().unwrap();
        set_alt_stack(&previous, true).unwrap(); // Restore before dropping external.
    }

    #[test]
    fn restore_failure_retains_os_stack_and_retry_releases_it() {
        if !child("restore_failure_retains_os_stack_and_retry_releases_it") {
            return;
        }
        let previous = query_alt_stack().unwrap();
        let baseline = resources::process_usage().unwrap();
        register_current_thread().unwrap();
        let owned = stack_identity();
        let charged = resources::process_usage().unwrap();
        inject(TestFailure::RestoreStack, 1);
        assert!(unregister_current_thread().is_err());
        assert_stack(owned);
        assert_eq!(resources::process_usage().unwrap(), charged);
        assert!(register_current_thread().is_err());
        unregister_current_thread().unwrap();
        assert_stack(previous);
        assert_eq!(resources::process_usage().unwrap(), baseline);
    }

    #[test]
    fn overlapping_external_stack_keeps_ownership_until_reference_removed() {
        if !child("overlapping_external_stack_keeps_ownership_until_reference_removed") {
            return;
        }
        let baseline = resources::process_usage().unwrap();
        register_current_thread().unwrap();
        let owned = stack_identity();
        let charged = resources::process_usage().unwrap();
        let overlapping = libc::stack_t {
            ss_sp: (owned.ss_sp as usize + HOST_PAGE_SIZE) as *mut libc::c_void,
            ss_flags: 0,
            ss_size: owned.ss_size - HOST_PAGE_SIZE,
        };
        set_alt_stack(&overlapping, false).unwrap();
        assert!(
            unregister_current_thread()
                .unwrap_err()
                .to_string()
                .contains("overlapping")
        );
        assert_stack(overlapping);
        assert_eq!(resources::process_usage().unwrap(), charged);
        set_alt_stack(&owned, false).unwrap();
        unregister_current_thread().unwrap();
        assert_eq!(resources::process_usage().unwrap(), baseline);
    }

    #[test]
    fn alternate_stack_violation_is_hostfault_in_vm_and_never_software_fallback() {
        if !child("alternate_stack_violation_is_hostfault_in_vm_and_never_software_fallback") {
            return;
        }
        use crate::core::{
            call_gate::VmPrivateStateV1,
            memory_backend::MemoryBackendState,
            memory_txn::MemoryTransaction,
            memory_view::{MemoryViewMetadata, bootstrap_identity_pages},
            vm_state::VMState,
        };
        use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_W};
        let baseline = resources::process_usage().unwrap();
        register_current_thread().unwrap();
        let mut state = VMState::new(16 * HOST_PAGE_SIZE);
        state
            .memory_views
            .configure(crate::core::memory_view::MemoryBackendConfig {
                backend_page_count: 16,
                alloc_base_page: 8,
                alloc_limit_page: 16,
                user_arena_base: 0x4000,
                slot_span: 0x4000,
                max_slots: 2,
            });
        bootstrap_identity_pages(&mut state.memory_views, 0x1000, 1, PAGE_R | PAGE_W, None)
            .unwrap();
        let view = state
            .memory_views
            .create_view(MemoryViewMetadata::kernel_boot())
            .unwrap();
        state.install_private_state(VmPrivateStateV1::new(1000, view));
        state.memory.store_word(0x1000, 0x1234_5678).unwrap();
        state.initialize_host_mmu_runtime().unwrap();
        let transaction = MemoryTransaction::begin(&state.memory_views);
        let runtime = state.host_mmu_runtime.as_mut().unwrap();
        let candidate = runtime
            .prepare_transaction(transaction, &mut state.memory_views, &state.memory, None)
            .unwrap();
        runtime.install(candidate).unwrap();
        assert_eq!(state.load_word(0x1000).unwrap(), 0x1234_5678);
        state.memory.store_word(0x1000, 0xEEEE_EEEE).unwrap();
        let owned = stack_identity();
        let disabled = libc::stack_t {
            ss_sp: ptr::null_mut(),
            ss_flags: libc::SS_DISABLE,
            ss_size: 0,
        };
        set_alt_stack(&disabled, false).unwrap();
        invalidate_verified_signal_session();
        let error = state.load_word(0x1000).unwrap_err();
        assert!(
            error.starts_with("HostFault: ") && error.contains("stack"),
            "{error}"
        );
        assert_eq!(
            state.memory_backend_state(),
            MemoryBackendState::HostFaulted
        );
        assert!(state.store_word(0x1000, 0).is_err());
        assert_eq!(state.memory.load_word(0x1000).unwrap(), 0xEEEE_EEEE);
        assert!(state.guest_termination.is_none());
        state.reclaim().unwrap();
        set_alt_stack(&owned, false).unwrap();
        unregister_current_thread().unwrap();
        assert_eq!(resources::process_usage().unwrap(), baseline);
    }

    #[test]
    fn munmap_failure_after_restore_retains_quota_until_retry() {
        if !child("munmap_failure_after_restore_retains_quota_until_retry") {
            return;
        }
        let previous = query_alt_stack().unwrap();
        let baseline = resources::process_usage().unwrap();
        register_current_thread().unwrap();
        let charged = resources::process_usage().unwrap();
        ALT_STACK.with(|slot| {
            slot.borrow()
                .as_ref()
                .unwrap()
                .memory
                .as_ref()
                .unwrap()
                .0
                .fail_close
                .store(true, std::sync::atomic::Ordering::Release)
        });
        let error = unregister_current_thread().unwrap_err();
        assert!(error.to_string().contains("munmap"), "{error}");
        assert_stack(previous);
        assert_eq!(resources::process_usage().unwrap(), charged);
        assert!(register_current_thread().is_err());
        unregister_current_thread().unwrap();
        assert_eq!(resources::process_usage().unwrap(), baseline);
    }

    #[test]
    fn failed_install_releases_candidate_and_requires_explicit_cleanup() {
        if !child("failed_install_releases_candidate_and_requires_explicit_cleanup") {
            return;
        }
        let previous = query_alt_stack().unwrap();
        let baseline = resources::process_usage().unwrap();
        inject(TestFailure::InstallStack, 1);
        assert!(register_current_thread().is_err());
        assert_stack(previous);
        assert_eq!(resources::process_usage().unwrap(), baseline);
        assert!(
            register_current_thread()
                .unwrap_err()
                .to_string()
                .contains("quarantined")
        );
        unregister_current_thread().unwrap();
        register_current_thread().unwrap();
        unregister_current_thread().unwrap();
        assert_eq!(resources::process_usage().unwrap(), baseline);
    }

    #[test]
    fn permanent_restore_failure_on_drop_keeps_live_mapping_and_charge() {
        if !child("permanent_restore_failure_on_drop_keeps_live_mapping_and_charge") {
            return;
        }
        let previous = query_alt_stack().unwrap();
        register_current_thread().unwrap();
        let owned = stack_identity();
        let charged = resources::process_usage().unwrap();
        inject(TestFailure::RestoreStack, 3);
        assert!(unregister_current_thread().is_err());
        assert!(unregister_current_thread().is_err());
        let owner = ALT_STACK.with(|slot| slot.borrow_mut().take()).unwrap();
        drop(owner); // Third failure, still referenced by the OS: intentional quarantine.
        assert_stack(owned);
        assert_eq!(resources::process_usage().unwrap(), charged);
        let mut resident = 0u8;
        // SAFETY: read-only OS query of one page in the retained mapping.
        assert_eq!(
            unsafe { libc::mincore(owned.ss_sp, HOST_PAGE_SIZE, &mut resident) },
            0
        );
        set_alt_stack(&previous, true).unwrap();
        // No unsafe reclaim of the leaked owner. Only this isolated child exits.
    }

    #[test]
    fn eng002_parallel_faults_keep_worker_context_and_release_all_resources() {
        if !child("eng002_parallel_faults_keep_worker_context_and_release_all_resources") {
            return;
        }
        let baseline = resources::process_usage().unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(4));
        std::thread::scope(|scope| {
            for worker in 0..4u32 {
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    register_current_thread().unwrap();
                    let mut window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
                    let address = window.checked_address(0, HOST_PAGE_SIZE).unwrap();
                    let context = MappingFaultContext {
                        publication_id: u64::from(worker) + 1,
                        window_id: address,
                        access_kind: super::super::MappingAccessKind::InstructionFetch,
                        source_guest_pc: 0x2000 + worker * 0x100,
                        target_guest_address: 0x3000,
                        width: 1,
                        view_id: worker + 1,
                        view_epoch: 19,
                        canonical_generation: 23,
                    };
                    barrier.wait();
                    for _ in 0..128 {
                        let error =
                            with_mapping_fault_context(context, || guarded_read_byte(address))
                                .unwrap()
                                .unwrap_err();
                        let scene = error
                            .get_ref()
                            .unwrap()
                            .downcast_ref::<RecoveredHostFault>()
                            .unwrap();
                        assert_eq!(scene.context, Some(context));
                        assert_eq!(scene.fault_address, address);
                        assert_eq!(scene.signal, libc::SIGSEGV);
                        c1a_assert_idle();
                        assert!(MAPPING_CONTEXT.with(Cell::get).is_none());
                    }
                    barrier.wait();
                    window.close().unwrap();
                    unregister_current_thread().unwrap();
                });
            }
        });
        assert_eq!(resources::process_usage().unwrap(), baseline);
    }

    #[test]
    fn thread_exit_releases_signal_resources_without_explicit_unregister() {
        if !child("thread_exit_releases_signal_resources_without_explicit_unregister") {
            return;
        }
        let baseline = resources::process_usage().unwrap();
        for _ in 0..8 {
            std::thread::spawn(|| {
                register_current_thread().unwrap();
                let value = 0xA5u8;
                assert_eq!(
                    guarded_read_byte(&value as *const u8 as usize).unwrap(),
                    value
                );
            })
            .join()
            .unwrap();
            assert_eq!(resources::process_usage().unwrap(), baseline);
        }
    }

    #[test]
    fn blocked_fault_signal_is_rejected_before_executing_shim() {
        if !child("blocked_fault_signal_is_rejected_before_executing_shim") {
            return;
        }
        for signal in [libc::SIGBUS, libc::SIGSEGV] {
            register_current_thread().unwrap();
            // SAFETY: valid local masks; query previous before changing this test thread.
            let mut mask = unsafe { MaybeUninit::<libc::sigset_t>::zeroed().assume_init() };
            let mut previous = MaybeUninit::<libc::sigset_t>::uninit();
            unsafe {
                assert_eq!(libc::sigemptyset(&mut mask), 0);
                assert_eq!(libc::sigaddset(&mut mask, signal), 0);
                assert_eq!(
                    libc::pthread_sigmask(libc::SIG_BLOCK, &mask, previous.as_mut_ptr()),
                    0
                );
            }
            // No fault instruction can run, even for an invalid Host address.
            assert!(
                guarded_read_byte(1)
                    .unwrap_err()
                    .to_string()
                    .contains("unblocked")
            );
            unsafe {
                assert_eq!(
                    libc::pthread_sigmask(libc::SIG_SETMASK, previous.as_ptr(), ptr::null_mut()),
                    0
                );
            }
            unregister_current_thread().unwrap();
        }
    }

    #[test]
    fn partial_process_install_restores_segv_and_stays_unavailable() {
        if !child("partial_process_install_restores_segv_and_stays_unavailable") {
            return;
        }
        let previous = query_action(libc::SIGSEGV, "query test action")
            .map_err(install_error_to_io)
            .unwrap();
        inject(TestFailure::InstallBus, 1);
        let error = register_current_thread().unwrap_err();
        assert!(error.to_string().contains("install SIGBUS"));
        let after = query_action(libc::SIGSEGV, "query test action")
            .map_err(install_error_to_io)
            .unwrap();
        assert_eq!(after.sa_sigaction, previous.sa_sigaction);
        assert_eq!(after.sa_flags, previous.sa_flags);
        unregister_current_thread().unwrap();
        assert!(
            register_current_thread().is_err(),
            "failed process install is not retried implicitly"
        );
    }

    #[test]
    fn failed_partial_install_rollback_is_reported_and_never_arms_access() {
        if !child("failed_partial_install_rollback_is_reported_and_never_arms_access") {
            return;
        }
        inject(TestFailure::InstallBus, 1);
        inject(TestFailure::RestoreSegv, 1);
        let error = register_current_thread().unwrap_err();
        assert!(
            error.to_string().contains("rollback SIGSEGV failed"),
            "{error}"
        );
        assert!(error.to_string().contains("quarantined"));
        assert!(guarded_read_byte(1).is_err());
        assert!(!ACCESS.with(|cell| cell.get().active));
        assert!(ALT_STACK.with(|slot| slot.borrow().is_none()));
    }
}
