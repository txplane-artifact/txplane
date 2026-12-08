//! Narrow Linux/x86-64 unsafe boundary for Host-MMU OS resources.

#![allow(unsafe_code)]

use std::ffi::{CStr, c_void};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;

use super::super::HostPageProtection;

#[path = "signal.rs"]
mod signal;

pub(crate) fn register_execution_thread() -> io::Result<()> {
    signal::register_current_thread()
}

pub(crate) fn unregister_execution_thread() -> io::Result<()> {
    signal::unregister_current_thread()
}

pub(crate) fn acquire_execution_thread_lease() -> io::Result<()> {
    signal::acquire_thread_lease()
}

pub(crate) fn release_execution_thread_lease() -> io::Result<()> {
    signal::release_thread_lease()
}

pub(crate) fn revalidate_execution_thread_lease() -> io::Result<()> {
    signal::revalidate_thread_lease()
}

#[cold]
pub(crate) fn validate_rejected_access_session(
    scoped_window: Option<(usize, usize)>,
    kind: MappingAccessKind,
) -> io::Result<()> {
    signal::validate_rejected_access_session(scoped_window, kind)
}

pub(crate) fn invalidate_execution_session() {
    signal::invalidate_verified_signal_session();
}

pub(crate) fn current_thread_has_execution_owner() -> bool {
    signal::thread_has_execution_owner()
}

pub(crate) fn quarantine_execution_thread() {
    signal::quarantine_thread();
}

#[cfg(feature = "test-support")]
pub(crate) fn fail_thread_close_for_validation(count: u32) {
    signal::fail_thread_close_for_validation(count);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MappingAccessKind {
    DataRead,
    DataWrite,
    InstructionFetch,
    HostControlWrite,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MappingFaultContext {
    /// Zero only for the existing checked maintenance/HCALL path.
    pub publication_id: u64,
    pub window_id: usize,
    pub access_kind: MappingAccessKind,
    pub source_guest_pc: u32,
    pub target_guest_address: u32,
    pub width: u32,
    pub view_id: u32,
    pub view_epoch: u64,
    pub canonical_generation: u64,
}

/// Fixed-size recovered scene. This survives io::Error transport without any
/// string parsing; allocation/formatting occurs only after leaving the handler.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RecoveredHostFault {
    pub signal: i32,
    pub si_code: i32,
    pub fault_address: usize,
    pub fault_pc: usize,
    pub recovery_pc: usize,
    pub access_start: usize,
    pub access_end: usize,
    pub sequence: u64,
    pub context: Option<MappingFaultContext>,
}

impl std::fmt::Display for RecoveredHostFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let signal = match self.signal {
            libc::SIGSEGV => "SIGSEGV",
            libc::SIGBUS => "SIGBUS",
            _ => "unknown",
        };
        write!(
            f,
            "Host mapping fault recovered by controlled access shim (signal {signal}) code={} sequence={}",
            self.si_code, self.sequence
        )?;
        if let Some(c) = self.context {
            let access = match c.access_kind {
                MappingAccessKind::DataRead => "data-read",
                MappingAccessKind::DataWrite => "data-write",
                MappingAccessKind::InstructionFetch => "instruction-fetch",
                MappingAccessKind::HostControlWrite => "host-control-write",
            };
            write!(
                f,
                "; access={access} source_pc=0x{:08X} guest_va=0x{:08X} width={} view={} view_epoch={} canonical_generation={} publication={}",
                c.source_guest_pc,
                c.target_guest_address,
                c.width,
                c.view_id,
                c.view_epoch,
                c.canonical_generation,
                c.publication_id
            )?;
        }
        Ok(())
    }
}
impl std::error::Error for RecoveredHostFault {}

/// Static x86-64 shim site recovered without a per-access TLS scene.
///
/// The site is platform evidence only.  Fetch versus data-read and the final
/// Guest/Kernel/Host classification remain on the synchronous Rust stack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RawFaultSite {
    Read8,
    Write8,
    Read16,
    Write16,
    Read32,
    Write32,
}

impl RawFaultSite {
    pub(crate) const fn width(self) -> usize {
        match self {
            Self::Read8 | Self::Write8 => 1,
            Self::Read16 | Self::Write16 => 2,
            Self::Read32 | Self::Write32 => 4,
        }
    }

    pub(crate) const fn is_write(self) -> bool {
        matches!(self, Self::Write8 | Self::Write16 | Self::Write32)
    }
}

/// Minimal synchronous mapping-fault fact returned by the common assembly
/// anchor.  It deliberately carries no Guest semantic classification and no
/// per-scalar sequence or dynamic mapping context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RawMappingFault {
    pub signal: i32,
    pub si_code: i32,
    pub fault_address: usize,
    pub fault_pc: usize,
    pub recovery_pc: usize,
    pub access_address: usize,
    pub fault_site: RawFaultSite,
}

impl std::fmt::Display for RawMappingFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let signal = match self.signal {
            libc::SIGSEGV => "SIGSEGV",
            libc::SIGBUS => "SIGBUS",
            _ => "unknown",
        };
        write!(
            f,
            "Host mapping fault recovered by static scalar shim (signal {signal}) code={} site={:?}",
            self.si_code, self.fault_site
        )
    }
}

impl std::error::Error for RawMappingFault {}

#[cfg(test)]
pub(crate) fn with_mapping_fault_context<T>(
    context: MappingFaultContext,
    operation: impl FnOnce() -> T,
) -> io::Result<T> {
    // Public Host access layers always enter through this checked context. A
    // BaseVM already owns a long-lived execution lease; direct maintenance
    // callers instead receive one explicit, short-lived lease for the whole
    // checked operation. Raw platform copy functions remain owner-gated.
    let mut session = super::super::MaintenanceAccessSession::enter()
        .map_err(|error| io::Error::other(error.to_string()))?;
    let result = signal::with_mapping_fault_context(context, operation);
    session
        .close()
        .map_err(|error| io::Error::other(error.to_string()))?;
    result
}

pub(crate) fn with_mapping_fault_context_for<T>(
    context: MappingFaultContext,
    barrier: &Arc<MappingBarrier>,
    operation: impl FnOnce() -> T,
) -> io::Result<T> {
    let mut session = super::super::MaintenanceAccessSession::enter()
        .map_err(|error| io::Error::other(error.to_string()))?;
    let result = signal::with_mapping_fault_context_for(context, barrier, operation);
    session
        .close()
        .map_err(|error| io::Error::other(error.to_string()))?;
    result
}

pub(crate) struct HostInstructionAccessScope {
    _scope: signal::ExecutionAccessScope,
}

impl HostInstructionAccessScope {
    /// The borrow proves that the segment-level mapping lease and static signal
    /// envelope remain installed for the complete fixed-RIP shim call.
    #[inline(always)]
    pub(crate) fn read_bound_scalar<const N: usize>(
        &self,
        scalar: super::super::mapping::BoundHostScalar<N>,
    ) -> io::Result<[u8; N]> {
        self._scope.read_bound_scalar(scalar.host_address())
    }

    #[inline(always)]
    pub(crate) fn write_bound_scalar<const N: usize>(
        &self,
        scalar: super::super::mapping::BoundHostScalar<N>,
        input: &[u8; N],
    ) -> io::Result<()> {
        self._scope.write_bound_scalar(scalar.host_address(), input)
    }
}

pub(crate) type MappingBarrier = signal::MappingBarrier;

pub(crate) fn new_mapping_barrier() -> Arc<MappingBarrier> {
    signal::new_mapping_barrier()
}

pub(crate) fn begin_instruction_access_scope(
    barrier: Arc<MappingBarrier>,
    data_window: (usize, usize),
    fetch_window: (usize, usize),
) -> io::Result<HostInstructionAccessScope> {
    signal::begin_execution_access_scope_for_windows(barrier, data_window, fetch_window)
        .map(|scope| HostInstructionAccessScope { _scope: scope })
}

pub(crate) struct MappingChangeGuard {
    _guard: signal::MappingChangeGuard,
}

pub(crate) fn begin_mapping_change_for(
    barrier: &Arc<MappingBarrier>,
) -> io::Result<MappingChangeGuard> {
    signal::begin_mapping_change_for(barrier).map(|guard| MappingChangeGuard { _guard: guard })
}

/// Test-only compatibility for owner-less component probes. Production runtime
/// mutation must use the owning engine's barrier above.
#[cfg(test)]
pub(crate) fn begin_mapping_change() -> io::Result<MappingChangeGuard> {
    signal::begin_mapping_change().map(|guard| MappingChangeGuard { _guard: guard })
}

fn native_protection(protection: HostPageProtection) -> libc::c_int {
    match protection {
        HostPageProtection::None => libc::PROT_NONE,
        HostPageProtection::Read => libc::PROT_READ,
        HostPageProtection::ReadWrite => libc::PROT_READ | libc::PROT_WRITE,
    }
}

// Test-only, thread-local OS call evidence; absent from all product builds.
#[cfg(test)]
thread_local! {
    static MAPPING_SYSCALLS: std::cell::Cell<[u64; 3]> = const { std::cell::Cell::new([0; 3]) };
    static FAIL_MAPPING_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static FAIL_PROTECT_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// A lexical, thread-local fault injection: fail one map/restore call after
/// `successful_calls` attempts, without interfering with other test workers.
#[cfg(test)]
pub(crate) fn fail_mapping_after_for_test(successful_calls: usize) -> MappingFailureForTest {
    FAIL_MAPPING_AFTER.with(|slot| assert!(slot.replace(Some(successful_calls)).is_none()));
    MappingFailureForTest
}

#[cfg(test)]
pub(crate) struct MappingFailureForTest;

#[cfg(test)]
impl Drop for MappingFailureForTest {
    fn drop(&mut self) {
        FAIL_MAPPING_AFTER.with(|slot| slot.set(None));
    }
}

#[cfg(test)]
fn check_mapping_failure_for_test() -> io::Result<()> {
    FAIL_MAPPING_AFTER.with(|slot| match slot.get() {
        Some(0) => {
            slot.set(None);
            Err(io::Error::other("injected mapping syscall failure"))
        }
        Some(left) => {
            slot.set(Some(left - 1));
            Ok(())
        }
        None => Ok(()),
    })
}

/// One-shot failure confined to this test thread and to protection calls.
#[cfg(test)]
pub(crate) fn fail_protect_after_for_test(successful_calls: usize) -> ProtectFailureForTest {
    FAIL_PROTECT_AFTER.with(|slot| assert!(slot.replace(Some(successful_calls)).is_none()));
    ProtectFailureForTest
}
#[cfg(test)]
pub(crate) struct ProtectFailureForTest;
#[cfg(test)]
impl Drop for ProtectFailureForTest {
    fn drop(&mut self) { FAIL_PROTECT_AFTER.with(|slot| slot.set(None)); }
}

#[cfg(test)]
fn record_mapping_syscall(index: usize) {
    MAPPING_SYSCALLS.with(|counts| {
        let mut value = counts.get();
        value[index] += 1;
        counts.set(value);
    });
}

#[cfg(test)]
pub(crate) fn mapping_syscalls_for_test() -> [u64; 3] {
    MAPPING_SYSCALLS.with(std::cell::Cell::get)
}

pub(crate) fn reserve(length: usize) -> io::Result<usize> {
    #[cfg(feature = "mmu-flow-profile")]
    let mut cost = crate::core::mmu_flow_profile::cost(
        crate::core::mmu_flow_profile::Counter::HostCostReserveSyscallCalls,
        crate::core::mmu_flow_profile::Counter::HostCostReserveSyscallPages,
        crate::core::mmu_flow_profile::Counter::HostCostReserveSyscallNs,
        length / super::super::HOST_PAGE_SIZE,
    );

    // SAFETY: anonymous mmap borrows no input; the safe owner releases the
    // exact returned range once all installed aliases are gone.
    #[cfg(test)]
    record_mapping_syscall(0);
    let address = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            length,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if address == libc::MAP_FAILED {
        Err(io::Error::last_os_error())
    } else {
        #[cfg(feature = "mmu-flow-profile")]
        cost.succeeded();
        // Zero, if allowed by the OS, is still an owned reservation; the public
        // payload starts after its leading guard page and is never null.
        Ok(address as usize)
    }
}

pub(crate) fn system_page_size() -> io::Result<usize> {
    // SAFETY: sysconf reads a process property and borrows no memory.
    let value = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if value <= 0 {
        Err(io::Error::last_os_error())
    } else {
        usize::try_from(value).map_err(|_| io::Error::other("Host page size does not fit usize"))
    }
}

pub(crate) fn unmap(address: usize, length: usize) -> io::Result<()> {
    #[cfg(feature = "mmu-flow-profile")]
    let mut cost = crate::core::mmu_flow_profile::cost(
        crate::core::mmu_flow_profile::Counter::HostCostUnmapSyscallCalls,
        crate::core::mmu_flow_profile::Counter::HostCostUnmapSyscallPages,
        crate::core::mmu_flow_profile::Counter::HostCostUnmapSyscallNs,
        length / super::super::HOST_PAGE_SIZE,
    );

    // SAFETY: only the owning window calls this with its original reservation.
    #[cfg(test)]
    record_mapping_syscall(2);
    if unsafe { libc::munmap(address as *mut c_void, length) } == 0 {
        #[cfg(feature = "mmu-flow-profile")]
        cost.succeeded();
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(crate) fn create_memfd(name: &CStr, length: usize) -> io::Result<OwnedFd> {
    let file_length = libc::off_t::try_from(length)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "length exceeds off_t"))?;
    // SAFETY: name is NUL-terminated and a successful descriptor is immediately
    // transferred to OwnedFd.
    let raw_fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: memfd_create returned a new descriptor owned by this call.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    // SAFETY: the live descriptor and checked off_t are valid inputs.
    if unsafe { libc::ftruncate(fd.as_raw_fd(), file_length) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

pub(crate) fn write_file_range(fd: &OwnedFd, offset: usize, bytes: &[u8]) -> io::Result<()> {
    let mut written = 0usize;
    while written < bytes.len() {
        let position = offset
            .checked_add(written)
            .and_then(|value| libc::off_t::try_from(value).ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset exceeds off_t"))?;
        // SAFETY: bytes remains live for the call and position was checked.
        let result = unsafe {
            libc::pwrite(
                fd.as_raw_fd(),
                bytes[written..].as_ptr().cast(),
                bytes.len() - written,
                position,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if result == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "pwrite made no progress",
            ));
        }
        written += result as usize;
    }
    Ok(())
}

/// Write one bounded contiguous file range directly from disjoint page
/// buffers.  The safe caller retains every slice for the complete call; this
/// boundary owns only the temporary iovec metadata and handles EINTR/short
/// writes without assembling a second copy of the page payload.
pub(crate) fn write_file_vectored(fd: &OwnedFd, offset: usize, slices: &[&[u8]]) -> io::Result<()> {
    if slices.is_empty() || slices.len() > libc::UIO_MAXIOV as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "vectored write requires a non-empty bounded iovec",
        ));
    }
    if slices.iter().any(|slice| slice.is_empty()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "vectored write does not accept empty slices",
        ));
    }
    let total_length = slices.iter().try_fold(0usize, |total, slice| {
        total
            .checked_add(slice.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "write length overflow"))
    })?;
    offset
        .checked_add(total_length)
        .and_then(|end| libc::off_t::try_from(end).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset exceeds off_t"))?;

    #[cfg(feature = "mmu-flow-profile")]
    let copy_cost = crate::core::mmu_flow_profile::cost(
        crate::core::mmu_flow_profile::Counter::HostCostMaterializeCopyCalls,
        crate::core::mmu_flow_profile::Counter::HostCostMaterializeCopyPages,
        crate::core::mmu_flow_profile::Counter::HostCostMaterializeCopyNs,
        slices.len(),
    );
    let mut iovecs = slices
        .iter()
        .map(|slice| libc::iovec {
            iov_base: slice.as_ptr().cast_mut().cast(),
            iov_len: slice.len(),
        })
        .collect::<Vec<_>>();
    #[cfg(feature = "mmu-flow-profile")]
    drop(copy_cost);
    let mut first_iovec = 0usize;
    let mut written = 0usize;
    while first_iovec < iovecs.len() {
        let position = offset
            .checked_add(written)
            .and_then(|value| libc::off_t::try_from(value).ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset exceeds off_t"))?;
        let iovec_count = libc::c_int::try_from(iovecs.len() - first_iovec)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many iovecs"))?;
        // SAFETY: every iovec points into an immutable caller-owned slice that
        // remains live for this call. The checked offset and bounded count are
        // valid, and pwritev does not retain either pointer after returning.
        let result = unsafe {
            libc::pwritev(
                fd.as_raw_fd(),
                iovecs[first_iovec..].as_ptr(),
                iovec_count,
                position,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if result == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "pwritev made no progress",
            ));
        }
        let advanced = usize::try_from(result)
            .map_err(|_| io::Error::other("pwritev returned an invalid byte count"))?;
        if advanced > total_length - written {
            return Err(io::Error::other(
                "pwritev returned more bytes than the supplied iovecs",
            ));
        }
        written += advanced;
        let mut remaining = advanced;
        while first_iovec < iovecs.len() && remaining >= iovecs[first_iovec].iov_len {
            remaining -= iovecs[first_iovec].iov_len;
            first_iovec += 1;
        }
        if remaining != 0 {
            let current = &mut iovecs[first_iovec];
            // SAFETY: remaining is strictly smaller than this iovec length, so
            // the advanced pointer stays inside the same live input slice.
            current.iov_base = unsafe {
                current
                    .iov_base
                    .cast::<u8>()
                    .add(remaining)
                    .cast::<c_void>()
            };
            current.iov_len -= remaining;
        }
    }
    debug_assert_eq!(written, total_length);
    Ok(())
}

pub(crate) fn zero_file_range(fd: &OwnedFd, offset: usize, length: usize) -> io::Result<()> {
    let page_size = super::super::HOST_PAGE_SIZE;
    if length == 0 || length % page_size != 0 || offset % page_size != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "only complete, page-aligned Host ranges can be cleared",
        ));
    }
    let offset = libc::off_t::try_from(offset)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset exceeds off_t"))?;

    #[cfg(feature = "mmu-flow-profile")]
    let mut cost = crate::core::mmu_flow_profile::cost(
        crate::core::mmu_flow_profile::Counter::HostCostReleaseSyscallCalls,
        crate::core::mmu_flow_profile::Counter::HostCostReleaseSyscallPages,
        crate::core::mmu_flow_profile::Counter::HostCostReleaseSyscallNs,
        length / super::super::HOST_PAGE_SIZE,
    );
    // SAFETY: every owning lease in this page-aligned run has no aliases or
    // borrowers. Hole punching frees the shmem pages while preserving file
    // length and zero-on-next-use semantics.
    if unsafe {
        libc::fallocate(
            fd.as_raw_fd(),
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            offset,
            length as libc::off_t,
        )
    } == 0
    {
        #[cfg(feature = "mmu-flow-profile")]
        cost.succeeded();
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
pub(crate) fn allocated_file_bytes(fd: &OwnedFd) -> io::Result<u64> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat initializes stat on success and the descriptor remains live.
    if unsafe { libc::fstat(fd.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() }.st_blocks as u64 * 512)
}

#[cfg(test)]
pub(crate) fn truncate_file_for_test(fd: &OwnedFd, length: usize) -> io::Result<()> {
    let length = libc::off_t::try_from(length)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "length exceeds off_t"))?;
    // SAFETY: the descriptor is live and the checked length is valid. Tests use
    // an isolated store to provoke SIGBUS from an already-installed alias.
    if unsafe { libc::ftruncate(fd.as_raw_fd(), length) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(crate) fn map_shared_fixed(
    address: usize,
    length: usize,
    protection: HostPageProtection,
    fd: &OwnedFd,
    file_offset: usize,
) -> io::Result<()> {
    let offset = libc::off_t::try_from(file_offset)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset exceeds off_t"))?;

    #[cfg(test)]
    check_mapping_failure_for_test()?;

    #[cfg(feature = "mmu-flow-profile")]
    let mut cost = crate::core::mmu_flow_profile::cost(
        crate::core::mmu_flow_profile::Counter::HostCostMapSyscallCalls,
        crate::core::mmu_flow_profile::Counter::HostCostMapSyscallPages,
        crate::core::mmu_flow_profile::Counter::HostCostMapSyscallNs,
        length / super::super::HOST_PAGE_SIZE,
    );
    // SAFETY: safe ownership code proved this exact range belongs to its
    // reservation and the fd offset has a live exclusive lease.
    #[cfg(test)]
    record_mapping_syscall(0);
    // Populate pages on first access; eager population adds setup work to every
    // short-lived transaction mapping, including pages the transaction never uses.
    let mapped = unsafe {
        libc::mmap(
            address as *mut c_void,
            length,
            native_protection(protection),
            libc::MAP_SHARED | libc::MAP_FIXED,
            fd.as_raw_fd(),
            offset,
        )
    };
    if mapped == libc::MAP_FAILED {
        Err(io::Error::last_os_error())
    } else if mapped as usize != address {
        Err(io::Error::other("MAP_FIXED returned a different address"))
    } else {
        #[cfg(feature = "mmu-flow-profile")]
        cost.succeeded();
        Ok(())
    }
}

pub(crate) fn protect(
    address: usize,
    length: usize,
    protection: HostPageProtection,
) -> io::Result<()> {
    #[cfg(feature = "mmu-flow-profile")]
    let mut cost = crate::core::mmu_flow_profile::cost(
        crate::core::mmu_flow_profile::Counter::HostCostProtectSyscallCalls,
        crate::core::mmu_flow_profile::Counter::HostCostProtectSyscallPages,
        crate::core::mmu_flow_profile::Counter::HostCostProtectSyscallNs,
        length / super::super::HOST_PAGE_SIZE,
    );

    // SAFETY: safe ownership code supplies an installed, page-aligned alias.
    #[cfg(test)]
    record_mapping_syscall(1);
    #[cfg(test)]
    FAIL_PROTECT_AFTER.with(|slot| match slot.get() {
        Some(0) => { slot.set(None); Err(io::Error::other("injected protection failure")) },
        Some(left) => { slot.set(Some(left - 1)); Ok(()) },
        None => Ok(()),
    })?;
    if unsafe {
        libc::mprotect(
            address as *mut c_void,
            length,
            native_protection(protection),
        )
    } == 0
    {
        #[cfg(feature = "mmu-flow-profile")]
        cost.succeeded();
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(crate) fn restore_reservation(address: usize, length: usize) -> io::Result<()> {
    #[cfg(test)]
    check_mapping_failure_for_test()?;
    #[cfg(feature = "mmu-flow-profile")]
    {
        crate::core::mmu_flow_profile::increment(
            crate::core::mmu_flow_profile::Counter::RestoreReservationCalls,
        );
        crate::core::mmu_flow_profile::increment_by(
            crate::core::mmu_flow_profile::Counter::RestoreReservationBytes,
            length as u64,
        );
    }

    #[cfg(feature = "mmu-flow-profile")]
    let mut cost = crate::core::mmu_flow_profile::cost(
        crate::core::mmu_flow_profile::Counter::HostCostRestoreSyscallCalls,
        crate::core::mmu_flow_profile::Counter::HostCostRestoreSyscallPages,
        crate::core::mmu_flow_profile::Counter::HostCostRestoreSyscallNs,
        length / super::super::HOST_PAGE_SIZE,
    );
    // SAFETY: safe ownership code restricts replacement to its own subrange.
    #[cfg(test)]
    record_mapping_syscall(0);
    let restored = unsafe {
        libc::mmap(
            address as *mut c_void,
            length,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
            -1,
            0,
        )
    };
    if restored == libc::MAP_FAILED {
        Err(io::Error::last_os_error())
    } else if restored as usize != address {
        Err(io::Error::other("MAP_FIXED returned a different address"))
    } else {
        #[cfg(feature = "mmu-flow-profile")]
        cost.succeeded();
        Ok(())
    }
}

pub(crate) fn copy_from_mapping(address: usize, output: &mut [u8]) -> io::Result<()> {
    signal::copy_from_mapping(address, output)
}

pub(crate) fn copy_page_from_mapping(
    address: usize,
    output: &mut [u8; super::super::HOST_PAGE_SIZE],
) -> io::Result<()> {
    signal::copy_page_from_mapping(address, output)
}

pub(crate) fn copy_to_mapping(address: usize, input: &[u8]) -> io::Result<()> {
    signal::copy_to_mapping(address, input)
}

#[inline]
pub(crate) fn read_bound_scalar_from_mapping<const N: usize>(
    scalar: super::super::mapping::BoundHostScalar<N>,
) -> io::Result<[u8; N]> {
    signal::read_bound_scalar_from_verified_mapping(scalar.host_address())
}

#[inline]
pub(crate) fn write_bound_scalar_to_mapping<const N: usize>(
    scalar: super::super::mapping::BoundHostScalar<N>,
    input: &[u8; N],
) -> io::Result<()> {
    signal::write_bound_scalar_to_verified_mapping(scalar.host_address(), input)
}

#[cfg(test)]
pub(crate) fn write_byte_for_test(address: usize, value: u8) {
    // SAFETY: component tests pass one in-range byte of a live RW alias.
    unsafe { (address as *mut u8).write(value) };
}

#[cfg(test)]
pub(crate) fn read_byte_for_test(address: usize) -> u8 {
    // SAFETY: component tests pass one in-range byte of a live readable alias.
    // This is deliberately volatile: fault probes may discard the returned
    // byte, but must still issue the Host PTE access in release builds.
    unsafe { (address as *const u8).read_volatile() }
}

#[cfg(test)]
pub(crate) fn read_with_expected_address_for_test(
    address: usize,
    expected_address: usize,
) -> io::Result<u8> {
    signal::read_with_expected_address_for_test(address, expected_address)
}

#[cfg(test)]
pub(crate) fn read_while_marked_handling_for_test(address: usize) -> io::Result<u8> {
    signal::read_while_marked_handling_for_test(address)
}

#[cfg(test)]
extern "C" fn exit_77_signal_handler(_signal: libc::c_int) {
    // SAFETY: _exit is async-signal-safe and does not run Rust destructors.
    unsafe { libc::_exit(77) }
}

#[cfg(test)]
pub(crate) fn install_exit_77_sigsegv_handler_for_test() -> io::Result<()> {
    install_sigsegv_action_for_test(libc::SA_RESTART, None)
}

#[cfg(test)]
pub(crate) fn install_reset_sigsegv_handler_for_test() -> io::Result<()> {
    install_sigsegv_action_for_test(libc::SA_RESETHAND, None)
}

#[cfg(test)]
pub(crate) fn install_masked_sigsegv_handler_for_test() -> io::Result<()> {
    install_sigsegv_action_for_test(0, Some(libc::SIGUSR1))
}

#[cfg(test)]
pub(crate) fn install_nodefer_sigsegv_handler_for_test() -> io::Result<()> {
    install_sigsegv_action_for_test(libc::SA_NODEFER, None)
}

#[cfg(test)]
fn install_sigsegv_action_for_test(
    flags: libc::c_int,
    masked_signal: Option<libc::c_int>,
) -> io::Result<()> {
    // SAFETY: zero is a valid starting representation; the mask and handler
    // fields are initialized before publication in an isolated child process.
    let mut action = unsafe { std::mem::MaybeUninit::<libc::sigaction>::zeroed().assume_init() };
    action.sa_sigaction = exit_77_signal_handler as *const () as libc::sighandler_t;
    action.sa_flags = flags;
    // SAFETY: action owns its sigset_t. Any requested signal is a valid Linux
    // signal constant supplied by the caller above.
    unsafe {
        libc::sigemptyset(&mut action.sa_mask);
        if let Some(signal) = masked_signal {
            if libc::sigaddset(&mut action.sa_mask, signal) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if libc::sigaction(libc::SIGSEGV, &action, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::fs::File;
    use std::os::unix::fs::FileExt;

    use super::*;

    #[test]
    fn vectored_file_write_preserves_slice_order_offset_and_input_validation() {
        let name = CString::new("txplane-pwritev-test").unwrap();
        let fd = create_memfd(&name, 64).unwrap();
        let first = [0x11; 7];
        let second = [0x22; 13];
        let third = [0x33; 5];

        write_file_vectored(&fd, 9, &[&first, &second, &third]).unwrap();
        assert_eq!(
            write_file_vectored(&fd, 0, &[]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            write_file_vectored(&fd, 0, &[&[]]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let file = File::from(fd);
        let mut output = [0u8; 25];
        file.read_exact_at(&mut output, 9).unwrap();
        assert_eq!(&output[..7], &first);
        assert_eq!(&output[7..20], &second);
        assert_eq!(&output[20..], &third);
    }
}
