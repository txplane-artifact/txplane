//! Controlled access to the published Host-MMU execution windows.
//!
//! This layer never derives authority from an installed `mmap`. The caller
//! supplies a frozen execution context. Candidate publication binds the shared
//! logical authority, actual D/F protections and fixed write-evidence targets.
//! Aligned scalar accesses use the independent fault-driven detector; HCALL,
//! control writes and bulk operations retain checked, separately scoped paths.
//! No failure retries with the software detector or GuestMemory.
//!
//! # Host D/F execution mappings
//!
//! Every published execution context uses two independent Host virtual-address
//! windows over the same canonical backing bytes:
//!
//! ```text
//! Guest load/store:        HostVA = D_base + zero_extend(GuestVA.wrapping_sub(D_guest_base))
//! Guest instruction fetch: HostVA = F_base + checked(GuestPC - F_guest_base)
//! ```
//!
//! `D` is the data window used only by Guest load/store operations. `F` is the
//! fetch window used only by the interpreter when it reads RV32 instruction
//! bytes. The Host CPU never executes those bytes, so Guest execute permission
//! is represented by a readable alias in `F`, not by Host `PROT_EXEC`.
//!
//! Two aliases are required because an interpreted fetch is otherwise just a
//! Host data read. With one mapping, making an execute-only Guest page readable
//! to the interpreter would also make it readable through the Guest load path.
//! Separate windows preserve that distinction while sharing one byte identity:
//!
//! ```text
//!                         canonical backing page
//!                            /             \
//!                    MAP_SHARED         MAP_SHARED
//!                        /                   \
//!             D alias: Guest data     F alias: Guest fetch
//! ```
//!
//! The logical projection is derived from a validated `MemoryViewTable` row:
//!
//! | Guest permission | D window | F window | Meaning |
//! | --- | --- | --- | --- |
//! | none | `PROT_NONE` | `PROT_NONE` | inaccessible |
//! | R | `PROT_READ` | `PROT_NONE` | data read only |
//! | R+W | `PROT_READ|PROT_WRITE` | `PROT_NONE` | data read/write |
//! | X | `PROT_NONE` | `PROT_READ` | instruction fetch only |
//! | R+X | `PROT_READ` | `PROT_READ` | data read and fetch |
//! | W without R | `PROT_NONE` | `PROT_NONE` | rejected by current semantics |
//! | W+X or R+W+X | not installed | not installed | rejected by Guest W^X |
//!
//! D uses a compact circular RV32 interval. The full-width wrapping subtraction
//! rotates the address space bijectively; a checked offset plus length must
//! still fit the Host reservation. Original Guest ranges must not cross 2^32.
//! This removes the unused gap between low slots and high object/Kernel data
//! without folding unrelated Guest addresses onto an authorized alias.
//! F uses the page-aligned linear envelope of actual executable pages.
//! A live window may retain capacity; unused addresses acquire no aliases.
//! Its address is `F_base + (GuestPC - F_guest_base)`, with checked subtraction
//! and full-width bounds. Every executable projection must fit: unusual
//! projections widen the envelope rather than lose an authorized page.
//! Reservations start as anonymous `PROT_NONE`; only actual authorized pages
//! get backing aliases. Their virtual size is not eager physical memory.
//!
//! D/F mappings are execution aliases, not the source of authority or bytes.
//! `MemoryViewTable`, `GlobalMap`, Grant results, page class, owner, View epoch,
//! and canonical generation decide whether an alias may be installed and used.
//! Canonical backing supplies the single byte identity; several valid views may
//! map the same backing page with different D permissions. Host maintenance and
//! control mappings are separate capabilities and must never become a shortcut
//! for interpreter fetch/load/store.
//!
//! A `HostAccessContext` selects the published pair. Kernel execution uses the
//! Kernel D/F windows; User execution additionally binds ViewID and execution
//! epoch. Fetch selects F, load/store select D, and every access checks the
//! bound canonical generation before touching the alias. HostVA, fd offset,
//! window identity, and generation remain Host-local and never enter Guest ABI
//! or consensus state.
//!
//! Window changes are prepared as candidates. All required aliases must be
//! installed successfully before publication; `HCALL_MEMORY_BATCH` does not
//! activate User execution, and only a later validated `HCALL_CONTEXT` may
//! select the new User pair. Retirement first prevents selection of the old
//! context, drains controlled accesses, revokes its D/F aliases, and invalidates
//! its generation. `PROT_NONE` revokes access but does not by itself release the
//! fd-backed page; backing reuse requires every old alias and lease to detach.
//!
//! Scalar data and fetch paths use their checked Guest-to-window offsets after
//! publication lifetime validation. Neither
//! performs logical page translation or alias
//! permission lookup. One signal-runtime check per controlled copy remains.
//! The old checked scalar implementation exists only under cfg(test) for
//! comparison; it is not a selectable production backend or a fault fallback.
//!
//! # Controlled mapping-fault recovery
//!
//! A protected D/F mapping can raise `SIGSEGV` or `SIGBUS`. Such a fault is
//! recoverable only when it comes from the one load/store instruction in a
//! registered assembly shim and its Host fault address is inside the exact
//! range armed for that access. The access path is:
//!
//! ```text
//! bind publication/owner/View/epoch, immutable authorization snapshot and PC/VA
//!   -> register the exact Host range, fault PC, and recovery PC in TLS
//!   -> execute the controlled assembly load/store through a D/F alias
//!   -> Host MMU raises SIGSEGV/SIGBUS for a protected or missing mapping
//!   -> signal handler matches signal + TLS + fault PC + fault address
//!   -> handler redirects the saved Host RIP to the shim recovery label
//!   -> shim returns an error instead of retrying the failed instruction
//!   -> classify the fixed recovered scene under the same access lease
//!   -> known protection denial + snapshot denial: GuestAccess / KernelFault
//!   -> authorized-but-faulting, SIGBUS or invalid scene/environment: HostFault
//!   -> terminal failures quarantine; normal GuestAccess may enter the Kernel
//! ```
//!
//! "Recovery" here means restoring Host control flow at a known error return.
//! It does not repair the mapping, roll back bytes, resume Guest execution, or
//! catch arbitrary process faults. A signal that does not match the registered
//! instruction and address is forwarded to the process's previous handler.
//! The shim creates no Rust reference into the mapping and does not jump across
//! an arbitrary Rust stack frame.
//!
//! A checked range operation may complete earlier byte accesses before a later
//! unexpected byte fault. Such a fault permanently poisons this runtime;
//! transaction-level candidate backing and publication rules, rather than the
//! signal shim, provide byte/response/evidence atomicity.

use std::sync::Arc;

use crate::core::exit_status::{host_fault_error, kernel_fault_error};
use crate::core::memory_access::{AccessFault, AccessOutcome};
use crate::core::memory_view::{
    AccessKind, MEMORY_PAGE_SIZE, MemoryViewError, MemoryViewTable, UserTranslation, WriteIntent,
    WritePermit,
};

#[cfg(feature = "host-mmu-diagnostics")]
use super::diagnostics;
use super::mapping::PreparedPageSegment;
use super::platform::{MappingAccessKind, MappingFaultContext};
use super::state::HostMmuRuntime;
#[cfg(test)]
use super::state::HostTranslationCacheKey;

/// Host-owned identity frozen for one controlled access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostAccessContext {
    Kernel {
        publication_id: u64,
        active_view_id: u32,
        active_view_epoch: u64,
        canonical_generation: u64,
        source_guest_pc: u32,
    },
    User {
        publication_id: u64,
        view_id: u32,
        execution_epoch: u64,
        canonical_generation: u64,
        source_guest_pc: u32,
    },
}

/// Bootstrap-validated identity of the interpreter-owned control region.
/// It carries no mutable alias and can only mint generation-bound, exact
/// one-shot writes after rechecking the live MemoryView classification.
#[derive(Debug)]
pub struct HostControlRegion {
    start: u32,
    len: u32,
}

/// Exact, generation-bound one-shot authority minted by `HostControlRegion`.
#[derive(Debug)]
pub struct HostControlWritePermit {
    engine_id: u64,
    publication_id: u64,
    canonical_generation: u64,
    source_guest_pc: u32,
    active_view_id: u32,
    active_view_epoch: u64,
    guest_address: u32,
    len: u32,
    segments: Vec<(u32, u32)>,
}

/// One direct USER output borrow. The HCALL layer remains responsible for its
/// operation whitelist and input/output non-overlap checks before requesting
/// this lease; the Host-MMU layer binds only memory authority and generation.
#[derive(Debug)]
pub struct HostUserOutputLease {
    context: HostAccessContext,
    guest_address: u32,
    capacity: u32,
}

impl HostAccessContext {
    pub(crate) fn publication_id(self) -> u64 {
        match self {
            Self::Kernel { publication_id, .. } | Self::User { publication_id, .. } => {
                publication_id
            }
        }
    }
    pub(crate) fn canonical_generation(self) -> u64 {
        match self {
            Self::Kernel {
                canonical_generation,
                ..
            }
            | Self::User {
                canonical_generation,
                ..
            } => canonical_generation,
        }
    }

    fn active_view_id(self) -> u32 {
        match self {
            Self::Kernel { active_view_id, .. } => active_view_id,
            Self::User { view_id, .. } => view_id,
        }
    }

    pub(crate) fn source_pc(self) -> u32 {
        match self {
            Self::Kernel {
                source_guest_pc, ..
            }
            | Self::User {
                source_guest_pc, ..
            } => source_guest_pc,
        }
    }

    pub(crate) fn with_source_pc(mut self, pc: u32) -> Self {
        match &mut self {
            Self::Kernel {
                source_guest_pc, ..
            }
            | Self::User {
                source_guest_pc, ..
            } => *source_guest_pc = pc,
        }
        self
    }

    pub(crate) fn mapping_fault_context(
        self,
        access_kind: MappingAccessKind,
        target_guest_address: u32,
        width: usize,
    ) -> AccessOutcome<MappingFaultContext> {
        let width =
            u32::try_from(width).map_err(|_| terminal("Host-MMU access width exceeds u32"))?;
        Ok(match self {
            Self::Kernel {
                active_view_id,
                active_view_epoch,
                canonical_generation,
                source_guest_pc,
                publication_id,
            } => MappingFaultContext {
                publication_id,
                window_id: 0,
                access_kind,
                source_guest_pc,
                target_guest_address,
                width,
                view_id: active_view_id,
                view_epoch: active_view_epoch,
                canonical_generation,
            },
            Self::User {
                view_id,
                execution_epoch,
                canonical_generation,
                source_guest_pc,
                publication_id,
            } => MappingFaultContext {
                publication_id,
                window_id: 0,
                access_kind,
                source_guest_pc,
                target_guest_address,
                width,
                view_id,
                view_epoch: execution_epoch,
                canonical_generation,
            },
        })
    }
}

impl HostControlRegion {
    pub fn register(tables: &MemoryViewTable, start: u32, len: u32) -> AccessOutcome<Self> {
        if len == 0 || start.checked_add(len).is_none() {
            return Err(terminal(
                "Host control region is empty or overflows GuestVA",
            ));
        }
        tables
            .translate_host_control(start, len)
            .map_err(|error| terminal(format!("invalid Host control region: {error:?}")))?;
        Ok(Self { start, len })
    }

    pub fn permit_write(
        &self,
        runtime: &HostMmuRuntime,
        tables: &MemoryViewTable,
        source_guest_pc: u32,
        active_view_id: u32,
        active_view_epoch: u64,
        guest_address: u32,
        len: u32,
    ) -> AccessOutcome<HostControlWritePermit> {
        if runtime.publication_id() != 0 && !runtime.matches_publication(tables) {
            runtime.quarantine();
            return Err(terminal(
                "Host control authority is not the published table",
            ));
        }
        if len == 0 || !contains_range(self.start, self.len, guest_address, len) {
            return Err(terminal("Host control write exceeds its registered region"));
        }
        let segments = tables
            .translate_host_control(guest_address, len)
            .map_err(|error| terminal(format!("Host control write lost authority: {error:?}")))?;
        for &(physical, segment_len) in &segments {
            runtime
                .canonical()
                .validate_control_write(physical, segment_len as usize)
                .map_err(|error| {
                    terminal(format!("Host control write preflight failed: {error}"))
                })?;
        }
        Ok(HostControlWritePermit {
            engine_id: runtime.engine_id(),
            publication_id: runtime.publication_id(),
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc,
            active_view_id,
            active_view_epoch,
            guest_address,
            len,
            segments,
        })
    }

    #[must_use]
    pub fn contains(&self, guest_address: u32, len: u32) -> bool {
        len != 0 && contains_range(self.start, self.len, guest_address, len)
    }
}

pub fn write_host_control(
    runtime: &mut HostMmuRuntime,
    tables: &MemoryViewTable,
    permit: HostControlWritePermit,
    input: &[u8],
) -> AccessOutcome<()> {
    if permit.engine_id != runtime.engine_id()
        || permit.publication_id != runtime.publication_id()
        || (runtime.publication_id() != 0 && !runtime.matches_publication(tables))
    {
        runtime.quarantine();
        return Err(terminal("stale/cross-engine Host control permit"));
    }
    if usize::try_from(permit.len).ok() != Some(input.len()) {
        return Err(terminal(
            "Host control write length does not match its permit",
        ));
    }
    validate_canonical_generation(runtime, permit.canonical_generation)?;
    let current_segments = tables
        .translate_host_control(permit.guest_address, permit.len)
        .map_err(|error| terminal(format!("Host control write lost authority: {error:?}")))?;
    if current_segments != permit.segments {
        return Err(terminal(
            "Host control write mapping changed after its permit was issued",
        ));
    }
    for &(physical, segment_len) in &permit.segments {
        runtime
            .canonical()
            .validate_control_write(physical, segment_len as usize)
            .map_err(|error| terminal(format!("Host control write preflight failed: {error}")))?;
    }

    let mapping_context = MappingFaultContext {
        publication_id: 0,
        window_id: 0,
        access_kind: MappingAccessKind::HostControlWrite,
        source_guest_pc: permit.source_guest_pc,
        target_guest_address: permit.guest_address,
        width: permit.len,
        view_id: permit.active_view_id,
        view_epoch: permit.active_view_epoch,
        canonical_generation: permit.canonical_generation,
    };
    // A control permit targets only host-sealed pages, not slot/object write
    // authority. Still pin the whole copy and quarantine partial-write faults.
    with_mapping_write(runtime, mapping_context, |runtime| {
        let mut input_cursor = 0usize;
        for (physical, segment_len) in permit.segments {
            let input_end = input_cursor + segment_len as usize;
            runtime
                .canonical_for_control()
                .ok_or_else(|| terminal("Host-MMU runtime is quarantined"))?
                .write_control_slice(physical, &input[input_cursor..input_end])
                .map_err(|error| {
                    terminal(format!(
                        "Host control write failed after mutation started at 0x{:08X}: {error}",
                        permit.guest_address
                    ))
                })?;
            input_cursor = input_end;
        }
        Ok(())
    })
}

pub fn lease_user_output(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    context: HostAccessContext,
    guest_address: u32,
    capacity: u32,
) -> AccessOutcome<HostUserOutputLease> {
    let HostAccessContext::User {
        view_id,
        execution_epoch,
        ..
    } = context
    else {
        return Err(terminal(
            "direct USER output requires a USER access context",
        ));
    };
    validate_runtime_generation(runtime, tables, context)?;
    let segments = validate_logical_range(
        tables,
        context,
        guest_address,
        capacity as usize,
        AccessKind::Write,
    )?;
    let windows = runtime
        .user_windows(view_id)
        .ok_or_else(|| terminal(format!("USER D window is unavailable for view {view_id}")))?;
    let mut cursor = guest_address;
    for &(_, segment_len) in &segments {
        windows.validate_data_write(view_id, execution_epoch, cursor, segment_len as usize)?;
        cursor = advance_guest(cursor, segment_len)?;
    }
    Ok(HostUserOutputLease {
        context,
        guest_address,
        capacity,
    })
}

pub fn write_host_user_output(
    runtime: &mut HostMmuRuntime,
    tables: &mut MemoryViewTable,
    lease: HostUserOutputLease,
    input: &[u8],
) -> AccessOutcome<()> {
    if input.len() > lease.capacity as usize {
        return Err(terminal("direct USER output exceeds its leased capacity"));
    }
    write_bytes(runtime, tables, lease.context, lease.guest_address, input)
}

/// Maintenance read after the VM has validated a named-view/span material borrow.
/// One barrier and fault context cover the entire copy, including unprojected pages.
pub(crate) fn read_material_segments(
    runtime: &HostMmuRuntime,
    segments: &[(u32, u32)],
    length: u32,
    view_id: u32,
    view_epoch: u64,
    guest_address: u32,
    source_guest_pc: u32,
) -> Result<Vec<u8>, String> {
    let context = MappingFaultContext {
        publication_id: 0,
        window_id: 0,
        access_kind: MappingAccessKind::DataRead,
        source_guest_pc,
        target_guest_address: guest_address,
        width: length,
        view_id,
        view_epoch,
        canonical_generation: runtime.canonical().generation(),
    };
    let mut output = vec![0; length as usize];
    let result =
        super::platform::with_mapping_fault_context_for(context, runtime.mapping_barrier(), || {
            let mut cursor = 0;
            for &(mut at, mut remaining) in segments {
                while remaining != 0 {
                    let take = remaining.min(MEMORY_PAGE_SIZE - at % MEMORY_PAGE_SIZE);
                    runtime
                        .canonical()
                        .read_material_slice(at, &mut output[cursor..cursor + take as usize])?;
                    cursor += take as usize;
                    remaining -= take;
                    if remaining != 0 {
                        at += take;
                    }
                }
            }
            Ok::<(), super::HostMmuError>(())
        })
        .map_err(|error| format!("material mapping context: {error}"))
        .and_then(|result| result.map_err(|error| format!("canonical material read: {error}")));
    if let Err(error) = result {
        runtime.quarantine();
        return Err(error);
    }
    Ok(output)
}

pub fn read_scalar<const N: usize>(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    context: HostAccessContext,
    guest_address: u32,
) -> AccessOutcome<[u8; N]> {
    validate_scalar_width::<N>(context)?;
    if guest_address as usize % N != 0 {
        // Explicit bulk/unaligned slow category, selected before any access;
        // never a retry after a direct-window fault.
        let bytes = read_bytes(runtime, tables, context, guest_address, N)?;
        return Ok(bytes.try_into().expect("validated scalar length"));
    }
    super::publication::read(runtime, tables, context, guest_address, false)
}

/// Kept as a component-level comparison implementation, never a fault fallback.
#[cfg(test)]
fn read_scalar_checked<const N: usize>(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    context: HostAccessContext,
    guest_address: u32,
) -> AccessOutcome<[u8; N]> {
    validate_scalar_width::<N>(context)?;
    validate_runtime_generation(runtime, tables, context)?;
    validate_scalar_logical(runtime, tables, context, guest_address, N, AccessKind::Read)?;
    let result = with_mapping_context(
        runtime,
        context,
        MappingAccessKind::DataRead,
        guest_address,
        N,
        || match context {
            HostAccessContext::Kernel {
                canonical_generation,
                ..
            } => runtime
                .kernel_windows()
                .ok_or_else(|| terminal("KERNEL D window is unavailable"))?
                .read_data(canonical_generation, guest_address),
            HostAccessContext::User {
                view_id,
                execution_epoch,
                ..
            } => runtime
                .user_windows(view_id)
                .ok_or_else(|| {
                    terminal(format!("USER D window is unavailable for view {view_id}"))
                })?
                .read_data(view_id, execution_epoch, guest_address),
        },
    );
    quarantine_after_mapping_fault(runtime, result)
}

/// Read a potentially cross-page range after validating every logical segment
/// and every Host alias. No Host byte is touched when any segment is rejected.
pub fn read_bytes(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    context: HostAccessContext,
    guest_address: u32,
    len: usize,
) -> AccessOutcome<Vec<u8>> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::range_read();
    validate_runtime_generation(runtime, tables, context)?;
    let segments = validate_logical_range(tables, context, guest_address, len, AccessKind::Read)?;
    if segments.is_empty() {
        return Ok(Vec::new());
    }

    let mut output = vec![0; len];
    let result = with_mapping_context(
        runtime,
        context,
        MappingAccessKind::DataRead,
        guest_address,
        len,
        || {
            // Resolve every alias under the same mapping read lease before
            // touching the first Host byte.  The prepared tokens eliminate
            // the former validate -> binary-search -> validate sequence at
            // each page transfer while preserving all-or-nothing admission.
            let prepared = prepare_data_read_segments(runtime, context, guest_address, &segments)?;
            let mut output_cursor = 0usize;
            for segment in prepared {
                let segment_len = segment.len();
                let output_end = output_cursor + segment_len;
                copy_prepared_data_read(
                    runtime,
                    context,
                    segment,
                    &mut output[output_cursor..output_end],
                )?;
                output_cursor = output_end;
            }
            Ok(())
        },
    );
    quarantine_after_mapping_fault(runtime, result)?;
    Ok(output)
}

pub fn fetch_instruction(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    context: HostAccessContext,
    guest_pc: u32,
) -> AccessOutcome<[u8; 4]> {
    super::publication::read(runtime, tables, context, guest_pc, true)
}

#[cfg(test)]
fn fetch_instruction_checked(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    context: HostAccessContext,
    guest_pc: u32,
) -> AccessOutcome<[u8; 4]> {
    validate_runtime_generation(runtime, tables, context)?;
    if guest_pc & 3 != 0 {
        return Err(logical_fault(
            context,
            guest_pc,
            4,
            MemoryViewError::InvalidRange,
        ));
    }
    validate_scalar_logical(runtime, tables, context, guest_pc, 4, AccessKind::Execute)?;
    let result = with_mapping_context(
        runtime,
        context,
        MappingAccessKind::InstructionFetch,
        guest_pc,
        4,
        || match context {
            HostAccessContext::Kernel {
                canonical_generation,
                ..
            } => runtime
                .kernel_windows()
                .ok_or_else(|| terminal("KERNEL F window is unavailable"))?
                .read_fetch(canonical_generation, guest_pc),
            HostAccessContext::User {
                view_id,
                execution_epoch,
                ..
            } => runtime
                .user_windows(view_id)
                .ok_or_else(|| {
                    terminal(format!("USER F window is unavailable for view {view_id}"))
                })?
                .read_fetch(view_id, execution_epoch, guest_pc),
        },
    );
    quarantine_after_mapping_fault(runtime, result)
}

/// Store one scalar through D and set the publication-bound evidence bit under
/// the same lease. The successful direct path has no fallible evidence sink.
pub fn write_scalar<const N: usize>(
    runtime: &mut HostMmuRuntime,
    tables: &mut MemoryViewTable,
    context: HostAccessContext,
    guest_address: u32,
    input: &[u8; N],
) -> AccessOutcome<()> {
    validate_scalar_width::<N>(context)?;
    if guest_address as usize % N != 0 {
        return write_bytes(runtime, tables, context, guest_address, input);
    }
    super::publication::write(runtime, tables, context, guest_address, input)
}

#[cfg(test)]
fn write_scalar_checked<const N: usize>(
    runtime: &mut HostMmuRuntime,
    tables: &mut MemoryViewTable,
    context: HostAccessContext,
    guest_address: u32,
    input: &[u8; N],
) -> AccessOutcome<()> {
    validate_scalar_width::<N>(context)?;
    validate_runtime_generation(runtime, tables, context)?;
    let physical = validate_scalar_logical(
        runtime,
        tables,
        context,
        guest_address,
        N,
        AccessKind::Write,
    )?;
    let backend_page = physical / MEMORY_PAGE_SIZE;
    let permit = resolve_write_permit(runtime, tables, context, backend_page)?;

    let mapping_context =
        context.mapping_fault_context(MappingAccessKind::DataWrite, guest_address, N)?;
    with_mapping_write(runtime, mapping_context, |runtime| {
        match context {
            HostAccessContext::Kernel {
                canonical_generation,
                ..
            } => runtime
                .kernel_windows_mut()
                .ok_or_else(|| terminal("KERNEL D window is unavailable"))?
                .write_data(canonical_generation, guest_address, input),
            HostAccessContext::User {
                view_id,
                execution_epoch,
                ..
            } => runtime
                .user_windows_mut(view_id)
                .ok_or_else(|| {
                    terminal(format!("USER D window is unavailable for view {view_id}"))
                })?
                .write_data(view_id, execution_epoch, guest_address, input),
        }?;
        tables
            .record_write_evidence(&permit, WriteIntent::Execution)
            .map_err(|error| {
                terminal(format!(
                    "write evidence failed after Host-MMU store at 0x{guest_address:08X}: {error:?}"
                ))
            })
    })
}

/// Write a potentially cross-page range. Logical translation, every
/// `WritePermit`, and every Host alias are resolved before the first byte is
/// stored, preserving the software backend's reject-without-partial-write rule.
/// An unexpected fault after mutation starts is terminal and must abort the VM.
pub fn write_bytes(
    runtime: &mut HostMmuRuntime,
    tables: &mut MemoryViewTable,
    context: HostAccessContext,
    guest_address: u32,
    input: &[u8],
) -> AccessOutcome<()> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::range_write();
    validate_runtime_generation(runtime, tables, context)?;
    let segments = validate_logical_range(
        tables,
        context,
        guest_address,
        input.len(),
        AccessKind::Write,
    )?;
    if segments.is_empty() {
        return Ok(());
    }

    let mut permits = Vec::with_capacity(segments.len());
    for &(physical, _) in &segments {
        let backend_page = physical / MEMORY_PAGE_SIZE;
        permits.push(resolve_write_permit(
            runtime,
            tables,
            context,
            backend_page,
        )?);
    }

    let mapping_context =
        context.mapping_fault_context(MappingAccessKind::DataWrite, guest_address, input.len())?;
    with_mapping_write(runtime, mapping_context, |runtime| {
        let prepared = prepare_data_write_segments(runtime, context, guest_address, &segments)?;
        let mut input_cursor = 0usize;
        for segment in prepared {
            let segment_len = segment.len();
            let input_end = input_cursor + segment_len;
            copy_prepared_data_write(runtime, context, segment, &input[input_cursor..input_end])?;
            input_cursor = input_end;
        }
        for permit in &permits {
            tables
                .record_write_evidence(permit, WriteIntent::Execution)
                .map_err(|error| {
                    terminal(format!(
                        "write evidence failed after Host-MMU range store at 0x{guest_address:08X}: \
                         {error:?}"
                    ))
                })?;
        }
        Ok(())
    })
}

/// Resolve all data-window aliases under the mapping lease before the first
/// guarded bulk read. Logical translation happened earlier; this phase binds
/// the published page projections that will be consumed without a second
/// alias-directory search.
fn prepare_data_read_segments(
    runtime: &HostMmuRuntime,
    context: HostAccessContext,
    guest_address: u32,
    segments: &[(u32, u32)],
) -> AccessOutcome<Vec<PreparedPageSegment>> {
    let mut prepared = Vec::with_capacity(segments.len());
    let mut cursor = guest_address;
    match context {
        HostAccessContext::Kernel {
            canonical_generation,
            ..
        } => {
            let windows = runtime
                .kernel_windows()
                .ok_or_else(|| terminal("KERNEL D window is unavailable"))?;
            for &(_, len) in segments {
                prepared.push(windows.prepare_data_read_segment(
                    canonical_generation,
                    cursor,
                    len as usize,
                )?);
                cursor = advance_guest(cursor, len)?;
            }
        }
        HostAccessContext::User {
            view_id,
            execution_epoch,
            ..
        } => {
            let windows = runtime.user_windows(view_id).ok_or_else(|| {
                terminal(format!("USER D window is unavailable for view {view_id}"))
            })?;
            for &(_, len) in segments {
                prepared.push(windows.prepare_data_read_segment(
                    view_id,
                    execution_epoch,
                    cursor,
                    len as usize,
                )?);
                cursor = advance_guest(cursor, len)?;
            }
        }
    }
    Ok(prepared)
}

fn copy_prepared_data_read(
    runtime: &HostMmuRuntime,
    context: HostAccessContext,
    segment: PreparedPageSegment,
    output: &mut [u8],
) -> AccessOutcome<()> {
    match context {
        HostAccessContext::Kernel { .. } => runtime
            .kernel_windows()
            .ok_or_else(|| terminal("KERNEL D window is unavailable"))?
            .copy_prepared_data_read(segment, output),
        HostAccessContext::User { view_id, .. } => runtime
            .user_windows(view_id)
            .ok_or_else(|| terminal(format!("USER D window is unavailable for view {view_id}")))?
            .copy_prepared_data_read(segment, output),
    }
}

/// Write counterpart to [`prepare_data_read_segments`]. Every token is built
/// before mutation, preserving the range write reject-without-partial-write
/// contract.
fn prepare_data_write_segments(
    runtime: &HostMmuRuntime,
    context: HostAccessContext,
    guest_address: u32,
    segments: &[(u32, u32)],
) -> AccessOutcome<Vec<PreparedPageSegment>> {
    let mut prepared = Vec::with_capacity(segments.len());
    let mut cursor = guest_address;
    match context {
        HostAccessContext::Kernel {
            canonical_generation,
            ..
        } => {
            let windows = runtime
                .kernel_windows()
                .ok_or_else(|| terminal("KERNEL D window is unavailable"))?;
            for &(_, len) in segments {
                prepared.push(windows.prepare_data_write_segment(
                    canonical_generation,
                    cursor,
                    len as usize,
                )?);
                cursor = advance_guest(cursor, len)?;
            }
        }
        HostAccessContext::User {
            view_id,
            execution_epoch,
            ..
        } => {
            let windows = runtime.user_windows(view_id).ok_or_else(|| {
                terminal(format!("USER D window is unavailable for view {view_id}"))
            })?;
            for &(_, len) in segments {
                prepared.push(windows.prepare_data_write_segment(
                    view_id,
                    execution_epoch,
                    cursor,
                    len as usize,
                )?);
                cursor = advance_guest(cursor, len)?;
            }
        }
    }
    Ok(prepared)
}

fn copy_prepared_data_write(
    runtime: &mut HostMmuRuntime,
    context: HostAccessContext,
    segment: PreparedPageSegment,
    input: &[u8],
) -> AccessOutcome<()> {
    match context {
        HostAccessContext::Kernel { .. } => runtime
            .kernel_windows_mut()
            .ok_or_else(|| terminal("KERNEL D window is unavailable"))?
            .copy_prepared_data_write(segment, input),
        HostAccessContext::User { view_id, .. } => runtime
            .user_windows_mut(view_id)
            .ok_or_else(|| terminal(format!("USER D window is unavailable for view {view_id}")))?
            .copy_prepared_data_write(segment, input),
    }
}

/// Pin mutation, evidence publication and failure isolation as one operation.
/// Preflight logical rejections happen before this helper. Once admitted, an
/// error may leave changed bytes/partial evidence; it is not a rollback. Set
/// faulted before releasing the mapping lease so no later access can resume.
fn with_mapping_write<T>(
    runtime: &mut HostMmuRuntime,
    context: MappingFaultContext,
    operation: impl FnOnce(&mut HostMmuRuntime) -> AccessOutcome<T>,
) -> AccessOutcome<T> {
    let barrier = Arc::clone(runtime.mapping_barrier());
    let result = super::platform::with_mapping_fault_context_for(context, &barrier, || {
        let result = operation(runtime);
        quarantine_after_mapping_fault(runtime, result)
    })
    .map_err(|error| {
        terminal(format!(
            "could not bind Host-MMU write fault context: {error}"
        ))
    })
    .and_then(|result| result);
    // Context setup itself can fail before the closure runs; it is a Host
    // infrastructure fault too, never permission to enter the software path.
    quarantine_after_mapping_fault(runtime, result)
}

/// Logical access has already succeeded. Missing write-evidence authority is
/// therefore a Host invariant failure, not a recoverable Guest permission error.
/// Resolve every permit before mutation, and quarantine even though no byte has
/// been stored yet: a damaged owner table cannot authorize later execution.
fn resolve_write_permit(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    context: HostAccessContext,
    backend_page: u32,
) -> AccessOutcome<WritePermit> {
    quarantine_after_mapping_fault(
        runtime,
        tables
            .write_permit(context.active_view_id(), backend_page)
            .map_err(|error| {
                terminal(format!(
                    "Host-MMU write authority is invalid for backend page {backend_page}: {error:?}"
                ))
            }),
    )
}

fn validate_runtime_generation(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    context: HostAccessContext,
) -> AccessOutcome<()> {
    if !runtime.matches_publication(tables) || context.publication_id() != runtime.publication_id()
    {
        runtime.quarantine();
        return Err(terminal("Host authorization table is no longer published"));
    }
    validate_canonical_generation(runtime, context.canonical_generation())
}

fn quarantine_after_mapping_fault<T>(
    runtime: &HostMmuRuntime,
    result: AccessOutcome<T>,
) -> AccessOutcome<T> {
    // A logical USER permission denial is an expected Guest exception and
    // must not turn a reusable Host owner into a poisoned runtime.  Only an
    // already typed terminal error represents a Host/KERNEL invariant or
    // recovered mapping fault that requires isolation.
    if result
        .as_ref()
        .err()
        .is_some_and(|fault| fault.is_terminal())
    {
        runtime.quarantine();
    }
    result
}

fn with_mapping_context<T>(
    runtime: &HostMmuRuntime,
    context: HostAccessContext,
    access_kind: MappingAccessKind,
    guest_address: u32,
    width: usize,
    operation: impl FnOnce() -> AccessOutcome<T>,
) -> AccessOutcome<T> {
    let mapping_context = context.mapping_fault_context(access_kind, guest_address, width)?;
    super::platform::with_mapping_fault_context_for(
        mapping_context,
        runtime.mapping_barrier(),
        operation,
    )
    .map_err(|error| terminal(format!("could not bind Host-MMU fault context: {error}")))?
}

fn validate_canonical_generation(runtime: &HostMmuRuntime, expected: u64) -> AccessOutcome<()> {
    if runtime.is_poisoned() {
        return Err(terminal("Host-MMU runtime is quarantined"));
    }
    if runtime.state() == crate::core::memory_backend::MemoryBackendState::HostReclaimed {
        return Err(terminal("Host-MMU runtime has been reclaimed"));
    }
    let actual = runtime.canonical().generation();
    if expected != actual {
        return Err(terminal(format!(
            "stale Host-MMU access context: expected canonical generation {expected}, current {actual}"
        )));
    }
    Ok(())
}

fn contains_range(container_start: u32, container_len: u32, start: u32, len: u32) -> bool {
    let Some(container_end) = container_start.checked_add(container_len) else {
        return false;
    };
    let Some(end) = start.checked_add(len) else {
        return false;
    };
    start >= container_start && end <= container_end
}

fn validate_scalar_width<const N: usize>(context: HostAccessContext) -> AccessOutcome<()> {
    if matches!(N, 1 | 2 | 4) {
        Ok(())
    } else {
        Err(logical_fault(context, 0, N, MemoryViewError::InvalidRange))
    }
}

#[cfg(test)]
fn validate_logical(
    tables: &MemoryViewTable,
    context: HostAccessContext,
    guest_address: u32,
    len: usize,
    access: AccessKind,
) -> AccessOutcome<u32> {
    let len = u32::try_from(len)
        .map_err(|_| logical_fault(context, guest_address, len, MemoryViewError::InvalidRange))?;
    match context {
        HostAccessContext::Kernel { .. } if access == AccessKind::Execute => tables
            .translate_kernel_code_one(guest_address, len)
            .map_err(|error| logical_fault(context, guest_address, len as usize, error)),
        HostAccessContext::Kernel { .. } => tables
            .translate_kernel_one(guest_address, len, access)
            .map_err(|error| logical_fault(context, guest_address, len as usize, error)),
        HostAccessContext::User {
            view_id,
            execution_epoch,
            ..
        } => validated_user_translation(tables, view_id, execution_epoch)?
            .translate_one(guest_address, len, access)
            .map_err(|error| logical_fault(context, guest_address, len as usize, error)),
    }
}

/// Resolve one scalar logical access through a bounded Host-local page cache.
///
/// The cache is deliberately narrower than a permission cache.  A USER hit
/// still resolves the live view once to prove that its epoch is current; every
/// hit is also keyed by `MemoryViewTable`'s invalidation generation and later
/// goes through the published D/F window.  Stores still resolve a fresh
/// `WritePermit` after this function.  Thus a cache hit removes only repeated
/// page-map traversal, never any authority, generation, signal, or alias
/// validation.
#[cfg(test)]
fn validate_scalar_logical(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    context: HostAccessContext,
    guest_address: u32,
    len: usize,
    access: AccessKind,
) -> AccessOutcome<u32> {
    let len_u32 = u32::try_from(len)
        .map_err(|_| logical_fault(context, guest_address, len, MemoryViewError::InvalidRange))?;
    let Some(last_address) = len_u32
        .checked_sub(1)
        .and_then(|last| guest_address.checked_add(last))
    else {
        return validate_logical(tables, context, guest_address, len, access);
    };
    let virtual_page = guest_address / MEMORY_PAGE_SIZE;
    if last_address / MEMORY_PAGE_SIZE != virtual_page {
        return validate_logical(tables, context, guest_address, len, access);
    }
    let translation_generation = tables.access_revision();

    let (user, view_id, view_epoch) = match context {
        HostAccessContext::Kernel {
            active_view_id,
            active_view_epoch,
            ..
        } => (false, active_view_id, active_view_epoch),
        HostAccessContext::User {
            view_id,
            execution_epoch,
            ..
        } => (true, view_id, execution_epoch),
    };
    let key = HostTranslationCacheKey::new(
        access,
        user,
        view_id,
        view_epoch,
        context.canonical_generation(),
        translation_generation,
        virtual_page,
    );

    // Preserve stale/missing USER-view fault precedence even on a nominal
    // cache hit.  This ends its borrow before a later window/evidence access.
    let user_translation = match context {
        HostAccessContext::User {
            view_id,
            execution_epoch,
            ..
        } => Some(validated_user_translation(
            tables,
            view_id,
            execution_epoch,
        )?),
        HostAccessContext::Kernel { .. } => None,
    };

    if let Some(backend_page) = runtime.cached_translation(key) {
        return Ok(backend_page * MEMORY_PAGE_SIZE + guest_address % MEMORY_PAGE_SIZE);
    }

    let physical = match (context, user_translation) {
        (HostAccessContext::Kernel { .. }, _) if access == AccessKind::Execute => tables
            .translate_kernel_code_one(guest_address, len_u32)
            .map_err(|error| logical_fault(context, guest_address, len, error))?,
        (HostAccessContext::Kernel { .. }, _) => tables
            .translate_kernel_one(guest_address, len_u32, access)
            .map_err(|error| logical_fault(context, guest_address, len, error))?,
        (HostAccessContext::User { .. }, Some(translation)) => translation
            .translate_one(guest_address, len_u32, access)
            .map_err(|error| logical_fault(context, guest_address, len, error))?,
        (HostAccessContext::User { .. }, None) => {
            unreachable!("USER Host access must retain its validated translation")
        }
    };

    // A page translation must preserve the in-page byte offset.  Do not cache
    // a malformed result: returning it keeps the established logical error
    // behavior while refusing to turn a table invariant failure into reuse.
    if physical % MEMORY_PAGE_SIZE == guest_address % MEMORY_PAGE_SIZE {
        runtime.cache_translation(key, physical / MEMORY_PAGE_SIZE);
    }
    Ok(physical)
}

fn validate_logical_range(
    tables: &MemoryViewTable,
    context: HostAccessContext,
    guest_address: u32,
    len: usize,
    access: AccessKind,
) -> AccessOutcome<Vec<(u32, u32)>> {
    let len = u32::try_from(len)
        .map_err(|_| logical_fault(context, guest_address, len, MemoryViewError::InvalidRange))?;
    match context {
        HostAccessContext::Kernel { .. } => tables
            .translate_kernel(guest_address, len, access)
            .map_err(|error| logical_fault(context, guest_address, len as usize, error)),
        HostAccessContext::User {
            view_id,
            execution_epoch,
            ..
        } => validated_user_translation(tables, view_id, execution_epoch)?
            .translate(guest_address, len, access)
            .map_err(|error| logical_fault(context, guest_address, len as usize, error)),
    }
}

/// Epoch and permissions are checked against one borrowed row, not two hash
/// lookups or a cached snapshot. The borrow ends before any store/evidence or
/// table publication; a later access must resolve the live row again.
fn validated_user_translation(
    tables: &MemoryViewTable,
    view_id: u32,
    execution_epoch: u64,
) -> AccessOutcome<UserTranslation<'_>> {
    let translation = tables.user_translation(view_id).map_err(|_| {
        terminal(format!(
            "Host-MMU access references missing USER view {view_id}"
        ))
    })?;
    let metadata = translation.metadata();
    if metadata.execution_epoch != execution_epoch {
        return Err(terminal(format!(
            "Host-MMU access references stale USER view {view_id}: expected epoch \
             {execution_epoch}, current {}",
            metadata.execution_epoch
        )));
    }
    Ok(translation)
}

fn advance_guest(guest_address: u32, len: u32) -> AccessOutcome<u32> {
    guest_address
        .checked_add(len)
        .ok_or_else(|| terminal("Host-MMU GuestVA range overflow after validation"))
}

fn logical_fault(
    context: HostAccessContext,
    address: u32,
    len: usize,
    error: MemoryViewError,
) -> AccessFault {
    let detail = format!("Host-MMU logical access at 0x{address:08X} len={len}: {error:?}");
    match context {
        HostAccessContext::User { .. } => AccessFault::GuestAccess(detail),
        HostAccessContext::Kernel { .. } => AccessFault::Terminal(kernel_fault_error(detail)),
    }
}

fn terminal(message: impl AsRef<str>) -> AccessFault {
    AccessFault::Terminal(host_fault_error(message))
}

#[cfg(test)]
mod tests {
    use super::*;
    // Existing component assertions use the legacy public error shape. Keep
    // those assertions while exercising the production Scheme-2 entry; new
    // structured-scene cases below call super directly and inspect its metadata.
    fn legacy_shape<T>(result: AccessOutcome<T>) -> AccessOutcome<T> {
        result.map_err(|fault| {
            if matches!(fault, AccessFault::Detected(_)) {
                if fault.is_terminal() {
                    AccessFault::Terminal(fault.into_detail())
                } else {
                    AccessFault::GuestAccess(fault.into_detail())
                }
            } else {
                fault
            }
        })
    }
    fn read_scalar<const N: usize>(
        runtime: &HostMmuRuntime,
        tables: &MemoryViewTable,
        context: HostAccessContext,
        address: u32,
    ) -> AccessOutcome<[u8; N]> {
        legacy_shape(super::read_scalar(runtime, tables, context, address))
    }
    fn write_scalar<const N: usize>(
        runtime: &mut HostMmuRuntime,
        tables: &mut MemoryViewTable,
        context: HostAccessContext,
        address: u32,
        bytes: &[u8; N],
    ) -> AccessOutcome<()> {
        legacy_shape(super::write_scalar(
            runtime, tables, context, address, bytes,
        ))
    }
    fn fetch_instruction(
        runtime: &HostMmuRuntime,
        tables: &MemoryViewTable,
        context: HostAccessContext,
        pc: u32,
    ) -> AccessOutcome<[u8; 4]> {
        legacy_shape(super::fetch_instruction(runtime, tables, context, pc))
    }
    use crate::core::host_mmu::HostPageProtection;
    #[cfg(target_family = "unix")]
    use std::process::Command;
    use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_U, PAGE_W, PAGE_X};
    use txplane_abi::suite::stable_v1::layout::AddressSpaceProfileV1;

    use crate::core::domain_load::MemberIndex;
    use crate::core::guest_memory::GuestMemory;
    use crate::core::memory_txn::MemoryTransaction;
    use crate::core::memory_view::MemoryBackendConfig;

    const DATA_VA: u32 = 0x4000;
    const CODE_VA: u32 = 0x5000;
    const OBJECT_VA: u32 = 0xC000;
    const CONTROL_VA: u32 = 0xE000;
    const OBJECT_HANDLE: u32 = 41;
    const DETACH_FAILURE_CHILD: &str = "TXPLANE_HOST_MMU_DETACH_FAILURE_CHILD";
    const SIGNAL_REPLACED_RUNTIME_CHILD: &str = "TXPLANE_HOST_MMU_SIGNAL_REPLACED_RUNTIME_CHILD";

    fn fixture() -> (MemoryViewTable, GuestMemory, HostMmuRuntime, u32, u32, u32) {
        fixture_with_object_pages(2)
    }

    fn fixture_with_object_pages(object_pages: u32) -> (MemoryViewTable, GuestMemory, HostMmuRuntime, u32, u32, u32) {
        let backend_pages = (object_pages + 8).max(16);
        let control_va = (OBJECT_VA + object_pages * MEMORY_PAGE_SIZE).max(CONTROL_VA);
        let mut tables = MemoryViewTable::new();
        let config = MemoryBackendConfig {
            backend_page_count: backend_pages,
            alloc_base_page: 1,
            alloc_limit_page: backend_pages,
            user_arena_base: DATA_VA,
            slot_span: 0x4000,
            max_slots: 2,
        };
        tables
            .configure_with_profile(
                config,
                AddressSpaceProfileV1 {
                    version: AddressSpaceProfileV1::VERSION,
                    user_arena_base: DATA_VA,
                    slot_span: 0x4000,
                    object_arena_base: OBJECT_VA,
                    kernel_base: control_va,
                },
            )
            .unwrap();
        let (data_span, _) = tables.alloc_zero_span(1).unwrap();
        let (code_span, _) = tables.alloc_zero_span(1).unwrap();
        let (object_span, _) = tables.alloc_zero_span(object_pages).unwrap();
        let (control_span, _) = tables.alloc_zero_span(1).unwrap();
        let data_page = tables.span_backend_page(data_span).unwrap().0;
        let code_page = tables.span_backend_page(code_span).unwrap().0;
        let object_page = tables.span_backend_page(object_span).unwrap().0;
        let control_page = tables.span_backend_page(control_span).unwrap().0;
        tables
            .bind_global(DATA_VA, 1, data_span, 0, PAGE_R | PAGE_W)
            .unwrap();
        tables
            .bind_global(CODE_VA, 1, code_span, 0, PAGE_R | PAGE_X)
            .unwrap();
        tables
            .bind_global(OBJECT_VA, object_pages, object_span, 0, PAGE_R | PAGE_W)
            .unwrap();
        tables
            .bind_global(control_va, 1, control_span, 0, PAGE_R)
            .unwrap();
        tables.seal_kernel_read_only(control_va, 1).unwrap();
        tables
            .register_object_watch_pages(OBJECT_HANDLE, object_page..object_page + object_pages)
            .unwrap();
        let view_id = tables.create_slot_view(0).unwrap();
        tables
            .set_view_perm(view_id, DATA_VA, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        tables
            .set_view_perm(view_id, CODE_VA, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        tables
            .set_view_perm(view_id, OBJECT_VA, object_pages, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        tables.publish_cold_backing(0, 7, view_id).unwrap();

        let mut memory = GuestMemory::new((backend_pages * MEMORY_PAGE_SIZE) as usize);
        memory
            .write_bytes(data_page * MEMORY_PAGE_SIZE + 8, &[0x11, 0x22, 0x33, 0x44])
            .unwrap();
        memory
            .write_bytes(code_page * MEMORY_PAGE_SIZE, &[0x13, 0x00, 0x00, 0x00])
            .unwrap();
        memory
            .write_bytes(object_page * MEMORY_PAGE_SIZE + 4, &[0x71])
            .unwrap();
        memory
            .write_bytes(
                object_page * MEMORY_PAGE_SIZE + MEMORY_PAGE_SIZE - 2,
                &[0x81, 0x82],
            )
            .unwrap();
        if object_pages > 1 {
            memory.write_bytes((object_page + 1) * MEMORY_PAGE_SIZE, &[0x83, 0x84]).unwrap();
        }
        memory
            .write_bytes(
                control_page * MEMORY_PAGE_SIZE + 8,
                &[0x31, 0x32, 0x33, 0x34],
            )
            .unwrap();
        memory.clear_dirty_pages([
            data_page,
            code_page,
            object_page,
            object_page + 1,
            control_page,
        ]);

        let mut runtime = HostMmuRuntime::new(memory.logical_len()).unwrap();
        let prepared = runtime
            .prepare_transaction(
                MemoryTransaction::begin(&tables),
                &mut tables,
                &memory,
                Some(view_id),
            )
            .unwrap();
        runtime.install(prepared).unwrap();
        assert!(tables.has_prebound_runtime_write_capacity_for_test(data_page));
        assert!(tables.has_prebound_runtime_write_capacity_for_test(object_page));
        if object_pages > 1 {
            assert!(tables.has_prebound_runtime_write_capacity_for_test(object_page + 1));
        }
        (tables, memory, runtime, view_id, data_page, object_page)
    }

    fn publish_deferred_projection(
        tables: &mut MemoryViewTable, memory: &GuestMemory, runtime: &mut HostMmuRuntime,
        view: u32, permission: Option<txplane_abi::suite::stable_v1::core::PagePermV1>,
    ) {
        let mut shadow = tables.clone();
        if let Some(permission) = permission {
            shadow.set_view_perm(view, OBJECT_VA, 2, permission).unwrap();
        } else {
            shadow.clear_view_perm(view, OBJECT_VA, 2).unwrap();
        }
        let mut tx = MemoryTransaction::begin(&shadow);
        // Model a retiring/suspended current frame, as supplied by the KERNEL gate.
        tx.set_execution_view(Some(view));
        tx.defer_user_permissions_until_context(true);
        let candidate = runtime.prepare_transaction(tx, tables, memory, None).unwrap();
        runtime.install(candidate).unwrap();
    }

    #[test]
    fn deferred_parent_cannot_be_selected_or_accessed_before_convergence() {
        for forge_current in [false, true] {
        let (mut tables, memory, mut runtime, view, _, object_page) = fixture();
        let old = user_context(&tables, &runtime, view);
        publish_deferred_projection(&mut tables, &memory, &mut runtime, view, Some(PAGE_U | PAGE_R));
        assert_eq!(tables.view_perm(view, OBJECT_VA), Some(PAGE_U | PAGE_R));
        assert!(runtime.user_windows(view).is_none());
        assert!(runtime.user_windows_mut(view).is_none());
        // Both a stale old publication and a freshly forged view selection
        // fail closed despite the dormant physical W PTE.
        let context = if forge_current { user_context(&tables, &runtime, view) } else { old };
        assert!(write_scalar(&mut runtime, &mut tables, context, OBJECT_VA + 4, &[0xaa]).is_err());
        assert_eq!(runtime.canonical().read::<1>(object_page * MEMORY_PAGE_SIZE + 4).unwrap(), [0x71]);
        assert!(runtime.is_poisoned());
        runtime.reclaim().unwrap();
        assert_eq!(runtime.resource_usage().aliases, 0);
        }
    }

    #[test]
    fn deferred_parent_reentry_installs_reduced_current_authority() {
        let (mut tables, memory, mut runtime, view, _, _) = fixture();
        publish_deferred_projection(&mut tables, &memory, &mut runtime, view, Some(PAGE_U | PAGE_R));
        let epoch = tables.resolve_view(view).unwrap().execution_epoch;
        runtime.converge_user_permissions(&tables, view, epoch).unwrap();
        let current = user_context(&tables, &runtime, view);
        assert_eq!(read_scalar::<1>(&runtime, &tables, current, OBJECT_VA + 4).unwrap(), [0x71]);
        assert!(matches!(write_scalar(&mut runtime, &mut tables, current, OBJECT_VA + 4, &[0xaa]), Err(AccessFault::GuestAccess(_))));
        assert!(!runtime.is_poisoned());
        assert_eq!(tables.batch_object_watch(&[OBJECT_HANDLE]).unwrap(), [false]);
        runtime.reclaim().unwrap();
    }

    #[test]
    fn deferred_parent_candidate_drop_preserves_original_capability() {
        let (mut tables, memory, mut runtime, view, _, _) = fixture();
        let old = user_context(&tables, &runtime, view);
        let mut shadow = tables.clone();
        shadow.clear_view_perm(view, OBJECT_VA, 2).unwrap();
        let mut tx = MemoryTransaction::begin(&shadow);
        tx.set_execution_view(Some(view));
        tx.defer_user_permissions_until_context(true);
        let candidate = runtime.prepare_transaction(tx, &mut tables, &memory, None).unwrap();
        drop(candidate);
        assert!(runtime.user_windows(view).is_some());
        assert_eq!(runtime.publication_id(), old.publication_id());
        assert_eq!(read_scalar::<1>(&runtime, &tables, old, OBJECT_VA + 4).unwrap(), [0x71]);
        assert_eq!(tables.view_perm(view, OBJECT_VA), Some(PAGE_U | PAGE_R | PAGE_W));
        runtime.reclaim().unwrap();
    }

    #[test]
    fn deferred_parent_wrong_execution_epoch_cannot_reactivate() {
        let (mut tables, memory, mut runtime, view, _, _) = fixture();
        publish_deferred_projection(&mut tables, &memory, &mut runtime, view, None);
        let epoch = tables.resolve_view(view).unwrap().execution_epoch;
        assert!(runtime.converge_user_permissions(&tables, view, epoch + 1).is_err());
        assert!(runtime.is_poisoned());
        assert!(runtime.user_windows(view).is_none());
        runtime.reclaim().unwrap();
        assert_eq!(runtime.resource_usage().aliases, 0);
    }

    #[test]
    fn deferred_parent_cancelled_clear_reuses_physical_mapping_and_keeps_write_evidence() {
        use crate::core::host_mmu::execution::mapping_syscalls_for_test;
        let (mut tables, memory, mut runtime, view, _, object_page) = fixture();
        let before = mapping_syscalls_for_test();
        #[cfg(feature = "mmu-flow-profile")]
        let flow_before = crate::core::mmu_flow_profile::snapshot();
        publish_deferred_projection(&mut tables, &memory, &mut runtime, view, None);
        assert!(runtime.user_windows(view).is_none());
        assert_eq!(tables.view_perm(view, OBJECT_VA), None);
        publish_deferred_projection(&mut tables, &memory, &mut runtime, view, Some(PAGE_U | PAGE_R | PAGE_W));
        assert!(runtime.user_windows(view).is_some());
        let calls = mapping_syscalls_for_test();
        // Each candidate still reserves/releases its canonical maintenance
        // window. Those calls are not USER alias changes.
        assert_eq!(calls[1], before[1], "no USER mprotect during the cancelled clear");
        #[cfg(feature = "mmu-flow-profile")]
        {
            use crate::core::mmu_flow_profile::{self as flow, Counter};
            let after = flow::snapshot();
            for counter in [Counter::HostCostMapSyscallCalls, Counter::HostCostRestoreSyscallCalls, Counter::HostCostProtectSyscallCalls] {
                assert_eq!(after.counter(counter), flow_before.counter(counter));
            }
        }
        let context = user_context(&tables, &runtime, view);
        write_scalar(&mut runtime, &mut tables, context, OBJECT_VA + 4, &[0x71]).unwrap();
        assert_eq!(tables.batch_object_watch(&[OBJECT_HANDLE]).unwrap(), [true]);
        assert_eq!(runtime.canonical().read::<1>(object_page * MEMORY_PAGE_SIZE + 4).unwrap(), [0x71]);
        runtime.reclaim().unwrap();
        assert_eq!(runtime.resource_usage().aliases, 0);
    }

    #[test]
    fn deferred_parent_mapping_failure_quarantines_before_reentry() {
        use crate::core::host_mmu::execution::fail_mapping_after_for_test;
        let (mut tables, memory, mut runtime, view, _, _) = fixture();
        publish_deferred_projection(&mut tables, &memory, &mut runtime, view, None);
        let fail = fail_mapping_after_for_test(0);
        let epoch = tables.resolve_view(view).unwrap().execution_epoch;
        assert!(runtime.converge_user_permissions(&tables, view, epoch).is_err());
        drop(fail);
        assert!(runtime.is_poisoned());
        assert!(runtime.user_windows(view).is_none());
        assert_eq!(tables.view_perm(view, OBJECT_VA), None);
        runtime.reclaim().unwrap();
        assert_eq!(runtime.resource_usage().aliases, 0);
        assert_eq!(runtime.resource_usage().pages, 0);
    }

    #[test]
    fn deferred_parent_backing_replacement_is_immediate_and_never_reuses_old_bytes() {
        use host_call::memory::MemoryTransactionOps;
        let (mut tables, memory, mut runtime, view, _, object_page) = fixture();
        publish_deferred_projection(&mut tables, &memory, &mut runtime, view, None);
        let old_span = tables.global_binding(OBJECT_VA).unwrap().span;
        let mut tx = MemoryTransaction::begin(&tables);
        tx.unbind_global(OBJECT_VA, 2).unwrap();
        tx.drop_span(old_span).unwrap();
        let new_span = tx.alloc_zero_span(2).unwrap();
        tx.bind_global(OBJECT_VA, 2, new_span, PAGE_R | PAGE_W).unwrap();
        tx.set_view_perm(view, OBJECT_VA, 2, PAGE_U | PAGE_R).unwrap();
        tx.set_execution_view(Some(view));
        tx.defer_user_permissions_until_context(true);
        let candidate = runtime.prepare_transaction(tx, &mut tables, &memory, None).unwrap();
        runtime.install(candidate).unwrap();
        assert!(runtime.user_windows(view).is_some(), "old backing is revoked immediately, not retained as dormant");
        let context = user_context(&tables, &runtime, view);
        assert_eq!(read_scalar::<1>(&runtime, &tables, context, OBJECT_VA + 4).unwrap(), [0]);
        assert_eq!(runtime.canonical().read::<1>(object_page * MEMORY_PAGE_SIZE + 4).unwrap(), [0]);
        runtime.reclaim().unwrap();
    }

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn deferred_parent_cost_matrix() {
        use crate::core::mmu_flow_profile::{self as flow, Counter};
        use host_call::memory::MemoryTransactionOps;

        fn run(pages: u32, calls: u32, depth: usize, writable: bool, deferred: bool) -> (Vec<u64>, u8) {
            let (mut tables, memory, mut runtime, first, _, object_page) = fixture_with_object_pages(pages);
            let permission = PAGE_U | PAGE_R | if writable { PAGE_W } else { 0 };
            let mut shadow = tables.clone();
            shadow.set_view_perm(first, OBJECT_VA, pages, permission).unwrap();
            let mut views = vec![first];
            for _ in 0..depth {
                let view = shadow.create_slot_view(1).unwrap();
                shadow.set_view_perm(view, OBJECT_VA, pages, PAGE_U | PAGE_R).unwrap();
                views.push(view);
            }
            let initial = runtime.prepare_transaction(MemoryTransaction::begin(&shadow), &mut tables, &memory, None).unwrap();
            runtime.install(initial).unwrap();
            flow::reset();
            let before = flow::snapshot();
            let mut peak_aliases = runtime.resource_usage().aliases as u64;
            let mut expected = 0x71;
            for call in 0..calls {
                let mut path = (0..=depth).collect::<Vec<_>>();
                path.extend((0..depth).rev());
                for pair in path.windows(2) {
                    let from = views[pair[0]];
                    let to = views[pair[1]];
                    let mut tx = MemoryTransaction::begin(&tables);
                    if deferred {
                        tx.set_execution_view(Some(from));
                        tx.defer_user_permissions_until_context(true);
                    }
                    if writable { tx.clear_view_perm(from, OBJECT_VA, pages).unwrap(); }
                    tx.set_view_perm(to, OBJECT_VA, pages, permission).unwrap();
                    let prepared = runtime.prepare_transaction(tx, &mut tables, &memory, None).unwrap();
                    runtime.install(prepared).unwrap();
                    peak_aliases = peak_aliases.max(runtime.resource_usage().aliases as u64);
                    if deferred && writable {
                        assert!(runtime.user_windows(from).is_none(), "suspended physical W must be unselectable");
                    }
                    let epoch = tables.resolve_view(to).unwrap().execution_epoch;
                    runtime.converge_user_permissions(&tables, to, epoch).unwrap();
                    assert!(views.iter().filter(|&&view| tables.view_perm(view, OBJECT_VA).is_some_and(|p| p & PAGE_W != 0)).count() <= usize::from(writable));
                    let context = user_context(&tables, &runtime, to);
                    assert_eq!(read_scalar::<1>(&runtime, &tables, context, OBJECT_VA + 4).unwrap(), [expected]);
                    if writable {
                        expected = 0x40 + call as u8;
                        write_scalar(&mut runtime, &mut tables, context, OBJECT_VA + 4, &[expected]).unwrap();
                    }
                }
            }
            assert_eq!(tables.batch_object_watch(&[OBJECT_HANDLE]).unwrap(), [writable]);
            assert_eq!(runtime.canonical().read::<1>(object_page * MEMORY_PAGE_SIZE + 4).unwrap(), [expected]);
            let after = flow::snapshot();
            assert!(!after.overflowed, "bounded profile evidence must remain complete");
            let counters = [Counter::HostCostMapSyscallCalls, Counter::HostCostRestoreSyscallCalls,
                Counter::HostCostProtectSyscallCalls, Counter::HostCostReserveSyscallCalls,
                Counter::HostCostUnmapSyscallCalls, Counter::HostDeferredWindows,
                Counter::HostDeferredConvergences, Counter::HostProjectionPagesScanned,
                Counter::HostDeferredExactResumes];
            let mut delta: Vec<u64> = counters.iter().map(|&c| after.counter(c) - before.counter(c)).collect();
            delta.push(peak_aliases);
            runtime.reclaim().unwrap();
            assert_eq!(runtime.resource_usage().aliases, 0);
            assert_eq!(runtime.resource_usage().pages, 0);
            (delta, expected)
        }

        for pages in [1,16] {
            for calls in [1,8] {
                for (writable,depth) in [(false,1),(true,1),(true,2)] {
                    // Test-only mechanism isolation for paired instruction
                    // attribution. Normal regression always executes both.
                    if let Ok(side) = std::env::var("OPT008_DEFERRED_COST_SIDE") {
                        assert!(matches!(side.as_str(), "eager" | "deferred"));
                        let measured = run(pages,calls,depth,writable,side == "deferred");
                        println!("OPT008_DEFERRED_COST {{\"pages\":{pages},\"calls\":{calls},\"depth\":{depth},\"writable\":{writable},\"side\":\"{side}\",\"counts\":{:?},\"result_byte\":{}}}",measured.0,measured.1);
                        continue;
                    }
                    let eager = run(pages,calls,depth,writable,false);
                    let deferred = run(pages,calls,depth,writable,true);
                    assert_eq!(eager.1,deferred.1);
                    if writable {
                        assert!(deferred.0[0]+deferred.0[1] < eager.0[0]+eager.0[1], "no map/restore reduction: eager={eager:?}, deferred={deferred:?}");
                        assert!(deferred.0[5] > 0);
                    } else {
                        assert_eq!(&eager.0[..5], &deferred.0[..5]);
                    }
                    println!("OPT008_DEFERRED_COST {{\"pages\":{pages},\"calls\":{calls},\"depth\":{depth},\"writable\":{writable},\"eager\":{:?},\"deferred\":{:?},\"same_result\":true}}",eager.0,deferred.0);
                }
            }
        }
    }

    #[test]
    fn controlled_user_access_uses_canonical_and_records_existing_dirty_authority() {
        let (mut tables, memory, mut runtime, view_id, data_page, object_page) = fixture();
        let epoch = tables.resolve_view(view_id).unwrap().execution_epoch;
        let generation = runtime.canonical().generation();
        let context = HostAccessContext::User {
            publication_id: runtime.publication_id(),
            view_id,
            execution_epoch: epoch,
            canonical_generation: generation,
            source_guest_pc: CODE_VA,
        };

        assert_eq!(
            read_scalar::<4>(&runtime, &tables, context, DATA_VA + 8).unwrap(),
            [0x11, 0x22, 0x33, 0x44]
        );
        assert_eq!(
            fetch_instruction(&runtime, &tables, context, CODE_VA).unwrap(),
            [0x13, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            fetch_instruction_checked(&runtime, &tables, context, CODE_VA).unwrap(),
            [0x13, 0x00, 0x00, 0x00]
        );
        assert!(matches!(
            fetch_instruction(&runtime, &tables, context, CODE_VA + 2),
            Err(AccessFault::GuestAccess(_))
        ));
        write_scalar(
            &mut runtime,
            &mut tables,
            context,
            DATA_VA + 8,
            &[0xaa, 0xbb, 0xcc, 0xdd],
        )
        .unwrap();

        assert_eq!(
            runtime
                .canonical()
                .read::<4>(data_page * MEMORY_PAGE_SIZE + 8)
                .unwrap(),
            [0xaa, 0xbb, 0xcc, 0xdd]
        );
        assert_eq!(
            memory
                .read_bytes(data_page * MEMORY_PAGE_SIZE + 8, 4)
                .unwrap(),
            [0x11, 0x22, 0x33, 0x44],
            "the Host path must not pretend GuestMemory is a second byte truth"
        );
        let backing_id = tables.backing_id_for_slot(0).unwrap();
        assert!(
            tables
                .dirty_page_snapshot_for_member(backing_id, MemberIndex(0))
                .is_some_and(|pages| pages.contains(&data_page))
        );
        write_scalar(&mut runtime, &mut tables, context, OBJECT_VA + 4, &[0x72]).unwrap();
        assert_eq!(
            runtime
                .canonical()
                .read::<1>(object_page * MEMORY_PAGE_SIZE + 4)
                .unwrap(),
            [0x72]
        );
        assert!(
            tables
                .object_watch_dirty_page_snapshot(OBJECT_HANDLE)
                .is_some_and(|pages| pages.contains(&object_page))
        );
        assert!(matches!(
            read_scalar::<1>(&runtime, &tables, context, 0x9000),
            Err(AccessFault::GuestAccess(_))
        ));

        let stale = HostAccessContext::User {
            publication_id: runtime.publication_id(),
            view_id,
            execution_epoch: epoch,
            canonical_generation: generation + 1,
            source_guest_pc: CODE_VA,
        };
        assert!(matches!(
            read_scalar::<1>(&runtime, &tables, stale, DATA_VA),
            Err(AccessFault::Terminal(_))
        ));
    }

    #[test]
    fn direct_scalars_do_not_translate_while_explicit_slow_paths_still_do() {
        fn lookups(expected: usize, operation: impl FnOnce()) {
            MemoryViewTable::take_logical_view_lookups_for_test();
            operation();
            assert_eq!(
                MemoryViewTable::take_logical_view_lookups_for_test(),
                expected
            );
        }
        let (mut tables, _memory, mut runtime, view_id, _, _) = fixture();
        let context = user_context(&tables, &runtime, view_id);
        lookups(0, || {
            read_scalar::<4>(&runtime, &tables, context, DATA_VA + 8).unwrap();
        });
        lookups(0, || {
            fetch_instruction(&runtime, &tables, context, CODE_VA).unwrap();
        });
        lookups(0, || {
            write_scalar(
                &mut runtime,
                &mut tables,
                context,
                DATA_VA + 8,
                &[1, 2, 3, 4],
            )
            .unwrap();
        });
        lookups(1, || {
            read_bytes(
                &runtime,
                &tables,
                context,
                OBJECT_VA + MEMORY_PAGE_SIZE - 2,
                4,
            )
            .unwrap();
        });
        lookups(1, || {
            write_bytes(
                &mut runtime,
                &mut tables,
                context,
                OBJECT_VA + MEMORY_PAGE_SIZE - 2,
                &[5, 6, 7, 8],
            )
            .unwrap();
        });
        lookups(1, || {
            lease_user_output(&runtime, &tables, context, OBJECT_VA, 4).unwrap();
        });
        lookups(1, || {
            assert!(matches!(
                read_scalar::<1>(&runtime, &tables, context, CONTROL_VA),
                Err(AccessFault::GuestAccess(_))
            ));
        });
        assert!(!runtime.is_poisoned());
    }

    #[test]
    fn user_translation_borrow_keeps_stale_and_missing_view_fault_precedence() {
        let (mut tables, _memory, runtime, view_id, _, _) = fixture();
        let context = user_context(&tables, &runtime, view_id);
        tables.advance_view_epoch_for_host_test(view_id);
        // Stale view remains a HostFault, including empty ranges or addresses
        // that would otherwise produce a logical GuestAccess fault.
        for result in [
            validate_logical(&tables, context, u32::MAX, 4, AccessKind::Read).map(|_| ()),
            validate_logical_range(&tables, context, u32::MAX, 0, AccessKind::Read).map(|_| ()),
        ] {
            let Err(AccessFault::Terminal(detail)) = result else {
                panic!("expected terminal stale view");
            };
            assert!(detail.contains("stale USER view"), "{detail}");
        }
        let missing = HostAccessContext::User {
            publication_id: runtime.publication_id(),
            view_id: 0,
            execution_epoch: 0,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: CODE_VA,
        };
        for result in [
            validate_logical(&tables, missing, u32::MAX, 4, AccessKind::Read).map(|_| ()),
            validate_logical_range(&tables, missing, u32::MAX, 0, AccessKind::Read).map(|_| ()),
        ] {
            let Err(AccessFault::Terminal(detail)) = result else {
                panic!("expected terminal missing view");
            };
            assert!(detail.contains("missing USER view"), "{detail}");
        }
    }

    #[test]
    fn active_table_revocation_invalidates_host_before_reentry_without_epoch_change() {
        let (mut tables, _memory, mut runtime, view_id, data_page, _) = fixture();
        let context = user_context(&tables, &runtime, view_id);
        assert_eq!(
            read_scalar::<4>(&runtime, &tables, context, DATA_VA + 8).unwrap(),
            [0x11, 0x22, 0x33, 0x44]
        );
        let epoch = tables.resolve_view(view_id).unwrap().execution_epoch;
        // Leave the old OS alias installed deliberately. Scheme 2 invalidates
        // the execution seal before this direct edit can change authority.
        tables.clear_view_perm(view_id, DATA_VA, 1).unwrap();
        assert_eq!(tables.resolve_view(view_id).unwrap().execution_epoch, epoch);
        assert!(validate_logical(&tables, context, DATA_VA + 8, 4, AccessKind::Read).is_err());
        assert!(matches!(
            read_scalar::<4>(&runtime, &tables, context, DATA_VA + 8),
            Err(AccessFault::Terminal(_))
        ));
        assert!(matches!(
            write_scalar(&mut runtime, &mut tables, context, DATA_VA + 8, &[9; 4]),
            Err(AccessFault::Terminal(_))
        ));
        assert_eq!(
            runtime
                .canonical()
                .read::<4>(data_page * MEMORY_PAGE_SIZE + 8)
                .unwrap(),
            [0x11, 0x22, 0x33, 0x44]
        );
        let backing_id = tables.backing_id_for_slot(0).unwrap();
        assert!(
            tables
                .dirty_page_snapshot_for_member(backing_id, MemberIndex(0))
                .is_none_or(|pages| pages.is_empty())
        );
        tables
            .set_view_perm(view_id, DATA_VA, 1, PAGE_U | PAGE_R)
            .unwrap();
        assert!(read_scalar::<4>(&runtime, &tables, context, DATA_VA + 8).is_err());
        assert!(matches!(
            write_scalar(&mut runtime, &mut tables, context, DATA_VA + 8, &[9; 4]),
            Err(AccessFault::Terminal(_))
        ));
        assert!(runtime.is_poisoned());
    }

    #[test]
    fn checked_scalar_comparison_cache_cannot_survive_publication_invalidation() {
        let (mut tables, _memory, runtime, view_id, _, _) = fixture();
        let context = user_context(&tables, &runtime, view_id);

        runtime.take_translation_cache_stats_for_test();
        assert_eq!(
            read_scalar_checked::<4>(&runtime, &tables, context, DATA_VA + 8).unwrap(),
            [0x11, 0x22, 0x33, 0x44]
        );
        assert_eq!(runtime.take_translation_cache_stats_for_test(), (0, 1));

        // The second identical scalar access skips only the page-map walk. It
        // still validates the current USER epoch and D window below.
        assert_eq!(
            read_scalar_checked::<4>(&runtime, &tables, context, DATA_VA + 8).unwrap(),
            [0x11, 0x22, 0x33, 0x44]
        );
        assert_eq!(runtime.take_translation_cache_stats_for_test(), (1, 0));

        // Permission revocation advances the table generation but deliberately
        // leaves the old Host alias in place.  A stale cache entry therefore
        // must not authorize the third access.
        tables.clear_view_perm(view_id, DATA_VA, 1).unwrap();
        assert!(matches!(
            read_scalar_checked::<4>(&runtime, &tables, context, DATA_VA + 8),
            Err(AccessFault::Terminal(_))
        ));
        assert_eq!(runtime.take_translation_cache_stats_for_test(), (0, 0));
        assert!(runtime.is_poisoned());
    }

    #[test]
    fn scheme2_protection_denial_has_typed_request_and_keeps_runtime_live() {
        use crate::core::memory_access::AccessFaultClass;
        let (tables, _memory, runtime, view, _, _) = fixture();
        let context = user_context(&tables, &runtime, view);
        let fault = super::read_scalar::<4>(&runtime, &tables, context, CONTROL_VA).unwrap_err();
        let AccessFault::Detected(fault) = fault else {
            panic!("expected structured fault");
        };
        assert_eq!(fault.class, AccessFaultClass::GuestAccess);
        assert_eq!(fault.request.source_pc, CODE_VA);
        assert_eq!(fault.request.guest_address, CONTROL_VA);
        assert_ne!(fault.request.publication_id, 0);
        assert!(!runtime.is_poisoned());
        assert!(super::read_scalar::<4>(&runtime, &tables, context, DATA_VA).is_ok());
    }

    #[test]
    fn scheme2_same_epoch_table_replacement_cannot_reuse_publication() {
        use crate::core::memory_access::AccessFaultClass;
        let (tables, _memory, runtime, view, _, _) = fixture();
        let context = user_context(&tables, &runtime, view);
        let replacement = tables.clone();
        let fault = super::read_scalar::<4>(&runtime, &replacement, context, DATA_VA).unwrap_err();
        assert!(
            matches!(fault, AccessFault::Detected(f) if f.class == AccessFaultClass::HostFault)
        );
        assert!(runtime.is_poisoned());
    }

    #[test]
    fn scheme2_context_from_another_engine_cannot_match_reused_view_and_epoch() {
        let (first_tables, _, first_runtime, first_view, _, _) = fixture();
        let old = user_context(&first_tables, &first_runtime, first_view);
        let (tables, _, runtime, view, _, _) = fixture();
        assert_eq!(first_view, view);
        assert_eq!(
            first_runtime.canonical().generation(),
            runtime.canonical().generation()
        );
        assert_ne!(first_runtime.publication_id(), runtime.publication_id());
        let fault = super::read_scalar::<4>(&runtime, &tables, old, DATA_VA).unwrap_err();
        assert!(fault.is_terminal());
        assert!(runtime.is_poisoned());
        assert!(!first_runtime.is_poisoned());
    }

    #[test]
    fn scheme2_scalar_evidence_never_enters_fallible_legacy_sink() {
        let (mut tables, _memory, mut runtime, view, page, _) = fixture();
        let context = user_context(&tables, &runtime, view);
        let backing = tables.backing_id_for_slot(0).unwrap();
        tables.fail_write_evidence_after_for_test(0, || panic!("legacy evidence sink entered"));
        super::write_scalar(&mut runtime, &mut tables, context, DATA_VA, &[0x42; 4]).unwrap();
        assert_eq!(
            tables
                .dirty_page_snapshot_for_member(backing, MemberIndex(0))
                .unwrap(),
            [page]
        );
        assert!(!runtime.is_poisoned());
    }

    #[test]
    fn scheme2_authorized_mapping_failure_remains_host_fault() {
        use crate::core::memory_access::AccessFaultClass;
        let (tables, _memory, runtime, view, _, _) = fixture();
        let context = user_context(&tables, &runtime, view);
        runtime
            .user_windows(view)
            .unwrap()
            .force_data_os_protection_for_test(DATA_VA, HostPageProtection::None)
            .unwrap();
        let fault = super::read_scalar::<4>(&runtime, &tables, context, DATA_VA).unwrap_err();
        assert!(
            matches!(fault, AccessFault::Detected(f) if f.class == AccessFaultClass::HostFault)
        );
        assert!(runtime.is_poisoned());
    }

    fn evidence_barrier_probe() {
        assert!(
            super::super::platform::begin_mapping_change().is_err(),
            "the write-evidence sink must still hold the mapping access lease"
        );
    }

    fn user_context(
        tables: &MemoryViewTable,
        runtime: &HostMmuRuntime,
        view_id: u32,
    ) -> HostAccessContext {
        HostAccessContext::User {
            publication_id: runtime.publication_id(),
            view_id,
            execution_epoch: tables.resolve_view(view_id).unwrap().execution_epoch,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: CODE_VA,
        }
    }

    #[test]
    fn multiple_user_aliases_share_sticky_watch_across_permission_publication() {
        use host_call::memory::MemoryTransactionOps;

        let (mut tables, memory, mut runtime, first, _, object_page) = fixture();
        let mut shadow = tables.clone();
        let second = shadow.create_slot_view(1).unwrap();
        let mut transaction = MemoryTransaction::begin(&shadow);
        transaction
            .set_view_perm(second, OBJECT_VA, 2, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        let candidate = runtime
            .prepare_transaction(transaction, &mut tables, &memory, Some(second))
            .unwrap();
        runtime.install(candidate).unwrap();
        let first_context = user_context(&tables, &runtime, first);
        let second_context = user_context(&tables, &runtime, second);
        assert_eq!(
            tables.batch_object_watch(&[OBJECT_HANDLE]).unwrap(),
            [false]
        );

        // Same-value stores still count. Writing back the original value via a
        // different USER alias must not clear the transaction-wide watch.
        write_scalar(
            &mut runtime,
            &mut tables,
            first_context,
            OBJECT_VA + 4,
            &[0x71],
        )
        .unwrap();
        assert_eq!(tables.batch_object_watch(&[OBJECT_HANDLE]).unwrap(), [true]);
        write_scalar(
            &mut runtime,
            &mut tables,
            second_context,
            OBJECT_VA + 4,
            &[0x72],
        )
        .unwrap();
        assert_eq!(
            read_scalar::<1>(&runtime, &tables, first_context, OBJECT_VA + 4).unwrap(),
            [0x72]
        );
        write_scalar(
            &mut runtime,
            &mut tables,
            second_context,
            OBJECT_VA + 4,
            &[0x71],
        )
        .unwrap();
        for _ in 0..2 {
            assert_eq!(tables.batch_object_watch(&[OBJECT_HANDLE]).unwrap(), [true]);
        }
        assert!(tables.dirty_backend_pages(0, &memory).is_empty());
        assert!(tables.dirty_backend_pages(1, &memory).is_empty());
        assert_eq!(
            tables
                .object_watch_dirty_page_snapshot(OBJECT_HANDLE)
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            [object_page]
        );

        // Jointly publish a narrowed projection. Fresh contexts see read-only;
        // the pre-publication context cannot reuse its old writable alias.
        let mut transaction = MemoryTransaction::begin(&tables);
        transaction
            .set_view_perm(second, OBJECT_VA, 2, PAGE_U | PAGE_R)
            .unwrap();
        let candidate = runtime
            .prepare_transaction(transaction, &mut tables, &memory, Some(second))
            .unwrap();
        runtime.install(candidate).unwrap();
        let fresh = user_context(&tables, &runtime, second);
        assert!(matches!(
            write_scalar(&mut runtime, &mut tables, fresh, OBJECT_VA + 4, &[0x99]),
            Err(AccessFault::GuestAccess(_))
        ));
        assert!(!runtime.is_poisoned(), "logical denial must not quarantine");
        assert_eq!(
            read_scalar::<1>(&runtime, &tables, fresh, OBJECT_VA + 4).unwrap(),
            [0x71]
        );
        assert_eq!(tables.batch_object_watch(&[OBJECT_HANDLE]).unwrap(), [true]);
        assert!(tables.batch_object_watch(&[OBJECT_HANDLE + 1]).is_err());
        assert!(
            write_scalar(
                &mut runtime,
                &mut tables,
                second_context,
                OBJECT_VA + 4,
                &[0x99]
            )
            .is_err()
        );
        assert_eq!(
            runtime
                .canonical()
                .read::<1>(object_page * MEMORY_PAGE_SIZE + 4)
                .unwrap(),
            [0x71]
        );
    }

    #[test]
    fn checked_scalar_comparison_evidence_failure_quarantines_changed_bytes() {
        let (mut tables, memory, mut runtime, view_id, data_page, _) = fixture();
        let context = user_context(&tables, &runtime, view_id);
        tables.fail_write_evidence_after_for_test(0, evidence_barrier_probe);
        let result =
            write_scalar_checked(&mut runtime, &mut tables, context, DATA_VA + 8, &[0xa5; 4]);
        assert!(
            matches!(result, Err(AccessFault::Terminal(ref message)) if message.contains("write evidence"))
        );
        assert!(runtime.is_poisoned());
        assert_eq!(
            runtime
                .canonical()
                .read::<4>(data_page * MEMORY_PAGE_SIZE + 8)
                .unwrap(),
            [0xa5; 4]
        );
        assert_eq!(
            memory
                .read_bytes(data_page * MEMORY_PAGE_SIZE + 8, 4)
                .unwrap(),
            [0x11, 0x22, 0x33, 0x44]
        );
        let backing = tables.backing_id_for_slot(0).unwrap();
        assert!(
            tables
                .dirty_page_snapshot_for_member(backing, MemberIndex(0))
                .is_none_or(|pages| pages.is_empty())
        );
        assert!(matches!(
            read_scalar::<4>(&runtime, &tables, context, DATA_VA + 8),
            Err(AccessFault::Terminal(_))
        ));
        assert!(matches!(
            fetch_instruction(&runtime, &tables, context, CODE_VA),
            Err(AccessFault::Terminal(_))
        ));
        assert!(matches!(
            write_scalar(&mut runtime, &mut tables, context, DATA_VA + 8, &[0; 4]),
            Err(AccessFault::Terminal(_))
        ));
    }

    #[test]
    fn range_evidence_failure_keeps_partial_evidence_but_quarantines_whole_write() {
        let (mut tables, _memory, mut runtime, view_id, _, object_page) = fixture();
        let context = user_context(&tables, &runtime, view_id);
        tables.fail_write_evidence_after_for_test(1, evidence_barrier_probe);
        let address = OBJECT_VA + MEMORY_PAGE_SIZE - 2;
        let result = write_bytes(
            &mut runtime,
            &mut tables,
            context,
            address,
            &[0xa1, 0xa2, 0xa3, 0xa4],
        );
        assert!(
            matches!(result, Err(AccessFault::Terminal(ref message)) if message.contains("write evidence"))
        );
        assert!(runtime.is_poisoned());
        assert_eq!(
            runtime
                .canonical()
                .read::<2>((object_page + 1) * MEMORY_PAGE_SIZE - 2)
                .unwrap(),
            [0xa1, 0xa2]
        );
        assert_eq!(
            runtime
                .canonical()
                .read::<2>((object_page + 1) * MEMORY_PAGE_SIZE)
                .unwrap(),
            [0xa3, 0xa4]
        );
        let dirty = tables
            .object_watch_dirty_page_snapshot(OBJECT_HANDLE)
            .unwrap();
        assert_eq!(dirty.iter().copied().collect::<Vec<_>>(), [object_page]);
        assert!(matches!(
            write_bytes(&mut runtime, &mut tables, context, address, &[]),
            Err(AccessFault::Terminal(_))
        ));
    }

    #[test]
    fn direct_user_output_evidence_failure_quarantines_before_return() {
        let (mut tables, _memory, mut runtime, view_id, data_page, _) = fixture();
        let context = user_context(&tables, &runtime, view_id);
        let lease = lease_user_output(&runtime, &tables, context, DATA_VA + 16, 4).unwrap();
        tables.fail_write_evidence_after_for_test(0, evidence_barrier_probe);
        assert!(matches!(
            write_host_user_output(&mut runtime, &mut tables, lease, &[0x61; 4]),
            Err(AccessFault::Terminal(_))
        ));
        assert!(runtime.is_poisoned());
        assert_eq!(
            runtime
                .canonical()
                .read::<4>(data_page * MEMORY_PAGE_SIZE + 16)
                .unwrap(),
            [0x61; 4]
        );
        assert!(matches!(
            lease_user_output(&runtime, &tables, context, DATA_VA, 4),
            Err(AccessFault::Terminal(_))
        ));
    }

    #[test]
    fn logical_write_rejection_neither_records_evidence_nor_quarantines() {
        let (mut tables, _memory, mut runtime, view_id, _, object_page) = fixture();
        let context = user_context(&tables, &runtime, view_id);
        tables.fail_write_evidence_after_for_test(0, || {
            panic!("rejected write must not reach the evidence sink")
        });
        let address = OBJECT_VA + 2 * MEMORY_PAGE_SIZE - 2;
        assert!(matches!(
            write_bytes(&mut runtime, &mut tables, context, address, &[0xff; 4]),
            Err(AccessFault::GuestAccess(_))
        ));
        assert!(!runtime.is_poisoned());
        assert_eq!(
            runtime
                .canonical()
                .read::<2>((object_page + 2) * MEMORY_PAGE_SIZE - 2)
                .unwrap(),
            [0; 2]
        );
        assert!(
            tables
                .object_watch_dirty_page_snapshot(OBJECT_HANDLE)
                .unwrap()
                .is_empty()
        );
        assert!(read_scalar::<4>(&runtime, &tables, context, DATA_VA + 8).is_ok());
    }

    #[test]
    fn same_value_and_restored_bytes_keep_evidence_across_kernel_user_aliases() {
        for object in [false, true] {
            let (mut tables, memory, mut runtime, view_id, data_page, object_page) = fixture();
            let user = user_context(&tables, &runtime, view_id);
            let kernel = HostAccessContext::Kernel {
                publication_id: runtime.publication_id(),
                active_view_id: view_id,
                active_view_epoch: tables.resolve_view(view_id).unwrap().execution_epoch,
                canonical_generation: runtime.canonical().generation(),
                source_guest_pc: CODE_VA,
            };
            let (address, page, original) = if object {
                (OBJECT_VA + 4, object_page, 0x71)
            } else {
                (DATA_VA + 8, data_page, 0x11)
            };
            let backing = tables.backing_id_for_slot(0).unwrap();
            for (context, value) in [(user, original), (kernel, 0x99), (user, original)] {
                write_scalar(&mut runtime, &mut tables, context, address, &[value]).unwrap();
                let evidence = if object {
                    // Repeated observation is cumulative, not harvest-and-clear.
                    assert_eq!(tables.batch_object_watch(&[OBJECT_HANDLE]).unwrap(), [true]);
                    assert_eq!(tables.batch_object_watch(&[OBJECT_HANDLE]).unwrap(), [true]);
                    tables.object_watch_dirty_page_snapshot(OBJECT_HANDLE)
                } else {
                    tables.dirty_page_snapshot_for_member(backing, MemberIndex(0))
                };
                assert_eq!(
                    evidence.unwrap().iter().copied().collect::<Vec<_>>(),
                    [page]
                );
            }
            assert_eq!(
                read_scalar::<1>(&runtime, &tables, user, address).unwrap(),
                [original]
            );
            assert_eq!(
                read_scalar::<1>(&runtime, &tables, kernel, address).unwrap(),
                [original]
            );
            assert!(
                !memory.is_page_dirty(page),
                "Host evidence must not depend on the software dirty bitmap"
            );
            assert!(!runtime.is_poisoned());
        }
    }

    #[test]
    fn second_page_mapping_write_fault_quarantines_partial_bytes() {
        let (mut tables, _memory, mut runtime, view_id, _, object_page) = fixture();
        let context = user_context(&tables, &runtime, view_id);
        runtime
            .user_windows(view_id)
            .unwrap()
            .force_data_os_protection_for_test(
                OBJECT_VA + MEMORY_PAGE_SIZE,
                HostPageProtection::Read,
            )
            .unwrap();
        let result = write_bytes(
            &mut runtime,
            &mut tables,
            context,
            OBJECT_VA + MEMORY_PAGE_SIZE - 2,
            &[0x91, 0x92, 0x93, 0x94],
        );
        assert!(
            matches!(result, Err(AccessFault::Terminal(ref message)) if message.contains("access=data-write"))
        );
        assert!(runtime.is_poisoned());
        assert_eq!(
            runtime
                .canonical()
                .read::<2>((object_page + 1) * MEMORY_PAGE_SIZE - 2)
                .unwrap(),
            [0x91, 0x92]
        );
        assert_eq!(
            runtime
                .canonical()
                .read::<2>((object_page + 1) * MEMORY_PAGE_SIZE)
                .unwrap(),
            [0x83, 0x84]
        );
        assert!(
            tables
                .object_watch_dirty_page_snapshot(OBJECT_HANDLE)
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            write_bytes(&mut runtime, &mut tables, context, OBJECT_VA, &[0]),
            Err(AccessFault::Terminal(_))
        ));
    }

    #[test]
    fn recovered_mapping_fault_quarantines_runtime_before_reentry() {
        let (tables, _memory, runtime, view_id, _, _) = fixture();
        let epoch = tables.resolve_view(view_id).unwrap().execution_epoch;
        let context = HostAccessContext::User {
            publication_id: runtime.publication_id(),
            view_id,
            execution_epoch: epoch,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: CODE_VA,
        };
        runtime
            .user_windows(view_id)
            .unwrap()
            .force_data_os_protection_for_test(DATA_VA, HostPageProtection::None)
            .unwrap();

        let first = read_scalar::<1>(&runtime, &tables, context, DATA_VA);
        let Err(AccessFault::Terminal(detail)) = first else {
            panic!("protected Host mapping must return a terminal fault");
        };
        assert!(detail.contains("access=data-read"), "{detail}");
        assert!(detail.contains("source_pc=0x00005000"), "{detail}");
        assert!(detail.contains("guest_va=0x00004000"), "{detail}");
        assert!(detail.contains("width=1"), "{detail}");
        assert!(detail.contains(&format!("view={view_id}")), "{detail}");
        assert!(detail.contains(&format!("view_epoch={epoch}")), "{detail}");
        assert!(
            detail.contains(&format!(
                "canonical_generation={}",
                runtime.canonical().generation()
            )),
            "{detail}"
        );
        assert!(runtime.is_poisoned());
        let second = read_scalar::<1>(&runtime, &tables, context, DATA_VA);
        assert!(
            matches!(second, Err(AccessFault::Terminal(detail)) if detail.contains("quarantined"))
        );
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn replaced_process_handler_quarantines_runtime_before_reentry() {
        if std::env::var_os(SIGNAL_REPLACED_RUNTIME_CHILD).is_some() {
            let (tables, _memory, runtime, view_id, _, _) = fixture();
            let context = HostAccessContext::User {
                publication_id: runtime.publication_id(),
                view_id,
                execution_epoch: tables.resolve_view(view_id).unwrap().execution_epoch,
                canonical_generation: runtime.canonical().generation(),
                source_guest_pc: CODE_VA,
            };
            read_scalar::<1>(&runtime, &tables, context, DATA_VA).unwrap();

            super::super::platform::install_exit_77_sigsegv_handler_for_test().unwrap();
            let first = read_scalar::<1>(&runtime, &tables, context, DATA_VA);
            assert!(
                matches!(first, Err(AccessFault::Terminal(detail)) if detail.contains("installed SIGSEGV handler was replaced"))
            );
            assert!(runtime.is_poisoned());
            let second = read_scalar::<1>(&runtime, &tables, context, DATA_VA);
            assert!(
                matches!(second, Err(AccessFault::Terminal(detail)) if detail.contains("quarantined"))
            );
            return;
        }

        let current_test = "core::host_mmu::access::tests::replaced_process_handler_quarantines_runtime_before_reentry";
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", current_test, "--nocapture"])
            .env(SIGNAL_REPLACED_RUNTIME_CHILD, "1")
            .status()
            .unwrap();
        assert!(
            status.success(),
            "runtime handler-replacement child failed: {status:?}"
        );
    }

    #[test]
    fn fault_context_distinguishes_data_write_and_instruction_fetch() {
        let (mut write_tables, _memory, mut write_runtime, view_id, _, _) = fixture();
        let write_context = HostAccessContext::User {
            publication_id: write_runtime.publication_id(),
            view_id,
            execution_epoch: write_tables.resolve_view(view_id).unwrap().execution_epoch,
            canonical_generation: write_runtime.canonical().generation(),
            source_guest_pc: CODE_VA + 4,
        };
        write_runtime
            .user_windows(view_id)
            .unwrap()
            .force_data_os_protection_for_test(DATA_VA, HostPageProtection::Read)
            .unwrap();
        let Err(AccessFault::Terminal(write_detail)) = write_scalar(
            &mut write_runtime,
            &mut write_tables,
            write_context,
            DATA_VA,
            &[0xA5],
        ) else {
            panic!("protected Host data store must return a terminal fault");
        };
        assert!(write_detail.contains("access=data-write"), "{write_detail}");
        assert!(
            write_detail.contains("source_pc=0x00005004"),
            "{write_detail}"
        );

        let (fetch_tables, _memory, fetch_runtime, fetch_view_id, _, _) = fixture();
        let fetch_context = HostAccessContext::User {
            publication_id: fetch_runtime.publication_id(),
            view_id: fetch_view_id,
            execution_epoch: fetch_tables
                .resolve_view(fetch_view_id)
                .unwrap()
                .execution_epoch,
            canonical_generation: fetch_runtime.canonical().generation(),
            source_guest_pc: CODE_VA - 4,
        };
        fetch_runtime
            .user_windows(fetch_view_id)
            .unwrap()
            .force_fetch_os_protection_for_test(CODE_VA, HostPageProtection::None)
            .unwrap();
        let Err(AccessFault::Terminal(fetch_detail)) =
            fetch_instruction(&fetch_runtime, &fetch_tables, fetch_context, CODE_VA)
        else {
            panic!("protected Host instruction fetch must return a terminal fault");
        };
        assert!(
            fetch_detail.contains("access=instruction-fetch"),
            "{fetch_detail}"
        );
        assert!(
            fetch_detail.contains("source_pc=0x00004FFC"),
            "{fetch_detail}"
        );
    }

    #[test]
    fn active_fault_context_blocks_window_revoke_and_quarantines_runtime() {
        let (tables, _memory, mut runtime, view_id, _, _) = fixture();
        let context = HostAccessContext::User {
            publication_id: runtime.publication_id(),
            view_id,
            execution_epoch: tables.resolve_view(view_id).unwrap().execution_epoch,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: CODE_VA,
        };
        let mapping_context = context
            .mapping_fault_context(MappingAccessKind::DataRead, DATA_VA, 1)
            .unwrap();
        let mapping_barrier = std::sync::Arc::clone(runtime.mapping_barrier());
        let revoke = super::super::platform::with_mapping_fault_context_for(
            mapping_context,
            &mapping_barrier,
            || runtime.revoke_user_windows(),
        )
        .unwrap();

        let error = revoke.expect_err("active access context must prevent unmap");
        assert!(error.to_string().contains("access is active"), "{error}");
        assert!(runtime.is_poisoned());
    }

    #[test]
    fn cross_thread_mapping_change_waits_for_active_access_to_drain() {
        let (tables, _memory, mut runtime, view_id, _, _) = fixture();
        let context = HostAccessContext::User {
            publication_id: runtime.publication_id(),
            view_id,
            execution_epoch: tables.resolve_view(view_id).unwrap().execution_epoch,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: CODE_VA,
        };
        let mapping_context = context
            .mapping_fault_context(MappingAccessKind::DataRead, DATA_VA, 1)
            .unwrap();
        let (access_ready_tx, access_ready_rx) = std::sync::mpsc::channel();
        let (release_access_tx, release_access_rx) = std::sync::mpsc::channel();
        let (revoke_done_tx, revoke_done_rx) = std::sync::mpsc::channel();
        let mapping_barrier = std::sync::Arc::clone(runtime.mapping_barrier());

        std::thread::scope(|scope| {
            let access = scope.spawn(move || {
                super::super::platform::with_mapping_fault_context_for(
                    mapping_context,
                    &mapping_barrier,
                    || {
                        access_ready_tx.send(()).unwrap();
                        release_access_rx.recv().unwrap();
                    },
                )
                .unwrap();
            });
            access_ready_rx.recv().unwrap();

            let revoke = scope.spawn(|| {
                let result = runtime.revoke_user_windows();
                revoke_done_tx.send(()).unwrap();
                result
            });
            assert!(
                revoke_done_rx
                    .recv_timeout(std::time::Duration::from_millis(50))
                    .is_err(),
                "window revocation completed before the other thread released its access"
            );
            release_access_tx.send(()).unwrap();
            revoke_done_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("window revocation did not resume after access drain");
            access.join().unwrap();
            revoke.join().unwrap().unwrap();
        });

        assert!(!runtime.is_poisoned());
        assert_eq!(runtime.user_view_count(), 0);
        assert!(runtime.kernel_windows().is_none());
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn partial_alias_detach_quarantines_runtime_and_allows_cleanup_retry() {
        if std::env::var_os(DETACH_FAILURE_CHILD).is_some() {
            let (_tables, _memory, mut runtime, _view_id, _, _) = fixture();
            super::super::fail_next_alias_bookkeeping_for_test();

            let error = runtime
                .revoke_user_windows()
                .expect_err("injected half-complete detach must fail closed");
            assert!(
                error
                    .to_string()
                    .contains("injected failure after reservation restore"),
                "{error}"
            );
            assert!(runtime.is_poisoned());
            // A failed in-place close keeps the resource owner for retry. The
            // access getter is hidden, but physical accounting must not be.
            assert!(runtime.user_view_count() > 0);
            assert!(runtime.resource_usage().aliases > 0);
            assert!(runtime.resource_usage().windows > 0);

            runtime
                .revoke_user_windows()
                .expect("a quarantined runtime still permits idempotent cleanup retry");
            assert!(runtime.kernel_windows().is_none());
            runtime.reclaim().unwrap();
            let resources = runtime.resource_usage();
            assert_eq!(resources.aliases, 0);
            assert_eq!(resources.pages, 0);
            assert_eq!(resources.windows, 0);
            assert_eq!(resources.reserved_bytes, 0);
            runtime.reclaim().unwrap();
            assert_eq!(runtime.resource_usage(), resources);
            return;
        }

        let current_test = "core::host_mmu::access::tests::partial_alias_detach_quarantines_runtime_and_allows_cleanup_retry";
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", current_test, "--nocapture"])
            .env(DETACH_FAILURE_CHILD, "1")
            .status()
            .unwrap();
        assert!(
            status.success(),
            "partial-detach fault-injection child failed: {status:?}"
        );
    }

    #[test]
    fn kernel_logical_rejection_is_terminal_and_never_a_user_trap() {
        let (tables, _memory, runtime, view_id, _, _) = fixture();
        let context = HostAccessContext::Kernel {
            publication_id: runtime.publication_id(),
            active_view_id: view_id,
            active_view_epoch: tables.resolve_view(view_id).unwrap().execution_epoch,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: CODE_VA,
        };
        assert_eq!(
            read_scalar::<1>(&runtime, &tables, context, DATA_VA + 8).unwrap(),
            [0x11]
        );
        assert!(matches!(
            read_scalar::<1>(&runtime, &tables, context, 0x9000),
            Err(AccessFault::Terminal(_))
        ));
    }

    #[test]
    fn controlled_cross_page_write_updates_all_bytes_and_object_evidence() {
        let (mut tables, memory, mut runtime, view_id, _, object_page) = fixture();
        let context = HostAccessContext::User {
            publication_id: runtime.publication_id(),
            view_id,
            execution_epoch: tables.resolve_view(view_id).unwrap().execution_epoch,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: CODE_VA,
        };
        let address = OBJECT_VA + MEMORY_PAGE_SIZE - 2;

        assert_eq!(
            read_bytes(&runtime, &tables, context, address, 4).unwrap(),
            [0x81, 0x82, 0x83, 0x84]
        );
        write_bytes(
            &mut runtime,
            &mut tables,
            context,
            address,
            &[0x91, 0x92, 0x93, 0x94],
        )
        .unwrap();

        assert_eq!(
            runtime
                .canonical()
                .read::<2>(object_page * MEMORY_PAGE_SIZE + MEMORY_PAGE_SIZE - 2)
                .unwrap(),
            [0x91, 0x92]
        );
        assert_eq!(
            runtime
                .canonical()
                .read::<2>((object_page + 1) * MEMORY_PAGE_SIZE)
                .unwrap(),
            [0x93, 0x94]
        );
        assert_eq!(
            memory
                .read_bytes(object_page * MEMORY_PAGE_SIZE + MEMORY_PAGE_SIZE - 2, 2)
                .unwrap(),
            [0x81, 0x82],
            "cross-page Host writes must not create a GuestMemory byte truth"
        );
        let dirty = tables
            .object_watch_dirty_page_snapshot(OBJECT_HANDLE)
            .unwrap();
        assert!(dirty.contains(&object_page));
        assert!(dirty.contains(&(object_page + 1)));
    }

    #[test]
    fn rejected_cross_page_write_is_atomic_before_touching_host_aliases() {
        let (mut tables, memory, _runtime, view_id, _, object_page) = fixture();
        tables
            .set_view_perm(view_id, OBJECT_VA + MEMORY_PAGE_SIZE, 1, PAGE_U | PAGE_R)
            .unwrap();
        // A publication invalidation makes its owner unusable by design. The
        // narrowed table therefore belongs to a fresh owner; this is not an
        // in-place permission edit of a live Host runtime.
        let mut runtime = HostMmuRuntime::new(memory.logical_len()).unwrap();
        let candidate = runtime
            .prepare_transaction(
                MemoryTransaction::begin(&tables),
                &mut tables,
                &memory,
                Some(view_id),
            )
            .unwrap();
        runtime.install(candidate).unwrap();
        let context = HostAccessContext::User {
            publication_id: runtime.publication_id(),
            view_id,
            execution_epoch: tables.resolve_view(view_id).unwrap().execution_epoch,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: CODE_VA,
        };
        let address = OBJECT_VA + MEMORY_PAGE_SIZE - 2;

        assert!(matches!(
            write_bytes(
                &mut runtime,
                &mut tables,
                context,
                address,
                &[0xa1, 0xa2, 0xa3, 0xa4],
            ),
            Err(AccessFault::GuestAccess(_))
        ));
        assert_eq!(
            runtime
                .canonical()
                .read::<2>(object_page * MEMORY_PAGE_SIZE + MEMORY_PAGE_SIZE - 2)
                .unwrap(),
            [0x81, 0x82]
        );
        assert_eq!(
            runtime
                .canonical()
                .read::<2>((object_page + 1) * MEMORY_PAGE_SIZE)
                .unwrap(),
            [0x83, 0x84]
        );
        assert!(
            tables
                .object_watch_dirty_page_snapshot(OBJECT_HANDLE)
                .is_some_and(|dirty| dirty.is_empty()),
            "a rejected range must not publish write evidence"
        );
    }

    #[test]
    fn host_control_permit_writes_only_registered_read_only_kernel_region() {
        let (mut tables, memory, mut runtime, view_id, _, _) = fixture();
        let control_page = tables.global_binding(CONTROL_VA).unwrap().backend_page;
        let region = HostControlRegion::register(&tables, CONTROL_VA, MEMORY_PAGE_SIZE).unwrap();
        let permit = region
            .permit_write(
                &runtime,
                &tables,
                CODE_VA,
                view_id,
                tables.resolve_view(view_id).unwrap().execution_epoch,
                CONTROL_VA + 8,
                4,
            )
            .unwrap();
        write_host_control(&mut runtime, &tables, permit, &[0x41, 0x42, 0x43, 0x44]).unwrap();

        assert_eq!(
            runtime
                .canonical()
                .read::<4>(control_page * MEMORY_PAGE_SIZE + 8)
                .unwrap(),
            [0x41, 0x42, 0x43, 0x44]
        );
        assert_eq!(
            memory
                .read_bytes(control_page * MEMORY_PAGE_SIZE + 8, 4)
                .unwrap(),
            [0x31, 0x32, 0x33, 0x34]
        );
        assert!(
            region
                .permit_write(
                    &runtime,
                    &tables,
                    CODE_VA,
                    view_id,
                    tables.resolve_view(view_id).unwrap().execution_epoch,
                    CONTROL_VA + MEMORY_PAGE_SIZE - 2,
                    4,
                )
                .is_err()
        );
        assert!(HostControlRegion::register(&tables, DATA_VA, MEMORY_PAGE_SIZE).is_err());

        let kernel = HostAccessContext::Kernel {
            publication_id: runtime.publication_id(),
            active_view_id: view_id,
            active_view_epoch: tables.resolve_view(view_id).unwrap().execution_epoch,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: CODE_VA,
        };
        assert!(matches!(
            write_bytes(&mut runtime, &mut tables, kernel, CONTROL_VA + 8, &[0x51],),
            Err(AccessFault::Terminal(_))
        ));
    }

    #[test]
    fn host_control_fault_context_binds_permit_and_quarantines_runtime() {
        let (tables, _memory, mut runtime, view_id, _, _) = fixture();
        let control_page = tables.global_binding(CONTROL_VA).unwrap().backend_page;
        let region = HostControlRegion::register(&tables, CONTROL_VA, MEMORY_PAGE_SIZE).unwrap();
        let permit = region
            .permit_write(
                &runtime,
                &tables,
                CODE_VA,
                view_id,
                tables.resolve_view(view_id).unwrap().execution_epoch,
                CONTROL_VA + 8,
                4,
            )
            .unwrap();
        runtime
            .canonical()
            .force_control_os_protection_for_test(
                control_page * MEMORY_PAGE_SIZE,
                HostPageProtection::Read,
            )
            .unwrap();

        let Err(AccessFault::Terminal(detail)) =
            write_host_control(&mut runtime, &tables, permit, &[1, 2, 3, 4])
        else {
            panic!("protected Host control write must return a terminal fault");
        };
        assert!(detail.contains("access=host-control-write"), "{detail}");
        assert!(detail.contains("source_pc=0x00005000"), "{detail}");
        assert!(detail.contains("guest_va=0x0000E008"), "{detail}");
        assert!(detail.contains(&format!("view={view_id}")), "{detail}");
        assert!(runtime.is_poisoned());
    }

    #[test]
    fn direct_user_output_lease_is_bounded_and_records_normal_write_evidence() {
        let (mut tables, memory, mut runtime, view_id, data_page, _) = fixture();
        let context = HostAccessContext::User {
            publication_id: runtime.publication_id(),
            view_id,
            execution_epoch: tables.resolve_view(view_id).unwrap().execution_epoch,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: CODE_VA,
        };
        let lease = lease_user_output(&runtime, &tables, context, DATA_VA + 16, 8).unwrap();
        write_host_user_output(&mut runtime, &mut tables, lease, &[0x61, 0x62, 0x63, 0x64])
            .unwrap();
        assert_eq!(
            runtime
                .canonical()
                .read::<4>(data_page * MEMORY_PAGE_SIZE + 16)
                .unwrap(),
            [0x61, 0x62, 0x63, 0x64]
        );
        assert_eq!(
            memory
                .read_bytes(data_page * MEMORY_PAGE_SIZE + 16, 4)
                .unwrap(),
            [0, 0, 0, 0]
        );
        let backing_id = tables.backing_id_for_slot(0).unwrap();
        assert!(
            tables
                .dirty_page_snapshot_for_member(backing_id, MemberIndex(0))
                .is_some_and(|dirty| dirty.contains(&data_page))
        );

        let oversized = lease_user_output(&runtime, &tables, context, DATA_VA + 32, 2).unwrap();
        assert!(matches!(
            write_host_user_output(&mut runtime, &mut tables, oversized, &[0x71, 0x72, 0x73],),
            Err(AccessFault::Terminal(_))
        ));
        assert_eq!(
            runtime
                .canonical()
                .read::<4>(data_page * MEMORY_PAGE_SIZE + 32)
                .unwrap(),
            [0, 0, 0, 0]
        );
    }
}
