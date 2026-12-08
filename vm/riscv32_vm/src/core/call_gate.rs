//! TxPlane trusted execution boundary and unified `ecall` gate.
//!
//! This implementation provides logical USER/KERNEL mode, authoritative
//! permissioned memory views, trusted trap records, `HCALL_CONTEXT`, and the
//! transaction's one authoritative gas balance.
//!
//! # Gas
//!
//! §8 invariant 8 allows exactly two things to move `gas_left`: the instruction loop
//! and the HCALL branch. Both are here, and the balance's mutator is private to this
//! module, so no third place can spend it — see [`CallGate::charge_instruction`] and
//! [`CallGate::charge_hcall`]. The prices come from [`gas`](super::gas).
//!
//! # Mode / view transition invariant (Strategy B)
//!
//! Interpreter-private `mode` and `active_memory_view` change only through
//! `CallGate` transitions. Guest bytecode cannot observe or forge them.
//!
//! | Transition | What changes | Entry points |
//! |------------|--------------|--------------|
//! | USER → KERNEL | **mode only** (`active_memory_view` preserved) | user ecall or physical exception → `enter_kernel` |
//! | KERNEL → USER | **view → GPR → PC → mode last** (one no-fail commit) | `HCALL_CONTEXT` → `install_user_context` |
//! | Boot / enable | initial Kernel mode + `initial_memory_view` | `CallGate::new` / `CallGate::enable` |
//!
//! Strategy B ("same-view dual identity"): every view that may run user code
//! must also map the trusted kernel service pages (entry, stack probe, control
//! page) so fault/ecall return can flip mode without switching views.

#[cfg(any(feature = "e07-host", feature = "e07-nr-host"))]
include!("../../../../experiments/workloads/w-security-placement-v1/rule.rs");

#[cfg(any(feature = "e07-host", feature = "e07-gs-host"))]
include!("../../../../experiments/workloads/w-grant-shape-v1/rule.rs");

#[cfg(feature = "e07-synth-host")]
include!("../../../../experiments/workloads/w-synthetic-guard-v1/rule.rs");

// Diagnostic clocks exist only in a trace artifact. The four adjacent slices
// cover this Host handler only, never the complete Kernel/Host round trip.
#[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
struct G3HostClock {
    last: std::time::Instant,
    slices: [u64; 4],
}
#[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
impl G3HostClock {
    fn start() -> Self {
        Self {
            last: std::time::Instant::now(),
            slices: [0; 4],
        }
    }
    fn mark(&mut self, index: usize) {
        let now = std::time::Instant::now();
        self.slices[index] = now.duration_since(self.last).as_nanos() as u64;
        self.last = now;
    }
}

use txplane_abi::suite::stable_v1::call_id::HCALL_BIT;
use txplane_abi::suite::stable_v1::core::{
    HCALL_INVALID_ARGUMENT, HCALL_INVALID_HANDLE, HCALL_OUT_OF_BOUNDS, HCALL_PERMISSION_DENIED,
};
#[cfg(feature = "test-support")]
use txplane_abi::suite::stable_v1::entry_abi::OBJECT_VALUE_REQUEST;
use txplane_abi::suite::stable_v1::hcall::HCALL_EFFECT_OBSERVE;
use txplane_abi::suite::stable_v1::hcall::{
    HCALL_CONTEXT, HcallFamily, hcall_family, is_assigned_hcall, is_non_returning_hcall,
};
#[cfg(feature = "test-support")]
use txplane_abi::suite::stable_v1::kcall::CallRequestV1;
#[cfg(feature = "test-support")]
use txplane_abi::suite::stable_v1::kcall::{
    KCALL_CALL, KCALL_OBJECT_DELETE, KCALL_OBJECT_LOOKUP, ObjectLookupRequestV1,
};
use txplane_abi::suite::stable_v1::{core as abi_core, hcall as abi_hcall, layout as abi_layout};

use super::ecall::{EcallDispatcher, EcallDispatcherEditor, EcallOutcome};
use super::exit_status::VmExitClass;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::gas::InstructionGasClass;
use super::gas::{GasCost, GasExhausted, GasScheduleV1, TXPLANE_GAS_SCHEDULE_V1};
use super::memory_view::AccessKind;
#[cfg(feature = "test-support")]
use super::test_support::{TxPlaneFaultPoint, TxPlaneObservationKind};
use super::vm_state::{TransactionTerminationV1, VMState};

/// Fixed records and call ids come from the shared ABI crate; this module owns
/// only the mechanism that produces and consumes them.
pub use txplane_abi::suite::stable_v1::context::ContextRecordV1;
pub use txplane_abi::suite::stable_v1::core::TXPLANE_ABI_V1;
pub use txplane_abi::suite::stable_v1::entry::KernelEntryConfigV1;
pub use txplane_abi::suite::stable_v1::trap::TrapRecordV1;

pub const TRAP_RECORD_V1_SIZE: u32 = TrapRecordV1::BYTE_LEN as u32;
pub const CONTEXT_RECORD_V1_SIZE: u32 = ContextRecordV1::BYTE_LEN as u32;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecutionMode {
    User = 0,
    Kernel = 1,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VmPrivateStateV1 {
    mode: u8,
    reserved: [u8; 3],
    active_memory_view: u32,
    gas_left: u64,
}

const _: [(); 16] = [(); core::mem::size_of::<VmPrivateStateV1>()];

impl VmPrivateStateV1 {
    pub(crate) fn new(gas_left: u64, active_memory_view: u32) -> Self {
        Self {
            mode: ExecutionMode::Kernel as u8,
            reserved: [0; 3],
            active_memory_view,
            gas_left,
        }
    }

    pub(crate) fn mode(&self) -> ExecutionMode {
        match self.mode {
            0 => ExecutionMode::User,
            _ => ExecutionMode::Kernel,
        }
    }

    pub(crate) fn active_memory_view(&self) -> u32 {
        self.active_memory_view
    }

    /// Host scheduling hint captured at trap delivery, never USER authority.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn returning_user_view(&self) -> bool {
        self.reserved[1] != 0
    }

    pub(crate) fn gas_left(&self) -> u64 {
        self.gas_left
    }

    pub(crate) fn nested_service_active(&self) -> bool {
        self.reserved[0] != 0
    }

    pub(crate) fn set_nested_service_active(&mut self, active: bool) {
        self.reserved[0] = u8::from(active);
    }

    /// Pay `cost`, or report exhaustion having spent the rest.
    ///
    /// T1 §7.2: when the balance cannot cover the price, the target operation
    /// does not take effect and the interpreter **zeroes** the balance before
    /// terminating. Zeroing is not bookkeeping tidiness — the host settles the locked
    /// gas object from this number, and a transaction that ran out owes everything it
    /// was given, not the remainder it could not spend.
    ///
    /// Private to this module on purpose. §8 invariant 8 gives the instruction loop
    /// and the HCALL branch sole authority over the balance, and both reach it through
    /// [`CallGate`]; nothing else can even name this method.
    fn charge(&mut self, cost: GasCost) -> Result<(), GasExhausted> {
        let affordable = match cost {
            GasCost::Exact(cost) => self.gas_left.checked_sub(cost).map(|left| (left, cost)),
            GasCost::Unaffordable => None,
        };
        match affordable {
            Some((left, _)) => {
                self.gas_left = left;
                Ok(())
            }
            None => {
                let forfeited = self.gas_left;
                self.gas_left = 0;
                Err(GasExhausted {
                    price: cost,
                    balance: forfeited,
                })
            }
        }
    }

    #[inline(always)]
    fn charge_exact_u64(&mut self, cost: u64) -> Result<(), GasExhausted> {
        if let Some(left) = self.gas_left.checked_sub(cost) {
            self.gas_left = left;
            return Ok(());
        }
        let forfeited = self.gas_left;
        self.gas_left = 0;
        Err(GasExhausted {
            price: GasCost::Exact(cost),
            balance: forfeited,
        })
    }

    /// Subtract a ledger cursor after the transaction has already stopped.
    ///
    /// Saturating rather than checked: the VM is finished, so there is nothing left to
    /// refuse, and an overshooting cursor is honestly reported as an exhausted balance.
    pub(crate) fn settle(&mut self, spent: u64) {
        self.gas_left = self.gas_left.saturating_sub(spent);
    }

    /// USER → KERNEL (Strategy B): flip mode only; keep the active view.
    fn enter_kernel_mode(&mut self) {
        self.mode = ExecutionMode::Kernel as u8;
    }

    /// Select the target USER view while execution is still in KERNEL mode.
    ///
    /// This is the first, non-failing step of a validated `HCALL_CONTEXT` commit.
    /// Keeping it separate from [`Self::enter_user_mode`] makes the final privilege
    /// transition explicit and prevents future fallible work from being inserted after it.
    pub(crate) fn install_active_memory_view(&mut self, view_id: u32) {
        self.active_memory_view = view_id;
    }

    /// Final, non-failing step of KERNEL → USER context installation.
    pub(crate) fn enter_user_mode(&mut self) {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            self.reserved[1] = 0;
        }
        self.mode = ExecutionMode::User as u8;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRange {
    pub start: u32,
    pub end: u32,
}

impl MemoryRange {
    pub const fn new(start: u32, end: u32) -> Self {
        Self { start, end }
    }

    fn contains_range(self, ptr: u32, len: u32) -> bool {
        if len == 0 {
            return true;
        }
        let Some(end) = ptr.checked_add(len) else {
            return false;
        };
        ptr >= self.start && end <= self.end
    }

    fn is_valid(self) -> bool {
        self.start < self.end
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallGateConfig {
    pub kernel_entry: KernelEntryConfigV1,
    /// Boot-time active view. Must be a live view hosting kernel services
    /// (Strategy B) and must not be [`txplane_abi::suite::stable_v1::core::MEMORY_VIEW_ID_INVALID`].
    pub initial_memory_view: u32,
    /// Slot stride used for the slot-level `jalr` mask (T2 §6.2). Must
    /// equal `AddressSpaceProfileV1.slot_span` once the full profile is wired in.
    pub user_slot_span: u32,
    /// Bootstrap policy envelope for the guest's user virtual address space.
    /// Runtime access authority comes from `MemoryViewTable`.
    pub user_range: MemoryRange,
    /// Bootstrap policy envelope for the trusted kernel virtual address space.
    /// Runtime access authority comes from `MemoryViewTable`.
    pub kernel_range: MemoryRange,
    pub initial_gas: u64,
}

impl CallGateConfig {
    fn validate(&self, state: &VMState) -> Result<(), String> {
        let entry = self.kernel_entry;
        if entry.abi_version != TXPLANE_ABI_V1 {
            return Err(format!(
                "unsupported TxPlane ABI version {}",
                entry.abi_version
            ));
        }
        if !self.user_range.is_valid() || !self.kernel_range.is_valid() {
            return Err("TxPlane user/kernel memory ranges must be non-empty".to_string());
        }
        if ranges_overlap(
            self.user_range.start,
            self.user_range.end - self.user_range.start,
            self.kernel_range.start,
            self.kernel_range.end - self.kernel_range.start,
        ) {
            return Err("TxPlane user and kernel memory ranges must not overlap".to_string());
        }
        if self.user_slot_span < abi_core::PAGE_SIZE || !self.user_slot_span.is_power_of_two() {
            return Err(format!(
                "TxPlane user_slot_span 0x{:08X} must be a power of two of at least one page",
                self.user_slot_span
            ));
        }
        if !abi_core::is_live_opaque_id(self.initial_memory_view) {
            return Err(format!(
                "TxPlane initial memory view {} is not a valid MemoryViewID",
                self.initial_memory_view
            ));
        }
        // ISA profile alignment for the entry, 16-byte alignment for the kernel
        // stack, and a full page for the control page.
        if entry.entry_pc % abi_core::ISA_INSTRUCTION_SIZE != 0 {
            return Err("TxPlane kernel entry PC must be instruction aligned".to_string());
        }
        if entry.stack_top % abi_layout::STACK_ALIGNMENT != 0 {
            return Err("TxPlane kernel stack top must be 16-byte aligned".to_string());
        }
        if entry.control_page_va % abi_core::PAGE_SIZE != 0 {
            return Err("TxPlane control page must be page aligned".to_string());
        }
        if !self
            .kernel_range
            .contains_range(entry.entry_pc, abi_core::ISA_INSTRUCTION_SIZE)
            || entry.stack_top <= self.kernel_range.start
            || entry.stack_top > self.kernel_range.end
            || !self
                .kernel_range
                .contains_range(entry.control_page_va, TRAP_RECORD_V1_SIZE)
            || !self.kernel_range.contains_range(
                KernelEntryConfigV1::stamp_address(entry.control_page_va),
                KernelEntryConfigV1::BYTE_LEN as u32,
            )
        {
            return Err("TxPlane kernel entry configuration is outside kernel memory".to_string());
        }
        if self.user_range.end as u64 > state.memory.logical_len() as u64
            || self.kernel_range.end as u64 > state.memory.logical_len() as u64
        {
            return Err("TxPlane memory range exceeds guest memory".to_string());
        }
        if !self
            .kernel_range
            .contains_range(state.pc, abi_core::ISA_INSTRUCTION_SIZE)
        {
            return Err("TxPlane VM must start at a kernel address".to_string());
        }
        self.validate_kernel_view(state, self.initial_memory_view)?;
        Ok(())
    }

    fn validate_kernel_view(&self, state: &VMState, view_id: u32) -> Result<(), String> {
        if state.memory_views.resolve_view(view_id).is_none() {
            return Err(format!(
                "TxPlane initial memory view {view_id} was never created or is already destroyed"
            ));
        }
        state
            .memory_views
            .validate_kernel_code_range(state.pc, abi_core::ISA_INSTRUCTION_SIZE)
            .map_err(|error| {
                format!("TxPlane initial memory view {view_id} cannot execute boot PC: {error:?}")
            })?;
        self.validate_kernel_services(state, view_id)
    }

    /// Strategy B: a runnable view must map kernel entry, control page, and stack.
    #[cfg_attr(feature = "e06-sparse", track_caller)]
    fn validate_kernel_services(&self, state: &VMState, view_id: u32) -> Result<(), String> {
        #[cfg(feature = "e06-sparse")]
        let _span = super::e06_sparse::host_span(
            "CallGateConfig::validate_kernel_services",
            view_id,
            0,
            state.memory_views.access_revision(),
        );
        let entry = self.kernel_entry;
        let stack_probe = entry
            .stack_top
            .checked_sub(4)
            .ok_or_else(|| "TxPlane kernel stack top underflows".to_string())?;

        // The control page is kernel read-only: the interpreter writes it
        // through the backend binding, so only READ is required here.
        state
            .memory_views
            .validate_kernel_code_range(entry.entry_pc, abi_core::ISA_INSTRUCTION_SIZE)
            .and_then(|_| {
                state.memory_views.validate_kernel_only_range(
                    entry.control_page_va,
                    TRAP_RECORD_V1_SIZE,
                    AccessKind::Read,
                )
            })
            .and_then(|_| {
                state.memory_views.validate_kernel_only_range(
                    KernelEntryConfigV1::stamp_address(entry.control_page_va),
                    KernelEntryConfigV1::BYTE_LEN as u32,
                    AccessKind::Read,
                )
            })
            .and_then(|_| {
                state.memory_views.validate_kernel_only_range(
                    stack_probe,
                    abi_core::ISA_INSTRUCTION_SIZE,
                    AccessKind::Write,
                )
            })
            .map_err(|error| {
                format!(
                    "TxPlane view {view_id} does not map trusted kernel services \
                     (entry/stack/control page required by Strategy B): {error:?}"
                )
            })
    }
}

/// Trap causes come from the shared ABI; this module only decides which cause a
/// given machine event produces.
///
/// The frozen RV32IM profile has no separate alignment causes, so a misaligned
/// data access reports the corresponding load/store access cause and a misaligned
/// fetch reports the instruction access cause.
pub use txplane_abi::suite::stable_v1::trap::TrapCause;

/// Opaque evidence for one enabled gate's frozen default Host handlers only.
/// This proves neither selected Kernel code/entry preparation nor any module.
/// Consumers must validate it against the execution VM, not merely test presence.
#[derive(Clone, Debug)]
pub struct CanonicalDispatcherBinding(std::sync::Arc<()>);

/// Host-only handoffs minted after the ordinary CallGate transition commits.
/// Fields of the enclosed tokens are private: USER bytes cannot supply a trusted
/// view, register image or execution generation.
#[cfg(feature = "e07-execution-boundaries")]
#[derive(Debug)]
pub enum ExecutionHandoff {
    UserTrap(UserTrapBoundary),
    UserContext(ValidatedUserContext),
}

#[cfg(feature = "e07-execution-boundaries")]
#[derive(Debug)]
pub struct UserTrapBoundary {
    record: TrapRecordV1,
    view: u32,
    metadata: Option<super::memory_view::MemoryViewMetadata>,
}

#[cfg(feature = "e07-execution-boundaries")]
impl UserTrapBoundary {
    pub fn record(&self) -> &TrapRecordV1 {
        &self.record
    }
    pub fn view(&self) -> u32 {
        self.view
    }
    pub fn metadata(&self) -> Option<super::memory_view::MemoryViewMetadata> {
        self.metadata
    }
}

#[cfg(feature = "e07-execution-boundaries")]
#[derive(Debug)]
pub struct ValidatedUserContext {
    record: ContextRecordV1,
    metadata: super::memory_view::MemoryViewMetadata,
    source_revision: u64,
}

#[cfg(feature = "e07-execution-boundaries")]
impl ValidatedUserContext {
    pub fn record(&self) -> &ContextRecordV1 {
        &self.record
    }
    pub fn metadata(&self) -> super::memory_view::MemoryViewMetadata {
        self.metadata
    }
    pub(crate) fn source_revision(&self) -> u64 {
        self.source_revision
    }
}

pub struct CallGate {
    dispatcher_identity: std::sync::Arc<()>,
    config: CallGateConfig,
    dispatcher: EcallDispatcher,
    lifecycle: CallGateLifecycle,
    /// Prices for this transaction. Frozen because it is a constant of the build
    /// (§9 determinism); see [`gas`](super::gas) for why it is not a knob.
    schedule: GasScheduleV1,
    nested_service_range: Option<MemoryRange>,
    user_buffers: Option<UserBufferAuthority>,
    fetch_cache: Option<FetchValidationCache>,
    // A second ordinary-USER authorization, consulted only after the hot entry misses.
    #[cfg(all(
        not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")),
        not(feature = "jump-target-counts")
    ))]
    previous_user_fetch: Option<FetchValidationCache>,
    #[cfg(feature = "e07-execution-boundaries")]
    boundary_segment: bool,
    #[cfg(feature = "e07-execution-boundaries")]
    pending_boundary: Option<ExecutionHandoff>,
}

/// Immutable top-level KCALL ranges captured at the USER boundary. Kernel
/// modules may forward a subrange, never enlarge it or change its generation.
#[derive(Clone, Copy)]
struct UserBufferAuthority {
    view: u32,
    epoch: u64,
    input: MemoryRange,
    output: MemoryRange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FetchValidationCache {
    mode: ExecutionMode,
    view_id: u32,
    // Inclusive PC interval: executable page intersected with CallGate confinement.
    pc_start: u32,
    pc_span: u32,
    // Aligned physical base derived from a successfully translated address.
    physical_base: u32,
    execution_epoch: u64,
    access_revision: u64,
    nested_service_active: bool,
}

/// One-shot evidence that the immediately following Software-MMU fetch was
/// authorized for an exact PC and translation generation.
///
/// The CallGate has already checked alignment, execution mode, active view,
/// page permission and any narrower Kernel/nested-service confinement before
/// constructing this value.  Its fields are private so code outside this
/// module cannot turn an arbitrary physical address into fetch authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PreparedSoftwareFetch {
    guest_pc: u32,
    physical: u32,
    access_revision: u64,
}

impl PreparedSoftwareFetch {
    /// Consume the prepared address only for the exact state that authorized
    /// it.  Generation is the sole mutable mapping identity needed here; the
    /// mode/view/confinement checks were completed immediately before this
    /// token was returned, with no callback boundary in between.
    #[inline(always)]
    pub(crate) fn physical_for(self, state: &VMState) -> Result<u32, String> {
        if state.pc != self.guest_pc || state.memory_views.access_revision() != self.access_revision
        {
            return Err(
                "prepared Software-MMU fetch no longer matches the PC or mapping generation"
                    .to_owned(),
            );
        }
        Ok(self.physical)
    }
}

enum ActiveFetchPreparation {
    Redirected,
    Software(PreparedSoftwareFetch),
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallGateLifecycle {
    TxPlaneUnconfigured,
    TxPlaneEnabled,
}

/// Value-only proof that the CallGate was enabled at a Host execution entry
/// (or an observer block boundary). It must remain local to that executor's
/// invocation and must not survive reclaim/reset. The proof can
/// remove only the repeated lifecycle branch; every instruction is still
/// priced and charged eagerly against the authoritative private balance.
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[derive(Debug, Clone, Copy)]
pub(crate) struct ActiveHostInstructionChargeProof {
    _private: (),
}

/// Interpreter-owned state that a returning HCALL is never allowed to change.
///
/// Captured after the service charge, so restoring a rejected handler cannot
/// refund gas. Memory and ledger effects are deliberately outside this small
/// snapshot: their operation-specific atomicity belongs to each HCALL handler.
#[derive(Debug, Clone)]
struct SynchronousHcallState {
    registers: [u32; 32],
    pc: u32,
    private: VmPrivateStateV1,
    exit_code: Option<u32>,
    guest_termination: Option<VmExitClass>,
    kernel_fail_stop: Option<txplane_abi::suite::stable_v1::term::TermSummaryV1>,
    termination: Option<TransactionTerminationV1>,
}

impl SynchronousHcallState {
    fn capture(state: &VMState) -> Self {
        Self {
            registers: state.registers,
            pc: state.pc,
            private: *state
                .private_state()
                .expect("enabled call gate must have VM-private state"),
            exit_code: state.exit_code,
            guest_termination: state.guest_termination,
            kernel_fail_stop: state.kernel_fail_stop,
            termination: state.termination.clone(),
        }
    }

    fn protected_mutations(&self, state: &VMState) -> Vec<&'static str> {
        let mut mutations = Vec::new();
        if state.pc != self.pc {
            mutations.push("PC");
        }
        if state.private_state() != Some(&self.private) {
            mutations.push("VM-private Mode/View/Gas");
        }
        if state.exit_code != self.exit_code {
            mutations.push("exit_code");
        }
        if state.guest_termination != self.guest_termination {
            mutations.push("guest_termination");
        }
        if state.kernel_fail_stop != self.kernel_fail_stop {
            mutations.push("kernel fail-stop summary");
        }
        if state.termination != self.termination {
            mutations.push("transaction termination");
        }
        mutations
    }

    fn restore(&self, state: &mut VMState) {
        state.registers = self.registers;
        state.pc = self.pc;
        *state
            .private_state_mut()
            .expect("enabled call gate must have VM-private state") = self.private;
        state.exit_code = self.exit_code;
        state.guest_termination = self.guest_termination;
        state.kernel_fail_stop = self.kernel_fail_stop;
        state.termination = self.termination.clone();
    }
}

impl Default for CallGate {
    fn default() -> Self {
        Self::unconfigured()
    }
}

impl CallGate {
    #[cfg(feature = "e07-execution-boundaries")]
    pub(crate) fn begin_boundary_segment(&mut self) -> Result<(), String> {
        if self.boundary_segment || self.pending_boundary.is_some() {
            return Err(super::exit_status::host_fault_error(
                "unconsumed execution boundary",
            ));
        }
        self.boundary_segment = true;
        Ok(())
    }

    #[cfg(feature = "e07-execution-boundaries")]
    pub(crate) fn has_execution_boundary(&self) -> bool {
        self.pending_boundary.is_some()
    }

    #[cfg(feature = "e07-execution-boundaries")]
    pub(crate) fn finish_boundary_segment(&mut self) -> Option<ExecutionHandoff> {
        self.boundary_segment = false;
        self.pending_boundary.take()
    }

    /// Bind this instance's own dispatcher to an already enabled transaction.
    /// Do not call install: it resets Gas and publishes bootstrap control bytes.
    #[cfg(feature = "e07-execution-boundaries")]
    pub(crate) fn bind_user_execution_session(
        &mut self,
        canonical: &Self,
    ) -> Result<KernelEntryConfigV1, String> {
        canonical.ensure_execution_ready()?;
        if canonical.boundary_segment
            || canonical.pending_boundary.is_some()
            || canonical.nested_service_range.is_some()
            || canonical.user_buffers.is_some()
            || self.boundary_segment
            || self.pending_boundary.is_some()
            || self.user_buffers.is_some()
        {
            return Err("G7 USER session requires a consumed, validated context boundary".into());
        }
        self.config = canonical.config;
        self.schedule = canonical.schedule;
        self.dispatcher.freeze();
        self.lifecycle = CallGateLifecycle::TxPlaneEnabled;
        self.nested_service_range = None;
        self.fetch_cache = None;
        #[cfg(all(
            not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")),
            not(feature = "jump-target-counts")
        ))]
        {
            self.previous_user_fetch = None;
        }
        Ok(self.config.kernel_entry)
    }

    /// Remove execution bindings only after the segment and its proof returned.
    #[cfg(feature = "e07-execution-boundaries")]
    pub(crate) fn release_user_execution_session(&mut self) -> Result<(), String> {
        if self.boundary_segment
            || self.pending_boundary.is_some()
            || self.user_buffers.is_some()
            || self.nested_service_range.is_some()
        {
            return Err("G7 cannot release a live CallGate session".into());
        }
        self.lifecycle = CallGateLifecycle::TxPlaneUnconfigured;
        self.fetch_cache = None;
        #[cfg(all(
            not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")),
            not(feature = "jump-target-counts")
        ))]
        {
            self.previous_user_fetch = None;
        }
        Ok(())
    }

    /// Move the already validated request proof once, before Kernel dispatch.
    #[cfg(feature = "e07-execution-boundaries")]
    pub(crate) fn return_user_execution_session(&mut self, execution: &mut Self) {
        debug_assert_eq!(self.config, execution.config);
        self.user_buffers = execution.user_buffers.take();
        self.fetch_cache = None;
        #[cfg(all(
            not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")),
            not(feature = "jump-target-counts")
        ))]
        {
            self.previous_user_fetch = None;
        }
        execution.fetch_cache = None;
        #[cfg(all(
            not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")),
            not(feature = "jump-target-counts")
        ))]
        {
            execution.previous_user_fetch = None;
        }
    }

    pub fn new(config: CallGateConfig, state: &mut VMState) -> Result<Self, String> {
        Self::install(&config, state)?;
        let mut dispatcher = EcallDispatcher::with_defaults();
        dispatcher.freeze();
        Ok(Self {
            dispatcher_identity: std::sync::Arc::new(()),
            config,
            dispatcher,
            lifecycle: CallGateLifecycle::TxPlaneEnabled,
            schedule: TXPLANE_GAS_SCHEDULE_V1,
            nested_service_range: None,
            user_buffers: None,
            fetch_cache: None,
            #[cfg(all(
                not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")),
                not(feature = "jump-target-counts")
            ))]
            previous_user_fetch: None,
            #[cfg(feature = "e07-execution-boundaries")]
            boundary_segment: false,
            #[cfg(feature = "e07-execution-boundaries")]
            pending_boundary: None,
        })
    }

    /// Validate the configuration and take ownership of the host records on the
    /// control page.
    ///
    /// The kernel may only read the control page, so it cannot erase a record it
    /// has consumed. The interpreter therefore owns both ends of the record's
    /// lifetime: the record region is blank once the gate is configured, which is
    /// how the kernel reads "no record yet" at boot (`TRAP_KCALL` is non-zero, so
    /// a zero cause is unambiguous), and every later delivery rewrites all
    /// [`TRAP_RECORD_V1_SIZE`] bytes. Boot also publishes the immutable entry
    /// configuration at its frozen page offset. Bytes between those two records
    /// are preserved.
    ///
    /// Both backend targets are resolved and range-checked before either write.
    /// [`GuestMemory`](super::guest_memory::GuestMemory) has no fallible operation
    /// after that bounds check, so installation cannot clear the TrapRecord and
    /// then fail while publishing the entry stamp.
    fn install(config: &CallGateConfig, state: &mut VMState) -> Result<(), String> {
        config.validate(state)?;
        let stamp_address = KernelEntryConfigV1::stamp_address(config.kernel_entry.control_page_va);
        Self::preflight_backend_write(
            state,
            config.kernel_entry.control_page_va,
            TRAP_RECORD_V1_SIZE,
        )?;
        Self::preflight_backend_write(state, stamp_address, KernelEntryConfigV1::BYTE_LEN as u32)?;
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        state.register_host_control_region(
            config.kernel_entry.control_page_va,
            abi_core::PAGE_SIZE,
        )?;

        let blank = [0u8; TRAP_RECORD_V1_SIZE as usize];
        state.write_backend_bytes(config.kernel_entry.control_page_va, &blank)?;
        let stamp = config.kernel_entry.to_le_bytes();
        state.write_backend_bytes(stamp_address, &stamp)?;
        state.install_private_state(VmPrivateStateV1::new(
            config.initial_gas,
            config.initial_memory_view,
        ));
        Ok(())
    }

    fn preflight_backend_write(
        state: &VMState,
        virtual_address: u32,
        len: u32,
    ) -> Result<(), String> {
        let segments = state
            .memory_views
            .kernel_backend_address(virtual_address, len)
            .map_err(|error| format!("kernel backend write preflight failed: {error:?}"))?;
        for (physical, segment_len) in segments {
            state
                .memory
                .read_bytes(physical, segment_len as usize)
                .map_err(|error| format!("kernel backend write preflight failed: {error}"))?;
        }
        Ok(())
    }

    /// Secure default: TxPlane routing is mandatory but not configured yet.
    ///
    /// Execution remains fail-closed until `enable` installs a validated
    /// configuration and the interpreter-private state.
    pub fn unconfigured() -> Self {
        Self {
            dispatcher_identity: std::sync::Arc::new(()),
            config: CallGateConfig {
                kernel_entry: KernelEntryConfigV1 {
                    abi_version: TXPLANE_ABI_V1,
                    entry_pc: 0,
                    stack_top: 0,
                    control_page_va: 0,
                },
                initial_memory_view: abi_core::MEMORY_VIEW_ID_INVALID,
                user_slot_span: abi_core::PAGE_SIZE,
                user_range: MemoryRange::new(0, 1),
                kernel_range: MemoryRange::new(1, 2),
                initial_gas: 0,
            },
            dispatcher: EcallDispatcher::with_defaults(),
            lifecycle: CallGateLifecycle::TxPlaneUnconfigured,
            schedule: TXPLANE_GAS_SCHEDULE_V1,
            nested_service_range: None,
            user_buffers: None,
            fetch_cache: None,
            #[cfg(all(
                not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")),
                not(feature = "jump-target-counts")
            ))]
            previous_user_fetch: None,
            #[cfg(feature = "e07-execution-boundaries")]
            boundary_segment: false,
            #[cfg(feature = "e07-execution-boundaries")]
            pending_boundary: None,
        }
    }

    /// Activate TxPlane routing while retaining all previously registered handlers.
    pub fn enable(&mut self, config: CallGateConfig, state: &mut VMState) -> Result<(), String> {
        match self.lifecycle {
            CallGateLifecycle::TxPlaneUnconfigured => {}
            CallGateLifecycle::TxPlaneEnabled => {
                return Err("TxPlane call gate is already enabled".to_string());
            }
        }
        if state
            .execution_profile
            .is_some_and(|profile| profile.requires_canonical_dispatcher)
            && !self.dispatcher.is_canonical_defaults()
        {
            return Err("module runtime requires the canonical dispatcher".into());
        }
        Self::install(&config, state)?;
        self.config = config;
        self.dispatcher.freeze();
        self.lifecycle = CallGateLifecycle::TxPlaneEnabled;
        self.fetch_cache = None;
        #[cfg(all(
            not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")),
            not(feature = "jump-target-counts")
        ))]
        {
            self.previous_user_fetch = None;
        }
        Ok(())
    }

    pub fn is_enabled(&self) -> bool {
        self.lifecycle == CallGateLifecycle::TxPlaneEnabled
    }

    pub(crate) fn canonical_dispatcher_binding(&self) -> Option<CanonicalDispatcherBinding> {
        (self.is_enabled()
            && self.dispatcher.is_frozen()
            && self.dispatcher.is_canonical_defaults())
        .then(|| CanonicalDispatcherBinding(self.dispatcher_identity.clone()))
    }

    pub(crate) fn validates_dispatcher_binding(
        &self,
        binding: &CanonicalDispatcherBinding,
    ) -> bool {
        self.is_enabled()
            && self.dispatcher.is_frozen()
            && self.dispatcher.is_canonical_defaults()
            && std::sync::Arc::ptr_eq(&self.dispatcher_identity, &binding.0)
    }

    pub fn ensure_execution_ready(&self) -> Result<(), String> {
        match self.lifecycle {
            CallGateLifecycle::TxPlaneUnconfigured => Err(
                "TxPlane CallGate is not configured; install the kernel mappings and call enable_call_gate"
                    .to_string(),
            ),
            CallGateLifecycle::TxPlaneEnabled => Ok(()),
        }
    }

    /// Reuse the entry readiness decision, including its error protocol, rather
    /// than checking lifecycle again merely to mint a zero-sized capability.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn ensure_host_execution_ready(
        &self,
    ) -> Result<ActiveHostInstructionChargeProof, String> {
        self.ensure_execution_ready()?;
        Ok(ActiveHostInstructionChargeProof { _private: () })
    }

    pub fn is_user_mode(&self, state: &VMState) -> bool {
        self.is_enabled()
            && state
                .private_state()
                .is_some_and(|private| private.mode() == ExecutionMode::User)
    }

    pub fn user_address_is_executable(&self, state: &VMState, address: u32, len: u32) -> bool {
        self.is_user_mode(state)
            && state
                .memory_views
                .validate_user_range(
                    self.private_state(state).active_memory_view(),
                    address,
                    len,
                    AccessKind::Execute,
                )
                .is_ok()
    }

    /// Build the exact PC interval once per translation-cache fill. Alignment is
    /// still checked at every use. The inclusive upper bound avoids overflow on
    /// the final RV32 page and reserves all four instruction bytes for KERNEL.
    fn fetch_pc_interval(
        &self,
        mode: ExecutionMode,
        nested_service_active: bool,
        pc: u32,
    ) -> Option<(u32, u32)> {
        let start = pc & !(abi_core::PAGE_SIZE - 1);
        let last = start + (abi_core::PAGE_SIZE - abi_core::ISA_INSTRUCTION_SIZE);
        let (start, last) = match (mode, nested_service_active) {
            (ExecutionMode::User, false) => (start, last),
            (ExecutionMode::User, true) => {
                let range = self.nested_service_range?;
                (start.max(range.start), last.min(range.end.checked_sub(1)?))
            }
            (ExecutionMode::Kernel, _) => {
                let range = self.config.kernel_range;
                (
                    start.max(range.start),
                    last.min(range.end.checked_sub(abi_core::ISA_INSTRUCTION_SIZE)?),
                )
            }
        };
        Some((start, last.checked_sub(start)?))
    }

    /// Retain only an ordinary-USER proof from the same live mapping context.
    /// This runs on a page change, never on the existing primary hit path.
    #[cfg(all(
        not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")),
        not(feature = "jump-target-counts")
    ))]
    #[inline(always)]
    fn remember_current_user_fetch(
        primary: &Option<FetchValidationCache>,
        previous: &mut Option<FetchValidationCache>,
        view_id: u32,
        execution_epoch: u64,
        access_revision: u64,
    ) {
        let current = primary.as_ref().filter(|cache| {
            cache.mode == ExecutionMode::User
                && !cache.nested_service_active
                && cache.view_id == view_id
                && cache.execution_epoch == execution_epoch
                && cache.access_revision == access_revision
        });
        *previous = current.copied();
    }

    /// The caller has already checked ordinary USER mode, alignment and CFI
    /// where applicable. A hit promotes the complete authorization, not bytes
    /// or decoded instructions; the normal prepared-fetch consumer still runs.
    #[cfg(all(
        not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")),
        not(feature = "jump-target-counts")
    ))]
    #[inline(always)]
    fn promote_previous_user_fetch(
        primary: &mut Option<FetchValidationCache>,
        previous: &mut Option<FetchValidationCache>,
        pc: u32,
        view_id: u32,
        execution_epoch: u64,
        access_revision: u64,
    ) -> Option<u32> {
        let physical = {
            let cache = previous.as_ref()?;
            if pc & 0x3 != 0
                || cache.mode != ExecutionMode::User
                || cache.nested_service_active
                || cache.view_id != view_id
                || pc.wrapping_sub(cache.pc_start) > cache.pc_span
                || cache.execution_epoch != execution_epoch
                || cache.access_revision != access_revision
            {
                return None;
            }
            cache.physical_base.checked_add(pc % abi_core::PAGE_SIZE)?
        };
        let retain_primary = primary.as_ref().is_some_and(|cache| {
            cache.mode == ExecutionMode::User
                && !cache.nested_service_active
                && cache.view_id == view_id
                && cache.execution_epoch == execution_epoch
                && cache.access_revision == access_revision
        });
        core::mem::swap(primary, previous);
        if !retain_primary {
            *previous = None;
        }
        Some(physical)
    }

    pub(crate) fn prepare_user_jump_target(
        &mut self,
        state: &VMState,
        target: u32,
        #[cfg(feature = "jump-target-counts")] opcode: u32,
    ) -> bool {
        if !self.is_user_mode(state) || target & 0x3 != 0 {
            #[cfg(feature = "jump-target-counts")]
            super::jump_target_diagnostics::guard_reject(opcode);
            return false;
        }
        let private = self.private_state(state);
        let view_id = private.active_memory_view();
        let nested_service_active = private.nested_service_active();
        if nested_service_active
            && !self
                .nested_service_range
                .is_some_and(|range| range.contains_range(target, 1))
        {
            #[cfg(feature = "jump-target-counts")]
            super::jump_target_diagnostics::guard_reject(opcode);
            return false;
        }
        // The caller has already applied slot CFI. Software fetch proved execute
        // authority for this view, generation and exact PC interval. Host builds
        // keep their original translation path, and shadow diagnostics always
        // translate even when the read-only candidate predicate hits.
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        #[cfg(not(feature = "jump-target-counts"))]
        if let Some(cache) = self.fetch_cache
            && cache.mode == ExecutionMode::User
            && cache.view_id == view_id
            && target.wrapping_sub(cache.pc_start) <= cache.pc_span
            && cache.execution_epoch == state.memory_views.current_execution_epoch()
            && cache.access_revision == state.memory_views.access_revision()
            && cache.nested_service_active == nested_service_active
            && cache
                .physical_base
                .checked_add(target % abi_core::PAGE_SIZE)
                .is_some()
        {
            return true;
        }
        // Keep the primary hit above unchanged; only an ordinary-USER miss
        // may try the previous page before the authoritative translation.
        #[cfg(all(
            not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")),
            not(feature = "jump-target-counts")
        ))]
        if !nested_service_active
            && Self::promote_previous_user_fetch(
                &mut self.fetch_cache,
                &mut self.previous_user_fetch,
                target,
                view_id,
                state.memory_views.current_execution_epoch(),
                state.memory_views.access_revision(),
            )
            .is_some()
        {
            return true;
        }
        #[cfg(feature = "jump-target-counts")]
        let translation = super::jump_target_diagnostics::observe(
            opcode,
            || self.diagnostic_jump_cache_probe(state, target),
            || {
                state.memory_views.translate_user_one(
                    view_id,
                    target,
                    abi_core::ISA_INSTRUCTION_SIZE,
                    AccessKind::Execute,
                )
            },
        );
        #[cfg(not(feature = "jump-target-counts"))]
        let translation = state.memory_views.translate_user_one(
            view_id,
            target,
            abi_core::ISA_INSTRUCTION_SIZE,
            AccessKind::Execute,
        );
        let Ok(physical) = translation else {
            return false;
        };
        let Some((pc_start, pc_span)) =
            self.fetch_pc_interval(ExecutionMode::User, nested_service_active, target)
        else {
            return false;
        };
        let access_revision = state.memory_views.access_revision();
        #[cfg(all(
            not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")),
            not(feature = "jump-target-counts")
        ))]
        if !nested_service_active {
            Self::remember_current_user_fetch(
                &self.fetch_cache,
                &mut self.previous_user_fetch,
                view_id,
                state.memory_views.current_execution_epoch(),
                access_revision,
            );
        }
        self.fetch_cache = Some(FetchValidationCache {
            mode: ExecutionMode::User,
            view_id,
            pc_start,
            pc_span,
            physical_base: physical & !(abi_core::PAGE_SIZE - 1),
            execution_epoch: state.memory_views.current_execution_epoch(),
            access_revision,
            nested_service_active,
        });
        true
    }

    /// Read-only candidate predicate. It never publishes a cache entry or
    /// authorizes a jump; the original translator must still agree physically.
    #[cfg(feature = "jump-target-counts")]
    fn diagnostic_jump_cache_probe(
        &self,
        state: &VMState,
        target: u32,
    ) -> super::jump_target_diagnostics::Probe {
        use super::jump_target_diagnostics::Probe;
        let private = self.private_state(state);
        let Some(cache) = self.fetch_cache else {
            return Probe::Absent;
        };
        if target & 3 != 0
            || cache.mode != ExecutionMode::User
            || private.mode() != ExecutionMode::User
            || cache.view_id != private.active_memory_view()
            || cache.execution_epoch != state.memory_views.current_execution_epoch()
            || cache.access_revision != state.memory_views.access_revision()
            || cache.nested_service_active != private.nested_service_active()
        {
            return Probe::Identity;
        }
        if target.wrapping_sub(cache.pc_start) > cache.pc_span
            || (private.nested_service_active()
                && !self
                    .nested_service_range
                    .is_some_and(|r| r.contains_range(target, 1)))
        {
            return Probe::Range;
        }
        match cache
            .physical_base
            .checked_add(target % abi_core::PAGE_SIZE)
        {
            Some(physical) => Probe::Hit(physical),
            None => Probe::Range,
        }
    }

    /// Slot-level CFI from T2 §6.2: `(t & ~(slot_span - 1)) == SlotBase`.
    ///
    /// The slot base comes from the active view's trusted metadata, so a target
    /// outside the current protection domain is rejected before the page
    /// permission check ever runs. Non-user modes and views without an owning
    /// slot are not subject to the mask.
    pub fn user_jump_leaves_slot(&self, state: &VMState, target: u32) -> bool {
        if !self.is_user_mode(state) {
            return false;
        }
        let private = self.private_state(state);
        if private.nested_service_active() {
            return !self
                .nested_service_range
                .is_some_and(|range| range.contains_range(target, 1));
        }
        let view_id = private.active_memory_view();
        match state.memory_views.resolve_view(view_id) {
            Some(view) if view.is_user_view() => {
                let mask = !(self.config.user_slot_span - 1);
                (target & mask) != view.slot_base
            }
            _ => false,
        }
    }

    /// Host block variant of slot-level CFI. The normal USER slot base was
    /// frozen from the publication snapshot when the lexical Host scope was
    /// established, so a taken jump need not resolve the same view again.
    /// Nested-service confinement remains dynamic and exact; missing bound
    /// metadata falls back to the general fail-compatible lookup.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn bound_user_jump_leaves_slot(
        &self,
        state: &VMState,
        target: u32,
        bound_user_slot_base: Option<u32>,
    ) -> bool {
        if !self.is_user_mode(state) {
            return false;
        }
        let private = self.private_state(state);
        if private.nested_service_active() {
            return !self
                .nested_service_range
                .is_some_and(|range| range.contains_range(target, 1));
        }
        let Some(slot_base) = bound_user_slot_base else {
            return self.user_jump_leaves_slot(state, target);
        };
        let mask = !(self.config.user_slot_span - 1);
        (target & mask) != slot_base
    }

    pub(crate) fn private_state<'a>(&self, state: &'a VMState) -> &'a VmPrivateStateV1 {
        state
            .private_state()
            .expect("enabled call gate must have VM-private state")
    }

    /// Price one instruction and deduct it, before its semantics run.
    ///
    /// T1 §4.2 puts this ahead of *everything* the instruction does, including
    /// the trap it may raise: a guest with an empty balance and an illegal instruction
    /// runs out of gas rather than reaching the kernel, because the check happens
    /// first. Both metering-aware execution loops route every instruction through
    /// here.
    pub fn charge_instruction(
        &mut self,
        state: &mut VMState,
        instruction: u32,
        is_compressed: bool,
    ) -> Result<(), String> {
        state.ensure_execution_active()?;
        self.charge_instruction_active(state, instruction, is_compressed)
    }

    // Keep the Software-only eager path independent of Host decoded pricing.
    // Even an always-inlined shared helper can change release code generation.
    #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
    #[inline(always)]
    pub(crate) fn charge_instruction_active(
        &mut self,
        state: &mut VMState,
        instruction: u32,
        is_compressed: bool,
    ) -> Result<(), String> {
        if self.lifecycle != CallGateLifecycle::TxPlaneEnabled {
            return Ok(());
        }
        let cost = self
            .schedule
            .instruction_cost_u64(instruction, is_compressed);
        let charged = state
            .private_state_mut()
            .expect("enabled call gate must have VM-private state")
            .charge_exact_u64(cost);
        #[cfg(feature = "test-support")]
        if let Some(context) = state.test_support() {
            context.instruction(instruction, is_compressed, charged.is_ok());
            #[cfg(feature = "e07-security-attribution")]
            if charged.is_ok() && !is_compressed {
                context.g3_stage_marker(
                    instruction,
                    state.get_register(((instruction >> 15) & 31) as usize),
                );
            }
            #[cfg(all(feature = "e07-security-attribution", feature = "workload-measurement"))]
            if charged.is_ok() {
                let private = self.private_state(state);
                let mode = if state.security_module_is_executing() {
                    2
                } else {
                    private.mode() as u8
                };
                context.g3_instruction_pc(mode, private.active_memory_view(), state.pc);
            }
        }
        let Err(exhausted) = charged else {
            return Ok(());
        };
        self.finish_exhausted(state, exhausted, "an instruction")
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn charge_instruction_active(
        &mut self,
        state: &mut VMState,
        instruction: u32,
        is_compressed: bool,
    ) -> Result<(), String> {
        if self.lifecycle != CallGateLifecycle::TxPlaneEnabled {
            return Ok(());
        }
        let cost = self
            .schedule
            .instruction_cost_u64(instruction, is_compressed);
        self.charge_instruction_cost_active(state, instruction, is_compressed, cost)
    }

    /// Check the monotonic CallGate lifecycle once at a Host cached-block
    /// boundary. Only this module can construct the proof.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn prove_host_instruction_charging_active(
        &self,
    ) -> Result<ActiveHostInstructionChargeProof, String> {
        if self.lifecycle != CallGateLifecycle::TxPlaneEnabled {
            return Err(
                "TxPlane CallGate is not configured for cached Host instruction charging"
                    .to_owned(),
            );
        }
        Ok(ActiveHostInstructionChargeProof { _private: () })
    }

    /// Charge one cached Host instruction after the invocation entry (observer:
    /// block boundary) established the lifecycle proof. Pricing and balance mutation remain
    /// eager and per instruction. Host cached pricing reads the build's frozen
    /// V1 table directly so the hot path does not reload schedule fields.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn charge_prepared_instruction_after_proof(
        &mut self,
        state: &mut VMState,
        instruction: u32,
        is_compressed: bool,
        class: InstructionGasClass,
        _proof: &ActiveHostInstructionChargeProof,
    ) -> Result<(), String> {
        let cost = GasScheduleV1::frozen_v1_instruction_class_cost_u64(class);
        self.charge_instruction_cost_active(state, instruction, is_compressed, cost)
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    fn charge_instruction_cost_active(
        &mut self,
        state: &mut VMState,
        _instruction: u32,
        _is_compressed: bool,
        cost: u64,
    ) -> Result<(), String> {
        let charged = state
            .private_state_mut()
            .expect("enabled call gate must have VM-private state")
            .charge_exact_u64(cost);
        #[cfg(feature = "test-support")]
        if let Some(context) = state.test_support() {
            context.instruction(_instruction, _is_compressed, charged.is_ok());
            #[cfg(feature = "e07-security-attribution")]
            if charged.is_ok() && !_is_compressed {
                context.g3_stage_marker(
                    _instruction,
                    state.get_register(((_instruction >> 15) & 31) as usize),
                );
            }
            #[cfg(all(feature = "e07-security-attribution", feature = "workload-measurement"))]
            if charged.is_ok() {
                let private = self.private_state(state);
                let mode = if state.security_module_is_executing() {
                    2
                } else {
                    private.mode() as u8
                };
                context.g3_instruction_pc(mode, private.active_memory_view(), state.pc);
            }
        }
        let Err(exhausted) = charged else {
            return Ok(());
        };
        self.finish_exhausted(state, exhausted, "an instruction")
    }

    /// Price an HCALL's service and deduct it before the handler runs.
    ///
    /// §4.2: the `ecall` already paid an instruction's price in the loop; this is the
    /// additional service fee, computed from the frozen table and deducted **before
    /// any host effect occurs**. That ordering is the whole point — a transaction that
    /// cannot afford an operation must not get half of it, which §10.5 asks for
    /// explicitly.
    fn charge_hcall(&mut self, state: &mut VMState, call_id: u32) -> Result<(), String> {
        let input_units = state.get_register(11);
        let output_capacity = state.get_register(13);
        let input_len = hcall_input_byte_len(call_id, input_units).unwrap_or(u32::MAX);
        let cost = if call_id == txplane_abi::suite::stable_v1::hcall::HCALL_EFFECT_OBSERVE {
            if let Some(profile) = state.execution_profile {
                let price = profile.observe_cost;
                let bytes = u64::from(input_units).div_ceil(8);
                GasCost::Exact(u64::from(price.base))
                    .add(GasCost::per_unit(
                        price.per_input_unit,
                        u64::from(input_units),
                    ))
                    .add(GasCost::per_unit(price.per_output_byte, bytes))
            } else {
                self.schedule
                    .hcall_cost(call_id, input_len, output_capacity)
            }
        } else {
            self.schedule
                .hcall_cost(call_id, input_len, output_capacity)
        };
        #[cfg(feature = "test-support")]
        let before = self.private_state(state).gas_left();
        #[cfg(feature = "test-support")]
        let output_before = if state.test_support().is_some_and(|c| c.functional_enabled()) {
            let mut bytes = Vec::new();
            state.load_bytes(&mut bytes, state.get_register(12), output_capacity)?;
            bytes
        } else {
            Vec::new()
        };
        let result = self.spend(
            state,
            cost,
            if call_id == txplane_abi::suite::stable_v1::hcall::HCALL_EFFECT_OBSERVE {
                "EFFECT_OBSERVE"
            } else {
                "an HCALL"
            },
        );
        #[cfg(feature = "test-support")]
        if let Some(context) = state.test_support_cloned()
            && context.functional_enabled()
        {
            context.hcall_charge(call_id, input_len, output_capacity, result.is_ok());
            let mut event = context.event(TxPlaneObservationKind::HcallCharge);
            event.call_id = Some(call_id);
            event.checkpoint_a0 = Some(input_len);
            event.checkpoint_a1 = Some(output_capacity);
            event.gas_remaining = Some(before);
            event.status = Some(u32::from(result.is_ok()));
            if result.is_err() && context.functional_enabled() {
                event.output_before = output_before;
                state.load_bytes(
                    &mut event.output_bytes,
                    state.get_register(12),
                    output_capacity,
                )?;
            }
            context.record(event);
        }
        result
    }

    /// Deduct `cost`, or terminate the transaction as §7.2 requires.
    fn spend(&mut self, state: &mut VMState, cost: GasCost, what: &str) -> Result<(), String> {
        let charged = state
            .private_state_mut()
            .expect("enabled call gate must have VM-private state")
            .charge(cost);
        let Err(exhausted) = charged else {
            return Ok(());
        };
        self.finish_exhausted(state, exhausted, what)
    }

    fn finish_exhausted(
        &mut self,
        state: &mut VMState,
        exhausted: GasExhausted,
        what: &str,
    ) -> Result<(), String> {
        // §6.4 / §7.2: exhaustion bypasses the kernel entirely and borrows no
        // material, so the ledger learns about it directly and issues no permit. A
        // ledger that refuses the notice has already terminated this VM some other
        // way; that inconsistency surfaces through its own terminal class rather than
        // by turning a resource failure into a trusted-code fault here.
        #[cfg(feature = "workload-measurement")]
        state.observe_workload_oog();
        if let Some(ledger) = state.ledger.as_mut() {
            let _ = ledger.interpreter_out_of_gas();
        }
        state.guest_termination = Some(VmExitClass::OutOfGas);
        Err(exhausted.into_error(what))
    }

    /// Install or replace a handler before the TxPlane gate is enabled.
    pub fn register_ecall<F>(&mut self, id: u32, handler: F) -> Result<(), String>
    where
        F: FnMut(&mut VMState) -> Result<EcallOutcome, String> + 'static,
    {
        self.dispatcher
            .register(id, handler)
            .map_err(|error| error.to_string())
    }

    pub fn configure_nested_service_range(&mut self, range: MemoryRange) -> Result<(), String> {
        if range.start >= range.end {
            return Err("nested service execution range is empty".to_owned());
        }
        self.nested_service_range = Some(range);
        self.fetch_cache = None;
        #[cfg(all(
            not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")),
            not(feature = "jump-target-counts")
        ))]
        {
            self.previous_user_fetch = None;
        }
        Ok(())
    }

    /// The editing view hides the mutable object so whole-object assignment or swapping cannot bypass the freeze.
    pub fn dispatcher_mut(&mut self) -> EcallDispatcherEditor<'_> {
        self.dispatcher.editor()
    }

    pub fn handle_ecall(&mut self, state: &mut VMState) -> Result<EcallOutcome, String> {
        state.ensure_execution_active()?;
        #[cfg(feature = "e06-transport")]
        state.memory.transport_flush()?;
        match self.lifecycle {
            CallGateLifecycle::TxPlaneUnconfigured => {
                return Err("unconfigured TxPlane CallGate rejected ECALL".to_string());
            }
            CallGateLifecycle::TxPlaneEnabled => {}
        }

        // An HCALL crosses into host-provided code. Do not carry the Host-MMU
        // signal-session credential across that boundary: arbitrary handlers
        // may change process/thread signal state or reenter later. The guard
        // invalidates both sides, so the next guarded Host access fully
        // revalidates instead of silently using a stale alt-stack/mask proof.
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let _host_callback_boundary = state
            .host_mmu_runtime()
            .is_some()
            .then(super::host_mmu::HostCallbackBoundary::enter);

        let call_id = state.get_register(17);
        #[cfg(feature = "transaction-breakdown")]
        let _gate = super::transaction_breakdown::gate(
            self.private_state(state).mode() == ExecutionMode::Kernel,
            call_id,
        );
        #[cfg(feature = "test-support")]
        state.observe(TxPlaneObservationKind::EcallEnter, Some(call_id), None);
        #[cfg(feature = "e06-sparse")]
        super::e06_sparse::gate(
            true,
            self.private_state(state).mode() == ExecutionMode::User,
            call_id,
        );
        let result = match self.private_state(state).mode() {
            ExecutionMode::User => self.handle_user_ecall(state, call_id),
            ExecutionMode::Kernel => self.handle_kernel_ecall(state, call_id),
        };
        #[cfg(feature = "e06-sparse")]
        super::e06_sparse::gate(
            false,
            self.private_state(state).mode() == ExecutionMode::User,
            call_id,
        );
        result
    }

    /// Validate an instruction fetch before guest memory is touched.
    ///
    /// Returns `true` when a USER fault was delivered to the unified kernel
    /// entry and the execution loop should restart from the redirected PC.
    pub fn prepare_instruction_fetch(&mut self, state: &mut VMState) -> Result<bool, String> {
        state.ensure_execution_active()?;
        self.prepare_instruction_fetch_active(state)
    }

    /// Hot-loop variant used after the execution loop has already checked that
    /// the VM is active for this iteration.
    #[inline(always)]
    pub(crate) fn prepare_instruction_fetch_active(
        &mut self,
        state: &mut VMState,
    ) -> Result<bool, String> {
        Ok(matches!(
            self.prepare_instruction_fetch_active_inner(state)?,
            ActiveFetchPreparation::Redirected
        ))
    }

    /// Software execution-loop entry which carries the authorization result
    /// directly into the immediately following memory load. `None` means the
    /// CallGate delivered a fault and redirected execution to the Kernel.
    #[inline(always)]
    pub(crate) fn prepare_software_instruction_fetch_active(
        &mut self,
        state: &mut VMState,
    ) -> Result<Option<PreparedSoftwareFetch>, String> {
        match self.prepare_instruction_fetch_active_inner(state)? {
            ActiveFetchPreparation::Redirected => Ok(None),
            ActiveFetchPreparation::Software(prepared) => Ok(Some(prepared)),
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            ActiveFetchPreparation::Host => Err(
                "Software-MMU fetch preparation was requested for an active Host-MMU mapping"
                    .to_owned(),
            ),
        }
    }

    #[inline(always)]
    fn prepare_instruction_fetch_active_inner(
        &mut self,
        state: &mut VMState,
    ) -> Result<ActiveFetchPreparation, String> {
        match self.lifecycle {
            CallGateLifecycle::TxPlaneUnconfigured => {
                return Err("unconfigured TxPlane CallGate rejected instruction fetch".to_string());
            }
            CallGateLifecycle::TxPlaneEnabled => {}
        }

        let pc = state.pc;
        let aligned = pc & 0x3 == 0;
        let private = self.private_state(state);
        let mode = private.mode();
        let view_id = private.active_memory_view();
        let nested_service_active = private.nested_service_active();
        if !aligned {
            self.handle_successor_fetch_exception(state, pc)?;
            return Ok(ActiveFetchPreparation::Redirected);
        }

        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let uses_host_memory = state.requires_host_memory_routing();
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        let uses_host_memory = false;
        let execution_epoch = state.memory_views.current_execution_epoch();
        let access_revision = state.memory_views.access_revision();
        if !uses_host_memory
            && let Some(cache) = self.fetch_cache
            && cache.mode == mode
            && cache.view_id == view_id
            && pc.wrapping_sub(cache.pc_start) <= cache.pc_span
            && cache.execution_epoch == execution_epoch
            && cache.access_revision == access_revision
            && cache.nested_service_active == nested_service_active
        {
            // The cached PC interval already includes CallGate confinement.
            // Preserve the upstream prepared-fetch result for the formal loop.
            let offset = pc % abi_core::PAGE_SIZE;
            let physical = cache
                .physical_base
                .checked_add(offset)
                .ok_or_else(|| "cached Software-MMU fetch address overflowed".to_owned())?;
            return Ok(ActiveFetchPreparation::Software(PreparedSoftwareFetch {
                guest_pc: pc,
                physical,
                access_revision,
            }));
        }

        #[cfg(all(
            not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")),
            not(feature = "jump-target-counts")
        ))]
        {
            if let Some(prepared) = self.prepare_instruction_fetch_active_after_primary_miss(state)
            {
                return Ok(ActiveFetchPreparation::Software(prepared));
            }
            self.handle_successor_fetch_exception(state, pc)?;
            Ok(ActiveFetchPreparation::Redirected)
        }
        #[cfg(any(
            all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"),
            feature = "jump-target-counts"
        ))]
        {
            let context_range_ok = match mode {
                ExecutionMode::User => {
                    !nested_service_active
                        || self
                            .nested_service_range
                            .is_some_and(|range| range.contains_range(pc, 1))
                }
                ExecutionMode::Kernel => self
                    .config
                    .kernel_range
                    .contains_range(pc, abi_core::ISA_INSTRUCTION_SIZE),
            };
            if !context_range_ok {
                self.handle_successor_fetch_exception(state, pc)?;
                return Ok(ActiveFetchPreparation::Redirected);
            }
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            if uses_host_memory {
                // The actual F-window read below is the Host page check. Do not
                // consult the software translation cache or prefill a fake result.
                self.fetch_cache = None;
                return Ok(ActiveFetchPreparation::Host);
            }

            let physical = match mode {
                ExecutionMode::User => state
                    .memory_views
                    .translate_user_one(
                        view_id,
                        pc,
                        abi_core::ISA_INSTRUCTION_SIZE,
                        AccessKind::Execute,
                    )
                    .ok(),
                // Privileged fetch is confined to immutable host-classified kernel
                // code inside the configured kernel envelope. An unprojected USER
                // or object RX page is never sufficient authority.
                ExecutionMode::Kernel => state
                    .memory_views
                    .translate_kernel_code_one(pc, abi_core::ISA_INSTRUCTION_SIZE)
                    .ok(),
            };

            if let Some(physical) = physical {
                let (pc_start, pc_span) = self
                    .fetch_pc_interval(mode, nested_service_active, pc)
                    .expect("validated fetch has a nonempty confined PC interval");
                self.fetch_cache = Some(FetchValidationCache {
                    mode,
                    view_id,
                    pc_start,
                    pc_span,
                    physical_base: physical & !(abi_core::PAGE_SIZE - 1),
                    execution_epoch,
                    access_revision,
                    nested_service_active,
                });
                return Ok(ActiveFetchPreparation::Software(PreparedSoftwareFetch {
                    guest_pc: pc,
                    physical,
                    access_revision,
                }));
            }

            // RV32IM has no separate misaligned-fetch cause: both a misaligned PC
            // and a non-executable page report an instruction access fault.
            self.handle_successor_fetch_exception(state, pc)?;
            Ok(ActiveFetchPreparation::Redirected)
        }
    }

    /// Keep Software miss-side validation and cache filling outside the primary hit.
    /// The caller checked lifecycle and alignment without a callback or mutation.
    /// VM state stays read-only here; the caller delivers a fault on `None`.
    #[cfg(all(
        not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")),
        not(feature = "jump-target-counts")
    ))]
    #[inline(never)]
    fn prepare_instruction_fetch_active_after_primary_miss(
        &mut self,
        state: &VMState,
    ) -> Option<PreparedSoftwareFetch> {
        let pc = state.pc;
        let private = self.private_state(state);
        let mode = private.mode();
        let view_id = private.active_memory_view();
        let nested_service_active = private.nested_service_active();
        let execution_epoch = state.memory_views.current_execution_epoch();
        let access_revision = state.memory_views.access_revision();

        let context_range_ok = match mode {
            ExecutionMode::User => {
                !nested_service_active
                    || self
                        .nested_service_range
                        .is_some_and(|range| range.contains_range(pc, 1))
            }
            ExecutionMode::Kernel => self
                .config
                .kernel_range
                .contains_range(pc, abi_core::ISA_INSTRUCTION_SIZE),
        };
        if !context_range_ok {
            return None;
        }

        let physical = match mode {
            ExecutionMode::User => {
                if !nested_service_active
                    && let Some(physical) = Self::promote_previous_user_fetch(
                        &mut self.fetch_cache,
                        &mut self.previous_user_fetch,
                        pc,
                        view_id,
                        execution_epoch,
                        access_revision,
                    )
                {
                    return Some(PreparedSoftwareFetch {
                        guest_pc: pc,
                        physical,
                        access_revision,
                    });
                }
                let physical = state
                    .memory_views
                    .translate_user_one(
                        view_id,
                        pc,
                        abi_core::ISA_INSTRUCTION_SIZE,
                        AccessKind::Execute,
                    )
                    .ok();
                if !nested_service_active && physical.is_some() {
                    Self::remember_current_user_fetch(
                        &self.fetch_cache,
                        &mut self.previous_user_fetch,
                        view_id,
                        execution_epoch,
                        access_revision,
                    );
                }
                physical
            }
            // Privileged fetch is confined to immutable host-classified kernel
            // code inside the configured kernel envelope. An unprojected USER
            // or object RX page is never sufficient authority.
            ExecutionMode::Kernel => state
                .memory_views
                .translate_kernel_code_one(pc, abi_core::ISA_INSTRUCTION_SIZE)
                .ok(),
        };

        if let Some(physical) = physical {
            let (pc_start, pc_span) = self
                .fetch_pc_interval(mode, nested_service_active, pc)
                .expect("validated fetch has a nonempty confined PC interval");
            self.fetch_cache = Some(FetchValidationCache {
                mode,
                view_id,
                pc_start,
                pc_span,
                physical_base: physical & !(abi_core::PAGE_SIZE - 1),
                execution_epoch,
                access_revision,
                nested_service_active,
            });
            return Some(PreparedSoftwareFetch {
                guest_pc: pc,
                physical,
                access_revision,
            });
        }

        None
    }

    /// Return whether a Host execution segment may fetch the current PC without
    /// first leaving its mapping read lease. This is deliberately narrower than
    /// `prepare_instruction_fetch_active`: it performs only the immutable ISA
    /// alignment and CallGate confinement checks. A failing preflight is always
    /// handled by the normal preparation path after the scope is dropped, so a
    /// trap cannot run while a mapping reader is live.
    #[inline(always)]
    pub(crate) fn host_fetch_preflight_is_valid(&self, state: &VMState) -> bool {
        if self.lifecycle != CallGateLifecycle::TxPlaneEnabled || state.pc & 0x3 != 0 {
            return false;
        }
        let private = self.private_state(state);
        match private.mode() {
            ExecutionMode::User => {
                !private.nested_service_active()
                    || self
                        .nested_service_range
                        .is_some_and(|range| range.contains_range(state.pc, 1))
            }
            ExecutionMode::Kernel => self
                .config
                .kernel_range
                .contains_range(state.pc, abi_core::ISA_INSTRUCTION_SIZE),
        }
    }

    /// Number of sequential 32-bit instruction PCs that keep the current
    /// Host fetch preflight valid within this page and execution context.
    /// This grants no fetch authority; the bound scope and each cache key
    /// remain authoritative at consumption time.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn sequential_host_fetch_len(&self, state: &VMState) -> usize {
        let pc = state.pc;
        if self.lifecycle != CallGateLifecycle::TxPlaneEnabled || pc & 3 != 0 {
            return 0;
        }
        let private = self.private_state(state);
        let Some((start, span)) =
            self.fetch_pc_interval(private.mode(), private.nested_service_active(), pc)
        else {
            return 0;
        };
        if pc < start || pc.wrapping_sub(start) > span {
            return 0;
        }
        (usize::try_from((start + span - pc) / abi_core::ISA_INSTRUCTION_SIZE).unwrap_or(0) + 1)
            .min(16)
    }

    /// Validate a prospective sequential PC while the current Host block still
    /// holds the same mode, view and mapping lease. Cold assembly never crosses
    /// the F-window page whose current instruction already fetched
    /// successfully. A guarded hardware fault would quarantine the runtime
    /// even if its returned error were ignored, so the next page is left to the
    /// normal authoritative fetch path instead of being probed speculatively.
    /// This check is not fetch authority: the lexical scope and fixed-RIP shim
    /// still authorize and perform each same-page read.
    #[inline(always)]
    pub(crate) fn host_fetch_pc_preflight_is_valid(&self, state: &VMState, pc: u32) -> bool {
        if self.lifecycle != CallGateLifecycle::TxPlaneEnabled {
            return false;
        }
        if pc & 0x3 != 0 || pc / abi_core::PAGE_SIZE != state.pc / abi_core::PAGE_SIZE {
            return false;
        }
        let private = self.private_state(state);
        match private.mode() {
            ExecutionMode::User => {
                !private.nested_service_active()
                    || self
                        .nested_service_range
                        .is_some_and(|range| range.contains_range(pc, 1))
            }
            ExecutionMode::Kernel => self
                .config
                .kernel_range
                .contains_range(pc, abi_core::ISA_INSTRUCTION_SIZE),
        }
    }

    #[inline(always)]
    pub(crate) fn validated_fetch_physical(&self, state: &VMState) -> Option<u32> {
        let pc = state.pc;
        if pc & 0x3 != 0 {
            return None;
        }
        let private = self.private_state(state);
        let cache = self.fetch_cache?;
        let mode = private.mode();
        let nested_service_active = private.nested_service_active();
        if cache.mode == mode
            && cache.view_id == private.active_memory_view()
            && pc.wrapping_sub(cache.pc_start) <= cache.pc_span
            && cache.execution_epoch == state.memory_views.current_execution_epoch()
            && cache.access_revision == state.memory_views.access_revision()
            && cache.nested_service_active == nested_service_active
        {
            let offset = pc % abi_core::PAGE_SIZE;
            return cache.physical_base.checked_add(offset);
        }
        None
    }

    /// Validate a USER data access against the active P0 memory view.
    pub fn prepare_user_memory_access(
        &mut self,
        state: &mut VMState,
        address: u32,
        len: u32,
        is_store: bool,
    ) -> Result<bool, String> {
        state.ensure_execution_active()?;
        if !self.is_user_mode(state) {
            return Ok(false);
        }

        let aligned = len <= 1 || address % len == 0;
        let access = if is_store {
            AccessKind::Write
        } else {
            AccessKind::Read
        };
        let allowed = state
            .memory_views
            .validate_user_range(
                self.private_state(state).active_memory_view(),
                address,
                len,
                access,
            )
            .is_ok();
        if aligned && allowed {
            return Ok(false);
        }

        // Misaligned data accesses fold into the load/store access causes.
        let cause = if is_store {
            TrapCause::StoreAccess
        } else {
            TrapCause::LoadAccess
        };
        self.handle_physical_exception(state, cause, address)?;
        Ok(true)
    }

    /// Deliver a physical execution fault according to the current trust mode.
    ///
    /// USER faults are converted to a trusted TrapRecord. The same fault in
    /// KERNEL mode is fail-stop and never recursively enters the kernel.
    pub fn handle_physical_exception(
        &mut self,
        state: &mut VMState,
        cause: TrapCause,
        trap_value: u32,
    ) -> Result<EcallOutcome, String> {
        state.ensure_execution_active()?;
        if !self.is_enabled() {
            return Err("TxPlane call gate is disabled".to_string());
        }

        match self.private_state(state).mode() {
            ExecutionMode::User => self.enter_kernel(state, cause, trap_value),
            ExecutionMode::Kernel => Err(kernel_fault(format!(
                "physical exception {cause:?} at PC=0x{:08X}, value=0x{trap_value:08X}, sp=0x{:08X}, ra=0x{:08X}",
                state.pc,
                state.get_register(2),
                state.get_register(1)
            ))),
        }
    }

    pub(crate) fn handle_successor_fetch_exception(
        &mut self,
        state: &mut VMState,
        target: u32,
    ) -> Result<EcallOutcome, String> {
        state.ensure_execution_active()?;
        if self.is_user_mode(state) {
            // The failing fetch names `target` in trap_value, whereas trap_pc
            // is the last committed USER instruction that selected that
            // successor. A jump rejected before its target PC commits still
            // uses `handle_physical_exception`, whose state.pc is its source.
            // With no committed predecessor (initial/CONTEXT fetch),
            // fetch_source_pc intentionally falls back to target.
            self.enter_kernel_at(
                state,
                TrapCause::InstructionAccess,
                target,
                state.fetch_source_pc(),
            )
        } else {
            self.handle_physical_exception(state, TrapCause::InstructionAccess, target)
        }
    }

    fn handle_user_ecall(
        &mut self,
        state: &mut VMState,
        call_id: u32,
    ) -> Result<EcallOutcome, String> {
        self.user_buffers = None;
        // The profile-prelink runner explicitly installs a closed set of local
        // compatibility handlers before enabling the gate. Dispatch only handlers
        // that were deliberately registered; the normal unified VM registers none of
        // these ids and continues through the strict KCALL/HCALL classification below.
        if matches!(call_id, 64 | 0xF00 | 0xF0A | 0xF1E | 0xF20..=0xF3E)
            && self.dispatcher.contains(call_id)
        {
            return self.dispatcher.dispatch(state);
        }
        if call_id == 0 {
            return self.enter_kernel(state, TrapCause::InvalidKcall, call_id);
        }

        if call_id & HCALL_BIT != 0 {
            #[cfg(feature = "test-support")]
            state.observe(
                TxPlaneObservationKind::UserHcallRejected,
                Some(call_id),
                None,
            );
            return self.enter_kernel(state, TrapCause::UserPrivilegedEcall, call_id);
        }

        let input_ptr = state.get_register(10);
        let input_len = state.get_register(11);
        let output_ptr = state.get_register(12);
        let output_capacity = state.get_register(13);

        let input_valid = state
            .memory_views
            .validate_user_range(
                self.private_state(state).active_memory_view(),
                input_ptr,
                input_len,
                AccessKind::Read,
            )
            .is_ok();
        let output_valid = state
            .memory_views
            .validate_user_range(
                self.private_state(state).active_memory_view(),
                output_ptr,
                output_capacity,
                AccessKind::Write,
            )
            .is_ok();
        let non_overlapping = !ranges_overlap(input_ptr, input_len, output_ptr, output_capacity);

        if !input_valid || !output_valid || !non_overlapping {
            let trap_value = if !input_valid {
                input_ptr
            } else if !output_valid {
                output_ptr
            } else {
                call_id
            };
            return self.enter_kernel(state, TrapCause::InvalidBuffer, trap_value);
        }

        // T7/Suite 4: KCALL_REQUEST is an event at the validated USER->KERNEL
        // boundary.  It must not run during package preparation, and it must
        // run before the mini-kernel can dispatch the selected handler.
        if matches!(
            state.execute_kcall_request_hooks(call_id)?,
            super::t7_reservation::CallEnterHookDecision::Deny { .. }
        ) {
            // This is a policy decision, not a VM trap. Stop before entering
            // kernel mode so the selected handler cannot observe the request.
            state.record_user_kcall(call_id);
            state.exit_code = Some(super::t7_reservation::KCALL_REQUEST_DENY_EXIT);
            state.pc = state.halt_pc();
            return Ok(EcallOutcome::Halt);
        }

        let active_view = self.private_state(state).active_memory_view();
        self.user_buffers = state
            .memory_views
            .resolve_view(active_view)
            .map(|metadata| UserBufferAuthority {
                view: active_view,
                epoch: metadata.execution_epoch,
                input: MemoryRange::new(input_ptr, input_ptr.saturating_add(input_len)),
                output: MemoryRange::new(output_ptr, output_ptr.saturating_add(output_capacity)),
            });
        self.enter_kernel(state, TrapCause::Kcall, 0)
    }

    #[cfg(feature = "test-support")]
    fn observe_user_output(&self, state: &VMState, call_id: u32, after: bool) {
        if !state
            .execution_profile
            .is_some_and(|p| txplane_abi::suite::stable_v1::accepts_suite(p.suite_id))
        {
            return;
        }
        let Some(context) = state.test_support() else {
            return;
        };
        let observe = call_id == txplane_abi::suite::stable_v1::hcall::HCALL_EFFECT_OBSERVE;
        let (address, len, view) = if observe {
            (state.get_register(12), state.get_register(13), None)
        } else {
            let Some(authority) = self.user_buffers else {
                return;
            };
            (
                authority.output.start,
                authority.output.end.saturating_sub(authority.output.start),
                Some(authority.view),
            )
        };
        if len == 0 || len > 4096 {
            return;
        }
        let translated = if view.is_none() {
            state
                .memory_views
                .translate_kernel(address, len, AccessKind::Read)
        } else {
            Ok(Vec::new())
        };
        let Ok(segments) = translated else {
            return;
        };
        let kind = match (observe, after) {
            (true, false) => TxPlaneObservationKind::EffectObserveBefore,
            (true, true) => TxPlaneObservationKind::EffectObserveAfter,
            (false, false) => TxPlaneObservationKind::UserOutputBeforeHcall,
            (false, true) => TxPlaneObservationKind::UserOutputAfterHcall,
        };
        let mut event = context.event(kind);
        event.call_id = Some(call_id);
        event.output_address = Some(address);
        event.gas_remaining = Some(self.private_state(state).gas_left());
        if after {
            event.status = Some(state.get_register(10));
        }
        if let Some(view) = view {
            let Ok((bytes, dirty_pages)) = state.observe_user_output_snapshot(view, address, len)
            else {
                return;
            };
            event.output_bytes = bytes;
            event.dirty_backend_pages = dirty_pages;
        } else {
            for (address, size) in segments {
                let Ok(bytes) = state.memory.read_bytes(address, size as usize) else {
                    return;
                };
                event.output_bytes.extend(bytes);
                for page in address / 4096..=(address + size - 1) / 4096 {
                    if state.memory.is_page_dirty(page)
                        && !event.dirty_backend_pages.contains(&page)
                    {
                        event.dirty_backend_pages.push(page);
                    }
                }
            }
        }
        state.observe_event(event);
    }

    fn handle_kernel_ecall(
        &mut self,
        state: &mut VMState,
        call_id: u32,
    ) -> Result<EcallOutcome, String> {
        #[cfg(any(feature = "e07-host", feature = "e07-nr-host"))]
        if call_id == 0x8500_0701 {
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            let mut g3_clock = G3HostClock::start();
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            if let Some(context) = state.test_support() {
                context.g3_stage_event(11, true);
            }
            // This branch is reachable only after authenticated KERNEL origin.
            let ptr = state.get_register(10);
            let len = state.get_register(11);
            if !(12..=268).contains(&len)
                || len % 4 != 0
                || state.get_register(12) != 0
                || state.get_register(13) != 0
                || state
                    .memory_views
                    .validate_kernel_only_range(ptr, len, AccessKind::Read)
                    .is_err()
            {
                return Err(kernel_fault("E07 malformed trusted context".into()));
            }
            // Frozen experimental service tariff: base 1 + one per input byte.
            let charged = self.spend(state, GasCost::Exact(1 + u64::from(len)), "E07 NoReentry");
            #[cfg(feature = "test-support")]
            if let Some(context) = state.test_support() {
                context.hcall_charge(call_id, len, 0, charged.is_ok());
            }
            charged?;
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            g3_clock.mark(0);
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            if let Some(context) = state.test_support() {
                context.g3_stage_event(11, false);
                context.g3_stage_event(12, true);
            }
            let mut bytes = Vec::with_capacity(len as usize);
            state.load_bytes(&mut bytes, ptr, len)?;
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            g3_clock.mark(1);
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            if let Some(context) = state.test_support() {
                context.g3_stage_event(12, false);
                context.g3_stage_event(13, true);
            }
            let word = |i: usize| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
            if word(0) != 1 || word(8) > 64 || len != 12 + word(8) * 4 {
                return Err(kernel_fault("E07 invalid context schema".into()));
            }
            let allow = allows(word(4), (0..word(8) as usize).map(|i| word(12 + 4 * i)));
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            g3_clock.mark(2);
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            if let Some(context) = state.test_support() {
                context.g3_stage_event(13, false);
                context.g3_stage_event(14, true);
            }
            state.set_register(10, if allow { 0 } else { 1 });
            state.set_register(11, if allow { 0 } else { 77 });
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            {
                g3_clock.mark(3);
                #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
                if let Some(context) = state.test_support() {
                    context.g3_stage_event(14, false);
                }
                if let Some(context) = state.test_support() {
                    context.g3_host_phases(call_id, len, g3_clock.slices);
                }
            }
            return Ok(EcallOutcome::Continue);
        }
        #[cfg(any(feature = "e07-host", feature = "e07-gs-host"))]
        if call_id == 0x8500_0702 {
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            let mut g3_clock = G3HostClock::start();
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            if let Some(context) = state.test_support() {
                context.g3_stage_event(11, true);
            }
            let ptr = state.get_register(10);
            let len = state.get_register(11);
            if !(16..=2320).contains(&len)
                || len % 4 != 0
                || state.get_register(12) != 0
                || state.get_register(13) != 0
                || state
                    .memory_views
                    .validate_kernel_only_range(ptr, len, AccessKind::Read)
                    .is_err()
            {
                return Err(kernel_fault("E07 GS malformed trusted context".into()));
            }
            let charged = self.spend(state, GasCost::Exact(1 + u64::from(len)), "E07 GrantShape");
            #[cfg(feature = "test-support")]
            if let Some(context) = state.test_support() {
                context.hcall_charge(call_id, len, 0, charged.is_ok());
            }
            charged?;
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            g3_clock.mark(0);
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            if let Some(context) = state.test_support() {
                context.g3_stage_event(11, false);
                context.g3_stage_event(12, true);
            }
            let mut bytes = Vec::with_capacity(len as usize);
            state.load_bytes(&mut bytes, ptr, len)?;
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            g3_clock.mark(1);
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            if let Some(context) = state.test_support() {
                context.g3_stage_event(12, false);
                context.g3_stage_event(13, true);
            }
            let allow = gs_packet(&bytes);
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            g3_clock.mark(2);
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            if let Some(context) = state.test_support() {
                context.g3_stage_event(13, false);
                context.g3_stage_event(14, true);
            }
            state.set_register(10, if allow { 0 } else { 1 });
            state.set_register(11, if allow { 0 } else { 77 });
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            {
                g3_clock.mark(3);
                #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
                if let Some(context) = state.test_support() {
                    context.g3_stage_event(14, false);
                }
                if let Some(context) = state.test_support() {
                    context.g3_host_phases(call_id, len, g3_clock.slices);
                }
            }
            return Ok(EcallOutcome::Continue);
        }
        #[cfg(feature = "e07-synth-host")]
        if call_id == 0x8500_0703 {
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            let mut g3_clock = G3HostClock::start();
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            if let Some(context) = state.test_support() {
                context.g3_stage_event(11, true);
            }
            let ptr = state.get_register(10);
            let len = state.get_register(11);
            if !(88..=8216).contains(&len)
                || len % 4 != 0
                || state.get_register(12) != 0
                || state.get_register(13) != 0
                || state
                    .memory_views
                    .validate_kernel_only_range(ptr, len, AccessKind::Read)
                    .is_err()
            {
                return Err(kernel_fault("E07 Synthetic malformed trusted input".into()));
            }
            let charged = self.spend(
                state,
                GasCost::Exact(1 + u64::from(len)),
                "E07 SyntheticGuard",
            );
            #[cfg(feature = "test-support")]
            if let Some(context) = state.test_support() {
                context.hcall_charge(call_id, len, 0, charged.is_ok());
            }
            charged?;
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            g3_clock.mark(0);
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            if let Some(context) = state.test_support() {
                context.g3_stage_event(11, false);
                context.g3_stage_event(12, true);
            }
            let mut bytes = Vec::with_capacity(len as usize);
            state.load_bytes(&mut bytes, ptr, len)?;
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            g3_clock.mark(1);
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            if let Some(context) = state.test_support() {
                context.g3_stage_event(12, false);
                context.g3_stage_event(13, true);
            }
            let allow = synthetic_guard(&bytes);
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            g3_clock.mark(2);
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            if let Some(context) = state.test_support() {
                context.g3_stage_event(13, false);
                context.g3_stage_event(14, true);
            }
            state.set_register(10, if allow { 0 } else { 1 });
            state.set_register(11, if allow { 0 } else { 77 });
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            {
                g3_clock.mark(3);
                #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
                if let Some(context) = state.test_support() {
                    context.g3_stage_event(14, false);
                }
                if let Some(context) = state.test_support() {
                    context.g3_host_phases(call_id, len, g3_clock.slices);
                }
            }
            return Ok(EcallOutcome::Continue);
        }
        #[cfg(feature = "e07-mixed-host")]
        if call_id == 0x8500_0704 {
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            let mut clock = G3HostClock::start();
            let ptr = state.get_register(10);
            let len = state.get_register(11);
            if state.get_register(12) != 0 || state.get_register(13) != 0 {
                return Err(kernel_fault("G3 mixed output registers".into()));
            }
            let packet = super::e07_mixed_host::read_packet(state, ptr, len)?;
            let prepared = super::e07_mixed_host::prepare(&packet)
                .ok_or_else(|| kernel_fault("G3 mixed packet".into()))?;
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            clock.mark(0);
            // Account for both material size and native scalar computation.
            let charged = self.spend(
                state,
                GasCost::Exact(1 + packet.len() as u64 + 8 * u64::from(prepared.rounds)),
                "G3 MixedStateScanV2",
            );
            #[cfg(feature = "test-support")]
            if let Some(context) = state.test_support() {
                context.hcall_charge(call_id, len, 0, charged.is_ok());
            }
            charged?;
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            clock.mark(1);
            let allow = super::e07_mixed_host::decide(prepared);
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            clock.mark(2);
            state.set_register(10, if allow { 0 } else { 1 });
            state.set_register(11, if allow { 0 } else { 77 });
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            {
                clock.mark(3);
                if let Some(context) = state.test_support() {
                    context.g3_host_phases(call_id, packet.len() as u32, clock.slices);
                }
            }
            return Ok(EcallOutcome::Continue);
        }
        #[cfg(feature = "e07-function-host")]
        if call_id == 0x8500_0705 {
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            let mut clock = G3HostClock::start();
            let ptr = state.get_register(10);
            let len = state.get_register(11);
            if len as usize > super::e07_function_host::MAX_PACKET
                || len < 220
                || state.get_register(12) != 0
                || state.get_register(13) != 0
                || state
                    .memory_views
                    .validate_kernel_only_range(ptr, len, AccessKind::Read)
                    .is_err()
            {
                return Err(kernel_fault("R05 FUNCTION malformed Kernel packet".into()));
            }
            let mut packet = Vec::with_capacity(len as usize);
            state.load_bytes(&mut packet, ptr, len)?;
            let cost = super::e07_function_host::cost(&packet)
                .ok_or_else(|| kernel_fault("R05 FUNCTION packet schema".into()))?;
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            clock.mark(0);
            let charged = self.spend(state, GasCost::Exact(cost), "R05 SyntheticFunctionV1");
            #[cfg(feature = "test-support")]
            if let Some(context) = state.test_support() {
                context.hcall_charge(call_id, len, 0, charged.is_ok());
            }
            charged?;
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            clock.mark(1);
            let result = super::e07_function_host::execute(&packet);
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            clock.mark(2);
            match result {
                Some(value) => {
                    state.set_register(10, 0);
                    state.set_register(11, value);
                }
                None => {
                    state.set_register(10, 1);
                    state.set_register(11, 90);
                }
            }
            #[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
            {
                clock.mark(3);
                if let Some(context) = state.test_support() {
                    context.g3_host_phases(call_id, len, clock.slices);
                }
            }
            return Ok(EcallOutcome::Continue);
        }
        if call_id & HCALL_BIT == 0 {
            // The prelink mini-kernel runner installs transaction-local capture
            // handlers for its diagnostic stream. They only collect bytes into the
            // eventual typed event; no ambient host I/O is exposed. Normal production
            // VMs do not register these ids and therefore remain fail-closed here.
            if self.dispatcher.contains(call_id) {
                return self.dispatcher.dispatch(state);
            }
            if matches!(call_id, 93 | 94) {
                state.exit_code = Some(state.get_register(10));
                state.pc = state.halt_pc();
                return Ok(EcallOutcome::Halt);
            }
            // The trusted Kernel fail-stop convention supplies a pointer to a
            // static, NUL-terminated reason in a1. Read it only on this terminal
            // KernelFault path, with a small fixed cap, so diagnostics preserve
            // the precise rejection stage without changing any wire ABI.
            let reason = kernel_fault_reason(state, state.get_register(11));
            let user_input_len = state
                .last_user_kcall_input_len()
                .map_or_else(String::new, |length| format!(", last_user_a1={length}"));
            return Err(kernel_fault(format!(
                "kernel attempted KCALL/invalid ecall 0x{call_id:08X} with a0=0x{:08X}, a1=0x{:08X}{user_input_len}{reason}",
                state.get_register(10),
                state.get_register(11),
            )));
        }

        // A family range is only a numbering window. Ids outside every family,
        // and ids inside a family that are not assigned operations, are
        // undefined HCALLs and fail closed. An assigned wire id is still not an
        // executable capability until the frozen VM surface includes it.
        let family = hcall_family(call_id);
        if family == HcallFamily::Unknown {
            return Err(kernel_fault(format!(
                "HCALL 0x{call_id:08X} lies outside every capability family"
            )));
        }
        let modern = state.execution_profile.is_some();
        let assigned = if modern {
            txplane_abi::suite::stable_v1::hcall::is_assigned_hcall(call_id)
        } else {
            is_assigned_hcall(call_id)
        };
        let non_returning = if call_id == HCALL_EFFECT_OBSERVE {
            false
        } else if modern {
            txplane_abi::suite::stable_v1::hcall::is_non_returning_hcall(call_id)
        } else {
            is_non_returning_hcall(call_id)
        };
        if !assigned {
            return Err(kernel_fault(format!(
                "undefined {family:?} HCALL 0x{call_id:08X}"
            )));
        }
        if !is_fixed_hcall(call_id) {
            return Err(kernel_fault(format!(
                "unsupported {family:?} HCALL 0x{call_id:08X}"
            )));
        }
        if !self.dispatcher.contains(call_id) {
            return Err(kernel_fault(format!(
                "missing fixed {family:?} HCALL handler 0x{call_id:08X}"
            )));
        }

        if call_id == HCALL_CONTEXT {
            // Context owns a special validate → charge → no-fail commit path: unlike a
            // normal HCALL, its complete structural plan must exist before the service
            // fee is charged. `install_user_context` performs all three phases.
            return self.install_user_context(state);
        }

        let input_ptr = state.get_register(10);
        let input_len = state.get_register(11);
        let output_ptr = state.get_register(12);
        let output_capacity = state.get_register(13);
        let observe = call_id == HCALL_EFFECT_OBSERVE;
        #[cfg(feature = "test-support")]
        self.observe_user_output(state, call_id, false);
        let input_bytes = if observe {
            // A1 is an object count for this ABI, not a byte length. Check the
            // bound before multiplication, allocation, or reading any guest byte.
            let limit = state.execution_profile.map_or(
                txplane_abi::suite::stable_v1::ledger::EFFECT_OBSERVE_MAX_CANDIDATES_V1,
                |profile| profile.observe_limit,
            );
            if input_len
                > limit.min(txplane_abi::suite::stable_v1::ledger::EFFECT_OBSERVE_MAX_CANDIDATES_V1)
            {
                state.set_register(10, HCALL_INVALID_ARGUMENT);
                state.set_register(11, 0);
                return Ok(EcallOutcome::Continue);
            }
            input_len * 4
        } else {
            input_len
        };
        let mut input_valid = state
            .memory_views
            .validate_kernel_only_range(input_ptr, input_bytes, AccessKind::Read)
            .is_ok();
        let mut output_valid = state
            .memory_views
            .validate_kernel_only_range(output_ptr, output_capacity, AccessKind::Write)
            .is_ok();
        let mut direct_output = None;
        let direct_sha = state
            .execution_profile
            .is_some_and(|p| txplane_abi::suite::stable_v1::accepts_suite(p.suite_id))
            && call_id == abi_hcall::HCALL_COMPUTE_SHA256;
        if direct_sha && (!input_valid || !output_valid) {
            if let Some(authority) = self.user_buffers.filter(|a| {
                a.view == self.private_state(state).active_memory_view()
                    && state
                        .memory_views
                        .resolve_view(a.view)
                        .is_some_and(|m| m.execution_epoch == a.epoch)
            }) {
                if !input_valid && authority.input.contains_range(input_ptr, input_bytes) {
                    input_valid = state
                        .memory_views
                        .validate_user_range(
                            authority.view,
                            input_ptr,
                            input_bytes,
                            AccessKind::Read,
                        )
                        .is_ok();
                }
                if !output_valid && authority.output.contains_range(output_ptr, output_capacity) {
                    direct_output = state
                        .borrow_user_output(authority.view, output_ptr, output_capacity)
                        .ok();
                    output_valid = direct_output.is_some();
                }
            }
        }
        if !input_valid
            || !output_valid
            || ranges_overlap(input_ptr, input_bytes, output_ptr, output_capacity)
        {
            if direct_sha {
                state.set_register(10, HCALL_INVALID_ARGUMENT);
                state.set_register(11, 0);
                #[cfg(feature = "test-support")]
                self.observe_user_output(state, call_id, true);
                return Ok(EcallOutcome::Continue);
            }
            #[cfg(feature = "test-support")]
            self.observe_user_output(state, call_id, true);
            return Err(kernel_fault(format!(
                "HCALL 0x{call_id:08X} top-level buffers are invalid, overlapping, or outside kernel memory: \
                 a0=0x{input_ptr:08X} a1={} input_bytes={input_len:?} \
                 a2=0x{output_ptr:08X} a3={output_capacity} \
                 input_valid={input_valid} output_valid={output_valid}",
                state.get_register(11)
            )));
        }

        // The buffers are validated, so their sizes are real and the service fee can
        // be computed from them — and it is deducted here, with no host effect yet
        // produced (§4.2, §10.5).
        if let Err(error) = self.charge_hcall(state, call_id) {
            #[cfg(feature = "test-support")]
            self.observe_user_output(state, call_id, true);
            return Err(error);
        }

        // Unified return convention: a synchronous HCALL may only overwrite
        // `a0` (status) and `a1` (output_len); every other GPR is restored to
        // its pre-trap value.
        let entry = SynchronousHcallState::capture(state);
        #[cfg(feature = "workload-measurement")]
        let observation = state.workload_observation().map(|_| {
            (
                state.workload_hcall_origin(),
                state
                    .workload_observation_timing_enabled()
                    .then(std::time::Instant::now),
            )
        });
        let handler_result = if let Some(output) = direct_output {
            super::ecall::sha256_with_output(state, Some(output))
        } else {
            self.dispatcher.dispatch(state)
        };
        #[cfg(feature = "workload-measurement")]
        if let Some((origin, clock)) = observation {
            let ns = clock
                .map(|c| u64::try_from(c.elapsed().as_nanos()).unwrap_or(u64::MAX))
                .unwrap_or(0);
            let returned = (!non_returning && handler_result.is_ok())
                .then(|| (state.get_register(10), state.get_register(11)));
            state.observe_hcall_handler(
                call_id,
                origin,
                input_bytes,
                output_capacity,
                returned,
                handler_result.is_err(),
                ns,
            );
        }
        #[cfg(feature = "test-support")]
        self.observe_user_output(state, call_id, true);

        if !non_returning {
            let mutations = entry.protected_mutations(state);
            if !mutations.is_empty() {
                entry.restore(state);
                return Err(kernel_fault(format!(
                    "synchronous HCALL 0x{call_id:08X} modified protected state: {}",
                    mutations.join(", ")
                )));
            }
        }

        let outcome = match handler_result {
            Ok(outcome) => outcome,
            Err(error) => {
                if !non_returning {
                    entry.restore(state);
                }
                // Production Host material/mapping failures carry the same
                // typed boundary as execution failures. Do not demote them to
                // KernelFault (nor wrap an existing OutOfGas/KernelFault again).
                if super::exit_status::is_typed_exit_error(&error) {
                    return Err(error);
                }
                return Err(kernel_fault(error));
            }
        };
        // §4.4: only the three operations the fixed table declares may change where
        // execution goes. A host handler that redirects or halts on any other id has
        // stepped outside the ABI, so it is a fault rather than a silent transfer.
        if outcome != EcallOutcome::Continue && !non_returning {
            entry.restore(state);
            return Err(kernel_fault(format!(
                "HCALL 0x{call_id:08X} is not declared non-returning but changed the \
                 execution path"
            )));
        }
        if outcome == EcallOutcome::Continue {
            let status = state.get_register(10);
            let output_len = state.get_register(11);
            state.registers = entry.registers;
            state.set_register(10, status);
            state.set_register(11, output_len);
            #[cfg(feature = "test-support")]
            if let Some(context) = state.test_support()
                && context.functional_enabled()
            {
                let mut event = context.event(TxPlaneObservationKind::HcallReturned);
                event.mode = Some(match self.private_state(state).mode() {
                    ExecutionMode::User => super::test_support::DiagnosticExecutionMode::User,
                    ExecutionMode::Kernel => super::test_support::DiagnosticExecutionMode::Kernel,
                });
                event.pc = Some(state.pc);
                event.call_id = Some(call_id);
                event.status = Some(status);
                event.checkpoint_a0 = Some(state.get_register(10));
                event.checkpoint_a1 = Some(output_len);
                context.record(event);
            }
        }
        Ok(outcome)
    }

    /// Deliver a USER→KERNEL transition (Strategy B: mode flip, view preserved).
    ///
    /// The active view must already map kernel services so the control page and
    /// kernel entry remain reachable without switching `active_memory_view`.
    fn enter_kernel(
        &mut self,
        state: &mut VMState,
        cause: TrapCause,
        trap_value: u32,
    ) -> Result<EcallOutcome, String> {
        let source_pc = state.pc;
        self.enter_kernel_at(state, cause, trap_value, source_pc)
    }

    fn enter_kernel_at(
        &mut self,
        state: &mut VMState,
        cause: TrapCause,
        trap_value: u32,
        source_pc: u32,
    ) -> Result<EcallOutcome, String> {
        #[cfg(feature = "e07-phase-timing")]
        crate::e07_phase::leave_user();
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("entry.ecall.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        let _stage = super::workload_stage::span("vm.entry_ecall");
        self.config
            .validate_kernel_services(state, self.private_state(state).active_memory_view())
            .map_err(kernel_fault)?;

        let mut gpr = state.registers;
        gpr[0] = 0;
        let record = TrapRecordV1 {
            cause: cause as u32,
            trap_pc: source_pc,
            trap_value,
            gpr,
        };
        #[cfg(feature = "workload-measurement")]
        state.observe_stage_event(super::workload_observation::stages::ENTRY_ECALL, None);
        #[cfg(feature = "test-support")]
        if let Some(context) = state.test_support() {
            context.trap(record);
        }

        // Publishing the interpreter-owned record is the last fallible step.
        // A backend failure is a KernelFault and leaves the complete USER
        // machine state unchanged; only after the record is durable do the
        // mode/SP/PC transition steps commit without failure.
        write_trap_record(state, self.config.kernel_entry.control_page_va, &record)
            .map_err(kernel_fault)?;

        #[cfg(feature = "e06-transport")]
        {
            state.memory.transport_flush()?;
            if cause == TrapCause::Kcall
                && super::e06_transport::mode() == super::e06_transport::Mode::DirectCopy
            {
                let ranges = state
                    .memory_views
                    .translate_user(
                        self.private_state(state).active_memory_view(),
                        record.gpr[10],
                        record.gpr[11],
                        AccessKind::Read,
                    )
                    .map_err(|e| format!("E06 validated input changed: {e:?}"))?;
                state.memory.transport_install(&ranges, false)?;
            }
        }

        if cause == TrapCause::Kcall {
            state.record_user_kcall(record.gpr[17]);
            state.record_user_kcall_input_len(record.gpr[11]);
        }

        #[cfg(feature = "test-support")]
        let request_selector = if cause == TrapCause::Kcall
            && record.gpr[17] == KCALL_OBJECT_LOOKUP
            && record.gpr[11] == ObjectLookupRequestV1::BYTE_LEN
        {
            state.load_word(record.gpr[10]).ok()
        } else if cause == TrapCause::Kcall
            && record.gpr[17] == KCALL_OBJECT_DELETE
            && record.gpr[11] == 4
        {
            state.load_word(record.gpr[10]).ok()
        } else if cause == TrapCause::Kcall
            && record.gpr[17] == KCALL_CALL
            && record.gpr[11] >= CallRequestV1::BYTE_LEN
        {
            // Suite 4 exposes only the caller-local CallImportID. This remains
            // read-only evidence: publication of the child CONTEXT below, not
            // presentation of this request, proves that candidate preparation
            // and Grant commit succeeded.
            state.load_word(record.gpr[10]).ok()
        } else {
            None
        };
        #[cfg(feature = "test-support")]
        let request_value = if cause == TrapCause::Kcall
            && record.gpr[17] == KCALL_OBJECT_LOOKUP
            && record.gpr[11] == ObjectLookupRequestV1::BYTE_LEN
        {
            record.gpr[10]
                .checked_add(4)
                .and_then(|address| state.load_word(address).ok())
        } else if cause == TrapCause::Kcall
            && record.gpr[17] == KCALL_CALL
            && record.gpr[11] >= 28
            && record.gpr[10]
                .checked_add(4)
                .and_then(|address| state.load_word(address).ok())
                == Some(OBJECT_VALUE_REQUEST)
        {
            // Only a complete first ObjectValueSlot request names a parent
            // Grant. Other parameter kinds must not manufacture that evidence.
            record.gpr[10]
                .checked_add(8)
                .and_then(|address| state.load_word(address).ok())
        } else {
            None
        };

        #[cfg(all(
            feature = "e07-transport",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        if cause == TrapCause::Kcall
            && record.gpr[17] == txplane_abi::suite::stable_v1::kcall::KCALL_CALL
        {
            crate::e07_transport::begin_ipc(self.private_state(state).active_memory_view());
        }
        #[cfg(all(
            feature = "e07-transport",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        if cause == TrapCause::Kcall
            && record.gpr[17] == txplane_abi::suite::stable_v1::kcall::KCALL_RETURN
        {
            crate::e07_transport::parameters_returned(
                self.private_state(state).active_memory_view(),
                record.gpr[11],
            );
        }
        // Only after trap publication and every fallible entry step. This is
        // a scheduling hint: even a rejected RETURN must converge through
        // the normal CONTEXT checks before any USER instruction can resume.
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            let returning = cause == TrapCause::Kcall
                && record.gpr[17] == txplane_abi::suite::stable_v1::kcall::KCALL_RETURN;
            state
                .private_state_mut()
                .expect("enabled call gate must have VM-private state")
                .reserved[1] = u8::from(returning);
        }
        // Strategy B: do not change active_memory_view here.
        state
            .private_state_mut()
            .expect("enabled call gate must have VM-private state")
            .enter_kernel_mode();
        state.set_register(2, self.config.kernel_entry.stack_top);
        state.pc = self.config.kernel_entry.entry_pc;
        #[cfg(feature = "e06-sparse")]
        super::e06_sparse::trap(
            cause as u32,
            if cause == TrapCause::Kcall {
                record.gpr[17]
            } else {
                u32::MAX
            },
        );
        #[cfg(feature = "transaction-breakdown")]
        super::transaction_breakdown::trap(
            cause as u32,
            (cause == TrapCause::Kcall).then_some(record.gpr[17]),
            source_pc,
        );
        #[cfg(feature = "test-support")]
        state.observe_request(
            TxPlaneObservationKind::UserToKernel,
            matches!(
                cause,
                TrapCause::Kcall
                    | TrapCause::InvalidKcall
                    | TrapCause::InvalidBuffer
                    | TrapCause::UserPrivilegedEcall
            )
            .then(|| state.get_register(17)),
            request_selector,
            request_value,
        );
        #[cfg(feature = "e07-execution-boundaries")]
        if self.boundary_segment {
            let view = self.private_state(state).active_memory_view();
            self.pending_boundary = Some(ExecutionHandoff::UserTrap(UserTrapBoundary {
                record,
                view,
                metadata: state.memory_views.resolve_view(view),
            }));
        }
        Ok(EcallOutcome::Redirect)
    }

    /// KERNEL → USER: atomically install `target_memory_view` and user machine state.
    ///
    /// Every structural check on the trap record runs before anything is
    /// installed. A rejected record leaves the VM in KERNEL mode and returns a
    /// status code, so the kernel can roll back an unpublished slot.
    #[cfg_attr(feature = "e06-sparse", track_caller)]
    fn install_user_context(&mut self, state: &mut VMState) -> Result<EcallOutcome, String> {
        #[cfg(feature = "e06-sparse")]
        let _span = super::e06_sparse::host_span(
            "CallGate::install_user_context",
            state.get_register(10),
            state.get_register(11),
            state.memory_views.access_revision(),
        );
        #[cfg(all(
            feature = "e07-transport",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        let _opt008 = crate::opt008_probe::span("context_calls");
        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment(
            super::mmu_flow_profile::Counter::ContextInstallAttempts,
        );
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("domain.frame.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        let _stage = super::workload_stage::span("vm.domain_frame");
        let record_ptr = state.get_register(10);
        let record_len = state.get_register(11);
        // `HCALL_CONTEXT` has no response buffer: a2 and a3 must be zero.
        if record_len != CONTEXT_RECORD_V1_SIZE
            || state.get_register(12) != 0
            || state.get_register(13) != 0
            || state
                .memory_views
                .validate_kernel_only_range(record_ptr, record_len, AccessKind::Read)
                .is_err()
        {
            return context_rejected(state, HCALL_INVALID_ARGUMENT);
        }

        #[allow(unused_mut)]
        let mut context = read_context_record(state, record_ptr)?;
        #[cfg(feature = "test-support")]
        if let Some(support) = state.test_support() {
            let owner = state
                .memory_views
                .resolve_view(context.target_memory_view)
                .map(|m| m.owner_slot);
            if support
                .controller()
                .take_fault_for_owner(TxPlaneFaultPoint::KernelContextMalformed, owner)
            {
                context.gpr[0] = 1;
                let mut event = support.event(TxPlaneObservationKind::FaultInjected);
                event.fault_point = Some(TxPlaneFaultPoint::KernelContextMalformed);
                event.owner_slot = owner;
                support.record(event);
            }
        }
        if context.gpr[0] != 0 {
            return context_rejected(state, HCALL_INVALID_ARGUMENT);
        }

        // The target must be a live view that owns a slot; the boot view has no
        // owning slot and can therefore never run user code.
        let Some(target) = state.memory_views.resolve_view(context.target_memory_view) else {
            return context_rejected(state, HCALL_INVALID_HANDLE);
        };
        #[cfg(feature = "test-support")]
        let target_owner_slot = target.owner_slot;
        if !target.is_user_view()
            || self
                .config
                .validate_kernel_services(state, context.target_memory_view)
                .is_err()
        {
            return context_rejected(state, HCALL_INVALID_HANDLE);
        }
        // Validate the complete projection on first publication or after an
        // authority mutation. An unchanged published view retains those facts;
        // writable projections still require the trusted backing owner.
        if state
            .memory_views
            .check_published_user_view(context.target_memory_view)
            .is_err()
        {
            return context_rejected(state, HCALL_PERMISSION_DENIED);
        }
        // Cold entries validate PC/SP normally. Exact published facts can be
        // reused; the Kernel alone chooses saved-return contexts, and the VM
        // still checks active backing, Host publication and Gas below.
        let context_cached = state.memory_views.published_context_matches(
            context.target_memory_view,
            context.next_pc,
            context.gpr[2],
        );
        if !context_cached {
            // The entry must be executable in the target view *and* belong to the slot
            // that view owns. A projection alone is not enough: the slot-level CFI base
            // comes from the view's `slot_base`, so entering another slot's code would
            // mask jumps against a base that does not describe it.
            let user_entry_valid = context.next_pc % abi_core::ISA_INSTRUCTION_SIZE == 0
                && target.owns_address(context.next_pc, state.memory_views.slot_span())
                && state
                    .memory_views
                    .validate_user_range(
                        context.target_memory_view,
                        context.next_pc,
                        abi_core::ISA_INSTRUCTION_SIZE,
                        AccessKind::Execute,
                    )
                    .is_ok();
            if !user_entry_valid {
                return context_rejected(state, HCALL_PERMISSION_DENIED);
            }

            // `stack_base <= sp <= stack_top`, 16-byte aligned. `sp == stack_top`
            // means the slot has not pushed a frame yet, so only probe below it.
            let user_sp = context.gpr[2];
            if !target.accepts_stack_pointer(user_sp) {
                return context_rejected(state, HCALL_OUT_OF_BOUNDS);
            }
            let stack_writable = user_sp
                .checked_sub(abi_core::ISA_INSTRUCTION_SIZE)
                .is_some_and(|probe| {
                    probe >= target.stack_base
                        && state
                            .memory_views
                            .validate_user_range(
                                context.target_memory_view,
                                probe,
                                abi_core::ISA_INSTRUCTION_SIZE,
                                AccessKind::Write,
                            )
                            .is_ok()
                });
            if !stack_writable {
                return context_rejected(state, HCALL_OUT_OF_BOUNDS);
            }
        } else {
            #[cfg(all(
                feature = "e07-transport",
                any(feature = "e07-probe-count", feature = "e07-probe-trace")
            ))]
            crate::opt008_probe::count("context_boundary_hits", 1);
            #[cfg(feature = "mmu-flow-profile")]
            super::mmu_flow_profile::increment(
                super::mmu_flow_profile::Counter::ContextBoundaryHits,
            );
        }

        // A live projection is not sufficient authority to run. CONTEXT may
        // enter only the view published as ACTIVE by the slot-backing state
        // machine; this rejects pre-CREATE and stale/retired views fail closed.
        if state
            .memory_views
            .active_backing_owner(context.target_memory_view)
            .ok()
            != Some(target.owner_slot)
        {
            return context_rejected(state, HCALL_INVALID_HANDLE);
        }

        // A VM that explicitly owns Host mappings may enter USER only through
        // the exact D/F generation prepared by the atomic HCALL_MEMORY commit.
        // Missing, stale, or quarantined windows are a Host invariant failure,
        // not a guest-recoverable invalid-handle response.
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        state
            .validate_host_user_context(context.target_memory_view, target.execution_epoch)
            .map_err(|error| {
                super::exit_status::host_fault_error(format!(
                    "HCALL_CONTEXT cannot select Host-MMU USER windows: {error}"
                ))
            })?;

        #[cfg(feature = "test-support")]
        state.observe_for_owner(
            TxPlaneObservationKind::ContextValidated,
            Some(HCALL_CONTEXT),
            None,
            Some(target_owner_slot),
        );

        // T1 §6.2: validation is the quote/plan phase. Only a complete,
        // admissible Context pays the additional service fee; insufficient Gas
        // terminates before any target state is installed.
        self.charge_hcall(state, HCALL_CONTEXT)?;

        #[cfg(feature = "test-support")]
        {
            let inject = state.test_support().is_some_and(|context| {
                context.controller().take_fault_for_owner(
                    TxPlaneFaultPoint::ContextBeforeInstall,
                    Some(target_owner_slot),
                )
            });
            if inject {
                state.observe_fault_for_owner(
                    TxPlaneFaultPoint::ContextBeforeInstall,
                    Some(target_owner_slot),
                );
                return Err(super::exit_status::test_support_host_fault_error(
                    "injected failure before HCALL_CONTEXT install",
                ));
            }
        }

        #[cfg(feature = "e06-transport")]
        {
            let previous = state.memory.transport.last_user_view;
            if super::e06_transport::mode() == super::e06_transport::Mode::IpcCopy {
                // The first inter-view handoff enables receiver transport for
                // this invocation. Reuse the published object plan until an
                // authoritative mapping/lifetime mutation invalidates it. Bytes
                // still come from the current backing on every installation.
                let started = state.memory.transport.ipc_started
                    || (previous.is_some() && previous != Some(context.target_memory_view));
                if started {
                    let ranges = state
                        .memory_views
                        .prepared_object_pages(context.target_memory_view)
                        .map_err(|e| format!("E06 object projection changed: {e:?}"))?;
                    state.memory.transport_install(&ranges.ranges, true)?;
                }
                state.memory.transport.ipc_started = started;
            }
            state.memory.transport.last_user_view = Some(context.target_memory_view);
        }
        #[cfg(feature = "e07-transport")]
        {
            state.memory.g2_enter(
                &mut state.memory_views,
                context.target_memory_view,
                context.gpr[11],
            )?;
        }
        if !context_cached {
            state.memory_views.remember_context_boundary(
                context.target_memory_view,
                context.next_pc,
                context.gpr[2],
            );
        }
        #[cfg(all(
            feature = "e07-execution",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        crate::e07_execution_probe::context_verified(
            context.target_memory_view,
            target.owner_slot,
            target.execution_epoch,
        );
        #[cfg(feature = "transaction-breakdown")]
        let observed_frame = super::transaction_breakdown::frame_for_slot(state, target.owner_slot);
        #[cfg(feature = "e06-sparse")]
        let sparse_frame = super::e06_sparse::frame(state, target.owner_slot);
        // No-fail commit. Mode is deliberately the final write: until the target view,
        // every GPR and PC are installed, all execution remains classified as KERNEL.
        // No validation, charging, allocation or guest-memory access may be added below.
        self.user_buffers = None;
        state
            .private_state_mut()
            .expect("enabled call gate must have VM-private state")
            .install_active_memory_view(context.target_memory_view);
        state.registers = context.gpr;
        state.pc = context.next_pc;
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        state.clear_instruction_successor();
        state
            .private_state_mut()
            .expect("enabled call gate must have VM-private state")
            .enter_user_mode();
        #[cfg(feature = "e06-sparse")]
        super::e06_sparse::context(sparse_frame, target.owner_slot, context.target_memory_view);
        #[cfg(feature = "transaction-breakdown")]
        super::transaction_breakdown::context(
            observed_frame,
            target.owner_slot,
            context.target_memory_view,
            context.next_pc,
        );
        #[cfg(feature = "workload-measurement")]
        state.observe_stage_event(
            super::workload_observation::stages::DOMAIN_FRAME,
            Some(true),
        );
        #[cfg(feature = "test-support")]
        state.observe_for_owner(
            TxPlaneObservationKind::ContextInstalled,
            // The installed register image is the trusted kernel response to
            // the user KCALL. Preserve its call id and a0 status so a detached
            // observer can distinguish a completed operation from a request
            // that merely entered the kernel.
            Some(context.gpr[17]),
            Some(context.gpr[10]),
            Some(target_owner_slot),
        );
        #[cfg(feature = "e07-phase-timing")]
        crate::e07_phase::enter_user(context.target_memory_view);
        #[cfg(feature = "e07-execution-boundaries")]
        if self.boundary_segment {
            self.pending_boundary = Some(ExecutionHandoff::UserContext(ValidatedUserContext {
                record: context,
                metadata: target,
                source_revision: state.memory_views.access_revision(),
            }));
        }
        Ok(EcallOutcome::Redirect)
    }
}

fn kernel_fault_reason(state: &VMState, address: u32) -> String {
    const MAX_REASON_BYTES: usize = 160;
    if address == 0 {
        return String::new();
    }
    // Kernel virtual addresses use the fixed kernel mapping and are not part
    // of the currently active USER MemoryView, so inspect backing memory here.
    let Ok(bytes) = state.memory.read_bytes(address, MAX_REASON_BYTES) else {
        return String::new();
    };
    // Kernel fail-stop reasons are static trace lines rather than C strings;
    // stop at their newline so adjacent .rodata strings are never conflated.
    let length = bytes
        .iter()
        .position(|byte| *byte == b'\n' || *byte == 0)
        .map_or(bytes.len(), |index| {
            index + usize::from(bytes[index] == b'\n')
        });
    let Ok(reason) = core::str::from_utf8(&bytes[..length]) else {
        return String::new();
    };
    format!("; reason={reason:?}")
}

/// A failed `HCALL_CONTEXT` stays in KERNEL mode and returns like any other
/// synchronous HCALL: `a0 = status`, `a1 = 0`.
fn context_rejected(state: &mut VMState, status: u32) -> Result<EcallOutcome, String> {
    #[cfg(feature = "workload-measurement")]
    state.observe_stage_event(
        super::workload_observation::stages::DOMAIN_FRAME,
        Some(false),
    );
    state.set_register(10, status);
    state.set_register(11, 0);
    Ok(EcallOutcome::Continue)
}

fn ranges_overlap(a_ptr: u32, a_len: u32, b_ptr: u32, b_len: u32) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let (Some(a_end), Some(b_end)) = (a_ptr.checked_add(a_len), b_ptr.checked_add(b_len)) else {
        return true;
    };
    a_ptr < b_end && b_ptr < a_end
}

/// Convert an operation-specific `a1` into the number of input bytes that the
/// generic call gate must validate and charge. EFFECT_OBSERVE carries a count
/// in `a1`; ordinary HCALLs carry a byte length.
fn hcall_input_byte_len(call_id: u32, a1: u32) -> Option<u32> {
    if call_id == HCALL_EFFECT_OBSERVE {
        a1.checked_mul(4)
    } else {
        Some(a1)
    }
}

/// The production HCALL surface frozen into this VM implementation.
///
/// ABI assignment and VM availability are deliberately separate: BLAKE2S, BLS
/// and the provisional EFFECT_COMMIT keep stable wire ids without being
/// advertised here until production handlers exist.
pub const FIXED_HCALL_IDS_V1: &[u32] = &[
    abi_hcall::HCALL_COIN_NATIVE,
    abi_hcall::HCALL_CONTEXT,
    abi_hcall::HCALL_MEMORY_BATCH,
    abi_hcall::HCALL_MEMORY_CREATE_VIEW,
    abi_hcall::HCALL_MEMORY_DESTROY_VIEW,
    abi_hcall::HCALL_MEMORY_ALLOC_ZERO,
    abi_hcall::HCALL_MEMORY_CLONE_SPAN,
    abi_hcall::HCALL_MEMORY_BIND_GLOBAL,
    abi_hcall::HCALL_MEMORY_SET_VIEW_PERM,
    abi_hcall::HCALL_MEMORY_CLEAR_VIEW_PERM,
    abi_hcall::HCALL_MEMORY_UNBIND_GLOBAL,
    abi_hcall::HCALL_MEMORY_ZERO_SPAN,
    abi_hcall::HCALL_MEMORY_DROP_SPAN,
    abi_hcall::HCALL_STATE_IMPORT_TX,
    abi_hcall::HCALL_COMPUTE_SHA256,
    abi_hcall::HCALL_COMPUTE_ED25519_VERIFY,
    abi_hcall::HCALL_EFFECT_STAGE,
    abi_hcall::HCALL_EFFECT_ABORT,
    HCALL_EFFECT_OBSERVE,
];

/// Whether the production interpreter is willing to execute `call_id`.
pub fn is_fixed_hcall(call_id: u32) -> bool {
    FIXED_HCALL_IDS_V1.contains(&call_id)
}

fn kernel_fault(message: String) -> String {
    super::exit_status::kernel_fault_error(message)
}

/// Encode through the shared ABI so the control page has exactly one writer
/// and exactly one byte layout.
fn write_trap_record(
    state: &mut VMState,
    address: u32,
    record: &TrapRecordV1,
) -> Result<(), String> {
    let bytes = record.to_le_bytes();
    // The control page is kernel read-only, so the interpreter writes it through
    // the backend binding rather than through the guest-visible mapping.
    state.write_backend_bytes(address, &bytes)
}

#[cfg_attr(feature = "e06-sparse", track_caller)]
fn read_context_record(state: &mut VMState, address: u32) -> Result<ContextRecordV1, String> {
    #[cfg(feature = "e06-sparse")]
    let _span = super::e06_sparse::host_span(
        "read_context_record",
        address,
        CONTEXT_RECORD_V1_SIZE,
        state.memory_views.access_revision(),
    );
    let mut bytes = Vec::with_capacity(CONTEXT_RECORD_V1_SIZE as usize);
    state.load_bytes(&mut bytes, address, CONTEXT_RECORD_V1_SIZE)?;
    ContextRecordV1::from_le_bytes(&bytes)
        .ok_or_else(|| "ContextRecordV1 is shorter than the ABI fixed size".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    include!("r02_coin_hcall_tests.rs");
    #[cfg(feature = "e07-function-host")]
    include!("r05_function_hcall_tests.rs");

    fn prepare_user_jump_target_for_test(
        gate: &mut CallGate,
        state: &VMState,
        target: u32,
    ) -> bool {
        gate.prepare_user_jump_target(
            state,
            target,
            #[cfg(feature = "jump-target-counts")]
            0x67,
        )
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    use crate::core::memory_txn::MemoryTransaction;
    use crate::core::memory_view::{
        MemoryBackendConfig, MemoryViewMetadata, bootstrap_identity_pages,
    };
    #[cfg(feature = "test-support")]
    use crate::core::test_support::{
        TxPlaneExecutionObserver, TxPlaneFaultPoint, TxPlaneObservationKind, TxPlaneTestContext,
        TxPlaneTestController,
    };
    use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_U, PAGE_W, PAGE_X};
    use txplane_abi::suite::stable_v1::hcall::{
        HCALL_COMPUTE_BLAKE2S_256, HCALL_COMPUTE_BLS12381_G2_VERIFY, HCALL_COMPUTE_SHA256,
        HCALL_CONTEXT_FAMILY_BEGIN, HCALL_CONTEXT_GET_GAS_LEFT, HCALL_MEMORY_FAMILY_BEGIN,
        HCALL_MEMORY_FAMILY_END,
    };
    use txplane_abi::suite::stable_v1::kcall::KCALL_CALL;
    use txplane_abi::suite::stable_v1::trap::TRAP_KCALL;

    const KERNEL_RANGE: MemoryRange = MemoryRange::new(0x0000, 0x4000);
    const USER_RANGE: MemoryRange = MemoryRange::new(0x4000, 0x8000);
    const ENTRY_PC: u32 = 0x1000;
    const STACK_TOP: u32 = 0x4000;
    const CONTROL_PAGE: u32 = 0x2000;
    const CONTEXT_PTR: u32 = 0x2100;
    /// One slot spans the whole toy user arena, so the CFI mask is `~0x3FFF`.
    const USER_SLOT_SPAN: u32 = 0x4000;
    const USER_SLOT_BASE: u32 = 0x4000;
    const USER_STACK_BASE: u32 = 0x7000;
    const USER_STACK_TOP: u32 = 0x8000;
    const USER_SP: u32 = 0x7F00;
    /// View ids are allocated from 1 in creation order: `gate_and_state` makes
    /// the boot view first and the user view second.
    const INITIAL_VIEW: u32 = 1;
    const USER_VIEW: u32 = 2;

    #[test]
    fn vm_private_state_layout_and_initial_values_are_internal_contract() {
        assert_eq!(core::mem::size_of::<VmPrivateStateV1>(), 16);
        assert_eq!(
            core::mem::align_of::<VmPrivateStateV1>(),
            core::mem::align_of::<u64>()
        );
        assert_eq!(core::mem::offset_of!(VmPrivateStateV1, mode), 0);
        assert_eq!(core::mem::offset_of!(VmPrivateStateV1, reserved), 1);
        assert_eq!(
            core::mem::offset_of!(VmPrivateStateV1, active_memory_view),
            4
        );
        assert_eq!(core::mem::offset_of!(VmPrivateStateV1, gas_left), 8);
        assert_eq!(ExecutionMode::User as u8, 0);
        assert_eq!(ExecutionMode::Kernel as u8, 1);

        let private = VmPrivateStateV1::new(u64::MAX, 0x1234_5678);
        assert_eq!(private.mode(), ExecutionMode::Kernel);
        assert_eq!(private.reserved, [0; 3]);
        assert_eq!(private.active_memory_view(), 0x1234_5678);
        assert_eq!(private.gas_left(), u64::MAX);
    }

    #[test]
    fn user_transition_changes_mode_only_in_the_explicit_final_step() {
        let mut private = VmPrivateStateV1::new(1, INITIAL_VIEW);

        private.install_active_memory_view(USER_VIEW);
        assert_eq!(private.active_memory_view(), USER_VIEW);
        assert_eq!(
            private.mode(),
            ExecutionMode::Kernel,
            "installing the target view must not make USER execution possible"
        );

        private.enter_user_mode();
        assert_eq!(private.mode(), ExecutionMode::User);
        assert_eq!(private.active_memory_view(), USER_VIEW);
    }

    fn config() -> CallGateConfig {
        CallGateConfig {
            kernel_entry: KernelEntryConfigV1 {
                abi_version: TXPLANE_ABI_V1,
                entry_pc: ENTRY_PC,
                stack_top: STACK_TOP,
                control_page_va: CONTROL_PAGE,
            },
            initial_memory_view: INITIAL_VIEW,
            user_slot_span: USER_SLOT_SPAN,
            user_range: USER_RANGE,
            kernel_range: KERNEL_RANGE,
            initial_gas: 10_000,
        }
    }

    /// Kernel pages are bound once in the `GlobalMap` and never projected, so
    /// they are user-invisible in every view.
    fn bind_kernel_pages(state: &mut VMState) {
        bootstrap_identity_pages(&mut state.memory_views, 0x1000, 1, PAGE_R | PAGE_X, None)
            .unwrap();
        bootstrap_identity_pages(&mut state.memory_views, 0x2000, 2, PAGE_R | PAGE_W, None)
            .unwrap();
        state.memory_views.mark_kernel_code(0x1000, 1).unwrap();
        state.memory_views.mark_kernel_only(0x2000, 2).unwrap();
    }

    /// User pages share one global binding; each view decides what USER may do.
    fn bind_user_pages(state: &mut VMState) {
        bootstrap_identity_pages(&mut state.memory_views, 0x4000, 1, PAGE_R | PAGE_X, None)
            .unwrap();
        bootstrap_identity_pages(&mut state.memory_views, 0x5000, 3, PAGE_R | PAGE_W, None)
            .unwrap();
    }

    /// Boot view: kernel services only, no owning slot, never a user target.
    fn create_boot_view(state: &mut VMState) -> u32 {
        state
            .memory_views
            .create_view(MemoryViewMetadata::kernel_boot())
            .unwrap()
    }

    /// User view owning the toy slot, projecting the full user window.
    fn create_user_view(state: &mut VMState) -> u32 {
        let view_id = new_user_view(state);
        project_user_window(state, view_id);
        state
            .memory_views
            .publish_cold_backing(0, 1, view_id)
            .unwrap();
        view_id
    }

    fn new_user_view(state: &mut VMState) -> u32 {
        state
            .memory_views
            .create_view(MemoryViewMetadata::user_slot(
                0,
                USER_SLOT_BASE,
                USER_STACK_BASE,
                USER_STACK_TOP,
            ))
            .unwrap()
    }

    fn project_user_window(state: &mut VMState, view_id: u32) {
        state
            .memory_views
            .set_view_perm(view_id, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        state
            .memory_views
            .set_view_perm(view_id, 0x5000, 3, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
    }

    fn gate_and_state() -> (CallGate, VMState) {
        gate_and_state_with(|_| {})
    }

    #[test]
    fn production_slot_cfi_rejects_neighbors_inside_the_old_128_mib_window() {
        let span = txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1.slot_span;
        assert_eq!(span, 16 * 1024 * 1024);
        let mut state = VMState::new((3 * span) as usize);
        state.pc = ENTRY_PC;
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: 3 * span / abi_core::PAGE_SIZE,
            alloc_base_page: 3 * span / abi_core::PAGE_SIZE,
            alloc_limit_page: 3 * span / abi_core::PAGE_SIZE,
            user_arena_base: span,
            slot_span: span,
            max_slots: 2,
        });
        bind_kernel_pages(&mut state);
        let boot = create_boot_view(&mut state);
        let user = state
            .memory_views
            .create_view(MemoryViewMetadata::user_slot(
                0,
                span,
                2 * span - abi_core::PAGE_SIZE,
                2 * span,
            ))
            .unwrap();
        let mut gate = CallGate::unconfigured();
        gate.enable(
            CallGateConfig {
                initial_memory_view: boot,
                user_slot_span: span,
                user_range: MemoryRange::new(span, 3 * span),
                ..config()
            },
            &mut state,
        )
        .unwrap();
        let private = state.private_state_mut().unwrap();
        private.install_active_memory_view(user);
        private.enter_user_mode();

        for (target, outside) in [
            (span, false),
            (2 * span - 4, false),
            (span - 4, true),
            (2 * span, true),
            (128 * 1024 * 1024 - 4, true),
        ] {
            assert_eq!(
                gate.user_jump_leaves_slot(&state, target),
                outside,
                "target={target:#x}"
            );
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            assert_eq!(
                gate.bound_user_jump_leaves_slot(&state, target, Some(span)),
                outside
            );
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_instruction_charge_proof_requires_an_enabled_gate() {
        assert!(
            CallGate::unconfigured()
                .prove_host_instruction_charging_active()
                .is_err()
        );
        let (gate, _) = gate_and_state();
        assert!(gate.prove_host_instruction_charging_active().is_ok());
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_charge_entry_rejects_reset_and_readmits_only_after_configuration() {
        let (mut gate, mut state) = gate_and_state();
        {
            let _invocation_proof = gate.ensure_host_execution_ready().unwrap();
        }
        gate = CallGate::default();
        assert_eq!(
            gate.ensure_host_execution_ready().unwrap_err(),
            gate.ensure_execution_ready().unwrap_err()
        );
        gate.enable(config(), &mut state).unwrap();
        assert!(gate.ensure_host_execution_ready().is_ok());
        assert_eq!(std::mem::size_of::<ActiveHostInstructionChargeProof>(), 0);
    }

    fn observe_state(count: u32, gas: u64) -> (CallGate, VMState) {
        use super::super::module_runtime::AdmittedExecutionProfile;
        use txplane_abi::suite::stable_v1::execution_profile::{
            COST_KEY_EFFECT_OBSERVE_V1, HostWorkCostEntryV1,
        };
        let (gate, mut state) = gate_and_state();
        state.install_private_state(VmPrivateStateV1::new(gas, INITIAL_VIEW));
        state.execution_profile = Some(AdmittedExecutionProfile {
            requires_canonical_dispatcher: false,
            suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
            observe_limit: 20,
            observe_cost: HostWorkCostEntryV1 {
                cost_key: COST_KEY_EFFECT_OBSERVE_V1,
                base: 64,
                per_input_unit: 8,
                per_output_byte: 4,
            },
        });
        for id in 0..count.min(20) {
            state.imported_object_handles.insert(id, id + 100);
            state
                .memory_views
                .register_object_watch_pages(id + 100, [])
                .unwrap();
            state.store_word(0x2200 + 4 * id, id).unwrap();
        }
        state.store_bytes(&[0xa5; 4], 0x2300, 4).unwrap();
        state.set_register(
            17,
            txplane_abi::suite::stable_v1::hcall::HCALL_EFFECT_OBSERVE,
        );
        state.set_register(10, if count == 0 { 0 } else { 0x2200 });
        state.set_register(11, count);
        state.set_register(12, if count == 0 { 0 } else { 0x2300 });
        state.set_register(13, count.div_ceil(8));
        (gate, state)
    }

    fn direct_sha_state() -> (CallGate, VMState) {
        let (mut gate, mut state) = observe_state(0, 100_000);
        state.memory.write_bytes(0x5100, b"abc").unwrap();
        state.memory.fill_bytes(0x5ff0, 32, 0xa5).unwrap();
        enter_user(&mut gate, &mut state);
        for (r, v) in [(10, 0x5100), (11, 3), (12, 0x5ff0), (13, 32), (17, 60001)] {
            state.set_register(r, v);
        }
        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Redirect
        );
        state.set_register(17, abi_hcall::HCALL_COMPUTE_SHA256);
        (gate, state)
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn host_observe_fixture(host: bool) -> (CallGate, VMState) {
        // Dedicated shared object pages: bootstrapped_state() already claims
        // these pages as slot-private backing and must not be repurposed.
        let (_, reference) = observe_state(0, 100_000);
        let mut state = VMState::new(0x8000);
        state.pc = ENTRY_PC;
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: 8,
            alloc_base_page: 8,
            alloc_limit_page: 8,
            user_arena_base: USER_SLOT_BASE,
            slot_span: USER_SLOT_SPAN,
            max_slots: 4,
        });
        bind_kernel_pages(&mut state);
        bind_user_pages(&mut state);
        assert_eq!(create_boot_view(&mut state), INITIAL_VIEW);
        assert_eq!(new_user_view(&mut state), USER_VIEW);
        for (id, pages) in [(0, vec![5, 6]), (1, vec![7])] {
            state.imported_object_handles.insert(id, id + 100);
            state
                .memory_views
                .register_object_watch_pages(id + 100, pages)
                .unwrap();
            state.store_word(0x2200 + id * 4, id).unwrap();
        }
        // Kernel writes through object aliases here. A writable projection in
        // the toy slot arena would correctly classify those pages as PRIVATE;
        // real USER object projections live in the separate Object VIEW arena.
        state
            .memory_views
            .set_view_perm(USER_VIEW, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        let mut gate = CallGate::unconfigured();
        gate.enable(config(), &mut state).unwrap();
        state.install_private_state(VmPrivateStateV1::new(100_000, USER_VIEW));
        state.execution_profile = reference.execution_profile;
        if host {
            publish_host_candidate(&mut state, Some(USER_VIEW));
            state.memory.store_word(0x2200, u32::MAX).unwrap();
            state.memory.fill_bytes(0x2300, 4, 0xEE).unwrap();
        }
        (gate, state)
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn observe_two(gate: &mut CallGate, state: &mut VMState) -> Result<EcallOutcome, String> {
        for (reg, value) in [
            (10, 0x2200),
            (11, 2),
            (12, 0x2300),
            (13, 1),
            (17, HCALL_EFFECT_OBSERVE),
        ] {
            state.set_register(reg, value);
        }
        gate.handle_ecall(state)
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_runtime_boundary_observe_preserves_multi_page_same_value_writes() {
        let mut balances = Vec::new();
        for host in [false, true] {
            let (mut gate, mut state) = host_observe_fixture(host);
            observe_two(&mut gate, &mut state).unwrap();
            assert_eq!(state.load_byte(0x2300).unwrap(), 0);
            // Object 0 spans two pages. A same-value write on its second page
            // counts; observing repeatedly must neither clear it nor set object 1.
            state.store_word(0x6000, 0).unwrap();
            for _ in 0..2 {
                let gas = state.gas_left();
                assert_eq!(
                    observe_two(&mut gate, &mut state).unwrap(),
                    EcallOutcome::Continue
                );
                assert_eq!(state.get_register(10), abi_core::HCALL_OK);
                assert_eq!(state.get_register(11), 1);
                assert_eq!(state.load_byte(0x2300).unwrap(), 1);
                assert_eq!(gas - state.gas_left(), 64 + 2 * 8 + 4);
                assert!(state.termination.is_none());
            }
            assert_eq!(
                state.memory_views.batch_object_watch(&[100, 101]).unwrap(),
                vec![true, false]
            );
            if host {
                assert_eq!(state.memory.load_byte(0x2300).unwrap(), 0xEE);
            }
            balances.push(state.gas_left());
        }
        assert_eq!(balances[0], balances[1]);
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_runtime_boundary_observe_unknown_object_preserves_output_and_watches() {
        for host in [false, true] {
            let (mut gate, mut state) = host_observe_fixture(host);
            state.store_word(0x6000, 7).unwrap();
            state.store_word(0x2204, 9).unwrap();
            state.store_bytes(&[0xA5], 0x2300, 1).unwrap();
            observe_two(&mut gate, &mut state).unwrap();
            assert_eq!(state.get_register(10), HCALL_INVALID_ARGUMENT);
            assert_eq!(state.get_register(11), 0);
            assert_eq!(state.load_byte(0x2300).unwrap(), 0xA5);
            assert_eq!(
                state.memory_views.batch_object_watch(&[100, 101]).unwrap(),
                vec![true, false]
            );
        }
    }

    #[test]
    fn t10_direct_sha_borrows_current_return_range_and_writes_exact_digest() {
        let (mut gate, mut state) = direct_sha_state();
        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(
            (state.get_register(10), state.get_register(11)),
            (abi_core::HCALL_OK, 32)
        );
        assert_eq!(
            state.memory.read_bytes(0x5ff0, 32).unwrap(),
            host_call::compute::host_call_sha256_impl(b"abc").unwrap()
        );
        assert!(!gate.is_user_mode(&state), "the host cannot restore USER");
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_runtime_boundary_direct_sha_uses_user_output_lease() {
        let (mut gate, mut state) = direct_sha_state();
        publish_host_candidate(&mut state, Some(USER_VIEW));
        let output_backend = state
            .memory_views
            .translate_user(USER_VIEW, 0x5ff0, 32, AccessKind::Write)
            .unwrap()[0]
            .0;

        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        let expected = host_call::compute::host_call_sha256_impl(b"abc").unwrap();
        let runtime = state.host_mmu_runtime().unwrap();
        let context = crate::core::host_mmu::access::HostAccessContext::User {
            publication_id: runtime.publication_id(),
            view_id: USER_VIEW,
            execution_epoch: state
                .memory_views
                .resolve_view(USER_VIEW)
                .unwrap()
                .execution_epoch,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: state.pc,
        };
        assert_eq!(
            expected,
            crate::core::host_mmu::access::read_bytes(
                runtime,
                &state.memory_views,
                context,
                0x5ff0,
                32,
            )
            .unwrap()
        );
        assert_eq!(
            state.memory.read_bytes(output_backend, 32).unwrap(),
            [0xA5; 32],
            "Host direct output must not write the software byte store"
        );
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_runtime_boundary_stale_user_epoch_stops_before_charge_or_dispatch() {
        let (mut gate, mut state) = gate_and_state_with(|_| {});
        publish_host_candidate(&mut state, Some(USER_VIEW));
        enter_user(&mut gate, &mut state);
        // Advance logical identity without replacing its installed windows.
        // This is an inconsistent backend publication, not an invalid request
        // supplied by a Guest to HCALL_CONTEXT.
        state
            .memory_views
            .advance_view_epoch_for_host_test(USER_VIEW);
        let before_memory = state.memory.read_bytes(0, 0x8000).unwrap();
        let registers = state.registers;
        let pc = state.pc;
        let gas = state.gas_left();
        for result in [
            state.load_word(0x4100).map(|_| ()),
            state.store_word(0x4100, 0),
            gate.prepare_instruction_fetch(&mut state).map(|_| ()),
            gate.handle_ecall(&mut state).map(|_| ()),
        ] {
            let status = crate::core::exit_status::VmExitStatus::from_error(result.unwrap_err());
            assert_eq!(status.class, VmExitClass::HostFault);
        }
        assert!(state.host_mmu_runtime().unwrap().is_poisoned());
        assert_eq!(state.memory.read_bytes(0, 0x8000).unwrap(), before_memory);
        assert_eq!(state.registers, registers);
        assert_eq!(state.pc, pc);
        assert_eq!(state.gas_left(), gas);
    }

    #[test]
    fn t10_direct_sha_rejects_overreach_overlap_old_suite_and_oog_without_output() {
        for case in 0..6 {
            let (mut gate, mut state) = direct_sha_state();
            match case {
                0 => state.set_register(13, 33), // exceeds the captured KCALL return buffer
                1 => state.set_register(12, 0x5100), // overlaps request
                2 => state.execution_profile.as_mut().unwrap().suite_id = 4,
                3 => {
                    state.private_state_mut().unwrap().gas_left = 0;
                }
                4 => gate.user_buffers.as_mut().unwrap().epoch += 1,
                _ => state.set_register(13, 31), // valid interval, too short for SHA
            }
            let result = gate.handle_ecall(&mut state);
            assert!(
                result.is_err() || state.get_register(10) != abi_core::HCALL_OK,
                "case {case}"
            );
            assert_eq!(
                state.memory.read_bytes(0x5ff0, 32).unwrap(),
                [0xa5; 32],
                "case {case}"
            );
        }
    }

    #[test]
    fn t10_direct_output_does_not_authorize_ledger_object_or_terminal_calls() {
        for id in [
            abi_hcall::HCALL_STATE_IMPORT_TX,
            abi_hcall::HCALL_MEMORY_BATCH,
            abi_hcall::HCALL_EFFECT_STAGE,
            abi_hcall::HCALL_EFFECT_ABORT,
        ] {
            let (mut gate, mut state) = direct_sha_state();
            state.set_register(17, id);
            assert!(gate.handle_ecall(&mut state).is_err(), "{id:#x}");
            assert_eq!(state.memory.read_bytes(0x5ff0, 32).unwrap(), [0xa5; 32]);
        }
    }

    #[test]
    fn observe_counts_use_canonical_bitmap_lengths_prices_and_monotone_bits() {
        for count in [0u32, 1, 2, 8, 9, 20] {
            let bytes = count.div_ceil(8);
            let price = 64 + 8 * u64::from(count) + 4 * u64::from(bytes);
            let (mut gate, mut state) = observe_state(count, price * 2);
            if count > 0 {
                // A successful Kernel alias write uses the same production sink
                // as USER writes. Restoring the original bytes must remain dirty.
                state
                    .memory_views
                    .register_object_watch_pages(100, [3])
                    .unwrap();
                state.store_word(0x3100, 42).unwrap();
                state.store_word(0x3100, 0).unwrap();
            }
            for invocation in 0..2 {
                state.set_register(10, if count == 0 { 0 } else { 0x2200 });
                state.set_register(11, count);
                assert_eq!(
                    gate.handle_ecall(&mut state).unwrap(),
                    EcallOutcome::Continue
                );
                assert_eq!(state.get_register(10), 0);
                assert_eq!(state.get_register(11), bytes);
                assert_eq!(
                    state.private_state().unwrap().gas_left(),
                    price * (1 - invocation)
                );
                let mut actual = Vec::new();
                state.load_bytes(&mut actual, 0x2300, 4).unwrap();
                let mut expected = vec![0xa5; 4];
                expected[..bytes as usize].fill(0);
                if count > 0 {
                    expected[0] = 1;
                }
                assert_eq!(actual, expected);
            }
        }
    }

    #[test]
    fn observe_rejects_bad_authority_counts_buffers_and_oog_without_output() {
        for case in 0..7 {
            let (mut gate, mut state) = observe_state(2, if case == 6 { 83 } else { 1000 });
            match case {
                0 => {
                    state.imported_object_handles.remove(&1);
                }
                1 => state.store_word(0x2204, 0).unwrap(), // duplicate ID
                2 => state.set_register(13, 0),
                3 => state.set_register(11, u32::MAX),
                4 => state.set_register(11, 0), // zero requires all pointers/capacity zero
                5 => {
                    state.imported_object_handles.insert(1, 999);
                } // unknown watch
                _ => (),
            }
            let result = gate.handle_ecall(&mut state);
            if case == 6 {
                assert!(result.is_err());
                assert_eq!(state.guest_termination, Some(VmExitClass::OutOfGas));
                assert_eq!(state.private_state().unwrap().gas_left(), 0);
            } else {
                assert_eq!(result.unwrap(), EcallOutcome::Continue);
                assert_ne!(state.get_register(10), 0);
                assert_eq!(state.get_register(11), 0);
            }
            let mut actual = Vec::new();
            state.load_bytes(&mut actual, 0x2300, 4).unwrap();
            assert_eq!(actual, [0xa5; 4]);
        }
    }

    fn gate_and_state_with<F>(configure: F) -> (CallGate, VMState)
    where
        F: FnOnce(&mut CallGate),
    {
        let mut state = bootstrapped_state();
        let mut gate = CallGate::unconfigured();
        configure(&mut gate);
        gate.enable(config(), &mut state).unwrap();
        (gate, state)
    }

    fn bootstrapped_state() -> VMState {
        let mut state = VMState::new(0x8000);
        state.pc = ENTRY_PC;
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: 0x8,
            alloc_base_page: 0x8,
            alloc_limit_page: 0x8,
            user_arena_base: USER_SLOT_BASE,
            slot_span: USER_SLOT_SPAN,
            max_slots: 4,
        });
        bind_kernel_pages(&mut state);
        bind_user_pages(&mut state);
        assert_eq!(create_boot_view(&mut state), INITIAL_VIEW);
        assert_eq!(create_user_view(&mut state), USER_VIEW);
        state
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn publish_host_candidate(state: &mut VMState, required_view: Option<u32>) {
        state.initialize_host_mmu_runtime().unwrap();
        let transaction = MemoryTransaction::begin(&state.memory_views);
        let runtime = state.host_mmu_runtime.as_mut().unwrap();
        let prepared = runtime
            .prepare_transaction(
                transaction,
                &mut state.memory_views,
                &state.memory,
                required_view,
            )
            .unwrap();
        runtime.install(prepared).unwrap();
    }

    fn write_context(state: &mut VMState, next_pc: u32) {
        write_context_for_view(state, USER_VIEW, next_pc);
    }

    fn write_context_for_view(state: &mut VMState, target_view: u32, next_pc: u32) {
        state.store_word(CONTEXT_PTR, target_view).unwrap();
        state.store_word(CONTEXT_PTR + 4, next_pc).unwrap();
        for index in 0..32u32 {
            // x0 must be zero and sp must sit inside the target slot's stack.
            let value = match index {
                0 => 0,
                2 => USER_SP,
                _ => index + 100,
            };
            state
                .store_word(CONTEXT_PTR + 8 + index * 4, value)
                .unwrap();
        }
    }

    fn enter_user(gate: &mut CallGate, state: &mut VMState) {
        write_context(state, 0x4100);
        state.set_register(10, CONTEXT_PTR);
        state.set_register(11, CONTEXT_RECORD_V1_SIZE);
        state.set_register(17, HCALL_CONTEXT);
        assert_eq!(gate.handle_ecall(state).unwrap(), EcallOutcome::Redirect);
        assert_eq!(gate.private_state(state).mode(), ExecutionMode::User);
    }

    #[test]
    fn terminated_gate_entries_reject_before_dispatch_charge_or_trap() {
        for class in [
            VmExitClass::Completed,
            VmExitClass::UserError,
            VmExitClass::OutOfGas,
            VmExitClass::KernelFault,
        ] {
            for user_mode in [false, true] {
                let (mut gate, mut state) = gate_and_state_with(|gate| {
                    gate.register_ecall(0x82ff_0001, |_| {
                        panic!("a terminated VM must never dispatch another HCALL")
                    })
                    .unwrap();
                });
                write_context(&mut state, 0x4100);
                if user_mode {
                    enter_user(&mut gate, &mut state);
                }
                state.set_register(10, CONTEXT_PTR);
                state.set_register(11, CONTEXT_RECORD_V1_SIZE);
                state.set_register(17, HCALL_CONTEXT);
                state.guest_termination = Some(class);
                let before = (state.pc, state.registers, *gate.private_state(&state));
                let memory_before = state.memory.read_bytes(0, 0x8000).unwrap();

                for error in [
                    gate.handle_ecall(&mut state).unwrap_err(),
                    gate.charge_instruction(&mut state, 0x0000_0013, false)
                        .unwrap_err(),
                    gate.prepare_instruction_fetch(&mut state).unwrap_err(),
                    gate.prepare_user_memory_access(&mut state, 0, 4, false)
                        .unwrap_err(),
                    gate.handle_physical_exception(&mut state, TrapCause::LoadAccess, 0)
                        .unwrap_err(),
                ] {
                    assert!(
                        error.starts_with(super::super::exit_status::HOST_FAULT_PREFIX),
                        "{error}"
                    );
                }
                assert_eq!(
                    (state.pc, state.registers, *gate.private_state(&state)),
                    before
                );
                state.set_register(17, 0x82ff_0001); // retired StateRead opcode
                let error = gate.dispatcher_mut().dispatch(&mut state).unwrap_err();
                assert!(
                    error.starts_with(super::super::exit_status::HOST_FAULT_PREFIX),
                    "{error}"
                );
                assert_eq!(state.memory.read_bytes(0, 0x8000).unwrap(), memory_before);
                assert_eq!(state.guest_termination, Some(class));
            }
        }
    }

    #[test]
    fn user_kernel_and_copy_writes_share_physical_dirty_authority() {
        let (mut gate, mut state) = gate_and_state();
        state
            .memory_views
            .reset_dirty_for_owner(0, &mut state.memory);

        enter_user(&mut gate, &mut state);
        state.store_word(0x5000, 0x1111_2222).unwrap();
        assert_eq!(
            state.memory_views.dirty_backend_pages(0, &state.memory),
            vec![5]
        );

        // Entering the kernel preserves the active mapping; a kernel alias write
        // therefore reaches the exact same physical dirty page.
        state.set_register(17, KCALL_CALL);
        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Redirect
        );
        state.store_word(0x5004, 0x3333_4444).unwrap();
        assert_eq!(
            state.memory_views.dirty_backend_pages(0, &state.memory),
            vec![5]
        );

        // Parameter copies and envelope/return delivery use the same VMState bulk
        // writer. Crossing into two more private pages records precisely those
        // physical pages, with no interpreter-local per-instruction bitmap.
        state.store_bytes(&[0xA5; 32], 0x6000, 32).unwrap();
        state.store_bytes(&[0x5A; 16], 0x7000, 16).unwrap();
        assert_eq!(
            state.memory_views.dirty_backend_pages(0, &state.memory),
            vec![5, 6, 7]
        );
    }

    /// The entry configuration is rejected unless it satisfies the ABI's
    /// alignment rules and names a live boot view.
    #[test]
    fn entry_configuration_rejects_invalid_geometry() {
        let cases: [(&str, fn(&mut CallGateConfig), &str); 6] = [
            (
                "stack top must be 16-byte aligned",
                |config| config.kernel_entry.stack_top = 0x3FF8,
                "16-byte aligned",
            ),
            (
                "control page must be page aligned",
                |config| config.kernel_entry.control_page_va = 0x2100,
                "page aligned",
            ),
            (
                "entry pc must be instruction aligned",
                |config| config.kernel_entry.entry_pc = 0x1002,
                "instruction aligned",
            ),
            (
                "view 0 is reserved for none",
                |config| config.initial_memory_view = abi_core::MEMORY_VIEW_ID_INVALID,
                "not a valid MemoryViewID",
            ),
            (
                "an uncreated view cannot boot",
                |config| config.initial_memory_view = 0x4242,
                "never created",
            ),
            (
                "slot span must be a power of two",
                |config| config.user_slot_span = 0x3000,
                "power of two",
            ),
        ];

        for (label, corrupt, expected) in cases {
            let mut state = bootstrapped_state();
            let mut config = config();
            corrupt(&mut config);

            let error = match CallGate::new(config, &mut state) {
                Err(error) => error,
                Ok(_) => panic!("{label}: the call gate must refuse this configuration"),
            };
            assert!(error.contains(expected), "{label}: {error}");
            assert!(
                state.private_state().is_none(),
                "{label}: rejected configuration must not install private state"
            );
        }
    }

    #[test]
    fn failed_trap_record_initialization_does_not_install_private_state() {
        let mut state = bootstrapped_state();
        // Keep the logical address-space geometry valid, but rebind the control
        // page to a backend page that the view table accepts and GuestMemory
        // does not physically contain. This reaches the fallible TrapRecord
        // clear after configuration validation has succeeded.
        let mut backend = state.memory_views.config();
        backend.backend_page_count += 1;
        state.memory_views.configure(backend);
        state.memory_views.unbind_global(CONTROL_PAGE, 1).unwrap();
        let unbacked_span = state.memory_views.adopt_backend_span(0x8, 1).unwrap();
        state
            .memory_views
            .bind_global(CONTROL_PAGE, 1, unbacked_span, 0, PAGE_R)
            .unwrap();
        state
            .memory_views
            .mark_kernel_only(CONTROL_PAGE, 1)
            .unwrap();

        let error = match CallGate::new(config(), &mut state) {
            Err(error) => error,
            Ok(_) => panic!("an unbacked control page must fail gate installation"),
        };
        assert!(error.contains("out of bounds"), "{error}");
        assert!(state.private_state().is_none());
    }

    #[test]
    fn failed_entry_stamp_preflight_preserves_the_trap_record_and_private_state() {
        let mut state = bootstrapped_state();
        // Backend page 8 exists only through offset 0xF7. The TrapRecord at the
        // front of the aliased control page would fit, while the entry stamp at
        // +0xF0 would cross GuestMemory's logical end. This reproduces the second
        // write failure that used to leave a cleared TrapRecord behind.
        state.memory = super::super::guest_memory::GuestMemory::new(0x80F8);
        let mut backend = state.memory_views.config();
        backend.backend_page_count += 1;
        state.memory_views.configure(backend);
        state.memory_views.unbind_global(CONTROL_PAGE, 1).unwrap();
        let partial_span = state.memory_views.adopt_backend_span(0x8, 1).unwrap();
        state
            .memory_views
            .bind_global(CONTROL_PAGE, 1, partial_span, 0, PAGE_R)
            .unwrap();
        state
            .memory_views
            .mark_kernel_only(CONTROL_PAGE, 1)
            .unwrap();
        let before = vec![0xA5; 0xF8];
        state.memory.write_bytes(0x8000, &before).unwrap();

        let error = match CallGate::new(config(), &mut state) {
            Err(error) => error,
            Ok(_) => panic!("a partially backed entry stamp must fail gate installation"),
        };

        assert!(error.contains("preflight"), "{error}");
        assert!(error.contains("out of bounds"), "{error}");
        assert_eq!(state.memory.read_bytes(0x8000, 0xF8).unwrap(), before);
        assert!(state.private_state().is_none());
    }

    /// The three kernel addresses come from the image layout, not from the host.
    #[test]
    fn entry_configuration_is_derived_from_the_kernel_image_layout() {
        let layout = abi_layout::KernelImageLayoutV1 {
            version: abi_layout::KERNEL_IMAGE_LAYOUT_V1.version,
            kernel_span: 0x4000,
            entry_offset: ENTRY_PC,
            stack_base_offset: STACK_TOP - 0x1000,
            stack_size: 0x1000,
            control_page_offset: CONTROL_PAGE,
            control_page_size: abi_core::PAGE_SIZE,
            reserved: 0,
        };
        let derived = abi_layout::derive_kernel_entry(0, &layout).unwrap();
        assert_eq!(derived, config().kernel_entry);
    }

    #[test]
    fn gate_install_writes_the_canonical_entry_config_stamp() {
        let mut state = bootstrapped_state();
        let expected = config().kernel_entry;
        let stamp_address = KernelEntryConfigV1::stamp_address(expected.control_page_va);
        state
            .memory
            .write_bytes(stamp_address, &[0xA5; KernelEntryConfigV1::BYTE_LEN])
            .unwrap();

        let _gate = CallGate::new(config(), &mut state).expect("gate installation succeeds");
        let mut actual = Vec::new();
        state
            .load_bytes(
                &mut actual,
                stamp_address,
                KernelEntryConfigV1::BYTE_LEN as u32,
            )
            .unwrap();

        assert_eq!(actual, expected.to_le_bytes());
        assert_eq!(KernelEntryConfigV1::from_le_bytes(&actual), Some(expected));
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_runtime_boundary_gate_install_uses_registered_control_channel() {
        let mut state = bootstrapped_state();
        state
            .memory_views
            .seal_kernel_read_only(CONTROL_PAGE, 1)
            .unwrap();
        let stamp_address = KernelEntryConfigV1::stamp_address(CONTROL_PAGE);
        state
            .memory
            .write_bytes(stamp_address, &[0xA5; KernelEntryConfigV1::BYTE_LEN])
            .unwrap();
        publish_host_candidate(&mut state, Some(USER_VIEW));
        let stamp_backend = state
            .memory_views
            .kernel_backend_address(stamp_address, KernelEntryConfigV1::BYTE_LEN as u32)
            .unwrap()[0]
            .0;

        let _gate = CallGate::new(config(), &mut state).unwrap();
        assert_eq!(
            state
                .host_mmu_runtime()
                .unwrap()
                .canonical()
                .read::<{ KernelEntryConfigV1::BYTE_LEN }>(stamp_backend)
                .unwrap(),
            config().kernel_entry.to_le_bytes()
        );
        assert_eq!(
            state
                .memory
                .read_bytes(stamp_backend, KernelEntryConfigV1::BYTE_LEN)
                .unwrap(),
            [0xA5; KernelEntryConfigV1::BYTE_LEN],
            "Host control publication must not maintain a GuestMemory byte truth"
        );
    }

    #[test]
    fn starts_in_kernel_and_context_enters_user_atomically() {
        let (mut gate, mut state) = gate_and_state();
        let private = gate.private_state(&state);
        assert_eq!(private.mode(), ExecutionMode::Kernel);
        assert_eq!(private.active_memory_view(), INITIAL_VIEW);
        assert_eq!(private.gas_left(), config().initial_gas);

        enter_user(&mut gate, &mut state);
        assert_eq!(gate.private_state(&state).active_memory_view(), USER_VIEW);
        assert_eq!(state.pc, 0x4100);
        assert_eq!(state.get_register(2), 0x7F00);
        assert_eq!(state.get_register(0), 0);
    }

    /// The acceptance-only Context fault point sits after every fallible
    /// validation and immediately before the no-fail view/GPR/PC/mode commit.
    /// It must therefore report a typed HostFault without exposing a partially
    /// installed USER context, and consuming it must make an identical retry
    /// proceed normally.
    #[cfg(feature = "test-support")]
    #[test]
    fn context_before_install_hook_is_typed_atomic_and_one_shot() {
        let (mut gate, mut state) = gate_and_state();
        let observer = TxPlaneExecutionObserver::new();
        let controller = TxPlaneTestController::new();
        state.install_test_support(TxPlaneTestContext::new(
            0xC0DE,
            observer.clone(),
            controller.clone(),
        ));

        write_context(&mut state, 0x4100);
        state.set_register(10, CONTEXT_PTR);
        state.set_register(11, CONTEXT_RECORD_V1_SIZE);
        state.set_register(12, 0);
        state.set_register(13, 0);
        state.set_register(17, HCALL_CONTEXT);

        let registers_before = state.registers;
        let pc_before = state.pc;
        let view_before = gate.private_state(&state).active_memory_view();
        let mode_before = gate.private_state(&state).mode();

        controller.arm_fault(TxPlaneFaultPoint::ContextBeforeInstall);
        let injected = gate
            .handle_ecall(&mut state)
            .expect_err("the armed ContextBeforeInstall hook must stop installation");
        let injected_status = crate::core::exit_status::VmExitStatus::from_error(injected);

        assert_eq!(injected_status.class, VmExitClass::HostFault);
        assert!(!injected_status.effects_are_committable());
        assert_eq!(
            state.registers, registers_before,
            "GPRs partially installed"
        );
        assert_eq!(state.pc, pc_before, "PC partially installed");
        assert_eq!(
            gate.private_state(&state).active_memory_view(),
            view_before,
            "MemoryView partially installed"
        );
        assert_eq!(
            gate.private_state(&state).mode(),
            mode_before,
            "mode partially installed"
        );
        assert_eq!(
            controller.fault_hits(TxPlaneFaultPoint::ContextBeforeInstall),
            1
        );

        let first_events = observer.snapshot();
        assert_eq!(
            first_events
                .iter()
                .map(|event| event.kind)
                .collect::<Vec<_>>(),
            vec![
                TxPlaneObservationKind::EcallEnter,
                TxPlaneObservationKind::ContextValidated,
                TxPlaneObservationKind::FaultInjected,
            ]
        );
        assert_eq!(first_events[1].call_id, Some(HCALL_CONTEXT));
        assert_eq!(
            first_events[2].fault_point,
            Some(TxPlaneFaultPoint::ContextBeforeInstall)
        );
        assert!(
            first_events
                .windows(2)
                .all(|pair| pair[0].sequence < pair[1].sequence)
        );

        // No re-arm: the same controller and byte-identical request prove the
        // hook was consumed rather than merely bypassed by a changed input.
        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Redirect
        );
        assert_eq!(
            controller.fault_hits(TxPlaneFaultPoint::ContextBeforeInstall),
            1
        );
        assert_eq!(gate.private_state(&state).active_memory_view(), USER_VIEW);
        assert_eq!(gate.private_state(&state).mode(), ExecutionMode::User);
        assert_eq!(state.pc, 0x4100);

        let events = observer.snapshot();
        assert_eq!(
            events.iter().map(|event| event.kind).collect::<Vec<_>>(),
            vec![
                TxPlaneObservationKind::EcallEnter,
                TxPlaneObservationKind::ContextValidated,
                TxPlaneObservationKind::FaultInjected,
                TxPlaneObservationKind::EcallEnter,
                TxPlaneObservationKind::ContextValidated,
                TxPlaneObservationKind::ContextInstalled,
            ]
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| event.kind == TxPlaneObservationKind::FaultInjected)
                .count(),
            1
        );
    }

    /// Permissions come from the active view, not from what any other view
    /// projects over the same global binding.
    #[test]
    fn context_uses_authoritative_active_view_permissions() {
        let (mut gate, mut state) = gate_and_state();
        // Narrow the active view: code plus the stack page, but no access to 0x5000.
        let narrow_view = USER_VIEW;
        state
            .memory_views
            .clear_view_perm(narrow_view, 0x5000, 1)
            .unwrap();
        state.memory.store_word(0x4100, 0x0010_0093).unwrap();
        write_context_for_view(&mut state, narrow_view, 0x4100);
        state.set_register(10, CONTEXT_PTR);
        state.set_register(11, CONTEXT_RECORD_V1_SIZE);
        state.set_register(17, HCALL_CONTEXT);

        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Redirect
        );
        assert_eq!(gate.private_state(&state).active_memory_view(), narrow_view);
        assert_eq!(gate.private_state(&state).mode(), ExecutionMode::User);
        assert!(!gate.prepare_instruction_fetch(&mut state).unwrap());
        assert_eq!(state.fetch_instruction().unwrap(), (0x0010_0093, false));
        state
            .store_word(USER_STACK_BASE + 0x100, 0xCAFE_BABE)
            .unwrap();

        assert!(
            state
                .memory_views
                .validate_user_range(narrow_view, 0x5000, 4, AccessKind::Read)
                .is_err()
        );
        assert!(
            gate.prepare_user_memory_access(&mut state, 0x5000, 4, false)
                .unwrap()
        );
        assert_eq!(gate.private_state(&state).mode(), ExecutionMode::Kernel);
        assert_eq!(gate.private_state(&state).active_memory_view(), narrow_view);
    }

    #[test]
    fn user_kcall_writes_trap_record_and_enters_kernel() {
        let (mut gate, mut state) = gate_and_state();
        enter_user(&mut gate, &mut state);
        let view_before = gate.private_state(&state).active_memory_view();
        state.pc = 0x4200;
        state.set_register(10, 0x5300);
        state.set_register(11, 4);
        state.set_register(12, 0x5400);
        state.set_register(13, 4);
        state.set_register(17, 1);

        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Redirect
        );
        assert_eq!(gate.private_state(&state).mode(), ExecutionMode::Kernel);
        // Strategy B: USER→KERNEL preserves the active memory view.
        assert_eq!(gate.private_state(&state).active_memory_view(), view_before);
        assert_eq!(state.pc, ENTRY_PC);
        assert_eq!(state.get_register(2), STACK_TOP);
        assert_eq!(
            state.load_word(CONTROL_PAGE).unwrap(),
            TrapCause::Kcall as u32
        );
        assert_eq!(state.load_word(CONTROL_PAGE + 4).unwrap(), 0x4200);
        assert_eq!(state.load_word(CONTROL_PAGE + 12 + 17 * 4).unwrap(), 1);
        assert_eq!(state.user_kcalls(), 1);
        assert_eq!(state.cross_domain_calls(), 1);
    }

    #[test]
    fn trap_record_write_failure_is_fail_stop_without_half_transition() {
        let (mut gate, mut state) = gate_and_state();
        enter_user(&mut gate, &mut state);
        state.pc = 0x4200;
        state.set_register(10, 0x5300);
        state.set_register(11, 4);
        state.set_register(12, 0x5400);
        state.set_register(13, 4);
        state.set_register(17, 1);
        let registers_before = state.registers;
        let pc_before = state.pc;
        let view_before = gate.private_state(&state).active_memory_view();

        // Keep the logical binding valid while pointing it one page beyond the
        // physical GuestMemory. Service validation succeeds, and the private
        // TrapRecord publication itself is the operation that fails.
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

        let error = gate.handle_ecall(&mut state).unwrap_err();

        assert!(error.contains("KernelFault"), "{error}");
        assert!(error.contains("out of bounds"), "{error}");
        assert_eq!(gate.private_state(&state).mode(), ExecutionMode::User);
        assert_eq!(gate.private_state(&state).active_memory_view(), view_before);
        assert_eq!(state.registers, registers_before);
        assert_eq!(state.pc, pc_before);
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn user_object_request_observation_reads_actual_words_without_mutating_input() {
        for (call, length, word1, selector, value) in [
            (KCALL_OBJECT_LOOKUP, 8, u32::MAX, Some(3), Some(u32::MAX)),
            (KCALL_OBJECT_DELETE, 4, u32::MAX, Some(3), None),
            (KCALL_OBJECT_LOOKUP, 4, u32::MAX, None, None),
            (
                KCALL_CALL,
                28,
                OBJECT_VALUE_REQUEST,
                Some(3),
                Some(0x12345678),
            ),
            (KCALL_CALL, 27, OBJECT_VALUE_REQUEST, Some(3), None),
            (KCALL_CALL, 28, 2, Some(3), None),
        ] {
            let (mut gate, mut state) = gate_and_state();
            enter_user(&mut gate, &mut state);
            state.store_word(0x5300, 3).unwrap();
            state.store_word(0x5304, word1).unwrap();
            state.store_word(0x5308, 0x12345678).unwrap();
            let observer = TxPlaneExecutionObserver::new();
            state.install_test_support(TxPlaneTestContext::new(
                0xE004,
                observer.clone(),
                TxPlaneTestController::new(),
            ));
            state.set_register(10, 0x5300);
            state.set_register(11, length);
            state.set_register(12, 0);
            state.set_register(13, 0);
            state.set_register(17, call);
            let gas = gate.private_state(&state).gas_left();
            assert_eq!(
                gate.handle_ecall(&mut state).unwrap(),
                EcallOutcome::Redirect
            );
            let events = observer.snapshot();
            let requests: Vec<_> = events
                .iter()
                .filter(|event| event.kind == TxPlaneObservationKind::UserToKernel)
                .collect();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].call_id, Some(call));
            assert_eq!(requests[0].request_selector, selector);
            assert_eq!(requests[0].request_value, value);
            assert_eq!(gate.private_state(&state).gas_left(), gas);
            assert_eq!(state.load_word(0x5300).unwrap(), 3);
            assert_eq!(state.load_word(0x5304).unwrap(), word1);
            assert_eq!(state.load_word(0x5308).unwrap(), 0x12345678);
        }
    }

    #[test]
    fn user_hcall_never_reaches_host_handler() {
        let (mut gate, mut state) = gate_and_state_with(|gate| {
            gate.register_ecall(HCALL_COMPUTE_SHA256, |_| {
                panic!("USER HCALL must not reach host handler")
            })
            .unwrap();
        });
        enter_user(&mut gate, &mut state);
        #[cfg(feature = "test-support")]
        let observer = {
            let observer = TxPlaneExecutionObserver::new();
            state.install_test_support(TxPlaneTestContext::new(
                0xCA11,
                observer.clone(),
                TxPlaneTestController::new(),
            ));
            observer
        };
        state.set_register(17, HCALL_COMPUTE_SHA256);

        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Redirect
        );
        assert_eq!(
            state.load_word(CONTROL_PAGE).unwrap(),
            TrapCause::UserPrivilegedEcall as u32
        );
        #[cfg(feature = "test-support")]
        assert_eq!(
            observer
                .snapshot()
                .into_iter()
                .map(|event| event.kind)
                .collect::<Vec<_>>(),
            vec![
                TxPlaneObservationKind::EcallEnter,
                TxPlaneObservationKind::UserHcallRejected,
                TxPlaneObservationKind::UserToKernel,
            ]
        );
    }

    #[test]
    fn user_zero_call_enters_invalid_kcall_path() {
        let (mut gate, mut state) = gate_and_state();
        enter_user(&mut gate, &mut state);
        state.set_register(17, 0);

        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Redirect
        );
        assert_eq!(
            state.load_word(CONTROL_PAGE).unwrap(),
            TrapCause::InvalidKcall as u32
        );
    }

    #[test]
    fn invalid_user_buffer_enters_kernel_without_host_access() {
        let (mut gate, mut state) = gate_and_state();
        enter_user(&mut gate, &mut state);
        state.set_register(10, 0x7FFE);
        state.set_register(11, 8);
        state.set_register(12, 0);
        state.set_register(13, 0);
        state.set_register(17, 1);

        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Redirect
        );
        assert_eq!(
            state.load_word(CONTROL_PAGE).unwrap(),
            TrapCause::InvalidBuffer as u32
        );
    }

    #[test]
    fn kernel_kcall_and_unknown_hcall_fail_closed() {
        let (mut gate, mut state) = gate_and_state();
        state.set_register(17, 1);
        assert!(
            gate.handle_ecall(&mut state)
                .unwrap_err()
                .contains("KernelFault")
        );

        state.set_register(17, HCALL_BIT | 0x1234);
        assert!(
            gate.handle_ecall(&mut state)
                .unwrap_err()
                .contains("KernelFault")
        );
    }

    /// A family range is a numbering window, not a callable operation, and ids
    /// assigned in the ABI but not implemented here stay unsupported.
    #[test]
    fn only_registered_family_operations_dispatch() {
        let (mut gate, mut state) = gate_and_state();
        for unregistered in [
            HCALL_CONTEXT_FAMILY_BEGIN,
            HCALL_MEMORY_FAMILY_BEGIN,
            HCALL_MEMORY_FAMILY_END,
            // Frozen in the ABI table but not implemented by this interpreter.
            HCALL_COMPUTE_BLAKE2S_256,
            HCALL_COMPUTE_BLS12381_G2_VERIFY,
            0x8600_0001, // outside every family
        ] {
            state.set_register(17, unregistered);
            let error = gate.handle_ecall(&mut state).unwrap_err();
            assert!(
                error.contains("KernelFault"),
                "0x{unregistered:08X}: {error}"
            );
        }
    }

    /// An ABI family number, an assigned but unsupported operation, and an
    /// out-of-family number must all stop before fee charging or host dispatch.
    /// This is the VM's actual Kernel HCALL gate, with an injected handler that
    /// would make an accidental dispatch observable as a test failure.
    #[test]
    fn e04_unregistered_hcall_rejects_before_charge_or_handler() {
        let (mut gate, mut state) = gate_and_state_with(|gate| {
            gate.register_ecall(HCALL_COMPUTE_BLAKE2S_256, |_| {
                panic!("unsupported assigned HCALL reached a host handler")
            })
            .unwrap();
        });
        state.store_word(0x2300, 0xa5a5_5a5a).unwrap();
        state.set_register(10, 0x2200);
        state.set_register(11, 4);
        state.set_register(12, 0x2300);
        state.set_register(13, 4);
        for (id, reason) in [
            (HCALL_CONTEXT_FAMILY_BEGIN, "undefined"),
            (HCALL_MEMORY_FAMILY_END, "undefined"),
            (HCALL_COMPUTE_BLAKE2S_256, "unsupported"),
            (0x8600_0001, "outside every capability family"),
        ] {
            state.set_register(17, id);
            let registers = state.registers;
            let pc = state.pc;
            let gas = gate.private_state(&state).gas_left();
            let error = gate.handle_ecall(&mut state).unwrap_err();
            assert!(
                error.contains("KernelFault") && error.contains(reason),
                "0x{id:08X}: {error}"
            );
            assert_eq!(gate.private_state(&state).gas_left(), gas);
            assert_eq!(state.registers, registers);
            assert_eq!(state.pc, pc);
            assert_eq!(state.load_word(0x2300).unwrap(), 0xa5a5_5a5a);
        }
    }

    /// Every assigned-but-unimplemented catalogue entry has its own directed
    /// production gate witness. A deliberately installed handler must never be
    /// called: ABI assignment is not permission to extend the fixed surface.
    fn assert_e04_assigned_unregistered_hcall_rejected(id: u32, family: &str) {
        assert!(abi_hcall::is_assigned_hcall(id));
        assert!(!is_fixed_hcall(id));
        let (mut gate, mut state) = gate_and_state_with(|gate| {
            gate.register_ecall(id, |_| {
                panic!("assigned but unregistered HCALL reached a host handler")
            })
            .unwrap();
        });
        state.store_word(0x2300, 0xa5a5_5a5a).unwrap();
        for (register, value) in [(10, 0x2200), (11, 4), (12, 0x2300), (13, 4), (17, id)] {
            state.set_register(register, value);
        }
        let registers = state.registers;
        let pc = state.pc;
        let gas = gate.private_state(&state).gas_left();

        let error = gate.handle_ecall(&mut state).unwrap_err();
        assert!(
            error.contains(&format!(
                "KernelFault: unsupported {family} HCALL 0x{id:08X}"
            )),
            "{error}"
        );
        assert_eq!(gate.private_state(&state).gas_left(), gas);
        assert_eq!(state.registers, registers);
        assert_eq!(state.pc, pc);
        assert_eq!(state.load_word(0x2300).unwrap(), 0xa5a5_5a5a);
    }

    #[test]
    fn e04_blake2s_256_assigned_unregistered_hcall_rejected() {
        assert_e04_assigned_unregistered_hcall_rejected(HCALL_COMPUTE_BLAKE2S_256, "Compute");
    }

    #[test]
    fn e04_bls12381_g2_verify_assigned_unregistered_hcall_rejected() {
        assert_e04_assigned_unregistered_hcall_rejected(
            HCALL_COMPUTE_BLS12381_G2_VERIFY,
            "Compute",
        );
    }

    #[test]
    fn e04_context_get_gas_left_assigned_unregistered_hcall_rejected() {
        assert_e04_assigned_unregistered_hcall_rejected(HCALL_CONTEXT_GET_GAS_LEFT, "Context");
    }

    #[test]
    fn registering_a_reserved_opcode_cannot_expand_the_fixed_surface() {
        let (mut gate, mut state) = gate_and_state_with(|gate| {
            gate.register_ecall(HCALL_COMPUTE_BLAKE2S_256, |_| {
                panic!("an assigned but unsupported HCALL reached its injected handler")
            })
            .unwrap();
        });
        let gas_before = gate.private_state(&state).gas_left();
        state.set_register(17, HCALL_COMPUTE_BLAKE2S_256);

        let error = gate.handle_ecall(&mut state).unwrap_err();
        assert!(error.contains("unsupported Compute HCALL"), "{error}");
        assert_eq!(gate.private_state(&state).gas_left(), gas_before);
    }

    // Historical requests must not restore a retired execution channel.
    #[test]
    fn retired_state_read_rejects_valid_legacy_request_without_writing() {
        const REQUEST: u32 = 0x2200;
        const DESTINATION: u32 = 0x2300;
        const HANDLE: u32 = 9;
        const OFFSET: u32 = 16;
        const LEN: u32 = 12;

        let (mut gate, mut state) = gate_and_state();
        for (index, word) in [
            0x3052_4B48, // archived header magic
            1,
            HANDLE,
            OFFSET,
            LEN,
            DESTINATION,
            LEN,
            0,
        ]
        .into_iter()
        .enumerate()
        {
            state.store_word(REQUEST + index as u32 * 4, word).unwrap();
        }
        state.set_register(10, REQUEST);
        state.set_register(11, 32);
        state.set_register(12, 0);
        state.set_register(13, 0);
        state.set_register(17, 0x82ff_0001); // retired StateRead opcode

        let before = state.memory.read_bytes(DESTINATION, LEN as usize).unwrap();
        assert!(
            gate.handle_ecall(&mut state)
                .unwrap_err()
                .contains("KernelFault")
        );
        assert_eq!(
            state.memory.read_bytes(DESTINATION, LEN as usize).unwrap(),
            before
        );
    }

    /// A request the family cannot serve is refused, so a caller cannot mistake a
    /// malformed call for an empty read.
    #[test]
    fn retired_state_read_rejects_even_a_malformed_request() {
        let (mut gate, mut state) = gate_and_state();
        state.set_register(10, 0);
        state.set_register(11, 0);
        state.set_register(12, 0);
        state.set_register(13, 0);
        state.set_register(17, 0x82ff_0001); // retired StateRead opcode
        assert!(
            gate.handle_ecall(&mut state)
                .unwrap_err()
                .contains("KernelFault")
        );
    }

    /// The unified convention lets a synchronous HCALL overwrite `a0`/`a1` only.
    #[test]
    fn synchronous_hcall_preserves_every_register_but_a0_a1() {
        let (mut gate, mut state) = gate_and_state();
        let message = b"abc";
        for (offset, byte) in message.iter().enumerate() {
            state.store_byte(0x2200 + offset as u32, *byte).unwrap();
        }
        // Probes in caller-saved and callee-saved registers alike.
        for register in [5usize, 6, 9, 14, 15, 18, 31] {
            state.set_register(register, 0xA5A5_0000 | register as u32);
        }
        state.set_register(10, 0x2200);
        state.set_register(11, message.len() as u32);
        state.set_register(12, 0x2300);
        state.set_register(13, 32);
        state.set_register(17, HCALL_COMPUTE_SHA256);
        let before = state.registers;

        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Continue
        );

        assert_eq!(state.get_register(10), abi_core::HCALL_OK);
        assert_eq!(state.get_register(11), 32);
        for (register, expected) in before.iter().copied().enumerate() {
            if register == 10 || register == 11 {
                continue;
            }
            assert_eq!(
                state.get_register(register),
                expected,
                "x{register} must survive the HCALL"
            );
        }
        // FIPS 180-4 "abc" digest, first and last word.
        assert_eq!(state.load_word(0x2300).unwrap(), 0xBF1678BA);
        assert_eq!(state.load_word(0x2300 + 28).unwrap(), 0xAD1500F2);
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn dispatcher_preserves_acceptance_host_fault_class() {
        let (mut gate, mut state) = gate_and_state_with(|gate| {
            gate.register_ecall(HCALL_COMPUTE_SHA256, |_| {
                Err(crate::core::exit_status::test_support_host_fault_error(
                    "injected backend failure",
                ))
            })
            .unwrap();
        });
        state.set_register(10, 0x2200);
        state.set_register(11, 4);
        state.set_register(12, 0x2300);
        state.set_register(13, 4);
        state.set_register(17, HCALL_COMPUTE_SHA256);

        let error = gate
            .handle_ecall(&mut state)
            .expect_err("acceptance host fault must stop the VM");
        let status = crate::core::exit_status::VmExitStatus::from_error(error);
        assert_eq!(status.class, VmExitClass::HostFault);
        assert!(!status.effects_are_committable());
    }

    /// The control page holds exactly the shared ABI encoding of the record.
    #[test]
    fn trap_record_on_the_control_page_matches_the_abi_encoding() {
        let (mut gate, mut state) = gate_and_state();
        enter_user(&mut gate, &mut state);
        state.pc = 0x4200;
        state.set_register(10, 0x5300);
        state.set_register(11, 4);
        state.set_register(12, 0x5400);
        state.set_register(13, 4);
        state.set_register(17, 1);
        let user_registers = state.registers;

        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Redirect
        );

        let mut expected_gpr = user_registers;
        expected_gpr[0] = 0;
        let expected = TrapRecordV1::new(TRAP_KCALL, 0x4200, 0, expected_gpr);
        let mut written = Vec::with_capacity(TRAP_RECORD_V1_SIZE as usize);
        state
            .load_bytes(&mut written, CONTROL_PAGE, TRAP_RECORD_V1_SIZE)
            .unwrap();
        assert_eq!(written, expected.to_le_bytes().to_vec());
        assert_eq!(TrapRecordV1::from_le_bytes(&written), Some(expected));
    }

    #[test]
    fn defined_kernel_hcall_dispatches_synchronously() {
        let (mut gate, mut state) = gate_and_state_with(|gate| {
            gate.register_ecall(HCALL_COMPUTE_SHA256, |state| {
                state.set_register(10, 77);
                state.set_register(11, 4);
                Ok(EcallOutcome::Continue)
            })
            .unwrap();
        });
        let view_before = gate.private_state(&state).active_memory_view();
        let pc_before = state.pc;
        state.set_register(10, 0x2200);
        state.set_register(11, 4);
        state.set_register(12, 0x2300);
        state.set_register(13, 4);
        state.set_register(17, HCALL_COMPUTE_SHA256);

        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(gate.private_state(&state).mode(), ExecutionMode::Kernel);
        assert_eq!(gate.private_state(&state).active_memory_view(), view_before);
        assert_eq!(state.pc, pc_before);
        assert_eq!(state.get_register(10), 77);
        assert_eq!(state.get_register(11), 4);
    }

    #[test]
    fn e04_kernel_hcall_caller_requires_mode_and_host_classified_kernel_code() {
        use super::super::instruction_executor::{
            BaseInstructionExecutor, ExecutionStrategy, InstructionExecutor,
        };
        use super::super::metrics_collector::MetricsCollector;
        use std::{cell::Cell, rc::Rc};

        // Follow the production loop's prepare -> fetch -> execute sequence.
        // Identical ECALL bytes and HCALL id must not confer caller authority.
        for caller in ["kernel", "user", "unclassified-rx", "outside-kernel-range"] {
            let calls = Rc::new(Cell::new(0u32));
            let observed = Rc::clone(&calls);
            let mut executor = BaseInstructionExecutor::new(ExecutionStrategy::ComplianceFocused);
            executor
                .register_ecall(HCALL_COMPUTE_SHA256, move |state| {
                    observed.set(observed.get() + 1);
                    assert_eq!(state.private_state().unwrap().mode(), ExecutionMode::Kernel);
                    state.set_register(10, 77);
                    state.set_register(11, 4);
                    Ok(EcallOutcome::Continue)
                })
                .unwrap();
            let mut state = bootstrapped_state();
            for pc in [ENTRY_PC, 0x3000, 0x4000, 0x4100] {
                state.memory.store_word(pc, 0x0000_0073).unwrap();
            }
            executor.enable_call_gate(config(), &mut state).unwrap();
            match caller {
                "user" => {
                    write_context(&mut state, 0x4100);
                    state.set_register(10, CONTEXT_PTR);
                    state.set_register(11, CONTEXT_RECORD_V1_SIZE);
                    state.set_register(17, HCALL_CONTEXT);
                    assert_eq!(
                        executor.handle_ecall(&mut state).unwrap(),
                        EcallOutcome::Redirect
                    );
                    assert_eq!(state.private_state().unwrap().mode(), ExecutionMode::User);
                }
                "unclassified-rx" => {
                    let binding = state.memory_views.global_binding(0x3000).unwrap();
                    state.memory_views.unbind_global(0x3000, 1).unwrap();
                    state
                        .memory_views
                        .bind_global(0x3000, 1, binding.span, binding.span_page, PAGE_R | PAGE_X)
                        .unwrap();
                    state.pc = 0x3000;
                }
                "outside-kernel-range" => {
                    state
                        .memory_views
                        .clear_view_perm(USER_VIEW, 0x4000, 1)
                        .unwrap();
                    state.memory_views.mark_kernel_code(0x4000, 1).unwrap();
                    state.pc = 0x4000;
                }
                "kernel" => {}
                _ => unreachable!(),
            }
            for (register, value) in [
                (10, 0x2200),
                (11, 4),
                (12, 0x2300),
                (13, 4),
                (17, HCALL_COMPUTE_SHA256),
            ] {
                state.set_register(register, value);
            }
            let pc = state.pc;
            let gas = state.gas_left();
            let registers = state.registers;
            let before = state.memory.read_bytes(0, 0x8000).unwrap();
            let prepared = executor.prepare_instruction_fetch(&mut state);
            if matches!(caller, "unclassified-rx" | "outside-kernel-range") {
                let error = prepared.unwrap_err();
                assert!(error.contains("KernelFault"), "{caller}: {error}");
                assert_eq!(state.pc, pc);
                assert_eq!(state.gas_left(), gas);
                assert_eq!(state.registers, registers);
                assert_eq!(state.memory.read_bytes(0, 0x8000).unwrap(), before);
                assert_eq!(calls.get(), 0);
                continue;
            }
            assert_eq!(prepared.unwrap(), false);
            let (instruction, compressed) = state.fetch_instruction().unwrap();
            assert_eq!((instruction, compressed), (0x0000_0073, false));
            executor
                .execute_instruction(
                    instruction,
                    &mut state,
                    &mut MetricsCollector::new(),
                    compressed,
                )
                .unwrap();
            if caller == "user" {
                assert_eq!(calls.get(), 0);
                assert_eq!(state.pc, ENTRY_PC);
                assert_eq!(
                    state.load_word(CONTROL_PAGE).unwrap(),
                    TrapCause::UserPrivilegedEcall as u32
                );
            } else {
                assert_eq!(calls.get(), 1);
                assert_eq!(state.pc, pc + 4);
                assert_eq!((state.get_register(10), state.get_register(11)), (77, 4));
                assert!(state.gas_left() < gas);
            }
            assert_eq!(state.private_state().unwrap().mode(), ExecutionMode::Kernel);
        }
    }

    #[test]
    fn synchronous_hcall_rejects_and_restores_protected_state_mutation() {
        let (mut gate, mut state) = gate_and_state_with(|gate| {
            gate.register_ecall(HCALL_COMPUTE_SHA256, |state| {
                state.pc = 0xDEAD_BEEF;
                state.registers[5] = 0xBAD0_0005;
                state.set_register(10, 77);
                state.set_register(11, 4);
                let private = state
                    .private_state_mut()
                    .expect("test gate must have private state");
                private.install_active_memory_view(USER_VIEW);
                private.enter_user_mode();
                state.exit_code = Some(9);
                state.guest_termination = Some(VmExitClass::Completed);
                state.kernel_fail_stop =
                    Some(txplane_abi::suite::stable_v1::term::TermSummaryV1::new(
                        0,
                        txplane_abi::suite::stable_v1::term::TERM_CAUSE_INTERNAL,
                        38,
                    ));
                state.termination = Some(TransactionTerminationV1 {
                    class: VmExitClass::Completed,
                    cause: 1,
                    status: 2,
                    material_bytes: 3,
                    receipt: [4; 32],
                    gas_spent: 5,
                    reclaim_permitted: false,
                });
                Ok(EcallOutcome::Continue)
            })
            .unwrap();
        });
        state.set_register(5, 0x5005);
        state.set_register(10, 0x2200);
        state.set_register(11, 4);
        state.set_register(12, 0x2300);
        state.set_register(13, 4);
        state.set_register(17, HCALL_COMPUTE_SHA256);
        let entry_registers = state.registers;
        let entry_pc = state.pc;
        let entry_view = gate.private_state(&state).active_memory_view();

        let error = gate.handle_ecall(&mut state).unwrap_err();

        assert!(error.contains("KernelFault"), "{error}");
        assert!(error.contains("PC"), "{error}");
        assert!(error.contains("Mode/View/Gas"), "{error}");
        assert!(error.contains("kernel fail-stop summary"), "{error}");
        assert!(error.contains("termination"), "{error}");
        assert_eq!(state.registers, entry_registers);
        assert_eq!(state.pc, entry_pc);
        assert_eq!(gate.private_state(&state).mode(), ExecutionMode::Kernel);
        assert_eq!(gate.private_state(&state).active_memory_view(), entry_view);
        assert_eq!(state.exit_code, None);
        assert_eq!(state.guest_termination, None);
        assert_eq!(state.kernel_fail_stop, None);
        assert_eq!(state.termination, None);
    }

    #[test]
    fn dispatcher_freezes_after_successful_enable_only() {
        let mut gate = CallGate::unconfigured();
        assert!(!gate.dispatcher_mut().is_frozen());
        gate.register_ecall(HCALL_COMPUTE_SHA256, |_| Ok(EcallOutcome::Continue))
            .unwrap();
        // Construction-time overwrite and removal are both permitted.
        gate.register_ecall(HCALL_COMPUTE_SHA256, |_| Ok(EcallOutcome::Continue))
            .unwrap();
        assert!(
            gate.dispatcher_mut()
                .unregister(HCALL_COMPUTE_SHA256)
                .unwrap()
        );
        gate.register_ecall(HCALL_COMPUTE_SHA256, |_| Ok(EcallOutcome::Continue))
            .unwrap();

        let mut state = bootstrapped_state();
        let mut invalid = config();
        invalid.kernel_entry.abi_version = TXPLANE_ABI_V1 + 1;
        assert!(gate.enable(invalid, &mut state).is_err());
        assert!(!gate.dispatcher_mut().is_frozen());
        gate.register_ecall(HCALL_COMPUTE_SHA256, |_| Ok(EcallOutcome::Continue))
            .unwrap();

        gate.enable(config(), &mut state).unwrap();
        assert!(gate.dispatcher_mut().is_frozen());
        assert!(
            gate.register_ecall(HCALL_COMPUTE_SHA256, |_| Ok(EcallOutcome::Continue))
                .unwrap_err()
                .contains("frozen")
        );
        assert!(
            gate.dispatcher_mut()
                .register(HCALL_COMPUTE_SHA256, |_| Ok(EcallOutcome::Continue))
                .is_err()
        );
        assert!(
            gate.dispatcher_mut()
                .unregister(HCALL_COMPUTE_SHA256)
                .is_err()
        );
        assert!(gate.dispatcher_mut().contains(HCALL_COMPUTE_SHA256));
    }

    #[test]
    fn enabled_constructor_returns_a_frozen_dispatcher() {
        let mut state = bootstrapped_state();
        let mut gate = CallGate::new(config(), &mut state).unwrap();

        assert!(gate.dispatcher_mut().is_frozen());
        assert!(gate.dispatcher_mut().is_canonical_defaults());
        assert!(
            gate.register_ecall(HCALL_COMPUTE_SHA256, |_| Ok(EcallOutcome::Continue))
                .is_err()
        );
    }

    #[test]
    fn function_host_premise_is_checked_before_gate_installation() {
        for required in [false, true] {
            let mut state = bootstrapped_state();
            state.execution_profile =
                Some(super::super::module_runtime::AdmittedExecutionProfile {
                    requires_canonical_dispatcher: required,
                    suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
                    observe_limit: 20,
                    observe_cost: Default::default(),
                });
            let mut gate = CallGate::unconfigured();
            gate.dispatcher_mut()
                .unregister(HCALL_COMPUTE_SHA256)
                .unwrap();
            let result = gate.enable(config(), &mut state);
            if required {
                assert!(result.unwrap_err().contains("canonical dispatcher"));
                assert!(!gate.is_enabled());
                assert!(state.private_state().is_none());
                assert!(!gate.dispatcher_mut().is_frozen());
                // Installing a genuine default gate works. A declaration bit cannot certify the old table as the
                // default.
                let canonical = CallGate::new(config(), &mut state).unwrap();
                assert!(canonical.canonical_dispatcher_binding().is_some());
            } else {
                result.unwrap();
                assert!(gate.is_enabled());
                assert!(gate.canonical_dispatcher_binding().is_none());
            }
        }
    }

    #[test]
    fn canonical_host_binding_requires_enabled_default_instance() {
        let mut state = bootstrapped_state();
        let mut gate = CallGate::unconfigured();
        assert!(gate.canonical_dispatcher_binding().is_none());
        let mut invalid = config();
        invalid.kernel_entry.abi_version = 0;
        assert!(gate.enable(invalid, &mut state).is_err());
        assert!(gate.canonical_dispatcher_binding().is_none());
        gate.enable(config(), &mut state).unwrap();
        let binding = gate.canonical_dispatcher_binding().unwrap();
        assert!(gate.validates_dispatcher_binding(&binding.clone()));
        assert!(
            gate.dispatcher_mut()
                .unregister(HCALL_COMPUTE_SHA256)
                .is_err()
        );
        assert!(gate.validates_dispatcher_binding(&binding));

        let mut other_state = bootstrapped_state();
        let other = CallGate::new(config(), &mut other_state).unwrap();
        assert!(!other.validates_dispatcher_binding(&binding));
        // Strong token ownership survives dropping the old gate. A fresh gate
        // cannot acquire the old allocation's identity, even after re-enabling.
        gate = CallGate::unconfigured();
        assert!(!gate.validates_dispatcher_binding(&binding));
        gate.enable(config(), &mut state).unwrap();
        assert!(!gate.validates_dispatcher_binding(&binding));
        assert!(gate.canonical_dispatcher_binding().is_some());

        for id in [0, HCALL_COMPUTE_SHA256] {
            let mut custom = CallGate::unconfigured();
            custom
                .register_ecall(id, |_| Ok(EcallOutcome::Continue))
                .unwrap();
            custom.enable(config(), &mut bootstrapped_state()).unwrap();
            assert!(custom.dispatcher_mut().is_frozen());
            assert!(custom.canonical_dispatcher_binding().is_none());
            assert!(!custom.validates_dispatcher_binding(&binding));
        }
    }

    #[test]
    fn failed_context_validation_stays_in_kernel() {
        let (mut gate, mut state) = gate_and_state();
        write_context(&mut state, 0x1000); // kernel address, not user executable
        state.set_register(10, CONTEXT_PTR);
        state.set_register(11, CONTEXT_RECORD_V1_SIZE);
        state.set_register(17, HCALL_CONTEXT);

        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(gate.private_state(&state).mode(), ExecutionMode::Kernel);
        assert_eq!(
            gate.private_state(&state).active_memory_view(),
            INITIAL_VIEW
        );
        assert_eq!(state.get_register(10), HCALL_PERMISSION_DENIED);
        assert_eq!(state.get_register(11), 0);
    }

    /// Every failed structural check rejects the record,
    /// leaves KERNEL mode intact and reports a status without installing anything.
    #[test]
    fn context_rejects_every_structural_violation() {
        let cases: [(&str, fn(&mut VMState), u32); 6] = [
            (
                "wrong record length",
                |state| state.set_register(11, CONTEXT_RECORD_V1_SIZE - 4),
                HCALL_INVALID_ARGUMENT,
            ),
            (
                "a2/a3 must be zero for HCALL_CONTEXT",
                |state| state.set_register(13, 4),
                HCALL_INVALID_ARGUMENT,
            ),
            (
                "x0 must be zero",
                |state| state.store_word(CONTEXT_PTR + 8, 1).unwrap(),
                HCALL_INVALID_ARGUMENT,
            ),
            (
                "destroyed or unknown target view",
                |state| state.store_word(CONTEXT_PTR, 0x4242).unwrap(),
                HCALL_INVALID_HANDLE,
            ),
            (
                "next_pc must be instruction aligned",
                |state| state.store_word(CONTEXT_PTR + 4, 0x4102).unwrap(),
                HCALL_PERMISSION_DENIED,
            ),
            (
                "sp must be 16-byte aligned inside the slot stack",
                |state| state.store_word(CONTEXT_PTR + 8 + 2 * 4, 0x7F08).unwrap(),
                HCALL_OUT_OF_BOUNDS,
            ),
        ];

        for (label, corrupt, expected) in cases {
            let (mut gate, mut state) = gate_and_state();
            write_context(&mut state, 0x4100);
            state.set_register(10, CONTEXT_PTR);
            state.set_register(11, CONTEXT_RECORD_V1_SIZE);
            state.set_register(12, 0);
            state.set_register(13, 0);
            state.set_register(17, HCALL_CONTEXT);
            corrupt(&mut state);

            assert_eq!(
                gate.handle_ecall(&mut state).unwrap(),
                EcallOutcome::Continue,
                "{label}"
            );
            assert_eq!(state.get_register(10), expected, "{label}");
            assert_eq!(state.get_register(11), 0, "{label}");
            assert_eq!(
                gate.private_state(&state).mode(),
                ExecutionMode::Kernel,
                "{label}"
            );
            assert_eq!(
                gate.private_state(&state).active_memory_view(),
                INITIAL_VIEW,
                "{label}"
            );
        }
    }

    /// The boot view owns no slot, so it can never become a user target.
    #[test]
    fn boot_view_cannot_be_a_user_context_target() {
        let (mut gate, mut state) = gate_and_state();
        write_context_for_view(&mut state, INITIAL_VIEW, 0x4100);
        state.set_register(10, CONTEXT_PTR);
        state.set_register(11, CONTEXT_RECORD_V1_SIZE);
        state.set_register(17, HCALL_CONTEXT);

        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(state.get_register(10), HCALL_INVALID_HANDLE);
        assert_eq!(gate.private_state(&state).mode(), ExecutionMode::Kernel);
    }

    /// A view runs its own slot's code and nothing else.
    ///
    /// Each view has one owning slot, and the interpreter takes the
    /// slot-level CFI base from it. This builds the mistake a kernel could make —
    /// a view that claims slot 1 while requesting slot 0's executable page — and
    /// checks both publication and the subsequent Context request are refused.
    #[test]
    fn a_view_may_not_enter_another_slots_code() {
        let (mut gate, mut state) = gate_and_state();
        let foreign = state
            .memory_views
            .create_view(MemoryViewMetadata::user_slot(
                1,
                USER_SLOT_BASE + USER_SLOT_SPAN,
                USER_STACK_BASE + USER_SLOT_SPAN,
                USER_STACK_TOP + USER_SLOT_SPAN,
            ))
            .unwrap();
        // Foreign-slot pages are now rejected at publication, before Context.
        // Keep checking that a subsequent request cannot enter that foreign PC.
        assert_eq!(
            state
                .memory_views
                .set_view_perm(foreign, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X),
            Err(crate::core::memory_view::MemoryViewError::PermissionDenied)
        );
        assert!(
            state
                .memory_views
                .validate_user_range(foreign, 0x4100, 4, AccessKind::Execute)
                .is_err()
        );

        write_context_for_view(&mut state, foreign, 0x4100);
        state.set_register(10, CONTEXT_PTR);
        state.set_register(11, CONTEXT_RECORD_V1_SIZE);
        state.set_register(17, HCALL_CONTEXT);

        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(state.get_register(10), HCALL_PERMISSION_DENIED);
        assert_eq!(gate.private_state(&state).mode(), ExecutionMode::Kernel);
    }

    /// A destroyed view id must not resolve, even for the currently mapped pages.
    #[test]
    fn destroyed_view_cannot_be_a_user_context_target() {
        let (mut gate, mut state) = gate_and_state();
        let doomed = state.memory_views.create_slot_view(3).unwrap();
        state.memory_views.destroy_view(doomed).unwrap();
        write_context_for_view(&mut state, doomed, 0x4100);
        state.set_register(10, CONTEXT_PTR);
        state.set_register(11, CONTEXT_RECORD_V1_SIZE);
        state.set_register(17, HCALL_CONTEXT);

        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(state.get_register(10), HCALL_INVALID_HANDLE);
    }

    /// `sp == stack_top` is legal: a fresh slot has not pushed a frame yet.
    #[test]
    fn fresh_slot_may_enter_with_sp_at_stack_top() {
        let (mut gate, mut state) = gate_and_state();
        write_context(&mut state, 0x4100);
        state
            .store_word(CONTEXT_PTR + 8 + 2 * 4, USER_STACK_TOP)
            .unwrap();
        state.set_register(10, CONTEXT_PTR);
        state.set_register(11, CONTEXT_RECORD_V1_SIZE);
        state.set_register(17, HCALL_CONTEXT);

        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Redirect
        );
        assert_eq!(gate.private_state(&state).mode(), ExecutionMode::User);
        assert_eq!(state.get_register(2), USER_STACK_TOP);
    }

    /// The record must be installed verbatim: no register may leak from the
    /// kernel context into the new slot.
    #[test]
    fn context_install_leaves_no_previous_register_residue() {
        let (mut gate, mut state) = gate_and_state();
        for register in 1..32usize {
            state.set_register(register, 0x5A5A_0000 | register as u32);
        }
        write_context(&mut state, 0x4100);
        state.set_register(10, CONTEXT_PTR);
        state.set_register(11, CONTEXT_RECORD_V1_SIZE);
        // HCALL_CONTEXT carries no response buffer.
        state.set_register(12, 0);
        state.set_register(13, 0);
        state.set_register(17, HCALL_CONTEXT);

        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Redirect
        );
        assert_eq!(state.get_register(0), 0);
        assert_eq!(state.get_register(2), USER_SP);
        for register in 1..32usize {
            if register == 2 {
                continue;
            }
            assert_eq!(
                state.get_register(register),
                register as u32 + 100,
                "x{register} must come from the ContextRecord"
            );
        }
    }

    #[test]
    fn physical_exception_enters_kernel_without_switching_view() {
        let (mut gate, mut state) = gate_and_state();
        let target_view = USER_VIEW;
        write_context_for_view(&mut state, target_view, 0x4100);
        state.set_register(10, CONTEXT_PTR);
        state.set_register(11, CONTEXT_RECORD_V1_SIZE);
        state.set_register(17, HCALL_CONTEXT);
        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Redirect
        );
        assert_eq!(gate.private_state(&state).active_memory_view(), target_view);

        assert_eq!(
            gate.handle_physical_exception(&mut state, TrapCause::IllegalInstruction, 0xDEAD_BEEF)
                .unwrap(),
            EcallOutcome::Redirect
        );
        assert_eq!(gate.private_state(&state).mode(), ExecutionMode::Kernel);
        assert_eq!(gate.private_state(&state).active_memory_view(), target_view);
        assert_eq!(state.pc, ENTRY_PC);
        assert_eq!(
            state.load_word(CONTROL_PAGE).unwrap(),
            TrapCause::IllegalInstruction as u32
        );
    }

    #[test]
    fn kernel_fetch_rejects_unclassified_rx_inside_kernel_range() {
        let (mut gate, mut state) = gate_and_state();
        let binding = state
            .memory_views
            .global_binding(0x3000)
            .expect("kernel stack page binding");
        state.memory_views.unbind_global(0x3000, 1).unwrap();
        state
            .memory_views
            .bind_global(0x3000, 1, binding.span, binding.span_page, PAGE_R | PAGE_X)
            .unwrap();
        state.pc = 0x3000;

        assert!(
            state.fetch_instruction().is_err(),
            "VMState fetch must reject an RX page that the host did not classify as kernel code"
        );
        let error = gate.prepare_instruction_fetch(&mut state).unwrap_err();
        assert!(error.contains("KernelFault"), "{error}");
        assert_eq!(state.pc, 0x3000);
    }

    #[test]
    fn kernel_fetch_rejects_classified_code_outside_kernel_range() {
        let (mut gate, mut state) = gate_and_state();
        state
            .memory_views
            .clear_view_perm(USER_VIEW, 0x4000, 1)
            .unwrap();
        state.memory_views.mark_kernel_code(0x4000, 1).unwrap();
        state.pc = 0x4000;

        assert!(
            state.fetch_instruction().is_ok(),
            "the page class alone is valid; CallGate must enforce the configured range"
        );
        let error = gate.prepare_instruction_fetch(&mut state).unwrap_err();
        assert!(error.contains("KernelFault"), "{error}");
        assert_eq!(state.pc, 0x4000);
    }

    #[test]
    fn cached_pc_interval_matches_page_and_confinement_boundaries() {
        let (mut gate, _) = gate_and_state();
        for range in [
            MemoryRange::new(0x1003, 0x1011),
            MemoryRange::new(0x0ffb, 0x2002),
            MemoryRange::new(0xffff_f003, u32::MAX),
        ] {
            gate.config.kernel_range = range;
            gate.nested_service_range = Some(range);
            for mode in [ExecutionMode::Kernel, ExecutionMode::User] {
                for nested in [false, true] {
                    for seed in [range.start, range.end - 1] {
                        let interval = gate.fetch_pc_interval(mode, nested, seed);
                        let page_start = seed & !(abi_core::PAGE_SIZE - 1);
                        for offset in 0..abi_core::PAGE_SIZE {
                            let pc = page_start + offset;
                            let expected = pc & 3 == 0
                                && match mode {
                                    ExecutionMode::Kernel => range.contains_range(pc, 4),
                                    ExecutionMode::User => !nested || range.contains_range(pc, 1),
                                };
                            let actual = pc & 3 == 0
                                && interval
                                    .is_some_and(|(start, span)| pc.wrapping_sub(start) <= span);
                            assert_eq!(actual, expected, "{mode:?} nested={nested} pc={pc:#x}");
                        }
                        for pc in [
                            page_start.wrapping_sub(4),
                            page_start.wrapping_add(abi_core::PAGE_SIZE),
                        ] {
                            assert!(
                                !interval
                                    .is_some_and(|(start, span)| pc.wrapping_sub(start) <= span)
                            );
                        }
                    }
                }
            }
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn sequential_host_fetch_len_matches_existing_pc_predicates() {
        let (mut gate, mut state) = gate_and_state();
        let cases = [
            (ExecutionMode::User, false, 0x4000, None, 16),
            (ExecutionMode::User, false, 0x4ff8, None, 2),
            (ExecutionMode::User, false, 0xffff_fffc, None, 1),
            (ExecutionMode::User, false, 0x4001, None, 0),
            (
                ExecutionMode::User,
                true,
                0x4100,
                Some(MemoryRange::new(0x4100, 0x410d)),
                4,
            ),
            (
                ExecutionMode::User,
                true,
                0x4110,
                Some(MemoryRange::new(0x4100, 0x410d)),
                0,
            ),
            (
                ExecutionMode::Kernel,
                false,
                0x1000,
                Some(MemoryRange::new(0x1000, 0x1012)),
                4,
            ),
            (
                ExecutionMode::Kernel,
                false,
                0x1ffc,
                Some(MemoryRange::new(0x1000, 0x2000)),
                1,
            ),
            (
                ExecutionMode::Kernel,
                false,
                0xffff_fffc,
                Some(MemoryRange::new(0xffff_f000, u32::MAX)),
                0,
            ),
        ];
        for (mode, nested, pc, range, expected_len) in cases {
            let private = state.private_state_mut().unwrap();
            match mode {
                ExecutionMode::User => private.enter_user_mode(),
                ExecutionMode::Kernel => private.enter_kernel_mode(),
            }
            private.set_nested_service_active(nested);
            gate.nested_service_range = if nested { range } else { None };
            if mode == ExecutionMode::Kernel {
                gate.config.kernel_range = range.unwrap();
            }
            state.pc = pc;
            let len = gate.sequential_host_fetch_len(&state);
            assert_eq!(len, expected_len, "{mode:?} nested={nested} pc={pc:#x}");
            let mut predicate_len = 0;
            for index in 0..16u32 {
                let Some(next_pc) = pc.checked_add(index * abi_core::ISA_INSTRUCTION_SIZE) else {
                    break;
                };
                let valid = if index == 0 {
                    gate.host_fetch_preflight_is_valid(&state)
                } else {
                    gate.host_fetch_pc_preflight_is_valid(&state, next_pc)
                };
                if !valid {
                    break;
                }
                predicate_len += 1;
            }
            assert_eq!(len, predicate_len, "predicate mismatch at {pc:#x}");
        }
        assert_eq!(
            CallGate::unconfigured().sequential_host_fetch_len(&state),
            0
        );
    }

    #[test]
    fn fetch_cache_keeps_all_kernel_instruction_bytes_inside_envelope() {
        let (mut gate, mut state) = gate_and_state();
        gate.config.kernel_range = MemoryRange::new(0x1004, 0x1012);
        state.pc = 0x1004;
        assert!(!gate.prepare_instruction_fetch(&mut state).unwrap());
        for pc in [0x1004, 0x1008, 0x100c] {
            state.pc = pc;
            assert!(gate.validated_fetch_physical(&state).is_some());
        }
        for pc in [0x1000, 0x1005, 0x1010, 0x2004] {
            state.pc = pc;
            assert!(gate.validated_fetch_physical(&state).is_none());
        }
        state.pc = 0x1010;
        assert!(
            gate.prepare_instruction_fetch(&mut state)
                .unwrap_err()
                .contains("KernelFault")
        );
    }

    #[test]
    fn fetch_cache_revalidates_after_user_execute_permission_revoke() {
        let (mut gate, mut state) = gate_and_state();
        enter_user(&mut gate, &mut state);

        assert!(!gate.prepare_instruction_fetch(&mut state).unwrap());
        assert!(gate.validated_fetch_physical(&state).is_some());
        let execution_epoch = state.memory_views.current_execution_epoch();
        let access_revision = state.memory_views.access_revision();

        // An unchanged clone carries the same authority, even if the table
        // moves. A same-page taken jump must reuse the existing Software proof.
        state.memory_views = state.memory_views.clone();
        assert_eq!(state.memory_views.access_revision(), access_revision);
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        #[cfg(not(feature = "jump-target-counts"))]
        crate::core::memory_view::MemoryViewTable::take_logical_view_lookups_for_test();
        assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x4000));
        assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x4ffc));
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        #[cfg(not(feature = "jump-target-counts"))]
        assert_eq!(
            crate::core::memory_view::MemoryViewTable::take_logical_view_lookups_for_test(),
            0,
            "same-page Software jumps must not repeat the logical view lookup"
        );
        assert!(!prepare_user_jump_target_for_test(
            &mut gate, &state, 0x4102
        ));
        assert!(!prepare_user_jump_target_for_test(
            &mut gate, &state, 0x5000
        ));

        // A different active view cannot consume the prior view's proof.
        state.private_state_mut().unwrap().active_memory_view = INITIAL_VIEW;
        assert!(!prepare_user_jump_target_for_test(
            &mut gate, &state, 0x4104
        ));
        state.private_state_mut().unwrap().active_memory_view = USER_VIEW;
        assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x4104));
        state
            .memory_views
            .clear_view_perm(USER_VIEW, 0x4000, 1)
            .unwrap();

        assert_eq!(
            state.memory_views.current_execution_epoch(),
            execution_epoch
        );
        assert_ne!(state.memory_views.access_revision(), access_revision);
        assert!(
            gate.validated_fetch_physical(&state).is_none(),
            "the cached USER fetch must not survive an execute-permission revoke"
        );
        assert!(!prepare_user_jump_target_for_test(
            &mut gate, &state, 0x4104
        ));

        // A replacement table may reuse the same view id and execution epoch,
        // but its distinct access revision must reject the old proof too.
        let mut replacement = bootstrapped_state().memory_views;
        replacement.clear_view_perm(USER_VIEW, 0x4000, 1).unwrap();
        assert_eq!(replacement.current_execution_epoch(), execution_epoch);
        assert_ne!(replacement.access_revision(), access_revision);
        state.memory_views = replacement;
        assert!(!prepare_user_jump_target_for_test(
            &mut gate, &state, 0x4104
        ));
    }

    #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
    #[cfg(not(feature = "jump-target-counts"))]
    mod jump_target_reuse {
        use super::*;
        use crate::core::memory_view::MemoryViewTable;

        fn map_code_page(state: &mut VMState, virtual_page: u32, physical_page: u32) {
            state
                .memory_views
                .clear_view_perm(USER_VIEW, virtual_page, 1)
                .unwrap();
            state.memory_views.unbind_global(virtual_page, 1).unwrap();
            let span = state
                .memory_views
                .adopt_backend_span(physical_page, 1)
                .unwrap();
            state
                .memory_views
                .bind_global(virtual_page, 1, span, 0, PAGE_R | PAGE_X)
                .unwrap();
            state
                .memory_views
                .set_view_perm(USER_VIEW, virtual_page, 1, PAGE_U | PAGE_R | PAGE_X)
                .unwrap();
        }

        fn prepare_at(gate: &mut CallGate, state: &mut VMState, pc: u32, physical: u32) {
            state.pc = pc;
            let prepared = gate
                .prepare_software_instruction_fetch_active(state)
                .unwrap()
                .expect("an executable USER page must produce a prepared fetch");
            assert_eq!(prepared.physical_for(state).unwrap(), physical);
            assert_eq!(gate.validated_fetch_physical(state), Some(physical));
        }

        #[cfg(feature = "e07-execution-boundaries")]
        fn warm_two_pages(gate: &mut CallGate, state: &mut VMState) {
            prepare_at(gate, state, 0x4100, 0x4100);
            prepare_at(gate, state, 0x7004, 4);
            assert_eq!(gate.fetch_cache.unwrap().pc_start, 0x7000);
            assert_eq!(gate.previous_user_fetch.unwrap().pc_start, 0x4000);
        }

        #[test]
        fn hit_reuses_authorization_without_state_or_cache_mutation() {
            let (mut gate, mut state) = gate_and_state();
            enter_user(&mut gate, &mut state);
            assert!(!gate.prepare_instruction_fetch(&mut state).unwrap());
            let cache = gate.fetch_cache;
            let private = *state.private_state().unwrap();
            let registers = state.registers;
            let pc = state.pc;
            MemoryViewTable::take_logical_view_lookups_for_test();
            assert!(prepare_user_jump_target_for_test(&mut gate, &state, pc + 4));
            assert_eq!(MemoryViewTable::take_logical_view_lookups_for_test(), 0);
            assert_eq!(gate.fetch_cache, cache);
            assert_eq!(state.private_state(), Some(&private));
            assert_eq!(state.registers, registers);
            assert_eq!(state.pc, pc);
            for target in [pc + 2, u32::MAX, 0x5000] {
                assert!(!prepare_user_jump_target_for_test(
                    &mut gate, &state, target
                ));
                assert_eq!(gate.fetch_cache, cache);
            }

            map_code_page(&mut state, 0x7000, 0);
            assert!(!gate.prepare_instruction_fetch(&mut state).unwrap());
            let first = gate.fetch_cache;
            assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x7004));
            let second = gate.fetch_cache;
            assert_eq!(gate.previous_user_fetch, first);
            MemoryViewTable::take_logical_view_lookups_for_test();
            assert!(prepare_user_jump_target_for_test(&mut gate, &state, pc + 4));
            assert_eq!(MemoryViewTable::take_logical_view_lookups_for_test(), 0);
            assert_eq!(gate.fetch_cache, first);
            assert_eq!(gate.previous_user_fetch, second);
            assert_eq!(state.private_state(), Some(&private));
            assert_eq!(state.registers, registers);
            assert_eq!(state.pc, pc);
            for target in [pc + 2, u32::MAX, 0x5000] {
                assert!(!prepare_user_jump_target_for_test(
                    &mut gate, &state, target
                ));
                assert_eq!(gate.fetch_cache, first);
                assert_eq!(gate.previous_user_fetch, second);
            }
            state.private_state_mut().unwrap().enter_kernel_mode();
            assert!(!prepare_user_jump_target_for_test(&mut gate, &state, pc));
            assert!(!prepare_user_jump_target_for_test(
                &mut gate, &state, 0x7004
            ));
            // Neither cached USER page grants privileged fetch authority.
            for target in [pc, 0x7004] {
                state.pc = target;
                assert!(
                    gate.prepare_software_instruction_fetch_active(&mut state)
                        .unwrap_err()
                        .contains("KernelFault")
                );
            }
        }

        #[test]
        fn stale_cache_identity_range_and_overflow_fall_back_to_translation() {
            let (mut gate, mut state) = gate_and_state();
            enter_user(&mut gate, &mut state);
            map_code_page(&mut state, 0x7000, 0);
            assert!(!gate.prepare_instruction_fetch(&mut state).unwrap());
            let original = gate.fetch_cache.unwrap();
            assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x7004));
            let other_page = gate.fetch_cache.unwrap();
            for secondary in [false, true] {
                for field in 0..8 {
                    let mut stale = Some(original);
                    let cache = stale.as_mut().unwrap();
                    match field {
                        0 => cache.mode = ExecutionMode::Kernel,
                        1 => cache.view_id += 1,
                        2 => cache.execution_epoch += 1,
                        3 => cache.access_revision += 1,
                        4 => cache.nested_service_active = !cache.nested_service_active,
                        5 => cache.pc_start += abi_core::PAGE_SIZE,
                        6 => cache.physical_base = u32::MAX,
                        _ => stale = None,
                    }
                    gate.fetch_cache = if secondary { Some(other_page) } else { stale };
                    gate.previous_user_fetch = if secondary { stale } else { None };
                    MemoryViewTable::take_logical_view_lookups_for_test();
                    assert!(prepare_user_jump_target_for_test(
                        &mut gate,
                        &state,
                        state.pc + 4
                    ));
                    assert!(MemoryViewTable::take_logical_view_lookups_for_test() > 0);
                    assert_eq!(gate.fetch_cache, Some(original));

                    if secondary {
                        // The sequential-fetch consumer must reject the same
                        // stale proof, not just the taken-jump validator.
                        gate.fetch_cache = Some(other_page);
                        gate.previous_user_fetch = stale;
                        let pc = state.pc;
                        MemoryViewTable::take_logical_view_lookups_for_test();
                        prepare_at(&mut gate, &mut state, pc + 4, pc + 4);
                        assert!(MemoryViewTable::take_logical_view_lookups_for_test() > 0);
                        assert_eq!(gate.fetch_cache, Some(original));
                        state.pc = pc;
                    }
                }
            }
        }

        #[test]
        fn actual_revoke_and_same_va_rebind_never_reuse_old_authority() {
            for secondary in [false, true] {
                let (mut gate, mut state) = gate_and_state();
                enter_user(&mut gate, &mut state);
                map_code_page(&mut state, 0x7000, 0);
                assert!(!gate.prepare_instruction_fetch(&mut state).unwrap());
                let old = gate.fetch_cache.unwrap();
                if secondary {
                    assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x7004));
                    assert_eq!(gate.previous_user_fetch, Some(old));
                }
                state
                    .memory_views
                    .clear_view_perm(USER_VIEW, 0x4000, 1)
                    .unwrap();
                MemoryViewTable::take_logical_view_lookups_for_test();
                assert!(!prepare_user_jump_target_for_test(
                    &mut gate,
                    &state,
                    state.pc + 4
                ));
                assert!(MemoryViewTable::take_logical_view_lookups_for_test() > 0);
                state.memory_views.unbind_global(0x4000, 1).unwrap();
                let span = state.memory_views.adopt_backend_span(0, 1).unwrap();
                state
                    .memory_views
                    .bind_global(0x4000, 1, span, 0, PAGE_R | PAGE_X)
                    .unwrap();
                state
                    .memory_views
                    .set_view_perm(USER_VIEW, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
                    .unwrap();
                MemoryViewTable::take_logical_view_lookups_for_test();
                assert!(prepare_user_jump_target_for_test(
                    &mut gate,
                    &state,
                    state.pc + 4
                ));
                assert!(MemoryViewTable::take_logical_view_lookups_for_test() > 0);
                assert_ne!(
                    gate.fetch_cache.unwrap().access_revision,
                    old.access_revision
                );
                assert_eq!(gate.fetch_cache.unwrap().physical_base, 0);
                state.pc += 4;
                assert_eq!(
                    gate.validated_fetch_physical(&state),
                    Some(state.pc % abi_core::PAGE_SIZE)
                );
                let pc = state.pc;
                prepare_at(&mut gate, &mut state, pc, pc % abi_core::PAGE_SIZE);

                // Replacing a table can preserve its view id and epoch, but
                // cannot import either old page's execute authority.
                assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x7004));
                let epoch = state.memory_views.current_execution_epoch();
                let revision = state.memory_views.access_revision();
                let mut replacement = bootstrapped_state().memory_views;
                replacement.clear_view_perm(USER_VIEW, 0x4000, 1).unwrap();
                assert_eq!(replacement.current_execution_epoch(), epoch);
                assert_ne!(replacement.access_revision(), revision);
                state.memory_views = replacement;
                for target in [0x4104, 0x7004] {
                    assert!(!prepare_user_jump_target_for_test(
                        &mut gate, &state, target
                    ));
                }
            }
        }

        #[test]
        fn cross_page_miss_fills_new_authority_and_return_revalidates() {
            let (mut gate, mut state) = gate_and_state();
            enter_user(&mut gate, &mut state);
            map_code_page(&mut state, 0x7000, 0);
            map_code_page(&mut state, 0x6000, 0);
            assert!(!gate.prepare_instruction_fetch(&mut state).unwrap());
            MemoryViewTable::take_logical_view_lookups_for_test();
            assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x7004));
            assert!(MemoryViewTable::take_logical_view_lookups_for_test() > 0);
            assert_eq!(gate.fetch_cache.unwrap().pc_start, 0x7000);
            assert_eq!(gate.fetch_cache.unwrap().physical_base, 0);
            assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x7008));
            assert_eq!(MemoryViewTable::take_logical_view_lookups_for_test(), 0);
            assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x4104));
            assert_eq!(MemoryViewTable::take_logical_view_lookups_for_test(), 0);
            assert_eq!(gate.fetch_cache.unwrap().physical_base, 0x4000);
            for _ in 0..4 {
                for (pc, physical) in [
                    (0x4104, 0x4104),
                    (0x7004, 4),
                    (0x4ffc, 0x4ffc),
                    (0x7ffc, 0xffc),
                ] {
                    prepare_at(&mut gate, &mut state, pc, physical);
                    assert_eq!(MemoryViewTable::take_logical_view_lookups_for_test(), 0);
                }
            }

            // A third page evicts the older page; returning to it must perform
            // a new authoritative translation rather than grow an unbounded cache.
            prepare_at(&mut gate, &mut state, 0x6004, 4);
            assert!(MemoryViewTable::take_logical_view_lookups_for_test() > 0);
            prepare_at(&mut gate, &mut state, 0x4104, 0x4104);
            assert!(MemoryViewTable::take_logical_view_lookups_for_test() > 0);
            state
                .memory_views
                .clear_view_perm(USER_VIEW, 0x4000, 1)
                .unwrap();
            assert!(!prepare_user_jump_target_for_test(
                &mut gate, &state, 0x4104
            ));
            state
                .memory_views
                .set_view_perm(USER_VIEW, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
                .unwrap();
            MemoryViewTable::take_logical_view_lookups_for_test();
            prepare_at(&mut gate, &mut state, 0x4104, 0x4104);
            assert!(MemoryViewTable::take_logical_view_lookups_for_test() > 0);

            // Exercise a real sequential page boundary and its loop backedge,
            // without relying on prepare_user_jump_target to seed each fetch.
            let (mut gate, mut state) = gate_and_state();
            enter_user(&mut gate, &mut state);
            map_code_page(&mut state, 0x5000, 0);
            MemoryViewTable::take_logical_view_lookups_for_test();
            prepare_at(&mut gate, &mut state, 0x4ffc, 0x4ffc);
            assert!(MemoryViewTable::take_logical_view_lookups_for_test() > 0);
            prepare_at(&mut gate, &mut state, 0x5000, 0);
            assert!(MemoryViewTable::take_logical_view_lookups_for_test() > 0);
            for _ in 0..4 {
                for (pc, physical) in [(0x4100, 0x4100), (0x4ffc, 0x4ffc), (0x5000, 0)] {
                    prepare_at(&mut gate, &mut state, pc, physical);
                    assert_eq!(MemoryViewTable::take_logical_view_lookups_for_test(), 0);
                }
            }
        }

        #[test]
        fn actual_epoch_and_active_view_changes_require_fresh_translation() {
            let (mut gate, mut state) = gate_and_state();
            enter_user(&mut gate, &mut state);
            map_code_page(&mut state, 0x7000, 0);
            assert!(!gate.prepare_instruction_fetch(&mut state).unwrap());
            let epoch = gate.fetch_cache.unwrap().execution_epoch;
            assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x7004));
            let next = new_user_view(&mut state);
            assert_ne!(state.memory_views.current_execution_epoch(), epoch);
            MemoryViewTable::take_logical_view_lookups_for_test();
            assert!(prepare_user_jump_target_for_test(
                &mut gate,
                &state,
                state.pc + 4
            ));
            assert!(MemoryViewTable::take_logical_view_lookups_for_test() > 0);
            assert_eq!(
                gate.fetch_cache.unwrap().execution_epoch,
                state.memory_views.current_execution_epoch()
            );
            assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x7004));
            assert!(MemoryViewTable::take_logical_view_lookups_for_test() > 0);
            state
                .private_state_mut()
                .unwrap()
                .install_active_memory_view(next);
            assert!(!prepare_user_jump_target_for_test(
                &mut gate,
                &state,
                state.pc + 4
            ));
            assert!(!prepare_user_jump_target_for_test(
                &mut gate, &state, 0x7004
            ));
            // The second executable page must be projected separately: the
            // ordinary fixture's full-window helper requests RW on that page.
            state
                .memory_views
                .set_view_perm(next, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
                .unwrap();
            state
                .memory_views
                .set_view_perm(next, 0x5000, 2, PAGE_U | PAGE_R | PAGE_W)
                .unwrap();
            state
                .memory_views
                .set_view_perm(next, 0x7000, 1, PAGE_U | PAGE_R | PAGE_X)
                .unwrap();
            MemoryViewTable::take_logical_view_lookups_for_test();
            assert!(prepare_user_jump_target_for_test(
                &mut gate,
                &state,
                state.pc + 4
            ));
            assert!(MemoryViewTable::take_logical_view_lookups_for_test() > 0);
            assert_eq!(gate.fetch_cache.unwrap().view_id, next);
            assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x7004));
            assert!(MemoryViewTable::take_logical_view_lookups_for_test() > 0);
            MemoryViewTable::take_logical_view_lookups_for_test();
            prepare_at(&mut gate, &mut state, 0x4104, 0x4104);
            prepare_at(&mut gate, &mut state, 0x7004, 4);
            assert_eq!(MemoryViewTable::take_logical_view_lookups_for_test(), 0);
        }

        #[test]
        fn nested_service_boundary_precedes_same_page_cache_hit() {
            let (mut gate, mut state) = gate_and_state();
            enter_user(&mut gate, &mut state);
            map_code_page(&mut state, 0x7000, 0);
            assert!(!gate.prepare_instruction_fetch(&mut state).unwrap());
            let ordinary_first = gate.fetch_cache;
            assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x7004));
            let ordinary_second = gate.fetch_cache;
            assert_eq!(gate.previous_user_fetch, ordinary_first);
            gate.configure_nested_service_range(MemoryRange::new(0x4100, 0x4110))
                .unwrap();
            assert!(gate.fetch_cache.is_none());
            assert!(gate.previous_user_fetch.is_none());
            state
                .private_state_mut()
                .unwrap()
                .set_nested_service_active(true);
            // Even an old ordinary USER entry restored into the spare slot
            // cannot authorize nested service execution or widen confinement.
            gate.previous_user_fetch = ordinary_first;
            MemoryViewTable::take_logical_view_lookups_for_test();
            assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x410c));
            assert!(MemoryViewTable::take_logical_view_lookups_for_test() > 0);
            assert_eq!(gate.fetch_cache.unwrap().pc_span, 15);
            gate.previous_user_fetch = ordinary_second;
            for target in [0x40fc, 0x4110, 0x410e, 0x7004] {
                assert!(!prepare_user_jump_target_for_test(
                    &mut gate, &state, target
                ));
            }
            // Changing confinement cannot let an older same-page interval win.
            gate.nested_service_range = Some(MemoryRange::new(0x4100, 0x4108));
            assert!(!prepare_user_jump_target_for_test(
                &mut gate, &state, 0x410c
            ));

            // Two pages inside one legitimate service range still use the
            // original one-page path; ordinary USER reuse must stay disabled.
            gate.configure_nested_service_range(MemoryRange::new(0x4000, 0x8000))
                .unwrap();
            prepare_at(&mut gate, &mut state, 0x4104, 0x4104);
            prepare_at(&mut gate, &mut state, 0x7004, 4);
            MemoryViewTable::take_logical_view_lookups_for_test();
            prepare_at(&mut gate, &mut state, 0x4104, 0x4104);
            assert!(MemoryViewTable::take_logical_view_lookups_for_test() > 0);
            assert!(gate.previous_user_fetch.is_none());
        }

        #[cfg(feature = "e07-execution-boundaries")]
        #[test]
        fn user_execution_session_boundaries_clear_both_fetch_entries() {
            let (mut canonical, mut canonical_state) = gate_and_state();
            enter_user(&mut canonical, &mut canonical_state);
            map_code_page(&mut canonical_state, 0x7000, 0);
            warm_two_pages(&mut canonical, &mut canonical_state);
            let (mut execution, mut execution_state) = gate_and_state();
            enter_user(&mut execution, &mut execution_state);
            map_code_page(&mut execution_state, 0x7000, 0);
            warm_two_pages(&mut execution, &mut execution_state);

            execution.bind_user_execution_session(&canonical).unwrap();
            assert!(execution.fetch_cache.is_none());
            assert!(execution.previous_user_fetch.is_none());
            warm_two_pages(&mut execution, &mut execution_state);
            execution.release_user_execution_session().unwrap();
            assert!(!execution.is_enabled());
            assert!(execution.fetch_cache.is_none());
            assert!(execution.previous_user_fetch.is_none());

            execution.bind_user_execution_session(&canonical).unwrap();
            warm_two_pages(&mut execution, &mut execution_state);
            canonical.return_user_execution_session(&mut execution);
            assert!(canonical.fetch_cache.is_none());
            assert!(canonical.previous_user_fetch.is_none());
            assert!(execution.fetch_cache.is_none());
            assert!(execution.previous_user_fetch.is_none());
        }
    }

    #[cfg(feature = "jump-target-counts")]
    #[test]
    fn jump_shadow_probe_rejects_stale_identity_and_never_authorizes() {
        use super::super::jump_target_diagnostics::Probe;
        let (mut gate, mut state) = gate_and_state();
        enter_user(&mut gate, &mut state);
        let target = state.pc + 4;
        assert_eq!(
            gate.diagnostic_jump_cache_probe(&state, target),
            Probe::Absent
        );
        assert!(!gate.prepare_instruction_fetch(&mut state).unwrap());
        let physical = state
            .memory_views
            .translate_user_one(USER_VIEW, target, 4, AccessKind::Execute)
            .unwrap();
        let original = gate.fetch_cache.unwrap();
        assert_eq!(
            gate.diagnostic_jump_cache_probe(&state, target),
            Probe::Hit(physical)
        );
        assert_eq!(
            gate.diagnostic_jump_cache_probe(&state, target + 4096),
            Probe::Range
        );
        assert_eq!(
            gate.diagnostic_jump_cache_probe(&state, target + 2),
            Probe::Identity
        );
        for field in 0..5 {
            gate.fetch_cache = Some(original);
            let cache = gate.fetch_cache.as_mut().unwrap();
            match field {
                0 => cache.mode = ExecutionMode::Kernel,
                1 => cache.view_id += 1,
                2 => cache.execution_epoch += 1,
                3 => cache.access_revision += 1,
                _ => cache.nested_service_active = !cache.nested_service_active,
            }
            assert_eq!(
                gate.diagnostic_jump_cache_probe(&state, target),
                Probe::Identity
            );
        }
        gate.fetch_cache = Some(original);
        state
            .memory_views
            .clear_view_perm(USER_VIEW, target & !4095, 1)
            .unwrap();
        assert_eq!(
            gate.diagnostic_jump_cache_probe(&state, target),
            Probe::Identity
        );
        assert!(
            state
                .memory_views
                .translate_user_one(USER_VIEW, target, 4, AccessKind::Execute)
                .is_err()
        );
    }

    #[cfg(feature = "jump-target-counts")]
    #[test]
    fn jump_shadow_probe_keeps_nested_service_subpage_boundary() {
        use super::super::jump_target_diagnostics::Probe;
        let (mut gate, mut state) = gate_and_state();
        enter_user(&mut gate, &mut state);
        gate.configure_nested_service_range(MemoryRange::new(0x4100, 0x4110))
            .unwrap();
        state
            .private_state_mut()
            .unwrap()
            .set_nested_service_active(true);
        state.pc = 0x4100;
        assert!(!gate.prepare_instruction_fetch(&mut state).unwrap());
        assert!(matches!(
            gate.diagnostic_jump_cache_probe(&state, 0x410c),
            Probe::Hit(_)
        ));
        assert_eq!(
            gate.diagnostic_jump_cache_probe(&state, 0x4110),
            Probe::Range
        );
        assert_eq!(state.pc, 0x4100);
    }

    #[test]
    fn cached_fetch_physical_base_matches_translation_across_page() {
        for user in [false, true] {
            let (mut gate, mut state) = gate_and_state();
            if user {
                enter_user(&mut gate, &mut state);
            }
            let page_start = state.pc & !(abi_core::PAGE_SIZE - 1);
            for offset in (0..abi_core::PAGE_SIZE).step_by(4) {
                state.pc = page_start + offset;
                let expected = if user {
                    state.memory_views.translate_user_one(
                        USER_VIEW,
                        state.pc,
                        4,
                        AccessKind::Execute,
                    )
                } else {
                    state.memory_views.translate_kernel_code_one(state.pc, 4)
                }
                .unwrap();
                let prepared = gate
                    .prepare_software_instruction_fetch_active(&mut state)
                    .unwrap()
                    .unwrap();
                assert_eq!(prepared.physical_for(&state).unwrap(), expected);
                assert_eq!(gate.validated_fetch_physical(&state), Some(expected));
                assert_eq!(
                    prepare_user_jump_target_for_test(&mut gate, &state, state.pc),
                    user
                );
            }
        }
    }

    #[test]
    fn prepared_software_fetch_is_bound_to_pc_and_access_revision() {
        let (mut gate, mut state) = gate_and_state();
        enter_user(&mut gate, &mut state);

        let prepared = gate
            .prepare_software_instruction_fetch_active(&mut state)
            .unwrap()
            .expect("USER fetch should produce Software-MMU evidence");
        assert_eq!(
            prepared.physical_for(&state).unwrap(),
            gate.validated_fetch_physical(&state).unwrap()
        );

        state.pc = state.pc.wrapping_add(4);
        assert!(prepared.physical_for(&state).is_err());

        state.pc = 0x4000;
        let stale_generation = gate
            .prepare_software_instruction_fetch_active(&mut state)
            .unwrap()
            .expect("replacement USER fetch should be authorized");
        state
            .memory_views
            .clear_view_perm(USER_VIEW, 0x4000, 1)
            .unwrap();
        assert!(stale_generation.physical_for(&state).is_err());
    }

    #[test]
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn bound_user_cfi_reuses_slot_base_but_keeps_nested_range_dynamic() {
        let (mut gate, mut state) = gate_and_state();
        enter_user(&mut gate, &mut state);

        assert!(!gate.bound_user_jump_leaves_slot(&state, 0x4100, Some(0x4000)));
        assert!(gate.bound_user_jump_leaves_slot(&state, 0x1000, Some(0x4000)));
        assert_eq!(
            gate.bound_user_jump_leaves_slot(&state, 0x1000, None),
            gate.user_jump_leaves_slot(&state, 0x1000)
        );

        gate.configure_nested_service_range(MemoryRange::new(0x4100, 0x4110))
            .unwrap();
        state
            .private_state_mut()
            .unwrap()
            .set_nested_service_active(true);
        assert!(!gate.bound_user_jump_leaves_slot(&state, 0x4104, Some(0x4000)));
        assert!(gate.bound_user_jump_leaves_slot(&state, 0x4120, Some(0x4000)));
    }

    #[test]
    fn fetch_cache_does_not_widen_nested_service_to_the_page() {
        let (mut gate, mut state) = gate_and_state();
        enter_user(&mut gate, &mut state);
        gate.configure_nested_service_range(MemoryRange::new(0x4100, 0x4110))
            .unwrap();
        assert!(!gate.prepare_instruction_fetch(&mut state).unwrap());
        assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x4120));
        state
            .private_state_mut()
            .unwrap()
            .set_nested_service_active(true);
        assert!(!prepare_user_jump_target_for_test(
            &mut gate, &state, 0x4120
        ));

        state.pc = 0x4100;
        assert!(!gate.prepare_instruction_fetch(&mut state).unwrap());
        assert!(gate.validated_fetch_physical(&state).is_some());
        assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x4104));
        assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x410c));
        assert!(!prepare_user_jump_target_for_test(
            &mut gate, &state, 0x40fc
        ));
        assert!(!prepare_user_jump_target_for_test(
            &mut gate, &state, 0x4102
        ));
        assert!(!prepare_user_jump_target_for_test(
            &mut gate, &state, 0x4110
        ));

        gate.configure_nested_service_range(MemoryRange::new(0x4108, 0x4110))
            .unwrap();
        assert!(!prepare_user_jump_target_for_test(
            &mut gate, &state, 0x4104
        ));
        assert!(prepare_user_jump_target_for_test(&mut gate, &state, 0x4108));

        // Same translation page, but outside the exact service envelope.  A
        // page-only cache key would incorrectly authorize this successor.
        state.pc = 0x4120;
        assert!(gate.validated_fetch_physical(&state).is_none());
        assert!(gate.prepare_instruction_fetch(&mut state).unwrap());
        assert_eq!(gate.private_state(&state).mode(), ExecutionMode::Kernel);
    }

    /// A view that never published a user projection cannot execute: `next_pc`
    /// is not reachable from USER mode.
    #[test]
    fn context_rejects_a_view_without_user_projections() {
        let (mut gate, mut state) = gate_and_state();
        let unprojected = new_user_view(&mut state);
        write_context_for_view(&mut state, unprojected, 0x4100);
        state.set_register(10, CONTEXT_PTR);
        state.set_register(11, CONTEXT_RECORD_V1_SIZE);
        state.set_register(17, HCALL_CONTEXT);

        assert_eq!(
            gate.handle_ecall(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(gate.private_state(&state).mode(), ExecutionMode::Kernel);
        assert_eq!(
            gate.private_state(&state).active_memory_view(),
            INITIAL_VIEW
        );
        assert_eq!(state.get_register(10), HCALL_PERMISSION_DENIED);
    }
}
