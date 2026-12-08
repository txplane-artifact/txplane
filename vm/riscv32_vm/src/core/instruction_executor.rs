//! Instruction Executor Module
//!
//! Unified instruction execution for all VM implementations

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::call_gate::ActiveHostInstructionChargeProof;
use super::call_gate::{CallGate, CallGateConfig, TrapCause, VmPrivateStateV1};
use super::ecall::EcallOutcome;
use super::exit_status::is_typed_exit_error;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::gas::InstructionGasClass;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::memory_access::AccessFault;
use super::metrics_collector::MetricsCollector;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::vm_state::ActiveHostBlockProof;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::vm_state::ActiveHostExecutionGuard;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::vm_state::ActiveHostFetchProof;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::vm_state::ActiveHostInstructionAccessScope;
use super::vm_state::VMState;

/// Instruction execution strategy
#[derive(Debug, Clone)]
#[allow(dead_code)] // Variants are part of the public API
pub enum ExecutionStrategy {
    /// Performance optimized - minimal checks, maximum speed
    PerformanceOptimized,
    /// Compliance focused - full checks, spec compliance
    ComplianceFocused,
    /// Development friendly - detailed logging, debugging support
    DevelopmentFriendly,
    /// Extensible - plugin support, custom instructions
    Extensible,
}

/// Instruction executor trait
#[allow(dead_code)] // Trait is part of the public API
pub trait InstructionExecutor {
    /// Execute a single instruction
    /// is_compressed: true if this is a 16-bit compressed instruction
    fn execute_instruction(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        is_compressed: bool,
    ) -> Result<(), String>;
}

/// Base instruction executor
#[allow(dead_code)] // Fields and methods are part of the public API
pub struct BaseInstructionExecutor {
    strategy: ExecutionStrategy,
    /// Unified formal TxPlane ECALL routing.
    call_gate: CallGate,
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
enum PreparedHostDataInstruction<'guard, 'scope> {
    Load8 {
        access: super::host_mmu::PreparedHostDataScalar<'guard, 'scope, 1>,
        rd: usize,
        signed: bool,
    },
    Load16 {
        access: super::host_mmu::PreparedHostDataScalar<'guard, 'scope, 2>,
        rd: usize,
        signed: bool,
    },
    Load32 {
        access: super::host_mmu::PreparedHostDataScalar<'guard, 'scope, 4>,
        rd: usize,
    },
    Store8 {
        access: super::host_mmu::PreparedHostDataScalar<'guard, 'scope, 1>,
        value: u32,
    },
    Store16 {
        access: super::host_mmu::PreparedHostDataScalar<'guard, 'scope, 2>,
        value: u32,
    },
    Store32 {
        access: super::host_mmu::PreparedHostDataScalar<'guard, 'scope, 4>,
        value: u32,
    },
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
struct BoundUserPreflight<'guard, 'scope> {
    handled: bool,
    prepared: Option<PreparedHostDataInstruction<'guard, 'scope>>,
    control: Option<PreparedHostControlFlow>,
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
impl<'guard, 'scope> BoundUserPreflight<'guard, 'scope> {
    #[inline(always)]
    fn empty() -> Self {
        Self {
            handled: false,
            prepared: None,
            control: None,
        }
    }
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PreparedHostControlFlow {
    next_pc: u32,
}

/// Predecoded, value-only Host instruction.  The enum removes the opcode and
/// operand-field decode from cache hits but deliberately contains no mapping
/// pointer, lease or authorization; those always come from the live block
/// proof at execution.
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostDecodedKind {
    Lui,
    Auipc,
    Jal,
    Jalr,
    Branch,
    Load,
    Store,
    Immediate,
    Register,
    Fence,
    System,
    Atomic,
    Unknown { opcode: u8 },
    Compressed,
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PreparedHostExecutionClass {
    StraightAlu,
    Memory,
    Control,
    TrapOrUnsupported,
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedHostCachedInstruction {
    instruction: u32,
    imm: u32,
    kind: HostDecodedKind,
    rd: u8,
    rs1: u8,
    rs2: u8,
    funct3: u8,
    funct7: u8,
    is_compressed: bool,
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
impl PreparedHostCachedInstruction {
    #[cfg(any(test, feature = "workload-measurement"))]
    #[inline(always)]
    pub(crate) fn instruction(&self) -> u32 {
        self.instruction
    }

    #[inline(always)]
    pub(crate) fn is_compressed(&self) -> bool {
        self.is_compressed
    }

    #[inline(always)]
    pub(crate) fn ends_block(&self) -> bool {
        matches!(
            self.kind,
            HostDecodedKind::Jal
                | HostDecodedKind::Jalr
                | HostDecodedKind::Branch
                | HostDecodedKind::System
        )
    }

    #[inline(always)]
    fn has_valid_static_encoding(&self) -> bool {
        match self.kind {
            HostDecodedKind::Lui | HostDecodedKind::Auipc | HostDecodedKind::Jal => true,
            HostDecodedKind::Jalr => self.funct3 == 0,
            HostDecodedKind::Branch => matches!(self.funct3, 0x0 | 0x1 | 0x4..=0x7),
            HostDecodedKind::Load => matches!(self.funct3, 0x0..=0x2 | 0x4 | 0x5),
            HostDecodedKind::Store => matches!(self.funct3, 0x0..=0x2),
            HostDecodedKind::Immediate => match self.funct3 {
                0x0 | 0x2 | 0x3 | 0x4 | 0x6 | 0x7 => true,
                0x1 => self.funct7 == 0,
                0x5 => matches!(self.funct7, 0 | 0x20),
                _ => false,
            },
            HostDecodedKind::Register => matches!(
                (self.funct3, self.funct7),
                (0x0, 0x0 | 0x1 | 0x20) | (0x1..=0x7, 0x0 | 0x1) | (0x5, 0x20)
            ),
            HostDecodedKind::Fence => self.funct3 == 0,
            HostDecodedKind::System => true,
            HostDecodedKind::Atomic
            | HostDecodedKind::Unknown { .. }
            | HostDecodedKind::Compressed => false,
        }
    }

    #[inline(always)]
    fn requires_data_execution(&self) -> bool {
        matches!(self.kind, HostDecodedKind::Load | HostDecodedKind::Store)
    }

    #[inline(always)]
    fn gas_class(&self) -> InstructionGasClass {
        match self.kind {
            HostDecodedKind::Load | HostDecodedKind::Store => InstructionGasClass::Memory,
            HostDecodedKind::Register if self.funct7 == 1 => InstructionGasClass::MultiplyDivide,
            _ => InstructionGasClass::Base,
        }
    }

    #[inline(always)]
    fn execution_class(&self) -> PreparedHostExecutionClass {
        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment(
            super::mmu_flow_profile::Counter::HostBbStaticClassifications,
        );
        match self.kind {
            HostDecodedKind::Load | HostDecodedKind::Store => PreparedHostExecutionClass::Memory,
            HostDecodedKind::Jal | HostDecodedKind::Jalr | HostDecodedKind::Branch => {
                PreparedHostExecutionClass::Control
            }
            HostDecodedKind::Lui
            | HostDecodedKind::Auipc
            | HostDecodedKind::Immediate
            | HostDecodedKind::Register
            | HostDecodedKind::Fence
                if self.has_valid_static_encoding() =>
            {
                PreparedHostExecutionClass::StraightAlu
            }
            _ => PreparedHostExecutionClass::TrapOrUnsupported,
        }
    }
}

/// Timings for the real function boundaries inside one sparsely selected Host
/// instruction.  `None` means an earlier stage returned; this diagnostic type
/// is absent from release Host-MMU-only builds.
#[cfg(all(
    feature = "mmu-flow-profile",
    feature = "host-mmu",
    target_os = "linux",
    target_arch = "x86_64"
))]
pub(crate) struct HostInstructionFunctionSample {
    backend_ready_ns: Option<u64>,
    instruction_charge_ns: Option<u64>,
    user_preflight_ns: Option<u64>,
    instruction_body_ns: Option<u64>,
}

#[cfg(all(
    feature = "mmu-flow-profile",
    feature = "host-mmu",
    target_os = "linux",
    target_arch = "x86_64"
))]
impl HostInstructionFunctionSample {
    fn new() -> Self {
        Self {
            backend_ready_ns: None,
            instruction_charge_ns: None,
            user_preflight_ns: None,
            instruction_body_ns: None,
        }
    }

    fn elapsed_ns(started: std::time::Instant) -> u64 {
        u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    pub(crate) fn record(self) {
        use super::mmu_flow_profile::{self, Counter};

        for (elapsed_ns, samples_counter, elapsed_counter) in [
            (
                self.backend_ready_ns,
                Counter::HostLoopBackendReadySamples,
                Counter::HostLoopBackendReadySampleNs,
            ),
            (
                self.instruction_charge_ns,
                Counter::HostLoopInstructionChargeSamples,
                Counter::HostLoopInstructionChargeSampleNs,
            ),
            (
                self.user_preflight_ns,
                Counter::HostLoopUserPreflightSamples,
                Counter::HostLoopUserPreflightSampleNs,
            ),
            (
                self.instruction_body_ns,
                Counter::HostLoopInstructionBodySamples,
                Counter::HostLoopInstructionBodySampleNs,
            ),
        ] {
            if let Some(elapsed_ns) = elapsed_ns {
                mmu_flow_profile::increment(samples_counter);
                mmu_flow_profile::increment_by(elapsed_counter, elapsed_ns);
            }
        }
    }
}

#[allow(dead_code)] // Methods are part of the public API
impl BaseInstructionExecutor {
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn ensure_host_execution_ready(
        &self,
    ) -> Result<ActiveHostInstructionChargeProof, String> {
        self.call_gate.ensure_host_execution_ready()
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn prove_host_instruction_charging_active(
        &self,
    ) -> Result<ActiveHostInstructionChargeProof, String> {
        self.call_gate.prove_host_instruction_charging_active()
    }

    #[inline(always)]
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn ensure_full_backend_ready(&self, state: &VMState) -> Result<(), String> {
        #[cfg(all(
            feature = "mmu-flow-profile",
            feature = "host-mmu",
            target_os = "linux",
            target_arch = "x86_64"
        ))]
        if state.requires_host_memory_routing() {
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::BackendFullChecks);
        }
        state.ensure_memory_backend_ready()
    }

    #[inline(always)]
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn ensure_bound_host_backend_ready(
        &self,
        state: &VMState,
        scope: &ActiveHostInstructionAccessScope,
    ) -> Result<(), String> {
        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment(
            super::mmu_flow_profile::Counter::BackendBoundFastChecks,
        );
        let result = state.ensure_bound_host_instruction_ready(scope);
        #[cfg(feature = "mmu-flow-profile")]
        if result.is_err() {
            super::mmu_flow_profile::increment(
                super::mmu_flow_profile::Counter::BackendBoundFastRejects,
            );
        }
        result
    }

    /// Consume the liveness check performed by the immediately preceding
    /// bound F-window fetch. Only lexical scope/VM/PC identity remains to be
    /// checked here; mapping mutation cannot interleave with the retained
    /// instruction scope.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    fn ensure_bound_host_fetch_proof<'proof>(
        &self,
        state: &VMState,
        instruction: u32,
        proof: &'proof ActiveHostFetchProof<'_>,
    ) -> Result<Option<ActiveHostExecutionGuard<'proof>>, String> {
        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment(
            super::mmu_flow_profile::Counter::BackendBoundFetchProofs,
        );
        let result = if matches!(instruction & 0x7f, 0x03 | 0x23) {
            state.begin_bound_host_fetch_execution(proof).map(Some)
        } else {
            state.ensure_bound_host_fetch_proof(proof).map(|()| None)
        };
        #[cfg(feature = "mmu-flow-profile")]
        if result.is_err() {
            super::mmu_flow_profile::increment(
                super::mmu_flow_profile::Counter::BackendBoundFetchProofRejects,
            );
        }
        result
    }

    #[inline(always)]
    fn execute_instruction_after_backend_ready<const PERF: bool>(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        is_compressed: bool,
    ) -> Result<(), String> {
        self.call_gate
            .charge_instruction_active(state, instruction, is_compressed)?;
        if self.preflight_user_instruction(instruction, state, is_compressed)? {
            return Ok(());
        }
        self.execute_instruction_body_with_metrics::<PERF>(
            instruction,
            state,
            metrics,
            is_compressed,
            false,
            false,
        )
    }

    #[inline(always)]
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn execute_instruction_after_backend_ready_deferred<const PERF: bool>(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        is_compressed: bool,
        data_guard: Option<&ActiveHostExecutionGuard<'_>>,
        pending_steps: &mut u64,
    ) -> Result<(), String> {
        self.call_gate
            .charge_instruction_active(state, instruction, is_compressed)?;
        if self.preflight_user_instruction(instruction, state, is_compressed)? {
            return Ok(());
        }
        // Eager accounting happens at this exact boundary in the generic
        // executor. Retain that classification even if instruction execution
        // returns a terminal error; the HostLoop flushes before propagating it.
        *pending_steps += 1;
        self.execute_instruction_body_deferred_accounting::<PERF>(
            instruction,
            state,
            metrics,
            is_compressed,
            data_guard,
            None,
        )
    }

    /// Publish ordinary-step accounting accumulated by one quiet Host segment.
    /// Callers flush before every boundary which can observe architectural CSR
    /// counters or host metrics.
    #[inline(always)]
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn commit_deferred_host_steps<const PERF: bool>(
        &self,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        pending_steps: &mut u64,
    ) {
        let steps = std::mem::take(pending_steps);
        if steps == 0 {
            return;
        }
        if PERF {
            metrics.record_perf_steps(steps);
        } else {
            metrics.record_steps(steps);
            state.csrs.bump_counters_by(steps);
        }
    }

    /// Create a TxPlane executor. Execution is fail-closed until configured.
    pub fn new(strategy: ExecutionStrategy) -> Self {
        Self {
            strategy,
            call_gate: CallGate::default(),
        }
    }

    #[inline(always)]
    pub fn is_performance_optimized(&self) -> bool {
        // The sparse hot loop still needs a full equivalence proof for Formal
        // CallGate, MemoryView and Gas semantics. Keep production and benchmark
        // runs on the guarded generic loop for now.
        false
    }

    pub fn ensure_execution_ready(&self) -> Result<(), String> {
        self.call_gate.ensure_execution_ready()
    }

    pub fn enable_call_gate(
        &mut self,
        config: CallGateConfig,
        state: &mut VMState,
    ) -> Result<(), String> {
        self.call_gate.enable(config, state)
    }

    pub(crate) fn private_state<'a>(&self, state: &'a VMState) -> Option<&'a VmPrivateStateV1> {
        self.call_gate
            .is_enabled()
            .then(|| self.call_gate.private_state(state))
    }

    #[cfg(feature = "e07-execution-boundaries")]
    pub(crate) fn begin_boundary_segment(&mut self) -> Result<(), String> {
        self.call_gate.begin_boundary_segment()
    }

    #[cfg(feature = "e07-execution-boundaries")]
    pub(crate) fn has_execution_boundary(&self) -> bool {
        self.call_gate.has_execution_boundary()
    }

    #[cfg(feature = "e07-execution-boundaries")]
    pub(crate) fn finish_boundary_segment(&mut self) -> Option<super::call_gate::ExecutionHandoff> {
        self.call_gate.finish_boundary_segment()
    }

    #[cfg(feature = "e07-execution-boundaries")]
    pub(crate) fn bind_user_execution_session(
        &mut self,
        canonical: &Self,
    ) -> Result<txplane_abi::suite::stable_v1::entry::KernelEntryConfigV1, String> {
        let entry = self
            .call_gate
            .bind_user_execution_session(&canonical.call_gate)?;
        self.strategy = canonical.strategy.clone();
        Ok(entry)
    }

    #[cfg(feature = "e07-execution-boundaries")]
    pub(crate) fn return_user_execution_session(&mut self, execution: &mut Self) {
        self.call_gate
            .return_user_execution_session(&mut execution.call_gate);
    }

    #[cfg(feature = "e07-execution-boundaries")]
    pub(crate) fn release_user_execution_session(&mut self) -> Result<(), String> {
        self.call_gate.release_user_execution_session()
    }

    pub fn call_gate_enabled(&self) -> bool {
        self.call_gate.is_enabled()
    }

    // Diagnostic debug tests call this repeatedly from one frame. Do not
    // inline their large instrumented bodies into each call site; production
    // builds retain the hot-path inlining policy.
    #[cfg_attr(all(test, feature = "mmu-flow-profile"), inline(never))]
    #[cfg_attr(not(all(test, feature = "mmu-flow-profile")), inline(always))]
    pub(crate) fn execute_instruction_active<const PERF: bool>(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        is_compressed: bool,
    ) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        self.ensure_full_backend_ready(state)?;
        self.execute_fetched_instruction_active::<PERF>(
            instruction,
            state,
            metrics,
            is_compressed,
            false,
            false,
        )
    }

    /// Fetched instruction dispatch. Only Kernel/SECURITY experiments carry
    /// optional binding facts; USER direct edges rely on immutable admission.
    // Diagnostic debug tests call this repeatedly from one frame. Do not
    // inline their large instrumented bodies into each call site; production
    // builds retain the hot-path inlining policy.
    #[cfg_attr(all(test, feature = "mmu-flow-profile"), inline(never))]
    #[cfg_attr(not(all(test, feature = "mmu-flow-profile")), inline(always))]
    pub(crate) fn execute_fetched_instruction_active<const PERF: bool>(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        is_compressed: bool,
        bound_kernel_sequential: bool,
        bound_module_local: bool,
    ) -> Result<(), String> {
        self.call_gate
            .charge_instruction_active(state, instruction, is_compressed)?;
        if self.preflight_user_instruction(instruction, state, is_compressed)? {
            return Ok(());
        }
        #[cfg(all(
            feature = "e07-transport",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        if state
            .private_state()
            .is_some_and(|p| p.mode() == super::call_gate::ExecutionMode::Kernel)
        {
            crate::opt008_probe::step(state.pc, state.registers[1], instruction, is_compressed);
        }
        self.execute_instruction_body_with_metrics::<PERF>(
            instruction,
            state,
            metrics,
            is_compressed,
            bound_kernel_sequential,
            bound_module_local,
        )
    }

    /// Execute one ordinary instruction under the exact opaque Host scope that
    /// established its mapping lease and publication binding.  The caller must
    /// release that scope before SYSTEM/HCALL or any mapping/publication change.
    #[inline(always)]
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn execute_instruction_bound_host<const PERF: bool>(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        is_compressed: bool,
        scope: &ActiveHostInstructionAccessScope,
    ) -> Result<(), String> {
        self.ensure_bound_host_backend_ready(state, scope)?;
        self.execute_instruction_after_backend_ready::<PERF>(
            instruction,
            state,
            metrics,
            is_compressed,
        )
    }

    /// Quiet HostLoop entry after a successful bound instruction fetch. The
    /// fetch already performed the runtime/seal Acquire checks, so repeating
    /// them here would add no authority while the same scope lease is held.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn execute_instruction_after_bound_fetch_deferred<const PERF: bool>(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        is_compressed: bool,
        proof: &ActiveHostFetchProof<'_>,
        pending_steps: &mut u64,
    ) -> Result<(), String> {
        let _execution = self.ensure_bound_host_fetch_proof(state, instruction, proof)?;
        self.call_gate
            .charge_instruction_active(state, instruction, is_compressed)?;
        let preflight = self.preflight_bound_user_instruction(
            instruction,
            state,
            is_compressed,
            proof.scope(),
            _execution.as_ref(),
        )?;
        if preflight.handled {
            return Ok(());
        }
        *pending_steps += 1;
        self.execute_instruction_body_deferred_accounting::<PERF>(
            instruction,
            state,
            metrics,
            is_compressed,
            _execution.as_ref(),
            preflight.prepared,
        )
    }

    /// Decode immutable operand and instruction-class fields once while
    /// storing no authorization. Charging and dynamic preflight remain on the
    /// live cache-hit path, but consume these value facts instead of decoding
    /// the instruction word again.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn prepare_host_cached_instruction(
        &self,
        instruction: u32,
        is_compressed: bool,
    ) -> PreparedHostCachedInstruction {
        let rd = ((instruction >> 7) & 0x1f) as u8;
        let funct3 = ((instruction >> 12) & 0x7) as u8;
        let rs1 = ((instruction >> 15) & 0x1f) as u8;
        let rs2 = ((instruction >> 20) & 0x1f) as u8;
        let funct7 = ((instruction >> 25) & 0x7f) as u8;
        let (kind, imm) = if is_compressed {
            (HostDecodedKind::Compressed, 0)
        } else {
            match instruction & 0x7f {
                0x37 => (HostDecodedKind::Lui, instruction & 0xffff_f000),
                0x17 => (HostDecodedKind::Auipc, instruction & 0xffff_f000),
                0x6f => (HostDecodedKind::Jal, self.decode_jal_immediate(instruction)),
                0x67 => (HostDecodedKind::Jalr, (instruction as i32 >> 20) as u32),
                0x63 => (
                    HostDecodedKind::Branch,
                    self.decode_branch_immediate(instruction),
                ),
                0x03 => (HostDecodedKind::Load, (instruction as i32 >> 20) as u32),
                0x23 => (
                    HostDecodedKind::Store,
                    self.decode_store_immediate(instruction),
                ),
                0x13 => (
                    HostDecodedKind::Immediate,
                    (instruction as i32 >> 20) as u32,
                ),
                0x33 => (HostDecodedKind::Register, 0),
                0x2f => (HostDecodedKind::Atomic, 0),
                0x0f => (HostDecodedKind::Fence, 0),
                0x73 => (HostDecodedKind::System, instruction >> 20),
                opcode => (
                    HostDecodedKind::Unknown {
                        opcode: opcode as u8,
                    },
                    0,
                ),
            }
        };
        PreparedHostCachedInstruction {
            instruction,
            imm,
            kind,
            rd,
            rs1,
            rs2,
            funct3,
            funct7,
            is_compressed,
        }
    }

    /// Execute a decoded-cache hit under one block-entry liveness proof.  The
    /// cache supplies only value facts; the proof and lexical scope keep Host
    /// authorization authoritative. LOAD/STORE still create the exact
    /// D-window execution marker and prepared scalar used by the normal path.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn execute_instruction_after_cached_block_deferred<const PERF: bool>(
        &mut self,
        prepared_instruction: &PreparedHostCachedInstruction,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        proof: &ActiveHostBlockProof<'_>,
        charge_proof: &ActiveHostInstructionChargeProof,
        pending_steps: &mut u64,
    ) -> Result<(), String> {
        let instruction = prepared_instruction.instruction;
        let is_compressed = prepared_instruction.is_compressed;
        let execution = if prepared_instruction.requires_data_execution() {
            Some(state.begin_bound_host_cached_execution(proof)?)
        } else {
            None
        };
        // Diagnostic-only stage populations. Guard acquisition precedes Gas;
        // neither a charged instruction nor BodyOk proves a successful D mov.
        #[cfg(feature = "mmu-flow-profile")]
        let hm2_population = {
            use super::mmu_flow_profile::{HostDataPopulation, HostDataStage};
            let population = if execution.is_some() && !is_compressed {
                match (
                    self.call_gate.is_user_mode(state),
                    prepared_instruction.kind,
                ) {
                    (true, HostDecodedKind::Load) => Some(HostDataPopulation::UserLoad),
                    (true, HostDecodedKind::Store) => Some(HostDataPopulation::UserStore),
                    (false, HostDecodedKind::Load) => Some(HostDataPopulation::KernelLoad),
                    (false, HostDecodedKind::Store) => Some(HostDataPopulation::KernelStore),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(population) = population {
                population.record(HostDataStage::Guard);
            }
            population
        };
        self.call_gate.charge_prepared_instruction_after_proof(
            state,
            instruction,
            is_compressed,
            prepared_instruction.gas_class(),
            charge_proof,
        )?;
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(population) = hm2_population {
            population.record(super::mmu_flow_profile::HostDataStage::Charged);
        }
        let execution_class = prepared_instruction.execution_class();
        // A statically valid straight instruction has no dynamic USER
        // preflight facts: it neither opens D nor validates a control-flow
        // target.  Gas was charged above in the original eager order, so it
        // can enter the prepared body without even reading the current mode.
        if execution_class == PreparedHostExecutionClass::StraightAlu {
            #[cfg(feature = "mmu-flow-profile")]
            super::mmu_flow_profile::increment(
                super::mmu_flow_profile::Counter::HostBbStraightFastOps,
            );
            *pending_steps += 1;
            return self.execute_prepared_host_body_deferred::<PERF>(
                prepared_instruction,
                state,
                metrics,
                None,
                None,
                None,
            );
        }
        let user_mode = self.call_gate.is_user_mode(state);
        // Count charged BB1 memory attempts, including later preflight faults.
        #[cfg(feature = "mmu-flow-profile")]
        {
            use super::mmu_flow_profile::{Counter, increment};
            match (user_mode, prepared_instruction.kind) {
                (false, HostDecodedKind::Load) => increment(Counter::HostBbKernelLoads),
                (false, HostDecodedKind::Store) => increment(Counter::HostBbKernelStores),
                (true, HostDecodedKind::Load) => increment(Counter::HostBbUserLoads),
                (true, HostDecodedKind::Store) => increment(Counter::HostBbUserStores),
                _ => {}
            }
        }
        // Attribution only: count the exact cached USER STORE population
        // before dynamic preflight, after the original eager Gas charge.
        // Normal release artifacts compile this entire block out.
        #[cfg(feature = "mmu-flow-profile")]
        if user_mode
            && matches!(prepared_instruction.kind, HostDecodedKind::Store)
            && !is_compressed
            && execution.is_some()
        {
            use super::mmu_flow_profile::{Counter, increment};
            let width_counter = match prepared_instruction.funct3 {
                0 => Some(Counter::HostBbUserStore8Attempts),
                1 => Some(Counter::HostBbUserStore16Attempts),
                2 => Some(Counter::HostBbUserStore32Attempts),
                _ => None,
            };
            if let Some(width_counter) = width_counter {
                increment(Counter::HostBbUserStoreAttempts);
                increment(width_counter);
            }
        }
        let preflight = self.preflight_prepared_bound_user_instruction(
            prepared_instruction,
            state,
            proof,
            execution.as_ref(),
            user_mode,
            execution_class,
        )?;
        if preflight.handled {
            #[cfg(feature = "mmu-flow-profile")]
            if let Some(population) = hm2_population {
                population.record(super::mmu_flow_profile::HostDataStage::Handled);
            }
            return Ok(());
        }
        *pending_steps += 1;
        #[cfg(feature = "mmu-flow-profile")]
        {
            // Independent per-population sample; the other BB1 profiling group
            // uses its own path below. Never enabled in an ordinary release.
            let _kernel_sample = super::mmu_flow_profile::KernelAccessSample::begin(hm2_population);
            let result = self.execute_prepared_host_body_deferred::<PERF>(
                prepared_instruction,
                state,
                metrics,
                execution.as_ref(),
                preflight.prepared,
                preflight.control,
            );
            if let Some(population) = hm2_population {
                use super::mmu_flow_profile::HostDataStage;
                population.record(if result.is_ok() {
                    HostDataStage::BodyOk
                } else {
                    HostDataStage::BodyError
                });
            }
            result
        }
        #[cfg(not(feature = "mmu-flow-profile"))]
        self.execute_prepared_host_body_deferred::<PERF>(
            prepared_instruction,
            state,
            metrics,
            execution.as_ref(),
            preflight.prepared,
            preflight.control,
        )
    }

    /// BB-only diagnostic twin; selected at a rotating offset once per 512
    /// blocks. Keep the original eager Gas/preflight/body/guard ordering.
    #[cfg(all(
        feature = "mmu-flow-profile",
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    pub(crate) fn execute_instruction_after_cached_block_profiled<const PERF: bool>(
        &mut self,
        prepared_instruction: &PreparedHostCachedInstruction,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        proof: &ActiveHostBlockProof<'_>,
        charge_proof: &ActiveHostInstructionChargeProof,
        pending_steps: &mut u64,
    ) -> Result<(), String> {
        use super::mmu_flow_profile::{BbSampleSpan, BbStage, Counter, increment};
        let _kernel_sample = super::mmu_flow_profile::KernelAccessSample::begin(None);
        increment(Counter::HostBbInstructionSamples);
        let _execute_sample = super::mmu_flow_profile::sampled_probe(
            true,
            Counter::HostBbExecuteSamples,
            Counter::HostBbExecuteSampleNs,
        );
        let guard_sample = super::mmu_flow_profile::sampled_probe(
            true,
            Counter::HostBbGuardSamples,
            Counter::HostBbGuardSampleNs,
        );
        let mut guard_timing = BbSampleSpan::new(true, BbStage::ExecutionGuard);
        let instruction = prepared_instruction.instruction;
        let is_compressed = prepared_instruction.is_compressed;
        let execution = if prepared_instruction.requires_data_execution() {
            Some(state.begin_bound_host_cached_execution(proof)?)
        } else {
            None
        };
        guard_timing.finish();
        drop(guard_sample);
        // Diagnostic-only stage populations. Guard acquisition precedes Gas;
        // neither a charged instruction nor BodyOk proves a successful D mov.
        #[cfg(feature = "mmu-flow-profile")]
        let hm2_population = {
            use super::mmu_flow_profile::{HostDataPopulation, HostDataStage};
            let population = if execution.is_some() && !is_compressed {
                match (
                    self.call_gate.is_user_mode(state),
                    prepared_instruction.kind,
                ) {
                    (true, HostDecodedKind::Load) => Some(HostDataPopulation::UserLoad),
                    (true, HostDecodedKind::Store) => Some(HostDataPopulation::UserStore),
                    (false, HostDecodedKind::Load) => Some(HostDataPopulation::KernelLoad),
                    (false, HostDecodedKind::Store) => Some(HostDataPopulation::KernelStore),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(population) = population {
                population.record(HostDataStage::Guard);
            }
            population
        };
        let mut charge_timing = BbSampleSpan::new(true, BbStage::Charge);
        self.call_gate.charge_prepared_instruction_after_proof(
            state,
            instruction,
            is_compressed,
            prepared_instruction.gas_class(),
            charge_proof,
        )?;
        charge_timing.finish();
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(population) = hm2_population {
            population.record(super::mmu_flow_profile::HostDataStage::Charged);
        }
        let classify_sample = super::mmu_flow_profile::sampled_probe(
            true,
            Counter::HostBbClassifySamples,
            Counter::HostBbClassifySampleNs,
        );
        let execution_class = prepared_instruction.execution_class();
        drop(classify_sample);
        // A statically valid straight instruction has no dynamic USER
        // preflight facts: it neither opens D nor validates a control-flow
        // target.  Gas was charged above in the original eager order, so it
        // can enter the prepared body without even reading the current mode.
        if execution_class == PreparedHostExecutionClass::StraightAlu {
            #[cfg(feature = "mmu-flow-profile")]
            super::mmu_flow_profile::increment(
                super::mmu_flow_profile::Counter::HostBbStraightFastOps,
            );
            *pending_steps += 1;
            return self.execute_prepared_host_body_profiled::<PERF>(
                prepared_instruction,
                state,
                metrics,
                None,
                None,
                None,
            );
        }
        let user_mode = self.call_gate.is_user_mode(state);
        // Count charged BB1 memory attempts, including later preflight faults.
        #[cfg(feature = "mmu-flow-profile")]
        {
            use super::mmu_flow_profile::{Counter, increment};
            match (user_mode, prepared_instruction.kind) {
                (false, HostDecodedKind::Load) => increment(Counter::HostBbKernelLoads),
                (false, HostDecodedKind::Store) => increment(Counter::HostBbKernelStores),
                (true, HostDecodedKind::Load) => increment(Counter::HostBbUserLoads),
                (true, HostDecodedKind::Store) => increment(Counter::HostBbUserStores),
                _ => {}
            }
        }
        // Attribution only: count the exact cached USER STORE population
        // before dynamic preflight, after the original eager Gas charge.
        // Normal release artifacts compile this entire block out.
        #[cfg(feature = "mmu-flow-profile")]
        if user_mode
            && matches!(prepared_instruction.kind, HostDecodedKind::Store)
            && !is_compressed
            && execution.is_some()
        {
            use super::mmu_flow_profile::{Counter, increment};
            let width_counter = match prepared_instruction.funct3 {
                0 => Some(Counter::HostBbUserStore8Attempts),
                1 => Some(Counter::HostBbUserStore16Attempts),
                2 => Some(Counter::HostBbUserStore32Attempts),
                _ => None,
            };
            if let Some(width_counter) = width_counter {
                increment(Counter::HostBbUserStoreAttempts);
                increment(width_counter);
            }
        }
        let mut preflight_timing = BbSampleSpan::new(true, BbStage::Preflight);
        let preflight = self.preflight_prepared_bound_user_instruction(
            prepared_instruction,
            state,
            proof,
            execution.as_ref(),
            user_mode,
            execution_class,
        )?;
        preflight_timing.finish();
        if preflight.handled {
            #[cfg(feature = "mmu-flow-profile")]
            if let Some(population) = hm2_population {
                population.record(super::mmu_flow_profile::HostDataStage::Handled);
            }
            return Ok(());
        }
        *pending_steps += 1;
        #[cfg(feature = "mmu-flow-profile")]
        {
            let result = self.execute_prepared_host_body_profiled::<PERF>(
                prepared_instruction,
                state,
                metrics,
                execution.as_ref(),
                preflight.prepared,
                preflight.control,
            );
            if let Some(population) = hm2_population {
                use super::mmu_flow_profile::HostDataStage;
                population.record(if result.is_ok() {
                    HostDataStage::BodyOk
                } else {
                    HostDataStage::BodyError
                });
            }
            result
        }
        #[cfg(not(feature = "mmu-flow-profile"))]
        self.execute_prepared_host_body_profiled::<PERF>(
            prepared_instruction,
            state,
            metrics,
            execution.as_ref(),
            preflight.prepared,
            preflight.control,
        )
    }

    #[cfg(all(
        feature = "mmu-flow-profile",
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    fn execute_prepared_host_body_profiled<const PERF: bool>(
        &mut self,
        prepared: &PreparedHostCachedInstruction,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        data_guard: Option<&ActiveHostExecutionGuard<'_>>,
        prepared_data: Option<PreparedHostDataInstruction<'_, '_>>,
        prepared_control: Option<PreparedHostControlFlow>,
    ) -> Result<(), String> {
        use super::mmu_flow_profile::{BbSampleSpan, BbStage};
        let category = match prepared.kind {
            HostDecodedKind::Load => BbStage::LoadBody,
            HostDecodedKind::Store => BbStage::StoreBody,
            HostDecodedKind::Jal | HostDecodedKind::Jalr | HostDecodedKind::Branch => {
                BbStage::ControlBody
            }
            _ if prepared.execution_class() == PreparedHostExecutionClass::StraightAlu => {
                BbStage::AluBody
            }
            _ => BbStage::UnsupportedBody,
        };
        let mut body_timing = BbSampleSpan::new(true, category);
        let result = self.execute_prepared_host_body_deferred::<PERF>(
            prepared,
            state,
            metrics,
            data_guard,
            prepared_data,
            prepared_control,
        );
        body_timing.finish();
        result
    }

    /// Diagnostic twin of `execute_instruction_active` used only for one
    /// sparsely selected HostLoop instruction.  It calls the same authoritative
    /// functions in the same order and returns their non-overlapping timings;
    /// ordinary profiled instructions and all release builds keep the original
    /// zero-clock entry above.
    #[cfg(all(
        feature = "mmu-flow-profile",
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    pub(crate) fn execute_instruction_active_profiled<const PERF: bool>(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        is_compressed: bool,
    ) -> (Result<(), String>, HostInstructionFunctionSample) {
        let mut sample = HostInstructionFunctionSample::new();

        let started = std::time::Instant::now();
        let backend_ready = self.ensure_full_backend_ready(state);
        sample.backend_ready_ns = Some(HostInstructionFunctionSample::elapsed_ns(started));
        if let Err(error) = backend_ready {
            return (Err(error), sample);
        }

        let started = std::time::Instant::now();
        let charged = self
            .call_gate
            .charge_instruction_active(state, instruction, is_compressed);
        sample.instruction_charge_ns = Some(HostInstructionFunctionSample::elapsed_ns(started));
        if let Err(error) = charged {
            return (Err(error), sample);
        }

        let started = std::time::Instant::now();
        let preflight = self.preflight_user_instruction(instruction, state, is_compressed);
        sample.user_preflight_ns = Some(HostInstructionFunctionSample::elapsed_ns(started));
        match preflight {
            Err(error) => return (Err(error), sample),
            Ok(true) => return (Ok(()), sample),
            Ok(false) => {}
        }

        let started = std::time::Instant::now();
        let result = self.execute_instruction_body_with_metrics::<PERF>(
            instruction,
            state,
            metrics,
            is_compressed,
            false,
            false,
        );
        sample.instruction_body_ns = Some(HostInstructionFunctionSample::elapsed_ns(started));
        (result, sample)
    }

    /// Drop every transaction-installed handler and return the call gate to the
    /// constructor state for this execution profile.
    ///
    /// A TxPlane gate is frozen after bootstrap, so clearing only [`VMState`]
    /// cannot make the whole [`BaseVMImpl`](super::base_vm::BaseVMImpl) reusable.
    pub(crate) fn reset_after_reclaim(&mut self) {
        self.call_gate = CallGate::default();
    }

    pub fn register_ecall<F>(&mut self, id: u32, handler: F) -> Result<(), String>
    where
        F: FnMut(&mut VMState) -> Result<EcallOutcome, String> + 'static,
    {
        self.call_gate.register_ecall(id, handler)
    }

    pub fn configure_nested_service_range(
        &mut self,
        range: super::call_gate::MemoryRange,
    ) -> Result<(), String> {
        self.call_gate.configure_nested_service_range(range)
    }

    pub fn ecalls_mut(&mut self) -> super::ecall::EcallDispatcherEditor<'_> {
        self.call_gate.dispatcher_mut()
    }

    pub(crate) fn canonical_dispatcher_binding(
        &self,
    ) -> Option<super::call_gate::CanonicalDispatcherBinding> {
        self.call_gate.canonical_dispatcher_binding()
    }

    pub(crate) fn validates_dispatcher_binding(
        &self,
        binding: &super::call_gate::CanonicalDispatcherBinding,
    ) -> bool {
        self.call_gate.validates_dispatcher_binding(binding)
    }

    /// Single ECALL entry used by generic and performance-optimized loops.
    pub fn handle_ecall(&mut self, state: &mut VMState) -> Result<EcallOutcome, String> {
        self.call_gate.handle_ecall(state)
    }

    /// Validate the next fetch and redirect USER faults to the kernel entry.
    pub fn prepare_instruction_fetch(&mut self, state: &mut VMState) -> Result<bool, String> {
        self.call_gate.prepare_instruction_fetch(state)
    }

    #[inline(always)]
    pub(crate) fn prepare_instruction_fetch_active(
        &mut self,
        state: &mut VMState,
    ) -> Result<bool, String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        state.ensure_memory_backend_ready()?;
        self.call_gate.prepare_instruction_fetch_active(state)
    }

    /// Formal Host-loop entry after VMState returned its validated context.
    /// The CallGate can redirect; the caller must discard the context then.
    #[cfg(all(
        feature = "host-mmu",
        not(feature = "test-support"),
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[inline(always)]
    pub(crate) fn prepare_host_fetch_after_context_validation(
        &mut self,
        state: &mut VMState,
    ) -> Result<bool, String> {
        self.call_gate.prepare_instruction_fetch_active(state)
    }

    /// Software-only hot-loop preparation. The returned opaque token carries
    /// the already-authorized physical fetch address into the next load so the
    /// loop does not repeat mode/view/confinement cache validation.
    #[inline(always)]
    pub(crate) fn prepare_software_instruction_fetch_active(
        &mut self,
        state: &mut VMState,
    ) -> Result<Option<super::call_gate::PreparedSoftwareFetch>, String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        state.ensure_memory_backend_ready()?;
        self.call_gate
            .prepare_software_instruction_fetch_active(state)
    }

    /// Host-only segment continuation predicate. Callers must use the normal
    /// preparation path after `false`, because that path may deliver a trap.
    #[inline(always)]
    pub(crate) fn host_fetch_preflight_is_valid(&self, state: &VMState) -> bool {
        self.call_gate.host_fetch_preflight_is_valid(state)
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn sequential_host_fetch_len(&self, state: &VMState) -> usize {
        self.call_gate.sequential_host_fetch_len(state)
    }

    #[inline(always)]
    pub(crate) fn host_fetch_pc_preflight_is_valid(&self, state: &VMState, pc: u32) -> bool {
        self.call_gate.host_fetch_pc_preflight_is_valid(state, pc)
    }

    #[inline(always)]
    pub(crate) fn validated_fetch_physical(&self, state: &VMState) -> Option<u32> {
        self.call_gate.validated_fetch_physical(state)
    }

    #[inline(always)]
    fn read_decoded_register(state: &VMState, reg: usize) -> u32 {
        if reg == 0 { 0 } else { state.registers[reg] }
    }

    #[inline(always)]
    fn write_decoded_register(state: &mut VMState, reg: usize, value: u32) {
        if reg != 0 {
            state.registers[reg] = value;
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub fn handle_instruction_fetch_error(
        &mut self,
        state: &mut VMState,
        error: AccessFault,
    ) -> Result<bool, String> {
        if error.is_terminal() {
            return Err(error.into_detail());
        }
        if !self.call_gate.is_enabled() {
            return Err(error.into_detail());
        }
        // Both a misaligned PC and an unreadable page are instruction access
        // faults: the frozen RV32IM profile has no separate alignment cause.
        let trap_pc = state.pc;
        self.call_gate
            .handle_successor_fetch_exception(state, trap_pc)?;
        Ok(true)
    }

    #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
    pub fn handle_instruction_fetch_error(
        &mut self,
        state: &mut VMState,
        error: String,
    ) -> Result<bool, String> {
        if !self.call_gate.is_enabled() {
            return Err(error);
        }
        let trap_pc = state.pc;
        self.call_gate
            .handle_physical_exception(state, TrapCause::InstructionAccess, trap_pc)?;
        Ok(true)
    }

    // Inline with ordinary dispatch so decode/register work can be shared.
    // Charging still precedes this check, and CFI still follows execution.
    #[inline(always)]
    fn preflight_user_instruction(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        is_compressed: bool,
    ) -> Result<bool, String> {
        if !self.call_gate.is_user_mode(state) {
            return Ok(false);
        }

        if is_compressed {
            self.call_gate.handle_physical_exception(
                state,
                TrapCause::IllegalInstruction,
                instruction,
            )?;
            return Ok(true);
        }

        let opcode = instruction & 0x7F;
        let funct3 = (instruction >> 12) & 0x7;

        // SYSTEM from USER mode is `ecall` and nothing else.
        //
        // T1 §8, invariant 1: only the interpreter may change Mode, and no user
        // bytecode may enter the kernel directly. The RV32IM profile gives user code
        // no privileged instruction at all, so everything else in this opcode is an
        // illegal instruction and must be delivered to the kernel like one.
        //
        // Two concrete escapes this closes: `ebreak` used to halt the VM with exit
        // code 0 — ending the transaction successfully without the kernel or an
        // EFFECT operation — and `csrw mepc` + `mret` used to transfer control
        // anywhere, bypassing the slot-level CFI mask that `jalr` is checked against.
        if opcode == 0x73 {
            let is_ecall = funct3 == 0 && (instruction >> 20) == 0;
            if !is_ecall {
                self.call_gate.handle_physical_exception(
                    state,
                    TrapCause::IllegalInstruction,
                    instruction,
                )?;
                return Ok(true);
            }
        }

        let jump_target = match opcode {
            0x67 if funct3 == 0 => {
                let rs1 = ((instruction >> 15) & 0x1F) as usize;
                Some(
                    Self::read_decoded_register(state, rs1)
                        .wrapping_add((instruction as i32 >> 20) as u32)
                        & !1,
                )
            }
            0x03 | 0x23 => {
                let is_store = opcode == 0x23;
                let len = match (is_store, funct3) {
                    (false, 0x0 | 0x4) | (true, 0x0) => Some(1),
                    (false, 0x1 | 0x5) | (true, 0x1) => Some(2),
                    (false, 0x2) | (true, 0x2) => Some(4),
                    _ => None,
                };
                if let Some(len) = len {
                    let rs1 = ((instruction >> 15) & 0x1F) as usize;
                    let immediate = if is_store {
                        self.decode_store_immediate(instruction)
                    } else {
                        (instruction as i32 >> 20) as u32
                    };
                    let address = Self::read_decoded_register(state, rs1).wrapping_add(immediate);
                    if len > 1 && address % len != 0 {
                        let cause = if is_store {
                            TrapCause::StoreAccess
                        } else {
                            TrapCause::LoadAccess
                        };
                        self.call_gate
                            .handle_physical_exception(state, cause, address)?;
                        return Ok(true);
                    }
                }
                None
            }
            _ => None,
        };
        if let Some(target) = jump_target {
            #[cfg(feature = "jump-target-counts")]
            super::jump_target_diagnostics::check(opcode);
            // Slot-level CFI runs first: a target outside the current slot is a
            // BadJump regardless of what the other slot's pages allow.
            if self.call_gate.user_jump_leaves_slot(state, target) {
                #[cfg(feature = "jump-target-counts")]
                super::jump_target_diagnostics::slot_reject(opcode);
                self.call_gate
                    .handle_physical_exception(state, TrapCause::BadJump, target)?;
                return Ok(true);
            }
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            let accepted = if state.requires_host_memory_routing() {
                // Shared CFI ran above; Host alone performs page detection.
                match state.fetch_instruction_at(target, state.pc) {
                    Ok(_) => true,
                    Err(fault) if fault.is_terminal() => return Err(fault.into_detail()),
                    Err(_) => false,
                }
            } else {
                self.call_gate.prepare_user_jump_target(state, target)
            };
            #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
            let accepted = self.call_gate.prepare_user_jump_target(
                state,
                target,
                #[cfg(feature = "jump-target-counts")]
                opcode,
            );
            if !accepted {
                self.call_gate.handle_physical_exception(
                    state,
                    TrapCause::InstructionAccess,
                    target,
                )?;
                return Ok(true);
            }
        }

        // V1 has no breakpoint cause: `ebreak` from USER mode is reported as an
        // illegal instruction carrying the decoded instruction word.
        let is_breakpoint = opcode == 0x73 && funct3 == 0 && instruction >> 20 == 1;
        if is_breakpoint {
            self.call_gate.handle_physical_exception(
                state,
                TrapCause::IllegalInstruction,
                instruction,
            )?;
            return Ok(true);
        }

        Ok(false)
    }

    /// Host-only USER preflight under the exact scope which fetched this
    /// instruction. Besides keeping jump-target probes on the scoped F-window,
    /// this returns the single prepared D-window scalar consumed by LOAD/STORE
    /// body execution, so address/width/window facts are not reconstructed.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    fn preflight_bound_user_instruction<'guard, 'scope>(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        is_compressed: bool,
        scope: &'scope ActiveHostInstructionAccessScope,
        data_guard: Option<&'guard ActiveHostExecutionGuard<'scope>>,
    ) -> Result<BoundUserPreflight<'guard, 'scope>, String> {
        let mut outcome = BoundUserPreflight {
            handled: false,
            prepared: None,
            control: None,
        };
        if !self.call_gate.is_user_mode(state) {
            return Ok(outcome);
        }
        if is_compressed {
            self.call_gate.handle_physical_exception(
                state,
                TrapCause::IllegalInstruction,
                instruction,
            )?;
            outcome.handled = true;
            return Ok(outcome);
        }

        let opcode = instruction & 0x7f;
        let funct3 = (instruction >> 12) & 0x7;
        if opcode == 0x73 {
            let is_ecall = funct3 == 0 && (instruction >> 20) == 0;
            if !is_ecall {
                self.call_gate.handle_physical_exception(
                    state,
                    TrapCause::IllegalInstruction,
                    instruction,
                )?;
                outcome.handled = true;
                return Ok(outcome);
            }
        }

        let jump_target = match opcode {
            0x67 if funct3 == 0 => {
                let rs1 = ((instruction >> 15) & 0x1f) as usize;
                Some(
                    Self::read_decoded_register(state, rs1)
                        .wrapping_add((instruction as i32 >> 20) as u32)
                        & !1,
                )
            }
            0x03 | 0x23 => {
                let is_store = opcode == 0x23;
                let len = match (is_store, funct3) {
                    (false, 0x0 | 0x4) | (true, 0x0) => Some(1),
                    (false, 0x1 | 0x5) | (true, 0x1) => Some(2),
                    (false, 0x2) | (true, 0x2) => Some(4),
                    _ => None,
                };
                if let Some(len) = len {
                    let rs1 = ((instruction >> 15) & 0x1f) as usize;
                    let immediate = if is_store {
                        self.decode_store_immediate(instruction)
                    } else {
                        (instruction as i32 >> 20) as u32
                    };
                    let address = Self::read_decoded_register(state, rs1).wrapping_add(immediate);
                    if len > 1 && address % len != 0 {
                        self.call_gate.handle_physical_exception(
                            state,
                            if is_store {
                                TrapCause::StoreAccess
                            } else {
                                TrapCause::LoadAccess
                            },
                            address,
                        )?;
                        outcome.handled = true;
                        return Ok(outcome);
                    }
                    if let Some(guard) = data_guard {
                        let prepared = match (is_store, len) {
                            (false, 1) => state
                                .prepare_instruction_data_scalar::<1>(address, false, guard)
                                .map(|access| PreparedHostDataInstruction::Load8 {
                                    access,
                                    rd: ((instruction >> 7) & 0x1f) as usize,
                                    signed: funct3 == 0,
                                }),
                            (false, 2) => state
                                .prepare_instruction_data_scalar::<2>(address, false, guard)
                                .map(|access| PreparedHostDataInstruction::Load16 {
                                    access,
                                    rd: ((instruction >> 7) & 0x1f) as usize,
                                    signed: funct3 == 1,
                                }),
                            (false, 4) => state
                                .prepare_instruction_data_scalar::<4>(address, false, guard)
                                .map(|access| PreparedHostDataInstruction::Load32 {
                                    access,
                                    rd: ((instruction >> 7) & 0x1f) as usize,
                                }),
                            (true, 1) => state
                                .prepare_instruction_data_scalar::<1>(address, true, guard)
                                .map(|access| PreparedHostDataInstruction::Store8 {
                                    access,
                                    value: Self::read_decoded_register(
                                        state,
                                        ((instruction >> 20) & 0x1f) as usize,
                                    ),
                                }),
                            (true, 2) => state
                                .prepare_instruction_data_scalar::<2>(address, true, guard)
                                .map(|access| PreparedHostDataInstruction::Store16 {
                                    access,
                                    value: Self::read_decoded_register(
                                        state,
                                        ((instruction >> 20) & 0x1f) as usize,
                                    ),
                                }),
                            (true, 4) => state
                                .prepare_instruction_data_scalar::<4>(address, true, guard)
                                .map(|access| PreparedHostDataInstruction::Store32 {
                                    access,
                                    value: Self::read_decoded_register(
                                        state,
                                        ((instruction >> 20) & 0x1f) as usize,
                                    ),
                                }),
                            _ => unreachable!("validated RV32 scalar width"),
                        };
                        match prepared {
                            Ok(prepared) => outcome.prepared = Some(prepared),
                            Err(fault) => {
                                self.handle_data_access_fault(instruction, state, fault)?;
                                outcome.handled = true;
                                return Ok(outcome);
                            }
                        }
                    }
                }
                None
            }
            _ => None,
        };

        if let Some(target) = jump_target {
            if self.call_gate.user_jump_leaves_slot(state, target) {
                self.call_gate
                    .handle_physical_exception(state, TrapCause::BadJump, target)?;
                outcome.handled = true;
                return Ok(outcome);
            }
            let accepted = if state.requires_host_memory_routing() {
                #[cfg(feature = "mmu-flow-profile")]
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::HostBbFetchJumpAttempts,
                );
                match state.fetch_instruction_at_bound(scope, target, state.pc) {
                    Ok(_) => true,
                    Err(fault) if fault.is_terminal() => return Err(fault.into_detail()),
                    Err(_) => false,
                }
            } else {
                self.call_gate.prepare_user_jump_target(state, target)
            };
            if !accepted {
                self.call_gate.handle_physical_exception(
                    state,
                    TrapCause::InstructionAccess,
                    target,
                )?;
                outcome.handled = true;
                return Ok(outcome);
            }
        }

        let is_breakpoint = opcode == 0x73 && funct3 == 0 && instruction >> 20 == 1;
        if is_breakpoint {
            self.call_gate.handle_physical_exception(
                state,
                TrapCause::IllegalInstruction,
                instruction,
            )?;
            outcome.handled = true;
        }
        Ok(outcome)
    }

    /// Cache-hit preflight which consumes the immutable fields decoded during
    /// cold block assembly. Dynamic facts (register values, branch outcome,
    /// effective address and live F/D-window authorization) are still produced
    /// immediately before the instruction and never cached across executions.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    fn preflight_prepared_bound_user_instruction<'guard, 'scope>(
        &mut self,
        prepared: &PreparedHostCachedInstruction,
        state: &mut VMState,
        proof: &ActiveHostBlockProof<'scope>,
        data_guard: Option<&'guard ActiveHostExecutionGuard<'scope>>,
        user_mode: bool,
        execution_class: PreparedHostExecutionClass,
    ) -> Result<BoundUserPreflight<'guard, 'scope>, String> {
        // Only non-straight instructions reach this function. KERNEL control
        // flow still needs the dynamic next-PC fact consumed by the prepared
        // body; all other KERNEL kinds retain their body-side execution.
        if !user_mode {
            return if matches!(
                prepared.kind,
                HostDecodedKind::Jal | HostDecodedKind::Jalr | HostDecodedKind::Branch
            ) {
                self.preflight_prepared_bound_user_control(prepared, state, proof, false)
            } else {
                Ok(BoundUserPreflight::empty())
            };
        }
        match execution_class {
            PreparedHostExecutionClass::StraightAlu => Ok(BoundUserPreflight::empty()),
            PreparedHostExecutionClass::Memory => {
                self.preflight_prepared_bound_user_memory(prepared, state, data_guard)
            }
            PreparedHostExecutionClass::Control => {
                self.preflight_prepared_bound_user_control(prepared, state, proof, true)
            }
            PreparedHostExecutionClass::TrapOrUnsupported => {
                self.preflight_prepared_bound_user_trap(prepared, state)
            }
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    fn preflight_prepared_bound_user_control<'guard, 'scope>(
        &mut self,
        prepared: &PreparedHostCachedInstruction,
        state: &mut VMState,
        proof: &ActiveHostBlockProof<'scope>,
        user_mode: bool,
    ) -> Result<BoundUserPreflight<'guard, 'scope>, String> {
        let mut outcome = BoundUserPreflight::empty();
        outcome.control = match prepared.kind {
            HostDecodedKind::Jal => Some(PreparedHostControlFlow {
                next_pc: state.pc.wrapping_add(prepared.imm),
            }),
            HostDecodedKind::Jalr if prepared.funct3 == 0 => Some(PreparedHostControlFlow {
                next_pc: Self::read_decoded_register(state, prepared.rs1 as usize)
                    .wrapping_add(prepared.imm)
                    & !1,
            }),
            HostDecodedKind::Branch => {
                let lhs = Self::read_decoded_register(state, prepared.rs1 as usize);
                let rhs = Self::read_decoded_register(state, prepared.rs2 as usize);
                let taken = match prepared.funct3 {
                    0x0 => Some(lhs == rhs),
                    0x1 => Some(lhs != rhs),
                    0x4 => Some((lhs as i32) < (rhs as i32)),
                    0x5 => Some((lhs as i32) >= (rhs as i32)),
                    0x6 => Some(lhs < rhs),
                    0x7 => Some(lhs >= rhs),
                    _ => None,
                };
                taken.map(|taken| PreparedHostControlFlow {
                    next_pc: if taken {
                        state.pc.wrapping_add(prepared.imm)
                    } else {
                        state.pc.wrapping_add(4)
                    },
                })
            }
            _ => None,
        };

        if !user_mode {
            return Ok(outcome);
        }

        if let Some(control) = outcome.control
            && prepared.kind == HostDecodedKind::Jalr
        {
            let target = control.next_pc;
            if self
                .call_gate
                .bound_user_jump_leaves_slot(state, target, proof.user_slot_base())
            {
                self.call_gate
                    .handle_physical_exception(state, TrapCause::BadJump, target)?;
                outcome.handled = true;
                return Ok(outcome);
            }
            let accepted = if state.requires_host_memory_routing() {
                #[cfg(feature = "mmu-flow-profile")]
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::HostBbFetchJumpAttempts,
                );
                match state.fetch_instruction_at_bound(proof.scope(), target, state.pc) {
                    Ok(_) => true,
                    Err(fault) if fault.is_terminal() => return Err(fault.into_detail()),
                    Err(_) => false,
                }
            } else {
                self.call_gate.prepare_user_jump_target(state, target)
            };
            if !accepted {
                self.call_gate.handle_physical_exception(
                    state,
                    TrapCause::InstructionAccess,
                    target,
                )?;
                outcome.handled = true;
            }
        }

        Ok(outcome)
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    fn preflight_prepared_bound_user_memory<'guard, 'scope>(
        &mut self,
        prepared: &PreparedHostCachedInstruction,
        state: &mut VMState,
        data_guard: Option<&'guard ActiveHostExecutionGuard<'scope>>,
    ) -> Result<BoundUserPreflight<'guard, 'scope>, String> {
        let mut outcome = BoundUserPreflight::empty();
        let is_store = matches!(prepared.kind, HostDecodedKind::Store);
        let len = match (is_store, prepared.funct3) {
            (false, 0x0 | 0x4) | (true, 0x0) => Some(1),
            (false, 0x1 | 0x5) | (true, 0x1) => Some(2),
            (false, 0x2) | (true, 0x2) => Some(4),
            _ => None,
        };
        let Some(len) = len else {
            return Ok(outcome);
        };
        let address =
            Self::read_decoded_register(state, prepared.rs1 as usize).wrapping_add(prepared.imm);
        if len > 1 && address % len != 0 {
            self.call_gate.handle_physical_exception(
                state,
                if is_store {
                    TrapCause::StoreAccess
                } else {
                    TrapCause::LoadAccess
                },
                address,
            )?;
            outcome.handled = true;
            return Ok(outcome);
        }
        let Some(guard) = data_guard else {
            return Ok(outcome);
        };
        let host_data = match (is_store, len) {
            (false, 1) => state
                .prepare_instruction_data_scalar::<1>(address, false, guard)
                .map(|access| PreparedHostDataInstruction::Load8 {
                    access,
                    rd: prepared.rd as usize,
                    signed: prepared.funct3 == 0,
                }),
            (false, 2) => state
                .prepare_instruction_data_scalar::<2>(address, false, guard)
                .map(|access| PreparedHostDataInstruction::Load16 {
                    access,
                    rd: prepared.rd as usize,
                    signed: prepared.funct3 == 1,
                }),
            (false, 4) => state
                .prepare_instruction_data_scalar::<4>(address, false, guard)
                .map(|access| PreparedHostDataInstruction::Load32 {
                    access,
                    rd: prepared.rd as usize,
                }),
            (true, 1) => state
                .prepare_instruction_data_scalar::<1>(address, true, guard)
                .map(|access| PreparedHostDataInstruction::Store8 {
                    access,
                    value: Self::read_decoded_register(state, prepared.rs2 as usize),
                }),
            (true, 2) => state
                .prepare_instruction_data_scalar::<2>(address, true, guard)
                .map(|access| PreparedHostDataInstruction::Store16 {
                    access,
                    value: Self::read_decoded_register(state, prepared.rs2 as usize),
                }),
            (true, 4) => state
                .prepare_instruction_data_scalar::<4>(address, true, guard)
                .map(|access| PreparedHostDataInstruction::Store32 {
                    access,
                    value: Self::read_decoded_register(state, prepared.rs2 as usize),
                }),
            _ => unreachable!("validated RV32 scalar width"),
        };
        match host_data {
            Ok(prepared_data) => outcome.prepared = Some(prepared_data),
            Err(fault) => {
                self.handle_data_access_fault(prepared.instruction, state, fault)?;
                outcome.handled = true;
            }
        }
        Ok(outcome)
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    fn preflight_prepared_bound_user_trap<'guard, 'scope>(
        &mut self,
        prepared: &PreparedHostCachedInstruction,
        state: &mut VMState,
    ) -> Result<BoundUserPreflight<'guard, 'scope>, String> {
        let mut outcome = BoundUserPreflight::empty();
        if prepared.is_compressed
            || matches!(prepared.kind, HostDecodedKind::System)
                && !(prepared.funct3 == 0 && prepared.imm == 0)
        {
            self.call_gate.handle_physical_exception(
                state,
                TrapCause::IllegalInstruction,
                prepared.instruction,
            )?;
            outcome.handled = true;
        }
        Ok(outcome)
    }

    fn handle_instruction_error(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        error: String,
    ) -> Result<(), String> {
        if !self.call_gate.is_enabled() {
            return Err(error);
        }
        // An already-classified termination passes through untouched. Rewriting one as
        // a physical exception would relabel it: a kernel/host fault could become a trap
        // the kernel is asked to handle, and exhaustion inside an HCALL's fee check
        // would be reported as an illegal `ecall` — turning a resource failure into a
        // trusted-code fault, which §7.2 forbids.
        if is_typed_exit_error(&error) {
            return Err(error);
        }

        let opcode = instruction & 0x7F;
        let (cause, trap_value) = match opcode {
            0x03 => {
                let rs1 = ((instruction >> 15) & 0x1F) as usize;
                let address = Self::read_decoded_register(state, rs1)
                    .wrapping_add((instruction as i32 >> 20) as u32);
                (TrapCause::LoadAccess, address)
            }
            0x23 => {
                let rs1 = ((instruction >> 15) & 0x1F) as usize;
                let address = Self::read_decoded_register(state, rs1)
                    .wrapping_add(self.decode_store_immediate(instruction));
                (TrapCause::StoreAccess, address)
            }
            _ => (TrapCause::IllegalInstruction, instruction),
        };
        self.call_gate
            .handle_physical_exception(state, cause, trap_value)?;
        Ok(())
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn handle_data_access_fault(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        fault: AccessFault,
    ) -> Result<(), String> {
        if fault.is_terminal() || !self.call_gate.is_enabled() {
            return Err(fault.into_detail());
        }
        // Class is already known, so no String prefix decides the Host path.
        let rs1 = ((instruction >> 15) & 31) as usize;
        let store = instruction & 0x7f == 0x23;
        let immediate = if store {
            self.decode_store_immediate(instruction)
        } else {
            (instruction as i32 >> 20) as u32
        };
        let address = Self::read_decoded_register(state, rs1).wrapping_add(immediate);
        self.call_gate.handle_physical_exception(
            state,
            if store {
                TrapCause::StoreAccess
            } else {
                TrapCause::LoadAccess
            },
            address,
        )?;
        Ok(())
    }

    /// Execute LUI instruction

    /// Execute LUI instruction
    #[inline(always)]
    fn execute_lui(&self, instruction: u32, state: &mut VMState) -> Result<(), String> {
        let rd = ((instruction >> 7) & 0x1F) as usize;
        let imm = instruction & 0xFFFFF000;

        if rd != 0 {
            Self::write_decoded_register(state, rd, imm);
        }

        state.pc += 4;
        Ok(())
    }

    /// Execute AUIPC instruction
    #[inline(always)]
    fn execute_auipc(&self, instruction: u32, state: &mut VMState) -> Result<(), String> {
        let rd = ((instruction >> 7) & 0x1F) as usize;
        let imm = instruction & 0xFFFFF000;

        if rd != 0 {
            Self::write_decoded_register(state, rd, state.pc.wrapping_add(imm));
        }

        state.pc += 4;
        Ok(())
    }

    /// Execute JAL instruction
    #[inline(always)]
    fn execute_jal(&self, instruction: u32, state: &mut VMState) -> Result<(), String> {
        let rd = ((instruction >> 7) & 0x1F) as usize;
        let imm = self.decode_jal_immediate(instruction);
        let target = state.pc.wrapping_add(imm);
        // USER direct edges are checked at admission; Kernel code is trusted.
        // The next normal fetch still enforces the live executable mapping.

        if rd != 0 {
            Self::write_decoded_register(state, rd, state.pc + 4);
        }
        #[cfg(feature = "e06-sparse")]
        super::e06_sparse::jump(state.pc, target, state.get_register(1), rd as u32);
        state.pc = target;
        Ok(())
    }

    /// Execute JALR instruction
    #[inline(always)]
    fn execute_jalr(&self, instruction: u32, state: &mut VMState) -> Result<(), String> {
        if (instruction >> 12) & 0x7 != 0 {
            return Err("Unknown JALR funct3".to_string());
        }

        let rd = ((instruction >> 7) & 0x1F) as usize;
        let rs1 = ((instruction >> 15) & 0x1F) as usize;
        let imm = (instruction as i32 >> 20) as u32;

        // Spec: clear bit 0; IALIGN=32 still rejects bit1=1 (check before rd/pc commit).
        let target = VMState::check_ialign32(
            Self::read_decoded_register(state, rs1).wrapping_add(imm) & !1,
        )?;

        if rd != 0 {
            Self::write_decoded_register(state, rd, state.pc + 4);
        }
        #[cfg(feature = "e06-sparse")]
        super::e06_sparse::jump(state.pc, target, state.get_register(1), rd as u32);
        state.pc = target;
        Ok(())
    }

    /// Execute branch instruction
    #[inline(always)]
    fn execute_branch(&self, instruction: u32, state: &mut VMState) -> Result<(), String> {
        let rs1 = ((instruction >> 15) & 0x1F) as usize;
        let rs2 = ((instruction >> 20) & 0x1F) as usize;
        let funct3 = (instruction >> 12) & 0x7;
        let imm = self.decode_branch_immediate(instruction);

        let should_branch = {
            let rs1_val = Self::read_decoded_register(state, rs1);
            let rs2_val = Self::read_decoded_register(state, rs2);
            match funct3 {
                0x0 => rs1_val == rs2_val,                   // BEQ
                0x1 => rs1_val != rs2_val,                   // BNE
                0x4 => (rs1_val as i32) < (rs2_val as i32),  // BLT
                0x5 => (rs1_val as i32) >= (rs2_val as i32), // BGE
                0x6 => rs1_val < rs2_val,                    // BLTU
                0x7 => rs1_val >= rs2_val,                   // BGEU
                _ => return Err("Unknown branch instruction".to_string()),
            }
        };

        #[cfg(feature = "e06-sparse")]
        let source = state.pc;
        if should_branch {
            // Same admitted/trusted direct-edge contract as JAL: no mode query.
            state.pc = state.pc.wrapping_add(imm);
        } else {
            state.pc += 4;
        }

        #[cfg(feature = "e06-sparse")]
        super::e06_sparse::branch(source, state.pc);
        Ok(())
    }

    /// Execute load instruction (also used by the dense perf loop).
    pub(crate) fn execute_load_for_fast(
        &self,
        instruction: u32,
        state: &mut VMState,
    ) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            self.execute_load(instruction, state, None)
                .map_err(AccessFault::into_detail)
        }
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        {
            self.execute_software_load(instruction, state)
        }
    }

    /// Execute store instruction (also used by the dense perf loop).
    pub(crate) fn execute_store_for_fast(
        &self,
        instruction: u32,
        state: &mut VMState,
    ) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            self.execute_store(instruction, state, None)
                .map_err(AccessFault::into_detail)
        }
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        {
            self.execute_software_store(instruction, state)
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    fn execute_prepared_host_data(
        &self,
        state: &mut VMState,
        prepared: PreparedHostDataInstruction<'_, '_>,
    ) -> Result<(), AccessFault> {
        match prepared {
            PreparedHostDataInstruction::Load8 { access, rd, signed } => {
                #[cfg(feature = "workload-measurement")]
                let address = access.guest_address();
                let byte = state.load_instruction_scalar_prepared(access)? as u8;
                let value = if signed {
                    byte as i8 as i32 as u32
                } else {
                    u32::from(byte)
                };
                if rd != 0 {
                    Self::write_decoded_register(state, rd, value);
                }
                #[cfg(feature = "workload-measurement")]
                state.observe_security_read(address, 1);
                #[cfg(feature = "workload-measurement")]
                state.observe_user_memory(address, 1, false, value);
            }
            PreparedHostDataInstruction::Load16 { access, rd, signed } => {
                #[cfg(feature = "workload-measurement")]
                let address = access.guest_address();
                let half = state.load_instruction_scalar_prepared(access)? as u16;
                let value = if signed {
                    half as i16 as i32 as u32
                } else {
                    u32::from(half)
                };
                if rd != 0 {
                    Self::write_decoded_register(state, rd, value);
                }
                #[cfg(feature = "workload-measurement")]
                state.observe_security_read(address, 2);
                #[cfg(feature = "workload-measurement")]
                state.observe_user_memory(address, 2, false, value);
            }
            PreparedHostDataInstruction::Load32 { access, rd } => {
                #[cfg(feature = "workload-measurement")]
                let address = access.guest_address();
                let value = state.load_instruction_scalar_prepared(access)?;
                if rd != 0 {
                    Self::write_decoded_register(state, rd, value);
                }
                #[cfg(feature = "workload-measurement")]
                state.observe_security_read(address, 4);
                #[cfg(feature = "workload-measurement")]
                state.observe_user_memory(address, 4, false, value);
            }
            PreparedHostDataInstruction::Store8 { access, value } => {
                #[cfg(feature = "workload-measurement")]
                let address = access.guest_address();
                state.store_instruction_scalar_prepared(access, value)?;
                #[cfg(feature = "workload-measurement")]
                state.observe_user_memory(address, 1, true, value);
            }
            PreparedHostDataInstruction::Store16 { access, value } => {
                #[cfg(feature = "workload-measurement")]
                let address = access.guest_address();
                state.store_instruction_scalar_prepared(access, value)?;
                #[cfg(feature = "workload-measurement")]
                state.observe_user_memory(address, 2, true, value);
            }
            PreparedHostDataInstruction::Store32 { access, value } => {
                #[cfg(feature = "workload-measurement")]
                let address = access.guest_address();
                state.store_instruction_scalar_prepared(access, value)?;
                #[cfg(feature = "workload-measurement")]
                state.observe_user_memory(address, 4, true, value);
            }
        }
        state.pc += 4;
        Ok(())
    }

    /// Execute load instruction
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    fn execute_load(
        &self,
        instruction: u32,
        state: &mut VMState,
        data_guard: Option<&ActiveHostExecutionGuard<'_>>,
    ) -> Result<(), AccessFault> {
        let rd = ((instruction >> 7) & 0x1F) as usize;
        let rs1 = ((instruction >> 15) & 0x1F) as usize;
        let funct3 = (instruction >> 12) & 0x7;
        let imm = ((instruction as i32) >> 20) as u32;

        let address = Self::read_decoded_register(state, rs1).wrapping_add(imm);

        macro_rules! load_scalar {
            ($width:literal) => {
                if let Some(guard) = data_guard {
                    state.load_instruction_scalar_scoped::<$width>(address, guard)
                } else {
                    state.load_instruction_scalar::<$width>(address)
                }
            };
        }

        let value = match funct3 {
            // LB — sign-extend byte
            0x0 => {
                let b = load_scalar!(1)? as u8;
                b as i8 as i32 as u32
            }
            // LH — sign-extend halfword
            0x1 => {
                let h = load_scalar!(2)? as u16;
                h as i16 as i32 as u32
            }
            0x2 => load_scalar!(4)?,
            0x4 => load_scalar!(1)?,
            0x5 => load_scalar!(2)?,
            _ => {
                return Err(AccessFault::GuestAccess(format!(
                    "Unknown load funct3={funct3:#x}"
                )));
            }
        };

        if rd != 0 {
            Self::write_decoded_register(state, rd, value);
        }

        #[cfg(feature = "workload-measurement")]
        state.observe_security_read(address, 1 << (funct3 & 3));
        #[cfg(feature = "workload-measurement")]
        state.observe_user_memory(address, 1 << (funct3 & 3), false, value);

        state.pc += 4;
        Ok(())
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    fn execute_decoded_host_load(
        &self,
        state: &mut VMState,
        rd: u8,
        rs1: u8,
        funct3: u8,
        imm: u32,
        data_guard: Option<&ActiveHostExecutionGuard<'_>>,
    ) -> Result<(), AccessFault> {
        let address = Self::read_decoded_register(state, rs1 as usize).wrapping_add(imm);
        macro_rules! load_scalar {
            ($width:literal) => {
                if let Some(guard) = data_guard {
                    state.load_instruction_scalar_scoped::<$width>(address, guard)
                } else {
                    state.load_instruction_scalar::<$width>(address)
                }
            };
        }
        let value = match funct3 {
            0x0 => load_scalar!(1)? as u8 as i8 as i32 as u32,
            0x1 => load_scalar!(2)? as u16 as i16 as i32 as u32,
            0x2 => load_scalar!(4)?,
            0x4 => load_scalar!(1)?,
            0x5 => load_scalar!(2)?,
            _ => {
                return Err(AccessFault::GuestAccess(format!(
                    "Unknown load funct3={funct3:#x}"
                )));
            }
        };
        if rd != 0 {
            Self::write_decoded_register(state, rd as usize, value);
        }
        #[cfg(feature = "workload-measurement")]
        state.observe_security_read(address, 1 << (funct3 & 3));
        #[cfg(feature = "workload-measurement")]
        state.observe_user_memory(address, 1 << (funct3 & 3), false, value);
        state.pc += 4;
        Ok(())
    }

    /// Execute store instruction
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    fn execute_store(
        &self,
        instruction: u32,
        state: &mut VMState,
        data_guard: Option<&ActiveHostExecutionGuard<'_>>,
    ) -> Result<(), AccessFault> {
        let rs1 = ((instruction >> 15) & 0x1F) as usize;
        let rs2 = ((instruction >> 20) & 0x1F) as usize;
        let funct3 = (instruction >> 12) & 0x7;
        let imm = self.decode_store_immediate(instruction);

        let address = Self::read_decoded_register(state, rs1).wrapping_add(imm);
        let value = Self::read_decoded_register(state, rs2);

        macro_rules! store_scalar {
            ($width:literal) => {
                if let Some(guard) = data_guard {
                    state.store_instruction_scalar_scoped::<$width>(address, value, guard)
                } else {
                    state.store_instruction_scalar::<$width>(address, value)
                }
            };
        }

        match funct3 {
            0x0 => store_scalar!(1)?,
            0x1 => store_scalar!(2)?,
            0x2 => store_scalar!(4)?,
            _ => return Err(AccessFault::GuestAccess("Unknown store instruction".into())),
        }

        #[cfg(feature = "workload-measurement")]
        state.observe_user_memory(address, 1 << funct3, true, value);

        state.pc += 4;
        Ok(())
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    fn execute_decoded_host_store(
        &self,
        state: &mut VMState,
        rs1: u8,
        rs2: u8,
        funct3: u8,
        imm: u32,
        data_guard: Option<&ActiveHostExecutionGuard<'_>>,
    ) -> Result<(), AccessFault> {
        let address = Self::read_decoded_register(state, rs1 as usize).wrapping_add(imm);
        let value = Self::read_decoded_register(state, rs2 as usize);
        macro_rules! store_scalar {
            ($width:literal) => {
                if let Some(guard) = data_guard {
                    state.store_instruction_scalar_scoped::<$width>(address, value, guard)
                } else {
                    state.store_instruction_scalar::<$width>(address, value)
                }
            };
        }
        match funct3 {
            0x0 => store_scalar!(1)?,
            0x1 => store_scalar!(2)?,
            0x2 => store_scalar!(4)?,
            _ => return Err(AccessFault::GuestAccess("Unknown store instruction".into())),
        }
        #[cfg(feature = "workload-measurement")]
        state.observe_user_memory(address, 1 << funct3, true, value);
        state.pc += 4;
        Ok(())
    }

    /// Software-only scalar load.  Deployment artifacts without Host-MMU do
    /// not need to return the much larger structured Host fault union on every
    /// successful guest access; faults are converted at the cold trap edge.
    #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
    #[inline(always)]
    fn execute_software_load(&self, instruction: u32, state: &mut VMState) -> Result<(), String> {
        let rd = ((instruction >> 7) & 0x1F) as usize;
        let rs1 = ((instruction >> 15) & 0x1F) as usize;
        let funct3 = (instruction >> 12) & 0x7;
        let imm = ((instruction as i32) >> 20) as u32;
        let address = Self::read_decoded_register(state, rs1).wrapping_add(imm);

        let value = match funct3 {
            0x0 => state.load_byte(address)? as u8 as i8 as i32 as u32,
            0x1 => state.load_halfword(address)? as u16 as i16 as i32 as u32,
            0x2 => state.load_word(address)?,
            0x4 => state.load_byte(address)?,
            0x5 => state.load_halfword(address)?,
            _ => return Err(format!("Unknown load funct3={funct3:#x}")),
        };
        Self::write_decoded_register(state, rd, value);
        #[cfg(feature = "workload-measurement")]
        state.observe_security_read(address, 1 << (funct3 & 3));
        #[cfg(feature = "workload-measurement")]
        state.observe_user_memory(address, 1 << (funct3 & 3), false, value);
        state.pc += 4;
        Ok(())
    }

    /// Software-only scalar store counterpart to [`Self::execute_software_load`].
    #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
    #[inline(always)]
    fn execute_software_store(&self, instruction: u32, state: &mut VMState) -> Result<(), String> {
        let rs1 = ((instruction >> 15) & 0x1F) as usize;
        let rs2 = ((instruction >> 20) & 0x1F) as usize;
        let funct3 = (instruction >> 12) & 0x7;
        let address = Self::read_decoded_register(state, rs1)
            .wrapping_add(self.decode_store_immediate(instruction));
        let value = Self::read_decoded_register(state, rs2);

        match funct3 {
            0x0 => state.store_byte(address, value as u8)?,
            0x1 => state.store_halfword(address, value as u16)?,
            0x2 => state.store_word(address, value)?,
            _ => return Err("Unknown store instruction".into()),
        }
        #[cfg(feature = "workload-measurement")]
        state.observe_user_memory(address, 1 << funct3, true, value);
        state.pc += 4;
        Ok(())
    }

    /// Execute immediate arithmetic instruction
    #[inline(always)]
    fn execute_immediate(&self, instruction: u32, state: &mut VMState) -> Result<(), String> {
        let rd = ((instruction >> 7) & 0x1F) as usize;
        let rs1 = ((instruction >> 15) & 0x1F) as usize;
        let funct3 = (instruction >> 12) & 0x7;
        let funct7 = (instruction >> 25) & 0x7F;
        let imm = ((instruction as i32) >> 20) as u32;

        let rs1_val = Self::read_decoded_register(state, rs1);

        let result = match funct3 {
            0x0 => rs1_val.wrapping_add(imm), // ADDI
            0x2 => {
                if (rs1_val as i32) < (imm as i32) {
                    1
                } else {
                    0
                }
            } // SLTI
            0x3 => {
                if rs1_val < imm {
                    1
                } else {
                    0
                }
            } // SLTIU
            0x4 => rs1_val ^ imm,             // XORI
            0x6 => rs1_val | imm,             // ORI
            0x7 => rs1_val & imm,             // ANDI
            // RV32I shift-immediate encodings use imm[11:5] as an opcode field,
            // not as part of the shift amount. Accept only the encodings assigned
            // by the frozen RV32IM profile; every other funct7 is reserved.
            0x1 if funct7 == 0x00 => rs1_val << (imm & 0x1F), // SLLI
            0x5 if funct7 == 0x00 => rs1_val >> (imm & 0x1F), // SRLI
            0x5 if funct7 == 0x20 => ((rs1_val as i32) >> (imm & 0x1F)) as u32, // SRAI
            _ => return Err("Unknown immediate instruction".to_string()),
        };

        if rd != 0 {
            Self::write_decoded_register(state, rd, result);
        }

        state.pc += 4;
        Ok(())
    }

    /// Execute register arithmetic instruction
    #[inline(always)]
    fn execute_register(&self, instruction: u32, state: &mut VMState) -> Result<(), String> {
        let rd = ((instruction >> 7) & 0x1F) as usize;
        let rs1 = ((instruction >> 15) & 0x1F) as usize;
        let rs2 = ((instruction >> 20) & 0x1F) as usize;
        let funct3 = (instruction >> 12) & 0x7;
        let funct7 = (instruction >> 25) & 0x7F;

        let rs1_val = Self::read_decoded_register(state, rs1);
        let rs2_val = Self::read_decoded_register(state, rs2);

        let result = match (funct3, funct7) {
            (0x0, 0x0) => rs1_val.wrapping_add(rs2_val),  // ADD
            (0x0, 0x20) => rs1_val.wrapping_sub(rs2_val), // SUB
            (0x1, 0x0) => rs1_val << (rs2_val & 0x1F),    // SLL
            (0x2, 0x0) => {
                if (rs1_val as i32) < (rs2_val as i32) {
                    1
                } else {
                    0
                }
            } // SLT
            (0x3, 0x0) => {
                if rs1_val < rs2_val {
                    1
                } else {
                    0
                }
            } // SLTU
            (0x4, 0x0) => rs1_val ^ rs2_val,              // XOR
            (0x5, 0x0) => rs1_val >> (rs2_val & 0x1F),    // SRL
            (0x5, 0x20) => ((rs1_val as i32) >> (rs2_val & 0x1F)) as u32, // SRA
            (0x6, 0x0) => rs1_val | rs2_val,              // OR
            (0x7, 0x0) => rs1_val & rs2_val,              // AND
            // M extension instructions
            (0x0, 0x1) => self.mul(rs1_val, rs2_val), // MUL
            (0x1, 0x1) => self.mulh(rs1_val, rs2_val), // MULH
            (0x2, 0x1) => self.mulhsu(rs1_val, rs2_val), // MULHSU
            (0x3, 0x1) => self.mulhu(rs1_val, rs2_val), // MULHU
            (0x4, 0x1) => self.div(rs1_val, rs2_val), // DIV
            (0x5, 0x1) => self.divu(rs1_val, rs2_val), // DIVU
            (0x6, 0x1) => self.rem(rs1_val, rs2_val), // REM
            (0x7, 0x1) => self.remu(rs1_val, rs2_val), // REMU
            _ => return Err("Unknown register instruction".to_string()),
        };

        if rd != 0 {
            Self::write_decoded_register(state, rd, result);
        }

        state.pc += 4;
        Ok(())
    }

    /// Decode JAL immediate value
    #[inline(always)]
    fn decode_jal_immediate(&self, instruction: u32) -> u32 {
        let imm_20 = (instruction >> 31) & 1;
        let imm_10_1 = (instruction >> 21) & 0x3FF;
        let imm_11 = (instruction >> 20) & 1;
        let imm_19_12 = (instruction >> 12) & 0xFF;

        let imm = (imm_20 << 20) | (imm_19_12 << 12) | (imm_11 << 11) | (imm_10_1 << 1);

        // Sign extend
        if imm_20 == 1 { imm | 0xFFE00000 } else { imm }
    }

    /// Decode branch immediate value
    #[inline(always)]
    fn decode_branch_immediate(&self, instruction: u32) -> u32 {
        let imm_12 = (instruction >> 31) & 1;
        let imm_10_5 = (instruction >> 25) & 0x3F;
        let imm_4_1 = (instruction >> 8) & 0xF;
        let imm_11 = (instruction >> 7) & 1;

        let imm = (imm_12 << 12) | (imm_11 << 11) | (imm_10_5 << 5) | (imm_4_1 << 1);

        // Sign extend
        if imm_12 == 1 { imm | 0xFFFFE000 } else { imm }
    }

    /// Decode store immediate value
    #[inline(always)]
    fn decode_store_immediate(&self, instruction: u32) -> u32 {
        let imm_11_5 = (instruction >> 25) & 0x7F;
        let imm_4_0 = (instruction >> 7) & 0x1F;

        let imm = (imm_11_5 << 5) | imm_4_0;

        // Sign extend
        if (imm_11_5 >> 6) == 1 {
            imm | 0xFFFFF000
        } else {
            imm
        }
    }

    /// MUL instruction implementation
    #[inline(always)]
    fn mul(&self, rs1: u32, rs2: u32) -> u32 {
        ((rs1 as i32).wrapping_mul(rs2 as i32)) as u32
    }

    /// MULH: signed × signed, high 32 bits of the 64-bit product.
    #[inline(always)]
    fn mulh(&self, rs1: u32, rs2: u32) -> u32 {
        let result = (rs1 as i32 as i64).wrapping_mul(rs2 as i32 as i64);
        (result >> 32) as u32
    }

    /// MULHSU: signed × unsigned, high 32 bits of the 64-bit product.
    #[inline(always)]
    fn mulhsu(&self, rs1: u32, rs2: u32) -> u32 {
        let result = (rs1 as i32 as i64).wrapping_mul(rs2 as u64 as i64);
        (result >> 32) as u32
    }

    /// MULHU: unsigned × unsigned, high 32 bits of the 64-bit product.
    #[inline(always)]
    fn mulhu(&self, rs1: u32, rs2: u32) -> u32 {
        let result = (rs1 as u64).wrapping_mul(rs2 as u64);
        (result >> 32) as u32
    }

    /// DIV instruction implementation
    #[inline(always)]
    fn div(&self, rs1: u32, rs2: u32) -> u32 {
        if rs2 == 0 {
            0xFFFFFFFF // -1 in two's complement
        } else if rs1 == 0x80000000 && rs2 == 0xFFFFFFFF {
            0x80000000 // Overflow case
        } else {
            (rs1 as i32).wrapping_div(rs2 as i32) as u32
        }
    }

    /// DIVU instruction implementation
    #[inline(always)]
    fn divu(&self, rs1: u32, rs2: u32) -> u32 {
        if rs2 == 0 {
            0xFFFFFFFF
        } else {
            rs1.wrapping_div(rs2)
        }
    }

    /// REM instruction implementation
    #[inline(always)]
    fn rem(&self, rs1: u32, rs2: u32) -> u32 {
        if rs2 == 0 {
            rs1
        } else if rs1 == 0x80000000 && rs2 == 0xFFFFFFFF {
            0
        } else {
            (rs1 as i32).wrapping_rem(rs2 as i32) as u32
        }
    }

    /// REMU instruction implementation
    #[inline(always)]
    fn remu(&self, rs1: u32, rs2: u32) -> u32 {
        if rs2 == 0 { rs1 } else { rs1.wrapping_rem(rs2) }
    }

    /// Execute one instruction in the tiny host-side SECURITY hook VM.
    ///
    /// CALL_ENTER modules run before the transaction's main CallGate is entered.
    /// The host supplies this small metering envelope and reads the module's
    /// return value; normal transaction execution still goes through
    /// [`Self::execute_instruction`].
    pub(crate) fn execute_security_hook_instruction(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        is_compressed: bool,
    ) -> Result<(), String> {
        state.ensure_execution_active()?;
        self.execute_instruction_body(instruction, state, metrics, is_compressed)
    }

    #[inline(always)]
    fn execute_instruction_body(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        is_compressed: bool,
    ) -> Result<(), String> {
        if self.uses_performance_metrics() {
            self.execute_instruction_body_with_metrics::<true>(
                instruction,
                state,
                metrics,
                is_compressed,
                false,
                false,
            )
        } else {
            self.execute_instruction_body_with_metrics::<false>(
                instruction,
                state,
                metrics,
                is_compressed,
                false,
                false,
            )
        }
    }

    #[inline(always)]
    pub(crate) fn uses_performance_metrics(&self) -> bool {
        matches!(self.strategy, ExecutionStrategy::PerformanceOptimized)
    }

    #[inline(always)]
    fn execute_instruction_body_with_metrics<const PERF: bool>(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        is_compressed: bool,
        bound_kernel_sequential: bool,
        bound_module_local: bool,
    ) -> Result<(), String> {
        let source_pc = state.pc;
        #[cfg(feature = "workload-measurement")]
        state.observe_workload_step(instruction);
        if PERF {
            metrics.record_perf_step();
        } else {
            metrics.record_step();
            state.csrs.bump_counters();
        }
        self.execute_instruction_body_semantics::<PERF>(
            instruction,
            state,
            metrics,
            is_compressed,
            source_pc,
            bound_kernel_sequential,
            bound_module_local,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            None,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            None,
        )
    }

    #[inline(always)]
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn execute_instruction_body_deferred_accounting<const PERF: bool>(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        is_compressed: bool,
        data_guard: Option<&ActiveHostExecutionGuard<'_>>,
        prepared_data: Option<PreparedHostDataInstruction<'_, '_>>,
    ) -> Result<(), String> {
        let source_pc = state.pc;
        #[cfg(feature = "workload-measurement")]
        state.observe_workload_step(instruction);
        self.execute_instruction_body_semantics::<PERF>(
            instruction,
            state,
            metrics,
            is_compressed,
            source_pc,
            false,
            false,
            data_guard,
            prepared_data,
        )
    }

    /// Execute a cache hit from fields decoded when the block was assembled.
    /// Charging and USER preflight remain eager and per instruction. The body
    /// consumes both immutable decoded operands and the immediately preceding
    /// preflight's dynamic control-flow fact.
    #[inline(always)]
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn execute_prepared_host_body_deferred<const PERF: bool>(
        &mut self,
        prepared: &PreparedHostCachedInstruction,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        data_guard: Option<&ActiveHostExecutionGuard<'_>>,
        prepared_data: Option<PreparedHostDataInstruction<'_, '_>>,
        prepared_control: Option<PreparedHostControlFlow>,
    ) -> Result<(), String> {
        // Count all cached jump body entries, including the ordinary and
        // sparsely profiled paths. These follow Gas and unhandled preflight;
        // a later encoding/IALIGN error still counts as a body entry, not a
        // successfully retired instruction. Formal release omits this block.
        #[cfg(feature = "mmu-flow-profile")]
        {
            use super::mmu_flow_profile::{Counter, increment};
            match (prepared.kind, prepared_control.is_some()) {
                (HostDecodedKind::Jal, true) => increment(Counter::HostBbJalPreparedControlBodies),
                (HostDecodedKind::Jal, false) => increment(Counter::HostBbJalFallbackControlBodies),
                (HostDecodedKind::Jalr, true) => {
                    increment(Counter::HostBbJalrPreparedControlBodies)
                }
                (HostDecodedKind::Jalr, false) => {
                    increment(Counter::HostBbJalrFallbackControlBodies)
                }
                _ => {}
            }
        }
        let instruction = prepared.instruction;
        let rd = prepared.rd;
        let rs1 = prepared.rs1;
        let rs2 = prepared.rs2;
        let funct3 = prepared.funct3;
        let funct7 = prepared.funct7;
        let imm = prepared.imm;
        let source_pc = state.pc;
        #[cfg(feature = "workload-measurement")]
        state.observe_workload_step(instruction);

        let result = match prepared.kind {
            HostDecodedKind::Compressed => Err(format!(
                "Unsupported compressed instruction 0x{instruction:04X} at PC=0x{:08X} (RV32C not enabled)",
                state.pc
            )),
            HostDecodedKind::Lui => {
                if rd != 0 {
                    Self::write_decoded_register(state, rd as usize, imm);
                }
                state.pc += 4;
                Ok(())
            }
            HostDecodedKind::Auipc => {
                if rd != 0 {
                    Self::write_decoded_register(state, rd as usize, state.pc.wrapping_add(imm));
                }
                state.pc += 4;
                Ok(())
            }
            HostDecodedKind::Jal => {
                let control = prepared_control.unwrap_or(PreparedHostControlFlow {
                    next_pc: state.pc.wrapping_add(imm),
                });
                if rd != 0 {
                    Self::write_decoded_register(state, rd as usize, state.pc + 4);
                }
                #[cfg(feature = "e06-sparse")]
                super::e06_sparse::jump(
                    source_pc,
                    control.next_pc,
                    state.get_register(1),
                    u32::from(rd),
                );
                state.pc = control.next_pc;
                Ok(())
            }
            HostDecodedKind::Jalr => {
                if funct3 != 0 {
                    Err("Unknown JALR funct3".to_string())
                } else {
                    let control = prepared_control.unwrap_or(PreparedHostControlFlow {
                        next_pc: Self::read_decoded_register(state, rs1 as usize).wrapping_add(imm)
                            & !1,
                    });
                    let target = VMState::check_ialign32(control.next_pc)?;
                    if rd != 0 {
                        Self::write_decoded_register(state, rd as usize, state.pc + 4);
                    }
                    #[cfg(feature = "e06-sparse")]
                    super::e06_sparse::jump(
                        source_pc,
                        target,
                        state.get_register(1),
                        u32::from(rd),
                    );
                    state.pc = target;
                    Ok(())
                }
            }
            HostDecodedKind::Branch => {
                let valid_funct3 = match funct3 {
                    0x0 | 0x1 | 0x4 | 0x5 | 0x6 | 0x7 => true,
                    _ => {
                        return self.handle_instruction_error(
                            instruction,
                            state,
                            "Unknown branch instruction".to_string(),
                        );
                    }
                };
                debug_assert!(valid_funct3);
                let control = prepared_control.unwrap_or_else(|| {
                    let lhs = Self::read_decoded_register(state, rs1 as usize);
                    let rhs = Self::read_decoded_register(state, rs2 as usize);
                    let taken = match funct3 {
                        0x0 => lhs == rhs,
                        0x1 => lhs != rhs,
                        0x4 => (lhs as i32) < (rhs as i32),
                        0x5 => (lhs as i32) >= (rhs as i32),
                        0x6 => lhs < rhs,
                        0x7 => lhs >= rhs,
                        _ => unreachable!("validated branch funct3"),
                    };
                    PreparedHostControlFlow {
                        next_pc: if taken {
                            state.pc.wrapping_add(imm)
                        } else {
                            state.pc.wrapping_add(4)
                        },
                    }
                });
                #[cfg(feature = "e06-sparse")]
                super::e06_sparse::branch(state.pc, control.next_pc);
                state.pc = control.next_pc;
                Ok(())
            }
            HostDecodedKind::Load => {
                if !PERF {
                    metrics.record_memory_access();
                }
                let access = if let Some(prepared_data) = prepared_data {
                    self.execute_prepared_host_data(state, prepared_data)
                } else {
                    self.execute_decoded_host_load(state, rd, rs1, funct3, imm, data_guard)
                };
                match access {
                    Ok(()) => Ok(()),
                    Err(fault) => return self.handle_data_access_fault(instruction, state, fault),
                }
            }
            HostDecodedKind::Store => {
                if !PERF {
                    metrics.record_memory_access();
                }
                let access = if let Some(prepared_data) = prepared_data {
                    self.execute_prepared_host_data(state, prepared_data)
                } else {
                    self.execute_decoded_host_store(state, rs1, rs2, funct3, imm, data_guard)
                };
                match access {
                    Ok(()) => Ok(()),
                    Err(fault) => return self.handle_data_access_fault(instruction, state, fault),
                }
            }
            HostDecodedKind::Immediate => {
                let lhs = Self::read_decoded_register(state, rs1 as usize);
                let value = match funct3 {
                    0x0 => lhs.wrapping_add(imm),
                    0x2 => u32::from((lhs as i32) < (imm as i32)),
                    0x3 => u32::from(lhs < imm),
                    0x4 => lhs ^ imm,
                    0x6 => lhs | imm,
                    0x7 => lhs & imm,
                    0x1 if funct7 == 0 => lhs << (imm & 0x1f),
                    0x5 if funct7 == 0 => lhs >> (imm & 0x1f),
                    0x5 if funct7 == 0x20 => ((lhs as i32) >> (imm & 0x1f)) as u32,
                    _ => {
                        return self.handle_instruction_error(
                            instruction,
                            state,
                            "Unknown immediate instruction".to_string(),
                        );
                    }
                };
                if rd != 0 {
                    Self::write_decoded_register(state, rd as usize, value);
                }
                state.pc += 4;
                Ok(())
            }
            HostDecodedKind::Register => {
                let lhs = Self::read_decoded_register(state, rs1 as usize);
                let rhs = Self::read_decoded_register(state, rs2 as usize);
                let value = match (funct3, funct7) {
                    (0x0, 0x0) => lhs.wrapping_add(rhs),
                    (0x0, 0x20) => lhs.wrapping_sub(rhs),
                    (0x1, 0x0) => lhs << (rhs & 0x1f),
                    (0x2, 0x0) => u32::from((lhs as i32) < (rhs as i32)),
                    (0x3, 0x0) => u32::from(lhs < rhs),
                    (0x4, 0x0) => lhs ^ rhs,
                    (0x5, 0x0) => lhs >> (rhs & 0x1f),
                    (0x5, 0x20) => ((lhs as i32) >> (rhs & 0x1f)) as u32,
                    (0x6, 0x0) => lhs | rhs,
                    (0x7, 0x0) => lhs & rhs,
                    (0x0, 0x1) => self.mul(lhs, rhs),
                    (0x1, 0x1) => self.mulh(lhs, rhs),
                    (0x2, 0x1) => self.mulhsu(lhs, rhs),
                    (0x3, 0x1) => self.mulhu(lhs, rhs),
                    (0x4, 0x1) => self.div(lhs, rhs),
                    (0x5, 0x1) => self.divu(lhs, rhs),
                    (0x6, 0x1) => self.rem(lhs, rhs),
                    (0x7, 0x1) => self.remu(lhs, rhs),
                    _ => {
                        return self.handle_instruction_error(
                            instruction,
                            state,
                            "Unknown register instruction".to_string(),
                        );
                    }
                };
                if rd != 0 {
                    Self::write_decoded_register(state, rd as usize, value);
                }
                state.pc += 4;
                Ok(())
            }
            HostDecodedKind::Fence if funct3 == 0 => {
                state.pc += 4;
                Ok(())
            }
            HostDecodedKind::Fence => Err(format!(
                "Unsupported MISC-MEM funct3={funct3:#x} (instr=0x{instruction:08X})"
            )),
            HostDecodedKind::System => {
                Err("cached Host SYSTEM instruction violated the basic-block boundary".to_string())
            }
            HostDecodedKind::Atomic => Err(format!(
                "Unsupported atomic instruction 0x{instruction:08X} at PC=0x{:08X} (RV32A not enabled)",
                state.pc
            )),
            HostDecodedKind::Unknown { opcode } => Err(format!(
                "Unknown opcode 0x{opcode:02X} (instr=0x{instruction:08X}) at PC=0x{:08X}",
                state.pc
            )),
        };

        match result {
            Ok(()) => {
                state.validate_security_control_flow(source_pc, state.pc)?;
                #[cfg(feature = "workload-measurement")]
                {
                    state.observe_user_transfer(instruction, source_pc, state.pc);
                    state.observe_function_transition(source_pc, state.pc);
                }
                if state.pc != source_pc.wrapping_add(4) && self.call_gate.is_user_mode(state) {
                    state.record_instruction_successor(source_pc);
                } else {
                    state.clear_instruction_successor();
                }
                Ok(())
            }
            Err(error) => self.handle_instruction_error(instruction, state, error),
        }
    }

    #[inline(always)]
    fn execute_instruction_body_semantics<const PERF: bool>(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        is_compressed: bool,
        source_pc: u32,
        bound_kernel_sequential: bool,
        bound_module_local: bool,
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        data_guard: Option<&ActiveHostExecutionGuard<'_>>,
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        prepared_data: Option<PreparedHostDataInstruction<'_, '_>>,
    ) -> Result<(), String> {
        let perf = PERF;

        // Compressed (RV32C) is not implemented — fail loudly instead of skipping.
        let result = if is_compressed {
            Err(format!(
                "Unsupported compressed instruction 0x{instruction:04X} at PC=0x{:08X} (RV32C not enabled)",
                state.pc
            ))
        } else if instruction == txplane_abi::support::rv32_verify::LLVM_ABORT_SENTINEL {
            // The frozen LLVM unimp encoding must terminate in every mode before the permissive CSR write path.
            // Preserve the ordering of charging, metrics/CSR updates and error reporting.
            Err(format!("Illegal LLVM abort sentinel 0x{instruction:08X}"))
        } else {
            let opcode = instruction & 0x7F;

            match opcode {
                0x37 => self.execute_lui(instruction, state),
                0x17 => self.execute_auipc(instruction, state),
                0x6F => self.execute_jal(instruction, state),
                0x67 => self.execute_jalr(instruction, state),
                0x63 => self.execute_branch(instruction, state),
                0x03 => {
                    if !perf {
                        metrics.record_memory_access();
                    }
                    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
                    let result = if let Some(prepared) = prepared_data {
                        self.execute_prepared_host_data(state, prepared)
                    } else {
                        self.execute_load(instruction, state, data_guard)
                    };
                    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
                    match result {
                        Ok(()) => Ok(()),
                        Err(fault) => {
                            return self.handle_data_access_fault(instruction, state, fault);
                        }
                    }
                    #[cfg(not(all(
                        feature = "host-mmu",
                        target_os = "linux",
                        target_arch = "x86_64"
                    )))]
                    self.execute_software_load(instruction, state)
                }
                0x23 => {
                    if !perf {
                        metrics.record_memory_access();
                    }
                    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
                    let result = if let Some(prepared) = prepared_data {
                        self.execute_prepared_host_data(state, prepared)
                    } else {
                        self.execute_store(instruction, state, data_guard)
                    };
                    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
                    match result {
                        Ok(()) => Ok(()),
                        Err(fault) => {
                            return self.handle_data_access_fault(instruction, state, fault);
                        }
                    }
                    #[cfg(not(all(
                        feature = "host-mmu",
                        target_os = "linux",
                        target_arch = "x86_64"
                    )))]
                    self.execute_software_store(instruction, state)
                }
                0x13 => self.execute_immediate(instruction, state),
                0x33 => self.execute_register(instruction, state),
                0x2F => Err(format!(
                    "Unsupported atomic instruction 0x{instruction:08X} at PC=0x{:08X} (RV32A not enabled)",
                    state.pc
                )),
                0x0F => self.execute_fence(instruction, state),
                0x73 => self.execute_system(instruction, state),
                _ => Err(format!(
                    "Unknown opcode 0x{opcode:02X} (instr=0x{instruction:08X}) at PC=0x{:08X}",
                    state.pc
                )),
            }
        };

        match result {
            Ok(()) => {
                state.validate_fetched_security_control_flow(
                    source_pc,
                    state.pc,
                    bound_kernel_sequential,
                    bound_module_local,
                )?;
                #[cfg(feature = "workload-measurement")]
                {
                    state.observe_user_transfer(instruction, source_pc, state.pc);
                    state.observe_function_transition(source_pc, state.pc);
                }
                #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
                {
                    // Host faults preserve both the committed predecessor and
                    // the rejected F-window target. Software keeps the exact
                    // 32d trap path and carries no Host successor metadata.
                    if state.pc != source_pc.wrapping_add(4) && self.call_gate.is_user_mode(state) {
                        state.record_instruction_successor(source_pc);
                    } else {
                        state.clear_instruction_successor();
                    }
                }
                Ok(())
            }
            Err(error) => self.handle_instruction_error(instruction, state, error),
        }
    }
}

#[cfg(all(
    test,
    feature = "host-mmu",
    target_os = "linux",
    target_arch = "x86_64"
))]
mod host_cached_decode_tests {
    use super::*;

    #[test]
    fn cached_decode_preserves_word_based_gas_prices() {
        use crate::core::gas::TXPLANE_GAS_SCHEDULE_V1;
        let executor = BaseInstructionExecutor::new(ExecutionStrategy::ComplianceFocused);
        // Cover every opcode/funct3/funct7 combination, including reserved
        // encodings. Compare prices with the authoritative word-based decoder.
        // Compressed encodings always retain the original unsupported path.
        for compressed in [false, true] {
            for opcode in 0..128u32 {
                for funct3 in 0..8u32 {
                    for funct7 in 0..128u32 {
                        let word = (funct7 << 25)
                            | (6 << 20)
                            | (5 << 15)
                            | (funct3 << 12)
                            | (7 << 7)
                            | opcode;
                        let prepared = executor.prepare_host_cached_instruction(word, compressed);
                        assert_eq!(prepared.is_compressed(), compressed);
                        assert_eq!(
                            TXPLANE_GAS_SCHEDULE_V1
                                .instruction_class_cost_u64(prepared.gas_class()),
                            TXPLANE_GAS_SCHEDULE_V1.instruction_cost_u64(word, compressed),
                            "word={word:#010x}, compressed={compressed}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn cached_decode_materializes_operands_instead_of_retaining_only_the_word() {
        let executor = BaseInstructionExecutor::new(ExecutionStrategy::ComplianceFocused);
        let addi = executor.prepare_host_cached_instruction(0xfff3_0293, false);
        assert_eq!(addi.kind, HostDecodedKind::Immediate);
        assert_eq!(
            (addi.rd, addi.rs1, addi.funct3, addi.funct7, addi.imm),
            (5, 6, 0, 0x7f, u32::MAX)
        );

        let store = executor.prepare_host_cached_instruction(0x0053_2023, false);
        assert_eq!(store.kind, HostDecodedKind::Store);
        assert_eq!(
            (store.rs1, store.rs2, store.funct3, store.imm),
            (6, 5, 2, 0)
        );
        assert!(!store.ends_block());
        assert!(
            executor
                .prepare_host_cached_instruction(0x0002_8067, false)
                .ends_block()
        );
    }

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn cached_jump_diagnostic_counts_cover_prepared_fallback_and_errors() {
        use super::super::mmu_flow_profile::{self, Counter};
        mmu_flow_profile::reset();
        let mut executor = BaseInstructionExecutor::new(ExecutionStrategy::ComplianceFocused);
        // Normal body entries and IALIGN failures are both attempts. Calls
        // rejected by earlier scope/Gas/preflight never enter this function.
        for instruction in [0x0040_00efu32, 0x0002_80e7] {
            let prepared = executor.prepare_host_cached_instruction(instruction, false);
            for (control, expected_pc) in [
                (
                    None,
                    Some(if instruction == 0x0040_00ef {
                        0x1004
                    } else {
                        0x1008
                    }),
                ),
                (
                    Some(PreparedHostControlFlow { next_pc: 0x1010 }),
                    Some(0x1010),
                ),
                (
                    Some(PreparedHostControlFlow {
                        next_pc: if instruction == 0x0040_00ef {
                            0x100c
                        } else {
                            0x1002
                        },
                    }),
                    if instruction == 0x0040_00ef {
                        Some(0x100c)
                    } else {
                        None
                    },
                ),
            ] {
                let mut state = VMState::new(0x4000);
                state.pc = 0x1000;
                state.set_register(5, 0x1008);
                let result = executor.execute_prepared_host_body_deferred::<false>(
                    &prepared,
                    &mut state,
                    &mut MetricsCollector::new(),
                    None,
                    None,
                    control,
                );
                assert_eq!(result.is_ok(), expected_pc.is_some());
                assert_eq!(state.pc, expected_pc.unwrap_or(0x1000));
                assert_eq!(
                    state.get_register(1),
                    if expected_pc.is_some() { 0x1004 } else { 0 }
                );
            }
        }
        // Invalid JALR still enters its body; ordinary ALU/branch bodies must
        // not inflate jump totals. This also covers the zero-counter case.
        for (instruction, success) in [
            (0x0002_90e7, false),
            (0x0012_8293, true),
            (0x0062_8463, true),
        ] {
            let prepared = executor.prepare_host_cached_instruction(instruction, false);
            let mut state = VMState::new(0x4000);
            state.pc = 0x1000;
            assert_eq!(
                executor
                    .execute_prepared_host_body_deferred::<false>(
                        &prepared,
                        &mut state,
                        &mut MetricsCollector::new(),
                        None,
                        None,
                        None,
                    )
                    .is_ok(),
                success
            );
        }
        let snapshot = mmu_flow_profile::snapshot();
        assert!(!snapshot.overflowed);
        assert_eq!(snapshot.counter(Counter::HostBbJalPreparedControlBodies), 2);
        assert_eq!(snapshot.counter(Counter::HostBbJalFallbackControlBodies), 1);
        assert_eq!(
            snapshot.counter(Counter::HostBbJalrPreparedControlBodies),
            2
        );
        assert_eq!(
            snapshot.counter(Counter::HostBbJalrFallbackControlBodies),
            2
        );
    }

    #[test]
    fn cached_alu_and_branch_semantics_match_the_reference_body() {
        let mut cases = vec![
            (0x0012_8293u32, 7, 7), // ADDI x5,x5,1.
            (0x0262_8333, 7, 7),    // MUL x6,x5,x6.
            (0x0062_8463, 7, 7),    // BEQ x5,x6,+8.
        ];
        // Exercise fields used only by particular arms: high/zero registers,
        // destination/source aliasing, sign extension and maximum shift counts.
        for rd in [0, 5, 31] {
            for rs1 in [0, 5, 31] {
                for (funct3, imm12) in [
                    (0, 0xfffu32),
                    (2, 0xfff),
                    (3, 0xfff),
                    (4, 0x555),
                    (6, 0x555),
                    (7, 0x555),
                    (1, 31),
                    (5, 31),
                    (5, 0x41f),
                ] {
                    let word = (imm12 << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | 0x13;
                    for lhs in [0, u32::MAX, 0x8000_0000] {
                        cases.push((word, lhs, 7));
                    }
                }
            }
            for (funct3, funct7) in [
                (0, 0),
                (0, 0x20),
                (1, 0),
                (2, 0),
                (3, 0),
                (4, 0),
                (5, 0),
                (5, 0x20),
                (6, 0),
                (7, 0),
                (0, 1),
                (1, 1),
                (2, 1),
                (3, 1),
                (4, 1),
                (5, 1),
                (6, 1),
                (7, 1),
            ] {
                let word =
                    (funct7 << 25) | (6 << 20) | (5 << 15) | (funct3 << 12) | (rd << 7) | 0x33;
                // Includes division by zero and signed MIN/-1 overflow.
                for (lhs, rhs) in [
                    (0, 0),
                    (u32::MAX, 1),
                    (0x8000_0000, u32::MAX),
                    (0x8000_0000, 31),
                ] {
                    cases.push((word, lhs, rhs));
                }
            }
            for imm in [0, 0xffff_f000, 0x8000_0000] {
                for opcode in [0x37, 0x17] {
                    cases.push((imm | (rd << 7) | opcode, 7, 8));
                }
            }
            for rs1 in [5, 31] {
                for (lhs, imm12) in [(0x1009, 0u32), (0x1004, 4), (0x1009, 0xfff), (0x1002, 0)] {
                    // JALR clears bit zero, checks IALIGN and reads rs1 before
                    // writing rd, including the rd == rs1 cases.
                    cases.push(((imm12 << 20) | (rs1 << 15) | (rd << 7) | 0x67, lhs, 7));
                }
            }
            for offset in [4i32, 8, -4] {
                let imm = offset as u32;
                let encoded = ((imm >> 20 & 1) << 31)
                    | ((imm >> 1 & 0x3ff) << 21)
                    | ((imm >> 11 & 1) << 20)
                    | (imm & 0xff000);
                cases.push((encoded | (rd << 7) | 0x6f, 7, 8));
            }
        }
        for funct3 in [0, 1, 4, 5, 6, 7] {
            for offset in [8i32, -4] {
                let imm = offset as u32;
                let encoded = ((imm >> 12 & 1) << 31)
                    | ((imm >> 5 & 0x3f) << 25)
                    | ((imm >> 1 & 0xf) << 8)
                    | ((imm >> 11 & 1) << 7);
                let word = encoded | (6 << 20) | (5 << 15) | (funct3 << 12) | 0x63;
                // Signed/unsigned conditions differ at the sign bit. Illegal
                // direct edges are covered by admission tests, not body checks.
                for (lhs, rhs) in [
                    (0, 0),
                    (u32::MAX, 0),
                    (0x8000_0000, 7),
                    (7, u32::MAX),
                    (7, 8),
                ] {
                    cases.push((word, lhs, rhs));
                }
            }
        }
        cases.push((0x0000_000f, 7, 8)); // FENCE has no operand result.

        for (instruction, lhs, rhs) in cases {
            let mut reference_executor =
                BaseInstructionExecutor::new(ExecutionStrategy::ComplianceFocused);
            let mut cached_executor =
                BaseInstructionExecutor::new(ExecutionStrategy::ComplianceFocused);
            let mut reference = VMState::new(0x4000);
            let mut cached = VMState::new(0x4000);
            for state in [&mut reference, &mut cached] {
                state.pc = 0x1000;
                state.set_register(5, lhs);
                state.set_register(6, rhs);
                state.set_register(31, lhs);
            }
            let mut reference_metrics = MetricsCollector::new();
            let mut cached_metrics = MetricsCollector::new();

            let expected = reference_executor
                .execute_instruction_body_deferred_accounting::<false>(
                    instruction,
                    &mut reference,
                    &mut reference_metrics,
                    false,
                    None,
                    None,
                );
            let prepared = cached_executor.prepare_host_cached_instruction(instruction, false);
            let actual = cached_executor.execute_prepared_host_body_deferred::<false>(
                &prepared,
                &mut cached,
                &mut cached_metrics,
                None,
                None,
                None,
            );

            assert_eq!(
                actual, expected,
                "instruction={instruction:#010x}, lhs={lhs:#x}, rhs={rhs:#x}"
            );
            assert_eq!(
                cached.pc, reference.pc,
                "instruction={instruction:#010x}, lhs={lhs:#x}, rhs={rhs:#x}"
            );
            assert_eq!(
                cached.registers, reference.registers,
                "instruction={instruction:#010x}, lhs={lhs:#x}, rhs={rhs:#x}"
            );
            assert_eq!(cached.get_register(0), 0, "x0 is immutable");

            // The reference body supplies the independently computed dynamic
            // target. Exercise Some as well as fallback None without copying
            // the production preflight implementation into this test.
            let control = if expected.is_ok() {
                match prepared.kind {
                    HostDecodedKind::Branch => Some(PreparedHostControlFlow {
                        next_pc: reference.pc,
                    }),
                    HostDecodedKind::Jal | HostDecodedKind::Jalr => Some(PreparedHostControlFlow {
                        next_pc: reference.pc,
                    }),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(control) = control {
                let mut prepared_executor =
                    BaseInstructionExecutor::new(ExecutionStrategy::ComplianceFocused);
                let mut prepared_state = VMState::new(0x4000);
                prepared_state.pc = 0x1000;
                prepared_state.set_register(5, lhs);
                prepared_state.set_register(6, rhs);
                prepared_state.set_register(31, lhs);
                let mut prepared_metrics = MetricsCollector::new();
                let result = prepared_executor.execute_prepared_host_body_deferred::<false>(
                    &prepared,
                    &mut prepared_state,
                    &mut prepared_metrics,
                    None,
                    None,
                    Some(control),
                );
                assert_eq!(
                    result, expected,
                    "prepared control: instruction={instruction:#010x}"
                );
                assert_eq!(
                    prepared_state.pc, reference.pc,
                    "prepared control: instruction={instruction:#010x}"
                );
                assert_eq!(
                    prepared_state.registers, reference.registers,
                    "prepared control: instruction={instruction:#010x}, lhs={lhs:#x}, rhs={rhs:#x}"
                );
                assert_eq!(prepared_state.get_register(0), 0, "x0 is immutable");
            }
        }
    }
}

#[allow(dead_code)] // Trait implementation methods are part of the public API
impl InstructionExecutor for BaseInstructionExecutor {
    // Diagnostic debug tests call this repeatedly from one frame. Do not
    // inline their large instrumented bodies into each call site; production
    // builds retain the hot-path inlining policy.
    #[cfg_attr(all(test, feature = "mmu-flow-profile"), inline(never))]
    #[cfg_attr(not(all(test, feature = "mmu-flow-profile")), inline(always))]
    fn execute_instruction(
        &mut self,
        instruction: u32,
        state: &mut VMState,
        metrics: &mut MetricsCollector,
        is_compressed: bool,
    ) -> Result<(), String> {
        #[cfg(not(any(test, feature = "test-support")))]
        if self.call_gate.is_user_mode(state) {
            return Err(
                "USER instruction injection requires test-support; use an admitted fetched image"
                    .into(),
            );
        }
        self.ensure_execution_ready()?;
        state.ensure_execution_active()?;
        // Public single-step checks readiness and activity before using the production loop's full handler. T1
        // §4.2: charge first, then run USER prechecks and execute the instruction.
        if self.uses_performance_metrics() {
            self.execute_instruction_active::<true>(instruction, state, metrics, is_compressed)
        } else {
            self.execute_instruction_active::<false>(instruction, state, metrics, is_compressed)
        }
    }
}

impl BaseInstructionExecutor {
    /// FENCE (funct3=0) is an ordering hint and therefore a NOP in this single-hart VM.
    /// FENCE.I belongs to Zifencei, which is not enabled by the frozen RV32IM profile.
    fn execute_fence(&mut self, instruction: u32, state: &mut VMState) -> Result<(), String> {
        let funct3 = (instruction >> 12) & 0x7;
        match funct3 {
            0 => {
                state.pc += 4;
                Ok(())
            }
            _ => Err(format!(
                "Unsupported MISC-MEM funct3={funct3:#x} (instr=0x{instruction:08X})"
            )),
        }
    }

    /// SYSTEM opcode 0x73: ECALL/EBREAK and CSR instructions.
    fn execute_system(&mut self, instruction: u32, state: &mut VMState) -> Result<(), String> {
        let funct3 = (instruction >> 12) & 0x7;

        if funct3 != 0 {
            return self.execute_csr(instruction, state);
        }

        let imm = (instruction >> 20) & 0xFFF;
        match imm {
            // ECALL — always classified by the formal TxPlane CallGate.
            0 => match self.handle_ecall(state)? {
                EcallOutcome::Halt => Ok(()),
                EcallOutcome::Continue => {
                    state.pc += 4;
                    Ok(())
                }
                EcallOutcome::Redirect => Ok(()),
            },
            // EBREAK
            1 => {
                state.exit_code = state.exit_code.or(Some(0));
                state.pc = state.halt_pc();
                Ok(())
            }
            // MRET — return from M-mode trap (minimal: pc = mepc)
            0x302 => {
                state.pc = state.csrs.mepc;
                Ok(())
            }
            _ => Err(format!("Unsupported SYSTEM imm={imm:#x}")),
        }
    }

    /// CSRRW / CSRRS / CSRRC / CSRRWI / CSRRSI / CSRRCI
    fn execute_csr(&mut self, instruction: u32, state: &mut VMState) -> Result<(), String> {
        let rd = ((instruction >> 7) & 0x1F) as usize;
        let funct3 = (instruction >> 12) & 0x7;
        let rs1 = ((instruction >> 15) & 0x1F) as usize;
        let csr = ((instruction >> 20) & 0xFFF) as u16;

        let old = state.csrs.read(csr)?;

        let do_write;
        let new_val = match funct3 {
            // CSRRW
            0b001 => {
                do_write = true;
                Self::read_decoded_register(state, rs1)
            }
            // CSRRS
            0b010 => {
                let mask = Self::read_decoded_register(state, rs1);
                do_write = rs1 != 0;
                old | mask
            }
            // CSRRC
            0b011 => {
                let mask = Self::read_decoded_register(state, rs1);
                do_write = rs1 != 0;
                old & !mask
            }
            // CSRRWI
            0b101 => {
                do_write = true;
                rs1 as u32 // zimm
            }
            // CSRRSI
            0b110 => {
                let mask = rs1 as u32;
                do_write = rs1 != 0;
                old | mask
            }
            // CSRRCI
            0b111 => {
                let mask = rs1 as u32;
                do_write = rs1 != 0;
                old & !mask
            }
            _ => {
                return Err(format!("Invalid CSR funct3={funct3:#x}"));
            }
        };

        if do_write {
            state.csrs.write(csr, new_val)?;
        }

        if rd != 0 {
            Self::write_decoded_register(state, rd, old);
        }

        state.pc += 4;
        Ok(())
    }
}

/// Bind the toy TxPlane test layout in the `GlobalMap`. Kernel pages stay
/// unprojected, so they are user-invisible in every view.
#[cfg(test)]
fn bind_txplane_test_pages(state: &mut VMState) {
    use crate::core::memory_view::{MemoryBackendConfig, bootstrap_identity_pages};
    use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_W, PAGE_X};

    state.memory_views.configure(MemoryBackendConfig {
        backend_page_count: 0x8,
        alloc_base_page: 0x8,
        alloc_limit_page: 0x8,
        user_arena_base: 0x4000,
        slot_span: 0x4000,
        max_slots: 1,
    });
    let views = &mut state.memory_views;
    bootstrap_identity_pages(views, 0x1000, 1, PAGE_R | PAGE_X, None).unwrap();
    bootstrap_identity_pages(views, 0x2000, 2, PAGE_R | PAGE_W, None).unwrap();
    views.mark_kernel_code(0x1000, 1).unwrap();
    views.mark_kernel_only(0x2000, 2).unwrap();
    bootstrap_identity_pages(views, 0x4000, 1, PAGE_R | PAGE_X, None).unwrap();
    bootstrap_identity_pages(views, 0x5000, 3, PAGE_R | PAGE_W, None).unwrap();
}

/// Create a TxPlane test view. `owner_slot` of `None` builds the kernel boot
/// view; `Some(slot)` builds a user view that projects the whole user window.
#[cfg(test)]
fn create_txplane_test_view(state: &mut VMState, owner_slot: Option<u32>) -> u32 {
    use crate::core::memory_view::MemoryViewMetadata;
    use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_U, PAGE_W, PAGE_X};

    let metadata = match owner_slot {
        None => MemoryViewMetadata::kernel_boot(),
        Some(slot) => MemoryViewMetadata::user_slot(slot, 0x4000, 0x7000, 0x8000),
    };
    let view_id = state.memory_views.create_view(metadata).unwrap();
    if owner_slot.is_some() {
        state
            .memory_views
            .set_view_perm(view_id, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        state
            .memory_views
            .set_view_perm(view_id, 0x5000, 3, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        let owner_slot = owner_slot.expect("user view has an owner");
        state
            .memory_views
            .publish_cold_backing(owner_slot, owner_slot + 1, view_id)
            .unwrap();
    }
    view_id
}

#[cfg(test)]
fn enable_txplane_kernel(executor: &mut BaseInstructionExecutor, state: &mut VMState) {
    bind_txplane_test_pages(state);
    let boot_view = create_txplane_test_view(state, None);
    // Formal gate installation validates the actual bootstrap PC. These
    // instruction-level tests deliberately exercise semantics at assorted PCs,
    // so install from the trusted entry and then restore the test's PC.
    let test_pc = state.pc;
    state.pc = 0x1000;
    executor
        .enable_call_gate(
            CallGateConfig {
                kernel_entry: txplane_abi::suite::stable_v1::entry::KernelEntryConfigV1 {
                    abi_version: txplane_abi::suite::stable_v1::core::TXPLANE_ABI_V1,
                    entry_pc: 0x1000,
                    stack_top: 0x4000,
                    control_page_va: 0x2000,
                },
                initial_memory_view: boot_view,
                user_slot_span: 0x4000,
                user_range: super::call_gate::MemoryRange::new(0x4000, 0x8000),
                kernel_range: super::call_gate::MemoryRange::new(0, 0x4000),
                initial_gas: 1_000_000,
            },
            state,
        )
        .unwrap();
    state.pc = test_pc;
}

#[cfg(test)]
mod csr_exec_tests {
    use super::*;
    use crate::core::{csr::addr, syscall::HCALL_CONTEXT};

    fn exec(instr: u32, state: &mut VMState) {
        let mut ex = BaseInstructionExecutor::new(ExecutionStrategy::DevelopmentFriendly);
        enable_txplane_kernel(&mut ex, state);
        let mut metrics = MetricsCollector::new();
        ex.execute_instruction(instr, state, &mut metrics, false)
            .unwrap();
    }

    fn encode_csr(funct3: u32, rd: u32, rs1_or_zimm: u32, csr: u16) -> u32 {
        ((csr as u32) << 20) | (rs1_or_zimm << 15) | (funct3 << 12) | (rd << 7) | 0x73
    }

    #[test]
    fn configured_cfi_still_checks_real_instructions_after_empty_catalog() {
        let mut executor = BaseInstructionExecutor::new(ExecutionStrategy::PerformanceOptimized);
        let mut state = VMState::new(0x8000);
        let mut metrics = MetricsCollector::new();
        state.pc = 0x1000;
        enable_txplane_kernel(&mut executor, &mut state);
        executor
            .execute_instruction(0x13, &mut state, &mut metrics, false)
            .unwrap();
        state
            .configure_security_module_cfi(vec![(0x1100, 0x1110, 512)], [0x1300; 4])
            .unwrap();
        state.set_register(2, 0x1800);
        state.set_register(5, 0x1100);
        executor
            .execute_instruction(0x0002_80e7, &mut state, &mut metrics, false)
            .unwrap();
        assert_eq!(state.pc, 0x1100);
        assert_eq!(state.get_register(1), 0x1008);
        executor
            .execute_instruction(0x13, &mut state, &mut metrics, false)
            .unwrap();
        state.set_register(5, 0x1200);
        let error = executor
            .execute_instruction(0x0002_8067, &mut state, &mut metrics, false)
            .unwrap_err();
        assert!(error.contains("non-helper Kernel target"), "{error}");
        assert_eq!(metrics.performance.base.instructions_executed, 4);
        assert!(!executor.is_performance_optimized());
    }

    #[test]
    fn configured_cfi_rejects_fallthrough_in_the_instruction_executor() {
        let mut executor = BaseInstructionExecutor::new(ExecutionStrategy::PerformanceOptimized);
        let mut state = VMState::new(0x8000);
        let mut metrics = MetricsCollector::new();
        state.pc = 0x10fc;
        enable_txplane_kernel(&mut executor, &mut state);
        state
            .configure_security_module_cfi(vec![(0x1100, 0x1110, 512)], [0x1300; 4])
            .unwrap();
        let error = executor
            .execute_instruction(0x13, &mut state, &mut metrics, false)
            .unwrap_err();
        assert!(error.contains("canonical kernel return"), "{error}");
    }

    #[test]
    fn active_module_cfi_failure_keeps_body_and_oog_order() {
        for bound_module in [false, true] {
            for strategy in [
                ExecutionStrategy::PerformanceOptimized,
                ExecutionStrategy::ComplianceFocused,
                ExecutionStrategy::DevelopmentFriendly,
                ExecutionStrategy::Extensible,
            ] {
                for (instruction, pc, message) in [
                    (0xdfc1_0113, 0x1100, "stack budget exceeded"), // addi sp, sp, -516
                    (0x0002_80e7, 0x1100, "non-helper Kernel target"), // jalr ra, t0, 0
                    (0x0000_0013, 0x110c, "non-helper Kernel target"), // Sequential execution out of bounds
                ] {
                    for exhausted in [false, true] {
                        let mut executor = BaseInstructionExecutor::new(strategy.clone());
                        let mut state = VMState::new(0x8000);
                        let mut metrics = MetricsCollector::new();
                        state.pc = 0x1000;
                        enable_txplane_kernel(&mut executor, &mut state);
                        state
                            .configure_security_module_cfi(vec![(0x1100, 0x1110, 512)], [0x1300; 4])
                            .unwrap();
                        state.set_register(2, 0x1800);
                        state.set_register(5, 0x1100);
                        executor
                            .execute_instruction(0x0002_80e7, &mut state, &mut metrics, false)
                            .unwrap();
                        state.pc = pc;
                        state.set_register(5, 0x1200);
                        if exhausted {
                            state.settle_ledger_gas(state.gas_left());
                        }
                        let registers = state.registers;
                        let gas = state.gas_left();
                        let cycle = state.csrs.cycle;
                        let instret = state.csrs.instret;
                        let steps = metrics.performance.base.instructions_executed;
                        let result = if bound_module && instruction == 0xdfc1_0113 {
                            if executor.uses_performance_metrics() {
                                executor.execute_fetched_instruction_active::<true>(
                                    instruction,
                                    &mut state,
                                    &mut metrics,
                                    false,
                                    false,
                                    true,
                                )
                            } else {
                                executor.execute_fetched_instruction_active::<false>(
                                    instruction,
                                    &mut state,
                                    &mut metrics,
                                    false,
                                    false,
                                    true,
                                )
                            }
                        } else {
                            executor.execute_instruction(
                                instruction,
                                &mut state,
                                &mut metrics,
                                false,
                            )
                        };
                        let error = result.unwrap_err();
                        if exhausted {
                            assert!(error.contains("OutOfGas"), "{error}");
                            assert_eq!(state.registers, registers);
                            assert_eq!(state.pc, pc);
                            assert_eq!(state.gas_left(), 0);
                            assert_eq!(state.csrs.cycle, cycle);
                            assert_eq!(state.csrs.instret, instret);
                            assert_eq!(metrics.performance.base.instructions_executed, steps);
                        } else {
                            assert!(error.contains(message), "{error}");
                            let mut expected = registers;
                            match instruction {
                                0xdfc1_0113 => expected[2] = 0x15fc,
                                0x0002_80e7 => expected[1] = pc + 4,
                                _ => {}
                            }
                            assert_eq!(state.registers, expected);
                            assert_eq!(
                                state.pc,
                                if instruction == 0x0002_80e7 {
                                    0x1200
                                } else {
                                    pc + 4
                                }
                            );
                            let cost = crate::core::gas::TXPLANE_GAS_SCHEDULE_V1
                                .instruction_cost_u64(instruction, false);
                            assert_eq!(state.gas_left(), gas - cost);
                            let csr_delta = u64::from(!executor.uses_performance_metrics());
                            assert_eq!(state.csrs.cycle, cycle + csr_delta);
                            assert_eq!(state.csrs.instret, instret + csr_delta);
                            assert_eq!(metrics.performance.base.instructions_executed, steps + 1);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn module_bound_execution_matches_checked_steps_in_separate_test() {
        // Keep this deep consumer exercise on its own test-thread stack.  The
        // diagnostic profile increases the caller frame, and combining both
        // checks in one test can exceed Rust's default test-thread stack.
        module_bound_execution_matches_checked_steps();
    }

    fn module_bound_execution_matches_checked_steps() {
        let jal = |offset: u32| {
            ((offset >> 20) << 31)
                | (((offset >> 1) & 0x3ff) << 21)
                | (((offset >> 11) & 1) << 20)
                | (((offset >> 12) & 0xff) << 12)
                | 0xef
        };
        for strategy in [
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            for (word, pc, r5) in [
                (0x00128293, 0x1100, 4),
                (0x00028463, 0x1100, 0),
                (0x00028463, 0x1100, 1),
                (jal(8), 0x1100, 0),
                (jal(8), 0x1ffc, 0),
                (0x13, 0x1ffc, 0),
                (0x00532023, 0x1100, 0x12345678),
                (0x00032383, 0x1100, 0),
                (0xff010113, 0x1100, 0),
                (0x000282e7, 0x1100, 0x1108),
                (jal(0x1100), 0x1100, 0),
                (0x00008067, 0x1100, 0),
            ] {
                for exhausted in [false, true] {
                    let prepare = || {
                        let mut executor = BaseInstructionExecutor::new(strategy.clone());
                        let mut state = VMState::new(0x8000);
                        let mut metrics = MetricsCollector::new();
                        state.pc = 0x1000;
                        enable_txplane_kernel(&mut executor, &mut state);
                        state
                            .configure_security_module_cfi(vec![(0x1100, 0x2100, 512)], [0x2200; 4])
                            .unwrap();
                        state.set_register(2, 0x1800);
                        state.set_register(5, 0x1100);
                        executor
                            .execute_instruction(0x000280e7, &mut state, &mut metrics, false)
                            .unwrap();
                        state.pc = pc;
                        state.set_register(5, r5);
                        state.set_register(6, 0x3000);
                        state.memory.store_word(0x3000, 0xabcdef01).unwrap();
                        if exhausted {
                            state.settle_ledger_gas(state.gas_left());
                        }
                        (executor, state, metrics)
                    };
                    let (mut ex, mut actual, mut metrics) = prepare();
                    let (mut checked, mut reference, mut reference_metrics) = prepare();
                    // This test compares instruction semantics. Installation and production-loop tests establish
                    // actual mapping provenance. JALR never supplies a static local edge, including returns and rd
                    // == rs1.
                    let bound = word & 0x7f != 0x67;
                    let result = if ex.uses_performance_metrics() {
                        ex.execute_fetched_instruction_active::<true>(
                            word,
                            &mut actual,
                            &mut metrics,
                            false,
                            false,
                            bound,
                        )
                    } else {
                        ex.execute_fetched_instruction_active::<false>(
                            word,
                            &mut actual,
                            &mut metrics,
                            false,
                            false,
                            bound,
                        )
                    };
                    let expected = checked.execute_instruction(
                        word,
                        &mut reference,
                        &mut reference_metrics,
                        false,
                    );
                    assert_eq!(
                        result, expected,
                        "word={word:08x} pc={pc:x} exhausted={exhausted}"
                    );
                    if exhausted {
                        assert!(result.as_ref().unwrap_err().contains("OutOfGas"));
                    } else {
                        assert!(result.is_ok(), "expected the valid path to succeed: {result:?}");
                    }
                    if !exhausted && actual.pc == 0x2200 {
                        assert_eq!(
                            ex.execute_instruction(0x00008067, &mut actual, &mut metrics, false),
                            checked.execute_instruction(
                                0x00008067,
                                &mut reference,
                                &mut reference_metrics,
                                false
                            )
                        );
                        assert_eq!(actual.pc, pc + 4, "the helper must return to the return address for this call");
                    }
                    if !exhausted {
                        let expected_pc = if word == 0x00028463 {
                            pc + if r5 == 0 { 8 } else { 4 }
                        } else if word == jal(8) {
                            pc + 8
                        } else if word == 0x000282e7 {
                            0x1108
                        } else if word == 0x00008067 {
                            0x1004
                        } else {
                            pc + 4
                        };
                        assert_eq!(actual.pc, expected_pc);
                        if word == 0x000282e7 {
                            assert_eq!(actual.get_register(5), pc + 4);
                        }
                        if word == 0x00532023 {
                            assert_eq!(actual.memory.load_word(0x3000).unwrap(), r5);
                        }
                        if word == 0x00032383 {
                            assert_eq!(actual.get_register(7), 0xabcdef01);
                        }
                    }
                    assert_eq!(actual.pc, reference.pc);
                    assert_eq!(actual.registers, reference.registers);
                    assert_eq!(actual.private_state(), reference.private_state());
                    assert_eq!(actual.csrs.cycle, reference.csrs.cycle);
                    assert_eq!(actual.csrs.instret, reference.csrs.instret);
                    assert_eq!(actual.exit_code, reference.exit_code);
                    assert_eq!(
                        actual.memory.read_bytes(0, 0x8000).unwrap(),
                        reference.memory.read_bytes(0, 0x8000).unwrap()
                    );
                    for (actual, expected) in [
                        (
                            &metrics.performance.base,
                            &reference_metrics.performance.base,
                        ),
                        (&metrics.compliance.base, &reference_metrics.compliance.base),
                        (
                            &metrics.development.base,
                            &reference_metrics.development.base,
                        ),
                        (&metrics.extensible.base, &reference_metrics.extensible.base),
                    ] {
                        assert_eq!(actual.instructions_executed, expected.instructions_executed);
                        assert_eq!(actual.cycles_used, expected.cycles_used);
                        assert_eq!(actual.memory_accesses, expected.memory_accesses);
                    }
                }
            }
        }
    }

    #[test]
    fn csrrw_mscratch() {
        let mut state = VMState::new(0x8000);
        state.set_register(1, 0xAABB_CCDD);
        // CSRRW x2, mscratch, x1
        exec(encode_csr(0b001, 2, 1, addr::MSCRATCH), &mut state);
        assert_eq!(state.get_register(2), 0); // old
        assert_eq!(state.csrs.mscratch, 0xAABB_CCDD);
    }

    #[test]
    fn csrrs_set_bits_pmpcfg0() {
        let mut state = VMState::new(0x8000);
        state.set_register(3, 0x0F); // R|W|X + A=OFF still... 0x0F is RWX + A=1 TOR?
        // bits: R=1 W=1 X=1 A=01 (TOR) = 0x0F
        // CSRRS x0, pmpcfg0, x3  (rd=0 discards old)
        exec(encode_csr(0b010, 0, 3, addr::PMPCFG0), &mut state);
        assert_eq!(state.csrs.pmp_cfg_byte(0), 0x0F);
    }

    #[test]
    fn csrrwi_pmpaddr0() {
        let mut state = VMState::new(0x8000);
        // CSRRWI x5, pmpaddr0, 31
        exec(encode_csr(0b101, 5, 31, addr::PMPADDR0), &mut state);
        assert_eq!(state.csrs.pmpaddr[0], 31);
        assert_eq!(state.get_register(5), 0);
    }

    #[test]
    fn csrr_misa() {
        let mut state = VMState::new(0x8000);
        exec(encode_csr(0b010, 10, 0, addr::MISA), &mut state);
        let misa = state.get_register(10);
        assert_eq!(misa >> 30, 1);
        assert_ne!(misa & (1 << 8), 0);
    }

    #[test]
    fn fence_is_nop() {
        let mut state = VMState::new(0x8000);
        state.pc = 0x200;
        // fence r, rw  (0x0230000F) — same encoding as mini-kernel
        exec(0x0230_000F, &mut state);
        assert_eq!(state.pc, 0x204);
    }

    #[test]
    fn kernel_hcall_dispatches_registered_formal_handler() {
        let mut executor = BaseInstructionExecutor::new(ExecutionStrategy::DevelopmentFriendly);
        executor
            .call_gate
            .register_ecall(
                txplane_abi::suite::stable_v1::hcall::HCALL_COMPUTE_SHA256,
                |state| {
                    state.set_register(10, 99);
                    Ok(EcallOutcome::Continue)
                },
            )
            .unwrap();
        let mut state = VMState::new(0x8000);
        enable_txplane_kernel(&mut executor, &mut state);
        state.pc = 0x1000;
        state.set_register(
            17,
            txplane_abi::suite::stable_v1::hcall::HCALL_COMPUTE_SHA256,
        );
        let mut metrics = MetricsCollector::new();
        // ECALL = 0x00000073
        executor
            .execute_instruction(0x00000073, &mut state, &mut metrics, false)
            .unwrap();
        assert_eq!(state.get_register(10), 99);
        assert_eq!(state.pc, 0x1004);
    }

    #[test]
    fn default_executor_fails_closed_until_txplane_is_configured() {
        let mut executor = BaseInstructionExecutor::new(ExecutionStrategy::PerformanceOptimized);
        let mut state = VMState::new(4096);
        let mut metrics = MetricsCollector::new();

        assert!(!executor.is_performance_optimized());
        let error = executor
            .execute_instruction(0x0000_0013, &mut state, &mut metrics, false)
            .unwrap_err();
        assert!(error.contains("not configured"), "{error}");
    }

    /// When the TxPlane call gate is enabled, the actual ECALL instruction will enter the new call gate
    ///  instead of continuing through the old EcallDispatcher.
    #[test]
    fn ecall_uses_txplane_gate_when_enabled() {
        use crate::core::call_gate::{
            CONTEXT_RECORD_V1_SIZE, CallGateConfig, ExecutionMode, KernelEntryConfigV1,
            MemoryRange, TXPLANE_ABI_V1, TrapCause,
        };

        let mut executor = BaseInstructionExecutor::new(ExecutionStrategy::PerformanceOptimized);
        let mut state = VMState::new(0x8000);
        state.pc = 0x1000;
        let context_ptr = 0x2100u32;
        state.store_word(context_ptr, 0).unwrap();
        state.store_word(context_ptr + 4, 0x4100).unwrap();
        for index in 0..32u32 {
            state
                .store_word(
                    context_ptr + 8 + index * 4,
                    if index == 2 { 0x7F00 } else { 0 },
                )
                .unwrap();
        }
        bind_txplane_test_pages(&mut state);
        let boot_view = create_txplane_test_view(&mut state, None);
        let user_view = create_txplane_test_view(&mut state, Some(0));
        state.store_word(context_ptr, user_view).unwrap();
        executor
            .enable_call_gate(
                CallGateConfig {
                    kernel_entry: KernelEntryConfigV1 {
                        abi_version: TXPLANE_ABI_V1,
                        entry_pc: 0x1000,
                        stack_top: 0x4000,
                        control_page_va: 0x2000,
                    },
                    initial_memory_view: boot_view,
                    user_slot_span: 0x4000,
                    user_range: MemoryRange::new(0x4000, 0x8000),
                    kernel_range: MemoryRange::new(0, 0x4000),
                    // A budget these cases never exhaust: they are about traps, and
                    // instructions are metered now, so a helper has to fund the setup
                    // ecall and the context install as well as the case itself.
                    initial_gas: 100_000,
                },
                &mut state,
            )
            .unwrap();
        assert!(!executor.is_performance_optimized());
        state.set_register(10, context_ptr);
        state.set_register(11, CONTEXT_RECORD_V1_SIZE);
        state.set_register(17, HCALL_CONTEXT);

        let mut metrics = MetricsCollector::new();
        executor
            .execute_instruction(0x0000_0073, &mut state, &mut metrics, false)
            .unwrap();

        assert_eq!(state.pc, 0x4100);
        assert_eq!(
            executor.private_state(&state).unwrap().mode(),
            ExecutionMode::User
        );

        // A small a7 must enter the TxPlane KCALL path, never host dispatch.
        state.csrs.mtvec = 0x3000;
        state.set_register(10, 0x5000);
        state.set_register(11, 4);
        state.set_register(12, 0x6000);
        state.set_register(13, 4);
        state.set_register(17, 1);
        executor
            .execute_instruction(0x0000_0073, &mut state, &mut metrics, false)
            .unwrap();

        assert_eq!(state.pc, 0x1000);
        assert_eq!(
            executor.private_state(&state).unwrap().mode(),
            ExecutionMode::Kernel
        );
        assert_eq!(state.load_word(0x2000).unwrap(), TrapCause::Kcall as u32);
    }
}

#[cfg(test)]
mod txplane_physical_trap_tests {
    use super::*;
    use crate::core::call_gate::{
        CONTEXT_RECORD_V1_SIZE, CallGateConfig, KernelEntryConfigV1, MemoryRange, TXPLANE_ABI_V1,
        TrapCause,
    };
    use crate::core::syscall::HCALL_CONTEXT;

    const ENTRY_PC: u32 = 0x1000;
    const CONTROL_PAGE: u32 = 0x2000;
    const KERNEL_SP: u32 = 0x4000;
    const CONTEXT_PTR: u32 = 0x2100;
    const USER_PC: u32 = 0x4100;
    const USER_SP: u32 = 0x7F00;

    fn user_executor() -> (BaseInstructionExecutor, VMState, MetricsCollector) {
        let mut executor = BaseInstructionExecutor::new(ExecutionStrategy::DevelopmentFriendly);
        let mut state = VMState::new(0x8000);
        state.pc = ENTRY_PC;
        bind_txplane_test_pages(&mut state);
        let boot_view = create_txplane_test_view(&mut state, None);
        let user_view = create_txplane_test_view(&mut state, Some(0));
        state.store_word(CONTEXT_PTR, user_view).unwrap();
        state.store_word(CONTEXT_PTR + 4, USER_PC).unwrap();
        for index in 0..32u32 {
            // x0 must be zero; sp must sit inside the target slot's stack.
            let value = match index {
                0 => 0,
                2 => USER_SP,
                _ => index,
            };
            state
                .store_word(CONTEXT_PTR + 8 + index * 4, value)
                .unwrap();
        }
        executor
            .enable_call_gate(
                CallGateConfig {
                    kernel_entry: KernelEntryConfigV1 {
                        abi_version: TXPLANE_ABI_V1,
                        entry_pc: ENTRY_PC,
                        stack_top: KERNEL_SP,
                        control_page_va: CONTROL_PAGE,
                    },
                    initial_memory_view: boot_view,
                    user_slot_span: 0x4000,
                    user_range: MemoryRange::new(0x4000, 0x8000),
                    kernel_range: MemoryRange::new(0, 0x4000),
                    // A budget these cases never exhaust: they are about traps, and
                    // instructions are metered now, so a helper has to fund the setup
                    // ecall and the context install as well as the case itself.
                    initial_gas: 100_000,
                },
                &mut state,
            )
            .unwrap();
        state.set_register(10, CONTEXT_PTR);
        state.set_register(11, CONTEXT_RECORD_V1_SIZE);
        state.set_register(17, HCALL_CONTEXT);
        let mut metrics = MetricsCollector::new();
        executor
            .execute_instruction(0x0000_0073, &mut state, &mut metrics, false)
            .unwrap();
        (executor, state, metrics)
    }

    fn assert_trap(state: &VMState, cause: TrapCause, trap_pc: u32, value: u32) {
        assert_eq!(state.pc, ENTRY_PC);
        assert_eq!(state.get_register(2), KERNEL_SP);
        assert_eq!(state.load_word(CONTROL_PAGE).unwrap(), cause as u32);
        assert_eq!(state.load_word(CONTROL_PAGE + 4).unwrap(), trap_pc);
        assert_eq!(state.load_word(CONTROL_PAGE + 8).unwrap(), value);
    }

    #[test]
    fn instruction_trap_does_not_become_a_successful_security_transition() {
        let (mut executor, mut state, mut metrics) = user_executor();
        state
            .configure_security_module_cfi(vec![(ENTRY_PC, ENTRY_PC + 0x100, 512)], [0x1300; 4])
            .unwrap();
        executor
            .execute_instruction(0xffff_ffff, &mut state, &mut metrics, false)
            .unwrap();
        assert_trap(&state, TrapCause::IllegalInstruction, USER_PC, 0xffff_ffff);
    }

    #[test]
    fn illegal_instruction_return_kernel_with_full_register_snapshot() {
        let (mut executor, mut state, mut metrics) = user_executor();
        state.set_register(5, 0xCAFE_BABE);

        executor
            .execute_instruction(0, &mut state, &mut metrics, false)
            .unwrap();

        assert_trap(&state, TrapCause::IllegalInstruction, USER_PC, 0);
        assert_eq!(
            state.load_word(CONTROL_PAGE + 12 + 5 * 4).unwrap(),
            0xCAFE_BABE
        );
    }

    #[test]
    fn rv32im_decoder_rejects_zifencei_and_reserved_slli_encoding() {
        for instruction in [0x0000_100F, 0x0200_1013] {
            let (mut executor, mut state, mut metrics) = user_executor();

            executor
                .execute_instruction(instruction, &mut state, &mut metrics, false)
                .unwrap();

            assert_trap(&state, TrapCause::IllegalInstruction, USER_PC, instruction);
        }
    }

    #[test]
    fn llvm_abort_sentinel_traps_user_kernel_and_compatibility_body() {
        let instruction = txplane_abi::support::rv32_verify::LLVM_ABORT_SENTINEL;
        let cost =
            crate::core::gas::TXPLANE_GAS_SCHEDULE_V1.instruction_cost_u64(instruction, false);
        for perf in [false, true] {
            let (mut executor, mut state, mut metrics) = user_executor();
            let gas = executor.private_state(&state).unwrap().gas_left();
            executor
                .execute_instruction(instruction, &mut state, &mut metrics, false)
                .unwrap();
            assert_trap(&state, TrapCause::IllegalInstruction, USER_PC, instruction);
            assert_eq!(
                executor.private_state(&state).unwrap().gas_left(),
                gas - cost
            );

            // A USER trap has already switched to KERNEL. The same encoding must still trap without advancing the
            // PC.
            let gas = executor.private_state(&state).unwrap().gas_left();
            let cycle = state.csrs.cycle;
            let instret = state.csrs.instret;
            let error = if perf {
                executor.execute_instruction_active::<true>(
                    instruction,
                    &mut state,
                    &mut metrics,
                    false,
                )
            } else {
                executor.execute_instruction(instruction, &mut state, &mut metrics, false)
            }
            .unwrap_err();
            assert!(
                error.contains("KernelFault") && error.contains("IllegalInstruction"),
                "{error}"
            );
            assert_eq!(state.pc, ENTRY_PC);
            assert_eq!(
                executor.private_state(&state).unwrap().gas_left(),
                gas - cost
            );
            assert_eq!(state.csrs.cycle, cycle + u64::from(!perf));
            assert_eq!(state.csrs.instret, instret + u64::from(!perf));
        }

        for perf in [false, true] {
            let (mut executor, mut state, mut metrics) = user_executor();
            state.settle_ledger_gas(state.gas_left());
            let pc = state.pc;
            let cycle = state.csrs.cycle;
            let instret = state.csrs.instret;
            let before = metrics.get_performance_summary();
            let error = if perf {
                executor.execute_instruction_active::<true>(
                    instruction,
                    &mut state,
                    &mut metrics,
                    false,
                )
            } else {
                executor.execute_instruction(instruction, &mut state, &mut metrics, false)
            }
            .unwrap_err();
            assert!(error.contains("OutOfGas"), "{error}");
            assert_eq!(state.pc, pc);
            assert_eq!(state.gas_left(), 0);
            assert_eq!(state.csrs.cycle, cycle);
            assert_eq!(state.csrs.instret, instret);
            assert_eq!(metrics.get_performance_summary(), before);
        }

        let mut executor = BaseInstructionExecutor::new(ExecutionStrategy::DevelopmentFriendly);
        let mut state = VMState::new(0x1000);
        let mut metrics = MetricsCollector::new();
        let pc = state.pc;
        assert!(
            executor
                .execute_security_hook_instruction(instruction, &mut state, &mut metrics, false)
                .is_err()
        );
        assert_eq!(state.pc, pc);
        assert_eq!(state.csrs.cycle, 1);
    }

    #[test]
    fn rv32m_mul_x0_x0_x0_encoding_remains_legal() {
        let (mut executor, mut state, mut metrics) = user_executor();

        // funct7=0x01/funct3=0 is MUL, not a reserved OP encoding.
        executor
            .execute_instruction(0x0200_0033, &mut state, &mut metrics, false)
            .unwrap();

        assert_eq!(state.pc, USER_PC + 4);
        assert_eq!(state.get_register(0), 0);
    }

    #[test]
    fn user_lw_x0_keeps_access_fault_and_gas_order() {
        let instruction = 0x0000_a003; // LW x0,0(x1): discarding the result still performs the memory access.
        let cost =
            crate::core::gas::TXPLANE_GAS_SCHEDULE_V1.instruction_cost_u64(instruction, false);
        assert!(cost > 0);
        for address in [0x1000, 0x5002, 0x8000, u32::MAX, 0x5000] {
            for gas in [0, cost - 1, cost, cost + 1] {
                for active_perf in [false, true] {
                    let (mut executor, mut state, mut metrics) = user_executor();
                    state.set_register(1, address);
                    state.settle_ledger_gas(state.gas_left() - gas);
                    let registers = state.registers;
                    let cycle = state.csrs.cycle;
                    let instret = state.csrs.instret;
                    let before_metrics = metrics.get_performance_summary();
                    let control: Vec<_> = (0..35)
                        .map(|index| state.memory.load_word(CONTROL_PAGE + index * 4).unwrap())
                        .collect();
                    let result = if active_perf {
                        executor.execute_instruction_active::<true>(
                            instruction,
                            &mut state,
                            &mut metrics,
                            false,
                        )
                    } else {
                        executor.execute_instruction(instruction, &mut state, &mut metrics, false)
                    };
                    assert_eq!(state.get_register(0), 0);
                    if gas < cost {
                        assert!(result.unwrap_err().contains("OutOfGas"));
                        assert_eq!(state.pc, USER_PC);
                        assert_eq!(state.gas_left(), 0);
                        assert_eq!(state.registers, registers);
                        assert_eq!(state.csrs.cycle, cycle);
                        assert_eq!(state.csrs.instret, instret);
                        assert_eq!(metrics.get_performance_summary(), before_metrics);
                        let after: Vec<_> = (0..35)
                            .map(|index| state.memory.load_word(CONTROL_PAGE + index * 4).unwrap())
                            .collect();
                        assert_eq!(after, control, "out of gas must not publish a memory access trap record");
                    } else {
                        result.unwrap();
                        assert_eq!(state.gas_left(), gas - cost);
                        if address == 0x5000 {
                            assert_eq!(state.pc, USER_PC + 4);
                            assert_eq!(state.registers, registers);
                        } else {
                            assert_trap(&state, TrapCause::LoadAccess, USER_PC, address);
                            for index in 0..32 {
                                assert_eq!(
                                    state.load_word(CONTROL_PAGE + 12 + index * 4).unwrap(),
                                    registers[index as usize],
                                    "the trap must preserve the registers from before the failure"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn user_load_from_kernel_memory_return_kernel() {
        let (mut executor, mut state, mut metrics) = user_executor();
        state.set_register(1, 0x1000);
        // lw x2, 0(x1)
        executor
            .execute_instruction(0x0000_A103, &mut state, &mut metrics, false)
            .unwrap();

        assert_trap(&state, TrapCause::LoadAccess, USER_PC, 0x1000);
    }

    /// RV32IM has no separate alignment cause: a misaligned user load folds
    /// into `TRAP_LOAD_ACCESS`, and the fault address is the misaligned one.
    #[test]
    fn user_misaligned_load_reports_load_access() {
        let (mut executor, mut state, mut metrics) = user_executor();
        state.set_register(1, 0x5002);
        // lw x2, 0(x1)
        executor
            .execute_instruction(0x0000_A103, &mut state, &mut metrics, false)
            .unwrap();

        assert_trap(&state, TrapCause::LoadAccess, USER_PC, 0x5002);
        assert_eq!(
            state.load_word(CONTROL_PAGE).unwrap(),
            txplane_abi::suite::stable_v1::trap::TRAP_LOAD_ACCESS
        );
    }

    /// Slot-level CFI rejects a `jalr` that leaves the current slot before any
    /// page permission is consulted, and the link register is not committed.
    #[test]
    fn user_jump_outside_the_slot_is_a_bad_jump() {
        let (mut executor, mut state, mut metrics) = user_executor();
        state.set_register(1, 0xDEAD_BEEF);
        state.set_register(3, 0x1004);
        // jalr x1, 0(x3)
        executor
            .execute_instruction(0x0001_80E7, &mut state, &mut metrics, false)
            .unwrap();

        assert_trap(&state, TrapCause::BadJump, USER_PC, 0x1004);
        assert_eq!(
            state.load_word(CONTROL_PAGE).unwrap(),
            txplane_abi::suite::stable_v1::trap::TRAP_BAD_JUMP
        );
        assert_eq!(
            state.load_word(CONTROL_PAGE + 12 + 1 * 4).unwrap(),
            0xDEAD_BEEF
        );
    }

    #[test]
    fn user_jalr_preserves_alias_bit_zero_and_negative_immediate() {
        for strategy in [
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            for (rd, source, imm, target) in [
                (5, USER_PC + 9, 0i32, USER_PC + 8),
                (5, USER_PC + 13, -5, USER_PC + 8),
                (0, USER_PC + 8, 0, USER_PC + 8),
            ] {
                let (mut executor, mut state, mut metrics) = user_executor();
                executor.strategy = strategy.clone();
                state.set_register(5, source);
                let gas = state.gas_left();
                let cycle = state.csrs.cycle;
                let word = ((imm as u32 & 0xfff) << 20) | (5 << 15) | (rd << 7) | 0x67;
                executor
                    .execute_instruction(word, &mut state, &mut metrics, false)
                    .unwrap();
                assert_eq!(state.pc, target);
                assert_eq!(
                    state.get_register(rd as usize),
                    if rd == 0 { 0 } else { USER_PC + 4 }
                );
                assert_eq!(
                    state.gas_left(),
                    gas - crate::core::gas::TXPLANE_GAS_SCHEDULE_V1
                        .instruction_cost_u64(word, false)
                );
                assert_eq!(
                    state.csrs.cycle,
                    cycle + u64::from(!executor.uses_performance_metrics())
                );
                // Executing the same encoding again must reread rs1 to compute the target.
                state.set_register(5, USER_PC + 32);
                let pc = state.pc;
                executor
                    .execute_instruction(0x0002_82e7, &mut state, &mut metrics, false)
                    .unwrap();
                assert_eq!(state.pc, USER_PC + 32);
                assert_eq!(state.get_register(5), pc + 4);
            }
        }
    }

    #[test]
    fn illegal_direct_edges_are_rejected_at_admission_even_when_untaken() {
        use txplane_abi::support::rv32_verify::{ExecutableRegion, Isa, verify_regions};
        for target in [USER_PC + 2, 0x5000, 0x3ffc] {
            let offset = target.wrapping_sub(USER_PC);
            let jal = ((offset >> 20 & 1) << 31)
                | ((offset >> 1 & 0x3ff) << 21)
                | ((offset >> 11 & 1) << 20)
                | (offset & 0xff000)
                | (1 << 7)
                | 0x6f;
            let branch = ((offset >> 12 & 1) << 31)
                | ((offset >> 5 & 0x3f) << 25)
                | ((offset >> 1 & 0xf) << 8)
                | ((offset >> 11 & 1) << 7)
                | 0x63;
            for instruction in [jal, branch, branch | (1 << 12)] {
                let bytes: Vec<_> = [instruction, 0x00008067]
                    .iter()
                    .flat_map(|w| w.to_le_bytes())
                    .collect();
                assert!(
                    verify_regions(
                        &[ExecutableRegion {
                            address: USER_PC,
                            bytes: &bytes,
                            memory_size: 8
                        }],
                        &[USER_PC],
                        Isa::Rv32im,
                        true
                    )
                    .is_err()
                );
            }
        }
    }

    #[test]
    fn indirect_transfers_preserve_fault_snapshot_and_oog_order() {
        // JALR retains pre-commit validation, including Gas/trap ordering.
        for strategy in [
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            for (target, cause) in [
                (USER_PC + 2, TrapCause::InstructionAccess),
                (0x5000, TrapCause::InstructionAccess),
                (0x3ffc, TrapCause::BadJump),
            ] {
                for instruction in [0x000280e7u32] {
                    for out_of_gas in [false, true] {
                        let (mut executor, mut state, mut metrics) = user_executor();
                        executor.strategy = strategy.clone();
                        // A fetch permission or cache hit on this page provides no static proof for an injected
                        // word.
                        assert!(!executor.prepare_instruction_fetch(&mut state).unwrap());
                        assert!(!executor.prepare_instruction_fetch(&mut state).unwrap());
                        state.set_register(1, 0xdead_beef);
                        state.set_register(5, target);
                        if out_of_gas {
                            state.settle_ledger_gas(state.gas_left());
                        }
                        let registers = state.registers;
                        let gas = state.gas_left();
                        let cycle = state.csrs.cycle;
                        let instret = state.csrs.instret;
                        let counters = metrics.get_performance_summary();
                        let control_before = state.memory.load_word(CONTROL_PAGE).unwrap();
                        let result = executor.execute_instruction(
                            instruction,
                            &mut state,
                            &mut metrics,
                            false,
                        );
                        if out_of_gas {
                            assert!(result.unwrap_err().contains("OutOfGas"));
                            assert_eq!(state.pc, USER_PC);
                            assert_eq!(state.registers, registers);
                            assert_eq!(
                                state.memory.load_word(CONTROL_PAGE).unwrap(),
                                control_before
                            );
                            assert_eq!(state.gas_left(), gas);
                        } else {
                            result.unwrap();
                            assert_trap(&state, cause, USER_PC, target);
                            for (index, expected) in registers.iter().enumerate() {
                                assert_eq!(
                                    state
                                        .load_word(CONTROL_PAGE + 12 + index as u32 * 4)
                                        .unwrap(),
                                    *expected
                                );
                            }
                            assert_eq!(
                                state.gas_left(),
                                gas - crate::core::gas::TXPLANE_GAS_SCHEDULE_V1
                                    .instruction_cost_u64(instruction, false)
                            );
                        }
                        // Precheck failure and OOG both precede body metrics and CSR updates.
                        assert_eq!(state.csrs.cycle, cycle);
                        assert_eq!(state.csrs.instret, instret);
                        assert_eq!(metrics.get_performance_summary(), counters);
                    }
                }
            }
        }
    }

    #[test]
    fn cached_jump_authority_preserves_fault_priority_and_oog() {
        for (target, cause) in [
            (USER_PC + 2, TrapCause::InstructionAccess),
            (0x5000, TrapCause::InstructionAccess),
            (0x1004, TrapCause::BadJump),
        ] {
            let (mut executor, mut state, mut metrics) = user_executor();
            assert!(
                !executor
                    .call_gate
                    .prepare_instruction_fetch(&mut state)
                    .unwrap()
            );
            state.set_register(5, target);
            executor
                .execute_instruction(0x0002_82e7, &mut state, &mut metrics, false)
                .unwrap();
            assert_trap(&state, cause, USER_PC, target);
            assert_eq!(state.load_word(CONTROL_PAGE + 12 + 5 * 4).unwrap(), target);
        }
        let (mut executor, mut state, mut metrics) = user_executor();
        assert!(
            !executor
                .call_gate
                .prepare_instruction_fetch(&mut state)
                .unwrap()
        );
        state.set_register(5, USER_PC + 8);
        state.settle_ledger_gas(state.gas_left());
        let registers = state.registers;
        let cycle = state.csrs.cycle;
        let before = metrics.get_performance_summary();
        let error = executor
            .execute_instruction(0x0002_82e7, &mut state, &mut metrics, false)
            .unwrap_err();
        assert!(error.contains("OutOfGas"), "{error}");
        assert_eq!(state.pc, USER_PC);
        assert_eq!(state.registers, registers);
        assert_eq!(state.csrs.cycle, cycle);
        assert_eq!(metrics.get_performance_summary(), before);
    }

    #[test]
    fn user_jalr_keeps_fault_and_oog_before_link_commit() {
        for (target, cause) in [
            (USER_PC + 2, TrapCause::InstructionAccess),
            (0x5000, TrapCause::InstructionAccess),
            (0x1004, TrapCause::BadJump),
        ] {
            let (mut executor, mut state, mut metrics) = user_executor();
            state.set_register(5, target);
            executor
                .execute_instruction(0x0002_82e7, &mut state, &mut metrics, false)
                .unwrap();
            assert_trap(&state, cause, USER_PC, target);
            assert_eq!(state.load_word(CONTROL_PAGE + 12 + 5 * 4).unwrap(), target);
        }
        let (mut executor, mut state, mut metrics) = user_executor();
        state.set_register(5, USER_PC + 8);
        state.settle_ledger_gas(state.gas_left());
        let registers = state.registers;
        let cycle = state.csrs.cycle;
        let before = metrics.get_performance_summary();
        let error = executor
            .execute_instruction(0x0002_82e7, &mut state, &mut metrics, false)
            .unwrap_err();
        assert!(error.contains("OutOfGas"), "{error}");
        assert_eq!(state.pc, USER_PC);
        assert_eq!(state.registers, registers);
        assert_eq!(state.csrs.cycle, cycle);
        assert_eq!(metrics.get_performance_summary(), before);
    }

    #[test]
    fn user_branches_preserve_signedness_gas_and_untaken_pc() {
        for strategy in [
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            // Fixed expected vectors keep the executor's comparison implementation independent of the test oracle.
            for (lhs, rhs, expected) in [
                (0u32, 0u32, [true, false, false, true, false, true]),
                (u32::MAX, 1, [false, true, true, false, false, true]),
                (1, u32::MAX, [false, true, false, true, true, false]),
                (
                    0x8000_0000,
                    0x7fff_ffff,
                    [false, true, true, false, false, true],
                ),
            ] {
                for (funct3, taken) in [0u32, 1, 4, 5, 6, 7].into_iter().zip(expected) {
                    let (mut executor, mut state, mut metrics) = user_executor();
                    executor.strategy = strategy.clone();
                    state.set_register(5, lhs);
                    state.set_register(6, rhs);
                    let registers = state.registers;
                    let gas = state.gas_left();
                    // branch x5,x6,+8
                    let word = (6 << 20) | (5 << 15) | (funct3 << 12) | 0x463;
                    executor
                        .execute_instruction(word, &mut state, &mut metrics, false)
                        .unwrap();
                    assert_eq!(state.pc, USER_PC + if taken { 8 } else { 4 });
                    assert_eq!(state.registers, registers);
                    assert_eq!(
                        state.gas_left(),
                        gas - crate::core::gas::TXPLANE_GAS_SCHEDULE_V1
                            .instruction_cost_u64(word, false)
                    );
                }
            }
            let (mut executor, mut state, mut metrics) = user_executor();
            executor.strategy = strategy.clone();
            // Both taken and untaken direct targets must be admitted aligned.
            executor
                .execute_instruction(0x0000_1263, &mut state, &mut metrics, false)
                .unwrap();
            assert_eq!(state.pc, USER_PC + 4);
        }
    }

    /// Inside the slot the mask passes, so a non-executable target is still an
    /// ordinary instruction access fault.
    #[test]
    fn user_jump_inside_the_slot_to_a_data_page_is_an_access_fault() {
        let (mut executor, mut state, mut metrics) = user_executor();
        // 0x5000 belongs to the same slot but is mapped RW, not executable.
        state.set_register(3, 0x5000);
        executor
            .execute_instruction(0x0001_80E7, &mut state, &mut metrics, false)
            .unwrap();

        assert_trap(&state, TrapCause::InstructionAccess, USER_PC, 0x5000);
    }

    #[test]
    fn user_fetch_from_kernel_memory_return_kernel() {
        let (mut executor, mut state, _) = user_executor();
        state.pc = 0x1004;

        assert!(executor.prepare_instruction_fetch(&mut state).unwrap());

        assert_trap(&state, TrapCause::InstructionAccess, 0x1004, 0x1004);
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn successor_fetch_fault_keeps_committed_source_pc_and_fault_target() {
        let (mut executor, mut state, _) = user_executor();
        let source_pc = USER_PC;
        let target_pc = USER_PC + 4;

        // This models a USER instruction that has already committed its next
        // PC. The later F-window read faults before any target instruction is
        // decoded or charged.
        state.pc = target_pc;
        state.record_instruction_successor(source_pc);
        assert!(
            executor
                .handle_instruction_fetch_error(
                    &mut state,
                    AccessFault::GuestAccess("injected successor fetch denial".into()),
                )
                .unwrap()
        );

        assert_trap(&state, TrapCause::InstructionAccess, source_pc, target_pc);
    }
}

#[cfg(test)]
mod ialign_tests {
    use super::*;

    fn exec(instr: u32, state: &mut VMState) -> Result<(), String> {
        let ex = BaseInstructionExecutor::new(ExecutionStrategy::DevelopmentFriendly);
        match instr & 0x7f {
            0x63 => ex.execute_branch(instr, state),
            0x67 => ex.execute_jalr(instr, state),
            opcode => Err(format!("unsupported IALIGN test opcode 0x{opcode:02X}")),
        }
    }

    #[test]
    fn jalr_to_0xffe_traps_without_committing_rd_pc() {
        let mut state = VMState::new(0x8000);
        state.pc = 0x100;
        state.set_register(2, 0xFFE);
        state.set_register(1, 0xDEAD);
        // jalr x1, 0(x2)
        let err = exec(0x000100E7, &mut state).unwrap_err();
        assert!(err.contains("misaligned"), "{err}");
        assert_eq!(state.pc, 0x100);
        assert_eq!(state.get_register(1), 0xDEAD);
    }

    #[test]
    fn malformed_kernel_direct_edges_fail_at_normal_successor_fetch() {
        // Malformed USER direct edges never pass admission. A malformed trusted
        // Kernel does not need a second body-level check: ordinary fetch fails
        // closed. This deliberately does not promise a branch-source ISA trap.
        for instruction in [0x00000163, 0x002000ef] {
            // beq +2; jal x1, +2
            let mut state = VMState::new(0x8000);
            state.pc = 0x100;
            let mut executor = BaseInstructionExecutor::new(ExecutionStrategy::ComplianceFocused);
            enable_txplane_kernel(&mut executor, &mut state);
            if instruction & 0x7f == 0x63 {
                executor.execute_branch(instruction, &mut state).unwrap();
            } else {
                executor.execute_jal(instruction, &mut state).unwrap();
            }
            assert_eq!(state.pc, 0x102);
            let error = executor.prepare_instruction_fetch(&mut state).unwrap_err();
            assert!(error.contains("KernelFault"), "{error}");
        }
    }

    #[test]
    fn not_taken_bne_advances_pc() {
        let mut state = VMState::new(0x8000);
        state.pc = 0x100;
        // bne x0, x0, 8 — never taken.
        exec(0x00001463, &mut state).unwrap();
        assert_eq!(state.pc, 0x104);
    }
}

#[cfg(test)]
mod mul_m_tests {
    use super::*;

    fn exec_r(funct7: u32, rs2: u32, rs1: u32, funct3: u32, rd: u32, state: &mut VMState) {
        let instr = (funct7 << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | 0x33;
        let mut ex = BaseInstructionExecutor::new(ExecutionStrategy::DevelopmentFriendly);
        enable_txplane_kernel(&mut ex, state);
        let mut metrics = MetricsCollector::new();
        ex.execute_instruction(instr, state, &mut metrics, false)
            .unwrap();
    }

    #[test]
    fn mulh_negative_one_times_two() {
        // MULH(-1, 2) → high( -2 ) = 0xFFFF_FFFF
        let mut state = VMState::new(0x8000);
        state.set_register(1, 0xFFFF_FFFF); // -1
        state.set_register(2, 2);
        exec_r(0x01, 2, 1, 0x1, 3, &mut state); // MULH x3, x1, x2
        assert_eq!(state.get_register(3), 0xFFFF_FFFF);
    }

    #[test]
    fn mulhsu_signed_neg_one_times_unsigned_two() {
        // MULHSU(-1, 2u) → high( -2 ) = 0xFFFF_FFFF
        let mut state = VMState::new(0x8000);
        state.set_register(1, 0xFFFF_FFFF); // -1 signed
        state.set_register(2, 2); // unsigned 2
        exec_r(0x01, 2, 1, 0x2, 3, &mut state); // MULHSU x3, x1, x2
        assert_eq!(state.get_register(3), 0xFFFF_FFFF);
    }

    #[test]
    fn mulhsu_neg_one_times_max_u32() {
        // MULHSU(-1, 0xFFFF_FFFF) → -1 * 4294967295 = -4294967295
        // as i64: 0xFFFF_FFFF_0000_0001 → high = 0xFFFF_FFFF
        let mut state = VMState::new(0x8000);
        state.set_register(1, 0xFFFF_FFFF);
        state.set_register(2, 0xFFFF_FFFF);
        exec_r(0x01, 2, 1, 0x2, 3, &mut state);
        assert_eq!(state.get_register(3), 0xFFFF_FFFF);
    }

    #[test]
    fn mulhu_all_ones() {
        // MULHU(0xFFFF_FFFF, 0xFFFF_FFFF) → high = 0xFFFF_FFFE
        let mut state = VMState::new(0x8000);
        state.set_register(1, 0xFFFF_FFFF);
        state.set_register(2, 0xFFFF_FFFF);
        exec_r(0x01, 2, 1, 0x3, 3, &mut state); // MULHU
        assert_eq!(state.get_register(3), 0xFFFF_FFFE);
    }

    #[test]
    fn mul_low_bits_still_ok() {
        let mut state = VMState::new(0x8000);
        state.set_register(1, 0xFFFF_FFFF); // -1
        state.set_register(2, 2);
        exec_r(0x01, 2, 1, 0x0, 3, &mut state); // MUL
        assert_eq!(state.get_register(3), 0xFFFF_FFFE); // low(-2)
    }
}
