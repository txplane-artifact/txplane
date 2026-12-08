//! ECALL (syscall) dispatch by `a7` id, plus SoftTrap/orch → mtvec delivery.

use std::cell::{Cell, OnceCell};
use std::collections::HashMap;
use std::fmt;

use host_call::{
    compute::host_call_sha256_impl,
    compute::host_call_signature_verify_impl,
    memory::{MemoryTransactionOps, execute_memory_single, execute_memory_transaction},
};
use ledger_interface::{
    Borrow, DirtySetAuthority, EffectOutcome, FrameAuthority, GrantAuthority, HcallStatus,
    ImportOutcome, MaterialResolver, SpanBorrow, Waterline,
};
use txplane_abi::suite::stable_v1::compute::{
    DIGEST_V1_LEN, SIGNATURE_VERIFY_REQUEST_V1_SIZE, SIGNATURE_VERIFY_RESPONSE_V1_SIZE,
    SignatureVerifyRequestV1, SignatureVerifyResponseV1,
};
use txplane_abi::suite::stable_v1::core::{
    AbiHeaderV1, HCALL_INVALID_ARGUMENT, HCALL_NOT_FOUND, HCALL_OK, HCALL_OUT_OF_BOUNDS,
    HCALL_VERSION_MISMATCH, SLOT_ID_NONE,
};
use txplane_abi::suite::stable_v1::effect::{
    FAILURE_SEMANTIC_ERROR, RootResultMaterialV1, validate_effect_stage_request,
    validate_failure_material,
};
use txplane_abi::suite::stable_v1::ledger::{
    DirtySetAuthorityRecordV1, EFFECT_OBSERVE_MAX_CANDIDATES_V1, EffectObserveRegsV1,
    validate_effect_observe_request, validate_tx_execution_input_ready,
};
use txplane_abi::suite::stable_v1::memory::{
    MEMORY_TXN_RESPONSE_V3_SIZE, MemberEnvelopeRegionV1, MemoryOpV1, MemorySingleRequestV1,
    MemorySingleResponseV1, MemoryTxnRequestV1, MemoryTxnResponseV3, MemoryViewRequestV1,
    opcode_for_single_call, validate_suite4_opcode,
};
use txplane_abi::suite::stable_v1::slot_user_views::SlotUserViewsV1;
use txplane_abi::suite::stable_v1::term::{
    TERM_CAUSE_INTERNAL, TERM_CAUSE_ROOT_EXIT, TERM_FLAG_DISCARD_REQUESTED, TERM_FLAG_SETTLE_HALT,
    TERM_SUMMARY_MAGIC, TERM_SUMMARY_VERSION, TermSummaryV1,
};

use super::exit_status::{VmExitClass, VmExitStatus, host_fault_error, kernel_fault_error};
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::guest_memory::GuestMemory;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::host_mmu::state::HostMmuRuntime;
use super::memory_txn::MemoryTransaction;
#[cfg(test)]
use super::memory_view::MEMORY_PAGE_SIZE;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::memory_view::MemoryViewTable;
#[cfg(feature = "test-support")]
use super::test_support::TxPlaneObservationKind;
use super::vm_state::{TransactionTerminationV1, VMState};

/// Result of an ecall handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcallOutcome {
    /// Advance PC by 4 and keep running.
    Continue,
    /// PC already updated by the handler (trap delivery / OPRT resume).
    Redirect,
    /// Stop the execution loop. Handler should set `exit_code` / `pc` if needed.
    Halt,
}

/// TxPlane HCALL ids re-exported from the shared ABI.
pub mod syscall {
    pub use txplane_abi::suite::stable_v1::call_id::HCALL_BIT;
    pub use txplane_abi::suite::stable_v1::hcall::HCALL_EFFECT_OBSERVE;
    pub use txplane_abi::suite::stable_v1::hcall::{
        HCALL_COMPUTE_ED25519_VERIFY, HCALL_COMPUTE_SHA256, HCALL_CONTEXT, HCALL_EFFECT_ABORT,
        HCALL_EFFECT_STAGE, HCALL_MEMORY_ALLOC_ZERO, HCALL_MEMORY_BATCH, HCALL_MEMORY_BIND_GLOBAL,
        HCALL_MEMORY_CLEAR_VIEW_PERM, HCALL_MEMORY_CLONE_SPAN, HCALL_MEMORY_CREATE_VIEW,
        HCALL_MEMORY_DESTROY_VIEW, HCALL_MEMORY_DROP_SPAN, HCALL_MEMORY_SET_VIEW_PERM,
        HCALL_MEMORY_UNBIND_GLOBAL, HCALL_MEMORY_ZERO_SPAN, HCALL_STATE_IMPORT_TX,
    };
}

pub type EcallHandler = Box<dyn FnMut(&mut VMState) -> Result<EcallOutcome, String>>;

/// A dispatcher mutation was attempted after its operation table was sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatcherFrozen;

impl fmt::Display for DispatcherFrozen {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ECALL dispatcher is frozen")
    }
}

impl std::error::Error for DispatcherFrozen {}

pub struct EcallDispatcher {
    handlers: HashMap<u32, EcallHandler>,
    frozen: bool,
    canonical_defaults: bool,
}

/// This restricted editing view supports existing operations without lending out a replaceable dispatcher. It
/// deliberately omits DerefMut so assignment cannot bypass frozen member and handler bindings.
///
/// ```
/// use riscv32_vm::core::ecall::EcallDispatcherEditor;
/// fn inspect(editor: EcallDispatcherEditor<'_>) -> bool {
///     editor.is_frozen()
/// }
/// ```
///
/// ```compile_fail,E0614
/// use riscv32_vm::core::ecall::{EcallDispatcher, EcallDispatcherEditor};
/// fn replace(mut editor: EcallDispatcherEditor<'_>) {
///     *editor = EcallDispatcher::new();
/// }
/// ```
pub struct EcallDispatcherEditor<'a> {
    dispatcher: &'a mut EcallDispatcher,
}

impl EcallDispatcherEditor<'_> {
    pub fn register<F>(&mut self, id: u32, handler: F) -> Result<(), DispatcherFrozen>
    where
        F: FnMut(&mut VMState) -> Result<EcallOutcome, String> + 'static,
    {
        self.dispatcher.register(id, handler)
    }

    pub fn unregister(&mut self, id: u32) -> Result<bool, DispatcherFrozen> {
        self.dispatcher.unregister(id)
    }

    pub fn is_frozen(&self) -> bool {
        self.dispatcher.is_frozen()
    }

    pub fn contains(&self, id: u32) -> bool {
        self.dispatcher.contains(id)
    }

    /// Describes handler origin only. Module static proof and installation authorization are separate.
    pub fn is_canonical_defaults(&self) -> bool {
        self.dispatcher.is_canonical_defaults()
    }

    pub fn dispatch(&mut self, state: &mut VMState) -> Result<EcallOutcome, String> {
        self.dispatcher.dispatch(state)
    }

    #[cfg(test)]
    pub(crate) fn freeze(&mut self) {
        self.dispatcher.freeze();
    }
}

impl Default for EcallDispatcher {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl EcallDispatcher {
    pub fn new() -> Self {
        Self {
            handlers: HashMap::new(),
            frozen: false,
            canonical_defaults: false,
        }
    }

    pub fn with_defaults() -> Self {
        let mut d = Self::new();
        d.insert(syscall::HCALL_COMPUTE_SHA256, default_hcall_sha256);
        d.insert(
            txplane_abi::suite::stable_v1::hcall::HCALL_COIN_NATIVE,
            default_hcall_coin_native,
        );
        d.insert(
            syscall::HCALL_COMPUTE_ED25519_VERIFY,
            default_hcall_signature_verify,
        );
        d.insert(
            syscall::HCALL_STATE_IMPORT_TX,
            default_hcall_state_import_tx,
        );
        d.insert(syscall::HCALL_MEMORY_BATCH, default_hcall_memory_batch);
        d.insert(
            syscall::HCALL_MEMORY_CREATE_VIEW,
            default_hcall_memory_create_view,
        );
        d.insert(
            syscall::HCALL_MEMORY_DESTROY_VIEW,
            default_hcall_memory_destroy_view,
        );
        for single_op in [
            syscall::HCALL_MEMORY_ALLOC_ZERO,
            syscall::HCALL_MEMORY_CLONE_SPAN,
            syscall::HCALL_MEMORY_BIND_GLOBAL,
            syscall::HCALL_MEMORY_SET_VIEW_PERM,
            syscall::HCALL_MEMORY_CLEAR_VIEW_PERM,
            syscall::HCALL_MEMORY_UNBIND_GLOBAL,
            syscall::HCALL_MEMORY_ZERO_SPAN,
            syscall::HCALL_MEMORY_DROP_SPAN,
        ] {
            d.insert(single_op, move |state| {
                default_hcall_memory_single(state, single_op)
            });
        }
        d.insert(syscall::HCALL_CONTEXT, default_hcall_context);
        d.insert(syscall::HCALL_EFFECT_STAGE, |state| {
            default_hcall_effect_end(state, VmExitClass::Completed)
        });
        d.insert(syscall::HCALL_EFFECT_ABORT, |state| {
            #[cfg(feature = "workload-measurement")]
            if let Some(observer) = state.workload_observation.as_mut() {
                observer.failure.mark("guest.effect_abort_hcall", state.pc);
            }
            default_hcall_effect_end(state, VmExitClass::UserError)
        });
        // Suite 2's retired EFFECT_FAIL_STOP reused 0x8400_0003. Suite 4 owns
        // that id as EFFECT_OBSERVE, so the compatibility decoder must not be
        // installed in this dispatcher.
        d.insert(syscall::HCALL_EFFECT_OBSERVE, default_hcall_effect_observe);
        d.canonical_defaults = true;
        d
    }

    fn insert<F>(&mut self, id: u32, handler: F)
    where
        F: FnMut(&mut VMState) -> Result<EcallOutcome, String> + 'static,
    {
        self.canonical_defaults = false;
        self.handlers.insert(id, Box::new(handler));
    }

    /// Register or replace an operation while the dispatcher is being built.
    pub fn register<F>(&mut self, id: u32, handler: F) -> Result<(), DispatcherFrozen>
    where
        F: FnMut(&mut VMState) -> Result<EcallOutcome, String> + 'static,
    {
        if self.frozen {
            return Err(DispatcherFrozen);
        }
        self.insert(id, handler);
        Ok(())
    }

    /// Remove an operation while the dispatcher is being built.
    pub fn unregister(&mut self, id: u32) -> Result<bool, DispatcherFrozen> {
        if self.frozen {
            return Err(DispatcherFrozen);
        }
        let removed = self.handlers.remove(&id).is_some();
        if removed {
            self.canonical_defaults = false;
        }
        Ok(removed)
    }

    /// Seal the operation table. Dispatch remains mutable because handlers are
    /// `FnMut`; only its membership and call-id bindings become immutable.
    pub(crate) fn freeze(&mut self) {
        self.frozen = true;
    }

    pub fn is_frozen(&self) -> bool {
        self.frozen
    }

    /// Only default construction grants this provenance. Freezing a custom table cannot make it the default.
    /// Kernel, entry ABI, layout and module proof still require binding.
    pub fn is_canonical_defaults(&self) -> bool {
        self.canonical_defaults
    }

    pub(crate) fn editor(&mut self) -> EcallDispatcherEditor<'_> {
        EcallDispatcherEditor { dispatcher: self }
    }

    pub fn contains(&self, id: u32) -> bool {
        self.handlers.contains_key(&id)
    }

    /// Dispatch one already-classified KERNEL HCALL.
    pub fn dispatch(&mut self, state: &mut VMState) -> Result<EcallOutcome, String> {
        state.ensure_execution_active()?;
        let id = state.registers[17];
        match self.handlers.get_mut(&id) {
            Some(handler) => handler(state),
            None => Err(format!(
                "Unhandled HCALL id a7={id:#010X} at PC=0x{:08X}",
                state.pc
            )),
        }
    }
}

/// Kernel-only bounded native Coin transport; the call gate validates origin,
/// disjoint private buffers, charges service work, and preserves guest registers.
fn default_hcall_coin_native(state: &mut VMState) -> Result<EcallOutcome, String> {
    use txplane_abi::suite::stable_v1::coin::bridge::MAX_PACKET;
    let length = state.get_register(11) as usize;
    if length > MAX_PACKET || state.get_register(13) as usize != MAX_PACKET {
        return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
    }
    let mut input = Vec::with_capacity(length);
    state.load_bytes(&mut input, state.get_register(10), length as u32)?;
    let mut output = [0; MAX_PACKET];
    #[cfg(feature = "workload-measurement")]
    let body_start = std::time::Instant::now();
    let body_result = txplane_coin::native::execute(&input, &mut output);
    #[cfg(feature = "workload-measurement")]
    if let Some(o) = state.workload_observation.as_mut() {
        o.coin_native_body_ns += u64::try_from(body_start.elapsed().as_nanos()).unwrap_or(u64::MAX);
    }
    let Some(size) = body_result else {
        return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
    };
    state.store_bytes(&output[..size], state.get_register(12), size as u32)?;
    hcall_return(state, HCALL_OK, size as u32)
}

/// `HCALL_COMPUTE_SHA256`: `a0=message_ptr, a1=message_len, a2=digest_ptr,
/// a3=digest_capacity`. Returns `a0=status, a1=output_len`.
fn default_hcall_sha256(state: &mut VMState) -> Result<EcallOutcome, String> {
    sha256_with_output(state, None)
}

pub(crate) fn sha256_with_output(
    state: &mut VMState,
    output: Option<super::vm_state::UserOutputLease>,
) -> Result<EcallOutcome, String> {
    let message_ptr = state.get_register(10);
    let message_len = state.get_register(11);
    let digest_ptr = state.get_register(12);
    let digest_capacity = state.get_register(13);

    if digest_capacity < DIGEST_V1_LEN {
        return hcall_return(state, HCALL_OUT_OF_BOUNDS, 0);
    }

    let mut message = Vec::with_capacity(message_len as usize);
    state.load_bytes(&mut message, message_ptr, message_len)?;
    let digest = host_call_sha256_impl(&message)?;
    if let Some(output) = output {
        state.write_user_output(output, &digest)?;
    } else {
        state.store_bytes(&digest, digest_ptr, DIGEST_V1_LEN)?;
    }

    #[cfg(feature = "workload-measurement")]
    state.observe_function_sha256(&message, &digest);
    hcall_return(state, HCALL_OK, DIGEST_V1_LEN)
}

/// `HCALL_COMPUTE_ED25519_VERIFY`: typed request in the validated input buffer,
/// `SignatureVerifyResponseV1` in the output buffer.
///
/// A structurally valid request whose signature does not hold still returns
/// `HCALL_OK` with `valid = 0`; only ABI violations produce a status code.
fn default_hcall_signature_verify(state: &mut VMState) -> Result<EcallOutcome, String> {
    let request_ptr = state.get_register(10);
    let request_len = state.get_register(11);
    let response_ptr = state.get_register(12);
    let response_capacity = state.get_register(13);

    if response_capacity < SIGNATURE_VERIFY_RESPONSE_V1_SIZE as u32 {
        return hcall_return(state, HCALL_OUT_OF_BOUNDS, 0);
    }
    if request_len < SIGNATURE_VERIFY_REQUEST_V1_SIZE as u32 {
        return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
    }

    let mut bytes = Vec::with_capacity(request_len as usize);
    state.load_bytes(&mut bytes, request_ptr, request_len)?;
    let Some(request) = SignatureVerifyRequestV1::from_le_bytes(&bytes) else {
        return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
    };
    if !request
        .header
        .accepts(SIGNATURE_VERIFY_REQUEST_V1_SIZE as u32)
    {
        return hcall_return(state, HCALL_VERSION_MISMATCH, 0);
    }
    if !request.validate(request_len) {
        return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
    }

    let slice = |offset: u32, len: u32| {
        let start = offset as usize;
        &bytes[start..start + len as usize]
    };
    let valid = host_call_signature_verify_impl(
        slice(request.public_key_offset, request.public_key_len),
        slice(request.message_offset, request.message_len),
        slice(request.signature_offset, request.signature_len),
    );
    let response = SignatureVerifyResponseV1::new(valid).to_le_bytes();
    state.store_bytes(
        &response,
        response_ptr,
        SIGNATURE_VERIFY_RESPONSE_V1_SIZE as u32,
    )?;

    hcall_return(state, HCALL_OK, SIGNATURE_VERIFY_RESPONSE_V1_SIZE as u32)
}

/// `HCALL_STATE_IMPORT_TX`: trusted boot claims the transaction execution input.
///
/// The register convention is `a0 = a1 = 0`, with the output buffer in `a2/a3`. The
/// host computes the full length first, so a buffer that is too small yields
/// `HCALL_OUT_OF_BOUNDS` with the requirement in `a1` and **writes nothing** — the
/// single import stays unconsumed, and the kernel can retry with the right size.
/// Only a success consumes it; every later attempt is `HCALL_CONFLICT`.
fn default_hcall_state_import_tx(state: &mut VMState) -> Result<EcallOutcome, String> {
    // The import takes no request body; a non-zero one means the caller disagrees
    // with the ABI about what it is invoking.
    if state.get_register(10) != 0 || state.get_register(11) != 0 {
        return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
    }
    let output_ptr = state.get_register(12);
    let capacity = state.get_register(13);

    let Some(ledger) = state.ledger.as_mut() else {
        // A host that starts a transaction VM without a ledger is misconfigured.
        // Reporting it beats faulting the kernel, which would hide the cause behind
        // a trap.
        return hcall_return(state, HCALL_NOT_FOUND, 0);
    };
    let outcome = ledger.import_tx(capacity);
    let (status, value) = outcome.registers();
    if let ImportOutcome::Imported(payload) = outcome {
        let input = validate_tx_execution_input_ready(&payload).map_err(|error| {
            kernel_fault_error(format!("ledger returned invalid tx input: {error:?}"))
        })?;
        state.effect_contract_domains.clear();
        state.imported_object_handles.clear();
        for contract_handle in 0..input.header().contract_import_count {
            let import = input
                .contract_import(contract_handle)
                .ok_or_else(|| kernel_fault_error("validated tx input lost a contract import"))?;
            state
                .effect_contract_domains
                .insert(contract_handle, import.domain_id);
        }
        for object_id in 0..input.header().object_import_count {
            let object = input
                .object_import(object_id)
                .ok_or_else(|| kernel_fault_error("missing validated object import"))?;
            state
                .imported_object_handles
                .insert(object_id, object.host_object_handle);
            let writable = (0..input.header().bound_state_access_count).any(|i| {
                input.bound_state_access(i).is_some_and(|a| {
                    a.object_import_ref == object_id
                        && a.rights & txplane_abi::suite::stable_v1::ledger::GRANT_WRITE != 0
                })
            }) || (0..input.header().root_argument_access_count).any(|i| {
                input.root_argument_access(i).is_some_and(|a| {
                    a.object_import_ref == object_id
                        && a.rights & txplane_abi::suite::stable_v1::ledger::GRANT_WRITE != 0
                })
            });
            if writable {
                state
                    .memory_views
                    .register_import_watch(object.page_span_handle, object.host_object_handle)
                    .map_err(|e| {
                        kernel_fault_error(format!("invalid writable object backing: {e:?}"))
                    })?;
            }
        }
        state.store_bytes(&payload, output_ptr, value)?;
    }
    hcall_return(state, status.as_u32(), value)
}

/// `HCALL_MEMORY_BATCH`: one atomic transaction over an ordered operation array.
///
/// On failure the staged tables are discarded; the response still reports
/// `failed_op_index` so the kernel knows which operation stopped the batch.
fn default_hcall_memory_batch(state: &mut VMState) -> Result<EcallOutcome, String> {
    let input_ptr = state.get_register(10);
    let input_len = state.get_register(11);
    let output_capacity = state.get_register(13);
    if output_capacity < MEMORY_TXN_RESPONSE_V3_SIZE as u32 {
        return hcall_return(state, HCALL_OUT_OF_BOUNDS, 0);
    }

    let mut bytes = Vec::with_capacity(input_len as usize);
    state.load_bytes(&mut bytes, input_ptr, input_len)?;
    let Some(request) = MemoryTxnRequestV1::from_le_bytes(&bytes) else {
        return memory_batch_failure(state, HCALL_INVALID_ARGUMENT, None);
    };
    if !request.validate(input_len) {
        return memory_batch_failure(state, HCALL_INVALID_ARGUMENT, None);
    }

    // The control page is interpreter-owned and KERNEL read-only. Capture the
    // prior owner before a DESTROY removes the view, then stage the observation
    // record in the same atomic transaction as the table change.
    let destroyed_view = request
        .destroys_view()
        .then(|| state.memory_views.resolve_view(request.destroy_view_id))
        .flatten();
    let destroyed_owner = destroyed_view.map(|metadata| metadata.owner_slot);
    // Ops-only batches do not publish this observation. Do not introduce an
    // unrelated control-page read (and possible Host fault) into that path.
    let mut slot_views = if request.creates_view() || request.destroys_view() {
        read_slot_user_views(state)?
    } else {
        SlotUserViewsV1::empty()
    };

    let ops = &bytes[request.ops_offset as usize..];
    if !ops
        .chunks_exact(txplane_abi::suite::stable_v1::memory::MEMORY_OP_V1_SIZE)
        .take(request.op_count as usize)
        .all(|bytes| MemoryOpV1::from_le_bytes(bytes).is_some_and(|op| validate_suite4_opcode(&op)))
    {
        return memory_batch_failure(state, HCALL_INVALID_ARGUMENT, None);
    }
    let mut transaction =
        MemoryTransaction::begin_with_images(&state.memory_views, &state.domain_images)
            .with_host_backing_store(state.host_backing_store().cloned());
    transaction.set_execution_view(state.private_state().map(|p| p.active_memory_view()));
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    if let Some(private) = state
        .private_state()
        .filter(|p| p.mode() == super::call_gate::ExecutionMode::Kernel)
    {
        transaction.defer_user_permissions_until_context(private.returning_user_view());
    }
    #[cfg(feature = "test-support")]
    if let Some(context) = state.test_support_cloned() {
        transaction.attach_test_support(context);
    }
    #[cfg(feature = "workload-measurement")]
    let operation_clock = std::time::Instant::now();
    let operation_result = {
        #[cfg(feature = "workload-measurement")]
        let _operation_cost = super::host_cost::span("copy.materialize.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        let _stage = super::workload_stage::span("vm.copy_materialize");
        execute_memory_transaction(&mut transaction, &request, ops)
    };
    #[cfg(feature = "workload-measurement")]
    state.observe_stage_span(
        super::workload_observation::stages::COPY_MATERIALIZE,
        operation_clock
            .elapsed()
            .as_nanos()
            .try_into()
            .unwrap_or(u64::MAX),
        operation_result.is_ok(),
        u64::from(request.op_count)
            * txplane_abi::suite::stable_v1::memory::MEMORY_OP_V1_SIZE as u64,
        ops.len() as u64 / txplane_abi::suite::stable_v1::memory::MEMORY_OP_V1_SIZE as u64,
    );
    match operation_result {
        Ok(outcome) => {
            let span_bytes = outcome.created_spans.len() as u32 * 4;
            let dirty_bytes = outcome.dirty_handles.len() as u32 * 4;
            let member_regions = if request.creates_view() {
                match transaction.suite4_member_envelope_regions(
                    outcome.created_view_id,
                    request.domain_load_handle,
                ) {
                    Ok(regions) => regions,
                    Err(status) => return memory_batch_failure(state, status, None),
                }
            } else {
                Vec::new()
            };
            let member_region_bytes =
                member_regions.len() as u32 * MemberEnvelopeRegionV1::BYTE_LEN as u32;
            let response_len =
                MEMORY_TXN_RESPONSE_V3_SIZE as u32 + span_bytes + member_region_bytes + dirty_bytes;
            if output_capacity < response_len {
                return memory_batch_failure(state, HCALL_OUT_OF_BOUNDS, None);
            }
            let mut response = MemoryTxnResponseV3::ok(outcome.created_view_id);
            response.created_span_count = outcome.created_spans.len() as u32;
            if response.created_span_count != 0 {
                response.created_spans_offset = MemoryTxnResponseV3::BYTE_LEN;
            }
            response.member_region_count = member_regions.len() as u32;
            if response.member_region_count != 0 {
                response.member_regions_offset = MemoryTxnResponseV3::BYTE_LEN + span_bytes;
            }
            response.dirty_handle_count = outcome.dirty_handles.len() as u32;
            if response.dirty_handle_count != 0 {
                response.dirty_handles_offset =
                    MemoryTxnResponseV3::BYTE_LEN + span_bytes + member_region_bytes;
            }
            // Keep allocator refusal distinct from deterministic guest limits.
            // The E01 controller forces the *real fallible reserve* to fail;
            // it never exhausts the machine or manufactures a terminal receipt.
            #[allow(unused_mut)]
            let mut reserve = response_len as usize;
            #[cfg(feature = "test-support")]
            if request.creates_view()
                && let Some(context) = state.test_support()
            {
                use super::test_support::TxPlaneFaultPoint;
                for point in [TxPlaneFaultPoint::HostResponseAllocation] {
                    if context
                        .controller()
                        .take_fault_for_owner(point, Some(request.owner_slot))
                    {
                        let mut event = context.event(TxPlaneObservationKind::FaultInjected);
                        event.fault_point = Some(point);
                        event.owner_slot = Some(request.owner_slot);
                        context.record(event);
                        reserve = usize::MAX;
                    }
                }
            }
            let mut response_bytes = Vec::new();
            response_bytes.try_reserve_exact(reserve).map_err(|error| {
                super::exit_status::host_resource_failure(format!(
                    "memory response allocation: {error}"
                ))
            })?;
            response_bytes.extend_from_slice(&response.to_le_bytes());
            for handle in &outcome.created_spans {
                response_bytes.extend_from_slice(&handle.to_le_bytes());
            }
            for region in member_regions {
                response_bytes.extend_from_slice(&region.to_le_bytes());
            }
            for handle in &outcome.dirty_handles {
                response_bytes.extend_from_slice(&handle.to_le_bytes());
            }
            if request.creates_view() {
                set_observed_slot_view(
                    &mut slot_views,
                    request.owner_slot,
                    outcome.created_view_id,
                );
            }
            if request.destroys_view() {
                let owner = destroyed_owner.unwrap_or(request.owner_slot);
                set_observed_slot_view(&mut slot_views, owner, 0);
                slot_views.last_destroyed_view_id = request.destroy_view_id;
                slot_views.last_destroyed_pid = owner.saturating_add(1);
            }
            if request.creates_view() || request.destroys_view() {
                transaction
                    .stage_interpreter_output(
                        SlotUserViewsV1::control_page_address(),
                        &slot_views.to_le_bytes(),
                    )
                    .map_err(|status| {
                        kernel_fault_error(format!(
                            "memory batch could not publish slot-view observation: status={status}"
                        ))
                    })?;
            }
            let output_ptr = state.get_register(12);
            if let Err(status) = transaction.stage_kernel_output(output_ptr, &response_bytes) {
                return Err(kernel_fault_error(format!(
                    "memory batch invalidated its kernel-only response buffer: status={status}"
                )));
            }
            let _required_host_view = request.creates_view().then_some(outcome.created_view_id);
            #[cfg(feature = "workload-measurement")]
            let commit_clock = std::time::Instant::now();
            let commit_result = {
                #[cfg(feature = "workload-measurement")]
                let _commit_cost = super::host_cost::span("view.map_publish.inclusive_ns");
                #[cfg(feature = "workload-measurement")]
                let _stage = super::workload_stage::span("vm.view_map_publish");
                #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
                let result = commit_memory_transaction(
                    &mut state.memory_views,
                    &mut state.memory,
                    state.host_mmu_runtime.as_mut(),
                    transaction,
                    _required_host_view,
                );
                #[cfg(not(all(
                    feature = "host-mmu",
                    target_os = "linux",
                    target_arch = "x86_64"
                )))]
                let result = transaction.commit(&mut state.memory_views, &mut state.memory);
                result
            };
            #[cfg(feature = "workload-measurement")]
            state.observe_stage_span(
                super::workload_observation::stages::VIEW_MAP,
                commit_clock
                    .elapsed()
                    .as_nanos()
                    .try_into()
                    .unwrap_or(u64::MAX),
                commit_result.is_ok(),
                response_len as u64,
                u64::from(request.op_count),
            );
            commit_result?;
            #[cfg(feature = "workload-measurement")]
            state.observe_memory_commit(&request, ops);
            #[cfg(feature = "test-support")]
            if request.destroys_view()
                && let Some(metadata) = destroyed_view
                && let Some(context) = state.test_support_cloned()
            {
                let mut event = context.event(TxPlaneObservationKind::MemoryViewDestroyed);
                event.memory_view = Some(request.destroy_view_id);
                event.owner_slot = Some(metadata.owner_slot);
                event.generation = Some(metadata.execution_epoch);
                state.observe_event(event);
            }
            hcall_return(state, HCALL_OK, response_len)
        }
        Err(failure) => memory_batch_failure(state, failure.status, Some(failure.failed_op_index)),
    }
}

fn read_slot_user_views(state: &mut VMState) -> Result<SlotUserViewsV1, String> {
    let mut bytes = Vec::with_capacity(SlotUserViewsV1::BYTE_LEN);
    match state.load_bytes(
        &mut bytes,
        SlotUserViewsV1::control_page_address(),
        SlotUserViewsV1::BYTE_LEN as u32,
    ) {
        Ok(()) => Ok(SlotUserViewsV1::from_le_bytes(&bytes).unwrap_or_else(SlotUserViewsV1::empty)),
        // Preserve the original fault address/access context. In particular do
        // not turn a quarantined Host read into an empty observation and start
        // executing operations before a later preparation error stops the VM.
        Err(error) if VmExitStatus::from_error(error.clone()).class == VmExitClass::HostFault => {
            Err(error)
        }
        // Legacy bootstrap fixtures may not have an observation page yet.
        // Final staging still validates the required control-page mapping.
        Err(_) => Ok(SlotUserViewsV1::empty()),
    }
}

fn set_observed_slot_view(snapshot: &mut SlotUserViewsV1, owner_slot: u32, view_id: u32) {
    if owner_slot as usize >= snapshot.view_id.len() {
        return;
    }
    snapshot.view_id[owner_slot as usize] = view_id;
}

fn default_hcall_memory_create_view(state: &mut VMState) -> Result<EcallOutcome, String> {
    default_hcall_memory_single(state, syscall::HCALL_MEMORY_CREATE_VIEW)
}

fn default_hcall_memory_destroy_view(state: &mut VMState) -> Result<EcallOutcome, String> {
    default_hcall_memory_single(state, syscall::HCALL_MEMORY_DESTROY_VIEW)
}

/// Decode only the Memory wire selected by `txplane_abi::suite::stable_v1`:
/// 24-byte view requests, 36-byte operation requests, 24-byte responses.
/// A1 always returns the response length, never a handle or a dirty token.
fn default_hcall_memory_single(state: &mut VMState, call_id: u32) -> Result<EcallOutcome, String> {
    enum Request {
        View(MemoryViewRequestV1),
        Operation(MemorySingleRequestV1),
    }

    let is_view_call = matches!(
        call_id,
        syscall::HCALL_MEMORY_CREATE_VIEW | syscall::HCALL_MEMORY_DESTROY_VIEW
    );
    let request_len = if is_view_call {
        MemoryViewRequestV1::BYTE_LEN
    } else {
        MemorySingleRequestV1::BYTE_LEN
    };
    if state.get_register(11) < request_len {
        return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
    }

    let mut bytes = Vec::with_capacity(request_len as usize);
    state.load_bytes(&mut bytes, state.get_register(10), request_len)?;
    let header = AbiHeaderV1::from_le_bytes(&bytes).expect("fixed request contains header");
    if !header.accepts(0) {
        return hcall_return(state, HCALL_VERSION_MISMATCH, 0);
    }
    let request = if is_view_call {
        let request = MemoryViewRequestV1::from_le_bytes(&bytes).expect("fixed view request");
        let creates_view = call_id == syscall::HCALL_MEMORY_CREATE_VIEW;
        if !request.validate() || creates_view != (request.owner_slot != SLOT_ID_NONE) {
            return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
        }
        Request::View(request)
    } else {
        let Some(opcode) = opcode_for_single_call(call_id) else {
            return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
        };
        let request =
            MemorySingleRequestV1::from_le_bytes(&bytes).expect("fixed operation request");
        if !request.validate(opcode) {
            return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
        }
        Request::Operation(request)
    };
    if state.get_register(13) < MemorySingleResponseV1::BYTE_LEN {
        return hcall_return(state, HCALL_OUT_OF_BOUNDS, 0);
    }

    let mut transaction =
        MemoryTransaction::begin_with_images(&state.memory_views, &state.domain_images)
            .with_host_backing_store(state.host_backing_store().cloned());
    transaction.set_execution_view(state.private_state().map(|p| p.active_memory_view()));
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    if let Some(private) = state
        .private_state()
        .filter(|p| p.mode() == super::call_gate::ExecutionMode::Kernel)
    {
        transaction.defer_user_permissions_until_context(private.returning_user_view());
    }
    #[cfg(feature = "test-support")]
    if let Some(context) = state.test_support_cloned() {
        transaction.attach_test_support(context);
    }
    let mut response = MemorySingleResponseV1::new();
    #[cfg(feature = "workload-measurement")]
    let operation_clock = std::time::Instant::now();
    let mut _required_host_view = None;
    let result = match request {
        Request::View(request) if call_id == syscall::HCALL_MEMORY_CREATE_VIEW => {
            // An empty user view only: slot backing activation/restore requires batch.
            transaction
                .create_view(request.owner_slot, request.domain_load_handle)
                .map(|view| {
                    response.created_view_id = view;
                    _required_host_view = Some(view);
                })
        }
        Request::View(request) => transaction.destroy_view(request.memory_view_id),
        Request::Operation(request) => {
            #[cfg(feature = "workload-measurement")]
            let _operation_cost = super::host_cost::span("copy.materialize.inclusive_ns");
            #[cfg(feature = "workload-measurement")]
            let _stage = super::workload_stage::span("vm.copy_materialize");
            execute_memory_single(&mut transaction, &request).map(|outcome| {
                response.created_span_handle = outcome.created_spans.first().copied().unwrap_or(0);
            })
        }
    };
    #[cfg(feature = "workload-measurement")]
    state.observe_stage_span(
        super::workload_observation::stages::COPY_MATERIALIZE,
        operation_clock
            .elapsed()
            .as_nanos()
            .try_into()
            .unwrap_or(u64::MAX),
        result.is_ok(),
        request_len as u64,
        1,
    );
    if let Err(status) = result {
        return hcall_return(state, status, 0);
    }

    // Validate against the final staged map and commit output + backing + tables
    // together. An operation that removes its own output mapping publishes nothing.
    if let Err(status) =
        transaction.stage_kernel_output(state.get_register(12), &response.to_le_bytes())
    {
        return hcall_return(state, status, 0);
    }
    #[cfg(feature = "workload-measurement")]
    let commit_clock = std::time::Instant::now();
    let commit_result = {
        #[cfg(feature = "workload-measurement")]
        let _commit_cost = super::host_cost::span("view.map_publish.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        let _stage = super::workload_stage::span("vm.view_map_publish");
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let result = commit_memory_transaction(
            &mut state.memory_views,
            &mut state.memory,
            state.host_mmu_runtime.as_mut(),
            transaction,
            _required_host_view,
        );
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        let result = transaction.commit(&mut state.memory_views, &mut state.memory);
        result
    };
    #[cfg(feature = "workload-measurement")]
    state.observe_stage_span(
        super::workload_observation::stages::VIEW_MAP,
        commit_clock
            .elapsed()
            .as_nanos()
            .try_into()
            .unwrap_or(u64::MAX),
        commit_result.is_ok(),
        MemorySingleResponseV1::BYTE_LEN as u64,
        1,
    );
    commit_result?;
    hcall_return(state, HCALL_OK, MemorySingleResponseV1::BYTE_LEN)
}

/// Publish one formal HCALL_MEMORY transaction through the selected VM-local
/// resource owner. The Host path prepares OS mappings before the logical
/// publication; a later install failure is terminal and may never return to
/// Guest code. VMs without an explicitly initialized Host runtime retain the
/// software transaction unchanged.
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
fn commit_memory_transaction(
    memory_views: &mut MemoryViewTable,
    memory: &mut GuestMemory,
    host_mmu_runtime: Option<&mut HostMmuRuntime>,
    transaction: MemoryTransaction<'_>,
    required_host_view: Option<u32>,
) -> Result<(), String> {
    if let Some(runtime) = host_mmu_runtime {
        let prepared = runtime
            .prepare_transaction(transaction, memory_views, memory, required_host_view)
            .map_err(|error| {
                runtime.quarantine();
                host_fault_error(format!("Host-MMU HCALL_MEMORY preparation failed: {error}"))
            })?;
        runtime.install(prepared).map_err(|error| {
            runtime.quarantine();
            host_fault_error(format!("Host-MMU HCALL_MEMORY publication failed: {error}"))
        })?;
        return Ok(());
    }

    transaction.commit(memory_views, memory)
}

/// Report a rejected batch: nothing was published, and the response carries the
/// operation index that stopped it.
fn memory_batch_failure(
    state: &mut VMState,
    failure_status: u32,
    failed_op_index: Option<u32>,
) -> Result<EcallOutcome, String> {
    let response = MemoryTxnResponseV3::fail(
        failed_op_index.unwrap_or(txplane_abi::suite::stable_v1::memory::MEMORY_FAILURE_BEFORE_OPS),
        failure_status,
    );
    let output_ptr = state.get_register(12);
    state.store_bytes(
        &response.to_le_bytes(),
        output_ptr,
        MEMORY_TXN_RESPONSE_V3_SIZE as u32,
    )?;
    hcall_return(state, failure_status, MEMORY_TXN_RESPONSE_V3_SIZE as u32)
}

/// `HCALL_CONTEXT` never reaches the handler table: the call gate intercepts it
/// so the context install stays an interpreter-private atomic transition.
fn default_hcall_context(_state: &mut VMState) -> Result<EcallOutcome, String> {
    Err("HCALL_CONTEXT must be handled by the call gate, not the host table".to_string())
}

/// Trusted-kernel fail-stop.
///
/// The typed summary is diagnostic input only: unlike EFFECT_ABORT, no guest
/// materials reach the ledger and no effects become committable. A malformed
/// summary returns `HCALL_INVALID_ARGUMENT` and leaves KERNEL mode active.
#[allow(dead_code)] // Explicit V1 compatibility decoder; not installed by Suite 4.
fn default_hcall_effect_fail_stop(state: &mut VMState) -> Result<EcallOutcome, String> {
    let summary_ptr = state.get_register(10);
    let summary_len = state.get_register(11);
    if summary_len != TermSummaryV1::BYTE_LEN as u32
        || state.get_register(12) != 0
        || state.get_register(13) != 0
    {
        return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
    }
    let mut bytes = Vec::with_capacity(TermSummaryV1::BYTE_LEN);
    state.load_bytes(&mut bytes, summary_ptr, summary_len)?;
    let Some(summary) = TermSummaryV1::from_le_bytes(&bytes) else {
        return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
    };
    let known_flags = TERM_FLAG_DISCARD_REQUESTED | TERM_FLAG_SETTLE_HALT;
    if summary.magic != TERM_SUMMARY_MAGIC
        || summary.version != TERM_SUMMARY_VERSION
        || summary.flags & !known_flags != 0
    {
        return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
    }

    state.exit_code = Some(summary.status);
    state.guest_termination = Some(VmExitClass::KernelFault);
    state.kernel_fail_stop = Some(summary);
    state.pc = state.halt_pc();
    Ok(EcallOutcome::Halt)
}

/// `HCALL_EFFECT_OBSERVE`: batch query object write dirty bits.
fn default_hcall_effect_observe(state: &mut VMState) -> Result<EcallOutcome, String> {
    let regs = EffectObserveRegsV1 {
        object_ids_ptr: state.get_register(10),
        object_count: state.get_register(11),
        dirty_bits_ptr: state.get_register(12),
        dirty_bits_capacity: state.get_register(13),
    };
    let limit = state
        .execution_profile
        .map_or(EFFECT_OBSERVE_MAX_CANDIDATES_V1, |p| p.observe_limit)
        .min(EFFECT_OBSERVE_MAX_CANDIDATES_V1);
    if regs.object_count > limit {
        return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
    }
    let mut id_bytes = Vec::new();
    if regs.object_count != 0 {
        state.load_bytes(&mut id_bytes, regs.object_ids_ptr, regs.object_count * 4)?;
    }
    let ids: Vec<u32> = id_bytes
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let Ok(output_len) = validate_effect_observe_request(regs, &ids, limit) else {
        return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
    };
    let handles = ids
        .iter()
        .map(|id| state.imported_object_handles.get(id).copied())
        .collect::<Option<Vec<_>>>();
    let Some(handles) = handles else {
        return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
    };
    let Ok(bits) = state.memory_views.batch_object_watch(&handles) else {
        return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
    };
    let mut packed = vec![0; output_len as usize];
    for (i, written) in bits.iter().enumerate() {
        if *written {
            packed[i / 8] |= 1 << (i % 8);
        }
    }
    if output_len != 0 {
        state.store_bytes(&packed, regs.dirty_bits_ptr, output_len)?;
    }
    #[cfg(feature = "test-support")]
    if let Some(context) = state.test_support() {
        let mut event =
            context.event(super::test_support::TxPlaneObservationKind::EffectObserveCompleted);
        event.call_id = Some(syscall::HCALL_EFFECT_OBSERVE);
        event.status = Some(HCALL_OK);
        event.object_ids = ids;
        event.write_bits = bits;
        state.observe_event(event);
    }
    hcall_return(state, HCALL_OK, output_len)
}
/// Effect family reachability probe; see [`default_hcall_state`].
/// `HCALL_EFFECT_STAGE` / `HCALL_EFFECT_ABORT`: take the transaction's materials
/// and end the VM (T1 §4.4).
///
/// Both are declared non-returning, so on success they do not come back to the
/// kernel. A failed structural check stays in KERNEL mode and returns a status like
/// any synchronous HCALL, which is why the buffer rules are validated first.
///
/// The materials are a [`TermSummaryV1`] envelope, which the interpreter checks only
/// far enough to know it is being handed materials at all. Their content belongs to
/// the ledger: it decodes them with its own codec and copies out whatever guest
/// ranges they name, through [`GuestMaterial`], while the views are still live.
fn default_hcall_effect_end(
    state: &mut VMState,
    class: VmExitClass,
) -> Result<EcallOutcome, String> {
    #[cfg(feature = "workload-measurement")]
    let _cost = super::host_cost::span("effect.commit_abort.inclusive_ns");
    #[cfg(feature = "workload-measurement")]
    let _stage = super::workload_stage::span("vm.effect_commit_abort");
    let materials_ptr = state.get_register(10);
    let materials_len = state.get_register(11);
    // Ending the VM leaves nobody to read a response.
    if state.get_register(12) != 0 || state.get_register(13) != 0 {
        return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
    }
    // Bound the copy before making it. A length no legal request can reach is a malformed
    // call, not a licence to pull an arbitrary span of guest memory into the host.
    if materials_len == 0 || materials_len > MAX_EFFECT_MATERIAL_BYTES {
        return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
    }
    let mut bytes = Vec::with_capacity(materials_len as usize);
    state.load_bytes(&mut bytes, materials_ptr, materials_len)?;

    // Decode with the shared ABI. The interpreter consumes the first hop,
    // and a structural failure keeps the kernel in control and returns
    // a status like any synchronous HCALL rather than ending the VM.
    let (cause, mut status, root) = if class.effects_are_committable() {
        let Ok(request) = validate_effect_stage_request(&bytes) else {
            return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
        };
        // Do not read the root body here. The ledger requires material pricing
        // before any borrow, including the status word. Capture that word from the
        // ledger's paid material read instead of a second, premature guest read.
        (TERM_CAUSE_ROOT_EXIT, 0, Some(request.root_result))
    } else {
        let Ok(material) = validate_failure_material(&bytes) else {
            return hcall_return(state, HCALL_INVALID_ARGUMENT, 0);
        };
        (cause_for_failure(material.kind), material.error_code, None)
    };

    let Some(mut ledger) = state.ledger.take() else {
        // Nowhere to stage effects. This is a misconfigured host rather than a guest
        // error, and the kernel is still running, so it gets a status.
        return hcall_return(state, HCALL_NOT_FOUND, 0);
    };
    // The interpreter owns the balance (T1 §8 invariant 8) and hands the ledger
    // the waterline to price its own execution against. What comes back is a cursor —
    // how much that execution consumed — which the interpreter then subtracts. The
    // ledger never holds a balance, so there is nothing to keep in sync.
    let available = Waterline(state.gas_left());
    #[cfg(feature = "workload-measurement")]
    let effect_clock = std::time::Instant::now();
    let outcome = {
        let inner = GuestMaterial::new(state).with_root(root);
        let material = ledger_interface::MaterialFaultGuard::new(&inner);
        // The exit class is one-to-one with the operation the kernel invoked: a
        // committable class is `HCALL_EFFECT_STAGE`, anything else is an abort.
        let result = if class.effects_are_committable() {
            ledger.stage(available, &bytes, &material)
        } else {
            ledger.abort(available, &bytes, &material)
        };
        if let Err(fault) = material.check() {
            state.ledger = Some(ledger);
            return Err(host_fault_error(format!(
                "ledger material read failed: {fault}"
            )));
        }
        if matches!(result, Ok(EffectOutcome::Terminated { .. })) && root.is_some() {
            let Some(captured) = inner.root_status.get() else {
                // A broken port may have issued its permit despite skipping a
                // required borrow. Fail execution, but retain that permit so
                // cleanup can still use the port's actual terminated state.
                if let Ok(EffectOutcome::Terminated { permit, .. }) = result {
                    state.reclaim_permit = Some(permit);
                }
                state.ledger = Some(ledger);
                return Err(kernel_fault_error(
                    "ledger staged without borrowing the root result",
                ));
            };
            status = captured;
        }
        result
    };
    #[cfg(feature = "workload-measurement")]
    state.observe_stage_span(
        super::workload_observation::stages::EFFECT_COMMIT_ABORT,
        effect_clock
            .elapsed()
            .as_nanos()
            .try_into()
            .unwrap_or(u64::MAX),
        matches!(&outcome, Ok(EffectOutcome::Terminated { .. })),
        bytes.len() as u64,
        0,
    );

    // Every successful ledger response carries a cursor for work already performed.
    // Settle it before branching on the outcome so synchronous rejection cannot skip
    // accounting through its early return. An Err has no trustworthy cursor to settle.
    if let Ok(effect) = &outcome {
        state.settle_ledger_gas(effect.spent().0);
    }

    let (class, receipt, permit, gas_spent) = match outcome {
        Ok(EffectOutcome::Terminated {
            permit,
            receipt,
            spent,
        }) => (class, receipt, Some(permit), spent.0),
        Ok(EffectOutcome::Rejected {
            status: rejection, ..
        }) => {
            // The ledger refused the materials on structural grounds. The kernel is
            // still in control, so this returns like any synchronous HCALL.
            state.ledger = Some(ledger);
            return hcall_return(state, rejection.as_u32(), 0);
        }
        // Nothing was staged and no permit exists, so the transaction ends in a class
        // whose effects can never be sealed.
        Ok(EffectOutcome::OutOfGas { spent }) => (VmExitClass::OutOfGas, [0u8; 32], None, spent.0),
        Err(fault) => {
            // A ledger fault is trusted-side: fail-stop rather than a status the
            // guest could interpret.
            state.ledger = Some(ledger);
            return Err(kernel_fault_error(format!(
                "ledger refused effects: {fault}"
            )));
        }
    };

    state.termination = Some(TransactionTerminationV1 {
        class,
        cause,
        status,
        material_bytes: bytes.len() as u32,
        receipt,
        gas_spent,
        reclaim_permitted: permit.is_some(),
    });
    // The permit outlives the run: reclamation is the embedder's to perform, once it
    // is done with the VM's memory (T4 §7.3).
    state.reclaim_permit = permit;
    state.ledger = Some(ledger);
    state.exit_code = Some(status);
    state.guest_termination = Some(class);
    state.pc = state.halt_pc();
    Ok(EcallOutcome::Halt)
}

/// Largest effect request this interpreter will copy out of guest memory.
///
/// This bounds the encoded metadata before allocation. The ledger separately
/// checks metadata plus all referenced bodies against the frozen profile's
/// total material budget before borrowing any body.
const MAX_EFFECT_MATERIAL_BYTES: u32 =
    txplane_abi::suite::stable_v1::resource_budget::EFFECT_METADATA_BYTES;

/// What the interpreter records as the cause of an aborted transaction.
///
/// A semantic error is the kernel's own refusal, which is what `TERM_CAUSE_INTERNAL`
/// means. The other two kinds are the guest's failure, and the `TERM_CAUSE_*` space has no
/// name for that — so the material's own `FailureKindV1` is recorded instead of forcing it
/// into a cause that would misreport a deliberate panic as an internal fault.
fn cause_for_failure(kind: u32) -> u32 {
    match kind {
        FAILURE_SEMANTIC_ERROR => TERM_CAUSE_INTERNAL,
        kind => kind,
    }
}

/// Resolves the guest ranges a ledger's materials name.
///
/// The interpreter is the only side that can turn a guest address into bytes, and it
/// does so while the views are still live — T4 §7.3 requires every borrowed
/// range to become host-owned inside the effect HCALL, before any mapping is revoked.
struct GuestMaterial<'a> {
    state: &'a VMState,
    root: Option<RootResultMaterialV1>,
    root_status: Cell<Option<u32>>,
    // One resolver exists only inside a synchronous ledger stage/abort call.
    // Its shared VM borrow prevents guest execution, snapshot replacement and
    // reclaim until that call ends. Cache only validated, actual rows here;
    // neither VM reuse nor a later effect HCALL inherits this authority.
    dirty_authority: OnceCell<Vec<DirtySetAuthorityRecordV1>>,
    #[cfg(test)]
    dirty_authority_reads: Cell<u32>,
}

impl<'a> GuestMaterial<'a> {
    fn new(state: &'a VMState) -> Self {
        Self {
            state,
            root: None,
            root_status: Cell::new(None),
            dirty_authority: OnceCell::new(),
            #[cfg(test)]
            dirty_authority_reads: Cell::new(0),
        }
    }

    fn with_root(mut self, root: Option<RootResultMaterialV1>) -> Self {
        // The demo status is the first u32 of the paid root material. Empty or
        // shorter results retain the existing zero-status convention.
        if root.is_some_and(|root| root.result_length < 4) {
            self.root_status.set(Some(0));
        }
        self.root = root;
        self
    }

    fn dirty_authority_rows(
        &self,
    ) -> Result<&[DirtySetAuthorityRecordV1], ledger_interface::MaterialError> {
        use txplane_abi::suite::stable_v1::ledger::DirtySetAuthoritySnapshotV5;

        if let Some(rows) = self.dirty_authority.get() {
            return Ok(rows);
        }
        #[cfg(test)]
        self.dirty_authority_reads
            .set(self.dirty_authority_reads.get() + 1);
        let base = DirtySetAuthoritySnapshotV5::metadata_page_address();
        let header = self.resolve(Borrow {
            view: 0,
            address: base,
            length: 16,
        })?;
        let count = DirtySetAuthoritySnapshotV5::header_count(&header)
            .ok_or(HcallStatus::InvalidArgument)?;
        let bytes = self.resolve(Borrow {
            view: 0,
            address: base,
            length: DirtySetAuthoritySnapshotV5::encoded_len(count)
                .ok_or(HcallStatus::InvalidArgument)?,
        })?;
        // Keep the complete V5 validation, including nonzero and unique dirty
        // identities. A failed read/validation never publishes cache contents.
        let snapshot = DirtySetAuthoritySnapshotV5::from_le_bytes(&bytes)
            .ok_or(HcallStatus::InvalidArgument)?;
        if snapshot.records[..snapshot.record_count as usize]
            .iter()
            .any(|row| {
                self.state
                    .memory_views
                    .dirty_set_receipt(row.dirty_set_handle)
                    != Some(row)
            })
        {
            return Err(HcallStatus::NotFound.into());
        }
        Ok(self
            .dirty_authority
            .get_or_init(|| snapshot.records[..snapshot.record_count as usize].to_vec()))
    }
}

impl MaterialResolver for GuestMaterial<'_> {
    fn object_writes(
        &self,
        objects: &[ledger_interface::ObjectWatchBinding],
    ) -> Result<Vec<bool>, ledger_interface::MaterialError> {
        self.state.material_backend_ready()?;
        let mut handles = Vec::with_capacity(objects.len());
        for object in objects {
            if self.state.imported_object_handles.get(&object.object_id)
                != Some(&object.host_object_handle)
                || !self
                    .state
                    .memory_views
                    .watched_span(object.materialization_ref, object.host_object_handle)
            {
                return Err(HcallStatus::InvalidHandle.into());
            }
            handles.push(object.host_object_handle);
        }
        let bits = self
            .state
            .memory_views
            .batch_object_watch(&handles)
            .map_err(|_| HcallStatus::InvalidHandle)?;
        #[cfg(feature = "test-support")]
        if let Some(context) = self.state.test_support() {
            let mut event =
                context.event(super::test_support::TxPlaneObservationKind::EffectStageWrites);
            event.object_ids = objects.iter().map(|object| object.object_id).collect();
            event.write_bits = bits.clone();
            self.state.observe_event(event);
        }
        Ok(bits)
    }

    fn resolve(&self, borrow: Borrow) -> Result<Vec<u8>, ledger_interface::MaterialError> {
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("copy.materialize.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        let _stage = super::workload_stage::span("vm.copy_materialize");
        #[cfg(feature = "workload-measurement")]
        self.state
            .observe_stage_event(super::workload_observation::stages::COPY_MATERIALIZE, None);
        self.state.material_backend_ready()?;
        let bytes = self.state.read_view_material(borrow)?;
        if self.root.is_some_and(|root| {
            root.root_memory_view_id == borrow.view
                && root.result_address == borrow.address
                && root.result_length == borrow.length
                && bytes.len() >= 4
        }) {
            self.root_status
                .set(Some(u32::from_le_bytes(bytes[..4].try_into().unwrap())));
        }
        Ok(bytes)
    }

    fn resolve_span(&self, borrow: SpanBorrow) -> Result<Vec<u8>, ledger_interface::MaterialError> {
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("copy.materialize_span.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        let _stage = super::workload_stage::span("vm.copy_materialize_span");
        #[cfg(feature = "workload-measurement")]
        self.state
            .observe_stage_event(super::workload_observation::stages::COPY_MATERIALIZE, None);
        self.state.material_backend_ready()?;
        self.state.read_span_material(borrow)
    }

    fn grant_authority(
        &self,
        grant_id: u32,
    ) -> Result<GrantAuthority, ledger_interface::MaterialError> {
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("auth.grant.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        let _stage = super::workload_stage::span("vm.auth_grant");
        #[cfg(feature = "workload-measurement")]
        self.state
            .observe_stage_event(super::workload_observation::stages::AUTH_GRANT, None);
        self.state.material_backend_ready()?;
        use txplane_abi::suite::stable_v1::ledger::GrantAuthoritySnapshotV4;
        use txplane_abi::suite::stable_v1::ledger::{
            GRANT_AUTHORITY_SNAPSHOT_MAGIC, GRANT_AUTHORITY_SNAPSHOT_VERSION, GRANT_RECORD_V1_SIZE,
            MAX_GRANTS,
        };

        let base = GrantAuthoritySnapshotV4::control_page_address();
        let header = self.resolve(Borrow {
            view: 0,
            address: base,
            length: 16,
        })?;
        if le_word(&header, 0)? != GRANT_AUTHORITY_SNAPSHOT_MAGIC
            || le_word(&header, 1)? != GRANT_AUTHORITY_SNAPSHOT_VERSION
        {
            return Err(HcallStatus::VersionMismatch.into());
        }
        let count =
            GrantAuthoritySnapshotV4::header_count(&header).ok_or(HcallStatus::InvalidArgument)?;
        // Suite 4 GrantIDs are dense zero-based table indexes; `grant_count`
        // is the number of assigned rows, not the highest assigned ID.
        if grant_id >= count || grant_id as usize >= MAX_GRANTS {
            return Err(HcallStatus::NotFound.into());
        }
        let row_address = base
            .checked_add(16)
            .and_then(|address| {
                address.checked_add(grant_id.checked_mul(GRANT_RECORD_V1_SIZE as u32)?)
            })
            .ok_or(HcallStatus::OutOfBounds)?;
        let row = self.resolve(Borrow {
            view: 0,
            address: row_address,
            length: GRANT_RECORD_V1_SIZE as u32,
        })?;
        Ok(GrantAuthority {
            parent_grant_id: le_word(&row, 0)?,
            object_id: le_word(&row, 1)?,
            subject_kind: le_word(&row, 2)?,
            subject_id: le_word(&row, 3)?,
            range_offset: le_word(&row, 4)?,
            range_length: le_word(&row, 5)?,
            rights: le_word(&row, 6)?,
            status: le_word(&row, 7)?,
        })
    }

    fn frame_authority(
        &self,
        frame_id: u32,
    ) -> Result<FrameAuthority, ledger_interface::MaterialError> {
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("domain.frame_authority.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        let _stage = super::workload_stage::span("vm.domain_frame_authority");
        #[cfg(feature = "workload-measurement")]
        self.state
            .observe_stage_event(super::workload_observation::stages::DOMAIN_FRAME, None);
        self.state.material_backend_ready()?;
        use txplane_abi::suite::stable_v1::frame_history::FrameHistoryV2;
        use txplane_abi::suite::stable_v1::frame_history::{
            FRAME_HISTORY_CAPACITY, FRAME_HISTORY_MAGIC, FRAME_HISTORY_VERSION,
            FRAME_STATE_RETURNED,
        };

        let base = FrameHistoryV2::control_page_address();
        let header = self.resolve(Borrow {
            view: 0,
            address: base,
            length: 24,
        })?;
        if le_word(&header, 0)? != FRAME_HISTORY_MAGIC
            || le_word(&header, 1)? != FRAME_HISTORY_VERSION
        {
            return Err(HcallStatus::VersionMismatch.into());
        }
        let count = FrameHistoryV2::header_count(&header).ok_or(HcallStatus::InvalidArgument)?;
        if frame_id >= count || frame_id as usize >= FRAME_HISTORY_CAPACITY {
            return Err(HcallStatus::NotFound.into());
        }
        let row_address = base
            .checked_add(FrameHistoryV2::HEADER_LEN as u32)
            .and_then(|address| address.checked_add(frame_id.checked_mul(16)?))
            .ok_or(HcallStatus::OutOfBounds)?;
        let row = self.resolve(Borrow {
            view: 0,
            address: row_address,
            length: 16,
        })?;
        let contract_handle = le_word(&row, 1)?;
        let domain_id = self
            .state
            .effect_contract_domains
            .get(&contract_handle)
            .copied()
            .ok_or(HcallStatus::NotFound)?;
        Ok(FrameAuthority {
            contract_handle,
            domain_id,
            valid: le_word(&row, 3)? == FRAME_STATE_RETURNED,
        })
    }

    fn dirty_set_authority(
        &self,
        dirty_set_handle: u32,
    ) -> Result<DirtySetAuthority, ledger_interface::MaterialError> {
        self.state.material_backend_ready()?;
        use txplane_abi::suite::stable_v1;
        if !self
            .state
            .execution_profile
            .as_ref()
            .is_some_and(|profile| stable_v1::accepts_suite(profile.suite_id))
        {
            return Err(HcallStatus::VersionMismatch.into());
        }
        if dirty_set_handle == 0 {
            return Err(HcallStatus::NotFound.into());
        }
        let row = self
            .dirty_authority_rows()?
            .iter()
            .find(|row| row.dirty_set_handle == dirty_set_handle)
            .ok_or(HcallStatus::NotFound)?;
        Ok(DirtySetAuthority {
            object_id: row.object_id,
            grant_id: row.grant_id,
            source_frame_id: row.source_frame_id,
        })
    }
}

fn le_word(bytes: &[u8], index: usize) -> Result<u32, HcallStatus> {
    let start = index.checked_mul(4).ok_or(HcallStatus::OutOfBounds)?;
    let word = bytes
        .get(start..start + 4)
        .ok_or(HcallStatus::OutOfBounds)?;
    Ok(u32::from_le_bytes(
        word.try_into().map_err(|_| HcallStatus::OutOfBounds)?,
    ))
}

/// Unified synchronous return: `a0 = status`, `a1 = output_len`.
fn hcall_return(state: &mut VMState, status: u32, output_len: u32) -> Result<EcallOutcome, String> {
    state.set_register(10, status);
    state.set_register(11, output_len);
    Ok(EcallOutcome::Continue)
}

#[cfg(all(test, feature = "mock-ledger"))]
mod state_import_tests {
    use super::*;
    use crate::core::tx_input::{RootCallSpec, demo_entry_metadata};
    use ledger_mock::LedgerMock;
    use txplane_abi::suite::stable_v1::ledger::{
        ContractImportV1, TxExecutionInputPartsV1, encode_tx_execution_input_into,
        tx_execution_input_encoded_len,
    };

    #[test]
    fn ready_input_is_copied_and_freezes_contract_domains() {
        let imports = [ContractImportV1 {
            host_contract_record_handle: 1,
            domain_id: 0,
            member_index: 0,
            domain_load_handle: 2,
            entry_first: 0,
            call_binding_first: 0,
            create_type_set_ref: 0,
            bound_state_key_set_ref: 0,
            member_base_offset: 0,
            initial_sp_offset: 0x1000,
        }];
        let metadata = demo_entry_metadata(1, &RootCallSpec::default()).expect("entry metadata");
        let parts = TxExecutionInputPartsV1 {
            event_declarations: &[],
            root_contract_handle: 0,
            entry_id: 0,
            contract_imports: &imports,
            call_bindings: &[],
            object_imports: &[],
            bound_state_access: &[],
            root_argument_access: &[],
            block_height: 0,
            epoch: 0,
            timestamp: 0,
            entry_metadata: &metadata,
            root_arguments: &[],
            sender: &[],
            tx_identity: &[],
        };
        let encoded_len = tx_execution_input_encoded_len(&parts).expect("input length") as usize;
        let mut encoded = vec![0u8; encoded_len];
        encode_tx_execution_input_into(&mut encoded, &parts).expect("encode ready input");

        let destination = 0x100;
        let mut state = VMState::new(encoded_len + 0x1000);
        state.ledger = Some(Box::new(LedgerMock::new(encoded.clone(), 1_000)));
        state.set_register(12, destination);
        state.set_register(13, encoded_len as u32);

        assert_eq!(
            default_hcall_state_import_tx(&mut state).expect("import succeeds"),
            EcallOutcome::Continue
        );
        assert_eq!(state.get_register(10), HCALL_OK);
        assert_eq!(state.get_register(11), encoded_len as u32);
        assert_eq!(
            state.memory.read_bytes(destination, encoded_len).unwrap(),
            encoded
        );
        assert_eq!(state.effect_contract_domains.get(&0), Some(&0));
    }
}

/// The interpreter's half of the object-body channel: a span handle becomes bytes.
///
/// These are about the boundary rather than the plumbing. An object body is the one
/// material the ledger commits *as* the object's new content, so a range that quietly
/// ran past its span would be written to the chain as if the contract had produced it.
#[cfg(test)]
mod span_borrow_tests {
    use super::*;
    use crate::core::memory_view::{
        MemoryBackendConfig, MemoryViewMetadata, bootstrap_identity_pages,
    };
    use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_W};

    /// Backend pages the allocator may hand out.
    const ALLOC_BASE_PAGE: u32 = 8;

    /// A state with a two-page span whose first page is `0x2A` and second `0xEE`.
    ///
    /// Two pages with different fills, so a read that wandered into the next page shows
    /// up as wrong content rather than as the right length full of zeroes.
    fn state_with_span() -> (VMState, u32) {
        let mut state = VMState::new(0x20_000);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: 0x20,
            alloc_base_page: ALLOC_BASE_PAGE,
            alloc_limit_page: 0x20,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots: 4,
        });
        bootstrap_identity_pages(&mut state.memory_views, 0x1000, 2, PAGE_R | PAGE_W, None)
            .unwrap();
        state
            .memory_views
            .create_view(MemoryViewMetadata::kernel_boot())
            .unwrap();

        let (span, _zeroing) = state.memory_views.alloc_zero_span(2).unwrap();
        let (backend_page, _) = state.memory_views.span_backend_page(span).unwrap();
        let mut image = vec![0xEEu8; 2 * MEMORY_PAGE_SIZE as usize];
        image[..MEMORY_PAGE_SIZE as usize].fill(0x2A);
        state
            .memory
            .write_bytes(backend_page * MEMORY_PAGE_SIZE, &image)
            .unwrap();
        (state, span)
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn publish_material_fixture(state: &mut VMState) {
        state.initialize_host_mmu_runtime().unwrap();
        let transaction = MemoryTransaction::begin(&state.memory_views);
        let runtime = state.host_mmu_runtime.as_mut().unwrap();
        let candidate = runtime
            .prepare_transaction(transaction, &mut state.memory_views, &state.memory, None)
            .unwrap();
        runtime.install(candidate).unwrap();
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_material_root_status_reads_named_canonical_view_and_preserves_fault_class() {
        let (mut state, span) = state_with_span();
        state
            .memory_views
            .bind_global(0x4000, 2, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        let view = state.memory_views.create_slot_view(0).unwrap();
        state
            .memory_views
            .set_view_perm(
                view,
                0x4000,
                2,
                txplane_abi::suite::stable_v1::core::PAGE_U | PAGE_R,
            )
            .unwrap();
        publish_material_fixture(&mut state);
        let page = state.memory_views.span_backend_page(span).unwrap().0;
        state
            .memory
            .store_word(page * MEMORY_PAGE_SIZE, 0xeeee_eeee)
            .unwrap();
        let root = RootResultMaterialV1 {
            root_memory_view_id: view,
            result_address: 0x4000,
            result_length: 4,
            ..RootResultMaterialV1::default()
        };
        let material = GuestMaterial::new(&state).with_root(Some(root));
        assert_eq!(material.root_status.get(), None, "no premature root read");
        let borrow = Borrow {
            view,
            address: 0x4000,
            length: 4,
        };
        material.resolve(borrow).unwrap();
        assert_eq!(material.root_status.get(), Some(0x2a2a_2a2a));
        state.host_mmu_runtime.as_ref().unwrap().quarantine();
        assert!(matches!(
            material.resolve(borrow),
            Err(ledger_interface::MaterialError::HostFault(_))
        ));
    }

    #[cfg(all(
        feature = "host-mmu",
        feature = "mock-ledger",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn host_material_effect_abort_fault_never_settles_fee_or_issues_permit() {
        use crate::core::call_gate::VmPrivateStateV1;
        use crate::core::host_mmu::HostPageProtection;
        use txplane_abi::suite::stable_v1::effect::{FAILURE_USER_PANIC, FailureMaterialV1};
        const CHILD: &str = "TXPLANE_HOST_MATERIAL_ABORT_FAULT_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "core::ecall::span_borrow_tests::host_material_effect_abort_fault_never_settles_fee_or_issues_permit",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success(), "{status:?}");
            return;
        }
        let (mut state, span) = state_with_span();
        state
            .memory_views
            .bind_global(0x4000, 2, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        let view = state.memory_views.create_slot_view(0).unwrap();
        state
            .memory_views
            .set_view_perm(
                view,
                0x4000,
                2,
                txplane_abi::suite::stable_v1::core::PAGE_U | PAGE_R,
            )
            .unwrap();
        state.install_private_state(VmPrivateStateV1::new(2000, 1));
        let request = FailureMaterialV1 {
            kind: FAILURE_USER_PANIC,
            error_code: 42,
            source_frame_id: 1,
            source_contract_handle: 1,
            message_memory_view_id: view,
            message_address: 0x4000,
            message_length: 4,
            reserved: 0,
        }
        .to_le_bytes();
        state.memory.write_bytes(0x1000, &request).unwrap();
        let message_page = state.memory_views.span_backend_page(span).unwrap().0;
        publish_material_fixture(&mut state);
        // An invalid view id is an ordinary ABI rejection. Inject a real Host
        // protection failure in the otherwise authorized message page so the
        // ledger's synchronous borrow must preserve the HostFault class.
        state
            .host_mmu_runtime()
            .unwrap()
            .canonical()
            .force_control_os_protection_for_test(
                message_page * MEMORY_PAGE_SIZE,
                HostPageProtection::None,
            )
            .unwrap();
        state.ledger = Some(Box::new(ledger_mock::LedgerMock::new(Vec::new(), 2000)));
        state.set_register(10, 0x1000);
        state.set_register(11, request.len() as u32);
        state.set_register(12, 0);
        state.set_register(13, 0);
        let error = default_hcall_effect_end(&mut state, VmExitClass::UserError).unwrap_err();
        state
            .host_mmu_runtime()
            .unwrap()
            .canonical()
            .force_control_os_protection_for_test(
                message_page * MEMORY_PAGE_SIZE,
                HostPageProtection::ReadWrite,
            )
            .unwrap();
        assert_eq!(
            crate::core::exit_status::VmExitStatus::from_error(error).class,
            VmExitClass::HostFault
        );
        assert_eq!(state.gas_left(), 2000);
        assert!(state.termination.is_none());
        assert!(state.ledger.is_some());
        assert!(state.host_mmu_runtime().unwrap().is_poisoned());
        assert!(state.load_byte(0x1000).is_err());
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_material_stable_dirty_authority_reads_canonical_v2() {
        use txplane_abi::suite::stable_v1::layout::{
            KERNEL_METADATA_PAGE_SIZE, KERNEL_METADATA_PAGE_VA,
        };
        use txplane_abi::suite::stable_v1::ledger::{
            DirtySetAuthorityRecordV1, DirtySetAuthoritySnapshotV5,
        };
        for suite_id in [txplane_abi::suite::stable_v1::SUITE_ID] {
            let (mut state, _) = state_with_span();
            state.execution_profile = Some(crate::core::module_runtime::AdmittedExecutionProfile {
                requires_canonical_dispatcher: false,
                suite_id,
                observe_limit: 20,
                observe_cost: Default::default(),
            });
            let pages = KERNEL_METADATA_PAGE_SIZE / MEMORY_PAGE_SIZE;
            let (span, _) = state.memory_views.alloc_zero_span(pages).unwrap();
            let (backend_page, _) = state.memory_views.span_backend_page(span).unwrap();
            state
                .memory_views
                .bind_global(KERNEL_METADATA_PAGE_VA, pages, span, 0, PAGE_R | PAGE_W)
                .unwrap();
            let mut snapshot = DirtySetAuthoritySnapshotV5::empty();
            snapshot.record_count = snapshot.records.len() as u32;
            for (index, row) in snapshot.records.iter_mut().enumerate() {
                *row = DirtySetAuthorityRecordV1 {
                    dirty_set_handle: 9 + index as u32,
                    object_id: index as u32,
                    grant_id: 0,
                    source_frame_id: 2,
                };
            }
            state
                .memory_views
                .seed_dirty_receipts_for_test(&snapshot.records[..snapshot.record_count as usize]);
            let at = backend_page * MEMORY_PAGE_SIZE
                + DirtySetAuthoritySnapshotV5::metadata_page_address()
                - KERNEL_METADATA_PAGE_VA;
            state
                .memory
                .write_bytes(at, &snapshot.to_le_bytes())
                .unwrap();
            publish_material_fixture(&mut state);
            state
                .memory
                .write_bytes(at, &vec![0; DirtySetAuthoritySnapshotV5::BYTE_LEN])
                .unwrap();
            assert_eq!(
                GuestMaterial::new(&state).dirty_set_authority(9).unwrap(),
                DirtySetAuthority {
                    object_id: 0,
                    grant_id: 0,
                    source_frame_id: 2
                }
            );
            // The final row crosses the old single-page snapshot boundary.
            let last = snapshot.record_count - 1;
            assert_eq!(
                GuestMaterial::new(&state)
                    .dirty_set_authority(9 + last)
                    .unwrap(),
                DirtySetAuthority {
                    object_id: last,
                    grant_id: 0,
                    source_frame_id: 2
                }
            );
        }
    }

    fn state_with_dirty_authority(_host: bool) -> (VMState, u32) {
        use txplane_abi::suite::stable_v1::{
            layout::{KERNEL_METADATA_PAGE_SIZE, KERNEL_METADATA_PAGE_VA},
            ledger::DirtySetAuthoritySnapshotV5,
        };

        let (mut state, _) = state_with_span();
        state.execution_profile = Some(crate::core::module_runtime::AdmittedExecutionProfile {
            requires_canonical_dispatcher: false,
            suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
            observe_limit: 20,
            observe_cost: Default::default(),
        });
        let pages = KERNEL_METADATA_PAGE_SIZE / MEMORY_PAGE_SIZE;
        let (span, _) = state.memory_views.alloc_zero_span(pages).unwrap();
        let backend_page = state.memory_views.span_backend_page(span).unwrap().0;
        state
            .memory_views
            .bind_global(KERNEL_METADATA_PAGE_VA, pages, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if _host {
            publish_material_fixture(&mut state);
        }
        let at = backend_page * MEMORY_PAGE_SIZE
            + DirtySetAuthoritySnapshotV5::metadata_page_address()
            - KERNEL_METADATA_PAGE_VA;
        (state, at)
    }

    // Publish fixture bytes only between resolver lifetimes. Host uses its
    // canonical owner, leaving the detached Software copy deliberately stale.
    fn write_dirty_authority_fixture(state: &mut VMState, at: u32, bytes: &[u8], _host: bool) {
        if let Some(snapshot) =
            txplane_abi::suite::stable_v1::ledger::DirtySetAuthoritySnapshotV5::from_le_bytes(bytes)
        {
            state
                .memory_views
                .seed_dirty_receipts_for_test(&snapshot.records[..snapshot.record_count as usize]);
        }
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if _host {
            let canonical = state
                .host_mmu_runtime
                .as_mut()
                .unwrap()
                .canonical_for_control()
                .unwrap();
            let mut written = 0;
            while written < bytes.len() {
                let address = at + written as u32;
                let length = (MEMORY_PAGE_SIZE - address % MEMORY_PAGE_SIZE) as usize;
                let end = (written + length).min(bytes.len());
                canonical
                    .write_control_slice(address, &bytes[written..end])
                    .unwrap();
                written = end;
            }
            return;
        }
        state.memory.write_bytes(at, bytes).unwrap();
    }

    fn assert_dirty_authority_cache_lifetime(host: bool) {
        use txplane_abi::suite::stable_v1::ledger::DirtySetAuthoritySnapshotV5;

        let (mut state, at) = state_with_dirty_authority(host);
        let mut snapshot = DirtySetAuthoritySnapshotV5::empty();
        // Reuse the same address and handles with different provenance. Short
        // publications intentionally leave earlier rows in the backing tail.
        for (revision, count) in [1, 256, 1, 0].into_iter().enumerate() {
            snapshot.record_count = count;
            for (index, row) in snapshot.records[..count as usize].iter_mut().enumerate() {
                *row = DirtySetAuthorityRecordV1 {
                    dirty_set_handle: 9 + index as u32,
                    object_id: 1000 * revision as u32 + index as u32,
                    grant_id: index as u32,
                    source_frame_id: 64,
                };
            }
            let bytes = snapshot.to_le_bytes();
            let length = DirtySetAuthoritySnapshotV5::encoded_len(count).unwrap() as usize;
            write_dirty_authority_fixture(&mut state, at, &bytes[..length], host);

            let resolver = GuestMaterial::new(&state);
            assert!(resolver.dirty_authority.get().is_none());
            assert!(resolver.dirty_set_authority(0).is_err());
            assert_eq!(resolver.dirty_authority_reads.get(), 0);
            for _ in 0..2 {
                for row in snapshot.records[..count as usize].iter().rev() {
                    assert_eq!(
                        resolver.dirty_set_authority(row.dirty_set_handle).unwrap(),
                        DirtySetAuthority {
                            object_id: row.object_id,
                            grant_id: row.grant_id,
                            source_frame_id: row.source_frame_id,
                        }
                    );
                }
                assert!(resolver.dirty_set_authority(9 + count).is_err());
            }
            assert_eq!(resolver.dirty_authority_reads.get(), 1);
            assert_eq!(
                resolver.dirty_authority.get().unwrap().len(),
                count as usize
            );
        }

        snapshot.record_count = 2;
        for (index, row) in snapshot.records[..2].iter_mut().enumerate() {
            *row = DirtySetAuthorityRecordV1 {
                dirty_set_handle: 9 + index as u32,
                object_id: index as u32 + 40,
                grant_id: index as u32,
                source_frame_id: 64,
            };
        }
        let valid = snapshot.to_le_bytes();
        // Neither a previously cached success nor a valid prefix may admit a
        // malformed new snapshot. Validation failures remain uncached.
        for (offset, value) in [(0, 0), (4, 4), (8, 257), (12, 32), (16, 0), (32, 9)] {
            let mut bytes = valid[..48].to_vec();
            bytes[offset..offset + 4].copy_from_slice(&u32::to_le_bytes(value));
            write_dirty_authority_fixture(&mut state, at, &bytes, host);
            {
                let resolver = GuestMaterial::new(&state);
                for _ in 0..2 {
                    assert!(resolver.dirty_set_authority(9).is_err());
                    assert!(resolver.dirty_authority.get().is_none());
                }
                assert_eq!(resolver.dirty_authority_reads.get(), 2);
            }
            write_dirty_authority_fixture(&mut state, at, &valid[..48], host);
            let resolver = GuestMaterial::new(&state);
            assert_eq!(resolver.dirty_set_authority(9).unwrap().object_id, 40);
            assert_eq!(resolver.dirty_set_authority(10).unwrap().object_id, 41);
            assert_eq!(resolver.dirty_authority_reads.get(), 1);
        }
    }

    #[test]
    fn dirty_snapshot_cannot_invent_or_reassign_host_receipts() {
        use txplane_abi::suite::stable_v1::ledger::DirtySetAuthoritySnapshotV5;
        let (mut state, at) = state_with_dirty_authority(false);
        let mut snapshot = DirtySetAuthoritySnapshotV5::empty();
        snapshot.record_count = 1;
        snapshot.records[0] = DirtySetAuthorityRecordV1 {
            dirty_set_handle: 900,
            object_id: 1,
            grant_id: 2,
            source_frame_id: 3,
        };
        write_dirty_authority_fixture(&mut state, at, &snapshot.to_le_bytes()[..32], false);
        assert!(GuestMaterial::new(&state).dirty_set_authority(900).is_ok());
        for field in 0..4 {
            let mut proof = snapshot.records[0];
            match field {
                0 => proof.dirty_set_handle += 1,
                1 => proof.object_id += 1,
                2 => proof.grant_id += 1,
                _ => proof.source_frame_id += 1,
            }
            state.memory_views.seed_dirty_receipts_for_test(&[proof]);
            let resolver = GuestMaterial::new(&state);
            assert!(resolver.dirty_set_authority(900).is_err());
            assert!(resolver.dirty_authority.get().is_none());
        }
        state.memory_views.seed_dirty_receipts_for_test(&[]);
        assert!(GuestMaterial::new(&state).dirty_set_authority(900).is_err());
    }

    #[test]
    fn dirty_authority_cache_revalidates_each_material_window() {
        assert_dirty_authority_cache_lifetime(false);
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_dirty_authority_cache_revalidates_each_material_window() {
        assert_dirty_authority_cache_lifetime(true);
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_dirty_authority_cache_never_bypasses_backend_quarantine() {
        use txplane_abi::suite::stable_v1::ledger::DirtySetAuthoritySnapshotV5;

        let (mut state, at) = state_with_dirty_authority(true);
        let mut snapshot = DirtySetAuthoritySnapshotV5::empty();
        snapshot.record_count = 1;
        snapshot.records[0] = DirtySetAuthorityRecordV1 {
            dirty_set_handle: 9,
            object_id: 1,
            grant_id: 2,
            source_frame_id: 64,
        };
        write_dirty_authority_fixture(&mut state, at, &snapshot.to_le_bytes()[..32], true);
        let resolver = GuestMaterial::new(&state);
        assert_eq!(resolver.dirty_set_authority(9).unwrap().object_id, 1);
        state.host_mmu_runtime.as_ref().unwrap().quarantine();
        for handle in [9, 10, 0] {
            assert!(matches!(
                resolver.dirty_set_authority(handle),
                Err(ledger_interface::MaterialError::HostFault(_))
            ));
        }
        assert_eq!(resolver.dirty_authority_reads.get(), 1);
    }

    fn take(
        state: &VMState,
        borrow: SpanBorrow,
    ) -> Result<Vec<u8>, ledger_interface::MaterialError> {
        GuestMaterial::new(state).resolve_span(borrow)
    }

    #[test]
    fn authority_queries_read_frozen_control_page_snapshots() {
        assert_authority_queries(false);
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_material_authority_queries_ignore_stale_software_snapshots() {
        assert_authority_queries(true);
    }

    fn assert_authority_queries(_host: bool) {
        use txplane_abi::suite::stable_v1::frame_history::{
            FRAME_HISTORY_MAGIC, FRAME_HISTORY_VERSION, FRAME_STATE_RETURNED,
        };
        use txplane_abi::suite::stable_v1::ledger::{
            DIRTY_SET_AUTHORITY_SNAPSHOT_MAGIC, DIRTY_SET_AUTHORITY_SNAPSHOT_VERSION,
            GRANT_AUTHORITY_SNAPSHOT_MAGIC, GRANT_AUTHORITY_SNAPSHOT_VERSION, GRANT_READ,
            GRANT_STATUS_ACTIVE, GRANT_SUBJECT_FRAME,
        };
        use txplane_abi::suite::stable_v1::{
            frame_history::FrameHistoryV2,
            layout::KERNEL_METADATA_PAGE_VA,
            ledger::{DirtySetAuthoritySnapshotV5, GrantAuthoritySnapshotV4},
        };

        fn put(page: &mut [u8], offset: usize, value: u32) {
            page[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }

        let mut state = VMState::new(0x20_000);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: 0x20,
            alloc_base_page: ALLOC_BASE_PAGE,
            alloc_limit_page: 0x20,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots: 4,
        });
        let metadata_pages =
            txplane_abi::suite::stable_v1::layout::KERNEL_METADATA_PAGE_SIZE / MEMORY_PAGE_SIZE;
        let span = state
            .memory_views
            .adopt_backend_span(1, metadata_pages)
            .unwrap();
        state
            .memory_views
            .bind_global(
                KERNEL_METADATA_PAGE_VA,
                metadata_pages,
                span,
                0,
                PAGE_R | PAGE_W,
            )
            .unwrap();
        state.effect_contract_domains.insert(5, 2);
        state.execution_profile = Some(crate::core::module_runtime::AdmittedExecutionProfile {
            requires_canonical_dispatcher: false,
            suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
            observe_limit: 20,
            observe_cost: txplane_abi::suite::stable_v1::execution_profile::HostWorkCostEntryV1 {
                cost_key:
                    txplane_abi::suite::stable_v1::execution_profile::COST_KEY_EFFECT_OBSERVE_V1,
                base: 64,
                per_input_unit: 8,
                per_output_byte: 4,
            },
        });

        let mut page =
            vec![0u8; txplane_abi::suite::stable_v1::layout::KERNEL_METADATA_PAGE_SIZE as usize];
        let frame = (FrameHistoryV2::metadata_page_address() - KERNEL_METADATA_PAGE_VA) as usize;
        put(&mut page, frame, FRAME_HISTORY_MAGIC);
        put(&mut page, frame + 4, FRAME_HISTORY_VERSION);
        put(&mut page, frame + 8, 65);
        put(&mut page, frame + 12, 65);
        put(
            &mut page,
            frame + 20,
            FrameHistoryV2::encoded_len(65).unwrap(),
        );
        let frame_row = frame + FrameHistoryV2::HEADER_LEN + 3 * 16;
        put(&mut page, frame_row + 4, 5);
        put(&mut page, frame_row + 12, FRAME_STATE_RETURNED);
        let last_frame_row = frame + FrameHistoryV2::HEADER_LEN + 64 * 16;
        put(&mut page, last_frame_row + 4, 5);
        put(&mut page, last_frame_row + 12, FRAME_STATE_RETURNED);

        let grant =
            (GrantAuthoritySnapshotV4::metadata_page_address() - KERNEL_METADATA_PAGE_VA) as usize;
        put(&mut page, grant, GRANT_AUTHORITY_SNAPSHOT_MAGIC);
        put(&mut page, grant + 4, GRANT_AUTHORITY_SNAPSHOT_VERSION);
        put(&mut page, grant + 8, 8);
        put(
            &mut page,
            grant + 12,
            GrantAuthoritySnapshotV4::encoded_len(8).unwrap(),
        );
        let suite4_grant_row = grant + 16;
        for (word, value) in [
            u32::MAX,
            2,
            GRANT_SUBJECT_FRAME,
            64,
            0,
            4,
            GRANT_READ,
            GRANT_STATUS_ACTIVE,
        ]
        .into_iter()
        .enumerate()
        {
            put(&mut page, suite4_grant_row + word * 4, value);
        }
        let grant_row = grant + 16 + 7 * 32;
        for (word, value) in [
            0,
            1,
            GRANT_SUBJECT_FRAME,
            64,
            0,
            4,
            GRANT_READ,
            GRANT_STATUS_ACTIVE,
        ]
        .into_iter()
        .enumerate()
        {
            put(&mut page, grant_row + word * 4, value);
        }

        let dirty = (DirtySetAuthoritySnapshotV5::metadata_page_address() - KERNEL_METADATA_PAGE_VA)
            as usize;
        put(&mut page, dirty, DIRTY_SET_AUTHORITY_SNAPSHOT_MAGIC);
        put(&mut page, dirty + 4, DIRTY_SET_AUTHORITY_SNAPSHOT_VERSION);
        put(&mut page, dirty + 8, 1);
        put(&mut page, dirty + 12, 32);
        for (word, value) in [9, 1, 7, 64].into_iter().enumerate() {
            put(&mut page, dirty + 16 + word * 4, value);
        }
        state
            .memory_views
            .seed_dirty_receipts_for_test(&[DirtySetAuthorityRecordV1 {
                dirty_set_handle: 9,
                object_id: 1,
                grant_id: 7,
                source_frame_id: 64,
            }]);
        state.memory.write_bytes(MEMORY_PAGE_SIZE, &page).unwrap();
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if _host {
            state.initialize_host_mmu_runtime().unwrap();
            let transaction = MemoryTransaction::begin(&state.memory_views);
            let runtime = state.host_mmu_runtime.as_mut().unwrap();
            let candidate = runtime
                .prepare_transaction(transaction, &mut state.memory_views, &state.memory, None)
                .unwrap();
            runtime.install(candidate).unwrap();
            state
                .memory
                .write_bytes(MEMORY_PAGE_SIZE, &vec![0; MEMORY_PAGE_SIZE as usize])
                .unwrap();
        }

        let resolver = GuestMaterial::new(&state);
        assert_eq!(resolver.grant_authority(0).unwrap().object_id, 2);
        assert_eq!(resolver.grant_authority(7).unwrap().object_id, 1);
        assert_eq!(
            resolver.frame_authority(64).unwrap(),
            FrameAuthority {
                contract_handle: 5,
                domain_id: 2,
                valid: true,
            }
        );
        assert!(resolver.frame_authority(65).is_err());
        assert_eq!(
            resolver.dirty_set_authority(9).unwrap(),
            DirtySetAuthority {
                object_id: 1,
                grant_id: 7,
                source_frame_id: 64,
            }
        );
        assert_eq!(
            resolver.frame_authority(64).unwrap(),
            resolver.frame_authority(3).unwrap()
        );
        if !_host {
            // The historic G5/80 producers have different versions and offsets.
            // Never admit those snapshots as master/65 live authority.
            for (offset, old, current, kind) in [
                (frame + 4, 1, FRAME_HISTORY_VERSION, 0),
                (grant + 4, 1, GRANT_AUTHORITY_SNAPSHOT_VERSION, 1),
                (grant + 4, 2, GRANT_AUTHORITY_SNAPSHOT_VERSION, 1),
                (grant + 4, 3, GRANT_AUTHORITY_SNAPSHOT_VERSION, 1),
                (dirty + 4, 2, DIRTY_SET_AUTHORITY_SNAPSHOT_VERSION, 2),
                (dirty + 4, 3, DIRTY_SET_AUTHORITY_SNAPSHOT_VERSION, 2),
                (dirty + 4, 4, DIRTY_SET_AUTHORITY_SNAPSHOT_VERSION, 2),
            ] {
                state
                    .memory
                    .store_word(MEMORY_PAGE_SIZE + offset as u32, old)
                    .unwrap();
                let resolver = GuestMaterial::new(&state);
                assert!(match kind {
                    0 => resolver.frame_authority(64).is_err(),
                    1 => resolver.grant_authority(7).is_err(),
                    _ => resolver.dirty_set_authority(9).is_err(),
                });
                state
                    .memory
                    .store_word(MEMORY_PAGE_SIZE + offset as u32, current)
                    .unwrap();
            }
        }
    }

    /// The span answers even though no view projects it: T4 §4.2 step 4 binds an
    /// object's pages without granting any user permission, so a body that needed a view
    /// could never be read at all.
    #[test]
    fn a_span_answers_without_being_mapped_into_any_view() {
        let (state, span) = state_with_span();
        let bytes = take(
            &state,
            SpanBorrow {
                span,
                offset: 0,
                length: 8,
            },
        )
        .expect("a live span resolves");
        assert_eq!(bytes, vec![0x2A; 8]);
    }

    /// §7.1: the body is exactly `LogicalLength`, and tail-page padding stays out of the
    /// ledger. The interpreter's part of that is honouring the length it was given
    /// instead of returning the whole page.
    #[test]
    fn a_body_shorter_than_its_page_stops_at_the_length_asked_for() {
        let (state, span) = state_with_span();
        let bytes = take(
            &state,
            SpanBorrow {
                span,
                offset: 0,
                length: 12,
            },
        )
        .expect("a partial page resolves");
        assert_eq!(bytes.len(), 12, "not the page, just the body");
        assert!(bytes.iter().all(|byte| *byte == 0x2A));
    }

    /// An offset is relative to the span, so a body that starts partway in still reads
    /// its own pages — including across the page boundary inside the span.
    #[test]
    fn an_offset_is_relative_to_the_span_and_may_cross_its_pages() {
        let (state, span) = state_with_span();
        let bytes = take(
            &state,
            SpanBorrow {
                span,
                offset: MEMORY_PAGE_SIZE - 2,
                length: 4,
            },
        )
        .expect("a range inside the span resolves");
        assert_eq!(
            bytes,
            vec![0x2A, 0x2A, 0xEE, 0xEE],
            "the second page belongs to the same span"
        );
    }

    /// A range that leaves the span is refused rather than truncated. The pages after it
    /// belong to something else, and a short body would be committed as the object's
    /// content.
    #[test]
    fn a_range_past_the_end_of_the_span_is_refused() {
        let (state, span) = state_with_span();
        let extent = 2 * MEMORY_PAGE_SIZE;
        assert_eq!(
            take(
                &state,
                SpanBorrow {
                    span,
                    offset: extent - 4,
                    length: 8,
                }
            ),
            Err(HcallStatus::OutOfBounds.into()),
            "one byte past the span is as wrong as a mile"
        );
        // Exactly the whole span is still fine: the boundary is inclusive of the last byte.
        assert_eq!(
            take(
                &state,
                SpanBorrow {
                    span,
                    offset: 0,
                    length: extent,
                }
            )
            .map(|bytes| bytes.len()),
            Ok(extent as usize)
        );
    }

    /// A handle no span registry entry answers for — including `0`, which names none.
    #[test]
    fn a_handle_that_names_no_span_is_an_invalid_handle() {
        let (state, span) = state_with_span();
        for absent in [0, span + 1, u32::MAX] {
            assert_eq!(
                take(
                    &state,
                    SpanBorrow {
                        span: absent,
                        offset: 0,
                        length: 4,
                    }
                ),
                Err(HcallStatus::InvalidHandle.into()),
                "span {absent} does not exist"
            );
        }
    }

    /// Arithmetic that would wrap is refused before it is used, so a material cannot
    /// name a range that folds back into the span's own pages.
    #[test]
    fn a_wrapping_range_is_refused_rather_than_folded() {
        let (state, span) = state_with_span();
        assert_eq!(
            take(
                &state,
                SpanBorrow {
                    span,
                    offset: u32::MAX,
                    length: 2,
                }
            ),
            Err(HcallStatus::OutOfBounds.into())
        );
    }

    /// An empty body borrows nothing, and does not need the span to exist: the ABI
    /// already forces a `DELETE`'s handle and length to zero together.
    #[test]
    fn an_empty_body_resolves_without_consulting_the_registry() {
        let (state, _span) = state_with_span();
        assert_eq!(
            take(
                &state,
                SpanBorrow {
                    span: 0,
                    offset: 0,
                    length: 0,
                }
            ),
            Ok(Vec::new())
        );
    }
}

#[cfg(test)]
mod memory_family_tests {
    use super::*;
    use crate::core::memory_view::{
        AccessKind, MEMORY_PAGE_SIZE, MemoryBackendConfig, MemoryViewMetadata,
        bootstrap_identity_pages,
    };
    use txplane_abi::suite::stable_v1::core::{
        HCALL_INVALID_HANDLE, HCALL_NOT_FOUND, PAGE_R, PAGE_U, PAGE_W,
    };
    use txplane_abi::suite::stable_v1::memory::{
        MEM_TXN_DESTROY_VIEW, MEMORY_LOCAL_SPAN_FLAG, MEMORY_LOCAL_VIEW_REF, MEMORY_OP_V1_SIZE,
        MEMORY_TXN_REQUEST_V1_SIZE, MemoryOpV1, MemoryTxnRequestV1, MemoryTxnResponseV3, opcode,
    };

    const REQUEST_PTR: u32 = 0x1000;
    const RESPONSE_PTR: u32 = 0x2000;
    /// Backend pages the allocator may hand out; everything below is "loaded".
    const ALLOC_BASE_PAGE: u32 = 8;

    /// A state whose low pages are kernel scratch for HCALL buffers.
    fn kernel_state() -> VMState {
        let mut state = VMState::new(0x20_000);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: 0x20,
            alloc_base_page: ALLOC_BASE_PAGE,
            alloc_limit_page: 0x20,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots: 4,
        });
        bootstrap_identity_pages(
            &mut state.memory_views,
            REQUEST_PTR,
            2,
            PAGE_R | PAGE_W,
            None,
        )
        .unwrap();
        state.memory_views.mark_kernel_only(REQUEST_PTR, 2).unwrap();
        state
            .memory_views
            .create_view(MemoryViewMetadata::kernel_boot())
            .unwrap();
        state.install_private_state(crate::core::call_gate::VmPrivateStateV1::new(0, 1));
        state
    }

    fn write_bytes(state: &mut VMState, address: u32, bytes: &[u8]) {
        state
            .store_bytes(bytes, address, bytes.len() as u32)
            .unwrap();
    }

    fn set_buffers(state: &mut VMState, input_len: u32, output_capacity: u32) {
        state.set_register(10, REQUEST_PTR);
        state.set_register(11, input_len);
        state.set_register(12, RESPONSE_PTR);
        state.set_register(13, output_capacity);
    }

    fn txn_bytes(request: MemoryTxnRequestV1, ops: &[MemoryOpV1]) -> Vec<u8> {
        assert_eq!(request.op_count, ops.len() as u32);
        let mut bytes = request.to_le_bytes().to_vec();
        for op in ops {
            bytes.extend_from_slice(&op.to_le_bytes());
        }
        bytes
    }

    fn run_batch(state: &mut VMState, request: &[u8]) -> u32 {
        write_bytes(state, REQUEST_PTR, request);
        set_buffers(state, request.len() as u32, 0x100);
        assert_eq!(
            default_hcall_memory_batch(state).unwrap(),
            EcallOutcome::Continue
        );
        state.get_register(10)
    }

    fn batch_response(state: &mut VMState) -> MemoryTxnResponseV3 {
        let output_len = state.get_register(11);
        let mut bytes = Vec::new();
        state
            .load_bytes(&mut bytes, RESPONSE_PTR, output_len)
            .unwrap();
        let response = MemoryTxnResponseV3::from_le_bytes(&bytes).unwrap();
        assert!(response.validate(output_len));
        response
    }

    fn run_single_bytes(state: &mut VMState, call_id: u32, bytes: &[u8]) -> u32 {
        write_bytes(state, REQUEST_PTR, bytes);
        set_buffers(state, bytes.len() as u32, MemorySingleResponseV1::BYTE_LEN);
        state.set_register(17, call_id);
        let mut dispatcher = EcallDispatcher::with_defaults();
        assert!(
            dispatcher.contains(call_id),
            "missing registered MEMORY entry {call_id:#x}"
        );
        assert_eq!(dispatcher.dispatch(state).unwrap(), EcallOutcome::Continue);
        state.get_register(10)
    }

    fn run_single(state: &mut VMState, call_id: u32, op: MemoryOpV1) -> u32 {
        run_single_bytes(
            state,
            call_id,
            &MemorySingleRequestV1::new(op).to_le_bytes(),
        )
    }

    fn single_response(state: &mut VMState) -> MemorySingleResponseV1 {
        assert_eq!(state.get_register(11), MemorySingleResponseV1::BYTE_LEN);
        let mut bytes = Vec::new();
        state
            .load_bytes(&mut bytes, RESPONSE_PTR, MemorySingleResponseV1::BYTE_LEN)
            .unwrap();
        let response = MemorySingleResponseV1::from_le_bytes(&bytes).unwrap();
        assert_eq!(response.header, AbiHeaderV1::v1(24));
        assert_eq!(response.detail, 0);
        assert_eq!(response.reserved, 0);
        response
    }

    fn created_span(state: &mut VMState) -> u32 {
        let response = single_response(state);
        assert_eq!(response.created_view_id, 0);
        response.created_span_handle
    }

    /// One ops-only batch allocates, binds and projects an existing slot view.
    /// CREATE_VIEW baseline activation is covered with a real image below.
    #[test]
    fn batch_builds_a_slot_from_scratch() {
        let mut state = kernel_state();
        let view = state.memory_views.create_slot_view(0).unwrap();
        let ops = [
            MemoryOpV1 {
                opcode: opcode::MEM_ALLOC_ZERO,
                page_count: 2,
                ..MemoryOpV1::default()
            },
            MemoryOpV1 {
                opcode: opcode::MEM_BIND_GLOBAL,
                perm: PAGE_R | PAGE_W,
                va: 0x4000,
                page_count: 2,
                span_ref: MEMORY_LOCAL_SPAN_FLAG,
                ..MemoryOpV1::default()
            },
            MemoryOpV1 {
                opcode: opcode::MEM_SET_VIEW_PERM,
                perm: PAGE_U | PAGE_R | PAGE_W,
                view_ref: view,
                va: 0x4000,
                page_count: 2,
                ..MemoryOpV1::default()
            },
        ];
        assert_eq!(
            run_batch(
                &mut state,
                &txn_bytes(
                    MemoryTxnRequestV1::ops_only(
                        ops.len() as u32,
                        MEMORY_TXN_REQUEST_V1_SIZE as u32,
                    ),
                    &ops,
                ),
            ),
            HCALL_OK
        );

        let response = batch_response(&mut state);
        assert_eq!(response.created_view_id, 0);
        assert_eq!(response.created_span_count, 1);
        let span = state
            .load_word(RESPONSE_PTR + response.created_spans_offset)
            .unwrap();
        assert_eq!(state.memory_views.span(span).unwrap().page_count, 2);
        assert_eq!(state.get_register(11), MemoryTxnResponseV3::BYTE_LEN + 4);
        state
            .memory_views
            .validate_user_range(view, 0x4000, 0x2000, AccessKind::Write)
            .unwrap();
        // Allocated pages are zeroed at commit time.
        assert_eq!(
            state
                .memory
                .load_word(ALLOC_BASE_PAGE * MEMORY_PAGE_SIZE)
                .unwrap(),
            0
        );
    }

    /// A failure anywhere in the array publishes nothing: no view, no binding,
    /// no span handle and no zeroed page.
    #[test]
    fn a_failed_batch_publishes_nothing() {
        let mut state = kernel_state();
        state
            .memory
            .write_bytes(ALLOC_BASE_PAGE * MEMORY_PAGE_SIZE, &[0xAB; 4])
            .unwrap();
        let before = state.memory_views.clone();
        let ops = [
            MemoryOpV1 {
                opcode: opcode::MEM_ALLOC_ZERO,
                page_count: 1,
                ..MemoryOpV1::default()
            },
            MemoryOpV1 {
                opcode: opcode::MEM_BIND_GLOBAL,
                perm: PAGE_R,
                va: 0x4000,
                page_count: 1,
                span_ref: MEMORY_LOCAL_SPAN_FLAG,
                ..MemoryOpV1::default()
            },
            // Fails: the range was never bound.
            MemoryOpV1 {
                opcode: opcode::MEM_UNBIND_GLOBAL,
                va: 0x9000,
                page_count: 1,
                ..MemoryOpV1::default()
            },
        ];
        assert_eq!(
            run_batch(
                &mut state,
                &txn_bytes(
                    MemoryTxnRequestV1::ops_only(
                        ops.len() as u32,
                        MEMORY_TXN_REQUEST_V1_SIZE as u32,
                    ),
                    &ops,
                ),
            ),
            HCALL_NOT_FOUND
        );

        let response = batch_response(&mut state);
        assert_eq!(response.failed_op_index, 2, "failed op");
        assert_eq!(response.detail, HCALL_NOT_FOUND);
        assert!(state.memory_views.global_binding(0x4000).is_none());
        // Handle 1 belongs to the bootstrap span; the batch would have taken 2.
        assert!(state.memory_views.span(2).is_none());
        assert_eq!(
            state
                .memory
                .load_byte(ALLOC_BASE_PAGE * MEMORY_PAGE_SIZE)
                .unwrap(),
            0xAB,
            "the pending zero must not have been applied"
        );
        assert_eq!(
            format!("{:?}", state.memory_views),
            format!("{:?}", before),
            "failed final operation must preserve tables, handle cursors and cleanup tokens"
        );
    }

    #[test]
    fn response_publication_is_part_of_the_atomic_memory_batch() {
        assert_response_publication_is_atomic(kernel_state());
    }

    #[test]
    fn dirty_capture_failed_batch_short_output_and_publication_preserve_live_evidence() {
        use crate::core::memory_view::WriteIntent;
        use txplane_abi::suite::stable_v1::layout::AddressSpaceProfileV1;
        // Preserve capture-only coverage and also exercise atomic writer retirement.
        for (runtime, retire) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut state = VMState::new(0x20_000);
            state
                .memory_views
                .configure_with_profile(
                    MemoryBackendConfig {
                        backend_page_count: 32,
                        alloc_base_page: ALLOC_BASE_PAGE,
                        alloc_limit_page: 32,
                        user_arena_base: 0x4000,
                        slot_span: 0x4000,
                        max_slots: 4,
                    },
                    AddressSpaceProfileV1 {
                        version: AddressSpaceProfileV1::VERSION,
                        user_arena_base: 0x4000,
                        slot_span: 0x4000,
                        object_arena_base: 0x14000,
                        kernel_base: 0x24000,
                    },
                )
                .unwrap();
            bootstrap_identity_pages(
                &mut state.memory_views,
                REQUEST_PTR,
                2,
                PAGE_R | PAGE_W,
                None,
            )
            .unwrap();
            state.memory_views.mark_kernel_only(REQUEST_PTR, 2).unwrap();
            let kernel = state
                .memory_views
                .create_view(MemoryViewMetadata::kernel_boot())
                .unwrap();
            state.install_private_state(crate::core::call_gate::VmPrivateStateV1::new(0, kernel));
            let user = state.memory_views.create_slot_view(0).unwrap();
            let (span, _) = state.memory_views.alloc_zero_span(2).unwrap();
            let page = state.memory_views.span_backend_page(span).unwrap().0;
            state
                .memory_views
                .bind_global(0x14000, 2, span, 0, PAGE_R | PAGE_W)
                .unwrap();
            state
                .memory_views
                .register_object_watch_pages(100, page..page + 2)
                .unwrap();
            state
                .memory_views
                .set_view_perm(user, 0x14000, 2, PAGE_R | PAGE_W | PAGE_U)
                .unwrap();
            if runtime {
                state.memory_views.require_runtime_write_evidence();
            }
            let permit = state.memory_views.write_permit(user, page).unwrap();
            state
                .memory_views
                .record_write_evidence(&permit, WriteIntent::Execution)
                .unwrap();
            let capture = MemoryOpV1::capture_object_dirty(user, 0x14000, 2, 7, 3, 2);
            let mut capture_ops = vec![capture];
            if retire {
                capture_ops.push(MemoryOpV1::clear_view_perm(user, 0x14000, 2));
            }
            for failure in 0..3 {
                let mut ops = capture_ops.clone();
                if failure != 1 {
                    ops.push(MemoryOpV1 {
                        opcode: opcode::MEM_UNBIND_GLOBAL,
                        va: if failure == 0 { 0x70000 } else { RESPONSE_PTR },
                        page_count: 1,
                        ..MemoryOpV1::default()
                    });
                }
                let bytes = txn_bytes(
                    MemoryTxnRequestV1::ops_only(
                        ops.len() as u32,
                        MEMORY_TXN_REQUEST_V1_SIZE as u32,
                    ),
                    &ops,
                );
                write_bytes(&mut state, REQUEST_PTR, &bytes);
                set_buffers(
                    &mut state,
                    bytes.len() as u32,
                    if failure == 1 {
                        MemoryTxnResponseV3::BYTE_LEN
                    } else {
                        0x100
                    },
                );
                let before = format!("{:?}", state.memory_views);
                let outcome = default_hcall_memory_batch(&mut state);
                if failure == 2 {
                    assert!(outcome.is_err(), "unmapped response must abort publication");
                } else {
                    assert_eq!(outcome.unwrap(), EcallOutcome::Continue);
                    assert_eq!(
                        state.get_register(10),
                        if failure == 0 {
                            HCALL_NOT_FOUND
                        } else {
                            HCALL_OUT_OF_BOUNDS
                        }
                    );
                }
                assert_eq!(
                    format!("{:?}", state.memory_views),
                    before,
                    "failed capture/clear must preserve permissions, live bits, authority and handle cursors"
                );
                assert_eq!(
                    state.memory_views.object_watch_dirty_page_snapshot(100),
                    Some(vec![page])
                );
            }
            let bytes = txn_bytes(
                MemoryTxnRequestV1::ops_only(
                    capture_ops.len() as u32,
                    MEMORY_TXN_REQUEST_V1_SIZE as u32,
                ),
                &capture_ops,
            );
            assert_eq!(run_batch(&mut state, &bytes), HCALL_OK);
            let response = batch_response(&mut state);
            assert_eq!(response.dirty_handle_count, 1);
            let handle = state
                .load_word(RESPONSE_PTR + response.dirty_handles_offset)
                .unwrap();
            assert_ne!(handle, 0);
            let source = state.memory_views.dirty_set_receipt(handle).unwrap();
            assert_eq!(
                (source.object_id, source.grant_id, source.source_frame_id),
                (7, 3, 2)
            );
            assert_eq!(
                state.memory_views.object_watch_dirty_page_snapshot(100),
                Some(vec![page])
            );
            assert_eq!(
                state
                    .memory_views
                    .translate_user(user, 0x14000, 1, AccessKind::Write)
                    .is_err(),
                retire,
                "the outgoing writer loses access in the same publication as capture"
            );
            state
                .memory_views
                .set_view_perm(user, 0x14000, 2, PAGE_R | PAGE_W | PAGE_U)
                .unwrap();
            assert_eq!(run_batch(&mut state, &bytes), HCALL_OK);
            let response = batch_response(&mut state);
            assert_eq!(
                state
                    .load_word(RESPONSE_PTR + response.dirty_handles_offset)
                    .unwrap(),
                0,
                "the successfully consumed interval is now clean"
            );
            assert_eq!(
                state
                    .memory_views
                    .translate_user(user, 0x14000, 1, AccessKind::Write)
                    .is_err(),
                retire
            );
        }
    }

    fn assert_response_publication_is_atomic(mut state: VMState) {
        let before = format!("{:?}", state.memory_views);
        let op = MemoryOpV1 {
            opcode: opcode::MEM_UNBIND_GLOBAL,
            va: RESPONSE_PTR,
            page_count: 1,
            ..MemoryOpV1::default()
        };
        let request = MemoryTxnRequestV1::ops_only(1, MEMORY_TXN_REQUEST_V1_SIZE as u32);
        let bytes = txn_bytes(request, &[op]);
        write_bytes(&mut state, REQUEST_PTR, &bytes);
        set_buffers(&mut state, bytes.len() as u32, 0x100);

        write_bytes(&mut state, RESPONSE_PTR, &[0xcc; 64]);
        let registers = state.registers;
        let gas = state.gas_left();
        state.set_register(17, syscall::HCALL_MEMORY_BATCH);
        let error = EcallDispatcher::default().dispatch(&mut state).unwrap_err();
        assert_eq!(
            super::super::exit_status::VmExitStatus::from_error(error).class,
            VmExitClass::KernelFault
        );
        assert_eq!(
            format!("{:?}", state.memory_views),
            before,
            "response staging failure must discard the unbind and every shadow cursor change"
        );
        assert_eq!(&state.registers[10..14], &registers[10..14]);
        assert_eq!(state.gas_left(), gas);
        let mut response = Vec::new();
        state.load_bytes(&mut response, RESPONSE_PTR, 64).unwrap();
        assert_eq!(response, [0xcc; 64]);
    }

    /// `CREATE_VIEW` and `DESTROY_VIEW` cannot appear in the same transaction.
    #[test]
    fn batch_rejects_conflicting_flags_and_stray_fields() {
        let mut state = kernel_state();
        let mut conflicting =
            MemoryTxnRequestV1::create_view(0, 1, 0, MEMORY_TXN_REQUEST_V1_SIZE as u32);
        conflicting.flags |= MEM_TXN_DESTROY_VIEW;
        conflicting.destroy_view_id = 1;
        assert_eq!(
            run_batch(&mut state, &txn_bytes(conflicting, &[])),
            HCALL_INVALID_ARGUMENT
        );
        let mut stray_owner = MemoryTxnRequestV1::ops_only(0, MEMORY_TXN_REQUEST_V1_SIZE as u32);
        stray_owner.owner_slot = 0;
        assert_eq!(
            run_batch(&mut state, &txn_bytes(stray_owner, &[])),
            HCALL_INVALID_ARGUMENT,
            "owner_slot without CREATE_VIEW"
        );
        let response = batch_response(&mut state);
        assert_eq!(
            response.failed_op_index,
            u32::MAX,
            "the failure precedes operation parsing"
        );
        assert_eq!(response.detail, HCALL_INVALID_ARGUMENT);
    }

    /// Single CREATE is an empty user view, not a kernel-class or ACTIVE backing.
    #[test]
    fn create_and_destroy_view_single_calls() {
        let (mut state, _, domain_load_handle) = super::map_image_tests::state_with_image(false);
        assert_eq!(
            run_single_bytes(
                &mut state,
                syscall::HCALL_MEMORY_CREATE_VIEW,
                &MemoryViewRequestV1::create(2, domain_load_handle).to_le_bytes()
            ),
            HCALL_OK
        );
        let response = single_response(&mut state);
        let view = response.created_view_id;
        assert_ne!(view, 0);
        assert_eq!(response.created_span_handle, 0);
        let metadata = state.memory_views.resolve_view(view).unwrap();
        assert_eq!(metadata.owner_slot, 2);
        assert!(
            state
                .memory_views
                .validate_user_range(view, metadata.slot_base, 4, AccessKind::Read)
                .is_err()
        );
        assert!(state.memory_views.backing_identity(2).is_none());

        assert_eq!(
            run_single_bytes(
                &mut state,
                syscall::HCALL_MEMORY_DESTROY_VIEW,
                &MemoryViewRequestV1::destroy(view).to_le_bytes()
            ),
            HCALL_OK
        );
        assert_eq!(single_response(&mut state), MemorySingleResponseV1::new());
        assert!(!state.memory_views.contains_view(view));
    }

    #[test]
    fn frozen_single_wire_covers_all_span_and_mapping_operations() {
        let mut state = kernel_state();
        assert_eq!(
            run_single(
                &mut state,
                syscall::HCALL_MEMORY_ALLOC_ZERO,
                MemoryOpV1::alloc_zero(1)
            ),
            HCALL_OK
        );
        let span = created_span(&mut state);
        assert_ne!(span, 0);
        let view = state.memory_views.create_slot_view(0).unwrap();
        assert_eq!(
            view, span,
            "overlapping numeric IDs must not change ZERO's span semantics"
        );
        let backend = ALLOC_BASE_PAGE * MEMORY_PAGE_SIZE;
        state.memory.write_bytes(backend, &[0x5A; 8]).unwrap();

        assert_eq!(
            run_single(
                &mut state,
                syscall::HCALL_MEMORY_CLONE_SPAN,
                MemoryOpV1::clone_span(span, 0, 1)
            ),
            HCALL_OK
        );
        let cloned = created_span(&mut state);
        assert_ne!(span, cloned);
        assert_eq!(
            state.memory.load_word(backend + MEMORY_PAGE_SIZE).unwrap(),
            0x5A5A5A5A
        );

        assert_eq!(
            run_single(
                &mut state,
                syscall::HCALL_MEMORY_ZERO_SPAN,
                MemoryOpV1::zero_span(span, 0, 1)
            ),
            HCALL_OK
        );
        assert_eq!(single_response(&mut state), MemorySingleResponseV1::new());
        assert_eq!(state.memory.load_word(backend).unwrap(), 0);
        assert_eq!(
            state.memory.load_word(backend + MEMORY_PAGE_SIZE).unwrap(),
            0x5A5A5A5A
        );

        let bind = MemoryOpV1 {
            opcode: opcode::MEM_BIND_GLOBAL,
            perm: PAGE_R | PAGE_W,
            va: 0x4000,
            page_count: 1,
            span_ref: cloned,
            ..MemoryOpV1::default()
        };
        assert_eq!(
            run_single(&mut state, syscall::HCALL_MEMORY_BIND_GLOBAL, bind),
            HCALL_OK
        );
        assert_eq!(
            state.memory_views.global_binding(0x4000).unwrap().span,
            cloned
        );
        assert_eq!(
            state.load_word(0x4000).unwrap(),
            0x5A5A5A5A,
            "BIND is not an identity map"
        );
        assert_eq!(
            run_single(
                &mut state,
                syscall::HCALL_MEMORY_SET_VIEW_PERM,
                MemoryOpV1::set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_W)
            ),
            HCALL_OK
        );
        state
            .memory_views
            .validate_user_range(view, 0x4000, 4, AccessKind::Write)
            .unwrap();
        assert_eq!(
            run_single(
                &mut state,
                syscall::HCALL_MEMORY_CLEAR_VIEW_PERM,
                MemoryOpV1::clear_view_perm(view, 0x4000, 1)
            ),
            HCALL_OK
        );
        assert_eq!(single_response(&mut state), MemorySingleResponseV1::new());
        assert_eq!(
            run_single(
                &mut state,
                syscall::HCALL_MEMORY_UNBIND_GLOBAL,
                MemoryOpV1::unbind_global(0x4000, 1)
            ),
            HCALL_OK
        );
        for handle in [span, cloned] {
            assert_eq!(
                run_single(
                    &mut state,
                    syscall::HCALL_MEMORY_DROP_SPAN,
                    MemoryOpV1::drop_span(handle)
                ),
                HCALL_OK
            );
            assert!(state.memory_views.span(handle).is_none());
        }
    }

    #[test]
    fn single_calls_check_a7_header_and_handles() {
        let mut state = kernel_state();
        assert_eq!(
            run_single(
                &mut state,
                syscall::HCALL_MEMORY_ALLOC_ZERO,
                MemoryOpV1::drop_span(5)
            ),
            HCALL_INVALID_ARGUMENT
        );
        assert_eq!(
            run_single(
                &mut state,
                syscall::HCALL_MEMORY_DROP_SPAN,
                MemoryOpV1::drop_span(0x4242)
            ),
            HCALL_INVALID_HANDLE
        );
    }

    #[test]
    fn malformed_single_requests_publish_nothing() {
        let valid = MemorySingleRequestV1::new(MemoryOpV1::alloc_zero(1));
        let mut bad_version = valid;
        bad_version.header.abi_major = 2;
        let mut bad_size = valid;
        bad_size.header.struct_size = 32;
        let mut bad_flags = valid;
        bad_flags.op.flags = 1;
        let mut unused = valid;
        unused.op.va = 0x4000;
        let mut local_span = valid;
        local_span.op.span_ref = MEMORY_LOCAL_SPAN_FLAG;
        let mut local_view = valid;
        local_view.op.view_ref = MEMORY_LOCAL_VIEW_REF;
        let legacy: Vec<u8> = [
            0x3052_4B48, // archived request magic for rejection test
            1,
            syscall::HCALL_MEMORY_ALLOC_ZERO,
            0,
            0,
            1,
            0,
            0,
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
        for (bytes, expected) in [
            (bad_version.to_le_bytes().to_vec(), HCALL_VERSION_MISMATCH),
            (bad_size.to_le_bytes().to_vec(), HCALL_INVALID_ARGUMENT),
            (bad_flags.to_le_bytes().to_vec(), HCALL_INVALID_ARGUMENT),
            (unused.to_le_bytes().to_vec(), HCALL_INVALID_ARGUMENT),
            (local_span.to_le_bytes().to_vec(), HCALL_INVALID_ARGUMENT),
            (local_view.to_le_bytes().to_vec(), HCALL_INVALID_ARGUMENT),
            (valid.to_le_bytes()[..35].to_vec(), HCALL_INVALID_ARGUMENT),
            (legacy, HCALL_INVALID_ARGUMENT),
        ] {
            let mut state = kernel_state();
            write_bytes(&mut state, RESPONSE_PTR, &[0xA5; 24]);
            state
                .memory
                .write_bytes(ALLOC_BASE_PAGE * MEMORY_PAGE_SIZE, &[0xAB; 4])
                .unwrap();
            let before = state.memory_views.clone();
            assert_eq!(
                run_single_bytes(&mut state, syscall::HCALL_MEMORY_ALLOC_ZERO, &bytes),
                expected
            );
            assert_eq!(state.get_register(11), 0);
            assert_eq!(format!("{:?}", state.memory_views), format!("{before:?}"));
            assert_eq!(state.load_word(RESPONSE_PTR).unwrap(), 0xA5A5A5A5);
            assert_eq!(
                state
                    .memory
                    .load_word(ALLOC_BASE_PAGE * MEMORY_PAGE_SIZE)
                    .unwrap(),
                0xABABABAB
            );
        }
    }

    #[test]
    fn single_view_requests_validate_call_identity_and_domain_load() {
        let (mut state, _, domain_load_handle) = super::map_image_tests::state_with_image(false);
        let mut reserved = MemoryViewRequestV1::create(2, domain_load_handle);
        reserved.header.struct_size += 4;
        for (call, request, expected) in [
            (
                syscall::HCALL_MEMORY_CREATE_VIEW,
                reserved,
                HCALL_INVALID_ARGUMENT,
            ),
            (
                syscall::HCALL_MEMORY_CREATE_VIEW,
                MemoryViewRequestV1::destroy(1),
                HCALL_INVALID_ARGUMENT,
            ),
            (
                syscall::HCALL_MEMORY_DESTROY_VIEW,
                MemoryViewRequestV1::create(2, domain_load_handle),
                HCALL_INVALID_ARGUMENT,
            ),
            (
                syscall::HCALL_MEMORY_CREATE_VIEW,
                MemoryViewRequestV1::create(2, 0),
                HCALL_INVALID_ARGUMENT,
            ),
            (
                syscall::HCALL_MEMORY_CREATE_VIEW,
                MemoryViewRequestV1::create(2, 0x4242),
                HCALL_INVALID_HANDLE,
            ),
            (
                syscall::HCALL_MEMORY_DESTROY_VIEW,
                MemoryViewRequestV1::destroy(0x4242),
                HCALL_INVALID_HANDLE,
            ),
        ] {
            let before = state.memory_views.clone();
            assert_eq!(
                run_single_bytes(&mut state, call, &request.to_le_bytes()),
                expected
            );
            assert_eq!(state.get_register(11), 0);
            assert_eq!(format!("{:?}", state.memory_views), format!("{before:?}"));
        }
    }

    #[test]
    fn single_response_failure_rolls_back_tables_and_backing() {
        // Both an undersized response and removing the response's mapping must
        // fail before publication. Successful retries use the original state.
        for capacity in [0, MemorySingleResponseV1::BYTE_LEN - 1] {
            let mut state = kernel_state();
            let bytes = MemorySingleRequestV1::new(MemoryOpV1::alloc_zero(1)).to_le_bytes();
            write_bytes(&mut state, REQUEST_PTR, &bytes);
            set_buffers(&mut state, bytes.len() as u32, capacity);
            let before = state.memory_views.clone();
            default_hcall_memory_single(&mut state, syscall::HCALL_MEMORY_ALLOC_ZERO).unwrap();
            assert_eq!(state.get_register(10), HCALL_OUT_OF_BOUNDS);
            assert_eq!(state.get_register(11), 0);
            assert_eq!(format!("{:?}", state.memory_views), format!("{before:?}"));
        }
        let mut state = kernel_state();
        write_bytes(&mut state, RESPONSE_PTR, &[0xA5; 24]);
        let before = state.memory_views.clone();
        assert_ne!(
            run_single(
                &mut state,
                syscall::HCALL_MEMORY_UNBIND_GLOBAL,
                MemoryOpV1::unbind_global(RESPONSE_PTR, 1)
            ),
            HCALL_OK
        );
        assert_eq!(format!("{:?}", state.memory_views), format!("{before:?}"));
        assert_eq!(state.load_word(RESPONSE_PTR).unwrap(), 0xA5A5A5A5);
        assert_eq!(
            run_single(
                &mut state,
                syscall::HCALL_MEMORY_ALLOC_ZERO,
                MemoryOpV1::alloc_zero(1)
            ),
            HCALL_OK
        );
        assert_ne!(created_span(&mut state), 0);
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn single_commit_fault_keeps_response_backing_and_handles_unpublished() {
        use crate::core::test_support::{
            TxPlaneExecutionObserver, TxPlaneFaultPoint, TxPlaneTestContext, TxPlaneTestController,
        };

        let mut state = kernel_state();
        let controller = TxPlaneTestController::new();
        state.install_test_support(TxPlaneTestContext::new(
            1,
            TxPlaneExecutionObserver::new(),
            controller.clone(),
        ));
        let bytes = MemorySingleRequestV1::new(MemoryOpV1::alloc_zero(1)).to_le_bytes();
        write_bytes(&mut state, REQUEST_PTR, &bytes);
        write_bytes(&mut state, RESPONSE_PTR, &[0xA5; 24]);
        state
            .memory
            .write_bytes(ALLOC_BASE_PAGE * MEMORY_PAGE_SIZE, &[0xAB; 4])
            .unwrap();
        set_buffers(&mut state, bytes.len() as u32, 24);
        let tables_before = format!("{:?}", state.memory_views);
        let backing_before = format!("{:?}", state.memory);
        controller.arm_fault(TxPlaneFaultPoint::MemoryBeforePublish);

        let error = default_hcall_memory_single(&mut state, syscall::HCALL_MEMORY_ALLOC_ZERO)
            .expect_err("injected failure after staging response and zero-fill");
        assert_eq!(
            crate::core::exit_status::VmExitStatus::from_error(error).class,
            VmExitClass::HostFault
        );
        assert_eq!(format!("{:?}", state.memory_views), tables_before);
        assert_eq!(format!("{:?}", state.memory), backing_before);
        assert_eq!(
            controller.fault_hits(TxPlaneFaultPoint::MemoryBeforePublish),
            1
        );

        assert_eq!(
            run_single(
                &mut state,
                syscall::HCALL_MEMORY_ALLOC_ZERO,
                MemoryOpV1::alloc_zero(1)
            ),
            HCALL_OK
        );
        assert_eq!(
            created_span(&mut state),
            2,
            "failed commit must not consume a handle"
        );
        assert_eq!(
            state
                .memory
                .load_word(ALLOC_BASE_PAGE * MEMORY_PAGE_SIZE)
                .unwrap(),
            0
        );
    }

    /// A response buffer that cannot hold the fixed header is rejected before
    /// anything is staged.
    #[test]
    fn undersized_response_buffers_are_rejected() {
        let mut state = kernel_state();
        let request = txn_bytes(
            MemoryTxnRequestV1::ops_only(0, MEMORY_TXN_REQUEST_V1_SIZE as u32),
            &[],
        );
        write_bytes(&mut state, REQUEST_PTR, &request);
        set_buffers(&mut state, request.len() as u32, 8);
        assert_eq!(
            default_hcall_memory_batch(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(state.get_register(10), HCALL_OUT_OF_BOUNDS);
        assert_eq!(state.get_register(11), 0);
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    mod host_atomicity {
        use super::*;
        use crate::core::call_gate::VmPrivateStateV1;
        use crate::core::exit_status::VmExitStatus;
        use crate::core::host_mmu::{HostPageProtection, state::InstallFailurePoint};
        use crate::core::memory_backend::MemoryBackendState;

        fn publish(state: &mut VMState) {
            state.initialize_host_mmu_runtime().unwrap();
            let runtime = state.host_mmu_runtime.as_mut().unwrap();
            let candidate = runtime
                .prepare_transaction(
                    MemoryTransaction::begin(&state.memory_views),
                    &mut state.memory_views,
                    &state.memory,
                    None,
                )
                .unwrap();
            runtime.install(candidate).unwrap();
        }

        fn fixture() -> VMState {
            let mut state = kernel_state();
            bootstrap_identity_pages(&mut state.memory_views, 0x3000, 1, PAGE_R | PAGE_W, None)
                .unwrap();
            state.memory_views.mark_kernel_only(0x3000, 1).unwrap();
            state.install_private_state(VmPrivateStateV1::new(10_000, 1));
            state
                .memory
                .fill_bytes(RESPONSE_PTR, 2 * MEMORY_PAGE_SIZE as usize, 0xcc)
                .unwrap();
            publish(&mut state);
            state
        }

        fn prepare_batch(state: &mut VMState, ops: &[MemoryOpV1], output: u32, capacity: u32) {
            let request = txn_bytes(
                MemoryTxnRequestV1::ops_only(ops.len() as u32, MEMORY_TXN_REQUEST_V1_SIZE as u32),
                ops,
            );
            write_bytes(state, REQUEST_PTR, &request);
            set_buffers(state, request.len() as u32, capacity);
            state.set_register(12, output);
            state.set_register(17, syscall::HCALL_MEMORY_BATCH);
        }

        fn dispatch(state: &mut VMState) -> Result<EcallOutcome, String> {
            EcallDispatcher::default().dispatch(state)
        }

        fn bytes(state: &VMState, address: u32, len: usize) -> Vec<u8> {
            (0..len)
                .map(|offset| {
                    state
                        .host_mmu_runtime()
                        .unwrap()
                        .canonical()
                        .read::<1>(address + offset as u32)
                        .unwrap()[0]
                })
                .collect()
        }

        #[derive(Debug)]
        struct Before {
            tables: String,
            logical_tables: String,
            registers: [u32; 32],
            pc: u32,
            gas: u64,
            generation: u64,
            software: Vec<u8>,
        }

        impl Before {
            fn capture(state: &VMState) -> Self {
                Self {
                    tables: format!("{:?}", state.memory_views),
                    // A terminal Host fault must invalidate the execution
                    // seal. `MemoryViewTable::Clone` intentionally drops that
                    // capability, leaving a stable snapshot of logical
                    // publication for failure-atomicity assertions.
                    logical_tables: format!("{:?}", state.memory_views.clone()),
                    registers: state.registers,
                    pc: state.pc,
                    gas: state.gas_left(),
                    generation: state.host_mmu_runtime().unwrap().canonical().generation(),
                    software: state
                        .memory
                        .read_bytes(0, state.memory.logical_len())
                        .unwrap(),
                }
            }

            fn assert_unpublished(&self, state: &VMState) {
                assert_eq!(
                    format!("{:?}", state.memory_views.clone()),
                    self.logical_tables
                );
                assert_eq!(
                    state.registers, self.registers,
                    "no HCALL status/length on HostFault"
                );
                assert_eq!(state.pc, self.pc);
                assert_eq!(state.gas_left(), self.gas);
                assert_eq!(
                    state.host_mmu_runtime().unwrap().canonical().generation(),
                    self.generation
                );
                assert_eq!(
                    state
                        .memory
                        .read_bytes(0, state.memory.logical_len())
                        .unwrap(),
                    self.software
                );
                assert!(state.termination.is_none());
            }
        }

        fn assert_host_fault<T: std::fmt::Debug>(result: Result<T, String>) -> String {
            let error = result.unwrap_err();
            let status = VmExitStatus::from_error(error.clone());
            assert_eq!(status.class, VmExitClass::HostFault, "{error}");
            assert!(!status.effects_are_committable());
            error
        }

        fn assert_reentry_rejected(state: &mut VMState) {
            assert_eq!(
                state.memory_backend_state(),
                MemoryBackendState::HostFaulted
            );
            let before = Before::capture(state);
            let mut output = vec![0x55];
            assert_host_fault(state.load_bytes(&mut output, RESPONSE_PTR, 0));
            assert_host_fault(state.load_word(RESPONSE_PTR));
            assert_host_fault(state.store_word(RESPONSE_PTR, 0));
            assert_host_fault(state.store_bytes(&[], RESPONSE_PTR, 0));
            assert_host_fault(state.fetch_instruction());
            assert_host_fault(dispatch(state));
            assert_eq!(output, [0x55]);
            before.assert_unpublished(state);
        }

        #[test]
        fn host_memory_hcall_response_publication_is_atomic() {
            assert_response_publication_is_atomic(fixture());
        }

        #[test]
        fn host_memory_hcall_overlapping_request_response_uses_captured_input() {
            let mut state = fixture();
            // Any software fallback decodes an invalid request instead.
            state.memory.fill_bytes(REQUEST_PTR, 128, 0xdd).unwrap();
            prepare_batch(
                &mut state,
                &[MemoryOpV1::alloc_zero(1)],
                REQUEST_PTR + 8,
                128,
            );
            let before = Before::capture(&state);
            assert_eq!(dispatch(&mut state).unwrap(), EcallOutcome::Continue);
            assert_eq!(state.get_register(10), HCALL_OK);
            let output = bytes(&state, REQUEST_PTR + 8, state.get_register(11) as usize);
            let response = MemoryTxnResponseV3::from_le_bytes(&output).unwrap();
            assert!(response.validate(output.len() as u32));
            assert_eq!(response.created_span_count, 1);
            let offset = response.created_spans_offset as usize;
            let handle = u32::from_le_bytes(output[offset..offset + 4].try_into().unwrap());
            let page = state.memory_views.span_backend_page(handle).unwrap().0;
            assert_eq!(
                bytes(&state, page * MEMORY_PAGE_SIZE, MEMORY_PAGE_SIZE as usize),
                vec![0; MEMORY_PAGE_SIZE as usize]
            );
            assert_eq!(
                state.host_mmu_runtime().unwrap().canonical().generation(),
                before.generation + 1
            );
            assert_eq!(
                state
                    .memory
                    .read_bytes(0, state.memory.logical_len())
                    .unwrap(),
                before.software
            );
            assert_eq!(state.gas_left(), before.gas);
        }

        #[test]
        fn host_memory_hcall_capacity_rejection_discards_allocations_and_reports_failure() {
            let mut state = fixture();
            prepare_batch(
                &mut state,
                &[MemoryOpV1::alloc_zero(1)],
                RESPONSE_PTR,
                MEMORY_TXN_RESPONSE_V3_SIZE as u32,
            );
            let before = Before::capture(&state);
            assert_eq!(dispatch(&mut state).unwrap(), EcallOutcome::Continue);
            assert_eq!(state.get_register(10), HCALL_OUT_OF_BOUNDS);
            assert_eq!(state.get_register(11), MEMORY_TXN_RESPONSE_V3_SIZE as u32);
            assert_eq!(format!("{:?}", state.memory_views), before.tables);
            assert_eq!(
                state.host_mmu_runtime().unwrap().canonical().generation(),
                before.generation
            );
            let response = MemoryTxnResponseV3::from_le_bytes(&bytes(
                &state,
                RESPONSE_PTR,
                MEMORY_TXN_RESPONSE_V3_SIZE,
            ))
            .unwrap();
            assert_eq!(response.detail, HCALL_OUT_OF_BOUNDS);
            assert_eq!(state.memory_backend_state(), MemoryBackendState::HostActive);
            assert_eq!(state.gas_left(), before.gas);
        }

        #[test]
        fn host_memory_hcall_install_failures_never_publish_response_tables_or_status() {
            for point in [
                InstallFailurePoint::BeforeRevoke,
                InstallFailurePoint::AfterRevoke,
            ] {
                for single in [false, true] {
                    let mut state = fixture();
                    if single {
                        let request =
                            MemorySingleRequestV1::new(MemoryOpV1::alloc_zero(1)).to_le_bytes();
                        write_bytes(&mut state, REQUEST_PTR, &request);
                        set_buffers(&mut state, request.len() as u32, 128);
                        state.set_register(17, syscall::HCALL_MEMORY_ALLOC_ZERO);
                    } else {
                        prepare_batch(&mut state, &[MemoryOpV1::alloc_zero(1)], RESPONSE_PTR, 128);
                    }
                    let before = Before::capture(&state);
                    state
                        .host_mmu_runtime
                        .as_mut()
                        .unwrap()
                        .fail_install_once_for_test(point);
                    let error = assert_host_fault(dispatch(&mut state));
                    assert!(
                        error.contains(&format!("injected install failure at {point:?}")),
                        "{error}"
                    );
                    before.assert_unpublished(&state);
                    assert_eq!(bytes(&state, RESPONSE_PTR, 128), [0xcc; 128]);
                    assert!(
                        !state
                            .host_mmu_runtime()
                            .unwrap()
                            .canonical()
                            .contains_page(ALLOC_BASE_PAGE)
                    );
                    assert_reentry_rejected(&mut state);
                }
            }
        }

        /// The old canonical owner is closed only after every execution alias
        /// has been revoked and before the logically-visible commit.  A real
        /// close failure is therefore terminal, but must not leak the staged
        /// response, tables, registers, or candidate generation.  This is
        /// deliberately separate from `InstallFailurePoint`: it exercises the
        /// fallible owner close rather than an artificial publication branch.
        #[test]
        fn host_memory_hcall_canonical_close_failure_is_terminal_and_unpublished() {
            let mut state = fixture();
            prepare_batch(&mut state, &[MemoryOpV1::alloc_zero(1)], RESPONSE_PTR, 128);
            let before = Before::capture(&state);
            state
                .host_mmu_runtime()
                .unwrap()
                .canonical()
                .fail_close_once_for_test();

            let error = assert_host_fault(dispatch(&mut state));
            assert!(
                error.contains("could not close old canonical generation")
                    && error.contains("injected munmap failure"),
                "{error}"
            );
            before.assert_unpublished(&state);
            assert_eq!(
                state.host_mmu_runtime().unwrap().canonical().generation(),
                before.generation,
                "the prepared canonical generation must not become active"
            );
            assert!(
                !state
                    .host_mmu_runtime()
                    .unwrap()
                    .canonical()
                    .contains_page(ALLOC_BASE_PAGE),
                "the staged allocation must remain unpublished"
            );
            assert_reentry_rejected(&mut state);
        }

        #[test]
        fn host_memory_hcall_response_source_fault_discards_prepared_allocation() {
            let mut state = fixture();
            prepare_batch(&mut state, &[MemoryOpV1::alloc_zero(1)], RESPONSE_PTR, 128);
            let before = Before::capture(&state);
            state
                .host_mmu_runtime()
                .unwrap()
                .canonical()
                .force_control_os_protection_for_test(RESPONSE_PTR, HostPageProtection::None)
                .unwrap();
            let error = assert_host_fault(dispatch(&mut state));
            assert!(
                error.contains("preparation failed") && error.contains("snapshot canonical page"),
                "{error}"
            );
            // Repair only the test's OS injection for diagnostics, not the runtime state.
            state
                .host_mmu_runtime()
                .unwrap()
                .canonical()
                .force_control_os_protection_for_test(RESPONSE_PTR, HostPageProtection::ReadWrite)
                .unwrap();
            before.assert_unpublished(&state);
            assert_eq!(bytes(&state, RESPONSE_PTR, 128), [0xcc; 128]);
            assert_reentry_rejected(&mut state);
        }

        #[test]
        fn host_memory_hcall_failure_response_second_page_fault_is_terminal() {
            let mut state = fixture();
            let output = 0x3000 - 2;
            let op = MemoryOpV1 {
                opcode: opcode::MEM_UNBIND_GLOBAL,
                va: 0x9000,
                page_count: 1,
                ..MemoryOpV1::default()
            };
            prepare_batch(&mut state, &[op], output, 128);
            let before = Before::capture(&state);
            state
                .host_mmu_runtime()
                .unwrap()
                .kernel_windows()
                .unwrap()
                .force_data_os_protection_for_test(0x3000, HostPageProtection::Read)
                .unwrap();
            let error = assert_host_fault(dispatch(&mut state));
            assert!(error.contains("access=data-write"), "{error}");
            before.assert_unpublished(&state);
            let failure = MemoryTxnResponseV3::fail(0, HCALL_NOT_FOUND).to_le_bytes();
            assert_eq!(bytes(&state, output, 2), failure[..2]);
            assert_eq!(
                bytes(&state, 0x3000, MEMORY_TXN_RESPONSE_V3_SIZE - 2),
                vec![0xcc; MEMORY_TXN_RESPONSE_V3_SIZE - 2]
            );
            assert_reentry_rejected(&mut state);
        }

        #[test]
        fn host_memory_hcall_destroyed_view_request_never_republishes_old_generation() {
            let mut state = kernel_state();
            let view = state.memory_views.create_slot_view(0).unwrap();
            publish(&mut state);
            let request = MemoryViewRequestV1::destroy(view).to_le_bytes();
            for expected in [HCALL_OK, HCALL_INVALID_HANDLE] {
                write_bytes(&mut state, REQUEST_PTR, &request);
                set_buffers(&mut state, request.len() as u32, 128);
                state.set_register(17, syscall::HCALL_MEMORY_DESTROY_VIEW);
                let before = Before::capture(&state);
                dispatch(&mut state).unwrap();
                assert_eq!(state.get_register(10), expected);
                if expected != HCALL_OK {
                    assert_eq!(format!("{:?}", state.memory_views), before.tables);
                    assert_eq!(
                        state.host_mmu_runtime().unwrap().canonical().generation(),
                        before.generation
                    );
                }
                assert!(state.memory_views.resolve_view(view).is_none());
                assert!(
                    state
                        .host_mmu_runtime()
                        .unwrap()
                        .user_windows(view)
                        .is_none()
                );
                assert_eq!(state.memory_backend_state(), MemoryBackendState::HostActive);
            }
        }

        fn fixture_with_control() -> (VMState, u32, u32) {
            let mut state = kernel_state();
            let (span, _) = state.memory_views.alloc_zero_span(1).unwrap();
            let page = state.memory_views.span_backend_page(span).unwrap().0;
            let address = SlotUserViewsV1::control_page_address();
            let base = address & !(MEMORY_PAGE_SIZE - 1);
            state
                .memory_views
                .bind_global(base, 1, span, 0, PAGE_R)
                .unwrap();
            state.memory_views.seal_kernel_read_only(base, 1).unwrap();
            state
                .memory
                .write_bytes(
                    page * MEMORY_PAGE_SIZE + address - base,
                    &SlotUserViewsV1::empty().to_le_bytes(),
                )
                .unwrap();
            let view = state.memory_views.create_slot_view(0).unwrap();
            publish(&mut state);
            (state, view, base)
        }

        #[test]
        fn host_memory_hcall_control_snapshot_fault_keeps_original_host_fault() {
            let (mut state, view, control) = fixture_with_control();
            let request =
                MemoryTxnRequestV1::destroy_view(view, 0, MEMORY_TXN_REQUEST_V1_SIZE as u32)
                    .to_le_bytes();
            write_bytes(&mut state, REQUEST_PTR, &request);
            set_buffers(&mut state, request.len() as u32, 128);
            state.set_register(17, syscall::HCALL_MEMORY_BATCH);
            let before = Before::capture(&state);
            state
                .host_mmu_runtime()
                .unwrap()
                .kernel_windows()
                .unwrap()
                .force_data_os_protection_for_test(control, HostPageProtection::None)
                .unwrap();
            let error = assert_host_fault(dispatch(&mut state));
            assert!(
                error.contains("access=data-read"),
                "snapshot fault must not be swallowed and replaced by a later preparation error: {error}"
            );
            before.assert_unpublished(&state);
            assert!(state.memory_views.resolve_view(view).is_some());
            assert_eq!(bytes(&state, RESPONSE_PTR, 64), [0; 64]);
            assert_reentry_rejected(&mut state);
        }

        #[test]
        fn host_memory_hcall_ops_only_does_not_read_unrelated_control_snapshot() {
            let (mut state, _, control) = fixture_with_control();
            prepare_batch(&mut state, &[MemoryOpV1::alloc_zero(1)], RESPONSE_PTR, 128);
            state
                .host_mmu_runtime()
                .unwrap()
                .kernel_windows()
                .unwrap()
                .force_data_os_protection_for_test(control, HostPageProtection::None)
                .unwrap();
            dispatch(&mut state)
                .expect("an ops-only batch must not read the unused slot-view snapshot");
            assert_eq!(state.get_register(10), HCALL_OK);
            assert_eq!(state.memory_backend_state(), MemoryBackendState::HostActive);
        }

        #[test]
        fn host_memory_hcall_actual_alias_detach_failure_is_terminal_and_unpublished() {
            const CHILD: &str = "TXPLANE_HOST_HCALL_DETACH_ATOMICITY_CHILD";
            if std::env::var_os(CHILD).is_none() {
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "core::ecall::memory_family_tests::host_atomicity::host_memory_hcall_actual_alias_detach_failure_is_terminal_and_unpublished", "--nocapture"])
                    .env(CHILD, "1").status().unwrap();
                assert!(status.success(), "{status:?}");
                return;
            }
            let mut state = fixture();
            prepare_batch(&mut state, &[MemoryOpV1::alloc_zero(1)], RESPONSE_PTR, 128);
            let before = Before::capture(&state);
            crate::core::host_mmu::fail_next_alias_bookkeeping_for_test();
            let error = assert_host_fault(dispatch(&mut state));
            assert!(
                error.contains("injected failure after reservation restore"),
                "{error}"
            );
            before.assert_unpublished(&state);
            assert_eq!(bytes(&state, RESPONSE_PTR, 128), [0xcc; 128]);
            assert_reentry_rejected(&mut state);
        }
    }

    /// The operation array must sit completely inside the input buffer.
    #[test]
    fn operation_array_bounds_are_wrap_checked() {
        let mut state = kernel_state();
        let mut request = txn_bytes(
            MemoryTxnRequestV1::ops_only(1, MEMORY_TXN_REQUEST_V1_SIZE as u32),
            &[MemoryOpV1 {
                opcode: opcode::MEM_ALLOC_ZERO,
                page_count: 1,
                ..MemoryOpV1::default()
            }],
        );
        // Truncate so the declared operation no longer fits.
        request.truncate(MEMORY_TXN_REQUEST_V1_SIZE + MEMORY_OP_V1_SIZE - 4);
        assert_eq!(run_batch(&mut state, &request), HCALL_INVALID_ARGUMENT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST_PTR: u32 = 0x100;
    const RESPONSE_PTR: u32 = 0x200;

    #[test]
    fn canonical_dispatcher_origin_tracks_actual_table_changes() {
        assert!(!EcallDispatcher::new().is_canonical_defaults());
        let mut dispatcher = EcallDispatcher::with_defaults();
        assert!(dispatcher.is_canonical_defaults());
        assert!(!dispatcher.editor().unregister(u32::MAX).unwrap());
        assert!(dispatcher.is_canonical_defaults());
        dispatcher
            .editor()
            .register(syscall::HCALL_COMPUTE_SHA256, |_| {
                Ok(EcallOutcome::Continue)
            })
            .unwrap();
        assert!(!dispatcher.is_canonical_defaults());
        dispatcher.freeze();
        assert!(!dispatcher.is_canonical_defaults());

        let mut dispatcher = EcallDispatcher::with_defaults();
        assert!(
            dispatcher
                .editor()
                .unregister(syscall::HCALL_COMPUTE_SHA256)
                .unwrap()
        );
        assert!(!dispatcher.is_canonical_defaults());
        dispatcher.insert(syscall::HCALL_COMPUTE_SHA256, default_hcall_sha256);
        assert!(!dispatcher.is_canonical_defaults());

        let mut dispatcher = EcallDispatcher::with_defaults();
        dispatcher.freeze();
        let mut editor = dispatcher.editor();
        assert!(editor.is_frozen());
        assert!(editor.is_canonical_defaults());
        assert!(editor.register(0, |_| Ok(EcallOutcome::Continue)).is_err());
        assert!(editor.unregister(syscall::HCALL_COMPUTE_SHA256).is_err());
        assert!(editor.is_canonical_defaults());
        assert!(editor.contains(syscall::HCALL_COMPUTE_SHA256));
        assert!(!editor.contains(0));
    }

    #[test]
    fn custom_handler_by_id() {
        let mut d = EcallDispatcher::new();
        d.register(1000, |state| {
            state.set_register(10, 42);
            Ok(EcallOutcome::Continue)
        })
        .unwrap();
        let mut state = VMState::new(1024);
        state.set_register(17, 1000);
        assert_eq!(d.dispatch(&mut state).unwrap(), EcallOutcome::Continue);
        assert_eq!(state.get_register(10), 42);
    }

    #[test]
    fn unhandled_id_errors() {
        let mut d = EcallDispatcher::new();
        let mut state = VMState::new(1024);
        state.set_register(17, 123);
        assert!(
            d.dispatch(&mut state)
                .unwrap_err()
                .contains("Unhandled HCALL")
        );
    }

    #[test]
    fn default_dispatcher_installs_effect_observe() {
        assert!(EcallDispatcher::with_defaults().contains(syscall::HCALL_EFFECT_OBSERVE));
    }

    #[test]
    fn default_dispatcher_routes_colliding_effect_id_to_observe() {
        let mut dispatcher = EcallDispatcher::with_defaults();
        let mut state = VMState::new(0x1000);
        state.set_register(17, syscall::HCALL_EFFECT_OBSERVE);

        assert_eq!(
            dispatcher.dispatch(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(state.get_register(10), HCALL_OK);
        assert_eq!(state.get_register(11), 0);
    }

    #[test]
    fn effect_observe_returns_canonical_clean_bitmap() {
        let mut state = VMState::new(0x1000);
        // ObjectIDs are not host handles. Both known clean watches must exist;
        // missing evidence must not be silently interpreted as clean.
        for id in [0, 3] {
            state.imported_object_handles.insert(id, id + 100);
            state
                .memory_views
                .register_object_watch_pages(id + 100, [])
                .unwrap();
        }
        state
            .store_bytes(
                &[0u32.to_le_bytes(), 3u32.to_le_bytes()].concat(),
                REQUEST_PTR,
                8,
            )
            .unwrap();
        state.store_bytes(&[0xFF], RESPONSE_PTR, 1).unwrap();
        state.set_register(10, REQUEST_PTR);
        state.set_register(11, 2);
        state.set_register(12, RESPONSE_PTR);
        state.set_register(13, 1);

        assert_eq!(
            default_hcall_effect_observe(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(state.get_register(10), HCALL_OK);
        assert_eq!(state.get_register(11), 1);
        assert_eq!(state.load_byte(RESPONSE_PTR).unwrap(), 0);
    }

    #[test]
    fn e04_observe_repeat_preserves_dirty_watches_and_candidates() {
        use crate::core::memory_view::{MemoryViewMetadata, WriteIntent};
        let mut state = VMState::new(0x1000);
        let view = state
            .memory_views
            .create_view(MemoryViewMetadata::kernel_boot())
            .unwrap();
        for (id, page) in [(0, 5), (3, 6)] {
            state.imported_object_handles.insert(id, id + 100);
            state
                .memory_views
                .register_object_watch_pages(id + 100, [page])
                .unwrap();
        }
        let permit = state.memory_views.write_permit(view, 5).unwrap();
        state
            .memory_views
            .record_write_evidence(&permit, WriteIntent::Execution)
            .unwrap();
        let candidates = state.imported_object_handles.clone();
        let dirty = state
            .memory_views
            .object_watch_dirty_pages(100)
            .unwrap()
            .clone();
        let clean = state
            .memory_views
            .object_watch_dirty_pages(103)
            .unwrap()
            .clone();
        state
            .store_bytes(
                &[0u32.to_le_bytes(), 3u32.to_le_bytes()].concat(),
                REQUEST_PTR,
                8,
            )
            .unwrap();
        for _ in 0..3 {
            state.store_bytes(&[0xff], RESPONSE_PTR, 1).unwrap();
            state.set_register(10, REQUEST_PTR);
            state.set_register(11, 2);
            state.set_register(12, RESPONSE_PTR);
            state.set_register(13, 1);
            assert_eq!(
                default_hcall_effect_observe(&mut state).unwrap(),
                EcallOutcome::Continue
            );
            assert_eq!(state.get_register(10), HCALL_OK);
            assert_eq!(state.get_register(11), 1);
            assert_eq!(state.load_byte(RESPONSE_PTR).unwrap(), 1);
            assert_eq!(state.imported_object_handles, candidates);
            assert_eq!(
                state.memory_views.object_watch_dirty_pages(100),
                Some(&dirty)
            );
            assert_eq!(
                state.memory_views.object_watch_dirty_pages(103),
                Some(&clean)
            );
        }
        // An unknown candidate must reject, rather than manufacture a clean watch.
        state
            .store_bytes(&99u32.to_le_bytes(), REQUEST_PTR, 4)
            .unwrap();
        state.set_register(10, REQUEST_PTR);
        state.set_register(11, 1);
        state.set_register(12, RESPONSE_PTR);
        state.set_register(13, 1);
        default_hcall_effect_observe(&mut state).unwrap();
        assert_eq!(state.get_register(10), HCALL_INVALID_ARGUMENT);
        assert_eq!(state.imported_object_handles, candidates);
        assert_eq!(
            state.memory_views.object_watch_dirty_pages(100),
            Some(&dirty)
        );
        assert_eq!(
            state.memory_views.object_watch_dirty_pages(103),
            Some(&clean)
        );
        assert_eq!(state.load_byte(RESPONSE_PTR).unwrap(), 1);
    }

    #[test]
    fn effect_observe_requires_canonical_empty_registers() {
        let mut state = VMState::new(0x1000);
        state.set_register(10, REQUEST_PTR);
        state.set_register(11, 0);
        state.set_register(12, 0);
        state.set_register(13, 0);

        assert_eq!(
            default_hcall_effect_observe(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(state.get_register(10), HCALL_INVALID_ARGUMENT);
        assert_eq!(state.get_register(11), 0);
    }

    #[test]
    fn typed_kernel_fail_stop_halts_without_committable_effects() {
        let mut state = VMState::new(0x1000);
        let summary = TermSummaryV1::new(2, TERM_CAUSE_INTERNAL, 38);
        state
            .store_bytes(
                &summary.to_le_bytes(),
                REQUEST_PTR,
                TermSummaryV1::BYTE_LEN as u32,
            )
            .unwrap();
        state.set_register(10, REQUEST_PTR);
        state.set_register(11, TermSummaryV1::BYTE_LEN as u32);
        state.set_register(12, 0);
        state.set_register(13, 0);

        assert_eq!(
            default_hcall_effect_fail_stop(&mut state).unwrap(),
            EcallOutcome::Halt
        );
        assert_eq!(state.exit_code, Some(38));
        assert_eq!(state.guest_termination, Some(VmExitClass::KernelFault));
        assert_eq!(state.kernel_fail_stop, Some(summary));
        assert!(state.termination.is_none());
    }

    #[test]
    fn malformed_kernel_fail_stop_returns_invalid_without_latching_diagnostics() {
        let valid = TermSummaryV1::new(2, TERM_CAUSE_INTERNAL, 38);
        let mut bad_magic = valid;
        bad_magic.magic = 0;
        let mut bad_version = valid;
        bad_version.version = TERM_SUMMARY_VERSION + 1;
        let mut bad_flags = valid;
        bad_flags.flags = 1 << 31;

        for (label, summary, summary_len) in [
            ("bad magic", bad_magic, TermSummaryV1::BYTE_LEN as u32),
            ("bad version", bad_version, TermSummaryV1::BYTE_LEN as u32),
            ("unknown flags", bad_flags, TermSummaryV1::BYTE_LEN as u32),
            ("short length", valid, TermSummaryV1::BYTE_LEN as u32 - 1),
        ] {
            let mut state = VMState::new(0x1000);
            state.pc = 0x80;
            state
                .store_bytes(
                    &summary.to_le_bytes(),
                    REQUEST_PTR,
                    TermSummaryV1::BYTE_LEN as u32,
                )
                .unwrap();
            state.set_register(10, REQUEST_PTR);
            state.set_register(11, summary_len);
            state.set_register(12, 0);
            state.set_register(13, 0);

            assert_eq!(
                default_hcall_effect_fail_stop(&mut state).unwrap(),
                EcallOutcome::Continue,
                "{label}"
            );
            assert_eq!(state.get_register(10), HCALL_INVALID_ARGUMENT, "{label}");
            assert_eq!(state.get_register(11), 0, "{label}");
            assert_eq!(state.pc, 0x80, "{label}");
            assert_eq!(state.exit_code, None, "{label}");
            assert_eq!(state.guest_termination, None, "{label}");
            assert_eq!(state.kernel_fail_stop, None, "{label}");
            assert_eq!(state.termination, None, "{label}");
        }
    }

    /// `digest_capacity` below 32 is an ABI violation: report a status and leave
    /// the output buffer untouched.
    #[test]
    fn sha256_rejects_short_digest_capacity_without_writing_output() {
        let mut state = VMState::new(0x10_000);
        state.set_register(10, REQUEST_PTR);
        state.set_register(11, 0);
        state.set_register(12, RESPONSE_PTR);
        state.set_register(13, DIGEST_V1_LEN - 1);

        assert_eq!(
            default_hcall_sha256(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(state.get_register(10), HCALL_OUT_OF_BOUNDS);
        assert_eq!(state.get_register(11), 0);
        assert_eq!(state.load_word(RESPONSE_PTR).unwrap(), 0);
    }

    /// Empty messages are legal and still produce the 32-byte digest.
    #[test]
    fn sha256_hashes_the_empty_message() {
        let mut state = VMState::new(0x10_000);
        state.set_register(10, REQUEST_PTR);
        state.set_register(11, 0);
        state.set_register(12, RESPONSE_PTR);
        state.set_register(13, DIGEST_V1_LEN);
        state.set_register(17, syscall::HCALL_COMPUTE_SHA256);

        assert_eq!(
            EcallDispatcher::with_defaults()
                .dispatch(&mut state)
                .unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(state.get_register(10), HCALL_OK);
        assert_eq!(state.get_register(11), DIGEST_V1_LEN);
        // FIPS 180-4 digest of the empty string, first little-endian word.
        assert_eq!(state.load_word(RESPONSE_PTR).unwrap(), 0x42C4B0E3);
    }

    #[test]
    fn e04_registered_signature_entry_checks_both_verdicts_and_abi() {
        // Keep the E04 selector stable, but use independent RFC 8032 inputs.
        // The same wire contract now reaches real strict Ed25519 verification.
        fn request(key: &[u8], message: &[u8], signature: &[u8]) -> Vec<u8> {
            let mut bytes = AbiHeaderV1::v1(40).to_le_bytes().to_vec();
            for word in [
                40,
                u32::try_from(key.len()).unwrap(),
                u32::try_from(40 + key.len()).unwrap(),
                u32::try_from(message.len()).unwrap(),
                u32::try_from(40 + key.len() + message.len()).unwrap(),
                u32::try_from(signature.len()).unwrap(),
                0,
                0,
            ] {
                bytes.extend_from_slice(&word.to_le_bytes());
            }
            bytes.extend_from_slice(key);
            bytes.extend_from_slice(message);
            bytes.extend_from_slice(signature);
            bytes
        }
        let decode_hex = |value: &str| -> Vec<u8> {
            if value == "-" {
                return Vec::new();
            }
            value
                .as_bytes()
                .chunks_exact(2)
                .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect()
        };
        let vectors = include_str!("../../../host_call/test-vectors/ed25519-rfc8032.txt");
        let mut tested = 0;
        for line in vectors
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            let fields: Vec<_> = line.split_whitespace().collect();
            let key = decode_hex(fields[1]);
            let message = decode_hex(fields[2]);
            let signature = decode_hex(fields[3]);
            let mut dispatcher = EcallDispatcher::with_defaults();
            assert!(dispatcher.contains(syscall::HCALL_COMPUTE_ED25519_VERIFY));
            for variant in [
                "valid",
                "signature",
                "message",
                "key",
                "short-key",
                "long-key",
                "short-signature",
                "long-signature",
                "flags",
                "reserved",
                "version",
                "overflow",
                "out-of-request",
                "short-header",
                "short-output",
            ] {
                let mut bytes = request(&key, &message, &signature);
                let mut capacity = SIGNATURE_VERIFY_RESPONSE_V1_SIZE as u32;
                let mut status = HCALL_OK;
                match variant {
                    "valid" => {}
                    "signature" => *bytes.last_mut().unwrap() ^= 1,
                    "message" => {
                        let mut changed = message.clone();
                        changed.push(0);
                        bytes = request(&key, &changed, &signature);
                    }
                    "key" => bytes = request(&[2; 32], &message, &signature),
                    "short-key" => bytes = request(&key[..31], &message, &signature),
                    "long-key" => {
                        let mut changed = key.clone();
                        changed.push(0);
                        bytes = request(&changed, &message, &signature);
                    }
                    "short-signature" => bytes = request(&key, &message, &signature[..63]),
                    "long-signature" => {
                        let mut changed = signature.clone();
                        changed.push(0);
                        bytes = request(&key, &message, &changed);
                    }
                    "flags" => {
                        bytes[32] = 1;
                        status = HCALL_INVALID_ARGUMENT;
                    }
                    "reserved" => {
                        bytes[36] = 1;
                        status = HCALL_INVALID_ARGUMENT;
                    }
                    "version" => {
                        bytes[0..2].copy_from_slice(&2u16.to_le_bytes());
                        status = HCALL_VERSION_MISMATCH;
                    }
                    "overflow" => {
                        bytes[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
                        status = HCALL_INVALID_ARGUMENT;
                    }
                    "out-of-request" => {
                        let offset = u32::try_from(bytes.len() + 1).unwrap();
                        bytes[24..28].copy_from_slice(&offset.to_le_bytes());
                        status = HCALL_INVALID_ARGUMENT;
                    }
                    "short-header" => {
                        bytes.truncate(39);
                        status = HCALL_INVALID_ARGUMENT;
                    }
                    "short-output" => {
                        capacity -= 1;
                        status = HCALL_OUT_OF_BOUNDS;
                    }
                    _ => unreachable!(),
                }
                let mut state = VMState::new(0x10_000);
                state
                    .store_bytes(&bytes, REQUEST_PTR, u32::try_from(bytes.len()).unwrap())
                    .unwrap();
                state.store_bytes(&[0x55; 16], RESPONSE_PTR, 16).unwrap();
                for (reg, value) in [
                    (10, REQUEST_PTR),
                    (11, u32::try_from(bytes.len()).unwrap()),
                    (12, RESPONSE_PTR),
                    (13, capacity),
                    (17, syscall::HCALL_COMPUTE_ED25519_VERIFY),
                ] {
                    state.set_register(reg, value);
                }
                assert_eq!(
                    dispatcher.dispatch(&mut state).unwrap(),
                    EcallOutcome::Continue,
                    "{} / {variant}",
                    fields[0]
                );
                assert_eq!(state.get_register(10), status, "{} / {variant}", fields[0]);
                assert_eq!(
                    state.get_register(11),
                    if status == HCALL_OK { 16 } else { 0 }
                );
                let mut output = Vec::new();
                state.load_bytes(&mut output, RESPONSE_PTR, 16).unwrap();
                if status == HCALL_OK {
                    assert_eq!(
                        output,
                        SignatureVerifyResponseV1::new(variant == "valid").to_le_bytes()
                    );
                } else {
                    assert_eq!(
                        output,
                        vec![0x55; 16],
                        "failed requests must not publish a response"
                    );
                }
            }
            tested += 1;
        }
        assert_eq!(tested, 3);
    }

}

/// Suite 4 DomainLoad activation through the atomic CREATE transaction.
///
/// These cases check that the sealed load's read-only pages are shared between
/// slots, writable pages remain private, relocations use each slot base, and the
/// caller cannot replace the load's host-derived geometry or permissions.
#[cfg(test)]
pub(crate) mod map_image_tests {
    use super::*;
    use crate::core::domain_image::{
        ArtifactSpansV1, DomainArtifact, DomainImageCache, materialize_artifacts,
    };
    use crate::core::memory_view::{
        AccessKind, BackingResidency, MEMORY_PAGE_SIZE, MemoryBackendConfig, MemoryViewMetadata,
    };
    use txplane_abi::suite::stable_v1::core::{
        HCALL_CONFLICT, HCALL_INVALID_HANDLE, HCALL_PERMISSION_DENIED, ISA_PROFILE_RV32IM_V1,
        PAGE_R, PAGE_U, PAGE_W, PAGE_X, TXPLANE_ABI_V1,
    };
    use txplane_abi::suite::stable_v1::domain_image::{
        DOMAIN_IMAGE_FORMAT_V1, DOMAIN_IMAGE_MAGIC, DOMAIN_LAYOUT_VERSION_V1, DOMAIN_RELOC_BASE32,
        DomainImageHeaderV1, DomainImageSectionV1, DomainLayoutV1, DomainRelocV1,
        compute_domain_image_hash, section_kind, validate_domain_image_integrity,
    };
    use txplane_abi::suite::stable_v1::entry::GATE_CONTROL_PAGE_VA;
    use txplane_abi::suite::stable_v1::layout::{
        LayoutSizesV1, TXPLANE_SLOT_IMAGE_OFFSET, VaRangeV1, canonical_slot_regions_gk,
    };
    use txplane_abi::suite::stable_v1::memory::{
        MEMORY_LOCAL_SPAN_FLAG, MEMORY_LOCAL_VIEW_REF, MEMORY_TXN_REQUEST_V1_SIZE,
        MemberEnvelopeRegionV1, MemoryOpV1, MemoryTxnRequestV1, MemoryTxnResponseV3, opcode,
    };

    const REQUEST_PTR: u32 = 0x1000;
    const RESPONSE_PTR: u32 = 0x2000;
    const USER_ARENA: u32 = 0x0010_0000;
    const SLOT_SPAN: u32 = 0x0004_0000;
    const TEST_HEAP_BYTES: u32 =
        (txplane_abi::suite::stable_v1::trust_group::MEMBER_ENVELOPE_CAPACITY_V1
            + MEMORY_PAGE_SIZE
            - 1)
            & !(MEMORY_PAGE_SIZE - 1);

    const SINGLE_MEMBER_LOAD_HANDLE: u32 = 0x100;
    /// Byte the code section is filled with, so a shared page is recognisable.
    const CODE_FILL: u8 = 0x13;
    /// Offset inside the data template that a relocation rewrites.
    const RELOC_TARGET: u32 = 8;
    const RELOC_ADDEND: i32 = 0x24;

    fn slot_base(slot: u32) -> u32 {
        USER_ARENA + slot * SLOT_SPAN
    }

    /// A hand-encoded artifact: one code page, one data template, optionally one
    /// base relocation. Hand-encoded so these cases can state the relocation directly;
    /// the verifier's own translation from ELF is covered in `domain_image`.
    fn artifact(relocated: bool) -> DomainArtifact {
        artifact_with_data_size(relocated, 0x30)
    }

    fn artifact_with_data_size(relocated: bool, data_size: u32) -> DomainArtifact {
        let layout = DomainLayoutV1 {
            version: DOMAIN_LAYOUT_VERSION_V1,
            code_size: 0x40,
            rodata_size: 0,
            data_size,
            heap_size: TEST_HEAP_BYTES,
            stack_size: MEMORY_PAGE_SIZE,
        };
        let reloc = DomainRelocV1 {
            target_offset: RELOC_TARGET,
            reloc_type: DOMAIN_RELOC_BASE32,
            reserved: 0,
            addend: RELOC_ADDEND,
        };
        let mut sections = vec![
            DomainImageSectionV1 {
                kind: section_kind::CODE,
                flags: 0,
                file_offset: 0,
                file_size: layout.code_size,
                memory_size: layout.code_size,
                alignment: 4,
            },
            DomainImageSectionV1 {
                kind: section_kind::DATA_TEMPLATE,
                flags: 0,
                file_offset: 0,
                file_size: 0x30,
                memory_size: layout.data_size,
                alignment: 4,
            },
        ];
        if relocated {
            sections.push(DomainImageSectionV1 {
                kind: section_kind::RELOCATION_TABLE,
                flags: 0,
                file_offset: 0,
                file_size: DomainRelocV1::BYTE_LEN as u32,
                memory_size: DomainRelocV1::BYTE_LEN as u32,
                alignment: 4,
            });
        }

        let table_offset = DomainImageHeaderV1::BYTE_LEN as u32;
        let mut cursor = table_offset + (sections.len() * DomainImageSectionV1::BYTE_LEN) as u32;
        let mut payload = Vec::new();
        for section in &mut sections {
            section.file_offset = cursor;
            match section.kind {
                section_kind::CODE => {
                    payload.extend(0x13u32.to_le_bytes().repeat(15));
                    payload.extend(0x00008067u32.to_le_bytes());
                }
                section_kind::DATA_TEMPLATE => payload.extend(std::iter::repeat_n(0xDA, 0x30)),
                _ => payload.extend_from_slice(&reloc.to_le_bytes()),
            }
            cursor += section.file_size;
        }

        let header = DomainImageHeaderV1 {
            magic: DOMAIN_IMAGE_MAGIC,
            format_version: DOMAIN_IMAGE_FORMAT_V1,
            header_size: DomainImageHeaderV1::BYTE_LEN as u32,
            total_size: cursor,
            abi_version: TXPLANE_ABI_V1,
            isa_profile_id: ISA_PROFILE_RV32IM_V1,
            flags: 0,
            layout,
            domain_entry_offset: 4,
            section_table_offset: table_offset,
            section_count: sections.len() as u32,
            section_entry_size: DomainImageSectionV1::BYTE_LEN as u32,
            source_hash: [0; 32],
            image_hash: [0; 32],
        };
        let mut bytes = header.to_le_bytes().to_vec();
        for section in &sections {
            bytes.extend_from_slice(&section.to_le_bytes());
        }
        bytes.extend_from_slice(&payload);
        let digest =
            compute_domain_image_hash(&bytes).expect("hand-encoded artifact is well formed");
        bytes[DomainImageHeaderV1::IMAGE_HASH_OFFSET..DomainImageHeaderV1::IMAGE_HASH_OFFSET + 32]
            .copy_from_slice(&digest);
        let decoded = validate_domain_image_integrity(&bytes).expect("artifact has a valid digest");
        DomainArtifact {
            encoding: super::super::domain_image::ArtifactEncoding::DomainImageV1,
            bytes: bytes.into(),
            header: decoded,
            spans: ArtifactSpansV1::default(),
            page_templates: Default::default(),
            static_code: Default::default(),
        }
    }

    #[cfg(feature = "e07-lifetime-retain")]
    fn retained_pages(state: &VMState, slot: u32) -> Vec<(u32, Vec<u8>)> {
        state
            .memory_views
            .canonical_page_order(slot)
            .unwrap()
            .iter()
            .map(|p| {
                (
                    *p,
                    state
                        .memory
                        .read_bytes(*p * MEMORY_PAGE_SIZE, MEMORY_PAGE_SIZE as usize)
                        .unwrap(),
                )
            })
            .collect()
    }

    #[cfg(feature = "e07-lifetime-retain")]
    fn assert_retained_pages(state: &VMState, slot: u32, view: u32, old: &[(u32, Vec<u8>)]) {
        for (page, bytes) in old {
            assert_eq!(
                state
                    .memory
                    .read_bytes(*page * MEMORY_PAGE_SIZE, MEMORY_PAGE_SIZE as usize)
                    .unwrap(),
                *bytes
            );
            assert!(
                !state
                    .memory_views
                    .canonical_page_order(slot)
                    .unwrap()
                    .contains(page)
            );
            assert!(state.memory_views.write_permit(view, *page).is_err());
        }
    }

    fn evict_or_check_retained(state: &mut VMState, slot: u32) -> BackingResidency {
        #[cfg(not(feature = "e07-lifetime-retain"))]
        {
            state.memory_views.evict_retired_backing(slot).unwrap();
            BackingResidency::Evicted
        }
        #[cfg(feature = "e07-lifetime-retain")]
        {
            let before = format!("{:?}", state.memory_views);
            let pages = retained_pages(state, slot);
            assert_eq!(
                state.memory_views.evict_retired_backing(slot),
                Err(crate::core::memory_view::MemoryViewError::PermissionDenied)
            );
            assert_eq!(format!("{:?}", state.memory_views), before);
            assert_eq!(retained_pages(state, slot), pages);
            BackingResidency::Retired
        }
    }

    /// The same production MEMORY path checks nonzero data, zero-fill bss,
    /// heap/stack reset, stale View/write authority and the unchanged frozen
    /// billing write set. The deliberately clean sentinel detects accidental
    /// reconstruction of a page outside the dirty policy's selected set.
    #[test]
    fn e07_cleanup_reset_recipes_and_write_set_across_resident_and_store() {
        assert_e07_cleanup_reset_cases(0);
    }

    #[test]
    fn e07_cleanup_canonical_cold_and_resident_observations_match_pages() {
        assert_legacy_cleanup_observations();
    }

    fn assert_legacy_cleanup_observations() {
        use std::collections::BTreeSet;

        let (mut state, image, load) = state_with_artifact_geometry(
            artifact_with_data_size(true, 3 * MEMORY_PAGE_SIZE),
            if cfg!(feature = "e07-lifetime-retain") {
                0x80
            } else {
                0x40
            },
        );
        assert!(state.domain_images.resolve_load(load).is_none());
        assert!(state.domain_images.resolve_load_alias(load).is_some());
        let slot = 2;
        let base = slot_base(slot);
        let data = base + TXPLANE_SLOT_IMAGE_OFFSET + MEMORY_PAGE_SIZE;
        let bss = data + MEMORY_PAGE_SIZE;
        let clean = bss + MEMORY_PAGE_SIZE;
        let heap = data + 3 * MEMORY_PAGE_SIZE;
        let stack = base + SLOT_SPAN - MEMORY_PAGE_SIZE;
        let mut private_pages = BTreeSet::from([data, bss, clean, heap, stack]);
        private_pages.extend((heap..heap + TEST_HEAP_BYTES).step_by(MEMORY_PAGE_SIZE as usize));
        private_pages
            .extend((base..base + TXPLANE_SLOT_IMAGE_OFFSET).step_by(MEMORY_PAGE_SIZE as usize));
        let dirty_pages = BTreeSet::from([data, bss, heap, stack]);
        let mut view = None;
        for phase in 0..3 {
            if let Some(previous) = view {
                if phase == 1 {
                    state.store_word(clean, 0x1122_3344).unwrap();
                    state
                        .memory_views
                        .reset_dirty_for_owner(slot, &mut state.memory);
                    for address in &dirty_pages {
                        state.store_word(*address, 0xDEAD_BEEF).unwrap();
                    }
                    state.store_word(data + RELOC_TARGET, 0xBAD0_BAD0).unwrap();
                }
                let retire = MemoryTxnRequestV1::retire_backing(
                    1,
                    previous,
                    0,
                    MEMORY_TXN_REQUEST_V1_SIZE as u32,
                );
                assert_eq!(run_batch(&mut state, &retire.to_le_bytes()), HCALL_OK);
                assert!(state.memory_views.resolve_view(previous).is_none());
                if phase == 1 {
                    assert_eq!(state.memory_views.logical_dirty_page_count(slot), 4);
                } else {
                    assert_eq!(
                        evict_or_check_retained(&mut state, slot),
                        if cfg!(feature = "e07-lifetime-retain") {
                            BackingResidency::Retired
                        } else {
                            BackingResidency::Evicted
                        }
                    );
                }
            }
            #[cfg(feature = "e07-lifetime-retain")]
            let retained = if phase > 0 {
                retained_pages(&state, slot)
            } else {
                Vec::new()
            };
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            crate::e07_cleanup::reset();
            let ops: Vec<MemoryOpV1> = Vec::new();
            // CREATE consumes the admitted image; producers supply no code mappings.

            let request = MemoryTxnRequestV1::create_view_over(
                slot,
                load,
                ops.len() as u32,
                MEMORY_TXN_REQUEST_V1_SIZE as u32,
                phase != 0,
            );
            let mut request = request.to_le_bytes().to_vec();
            for op in ops {
                request.extend_from_slice(&op.to_le_bytes());
            }
            assert_eq!(run_batch(&mut state, &request), HCALL_OK);
            view = Some(batch_response(&mut state).0.created_view_id);
            #[cfg(feature = "e07-lifetime-retain")]
            assert_retained_pages(&state, slot, view.unwrap(), &retained);
            assert_eq!(state.load_word(data).unwrap(), 0xDADA_DADA);
            assert_eq!(
                state.load_word(data + RELOC_TARGET).unwrap(),
                (base + TXPLANE_SLOT_IMAGE_OFFSET).wrapping_add_signed(RELOC_ADDEND)
            );
            for address in [base, bss, heap, stack] {
                assert_eq!(state.load_word(address).unwrap(), 0);
            }
            assert_eq!(
                state.load_word(clean).unwrap(),
                if phase == 1
                    && !cfg!(feature = "e07-cleanup-full-private-pages")
                    && !cfg!(feature = "e07-lifetime-retain")
                {
                    0x1122_3344
                } else {
                    0
                }
            );
            assert_eq!(state.memory_views.logical_dirty_page_count(slot), 0);
            assert!(
                state
                    .memory_views
                    .dirty_backend_pages(slot, &state.memory)
                    .is_empty()
            );

            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            {
                let counts = crate::e07_cleanup::snapshot();
                let resident = phase == 1 && !cfg!(feature = "e07-lifetime-retain");
                let path = if resident { "resident" } else { "cold" };
                let selected = if resident && !cfg!(feature = "e07-cleanup-full-private-pages") {
                    &dirty_pages
                } else {
                    &private_pages
                };
                let row = &counts["paths"][path];
                assert_eq!(row["calls"], 1);
                assert_eq!(row["failed_calls"], 0);
                assert_eq!(row["dirty_pages"], if resident { 4 } else { 0 });
                assert_eq!(row["reset_eligible_pages"], private_pages.len());
                assert_eq!(row["reset_pages"], selected.len());
                assert_eq!(row["reset_bytes"], selected.len() * 4096);
                // Cold clones materialized template pages, including bss padding.
                // Producer-bound initialization and resident recovery read only
                // initialized bytes from the artifact.
                let clones_template = !resident;
                assert_eq!(
                    row["template_read_pages"],
                    if clones_template { 3 } else { 1 }
                );
                assert_eq!(
                    row["template_read_bytes"],
                    if clones_template { 3 * 4096 } else { 0x30 }
                );
                assert_eq!(row["copy_bytes"], row["template_read_bytes"]);
                assert_eq!(
                    row["zero_pages"],
                    if clones_template {
                        private_pages.len() - 3
                    } else {
                        selected.len()
                    }
                );
                assert!(row["restore_staging_ns"].as_u64().unwrap() > 0);
                #[cfg(feature = "e07-probe-trace")]
                {
                    let events = counts["events"].as_array().unwrap();
                    let pages = |operation: &str| {
                        events
                            .iter()
                            .filter(|event| event["operation"] == operation)
                            .map(|event| {
                                assert_eq!(event["path"], path);
                                assert_eq!(event["owner_slot"], slot);
                                assert_eq!(event["domain_load_handle"], load);
                                assert_eq!(event["restore_id"], 1);
                                event["virtual_address"].as_u64().unwrap() as u32
                            })
                            .collect::<BTreeSet<_>>()
                    };
                    assert_eq!(counts["dropped_events"], 0);
                    assert_eq!(pages("reset_recipe"), *selected);
                    assert_eq!(
                        pages("frozen_dirty"),
                        if resident {
                            dirty_pages.clone()
                        } else {
                            BTreeSet::new()
                        }
                    );
                }
            }
        }
        // Keep the clean build exercising the same page population too.
        assert_eq!(
            private_pages.len(),
            4 + ((TXPLANE_SLOT_IMAGE_OFFSET + TEST_HEAP_BYTES) / MEMORY_PAGE_SIZE) as usize
        );
    }

    #[test]
    fn e07_cleanup_store_restore_respects_prior_extent_operations() {
        for preceding_operation in [1, 2] {
            assert_e07_cleanup_reset_cases(preceding_operation);
        }
    }

    fn assert_e07_cleanup_reset_cases(preceding_operation: u8) {
        use crate::core::backing_store::HostBackingStore;
        use crate::core::domain_load::MemberPageClass;
        use crate::core::exit_status::VmExitClass;
        use crate::core::vm_state::TransactionTerminationV1;
        use std::sync::{Arc, Mutex};
        for cross_transaction in [false, true] {
            let store = Arc::new(Mutex::new(HostBackingStore::new()));
            let make = || {
                let (mut state, load) = cross_transaction_fixture_with_artifact(
                    artifact_with_data_size(true, 3 * MEMORY_PAGE_SIZE),
                );
                // Production uses sparse memory; the small legacy fixture uses
                // dense memory whose adopt operation intentionally copies boxes.
                let mut sparse =
                    crate::core::guest_memory::GuestMemory::new_sparse(state.memory.logical_len());
                for page in 0..state.memory.logical_len() as u32 / MEMORY_PAGE_SIZE {
                    sparse
                        .adopt_page(page, state.memory.copy_page(page))
                        .unwrap();
                }
                sparse.overwrite_dirty_words(state.memory.clone_dirty_words());
                state.memory = sparse;
                (state, load)
            };
            let (mut state, load) = make();
            state.set_host_backing_store(store.clone());
            let slot = 2;
            let (view, _) = activate_load(&mut state, load, slot);
            let plan = state.domain_images.resolve_load(load).unwrap();
            let member = &plan.directory().members[0];
            let base = slot_base(slot) + member.member_base_offset;
            let addresses = member
                .pages
                .iter()
                .filter(|page| page.class.is_slot_private())
                .map(|page| (base + page.member_page_offset, page.class))
                .collect::<Vec<_>>();
            let private_page_count = 4 + (TEST_HEAP_BYTES / MEMORY_PAGE_SIZE) as usize;
            assert_eq!(addresses.len(), private_page_count);
            let data = addresses
                .iter()
                .find(|(_, class)| *class == MemberPageClass::Data)
                .unwrap()
                .0;
            let bss = addresses
                .iter()
                .filter(|(_, class)| *class == MemberPageClass::Bss)
                .map(|(address, _)| *address)
                .collect::<Vec<_>>();
            assert_eq!(bss.len(), 2);
            let heap = addresses
                .iter()
                .find(|(_, class)| *class == MemberPageClass::Heap)
                .unwrap()
                .0;
            let stack = addresses
                .iter()
                .find(|(_, class)| *class == MemberPageClass::Stack)
                .unwrap()
                .0;
            let baseline_data = state.load_word(data).unwrap();
            assert_eq!(baseline_data, 0xDADA_DADA);
            let relocated = state.load_word(data + RELOC_TARGET).unwrap();
            assert_ne!(relocated, 0);
            let clean = bss[1];
            state.store_word(clean, 0x1122_3344).unwrap();
            state
                .memory_views
                .reset_dirty_for_owner(slot, &mut state.memory);
            let permit = state
                .memory_views
                .write_permit(view, backend_page_of(&state, data))
                .unwrap();
            for address in [data, bss[0], heap, stack] {
                state.store_word(address, 0xDEAD_BEEF).unwrap();
            }
            state.store_word(data + RELOC_TARGET, 0xBAD0_BAD0).unwrap();
            assert_eq!(
                state
                    .memory_views
                    .dirty_backend_pages(slot, &state.memory)
                    .len(),
                4
            );
            let retire =
                MemoryTxnRequestV1::retire_backing(1, view, 0, MEMORY_TXN_REQUEST_V1_SIZE as u32);
            assert_eq!(run_batch(&mut state, &retire.to_le_bytes()), HCALL_OK);
            assert_eq!(state.memory_views.logical_dirty_page_count(slot), 4);
            assert!(state.memory_views.validate_write_permit(&permit).is_err());
            assert!(state.memory_views.resolve_view(view).is_none());
            let snapshot = state
                .memory_views
                .retired_backing_store_snapshot(slot)
                .unwrap();
            assert_eq!(
                snapshot
                    .frozen_by_member
                    .iter()
                    .map(|(_, pages)| pages.len())
                    .sum::<usize>(),
                4
            );
            let mut clean_pointer = None;
            let mut restored_load = load;
            if cross_transaction {
                state.termination = Some(TransactionTerminationV1 {
                    class: VmExitClass::Completed,
                    cause: 0,
                    status: 0,
                    material_bytes: 0,
                    receipt: [0; 32],
                    gas_spent: 1,
                    reclaim_permitted: false,
                });
                state.reclaim().unwrap();
                let stored = store.lock().unwrap();
                let id = stored
                    .lookup_retired_by_key(snapshot.domain_load_key)
                    .unwrap();
                let clean_index = addresses
                    .iter()
                    .position(|(address, _)| *address == clean)
                    .unwrap() as u32;
                let handle = stored.page_handle(id, clean_index).unwrap();
                clean_pointer = Some(stored.read_page(handle).unwrap().as_ptr() as usize);
                drop(stored);
                let (mut fresh, fresh_load) = make();
                fresh.set_host_backing_store(store.clone());
                state = fresh;
                restored_load = fresh_load;
            }
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            crate::e07_cleanup::reset();
            let preceding = if cross_transaction && preceding_operation != 0 {
                let first = if preceding_operation == 1 {
                    MemoryOpV1::alloc_zero(5)
                } else {
                    let image = state
                        .domain_images
                        .resolve_load_image_handle(restored_load, 0)
                        .unwrap();
                    let code = state.domain_images.resolve(image).unwrap().spans.code;
                    MemoryOpV1::clone_span(code, 0, 1)
                };
                vec![first, MemoryOpV1::drop_span(MEMORY_LOCAL_SPAN_FLAG)]
            } else {
                Vec::new()
            };
            #[cfg(feature = "e07-lifetime-retain")]
            let retained = if !cross_transaction {
                retained_pages(&state, slot)
            } else {
                Vec::new()
            };
            let restore = MemoryTxnRequestV1::create_view_over(
                slot,
                restored_load,
                preceding.len() as u32,
                MEMORY_TXN_REQUEST_V1_SIZE as u32,
                true,
            );
            let mut request = restore.to_le_bytes().to_vec();
            for op in &preceding {
                request.extend_from_slice(&op.to_le_bytes());
            }
            assert_eq!(run_batch(&mut state, &request), HCALL_OK);
            #[cfg(feature = "e07-lifetime-retain")]
            {
                let restored_view = batch_response(&mut state).0.created_view_id;
                assert_retained_pages(&state, slot, restored_view, &retained);
            }
            assert_eq!(state.load_word(data).unwrap(), baseline_data);
            assert_eq!(state.load_word(data + RELOC_TARGET).unwrap(), relocated);
            for address in [bss[0], heap, stack] {
                assert_eq!(state.load_word(address).unwrap(), 0);
            }
            assert_eq!(
                state.load_word(clean).unwrap(),
                if cfg!(feature = "e07-cleanup-full-private-pages")
                    || (cfg!(feature = "e07-lifetime-retain") && !cross_transaction)
                {
                    0
                } else {
                    0x1122_3344
                }
            );
            assert_eq!(state.memory_views.logical_dirty_page_count(slot), 0);
            assert!(
                state
                    .memory_views
                    .dirty_backend_pages(slot, &state.memory)
                    .is_empty()
            );
            if !cross_transaction {
                assert!(state.memory_views.resolve_view(view).is_none());
                assert!(state.memory_views.validate_write_permit(&permit).is_err());
                assert!(
                    state
                        .memory_views
                        .validate_user_range(view, data, 4, AccessKind::Write)
                        .is_err()
                );
            }
            if let Some(pointer) = clean_pointer {
                let backend = backend_page_of(&state, clean);
                let page = state.memory.release_page(backend).unwrap();
                assert_eq!(
                    page.as_ptr() as usize,
                    pointer,
                    "both policies preserve store page ownership"
                );
                state.memory.adopt_page(backend, page).unwrap();
            }
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            {
                let counts = crate::e07_cleanup::snapshot();
                let cold = cfg!(feature = "e07-lifetime-retain") && !cross_transaction;
                let path = if cold {
                    "cold"
                } else if cross_transaction {
                    "store"
                } else {
                    "resident"
                };
                let row = &counts["paths"][path];
                let expected = if cfg!(feature = "e07-cleanup-full-private-pages") || cold {
                    private_page_count
                } else {
                    4
                };
                assert_eq!(row["calls"], 1);
                assert_eq!(row["dirty_pages"], if cold { 0 } else { 4 });
                assert_eq!(row["reset_eligible_pages"], private_page_count);
                assert_eq!(row["reset_pages"], expected);
                assert_eq!(row["template_read_pages"], 1);
                assert_eq!(row["template_read_bytes"], 0x30);
                assert_eq!(row["reset_bytes"], expected * 4096);
                #[cfg(feature = "e07-probe-trace")]
                {
                    use std::collections::BTreeSet;
                    let events = counts["events"].as_array().unwrap();
                    let pages = |operation: &str| {
                        events
                            .iter()
                            .filter(|event| event["operation"] == operation)
                            .map(|event| {
                                assert_eq!(event["owner_slot"], slot);
                                assert_eq!(event["restore_id"], 1);
                                event["virtual_address"].as_u64().unwrap() as u32
                            })
                            .collect::<BTreeSet<_>>()
                    };
                    assert_eq!(counts["dropped_events"], 0);
                    assert_eq!(
                        pages("frozen_dirty"),
                        if cold {
                            BTreeSet::new()
                        } else {
                            BTreeSet::from([data, bss[0], heap, stack])
                        }
                    );
                    let expected_reset = if cfg!(feature = "e07-cleanup-full-private-pages") || cold
                    {
                        addresses.iter().map(|(address, _)| *address).collect()
                    } else {
                        pages("frozen_dirty")
                    };
                    assert_eq!(pages("reset_recipe"), expected_reset);
                }
                if cross_transaction && preceding_operation == 0 {
                    assert_eq!(row["clean_adopted_pages"], private_page_count - expected);
                    assert_eq!(row["pending_copy_bytes"].as_u64().unwrap_or(0), 0);
                    assert_eq!(row["pending_zero_bytes"].as_u64().unwrap_or(0), 0);
                    assert!(
                        row["pending_literal_bytes"].as_u64().unwrap_or(0)
                            < u64::from(MEMORY_PAGE_SIZE)
                    );
                }
            }
        }
    }

    #[test]
    fn e07_cleanup_store_bad_cardinality_is_atomic() {
        use crate::core::backing_store::{BackingState, HostBackingStore};
        use std::sync::{Arc, Mutex};
        let (mut state, load) = cross_transaction_fixture_with_artifact(artifact_with_data_size(
            false,
            3 * MEMORY_PAGE_SIZE,
        ));
        let key = state
            .domain_images
            .resolve_load(load)
            .unwrap()
            .key()
            .to_bytes();
        let store = Arc::new(Mutex::new(HostBackingStore::new()));
        let id = {
            let mut store = store.lock().unwrap();
            // The fixture's data/BSS/stack plus all configured heap pages must
            // fit; deliberately publish a smaller store directory.
            let id = store.publish(key, 1, 4).unwrap();
            store.retire(id, &[]).unwrap();
            id
        };
        state.set_host_backing_store(store.clone());
        let tables_before = format!("{:?}", state.memory_views);
        let restore = MemoryTxnRequestV1::create_view_over(
            2,
            load,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
            true,
        );
        assert_ne!(run_batch(&mut state, &restore.to_le_bytes()), HCALL_OK);
        assert_eq!(format!("{:?}", state.memory_views), tables_before);
        assert_eq!(
            store.lock().unwrap().state(id),
            Some(BackingState::Quarantined)
        );
        assert!(store.lock().unwrap().lookup_retired_by_key(key).is_none());
        // A quarantined failed restore must not poison the following cold load.
        let (_, _) = activate_load(&mut state, load, 2);
        let plan = state.domain_images.resolve_load(load).unwrap();
        let member = &plan.directory().members[0];
        for page in &member.pages {
            if page.class == crate::core::domain_load::MemberPageClass::Heap {
                assert_eq!(
                    state
                        .load_word(
                            slot_base(2) + member.member_base_offset + page.member_page_offset
                        )
                        .unwrap(),
                    0
                );
            }
        }
    }

    /// A kernel-mode state with one materialized image and a distinct Suite 4
    /// transaction-local load capability naming that image.
    pub(super) fn state_with_image(relocated: bool) -> (VMState, u32, u32) {
        state_with_artifact(artifact(relocated))
    }

    fn state_with_artifact(artifact: DomainArtifact) -> (VMState, u32, u32) {
        state_with_artifact_geometry(artifact, 0x40)
    }

    fn state_with_artifact_geometry(artifact: DomainArtifact, pages: u32) -> (VMState, u32, u32) {
        let mut state = VMState::new(pages as usize * MEMORY_PAGE_SIZE as usize);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: pages,
            alloc_base_page: 8,
            alloc_limit_page: pages,
            user_arena_base: USER_ARENA,
            slot_span: SLOT_SPAN,
            max_slots: 4,
        });
        crate::core::memory_view::bootstrap_identity_pages(
            &mut state.memory_views,
            REQUEST_PTR,
            2,
            PAGE_R | PAGE_W,
            None,
        )
        .unwrap();
        state.memory_views.mark_kernel_only(REQUEST_PTR, 2).unwrap();
        // A real TxPlane boot always binds the interpreter-owned, GK-read-only
        // control page before any MEMORY batch. Keep this isolated fixture at
        // the same boundary so atomic SlotUserViews publication is exercised.
        let control_span = state.memory_views.adopt_backend_span(3, 1).unwrap();
        state
            .memory_views
            .bind_global(GATE_CONTROL_PAGE_VA, 1, control_span, 0, PAGE_R)
            .unwrap();
        state
            .memory_views
            .mark_kernel_only(GATE_CONTROL_PAGE_VA, 1)
            .unwrap();
        state
            .memory_views
            .create_view(MemoryViewMetadata::kernel_boot())
            .unwrap();
        state.install_private_state(crate::core::call_gate::VmPrivateStateV1::new(0, 1));

        let mut cache = DomainImageCache::new();
        let handle = cache.insert(0, artifact).unwrap();
        materialize_artifacts(&mut cache, &mut state).expect("artifact pages");
        cache
            .register_load_alias(
                SINGLE_MEMBER_LOAD_HANDLE,
                handle,
                0,
                TXPLANE_SLOT_IMAGE_OFFSET,
            )
            .expect("single-member Suite 4 load alias");
        state.domain_images = cache;
        (state, handle, SINGLE_MEMBER_LOAD_HANDLE)
    }

    /// DROP uses the frozen single-op request and response buffers.
    fn run_single_op(state: &mut VMState, op: &MemoryOpV1) -> u32 {
        assert_eq!(op.opcode, opcode::MEM_DROP_SPAN);
        let request = MemorySingleRequestV1::new(*op);
        state
            .store_bytes(
                &request.to_le_bytes(),
                REQUEST_PTR,
                MemorySingleRequestV1::BYTE_LEN,
            )
            .unwrap();
        state.set_register(10, REQUEST_PTR);
        state.set_register(11, MemorySingleRequestV1::BYTE_LEN);
        state.set_register(12, RESPONSE_PTR);
        state.set_register(13, MemorySingleResponseV1::BYTE_LEN);
        assert_eq!(
            default_hcall_memory_single(state, syscall::HCALL_MEMORY_DROP_SPAN).unwrap(),
            EcallOutcome::Continue
        );
        state.get_register(10)
    }

    fn run_batch(state: &mut VMState, request: &[u8]) -> u32 {
        state
            .store_bytes(request, REQUEST_PTR, request.len() as u32)
            .unwrap();
        state.set_register(10, REQUEST_PTR);
        state.set_register(11, request.len() as u32);
        state.set_register(12, RESPONSE_PTR);
        state.set_register(13, 0x100);
        assert_eq!(
            default_hcall_memory_batch(state).unwrap(),
            EcallOutcome::Continue
        );
        state.get_register(10)
    }

    fn batch_response(state: &mut VMState) -> (MemoryTxnResponseV3, Vec<u8>) {
        let output_len = state.get_register(11);
        let mut bytes = Vec::new();
        state
            .load_bytes(&mut bytes, RESPONSE_PTR, output_len)
            .unwrap();
        let response = MemoryTxnResponseV3::from_le_bytes(&bytes).unwrap();
        assert!(response.validate(output_len));
        (response, bytes)
    }

    /// Exercise the frozen Suite 4 CREATE wire and validate the host-authored
    /// member-envelope row before returning the new view.
    fn activate_load(
        state: &mut VMState,
        domain_load_handle: u32,
        slot: u32,
    ) -> (u32, MemberEnvelopeRegionV1) {
        let request = MemoryTxnRequestV1::create_view(
            slot,
            domain_load_handle,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
        );
        assert_eq!(run_batch(state, &request.to_le_bytes()), HCALL_OK);
        let (response, bytes) = batch_response(state);
        let view = response.created_view_id;
        let generation = state
            .memory_views
            .resolve_view(view)
            .expect("published Suite 4 view")
            .execution_epoch as u32;
        let regions = response
            .decode_member_regions_for_members(&bytes, &[0], generation)
            .expect("one authoritative member-envelope row")
            .collect::<Vec<_>>();
        assert_eq!(regions.len(), 1);
        (view, regions[0])
    }

    fn backend_page_of(state: &VMState, va: u32) -> u32 {
        state
            .memory_views
            .kernel_backend_address(va, 4)
            .expect("bound")[0]
            .0
            / MEMORY_PAGE_SIZE
    }

    /// One Suite 4 CREATE lays out all regions with W^X per page, projects them
    /// into the new slot view, and reports the member's writable envelope.
    #[test]
    fn one_create_transaction_installs_the_whole_domain() {
        let (mut state, _, domain_load_handle) = state_with_image(false);
        let (view, envelope) = activate_load(&mut state, domain_load_handle, 0);

        let image_base = slot_base(0) + TXPLANE_SLOT_IMAGE_OFFSET;
        let code = image_base;
        let data = image_base + MEMORY_PAGE_SIZE;
        let heap = data + MEMORY_PAGE_SIZE;
        let stack = slot_base(0) + SLOT_SPAN - MEMORY_PAGE_SIZE;

        assert_eq!(envelope.member_index, 0);
        assert_eq!(envelope.envelope_base, heap);
        assert!(envelope.contains(heap, 4));
        assert_eq!(
            state.get_register(11),
            MemoryTxnResponseV3::BYTE_LEN + MemberEnvelopeRegionV1::BYTE_LEN as u32
        );
        for (va, kind, allowed) in [
            (code, AccessKind::Execute, true),
            (code, AccessKind::Write, false),
            (data, AccessKind::Write, true),
            (data, AccessKind::Execute, false),
            (heap, AccessKind::Write, true),
            (stack, AccessKind::Write, true),
            (stack, AccessKind::Execute, false),
        ] {
            assert_eq!(
                state
                    .memory_views
                    .validate_user_range(view, va, 4, kind)
                    .is_ok(),
                allowed,
                "0x{va:08X} {kind:?}"
            );
        }
        // The stack window is recorded on the view, which is where the kernel and
        // the interpreter's SP check both read it.
        let metadata = state.memory_views.resolve_view(view).unwrap();
        assert_eq!(metadata.stack_base, stack);
        assert_eq!(metadata.stack_top, stack + MEMORY_PAGE_SIZE);
        // The code content came from the artifact.
        assert_eq!(
            state
                .memory
                .load_byte(backend_page_of(&state, code) * MEMORY_PAGE_SIZE)
                .unwrap(),
            CODE_FILL
        );
    }

    /// Shared source-verified, two-member DomainLoad fixture for MEMORY atomicity tests.
    pub(crate) fn multi_member_load_fixture() -> (
        VMState,
        u32,
        txplane_abi::support::domain_load_key::CanonicalDomainLoadPlanV1,
        txplane_abi::suite::stable_v1::layout::CanonicalSlotRegionsV1,
        [u32; 2],
    ) {
        use crate::core::domain_image::{DomainLoadMemberPlan, DomainLoadPlan};
        use txplane_abi::support::domain_load_key::{
            CanonicalAddressProfileV1, CanonicalDomainLoadMemberV1, CanonicalDomainLoadPlanV1,
            domain_load_key_v1,
        };

        let (mut state, first_image, _) = state_with_image(false);
        let artifact = state.domain_images.resolve(first_image).unwrap().clone();
        let layout = artifact.header.layout;
        let second_image = state.domain_images.insert(1, artifact).unwrap();
        crate::core::domain_image::materialize_registered_artifacts(&mut state).unwrap();

        let import_counts = [1, 0];
        let layouts = [layout, layout];
        let regions = txplane_abi::suite::stable_v1::layout::canonical_slot_regions(
            0,
            layout.slot_footprint(),
            &txplane_abi::suite::stable_v1::layout::LayoutSizesV1 {
                code_size: layout.code_size,
                rodata_size: layout.rodata_size,
                data_size: layout.data_size,
                heap_size: layout.heap_size,
                stack_size: layout.stack_size,
            },
        )
        .unwrap();
        let runtime_data_offset = regions.data.base + 16;
        let placements = (0..2)
            .map(|member_index| {
                txplane_abi::suite::stable_v1::trust_group::member_placement(
                    &import_counts,
                    &layouts,
                    SLOT_SPAN,
                    member_index,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let image_hash = state
            .domain_images
            .resolve(first_image)
            .unwrap()
            .header
            .image_hash;
        let canonical_members = (0..2)
            .map(|member_index| CanonicalDomainLoadMemberV1 {
                member_index,
                package_id: 10,
                unit_index: member_index,
                contract_artifact_id: 20 + u64::from(member_index),
                code_artifact_id: 20 + u64::from(member_index),
                domain_image_hash: image_hash,
                layout,
                runtime_data_offset,
                group_import_count: import_counts[member_index as usize],
                group_exports: if member_index == 1 {
                    vec![
                        txplane_abi::suite::stable_v1::trust_group::MemberGroupExportV1 {
                            group_export_id: 0,
                            group_entry_offset: 4,
                        },
                    ]
                } else {
                    Vec::new()
                },
                member_base_offset: placements[member_index as usize].member_base_offset,
                initial_sp_offset: placements[member_index as usize].initial_sp_offset,
            })
            .collect::<Vec<_>>();
        let profile = txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1;
        let link_span =
            txplane_abi::suite::stable_v1::trust_group::link_span(&import_counts).unwrap();
        let domain_span = txplane_abi::suite::stable_v1::trust_group::domain_end_offset(
            &import_counts,
            &layouts,
            SLOT_SPAN,
        )
        .unwrap();
        let link_bindings = vec![txplane_abi::suite::stable_v1::trust_group::LinkBindingV1 {
            caller_member_index: 0,
            import_id: 0,
            callee_member_index: 1,
            group_export_id: 0,
        }];
        let canonical = CanonicalDomainLoadPlanV1 {
            suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
            address_profile: CanonicalAddressProfileV1 {
                version: profile.version,
                user_arena_base: profile.user_arena_base,
                slot_span: profile.slot_span,
                object_arena_base: profile.object_arena_base,
                kernel_base: profile.kernel_base,
            },
            domain_image_abi_version: txplane_abi::suite::stable_v1::DESCRIPTOR.domain_image,
            memory_abi_version: txplane_abi::suite::stable_v1::MEMORY_VERSION,
            trust_group_abi_version: txplane_abi::suite::stable_v1::TRUST_GROUP_VERSION,
            domain_binding_id: 30,
            members: canonical_members.clone(),
            load_member_set: vec![0, 1],
            link_bindings: link_bindings.clone(),
            link_span,
            domain_span,
        };
        let domain_load_handle = 7;
        state
            .domain_images
            .register_load_plan(
                DomainLoadPlan {
                    domain_id: 2,
                    domain_load_handle,
                    domain_load_key: domain_load_key_v1(&canonical).unwrap().to_bytes(),
                    domain_binding_id: canonical.domain_binding_id,
                    members: canonical_members
                        .iter()
                        .enumerate()
                        .map(|(index, member)| DomainLoadMemberPlan {
                            member_index: member.member_index,
                            image_handle: [first_image, second_image][index],
                            package_id: member.package_id,
                            unit_index: member.unit_index,
                            contract_artifact_id: member.contract_artifact_id,
                            code_artifact_id: member.code_artifact_id,
                            domain_image_hash: member.domain_image_hash,
                            layout: member.layout,
                            runtime_data_offset: member.runtime_data_offset,
                            group_import_count: member.group_import_count,
                            group_exports: member.group_exports.clone(),
                            member_base_offset: member.member_base_offset,
                            initial_sp_offset: member.initial_sp_offset,
                        })
                        .collect(),
                    link_bindings,
                    load_member_set: vec![0, 1],
                    link_span,
                    domain_span,
                },
                SLOT_SPAN,
            )
            .unwrap();

        (state, domain_load_handle, canonical, regions, import_counts)
    }

    #[cfg(feature = "e07-lifetime")]
    pub(crate) fn g5_p2_replacement_load(
        state: &mut VMState,
        load: u32,
        mut canonical: txplane_abi::support::domain_load_key::CanonicalDomainLoadPlanV1,
    ) -> u32 {
        use crate::core::domain_image::{DomainLoadMemberPlan, DomainLoadPlan};
        canonical.domain_binding_id += 1;
        let key = txplane_abi::support::domain_load_key::domain_load_key_v1(&canonical)
            .unwrap()
            .to_bytes();
        assert_ne!(
            key,
            state
                .domain_images
                .resolve_load(load)
                .unwrap()
                .key()
                .to_bytes()
        );
        let replacement = DomainLoadPlan {
            domain_id: state.domain_images.resolve_load(load).unwrap().domain_id() + 1,
            domain_load_handle: load + 1,
            domain_load_key: key,
            domain_binding_id: canonical.domain_binding_id,
            members: canonical
                .members
                .iter()
                .map(|m| DomainLoadMemberPlan {
                    member_index: m.member_index,
                    image_handle: state
                        .domain_images
                        .resolve_load_image_handle(load, m.member_index)
                        .unwrap(),
                    package_id: m.package_id,
                    unit_index: m.unit_index,
                    contract_artifact_id: m.contract_artifact_id,
                    code_artifact_id: m.code_artifact_id,
                    domain_image_hash: m.domain_image_hash,
                    layout: m.layout,
                    runtime_data_offset: m.runtime_data_offset,
                    group_import_count: m.group_import_count,
                    group_exports: m.group_exports.clone(),
                    member_base_offset: m.member_base_offset,
                    initial_sp_offset: m.initial_sp_offset,
                })
                .collect(),
            link_bindings: canonical.link_bindings,
            load_member_set: canonical.load_member_set,
            link_span: canonical.link_span,
            domain_span: canonical.domain_span,
        };
        state
            .domain_images
            .register_load_plan(replacement, state.memory_views.slot_span())
            .unwrap();
        load + 1
    }

    #[test]
    fn suite4_cold_activation_still_eagerly_installs_the_frozen_member_set() {
        let (mut state, domain_load_handle, canonical, regions, import_counts) =
            multi_member_load_fixture();
        let slot = 2;
        let request = MemoryTxnRequestV1::create_view(
            slot,
            domain_load_handle,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
        );
        assert_eq!(run_batch(&mut state, &request.to_le_bytes()), HCALL_OK);
        let (response, response_bytes) = batch_response(&mut state);
        let view = response.created_view_id;
        let generation = state
            .memory_views
            .resolve_view(view)
            .unwrap()
            .execution_epoch as u32;
        assert_eq!(
            response
                .decode_member_regions_for_members(&response_bytes, &[0, 1], generation)
                .unwrap()
                .count(),
            2
        );
        for member in &canonical.members {
            let member_base = slot_base(slot) + member.member_base_offset;
            let code = member_base + regions.code.base;
            let data = member_base + regions.data.base;
            assert!(
                state
                    .memory_views
                    .validate_user_range(view, code, 4, AccessKind::Execute)
                    .is_ok(),
                "member {} code was not eagerly mapped",
                member.member_index
            );
            assert_eq!(
                state
                    .memory_views
                    .global_binding(data)
                    .unwrap()
                    .private_owner,
                Some(slot),
                "member {} data lacks slot-private ownership",
                member.member_index
            );
            assert_eq!(
                state
                    .load_word(member_base + member.runtime_data_offset)
                    .unwrap(),
                slot_base(slot)
                    + txplane_abi::suite::stable_v1::trust_group::GROUP_LINK_TABLE_OFFSET
            );
            assert_eq!(
                state
                    .load_word(member_base + member.runtime_data_offset + 4)
                    .unwrap(),
                txplane_abi::suite::stable_v1::trust_group::first_link(
                    &import_counts,
                    member.member_index,
                )
                .unwrap()
            );
            assert_eq!(
                state
                    .load_word(member_base + member.runtime_data_offset + 8)
                    .unwrap(),
                slot_base(slot) + member.initial_sp_offset
            );
        }
        let link_address =
            slot_base(slot) + txplane_abi::suite::stable_v1::trust_group::GROUP_LINK_TABLE_OFFSET;
        let callee = &canonical.members[1];
        assert_eq!(
            state.load_word(link_address).unwrap(),
            slot_base(slot) + callee.member_base_offset + 4
        );
        assert_eq!(
            state.load_word(link_address + 4).unwrap(),
            slot_base(slot) + callee.member_base_offset + callee.runtime_data_offset + 8
        );

        let clean_heap =
            slot_base(slot) + canonical.members[0].member_base_offset + regions.heap.base;
        let clean_heap_backend = state
            .memory_views
            .global_binding(clean_heap)
            .unwrap()
            .backend_page;
        state.store_word(clean_heap, 0x1122_3344).unwrap();
        state
            .memory_views
            .reset_dirty_for_owner(slot, &mut state.memory);
        assert_eq!(state.load_word(clean_heap).unwrap(), 0x1122_3344);
        for member in &canonical.members {
            let runtime = slot_base(slot) + member.member_base_offset + member.runtime_data_offset;
            state.store_word(runtime, 0xDEAD_BEEF).unwrap();
        }
        let mut retire =
            MemoryTransaction::begin_with_images(&state.memory_views, &state.domain_images);
        host_call::memory::MemoryTransactionOps::retire_backing(&mut retire, view).unwrap();
        retire
            .commit(&mut state.memory_views, &mut state.memory)
            .unwrap();
        let retired = state
            .memory_views
            .backing_probe(slot, &state.memory)
            .unwrap();
        assert_eq!(retired.residency, BackingResidency::Retired);
        assert_eq!(
            retired
                .frozen_dirty_pages_by_member
                .iter()
                .map(Vec::len)
                .sum::<usize>(),
            2
        );
        assert!(
            retired
                .frozen_dirty_pages_by_member
                .iter()
                .all(|pages| !pages.contains(&clean_heap_backend))
        );
        #[cfg(feature = "e07-lifetime-retain")]
        let retained = retained_pages(&state, slot);
        let restore = MemoryTxnRequestV1::create_view_over(
            slot,
            domain_load_handle,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
            true,
        );
        assert_eq!(run_batch(&mut state, &restore.to_le_bytes()), HCALL_OK);
        let (response, response_bytes) = batch_response(&mut state);
        let restored_view = response.created_view_id;
        #[cfg(feature = "e07-lifetime-retain")]
        assert_retained_pages(&state, slot, restored_view, &retained);
        let generation = state
            .memory_views
            .resolve_view(restored_view)
            .unwrap()
            .execution_epoch as u32;
        assert_eq!(
            response
                .decode_member_regions_for_members(&response_bytes, &[0, 1], generation)
                .unwrap()
                .count(),
            2
        );
        assert!(restored_view > view);
        for member in &canonical.members {
            let runtime = slot_base(slot) + member.member_base_offset + member.runtime_data_offset;
            assert_eq!(
                state.load_word(runtime).unwrap(),
                slot_base(slot)
                    + txplane_abi::suite::stable_v1::trust_group::GROUP_LINK_TABLE_OFFSET,
                "member {} dirty runtime page was not rebuilt from its recipe",
                member.member_index
            );
        }
        assert_eq!(
            state.load_word(clean_heap).unwrap(),
            if cfg!(feature = "e07-cleanup-full-private-pages")
                || cfg!(feature = "e07-lifetime-retain")
            {
                0
            } else {
                0x1122_3344
            },
            "resident restore must obey its compiled restoration scope"
        );
    }

    /// A releasing slot must not be able to drop the artifact's shared pages.
    ///
    /// `DROP_SPAN` only refuses a span that is still bound. Once a slot unbinds its
    /// own code VA the artifact's span looks unused — so without host retention, a
    /// slot release would take down the pages every later activation of that domain
    /// still needs.
    #[test]
    fn a_slot_cannot_drop_the_artifacts_shared_pages() {
        let (mut state, _, domain_load_handle) = state_with_image(false);
        let (view, _) = activate_load(&mut state, domain_load_handle, 0);

        let image_base = slot_base(0) + TXPLANE_SLOT_IMAGE_OFFSET;
        let code_span = state
            .memory_views
            .global_binding(image_base)
            .expect("the code VA is bound")
            .span;
        // The slot's own private data span is droppable; the shared code span is not.
        let data_span = state
            .memory_views
            .global_binding(image_base + MEMORY_PAGE_SIZE)
            .expect("the data VA is bound")
            .span;
        assert_ne!(code_span, data_span);

        let drop_op = |span: u32| MemoryOpV1 {
            opcode: opcode::MEM_DROP_SPAN,
            perm: 0,
            view_ref: 0,
            va: 0,
            page_count: 0,
            span_ref: span,
            span_page_offset: 0,
            flags: 0,
        };

        // Unbind first, so "still bound" is no longer what refuses the drop.
        for va in [image_base, image_base + MEMORY_PAGE_SIZE] {
            state.memory_views.clear_view_perm(view, va, 1).unwrap();
            state.memory_views.unbind_global(va, 1).unwrap();
        }
        assert_eq!(
            run_single_op(&mut state, &drop_op(code_span)),
            HCALL_CONFLICT,
            "the artifact's shared span must survive a slot release"
        );
        assert_eq!(
            run_single_op(&mut state, &drop_op(data_span)),
            HCALL_OK,
            "the slot's own private span is its to drop"
        );
    }

    /// §4.1 step 5: read-only pages are shared between slots, writable ones are not.
    #[test]
    fn two_slots_share_the_code_page_and_own_their_data() {
        let (mut state, image, domain_load_handle) = state_with_image(false);
        activate_load(&mut state, domain_load_handle, 0);
        activate_load(&mut state, domain_load_handle, 1);

        let code_of = |slot: u32| slot_base(slot) + TXPLANE_SLOT_IMAGE_OFFSET;
        let data_of = |slot: u32| code_of(slot) + MEMORY_PAGE_SIZE;
        assert_eq!(
            backend_page_of(&state, code_of(0)),
            backend_page_of(&state, code_of(1)),
            "the artifact's code page must be shared, not copied"
        );
        assert_ne!(
            backend_page_of(&state, data_of(0)),
            backend_page_of(&state, data_of(1)),
            "each slot must own its writable data"
        );
        assert_eq!(
            state
                .memory_views
                .global_binding(code_of(0))
                .unwrap()
                .private_owner,
            None,
            "shared immutable code has no slot owner"
        );
        for slot in 0..2 {
            assert_eq!(
                state
                    .memory_views
                    .global_binding(data_of(slot))
                    .unwrap()
                    .private_owner,
                Some(slot),
                "writable data is pinned to its slot"
            );
        }

        // Writing one slot's data leaves the other's and the canonical template alone.
        let first = backend_page_of(&state, data_of(0)) * MEMORY_PAGE_SIZE;
        let second = backend_page_of(&state, data_of(1)) * MEMORY_PAGE_SIZE;
        let template_span = state
            .domain_images
            .resolve(image)
            .unwrap()
            .spans
            .data_template;
        let template = state
            .memory_views
            .span_backend_page(template_span)
            .unwrap()
            .0
            * MEMORY_PAGE_SIZE;
        state.memory.write_bytes(first, &[0x11]).unwrap();
        assert_eq!(state.memory.load_byte(second).unwrap(), 0xDA);
        assert_eq!(state.memory.load_byte(template).unwrap(), 0xDA);
    }

    /// The host applies the artifact's whitelisted base relocations, per slot, so
    /// the same template resolves to each slot's own placement.
    ///
    /// The base is the *image* base: the addend is an intra-domain address, so folding
    /// the slot prefix into it would put a profile constant in the artifact
    /// (see `DomainRelocV1::addend`).
    #[test]
    fn relocations_resolve_against_each_image_base() {
        let (mut state, _, domain_load_handle) = state_with_image(true);
        activate_load(&mut state, domain_load_handle, 0);
        activate_load(&mut state, domain_load_handle, 1);

        for slot in 0..2 {
            let image_base = slot_base(slot) + TXPLANE_SLOT_IMAGE_OFFSET;
            let at = backend_page_of(&state, image_base + MEMORY_PAGE_SIZE) * MEMORY_PAGE_SIZE
                + RELOC_TARGET;
            assert_eq!(
                state.memory.load_word(at).unwrap(),
                image_base.wrapping_add(RELOC_ADDEND as u32),
                "slot {slot} relocation"
            );
        }
    }

    /// The whole path, from a `-pie` ELF to relocated guest memory: the deployment
    /// verifier translates `R_RISCV_RELATIVE`, and the loader resolves it per slot.
    ///
    /// The cases above state a relocation by hand, which cannot show that the
    /// translation and the resolution agree about what `addend` means. This one can:
    /// nothing between the ELF and the guest word is written by the test.
    #[test]
    fn a_verified_pie_relocates_against_each_image_base() {
        use crate::core::domain_image::{
            DeploymentPolicyV1, PIE_DATA_VA, ResourceRequestV1, pie_submission, verify_deployment,
        };

        // A static pointer at data offset 8 aiming at code offset 0x24.
        let elf = pie_submission(&[(PIE_DATA_VA + 8, 3, 0x24)], &[]);
        // The test slot is small, so ask for the least heap and stack policy allows.
        let policy = DeploymentPolicyV1 {
            heap_default: TEST_HEAP_BYTES,
            stack_default: MEMORY_PAGE_SIZE,
            stack_min: MEMORY_PAGE_SIZE,
            ..DeploymentPolicyV1::default()
        };
        let verified = verify_deployment(
            &elf,
            ResourceRequestV1::default(),
            &policy,
            SLOT_SPAN,
            TXPLANE_SLOT_IMAGE_OFFSET,
        )
        .expect("the submission is deployable");

        let (mut state, _, domain_load_handle) = state_with_artifact(verified);
        activate_load(&mut state, domain_load_handle, 0);
        activate_load(&mut state, domain_load_handle, 1);

        for slot in 0..2 {
            let image_base = slot_base(slot) + TXPLANE_SLOT_IMAGE_OFFSET;
            // Code, then the read-only segment, then data: one page each here.
            let data = image_base + 2 * MEMORY_PAGE_SIZE;
            let at = backend_page_of(&state, data) * MEMORY_PAGE_SIZE + 8;
            assert_eq!(
                state.memory.load_word(at).unwrap(),
                image_base + 0x24,
                "slot {slot} must hold a pointer into its own image"
            );
        }
    }

    /// The sealed load decides sizes and permissions. Even otherwise-valid Suite 4
    /// page operations cannot replace its executable mapping with guest-selected RW.
    #[test]
    fn the_caller_may_not_state_sizes_or_permissions() {
        let (mut state, _, domain_load_handle) = state_with_image(false);
        let code = slot_base(0) + TXPLANE_SLOT_IMAGE_OFFSET;
        let layout = state
            .domain_images
            .resolve(domain_load_handle)
            .unwrap()
            .header
            .layout;
        let regions = canonical_slot_regions_gk(
            slot_base(0),
            SLOT_SPAN,
            &LayoutSizesV1 {
                code_size: layout.code_size,
                rodata_size: layout.rodata_size,
                data_size: layout.data_size,
                heap_size: layout.heap_size,
                stack_size: layout.stack_size,
            },
        )
        .unwrap();
        let mut ops = Vec::new();
        let mut ordinal = 0;
        push_region_ops(
            &mut ops,
            &mut ordinal,
            regions.boot,
            PAGE_R | PAGE_W,
            PAGE_U | PAGE_R | PAGE_W,
        );
        push_region_ops(
            &mut ops,
            &mut ordinal,
            regions.code,
            PAGE_R | PAGE_W,
            PAGE_U | PAGE_R | PAGE_W,
        );
        push_region_ops(
            &mut ops,
            &mut ordinal,
            regions.rodata,
            PAGE_R,
            PAGE_U | PAGE_R,
        );
        for range in [regions.data, regions.heap, regions.stack] {
            push_region_ops(
                &mut ops,
                &mut ordinal,
                range,
                PAGE_R | PAGE_W,
                PAGE_U | PAGE_R | PAGE_W,
            );
        }
        let request = MemoryTxnRequestV1::create_view(
            0,
            domain_load_handle,
            ops.len() as u32,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
        );
        let before = format!("{:?}", state.memory_views);
        let mut bytes = request.to_le_bytes().to_vec();
        for op in &ops {
            bytes.extend_from_slice(&op.to_le_bytes());
        }
        assert_eq!(
            run_batch(&mut state, &bytes),
            HCALL_PERMISSION_DENIED,
            "the load-plan permission check, not wire predecode, rejects the candidate"
        );
        assert_eq!(format!("{:?}", state.memory_views), before);

        let (view, _) = activate_load(&mut state, domain_load_handle, 0);
        assert!(
            state
                .memory_views
                .validate_user_range(view, code, 4, AccessKind::Execute)
                .is_ok()
        );
        assert!(
            state
                .memory_views
                .validate_user_range(view, code, 4, AccessKind::Write)
                .is_err()
        );
    }

    /// Suite 4 accepts only a published DomainLoadHandle: neither the underlying
    /// image capability nor a span reference can substitute for it.
    #[test]
    fn only_a_published_domain_load_handle_is_accepted() {
        let (mut state, image_handle, domain_load_handle) = state_with_image(false);
        for (handle, expected) in [
            (0, HCALL_INVALID_ARGUMENT),
            (image_handle, HCALL_INVALID_HANDLE),
            (domain_load_handle + 7, HCALL_INVALID_HANDLE),
            (MEMORY_LOCAL_SPAN_FLAG, HCALL_INVALID_HANDLE),
        ] {
            let request =
                MemoryTxnRequestV1::create_view(0, handle, 0, MEMORY_TXN_REQUEST_V1_SIZE as u32);
            let before = format!("{:?}", state.memory_views);
            assert_eq!(
                run_batch(&mut state, &request.to_le_bytes()),
                expected,
                "handle {handle:#x}"
            );
            assert_eq!(format!("{:?}", state.memory_views), before);
        }
        activate_load(&mut state, domain_load_handle, 0);
    }

    /// Suite 4 CREATE derives a fresh view from `owner_slot`; callers cannot name
    /// an existing view or place the resulting mappings in another slot.
    #[test]
    fn the_view_must_own_the_slot() {
        let (mut state, _, domain_load_handle) = state_with_image(false);
        let mut invalid_owner = MemoryTxnRequestV1::create_view(
            0,
            domain_load_handle,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
        );
        invalid_owner.owner_slot = SLOT_ID_NONE;
        assert_eq!(
            run_batch(&mut state, &invalid_owner.to_le_bytes()),
            HCALL_INVALID_ARGUMENT
        );

        let (view, _) = activate_load(&mut state, domain_load_handle, 1);
        let metadata = state.memory_views.resolve_view(view).unwrap();
        assert_eq!(metadata.owner_slot, 1);
        assert_eq!(metadata.slot_base, slot_base(1));
        assert!(
            state
                .memory_views
                .validate_user_range(
                    view,
                    slot_base(0) + TXPLANE_SLOT_IMAGE_OFFSET,
                    4,
                    AccessKind::Execute,
                )
                .is_err()
        );
    }

    fn push_region_ops(
        ops: &mut Vec<MemoryOpV1>,
        ordinal: &mut u32,
        range: VaRangeV1,
        kernel_perm: u16,
        user_perm: u16,
    ) {
        if range.is_empty() {
            return;
        }
        let pages = range.len() / MEMORY_PAGE_SIZE;
        let span_ref = MEMORY_LOCAL_SPAN_FLAG | *ordinal;
        *ordinal += 1;
        ops.push(MemoryOpV1::alloc_zero(pages));
        ops.push(MemoryOpV1 {
            opcode: opcode::MEM_BIND_GLOBAL,
            perm: kernel_perm,
            va: range.base,
            page_count: pages,
            span_ref,
            ..MemoryOpV1::default()
        });
        ops.push(MemoryOpV1::set_view_perm(
            MEMORY_LOCAL_VIEW_REF,
            range.base,
            pages,
            user_perm,
        ));
    }

    #[test]
    fn producer_authored_executable_mapping_is_rejected_atomically() {
        let (mut state, _, load) = state_with_image(false);
        let before = format!("{:?}", state.memory_views);
        let mut ops = Vec::new();
        let mut ordinal = 0;
        push_region_ops(
            &mut ops,
            &mut ordinal,
            VaRangeV1 {
                base: slot_base(2) + TXPLANE_SLOT_IMAGE_OFFSET,
                end: slot_base(2) + TXPLANE_SLOT_IMAGE_OFFSET + MEMORY_PAGE_SIZE,
            },
            PAGE_R | PAGE_X,
            PAGE_U | PAGE_R | PAGE_X,
        );
        let header = MemoryTxnRequestV1::create_view(
            2,
            load,
            ops.len() as u32,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
        );
        let mut request = header.to_le_bytes().to_vec();
        for op in ops {
            request.extend_from_slice(&op.to_le_bytes());
        }
        assert_eq!(run_batch(&mut state, &request), HCALL_PERMISSION_DENIED);
        assert_eq!(format!("{:?}", state.memory_views), before);
    }

    /// A CREATE batch establishes the canonical mappings and then lets the host
    /// install the named image baseline before publishing the new view.
    #[test]
    fn one_batch_creates_the_view_and_installs_the_image() {
        let (mut state, image, domain_load_handle) = state_with_image(false);
        let before = format!("{:?}", state.memory_views);

        // Slot 2 has no view yet. The operation array owns the staged mappings;
        // the sealed load capability owns the bytes placed into those mappings.
        let layout = state.domain_images.resolve(image).unwrap().header.layout;
        let regions = canonical_slot_regions_gk(
            slot_base(2),
            SLOT_SPAN,
            &LayoutSizesV1 {
                code_size: layout.code_size,
                rodata_size: layout.rodata_size,
                data_size: layout.data_size,
                heap_size: layout.heap_size,
                stack_size: layout.stack_size,
            },
        )
        .unwrap();
        let ops: Vec<MemoryOpV1> = Vec::new();
        let header = MemoryTxnRequestV1::create_view(
            2,
            domain_load_handle,
            ops.len() as u32,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
        );
        let mut request = header.to_le_bytes().to_vec();
        for op in &ops {
            request.extend_from_slice(&op.to_le_bytes());
        }
        state
            .store_bytes(&request, REQUEST_PTR, request.len() as u32)
            .unwrap();
        state.set_register(10, REQUEST_PTR);
        state.set_register(11, request.len() as u32);
        state.set_register(12, RESPONSE_PTR);
        state.set_register(13, 0x100);
        assert_eq!(
            default_hcall_memory_batch(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(state.get_register(10), HCALL_OK);

        let (response, response_bytes) = batch_response(&mut state);
        let view = response.created_view_id;
        let span_count = response.created_span_count;
        let code = slot_base(2) + TXPLANE_SLOT_IMAGE_OFFSET;
        assert_ne!(view, 0, "the batch created the view");
        let generation = state
            .memory_views
            .resolve_view(view)
            .unwrap()
            .execution_epoch as u32;
        let member_regions = response
            .decode_member_regions_for_members(&response_bytes, &[0], generation)
            .expect("CREATE returned its authoritative member envelope")
            .collect::<Vec<_>>();
        assert_eq!(member_regions.len(), 1);
        assert_eq!(member_regions[0].envelope_base, regions.heap.base);
        assert_eq!(
            state.get_register(11),
            MemoryTxnResponseV3::BYTE_LEN
                + span_count * 4
                + MemberEnvelopeRegionV1::BYTE_LEN as u32,
            "Suite 4 CREATE appends one host-derived member-envelope row"
        );
        assert!(
            state
                .memory_views
                .validate_user_range(view, code, 4, AccessKind::Execute)
                .is_ok()
        );
        assert_eq!(span_count, 0, "image installation owns its spans");
        assert_eq!(
            state
                .memory
                .load_byte(backend_page_of(&state, code) * MEMORY_PAGE_SIZE)
                .unwrap(),
            CODE_FILL,
            "the CREATE hook copied the named artifact after the zeroing ops"
        );
        let metadata = state.memory_views.resolve_view(view).unwrap();
        assert_eq!(metadata.stack_base, regions.stack.base);
        assert_eq!(metadata.stack_top, regions.stack.end);

        // The same batch against an occupied slot leaves nothing behind, view included.
        let occupied = format!("{:?}", state.memory_views);
        assert_ne!(occupied, before);
        state
            .store_bytes(&request, REQUEST_PTR, request.len() as u32)
            .unwrap();
        // The previous call left the status in a0, so the buffers must be restated.
        state.set_register(10, REQUEST_PTR);
        state.set_register(11, request.len() as u32);
        assert_eq!(
            default_hcall_memory_batch(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        assert_ne!(state.get_register(10), HCALL_OK);
        assert_eq!(
            format!("{:?}", state.memory_views),
            occupied,
            "a failed batch must not leave an orphaned view"
        );
    }

    /// The formal HCALL path, rather than a component-only transaction call,
    /// must publish the complete Host USER generation. HCALL_CONTEXT consumes
    /// the same `(view_id, execution_epoch)` identity before entering USER.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_memory_hcall_publishes_context_selectable_user_generation() {
        let (mut state, _image, domain_load_handle) = state_with_image(false);
        state.initialize_host_mmu_runtime().unwrap();

        let (view_id, _) = activate_load(&mut state, domain_load_handle, 2);
        let metadata = state.memory_views.resolve_view(view_id).unwrap();
        let runtime = state.host_mmu_runtime().unwrap();
        let windows = runtime
            .user_windows(view_id)
            .expect("formal HCALL_MEMORY must publish its USER windows");

        assert_eq!(windows.view_id(), view_id);
        assert_eq!(windows.execution_epoch(), metadata.execution_epoch);
        assert_eq!(runtime.user_view_count(), 1);
        let kernel_windows = runtime
            .kernel_windows()
            .expect("formal HCALL_MEMORY must publish KERNEL windows");
        assert_eq!(
            kernel_windows.canonical_generation(),
            runtime.canonical().generation()
        );
        assert!(kernel_windows.data_page_count() > 0);
        assert_eq!(
            kernel_windows.fetch_page_count(),
            0,
            "the synthetic HCALL fixture has no host-classified KernelCode"
        );
        assert!(
            state
                .validate_host_user_context(view_id, metadata.execution_epoch)
                .is_ok()
        );
        assert!(
            state
                .validate_host_user_context(view_id, metadata.execution_epoch + 1)
                .is_err()
        );
    }

    /// Host RETIRE harvests execution evidence, not stale GuestMemory bits;
    /// successful resident RESTORE resets bytes and evidence together. An
    /// install failure must retain the old frozen set and quarantine the VM.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_memory_hcall_retire_restore_uses_only_runtime_write_evidence() {
        use crate::core::host_mmu::state::InstallFailurePoint;

        for fail_restore in [false, true] {
            let (mut state, _, domain_load_handle) = state_with_image(false);
            state.initialize_host_mmu_runtime().unwrap();
            let slot = 2;
            let (view, _) = activate_load(&mut state, domain_load_handle, slot);
            let data = slot_base(slot) + TXPLANE_SLOT_IMAGE_OFFSET + MEMORY_PAGE_SIZE;
            let heap = data + MEMORY_PAGE_SIZE;
            let data_page = backend_page_of(&state, data);
            let heap_page = backend_page_of(&state, heap);
            let baseline = state.load_word(data).unwrap();
            assert_eq!(state.load_word(heap).unwrap(), 0);
            state.memory.clear_dirty_pages([data_page, heap_page]);
            // A software-only write must neither change Host bytes nor create
            // Host evidence, even when no runtime set exists for this page.
            state
                .memory
                .write_bytes(heap_page * MEMORY_PAGE_SIZE, &[0xBB; 4])
                .unwrap();
            state.store_word(data, 0x1234_5678).unwrap();
            assert!(!state.memory.is_page_dirty(data_page));
            assert!(state.memory.is_page_dirty(heap_page));
            assert_eq!(state.load_word(data).unwrap(), 0x1234_5678);
            assert_eq!(state.load_word(heap).unwrap(), 0);
            assert_eq!(
                state.memory_views.dirty_backend_pages(slot, &state.memory),
                [data_page]
            );
            let old_permit = state.memory_views.write_permit(view, data_page).unwrap();

            let retire =
                MemoryTxnRequestV1::retire_backing(1, view, 0, MEMORY_TXN_REQUEST_V1_SIZE as u32);
            assert_eq!(run_batch(&mut state, &retire.to_le_bytes()), HCALL_OK);
            assert_eq!(
                state
                    .memory_views
                    .backing_probe(slot, &state.memory)
                    .unwrap()
                    .frozen_dirty_backend_pages,
                [data_page]
            );
            assert_eq!(state.memory_views.logical_dirty_page_count(slot), 1);
            assert!(
                state
                    .memory_views
                    .validate_write_permit(&old_permit)
                    .is_err()
            );
            let restore = MemoryTxnRequestV1::create_view_over(
                slot,
                domain_load_handle,
                0,
                MEMORY_TXN_REQUEST_V1_SIZE as u32,
                true,
            );
            if fail_restore {
                state
                    .store_bytes(
                        &restore.to_le_bytes(),
                        REQUEST_PTR,
                        MEMORY_TXN_REQUEST_V1_SIZE as u32,
                    )
                    .unwrap();
                state.set_register(10, REQUEST_PTR);
                state.set_register(11, MEMORY_TXN_REQUEST_V1_SIZE as u32);
                state.set_register(12, RESPONSE_PTR);
                state.set_register(13, 0x100);
                let generation = state.host_mmu_runtime().unwrap().canonical().generation();
                let before = format!("{:?}", state.memory_views.clone());
                state
                    .host_mmu_runtime
                    .as_mut()
                    .unwrap()
                    .fail_install_once_for_test(InstallFailurePoint::BeforeRevoke);
                let error = default_hcall_memory_batch(&mut state).unwrap_err();
                assert!(error.contains("HostFault"), "{error}");
                assert_eq!(format!("{:?}", state.memory_views.clone()), before);
                let runtime = state.host_mmu_runtime().unwrap();
                assert!(runtime.is_poisoned());
                assert_eq!(runtime.canonical().generation(), generation);
                assert_eq!(
                    &runtime
                        .canonical()
                        .snapshot_page(data_page)
                        .unwrap()
                        .unwrap()[..4],
                    &0x1234_5678u32.to_le_bytes()
                );
                assert_eq!(state.memory_views.logical_dirty_page_count(slot), 1);
                assert!(state.load_word(data).is_err());
                continue;
            }
            assert_eq!(run_batch(&mut state, &restore.to_le_bytes()), HCALL_OK);
            let restored = batch_response(&mut state).0.created_view_id;
            assert!(restored > view);
            assert_eq!(state.load_word(data).unwrap(), baseline);
            assert_eq!(state.load_word(heap).unwrap(), 0);
            assert!(
                state
                    .memory_views
                    .dirty_backend_pages(slot, &state.memory)
                    .is_empty()
            );
            assert_eq!(state.memory_views.logical_dirty_page_count(slot), 0);
            assert!(
                state
                    .memory_views
                    .backing_probe(slot, &state.memory)
                    .unwrap()
                    .frozen_dirty_backend_pages
                    .is_empty()
            );

            // No writes in the new epoch: RETIRE must freeze the empty runtime
            // set despite a deliberately dirty, detached software copy.
            state
                .memory
                .write_bytes(data_page * MEMORY_PAGE_SIZE, &[0xCC; 4])
                .unwrap();
            let retire_clean = MemoryTxnRequestV1::retire_backing(
                1,
                restored,
                0,
                MEMORY_TXN_REQUEST_V1_SIZE as u32,
            );
            assert_eq!(run_batch(&mut state, &retire_clean.to_le_bytes()), HCALL_OK);
            assert!(
                state
                    .memory_views
                    .backing_probe(slot, &state.memory)
                    .unwrap()
                    .frozen_dirty_backend_pages
                    .is_empty()
            );
            assert_eq!(state.memory_views.logical_dirty_page_count(slot), 0);
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn host_cross_transaction_fixture() -> (VMState, u32) {
        cross_transaction_fixture_with_artifact(artifact(false))
    }

    fn cross_transaction_fixture_with_artifact(artifact: DomainArtifact) -> (VMState, u32) {
        use crate::core::domain_image::{DomainLoadMemberPlan, DomainLoadPlan};
        use txplane_abi::support::domain_load_key::{
            CanonicalAddressProfileV1, CanonicalDomainLoadMemberV1, CanonicalDomainLoadPlanV1,
            domain_load_key_v1,
        };
        let (mut state, image, _) = state_with_artifact(artifact);
        let artifact = state.domain_images.resolve(image).unwrap();
        let layout = artifact.header.layout;
        let placement = txplane_abi::suite::stable_v1::trust_group::member_placement(
            &[0],
            &[layout],
            SLOT_SPAN,
            0,
        )
        .unwrap();
        let member = CanonicalDomainLoadMemberV1 {
            member_index: 0,
            package_id: 10,
            unit_index: 0,
            contract_artifact_id: 20,
            code_artifact_id: 20,
            domain_image_hash: artifact.header.image_hash,
            layout,
            runtime_data_offset: MEMORY_PAGE_SIZE + 16,
            group_import_count: 0,
            group_exports: vec![],
            member_base_offset: placement.member_base_offset,
            initial_sp_offset: placement.initial_sp_offset,
        };
        let profile = txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1;
        let link_span = txplane_abi::suite::stable_v1::trust_group::link_span(&[0]).unwrap();
        let domain_span = txplane_abi::suite::stable_v1::trust_group::domain_end_offset(
            &[0],
            &[layout],
            SLOT_SPAN,
        )
        .unwrap();
        let canonical = CanonicalDomainLoadPlanV1 {
            suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
            address_profile: CanonicalAddressProfileV1 {
                version: profile.version,
                user_arena_base: profile.user_arena_base,
                slot_span: profile.slot_span,
                object_arena_base: profile.object_arena_base,
                kernel_base: profile.kernel_base,
            },
            domain_image_abi_version: txplane_abi::suite::stable_v1::DESCRIPTOR.domain_image,
            memory_abi_version: txplane_abi::suite::stable_v1::MEMORY_VERSION,
            trust_group_abi_version: txplane_abi::suite::stable_v1::TRUST_GROUP_VERSION,
            domain_binding_id: 30,
            members: vec![member.clone()],
            load_member_set: vec![0],
            link_bindings: vec![],
            link_span,
            domain_span,
        };
        let load = 7;
        state
            .domain_images
            .register_load_plan(
                DomainLoadPlan {
                    domain_id: 2,
                    domain_load_handle: load,
                    domain_load_key: domain_load_key_v1(&canonical).unwrap().to_bytes(),
                    domain_binding_id: canonical.domain_binding_id,
                    members: vec![DomainLoadMemberPlan {
                        member_index: member.member_index,
                        image_handle: image,
                        package_id: member.package_id,
                        unit_index: member.unit_index,
                        contract_artifact_id: member.contract_artifact_id,
                        code_artifact_id: member.code_artifact_id,
                        domain_image_hash: member.domain_image_hash,
                        layout,
                        runtime_data_offset: member.runtime_data_offset,
                        group_import_count: 0,
                        group_exports: vec![],
                        member_base_offset: member.member_base_offset,
                        initial_sp_offset: member.initial_sp_offset,
                    }],
                    link_bindings: vec![],
                    load_member_set: vec![0],
                    link_span,
                    domain_span,
                },
                SLOT_SPAN,
            )
            .unwrap();
        (state, load)
    }

    /// Use two real MEMORY-handler instances sharing only the factory store.
    /// This is the bounded Box bridge, not fd transfer or a second byte truth.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_memory_hcall_cross_transaction_canonical_handoff_and_lease_settlement() {
        use crate::core::backing_store::{BackingState, HostBackingStore};
        use crate::core::exit_status::VmExitClass;
        use crate::core::vm_state::TransactionTerminationV1;
        use std::sync::{Arc, Mutex};

        for (abort_second, evict_second) in [(false, false), (true, false), (false, true)] {
            let store = Arc::new(Mutex::new(HostBackingStore::new()));
            let (mut first, load) = host_cross_transaction_fixture();
            first.set_host_backing_store(store.clone());
            first.initialize_host_mmu_runtime().unwrap();
            let slot = 2;
            let (view, _) = activate_load(&mut first, load, slot);
            let member_base = first
                .domain_images
                .resolve_load(load)
                .unwrap()
                .canonical_plan()
                .members[0]
                .member_base_offset;
            let data = slot_base(slot) + member_base + MEMORY_PAGE_SIZE;
            let heap = data + MEMORY_PAGE_SIZE;
            let baseline = first.load_word(data).unwrap();
            // Keep exactly one runtime write. Resetting the dirty set directly
            // after Host publication is a table mutation and must quarantine
            // the owner; a real transaction instead starts with a clean
            // backing and records only its actual D write.
            first.store_word(data, 0xAABB_CCDD).unwrap();
            for va in [data, heap] {
                let page = backend_page_of(&first, va);
                first
                    .memory
                    .write_bytes(page * MEMORY_PAGE_SIZE, &[0xEE; 4096])
                    .unwrap();
            }
            let data_page = backend_page_of(&first, data);
            let retire =
                MemoryTxnRequestV1::retire_backing(1, view, 0, MEMORY_TXN_REQUEST_V1_SIZE as u32);
            assert_eq!(run_batch(&mut first, &retire.to_le_bytes()), HCALL_OK);
            let snapshot = first
                .memory_views
                .retired_backing_store_snapshot(slot)
                .unwrap();
            let dirty_index = snapshot
                .canonical_page_order
                .iter()
                .position(|page| *page == data_page)
                .unwrap() as u32;
            #[cfg(feature = "mmu-flow-profile")]
            crate::core::mmu_flow_profile::reset();
            first.termination = Some(TransactionTerminationV1 {
                class: VmExitClass::Completed,
                cause: 0,
                status: 0,
                material_bytes: 0,
                receipt: [0; 32],
                gas_spent: 1,
                reclaim_permitted: false,
            });
            first.reclaim().unwrap();
            assert!(first.host_mmu_runtime().is_none());
            #[cfg(feature = "mmu-flow-profile")]
            {
                use crate::core::mmu_flow_profile::{self, Counter};

                let profile = mmu_flow_profile::snapshot();
                assert_eq!(
                    profile.counter(Counter::CanonicalPagesSnapshotted),
                    snapshot.canonical_page_order.len() as u64 - 1,
                    "only clean canonical pages may be copied into the handoff"
                );
                assert_eq!(profile.counter(Counter::CanonicalResetPagesElided), 1);
                assert_eq!(profile.counter(Counter::CanonicalSnapshotBatches), 1);
            }
            let id = store
                .lock()
                .unwrap()
                .lookup_retired_by_key(snapshot.domain_load_key)
                .unwrap();
            assert_eq!(
                store
                    .lock()
                    .unwrap()
                    .frozen_dirty_pages(id, crate::core::domain_load::MemberIndex(0))
                    .unwrap()
                    .iter()
                    .copied()
                    .collect::<Vec<_>>(),
                vec![dirty_index]
            );

            let (mut second, second_load) = host_cross_transaction_fixture();
            second.set_host_backing_store(store.clone());
            second.initialize_host_mmu_runtime().unwrap();
            let restore = MemoryTxnRequestV1::create_view_over(
                slot,
                second_load,
                0,
                MEMORY_TXN_REQUEST_V1_SIZE as u32,
                true,
            );
            assert_eq!(run_batch(&mut second, &restore.to_le_bytes()), HCALL_OK);
            let second_view = batch_response(&mut second).0.created_view_id;
            assert!(
                second
                    .host_mmu_runtime()
                    .unwrap()
                    .user_windows(second_view)
                    .is_some()
            );
            assert_eq!(
                second.load_word(data).unwrap(),
                baseline,
                "dirty page reset recipe"
            );
            assert_eq!(
                second.load_word(heap).unwrap(),
                0,
                "clean canonical page keeps its original zero image"
            );
            assert_eq!(second.memory_views.logical_dirty_page_count(slot), 0);
            assert_eq!(store.lock().unwrap().state(id), Some(BackingState::Active));
            assert!(store.lock().unwrap().lease(id).is_err(), "exclusive lease");
            let (_, lease) = second.memory_views.backing_store_lease(slot).unwrap();
            if abort_second {
                // A previously committable result must not override HostFault.
                second.termination = Some(TransactionTerminationV1 {
                    class: VmExitClass::Completed,
                    cause: 0,
                    status: 0,
                    material_bytes: 0,
                    receipt: [0; 32],
                    gas_spent: 1,
                    reclaim_permitted: false,
                });
                second.host_mmu_runtime.as_ref().unwrap().quarantine();
            } else {
                second.store_word(data, 0x5566_7788).unwrap();
                if evict_second {
                    let retire = MemoryTxnRequestV1::retire_backing(
                        1,
                        second_view,
                        0,
                        MEMORY_TXN_REQUEST_V1_SIZE as u32,
                    );
                    assert_eq!(run_batch(&mut second, &retire.to_le_bytes()), HCALL_OK);
                    second.evict_retired_backing(slot).unwrap();
                }
                second.termination = Some(TransactionTerminationV1 {
                    class: VmExitClass::Completed,
                    cause: 0,
                    status: 0,
                    material_bytes: 0,
                    receipt: [0; 32],
                    gas_spent: 1,
                    reclaim_permitted: false,
                });
            }
            // Active root backing is retired automatically at terminal cleanup.
            second.reclaim().unwrap();
            assert!(second.host_mmu_runtime().is_none());
            let mut store = store.lock().unwrap();
            assert!(
                store.quarantine_leased(lease).is_err(),
                "token consumed exactly once"
            );
            if abort_second || evict_second {
                assert_eq!(store.state(id), Some(BackingState::Quarantined));
                assert_eq!(store.resident_page_count(), 0);
                assert!(
                    store
                        .lookup_retired_by_key(snapshot.domain_load_key)
                        .is_none()
                );
            } else {
                assert_eq!(
                    store.lookup_retired_by_key(snapshot.domain_load_key),
                    Some(id)
                );
                assert_eq!(
                    store.retired_resident_pages() as usize,
                    snapshot.canonical_page_order.len()
                );
                let lease = store.lease(id).unwrap();
                let pages = store.take_pages(id).unwrap();
                assert_eq!(
                    &pages[dirty_index as usize][..4],
                    &[0; 4],
                    "frozen write bytes are reset-only evidence, not reusable cache payload"
                );
                store.quarantine_leased(lease).unwrap();
            }
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_memory_hcall_cross_transaction_failed_restore_quarantines_checked_out_lease() {
        use crate::core::backing_store::{BackingState, HostBackingStore};
        use crate::core::exit_status::VmExitClass;
        use crate::core::host_mmu::state::InstallFailurePoint;
        use crate::core::vm_state::TransactionTerminationV1;
        use std::sync::{Arc, Mutex};
        for point in [
            InstallFailurePoint::BeforeRevoke,
            InstallFailurePoint::AfterRevoke,
        ] {
            let store = Arc::new(Mutex::new(HostBackingStore::new()));
            let (mut first, load) = host_cross_transaction_fixture();
            first.set_host_backing_store(store.clone());
            first.initialize_host_mmu_runtime().unwrap();
            activate_load(&mut first, load, 2);
            let key = first
                .domain_images
                .resolve_load(load)
                .unwrap()
                .key()
                .to_bytes();
            first.termination = Some(TransactionTerminationV1 {
                class: VmExitClass::Completed,
                cause: 0,
                status: 0,
                material_bytes: 0,
                receipt: [0; 32],
                gas_spent: 1,
                reclaim_permitted: false,
            });
            first.reclaim().unwrap();
            let id = store.lock().unwrap().lookup_retired_by_key(key).unwrap();
            let (mut second, load) = host_cross_transaction_fixture();
            second.set_host_backing_store(store.clone());
            second.initialize_host_mmu_runtime().unwrap();
            let restore = MemoryTxnRequestV1::create_view_over(
                2,
                load,
                0,
                MEMORY_TXN_REQUEST_V1_SIZE as u32,
                true,
            );
            second
                .store_bytes(
                    &restore.to_le_bytes(),
                    REQUEST_PTR,
                    MEMORY_TXN_REQUEST_V1_SIZE as u32,
                )
                .unwrap();
            second.set_register(10, REQUEST_PTR);
            second.set_register(11, MEMORY_TXN_REQUEST_V1_SIZE as u32);
            second.set_register(12, RESPONSE_PTR);
            second.set_register(13, 0x100);
            second
                .host_mmu_runtime
                .as_mut()
                .unwrap()
                .fail_install_once_for_test(point);
            let tables = format!("{:?}", second.memory_views);
            let error = default_hcall_memory_batch(&mut second).unwrap_err();
            assert!(error.starts_with("HostFault: "), "{error}");
            assert_eq!(format!("{:?}", second.memory_views), tables);
            assert_eq!(
                store.lock().unwrap().state(id),
                Some(BackingState::Quarantined)
            );
            assert_eq!(store.lock().unwrap().resident_page_count(), 0);
            second.reclaim().unwrap();
            assert!(second.host_mmu_runtime().is_none());
            assert!(store.lock().unwrap().lookup_retired_by_key(key).is_none());
        }
    }

    /// A resident backing is trusted only after its page cardinality agrees
    /// with the freshly constructed canonical plan. The mismatch is discovered
    /// after the store lease is checked out, so the transaction must quarantine
    /// that lease, scrub its detached pages, and leave both Host windows and
    /// logical tables unpublished.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_memory_hcall_cross_transaction_page_count_mismatch_quarantines_before_publish() {
        use crate::core::backing_store::{
            BACKING_PAGE_SIZE, BackingReturn, BackingState, HostBackingStore,
        };
        use std::sync::{Arc, Mutex};

        let store = Arc::new(Mutex::new(HostBackingStore::new()));
        let (seed, load) = host_cross_transaction_fixture();
        let key = seed
            .domain_images
            .resolve_load(load)
            .unwrap()
            .key()
            .to_bytes();
        let mut malformed = vec![Box::new([0xA5; BACKING_PAGE_SIZE])];
        let (id, discarded) = store
            .lock()
            .unwrap()
            .return_host_pages(
                BackingReturn {
                    key,
                    member_count: 1,
                    lease: None,
                    frozen: &[],
                },
                &mut malformed,
            )
            .unwrap();
        assert!(malformed.is_empty());
        assert!(discarded.is_empty());

        let (mut state, load) = host_cross_transaction_fixture();
        state.set_host_backing_store(Arc::clone(&store));
        state.initialize_host_mmu_runtime().unwrap();
        let tables = format!("{:?}", state.memory_views);
        let restore = MemoryTxnRequestV1::create_view_over(
            2,
            load,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
            true,
        );
        assert_eq!(
            run_batch(&mut state, &restore.to_le_bytes()),
            HCALL_CONFLICT
        );
        assert_eq!(format!("{:?}", state.memory_views), tables);
        assert_eq!(state.host_mmu_runtime().unwrap().user_view_count(), 0);
        assert_eq!(
            store.lock().unwrap().state(id),
            Some(BackingState::Quarantined)
        );
        assert_eq!(store.lock().unwrap().resident_page_count(), 0);
        assert!(store.lock().unwrap().lookup_retired_by_key(key).is_none());
    }

    /// RETIRE and both restore paths must replace the complete Host USER window
    /// set through the formal HCALL transaction. A dead ViewID must never retain
    /// a usable Host alias, including across an intervening physical eviction.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_memory_hcall_tracks_retire_resident_restore_and_evicted_cold_restore() {
        let (mut state, _image, domain_load_handle) = state_with_image(false);
        state.initialize_host_mmu_runtime().unwrap();
        let slot = 2;

        let (first_view, _) = activate_load(&mut state, domain_load_handle, slot);
        let data = slot_base(slot) + TXPLANE_SLOT_IMAGE_OFFSET + 2 * MEMORY_PAGE_SIZE;
        let baseline = state.load_word(data).unwrap();
        state.store_word(data, baseline ^ 0xDEAD_BEEF).unwrap();
        assert!(
            state
                .host_mmu_runtime()
                .unwrap()
                .user_windows(first_view)
                .is_some()
        );

        let retire_first =
            MemoryTxnRequestV1::retire_backing(1, first_view, 0, MEMORY_TXN_REQUEST_V1_SIZE as u32);
        assert_eq!(run_batch(&mut state, &retire_first.to_le_bytes()), HCALL_OK);
        let runtime = state.host_mmu_runtime().unwrap();
        assert_eq!(runtime.user_view_count(), 0);
        assert!(runtime.user_windows(first_view).is_none());

        let resident_restore = MemoryTxnRequestV1::create_view_over(
            slot,
            domain_load_handle,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
            true,
        );
        assert_eq!(
            run_batch(&mut state, &resident_restore.to_le_bytes()),
            HCALL_OK
        );
        let resident_view = batch_response(&mut state).0.created_view_id;
        assert_eq!(state.load_word(data).unwrap(), baseline);
        state.store_word(data, baseline ^ 0xCAFE_BABE).unwrap();
        assert!(resident_view > first_view);
        let runtime = state.host_mmu_runtime().unwrap();
        assert_eq!(runtime.user_view_count(), 1);
        assert!(runtime.user_windows(first_view).is_none());
        assert!(runtime.user_windows(resident_view).is_some());

        let retire_resident = MemoryTxnRequestV1::retire_backing(
            1,
            resident_view,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
        );
        assert_eq!(
            run_batch(&mut state, &retire_resident.to_le_bytes()),
            HCALL_OK
        );
        assert_eq!(
            state
                .memory_views
                .backing_probe(slot, &state.memory)
                .unwrap()
                .residency,
            BackingResidency::Retired
        );
        assert_eq!(state.host_mmu_runtime().unwrap().user_view_count(), 0);

        let private_pages = state
            .memory_views
            .retired_backing_store_snapshot(slot)
            .unwrap()
            .canonical_page_order;
        assert!(!private_pages.is_empty());
        for &page in &private_pages {
            assert!(
                state
                    .host_mmu_runtime()
                    .unwrap()
                    .canonical()
                    .contains_page(page),
                "RETIRE retains backing page {page}"
            );
        }
        // Materialize the optional maintenance aliases so eviction verifies
        // both page ownership and actual installed-alias removal.
        state
            .host_mmu_runtime()
            .unwrap()
            .canonical()
            .snapshot_pages(&private_pages)
            .unwrap();
        let before = state.host_mmu_runtime().unwrap().resource_usage();
        let before_count = state
            .host_mmu_runtime()
            .unwrap()
            .canonical()
            .resident_page_count();
        state.evict_retired_backing(slot).unwrap();
        let runtime = state.host_mmu_runtime().unwrap();
        for &page in &private_pages {
            assert!(
                !runtime.canonical().contains_page(page),
                "evicted page {page} remains canonical"
            );
        }
        assert_eq!(
            runtime.canonical().resident_page_count(),
            before_count - private_pages.len()
        );
        assert_eq!(
            runtime.resource_usage().pages,
            before.pages - private_pages.len()
        );
        assert!(runtime.resource_usage().aliases < before.aliases);
        assert_eq!(
            state
                .memory_views
                .backing_probe(slot, &state.memory)
                .unwrap()
                .residency,
            BackingResidency::Evicted
        );
        assert_eq!(state.host_mmu_runtime().unwrap().user_view_count(), 0);

        let evicted_restore = MemoryTxnRequestV1::create_view_over(
            slot,
            domain_load_handle,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
            true,
        );
        assert_eq!(
            run_batch(&mut state, &evicted_restore.to_le_bytes()),
            HCALL_OK
        );
        let cold_view = batch_response(&mut state).0.created_view_id;
        assert_eq!(
            state.load_word(data).unwrap(),
            baseline,
            "evicted cold restore rebuilds actual data bytes"
        );
        assert_eq!(state.memory_views.logical_dirty_page_count(slot), 0);
        assert!(cold_view > resident_view);
        let runtime = state.host_mmu_runtime().unwrap();
        assert_eq!(runtime.user_view_count(), 1);
        assert!(runtime.user_windows(first_view).is_none());
        assert!(runtime.user_windows(resident_view).is_none());
        assert!(runtime.user_windows(cold_view).is_some());
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_memory_hcall_retired_eviction_failure_keeps_logical_backing_and_bytes() {
        use crate::core::host_mmu::state::InstallFailurePoint;
        let (mut state, _, load) = state_with_image(false);
        state.initialize_host_mmu_runtime().unwrap();
        let (view, _) = activate_load(&mut state, load, 2);
        let retire =
            MemoryTxnRequestV1::retire_backing(1, view, 0, MEMORY_TXN_REQUEST_V1_SIZE as u32);
        assert_eq!(run_batch(&mut state, &retire.to_le_bytes()), HCALL_OK);
        let pages = state
            .memory_views
            .retired_backing_store_snapshot(2)
            .unwrap()
            .canonical_page_order;
        // Failed eviction quarantines its execution seal; compare only the
        // logical backing state that must remain unpublished.
        let before = format!("{:?}", state.memory_views.clone());
        let runtime = state.host_mmu_runtime.as_mut().unwrap();
        let bytes = pages
            .iter()
            .map(|&page| runtime.canonical().snapshot_page(page).unwrap().unwrap())
            .collect::<Vec<_>>();
        let usage = runtime.resource_usage();
        runtime.fail_install_once_for_test(InstallFailurePoint::BeforeRevoke);
        assert!(
            state
                .evict_retired_backing(2)
                .unwrap_err()
                .contains("HostFault")
        );
        assert_eq!(format!("{:?}", state.memory_views.clone()), before);
        let runtime = state.host_mmu_runtime().unwrap();
        assert!(runtime.is_poisoned());
        let after_usage = runtime.resource_usage();
        // P4 may detach the already-revoked D/F aliases and either cache (in
        // production) or close (under cfg(test)) their empty reservations
        // before this later candidate-install fault is observed.  That is not
        // loss of the retired canonical backing: only empty virtual address
        // reservations may decrease.  Stores, physical pages and live aliases
        // must remain owned until the explicit reclaim below.
        assert_eq!(after_usage.stores, usage.stores);
        assert_eq!(after_usage.pages, usage.pages);
        assert_eq!(after_usage.aliases, usage.aliases);
        assert!(after_usage.windows <= usage.windows);
        assert!(after_usage.reserved_bytes <= usage.reserved_bytes);
        for (&page, expected) in pages.iter().zip(bytes) {
            assert_eq!(
                runtime.canonical().snapshot_page(page).unwrap().unwrap(),
                expected
            );
        }
        assert!(state.load_word(REQUEST_PTR).is_err());
        assert!(
            state
                .evict_retired_backing(2)
                .unwrap_err()
                .contains("HostFault")
        );
        state.host_mmu_runtime.as_mut().unwrap().reclaim().unwrap();
        assert_eq!(state.host_mmu_runtime().unwrap().resource_usage().pages, 0);
    }

    #[test]
    fn empty_evicted_and_foreign_replacement_use_atomic_cold_builds() {
        let (mut state, image, domain_load_handle) = state_with_artifact_geometry(
            artifact(false),
            if cfg!(feature = "e07-lifetime-retain") {
                0x80
            } else {
                0x40
            },
        );
        let slot = 2;
        let base = slot_base(slot);
        let code = base + TXPLANE_SLOT_IMAGE_OFFSET;
        let data = code + MEMORY_PAGE_SIZE;
        let heap = data + MEMORY_PAGE_SIZE;

        // EMPTY: no producer-authored page operations are needed. The host owns
        // the complete canonical cold build and publishes only after commit.
        let (first_view, _) = activate_load(&mut state, domain_load_handle, slot);
        assert!(
            state
                .memory_views
                .validate_user_range(first_view, code, 4, AccessKind::Execute)
                .is_ok()
        );
        assert_eq!(
            state.memory_views.dirty_backend_pages(slot, &state.memory),
            Vec::<u32>::new()
        );

        // Plant a clean-page sentinel, then establish it as the observed baseline.
        // Resident restore must not rewrite this page; an accidental cold restore
        // would zero it. The data page below is the only frozen-dirty page.
        state.store_word(heap, 0x1122_3344).unwrap();
        state
            .memory_views
            .reset_dirty_for_owner(slot, &mut state.memory);

        // All runtime write paths mark the translated physical page. Retirement
        // freezes that set, and eviction reclaims its spans.
        state.store_word(data, 0xAABB_CCDD).unwrap();
        assert_eq!(
            state
                .memory_views
                .dirty_backend_pages(slot, &state.memory)
                .len(),
            1
        );
        let mut retire =
            MemoryTransaction::begin_with_images(&state.memory_views, &state.domain_images);
        host_call::memory::MemoryTransactionOps::retire_backing(&mut retire, first_view).unwrap();
        retire
            .commit(&mut state.memory_views, &mut state.memory)
            .unwrap();
        let retired_probe = state
            .memory_views
            .backing_probe(slot, &state.memory)
            .unwrap();
        assert_eq!(retired_probe.residency, BackingResidency::Retired);
        assert!(retired_probe.retire_ordinal.is_some());
        #[cfg(feature = "e07-lifetime-retain")]
        let retained = retained_pages(&state, slot);
        let resident_restore = MemoryTxnRequestV1::create_view_over(
            slot,
            domain_load_handle,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
            true,
        );
        assert_eq!(
            run_batch(&mut state, &resident_restore.to_le_bytes()),
            HCALL_OK,
            "matching RETIRED backing must restore only its frozen dirty pages"
        );
        let resident_view = batch_response(&mut state).0.created_view_id;
        #[cfg(feature = "e07-lifetime-retain")]
        assert_retained_pages(&state, slot, resident_view, &retained);
        let active_probe = state
            .memory_views
            .backing_probe(slot, &state.memory)
            .unwrap();
        assert_eq!(active_probe.residency, BackingResidency::Active);
        assert_eq!(active_probe.active_view_id, Some(resident_view));
        assert!(resident_view > first_view);
        assert!(active_probe.execution_epoch > retired_probe.execution_epoch);
        assert_eq!(state.memory_views.resolve_view(first_view), None);
        assert_eq!(state.load_word(data).unwrap(), 0xDADADADA);
        assert_eq!(
            state.load_word(heap).unwrap(),
            if cfg!(feature = "e07-cleanup-full-private-pages")
                || cfg!(feature = "e07-lifetime-retain")
            {
                0
            } else {
                0x1122_3344
            },
            "resident restore must obey its compiled restoration scope"
        );

        let retire_resident = MemoryTxnRequestV1::retire_backing(
            1,
            resident_view,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
        );
        assert_eq!(
            run_batch(&mut state, &retire_resident.to_le_bytes()),
            HCALL_OK
        );
        let expected_residency = evict_or_check_retained(&mut state, slot);
        assert_eq!(
            state
                .memory_views
                .backing_probe(slot, &state.memory)
                .unwrap()
                .residency,
            expected_residency
        );

        // EVICTED same-domain RESTORE deterministically degrades to a full cold
        // build and receives a fresh, monotonic view id with a clean dirty set.
        let evicted = MemoryTxnRequestV1::create_view_over(
            slot,
            domain_load_handle,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
            true,
        );
        assert_eq!(run_batch(&mut state, &evicted.to_le_bytes()), HCALL_OK);
        let second_view = batch_response(&mut state).0.created_view_id;
        assert!(second_view > resident_view);
        assert_eq!(state.memory_views.resolve_view(first_view), None);
        assert_eq!(state.load_word(data).unwrap(), 0xDADADADA);
        assert_eq!(
            state.load_word(heap).unwrap(),
            0,
            "evicted restore is a cold rebuild and must clear private heap pages"
        );
        assert!(
            state
                .memory_views
                .dirty_backend_pages(slot, &state.memory)
                .is_empty()
        );

        // A different load handle models a different domain. The real lifecycle
        // first retires the active generation; REPLACE then selects the resulting
        // RETIRED backing by owner_slot, with no stale view identity on the wire.
        let other_artifact = state.domain_images.resolve(image).unwrap().clone();
        let other_image = state.domain_images.insert(99, other_artifact).unwrap();
        let other_domain_load_handle = SINGLE_MEMBER_LOAD_HANDLE + 1;
        state
            .domain_images
            .register_load_alias(
                other_domain_load_handle,
                other_image,
                0,
                TXPLANE_SLOT_IMAGE_OFFSET,
            )
            .unwrap();
        let active_replace = MemoryTxnRequestV1::replace_backing(
            slot,
            other_domain_load_handle,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
        );
        let active_before = format!("{:?}", state.memory_views);
        assert_eq!(
            run_batch(&mut state, &active_replace.to_le_bytes()),
            HCALL_CONFLICT,
            "REPLACE must not destroy a still-ACTIVE generation"
        );
        assert_eq!(format!("{:?}", state.memory_views), active_before);
        let retire_second = MemoryTxnRequestV1::retire_backing(
            1,
            second_view,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
        );
        assert_eq!(
            run_batch(&mut state, &retire_second.to_le_bytes()),
            HCALL_OK
        );
        assert_eq!(
            state
                .memory_views
                .backing_probe(slot, &state.memory)
                .unwrap()
                .residency,
            BackingResidency::Retired
        );
        let replace = MemoryTxnRequestV1::replace_backing(
            slot,
            other_domain_load_handle,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
        );
        assert_eq!(run_batch(&mut state, &replace.to_le_bytes()), HCALL_OK);
        let third_view = batch_response(&mut state).0.created_view_id;
        assert!(third_view > second_view);
        assert_eq!(state.memory_views.resolve_view(second_view), None);
        let probe = state
            .memory_views
            .backing_probe(slot, &state.memory)
            .unwrap();
        assert_eq!(probe.domain_image_handle, other_domain_load_handle);
        assert_eq!(probe.residency, BackingResidency::Active);
        assert!(probe.dirty_backend_pages.is_empty());

        // This backend only has a few dozen allocator pages. A monotonic page
        // cursor exhausts quickly; real RETIRE→REPLACE cycles prove REPLACE
        // returns retired extents while logical view ids keep increasing.
        let mut active_view = third_view;
        let mut exhausted = false;
        for iteration in 0..32 {
            let target = if iteration % 2 == 0 {
                domain_load_handle
            } else {
                other_domain_load_handle
            };
            let retire = MemoryTxnRequestV1::retire_backing(
                1,
                active_view,
                0,
                MEMORY_TXN_REQUEST_V1_SIZE as u32,
            );
            assert_eq!(run_batch(&mut state, &retire.to_le_bytes()), HCALL_OK);
            let request = MemoryTxnRequestV1::replace_backing(
                slot,
                target,
                0,
                MEMORY_TXN_REQUEST_V1_SIZE as u32,
            );
            #[cfg(feature = "e07-lifetime-retain")]
            let before = format!("{:?}", state.memory_views);
            #[cfg(feature = "e07-lifetime-retain")]
            let old = retained_pages(&state, slot);
            let status = run_batch(&mut state, &request.to_le_bytes());
            #[cfg(feature = "e07-lifetime-retain")]
            if status != HCALL_OK {
                assert_eq!(
                    status,
                    txplane_abi::suite::stable_v1::core::HCALL_RESOURCE_EXHAUSTED
                );
                assert_eq!(format!("{:?}", state.memory_views), before);
                assert_eq!(retained_pages(&state, slot), old);
                exhausted = true;
                break;
            }
            assert_eq!(status, HCALL_OK);
            let next_view = batch_response(&mut state).0.created_view_id;
            #[cfg(feature = "e07-lifetime-retain")]
            assert_retained_pages(&state, slot, next_view, &old);
            assert!(next_view > active_view);
            assert_eq!(state.memory_views.resolve_view(active_view), None);
            active_view = next_view;
        }
        assert_eq!(
            exhausted,
            cfg!(feature = "e07-lifetime-retain"),
            "retain must hit the unchanged allocator budget; reclaim must finish all 32 cycles"
        );
    }

    /// A rejected install publishes nothing: the tables are byte-identical to what
    /// they were before the attempt.
    #[test]
    fn a_rejected_install_publishes_nothing() {
        let (mut state, _, domain_load_handle) = state_with_image(false);
        let before = format!("{:?}", state.memory_views);
        let invalid_slot = MemoryTxnRequestV1::create_view(
            4,
            domain_load_handle,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
        );
        assert_eq!(
            run_batch(&mut state, &invalid_slot.to_le_bytes()),
            HCALL_OUT_OF_BOUNDS
        );
        assert_eq!(format!("{:?}", state.memory_views), before);

        // And a slot that is already occupied cannot be installed over.
        activate_load(&mut state, domain_load_handle, 0);
        let occupied = format!("{:?}", state.memory_views);
        let duplicate = MemoryTxnRequestV1::create_view(
            0,
            domain_load_handle,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
        );
        let duplicate_status = run_batch(&mut state, &duplicate.to_le_bytes());
        assert_ne!(
            duplicate_status, HCALL_OK,
            "a second install into the same slot must fail"
        );
        assert_eq!(batch_response(&mut state).0.detail, duplicate_status);
        assert_eq!(format!("{:?}", state.memory_views), occupied);
    }

    /// T22: EVICTED + same-domain RESTORE degrades to cold, zeros the logical
    /// dirty-page count, and bumps the execution epoch.
    #[test]
    fn evicted_restore_degrades_to_cold() {
        let (mut state, _, domain_load_handle) = state_with_image(false);
        let slot = 2;
        let base = slot_base(slot);
        let data = base + TXPLANE_SLOT_IMAGE_OFFSET + 2 * MEMORY_PAGE_SIZE;

        // Create the first view (cold path, ACTIVE).
        let (first_view, _) = activate_load(&mut state, domain_load_handle, slot);

        // Establish a clean baseline, then write one dirty page.
        state
            .memory_views
            .reset_dirty_for_owner(slot, &mut state.memory);
        state.store_word(data, 0xDEAD_BEEF).unwrap();
        assert_eq!(
            state
                .memory_views
                .dirty_backend_pages(slot, &state.memory)
                .len(),
            1
        );

        // Retire → Retired, dirty page frozen, logical count accumulated.
        let mut retire =
            MemoryTransaction::begin_with_images(&state.memory_views, &state.domain_images);
        host_call::memory::MemoryTransactionOps::retire_backing(&mut retire, first_view).unwrap();
        retire
            .commit(&mut state.memory_views, &mut state.memory)
            .unwrap();
        let retired_probe = state
            .memory_views
            .backing_probe(slot, &state.memory)
            .unwrap();
        assert_eq!(retired_probe.residency, BackingResidency::Retired);
        assert_eq!(retired_probe.frozen_dirty_backend_pages.len(), 1);
        assert_eq!(
            state.memory_views.logical_dirty_page_count(slot),
            1,
            "retire accumulates dirty-page count"
        );

        // Evict → Evicted, logical count preserved (T19 elastic).
        let expected_residency = evict_or_check_retained(&mut state, slot);
        #[cfg(feature = "e07-lifetime-retain")]
        let retained = retained_pages(&state, slot);
        let evicted_probe = state
            .memory_views
            .backing_probe(slot, &state.memory)
            .unwrap();
        assert_eq!(evicted_probe.residency, expected_residency);
        assert_eq!(
            state.memory_views.logical_dirty_page_count(slot),
            1,
            "evict preserves logical dirty-page count"
        );

        // RESTORE with restore_backing=true → Evicted branch → cold path.
        // T21: logical_dirty_page_count must be zeroed by the Evicted branch
        // before the cold build proceeds.
        let evicted_restore = MemoryTxnRequestV1::create_view_over(
            slot,
            domain_load_handle,
            0,
            MEMORY_TXN_REQUEST_V1_SIZE as u32,
            true,
        );
        assert_eq!(
            run_batch(&mut state, &evicted_restore.to_le_bytes()),
            HCALL_OK,
            "EVICTED same-domain RESTORE must degrade to cold build"
        );
        let second_view = batch_response(&mut state).0.created_view_id;
        #[cfg(feature = "e07-lifetime-retain")]
        assert_retained_pages(&state, slot, second_view, &retained);
        assert!(second_view > first_view);
        assert_eq!(state.memory_views.resolve_view(first_view), None);

        let active_probe = state
            .memory_views
            .backing_probe(slot, &state.memory)
            .unwrap();
        assert_eq!(active_probe.residency, BackingResidency::Active);
        assert_eq!(active_probe.active_view_id, Some(second_view));
        assert!(
            active_probe.execution_epoch > retired_probe.execution_epoch,
            "cold build must bump execution epoch"
        );
        assert_eq!(
            state.memory_views.logical_dirty_page_count(slot),
            0,
            "T21: Evicted branch zeroes logical dirty-page count before cold build"
        );
        assert!(
            state
                .memory_views
                .dirty_backend_pages(slot, &state.memory)
                .is_empty(),
            "cold rebuild has a clean dirty bitmap"
        );
    }
}

#[cfg(all(test, feature = "e07-lifetime-retain", feature = "test-support"))]
#[path = "g5_p2_ecall_tests.rs"]
mod lifetime_p2_ecall_tests;

#[cfg(all(test, feature = "e07-lifetime", feature = "test-support"))]
#[path = "g5_p4_ecall_tests.rs"]
mod lifetime_p4_ecall_tests;
