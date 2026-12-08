//! Host-side control plane for the three ledger HCALLs.
//!
//! The concrete VM backend owns guest-memory translation. This module owns the
//! protocol ordering: import once, charge before effects are read, terminate on
//! successful stage/abort, and do not reclaim while borrowed material is live.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use txplane_abi::suite::{
    stable_v1::effect::{
        EffectStageRequestV1, validate_effect_stage_request,
    },
    stable_v1::ledger as stable_ledger,
};

use crate::{
    abi::{FailureMaterial, FeeSettlement, StagedExecutionResult},
    error::{ChainError, ErrorCode},
    ledger_abi::{FailureMaterialV1, TxExecutionInputV1, encode_tx_execution_input},
};

pub use crate::ledger_abi::{HCALL_EFFECT_ABORT, HCALL_EFFECT_STAGE, HCALL_STATE_IMPORT_TX};

/// Reclaim nonces are unique across every VM in the process, so a permit minted
/// by one VM cannot be presented to another. A per-instance counter would hand
/// every VM the same first nonce and make permits interchangeable.
static NEXT_RECLAIM_NONCE: AtomicU64 = AtomicU64::new(1);

/// Gas charged per byte copied out of a guest view.
///
/// T4 §7.3 requires an effect HCALL to charge before it reads, and reading is where
/// the cost actually is: a flat per-call fee prices a request that borrows nothing the
/// same as one that borrows megabytes, so the ceiling on material bytes ends up being the
/// only thing standing between a minimal budget and a maximal copy. Pricing the bytes
/// makes the budget itself the bound, which is what it is for.
const GAS_PER_MATERIAL_BYTE: u64 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum HcallStatus {
    Ok = txplane_abi::suite::stable_v1::core::HCALL_OK,
    InvalidArgument = txplane_abi::suite::stable_v1::core::HCALL_INVALID_ARGUMENT,
    InvalidHandle = txplane_abi::suite::stable_v1::core::HCALL_INVALID_HANDLE,
    OutOfBounds = txplane_abi::suite::stable_v1::core::HCALL_OUT_OF_BOUNDS,
    PermissionDenied = txplane_abi::suite::stable_v1::core::HCALL_PERMISSION_DENIED,
    ResourceExhausted = txplane_abi::suite::stable_v1::core::HCALL_RESOURCE_EXHAUSTED,
    NotFound = txplane_abi::suite::stable_v1::core::HCALL_NOT_FOUND,
    VersionMismatch = txplane_abi::suite::stable_v1::core::HCALL_VERSION_MISMATCH,
    Conflict = txplane_abi::suite::stable_v1::core::HCALL_CONFLICT,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportResult {
    pub status: HcallStatus,
    pub value: u32,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedFailureResult {
    pub failure: FailureMaterial,
    pub fee_settlement: FeeSettlement,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TerminalResult {
    Success(StagedExecutionResult),
    Failure(StagedFailureResult),
    OutOfGas,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VmLifecycle {
    Running,
    Terminated,
    Reclaiming,
    Reusable,
}

/// Unforgeable, single-use permission to begin whole-VM reclamation.
#[derive(Debug)]
pub struct ReclaimPermit {
    nonce: u64,
}

/// One existing object the transaction imports.
///
/// T4 §4.2 splits the work: only the caller can build canonical pages, and only
/// this side knows which ledger object they stand for. So the object arrives here as
/// bytes, the caller reports back the span it built, and that span has to reach the
/// kernel — which it can only do through the transaction input.
#[derive(Clone, Debug, Eq, PartialEq)]
struct ObjectSlot {
    host_object_handle: u32,
    layout_ref: u32,
    bytes: Arc<[u8]>,
    /// The canonical page span, once the caller has reported one. `None` until then,
    /// and never overwritten afterwards.
    span: Option<u32>,
}

/// Input authority retained before any UPDATE can be removed by effect screening.
#[cfg(feature = "riscv32-vm")]
#[derive(Clone, Debug)]
pub(crate) struct ImportedObjectAuthority {
    pub object_id: u32,
    pub host_object_handle: u32,
    pub object_type_id: u32,
    pub logical_length: u32,
    pub can_write: bool,
    pub root_ownership: Option<stable_ledger::RootOwnershipAuthority>,
}

#[derive(Debug)]
pub struct LedgerHcallRuntime {
    tx_input: Vec<u8>,
    objects: Vec<ObjectSlot>,
    #[cfg(feature = "riscv32-vm")]
    object_authority: Vec<ImportedObjectAuthority>,
    imported: bool,
    gas_limit: u64,
    gas_left: u64,
    lifecycle: VmLifecycle,
    terminal: Option<TerminalResult>,
    /// Exact effect request copied from the terminal HCALL. This is
    /// retained so the existing TX_EFFECT_CHECK payload can expose the same
    /// canonical bytes to typed security modules before chain commit.
    staged_effect_request: Option<Vec<u8>>,
    reclaim_nonce: Option<u64>,
    max_effect_material_bytes: u32,
    hcalls: u64,
    copied_bytes: u64,
    /// The transaction's total consumption, fixed at the terminal HCALL from the
    /// caller's authoritative balance. `None` until then.
    ///
    /// T4 §8.1 states the fee base as `GasUsed = GasLimit - gas_left`, where
    /// `gas_left` is the interpreter's balance — the only authoritative one there is
    /// (T1 §8 invariant 8). This side's own `gas_left` counts nothing but its own
    /// HCALL charges, so billing from it would price a transaction at a handful of
    /// boundary crossings and make every retired instruction free.
    authoritative_gas_used: Option<u64>,
    abi_suite_id: u32,
}

#[derive(Debug)]
pub enum EffectHcallOutcome {
    OutOfGas,
    Status(HcallStatus),
    Terminated(Option<ReclaimPermit>),
}

/// Why a backend could not turn a decoded request into host-owned material.
///
/// A [`Self::Status`] is a structure check: the guest gets an HCALL status and
/// keeps running. A [`Self::Fault`] is a trusted-implementation failure, which
/// terminates the VM without a reclaim permit. A [`Self::OutOfGas`] is neither —
/// the budget ran out partway through, so nothing is staged and no permit is
/// issued, and the guest does not keep running either.
#[derive(Debug)]
pub enum MaterializeError {
    Status(HcallStatus),
    Fault(ChainError),
    /// Copying would cross the balance. Reported from inside materialization,
    /// for work whose size only becomes known there; whatever the request
    /// declares up front is charged before materialization is even called.
    OutOfGas,
}

impl From<ChainError> for MaterializeError {
    fn from(error: ChainError) -> Self {
        Self::Fault(error)
    }
}

fn encode_package_tx_execution_input(
    package: &crate::abi::ExecutionPackage,
) -> Result<Vec<u8>, ChainError> {
    if !txplane_abi::suite::stable_v1::accepts_suite(package.abi_suite_id) {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "unsupported ABI Suite",
        ));
    }
    TxExecutionInputV1::try_from(package)
        .and_then(|value| encode_tx_execution_input(&value))
        .map_err(|error| {
            ChainError::new(
                ErrorCode::InvalidAbi,
                format!("invalid Stable TxExecutionInputV1: {error}"),
            )
        })
}

impl LedgerHcallRuntime {
    #[must_use]
    pub fn new(tx_input: Vec<u8>, gas_limit: u64) -> Self {
        Self::with_limits(
            tx_input,
            gas_limit,
            crate::abi::DEFAULT_MAX_EFFECT_MATERIAL_BYTES,
        )
    }

    #[must_use]
    pub fn with_limits(tx_input: Vec<u8>, gas_limit: u64, max_effect_material_bytes: u32) -> Self {
        Self {
            tx_input,
            objects: Vec::new(),
            #[cfg(feature = "riscv32-vm")]
            object_authority: Vec::new(),
            imported: false,
            gas_limit,
            gas_left: gas_limit,
            lifecycle: VmLifecycle::Running,
            terminal: None,
            staged_effect_request: None,
            reclaim_nonce: None,
            max_effect_material_bytes,
            hcalls: 0,
            copied_bytes: 0,
            authoritative_gas_used: None,
            abi_suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
        }
    }

    pub fn from_package(package: &crate::abi::ExecutionPackage) -> Result<Self, ChainError> {
        let payment = package.gas_payment.as_ref().ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "TxPlane ledger runtime requires GasPayment",
            )
        })?;
        let input = encode_package_tx_execution_input(package)?;
        if input.len() > usize::try_from(package.profile.max_tx_input_bytes).unwrap_or(usize::MAX) {
            return Err(ChainError::new(
                ErrorCode::ResourceLimitExceeded,
                "TxExecutionInputV1 exceeds MaxTxInputBytes",
            ));
        }
        let mut runtime = Self::with_limits(
            input,
            payment.gas_limit,
            package.profile.max_effect_material_bytes,
        );
        runtime.abi_suite_id = package.abi_suite_id;
        if package.object_imports.len() != package.object_inputs.len() {
            return Err(protocol_fault(
                "object imports and authority snapshots differ",
            ));
        }
        let root_handle = package
            .contract_manifests
            .iter()
            .position(|manifest| manifest.contract_artifact_id == package.entry_artifact.id)
            .ok_or_else(|| protocol_fault("root contract manifest is absent"))?;
        let root_plan = &package.contract_manifests[root_handle]
            .entry_abi
            .access_plan;
        #[cfg(feature = "riscv32-vm")]
        runtime
            .object_authority
            .reserve(package.object_imports.len());
        package
            .object_imports
            .iter()
            .zip(&package.object_inputs)
            .enumerate()
            .try_for_each(|(index, (import, snapshot))| {
                validate_native_import(
                    import,
                    snapshot,
                    package
                        .bound_state_access
                        .iter()
                        .filter(|a| a.object_import_ref as usize == index)
                        .map(|a| a.rights.0)
                        .chain(
                            package
                                .root_argument_access
                                .iter()
                                .filter(|a| a.object_import_ref as usize == index)
                                .map(|a| a.rights.0),
                        ),
                )?;
                let mut root_ownership = None;
                for access in package.root_argument_access.iter().filter(|access| {
                    access.object_import_ref as usize == index
                }) {
                    let binding = root_plan.argument_object_paths.iter()
                        .zip(&root_plan.object_bindings)
                        .find_map(|(path, binding)| (*path == access.value_path_id).then_some(binding));
                    let Some(binding) = binding.filter(|binding| {
                        binding.source == crate::abi::ObjectSource::SenderProvided
                            && binding.policy_id == txplane_abi::suite::stable_v1::entry_abi::OBJECT_POLICY_LINEAR_TRANSFER
                    }) else { continue };
                    // These facts come from the admitted transaction and ledger
                    // snapshot, never from the guest's ownership request.
                    if snapshot.owner != crate::abi::OwnerIdentity::Account(package.caller)
                        && snapshot.owner != crate::abi::OwnerIdentity::Address(
                            crate::abi::account_address_v1(package.caller))
                    {
                        return Err(protocol_fault("root by-value source is not sender-owned"));
                    }
                    let authority = stable_ledger::RootOwnershipAuthority {
                        contract_handle: root_handle as u32,
                        bound_state_key: binding.bound_state_key,
                        rights: access.rights.0 & stable_ledger::GRANT_RIGHTS_MASK,
                        logical_length: import.logical_length,
                    };
                    if root_ownership.is_some_and(|prior| prior != authority) {
                        return Err(protocol_fault("conflicting root ownership bindings"));
                    }
                    root_ownership = Some(authority);
                }
                #[cfg(feature = "riscv32-vm")]
                runtime.object_authority.push(ImportedObjectAuthority {
                    object_id: index as u32,
                    host_object_handle: import.host_object_handle,
                    object_type_id: import.object_type_id,
                    logical_length: import.logical_length,
                    can_write: snapshot.access_mode.allows_write(),
                    root_ownership,
                });
                Ok(())
            })?;
        // `object_imports` is the canonically ordered record list and `object_inputs`
        // holds the same objects' bodies in the same order, so the two zip. The caller
        // builds canonical pages from these bodies and reports each span back, which is
        // what fills in the `page_span_handle` the records were encoded without.
        runtime.set_shared_object_inputs(
            package
                .object_imports
                .iter()
                .zip(&package.object_inputs)
                .map(|(import, snapshot)| {
                    (
                        import.host_object_handle,
                        import.object_layout_ref,
                        snapshot.data.clone(),
                    )
                })
                .collect(),
        );
        Ok(runtime)
    }

    #[cfg(feature = "riscv32-vm")]
    pub(crate) fn object_authority(&self) -> &[ImportedObjectAuthority] {
        &self.object_authority
    }

    /// Encoded `TxExecutionInputV1` length, so a backend can bounds-check the
    /// guest destination before spending the one import opportunity.
    #[must_use]
    pub fn tx_input_len(&self) -> u32 {
        u32::try_from(self.tx_input.len()).unwrap_or(u32::MAX)
    }

    #[must_use]
    pub const fn abi_suite_id(&self) -> u32 {
        self.abi_suite_id
    }

    /// Records the objects this transaction imports, in `ObjectImport` order.
    ///
    /// Each is described to the caller, which builds its canonical pages and reports the
    /// span back through [`Self::bind_object_span`]. Until every one of them has a span,
    /// [`Self::can_import`] stays closed.
    pub fn set_object_inputs(&mut self, objects: Vec<(u32, u32, Vec<u8>)>) {
        self.set_shared_object_inputs(
            objects
                .into_iter()
                .map(|(h, l, b)| (h, l, b.into()))
                .collect(),
        );
    }

    fn set_shared_object_inputs(&mut self, objects: Vec<(u32, u32, Arc<[u8]>)>) {
        self.objects = objects
            .into_iter()
            .map(|(host_object_handle, layout_ref, bytes)| ObjectSlot {
                host_object_handle,
                layout_ref,
                bytes,
                span: None,
            })
            .collect();
    }

    /// How many existing objects this transaction imports.
    #[must_use]
    pub fn object_count(&self) -> u32 {
        u32::try_from(self.objects.len()).unwrap_or(u32::MAX)
    }

    /// Describes one imported object as `(host_object_handle, layout_ref, bytes)`.
    ///
    /// The logical length is `bytes.len()`, so a tail page can never disagree with it.
    /// An index this transaction does not have means the two sides disagree about the
    /// transaction, which is a fault rather than an absent object.
    pub fn object_material(&self, index: u32) -> Result<(u32, u32, &[u8]), ChainError> {
        let slot = self.object_slot(index)?;
        Ok((
            slot.host_object_handle,
            slot.layout_ref,
            slot.bytes.as_ref(),
        ))
    }

    #[cfg(feature = "riscv32-vm")]
    pub(crate) fn shared_object_material(
        &self,
        index: u32,
    ) -> Result<(u32, u32, Arc<[u8]>), ChainError> {
        let slot = self.object_slot(index)?;
        Ok((
            slot.host_object_handle,
            slot.layout_ref,
            Arc::clone(&slot.bytes),
        ))
    }

    /// Records the canonical page span the caller built for object `index`.
    ///
    /// Idempotence is not enough here: rebinding would let the kernel reach pages the
    /// host no longer regards as that object, so a second bind is refused outright. A
    /// span of zero names no span and is refused for the same reason.
    pub fn bind_object_span(&mut self, index: u32, span: u32) -> Result<(), ChainError> {
        if span == 0 {
            return Err(protocol_fault("page span 0 names no span"));
        }
        let position = self.object_position(index)?;
        if self.objects[position].span.is_some() {
            return Err(protocol_fault(
                "object span is already bound and must not move",
            ));
        }
        self.write_span_into_input(position, span)?;
        self.objects[position].span = Some(span);
        Ok(())
    }

    /// The span bound for object `index`, if the caller has reported one.
    #[must_use]
    pub fn bound_object_span(&self, index: u32) -> Option<u32> {
        self.object_slot(index).ok().and_then(|slot| slot.span)
    }

    fn object_slot(&self, index: u32) -> Result<&ObjectSlot, ChainError> {
        self.object_position(index).map(|at| &self.objects[at])
    }

    fn object_position(&self, index: u32) -> Result<usize, ChainError> {
        usize::try_from(index)
            .ok()
            .filter(|at| *at < self.objects.len())
            .ok_or_else(|| protocol_fault("object import index is outside this transaction"))
    }

    /// Bind only a validated stable input; opaque payloads are not executable ABI.
    fn write_span_into_input(&mut self, position: usize, span: u32) -> Result<(), ChainError> {
        if !txplane_abi::suite::stable_v1::accepts_suite(self.abi_suite_id) {
            return Err(protocol_fault("unsupported ABI Suite for span binding"));
        }
        let position =
            u32::try_from(position).map_err(|_| protocol_fault("object index overflow"))?;
        stable_ledger::bind_object_import_page_span(&mut self.tx_input, position, span)
            .map_err(|_| protocol_fault("cannot bind object span in Stable TxExecutionInputV1"))
    }

    fn tx_input_is_ready(&self) -> bool {
        txplane_abi::suite::stable_v1::accepts_suite(self.abi_suite_id)
            && stable_ledger::validate_tx_execution_input_ready(&self.tx_input).is_ok()
    }

    /// Whether a `HCALL_STATE_IMPORT_TX` could still succeed.
    ///
    /// An object without a span holds this closed (T4 §4.3): serving the input
    /// early would put a span of zero in front of the kernel, and the resulting fault
    /// would surface as a memory error far from its cause. A runtime with no input at
    /// all has nothing to serve, which is likewise not importable.
    #[must_use]
    pub fn can_import(&self) -> bool {
        matches!(self.lifecycle, VmLifecycle::Running)
            && !self.imported
            && !self.tx_input.is_empty()
            && self.objects.iter().all(|slot| slot.span.is_some())
            && self.tx_input_is_ready()
    }

    /// Counts one ledger HCALL, including those rejected on a structure check:
    /// a refused call still costs a boundary crossing.
    pub const fn record_hcall(&mut self) {
        self.hcalls = self.hcalls.saturating_add(1);
    }

    /// Ledger HCALLs issued so far.
    #[must_use]
    pub const fn hcalls(&self) -> u64 {
        self.hcalls
    }

    /// Bytes moved across the guest/host boundary: the imported transaction,
    /// every effect request, and every material synchronously copied out of a
    /// guest view.
    #[must_use]
    pub const fn copied_bytes(&self) -> u64 {
        self.copied_bytes
    }

    fn record_copy(&mut self, bytes: usize) {
        self.copied_bytes = self.copied_bytes.saturating_add(bytes as u64);
    }

    /// Whether an effect request plus everything it asks the host to copy out
    /// of guest views still fits the frozen `MaxEffectMaterialBytes`.
    fn within_material_budget(&self, request_bytes: usize, borrowed_bytes: u64) -> bool {
        u64::try_from(request_bytes)
            .ok()
            .and_then(|request| request.checked_add(borrowed_bytes))
            .is_some_and(|total| total <= u64::from(self.max_effect_material_bytes))
    }

    /// Implements `HCALL_STATE_IMPORT_TX`.
    ///
    /// An undersized output buffer receives no partial bytes and does not consume
    /// the one successful import opportunity. A backend that cannot write the
    /// returned bytes must refuse *before* calling this; see [`Self::can_import`]
    /// and [`Self::tx_input_len`].
    pub fn import_tx(&mut self, output_capacity: u32) -> ImportResult {
        #[cfg(feature = "workload-measurement")]
        let _span = crate::workload_stages::span("ledger.import_tx");
        if self.lifecycle != VmLifecycle::Running || self.imported {
            return ImportResult {
                status: HcallStatus::Conflict,
                value: 0,
                bytes: Vec::new(),
            };
        }
        // Nothing to serve, or an object whose pages the caller has not reported yet.
        // Both fail closed and neither consumes the one import opportunity: handing
        // over an input that names a span of zero is worse than refusing.
        if self.tx_input.is_empty()
            || self.objects.iter().any(|slot| slot.span.is_none())
            || !self.tx_input_is_ready()
        {
            return ImportResult {
                status: HcallStatus::NotFound,
                value: 0,
                bytes: Vec::new(),
            };
        }
        let required = u32::try_from(self.tx_input.len()).unwrap_or(u32::MAX);
        if output_capacity < required {
            return ImportResult {
                status: HcallStatus::OutOfBounds,
                value: required,
                bytes: Vec::new(),
            };
        }
        self.imported = true;
        self.record_copy(self.tx_input.len());
        ImportResult {
            status: HcallStatus::Ok,
            value: required,
            bytes: self.tx_input.clone(),
        }
    }

    /// Implements the non-returning success HCALL.
    ///
    /// `materialize` must synchronously copy every guest address, view, and
    /// VM-scoped page handle into host-owned data. It is not called if charging
    /// the HCALL would exhaust gas.
    pub fn stage<F>(
        &mut self,
        hcall_cost: u64,
        materialize: F,
    ) -> Result<Option<ReclaimPermit>, ChainError>
    where
        F: FnOnce(u64) -> Result<StagedExecutionResult, ChainError>,
    {
        self.require_running()?;
        if !self.charge(hcall_cost) {
            self.terminal = Some(TerminalResult::OutOfGas);
            self.lifecycle = VmLifecycle::Terminated;
            return Ok(None);
        }
        let staged = match materialize(self.gas_left) {
            Ok(staged) => staged,
            Err(error) => {
                self.lifecycle = VmLifecycle::Terminated;
                return Err(error);
            }
        };
        self.terminal = Some(TerminalResult::Success(staged));
        self.terminate_with_permit().map(Some)
    }

    /// Implements the non-returning failure HCALL.
    pub fn abort<F>(
        &mut self,
        hcall_cost: u64,
        materialize: F,
    ) -> Result<Option<ReclaimPermit>, ChainError>
    where
        F: FnOnce(u64) -> Result<StagedFailureResult, ChainError>,
    {
        self.require_running()?;
        if !self.charge(hcall_cost) {
            self.terminal = Some(TerminalResult::OutOfGas);
            self.lifecycle = VmLifecycle::Terminated;
            return Ok(None);
        }
        let failure = match materialize(self.gas_left) {
            Ok(failure) => failure,
            Err(error) => {
                self.lifecycle = VmLifecycle::Terminated;
                return Err(error);
            }
        };
        self.terminal = Some(TerminalResult::Failure(failure));
        self.terminate_with_permit().map(Some)
    }

    /// Parses `EffectStageRequestV1` only after charging succeeds, then asks the
    /// backend to resolve all VM-lifetime references synchronously.
    ///
    /// `read_request` is invoked only once the HCALL has been paid for, so an
    /// out-of-gas call never touches guest material. `materialize` receives the
    /// gas consumed so far, which is what the fee settlement is built from.
    pub fn stage_request<R, F>(
        &mut self,
        hcall_cost: u64,
        waterline: u64,
        read_request: R,
        materialize: F,
    ) -> Result<EffectHcallOutcome, ChainError>
    where
        R: FnOnce() -> Result<Vec<u8>, HcallStatus>,
        F: for<'a> FnOnce(
            EffectStageRequestV1<'a>,
            u64,
        ) -> Result<StagedExecutionResult, MaterializeError>,
    {
        #[cfg(feature = "workload-measurement")]
        let _span = crate::workload_stages::span("ledger.stage_request");
        self.require_running()?;
        if !self.charge_against(hcall_cost, waterline) {
            self.exhaust();
            return Ok(EffectHcallOutcome::OutOfGas);
        }
        let gas_used = self.gas_used_from(waterline, hcall_cost);
        let request = match {
            #[cfg(feature = "workload-measurement")]
            let _span = crate::workload_stages::span("ledger.stage_read");
            read_request()
        } {
            Ok(bytes) => bytes,
            Err(status) => return Ok(EffectHcallOutcome::Status(status)),
        };
        if request.len() > usize::try_from(self.max_effect_material_bytes).unwrap_or(usize::MAX) {
            return Ok(EffectHcallOutcome::Status(HcallStatus::OutOfBounds));
        }
        let request_bytes = request.len();
        self.record_copy(request_bytes);
        let canonical_request = request;
        if !txplane_abi::suite::stable_v1::accepts_suite(self.abi_suite_id) {
            return Ok(EffectHcallOutcome::Status(HcallStatus::VersionMismatch));
        }
        let request = match {
            #[cfg(feature = "workload-measurement")]
            let _span = crate::workload_stages::span("ledger.stage_validate");
            validate_effect_stage_request(&canonical_request)
        } {
            Ok(request) => request,
            Err(_) => return Ok(EffectHcallOutcome::Status(HcallStatus::InvalidArgument)),
        };
        // The request only carries bounded references; the bytes it points at
        // still have to be copied out of the guest. Charge them against the
        // same ceiling before materializing, so an oversized borrow is refused
        // instead of copied and then rejected.
        let declared = stage_borrow_bytes(&request);
        if !self.within_material_budget(request_bytes, declared) {
            return Ok(EffectHcallOutcome::Status(HcallStatus::OutOfBounds));
        }
        // The request states how much it will borrow, so the copy can be paid for
        // before a single byte of it is read (§7.3). A budget that cannot cover the
        // copy stops here, with nothing read and nothing staged.
        let Some(gas_used) = self.charge_material(declared, waterline, hcall_cost, gas_used) else {
            return Ok(EffectHcallOutcome::OutOfGas);
        };
        let staged = match {
            #[cfg(feature = "workload-measurement")]
            let _span = crate::workload_stages::span("ledger.stage_materialize");
            materialize(request, gas_used)
        } {
            Ok(staged) => staged,
            Err(MaterializeError::Status(status)) => {
                return Ok(EffectHcallOutcome::Status(status));
            }
            Err(MaterializeError::Fault(error)) => {
                self.lifecycle = VmLifecycle::Terminated;
                return Err(error);
            }
            Err(MaterializeError::OutOfGas) => {
                self.exhaust();
                return Ok(EffectHcallOutcome::OutOfGas);
            }
        };
        self.record_copy(staged_material_bytes(&staged));
        self.authoritative_gas_used = Some(gas_used);
        if self.abi_suite_id == txplane_abi::suite::stable_v1::SUITE_ID {
            self.staged_effect_request = Some(canonical_request);
        }
        self.terminal = Some(TerminalResult::Success(staged));
        Ok(EffectHcallOutcome::Terminated(Some(
            self.terminate_with_permit()?,
        )))
    }

    /// Parses `FailureMaterialV1` after charging and synchronously copies the
    /// optional panic message before the guest view can be reclaimed.
    pub fn abort_request<R, F>(
        &mut self,
        hcall_cost: u64,
        waterline: u64,
        read_request: R,
        materialize: F,
    ) -> Result<EffectHcallOutcome, ChainError>
    where
        R: FnOnce() -> Result<Vec<u8>, HcallStatus>,
        F: FnOnce(FailureMaterialV1, u64) -> Result<StagedFailureResult, MaterializeError>,
    {
        #[cfg(feature = "workload-measurement")]
        let _abort_span = crate::workload_stages::span("ledger.abort_request");
        self.require_running()?;
        if !self.charge_against(hcall_cost, waterline) {
            self.exhaust();
            return Ok(EffectHcallOutcome::OutOfGas);
        }
        let gas_used = self.gas_used_from(waterline, hcall_cost);
        let request = match {
            #[cfg(feature = "workload-measurement")]
            let _span = crate::workload_stages::span("ledger.abort_read");
            read_request()
        } {
            Ok(bytes) => bytes,
            Err(status) => return Ok(EffectHcallOutcome::Status(status)),
        };
        if request.len() > usize::try_from(self.max_effect_material_bytes).unwrap_or(usize::MAX) {
            return Ok(EffectHcallOutcome::Status(HcallStatus::OutOfBounds));
        }
        let request_bytes = request.len();
        self.record_copy(request_bytes);
        let request = match {
            #[cfg(feature = "workload-measurement")]
            let _span = crate::workload_stages::span("ledger.abort_validate");
            txplane_abi::suite::stable_v1::effect::validate_failure_material(&request)
        } {
            Ok(request) => request,
            Err(_) => return Ok(EffectHcallOutcome::Status(HcallStatus::InvalidArgument)),
        };
        let declared = u64::from(request.message_length);
        if !self.within_material_budget(request_bytes, declared) {
            return Ok(EffectHcallOutcome::Status(HcallStatus::OutOfBounds));
        }
        let Some(gas_used) = self.charge_material(declared, waterline, hcall_cost, gas_used) else {
            return Ok(EffectHcallOutcome::OutOfGas);
        };
        let failure = match {
            #[cfg(feature = "workload-measurement")]
            let _span = crate::workload_stages::span("ledger.abort_materialize");
            materialize(request, gas_used)
        } {
            Ok(failure) => failure,
            Err(MaterializeError::Status(status)) => {
                return Ok(EffectHcallOutcome::Status(status));
            }
            Err(MaterializeError::Fault(error)) => {
                self.lifecycle = VmLifecycle::Terminated;
                return Err(error);
            }
            Err(MaterializeError::OutOfGas) => {
                self.exhaust();
                return Ok(EffectHcallOutcome::OutOfGas);
            }
        };
        self.record_copy(failure.failure.message.len());
        self.authoritative_gas_used = Some(gas_used);
        #[cfg(feature = "workload-measurement")]
        crate::workload_stages::failure_boundary("ledger.abort_accepted");
        self.terminal = Some(TerminalResult::Failure(failure));
        Ok(EffectHcallOutcome::Terminated(Some(
            self.terminate_with_permit()?,
        )))
    }

    /// Trusted-implementation fault path: the VM stops without having staged or
    /// aborted, so there is no borrowed material and no reclaim permit.
    ///
    /// Idempotent, and never downgrades a VM that already terminated normally.
    pub const fn terminate_on_fault(&mut self) {
        if matches!(self.lifecycle, VmLifecycle::Running) {
            self.lifecycle = VmLifecycle::Terminated;
        }
    }

    /// Interpreter-owned out-of-gas path. It bypasses both effect HCALLs and
    /// therefore creates no reclaim permit.
    pub fn interpreter_out_of_gas(&mut self) -> Result<(), ChainError> {
        self.require_running()?;
        #[cfg(feature = "workload-measurement")]
        crate::workload_stages::failure_boundary("ledger.interpreter_out_of_gas");
        self.gas_left = 0;
        self.terminal = Some(TerminalResult::OutOfGas);
        self.lifecycle = VmLifecycle::Terminated;
        Ok(())
    }

    pub fn begin_vm_reclaim(&mut self, permit: &ReclaimPermit) -> Result<(), ChainError> {
        if self.lifecycle != VmLifecycle::Terminated || self.reclaim_nonce != Some(permit.nonce) {
            return Err(protocol_fault("invalid or already consumed reclaim permit"));
        }
        self.reclaim_nonce = None;
        self.lifecycle = VmLifecycle::Reclaiming;
        Ok(())
    }

    /// Direct cleanup entry used only by interpreter out-of-gas and trusted
    /// implementation faults, which never borrow effect material.
    pub fn begin_direct_reclaim(&mut self) -> Result<(), ChainError> {
        let direct = matches!(self.terminal, Some(TerminalResult::OutOfGas))
            || (self.terminal.is_none() && self.lifecycle == VmLifecycle::Terminated);
        if !direct || self.reclaim_nonce.is_some() {
            return Err(protocol_fault(
                "direct reclaim is forbidden for an effect HCALL",
            ));
        }
        self.lifecycle = VmLifecycle::Reclaiming;
        Ok(())
    }

    pub fn finish_vm_reclaim(&mut self) -> Result<(), ChainError> {
        if self.lifecycle != VmLifecycle::Reclaiming {
            return Err(protocol_fault("VM is not reclaiming"));
        }
        self.lifecycle = VmLifecycle::Reusable;
        Ok(())
    }

    #[must_use]
    pub const fn gas_left(&self) -> u64 {
        self.gas_left
    }

    /// What the transaction consumed, for both the fee settlement and the receipt.
    ///
    /// After a terminal HCALL this is the figure derived from the caller's authoritative
    /// balance; before one, and for a caller that has no separate balance, it is this
    /// side's own accounting. Both readers go through here, so the receipt and the fee
    /// can never disagree about what was spent.
    #[must_use]
    pub const fn gas_used(&self) -> u64 {
        match self.authoritative_gas_used {
            Some(used) => used,
            None => self.gas_limit - self.gas_left,
        }
    }

    /// Work charged by ledger services only, excluding the VM's prior work.
    /// Port callers take a delta per call; the receipt still uses `gas_used()`.
    #[cfg(any(feature = "riscv32-vm", test))]
    pub(crate) const fn service_gas_used(&self) -> u64 {
        self.gas_limit - self.gas_left
    }

    /// Cumulative ledger-only work for the VM settlement cursor.
    #[cfg(any(feature = "riscv32-vm", test))]
    pub(crate) const fn ledger_gas_spent(&self) -> u64 {
        self.service_gas_used()
    }

    /// The total implied by `waterline`, the caller's balance at the start of an HCALL
    /// that has just been charged `hcall_cost`.
    ///
    /// Pure, and committed to [`Self::authoritative_gas_used`] only once the call has
    /// actually terminated the VM. A call that gets as far as charging and then fails a
    /// structure check leaves the guest running, and fixing the total there would bill a
    /// later termination at the earlier moment's balance.
    const fn gas_used_from(&self, waterline: u64, hcall_cost: u64) -> u64 {
        self.gas_limit
            .saturating_sub(waterline.saturating_sub(hcall_cost))
    }

    /// Charges for a copy of `declared` bytes, returning the revised total.
    ///
    /// `None` means the balance cannot cover it, and the caller must stop without
    /// reading anything: the point of charging here rather than after materialization is
    /// that an unaffordable copy never happens at all (T4 §7.3).
    fn charge_material(
        &mut self,
        declared: u64,
        waterline: u64,
        hcall_cost: u64,
        gas_used: u64,
    ) -> Option<u64> {
        let cost = declared.saturating_mul(GAS_PER_MATERIAL_BYTE);
        if cost == 0 {
            return Some(gas_used);
        }
        // Against what the waterline still holds after this HCALL's own fee.
        if !self.charge_against(cost, waterline.saturating_sub(hcall_cost)) {
            self.exhaust();
            return None;
        }
        Some(self.gas_used_from(waterline, hcall_cost.saturating_add(cost)))
    }

    /// Ends the VM out of gas: nothing staged, no permit, and the whole limit spent
    /// (T4 §8.1).
    fn exhaust(&mut self) {
        #[cfg(feature = "workload-measurement")]
        crate::workload_stages::failure_boundary("ledger.hcall_out_of_gas");
        self.gas_left = 0;
        self.terminal = Some(TerminalResult::OutOfGas);
        self.lifecycle = VmLifecycle::Terminated;
    }

    #[must_use]
    pub fn terminal_result(&self) -> Option<&TerminalResult> {
        self.terminal.as_ref()
    }

    /// Canonical Effect V2 wire for the already-validated terminal
    /// stage. It remains host-private and does not define a new guest ABI.
    #[must_use]
    pub fn terminal_effect_request(&self) -> Option<&[u8]> {
        self.staged_effect_request.as_deref()
    }

    #[cfg(all(test, feature = "riscv32-vm"))]
    pub(crate) fn is_reusable_for_test(&self) -> bool {
        self.lifecycle == VmLifecycle::Reusable
    }

    fn require_running(&self) -> Result<(), ChainError> {
        if self.lifecycle == VmLifecycle::Running {
            Ok(())
        } else {
            Err(protocol_fault("ledger HCALL issued after VM termination"))
        }
    }

    fn charge(&mut self, amount: u64) -> bool {
        if amount > self.gas_left {
            self.gas_left = 0;
            false
        } else {
            self.gas_left -= amount;
            true
        }
    }

    /// Charges `amount` against whichever budget is tighter: this runtime's own, or the
    /// caller's remaining balance.
    ///
    /// T1 §8 invariant 8 gives the interpreter the only authoritative balance, so a
    /// caller that has one passes it here as `waterline` and this side may not spend past
    /// it. Clamping the *cost* to the waterline instead would make an exhausted caller
    /// pay nothing and sail through, which is the opposite of running out of gas.
    fn charge_against(&mut self, amount: u64, waterline: u64) -> bool {
        if amount > waterline {
            self.gas_left = 0;
            return false;
        }
        self.charge(amount)
    }

    fn terminate_with_permit(&mut self) -> Result<ReclaimPermit, ChainError> {
        let nonce = NEXT_RECLAIM_NONCE.fetch_add(1, Ordering::Relaxed);
        if nonce == 0 {
            return Err(protocol_fault("reclaim nonce exhausted"));
        }
        self.lifecycle = VmLifecycle::Terminated;
        self.reclaim_nonce = Some(nonce);
        Ok(ReclaimPermit { nonce })
    }
}

/// Recheck host imports against the native snapshot before publishing authority.
fn validate_native_import(
    import: &crate::abi::ObjectImport,
    snapshot: &crate::abi::ObjectSnapshot,
    mut rights: impl Iterator<Item = u32>,
) -> Result<(), ChainError> {
    use crate::abi::ObjectRights;
    if import.ledger_object_id != snapshot.id || import.input_version != snapshot.version {
        return Err(protocol_fault("object authority names a different import"));
    }
    if import.logical_length as usize != snapshot.data.len() {
        return Err(protocol_fault(
            "object import range differs from native body",
        ));
    }
    let limit = ObjectRights::READ.0
        | if snapshot.access_mode.allows_write() {
            ObjectRights::WRITE.0
        } else {
            0
        }
        | if snapshot.access_mode.allows_delete() {
            ObjectRights::DELETE.0
        } else {
            0
        };
    if rights.any(|value| value & !limit != 0) {
        return Err(protocol_fault(
            "root access exceeds native object authority",
        ));
    }
    Ok(())
}

/// Bytes a stage request declares it will borrow: object bodies, event topics
/// and payloads, and the root result. Quote the bounded descriptors before
/// consulting authority or write watches; filtering an untouched UPDATE later
/// does not retroactively change the declared quote. DELETE has zero body length.
/// Lengths and counts are bounded by the validated wire, and sums use `u64`.
fn stage_borrow_bytes(request: &EffectStageRequestV1<'_>) -> u64 {
    let objects: u64 = request
        .object_materials()
        .map(|object| u64::from(object.logical_length))
        .sum();
    let events: u64 = request
        .event_materials()
        .map(|event| u64::from(event.topics_length) + u64::from(event.payload_length))
        .sum();
    objects + events + u64::from(request.root_result.result_length)
}

/// Bytes the host had to copy out of guest views to own this staged result.
fn staged_material_bytes(staged: &StagedExecutionResult) -> usize {
    let events: usize = staged
        .events
        .iter()
        .map(|event| event.topics.len().saturating_add(event.payload.len()))
        .sum();
    let objects: usize = staged
        .object_materials
        .iter()
        .map(|material| material.data.len())
        .sum();
    let returned = match &staged.outcome {
        crate::abi::ExecutionOutcome::Return(root) => root.bytes.len(),
        _ => 0,
    };
    events.saturating_add(objects).saturating_add(returned)
}

fn protocol_fault(message: &str) -> ChainError {
    ChainError::new(ErrorCode::VmExecutionFailed, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        abi::{ExecutionOutcome, FailureKind, RootResult},
        ledger_abi::{
            EffectStageRequestV1, FAILURE_USER_PANIC, FailureMaterialV1, encode_failure_material,
        },
    };

    #[test]
    fn native_import_rechecks_identity_exact_range_and_rights() {
        use crate::abi::{AccessMode, ObjectImport, ObjectSnapshot, OwnerIdentity};
        let mut source = ObjectSnapshot {
            id: 10,
            version: 7,
            owner: OwnerIdentity::Account(42),
            data: vec![1; 16].into(),
            access_mode: AccessMode::Read,
        };
        let mut import = ObjectImport {
            host_object_handle: 1,
            ledger_object_id: 10,
            input_version: 7,
            page_span_handle: 0,
            object_type_id: 1,
            object_layout_ref: 1,
            logical_length: 16,
        };
        assert!(validate_native_import(&import, &source, [1].into_iter()).is_ok());
        for rights in [3, 5, 7, 0x80000001] {
            assert!(validate_native_import(&import, &source, [rights].into_iter()).is_err());
        }
        source.access_mode = AccessMode::WriteDelete;
        assert!(validate_native_import(&import, &source, [1, 3, 7].into_iter()).is_ok());
        for length in [0, 15, 17, 4096] {
            import.logical_length = length;
            assert!(validate_native_import(&import, &source, [1].into_iter()).is_err());
        }
        import.logical_length = 16;
        import.input_version = 6;
        assert!(validate_native_import(&import, &source, [1].into_iter()).is_err());
        import.input_version = 7;
        import.ledger_object_id = 11;
        assert!(validate_native_import(&import, &source, [1].into_iter()).is_err());
    }

    fn success(gas_left: u64) -> StagedExecutionResult {
        StagedExecutionResult {
            transaction_id: 1,
            outcome: ExecutionOutcome::Return(RootResult::default()),
            object_materials: Vec::new(),
            events: Vec::new(),
            fee_settlement: FeeSettlement {
                gas_object_id: 9,
                gas_used: 100 - gas_left,
                fee_amount: 100 - gas_left,
            },
        }
    }

    #[test]
    fn import_is_atomic_and_succeeds_once() {
        let input = crate::ledger_abi::test_input(Vec::new());
        let length = input.len() as u32;
        let mut runtime = LedgerHcallRuntime::new(input, 100);
        let short = runtime.import_tx(length - 1);
        assert_eq!(short.status, HcallStatus::OutOfBounds);
        assert!(short.bytes.is_empty());
        assert_eq!(runtime.import_tx(length).status, HcallStatus::Ok);
        assert_eq!(runtime.import_tx(length).status, HcallStatus::Conflict);
    }

    #[test]
    fn stage_charges_then_materializes_and_gates_reclaim() {
        let mut runtime = LedgerHcallRuntime::new(Vec::new(), 100);
        let permit = runtime
            .stage(7, |gas_left| Ok(success(gas_left)))
            .expect("stage")
            .expect("permit");
        assert_eq!(runtime.gas_left(), 93);
        assert!(matches!(
            runtime.terminal_result(),
            Some(TerminalResult::Success(_))
        ));
        runtime.begin_vm_reclaim(&permit).expect("begin reclaim");
        runtime.finish_vm_reclaim().expect("finish reclaim");
    }

    #[test]
    fn out_of_gas_does_not_read_material_or_create_a_permit() {
        let mut runtime = LedgerHcallRuntime::new(Vec::new(), 3);
        let mut read = false;
        let permit = runtime
            .stage(4, |_| {
                read = true;
                Ok(success(0))
            })
            .expect("out of gas");
        assert!(permit.is_none());
        assert!(!read);
        assert_eq!(runtime.gas_left(), 0);
        assert!(matches!(
            runtime.terminal_result(),
            Some(TerminalResult::OutOfGas)
        ));
        runtime.begin_direct_reclaim().expect("direct reclaim");
        runtime.finish_vm_reclaim().expect("finish reclaim");
    }

    #[test]
    fn abort_copies_failure_and_uses_the_same_reclaim_barrier() {
        let raw = FailureMaterialV1 {
            kind: FAILURE_USER_PANIC,
            error_code: 17,
            source_frame_id: 2,
            source_contract_handle: 3,
            message_memory_view_id: 4,
            message_address: 0x1000,
            message_length: 5,
            reserved: 0,
        };
        let request = encode_failure_material(&raw).expect("failure encoding");
        let mut runtime = LedgerHcallRuntime::new(Vec::new(), 100);
        let permit = match runtime
            .abort_request(
                6,
                100,
                || Ok(request.clone()),
                |raw, gas_used| {
                    Ok(StagedFailureResult {
                        failure: FailureMaterial {
                            kind: FailureKind::UserPanic,
                            error_code: raw.error_code,
                            source_frame_id: raw.source_frame_id,
                            source_contract_handle: raw.source_contract_handle,
                            message: b"panic".to_vec(),
                        },
                        fee_settlement: FeeSettlement {
                            gas_object_id: 9,
                            gas_used,
                            fee_amount: gas_used,
                        },
                    })
                },
            )
            .expect("abort")
        {
            EffectHcallOutcome::Terminated(Some(permit)) => permit,
            other => panic!("expected permit, got {other:?}"),
        };
        assert!(matches!(
            runtime.terminal_result(),
            Some(TerminalResult::Failure(_))
        ));
        runtime.begin_vm_reclaim(&permit).expect("begin reclaim");
        runtime.finish_vm_reclaim().expect("finish reclaim");
    }

    #[test]
    fn malformed_effect_request_returns_status_and_stays_running() {
        let mut runtime = LedgerHcallRuntime::new(Vec::new(), 100);
        let outcome = runtime
            .stage_request(4, 100, || Ok(vec![0; 3]), |_, _| Ok(success(96)))
            .expect("malformed stage request");
        assert!(matches!(
            outcome,
            EffectHcallOutcome::Status(HcallStatus::InvalidArgument)
        ));
        assert_eq!(runtime.gas_left(), 96);
        assert!(runtime.terminal_result().is_none());
        let permit = runtime
            .stage(1, |gas_left| Ok(success(gas_left)))
            .expect("later stage")
            .expect("permit");
        runtime.begin_vm_reclaim(&permit).expect("begin reclaim");
        runtime.finish_vm_reclaim().expect("finish reclaim");
    }

    #[test]
    fn a_reclaim_permit_cannot_be_consumed_twice() {
        let mut runtime = LedgerHcallRuntime::new(Vec::new(), 100);
        let permit = runtime
            .stage(1, |gas_left| Ok(success(gas_left)))
            .expect("stage")
            .expect("permit");
        let nonce = permit.nonce;
        runtime.begin_vm_reclaim(&permit).expect("first reclaim");
        // Replaying the very same nonce must not re-enter reclamation.
        runtime
            .begin_vm_reclaim(&ReclaimPermit { nonce })
            .expect_err("second reclaim");
        runtime.finish_vm_reclaim().expect("finish reclaim");
    }

    #[test]
    fn a_forged_reclaim_permit_is_refused() {
        let mut runtime = LedgerHcallRuntime::new(Vec::new(), 100);
        let permit = runtime
            .stage(1, |gas_left| Ok(success(gas_left)))
            .expect("stage")
            .expect("permit");
        runtime
            .begin_vm_reclaim(&ReclaimPermit {
                nonce: permit.nonce.wrapping_add(1),
            })
            .expect_err("forged nonce");
        // The genuine permit still works, so the refusal did not consume it.
        runtime.begin_vm_reclaim(&permit).expect("genuine permit");
        runtime.finish_vm_reclaim().expect("finish reclaim");
    }

    #[test]
    fn a_permit_minted_by_another_vm_is_refused() {
        let mut first = LedgerHcallRuntime::new(Vec::new(), 100);
        let mut second = LedgerHcallRuntime::new(Vec::new(), 100);
        let first_permit = first
            .stage(1, |gas_left| Ok(success(gas_left)))
            .expect("first stage")
            .expect("first permit");
        let second_permit = second
            .stage(1, |gas_left| Ok(success(gas_left)))
            .expect("second stage")
            .expect("second permit");
        // Nonces are process-global, so the two VMs never share one.
        assert_ne!(first_permit.nonce, second_permit.nonce);
        second
            .begin_vm_reclaim(&first_permit)
            .expect_err("cross-VM permit");
        second.begin_vm_reclaim(&second_permit).expect("own permit");
        second.finish_vm_reclaim().expect("finish reclaim");
    }

    #[test]
    fn an_outstanding_permit_blocks_the_direct_reclaim_path() {
        let mut runtime = LedgerHcallRuntime::new(Vec::new(), 100);
        let permit = runtime
            .stage(1, |gas_left| Ok(success(gas_left)))
            .expect("stage")
            .expect("permit");
        // The no-permit path belongs to OutOfGas; an effect HCALL must not be
        // able to skip its own barrier.
        runtime
            .begin_direct_reclaim()
            .expect_err("direct reclaim after an effect HCALL");
        runtime.begin_vm_reclaim(&permit).expect("begin reclaim");
        runtime.finish_vm_reclaim().expect("finish reclaim");
    }

    #[test]
    fn borrowed_material_beyond_the_cap_is_refused_before_materializing() {
        use crate::ledger_abi::{
            EffectStageRequestV1, EventMaterialV1, encode_effect_stage_request,
        };

        let request = EffectStageRequestV1 {
            object_materials: Vec::new(),
            write_epochs: Vec::new(),
            ownership_materials: Vec::new(),
            recipient_bytes: Vec::new(),
            event_materials: vec![EventMaterialV1 {
                source_frame_id: 1,
                emitter_contract_handle: 1,
                event_type: 1,
                topics_address: 0x1000,
                topics_length: 4,
                payload_address: 0x2000,
                // Declared alone this dwarfs the cap, but the request buffer
                // holding it is tiny.
                payload_length: 4096,
            }],
            root_memory_view_id: 1,
            result_address: 0,
            result_length: 0,
            object_projections: Vec::new(),
        };
        let encoded = encode_effect_stage_request(&request).expect("encode");
        let cap = u32::try_from(encoded.len()).expect("cap") + 64;
        let mut runtime = LedgerHcallRuntime::with_limits(Vec::new(), 100, cap);
        let mut materialized = false;
        let outcome = runtime
            .stage_request(
                1,
                100,
                || Ok(encoded.clone()),
                |_, _| {
                    materialized = true;
                    Ok(success(99))
                },
            )
            .expect("stage request");
        assert!(matches!(
            outcome,
            EffectHcallOutcome::Status(HcallStatus::OutOfBounds)
        ));
        assert!(!materialized, "oversized borrow must not be copied");
        assert!(runtime.terminal_result().is_none());
    }

    /// A caller whose own balance cannot cover the HCALL runs out of gas, even when this
    /// runtime's budget is untouched. Clamping the cost to the waterline instead would
    /// make an exhausted caller pay nothing and stage successfully.
    #[test]
    fn an_exhausted_waterline_is_out_of_gas_rather_than_a_free_hcall() {
        let mut runtime = LedgerHcallRuntime::new(Vec::new(), 100);
        let mut materialized = false;
        let outcome = runtime
            .stage_request(
                1,
                0,
                || Ok(Vec::new()),
                |_, _| {
                    materialized = true;
                    Ok(success(99))
                },
            )
            .expect("an exhausted waterline is not a fault");
        assert!(matches!(outcome, EffectHcallOutcome::OutOfGas));
        assert!(!materialized, "nothing may be read after out of gas");
        assert!(matches!(
            runtime.terminal_result(),
            Some(TerminalResult::OutOfGas)
        ));
        runtime
            .begin_direct_reclaim()
            .expect("out of gas reclaims directly");
    }

    /// A stage request that borrows nothing: enough to reach termination, with no guest
    /// range for these cases to have to resolve.
    fn empty_stage_request() -> Vec<u8> {
        crate::ledger_abi::encode_effect_stage_request(&EffectStageRequestV1 {
            object_materials: Vec::new(),
            write_epochs: Vec::new(),
            ownership_materials: Vec::new(),
            recipient_bytes: Vec::new(),
            event_materials: Vec::new(),
            root_memory_view_id: 0,
            result_address: 0,
            result_length: 0,
            object_projections: Vec::new(),
        })
        .expect("stage request encodes")
    }

    fn suite4_stage_request() -> Vec<u8> {
        use txplane_abi::suite::stable_v1::effect::{
            INVALID_FRAME_ID, INVALID_GRANT_ID, LEDGER_UPDATE, ObjectMaterialV1,
            RootResultMaterialV1, encode_effect_stage_into,
        };

        let mut bytes = vec![0u8; 128];
        let written = encode_effect_stage_into(
            &mut bytes,
            &[ObjectMaterialV1 {
                object_id: 0,
                operation: LEDGER_UPDATE,
                object_type_id: 1,
                materialization_ref: 1,
                logical_length: 1,
                write_epoch_first: 0,
                write_epoch_count: 0,
                ownership_ref: 0,
                lifecycle_grant_id: INVALID_GRANT_ID,
                lifecycle_frame_id: INVALID_FRAME_ID,
            }],
            &[],
            &[],
            RootResultMaterialV1::default(),
            &[],
        )
        .expect("stage request encodes");
        bytes.truncate(written as usize);
        bytes
    }

    #[test]
    fn object_body_quote_covers_caps_oog_and_success_for_stable_v1() {
        let current = suite4_stage_request();
        for suite in [txplane_abi::suite::stable_v1::SUITE_ID] {
            let bytes = &current;
            for (cap_extra, waterline) in [(0, 100), (1, 1), (1, 2)] {
                let cap = bytes.len() as u32 + cap_extra;
                let mut runtime = LedgerHcallRuntime::with_limits(Vec::new(), 100, cap);
                runtime.abi_suite_id = suite;
                let mut materialized = false;
                let outcome = runtime
                    .stage_request(
                        1,
                        waterline,
                        || Ok(bytes.clone()),
                        |_, gas_used| {
                            materialized = true;
                            assert_eq!((cap_extra, waterline), (1, 2));
                            assert_eq!(gas_used, 100);
                            Ok(success(gas_used))
                        },
                    )
                    .unwrap();
                match (cap_extra, waterline) {
                    (0, _) => {
                        assert!(matches!(
                            outcome,
                            EffectHcallOutcome::Status(HcallStatus::OutOfBounds)
                        ));
                        assert!(!materialized);
                        assert!(runtime.terminal_result().is_none());
                    }
                    (_, 1) => {
                        assert!(matches!(outcome, EffectHcallOutcome::OutOfGas));
                        assert!(!materialized);
                        assert_eq!(runtime.terminal_result(), Some(&TerminalResult::OutOfGas));
                    }
                    _ => {
                        assert!(matches!(outcome, EffectHcallOutcome::Terminated(Some(_))));
                        assert!(materialized);
                        assert_eq!(runtime.ledger_gas_spent(), 2);
                    }
                }
            }
        }
    }

    #[test]
    fn e04_duplicate_stage_and_abort_after_stage_do_not_read_or_charge() {
        let mut runtime = LedgerHcallRuntime::new(Vec::new(), 1_000);
        runtime.abi_suite_id = txplane_abi::suite::stable_v1::SUITE_ID;
        let result = runtime
            .stage_request(
                1,
                1_000,
                || Ok(suite4_stage_request()),
                |_, _| Ok(success(0)),
            )
            .unwrap();
        assert!(matches!(result, EffectHcallOutcome::Terminated(Some(_))));
        let gas = (
            runtime.gas_left(),
            runtime.gas_used(),
            runtime.service_gas_used(),
        );
        let material = runtime.staged_effect_request.clone();
        for _ in 0..2 {
            assert!(
                runtime
                    .stage_request(
                        1,
                        999,
                        || panic!("duplicate stage read material"),
                        |_, _| panic!("duplicate stage materialized effects")
                    )
                    .is_err()
            );
            assert!(
                runtime
                    .abort_request(
                        1,
                        999,
                        || panic!("abort after stage read material"),
                        |_, _| panic!("abort after stage materialized failure")
                    )
                    .is_err()
            );
            assert_eq!(
                (
                    runtime.gas_left(),
                    runtime.gas_used(),
                    runtime.service_gas_used()
                ),
                gas
            );
            assert_eq!(runtime.staged_effect_request, material);
            assert!(matches!(runtime.terminal, Some(TerminalResult::Success(_))));
        }
    }

    #[test]
    fn effect_decoder_is_selected_by_suite_without_wire_fallback() {
        let suite4_bytes = suite4_stage_request();
        let mut legacy = LedgerHcallRuntime::new(Vec::new(), 1_000);
        legacy.abi_suite_id = 4;
        let mut materialized = false;
        let rejected = legacy
            .stage_request(
                1,
                1_000,
                || Ok(suite4_bytes.clone()),
                |_, _| {
                    materialized = true;
                    Ok(success(0))
                },
            )
            .expect("wrong family is a status failure");
        assert!(matches!(
            rejected,
            EffectHcallOutcome::Status(HcallStatus::VersionMismatch)
        ));
        assert!(!materialized);

        let mut suite4 = LedgerHcallRuntime::new(Vec::new(), 1_000);
        suite4.abi_suite_id = txplane_abi::suite::stable_v1::SUITE_ID;
        let accepted = suite4
            .stage_request(
                1,
                1_000,
                || Ok(suite4_bytes),
                |decoded, _| {
                    assert_eq!(decoded.object_materials().count(), 1);
                    assert_eq!(decoded.event_materials().count(), 0);
                    Ok(success(0))
                },
            )
            .expect("the ledger accepts Effect V2");
        assert!(matches!(accepted, EffectHcallOutcome::Terminated(Some(_))));

        // Archived 48 + 32 + 24 byte Effect V1 layout, not a Stable encoder.
        let legacy_bytes: Vec<u8> = [
            48_u32,
            104,
            48,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            80,
            24,
            0,
            crate::ledger_abi::LEDGER_UPDATE,
            1,
            1,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
        let mut suite4 = LedgerHcallRuntime::new(Vec::new(), 1_000);
        suite4.abi_suite_id = txplane_abi::suite::stable_v1::SUITE_ID;
        let rejected = suite4
            .stage_request(1, 1_000, || Ok(legacy_bytes), |_, _| Ok(success(0)))
            .expect("wrong family is a status failure");
        assert!(matches!(
            rejected,
            EffectHcallOutcome::Status(HcallStatus::InvalidArgument)
        ));
    }

    /// The fee base is the caller's authoritative balance, not this side's accounting.
    ///
    /// A caller that has already burned most of its budget on work this side never saw
    /// must still be billed for it (T4 §8.1). Billing from `gas_left` here would
    /// price the transaction at a couple of boundary crossings and make every retired
    /// instruction free.
    #[test]
    fn the_fee_base_comes_from_the_callers_balance() {
        const LIMIT: u64 = 1_000;
        const SPENT_BY_CALLER: u64 = 900;
        let mut runtime = LedgerHcallRuntime::new(Vec::new(), LIMIT);
        let mut billed = None;
        let outcome = runtime
            .stage_request(
                1,
                LIMIT - SPENT_BY_CALLER,
                || Ok(empty_stage_request()),
                |_, gas_used| {
                    billed = Some(gas_used);
                    Ok(success(0))
                },
            )
            .expect("stage");
        assert!(matches!(outcome, EffectHcallOutcome::Terminated(Some(_))));

        // 900 already spent by the caller, plus the 1 charged for this HCALL.
        assert_eq!(billed, Some(SPENT_BY_CALLER + 1));
        assert_eq!(
            runtime.gas_used(),
            SPENT_BY_CALLER + 1,
            "the receipt and the fee must read the same number"
        );
    }

    /// A copy the balance cannot cover stops before it happens.
    ///
    /// The entry fee alone cannot police this: it prices a request that borrows nothing
    /// the same as one that borrows a megabyte, so without pricing the bytes a minimal
    /// budget buys a maximal copy and the ceiling on material bytes becomes the only
    /// bound. T4 §7.3 wants the budget to be the bound, and wants the refusal to
    /// happen before anything is read.
    #[test]
    fn a_copy_the_balance_cannot_cover_is_refused_before_it_happens() {
        use crate::ledger_abi::{EventMaterialV1, encode_effect_stage_request};

        const BORROW: u32 = 4_096;
        let request = encode_effect_stage_request(&EffectStageRequestV1 {
            object_materials: Vec::new(),
            write_epochs: Vec::new(),
            ownership_materials: Vec::new(),
            recipient_bytes: Vec::new(),
            event_materials: vec![EventMaterialV1 {
                source_frame_id: 1,
                emitter_contract_handle: 1,
                event_type: 1,
                topics_address: 0x1000,
                topics_length: BORROW,
                payload_address: 0,
                payload_length: 0,
            }],
            root_memory_view_id: 0,
            result_address: 0,
            result_length: 0,
            object_projections: Vec::new(),
        })
        .expect("encode");

        // Enough for the entry fee, nowhere near enough for the declared copy. The
        // material ceiling is left wide, so the budget is what refuses this.
        let budget = u64::from(BORROW) / 2;
        let mut runtime = LedgerHcallRuntime::with_limits(Vec::new(), budget, u32::MAX);
        let mut materialized = false;
        let outcome = runtime
            .stage_request(
                1,
                budget,
                || Ok(request.clone()),
                |_, _| {
                    materialized = true;
                    Ok(success(0))
                },
            )
            .expect("running out of gas is not a fault");

        assert!(matches!(outcome, EffectHcallOutcome::OutOfGas));
        assert!(!materialized, "an unaffordable copy must never be read");
        assert!(matches!(
            runtime.terminal_result(),
            Some(TerminalResult::OutOfGas)
        ));
        assert_eq!(
            runtime.gas_used(),
            budget,
            "out of gas spends the whole limit"
        );
        runtime
            .begin_direct_reclaim()
            .expect("no permit was issued, so only the direct path may reclaim");
    }

    /// The same copy goes through when the balance covers it, so the case above is about
    /// the budget rather than about the request being malformed.
    #[test]
    fn an_affordable_copy_is_charged_for_its_bytes() {
        use crate::ledger_abi::{EventMaterialV1, encode_effect_stage_request};

        const BORROW: u32 = 512;
        let request = encode_effect_stage_request(&EffectStageRequestV1 {
            object_materials: Vec::new(),
            write_epochs: Vec::new(),
            ownership_materials: Vec::new(),
            recipient_bytes: Vec::new(),
            event_materials: vec![EventMaterialV1 {
                source_frame_id: 1,
                emitter_contract_handle: 1,
                event_type: 1,
                topics_address: 0x1000,
                topics_length: BORROW,
                payload_address: 0,
                payload_length: 0,
            }],
            root_memory_view_id: 0,
            result_address: 0,
            result_length: 0,
            object_projections: Vec::new(),
        })
        .expect("encode");

        let mut runtime = LedgerHcallRuntime::with_limits(Vec::new(), 100_000, u32::MAX);
        let mut billed = None;
        let outcome = runtime
            .stage_request(
                1,
                100_000,
                || Ok(request.clone()),
                |_, gas_used| {
                    billed = Some(gas_used);
                    Ok(success(0))
                },
            )
            .expect("stage");

        assert!(matches!(outcome, EffectHcallOutcome::Terminated(Some(_))));
        assert_eq!(
            billed,
            Some(1 + u64::from(BORROW)),
            "the entry fee plus one unit per declared byte"
        );
    }

    /// A call that charges and then fails a structure check leaves the guest running, so
    /// it must not fix the total: a later termination is billed at its own balance.
    #[test]
    fn a_refused_call_does_not_fix_the_total() {
        let mut runtime = LedgerHcallRuntime::new(Vec::new(), 1_000);
        let refused = runtime
            .stage_request(1, 500, || Ok(vec![0; 3]), |_, _| Ok(success(0)))
            .expect("malformed request");
        assert!(matches!(refused, EffectHcallOutcome::Status(_)));

        let mut billed = None;
        runtime
            .stage_request(
                1,
                200,
                || Ok(empty_stage_request()),
                |_, gas_used| {
                    billed = Some(gas_used);
                    Ok(success(0))
                },
            )
            .expect("later stage");
        assert_eq!(
            billed,
            Some(801),
            "the total must follow the balance at the terminal call, not the refused one"
        );
    }

    /// The span is the object's only route to the kernel, so it must not move once the
    /// caller has reported it, and an index outside the transaction is a disagreement
    /// about the transaction rather than an absent object.
    #[test]
    fn an_object_span_binds_once_and_gates_the_import() {
        let input = crate::ledger_abi::test_input(vec![crate::ledger_abi::ObjectImportV1 {
            host_object_handle: 1,
            page_span_handle: 0,
            object_type_id: 1,
            object_layout_ref: 0x101,
            logical_length: 5,
        }]);
        let length = input.len() as u32;
        let mut runtime = LedgerHcallRuntime::new(input, 100);
        runtime.set_object_inputs(vec![(1, 0x101, b"first".to_vec())]);

        assert_eq!(runtime.object_count(), 1);
        assert!(!runtime.can_import(), "an unbound object holds it closed");
        assert_eq!(runtime.import_tx(64).status, HcallStatus::NotFound);

        runtime
            .bind_object_span(0, 0)
            .expect_err("span 0 names no span");
        runtime.bind_object_span(0, 7).expect("first binding");
        assert_eq!(runtime.bound_object_span(0), Some(7));
        runtime
            .bind_object_span(0, 8)
            .expect_err("rebinding would move the object");
        assert_eq!(runtime.bound_object_span(0), Some(7));

        assert!(
            runtime.can_import(),
            "binding every object opens the import"
        );
        assert_eq!(runtime.import_tx(length).status, HcallStatus::Ok);

        runtime
            .object_material(1)
            .expect_err("an index outside the transaction is a fault");
    }
}
