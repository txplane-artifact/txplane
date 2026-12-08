//! Making this crate's ledger runtime look like the port the interpreter consumes.
//!
//! The interpreter owns guest memory, execution mode and gas; this crate owns the
//! transaction input, the effect materials and fee settlement. `ledger_interface` is the seam
//! between them, written from the interpreter's side because the interpreter is the
//! consumer — so implementing it is *this* side's job, and this module is that
//! implementation over [`LedgerHcallRuntime`].
//!
//! # Why the request crosses as bytes
//!
//! The port names no material type on purpose, but both sides decode with
//! `txplane_abi`. The bridge keeps the request bytes alive while the shared borrowed
//! view drives synchronous materialization through [`MaterialResolver`].
//!
//! # Why the runtime is shared
//!
//! The interpreter takes the port by value, so after `execute` the backend would have no
//! way back to the runtime that holds the terminal result. An `Rc<RefCell<_>>` keeps one
//! runtime with two readers on one thread; `VmInstance::execute` takes `&mut self`, so
//! there is never a second borrower at the same time.

use std::cell::RefCell;
use std::rc::Rc;

use ledger_interface::{
    Borrow, EffectOutcome, EffectSink, GasCursor, HcallStatus as PortStatus, ImportOutcome,
    MaterialResolver, ObjectMaterial, ObjectPlane, PortFault, ReclaimAuthority,
    ReclaimPermit as PortPermit, SpanBorrow, StateReadOutcome, StateReadRequest, TerminalSignals,
    TransactionImport, VmReclaim, Waterline,
};
use txplane_abi::suite::stable_v1::ledger::{
    DirtySetAuthorityV1, EffectAuthorityContextV1, EffectAuthorityContextV4, FrameAuthorityV1,
    GrantRecordV1,
};
#[cfg(feature = "foundation-e2e")]
use txplane_abi::suite::{
    stable_v1::effect::validate_effect_stage_request as validate_suite4_effect_stage_request,
    stable_v1::ledger::GRANT_STATUS_CONSUMED,
};
use txplane_abi::suite::{
    stable_v1::effect::{
        EffectStageRequestV1, RECIPIENT_ADDRESS,
        RECIPIENT_CONTRACT,
    },
    stable_v1::ledger::validate_effect_stage_context as validate_suite4_effect_stage_context,
};

#[cfg(feature = "foundation-e2e")]
use super::adapter::{TxPlaneRv32HostObservationKind, TxPlaneRv32Observer};
use crate::{
    abi::{
        EventMaterial, ExecutionOutcome, FailureKind, FailureMaterial, FeeSettlement,
        LedgerOperation, ObjectMaterial as ChainObjectMaterial, OwnershipMaterial,
        OwnershipRecipient, RootObjectProjection, RootResult, StagedExecutionResult,
        WriteEpochMaterial,
    },
    ledger_abi::{FAILURE_USER_PANIC, FAILURE_USER_TRAP, FailureMaterialV1},
    ledger_runtime::{
        EffectHcallOutcome, HcallStatus, ImportedObjectAuthority,
        LedgerHcallRuntime, MaterializeError, ReclaimPermit, StagedFailureResult,
    },
};

/// What the interpreter is charged for reaching this side. The interpreter meters its
/// own instructions and its own HCALL service fee; this is the ledger's execution cost,
/// reported back as a cursor.
const HCALL_COST: u64 = 1;

/// One runtime, readable by the backend after the interpreter has finished with the port.
pub type SharedRuntime = Rc<RefCell<LedgerHcallRuntime>>;

/// One imported object as the port describes it.
///
/// Snapshotted out of the runtime when the bridge is built, because
/// [`ObjectPlane::materialize_object`] hands back a borrow tied to `&self` and the
/// runtime lives behind a `RefCell`, whose guard cannot outlive the call. The runtime
/// keeps what actually changes — the reported span, and the input it is written into.
#[derive(Debug)]
struct ObjectDescription {
    host_object_handle: u32,
    layout_ref: u32,
    bytes: std::sync::Arc<[u8]>,
    pages: Option<chain_vm_api::PreparedObjectPages>,
}

/// The port, implemented over [`LedgerHcallRuntime`].
#[derive(Debug)]
pub struct LedgerBridge {
    runtime: SharedRuntime,
    objects: Vec<ObjectDescription>,
    object_authority: Vec<ImportedObjectAuthority>,
    transaction_id: u64,
    gas_object_id: u64,
    contract_domains: Vec<u32>,
    /// The runtime's permit, held until the interpreter presents the matching port
    /// permit. Each side's permit stays unforgeable in its own space: this one is never
    /// handed across the seam, and the port's nonce is minted here.
    chain_permit: Option<ReclaimPermit>,
    issued_nonce: Option<u64>,
    reclaim_authority: ReclaimAuthority,
    #[cfg(feature = "foundation-e2e")]
    observer: Option<TxPlaneRv32Observer>,
    #[cfg(test)]
    fail_begin_reclaim_once: bool,
    #[cfg(test)]
    fail_finish_reclaim_once: bool,
}

impl LedgerBridge {
    pub(super) fn with_prepared_objects(
        mut self,
        objects: Vec<chain_vm_api::PreparedObjectInput>,
    ) -> Result<Self, crate::error::ChainError> {
        if objects.len() != self.objects.len() {
            return Err(crate::error::ChainError::new(
                crate::error::ErrorCode::InvalidAbi,
                "prepared object count differs from input",
            ));
        }
        for (index, (source, target)) in objects.into_iter().zip(&mut self.objects).enumerate() {
            if source.object_id as usize != index
                || source.host_object_handle != target.host_object_handle
                || source.backing.bytes() != target.bytes.as_ref()
            {
                return Err(crate::error::ChainError::new(
                    crate::error::ErrorCode::InvalidAbi,
                    "prepared object identity/body mismatch",
                ));
            }
            if source.canonical_pages.len() != target.bytes.len().div_ceil(4096).max(1)
                || source
                    .canonical_pages
                    .iter()
                    .enumerate()
                    .any(|(page_index, page)| {
                        page.iter().enumerate().any(|(offset, byte)| {
                            *byte
                                != target
                                    .bytes
                                    .get(page_index * 4096 + offset)
                                    .copied()
                                    .unwrap_or(0)
                        })
                    })
            {
                return Err(crate::error::ChainError::new(
                    crate::error::ErrorCode::InvalidAbi,
                    "canonical pages differ from committed body or zero padding",
                ));
            }
            target.pages = Some(source.canonical_pages);
            target.bytes = match source.backing {
                chain_vm_api::PreparedObjectBacking::Shared(bytes) => bytes,
                chain_vm_api::PreparedObjectBacking::Private(bytes) => bytes.into(),
            };
        }
        Ok(self)
    }
    /// Bridge `runtime`, settling fees against `gas_object_id` for `transaction_id`.
    #[must_use]
    pub fn new(runtime: SharedRuntime, transaction_id: u64, gas_object_id: u64) -> Self {
        let objects = {
            let borrowed = runtime.borrow();
            (0..borrowed.object_count())
                .filter_map(|index| {
                    borrowed.shared_object_material(index).ok().map(
                        |(host_object_handle, layout_ref, bytes)| ObjectDescription {
                            host_object_handle,
                            layout_ref,
                            bytes,
                            pages: None,
                        },
                    )
                })
                .collect()
        };
        let object_authority = runtime.borrow().object_authority().to_vec();
        Self {
            runtime,
            objects,
            object_authority,
            transaction_id,
            gas_object_id,
            contract_domains: Vec::new(),
            chain_permit: None,
            issued_nonce: None,
            reclaim_authority: ReclaimAuthority::new(),
            #[cfg(feature = "foundation-e2e")]
            observer: None,
            #[cfg(test)]
            fail_begin_reclaim_once: false,
            #[cfg(test)]
            fail_finish_reclaim_once: false,
        }
    }

    #[must_use]
    pub(super) fn with_contract_domains(mut self, contract_domains: Vec<u32>) -> Self {
        self.contract_domains = contract_domains;
        self
    }

    #[cfg(feature = "foundation-e2e")]
    #[must_use]
    pub(super) fn with_observer(mut self, observer: Option<TxPlaneRv32Observer>) -> Self {
        self.observer = observer;
        self
    }

    #[cfg(feature = "foundation-e2e")]
    fn observe(&self, kind: TxPlaneRv32HostObservationKind) {
        if let Some(observer) = self.observer.as_ref() {
            observer.record(self.transaction_id, kind, None);
        }
    }

    #[cfg(feature = "foundation-e2e")]
    fn observe_material(&self, kind: TxPlaneRv32HostObservationKind, material: &[u8]) {
        use sha2::{Digest, Sha256};

        if let Some(observer) = self.observer.as_ref() {
            observer.record_with_material(
                self.transaction_id,
                kind,
                None,
                Some(Sha256::digest(material).into()),
            );
        }
    }

    #[cfg(test)]
    pub(crate) fn inject_reclaim_failures(&mut self, begin_once: bool, finish_once: bool) {
        self.fail_begin_reclaim_once = begin_once;
        self.fail_finish_reclaim_once = finish_once;
    }

    fn cursor(&self) -> GasCursor {
        GasCursor(self.runtime.borrow().ledger_gas_spent())
    }
    /// Turn a runtime outcome into a port outcome, minting a port permit when the
    /// runtime issued one of its own.
    fn finish(
        &mut self,
        outcome: EffectHcallOutcome,
        started: GasCursor,
    ) -> Result<EffectOutcome, PortFault> {
        // The port reports work for this HCALL, not transaction-total gas (which
        // includes already-paid instructions), nor earlier rejected HCALL work.
        let spent = GasCursor(
            self.cursor()
                .0
                .checked_sub(started.0)
                .ok_or_else(|| PortFault::new("ledger work cursor moved backwards"))?,
        );
        match outcome {
            EffectHcallOutcome::OutOfGas => Ok(EffectOutcome::OutOfGas { spent }),
            EffectHcallOutcome::Status(status) => Ok(EffectOutcome::Rejected {
                status: port_status(status),
                spent,
            }),
            EffectHcallOutcome::Terminated(Some(granted)) => {
                let receipt = self.receipt();
                // A nonce derived from the receipt, so a permit this bridge never
                // issued is distinguishable from the real one.
                let nonce = u64::from_le_bytes(receipt[..8].try_into().unwrap_or([0; 8])) | 1;
                self.chain_permit = Some(granted);
                self.issued_nonce = Some(nonce);
                Ok(EffectOutcome::Terminated {
                    permit: self.reclaim_authority.issue(nonce),
                    spent,
                    receipt,
                })
            }
            EffectHcallOutcome::Terminated(None) => Err(PortFault::new(
                "effect HCALL terminated without a reclaim permit",
            )),
        }
    }

    /// A digest over what the runtime took. Reproducible, and it changes when any
    /// material byte does; what a receipt *means* is T4's to define.
    fn receipt(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let runtime = self.runtime.borrow();
        let mut digest = Sha256::new();
        digest.update(runtime.gas_used().to_le_bytes());
        digest.update(runtime.copied_bytes().to_le_bytes());
        digest.update(self.transaction_id.to_le_bytes());
        digest.finalize().into()
    }
}

fn port_status(status: HcallStatus) -> PortStatus {
    match status {
        HcallStatus::Ok => PortStatus::Ok,
        HcallStatus::InvalidArgument => PortStatus::InvalidArgument,
        HcallStatus::InvalidHandle => PortStatus::InvalidHandle,
        HcallStatus::OutOfBounds => PortStatus::OutOfBounds,
        HcallStatus::PermissionDenied => PortStatus::PermissionDenied,
        HcallStatus::ResourceExhausted => PortStatus::ResourceExhausted,
        HcallStatus::NotFound => PortStatus::NotFound,
        HcallStatus::VersionMismatch => PortStatus::VersionMismatch,
        HcallStatus::Conflict => PortStatus::Conflict,
    }
}

fn chain_status(status: PortStatus) -> HcallStatus {
    match status {
        PortStatus::Ok => HcallStatus::Ok,
        PortStatus::InvalidArgument => HcallStatus::InvalidArgument,
        PortStatus::InvalidHandle => HcallStatus::InvalidHandle,
        PortStatus::OutOfBounds => HcallStatus::OutOfBounds,
        PortStatus::PermissionDenied => HcallStatus::PermissionDenied,
        PortStatus::ResourceExhausted => HcallStatus::ResourceExhausted,
        PortStatus::NotFound => HcallStatus::NotFound,
        PortStatus::VersionMismatch => HcallStatus::VersionMismatch,
        PortStatus::Conflict => HcallStatus::Conflict,
    }
}

fn material_error(error: ledger_interface::MaterialError) -> MaterializeError {
    match error {
        ledger_interface::MaterialError::Status(status) => {
            MaterializeError::Status(chain_status(status))
        }
        ledger_interface::MaterialError::HostFault(error) => material_fault(error),
    }
}

fn authority_error(error: ledger_interface::MaterialError) -> MaterializeError {
    match error {
        ledger_interface::MaterialError::Status(_) => {
            MaterializeError::Status(HcallStatus::InvalidArgument)
        }
        error => material_error(error),
    }
}

fn material_fault(error: PortFault) -> MaterializeError {
    MaterializeError::Fault(crate::error::ChainError::new(
        crate::error::ErrorCode::VmExecutionFailed,
        error.to_string(),
    ))
}

fn fault(error: &impl std::fmt::Display) -> PortFault {
    PortFault::new(error.to_string())
}

/// Copy one guest range out through the interpreter, while its views are still live.
fn borrow_through(
    resolver: &dyn MaterialResolver,
    view: u32,
    address: u32,
    length: u32,
) -> Result<Vec<u8>, MaterializeError> {
    resolver
        .resolve(Borrow {
            view,
            address,
            length,
        })
        .map_err(|error| match error {
            ledger_interface::MaterialError::Status(
                PortStatus::OutOfBounds | PortStatus::PermissionDenied | PortStatus::InvalidHandle,
            ) => material_error(error),
            error => authority_error(error),
        })
}

fn span_through(
    resolver: &dyn MaterialResolver,
    span: u32,
    length: u32,
) -> Result<Vec<u8>, MaterializeError> {
    resolver
        .resolve_span(SpanBorrow {
            span,
            offset: 0,
            length,
        })
        .map_err(material_error)
}

struct ResolverAuthority<'a> {
    resolver: &'a dyn MaterialResolver,
    contract_domains: &'a [u32],
    objects: &'a [ImportedObjectAuthority],
}

impl EffectAuthorityContextV1 for ResolverAuthority<'_> {
    fn grant(&self, grant_id: u32) -> Option<GrantRecordV1> {
        self.resolver
            .grant_authority(grant_id)
            .ok()
            .map(|grant| GrantRecordV1 {
                parent_grant_id: grant.parent_grant_id,
                object_id: grant.object_id,
                subject_kind: grant.subject_kind,
                subject_id: grant.subject_id,
                range_offset: grant.range_offset,
                range_length: grant.range_length,
                rights: grant.rights,
                status: grant.status,
            })
    }

    fn frame(&self, frame_id: u32) -> Option<FrameAuthorityV1> {
        self.resolver
            .frame_authority(frame_id)
            .ok()
            .map(|frame| FrameAuthorityV1 {
                contract_handle: frame.contract_handle,
                domain_id: frame.domain_id,
                valid: frame.valid,
            })
    }

    fn dirty_set(&self, handle: u32) -> Option<DirtySetAuthorityV1> {
        self.resolver
            .dirty_set_authority(handle)
            .ok()
            .map(|dirty| DirtySetAuthorityV1 {
                object_id: dirty.object_id,
                grant_id: dirty.grant_id,
                source_frame_id: dirty.source_frame_id,
            })
    }
}

impl EffectAuthorityContextV4 for ResolverAuthority<'_> {
    fn contract_domain(&self, contract_handle: u32) -> Option<u32> {
        self.contract_domains.get(contract_handle as usize).copied()
    }

    fn root_ownership(
        &self,
        object_id: u32,
    ) -> Option<txplane_abi::suite::stable_v1::ledger::RootOwnershipAuthority> {
        self.objects
            .iter()
            .find(|object| object.object_id == object_id)?
            .root_ownership
    }
}

impl TransactionImport for LedgerBridge {
    fn tx_input_len(&self) -> u32 {
        self.runtime.borrow().tx_input_len()
    }

    fn can_import(&self) -> bool {
        self.runtime.borrow().can_import()
    }

    fn import_tx(&mut self, output_capacity: u32) -> ImportOutcome {
        let mut runtime = self.runtime.borrow_mut();
        runtime.record_hcall();
        let result = runtime.import_tx(output_capacity);
        drop(runtime);
        #[cfg(feature = "foundation-e2e")]
        self.observe(TxPlaneRv32HostObservationKind::LedgerImport);
        match result.status {
            HcallStatus::Ok => ImportOutcome::Imported(result.bytes),
            HcallStatus::OutOfBounds => ImportOutcome::NeedsCapacity {
                required: result.value,
            },
            HcallStatus::Conflict => ImportOutcome::AlreadyImported,
            // The runtime documents only the three above plus "nothing to serve"; any
            // other status would mean the two sides disagree about the protocol, and
            // reporting "no transaction" fails closed rather than half-importing.
            _ => ImportOutcome::NoTransaction,
        }
    }
}

impl ObjectPlane for LedgerBridge {
    fn canonical_object_pages(&self, index: u32) -> Option<chain_vm_api::PreparedObjectPages> {
        self.objects.get(index as usize)?.pages.clone()
    }
    fn object_count(&self) -> u32 {
        u32::try_from(self.objects.len()).unwrap_or(u32::MAX)
    }

    /// T4 §4.2: the host describes the object, the caller builds its canonical
    /// pages. The material names no ABI type — the logical length is `bytes.len()`, so
    /// a tail page cannot disagree with it.
    fn materialize_object(&self, index: u32) -> Result<ObjectMaterial<'_>, PortFault> {
        let object = usize::try_from(index)
            .ok()
            .and_then(|at| self.objects.get(at))
            .ok_or_else(|| {
                PortFault::new(format!("object import {index} is outside this transaction"))
            })?;
        Ok(ObjectMaterial {
            host_object_handle: object.host_object_handle,
            layout_ref: object.layout_ref,
            object_type_id: self
                .object_authority
                .get(index as usize)
                .map_or(0, |authority| authority.object_type_id),
            bytes: &object.bytes,
        })
    }

    fn bind_object_span(&mut self, index: u32, span: u32) -> Result<(), PortFault> {
        self.runtime
            .borrow_mut()
            .bind_object_span(index, span)
            .map_err(|error| fault(&error))
    }

    fn bound_object_span(&self, index: u32) -> Option<u32> {
        self.runtime.borrow().bound_object_span(index)
    }

    fn read_state(&self, request: StateReadRequest) -> StateReadOutcome {
        if request.length == 0 || request.offset.checked_add(request.length).is_none() {
            return StateReadOutcome::Malformed;
        }
        if request.destination_capacity < request.length {
            return StateReadOutcome::NeedsCapacity {
                required: request.length,
            };
        }
        let Some(object) = self
            .objects
            .iter()
            .find(|object| object.host_object_handle == request.host_object_handle)
        else {
            return StateReadOutcome::UnknownHandle;
        };
        let Ok(start) = usize::try_from(request.offset) else {
            return StateReadOutcome::Malformed;
        };
        let Ok(length) = usize::try_from(request.length) else {
            return StateReadOutcome::Malformed;
        };
        let Some(end) = start.checked_add(length) else {
            return StateReadOutcome::Malformed;
        };
        let Some(bytes) = object.bytes.get(start..end) else {
            return StateReadOutcome::Malformed;
        };
        #[cfg(feature = "foundation-e2e")]
        self.observe(TxPlaneRv32HostObservationKind::LedgerStateRead);
        StateReadOutcome::Read(bytes.to_vec())
    }
}

impl EffectSink for LedgerBridge {
    fn stage(
        &mut self,
        available: Waterline,
        request: &[u8],
        resolver: &dyn MaterialResolver,
    ) -> Result<EffectOutcome, PortFault> {
        let started = self.cursor();
        let checked = ledger_interface::MaterialFaultGuard::new(resolver);
        let resolver = &checked as &dyn MaterialResolver;
        let transaction_id = self.transaction_id;
        let gas_object_id = self.gas_object_id;
        let contract_domains = &self.contract_domains;
        let abi_suite_id = self.runtime.borrow().abi_suite_id();
        let object_authority = (txplane_abi::suite::stable_v1::accepts_suite(abi_suite_id))
            .then_some(self.object_authority.as_slice());
        #[cfg(feature = "foundation-e2e")]
        if let Some(observer) = &self.observer
            && txplane_abi::suite::stable_v1::accepts_suite(abi_suite_id)
        {
            // Read existing Kernel metadata through the same resolver used by
            // effect validation. Missing semantic observations remain diagnostic;
            // a Host mapping fault must still stop publication.
            observer.record_grant_snapshot(
                transaction_id,
                observe_grant_authority(resolver),
                observe_dirty_authority(resolver),
                observe_frame_authority(resolver),
            );
        }
        if let Err(fault) = checked.check() {
            self.terminate_on_fault();
            return Err(fault);
        }
        #[cfg(feature = "foundation-e2e")]
        let mut observation_flags = (false, false);
        self.runtime.borrow_mut().record_hcall();
        let outcome =
            self.runtime
                .borrow_mut()
                .stage_request(
                    HCALL_COST,
                    available.0,
                    || Ok(request.to_vec()),
                    |decoded, gas_used| {
                        let result = materialize_stage(
                            &decoded,
                            resolver,
                            contract_domains,
                            transaction_id,
                            gas_object_id,
                            gas_used,
                            object_authority,
                        );
                        #[cfg(feature = "foundation-e2e")]
                        if result.is_ok() {
                            observation_flags = validate_suite4_effect_stage_request(request)
                                .map_or((false, false), |decoded| {
                                    (
                                        decoded.header.write_epoch_count != 0,
                                        decoded.ownership_materials().any(|ownership| {
                                            resolver
                                                .grant_authority(ownership.source_grant_id)
                                                .is_ok_and(|grant| {
                                                    grant.status == GRANT_STATUS_CONSUMED
                                                })
                                        }),
                                    )
                                });
                        }
                        checked.check().map_err(material_fault)?;
                        result
                    },
                )
                .map_err(|error| fault(&error))?;
        let result = self.finish(outcome, started);
        #[cfg(feature = "foundation-e2e")]
        if matches!(&result, Ok(EffectOutcome::Terminated { .. })) {
            // These checkpoints are derived only after the shared decoder and
            // contextual authority validator have accepted the sealed effect.
            // A guest KCALL request alone is not evidence that a write epoch or
            // transfer actually survived kernel convergence.
            let (has_write_epochs, has_consumed_ownership) = observation_flags;
            if has_write_epochs {
                self.observe(TxPlaneRv32HostObservationKind::WriteEpochOpened);
            }
            if has_consumed_ownership {
                self.observe(TxPlaneRv32HostObservationKind::GrantTransferred);
            }
            self.observe(TxPlaneRv32HostObservationKind::GrantConverged);
            self.observe_material(TxPlaneRv32HostObservationKind::LedgerStage, request);
        }
        result
    }

    fn abort(
        &mut self,
        available: Waterline,
        request: &[u8],
        resolver: &dyn MaterialResolver,
    ) -> Result<EffectOutcome, PortFault> {
        let started = self.cursor();
        let gas_object_id = self.gas_object_id;
        self.runtime.borrow_mut().record_hcall();
        let outcome = self
            .runtime
            .borrow_mut()
            .abort_request(
                HCALL_COST,
                available.0,
                || Ok(request.to_vec()),
                |decoded, gas_used| materialize_abort(&decoded, resolver, gas_object_id, gas_used),
            )
            .map_err(|error| fault(&error))?;
        let result = self.finish(outcome, started);
        #[cfg(feature = "foundation-e2e")]
        if matches!(&result, Ok(EffectOutcome::Terminated { .. })) {
            self.observe(TxPlaneRv32HostObservationKind::LedgerAbort);
            if let Some(observer) = self.observer.as_ref() {
                observer.record_failure(self.transaction_id, request.to_vec());
            }
        }
        result
    }
}

#[cfg(feature = "foundation-e2e")]
fn observe_dirty_authority(
    resolver: &dyn MaterialResolver,
) -> Result<Vec<txplane_abi::suite::stable_v1::ledger::DirtySetAuthorityRecordV1>, String> {
    use txplane_abi::suite::stable_v1::ledger::DirtySetAuthoritySnapshotV5;
    let address = DirtySetAuthoritySnapshotV5::metadata_page_address();
    let head = resolver
        .resolve(ledger_interface::Borrow {
            view: 0,
            address,
            length: 16,
        })
        .map_err(|e| format!("dirty header: {e:?}"))?;
    let count = DirtySetAuthoritySnapshotV5::header_count(&head).ok_or("dirty header invalid")?;
    let bytes = resolver
        .resolve(ledger_interface::Borrow {
            view: 0,
            address,
            length: DirtySetAuthoritySnapshotV5::encoded_len(count)
                .ok_or("dirty length invalid")?,
        })
        .map_err(|e| format!("dirty body: {e:?}"))?;
    let snapshot =
        DirtySetAuthoritySnapshotV5::from_le_bytes(&bytes).ok_or("dirty body invalid")?;
    for row in &snapshot.records[..count as usize] {
        let source = resolver
            .dirty_set_authority(row.dirty_set_handle)
            .map_err(|e| format!("dirty host proof: {e:?}"))?;
        if (source.object_id, source.grant_id, source.source_frame_id)
            != (row.object_id, row.grant_id, row.source_frame_id)
        {
            return Err("dirty source mismatch".into());
        }
    }
    Ok(snapshot.records[..count as usize].to_vec())
}

#[cfg(feature = "foundation-e2e")]
fn observe_frame_authority(
    resolver: &dyn MaterialResolver,
) -> Result<
    Vec<(
        txplane_abi::suite::stable_v1::frame_history::FrameHistoryEntryV1,
        u32,
    )>,
    String,
> {
    use txplane_abi::suite::stable_v1::frame_history::{FrameHistoryEntryV1, FrameHistoryV2};
    let base = FrameHistoryV2::metadata_page_address();
    let header = resolver
        .resolve(Borrow {
            view: 0,
            address: base,
            length: 24,
        })
        .map_err(|e| format!("frame history header: {e:?}"))?;
    let count = FrameHistoryV2::header_count(&header).ok_or("invalid frame history header")?;
    let length = FrameHistoryV2::encoded_len(count).ok_or("invalid frame count")?;
    let bytes = resolver
        .resolve(Borrow {
            view: 0,
            address: base,
            length,
        })
        .map_err(|e| format!("frame history read: {e:?}"))?;
    if bytes.len() != length as usize {
        return Err("truncated frame history".into());
    }
    let word = |i: usize| u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap());
    (0..word(2))
        .map(|id| {
            let i = FrameHistoryV2::HEADER_LEN / 4 + id as usize * 4;
            let authority = resolver
                .frame_authority(id)
                .map_err(|e| format!("frame {id}: {e:?}"))?;
            if authority.contract_handle != word(i + 1) {
                return Err("frame authority mismatch".into());
            }
            Ok((
                FrameHistoryEntryV1 {
                    parent_frame_id: word(i),
                    contract_handle: word(i + 1),
                    entry_id: word(i + 2),
                    final_state: word(i + 3),
                },
                authority.domain_id,
            ))
        })
        .collect()
}

#[cfg(feature = "foundation-e2e")]
fn observe_grant_authority(resolver: &dyn MaterialResolver) -> Result<Vec<GrantRecordV1>, String> {
    use txplane_abi::suite::stable_v1::ledger::{
        GRANT_AUTHORITY_SNAPSHOT_MAGIC, GRANT_AUTHORITY_SNAPSHOT_VERSION, GrantAuthoritySnapshotV4,
        MAX_GRANTS,
    };
    let header = resolver
        .resolve(Borrow {
            view: 0,
            address: GrantAuthoritySnapshotV4::metadata_page_address(),
            length: 16,
        })
        .map_err(|error| format!("Grant snapshot header: {error:?}"))?;
    if header.len() != 16 {
        return Err("incomplete Grant snapshot header".into());
    }
    let word =
        |index: usize| u32::from_le_bytes(header[index * 4..index * 4 + 4].try_into().unwrap());
    if word(0) != GRANT_AUTHORITY_SNAPSHOT_MAGIC
        || word(1) != GRANT_AUTHORITY_SNAPSHOT_VERSION
        || word(2) as usize > MAX_GRANTS
        || GrantAuthoritySnapshotV4::header_count(&header).is_none()
    {
        return Err("invalid Grant snapshot header".into());
    }
    let authority = ResolverAuthority {
        resolver,
        contract_domains: &[],
        objects: &[],
    };
    (0..word(2))
        .map(|id| {
            authority
                .grant(id)
                .ok_or_else(|| format!("missing Grant authority row {id}"))
        })
        .collect()
}

impl TerminalSignals for LedgerBridge {
    fn interpreter_out_of_gas(&mut self) -> Result<(), PortFault> {
        self.runtime
            .borrow_mut()
            .interpreter_out_of_gas()
            .map_err(|error| fault(&error))
    }

    fn terminate_on_fault(&mut self) {
        self.runtime.borrow_mut().terminate_on_fault();
    }
}

impl VmReclaim for LedgerBridge {
    fn begin_vm_reclaim(&mut self, permit: &PortPermit) -> Result<(), PortFault> {
        #[cfg(test)]
        if self.fail_begin_reclaim_once {
            self.fail_begin_reclaim_once = false;
            return Err(PortFault::new("injected LedgerBridge begin failure"));
        }
        if !self
            .issued_nonce
            .is_some_and(|nonce| self.reclaim_authority.accepts(permit, nonce))
        {
            return Err(PortFault::new("reclaim permit was never issued"));
        }
        let granted = self
            .chain_permit
            .as_ref()
            .ok_or_else(|| PortFault::new("the runtime issued no reclaim permit"))?;
        self.runtime
            .borrow_mut()
            .begin_vm_reclaim(granted)
            .map_err(|error| fault(&error))?;
        self.chain_permit = None;
        self.issued_nonce = None;
        #[cfg(feature = "foundation-e2e")]
        self.observe(TxPlaneRv32HostObservationKind::LedgerReclaimBegin);
        Ok(())
    }

    fn begin_direct_reclaim(&mut self) -> Result<(), PortFault> {
        self.runtime
            .borrow_mut()
            .begin_direct_reclaim()
            .map_err(|error| fault(&error))?;
        #[cfg(feature = "foundation-e2e")]
        self.observe(TxPlaneRv32HostObservationKind::LedgerDirectReclaimBegin);
        Ok(())
    }

    fn finish_vm_reclaim(&mut self) -> Result<(), PortFault> {
        #[cfg(test)]
        if self.fail_finish_reclaim_once {
            self.fail_finish_reclaim_once = false;
            return Err(PortFault::new("injected LedgerBridge finish failure"));
        }
        self.runtime
            .borrow_mut()
            .finish_vm_reclaim()
            .map_err(|error| fault(&error))?;
        #[cfg(feature = "foundation-e2e")]
        self.observe(TxPlaneRv32HostObservationKind::LedgerReclaimFinish);
        Ok(())
    }
}

/// Turn a decoded success request into host-owned material.
///
/// Every borrowed range is copied here, inside the effect HCALL, while the guest views
/// are still live (T4 §7.3). A range the guest cannot legally hand over is a
/// structure failure, not an empty value: staging must not succeed with silently
/// truncated material.
fn materialize_stage(
    request: &EffectStageRequestV1<'_>,
    resolver: &dyn MaterialResolver,
    contract_domains: &[u32],
    transaction_id: u64,
    gas_object_id: u64,
    gas_used: u64,
    object_authority: Option<&[ImportedObjectAuthority]>,
) -> Result<StagedExecutionResult, MaterializeError> {
    let guarded = ledger_interface::MaterialFaultGuard::new(resolver);
    let resolver = &guarded as &dyn MaterialResolver;
    let authority = ResolverAuthority {
        resolver,
        contract_domains,
        objects: object_authority.unwrap_or_default(),
    };
    let validation = {
        #[cfg(feature = "workload-measurement")]
        let _span = crate::workload_stages::span("ledger.stage_authority");
        validate_suite4_effect_stage_context(request, &authority)
    };
    guarded.check().map_err(material_fault)?;
    if let Err(_error) = validation {
        #[cfg(feature = "foundation-e2e")]
        {
            eprintln!("effect context rejected: {_error:?}");
            for material in request.object_materials() {
                eprintln!(
                    "effect object={} operation={} lifecycle_grant={} lifecycle_frame={}",
                    material.object_id,
                    material.operation,
                    material.lifecycle_grant_id,
                    material.lifecycle_frame_id,
                );
                for epoch in request.epochs_of(&material) {
                    eprintln!(
                        "effect epoch grant={} frame={} authority={:?}",
                        epoch.grant_id,
                        epoch.source_frame_id,
                        resolver.grant_authority(epoch.grant_id),
                    );
                }
                if let Some(ownership) = request.ownership_of(&material) {
                    eprintln!(
                        "effect ownership grant={} frame={} authority={:?}",
                        ownership.source_grant_id,
                        ownership.source_frame_id,
                        resolver.grant_authority(ownership.source_grant_id),
                    );
                }
            }
        }
        guarded.check().map_err(material_fault)?;
        return Err(MaterializeError::Status(HcallStatus::InvalidArgument));
    }
    let untouched = {
        #[cfg(feature = "workload-measurement")]
        let _span = crate::workload_stages::span("ledger.stage_write_watch");
        match object_authority {
            Some(inputs) => untouched_updates(request, resolver, inputs)?,
            None => std::collections::BTreeSet::new(),
        }
    };
    let events = {
        #[cfg(feature = "workload-measurement")]
        let _span = crate::workload_stages::span("ledger.stage_events");
        request
            .event_materials()
            .map(|event| {
                Ok(EventMaterial {
                    emitter_artifact_id: None,
                    source_frame_id: event.source_frame_id,
                    emitter_contract_handle: event.emitter_contract_handle,
                    event_type: event.event_type,
                    topics: borrow_through(resolver, 0, event.topics_address, event.topics_length)?,
                    payload: borrow_through(
                        resolver,
                        0,
                        event.payload_address,
                        event.payload_length,
                    )?,
                })
            })
            .collect::<Result<Vec<_>, MaterializeError>>()?
    };
    let returned = {
        #[cfg(feature = "workload-measurement")]
        let _span = crate::workload_stages::span("ledger.stage_return");
        borrow_through(
            resolver,
            request.root_result.root_memory_view_id,
            request.root_result.result_address,
            request.root_result.result_length,
        )?
    };
    let object_materials = {
        #[cfg(feature = "workload-measurement")]
        let _span = crate::workload_stages::span("ledger.stage_objects");
        request
            .object_materials()
            .filter(|material| !untouched.contains(&material.object_id))
            .map(|material| {
                let operation = match material.operation {
                    txplane_abi::suite::stable_v1::effect::LEDGER_CREATE => LedgerOperation::Create,
                    txplane_abi::suite::stable_v1::effect::LEDGER_UPDATE => LedgerOperation::Update,
                    txplane_abi::suite::stable_v1::effect::LEDGER_DELETE => LedgerOperation::Delete,
                    _ => return Err(MaterializeError::Status(HcallStatus::InvalidArgument)),
                };
                let data = match operation {
                    LedgerOperation::Create | LedgerOperation::Update => span_through(
                        resolver,
                        material.materialization_ref,
                        material.logical_length,
                    )?,
                    LedgerOperation::Delete => Vec::new(),
                };
                let ownership = request.ownership_of(&material).map(|ownership| {
                    let source_frame = resolver
                        .frame_authority(ownership.source_frame_id)
                        .map_err(authority_error)?;
                    if !source_frame.valid {
                        return Err(MaterializeError::Status(HcallStatus::InvalidArgument));
                    }
                    // Suite 4 no longer makes the historical Grant snapshot part of
                    // the public handoff. Preserve a status when an older VM exposes
                    // it, but do not make that compatibility observation authoritative.
                    let source_grant_status =
                        match resolver.grant_authority(ownership.source_grant_id) {
                            Ok(grant) => Some(grant.status),
                            Err(ledger_interface::MaterialError::Status(_)) => None,
                            Err(error) => return Err(material_error(error)),
                        };
                    let recipient_bytes = request.recipient_of(&ownership);
                    let recipient = match ownership.recipient_form {
                        RECIPIENT_ADDRESS => OwnershipRecipient::Encoded(recipient_bytes.to_vec()),
                        RECIPIENT_CONTRACT => OwnershipRecipient::Contract(
                            u32::from_le_bytes(recipient_bytes.try_into().map_err(|_| {
                                MaterializeError::Status(HcallStatus::InvalidArgument)
                            })?),
                        ),
                        txplane_abi::suite::stable_v1::effect::RECIPIENT_OBJECT => {
                            OwnershipRecipient::Object(u32::from_le_bytes(
                                recipient_bytes.try_into().map_err(|_| {
                                    MaterializeError::Status(HcallStatus::InvalidArgument)
                                })?,
                            ))
                        }
                        txplane_abi::suite::stable_v1::effect::RECIPIENT_SHARED
                            if recipient_bytes == [0; 8] =>
                        {
                            OwnershipRecipient::Shared(0)
                        }
                        txplane_abi::suite::stable_v1::effect::RECIPIENT_IMMUTABLE
                            if recipient_bytes == [0; 4] =>
                        {
                            OwnershipRecipient::Immutable
                        }
                        _ => return Err(MaterializeError::Status(HcallStatus::InvalidArgument)),
                    };
                    Ok(OwnershipMaterial {
                        source_grant_id: ownership.source_grant_id,
                        source_frame_id: ownership.source_frame_id,
                        // Creation authority belongs to the contract that owns the
                        // authoritative source frame. The recipient is the final owner
                        // and must never replace the creator during chain revalidation.
                        source_contract_handle: Some(source_frame.contract_handle),
                        source_grant_status,
                        bound_state_key: ownership.bound_state_key,
                        recipient,
                    })
                });
                Ok(ChainObjectMaterial {
                    object_id: material.object_id,
                    operation,
                    object_type_id: Some(material.object_type_id),
                    logical_length: material.logical_length,
                    data,
                    ownership: ownership.transpose()?,
                    write_epochs: request
                        .epochs_of(&material)
                        .map(|epoch| WriteEpochMaterial {
                            grant_id: epoch.grant_id,
                            source_frame_id: epoch.source_frame_id,
                        })
                        .collect(),
                })
            })
            .collect::<Result<Vec<_>, MaterializeError>>()?
    };
    Ok(StagedExecutionResult {
        transaction_id,
        outcome: ExecutionOutcome::Return(RootResult {
            bytes: returned,
            object_projections: request
                .object_projections()
                .map(|projection| RootObjectProjection {
                    value_path_id: projection.value_path_id,
                    object_id: projection.object_id,
                    range_offset: 0,
                    range_length: 0,
                })
                .collect(),
        }),
        object_materials,
        events,
        fee_settlement: FeeSettlement {
            gas_object_id,
            gas_used,
            fee_amount: gas_used,
        },
    })
}

/// All wire/context checks run first. Screening cannot hide an unauthorized
/// UPDATE or mutate the identity/length of an untouched input.
fn untouched_updates(
    request: &EffectStageRequestV1<'_>,
    resolver: &dyn MaterialResolver,
    inputs: &[ImportedObjectAuthority],
) -> Result<std::collections::BTreeSet<u32>, MaterializeError> {
    use ledger_interface::ObjectWatchBinding;
    use txplane_abi::suite::stable_v1::{
        effect::LEDGER_UPDATE, execution_profile::PROFILE_MAX_EFFECT_CANDIDATE_COUNT,
    };
    let mut candidates = Vec::new();
    for material in request.object_materials() {
        if material.operation != LEDGER_UPDATE {
            continue;
        }
        let input = inputs
            .get(material.object_id as usize)
            .filter(|input| input.object_id == material.object_id && input.host_object_handle != 0)
            .ok_or(MaterializeError::Status(HcallStatus::InvalidHandle))?;
        if !input.can_write || input.object_type_id != material.object_type_id {
            return Err(MaterializeError::Status(HcallStatus::PermissionDenied));
        }
        // A logical-length change is itself an effect, even without body writes.
        if material.ownership_ref == 0 && material.logical_length == input.logical_length {
            candidates.push(ObjectWatchBinding {
                object_id: material.object_id,
                host_object_handle: input.host_object_handle,
                materialization_ref: material.materialization_ref,
            });
        }
    }
    if candidates.len() > PROFILE_MAX_EFFECT_CANDIDATE_COUNT as usize {
        return Err(MaterializeError::Status(HcallStatus::ResourceExhausted));
    }
    if candidates.is_empty() {
        return Ok(Default::default());
    }
    let written = resolver
        .object_writes(&candidates)
        .map_err(material_error)?;
    if written.len() != candidates.len() {
        return Err(MaterializeError::Status(HcallStatus::InvalidArgument));
    }
    Ok(candidates
        .iter()
        .zip(written)
        .filter_map(|(object, written)| (!written).then_some(object.object_id))
        .collect())
}

#[cfg(test)]
mod t10_tests {
    use super::*;
    use ledger_interface::{FrameAuthority, GrantAuthority, ObjectWatchBinding};
    use std::cell::Cell;
    use txplane_abi::suite::stable_v1::effect::*;

    struct WatchResolver {
        bits: Result<Vec<bool>, PortStatus>,
        queries: Cell<u32>,
        reads: Cell<u32>,
        invalid_frame: bool,
    }
    impl WatchResolver {
        fn new(bits: Result<Vec<bool>, PortStatus>) -> Self {
            Self {
                bits,
                queries: Cell::new(0),
                reads: Cell::new(0),
                invalid_frame: false,
            }
        }
    }
    impl MaterialResolver for WatchResolver {
        fn resolve(&self, _: Borrow) -> Result<Vec<u8>, ledger_interface::MaterialError> {
            Ok(Vec::new())
        }
        fn resolve_span(
            &self,
            borrow: SpanBorrow,
        ) -> Result<Vec<u8>, ledger_interface::MaterialError> {
            self.reads.set(self.reads.get() + 1);
            assert_eq!(borrow.span, 77);
            assert_eq!(borrow.offset, 0);
            Ok(b"body-padding"[..borrow.length as usize].to_vec())
        }
        fn object_writes(
            &self,
            objects: &[ObjectWatchBinding],
        ) -> Result<Vec<bool>, ledger_interface::MaterialError> {
            self.queries.set(self.queries.get() + 1);
            assert_eq!(
                objects,
                &[ObjectWatchBinding {
                    object_id: 0,
                    host_object_handle: 41,
                    materialization_ref: 77
                }]
            );
            self.bits.clone().map_err(Into::into)
        }
        fn frame_authority(
            &self,
            id: u32,
        ) -> Result<FrameAuthority, ledger_interface::MaterialError> {
            if self.invalid_frame {
                Err(PortStatus::NotFound.into())
            } else {
                tests::Resolver.frame_authority(id)
            }
        }
        fn grant_authority(
            &self,
            id: u32,
        ) -> Result<GrantAuthority, ledger_interface::MaterialError> {
            tests::Resolver.grant_authority(id)
        }
    }
    fn input() -> ImportedObjectAuthority {
        ImportedObjectAuthority {
            object_id: 0,
            host_object_handle: 41,
            object_type_id: 7,
            logical_length: 4,
            can_write: true,
            root_ownership: None,
        }
    }
    fn request(operation: u32, ownership: bool, length: u32, epoch: bool) -> Vec<u8> {
        let deletion = operation == LEDGER_DELETE;
        let object = ObjectMaterialV1 {
            object_id: 0,
            operation,
            object_type_id: 7,
            materialization_ref: if deletion { 0 } else { 77 },
            logical_length: if deletion { 0 } else { length },
            write_epoch_first: 0,
            write_epoch_count: u32::from(epoch),
            ownership_ref: u32::from(ownership),
            lifecycle_grant_id: if deletion { 999 } else { INVALID_GRANT_ID },
            lifecycle_frame_id: if deletion { 6 } else { INVALID_FRAME_ID },
        };
        let owners = if ownership {
            vec![OwnershipMaterialV1 {
                source_grant_id: 999,
                source_frame_id: 6,
                bound_state_key: 0,
                recipient_form: RECIPIENT_ADDRESS,
                recipient_offset: 0,
                recipient_length: 32,
            }]
        } else {
            vec![]
        };
        let address = [0x5a; 32];
        let recipients: Vec<&[u8]> = if ownership { vec![&address] } else { vec![] };
        let epochs = if epoch {
            vec![WriteEpochMaterialV1 {
                grant_id: 5,
                source_frame_id: 6,
            }]
        } else {
            vec![]
        };
        let mut bytes = vec![0; 512];
        let length = encode_effect_stage_with_ownership_into(
            &mut bytes,
            &[object],
            &epochs,
            &owners,
            &recipients,
            &[],
            RootResultMaterialV1::default(),
            &[],
        )
        .unwrap();
        bytes.truncate(length as usize);
        bytes
    }
    fn stage(
        bytes: &[u8],
        resolver: &WatchResolver,
        inputs: &[ImportedObjectAuthority],
    ) -> Result<StagedExecutionResult, MaterializeError> {
        let request = validate_effect_stage_request(bytes).unwrap();
        materialize_stage(&request, resolver, &[], 7, 90, 12, Some(inputs))
    }
    #[test]
    fn t10_unwritten_update_is_filtered_before_reading_body() {
        let resolver = WatchResolver::new(Ok(vec![false]));
        let result = stage(
            &request(LEDGER_UPDATE, false, 4, true),
            &resolver,
            &[input()],
        )
        .unwrap();
        assert!(result.object_materials.is_empty());
        assert_eq!(resolver.reads.get(), 0);
        assert_eq!(resolver.queries.get(), 1);
    }
    #[test]
    fn t10_written_update_is_retained_and_queries_do_not_clear_evidence() {
        let resolver = WatchResolver::new(Ok(vec![true]));
        for _ in 0..2 {
            let result = stage(
                &request(LEDGER_UPDATE, false, 4, true),
                &resolver,
                &[input()],
            )
            .unwrap();
            assert_eq!(result.object_materials[0].data, b"body");
        }
        assert_eq!(resolver.queries.get(), 2);
        assert_eq!(resolver.reads.get(), 2);
    }
    #[test]
    fn t10_create_delete_transfer_and_length_change_are_not_pruned() {
        for (operation, owner, length, expected_reads) in [
            (LEDGER_CREATE, true, 4, 1),
            (LEDGER_DELETE, false, 0, 0),
            (LEDGER_UPDATE, true, 4, 1),
            (LEDGER_UPDATE, false, 3, 1),
        ] {
            let resolver = WatchResolver::new(Err(PortStatus::NotFound));
            let result = stage(
                &request(operation, owner, length, false),
                &resolver,
                &[input()],
            )
            .unwrap();
            assert_eq!(result.object_materials.len(), 1);
            assert_eq!(resolver.queries.get(), 0);
            assert_eq!(resolver.reads.get(), expected_reads);
        }
    }
    #[test]
    fn t10_missing_or_truncated_watch_evidence_fails_closed() {
        for bits in [
            Err(PortStatus::NotFound),
            Err(PortStatus::InvalidHandle),
            Ok(vec![]),
            Ok(vec![false, false]),
        ] {
            let resolver = WatchResolver::new(bits);
            assert!(
                stage(
                    &request(LEDGER_UPDATE, false, 4, false),
                    &resolver,
                    &[input()]
                )
                .is_err()
            );
            assert_eq!(resolver.reads.get(), 0);
        }
    }
    #[test]
    fn t10_screening_cannot_hide_invalid_authority_or_unknown_object() {
        let bytes = request(LEDGER_UPDATE, false, 4, true);
        let resolver = WatchResolver::new(Ok(vec![false]));
        let mut readonly = input();
        readonly.can_write = false;
        assert!(stage(&bytes, &resolver, &[readonly]).is_err());
        assert!(stage(&bytes, &resolver, &[]).is_err());
        let mut wrong_type = input();
        wrong_type.object_type_id = 9;
        assert!(stage(&bytes, &resolver, &[wrong_type]).is_err());
        assert_eq!(resolver.queries.get(), 0);
        let mut resolver = WatchResolver::new(Ok(vec![false]));
        resolver.invalid_frame = true;
        assert!(stage(&bytes, &resolver, &[input()]).is_err());
        assert_eq!(resolver.queries.get(), 0);
    }

    #[test]
    fn e04_invalid_effect_source_never_reads_body_or_publishes_terminal() {
        // Exercise the production port, request decoder and materializer together.
        // Frame 6 is the only source authorized by this fixture. Both lower and
        // upper boundary values must fail before inspecting any candidate body.
        for frame in [0u32, 7, u32::MAX - 1, u32::MAX] {
            let mut bytes = request(LEDGER_UPDATE, false, 4, true);
            let offset = validate_effect_stage_request(&bytes)
                .unwrap()
                .header
                .write_epochs_offset as usize
                + 4;
            bytes[offset..offset + 4].copy_from_slice(&frame.to_le_bytes());
            let runtime = Rc::new(RefCell::new(LedgerHcallRuntime::new(Vec::new(), 10_000)));
            let mut bridge = LedgerBridge::new(runtime.clone(), 1, 90);
            bridge.object_authority = vec![input()];
            let resolver = WatchResolver::new(Ok(vec![true]));
            let result = bridge.stage(Waterline(10_000), &bytes, &resolver).unwrap();
            assert!(
                matches!(result, EffectOutcome::Rejected { .. }),
                "frame {frame}: {result:?}"
            );
            assert!(runtime.borrow().terminal_result().is_none());
            assert!(bridge.chain_permit.is_none());
            assert!(bridge.issued_nonce.is_none());
            assert_eq!(resolver.reads.get(), 0);
            assert_eq!(resolver.queries.get(), 0);
            assert_eq!(runtime.borrow().copied_bytes(), bytes.len() as u64);
            assert!(
                runtime.borrow().gas_left() < 10_000,
                "a rejected call still pays its prescribed service charge"
            );
        }
        // A valid source reaches the same materializer and consumes its body.
        let bytes = request(LEDGER_UPDATE, false, 4, true);
        let runtime = Rc::new(RefCell::new(LedgerHcallRuntime::new(Vec::new(), 10_000)));
        let mut bridge = LedgerBridge::new(runtime.clone(), 1, 90);
        bridge.object_authority = vec![input()];
        let resolver = WatchResolver::new(Ok(vec![true]));
        assert!(matches!(
            bridge.stage(Waterline(10_000), &bytes, &resolver).unwrap(),
            EffectOutcome::Terminated { .. }
        ));
        assert!(runtime.borrow().terminal_result().is_some());
        assert_eq!(resolver.reads.get(), 1);
    }
}

fn materialize_abort(
    raw: &FailureMaterialV1,
    resolver: &dyn MaterialResolver,
    gas_object_id: u64,
    gas_used: u64,
) -> Result<StagedFailureResult, MaterializeError> {
    let kind = match raw.kind {
        FAILURE_USER_PANIC => FailureKind::UserPanic,
        FAILURE_USER_TRAP => FailureKind::UserTrap,
        // `FAILURE_SEMANTIC_ERROR` lands here too, together with any kind a newer guest
        // reports: folding an unknown kind into a semantic error states less than
        // inventing a category for it.
        _ => FailureKind::SemanticError,
    };
    let message = borrow_through(
        resolver,
        raw.message_memory_view_id,
        raw.message_address,
        raw.message_length,
    )?;
    Ok(StagedFailureResult {
        failure: FailureMaterial {
            kind,
            error_code: raw.error_code,
            source_frame_id: raw.source_frame_id,
            source_contract_handle: raw.source_contract_handle,
            message,
        },
        fee_settlement: FeeSettlement {
            gas_object_id,
            gas_used,
            fee_amount: gas_used,
        },
    })
}

#[cfg(test)]
mod tests {
    use ledger_interface::{
        Borrow, FrameAuthority, GrantAuthority, HcallStatus as PortStatus, MaterialResolver,
        SpanBorrow,
    };
    use txplane_abi::suite::stable_v1::effect::validate_effect_stage_request;
    use txplane_abi::suite::stable_v1::ledger::{
        LEDGER_CREATE, ObjectMaterialV1, OwnershipMaterialV1, RECIPIENT_CONTRACT,
        RootResultMaterialV1, encode_effect_stage_with_ownership_into,
    };

    use super::materialize_stage;
    use crate::abi::{ExecutionOutcome, OwnershipRecipient};

    pub(super) struct Resolver;

    #[cfg(feature = "foundation-e2e")]
    #[test]
    fn rejected_and_exhausted_effect_requests_are_not_accepted_evidence() {
        use crate::{ledger_runtime::LedgerHcallRuntime, vm::TxPlaneRv32Observer};
        use ledger_interface::{EffectOutcome, EffectSink, Waterline};
        use std::{cell::RefCell, rc::Rc};
        struct Unavailable;
        impl MaterialResolver for Unavailable {
            fn resolve(&self, _: Borrow) -> Result<Vec<u8>, ledger_interface::MaterialError> {
                Err(PortStatus::InvalidArgument.into())
            }
            fn resolve_span(
                &self,
                _: SpanBorrow,
            ) -> Result<Vec<u8>, ledger_interface::MaterialError> {
                Err(PortStatus::InvalidArgument.into())
            }
        }
        for stage in [false, true] {
            for available in [0, 800] {
                let observer = TxPlaneRv32Observer::new();
                let runtime = Rc::new(RefCell::new(LedgerHcallRuntime::new(Vec::new(), 10_000)));
                let mut bridge =
                    super::LedgerBridge::new(runtime, 1, 90).with_observer(Some(observer.clone()));
                let result = if stage {
                    bridge.stage(Waterline(available), &[], &Unavailable)
                } else {
                    bridge.abort(Waterline(available), &[], &Unavailable)
                }
                .unwrap();
                assert!(matches!(
                    result,
                    EffectOutcome::OutOfGas { .. } | EffectOutcome::Rejected { .. }
                ));
                assert!(
                    observer.host_events().is_empty(),
                    "rejected effect emitted an accepted checkpoint"
                );
                assert!(observer.failure_materials().is_empty());
            }
        }
    }

    #[test]
    fn effect_cursor_is_per_service_not_transaction_total() {
        use crate::ledger_runtime::LedgerHcallRuntime;
        use ledger_interface::{EffectSink, Waterline};
        use std::{cell::RefCell, rc::Rc};
        use txplane_abi::suite::stable_v1::effect::{FAILURE_USER_TRAP, FailureMaterialV1};
        let runtime = Rc::new(RefCell::new(LedgerHcallRuntime::new(Vec::new(), 10_000)));
        let mut bridge = super::LedgerBridge::new(runtime.clone(), 1, 90);
        #[cfg(feature = "foundation-e2e")]
        let observer = crate::vm::TxPlaneRv32Observer::new();
        #[cfg(feature = "foundation-e2e")]
        {
            bridge = bridge.with_observer(Some(observer.clone()));
        }
        // A malformed request still costs one service unit, not previous VM work.
        assert_eq!(
            bridge
                .abort(Waterline(800), &[], &Resolver)
                .unwrap()
                .spent()
                .0,
            1
        );
        assert_eq!(
            bridge
                .abort(Waterline(799), &[], &Resolver)
                .unwrap()
                .spent()
                .0,
            1
        );
        let material = FailureMaterialV1 {
            kind: FAILURE_USER_TRAP,
            error_code: 1,
            source_frame_id: 0,
            source_contract_handle: 0,
            message_memory_view_id: 0,
            message_address: 0,
            message_length: 0,
            reserved: 0,
        };
        struct Empty;
        impl MaterialResolver for Empty {
            fn resolve(&self, _: Borrow) -> Result<Vec<u8>, ledger_interface::MaterialError> {
                Ok(Vec::new())
            }
            fn resolve_span(
                &self,
                _: SpanBorrow,
            ) -> Result<Vec<u8>, ledger_interface::MaterialError> {
                Ok(Vec::new())
            }
        }
        let result = bridge
            .abort(Waterline(798), &material.to_le_bytes(), &Empty)
            .unwrap();
        #[cfg(feature = "foundation-e2e")]
        {
            let events = observer.host_events();
            assert_eq!(events.len(), 1);
            assert_eq!(
                events[0].kind,
                super::TxPlaneRv32HostObservationKind::LedgerAbort
            );
            assert_eq!(observer.failure_materials().len(), 1);
        }
        assert_eq!(result.spent().0, 1);
        assert_eq!(runtime.borrow().gas_used(), 9_203);
        assert_eq!(runtime.borrow().service_gas_used(), 3);
    }

    struct FaultResolver(&'static str);
    impl FaultResolver {
        fn result<T>(
            &self,
            point: &str,
            normal: impl FnOnce() -> Result<T, ledger_interface::MaterialError>,
        ) -> Result<T, ledger_interface::MaterialError> {
            if self.0 == point {
                Err(ledger_interface::MaterialError::HostFault(
                    ledger_interface::PortFault::new(point),
                ))
            } else {
                normal()
            }
        }
    }
    impl MaterialResolver for FaultResolver {
        fn resolve(&self, borrow: Borrow) -> Result<Vec<u8>, ledger_interface::MaterialError> {
            self.result("view", || Resolver.resolve(borrow))
        }
        fn resolve_span(
            &self,
            borrow: SpanBorrow,
        ) -> Result<Vec<u8>, ledger_interface::MaterialError> {
            self.result("span", || Resolver.resolve_span(borrow))
        }
        fn grant_authority(
            &self,
            id: u32,
        ) -> Result<GrantAuthority, ledger_interface::MaterialError> {
            self.result("grant", || Resolver.grant_authority(id))
        }
        fn frame_authority(
            &self,
            id: u32,
        ) -> Result<FrameAuthority, ledger_interface::MaterialError> {
            self.result("frame", || Resolver.frame_authority(id))
        }
    }

    #[cfg(feature = "foundation-e2e")]
    struct SnapshotResolver {
        header: Vec<u8>,
        missing_row: bool,
    }

    #[cfg(feature = "foundation-e2e")]
    impl MaterialResolver for SnapshotResolver {
        fn resolve(&self, borrow: Borrow) -> Result<Vec<u8>, ledger_interface::MaterialError> {
            use txplane_abi::suite::stable_v1::ledger::GrantAuthoritySnapshotV4;
            assert_eq!(borrow.view, 0);
            assert_eq!(
                borrow.address,
                GrantAuthoritySnapshotV4::metadata_page_address()
            );
            assert_eq!(borrow.length, 16);
            Ok(self.header.clone())
        }
        fn resolve_span(&self, _: SpanBorrow) -> Result<Vec<u8>, ledger_interface::MaterialError> {
            Err(PortStatus::NotFound.into())
        }
        fn grant_authority(
            &self,
            id: u32,
        ) -> Result<GrantAuthority, ledger_interface::MaterialError> {
            use txplane_abi::suite::stable_v1::ledger::{
                GRANT_READ, GRANT_STATUS_CONSUMED, GRANT_SUBJECT_FRAME,
            };
            if self.missing_row {
                return Err(PortStatus::NotFound.into());
            }
            assert_eq!(id, 0);
            Ok(GrantAuthority {
                parent_grant_id: 0,
                object_id: 1,
                subject_kind: GRANT_SUBJECT_FRAME,
                subject_id: 2,
                range_offset: 0,
                range_length: 4,
                rights: GRANT_READ,
                status: GRANT_STATUS_CONSUMED,
            })
        }
    }

    #[cfg(feature = "foundation-e2e")]
    #[test]
    fn grant_snapshot_requires_complete_versioned_authority() {
        use txplane_abi::suite::stable_v1::ledger::{
            GRANT_AUTHORITY_SNAPSHOT_MAGIC, GRANT_AUTHORITY_SNAPSHOT_VERSION,
            GRANT_STATUS_CONSUMED, MAX_GRANTS,
        };
        let words = [
            GRANT_AUTHORITY_SNAPSHOT_MAGIC,
            GRANT_AUTHORITY_SNAPSHOT_VERSION,
            1,
            48,
        ];
        let bytes = |words: [u32; 4]| words.into_iter().flat_map(u32::to_le_bytes).collect();
        let resolver = SnapshotResolver {
            header: bytes(words),
            missing_row: false,
        };
        let rows = super::observe_grant_authority(&resolver).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, GRANT_STATUS_CONSUMED);
        assert!(
            super::observe_grant_authority(&SnapshotResolver {
                missing_row: true,
                ..resolver
            })
            .is_err()
        );
        for (index, invalid) in [(0, 0), (1, u32::MAX), (2, MAX_GRANTS as u32 + 1), (3, 1)] {
            let mut malformed = words;
            malformed[index] = invalid;
            assert!(
                super::observe_grant_authority(&SnapshotResolver {
                    header: bytes(malformed),
                    missing_row: false
                })
                .is_err()
            );
        }
        assert!(
            super::observe_grant_authority(&SnapshotResolver {
                header: vec![],
                missing_row: false
            })
            .is_err()
        );
    }

    impl MaterialResolver for Resolver {
        fn resolve(&self, borrow: Borrow) -> Result<Vec<u8>, ledger_interface::MaterialError> {
            assert_eq!(borrow.view, 3);
            assert_eq!(borrow.address, 0x1000);
            assert_eq!(borrow.length, 4);
            Ok(b"root".to_vec())
        }

        fn resolve_span(
            &self,
            borrow: SpanBorrow,
        ) -> Result<Vec<u8>, ledger_interface::MaterialError> {
            assert_eq!(borrow.span, 77);
            assert_eq!(borrow.offset, 0);
            assert_eq!(borrow.length, 4);
            // The simulated final page has padding. The chain requests and retains only LogicalLength bytes.
            Ok(b"body-padding"[..borrow.length as usize].to_vec())
        }

        fn grant_authority(
            &self,
            grant_id: u32,
        ) -> Result<GrantAuthority, ledger_interface::MaterialError> {
            match grant_id {
                5 => Ok(GrantAuthority {
                    parent_grant_id: 0,
                    object_id: 0,
                    subject_kind: txplane_abi::suite::stable_v1::ledger::GRANT_SUBJECT_FRAME,
                    subject_id: 6,
                    range_offset: 0,
                    range_length: 4,
                    rights: txplane_abi::suite::stable_v1::ledger::GRANT_CREATED_ROOT_RIGHTS,
                    status: txplane_abi::suite::stable_v1::ledger::GRANT_STATUS_ACTIVE,
                }),
                999 => Ok(GrantAuthority {
                    parent_grant_id: 0,
                    object_id: 0,
                    subject_kind: txplane_abi::suite::stable_v1::ledger::GRANT_SUBJECT_FRAME,
                    subject_id: 6,
                    range_offset: 0,
                    range_length: 4,
                    rights: txplane_abi::suite::stable_v1::ledger::GRANT_CREATED_ROOT_RIGHTS,
                    status: txplane_abi::suite::stable_v1::ledger::GRANT_STATUS_CONSUMED,
                }),
                _ => Err(PortStatus::NotFound.into()),
            }
        }

        fn frame_authority(
            &self,
            frame_id: u32,
        ) -> Result<FrameAuthority, ledger_interface::MaterialError> {
            (frame_id == 6)
                .then_some(FrameAuthority {
                    contract_handle: 3,
                    domain_id: 0,
                    valid: true,
                })
                .ok_or(PortStatus::NotFound.into())
        }
    }

    #[test]
    fn stage_preserves_object_body_and_ownership_material() {
        let object = ObjectMaterialV1 {
            object_id: 0,
            operation: LEDGER_CREATE,
            object_type_id: 7,
            materialization_ref: 77,
            logical_length: 4,
            write_epoch_first: 0,
            write_epoch_count: 0,
            ownership_ref: 1,
            lifecycle_grant_id: u32::MAX,
            lifecycle_frame_id: u32::MAX,
        };
        let ownership = OwnershipMaterialV1 {
            source_grant_id: 5,
            source_frame_id: 6,
            bound_state_key: 9,
            recipient_form: RECIPIENT_CONTRACT,
            recipient_offset: 0,
            recipient_length: 4,
        };
        let recipient = 3_u32.to_le_bytes();
        let root = RootResultMaterialV1 {
            root_memory_view_id: 3,
            result_address: 0x1000,
            result_length: 4,
            ..RootResultMaterialV1::default()
        };
        let mut bytes = vec![0; 512];
        let written = encode_effect_stage_with_ownership_into(
            &mut bytes,
            &[object],
            &[],
            &[ownership],
            &[&recipient],
            &[],
            root,
            &[],
        )
        .expect("encode effect request");
        bytes.truncate(written as usize);
        let request = validate_effect_stage_request(&bytes).expect("validate effect request");

        let staged = materialize_stage(
            &request,
            &Resolver,
            &[],
            11,
            90,
            7,
            None,
        )
        .expect("materialize effect request");
        // Typed Host faults in Option-based authority callbacks must not turn
        // into InvalidArgument. Byte-source faults must not become HCALL status either.
        for point in ["view", "span", "grant", "frame"] {
            let request = validate_effect_stage_request(&bytes).unwrap();
            let result = materialize_stage(
                &request,
                &FaultResolver(point),
                &[],
                12,
                90,
                8,
                None,
            );
            assert!(
                matches!(
                    result,
                    Err(crate::ledger_runtime::MaterializeError::Fault(_))
                ),
                "material fault {point} was downgraded: {result:?}"
            );
        }
        assert_eq!(staged.object_materials[0].data, b"body");
        let ownership = staged.object_materials[0]
            .ownership
            .as_ref()
            .expect("ownership material");
        assert_eq!(ownership.source_grant_id, 5);
        assert_eq!(ownership.source_frame_id, 6);
        assert_eq!(ownership.bound_state_key, 9);
        assert_eq!(ownership.recipient, OwnershipRecipient::Contract(3));
        let ExecutionOutcome::Return(root) = staged.outcome else {
            panic!("stage must return a root result");
        };
        assert_eq!(root.bytes, b"root");
    }

    #[test]
    fn suite4_stage_accepts_address_with_host_authority_query() {
        use txplane_abi::suite::stable_v1::effect::{
            INVALID_FRAME_ID, INVALID_GRANT_ID, LEDGER_CREATE, ObjectMaterialV1,
            OwnershipMaterialV1, RECIPIENT_ADDRESS, RootResultMaterialV1,
            encode_effect_stage_with_ownership_into, validate_effect_stage_request,
        };

        let object = ObjectMaterialV1 {
            object_id: 0,
            operation: LEDGER_CREATE,
            object_type_id: 7,
            materialization_ref: 77,
            logical_length: 4,
            write_epoch_first: 0,
            write_epoch_count: 0,
            ownership_ref: 1,
            lifecycle_grant_id: INVALID_GRANT_ID,
            lifecycle_frame_id: INVALID_FRAME_ID,
        };
        let address = [0x5a; 32];
        let ownership = OwnershipMaterialV1 {
            source_grant_id: 999,
            source_frame_id: 6,
            bound_state_key: 0,
            recipient_form: RECIPIENT_ADDRESS,
            recipient_offset: 0,
            recipient_length: address.len() as u32,
        };
        let root = RootResultMaterialV1 {
            root_memory_view_id: 3,
            result_address: 0x1000,
            result_length: 4,
            ..RootResultMaterialV1::default()
        };
        let mut bytes = vec![0; 512];
        let written = encode_effect_stage_with_ownership_into(
            &mut bytes,
            &[object],
            &[],
            &[ownership],
            &[&address],
            &[],
            root,
            &[],
        )
        .expect("encode effect request");
        bytes.truncate(written as usize);
        let request = validate_effect_stage_request(&bytes).expect("validate effect");

        let staged = materialize_stage(
            &request,
            &Resolver,
            &[],
            12,
            90,
            8,
            None,
        )
        .expect("materialization does not require a public Grant snapshot");
        // Typed Host faults in Option-based authority callbacks must not turn
        // into InvalidArgument. Byte-source faults must not become HCALL status either.
        for point in ["view", "span", "grant", "frame"] {
            let request = validate_effect_stage_request(&bytes).unwrap();
            let result = materialize_stage(
                &request,
                &FaultResolver(point),
                &[],
                12,
                90,
                8,
                None,
            );
            assert!(
                matches!(
                    result,
                    Err(crate::ledger_runtime::MaterializeError::Fault(_))
                ),
                "material fault {point} was downgraded: {result:?}"
            );
        }
        let ownership = staged.object_materials[0].ownership.as_ref().unwrap();
        assert_eq!(
            ownership.source_grant_status,
            Some(txplane_abi::suite::stable_v1::ledger::GRANT_STATUS_CONSUMED)
        );
        assert_eq!(
            ownership.recipient,
            OwnershipRecipient::Encoded(address.to_vec())
        );
    }
}
