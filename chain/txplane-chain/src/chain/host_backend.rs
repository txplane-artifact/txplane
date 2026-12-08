use std::collections::{BTreeMap, BTreeSet};

use crate::{
    abi::{
        AccessMode, Artifact, ArtifactId, ExecutionPackage, HcallRequest, HcallResponse,
        LedgerOperation, ObjectId, ObjectMaterial, ObjectSnapshot, SealedEffectSet, SealedWrite,
        VmStatus, decode_execution_result, decode_hcall_request, encode_execution_package,
        encode_hcall_response_v1,
    },
    chain::ledger::MemoryLedger,
    error::{ChainError, ErrorCode},
    vm::{HostBackend, VmFactory, VmSession},
};

/// How deep a chain of host-mediated calls may go.
///
/// Every frame costs a fresh VM instance and a fresh address space, so this is a real
/// resource bound rather than a formality. It is also one of the numbers the comparison
/// reports: the baseline pays instantiation per frame where a mini-kernel switches
/// protection domains inside a single VM.
const MAX_CALL_DEPTH: u32 = 8;

/// Reads remain package-authorized; implementations cannot grant new access.
pub(super) trait LedgerRead {
    fn artifact(&self, id: ArtifactId) -> Result<&Artifact, ChainError>;
    fn object(&self, id: ObjectId) -> Result<&crate::abi::LedgerObject, ChainError>;
}

impl LedgerRead for MemoryLedger {
    fn artifact(&self, id: ArtifactId) -> Result<&Artifact, ChainError> {
        self.artifact(id)
    }
    fn object(&self, id: ObjectId) -> Result<&crate::abi::LedgerObject, ChainError> {
        self.object(id)
    }
}

/// State that belongs to the transaction rather than to any one call frame.
///
/// Effects live here because the host is the sole ledger authority in this model: a
/// nested contract cannot write anything the host has not accepted, and there is
/// exactly one submission per transaction no matter which frame makes it.
struct Shared {
    depth: u32,
    gas_pool: u64,
    effects_submitted: bool,
    pending_writes: Vec<SealedWrite>,
    pending_materials: Vec<ObjectMaterial>,
}

/// Owns the transaction-scoped state, so that nested frames can reborrow it. The runner
/// holds one of these for the duration of a transaction.
pub(super) struct TransactionHostRoot<'a> {
    ledger: &'a dyn LedgerRead,
    package: &'a ExecutionPackage,
    shared: Shared,
}

impl<'a> TransactionHostRoot<'a> {
    pub(super) fn new(ledger: &'a dyn LedgerRead, package: &'a ExecutionPackage) -> Self {
        Self {
            ledger,
            package,
            shared: Shared {
                depth: 0,
                gas_pool: package.resource_limit,
                effects_submitted: false,
                pending_writes: Vec::new(),
                pending_materials: Vec::new(),
            },
        }
    }

    /// The frame the entry contract runs in. `vms` is the same factory the runner used
    /// to build the entry VM, handed over so that nested calls can instantiate callees.
    pub(super) fn entry_frame<'b>(&'b mut self, vms: &'b mut dyn VmFactory) -> TransactionHost<'b> {
        TransactionHost {
            ledger: self.ledger,
            vms,
            shared: &mut self.shared,
            package: self.package,
            allowed_artifacts: allowed_artifacts(self.package),
            allowed_objects: allowed_objects(self.package),
            transaction_id: self.package.transaction_id,
        }
    }

    pub(super) const fn effects_submitted(&self) -> bool {
        self.shared.effects_submitted
    }

    pub(super) fn pending_materials(&self) -> &[ObjectMaterial] {
        &self.shared.pending_materials
    }
}

/// The chain services one call frame can reach.
///
/// Each frame gets its own authorization sets, so a callee cannot read artifacts or
/// objects the transaction did not bind, while all frames share the ledger view and the
/// single effect slot.
pub(super) struct TransactionHost<'a> {
    ledger: &'a dyn LedgerRead,
    vms: &'a mut dyn VmFactory,
    shared: &'a mut Shared,
    package: &'a ExecutionPackage,
    allowed_artifacts: BTreeSet<ArtifactId>,
    allowed_objects: BTreeMap<ObjectId, (u64, AccessMode)>,
    transaction_id: u64,
}

fn allowed_artifacts(package: &ExecutionPackage) -> BTreeSet<ArtifactId> {
    let mut allowed = BTreeSet::from([package.entry_artifact.id]);
    allowed.extend(package.kernel_artifact.iter().map(|item| item.id));
    allowed.extend(package.referenced_artifacts.iter().map(|item| item.id));
    allowed
}

fn allowed_objects(package: &ExecutionPackage) -> BTreeMap<ObjectId, (u64, AccessMode)> {
    package
        .object_inputs
        .iter()
        .map(|object| (object.id, (object.version, object.access_mode)))
        .collect()
}

impl HostBackend for TransactionHost<'_> {
    fn dispatch(&mut self, request: &[u8]) -> Result<Vec<u8>, ChainError> {
        let response = match decode_hcall_request(request) {
            Ok(HcallRequest::GetArtifact { artifact_id }) => {
                self.get_artifact(artifact_id).map_or_else(
                    |error| HcallResponse::Error(error.code),
                    HcallResponse::Artifact,
                )
            }
            Ok(HcallRequest::GetObject {
                object_id,
                expected_version,
            }) => self.get_object(object_id, expected_version).map_or_else(
                |error| HcallResponse::Error(error.code),
                HcallResponse::Object,
            ),
            Ok(HcallRequest::SubmitEffects { effects }) => {
                self.submit_effects(effects).map_or_else(
                    |error| HcallResponse::Error(error.code),
                    |()| HcallResponse::EffectsSubmitted,
                )
            }
            Ok(HcallRequest::CallContract {
                contract_id,
                arguments,
            }) => self
                .call_contract(contract_id, arguments)
                .unwrap_or_else(|error| HcallResponse::Error(error.code)),
            Err(error) => HcallResponse::Error(error.code),
        };
        encode_hcall_response_v1(&response)
    }
}

impl TransactionHost<'_> {
    fn get_artifact(&self, artifact_id: ArtifactId) -> Result<Artifact, ChainError> {
        if !self.allowed_artifacts.contains(&artifact_id) {
            return Err(ChainError::new(
                ErrorCode::ArtifactNotFound,
                format!("artifact {artifact_id} is outside the execution package"),
            ));
        }
        self.ledger.artifact(artifact_id).cloned()
    }

    fn get_object(
        &self,
        object_id: ObjectId,
        expected_version: u64,
    ) -> Result<ObjectSnapshot, ChainError> {
        let (package_version, access_mode) =
            self.allowed_objects.get(&object_id).ok_or_else(|| {
                ChainError::new(
                    ErrorCode::ObjectNotFound,
                    format!("object {object_id} is outside the execution package"),
                )
            })?;
        if *package_version != expected_version {
            return Err(ChainError::new(
                ErrorCode::ObjectVersionMismatch,
                format!(
                    "object {object_id} package version {package_version}, requested {expected_version}"
                ),
            ));
        }

        let object = self.ledger.object(object_id)?;
        if object.version != expected_version {
            return Err(ChainError::new(
                ErrorCode::ObjectVersionMismatch,
                format!(
                    "object {object_id} ledger version {}, requested {expected_version}",
                    object.version
                ),
            ));
        }

        Ok(ObjectSnapshot {
            id: object.id,
            version: object.version,
            owner: object.owner,
            data: object.data.clone().into(),
            access_mode: *access_mode,
        })
    }

    fn submit_effects(&mut self, effects: SealedEffectSet) -> Result<(), ChainError> {
        if effects.transaction_id != self.transaction_id {
            return Err(ChainError::new(
                ErrorCode::InvalidEffect,
                "sealed effects belong to a different transaction",
            ));
        }
        if self.shared.effects_submitted {
            return Err(ChainError::new(
                ErrorCode::InvalidEffect,
                "effects were submitted more than once",
            ));
        }

        let mut seen = BTreeSet::new();
        for write in &effects.writes {
            if !seen.insert(write.object_id) {
                return Err(ChainError::new(
                    ErrorCode::InvalidEffect,
                    format!("object {} appears twice in sealed effects", write.object_id),
                ));
            }
            let (version, access_mode) =
                self.allowed_objects.get(&write.object_id).ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidEffect,
                        format!("object {} was not authorized", write.object_id),
                    )
                })?;
            if !access_mode.allows_write() {
                return Err(ChainError::new(
                    ErrorCode::InvalidEffect,
                    format!("object {} is read-only", write.object_id),
                ));
            }
            if *version != write.expected_version {
                return Err(ChainError::new(
                    ErrorCode::ObjectVersionMismatch,
                    format!(
                        "object {} expected version {}, effect used {}",
                        write.object_id, version, write.expected_version
                    ),
                ));
            }
        }

        let materials = effects
            .writes
            .iter()
            .map(|write| {
                let object_id = self
                    .package
                    .object_imports
                    .iter()
                    .position(|import| import.ledger_object_id == write.object_id)
                    .ok_or_else(|| {
                        ChainError::new(
                            ErrorCode::InvalidEffect,
                            "legacy write has no canonical object import",
                        )
                    })?;
                Ok(ObjectMaterial {
                    object_id: u32::try_from(object_id).map_err(|_| {
                        ChainError::new(
                            ErrorCode::ResourceLimitExceeded,
                            "too many canonical object imports",
                        )
                    })?,
                    operation: LedgerOperation::Update,
                    object_type_id: None,
                    logical_length: u32::try_from(write.data.len()).map_err(|_| {
                        ChainError::new(ErrorCode::ResourceLimitExceeded, "effect is too large")
                    })?,
                    data: write.data.clone(),
                    ownership: None,
                    write_epochs: Vec::new(),
                })
            })
            .collect::<Result<Vec<_>, ChainError>>()?;
        self.shared.pending_writes = effects.writes;
        self.shared.pending_materials = materials;
        self.shared.effects_submitted = true;
        Ok(())
    }

    /// Runs another contract on the caller's behalf.
    ///
    /// This is the baseline's entire cross-contract mechanism, and every step of it is
    /// deliberate: the caller has already left its VM, the callee gets a brand new VM
    /// with a brand new address space, and arguments and results cross by copying.
    /// Nothing is shared and nothing is reused. That is the cost a mini-kernel avoids by
    /// switching protection domains within one VM, so it is precisely what the
    /// comparison needs to measure.
    ///
    /// Note what is deliberately absent: any check that the callee is not already on the
    /// stack. The baseline has no reentrancy defence, which is what the reentrancy
    /// scenario is there to demonstrate.
    fn call_contract(
        &mut self,
        contract_id: ArtifactId,
        arguments: Vec<u8>,
    ) -> Result<HcallResponse, ChainError> {
        if self.shared.depth >= MAX_CALL_DEPTH {
            return Err(ChainError::new(
                ErrorCode::ResourceExhausted,
                format!("call depth exceeds the limit of {MAX_CALL_DEPTH}"),
            ));
        }
        if !self.allowed_artifacts.contains(&contract_id) {
            return Err(ChainError::new(
                ErrorCode::ArtifactNotFound,
                format!("contract {contract_id} is outside the execution package"),
            ));
        }

        let package = self.callee_package(contract_id, arguments)?;

        // A failed nested call leaves nothing behind: without this the caller could
        // commit writes staged by a callee that then aborted.
        let restore_submitted = self.shared.effects_submitted;
        let restore_writes = self.shared.pending_writes.clone();
        let restore_materials = self.shared.pending_materials.clone();

        match self.run_nested(&package) {
            Ok(response) => Ok(response),
            Err(error) => {
                self.shared.effects_submitted = restore_submitted;
                self.shared.pending_writes = restore_writes;
                self.shared.pending_materials = restore_materials;
                Err(error)
            }
        }
    }

    fn run_nested(&mut self, package: &ExecutionPackage) -> Result<HcallResponse, ChainError> {
        let mut session = VmSession::new(self.vms.create(package)?);
        let encoded_package = if session.needs_encoded_package() {
            encode_execution_package(package)?
        } else {
            crate::abi::validated_execution_package_len(package)?;
            Vec::new()
        };

        self.shared.depth += 1;
        let execution = {
            let mut frame = TransactionHost {
                ledger: self.ledger,
                vms: self.vms,
                shared: self.shared,
                package: self.package,
                allowed_artifacts: allowed_artifacts(package),
                allowed_objects: allowed_objects(package),
                transaction_id: self.transaction_id,
            };
            session.execute(&encoded_package, &mut frame)
        };
        self.shared.depth -= 1;

        session.cleanup()?;
        let result = decode_execution_result(&execution?)?;

        // Nested consumption comes out of the transaction-wide pool, so a chain of calls
        // cannot spend more than the transaction was budgeted no matter how it is
        // structured. The caller's own meter is charged separately by its VM.
        self.shared.gas_pool = self
            .shared
            .gas_pool
            .saturating_sub(result.resource_usage.gas_consumed);

        match result.status {
            VmStatus::Success => Ok(HcallResponse::CallReturned {
                returned: result.returned,
                usage: result.resource_usage,
            }),
            VmStatus::Failed(code) => Err(ChainError::new(code, "nested contract call failed")),
        }
    }

    /// Builds the package a callee runs under.
    ///
    /// It inherits the transaction's profile, artifact set, and object bindings, so a
    /// callee's authority is a subset of the transaction's rather than something the
    /// caller can widen.
    fn callee_package(
        &self,
        contract_id: ArtifactId,
        arguments: Vec<u8>,
    ) -> Result<ExecutionPackage, ChainError> {
        let entry_artifact = self
            .package
            .referenced_artifacts
            .iter()
            .chain(std::iter::once(&self.package.entry_artifact))
            .find(|artifact| artifact.id == contract_id)
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::ArtifactNotFound,
                    format!("contract {contract_id} is not part of the transaction closure"),
                )
            })?
            .clone();

        let manifest = self
            .package
            .contract_manifests
            .iter()
            .find(|manifest| manifest.contract_artifact_id == contract_id)
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::ManifestNotFound,
                    format!("contract {contract_id} has no manifest in this transaction"),
                )
            })?
            .clone();

        Ok(ExecutionPackage {
            transaction_id: self.package.transaction_id,
            caller: self.package.caller,
            abi_suite_id: self.package.abi_suite_id,
            kernel_config: self.package.kernel_config.clone(),
            profile: self.package.profile.clone(),
            kernel_artifact: None,
            entry_artifact,
            referenced_artifacts: self.package.referenced_artifacts.clone(),
            domain_load_plans: self.package.domain_load_plans.clone(),
            contract_manifests: vec![manifest],
            object_inputs: self.package.object_inputs.clone(),
            contract_imports: self.package.contract_imports.clone(),
            call_binding_imports: self.package.call_binding_imports.clone(),
            entry_runtime_records: self.package.entry_runtime_records.clone(),
            entry_metadata: self.package.entry_metadata.clone(),
            object_imports: self.package.object_imports.clone(),
            bound_state_access: self.package.bound_state_access.clone(),
            root_argument_access: Vec::new(),
            environment: self.package.environment.clone(),
            gas_payment: self.package.gas_payment.clone(),
            arguments,
            resource_limit: self.shared.gas_pool,
        })
    }
}
