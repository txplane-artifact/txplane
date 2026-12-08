use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
};

use chain_vm_api::{CandidateActivation, RuntimeCandidate};

use crate::{
    abi::{
        AccessMode, ArgumentLayout, Artifact, ArtifactFormat, ArtifactId, ArtifactKind,
        BoundObject, BoundStateAccess, BoundStateSlot, ContractCallImport, ContractImport,
        ContractManifest, DomainLayoutV1, DomainLoadMember, DomainLoadPlan, EffectAuthority,
        EntryAbi, EntryAbiAccessPlan, EntryLoader, EntryRuntimeRecord, EntrySecurityBinding,
        EntryVisibility, Environment, EventMaterial, ExecutionPackage, ExecutionProfile,
        FailureKind, FailureMaterial, GasPayment, LinkBindingV1, MemberDeploymentRecord,
        NativeUnit, ObjectImport, ObjectInput, ObjectPolicyBinding, ObjectRights, ObjectSnapshot,
        ObjectSource, OwnerIdentity, PackageDeploymentRecord, PrelinkEntrySignature,
        PrelinkParamKind, ReceiptStatus, ResourceUsage, RootArgumentAccess, SystemHookKind,
        Transaction, TransactionId, TransactionPayload, TransactionReceipt, VmKind, VmStatus,
        decode_execution_result, decode_transaction, encode_execution_package, stable_digest,
    },
    bpa::{self, VerifiedBpaPackage},
    chain::{
        host_backend::TransactionHostRoot,
        ledger::{
            CandidateKernelImage, FunctionModuleUpdate, GovernanceCapability,
            KernelConfigScheduled, KernelDomainConfig, KernelReleaseUpdate, KernelRuntimeTables,
            LedgerObject, LedgerSnapshot, MemoryLedger, PendingDomainDeployment,
            SecurityModuleUpdate, ConfigScheduleReceipt, FunctionModuleRegistration,
            KernelConfigGenesis, KernelArtifactConfig, SecurityModuleRegistration,
        },
    },
    deployment_verify::{policy_for_profile, trusted_system_library, verify_deployment},
    error::{ChainError, ErrorCode},
    vm::{VmFactory, VmSession},
};
use txplane_artifact::{
    AccessModeV1 as BpaAccessMode, ContractManifestV1 as BpaContractManifest, EntryV1 as BpaEntry,
    EntryVisibilityV1 as BpaEntryVisibility, ObjectDirectionV1 as BpaObjectDirection,
    ObjectSourceV1 as BpaObjectSource,
};

#[cfg(feature = "mmu-flow-profile")]
use riscv32_vm::core::mmu_flow_profile;

#[cfg(feature = "foundation-e2e")]
use crate::vm::{
    TxPlaneFaultPoint, TxPlaneRv32HostObservationKind, TxPlaneRv32Observer, TxPlaneTestController,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunnerConfig {
    pub max_resource_limit: u64,
    pub block_height: u64,
    pub epoch: u64,
    pub timestamp: u64,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self {
            max_resource_limit: 1,
            block_height: 0,
            epoch: 0,
            timestamp: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct ExecutionCosts {
    pub prepare_ns: u64,
    pub execute_ns: u64,
    pub cleanup_ns: u64,
    pub validate_ns: u64,
    pub commit_ns: u64,
}

/// Node/system transition journal. Guest transactions cannot issue this record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EpochTransition {
    pub transaction_id: u64,
    pub previous_epoch: u64,
    pub next_epoch: u64,
    pub timestamp_ms: u64,
    pub block_height: u64,
}

pub(super) struct ExecutionCore<F> {
    pub(super) ledger: MemoryLedger,
    pub(super) capture_capacity: bool,
    pub(super) capacity_observation: chain_vm_api::CapacityObservation,
    pub(super) last_costs: ExecutionCosts,
    pub(super) last_vm_interval: Option<(std::time::Instant, std::time::Instant)>,
    pub(super) vm_factory: F,
    pub(super) config: RunnerConfig,
    pub(super) epoch_start_ms: u64,
    pub(super) epoch_history: BTreeMap<u64, EpochTransition>,
    pub(super) epoch_system_invocations: BTreeSet<u64>,
    pub(super) running: Option<TransactionId>,
    /// Execution inputs are frozen once per block. Governance may
    /// append future updates during the block without changing this snapshot.
    pub(super) suite4_block_config: Option<crate::abi::KernelConfigSnapshot>,
    pub(super) last_candidate_activation: Option<CandidateActivation>,
    pub(crate) runtime_suite_id: u32,
    pub(super) object_cache: RefCell<crate::object_cache::ObjectBackingCache>,
    pub(super) runtime_config: super::runtime_config::FrozenRuntimeConfig,
    pub(super) domain_cache:
        crate::domain_template_cache::DomainLoadTemplateCache<chain_vm_api::PreparedDomainTemplate>,
    #[cfg(feature = "foundation-e2e")]
    pub(super) foundation_observer: Option<TxPlaneRv32Observer>,
    #[cfg(feature = "foundation-e2e")]
    pub(super) foundation_controller: Option<TxPlaneTestController>,
}

/// A VM has finished and cleaned up; a pending commit contains no VM state.
pub(super) enum ExecutedTransaction {
    Terminal(TransactionReceipt),
    Fatal(TransactionReceipt),
    Pending(Box<PendingCommit>),
}

pub(super) struct PendingCommit {
    pub package: ExecutionPackage,
    pub result: crate::abi::ExecutionResult,
    pub materials: Vec<crate::abi::ObjectMaterial>,
    pub fee: Option<crate::abi::FeeSettlement>,
    pub failed_receipt: Option<TransactionReceipt>,
}

impl ExecutedTransaction {
    pub fn has_creates(&self) -> bool {
        matches!(self, Self::Pending(p) if p.materials.iter().any(|m| m.operation == crate::abi::LedgerOperation::Create))
    }
}

impl<F: VmFactory> ExecutionCore<F> {
    pub fn new(vm_factory: F, config: RunnerConfig) -> Result<Self, ChainError> {
        Self::new_with_runtime(
            vm_factory,
            config,
            super::runtime_config::FrozenRuntimeConfig::project()?.clone(),
        )
    }

    pub fn new_with_runtime(
        vm_factory: F,
        config: RunnerConfig,
        runtime: super::runtime_config::FrozenRuntimeConfig,
    ) -> Result<Self, ChainError> {
        runtime.validate()?;
        if config.max_resource_limit == 0 {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "maximum resource limit must be non-zero",
            ));
        }
        Ok(Self {
            ledger: MemoryLedger::new(),
            capture_capacity: false,
            capacity_observation: Default::default(),
            last_costs: ExecutionCosts::default(),
            last_vm_interval: None,
            vm_factory,
            config,
            epoch_start_ms: config.timestamp,
            epoch_history: BTreeMap::new(),
            epoch_system_invocations: BTreeSet::new(),
            running: None,
            suite4_block_config: None,
            last_candidate_activation: None,
            runtime_suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
            object_cache: RefCell::new(crate::object_cache::ObjectBackingCache::new(
                runtime.cache().object_backing_mib as u64 * 1048576,
            )),
            domain_cache: crate::domain_template_cache::DomainLoadTemplateCache::with_capacity(
                runtime.cache().domain_template_entries,
            ),
            runtime_config: runtime,
            #[cfg(feature = "foundation-e2e")]
            foundation_observer: None,
            #[cfg(feature = "foundation-e2e")]
            foundation_controller: None,
        })
    }

    /// Installs the chain-side half of the strict foundation acceptance probe.
    ///
    /// Tests should pass clones of the same observer and controller that were
    /// attached to [`crate::vm::TxPlaneRv32Factory`]. This method and the stored
    /// handles do not exist in production builds.
    #[cfg(feature = "foundation-e2e")]
    pub fn install_foundation_test_support(
        &mut self,
        observer: TxPlaneRv32Observer,
        controller: TxPlaneTestController,
    ) {
        self.foundation_observer = Some(observer);
        self.foundation_controller = Some(controller);
    }

    pub fn register_artifact(&mut self, artifact: Artifact) -> Result<ArtifactId, ChainError> {
        if artifact.kind == ArtifactKind::SecurityModule
            && artifact.format == ArtifactFormat::TxPlaneArtifactV1
            && let Some(config) = &self.suite4_block_config
        {
            let kernel = suite4_active_kernel_artifact(config, &self.ledger)?;
            return self.ledger.register_artifact_for_kernel(
                artifact,
                txplane_abi::suite::stable_v1::artifact::KernelReleaseRefV1::new(kernel.id, 1),
            );
        }
        self.ledger.register_artifact(artifact)
    }

    /// Register a future SECURITY artifact against an explicit immutable
    /// Kernel reference; activation still rechecks the selected Kernel.
    pub fn register_artifact_for_kernel(
        &mut self,
        artifact: Artifact,
        kernel: txplane_abi::suite::stable_v1::artifact::KernelReleaseRefV1,
    ) -> Result<ArtifactId, ChainError> {
        self.ledger.register_artifact_for_kernel(artifact, kernel)
    }

    pub fn register_contract_manifest(
        &mut self,
        manifest: ContractManifest,
    ) -> Result<(), ChainError> {
        self.ledger.register_contract_manifest(manifest)
    }

    pub fn put_genesis_object(&mut self, object: LedgerObject) -> Result<(), ChainError> {
        self.ledger.put_genesis_object(object)
    }

    pub fn register_object_type(
        &mut self,
        object_type: crate::abi::ObjectType,
    ) -> Result<(), ChainError> {
        self.ledger.register_object_type(object_type)
    }

    /// Trusted genesis fixture setup, before deployment; never exposed as a transaction.
    pub fn register_genesis_type_definition(&mut self, code: ArtifactId, local: u32) -> Result<u32, ChainError> {
        self.ledger.register_genesis_type_definition(code, local)
    }

    pub fn declared_object_type(&self, code: ArtifactId, local: u32) -> Option<u32> {
        self.ledger.declared_object_type(code, local)
    }

    pub fn register_fee_terms(&mut self, terms: crate::abi::FeeTerms) -> Result<(), ChainError> {
        self.ledger.register_fee_terms(terms)
    }

    pub fn put_gas_object(
        &mut self,
        object: crate::chain::ledger::GasObject,
    ) -> Result<(), ChainError> {
        self.ledger.put_gas_object(object)
    }

    pub fn register_profile(&mut self, profile: ExecutionProfile) -> Result<(), ChainError> {
        self.ledger.register_profile(profile)
    }

    /// Return the manifest-closed contract dependencies for a transaction
    /// builder. The runner uses the same closure resolver during execution;
    /// exposing this read-only projection keeps load generators from
    /// reimplementing the closure rules.
    pub fn contract_dependency_ids(
        &self,
        entry_contract: ArtifactId,
    ) -> Result<Vec<ArtifactId>, ChainError> {
        self.resolve_contract_closure(entry_contract)
            .map(|(dependency_ids, _)| dependency_ids)
    }

    pub fn activate_profile(&mut self, profile_id: u64) -> Result<(), ChainError> {
        if self.running.is_some() {
            return Err(ChainError::new(
                ErrorCode::ProfileBusy,
                "cannot switch profiles while a transaction is running",
            ));
        }
        self.ledger.activate_profile(profile_id)
    }

    pub fn initialize_kernel_domain_config(
        &mut self,
        object_id: u64,
        governance_capability: GovernanceCapability,
        base_profile_id: u64,
    ) -> Result<(), ChainError> {
        self.ledger.initialize_kernel_domain_config(
            object_id,
            governance_capability,
            base_profile_id,
        )
    }

    pub fn initialize_kernel_domain_config_with_governance_contract(
        &mut self,
        object_id: u64,
        governance_capability: GovernanceCapability,
        governance_contract_id: Option<u64>,
        base_profile_id: u64,
    ) -> Result<(), ChainError> {
        self.ledger
            .initialize_kernel_domain_config_with_governance_contract(
                object_id,
                governance_capability,
                governance_contract_id,
                base_profile_id,
            )
    }

    #[must_use]
    pub fn kernel_domain_config(&self) -> Option<&KernelDomainConfig> {
        self.ledger.kernel_domain_config()
    }

    /// Installs the chain-native configuration root after all persistent
    /// artifact and object references have passed fail-closed admission.
    pub fn initialize_kernel_config_genesis(
        &mut self,
        genesis: KernelConfigGenesis,
    ) -> Result<(), ChainError> {
        if self.running.is_some() {
            return Err(ChainError::new(
                ErrorCode::ProfileBusy,
                "cannot initialize configuration while a transaction is running",
            ));
        }
        self.ledger
            .initialize_kernel_config_genesis(genesis)?;
        self.suite4_block_config = self
            .ledger
            .kernel_artifact_config_snapshot(self.config.block_height)?;
        Ok(())
    }

    #[must_use]
    pub fn kernel_artifact_config(&self) -> Option<&KernelArtifactConfig> {
        self.ledger.kernel_artifact_config()
    }

    pub fn encode_kernel_artifact_config(&self) -> Result<Vec<u8>, ChainError> {
        self.ledger.encode_kernel_artifact_config()
    }

    pub fn schedule_function_module(
        &mut self,
        governance_contract_id: Option<u64>,
        capability: GovernanceCapability,
        activate_at_height: u64,
        update: FunctionModuleRegistration,
    ) -> Result<ConfigScheduleReceipt, ChainError> {
        let before = self.ledger.snapshot();
        let scheduled = self.ledger.schedule_function_module(
            governance_contract_id,
            capability,
            self.config.block_height,
            activate_at_height,
            update,
        )?;
        if let Err(error) = self.refresh_suite4_candidate() {
            self.ledger.restore(&before);
            return Err(error);
        }
        Ok(scheduled)
    }

    pub fn schedule_security_module(
        &mut self,
        governance_contract_id: Option<u64>,
        capability: GovernanceCapability,
        activate_at_height: u64,
        update: SecurityModuleRegistration,
    ) -> Result<ConfigScheduleReceipt, ChainError> {
        let before = self.ledger.snapshot();
        let scheduled = self.ledger.schedule_security_module(
            governance_contract_id,
            capability,
            self.config.block_height,
            activate_at_height,
            update,
        )?;
        if let Err(error) = self.refresh_suite4_candidate() {
            self.ledger.restore(&before);
            return Err(error);
        }
        Ok(scheduled)
    }

    pub fn schedule_security_builtin(
        &mut self,
        governance_contract_id: Option<u64>,
        capability: GovernanceCapability,
        activate_at_height: u64,
        update: crate::chain::ledger::BuiltinSecurityRegistration,
    ) -> Result<ConfigScheduleReceipt, ChainError> {
        let before = self.ledger.snapshot();
        let scheduled = self.ledger.schedule_security_builtin(
            governance_contract_id,
            capability,
            self.config.block_height,
            activate_at_height,
            update,
        )?;
        if let Err(error) = self.refresh_suite4_candidate() {
            self.ledger.restore(&before);
            return Err(error);
        }
        Ok(scheduled)
    }

    pub fn schedule_kernel_release(
        &mut self,
        governance_contract_id: Option<u64>,
        capability: GovernanceCapability,
        activate_at_height: u64,
        kernel_release: txplane_abi::suite::stable_v1::artifact::KernelReleaseRefV1,
    ) -> Result<ConfigScheduleReceipt, ChainError> {
        let before = self.ledger.snapshot();
        let scheduled = self.ledger.schedule_kernel_release(
            governance_contract_id,
            capability,
            self.config.block_height,
            activate_at_height,
            kernel_release,
        )?;
        if let Err(error) = self.refresh_suite4_candidate() {
            self.ledger.restore(&before);
            return Err(error);
        }
        Ok(scheduled)
    }

    pub fn governance_extend_function_module(
        &mut self,
        capability: GovernanceCapability,
        activate_at_height: u64,
        update: FunctionModuleUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.ledger.governance_extend_function_module(
            capability,
            self.config.block_height,
            activate_at_height,
            update,
        )
    }

    pub fn governance_extend_function_module_from_contract(
        &mut self,
        governance_contract_id: u64,
        capability: GovernanceCapability,
        activate_at_height: u64,
        update: FunctionModuleUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.ledger.governance_extend_function_module_from_contract(
            governance_contract_id,
            capability,
            self.config.block_height,
            activate_at_height,
            update,
        )
    }

    pub fn governance_extend_security_module(
        &mut self,
        capability: GovernanceCapability,
        activate_at_height: u64,
        update: SecurityModuleUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.ledger.governance_extend_security_module(
            capability,
            self.config.block_height,
            activate_at_height,
            update,
        )
    }

    pub fn governance_extend_security_module_from_contract(
        &mut self,
        governance_contract_id: u64,
        capability: GovernanceCapability,
        activate_at_height: u64,
        update: SecurityModuleUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.ledger.governance_extend_security_module_from_contract(
            governance_contract_id,
            capability,
            self.config.block_height,
            activate_at_height,
            update,
        )
    }

    pub fn governance_update_kernel(
        &mut self,
        capability: GovernanceCapability,
        activate_at_height: u64,
        update: KernelReleaseUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.ledger.governance_update_kernel(
            capability,
            self.config.block_height,
            activate_at_height,
            update,
        )
    }

    pub fn governance_update_kernel_from_contract(
        &mut self,
        governance_contract_id: u64,
        capability: GovernanceCapability,
        activate_at_height: u64,
        update: KernelReleaseUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.ledger.governance_update_kernel_from_contract(
            governance_contract_id,
            capability,
            self.config.block_height,
            activate_at_height,
            update,
        )
    }

    pub fn set_block_height(&mut self, block_height: u64) -> Result<(), ChainError> {
        if self.running.is_some() {
            return Err(ChainError::new(
                ErrorCode::ProfileBusy,
                "cannot switch block height while a transaction is running",
            ));
        }
        if block_height < self.config.block_height {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "block height cannot move backwards",
            ));
        }
        if block_height == self.config.block_height {
            return Ok(());
        }
        let before = self.ledger.snapshot();
        let old_height = self.config.block_height;
        let old_suite4_block_config = self.suite4_block_config.clone();
        let old_candidate_activation = self.last_candidate_activation;
        let suite4_candidate = match self.suite4_due_candidate(block_height) {
            Ok(candidate) => candidate,
            Err(error) => return Err(error),
        };
        let suite4_block_config = self.ledger.kernel_artifact_config_snapshot(block_height)?;
        if let Err(error) = self.ledger.apply_scheduled_kernel_updates(block_height) {
            self.ledger.restore(&before);
            return Err(error);
        }
        if let Some(candidate) = suite4_candidate.as_ref() {
            match self
                .vm_factory
                .activate_candidate(self.runtime_suite_id, candidate)
            {
                Ok(activation) => {
                    if self
                        .ledger
                        .active_profile()
                        .is_ok_and(|profile| profile.target.vm_kind == VmKind::TxPlaneRv32)
                        && !activation.supported
                    {
                        self.ledger.restore(&before);
                        self.last_candidate_activation = old_candidate_activation;
                        return Err(ChainError::new(
                            ErrorCode::VmBackendUnavailable,
                            "TxPlaneRv32 did not provide the activation barrier",
                        ));
                    }
                    self.last_candidate_activation = Some(activation);
                }
                Err(error) => {
                    self.ledger.restore(&before);
                    self.last_candidate_activation = old_candidate_activation;
                    return Err(error);
                }
            }
        }
        self.config.block_height = block_height;
        self.suite4_block_config = suite4_block_config;
        if let Err(error) = self.refresh_suite4_candidate() {
            self.ledger.restore(&before);
            self.config.block_height = old_height;
            self.suite4_block_config = old_suite4_block_config;
            self.last_candidate_activation = old_candidate_activation;
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn refresh_suite4_candidate(&mut self) -> Result<(), ChainError> {
        if self.ledger.active_profile()?.target.vm_kind != VmKind::TxPlaneRv32 {
            return Ok(());
        }
        let Some(config) = self.ledger.kernel_artifact_config() else {
            return Ok(());
        };
        let Some(activate_at_height) = config
            .scheduled_updates
            .iter()
            .map(|update| update.activate_at_height)
            .chain(
                config
                    .security_builtins
                    .iter()
                    .map(|row| row.activate_at_height),
            )
            .filter(|height| *height > self.config.block_height)
            .min()
        else {
            self.vm_factory.cancel_candidate();
            return Ok(());
        };
        let candidate = self
            .suite4_candidate_at(activate_at_height)?
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "candidate requires an initialized kernel-domain config",
                )
            })?;
        self.vm_factory
            .prepare_candidate(self.runtime_suite_id, candidate)
    }

    pub(super) fn suite4_due_candidate(
        &self,
        block_height: u64,
    ) -> Result<Option<RuntimeCandidate>, ChainError> {
        if self.ledger.active_profile()?.target.vm_kind != VmKind::TxPlaneRv32 {
            return Ok(None);
        }
        let Some(config) = self.ledger.kernel_artifact_config() else {
            return Ok(None);
        };
        let due_heights = config
            .scheduled_updates
            .iter()
            .map(|update| update.activate_at_height)
            .chain(
                config
                    .security_builtins
                    .iter()
                    .map(|row| row.activate_at_height),
            )
            .filter(|height| *height > self.config.block_height && *height <= block_height)
            .collect::<BTreeSet<_>>();
        if due_heights.len() > 1 {
            return Err(ChainError::new(
                ErrorCode::VmExecutionFailed,
                "block height crosses more than one activation point",
            ));
        }
        if due_heights.is_empty() {
            return Ok(None);
        }
        self.suite4_candidate_at(block_height)
    }

    pub(super) fn suite4_candidate_at(
        &self,
        block_height: u64,
    ) -> Result<Option<RuntimeCandidate>, ChainError> {
        let Some(config) = self.ledger.kernel_artifact_config_snapshot(block_height)? else {
            return Ok(None);
        };
        let kernel_artifact = suite4_active_kernel_artifact(&config, &self.ledger)?;
        let referenced_artifacts = suite4_snapshot_artifact_ids(&config)?
            .into_iter()
            .map(|artifact_id| self.ledger.artifact(artifact_id).cloned())
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(RuntimeCandidate {
            activate_at_height: block_height,
            config,
            kernel_artifact,
            referenced_artifacts,
        }))
    }

    #[must_use]
    pub const fn last_candidate_activation(&self) -> Option<CandidateActivation> {
        self.last_candidate_activation
    }

    /// Re-check the active image through the VM-owned cache.
    ///
    /// This idempotent health probe cannot advance height or select another
    /// revision.
    pub fn verify_active_candidate_cache(
        &mut self,
    ) -> Result<CandidateActivation, ChainError> {
        if self.running.is_some() {
            return Err(ChainError::new(
                ErrorCode::ProfileBusy,
                "cannot inspect the cache while a transaction is running",
            ));
        }
        if self.ledger.active_profile()?.target.vm_kind != VmKind::TxPlaneRv32 {
            return Err(ChainError::new(
                ErrorCode::VmBackendUnavailable,
                "the active profile does not use TxPlaneRv32",
            ));
        }
        let candidate = self
            .suite4_candidate_at(self.config.block_height)?
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "kernel-domain config is missing",
                )
            })?;
        let activation = self
            .vm_factory
            .activate_candidate(self.runtime_suite_id, &candidate)?;
        if !activation.supported {
            return Err(ChainError::new(
                ErrorCode::VmBackendUnavailable,
                "TxPlaneRv32 did not provide the cache probe",
            ));
        }
        Ok(activation)
    }

    #[must_use]
    pub const fn block_height(&self) -> u64 {
        self.config.block_height
    }

    pub fn active_revision_digest(&self) -> Result<[u8; 32], ChainError> {
        self.ledger.active_revision_digest()
    }

    pub fn encode_kernel_domain_config_fixed(&self) -> Result<Vec<u8>, ChainError> {
        self.ledger.encode_kernel_domain_config_fixed()
    }

    pub fn derive_kernel_runtime_tables(&self) -> Result<KernelRuntimeTables, ChainError> {
        self.ledger.derive_kernel_runtime_tables()
    }

    pub fn prepare_candidate_kernel_image(
        &mut self,
        activate_at_height: u64,
    ) -> Result<[u8; 32], ChainError> {
        self.ledger
            .prepare_candidate_kernel_image(activate_at_height)
    }

    pub fn next_kernel_activation(&self) -> Result<Option<(u64, [u8; 32])>, ChainError> {
        self.ledger.next_kernel_activation()
    }

    pub fn require_candidate_kernel_image(
        &self,
        revision_digest: [u8; 32],
    ) -> Result<(), ChainError> {
        self.ledger
            .require_candidate_kernel_image(revision_digest)
            .map(|_| ())
    }

    pub fn candidate_kernel_image(
        &self,
        revision_digest: [u8; 32],
    ) -> Result<&CandidateKernelImage, ChainError> {
        self.ledger.require_candidate_kernel_image(revision_digest)
    }

    #[cfg(feature = "workload-measurement")]
    pub fn workload_set_domain_cache_capacity(
        &mut self,
        entries: usize,
    ) -> Result<(), &'static str> {
        self.domain_cache.set_workload_capacity(entries)
    }

    #[cfg(feature = "workload-measurement")]
    pub fn workload_domain_cache_observation(&self) -> serde_json::Value {
        self.domain_cache.take_workload_observation()
    }

    /// The current block's frozen config, not the mutable governance root or
    /// the legacy execution-profile digest.
    #[cfg(feature = "workload-measurement")]
    pub fn workload_active_config_bytes(&self) -> Option<&[u8]> {
        self.suite4_block_config
            .as_ref()
            .map(|c| c.encoded.as_slice())
    }

    #[must_use]
    pub fn object(&self, id: u64) -> Option<&LedgerObject> {
        self.ledger.object(id).ok()
    }

    #[must_use]
    pub fn gas_object(&self, id: u64) -> Option<&crate::chain::ledger::GasObject> {
        self.ledger.gas_object(id).ok()
    }

    #[must_use]
    pub fn contract_manifest(&self, id: u64) -> Option<&ContractManifest> {
        self.ledger.contract_manifest(id).ok()
    }

    /// Drop retained preparation sources without changing the ledger or any
    /// authority. Used for memory pressure and cold/warm comparisons.
    pub fn evict_prepared_materials(
        &mut self,
        objects: bool,
        domains: bool,
    ) -> Result<(), ChainError> {
        if self.running.is_some() {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "cannot evict during execution",
            ));
        }
        if objects {
            self.object_cache.borrow_mut().clear();
        }
        if domains {
            self.domain_cache.clear();
        }
        Ok(())
    }

    /// Actual canonical page builds and domain template builds (not lookups).
    pub fn preparation_build_counts(&self) -> (u64, u64) {
        (
            self.object_cache.borrow().materialized_page_count(),
            self.domain_cache.build_count(),
        )
    }

    #[must_use]
    pub fn snapshot(&self) -> LedgerSnapshot {
        self.ledger.snapshot().with_runner_context(
            self.config.block_height,
            (
                self.config.epoch,
                self.config.timestamp,
                self.epoch_start_ms,
            ),
            self.epoch_history.clone(),
            self.epoch_system_invocations.clone(),
            self.suite4_block_config.clone(),
            self.runtime_suite_id,
        )
    }

    /// Restore the ledger and begin a fresh experiment batch.
    ///
    /// Pending transactions, receipts and transaction-ID history are discarded,
    /// so the same canonical transaction can be replayed from the snapshot.
    pub fn restore(&mut self, snapshot: &LedgerSnapshot) -> Result<(), ChainError> {
        if self.running.is_some() {
            return Err(ChainError::new(
                ErrorCode::CommitFailed,
                "cannot restore the ledger while a transaction is running",
            ));
        }
        let block_height = snapshot.runner_block_height().ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "runner restore requires a snapshot that includes block height",
            )
        })?;
        if snapshot.runner_runtime_suite_id() != Some(self.runtime_suite_id) {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "snapshot belongs to a different ABI suite",
            ));
        }
        let (epoch, timestamp, start) = snapshot.runner_environment().ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "snapshot has no epoch environment",
            )
        })?;
        self.vm_factory.clear_cached_materials();
        self.object_cache.borrow_mut().clear();
        self.domain_cache.clear();
        self.ledger.restore(snapshot);
        self.config.block_height = block_height;
        self.config.epoch = epoch;
        self.config.timestamp = timestamp;
        self.epoch_start_ms = start;
        self.epoch_history = snapshot.runner_epoch_history().clone();
        self.epoch_system_invocations = snapshot.runner_epoch_system_invocations().clone();
        self.suite4_block_config = snapshot.runner_suite4_kernel_config().cloned();
        self.running = None;
        Ok(())
    }

    /// A receipt for a transaction that never reached, or never returned from, a VM.
    ///
    /// The authority and unit come from the active profile so that a rejection is shaped
    /// like the success it replaced, which is what lets a caller compare receipts without
    /// special-casing failure.
    pub(super) fn rejection(
        &self,
        transaction_id: TransactionId,
        error: &ChainError,
    ) -> TransactionReceipt {
        let (authority, unit) = self.expected_result_shape();
        rejected_receipt(transaction_id, error, authority, unit)
    }

    /// The effect authority and native unit the active profile implies.
    pub(super) fn expected_result_shape(&self) -> (EffectAuthority, NativeUnit) {
        let profile = self.ledger.active_profile().ok();
        (
            profile.map_or(EffectAuthority::FakeTest, |profile| {
                profile.target.effect_authority
            }),
            profile.map_or(NativeUnit::FakeStep, |profile| {
                native_unit(profile.target.vm_kind)
            }),
        )
    }

    /// Execute a fixed prefix on detached state, then restore authority while
    /// retaining content/version-keyed preparation caches on this same worker.
    pub(super) fn warmup(
        &mut self,
        input: &[Vec<u8>],
    ) -> Result<Vec<TransactionReceipt>, ChainError> {
        let initial = self.snapshot();
        let mut receipts = Vec::new();
        let result = (|| {
            for bytes in input {
                let tx = decode_transaction(bytes)?;
                if !matches!(tx.payload, TransactionPayload::Invoke { .. }) {
                    return Err(ChainError::new(
                        ErrorCode::InvalidTransaction,
                        "warmup accepts invocations only",
                    ));
                }
                let execution = self.prepare_transaction(&tx);
                if let ExecutedTransaction::Fatal(receipt) = &execution {
                    #[cfg(all(
                        feature = "e07-execution",
                        not(feature = "e07-execution-transaction-vm")
                    ))]
                    self.vm_factory
                        .finalize_transaction_resources(receipt.transaction_id, false);
                    return Err(ChainError::new(
                        ErrorCode::VmExecutionFailed,
                        format!("warmup infrastructure failure: {:?}", receipt.trace),
                    ));
                }
                receipts.push(self.finish_execution(execution));
                if let Some(payment) = tx.gas_payment {
                    self.ledger.unlock_gas_object(payment.gas_object_id);
                }
            }
            Ok(receipts)
        })();
        self.ledger.restore(&initial);
        self.suite4_block_config = initial.runner_suite4_kernel_config().cloned();
        result
    }

    pub(super) fn execute_one(&mut self, transaction: &Transaction) -> TransactionReceipt {
        #[cfg(feature = "transaction-breakdown")]
        let capture = crate::transaction_breakdown::begin(transaction.id);
        let execution = self.prepare_transaction(transaction);
        let commit_started = std::time::Instant::now();
        let receipt = self.finish_execution(execution);
        self.last_costs.commit_ns = commit_started.elapsed().as_nanos() as u64;
        if let Some(payment) = transaction.gas_payment {
            self.ledger.unlock_gas_object(payment.gas_object_id);
        }
        #[cfg(feature = "transaction-breakdown")]
        if let Some(capture) = capture {
            capture.finish(transaction, &receipt, self.last_costs);
        }
        receipt
    }

    pub(super) fn finish_execution(
        &mut self,
        execution: ExecutedTransaction,
    ) -> TransactionReceipt {
        let _memo_budget =
            super::coin_config::with_budget(self.runtime_config.cache().coin_config_memo_bytes);
        let receipt = match execution {
            ExecutedTransaction::Terminal(receipt) | ExecutedTransaction::Fatal(receipt) => receipt,
            ExecutedTransaction::Pending(pending) => self.commit_pending(*pending),
        };
        #[cfg(all(
            feature = "e07-execution",
            not(feature = "e07-execution-transaction-vm")
        ))]
        self.vm_factory.finalize_transaction_resources(
            receipt.transaction_id,
            matches!(receipt.status, ReceiptStatus::Committed),
        );
        receipt
    }

    pub(super) fn prepare_transaction(&mut self, transaction: &Transaction) -> ExecutedTransaction {
        let _memo_budget =
            super::coin_config::with_budget(self.runtime_config.cache().coin_config_memo_bytes);
        let started = std::time::Instant::now();
        let result = self.prepare_transaction_inner(transaction);
        let measured =
            self.last_costs.execute_ns + self.last_costs.cleanup_ns + self.last_costs.validate_ns;
        self.last_costs.prepare_ns = (started.elapsed().as_nanos() as u64).saturating_sub(measured);
        result
    }

    pub(super) fn prepare_transaction_inner(
        &mut self,
        transaction: &Transaction,
    ) -> ExecutedTransaction {
        self.capacity_observation = Default::default();
        self.last_costs = ExecutionCosts::default();
        self.last_vm_interval = None;
        let (authority, unit) = self.expected_result_shape();
        let reject = |id, error: &ChainError| {
            ExecutedTransaction::Terminal(rejected_receipt(id, error, authority, unit))
        };
        // Publishing code changes the ledger without running anything, so it never
        // reaches a VM. Routing it through the same FIFO is what makes deployment
        // ordered with respect to the calls that depend on it.
        if let TransactionPayload::Deploy {
            format,
            code,
            manifest,
        } = &transaction.payload
        {
            #[cfg(feature = "workload-measurement")]
            let _stage = crate::workload_stages::span("chain.deploy");
            let outcome = self.execute_deploy(transaction, *format, code, manifest);
            return ExecutedTransaction::Terminal(
                outcome.unwrap_or_else(|error| self.rejection(transaction.id, &error)),
            );
        }

        let vm_kind = self
            .ledger
            .active_profile()
            .map(|profile| profile.target.vm_kind);
        if vm_kind == Ok(VmKind::TxPlaneRv32) && transaction.gas_payment.is_none() {
            return reject(
                transaction.id,
                &ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "the TxPlaneRv32 target settles fees itself, so a transaction \
                     without a GasPayment cannot be executed",
                ),
            );
        }

        let locked_gas = if let Some(request) = transaction.gas_payment {
            match self.ledger.lock_gas_object(
                request.gas_object_id,
                transaction.caller,
                transaction.resource_limit,
                request.fee_terms_handle,
                request.expected_version,
            ) {
                Ok(payment) => Some(payment),
                Err(error) => return reject(transaction.id, &error),
            }
        } else {
            None
        };
        if let Some(payment) = locked_gas.as_ref()
            && let TransactionPayload::Invoke { object_inputs, .. } = &transaction.payload
            && object_inputs
                .iter()
                .any(|input| input.object_id == payment.gas_object_id)
        {
            self.ledger.unlock_gas_object(payment.gas_object_id);
            return reject(
                transaction.id,
                &ChainError::new(
                    ErrorCode::GasObjectImported,
                    format!(
                        "gas object {} is also an object input; the object paying the \
                         fee must stay outside the objects the transaction may write",
                        payment.gas_object_id
                    ),
                ),
            );
        }

        self.execute_session(transaction, locked_gas.as_ref())
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn execute_session(
        &mut self,
        transaction: &Transaction,
        gas_payment: Option<&GasPayment>,
    ) -> ExecutedTransaction {
        // Captured by value rather than through `self`, because the VM factory is
        // borrowed mutably further down.
        let prepare_started = std::time::Instant::now();
        let (expected_authority, expected_native_unit) = self.expected_result_shape();
        let reject = |error: &ChainError| {
            ExecutedTransaction::Terminal(rejected_receipt(
                transaction.id,
                error,
                expected_authority,
                expected_native_unit,
            ))
        };

        let rejected_with_result =
            |result, code| ExecutedTransaction::Terminal(rejected_with_result(result, code));
        #[cfg(feature = "workload-measurement")]
        let input_stage = crate::workload_stages::span("chain.input_prepare");
        #[cfg(feature = "mmu-flow-profile")]
        let mut package_profile = mmu_flow_profile::begin(mmu_flow_profile::Phase::CommonPackage);
        let package_result = self.build_package(transaction, gas_payment);
        #[cfg(feature = "mmu-flow-profile")]
        package_profile.finish(package_result.is_ok());
        let package = match package_result {
            Ok(package) => package,
            Err(error) => return reject(&error),
        };
        // Preflight reports the complete over-budget closure without executing
        // it. Actual execution must reject the same limits before preload can
        // allocate or materialize any member. Entry metadata already checks the
        // full external-entry count before its root/target projection.
        if package.profile.target.vm_kind == VmKind::TxPlaneRv32
            && txplane_abi::suite::stable_v1::accepts_suite(package.abi_suite_id)
        {
            use txplane_abi::suite::stable_v1::resource_budget::{CALL_BINDINGS, LOADED_MEMBERS};
            if package.contract_imports.len() > LOADED_MEMBERS as usize {
                return reject(&ChainError::new(
                    ErrorCode::ResourceLimitExceeded,
                    format!(
                        "loaded member count {} exceeds {}",
                        package.contract_imports.len(),
                        LOADED_MEMBERS
                    ),
                ));
            }
            if package.call_binding_imports.len() > CALL_BINDINGS as usize {
                return reject(&ChainError::new(
                    ErrorCode::ResourceLimitExceeded,
                    format!(
                        "CallBinding count {} exceeds {}",
                        package.call_binding_imports.len(),
                        CALL_BINDINGS
                    ),
                ));
            }
        }
        #[cfg(feature = "workload-measurement")]
        drop(input_stage);
        #[cfg(feature = "workload-measurement")]
        let prepare_stage = crate::workload_stages::span("chain.vm_prepare");
        #[cfg(feature = "workload-measurement")]
        if crate::workload_stages::cold_rebuild() {
            // Inside service timing, before preload. Retain ledger, fees, pending
            // transactions and replay history; discard only preparation caches.
            let _reset = crate::workload_stages::span("chain.cold_preparation_reset");
            self.object_cache.borrow_mut().clear();
            self.domain_cache.clear();
        }
        let vm = match catch_unwind(AssertUnwindSafe(|| {
            if package.profile.target.vm_kind == VmKind::TxPlaneRv32
                && txplane_abi::suite::stable_v1::accepts_suite(package.abi_suite_id)
            {
                #[cfg(feature = "workload-measurement")]
                let preload_stage = crate::workload_stages::span("chain.preload_materials");
                #[cfg(feature = "mmu-flow-profile")]
                let mut preload_profile =
                    mmu_flow_profile::begin(mmu_flow_profile::Phase::CommonPreload);
                let materials = (|| {
                    let batch = crate::preload_batch::PreloadBatch::prepare_all(
                        &package,
                        &mut self.domain_cache,
                        &mut self.object_cache.borrow_mut(),
                    )?;
                    batch.into_materials()
                })();
                #[cfg(feature = "mmu-flow-profile")]
                preload_profile.finish(materials.is_ok());
                #[cfg(feature = "workload-measurement")]
                drop(preload_stage);
                let materials = materials?;
                #[cfg(feature = "mmu-flow-profile")]
                let mut factory_profile = mmu_flow_profile::begin(mmu_flow_profile::Phase::Factory);
                let vm = self.vm_factory.create_preloaded(&package, materials);
                #[cfg(feature = "mmu-flow-profile")]
                factory_profile.finish(vm.is_ok());
                vm
            } else {
                #[cfg(feature = "mmu-flow-profile")]
                let mut factory_profile = mmu_flow_profile::begin(mmu_flow_profile::Phase::Factory);
                let vm = self.vm_factory.create(&package);
                #[cfg(feature = "mmu-flow-profile")]
                factory_profile.finish(vm.is_ok());
                vm
            }
        })) {
            Ok(Ok(vm)) => vm,
            Ok(Err(error))
                if matches!(
                    error.code,
                    ErrorCode::VmCreateFailed
                        | ErrorCode::VmBackendUnavailable
                        | ErrorCode::VmExecutionFailed
                        | ErrorCode::VmCleanupFailed
                ) =>
            {
                return ExecutedTransaction::Fatal(rejected_receipt(
                    transaction.id,
                    &error,
                    expected_authority,
                    expected_native_unit,
                ));
            }
            Ok(Err(error)) => return reject(&error),
            // An unwind carries no `ChainError`, so the only honest diagnostic is that
            // the backend panicked rather than returning one.
            Err(_) => {
                return ExecutedTransaction::Fatal(rejected_receipt(
                    transaction.id,
                    &ChainError::new(
                        ErrorCode::VmCreateFailed,
                        "the VM factory panicked while creating an instance",
                    ),
                    expected_authority,
                    expected_native_unit,
                ));
            }
        };
        #[cfg(feature = "workload-measurement")]
        drop(prepare_stage);
        #[cfg(feature = "workload-measurement")]
        let encode_stage = crate::workload_stages::span("chain.package_encode");
        let mut session = VmSession::new(vm);
        let encoded_package = if session.needs_encoded_package() {
            match encode_execution_package(&package) {
                Ok(bytes) => bytes,
                Err(error) => return reject(&error),
            }
        } else {
            if let Err(error) = crate::abi::validated_execution_package_len(&package) {
                return reject(&error);
            }
            Vec::new()
        };
        #[cfg(feature = "workload-measurement")]
        drop(encode_stage);

        self.last_costs.prepare_ns = prepare_started.elapsed().as_nanos() as u64;
        let execution_started = std::time::Instant::now();
        let (execution, host_submitted, pending_materials) = {
            #[cfg(feature = "workload-measurement")]
            let _stage = crate::workload_stages::span("chain.vm_execute");
            let mut root = TransactionHostRoot::new(&self.ledger, &package);
            // The factory is handed to the host so a contract can call another one; the
            // entry VM already exists, so lending it out here creates no aliasing.
            let execution = {
                let mut host = root.entry_frame(&mut self.vm_factory);
                catch_unwind(AssertUnwindSafe(|| {
                    session.execute(&encoded_package, &mut host)
                }))
            };
            let submitted = root.effects_submitted();
            let materials = root.pending_materials().to_vec();
            (execution, submitted, materials)
        };

        let execution_ended = std::time::Instant::now();
        self.last_vm_interval = Some((execution_started, execution_ended));
        self.last_costs.execute_ns =
            execution_ended.duration_since(execution_started).as_nanos() as u64;
        if self.capture_capacity {
            self.capacity_observation =
                catch_unwind(AssertUnwindSafe(|| session.capacity_observation()))
                    .unwrap_or_default();
        }
        let cleanup_started = std::time::Instant::now();
        let cleanup = {
            #[cfg(feature = "workload-measurement")]
            let _stage = crate::workload_stages::span("chain.vm_cleanup");
            catch_unwind(AssertUnwindSafe(|| session.cleanup()))
        };
        self.last_costs.cleanup_ns = cleanup_started.elapsed().as_nanos() as u64;
        let validate_started = std::time::Instant::now();
        if !matches!(cleanup, Ok(Ok(()))) {
            // The reported code stays `VmCleanupFailed` whichever way cleanup went
            // wrong; only the diagnostic distinguishes a returned error from a panic.
            let detail = match &cleanup {
                Ok(Err(error)) => error.message.clone(),
                _ => "the VM panicked while revoking its private state".to_owned(),
            };
            return ExecutedTransaction::Fatal(rejected_receipt(
                transaction.id,
                &ChainError::new(ErrorCode::VmCleanupFailed, detail),
                expected_authority,
                expected_native_unit,
            ));
        }

        #[cfg(feature = "mmu-flow-profile")]
        let mut commit_tail_profile =
            mmu_flow_profile::begin(mmu_flow_profile::Phase::CommonCommitTail);

        // Keep the backend's own code: a trusted-runtime fault and an ordinary
        // contract failure must stay distinguishable on the receipt. Only an
        // actual unwind collapses into `VmExecutionFailed`.
        #[cfg(feature = "workload-measurement")]
        let result_stage = crate::workload_stages::span("chain.result_validate");
        let encoded_result = match execution {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(error)) => {
                return ExecutedTransaction::Fatal(rejected_receipt(
                    transaction.id,
                    &error,
                    expected_authority,
                    expected_native_unit,
                ));
            }
            Err(_) => {
                return ExecutedTransaction::Fatal(rejected_receipt(
                    transaction.id,
                    &ChainError::new(
                        ErrorCode::VmExecutionFailed,
                        "the VM panicked during execution",
                    ),
                    expected_authority,
                    expected_native_unit,
                ));
            }
        };
        let result = match decode_execution_result(&encoded_result) {
            Ok(result) => result,
            Err(error) => return reject(&error),
        };

        if result.transaction_id != transaction.id {
            return rejected_with_result(result, ErrorCode::InvalidEffect);
        }
        if result.effect_authority != package.profile.target.effect_authority
            || result.resource_usage.native_unit != native_unit(package.profile.target.vm_kind)
        {
            return rejected_with_result(result, ErrorCode::InvalidEffect);
        }

        if package.profile.target.vm_kind == VmKind::TxPlaneRv32
            && result.event_materials.iter().any(|event| {
                package.contract_manifests.get(event.emitter_contract_handle as usize)
                    .is_none_or(|member| member.event_types.binary_search(&event.event_type).is_err())
            })
        {
            return rejected_with_result(result, ErrorCode::InvalidEffect);
        }

        if let VmStatus::Failed(code) = result.status {
            let event_materials = project_event_materials(&result.events, &result.event_materials, &package.contract_manifests);
            let failure = if code == ErrorCode::ResourceExhausted {
                None
            } else {
                Some(
                    result
                        .failure
                        .clone()
                        .unwrap_or_else(|| classify_failure(code, package.profile.target.vm_kind)),
                )
            };
            let checked_result = result.clone();
            let mut receipt = TransactionReceipt {
                transaction_id: transaction.id,
                status: ReceiptStatus::Rejected(code),
                effect_authority: result.effect_authority,
                changed_objects: Vec::new(),
                created_objects: Vec::new(),
                deleted_objects: Vec::new(),
                events: result.events,
                event_materials,
                failure,
                fee_settlement: None,
                resource_usage: result.resource_usage,
                trace: result.trace,
            };
            #[cfg(feature = "workload-measurement")]
            drop(result_stage);
            #[cfg(feature = "workload-measurement")]
            let _stage = crate::workload_stages::span("chain.rejected_fee_commit");
            if let Some(payment) = gas_payment {
                #[cfg(feature = "workload-measurement")]
                let fee_stage = crate::workload_stages::span("chain.rejected_fee_prepare");
                let gas_used = if code == ErrorCode::ResourceExhausted {
                    payment.gas_limit
                } else {
                    receipt.resource_usage.gas_consumed.min(payment.gas_limit)
                };
                let fee = match self.ledger.fee_settlement(
                    payment.gas_object_id,
                    payment.fee_terms_handle,
                    gas_used,
                ) {
                    Ok(fee) => fee,
                    Err(error) => {
                        return reject(&ChainError::new(ErrorCode::CommitFailed, error.message));
                    }
                };
                #[cfg(feature = "workload-measurement")]
                drop(fee_stage);
                receipt.fee_settlement = Some(fee);
            }
            #[cfg(feature = "mmu-flow-profile")]
            commit_tail_profile.finish(true);
            return ExecutedTransaction::Pending(Box::new(PendingCommit {
                fee: receipt.fee_settlement.clone(),
                package,
                result: checked_result,
                materials: Vec::new(),
                failed_receipt: Some(receipt),
            }));
        }

        let txplane = package.profile.target.vm_kind == VmKind::TxPlaneRv32;
        if !result.effects_submitted || (!host_submitted && !txplane) {
            return rejected_with_result(result, ErrorCode::UnsealedEffect);
        }
        if txplane && let Err(error) = validate_root_projections(&package, &result) {
            return rejected_with_result(result, error.code);
        }

        let materials = if txplane {
            result.object_materials.clone()
        } else {
            pending_materials
        };
        #[cfg(feature = "workload-measurement")]
        drop(result_stage);
        #[cfg(feature = "workload-measurement")]
        let _stage = crate::workload_stages::span("chain.fee_prepare");

        let fee = gas_payment
            .map(|payment| {
                self.ledger.fee_settlement(
                    payment.gas_object_id,
                    payment.fee_terms_handle,
                    result.resource_usage.gas_consumed.min(payment.gas_limit),
                )
            })
            .transpose();
        let Ok(fee) = fee else {
            return rejected_with_result(result, ErrorCode::CommitFailed);
        };

        self.last_costs.validate_ns = validate_started.elapsed().as_nanos() as u64;
        ExecutedTransaction::Pending(Box::new(PendingCommit {
            package,
            result,
            materials,
            fee,
            failed_receipt: None,
        }))
    }

    fn commit_pending(&mut self, pending: PendingCommit) -> TransactionReceipt {
        let PendingCommit {
            package,
            result,
            materials,
            fee,
            failed_receipt,
        } = pending;
        let transaction_id = package.transaction_id;
        if let Some(receipt) = failed_receipt {
            if let Some(ref fee) = fee {
                #[cfg(feature = "workload-measurement")]
                let _stage = crate::workload_stages::span("chain.rejected_ledger_commit");
                if let Err(error) =
                    self.ledger
                        .commit_materials(&package.object_imports, &[], Some(fee))
                {
                    return self.rejection(
                        transaction_id,
                        &ChainError::new(ErrorCode::CommitFailed, error.message),
                    );
                }
            }
            return receipt;
        }
        #[cfg(feature = "workload-measurement")]
        let _stage = crate::workload_stages::span("chain.fee_ledger_commit");
        let txplane = package.profile.target.vm_kind == VmKind::TxPlaneRv32;
        let event_materials = project_event_materials(&result.events, &result.event_materials, &package.contract_manifests);
        #[cfg(feature = "mmu-flow-profile")]
        let mut commit_tail_profile =
            mmu_flow_profile::begin(mmu_flow_profile::Phase::CommonCommitTail);
        let injected_version_conflict = {
            #[cfg(feature = "foundation-e2e")]
            {
                if let Some(observer) = self.foundation_observer.as_ref() {
                    observer.record(
                        transaction_id,
                        TxPlaneRv32HostObservationKind::ChainCommitBegin,
                        None,
                    );
                }
                let injected = self
                    .foundation_controller
                    .as_ref()
                    .is_some_and(|controller| {
                        controller.take_fault(TxPlaneFaultPoint::LedgerBeforeAtomicCommit)
                    });
                if injected {
                    if let Some(observer) = self.foundation_observer.as_ref() {
                        observer.record(
                            transaction_id,
                            TxPlaneRv32HostObservationKind::FaultInjected,
                            Some(TxPlaneFaultPoint::LedgerBeforeAtomicCommit),
                        );
                    }
                }
                injected
            }
            #[cfg(not(feature = "foundation-e2e"))]
            {
                false
            }
        };

        // The hook supplies the same typed error a real optimistic-version check
        // would return, then deliberately enters the production error-mapping arm.
        // It must not manufacture a receipt or bypass the code under acceptance.
        let pre_commit = self.ledger.snapshot();
        let suite4_config_version_before = self
            .ledger
            .kernel_artifact_config()
            .map(|config| config.version);
        let commit = if injected_version_conflict {
            Err(ChainError::new(
                ErrorCode::ObjectVersionMismatch,
                "injected ledger version conflict before atomic commit",
            ))
        } else if txplane {
            self.ledger
                .commit_execution_materials(&package, &materials, fee.as_ref())
        } else {
            self.ledger
                .commit_materials(&package.object_imports, &materials, fee.as_ref())
        };
        match commit {
            Ok(outcome) => {
                let suite4_config_changed = self
                    .ledger
                    .kernel_artifact_config()
                    .map(|config| config.version)
                    != suite4_config_version_before;
                if suite4_config_changed && let Err(error) = self.refresh_suite4_candidate() {
                    self.ledger.restore(&pre_commit);
                    return rejected_with_result(result, error.code);
                }
                if txplane_abi::suite::stable_v1::accepts_suite(self.runtime_suite_id) {
                    let ids = outcome
                        .changed_objects
                        .iter()
                        .chain(&outcome.created_objects)
                        .chain(&outcome.deleted_objects)
                        .copied()
                        .collect::<BTreeSet<_>>();
                    if let Err(error) =
                        self.refresh_committed_object_cache(&ids, &outcome.deleted_objects)
                    {
                        self.ledger.restore(&pre_commit);
                        self.object_cache.borrow_mut().clear();
                        self.vm_factory.clear_cached_materials();
                        return rejected_with_result(result, error.code);
                    }
                }
                #[cfg(feature = "foundation-e2e")]
                if let Some(observer) = self.foundation_observer.as_ref() {
                    observer.record(
                        transaction_id,
                        TxPlaneRv32HostObservationKind::ChainCommitFinish,
                        None,
                    );
                }
                let receipt = TransactionReceipt {
                    transaction_id: transaction_id,
                    status: ReceiptStatus::Committed,
                    effect_authority: result.effect_authority,
                    changed_objects: outcome.changed_objects,
                    created_objects: outcome.created_objects,
                    deleted_objects: outcome.deleted_objects,
                    events: result.events,
                    event_materials,
                    failure: None,
                    fee_settlement: fee,
                    resource_usage: result.resource_usage,
                    trace: result.trace,
                };
                #[cfg(feature = "mmu-flow-profile")]
                commit_tail_profile.finish(true);
                receipt
            }
            Err(error) => {
                eprintln!(
                    "chain commit rejected: code={:?} message={}",
                    error.code, error.message
                );
                #[cfg(feature = "foundation-e2e")]
                if let Some(observer) = self.foundation_observer.as_ref() {
                    observer.record(
                        transaction_id,
                        TxPlaneRv32HostObservationKind::ChainCommitRejected,
                        None,
                    );
                }
                let mut receipt = rejected_with_result(result, error.code);
                // A native storage rejection rolls business objects back while
                // retaining the execution fee and its real fee-pool backing.
                if self.ledger.native_coin_economy().is_some()
                    && let Some(fee) = fee
                {
                    if let Err(fee_error) =
                        self.ledger
                            .commit_materials(&package.object_imports, &[], Some(&fee))
                    {
                        return self.rejection(
                            transaction_id,
                            &ChainError::new(ErrorCode::CommitFailed, fee_error.message),
                        );
                    }
                    receipt.fee_settlement = Some(fee);
                }
                receipt
            }
        }
    }

    /// Publishes contract code and its manifest as one atomic ledger change.
    ///
    /// No VM is created: there is nothing to execute yet, and the artifact digest is
    /// derived from the code rather than reported by a guest, so nothing here depends on
    /// untrusted behaviour.
    pub(super) fn execute_deploy(
        &mut self,
        transaction: &Transaction,
        format: ArtifactFormat,
        code: &[u8],
        manifest: &ContractManifest,
    ) -> Result<TransactionReceipt, ChainError> {
        #[cfg(feature = "workload-measurement")]
        crate::workload_stages::deployment_input(code, bpa::is_bpa(code));
        #[cfg(feature = "workload-measurement")]
        let validate_stage = crate::workload_stages::span("chain.deploy_validate");
        self.check_resource_limit(transaction.resource_limit)?;
        let profile = self.ledger.active_profile()?.clone();

        if format != deployment_format(profile.target.vm_kind) {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "deployed artifact format does not match the active VM kind",
            ));
        }
        if bpa::is_bpa(code) {
            #[cfg(feature = "workload-measurement")]
            drop(validate_stage);
            return self.execute_bpa_deploy(transaction, format, code, manifest, &profile);
        }
        validate_contract_code(format, code)?;
        let trusted_library = trusted_system_library(code);
        let verification = if trusted_library.is_some() {
            None
        } else {
            policy_for_profile(profile.target.vm_kind)
                .map(|policy| {
                    verify_deployment(code, &policy).map_err(|error| {
                        ChainError::new(ErrorCode::DeploymentVerificationFailed, error.message)
                    })
                })
                .transpose()?
        };
        #[cfg(feature = "workload-measurement")]
        drop(validate_stage);

        // Suite 3's T7/T8 prelink path freezes a complete ELF closure and lets the
        // profile-bound mini-kernel link it at execution time.  Converting those
        // members to the Suite 1 DomainImage format would discard the ELF metadata
        // needed by that linker.  Foundation SingleElf contracts still take the
        // deployment-verified DomainImage path below.
        let preserve_prelink_elf = trusted_library.is_some()
            || matches!(
                manifest.entry_abi.loader,
                EntryLoader::PrelinkDynamic { .. }
            );
        #[cfg(feature = "workload-measurement")]
        let normalize_stage = crate::workload_stages::span("chain.deploy_normalize");
        let (stored_format, stored_code) = if preserve_prelink_elf {
            (ArtifactFormat::RiscvElf32Le, code.to_vec())
        } else {
            normalize_deployed_contract(
                profile.target.vm_kind,
                code,
                riscv32_vm::core::ResourceRequestV1::default(),
            )?
        };
        let artifact = Artifact::new(
            manifest.contract_artifact_id,
            ArtifactKind::UserContract,
            stored_format,
            stored_code,
        );
        #[cfg(feature = "workload-measurement")]
        drop(normalize_stage);
        // One call, because a rejected deploy must leave the identifier free.
        #[cfg(feature = "workload-measurement")]
        let publish_stage = crate::workload_stages::span("chain.deploy_publish");
        self.ledger
            .deploy_contract_from_account(artifact, manifest.clone(), transaction.caller)?;
        #[cfg(feature = "workload-measurement")]
        crate::workload_stages::deployment_published();
        #[cfg(feature = "workload-measurement")]
        drop(publish_stage);

        Ok(TransactionReceipt {
            transaction_id: transaction.id,
            status: ReceiptStatus::Committed,
            effect_authority: profile.target.effect_authority,
            changed_objects: Vec::new(),
            created_objects: Vec::new(),
            deleted_objects: Vec::new(),
            events: Vec::new(),
            event_materials: Vec::new(),
            failure: None,
            fee_settlement: None,
            resource_usage: ResourceUsage {
                native_unit: native_unit(profile.target.vm_kind),
                copied_bytes: u64::try_from(code.len()).unwrap_or(u64::MAX),
                ..ResourceUsage::default()
            },
            trace: {
                let mut trace = vec![format!("deploy contract={}", manifest.contract_artifact_id)];
                if let Some(summary) = verification {
                    trace.push(format!(
                        "deployment-verified elf={} policy={}",
                        summary.elf_hash, summary.policy_hash
                    ));
                }
                if let Some(library) = trusted_library {
                    trace.push(format!("trusted-system-library={library}"));
                }
                trace
            },
        })
    }

    pub(super) fn execute_bpa_deploy(
        &mut self,
        transaction: &Transaction,
        format: ArtifactFormat,
        code: &[u8],
        transaction_manifest: &ContractManifest,
        profile: &ExecutionProfile,
    ) -> Result<TransactionReceipt, ChainError> {
        let before = self.ledger.clone();
        let block_before = self.suite4_block_config.clone();
        let result = self.execute_bound_bpa_deploy(transaction, format, code, transaction_manifest, profile)
            .and_then(|receipt| {
                self.suite4_block_config = self.ledger.kernel_artifact_config_snapshot(self.config.block_height)?;
                Ok(receipt)
            });
        if result.is_err() {
            self.ledger = before;
            self.suite4_block_config = block_before;
        }
        result
    }

    fn execute_bound_bpa_deploy(
        &mut self,
        transaction: &Transaction,
        format: ArtifactFormat,
        code: &[u8],
        transaction_manifest: &ContractManifest,
        profile: &ExecutionProfile,
    ) -> Result<TransactionReceipt, ChainError> {
        #[cfg(feature = "workload-measurement")]
        let validate_stage = crate::workload_stages::span("chain.deploy_validate");
        if format != ArtifactFormat::RiscvElf32Le {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "BPA deployment requires RV32 ELF members",
            ));
        }
        let policy = policy_for_profile(profile.target.vm_kind).ok_or_else(|| {
            ChainError::new(
                ErrorCode::DeploymentVerificationFailed,
                "the active profile has no BPA deployment policy",
            )
        })?;
        let mut package = bpa::read_verified_package(code)?;
        #[cfg(feature = "workload-measurement")]
        crate::workload_stages::deployment_members(package.modules.len());
        let artifact_ids = bpa_artifact_ids(&package, transaction_manifest.contract_artifact_id)?;
        self.ledger.bind_bpa_object_types(&mut package, &artifact_ids)?;
        #[cfg(feature = "workload-measurement")]
        drop(validate_stage);
        let mut contracts = Vec::with_capacity(package.modules.len());
        let mut member_records = Vec::with_capacity(package.modules.len());
        let mut trace = Vec::with_capacity(package.modules.len() + 1);
        let preserve_prelink_package = matches!(
            transaction_manifest.entry_abi.loader,
            EntryLoader::PrelinkDynamic { .. }
        );

        for module in &package.modules {
            #[cfg(feature = "workload-measurement")]
            let validate_stage = crate::workload_stages::span("chain.deploy_validate");
            validate_contract_code(format, &module.elf).map_err(|error| {
                ChainError::new(
                    error.code,
                    format!(
                        "BPA member {}[{}]: {}",
                        module.name, module.unit_index, error.message
                    ),
                )
            })?;
            let verification = verify_deployment(&module.elf, &policy).map_err(|error| {
                ChainError::new(
                    ErrorCode::DeploymentVerificationFailed,
                    format!(
                        "BPA member {}[{}]: {}",
                        module.name, module.unit_index, error.message
                    ),
                )
            })?;
            #[cfg(feature = "workload-measurement")]
            drop(validate_stage);
            #[cfg(feature = "workload-measurement")]
            let normalize_stage = crate::workload_stages::span("chain.deploy_normalize");
            let contract_artifact_id = artifact_ids[&module.name];
            let mut manifest = manifest_from_bpa_metadata(
                &module.contract_manifest,
                contract_artifact_id,
                &artifact_ids,
                &module.entry_offsets,
            )?;
            if contract_artifact_id == transaction_manifest.contract_artifact_id {
                manifest.entry_hooks = transaction_manifest.entry_hooks.clone();
                manifest.effect_bindings = transaction_manifest.effect_bindings.clone();
            }
            // BPA metadata may describe the original SDK/prelink entry shape even
            // when the transaction is asking the chain to publish canonical
            // DomainImages.  Keep raw ELFs only for callers that explicitly opt
            // into the mini-kernel prelink execution path in the deploy transaction.
            let preserve_prelink_elf = preserve_prelink_package
                && matches!(
                    manifest.entry_abi.loader,
                    EntryLoader::PrelinkDynamic { .. }
                );
            let (stored_format, stored_code) =
                if txplane_abi::suite::stable_v1::accepts_suite(self.runtime_suite_id) {
                    use riscv32_vm::core::member_image::{MemberExports, verify_member_deployment};
                    use txplane_abi::suite::stable_v1::artifact::MemberExternalEntryV1;
                    let elf = riscv32_vm::core::elf_loader::ElfParser::parse_data(&module.elf)
                        .map_err(|e| {
                            ChainError::new(ErrorCode::DeploymentVerificationFailed, e.to_string())
                        })?;
                    let entries = module
                        .entry_offsets
                        .iter()
                        .map(
                            |(&entry_id, &external_entry_offset)| MemberExternalEntryV1 {
                                entry_id,
                                external_entry_offset,
                            },
                        )
                        .collect::<Vec<_>>();
                    let image = verify_member_deployment(
                        &elf,
                        riscv32_vm::core::ResourceRequestV1 {
                            heap_size: Some(module.contract_manifest.heap_size),
                            stack_size: Some(module.contract_manifest.stack_size),
                        },
                        &riscv32_vm::core::DeploymentPolicyV1::default(),
                        txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1.slot_span,
                        &MemberExports {
                            runtime_data_offset: module.runtime_data_offset,
                            import_count: module.contract_manifest.group_imports.len() as u32,
                            external_entries: &entries,
                            group_exports: &module.group_exports,
                        },
                    )
                    .map_err(|e| {
                        ChainError::new(
                            ErrorCode::DeploymentVerificationFailed,
                            format!("member normalization: {e:?}"),
                        )
                    })?;
                    (ArtifactFormat::TxPlaneMemberImageV1, image.bytes.to_vec())
                } else if preserve_prelink_elf {
                    (ArtifactFormat::RiscvElf32Le, module.elf.clone())
                } else {
                    normalize_deployed_contract(
                        profile.target.vm_kind,
                        &module.elf,
                        riscv32_vm::core::ResourceRequestV1 {
                            heap_size: Some(module.contract_manifest.heap_size),
                            stack_size: Some(module.contract_manifest.stack_size),
                        },
                    )?
                };
            let layout = canonical_member_layout(
                &module.elf,
                module.contract_manifest.heap_size,
                module.contract_manifest.stack_size,
            )?;
            let domain_image_hash = if stored_format == ArtifactFormat::TxPlaneMemberImageV1 {
                txplane_abi::suite::stable_v1::artifact::validate_member_image(&stored_code)
                    .map_err(|e| {
                        ChainError::new(
                            ErrorCode::DeploymentVerificationFailed,
                            format!("member header: {e:?}"),
                        )
                    })?
                    .image_hash
            } else if let Ok(header) =
                txplane_abi::suite::stable_v1::domain_image::parse_domain_image_header(&stored_code)
            {
                header.image_hash
            } else {
                let (_, normalized) = normalize_deployed_contract(
                    profile.target.vm_kind,
                    &module.elf,
                    riscv32_vm::core::ResourceRequestV1 {
                        heap_size: Some(module.contract_manifest.heap_size),
                        stack_size: Some(module.contract_manifest.stack_size),
                    },
                )?;
                txplane_abi::suite::stable_v1::domain_image::parse_domain_image_header(&normalized)
                    .map_err(|error| {
                        ChainError::new(
                            ErrorCode::DeploymentVerificationFailed,
                            format!("normalized T6 DomainImage header is invalid: {error:?}"),
                        )
                    })?
                    .image_hash
            };
            contracts.push((
                Artifact::new(
                    contract_artifact_id,
                    ArtifactKind::UserContract,
                    stored_format,
                    stored_code,
                ),
                manifest,
            ));
            member_records.push(MemberDeploymentRecord {
                package_id: 0,
                unit_index: module.unit_index,
                member_index: module.contract_manifest.member_index,
                contract_artifact_id,
                domain_claim: module.contract_manifest.domain_id,
                content_hash: module.content_hash,
                domain_image_hash,
                layout,
                runtime_data_offset: module.runtime_data_offset,
                group_import_count: u32::try_from(module.contract_manifest.group_imports.len())
                    .map_err(|_| {
                        ChainError::new(ErrorCode::ResourceLimitExceeded, "too many group imports")
                    })?,
                group_exports: module.group_exports.clone(),
            });
            #[cfg(feature = "workload-measurement")]
            drop(normalize_stage);
            trace.push(format!(
                "bpa-member={} unit={} elf={} policy={}",
                module.name, module.unit_index, verification.elf_hash, verification.policy_hash
            ));
        }

        #[cfg(feature = "workload-measurement")]
        let publish_stage = crate::workload_stages::span("chain.deploy_publish");
        let domains = build_pending_domain_deployments(&package, &artifact_ids, &member_records)?;
        self.ledger.deploy_bpa_package_from_account(
            contracts,
            PackageDeploymentRecord {
                id: 0,
                format_version: package.format_version,
                bpa_hash: package.hash,
                dependencies: package.dependencies.clone(),
                members: package
                    .modules
                    .iter()
                    .map(|module| artifact_ids[&module.name])
                    .collect(),
            },
            member_records,
            domains,
            transaction.caller,
        )?;
        #[cfg(feature = "workload-measurement")]
        crate::workload_stages::deployment_published();
        #[cfg(feature = "workload-measurement")]
        drop(publish_stage);
        trace.insert(
            0,
            format!(
                "deploy-bpa hash={} version={} dependencies={} members={}",
                hex_digest(&package.hash),
                package.format_version,
                package.dependencies.len(),
                package.modules.len()
            ),
        );

        Ok(TransactionReceipt {
            transaction_id: transaction.id,
            status: ReceiptStatus::Committed,
            effect_authority: profile.target.effect_authority,
            changed_objects: Vec::new(),
            created_objects: Vec::new(),
            deleted_objects: Vec::new(),
            events: Vec::new(),
            event_materials: Vec::new(),
            failure: None,
            fee_settlement: None,
            resource_usage: ResourceUsage {
                native_unit: native_unit(profile.target.vm_kind),
                copied_bytes: u64::try_from(code.len()).unwrap_or(u64::MAX),
                ..ResourceUsage::default()
            },
            trace,
        })
    }

    pub(super) fn check_resource_limit(&self, resource_limit: u64) -> Result<(), ChainError> {
        if resource_limit == 0 {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "resource limit must be non-zero",
            ));
        }
        if resource_limit > self.config.max_resource_limit {
            return Err(ChainError::new(
                ErrorCode::ResourceLimitExceeded,
                "resource limit exceeds experiment maximum",
            ));
        }
        Ok(())
    }

    /// Read-only static preflight. Gas validation reuses the production lock
    /// routine on an isolated ledger clone; the real gas allocator/locks and
    /// balances are untouched. Only this explicit API pays for that clone.
    pub(super) fn preflight_invoke(
        &self,
        transaction: &Transaction,
    ) -> Result<super::preflight::InvokePreflightReport, ChainError> {
        let _memo_budget =
            super::coin_config::with_budget(self.runtime_config.cache().coin_config_memo_bytes);
        let TransactionPayload::Invoke { object_inputs, .. } = &transaction.payload else {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "preflight accepts invocations only",
            ));
        };
        if self.ledger.active_profile()?.target.vm_kind != VmKind::TxPlaneRv32 {
            return Err(ChainError::new(
                ErrorCode::VmBackendUnavailable,
                "static capacity preflight requires TxPlaneRv32",
            ));
        }
        if !txplane_abi::suite::stable_v1::accepts_suite(self.runtime_suite_id) {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "unsupported ABI Suite",
            ));
        }
        let request = transaction.gas_payment.ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "TxPlaneRv32 preflight requires GasPayment",
            )
        })?;
        let payment = self.ledger.clone().lock_gas_object(
            request.gas_object_id,
            transaction.caller,
            transaction.resource_limit,
            request.fee_terms_handle,
            request.expected_version,
        )?;
        if object_inputs
            .iter()
            .any(|input| input.object_id == payment.gas_object_id)
        {
            return Err(ChainError::new(
                ErrorCode::GasObjectImported,
                "gas object is also an object input",
            ));
        }
        let package = self.build_package(transaction, Some(&payment))?;
        super::preflight::report(&package)
    }

    pub(super) fn build_package(
        &self,
        transaction: &Transaction,
        gas_payment: Option<&GasPayment>,
    ) -> Result<ExecutionPackage, ChainError> {
        let TransactionPayload::Invoke {
            entry_contract,
            contract_dependencies,
            arguments,
            object_inputs,
        } = &transaction.payload
        else {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "only an invoke transaction produces an execution package",
            ));
        };
        let entry_contract = *entry_contract;

        self.check_resource_limit(transaction.resource_limit)?;

        let profile = self.ledger.active_profile()?.clone();
        let entry_artifact = self.ledger.artifact(entry_contract)?.clone();
        require_kind(
            &entry_artifact,
            ArtifactKind::UserContract,
            "entry contract",
        )?;
        let kernel_config = self.suite4_block_config.clone();
        let kernel_artifact = if let Some(snapshot) = &kernel_config {
            Some(suite4_active_kernel_artifact(snapshot, &self.ledger)?)
        } else {
            profile
                .kernel_artifact_id
                .map(|id| self.ledger.artifact(id).cloned())
                .transpose()?
        };
        if let Some(kernel) = &kernel_artifact {
            require_kind(kernel, ArtifactKind::KernelImage, "profile kernel")?;
        }
        let (dependency_ids, mut contract_manifests) =
            self.resolve_contract_closure(entry_contract)?;
        if &dependency_ids != contract_dependencies {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "transaction contract dependencies do not match manifest closure",
            ));
        }
        let entry_manifest_index = contract_manifests
            .iter()
            .position(|manifest| manifest.contract_artifact_id == entry_contract)
            .ok_or_else(|| {
                ChainError::new(ErrorCode::ManifestNotFound, "entry manifest is missing")
            })?;
        select_transaction_entry(&mut contract_manifests[entry_manifest_index], arguments)?;
        let entry_manifest = &contract_manifests[entry_manifest_index];
        if matches!(entry_manifest.entry_abi.loader, EntryLoader::NotCallable) {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "the transaction root member has no external entry",
            ));
        }
        validate_arguments(entry_manifest, arguments)?;
        let package_entry_format = if profile.target.vm_kind == VmKind::TxPlaneRv32
            && txplane_abi::suite::stable_v1::accepts_suite(self.runtime_suite_id)
        {
            ArtifactFormat::TxPlaneMemberImageV1
        } else if entry_artifact.format == ArtifactFormat::RiscvElf32Le
            && matches!(
                entry_manifest.entry_abi.loader,
                EntryLoader::PrelinkDynamic { .. }
            )
        {
            ArtifactFormat::RiscvElf32Le
        } else {
            entry_format(profile.target.vm_kind)
        };
        require_format(&entry_artifact, package_entry_format, "entry contract")?;

        let mut referenced_artifacts = BTreeMap::new();
        for dependency_id in &dependency_ids {
            let artifact = self.ledger.artifact(*dependency_id)?.clone();
            require_kind(&artifact, ArtifactKind::UserContract, "contract dependency")?;
            require_format(&artifact, package_entry_format, "contract dependency")?;
            referenced_artifacts.insert(artifact.id, artifact);
        }
        for artifact_id in &profile.service_artifact_ids {
            let artifact = self.ledger.artifact(*artifact_id)?.clone();
            require_kind(&artifact, ArtifactKind::Service, "profile service")?;
            referenced_artifacts.insert(artifact.id, artifact);
        }
        for artifact_id in &profile.security_module_ids {
            let artifact = self.ledger.artifact(*artifact_id)?.clone();
            require_kind(
                &artifact,
                ArtifactKind::SecurityModule,
                "profile security module",
            )?;
            referenced_artifacts.insert(artifact.id, artifact);
        }
        if let Some(snapshot) = &kernel_config {
            for artifact_id in suite4_snapshot_artifact_ids(snapshot)? {
                let artifact = self.ledger.artifact(artifact_id)?.clone();
                referenced_artifacts.insert(artifact.id, artifact);
            }
        }
        if profile.target.vm_kind == VmKind::TxPlaneRv32 && kernel_config.is_none() {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "Stable TxPlane execution requires an authoritative kernel configuration",
            ));
        }
        let abi_suite_id = self.runtime_suite_id;

        let resolved_objects =
            self.resolve_object_inputs(transaction.caller, object_inputs, &contract_manifests)?;
        let mut contract_imports = build_contract_imports(&contract_manifests, &self.ledger)?;
        let domain_load_plans = build_domain_load_plans(
            &contract_manifests,
            &contract_imports,
            &self.ledger,
            txplane_abi::suite::stable_v1::SUITE_ID,
        )?;
        apply_domain_load_plans(&mut contract_imports, &domain_load_plans)?;
        let call_binding_imports = build_call_binding_imports(&contract_manifests, &self.ledger)?;
        let mut entry_runtime_records =
            build_entry_runtime_records(&contract_manifests, &contract_imports, &profile)?;
        let entry_metadata = if profile.target.vm_kind == VmKind::TxPlaneRv32 {
            let entry_security_modules =
                suite4_entry_security_modules(kernel_config.as_ref(), &self.ledger)?;
            build_transaction_entry_metadata(
                entry_contract,
                &contract_manifests,
                &mut entry_runtime_records,
                &entry_security_modules,
                &call_binding_imports,
            )?
        } else {
            Vec::new()
        };
        // Entry projection may shrink each member's slice. Preserve contract
        // handles and domain identities, but publish the actual dense offsets.
        if profile.target.vm_kind == VmKind::TxPlaneRv32 {
            let mut first = 0u32;
            for (manifest, import) in contract_manifests.iter().zip(&mut contract_imports) {
                import.entry_first = first;
                first += entry_runtime_records
                    .iter()
                    .filter(|record| record.contract_artifact_id == manifest.contract_artifact_id)
                    .count() as u32;
            }
        }
        let object_imports = build_object_imports(&resolved_objects, &self.ledger)?;
        let bound_state_access = build_bound_state_access(
            &contract_manifests,
            &resolved_objects,
            &contract_imports,
            &self.ledger,
        )?;
        if profile.target.vm_kind == VmKind::TxPlaneRv32 {
            validate_root_bound_access(
                &entry_manifest.entry_abi.access_plan,
                contract_imports[entry_manifest_index].domain_id,
                &contract_imports,
                &bound_state_access,
            )?;
        }
        let root_argument_access =
            if crate::chain::ledger::coin_service_enabled(kernel_config.as_ref())
                && entry_manifest
                    .entry_abi
                    .access_plan
                    .argument_object_paths
                    .is_empty()
            {
                Vec::new()
            } else {
                build_root_argument_access(
                    object_inputs,
                    &resolved_objects,
                    entry_manifest,
                    crate::abi::uses_ledger_v4(abi_suite_id),
                )?
            };
        let mut trusted_identity =
            if crate::chain::ledger::coin_service_enabled(kernel_config.as_ref()) {
                use sha2::Digest;
                let digest: [u8; 32] =
                    sha2::Sha256::digest(crate::abi::encode_transaction(transaction)?).into();
                txplane_abi::suite::stable_v1::coin::TransactionContextV1 {
                    transaction_id: transaction.id,
                    digest,
                    epoch_start_ms: self.epoch_start_ms,
                    sponsor: None,
                    epoch_system: self.epoch_system_invocations.contains(&transaction.id),
                }
                .encode()
                .to_vec()
            } else {
                transaction.id.to_le_bytes().to_vec()
            };
        if trusted_identity.len() == 96 {
            use txplane_abi::suite::stable_v1::coin::ObjectOwnerFactV1;
            let mut facts = Vec::new();
            for (index, import) in resolved_objects.iter().enumerate() {
                let fact = match import.owner {
                    OwnerIdentity::Shared(version) => Some(ObjectOwnerFactV1 {
                        object_import_ref: index as u32,
                        kind: 4,
                        rights: if import.access_mode.allows_write() {
                            3
                        } else {
                            1
                        },
                        initial_version: version,
                    }),
                    OwnerIdentity::Immutable => Some(ObjectOwnerFactV1 {
                        object_import_ref: index as u32,
                        kind: 5,
                        rights: 1,
                        initial_version: 0,
                    }),
                    OwnerIdentity::Contract(owner) => contract_manifests
                        .iter()
                        .position(|manifest| manifest.contract_artifact_id == owner)
                        .map(|handle| ObjectOwnerFactV1 {
                            object_import_ref: index as u32,
                            kind: 6,
                            rights: if import.access_mode.allows_write() {
                                3
                            } else {
                                1
                            },
                            initial_version: handle as u64,
                        }),
                    OwnerIdentity::Object(parent) => resolved_objects
                        .iter()
                        .position(|object| object.id == parent)
                        .map(|index_parent| ObjectOwnerFactV1 {
                            object_import_ref: index as u32,
                            kind: 9,
                            rights: if import.access_mode.allows_write() {
                                3
                            } else {
                                1
                            },
                            initial_version: index_parent as u64,
                        }),
                    owner if owner.matches_account(transaction.caller) => Some(ObjectOwnerFactV1 {
                        object_import_ref: index as u32,
                        kind: if import.access_mode.allows_delete() {
                            7
                        } else {
                            8
                        },
                        rights: if import.access_mode.allows_write() {
                            3
                        } else {
                            1
                        },
                        initial_version: 0,
                    }),
                    _ => None,
                };
                if let Some(fact) = fact {
                    facts.push(fact);
                }
            }
            trusted_identity.extend_from_slice(&(facts.len() as u32).to_le_bytes());
            for fact in facts {
                trusted_identity.extend_from_slice(&fact.encode());
            }
        }
        Ok(ExecutionPackage {
            transaction_id: transaction.id,
            caller: transaction.caller,
            abi_suite_id,
            kernel_config,
            profile,
            kernel_artifact,
            entry_artifact,
            referenced_artifacts: referenced_artifacts.into_values().collect(),
            domain_load_plans,
            contract_manifests,
            object_inputs: resolved_objects,
            contract_imports,
            call_binding_imports,
            entry_runtime_records,
            entry_metadata,
            object_imports,
            bound_state_access,
            root_argument_access,
            environment: Environment {
                block_height: self.config.block_height,
                epoch: self.config.epoch,
                timestamp: self.config.timestamp,
                sender: if crate::abi::uses_ledger_v4(abi_suite_id) {
                    suite4_account_address(transaction.caller).to_vec()
                } else {
                    transaction.caller.to_le_bytes().to_vec()
                },
                transaction_identity: trusted_identity,
            },
            gas_payment: gas_payment.cloned(),
            // Preserve the exact submitted transaction bytes in the host model.
            // Ledger V4 projects typed object placeholders only while encoding
            // the guest-facing execution input.
            arguments: arguments.to_vec(),
            resource_limit: transaction.resource_limit,
        })
    }

    pub(super) fn resolve_contract_closure(
        &self,
        entry_contract: ArtifactId,
    ) -> Result<(Vec<ArtifactId>, Vec<ContractManifest>), ChainError> {
        resolve_contract_closure(&self.ledger, entry_contract)
    }

    pub(super) fn resolve_object_inputs(
        &self,
        caller: u64,
        declared: &[ObjectInput],
        manifests: &[ContractManifest],
    ) -> Result<Vec<ObjectSnapshot>, ChainError> {
        let mut inputs = BTreeMap::<u64, ObjectInput>::new();
        let mut visited_domains = BTreeSet::new();
        for manifest in manifests {
            let (domain, _) = self
                .ledger
                .domain_binding_for_contract(manifest.contract_artifact_id)?;
            if !visited_domains.insert(domain.id) {
                continue;
            }
            for (_, binding) in self
                .ledger
                .domain_bound_objects(manifest.contract_artifact_id)?
            {
                if self.ledger.contains_gas_object(binding.object_id) {
                    return Err(ChainError::new(
                        ErrorCode::GasObjectImported,
                        "gas object cannot enter ObjectImports",
                    ));
                }
                let object = self.ledger.object(binding.object_id)?;
                merge_input(
                    &mut inputs,
                    ObjectInput {
                        object_id: binding.object_id,
                        version: object.version,
                        access_mode: binding.access_mode,
                    },
                )?;
            }
        }
        for input in declared {
            if self.ledger.contains_gas_object(input.object_id) {
                return Err(ChainError::new(
                    ErrorCode::GasObjectImported,
                    "gas object cannot enter ObjectImports",
                ));
            }
            let object = self.ledger.object(input.object_id)?;
            let code_owned = matches!(object.owner,OwnerIdentity::Contract(owner) if manifests.iter().any(|manifest|manifest.contract_artifact_id==owner));
            if !object.owner.matches_account(caller)
                && !code_owned
                && !matches!(
                    object.owner,
                    OwnerIdentity::Shared(_) | OwnerIdentity::Immutable
                )
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "caller cannot establish root authority for an object it does not own",
                ));
            }
            if object.owner == OwnerIdentity::Immutable && input.access_mode != AccessMode::Read {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "immutable object cannot be a writable input",
                ));
            }
            merge_input(&mut inputs, input.clone())?;
        }

        if crate::chain::ledger::coin_service_enabled(self.suite4_block_config.as_ref()) {
            for object in self.ledger.service_public_objects() {
                if !matches!(
                    object.object_type_id,
                    txplane_abi::suite::stable_v1::coin::METADATA_TYPE
                ) {
                    continue;
                }
                merge_input(
                    &mut inputs,
                    ObjectInput {
                        object_id: object.id,
                        version: object.version,
                        access_mode: if object.owner == OwnerIdentity::Immutable {
                            AccessMode::Read
                        } else {
                            AccessMode::Write
                        },
                    },
                )?;
            }
            for object in self.ledger.coin_control_objects() {
                if matches!(object.owner,OwnerIdentity::Contract(owner) if manifests.iter().any(|manifest|manifest.contract_artifact_id==owner))
                {
                    merge_input(
                        &mut inputs,
                        ObjectInput {
                            object_id: object.id,
                            version: object.version,
                            access_mode: AccessMode::WriteDelete,
                        },
                    )?;
                }
            }
            let parents: BTreeSet<_> = inputs.keys().copied().collect();
            for object in self.ledger.dynamic_field_objects() {
                if let OwnerIdentity::Object(parent) = object.owner {
                    if parents.contains(&parent) {
                        let access_mode = if inputs.get(&parent).unwrap().access_mode.allows_write()
                        {
                            AccessMode::WriteDelete
                        } else {
                            AccessMode::Read
                        };
                        merge_input(
                            &mut inputs,
                            ObjectInput {
                                object_id: object.id,
                                version: object.version,
                                access_mode,
                            },
                        )?;
                    }
                }
            }
        }
        // Coin system state is admitted by the frozen FUNCTION binding, not
        // by sender ownership. Only coin helpers can mutate these protected
        // objects; their USER mappings are always read-only.
        if super::ledger::coin_service_enabled(self.suite4_block_config.as_ref()) {
            for object in self.ledger.coin_system_objects() {
                merge_input(
                    &mut inputs,
                    ObjectInput {
                        object_id: object.id,
                        version: object.version,
                        access_mode: AccessMode::Write,
                    },
                )?;
            }
        }

        inputs
            .into_values()
            .map(|input| {
                let object = self.ledger.object(input.object_id)?;
                if object.version != input.version {
                    return Err(ChainError::new(
                        ErrorCode::ObjectVersionMismatch,
                        format!(
                            "object {} expected version {}, found {}",
                            input.object_id, input.version, object.version
                        ),
                    ));
                }
                Ok(ObjectSnapshot {
                    id: object.id,
                    version: object.version,
                    owner: object.owner,
                    data: if txplane_abi::suite::stable_v1::accepts_suite(self.runtime_suite_id) {
                        self.committed_object_bytes(object.id)?
                    } else {
                        Arc::from(object.data.as_slice())
                    },
                    access_mode: input.access_mode,
                })
            })
            .collect()
    }

    pub(super) fn object_backing_key(
        &self,
        id: u64,
    ) -> Result<chain_vm_api::ObjectBackingKey, ChainError> {
        let object = self.ledger.object(id)?;
        Ok(chain_vm_api::ObjectBackingKey {
            canonical_identity: id.to_le_bytes().to_vec(),
            version: object.version,
            type_id: object.object_type_id,
            layout_ref: self.ledger.object_layout_ref(id)?,
            codec_version: 1,
        })
    }

    /// Call only after current ledger authority/version checks. The cache has
    /// no ownership or permission authority and is scoped to this ledger.
    pub(super) fn committed_object_bytes(&self, id: u64) -> Result<Arc<[u8]>, ChainError> {
        let key = self.object_backing_key(id)?;
        let mut cache = self.object_cache.borrow_mut();
        if let Some(entry) = cache.lookup(&key) {
            return Ok(Arc::clone(&entry.immutable_pages));
        }
        let bytes: Arc<[u8]> = Arc::from(self.ledger.object(id)?.data.as_slice());
        cache.admit(key, Arc::clone(&bytes)).map_err(|error| {
            ChainError::new(ErrorCode::InvalidAbi, format!("object cache: {error}"))
        })?;
        Ok(bytes)
    }

    pub(super) fn refresh_committed_object_cache(
        &self,
        ids: &BTreeSet<u64>,
        deleted: &[u64],
    ) -> Result<(), ChainError> {
        for id in ids {
            self.object_cache
                .borrow_mut()
                .invalidate_identity(&id.to_le_bytes());
            if !deleted.contains(id) {
                self.committed_object_bytes(*id)?;
            }
        }
        Ok(())
    }
}

pub(super) fn suite4_account_address(account: u64) -> [u8; 32] {
    crate::abi::account_address_v1(account)
}

pub(super) fn resolve_contract_closure(
    ledger: &MemoryLedger,
    entry_contract: ArtifactId,
) -> Result<(Vec<ArtifactId>, Vec<ContractManifest>), ChainError> {
    let mut visited = BTreeSet::new();
    let mut pending = vec![entry_contract];
    while let Some(contract_id) = pending.pop() {
        if !visited.insert(contract_id) {
            continue;
        }
        let manifest = ledger.contract_manifest(contract_id)?;
        let (domain, member_index) = ledger.domain_binding_for_contract(contract_id)?;
        for binding in domain.link_bindings.iter().rev() {
            if binding.caller_member_index == member_index {
                let target = domain
                    .members
                    .get(binding.callee_member_index as usize)
                    .ok_or_else(|| {
                        ChainError::new(
                            ErrorCode::InvalidManifest,
                            "T6 link target is outside the frozen member set",
                        )
                    })?;
                pending.push(target.contract_artifact_id);
            }
        }
        for dependency in manifest.dependencies.iter().rev() {
            pending.push(*dependency);
        }
        // CALLER_SET is encoded as transaction-local ContractHandles.  Its
        // persistent ContractRefs are therefore metadata dependencies of the
        // imported entry table, even when the selected call graph does not
        // invoke those callers in this transaction.
        for signature in manifest.prelink_entry_signatures.iter().rev() {
            for caller in signature.caller_contract_artifact_ids.iter().rev() {
                pending.push(*caller);
            }
            for binding in &signature.security_bindings {
                if let Some((_, refs)) = txplane_artifact::config_refs::decode(&binding.config)
                    .map_err(|e| ChainError::new(ErrorCode::InvalidManifest, e))?
                {
                    pending.extend(refs.rows.into_iter().map(|row| row.target));
                }
            }
        }
    }
    let dependency_ids = visited
        .iter()
        .copied()
        .filter(|id| *id != entry_contract)
        .collect();
    let manifests = visited
        .into_iter()
        .map(|id| ledger.contract_manifest(id).cloned())
        .collect::<Result<Vec<_>, _>>()?;
    Ok((dependency_ids, manifests))
}

/// Derive the stable ledger artifact id of every member in a verified BPA.
///
/// Deployment tools and acceptance runners must use this function instead of
/// reproducing the identity domain separator independently.
pub fn bpa_artifact_ids(
    package: &VerifiedBpaPackage,
    root_artifact_id: ArtifactId,
) -> Result<BTreeMap<String, ArtifactId>, ChainError> {
    if root_artifact_id == 0 {
        return Err(ChainError::new(
            ErrorCode::InvalidManifest,
            "BPA root artifact id must be non-zero",
        ));
    }
    let mut ids = BTreeMap::new();
    let mut used = BTreeSet::new();
    for module in &package.modules {
        let id = if module.unit_index == 0 {
            root_artifact_id
        } else {
            let mut identity = Vec::with_capacity(48 + module.name.len());
            identity.extend_from_slice(b"txplane-suite2-bpa-member-v1\0");
            identity.extend_from_slice(&package.hash);
            identity.extend_from_slice(&module.unit_index.to_le_bytes());
            identity.extend_from_slice(module.name.as_bytes());
            stable_digest(&identity) | (1_u64 << 63)
        };
        if id == 0 || !used.insert(id) || ids.insert(module.name.clone(), id).is_some() {
            return Err(ChainError::new(
                ErrorCode::ArtifactConflict,
                "BPA member artifact id collision",
            ));
        }
    }
    Ok(ids)
}

pub(super) fn canonical_member_layout(
    elf_bytes: &[u8],
    heap_size: u32,
    stack_size: u32,
) -> Result<DomainLayoutV1, ChainError> {
    let elf = riscv32_vm::core::elf_loader::ElfParser::parse_data(elf_bytes).map_err(|error| {
        ChainError::new(
            ErrorCode::DeploymentVerificationFailed,
            format!("T6 member ELF parsing failed: {error}"),
        )
    })?;
    let image = riscv32_vm::core::verify_deployment(
        &elf,
        riscv32_vm::core::ResourceRequestV1 {
            heap_size: Some(heap_size),
            stack_size: Some(stack_size),
        },
        &riscv32_vm::core::DeploymentPolicyV1::default(),
        txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1.slot_span,
        txplane_abi::suite::stable_v1::layout::TXPLANE_SLOT_IMAGE_OFFSET,
    )
    .map_err(|error| {
        ChainError::new(
            ErrorCode::DeploymentVerificationFailed,
            format!("T6 member layout verification failed: {error:?}"),
        )
    })?;
    txplane_abi::suite::stable_v1::domain_image::parse_domain_image_header(&image.bytes)
        .map(|header| header.layout)
        .map_err(|error| {
            ChainError::new(
                ErrorCode::DeploymentVerificationFailed,
                format!("T6 normalized member image is invalid: {error:?}"),
            )
        })
}

pub(super) fn build_pending_domain_deployments(
    package: &VerifiedBpaPackage,
    artifact_ids: &BTreeMap<String, ArtifactId>,
    member_records: &[MemberDeploymentRecord],
) -> Result<Vec<PendingDomainDeployment>, ChainError> {
    let records = member_records
        .iter()
        .map(|member| (member.contract_artifact_id, member))
        .collect::<BTreeMap<_, _>>();
    let names = package
        .modules
        .iter()
        .map(|module| (module.name.as_str(), module))
        .collect::<BTreeMap<_, _>>();
    let mut grouped = BTreeMap::<u32, Vec<&bpa::VerifiedBpaModule>>::new();
    for module in &package.modules {
        grouped
            .entry(module.contract_manifest.domain_id)
            .or_default()
            .push(module);
    }

    grouped
        .into_iter()
        .map(|(domain_claim, mut modules)| {
            modules.sort_by_key(|module| module.contract_manifest.member_index);
            let members = modules
                .iter()
                .map(|module| artifact_ids[&module.name])
                .collect::<Vec<_>>();
            let import_counts = modules
                .iter()
                .map(|module| {
                    u32::try_from(module.contract_manifest.group_imports.len()).map_err(|_| {
                        ChainError::new(ErrorCode::ResourceLimitExceeded, "too many group imports")
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let member_indices = modules
                .iter()
                .map(|module| (module.name.as_str(), module.contract_manifest.member_index))
                .collect::<BTreeMap<_, _>>();
            let mut link_bindings = Vec::new();
            for caller in &modules {
                for import in &caller.contract_manifest.group_imports {
                    let target = names.get(import.target_member.as_str()).ok_or_else(|| {
                        ChainError::new(
                            ErrorCode::InvalidManifest,
                            "group import target disappeared after BPA verification",
                        )
                    })?;
                    if target.contract_manifest.domain_id != domain_claim {
                        return Err(ChainError::new(
                            ErrorCode::InvalidManifest,
                            "group import target is outside its frozen domain",
                        ));
                    }
                    link_bindings.push(LinkBindingV1 {
                        caller_member_index: caller.contract_manifest.member_index,
                        import_id: import.import_id,
                        callee_member_index: member_indices[import.target_member.as_str()],
                        group_export_id: import.group_export_id,
                    });
                }
            }
            link_bindings.sort_by_key(|binding| (binding.caller_member_index, binding.import_id));
            txplane_abi::suite::stable_v1::trust_group::validate_link_bindings(
                &import_counts,
                &link_bindings,
            )
            .map_err(|error| {
                ChainError::new(
                    ErrorCode::InvalidManifest,
                    format!("invalid T6 domain link table: {error:?}"),
                )
            })?;
            let layouts = members
                .iter()
                .map(|artifact| {
                    records
                        .get(artifact)
                        .map(|member| member.layout)
                        .ok_or_else(|| {
                            ChainError::new(
                                ErrorCode::InvalidManifest,
                                "T6 member deployment record is missing",
                            )
                        })
                })
                .collect::<Result<Vec<_>, _>>()?;
            txplane_abi::suite::stable_v1::trust_group::domain_end_offset(
                &import_counts,
                &layouts,
                txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1.slot_span,
            )
            .map_err(|error| {
                ChainError::new(
                    ErrorCode::InvalidManifest,
                    format!("T6 domain layout does not fit one slot: {error:?}"),
                )
            })?;
            Ok(PendingDomainDeployment {
                domain_claim,
                members,
                link_bindings,
            })
        })
        .collect()
}

pub(super) fn manifest_from_bpa_metadata(
    metadata: &BpaContractManifest,
    contract_artifact_id: ArtifactId,
    artifact_ids: &BTreeMap<String, ArtifactId>,
    entry_offsets: &BTreeMap<u32, u32>,
) -> Result<ContractManifest, ChainError> {
    let mut dependencies = metadata
        .dependencies
        .iter()
        .map(|name| {
            artifact_ids.get(name).copied().ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidManifest,
                    format!("BPA dependency '{name}' has no artifact identity"),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    dependencies.extend(metadata.call_imports.iter().map(|import| {
        import
            .target_contract
            .strip_prefix("self::")
            .and_then(|name| artifact_ids.get(name))
            .copied()
            .unwrap_or(0)
    }));
    if dependencies.contains(&0) {
        return Err(ChainError::new(
            ErrorCode::InvalidManifest,
            "BPA CallImport target has no package artifact identity",
        ));
    }
    dependencies.sort_unstable();
    dependencies.dedup();

    let bound_access = metadata
        .bound_objects
        .iter()
        .map(|object| (object.bound_state_key, map_bpa_access_mode(object.access)))
        .collect::<BTreeMap<_, _>>();
    let mut bound_state_slots: BTreeMap<u32, BoundStateSlot> = BTreeMap::new();
    for entry in &metadata.entries {
        for slot in &entry.object_slots {
            // RETURN conveys an unkeyed handle to the actual CALL-site member;
            // it does not declare an input binding in the callee's domain.
            if slot.direction == BpaObjectDirection::Return {
                continue;
            }
            let access_mode = match slot.source {
                BpaObjectSource::DomainBound => bound_access
                    .get(&slot.bound_state_key)
                    .copied()
                    .ok_or_else(|| {
                        ChainError::new(
                            ErrorCode::InvalidManifest,
                            format!(
                                "BPA member '{}' has a DOMAIN_BOUND slot without an access declaration",
                                metadata.member
                            ),
                        )
                    })?,
                BpaObjectSource::SenderProvided
                    if slot.policy_id
                        == txplane_abi::suite::stable_v1::entry_abi::OBJECT_POLICY_LINEAR_TRANSFER =>
                {
                    if slot.bound_state_key == 0 {
                        return Err(ChainError::new(
                            ErrorCode::InvalidManifest,
                            "a linear-transfer receiver must declare a non-zero bound-state key",
                        ));
                    }
                    AccessMode::WriteDelete
                }
                BpaObjectSource::SenderProvided => continue,
            };
            let declared = BoundStateSlot {
                bound_state_key: slot.bound_state_key,
                object_type_id: slot.object_type_id,
                access_mode,
            };
            if let Some(existing) = bound_state_slots.get(&slot.bound_state_key) {
                if existing.object_type_id != declared.object_type_id {
                    return Err(ChainError::new(
                        ErrorCode::InvalidManifest,
                        "one bound-state key has inconsistent object-type declarations",
                    ));
                }
            }
            if slot.source == BpaObjectSource::DomainBound {
                // A deployed DOMAIN_BOUND declaration fixes the access mode for
                // future imports. A linear-transfer receiver only contributes a
                // previously absent destination slot; it must not widen an
                // existing, deliberately restricted state slot.
                bound_state_slots.insert(slot.bound_state_key, declared);
            } else if !bound_state_slots.contains_key(&slot.bound_state_key) {
                bound_state_slots.insert(slot.bound_state_key, declared);
            }
        }
    }
    let bound_state_slots = bound_state_slots.into_values().collect::<Vec<_>>();
    let mut bound_objects = metadata
        .bound_objects
        .iter()
        .map(|object| BoundObject {
            object_id: object.object_id,
            bound_state_key: object.bound_state_key,
            access_mode: map_bpa_access_mode(object.access),
        })
        .collect::<Vec<_>>();
    bound_objects.sort_by_key(|object| object.object_id);
    if bound_objects.iter().any(|object| {
        bound_state_slots
            .binary_search_by_key(&object.bound_state_key, |slot| slot.bound_state_key)
            .is_err()
    }) {
        return Err(ChainError::new(
            ErrorCode::InvalidManifest,
            "an initial bound object names an undeclared state slot",
        ));
    }

    let default_entry = metadata.entries.iter().find(|entry| entry.entry_id == 0);
    let entry_abi = if let Some(entry) = default_entry {
        EntryAbi {
            abi_version: 2,
            argument_layout: ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: u32::MAX,
            },
            loader: EntryLoader::PrelinkDynamic {
                symbol: entry.rva_symbol.clone(),
                module: metadata.member.clone(),
                function: entry.name.clone(),
            },
            entry_id: entry.entry_id,
            access_plan: entry_access_plan(entry)?,
        }
    } else {
        EntryAbi {
            abi_version: 2,
            argument_layout: ArgumentLayout::FixedBytes { len: 0 },
            loader: EntryLoader::NotCallable,
            entry_id: 0,
            access_plan: EntryAbiAccessPlan::default(),
        }
    };
    let ordinary_kind = |kind: &String| {
        use txplane_abi::suite::stable_v1::entry_abi::{
            ABI_TY_BYTES, ABI_TY_BYTES256, ABI_TY_FIXED_BYTES, ABI_TY_U32, ordinary_type_tag,
            type_kind, type_parameter,
        };
        match ordinary_type_tag(kind) {
            Some(ABI_TY_U32) => Ok(PrelinkParamKind::U32),
            Some(txplane_abi::suite::stable_v1::entry_abi::ABI_TY_STRING) => {
                Ok(PrelinkParamKind::String)
            }
            Some(txplane_abi::suite::stable_v1::entry_abi::ABI_TY_VECTOR_U32) => {
                Ok(PrelinkParamKind::VectorU32)
            }
            Some(ABI_TY_BYTES256) => Ok(PrelinkParamKind::Bytes256),
            Some(tag)
                if txplane_abi::suite::stable_v1::entry_abi::StructValueShape::from_tag(tag)
                    .is_some() =>
            {
                Ok(PrelinkParamKind::StructValue(tag))
            }

            Some(word) if type_kind(word) == ABI_TY_FIXED_BYTES => {
                Ok(PrelinkParamKind::FixedBytes(type_parameter(word)))
            }
            Some(word) if type_kind(word) == ABI_TY_BYTES => {
                Ok(PrelinkParamKind::Bytes(type_parameter(word)))
            }
            _ => Err(ChainError::new(
                ErrorCode::InvalidAbi,
                format!("unsupported BPA ordinary type '{kind}'"),
            )),
        }
    };
    let mut prelink_entry_signatures = metadata
        .entries
        .iter()
        .map(|entry| {
            if entry.returns.len() > txplane_abi::suite::stable_v1::entry_abi::ENTRY_ABI_MAX_TYPES
                || entry.returns.iter().any(|kind| {
                    txplane_abi::suite::stable_v1::entry_abi::ordinary_type_tag(kind).is_none()
                })
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidAbi,
                    format!(
                        "unsupported BPA entry return signature {:?}; expected ordinary types within the shared ABI capacity",
                        entry.returns
                    ),
                ));
            }
            let params = entry
                .parameters
                .iter()
                .map(ordinary_kind)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(PrelinkEntrySignature {
                module: metadata.member.clone(),
                function: entry.name.clone(),
                entry_id: entry.entry_id,
                external_entry_offset: entry_offsets.get(&entry.entry_id).copied().ok_or_else(
                    || {
                        ChainError::new(
                            ErrorCode::DeploymentVerificationFailed,
                            "verified BPA entry offset is missing",
                        )
                    },
                )?,
                visibility: match entry.visibility {
                    BpaEntryVisibility::Public => EntryVisibility::Public,
                    BpaEntryVisibility::RootOnly => EntryVisibility::RootOnly,
                    BpaEntryVisibility::CallerSet => EntryVisibility::CallerSet,
                },
                caller_contract_artifact_ids: resolve_entry_callers(entry, artifact_ids)?,
                security_bindings: resolve_entry_security_bindings(entry, artifact_ids)?,
                params,
                returns: entry
                    .returns
                    .iter()
                    .map(ordinary_kind)
                    .collect::<Result<Vec<_>, _>>()?,
                access_plan: entry_access_plan(entry)?,
            })
        })
        .collect::<Result<Vec<_>, ChainError>>()?;
    prelink_entry_signatures.sort_by(|left, right| {
        (&left.module, &left.function).cmp(&(&right.module, &right.function))
    });

    let call_imports = metadata
        .call_imports
        .iter()
        .map(|import| {
            let target = import
                .target_contract
                .strip_prefix("self::")
                .and_then(|name| artifact_ids.get(name))
                .copied()
                .ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidManifest,
                        "BPA CallImport target has no package artifact identity",
                    )
                })?;
            Ok(ContractCallImport {
                import_id: import.import_id,
                target_contract_artifact_id: target,
                target_entry_id: import.target_entry_id,
            })
        })
        .collect::<Result<Vec<_>, ChainError>>()?;

    let mut creatable_object_types = metadata.creatable_object_types.clone();
    creatable_object_types.sort_unstable();
    creatable_object_types.dedup();
    Ok(ContractManifest {
        contract_artifact_id,
        entry_abi,
        dependencies,
        entry_hooks: Vec::new(),
        effect_bindings: Vec::new(),
        bound_state_slots,
        bound_objects,
        creatable_object_types,
        event_types: metadata.event_types.clone(),
        prelink_entry_signatures,
        call_imports,
    })
}

pub(super) fn resolve_entry_callers(
    entry: &BpaEntry,
    artifact_ids: &BTreeMap<String, ArtifactId>,
) -> Result<Vec<ArtifactId>, ChainError> {
    let mut callers = entry
        .caller_contracts
        .iter()
        .map(|name| {
            let member = name.strip_prefix("self::").unwrap_or(name);
            artifact_ids.get(member).copied().ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidManifest,
                    format!("entry caller '{name}' has no package artifact identity"),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    callers.sort_unstable();
    if callers.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(ChainError::new(
            ErrorCode::InvalidManifest,
            "entry caller set contains duplicate contracts",
        ));
    }
    let valid_shape = match entry.visibility {
        BpaEntryVisibility::CallerSet => !callers.is_empty(),
        BpaEntryVisibility::Public | BpaEntryVisibility::RootOnly => callers.is_empty(),
    };
    if !valid_shape {
        return Err(ChainError::new(
            ErrorCode::InvalidManifest,
            "entry visibility and caller set are inconsistent",
        ));
    }
    Ok(callers)
}

pub(super) fn resolve_entry_security_bindings(
    entry: &BpaEntry,
    artifact_ids: &BTreeMap<String, ArtifactId>,
) -> Result<Vec<EntrySecurityBinding>, ChainError> {
    use txplane_abi::suite::stable_v1::hook::entry_security_hook_mask_is_valid;

    let mut bindings = entry
        .security_bindings
        .iter()
        .map(|binding| {
            if binding.binding_id == u32::MAX
                || binding.module_id == u32::MAX
                || !entry_security_hook_mask_is_valid(binding.hook_mask)
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "BPA entry security binding is not canonical",
                ));
            }
            let invalid = |message: &str| ChainError::new(ErrorCode::InvalidManifest, message);
            if txplane_artifact::config_refs::is_envelope(&binding.config) {
                return Err(invalid(
                    "raw config uses reserved deployment reference prefix",
                ));
            }
            let config = if let Some(refs) = &binding.config_refs {
                use txplane_artifact::config_refs::{ReferenceV1, ReferencesV1};
                refs.validate(&binding.config).map_err(invalid)?;
                let rows =
                    refs.rows
                        .iter()
                        .map(|r| {
                            let name = r.target.strip_prefix("self::").ok_or_else(|| {
                                invalid("config reference V1 requires self::member")
                            })?;
                            let target = artifact_ids
                                .get(name)
                                .copied()
                                .ok_or_else(|| invalid("unknown config reference member"))?;
                            Ok(ReferenceV1 {
                                offset: r.offset,
                                kind: r.kind,
                                target,
                            })
                        })
                        .collect::<Result<Vec<_>, ChainError>>()?;
                txplane_artifact::config_refs::encode(
                    &binding.config,
                    ReferencesV1 {
                        version: refs.version,
                        rows,
                    },
                )
                .map_err(invalid)?
            } else {
                binding.config.clone()
            };
            Ok(EntrySecurityBinding {
                binding_id: binding.binding_id,
                module_id: binding.module_id,
                hook_mask: binding.hook_mask,
                config,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    bindings.sort_by_key(|binding| binding.binding_id);
    if bindings
        .windows(2)
        .any(|pair| pair[0].binding_id == pair[1].binding_id)
    {
        return Err(ChainError::new(
            ErrorCode::InvalidManifest,
            "entry security binding IDs must be unique",
        ));
    }
    Ok(bindings)
}

pub(super) fn entry_access_plan(entry: &BpaEntry) -> Result<EntryAbiAccessPlan, ChainError> {
    let mut inputs = entry
        .object_slots
        .iter()
        .filter(|slot| slot.direction == BpaObjectDirection::Input)
        .collect::<Vec<_>>();
    let mut returns = entry
        .object_slots
        .iter()
        .filter(|slot| slot.direction == BpaObjectDirection::Return)
        .collect::<Vec<_>>();
    inputs.sort_by_key(|slot| slot.position);
    returns.sort_by_key(|slot| slot.position);
    if inputs
        .windows(2)
        .any(|pair| pair[0].position == pair[1].position)
        || returns
            .windows(2)
            .any(|pair| pair[0].position == pair[1].position)
    {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "BPA entry has duplicate object positions",
        ));
    }
    let object_bindings = inputs
        .iter()
        .chain(&returns)
        .map(|slot| ObjectPolicyBinding {
            policy_id: slot.policy_id,
            source: match slot.source {
                BpaObjectSource::SenderProvided => ObjectSource::SenderProvided,
                BpaObjectSource::DomainBound => ObjectSource::DomainBound,
            },
            bound_state_key: slot.bound_state_key,
            layout_constraint_ref: slot.layout_ref,
        })
        .collect();
    Ok(EntryAbiAccessPlan {
        argument_object_paths: inputs.iter().map(|slot| slot.position).collect(),
        return_object_paths: returns.iter().map(|slot| slot.position).collect(),
        object_bindings,
    })
}

const fn map_bpa_access_mode(mode: BpaAccessMode) -> crate::abi::AccessMode {
    match mode {
        BpaAccessMode::Read => crate::abi::AccessMode::Read,
        BpaAccessMode::Write => crate::abi::AccessMode::Write,
        BpaAccessMode::WriteDelete => crate::abi::AccessMode::WriteDelete,
    }
}

pub(super) fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) fn rights(access_mode: crate::abi::AccessMode) -> ObjectRights {
    match access_mode {
        crate::abi::AccessMode::Read => ObjectRights::READ,
        crate::abi::AccessMode::Write => ObjectRights(ObjectRights::READ.0 | ObjectRights::WRITE.0),
        crate::abi::AccessMode::WriteDelete => {
            ObjectRights(ObjectRights::READ.0 | ObjectRights::WRITE.0 | ObjectRights::DELETE.0)
        }
    }
}

pub(super) fn manifest_entry_ids(manifest: &ContractManifest) -> Result<Vec<u32>, ChainError> {
    let mut entry_ids = if manifest.prelink_entry_signatures.is_empty() {
        if matches!(manifest.entry_abi.loader, EntryLoader::NotCallable) {
            Vec::new()
        } else {
            vec![manifest.entry_abi.entry_id]
        }
    } else {
        manifest
            .prelink_entry_signatures
            .iter()
            .map(|signature| signature.entry_id)
            .collect()
    };
    entry_ids.sort_unstable();
    if entry_ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "contract entry ids must be unique",
        ));
    }
    Ok(entry_ids)
}

pub(super) fn build_contract_imports(
    manifests: &[ContractManifest],
    ledger: &MemoryLedger,
) -> Result<Vec<ContractImport>, ChainError> {
    let mut domains = BTreeMap::new();
    for manifest in manifests {
        let (domain, _) = ledger.domain_binding_for_contract(manifest.contract_artifact_id)?;
        let minimum = domain
            .members
            .iter()
            .map(|member| (member.contract_artifact_id, member.code_artifact_id))
            .min()
            .ok_or_else(|| ChainError::new(ErrorCode::InvalidManifest, "empty domain binding"))?;
        domains.entry(domain.id).or_insert(minimum);
    }
    let mut ordered_domains: Vec<_> = domains.into_iter().collect();
    ordered_domains.sort_by_key(|(_, minimum)| *minimum);
    let dense_domains: BTreeMap<_, _> = ordered_domains
        .into_iter()
        .enumerate()
        .map(|(index, (domain, _))| {
            u32::try_from(index)
                .map(|dense| (domain, dense))
                .map_err(|_| ChainError::new(ErrorCode::ResourceLimitExceeded, "too many domains"))
        })
        .collect::<Result<_, _>>()?;

    let mut entry_first = 0u32;
    let mut call_binding_first = 0u32;
    manifests
        .iter()
        .enumerate()
        .map(|(index, manifest)| {
            let handle = u32::try_from(index).map_err(|_| {
                ChainError::new(
                    ErrorCode::ResourceLimitExceeded,
                    "too many contract imports",
                )
            })?;
            let (domain, member_index) =
                ledger.domain_binding_for_contract(manifest.contract_artifact_id)?;
            let domain_id = dense_domains[&domain.id];
            let import = ContractImport {
                host_contract_record_handle: host_handle(HOST_CONTRACT_RECORD_BASE, handle)?,
                domain_id,
                member_index,
                domain_load_handle: host_handle(HOST_DOMAIN_LOAD_BASE, domain_id)?,
                entry_first,
                call_binding_first,
                create_type_set_ref: ledger.domain_create_type_set_ref(domain.id),
                bound_state_key_set_ref: ledger.domain_bound_state_key_set_ref(domain.id),
                // Legacy single-member packages do not have a DomainLoadPlan yet.
                // The VM maps their canonical image at the frozen per-slot image
                // offset; publishing zero here would make the Kernel enter PC=0.
                // Real T6 plans replace both values below before publication.
                member_base_offset:
                    txplane_abi::suite::stable_v1::layout::TXPLANE_SLOT_IMAGE_OFFSET,
                initial_sp_offset: txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1
                    .slot_span
                    - 16,
            };
            entry_first = entry_first
                .checked_add(
                    u32::try_from(manifest_entry_ids(manifest)?.len()).map_err(|_| {
                        ChainError::new(ErrorCode::ResourceLimitExceeded, "too many entry records")
                    })?,
                )
                .ok_or_else(|| {
                    ChainError::new(ErrorCode::ResourceLimitExceeded, "entry records overflow")
                })?;
            call_binding_first = call_binding_first
                .checked_add(u32::try_from(manifest.call_imports.len()).map_err(|_| {
                    ChainError::new(ErrorCode::ResourceLimitExceeded, "too many call imports")
                })?)
                .ok_or_else(|| {
                    ChainError::new(ErrorCode::ResourceLimitExceeded, "call imports overflow")
                })?;
            Ok(import)
        })
        .collect()
}

pub(super) fn apply_domain_load_plans(
    imports: &mut [ContractImport],
    plans: &[DomainLoadPlan],
) -> Result<(), ChainError> {
    for import in imports {
        let Some(plan) = plans.iter().find(|plan| plan.domain_id == import.domain_id) else {
            continue;
        };
        if import.domain_load_handle != plan.domain_load_handle {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "contract import and domain load plan publish different handles",
            ));
        }
        let member = plan
            .members
            .get(import.member_index as usize)
            .filter(|member| member.member_index == import.member_index)
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidManifest,
                    "contract import member is absent from its domain load plan",
                )
            })?;
        import.member_base_offset = member.member_base_offset;
        import.initial_sp_offset = member.initial_sp_offset;
    }
    Ok(())
}

/// Projects durable bindings into a host-private, transaction-local load plan.
/// Only members in the canonical execution closure are selected, while placements
/// are derived from the complete frozen member directory so omitted members retain
/// stable virtual-address holes.
pub(super) fn build_domain_load_plans(
    manifests: &[ContractManifest],
    contract_imports: &[ContractImport],
    ledger: &MemoryLedger,
    suite_id: u32,
) -> Result<Vec<DomainLoadPlan>, ChainError> {
    if manifests.len() != contract_imports.len() {
        return Err(ChainError::new(
            ErrorCode::InvalidManifest,
            "contract manifests and imports are not aligned",
        ));
    }
    let mut domains = BTreeMap::<u32, (u64, ArtifactId)>::new();
    for (manifest, import) in manifests.iter().zip(contract_imports) {
        let Some(member) = ledger.member_deployment(manifest.contract_artifact_id) else {
            continue;
        };
        if member.runtime_data_offset == 0 {
            continue;
        }
        let (binding, member_index) =
            ledger.domain_binding_for_contract(manifest.contract_artifact_id)?;
        if member.member_index != member_index || import.member_index != member_index {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "T6 member index differs between deployment, binding and import",
            ));
        }
        match domains.entry(import.domain_id) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert((binding.id, manifest.contract_artifact_id));
            }
            std::collections::btree_map::Entry::Occupied(entry) if entry.get().0 != binding.id => {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "one transaction DomainID resolves to multiple ledger bindings",
                ));
            }
            std::collections::btree_map::Entry::Occupied(_) => {}
        }
    }

    domains
        .into_iter()
        .map(|(domain_id, (domain_binding_id, representative))| {
            let (binding, _) = ledger.domain_binding_for_contract(representative)?;
            if binding.id != domain_binding_id {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "T6 domain binding changed while preparing the transaction",
                ));
            }
            let deployment_members = binding
                .members
                .iter()
                .enumerate()
                .map(|(index, member)| {
                    let deployed = ledger
                        .member_deployment(member.contract_artifact_id)
                        .ok_or_else(|| {
                            ChainError::new(
                                ErrorCode::InvalidManifest,
                                "T6 domain member deployment metadata is missing",
                            )
                        })?;
                    if usize::try_from(deployed.member_index).ok() != Some(index)
                        || deployed.contract_artifact_id != member.code_artifact_id
                        || deployed.runtime_data_offset == 0
                    {
                        return Err(ChainError::new(
                            ErrorCode::InvalidManifest,
                            "T6 domain member metadata differs from its frozen binding",
                        ));
                    }
                    Ok(deployed)
                })
                .collect::<Result<Vec<_>, ChainError>>()?;
            let import_counts = deployment_members
                .iter()
                .map(|member| member.group_import_count)
                .collect::<Vec<_>>();
            let layouts = deployment_members
                .iter()
                .map(|member| member.layout)
                .collect::<Vec<_>>();
            let mut loaded = vec![false; binding.members.len()];
            for manifest in manifests {
                let (candidate, member_index) =
                    ledger.domain_binding_for_contract(manifest.contract_artifact_id)?;
                if candidate.id == binding.id {
                    let selected = loaded.get_mut(member_index as usize).ok_or_else(|| {
                        ChainError::new(
                            ErrorCode::InvalidManifest,
                            "selected T6 member is outside its binding",
                        )
                    })?;
                    *selected = true;
                }
            }
            if !loaded.iter().any(|selected| *selected) {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "T6 domain load plan has no selected member",
                ));
            }
            txplane_abi::suite::stable_v1::trust_group::validate_load_member_set(
                &import_counts,
                &loaded,
                &binding.link_bindings,
            )
            .map_err(|error| {
                ChainError::new(
                    ErrorCode::InvalidManifest,
                    format!("T6 LoadMemberSet is not closed: {error:?}"),
                )
            })?;

            let members = deployment_members
                .iter()
                .enumerate()
                .map(|(index, member)| {
                    let member_index = u32::try_from(index).map_err(|_| {
                        ChainError::new(ErrorCode::ResourceLimitExceeded, "too many T6 members")
                    })?;
                    let placement = txplane_abi::suite::stable_v1::trust_group::member_placement(
                        &import_counts,
                        &layouts,
                        txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1.slot_span,
                        member_index,
                    )
                    .map_err(|error| {
                        ChainError::new(
                            ErrorCode::InvalidManifest,
                            format!("invalid T6 member placement: {error:?}"),
                        )
                    })?;
                    Ok(DomainLoadMember {
                        member_index,
                        package_id: member.package_id,
                        unit_index: member.unit_index,
                        contract_artifact_id: member.contract_artifact_id,
                        code_artifact_id: member.contract_artifact_id,
                        domain_image_hash: member.domain_image_hash,
                        layout: member.layout,
                        runtime_data_offset: member.runtime_data_offset,
                        group_import_count: member.group_import_count,
                        group_exports: member.group_exports.clone(),
                        member_base_offset: placement.member_base_offset,
                        initial_sp_offset: placement.initial_sp_offset,
                    })
                })
                .collect::<Result<Vec<_>, ChainError>>()?;
            let load_member_set = loaded
                .iter()
                .enumerate()
                .filter(|(_, selected)| **selected)
                .map(|(index, _)| u32::try_from(index))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| {
                    ChainError::new(ErrorCode::ResourceLimitExceeded, "too many T6 members")
                })?;
            let link_span = txplane_abi::suite::stable_v1::trust_group::link_span(&import_counts)
                .map_err(|error| {
                ChainError::new(
                    ErrorCode::InvalidManifest,
                    format!("invalid T6 link span: {error:?}"),
                )
            })?;
            let domain_span = txplane_abi::suite::stable_v1::trust_group::domain_end_offset(
                &import_counts,
                &layouts,
                txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1.slot_span,
            )
            .map_err(|error| {
                ChainError::new(
                    ErrorCode::InvalidManifest,
                    format!("invalid T6 domain span: {error:?}"),
                )
            })?;
            let domain_load_handle = contract_imports
                .iter()
                .find(|import| import.domain_id == domain_id)
                .map(|import| import.domain_load_handle)
                .ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidManifest,
                        "domain load plan has no published contract import",
                    )
                })?;
            let domain_load_key = crate::preload_batch::domain_load_key(
                suite_id,
                domain_binding_id,
                &members,
                &binding.link_bindings,
                &load_member_set,
                link_span,
                domain_span,
            )?;
            Ok(DomainLoadPlan {
                domain_id,
                domain_load_handle,
                domain_load_key,
                domain_binding_id,
                members,
                link_bindings: binding.link_bindings.clone(),
                load_member_set,
                link_span,
                domain_span,
            })
        })
        .collect()
}

pub(super) fn build_entry_runtime_records(
    manifests: &[ContractManifest],
    imports: &[ContractImport],
    profile: &ExecutionProfile,
) -> Result<Vec<EntryRuntimeRecord>, ChainError> {
    if manifests.len() != imports.len() {
        return Err(ChainError::new(
            ErrorCode::InvalidManifest,
            "entry runtime record inputs do not match contract imports",
        ));
    }

    let mut records = Vec::new();
    for (manifest, import) in manifests.iter().zip(imports) {
        if manifest
            .entry_hooks
            .windows(2)
            .any(|pair| pair[0].binding_id >= pair[1].binding_id)
        {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "entry hook bindings must be strictly sorted by binding id",
            ));
        }
        for binding in &manifest.entry_hooks {
            if binding.hook_kind != SystemHookKind::CallEnter {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "entry hook binding must use CALL_ENTER",
                ));
            }
            if binding.abi_version == 0 {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "entry hook binding has an invalid ABI or budget",
                ));
            }
            if !profile
                .security_module_ids
                .contains(&binding.security_artifact_id)
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "entry hook security module is not part of the active profile",
                ));
            }
        }
        if manifest
            .effect_bindings
            .windows(2)
            .any(|pair| pair[0].binding_id >= pair[1].binding_id)
        {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "effect bindings must be strictly sorted by binding id",
            ));
        }
        for binding in &manifest.effect_bindings {
            if binding.abi_version == 0 {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "effect binding has an invalid ABI",
                ));
            }
            if !profile
                .security_module_ids
                .contains(&binding.security_artifact_id)
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "effect binding security module is not part of the active profile",
                ));
            }
        }

        for entry_id in manifest_entry_ids(manifest)? {
            let record_index = u32::try_from(records.len()).map_err(|_| {
                ChainError::new(
                    ErrorCode::ResourceLimitExceeded,
                    "too many entry runtime records",
                )
            })?;
            records.push(EntryRuntimeRecord {
                contract_artifact_id: manifest.contract_artifact_id,
                domain_id: import.domain_id,
                member_index: import.member_index,
                entry_id,
                entry_abi_version: manifest.entry_abi.abi_version,
                entry_abi_table_handle: host_handle(HOST_ENTRY_ABI_BASE, record_index)?,
                call_hooks: manifest.entry_hooks.clone(),
                effect_bindings: manifest.effect_bindings.clone(),
            });
        }
    }
    Ok(records)
}

pub(super) fn insert_suite4_object_types(
    types: &mut Vec<u32>,
    object_paths: &[u32],
) -> Result<(), ChainError> {
    use txplane_abi::suite::stable_v1::entry_abi::ABI_TY_OBJECT;

    for position in object_paths {
        let position = usize::try_from(*position).map_err(|_| {
            ChainError::new(
                ErrorCode::InvalidAbi,
                "object value path does not fit usize",
            )
        })?;
        if position > types.len() {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                format!(
                    "object value path {position} exceeds flattened entry type count {}",
                    types.len()
                ),
            ));
        }
        types.insert(position, ABI_TY_OBJECT);
    }
    Ok(())
}

fn suite4_entry_abi_bytes(
    contract_handle: u32,
    manifest: &ContractManifest,
    entry_id: u32,
) -> Result<Vec<u8>, ChainError> {
    use txplane_abi::suite::stable_v1::entry_abi::{
        ABI_TY_U32, ABI_TY_U32_CHAIN, ENTRY_ABI_COMPACT_TAG, ENTRY_ABI_MAX_OBJECT_SLOTS,
        ENTRY_ABI_MAX_TYPES, EntryAbiWireView, OBJECT_SOURCE_DOMAIN_BOUND,
        OBJECT_SOURCE_SENDER_PROVIDED,
    };

    let signature = manifest
        .prelink_entry_signatures
        .iter()
        .find(|signature| signature.entry_id == entry_id);
    let (mut params, mut returns, access_plan) = if let Some(signature) = signature {
        (
            signature
                .params
                .iter()
                .map(|kind| kind.entry_type_word())
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| {
                    ChainError::new(ErrorCode::InvalidAbi, "invalid parameterized entry type")
                })?,
            signature
                .returns
                .iter()
                .map(|kind| kind.entry_type_word())
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| {
                    ChainError::new(ErrorCode::InvalidAbi, "invalid parameterized entry type")
                })?,
            &signature.access_plan,
        )
    } else {
        let params = match manifest.entry_abi.argument_layout {
            ArgumentLayout::FixedBytes { len }
                if len % 4 == 0 && len / 4 <= ENTRY_ABI_MAX_TYPES as u32 =>
            {
                vec![ABI_TY_U32; (len / 4) as usize]
            }
            ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: 0,
            } => Vec::new(),
            ArgumentLayout::RawBytes { .. }
                if manifest
                    .entry_abi
                    .access_plan
                    .argument_object_paths
                    .is_empty() =>
            {
                vec![ABI_TY_U32_CHAIN]
            }
            _ => {
                return Err(ChainError::new(
                    ErrorCode::InvalidAbi,
                    "legacy byte layout cannot be represented by the typed entry ABI",
                ));
            }
        };
        (params, Vec::new(), &manifest.entry_abi.access_plan)
    };
    insert_suite4_object_types(&mut params, &access_plan.argument_object_paths)?;
    insert_suite4_object_types(&mut returns, &access_plan.return_object_paths)?;
    if params.len() > ENTRY_ABI_MAX_TYPES || returns.len() > ENTRY_ABI_MAX_TYPES {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "entry exceeds the type capacity",
        ));
    }
    if access_plan.object_bindings.len() > ENTRY_ABI_MAX_OBJECT_SLOTS {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "entry exceeds the object-slot capacity",
        ));
    }

    let mut bytes = Vec::with_capacity(
        24 + 4 * (params.len() + returns.len()) + 24 * access_plan.object_bindings.len(),
    );
    for word in [
        contract_handle,
        entry_id,
        ENTRY_ABI_COMPACT_TAG,
        params.len() as u32,
        returns.len() as u32,
        access_plan.object_bindings.len() as u32,
    ] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    for word in params.iter().chain(&returns) {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    for binding in &access_plan.object_bindings {
        let source = match binding.source {
            ObjectSource::SenderProvided => OBJECT_SOURCE_SENDER_PROVIDED,
            ObjectSource::DomainBound => OBJECT_SOURCE_DOMAIN_BOUND,
        };
        for word in [
            binding.policy_id,
            source,
            binding.bound_state_key,
            binding.layout_constraint_ref,
            0,
            0,
        ] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
    }
    EntryAbiWireView::parse(&bytes).ok_or_else(|| {
        ChainError::new(
            ErrorCode::InvalidAbi,
            "entry cannot form a canonical access plan",
        )
    })?;
    Ok(bytes)
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ActiveEntrySecurityModule {
    pub(super) contract_selectable: bool,
    hook_mask: u32,
    builtin_config_bounds: Option<(u32, u32)>,
}

pub(super) fn suite4_entry_security_modules(
    snapshot: Option<&crate::abi::KernelConfigSnapshot>,
    ledger: &MemoryLedger,
) -> Result<BTreeMap<u32, ActiveEntrySecurityModule>, ChainError> {
    use txplane_abi::suite::stable_v1::{artifact, kernel_config, kernel_module};

    let Some(snapshot) = snapshot else {
        return Ok(BTreeMap::new());
    };
    let header = kernel_config::KernelDomainConfigV2::decode_and_validate(&snapshot.encoded)
        .map_err(|error| {
            ChainError::new(
                ErrorCode::InvalidAbi,
                format!("kernel configuration is invalid: {error:?}"),
            )
        })?;
    let updates = (0..header.scheduled_updates.count)
        .map(|index| {
            kernel_config::scheduled_update_at(&snapshot.encoded, header, index).ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidAbi,
                    "security schedule cannot be decoded",
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let replay = kernel_config::ReplayPlanV1::new(
        &updates,
        snapshot.block_height,
        header.base_kernel_release_ref,
        kernel_config::ReplayTableCountsV1::from_config(&header),
    )
    .map_err(|error| {
        ChainError::new(
            ErrorCode::InvalidAbi,
            format!("entry security timeline is invalid: {error:?}"),
        )
    })?;
    let mut modules = BTreeMap::new();
    for index in 0..header.security_modules.count {
        if !replay
            .row_is_active(kernel_config::ReplayTableKindV1::SecurityModules, index)
            .map_err(|error| {
                ChainError::new(
                    ErrorCode::InvalidAbi,
                    format!("entry security activation is invalid: {error:?}"),
                )
            })?
        {
            continue;
        }
        let activation = kernel_config::security_module_at(&snapshot.encoded, header, index)
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidAbi,
                    "security module activation cannot be decoded",
                )
            })?;
        let reference = activation.module_ref;
        if reference.artifact_version != 1 {
            return Err(ChainError::new(
                ErrorCode::ObjectVersionMismatch,
                "security module must reference immutable artifact version 1",
            ));
        }
        let artifact_object = ledger.artifact(reference.artifact_id)?;
        if artifact_object.kind != ArtifactKind::SecurityModule
            || artifact_object.format != ArtifactFormat::TxPlaneArtifactV1
        {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "security activation resolves to the wrong artifact kind or format",
            ));
        }
        let metadata =
            artifact::validate_module_artifact(&artifact_object.content).map_err(|error| {
                ChainError::new(
                    ErrorCode::InvalidAbi,
                    format!("security module artifact is invalid: {error:?}"),
                )
            })?;
        if metadata.module_kind != kernel_module::KERNEL_MODULE_KIND_SECURITY
            || modules
                .insert(
                    metadata.module_id,
                    ActiveEntrySecurityModule {
                        contract_selectable: activation.is_contract_selectable(),
                        hook_mask: metadata.security_hook_mask,
                        builtin_config_bounds: None,
                    },
                )
                .is_some()
        {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "security module IDs are not unique and well typed",
            ));
        }
    }
    let builtins = header
        .security_builtins(&snapshot.encoded, snapshot.block_height)
        .map_err(|e| {
            ChainError::new(
                ErrorCode::InvalidAbi,
                format!("invalid builtin config: {e:?}"),
            )
        })?
        .collect::<Vec<_>>();
    if !builtins.is_empty() {
        let kernel = ledger.artifact(replay.kernel_release_ref().artifact_id)?;
        let exports = crate::vm::load_builtin_security_exports(&kernel.content)
            .map_err(|e| ChainError::new(ErrorCode::InvalidAbi, e))?;
        for builtin in builtins {
            let activation = builtin.activation;
            let export = exports
                .exports
                .iter()
                .find(|e| e.module_id == activation.module_id)
                .ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidAbi,
                        "builtin absent from selected KernelRelease",
                    )
                })?;
            if activation.rule_contract_version != export.rule_contract_version
                || activation.contract_selectable > export.contract_selectable
                || modules
                    .insert(
                        activation.module_id,
                        ActiveEntrySecurityModule {
                            contract_selectable: activation.contract_selectable == 1,
                            hook_mask: export.hook_mask,
                            builtin_config_bounds: Some((
                                export.config_min_bytes,
                                export.config_max_bytes,
                            )),
                        },
                    )
                    .is_some()
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidAbi,
                    "invalid or duplicate builtin activation",
                ));
            }
        }
    }
    Ok(modules)
}

/// Publish root primaries/CALL targets and the dense prefix through each imported
/// member's last needed entry, preserving contract identities and call edges.
/// Validate all exports before projection;
/// unused security bindings retain their original Kernel admission path.
#[inline(never)]
pub(super) fn build_transaction_entry_metadata(
    root_artifact_id: u64,
    manifests: &[ContractManifest],
    records: &mut Vec<EntryRuntimeRecord>,
    active_modules: &BTreeMap<u32, ActiveEntrySecurityModule>,
    call_bindings: &[crate::abi::CallBindingImport],
) -> Result<Vec<u8>, ChainError> {
    let entries = prepare_entry_metadata(manifests, records, active_modules)?;
    let complete = serialize_entry_metadata(records, &entries)?;
    if records.len() <= manifests.len() {
        return Ok(complete);
    }
    let mut needed = BTreeSet::new();
    for manifest in manifests {
        needed.insert((manifest.contract_artifact_id, manifest.entry_abi.entry_id));
    }
    for binding in call_bindings {
        let Some(target) = manifests.get(binding.target_contract_handle as usize) else {
            return Ok(complete);
        };
        needed.insert((target.contract_artifact_id, binding.target_entry_id));
    }
    // Missing primaries/targets retain the complete input and its existing
    // rejection path. No target is silently dropped to fit a capacity.
    if needed.iter().any(|key| {
        !records
            .iter()
            .any(|record| (record.contract_artifact_id, record.entry_id) == *key)
    }) {
        return Ok(complete);
    }
    // Imported image entry dispatch is indexed by EntryID. Its published ABI
    // rows must therefore retain the complete prefix through the last target.
    // Root dispatch already resolves actual IDs and keeps its sparse fast path.
    for manifest in manifests {
        let artifact_id = manifest.contract_artifact_id;
        if artifact_id == root_artifact_id {
            continue;
        }
        let Some(&(_, last_needed)) = needed
            .range((artifact_id, 0)..=(artifact_id, u32::MAX))
            .next_back()
        else {
            continue;
        };
        let mut next_id = 0;
        for record in records.iter().filter(|record| {
            record.contract_artifact_id == artifact_id && record.entry_id <= last_needed
        }) {
            if record.entry_id != next_id {
                // Preserve malformed original directories for the existing
                // consumer rejection; never manufacture missing ABI rows.
                return Ok(complete);
            }
            needed.insert((artifact_id, record.entry_id));
            next_id += 1;
        }
        if next_id.checked_sub(1) != Some(last_needed) {
            return Ok(complete);
        }
    }
    if needed.len() == records.len() {
        return Ok(complete);
    }
    if manifests.iter().any(|manifest| {
        manifest.prelink_entry_signatures.iter().any(|entry| {
            !needed.contains(&(manifest.contract_artifact_id, entry.entry_id))
                && !entry.security_bindings.is_empty()
        })
    }) {
        return Ok(complete);
    }
    let mut selected = Vec::with_capacity(needed.len());
    for record in records
        .iter()
        .filter(|record| needed.contains(&(record.contract_artifact_id, record.entry_id)))
    {
        let mut record = record.clone();
        record.entry_abi_table_handle = host_handle(HOST_ENTRY_ABI_BASE, selected.len() as u32)?;
        selected.push(record);
    }
    // Reuse admitted transaction-local parts: do not resolve configs, derive
    // access plans or encode maximum-sized ABI arrays a second time.
    let selected_entries = records
        .iter()
        .zip(entries)
        .filter_map(|(record, entry)| {
            needed
                .contains(&(record.contract_artifact_id, record.entry_id))
                .then_some(entry)
        })
        .collect::<Vec<_>>();
    let projected = serialize_entry_metadata(&selected, &selected_entries)?;
    *records = selected;
    Ok(projected)
}

// Full-bundle reference for projection/admission tests; production uses
// build_transaction_entry_metadata and never needs this wrapper.
#[cfg(test)]
pub(super) fn build_entry_metadata_bundle(
    manifests: &[ContractManifest],
    records: &[EntryRuntimeRecord],
    active_modules: &BTreeMap<u32, ActiveEntrySecurityModule>,
) -> Result<Vec<u8>, ChainError> {
    let entries = prepare_entry_metadata(manifests, records, active_modules)?;
    serialize_entry_metadata(records, &entries)
}

struct EntryParts {
    external_entry_offset: u32,
    visibility: u32,
    callers: Vec<u32>,
    bindings: Vec<EntrySecurityBinding>,
    abi: Vec<u8>,
    access: Vec<u8>,
}

#[inline(never)]
fn prepare_entry_metadata(
    manifests: &[ContractManifest],
    records: &[EntryRuntimeRecord],
    active_modules: &BTreeMap<u32, ActiveEntrySecurityModule>,
) -> Result<Vec<EntryParts>, ChainError> {
    use txplane_abi::suite::stable_v1::hook::{
        ENTRY_VISIBILITY_CALLER_SET, ENTRY_VISIBILITY_PUBLIC, ENTRY_VISIBILITY_ROOT_ONLY,
    };

    let overflow = || {
        ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            "entry metadata overflows the wire",
        )
    };
    if manifests.is_empty() || records.is_empty() {
        return Err(ChainError::new(
            ErrorCode::InvalidManifest,
            "entry metadata must cover every contract import",
        ));
    }
    if records.len() > txplane_abi::suite::stable_v1::entry_abi::ENTRY_METADATA_MAX_ENTRIES {
        return Err(ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            "entry metadata exceeds the table capacity",
        ));
    }
    let contract_handles = manifests
        .iter()
        .enumerate()
        .map(|(index, manifest)| {
            u32::try_from(index)
                .map(|handle| (manifest.contract_artifact_id, handle))
                .map_err(|_| overflow())
        })
        .collect::<Result<BTreeMap<_, _>, _>>()?;

    let mut entries = Vec::with_capacity(records.len());
    for record in records {
        let contract_handle = contract_handles
            .get(&record.contract_artifact_id)
            .copied()
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidManifest,
                    "entry metadata references an unknown contract",
                )
            })?;
        let manifest = &manifests[contract_handle as usize];
        let signature = manifest
            .prelink_entry_signatures
            .iter()
            .find(|signature| signature.entry_id == record.entry_id);
        let (external_entry_offset, visibility, callers, bindings) = if let Some(signature) =
            signature
        {
            let visibility = match signature.visibility {
                EntryVisibility::Public => ENTRY_VISIBILITY_PUBLIC,
                EntryVisibility::RootOnly => ENTRY_VISIBILITY_ROOT_ONLY,
                EntryVisibility::CallerSet => ENTRY_VISIBILITY_CALLER_SET,
            };
            let mut callers = signature
                .caller_contract_artifact_ids
                .iter()
                .map(|artifact_id| {
                    contract_handles.get(artifact_id).copied().ok_or_else(|| {
                        ChainError::new(
                            ErrorCode::InvalidManifest,
                            "CALLER_SET contract is outside the transaction closure",
                        )
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            callers.sort_unstable();
            if callers.windows(2).any(|pair| pair[0] == pair[1])
                || matches!(signature.visibility, EntryVisibility::CallerSet) != !callers.is_empty()
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "entry visibility and caller handles are not canonical",
                ));
            }
            if signature
                .security_bindings
                .windows(2)
                .any(|pair| pair[0].binding_id >= pair[1].binding_id)
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "entry security bindings must be strictly ordered",
                ));
            }
            for binding in &signature.security_bindings {
                let module = active_modules.get(&binding.module_id).ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidManifest,
                        "entry security binding names a module outside the frozen profile",
                    )
                })?;
                if !module.contract_selectable || binding.hook_mask & !module.hook_mask != 0 {
                    return Err(ChainError::new(
                        ErrorCode::InvalidManifest,
                        "entry security binding is not allowed by the frozen module descriptor",
                    ));
                }
            }
            (
                signature.external_entry_offset,
                visibility,
                callers,
                signature
                    .security_bindings
                    .iter()
                    .map(|binding| {
                        let mut resolved = binding.clone();
                        // Resolve configuration, not facts. The sealed template is
                        // derived from the same directories the Kernel will read.
                        resolved.config =
                            txplane_artifact::config_refs::resolve(&binding.config, |id, kind| {
                                match kind {
                                    txplane_artifact::config_refs::IdentityKind::ContractHandle => {
                                        contract_handles.get(&id).copied()
                                    }
                                    txplane_artifact::config_refs::IdentityKind::DomainId => {
                                        records
                                            .iter()
                                            .find(|r| r.contract_artifact_id == id)
                                            .map(|r| r.domain_id)
                                    }
                                }
                            })
                            .map_err(|e| ChainError::new(ErrorCode::InvalidManifest, e))?;
                        if let Some((min, max)) = active_modules
                            .get(&binding.module_id)
                            .and_then(|m| m.builtin_config_bounds)
                        {
                            if resolved.config.len() < min as usize
                                || resolved.config.len() > max as usize
                            {
                                return Err(ChainError::new(
                                    ErrorCode::InvalidManifest,
                                    "entry builtin config violates KernelRelease schema bounds",
                                ));
                            }
                        }
                        Ok(resolved)
                    })
                    .collect::<Result<Vec<_>, ChainError>>()?,
            )
        } else {
            (0, ENTRY_VISIBILITY_PUBLIC, Vec::new(), Vec::new())
        };
        let abi_bytes = suite4_entry_abi_bytes(contract_handle, manifest, record.entry_id)?;
        let view = txplane_abi::suite::stable_v1::entry_abi::EntryAbiWireView::parse(&abi_bytes)
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidAbi,
                    "entry metadata access plan derivation failed",
                )
            })?;
        let mut access = vec![0u8; view.compact_plan_len()];
        view.write_compact_plan(|offset, bytes| {
            access[offset..offset + bytes.len()].copy_from_slice(bytes)
        });
        entries.push(EntryParts {
            external_entry_offset,
            visibility,
            callers,
            bindings,
            abi: abi_bytes,
            access,
        });
    }

    Ok(entries)
}

#[inline(never)]
fn serialize_entry_metadata(
    records: &[EntryRuntimeRecord],
    entries: &[EntryParts],
) -> Result<Vec<u8>, ChainError> {
    use txplane_abi::suite::stable_v1::hook::{
        EntryMetadataBundleHeaderV1, EntryMetadataRecordV1, EntrySecurityBindingImportV1,
    };
    let overflow = || {
        ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            "entry metadata overflows the wire",
        )
    };
    let align4 = |value: u32| value.checked_add(3).map(|aligned| aligned & !3);
    let entry_count = u32::try_from(entries.len()).map_err(|_| overflow())?;
    let binding_count = entries.iter().try_fold(0u32, |count, entry| {
        count
            .checked_add(u32::try_from(entry.bindings.len()).map_err(|_| overflow())?)
            .ok_or_else(overflow)
    })?;
    let caller_count = entries.iter().try_fold(0u32, |count, entry| {
        count
            .checked_add(u32::try_from(entry.callers.len()).map_err(|_| overflow())?)
            .ok_or_else(overflow)
    })?;
    use txplane_abi::suite::stable_v1::resource_budget::{
        ENTRY_METADATA_BYTES, ENTRY_SECURITY_BINDINGS, EXTERNAL_ENTRIES,
    };
    if entry_count > EXTERNAL_ENTRIES
        || binding_count > ENTRY_SECURITY_BINDINGS
        || records.len() != entries.len()
    {
        return Err(ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            "entry metadata row budget exceeded",
        ));
    }
    let entry_records_offset = EntryMetadataBundleHeaderV1::BYTE_LEN as u32;
    let records_end = entry_records_offset
        .checked_add(
            entry_count
                .checked_mul(EntryMetadataRecordV1::BYTE_LEN as u32)
                .ok_or_else(overflow)?,
        )
        .ok_or_else(overflow)?;
    let bindings_offset = (binding_count != 0).then_some(records_end).unwrap_or(0);
    let bindings_end = records_end
        .checked_add(
            binding_count
                .checked_mul(EntrySecurityBindingImportV1::BYTE_LEN as u32)
                .ok_or_else(overflow)?,
        )
        .ok_or_else(overflow)?;
    let caller_handles_offset = (caller_count != 0).then_some(bindings_end).unwrap_or(0);
    let mut cursor = bindings_end
        .checked_add(caller_count.checked_mul(4).ok_or_else(overflow)?)
        .ok_or_else(overflow)?;

    if cursor > ENTRY_METADATA_BYTES {
        return Err(overflow());
    }
    let mut abi_offsets = Vec::with_capacity(entries.len());
    for entry in entries {
        cursor = align4(cursor).ok_or_else(overflow)?;
        abi_offsets.push(cursor);
        cursor = cursor
            .checked_add(u32::try_from(entry.abi.len()).map_err(|_| overflow())?)
            .ok_or_else(overflow)?;
    }
    let mut access_offsets = Vec::with_capacity(entries.len());
    for entry in entries {
        cursor = align4(cursor).ok_or_else(overflow)?;
        access_offsets.push(cursor);
        cursor = cursor
            .checked_add(u32::try_from(entry.access.len()).map_err(|_| overflow())?)
            .ok_or_else(overflow)?;
    }
    let flat_bindings = entries
        .iter()
        .flat_map(|entry| entry.bindings.iter())
        .collect::<Vec<_>>();
    let mut config_ranges = Vec::with_capacity(flat_bindings.len());
    for binding in &flat_bindings {
        if binding.config.is_empty() {
            config_ranges.push((0, 0));
        } else {
            cursor = align4(cursor).ok_or_else(overflow)?;
            let length = u32::try_from(binding.config.len()).map_err(|_| overflow())?;
            config_ranges.push((cursor, length));
            cursor = cursor.checked_add(length).ok_or_else(overflow)?;
        }
    }
    if cursor > ENTRY_METADATA_BYTES {
        return Err(ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            "entry metadata byte budget exceeded",
        ));
    }
    let total_size = cursor;
    let total_size_usize = usize::try_from(total_size).map_err(|_| overflow())?;
    let mut bytes = vec![0; total_size_usize];
    let header = EntryMetadataBundleHeaderV1 {
        header_size: EntryMetadataBundleHeaderV1::BYTE_LEN as u32,
        total_size,
        entry_records_offset,
        entry_record_count: entry_count,
        bindings_offset,
        binding_count,
        caller_handles_offset,
        caller_handle_count: caller_count,
    };
    bytes[..EntryMetadataBundleHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());

    let mut binding_first = 0u32;
    let mut caller_first = 0u32;
    let mut flat_binding_index = 0usize;
    let mut flat_caller_index = 0usize;
    for (index, (record, entry)) in records.iter().zip(entries).enumerate() {
        let entry_binding_count = u32::try_from(entry.bindings.len()).map_err(|_| overflow())?;
        let entry_caller_count = u32::try_from(entry.callers.len()).map_err(|_| overflow())?;
        let wire = EntryMetadataRecordV1 {
            entry_id: record.entry_id,
            external_entry_offset: entry.external_entry_offset,
            visibility: entry.visibility,
            caller_first: if entry_caller_count == 0 {
                0
            } else {
                caller_first
            },
            caller_count: entry_caller_count,
            entry_abi_offset: abi_offsets[index],
            entry_abi_length: u32::try_from(entry.abi.len()).map_err(|_| overflow())?,
            access_plan_offset: access_offsets[index],
            access_plan_length: u32::try_from(entry.access.len()).map_err(|_| overflow())?,
            binding_first,
            binding_count: entry_binding_count,
            reserved: 0,
        };
        let start = EntryMetadataBundleHeaderV1::BYTE_LEN + index * EntryMetadataRecordV1::BYTE_LEN;
        bytes[start..start + EntryMetadataRecordV1::BYTE_LEN].copy_from_slice(&wire.to_le_bytes());
        for binding in &entry.bindings {
            let (config_offset, config_length) = config_ranges[flat_binding_index];
            let wire = EntrySecurityBindingImportV1 {
                binding_id: binding.binding_id,
                module_id: binding.module_id,
                hook_mask: binding.hook_mask,
                config_offset,
                config_length,
                reserved: 0,
            };
            let start = bindings_offset as usize
                + flat_binding_index * EntrySecurityBindingImportV1::BYTE_LEN;
            bytes[start..start + EntrySecurityBindingImportV1::BYTE_LEN]
                .copy_from_slice(&wire.to_le_bytes());
            if config_length != 0 {
                let start = config_offset as usize;
                bytes[start..start + binding.config.len()].copy_from_slice(&binding.config);
            }
            flat_binding_index += 1;
        }
        for caller in &entry.callers {
            let start = caller_handles_offset as usize + flat_caller_index * 4;
            bytes[start..start + 4].copy_from_slice(&caller.to_le_bytes());
            flat_caller_index += 1;
        }
        let abi_start = abi_offsets[index] as usize;
        bytes[abi_start..abi_start + entry.abi.len()].copy_from_slice(&entry.abi);
        let access_start = access_offsets[index] as usize;
        bytes[access_start..access_start + entry.access.len()].copy_from_slice(&entry.access);
        binding_first = binding_first
            .checked_add(entry_binding_count)
            .ok_or_else(overflow)?;
        caller_first = caller_first
            .checked_add(entry_caller_count)
            .ok_or_else(overflow)?;
    }
    txplane_abi::suite::stable_v1::entry_abi::validate_entry_metadata_bundle_v2(&bytes).map_err(
        |error| {
            ChainError::new(
                ErrorCode::InvalidManifest,
                format!("entry metadata bundle is not canonical: {error:?}"),
            )
        },
    )?;
    Ok(bytes)
}

pub(super) fn build_call_binding_imports(
    manifests: &[ContractManifest],
    ledger: &MemoryLedger,
) -> Result<Vec<crate::abi::CallBindingImport>, ChainError> {
    let handles = manifests
        .iter()
        .enumerate()
        .map(|(index, manifest)| {
            u32::try_from(index)
                .map(|handle| (manifest.contract_artifact_id, handle))
                .map_err(|_| {
                    ChainError::new(
                        ErrorCode::ResourceLimitExceeded,
                        "too many contract handles for call bindings",
                    )
                })
        })
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    let mut bindings = Vec::new();
    for (caller_index, manifest) in manifests.iter().enumerate() {
        let caller_contract_handle = u32::try_from(caller_index).map_err(|_| {
            ChainError::new(
                ErrorCode::ResourceLimitExceeded,
                "caller contract handle does not fit u32",
            )
        })?;
        let (caller_domain, _) =
            ledger.domain_binding_for_contract(manifest.contract_artifact_id)?;
        for (expected, import) in manifest.call_imports.iter().enumerate() {
            if import.import_id != expected as u32 {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "contract CallImportIDs must be dense from zero",
                ));
            }
            let target_contract_handle = handles
                .get(&import.target_contract_artifact_id)
                .copied()
                .ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidManifest,
                        "CallImport target is outside the transaction contract closure",
                    )
                })?;
            let target_manifest =
                manifests
                    .get(target_contract_handle as usize)
                    .ok_or_else(|| {
                        ChainError::new(
                            ErrorCode::InvalidManifest,
                            "CallImport target handle is outside the manifest table",
                        )
                    })?;
            let (target_domain, _) =
                ledger.domain_binding_for_contract(import.target_contract_artifact_id)?;
            if caller_domain.id == target_domain.id {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "CallImport must cross a protection domain; same-domain calls use GroupImport",
                ));
            }
            let target_signature = target_manifest
                .prelink_entry_signatures
                .iter()
                .find(|entry| entry.entry_id == import.target_entry_id);
            let target_entry_exists = target_signature.is_some()
                || (!matches!(target_manifest.entry_abi.loader, EntryLoader::NotCallable)
                    && target_manifest.entry_abi.entry_id == import.target_entry_id);
            if !target_entry_exists {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "CallImport target EntryID is not declared by the target contract",
                ));
            }
            // Visibility is immutable target metadata, but the caller identity
            // is derived by the Kernel from the live trap PC. Keep the binding
            // resolvable here and let the Kernel enforce PUBLIC/ROOT_ONLY/
            // CALLER_SET immediately before candidate-frame publication.
            let _ = target_signature;
            bindings.push(crate::abi::CallBindingImport {
                caller_contract_handle,
                call_import_id: import.import_id,
                target_contract_handle,
                target_entry_id: import.target_entry_id,
            });
        }
    }
    Ok(bindings)
}

pub(super) fn build_object_imports(
    objects: &[ObjectSnapshot],
    ledger: &MemoryLedger,
) -> Result<Vec<ObjectImport>, ChainError> {
    objects
        .iter()
        .enumerate()
        .map(|(index, object)| {
            let handle = u32::try_from(index).map_err(|_| {
                ChainError::new(ErrorCode::ResourceLimitExceeded, "too many object imports")
            })?;
            Ok(ObjectImport {
                host_object_handle: host_handle(HOST_OBJECT_BASE, handle)?,
                ledger_object_id: object.id,
                input_version: object.version,
                // No span yet. A span names canonical pages, and those are built after
                // the package is assembled; the caller reports each one back through
                // `LedgerHcallRuntime::bind_object_span`, which rewrites this field.
                // Handing out a made-up integer here produced a handle that pointed at
                // nothing while looking exactly like one that did.
                page_span_handle: 0,
                object_type_id: ledger.object_type_id(object.id)?,
                object_layout_ref: ledger.object_layout_ref(object.id)?,
                logical_length: u32::try_from(object.data.len()).map_err(|_| {
                    ChainError::new(ErrorCode::ResourceLimitExceeded, "object is too large")
                })?,
            })
        })
        .collect()
}

pub(super) fn build_bound_state_access(
    manifests: &[ContractManifest],
    objects: &[ObjectSnapshot],
    contract_imports: &[ContractImport],
    ledger: &MemoryLedger,
) -> Result<Vec<BoundStateAccess>, ChainError> {
    let mut records = Vec::new();
    let mut visited_domains = BTreeSet::new();
    for manifest in manifests {
        let (domain, _) = ledger.domain_binding_for_contract(manifest.contract_artifact_id)?;
        if !visited_domains.insert(domain.id) {
            continue;
        }
        for (source_contract, binding) in
            ledger.domain_bound_objects(manifest.contract_artifact_id)?
        {
            let contract_index = manifests
                .binary_search_by_key(&source_contract, |item| item.contract_artifact_id)
                .map_err(|_| {
                    ChainError::new(ErrorCode::InvalidManifest, "domain member was not imported")
                })?;
            let object_index = objects
                .binary_search_by_key(&binding.object_id, |item| item.id)
                .map_err(|_| {
                    ChainError::new(ErrorCode::ObjectNotFound, "bound object was not imported")
                })?;
            records.push(BoundStateAccess {
                object_import_ref: u32::try_from(object_index).map_err(|_| {
                    ChainError::new(ErrorCode::ResourceLimitExceeded, "too many object imports")
                })?,
                contract_handle: u32::try_from(contract_index).map_err(|_| {
                    ChainError::new(
                        ErrorCode::ResourceLimitExceeded,
                        "too many contract imports",
                    )
                })?,
                bound_state_key: binding.bound_state_key,
                rights: rights(binding.access_mode),
            });
        }
    }
    records.sort_by_key(|record| {
        (
            contract_imports
                .get(record.contract_handle as usize)
                .map(|import| import.domain_id)
                .unwrap_or(u32::MAX),
            record.bound_state_key,
        )
    });
    Ok(records)
}

/// Only the selected root's required DOMAIN_BOUND inputs must be occupied.
/// Unused declared slots may stay empty; a dependency may receive its binding
/// later through CREATE/linear transfer before Kernel performs that call.
pub(super) fn validate_root_bound_access(
    plan: &EntryAbiAccessPlan,
    root_domain: u32,
    contracts: &[ContractImport],
    accesses: &[BoundStateAccess],
) -> Result<(), ChainError> {
    for binding in plan
        .object_bindings
        .iter()
        .take(plan.argument_object_paths.len())
    {
        if binding.source == ObjectSource::DomainBound
            && !accesses.iter().any(|access| {
                access.bound_state_key == binding.bound_state_key
                    && contracts
                        .get(access.contract_handle as usize)
                        .is_some_and(|contract| contract.domain_id == root_domain)
            })
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "selected root entry requires an occupied domain-bound state slot",
            ));
        }
    }
    Ok(())
}

pub(super) fn build_root_argument_access(
    declared: &[ObjectInput],
    objects: &[ObjectSnapshot],
    entry_manifest: &ContractManifest,
    suite4: bool,
) -> Result<Vec<RootArgumentAccess>, ChainError> {
    let paths = &entry_manifest.entry_abi.access_plan.argument_object_paths;
    let bindings = &entry_manifest.entry_abi.access_plan.object_bindings;
    let sender_arguments = if bindings.is_empty() {
        paths
            .iter()
            .copied()
            .map(|path| (path, None))
            .collect::<Vec<_>>()
    } else {
        paths
            .iter()
            .copied()
            .zip(bindings.iter().copied())
            .filter_map(|(path, binding)| {
                (binding.source == crate::abi::ObjectSource::SenderProvided)
                    .then_some((path, Some(binding)))
            })
            .collect::<Vec<_>>()
    };
    if !paths.is_empty() && sender_arguments.len() != declared.len() {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "sender-provided root arguments do not match the entry access plan",
        ));
    }
    let mut seen = BTreeSet::new();
    let mut records = declared
        .iter()
        .enumerate()
        .map(|(index, input)| {
            let (value_path_id, binding) = sender_arguments
                .get(index)
                .copied()
                .map_or_else(
                    || {
                        Ok((
                            u32::try_from(index).map_err(|_| {
                                ChainError::new(
                                    ErrorCode::ResourceLimitExceeded,
                                    "too many object arguments",
                                )
                            })?,
                            None,
                        ))
                    },
                    Ok,
                )?;
            if !seen.insert(value_path_id) {
                return Err(ChainError::new(
                    ErrorCode::InvalidAbi,
                    "duplicate root argument value_path_id",
                ));
            }
            let granted_rights = match binding.map(|binding| binding.policy_id) {
                None => rights(input.access_mode),
                Some(txplane_abi::suite::stable_v1::entry_abi::OBJECT_POLICY_READ_ONLY) => {
                    ObjectRights::READ
                }
                Some(txplane_abi::suite::stable_v1::entry_abi::OBJECT_POLICY_READ_WRITE) => {
                    let requested = rights(input.access_mode);
                    ObjectRights(requested.0 & (ObjectRights::READ.0 | ObjectRights::WRITE.0))
                }
                Some(txplane_abi::suite::stable_v1::entry_abi::OBJECT_POLICY_LINEAR_TRANSFER) => {
                    let requested = rights(input.access_mode);
                    ObjectRights(
                        requested.0
                            & (ObjectRights::READ.0
                                | ObjectRights::WRITE.0
                                | ObjectRights::DELETE.0),
                    )
                }
                Some(policy_id) if suite4 && txplane_abi::suite::stable_v1::entry_abi::is_layout_object_policy(policy_id) => {
                    // Host authority is only an upper bound. The admitted genesis
                    // POLICY module decides the actual Grant inside the Kernel.
                    rights(input.access_mode)
                }
                Some(policy_id) => {
                    return Err(ChainError::new(
                        ErrorCode::InvalidAbi,
                        format!(
                            "root object policy {policy_id} cannot be executed by the current root import path"
                        ),
                    ));
                }
            };
            if !granted_rights.contains(ObjectRights::READ) {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "a sender-provided root object must request read access",
                ));
            }
            let object_index = objects
                .binary_search_by_key(&input.object_id, |item| item.id)
                .map_err(|_| {
                    ChainError::new(
                        ErrorCode::ObjectNotFound,
                        "argument object was not imported",
                    )
                })?;
            Ok(RootArgumentAccess {
                object_import_ref: u32::try_from(object_index).map_err(|_| {
                    ChainError::new(ErrorCode::ResourceLimitExceeded, "too many object imports")
                })?,
                value_path_id,
                rights: granted_rights,
            })
        })
        .collect::<Result<Vec<_>, ChainError>>()?;
    // The access plan is authored against the entry type tree, so its paths need
    // not follow the object-id order the transaction was normalised into. The
    // wire form is canonically ordered by value_path_id.
    records.sort_by_key(|record| record.value_path_id);
    Ok(records)
}

pub(super) fn merge_input(
    inputs: &mut BTreeMap<u64, ObjectInput>,
    candidate: ObjectInput,
) -> Result<(), ChainError> {
    if let Some(existing) = inputs.get(&candidate.object_id) {
        if existing != &candidate {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                format!("conflicting input for object {}", candidate.object_id),
            ));
        }
        return Ok(());
    }
    inputs.insert(candidate.object_id, candidate);
    Ok(())
}

pub(super) fn require_kind(
    artifact: &Artifact,
    expected: ArtifactKind,
    role: &str,
) -> Result<(), ChainError> {
    if artifact.kind != expected {
        return Err(ChainError::new(
            ErrorCode::InvalidTransaction,
            format!("{role} has the wrong artifact kind"),
        ));
    }
    Ok(())
}

pub(super) fn require_format(
    artifact: &Artifact,
    expected: ArtifactFormat,
    role: &str,
) -> Result<(), ChainError> {
    if artifact.format != expected {
        return Err(ChainError::new(
            ErrorCode::InvalidTransaction,
            format!("{role} has the wrong artifact format"),
        ));
    }
    Ok(())
}

pub(super) const HOST_CONTRACT_RECORD_BASE: u32 = 0x0100_0001;
pub(super) const HOST_DOMAIN_LOAD_BASE: u32 = 0x0200_0001;
pub(super) const HOST_ENTRY_ABI_BASE: u32 = 0x0300_0001;
pub(super) const HOST_OBJECT_BASE: u32 = 0x0400_0001;

pub(super) fn host_handle(base: u32, index: u32) -> Result<u32, ChainError> {
    let handle = base.checked_add(index).ok_or_else(|| {
        ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            "host handle space exhausted",
        )
    })?;
    if handle == 0 || handle > 0x7fff_ffff {
        return Err(ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            "host handle is outside the valid page-span range",
        ));
    }
    Ok(handle)
}

pub(super) fn project_event_materials(
    events: &[Vec<u8>],
    structured: &[EventMaterial],
    members: &[ContractManifest],
) -> Vec<EventMaterial> {
    if !structured.is_empty() {
        return structured.iter().map(|event| {
            let mut event = event.clone();
            event.emitter_artifact_id = members.get(event.emitter_contract_handle as usize)
                .map(|member| member.contract_artifact_id);
            event
        }).collect();
    }
    events
        .iter()
        .enumerate()
        .map(|(index, payload)| EventMaterial {
            emitter_artifact_id: None,
            source_frame_id: 0,
            emitter_contract_handle: 0,
            event_type: u32::try_from(index).unwrap_or(u32::MAX),
            topics: Vec::new(),
            payload: payload.clone(),
        })
        .collect()
}

pub(super) fn classify_failure(code: ErrorCode, vm_kind: VmKind) -> FailureMaterial {
    let kind = if vm_kind == VmKind::TxPlaneRv32 {
        FailureKind::UserTrap
    } else {
        FailureKind::SemanticError
    };
    FailureMaterial {
        kind,
        error_code: u32::from(code as u16),
        source_frame_id: u32::MAX,
        source_contract_handle: u32::MAX,
        message: Vec::new(),
    }
}

pub(super) fn validate_root_projections(
    package: &ExecutionPackage,
    result: &crate::abi::ExecutionResult,
) -> Result<(), ChainError> {
    // `build_package` refuses a transaction whose entry contract has no
    // manifest, so a missing plan here means the package was assembled outside
    // that path. Passing the projections through unchecked would let a guest
    // return arbitrary object positions, so treat it as an invalid effect.
    let Some(paths) = package
        .contract_manifests
        .iter()
        .find(|manifest| manifest.contract_artifact_id == package.entry_artifact.id)
        .map(|manifest| &manifest.entry_abi.access_plan.return_object_paths)
    else {
        return Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "entry contract has no manifest to validate root projections against",
        ));
    };
    // A return plan with no object positions still constrains the result: the
    // guest may not project anything at all.
    if result.root_object_projections.len() != paths.len() {
        return Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "root object projections do not match the return access plan",
        ));
    }
    let mut declared = paths.clone();
    declared.sort_unstable();
    let mut projected: Vec<u32> = result
        .root_object_projections
        .iter()
        .map(|projection| projection.value_path_id)
        .collect();
    projected.sort_unstable();
    if projected != declared {
        return Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "root object projection is not the declared return position",
        ));
    }
    for projection in &result.root_object_projections {
        // Object creation is not reachable yet, so every projected object must
        // be an import; `ObjectID` is the dense index into `ObjectImports`.
        let import = usize::try_from(projection.object_id)
            .ok()
            .and_then(|index| package.object_imports.get(index))
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidEffect,
                    "root object projection does not identify an imported object",
                )
            })?;
        let end = projection
            .range_offset
            .checked_add(projection.range_length)
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidEffect,
                    "root object projection range wraps around",
                )
            })?;
        if end > import.logical_length {
            return Err(ChainError::new(
                ErrorCode::InvalidEffect,
                "root object projection range exceeds the object logical length",
            ));
        }
    }
    Ok(())
}

/// The artifact container each VM kind loads a contract from.
const fn entry_format(vm_kind: VmKind) -> ArtifactFormat {
    match vm_kind {
        VmKind::FakeTest | VmKind::Riscv32VmPool => ArtifactFormat::FakeBytesV1,
        VmKind::TxPlaneRv32 => ArtifactFormat::TxPlaneDomainImageV1,
        VmKind::Riscv32Vm
        | VmKind::Riscv32VmPrelink
        | VmKind::Riscv32VmPrelinkMiniKernel => ArtifactFormat::RiscvElf32Le,
    }
}

/// The untrusted container accepted by deployment. TxPlane RV32 converts this ELF to
/// [`ArtifactFormat::TxPlaneDomainImageV1`] before publishing anything to the ledger.
const fn deployment_format(vm_kind: VmKind) -> ArtifactFormat {
    match vm_kind {
        VmKind::TxPlaneRv32 => ArtifactFormat::RiscvElf32Le,
        _ => entry_format(vm_kind),
    }
}

pub(crate) fn normalize_deployed_contract(
    vm_kind: VmKind,
    code: &[u8],
    resources: riscv32_vm::core::ResourceRequestV1,
) -> Result<(ArtifactFormat, Vec<u8>), ChainError> {
    if vm_kind != VmKind::TxPlaneRv32 {
        return Ok((deployment_format(vm_kind), code.to_vec()));
    }
    let elf = riscv32_vm::core::elf_loader::ElfParser::parse_data(code).map_err(|error| {
        ChainError::new(
            ErrorCode::DeploymentVerificationFailed,
            format!("TxPlane RV32 ELF parsing failed: {error}"),
        )
    })?;
    let image = riscv32_vm::core::verify_deployment(
        &elf,
        resources,
        &riscv32_vm::core::DeploymentPolicyV1::default(),
        txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1.slot_span,
        txplane_abi::suite::stable_v1::layout::TXPLANE_SLOT_IMAGE_OFFSET,
    )
    .map_err(|error| {
        ChainError::new(
            ErrorCode::DeploymentVerificationFailed,
            format!("TxPlane DomainImage normalization failed: {error:?}"),
        )
    })?;
    Ok((ArtifactFormat::TxPlaneDomainImageV1, image.bytes.to_vec()))
}

pub(super) fn suite4_snapshot_artifact_ids(
    snapshot: &crate::abi::KernelConfigSnapshot,
) -> Result<Vec<ArtifactId>, ChainError> {
    use txplane_abi::suite::stable_v1::kernel_config;

    let header = kernel_config::KernelDomainConfigV2::decode_and_validate(&snapshot.encoded)
        .map_err(|error| {
            ChainError::new(
                ErrorCode::InvalidAbi,
                format!("invalid frozen kernel config: {error:?}"),
            )
        })?;
    let mut ids = BTreeSet::new();
    ids.insert(header.base_kernel_release_ref.artifact_id);
    for index in 0..header.policy_modules.count {
        let row =
            kernel_config::policy_module_at(&snapshot.encoded, header, index).ok_or_else(|| {
                ChainError::new(ErrorCode::InvalidAbi, "invalid policy module table")
            })?;
        ids.insert(row.module_ref.artifact_id);
    }
    for index in 0..header.function_modules.count {
        let row = kernel_config::function_module_at(&snapshot.encoded, header, index).ok_or_else(
            || {
                ChainError::new(
                    ErrorCode::InvalidAbi,
                    "invalid function module table",
                )
            },
        )?;
        ids.insert(row.module_ref.artifact_id);
    }
    for index in 0..header.security_modules.count {
        let row = kernel_config::security_module_at(&snapshot.encoded, header, index).ok_or_else(
            || {
                ChainError::new(
                    ErrorCode::InvalidAbi,
                    "invalid security module table",
                )
            },
        )?;
        ids.insert(row.module_ref.artifact_id);
    }
    for index in 0..header.scheduled_updates.count {
        let row = kernel_config::scheduled_update_at(&snapshot.encoded, header, index).ok_or_else(
            || ChainError::new(ErrorCode::InvalidAbi, "invalid schedule table"),
        )?;
        if row.kernel_release_ref.is_valid() {
            ids.insert(row.kernel_release_ref.artifact_id);
        }
    }
    if ids.remove(&0) {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "frozen config contains an invalid artifact reference",
        ));
    }
    Ok(ids.into_iter().collect())
}

pub(super) fn suite4_active_kernel_artifact(
    snapshot: &crate::abi::KernelConfigSnapshot,
    ledger: &MemoryLedger,
) -> Result<Artifact, ChainError> {
    use txplane_abi::suite::stable_v1::kernel_config::{
        self, ReplayTableCountsV1, replay_scheduled_updates,
    };

    let header = kernel_config::KernelDomainConfigV2::decode_and_validate(&snapshot.encoded)
        .map_err(|error| {
            ChainError::new(
                ErrorCode::InvalidAbi,
                format!("invalid frozen kernel config: {error:?}"),
            )
        })?;
    let updates = (0..header.scheduled_updates.count)
        .map(|index| {
            kernel_config::scheduled_update_at(&snapshot.encoded, header, index).ok_or_else(|| {
                ChainError::new(ErrorCode::InvalidAbi, "invalid schedule table")
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let replay = replay_scheduled_updates(
        &updates,
        snapshot.block_height,
        header.base_kernel_release_ref,
        ReplayTableCountsV1::from_config(&header),
    )
    .map_err(|error| {
        ChainError::new(
            ErrorCode::InvalidAbi,
            format!("cannot replay frozen kernel config: {error:?}"),
        )
    })?;
    ledger
        .suite4_kernel_release(replay.kernel_release_ref)
        .map(|(artifact, _)| artifact.clone())
}

/// Rejects code that obviously cannot be loaded, before it reaches the ledger.
///
/// This is a container check, not a verification pass: it catches a truncated upload or
/// the wrong file entirely, so that a deploy fails at deploy time rather than surfacing
/// as a mysterious execution failure on the first call.
pub(super) fn validate_contract_code(
    format: ArtifactFormat,
    code: &[u8],
) -> Result<(), ChainError> {
    if code.is_empty() {
        return Err(ChainError::new(
            ErrorCode::InvalidTransaction,
            "deployed contract is empty",
        ));
    }
    let reject = |reason: &str| {
        Err(ChainError::new(
            ErrorCode::InvalidTransaction,
            format!("deployed contract is not {reason}"),
        ))
    };
    match format {
        ArtifactFormat::RiscvElf32Le => {
            // Class 1 is ELF32, data 1 is little-endian, and machine 0xF3 is RISC-V.
            if code.len() < 20 || code[0..4] != *b"\x7fELF" {
                return reject("an ELF image");
            }
            if code[4] != 1 || code[5] != 1 {
                return reject("a little-endian 32-bit ELF");
            }
            if u16::from_le_bytes([code[18], code[19]]) != 0xF3 {
                return reject("a RISC-V ELF");
            }
            Ok(())
        }
        ArtifactFormat::TxPlaneDomainImageV1 => {
            txplane_abi::suite::stable_v1::domain_image::validate_domain_image_integrity(code)
                .map(|_| ())
                .map_err(|error| {
                    ChainError::new(
                        ErrorCode::InvalidTransaction,
                        format!("deployed contract is not a canonical DomainImageV1: {error:?}"),
                    )
                })
        }
        ArtifactFormat::TxPlaneArtifactV1 => reject("a directly executable contract image"),
        // Normalized members need deployment verification of their source ELF;
        // public uploads cannot bypass it by supplying a self-sealed TXMI.
        ArtifactFormat::TxPlaneMemberImageV1 => {
            reject("an ELF upload with deployment verification")
        }
        ArtifactFormat::FakeBytesV1 => Ok(()),
    }
}

/// Both real backends execute RV32IM through the same interpreter, so they report the
/// same unit and their instruction counts can be compared directly.
const fn native_unit(vm_kind: VmKind) -> NativeUnit {
    match vm_kind {
        VmKind::FakeTest => NativeUnit::FakeStep,
        VmKind::Riscv32Vm
        | VmKind::Riscv32VmPool
        | VmKind::Riscv32VmPrelink
        | VmKind::Riscv32VmPrelinkMiniKernel => NativeUnit::Riscv32VmCycle,
        VmKind::TxPlaneRv32 => NativeUnit::RiscvInstruction,
    }
}

pub(super) fn select_transaction_entry(
    manifest: &mut ContractManifest,
    arguments: &[u8],
) -> Result<(), ChainError> {
    let Some((module, function)) = dynamic_entry_selector(arguments) else {
        return Ok(());
    };
    let selected = manifest
        .prelink_entry_signatures
        .iter()
        .find(|entry| entry.module == module && entry.function == function)
        .cloned()
        .ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidAbi,
                format!("prelink entry {module}::{function} is not declared in manifest"),
            )
        })?;
    manifest.entry_abi.entry_id = selected.entry_id;
    manifest.entry_abi.access_plan = selected.access_plan;
    manifest.entry_abi.loader = EntryLoader::PrelinkDynamic {
        symbol: format!("entry_{module}_{function}"),
        module: module.to_owned(),
        function: function.to_owned(),
    };
    Ok(())
}

pub(super) fn dynamic_entry_selector(arguments: &[u8]) -> Option<(&str, &str)> {
    let module_end = arguments.iter().position(|byte| *byte == 0)?;
    let after_module = arguments.get(module_end + 1..)?;
    let function_end = after_module.iter().position(|byte| *byte == 0)?;
    let module = std::str::from_utf8(arguments.get(..module_end)?).ok()?;
    let function = std::str::from_utf8(after_module.get(..function_end)?).ok()?;
    (!module.is_empty() && !function.is_empty()).then_some((module, function))
}

pub(super) fn validate_arguments(
    manifest: &ContractManifest,
    arguments: &[u8],
) -> Result<(), ChainError> {
    let len = u32::try_from(arguments.len())
        .map_err(|_| ChainError::new(ErrorCode::InvalidAbi, "argument length exceeds ABI range"))?;
    let valid = match manifest.entry_abi.argument_layout {
        ArgumentLayout::RawBytes { min_len, max_len } => (min_len..=max_len).contains(&len),
        ArgumentLayout::FixedBytes { len: expected } => len == expected,
    };
    if !valid {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "arguments do not match entry ABI",
        ));
    }
    Ok(())
}

/// A receipt for a refused transaction, carrying why it was refused.
///
/// This used to set `failure: None` and take only the error's code, which threw away
/// every diagnostic the refusal produced. Deployment verification showed the cost most
/// sharply — the verifier distinguishes bad ELF from a forbidden instruction from an
/// unauthorised CSR, and all of it collapsed into one opaque
/// `DeploymentVerificationFailed` — but the loss was general: every rejection path
/// funnels through here, and none of them could say anything.
///
/// A host-side rejection normally carries [`FailureKind::SemanticError`]. A VM execution
/// fault is the exception: it did not produce guest failure material, so manufacturing a
/// semantic failure would erase the VM's typed KernelFault/HostFault diagnostic. That
/// path keeps `failure = None`; the structured receipt status and trace remain authoritative.
///
/// The text goes to `trace`, not to `failure.message`. `ChainError::message` is
/// documented as diagnostic text that callers must not parse, and a receipt is precisely
/// where free text risks being compared across nodes; `error_code` is the structured
/// part a caller may branch on, and it stays in `failure`.
pub(super) fn rejected_receipt(
    transaction_id: TransactionId,
    error: &ChainError,
    effect_authority: EffectAuthority,
    native_unit: NativeUnit,
) -> TransactionReceipt {
    TransactionReceipt {
        transaction_id,
        status: ReceiptStatus::Rejected(error.code),
        effect_authority,
        changed_objects: Vec::new(),
        created_objects: Vec::new(),
        deleted_objects: Vec::new(),
        events: Vec::new(),
        event_materials: Vec::new(),
        failure: (error.code != ErrorCode::VmExecutionFailed).then_some(FailureMaterial {
            kind: FailureKind::SemanticError,
            error_code: u32::from(error.code as u16),
            source_frame_id: u32::MAX,
            source_contract_handle: u32::MAX,
            message: Vec::new(),
        }),
        fee_settlement: None,
        resource_usage: ResourceUsage {
            native_unit,
            ..ResourceUsage::default()
        },
        trace: if error.message.is_empty() {
            Vec::new()
        } else {
            vec![error.message.clone()]
        },
    }
}

pub(super) fn rejected_with_result(
    mut result: crate::abi::ExecutionResult,
    code: ErrorCode,
) -> TransactionReceipt {
    // A completed VM result is only a candidate until the ledger commits it.
    // Keep its bytes as diagnostics without exposing a successful root result
    // through the receipt's canonical result marker after a commit failure.
    for line in &mut result.trace {
        if let Some(value) = line.strip_prefix("txplane-suite4-result-v1;returned=") {
            *line = format!("txplane-suite4-staged-result-v1;returned={value}");
        }
    }
    TransactionReceipt {
        transaction_id: result.transaction_id,
        status: ReceiptStatus::Rejected(code),
        effect_authority: result.effect_authority,
        changed_objects: Vec::new(),
        created_objects: Vec::new(),
        deleted_objects: Vec::new(),
        // Guest events are committed effects; a failed ledger commit must not
        // expose them through the rejected receipt.
        events: Vec::new(),
        event_materials: Vec::new(),
        failure: None,
        fee_settlement: None,
        resource_usage: result.resource_usage,
        trace: result.trace,
    }
}

/// Read committed per-transaction object bodies and fee state for diagnostic replay.
/// This observer cannot create authority and is disabled in timing runs.
pub(super) fn receipt_effects(
    ledger: &MemoryLedger,
    receipt: &TransactionReceipt,
) -> serde_json::Value {
    let ids: BTreeSet<_> = receipt
        .changed_objects
        .iter()
        .chain(&receipt.created_objects)
        .chain(&receipt.deleted_objects)
        .copied()
        .collect();
    serde_json::json!({"objects":ids.into_iter().map(|id|{
        let object=ledger.object(id).ok().map(|o|serde_json::json!({"version":o.version,"owner":format!("{:?}",o.owner),"type":o.object_type_id,"data":hex_digest_bytes(&o.data)}));
        serde_json::json!({"id":id,"object":object})
    }).collect::<Vec<_>>(),"gas":receipt.fee_settlement.as_ref().and_then(|f|ledger.gas_object(f.gas_object_id).ok()).map(|g|serde_json::json!({"id":g.id,"version":g.version,"balance":g.balance,"owner":g.owner,"type":g.object_type_id}))})
}
fn hex_digest_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
