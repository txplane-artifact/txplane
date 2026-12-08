use crate::{
    abi::*,
    chain::ledger::*,
    error::{ChainError, ErrorCode},
    vm::VmFactory,
};
use chain_vm_api::CandidateActivation;
#[cfg(feature = "mmu-flow-profile")]
use riscv32_vm::core::mmu_flow_profile;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[cfg(test)]
use txplane_artifact::{ContractManifestV1 as BpaContractManifest, EntryV1 as BpaEntry};

#[cfg(feature = "foundation-e2e")]
use crate::vm::{TxPlaneRv32Observer, TxPlaneTestController};

use super::execution_core::*;
pub use super::execution_core::{EpochTransition, ExecutionCosts, RunnerConfig, bpa_artifact_ids};

pub struct TransactionRunner<F> {
    core: ExecutionCore<F>,
    pending_transactions: VecDeque<Transaction>,
    receipts: BTreeMap<TransactionId, TransactionReceipt>,
    seen_transactions: BTreeSet<TransactionId>,
}

impl<F: VmFactory> TransactionRunner<F> {
    /// Inspect the real invoke package and static capacities without submitting
    /// a transaction or creating a VM. This does not reserve gas, consume the
    /// transaction ID, or guarantee admission/execution. Immutable object backing
    /// may be memoized by the ordinary package builder.
    pub fn preflight_invoke(
        &self,
        transaction: &Transaction,
    ) -> Result<super::preflight::InvokePreflightReport, ChainError> {
        self.core.preflight_invoke(transaction)
    }

    /// Execute one invoke on an isolated ledger snapshot using a caller-supplied
    /// independent backend. Includes normal validation and fee/commit checks on
    /// the clone; never changes this runner's ledger, queue, receipts or ID set.
    /// Pending transactions are not applied. A successful simulation describes
    /// only this input/snapshot, not all branches or future admission.
    ///
    /// # Panics
    /// Panics if the private simulation queue loses its just-submitted transaction.
    pub fn simulate_invoke<G: VmFactory>(
        &self,
        transaction: &Transaction,
        simulation_factory: G,
    ) -> Result<super::preflight::InvokeSimulationReport, ChainError> {
        if self.seen_transactions.contains(&transaction.id) {
            return Err(ChainError::new(
                ErrorCode::DuplicateTransaction,
                format!("transaction {} was already submitted", transaction.id),
            ));
        }
        let mut simulation = TransactionRunner::new_with_runtime(
            simulation_factory,
            self.core.config,
            self.core.runtime_config.clone(),
        )?;
        simulation.core.runtime_suite_id = self.core.runtime_suite_id;
        simulation.restore(&self.snapshot())?;
        let static_report = simulation.preflight_invoke(transaction)?;
        simulation.core.capture_capacity = true;
        let receipt = if static_report.static_capacity_fits {
            simulation.submit_transaction(&encode_transaction(transaction)?)?;
            simulation.run_next().expect("one simulation was submitted")
        } else {
            simulation.core.rejection(
                transaction.id,
                &ChainError::new(
                    ErrorCode::ResourceLimitExceeded,
                    "static transaction capacity exceeded",
                ),
            )
        };
        Ok(super::preflight::InvokeSimulationReport {
            static_report,
            observed: simulation.core.capacity_observation.clone(),
            receipt,
            limitations: vec![
                "Only this input at the reported ledger snapshot; pending transactions are excluded.",
                "Guest terminal snapshots count allocated WriteEpoch rows and successful event appends before rollback, not rejected requests. Reusing provenance does not allocate another WriteEpoch row.",
                "OOG or execution without a valid terminal snapshot leaves consumption unknown. Legacy frame/grant snapshots may be partial; unavailable counters remain None.",
                "Receipt event materials describe retained effects separately from pre-rollback event consumption.",
                "Use an independent simulation backend; simulated state and fees are discarded.",
            ],
        })
    }

    pub fn receipt_effects(&self, receipt: &TransactionReceipt) -> serde_json::Value {
        super::execution_core::receipt_effects(&self.core.ledger, receipt)
    }
    pub fn last_vm_interval(&self) -> Option<(std::time::Instant, std::time::Instant)> {
        self.core.last_vm_interval
    }
    pub fn last_execution_costs(&self) -> ExecutionCosts {
        self.core.last_costs
    }
    pub fn warmup(&mut self, input: &[Vec<u8>]) -> Result<Vec<TransactionReceipt>, ChainError> {
        self.core.warmup(input)
    }
    pub(crate) fn runtime_suite_id(&self) -> u32 {
        self.core.runtime_suite_id
    }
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
        Ok(Self {
            core: ExecutionCore::new_with_runtime(vm_factory, config, runtime)?,
            pending_transactions: VecDeque::new(),
            receipts: BTreeMap::new(),
            seen_transactions: BTreeSet::new(),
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
        self.core
            .install_foundation_test_support(observer, controller)
    }

    /// Serial callback sampling may reuse successful immutable module admission
    /// proofs while every runner keeps its own ledger and deployment sequence.
    #[cfg(feature = "foundation-e2e")]
    pub fn install_shared_security_admission_cache(
        &mut self,
        cache: super::ledger::SharedSecurityAdmissionCache,
    ) {
        self.core
            .ledger
            .install_shared_security_admission_cache(cache);
    }

    pub fn register_artifact(&mut self, artifact: Artifact) -> Result<ArtifactId, ChainError> {
        self.core.register_artifact(artifact)
    }

    /// Register a future SECURITY artifact against an explicit immutable
    /// Kernel reference; activation still rechecks the selected Kernel.
    pub fn register_artifact_for_kernel(
        &mut self,
        artifact: Artifact,
        kernel: txplane_abi::suite::stable_v1::artifact::KernelReleaseRefV1,
    ) -> Result<ArtifactId, ChainError> {
        self.core.register_artifact_for_kernel(artifact, kernel)
    }

    pub fn register_contract_manifest(
        &mut self,
        manifest: ContractManifest,
    ) -> Result<(), ChainError> {
        self.core.register_contract_manifest(manifest)
    }

    pub fn put_genesis_object(&mut self, object: LedgerObject) -> Result<(), ChainError> {
        self.core.put_genesis_object(object)
    }

    pub fn register_object_type(
        &mut self,
        object_type: crate::abi::ObjectType,
    ) -> Result<(), ChainError> {
        self.core.register_object_type(object_type)
    }

    /// Trusted genesis setup; not callable by a submitted transaction.
    pub fn register_genesis_type_definition(&mut self, code: crate::abi::ArtifactId, local: u32) -> Result<u32, ChainError> {
        self.core.register_genesis_type_definition(code, local)
    }

    pub fn declared_object_type(&self, code: crate::abi::ArtifactId, local: u32) -> Option<u32> {
        self.core.declared_object_type(code, local)
    }

    /// Trusted genesis/fixture preparation, before publication. The package's
    /// immutable member IDs, not the sender or the local number, define types.
    /// Returns only unambiguous package-local references. Callers with duplicate
    /// local names must use `declared_object_type(defining_code, local)` instead.
    pub fn register_genesis_package_types(
        &mut self,
        package: &crate::bpa::VerifiedBpaPackage,
        artifacts: &std::collections::BTreeMap<String, crate::abi::ArtifactId>,
    ) -> Result<std::collections::BTreeMap<u32, u32>, ChainError> {
        let mut types = std::collections::BTreeMap::new();
        let mut ambiguous = std::collections::BTreeSet::new();
        for member in &package.modules {
            for &local in &member.contract_manifest.creatable_object_types {
                let id = self.register_genesis_type_definition(artifacts[&member.name], local)?;
                if types.insert(local, id).is_some() {
                    ambiguous.insert(local);
                }
            }
        }
        for local in ambiguous {
            types.remove(&local);
        }
        Ok(types)
    }

    /// Harness/system clock update between transactions. Guest requests cannot
    /// select the epoch; queued transactions freeze the value on execution.
    pub fn advance_epoch(&mut self, epoch: u64, timestamp: u64) -> Result<(), ChainError> {
        if self.core.running.is_some()
            || epoch < self.core.config.epoch
            || timestamp < self.core.config.timestamp
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "epoch/time must advance between transactions",
            ));
        }
        if epoch != self.core.config.epoch {
            self.core.epoch_start_ms = timestamp;
        }
        self.core.config.epoch = epoch;
        self.core.config.timestamp = timestamp;
        Ok(())
    }

    /// Explicit node authority, never a caller-selected field on a user transaction.
    pub fn apply_epoch_system_transaction(
        &mut self,
        actor: u64,
        id: u64,
        next_epoch: u64,
        timestamp_ms: u64,
    ) -> Result<EpochTransition, ChainError> {
        if actor != 0
            || self.core.running.is_some()
            || !self.pending_transactions.is_empty()
            || self.core.ledger.native_system_transaction_seen(id)
            || self.core.epoch_history.contains_key(&id)
            || self.seen_transactions.contains(&id)
            || next_epoch
                != self.core.config.epoch.checked_add(1).ok_or_else(|| {
                    ChainError::new(ErrorCode::InvalidTransaction, "epoch overflow")
                })?
            || timestamp_ms < self.core.config.timestamp
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "invalid epoch system transaction",
            ));
        }
        let height = self
            .core
            .config
            .block_height
            .checked_add(1)
            .ok_or_else(|| ChainError::new(ErrorCode::InvalidTransaction, "height overflow"))?;
        let transition = EpochTransition {
            transaction_id: id,
            previous_epoch: self.core.config.epoch,
            next_epoch,
            timestamp_ms,
            block_height: height,
        };
        let mut candidate = self.core.ledger.clone();
        if let Some(state) = candidate.native_coin_economy() {
            let budget = state.fee_pool;
            candidate.distribute_native_rewards(actor, id, next_epoch, budget)?;
        }
        self.set_block_height(height)?;
        if candidate.native_coin_economy().is_some() {
            self.core.ledger.publish_native_rewards_candidate(candidate);
        }
        self.core.vm_factory.clear_cached_materials();
        self.core.object_cache.borrow_mut().clear();
        self.core.config.epoch = next_epoch;
        self.core.config.timestamp = timestamp_ms;
        self.core.epoch_start_ms = timestamp_ms;
        self.core.epoch_history.insert(id, transition.clone());
        Ok(transition)
    }
    pub fn epoch_environment(&self) -> (u64, u64, u64) {
        (
            self.core.config.epoch,
            self.core.config.timestamp,
            self.core.epoch_start_ms,
        )
    }

    fn native_system_operation<T>(
        &mut self,
        id: u64,
        operation: impl FnOnce(&mut MemoryLedger) -> Result<T, ChainError>,
    ) -> Result<T, ChainError> {
        if self.core.running.is_some()
            || !self.pending_transactions.is_empty()
            || self.seen_transactions.contains(&id)
            || self.core.epoch_history.contains_key(&id)
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "native system operation is not admissible",
            ));
        }
        let mut candidate = self.core.ledger.clone();
        let result = operation(&mut candidate)?;
        self.core.ledger = candidate;
        self.seen_transactions.insert(id);
        self.core.vm_factory.clear_cached_materials();
        self.core.object_cache.borrow_mut().clear();
        Ok(result)
    }
    pub fn migrate_legacy_coin(
        &mut self,
        actor: u64,
        plan: crate::chain::ledger::CoinMigrationPlan,
    ) -> Result<crate::chain::ledger::CoinMigrationReport, ChainError> {
        let tx = plan.transaction_id;
        self.native_system_operation(tx, |ledger| ledger.migrate_legacy_coin(actor, plan))
    }
    pub fn upgrade_legacy_coin_roles(
        &mut self,
        actor: u64,
        tx: u64,
    ) -> Result<crate::chain::ledger::CoinMigrationReport, ChainError> {
        self.native_system_operation(tx, |ledger| ledger.upgrade_legacy_coin_roles(actor, tx))
    }
    pub fn initialize_native_coin(
        &mut self,
        actor: u64,
        genesis: crate::chain::ledger::NativeCoinGenesis,
    ) -> Result<Vec<ObjectId>, ChainError> {
        self.native_system_operation(0, |ledger| ledger.initialize_native_coin(actor, genesis))
    }
    pub fn native_coin_economy(&self) -> Option<&crate::chain::ledger::NativeCoinEconomy> {
        self.core.ledger.native_coin_economy()
    }
    pub fn deposit_coin_to_gas(
        &mut self,
        actor: u64,
        tx: u64,
        coin: ObjectId,
        version: u64,
        gas: ObjectId,
    ) -> Result<u64, ChainError> {
        self.native_system_operation(tx, |ledger| {
            ledger.deposit_coin_to_gas(actor, tx, coin, version, gas)
        })
    }
    pub fn withdraw_gas_to_coin(
        &mut self,
        actor: u64,
        tx: u64,
        gas: ObjectId,
        version: u64,
        amount: u64,
    ) -> Result<ObjectId, ChainError> {
        self.native_system_operation(tx, |ledger| {
            ledger.withdraw_gas_to_coin(actor, tx, gas, version, amount)
        })
    }
    pub fn stake_native_coin(
        &mut self,
        actor: u64,
        tx: u64,
        coin: ObjectId,
        version: u64,
    ) -> Result<u64, ChainError> {
        self.native_system_operation(tx, |ledger| {
            ledger.stake_native_coin(actor, tx, coin, version)
        })
    }
    pub fn unstake_native_coin(
        &mut self,
        actor: u64,
        tx: u64,
        amount: u64,
    ) -> Result<ObjectId, ChainError> {
        self.native_system_operation(tx, |ledger| ledger.unstake_native_coin(actor, tx, amount))
    }

    pub fn register_fee_terms(&mut self, terms: crate::abi::FeeTerms) -> Result<(), ChainError> {
        self.core.register_fee_terms(terms)
    }

    pub fn put_gas_object(
        &mut self,
        object: crate::chain::ledger::GasObject,
    ) -> Result<(), ChainError> {
        self.core.put_gas_object(object)
    }

    pub fn register_profile(&mut self, profile: ExecutionProfile) -> Result<(), ChainError> {
        self.core.register_profile(profile)
    }

    /// Return the manifest-closed contract dependencies for a transaction
    /// builder. The runner uses the same closure resolver during execution;
    /// exposing this read-only projection keeps load generators from
    /// reimplementing the closure rules.
    pub fn contract_dependency_ids(
        &self,
        entry_contract: ArtifactId,
    ) -> Result<Vec<ArtifactId>, ChainError> {
        self.core.contract_dependency_ids(entry_contract)
    }

    pub fn activate_profile(&mut self, profile_id: u64) -> Result<(), ChainError> {
        self.core.activate_profile(profile_id)
    }

    pub fn initialize_kernel_domain_config(
        &mut self,
        object_id: u64,
        governance_capability: GovernanceCapability,
        base_profile_id: u64,
    ) -> Result<(), ChainError> {
        self.core
            .initialize_kernel_domain_config(object_id, governance_capability, base_profile_id)
    }

    pub fn initialize_kernel_domain_config_with_governance_contract(
        &mut self,
        object_id: u64,
        governance_capability: GovernanceCapability,
        governance_contract_id: Option<u64>,
        base_profile_id: u64,
    ) -> Result<(), ChainError> {
        self.core
            .initialize_kernel_domain_config_with_governance_contract(
                object_id,
                governance_capability,
                governance_contract_id,
                base_profile_id,
            )
    }

    #[must_use]
    pub fn kernel_domain_config(&self) -> Option<&KernelDomainConfig> {
        self.core.kernel_domain_config()
    }

    /// Installs the chain-native configuration root after all persistent
    /// artifact and object references have passed fail-closed admission.
    pub fn initialize_kernel_config_genesis(
        &mut self,
        genesis: KernelConfigGenesis,
    ) -> Result<(), ChainError> {
        self.core.initialize_kernel_config_genesis(genesis)
    }

    #[must_use]
    pub fn kernel_artifact_config(&self) -> Option<&KernelArtifactConfig> {
        self.core.kernel_artifact_config()
    }

    pub fn encode_kernel_artifact_config(&self) -> Result<Vec<u8>, ChainError> {
        self.core.encode_kernel_artifact_config()
    }

    pub fn schedule_function_module(
        &mut self,
        governance_contract_id: Option<u64>,
        capability: GovernanceCapability,
        activate_at_height: u64,
        update: FunctionModuleRegistration,
    ) -> Result<ConfigScheduleReceipt, ChainError> {
        self.core.schedule_function_module(
            governance_contract_id,
            capability,
            activate_at_height,
            update,
        )
    }

    pub fn schedule_security_module(
        &mut self,
        governance_contract_id: Option<u64>,
        capability: GovernanceCapability,
        activate_at_height: u64,
        update: SecurityModuleRegistration,
    ) -> Result<ConfigScheduleReceipt, ChainError> {
        self.core.schedule_security_module(
            governance_contract_id,
            capability,
            activate_at_height,
            update,
        )
    }

    pub fn schedule_security_builtin(
        &mut self,
        governance_contract_id: Option<u64>,
        capability: GovernanceCapability,
        activate_at_height: u64,
        update: crate::chain::ledger::BuiltinSecurityRegistration,
    ) -> Result<ConfigScheduleReceipt, ChainError> {
        self.core.schedule_security_builtin(
            governance_contract_id,
            capability,
            activate_at_height,
            update,
        )
    }

    pub fn schedule_kernel_release(
        &mut self,
        governance_contract_id: Option<u64>,
        capability: GovernanceCapability,
        activate_at_height: u64,
        kernel_release: txplane_abi::suite::stable_v1::artifact::KernelReleaseRefV1,
    ) -> Result<ConfigScheduleReceipt, ChainError> {
        self.core.schedule_kernel_release(
            governance_contract_id,
            capability,
            activate_at_height,
            kernel_release,
        )
    }

    pub fn governance_extend_function_module(
        &mut self,
        capability: GovernanceCapability,
        activate_at_height: u64,
        update: FunctionModuleUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.core
            .governance_extend_function_module(capability, activate_at_height, update)
    }

    pub fn governance_extend_function_module_from_contract(
        &mut self,
        governance_contract_id: u64,
        capability: GovernanceCapability,
        activate_at_height: u64,
        update: FunctionModuleUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.core.governance_extend_function_module_from_contract(
            governance_contract_id,
            capability,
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
        self.core
            .governance_extend_security_module(capability, activate_at_height, update)
    }

    pub fn governance_extend_security_module_from_contract(
        &mut self,
        governance_contract_id: u64,
        capability: GovernanceCapability,
        activate_at_height: u64,
        update: SecurityModuleUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.core.governance_extend_security_module_from_contract(
            governance_contract_id,
            capability,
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
        self.core
            .governance_update_kernel(capability, activate_at_height, update)
    }

    pub fn governance_update_kernel_from_contract(
        &mut self,
        governance_contract_id: u64,
        capability: GovernanceCapability,
        activate_at_height: u64,
        update: KernelReleaseUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.core.governance_update_kernel_from_contract(
            governance_contract_id,
            capability,
            activate_at_height,
            update,
        )
    }

    pub fn set_block_height(&mut self, block_height: u64) -> Result<(), ChainError> {
        self.core.set_block_height(block_height)
    }

    #[must_use]
    pub const fn last_candidate_activation(&self) -> Option<CandidateActivation> {
        self.core.last_candidate_activation()
    }

    /// Re-check the active image through the VM-owned cache.
    ///
    /// This idempotent health probe cannot advance height or select another
    /// revision.
    pub fn verify_active_candidate_cache(
        &mut self,
    ) -> Result<CandidateActivation, ChainError> {
        self.core.verify_active_candidate_cache()
    }

    #[must_use]
    pub const fn block_height(&self) -> u64 {
        self.core.block_height()
    }

    pub fn active_revision_digest(&self) -> Result<[u8; 32], ChainError> {
        self.core.active_revision_digest()
    }

    pub fn encode_kernel_domain_config_fixed(&self) -> Result<Vec<u8>, ChainError> {
        self.core.encode_kernel_domain_config_fixed()
    }

    pub fn derive_kernel_runtime_tables(&self) -> Result<KernelRuntimeTables, ChainError> {
        self.core.derive_kernel_runtime_tables()
    }

    pub fn prepare_candidate_kernel_image(
        &mut self,
        activate_at_height: u64,
    ) -> Result<[u8; 32], ChainError> {
        self.core.prepare_candidate_kernel_image(activate_at_height)
    }

    pub fn next_kernel_activation(&self) -> Result<Option<(u64, [u8; 32])>, ChainError> {
        self.core.next_kernel_activation()
    }

    pub fn require_candidate_kernel_image(
        &self,
        revision_digest: [u8; 32],
    ) -> Result<(), ChainError> {
        self.core.require_candidate_kernel_image(revision_digest)
    }

    pub fn candidate_kernel_image(
        &self,
        revision_digest: [u8; 32],
    ) -> Result<&CandidateKernelImage, ChainError> {
        self.core.candidate_kernel_image(revision_digest)
    }

    /// Decode an SDK transaction and append it to the FIFO tail.
    pub fn authorize_epoch_system_invocation(
        &mut self,
        actor: u64,
        id: u64,
    ) -> Result<(), ChainError> {
        if actor != 0 || self.core.running.is_some() || self.seen_transactions.contains(&id) {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "invalid epoch invocation authority",
            ));
        }
        self.core.epoch_system_invocations.insert(id);
        Ok(())
    }

    pub fn submit_epoch_system_contract(
        &mut self,
        actor: u64,
        bytes: &[u8],
    ) -> Result<TransactionId, ChainError> {
        let transaction = decode_transaction(bytes)?;
        if actor != 0 || transaction.caller != 0 || transaction.is_deploy() {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "epoch contract requires system authority",
            ));
        }
        let id = self.submit_transaction(bytes)?;
        self.core.epoch_system_invocations.insert(id);
        Ok(id)
    }

    pub fn submit_transaction(&mut self, bytes: &[u8]) -> Result<TransactionId, ChainError> {
        let transaction = decode_transaction(bytes)?;
        if self.core.epoch_system_invocations.contains(&transaction.id)
            && (transaction.caller != 0 || transaction.is_deploy())
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "epoch invocation requires a system caller",
            ));
        }
        if self
            .core
            .ledger
            .native_system_transaction_seen(transaction.id)
            || self.core.epoch_history.contains_key(&transaction.id)
            || !self.seen_transactions.insert(transaction.id)
        {
            return Err(ChainError::new(
                ErrorCode::DuplicateTransaction,
                format!("transaction {} was already submitted", transaction.id),
            ));
        }
        let id = transaction.id;
        self.pending_transactions.push_back(transaction);
        Ok(id)
    }

    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending_transactions.len()
    }

    /// Read-only diagnostic retention accounting; never clear replay protection
    /// or receipts just to make an experiment's RSS curve look flat.
    #[cfg(feature = "workload-measurement")]
    pub fn workload_history_counts(&self) -> (usize, usize) {
        (self.receipts.len(), self.seen_transactions.len())
    }

    #[cfg(feature = "workload-measurement")]
    pub fn workload_set_domain_cache_capacity(
        &mut self,
        entries: usize,
    ) -> Result<(), &'static str> {
        self.core.workload_set_domain_cache_capacity(entries)
    }

    #[cfg(feature = "workload-measurement")]
    pub fn workload_domain_cache_observation(&self) -> serde_json::Value {
        self.core.workload_domain_cache_observation()
    }

    /// The current block's frozen config, not the mutable governance root or
    /// the legacy execution-profile digest.
    #[cfg(feature = "workload-measurement")]
    pub fn workload_active_config_bytes(&self) -> Option<&[u8]> {
        self.core.workload_active_config_bytes()
    }

    /// Experiment-only receipt-cache release after the caller has durably archived
    /// the receipts. Does NOT release transaction IDs or reset ledger/factory state.
    /// Receipt lookup for archived IDs becomes unavailable; replay rejection remains.
    #[cfg(feature = "workload-measurement")]
    pub fn workload_release_archived_receipts(&mut self, through: TransactionId) {
        self.receipts.retain(|id, _| *id > through);
    }

    #[must_use]
    pub fn receipt(&self, id: TransactionId) -> Option<&TransactionReceipt> {
        self.receipts.get(&id)
    }

    #[must_use]
    pub fn object(&self, id: u64) -> Option<&LedgerObject> {
        self.core.object(id)
    }

    #[must_use]
    pub fn public_object_inputs(&self) -> Vec<(u64, u64, AccessMode)> {
        self.core
            .ledger
            .service_public_objects()
            .into_iter()
            .map(|object| {
                (
                    object.id,
                    object.version,
                    if object.owner == OwnerIdentity::Immutable {
                        AccessMode::Read
                    } else {
                        AccessMode::Write
                    },
                )
            })
            .collect()
    }

    #[must_use]
    pub fn gas_object(&self, id: u64) -> Option<&crate::chain::ledger::GasObject> {
        self.core.gas_object(id)
    }

    #[must_use]
    pub fn contract_manifest(&self, id: u64) -> Option<&ContractManifest> {
        self.core.contract_manifest(id)
    }

    /// Drop retained preparation sources without changing the ledger or any
    /// authority. Used for memory pressure and cold/warm comparisons.
    pub fn evict_prepared_materials(
        &mut self,
        objects: bool,
        domains: bool,
    ) -> Result<(), ChainError> {
        self.core.evict_prepared_materials(objects, domains)
    }

    /// Actual canonical page builds and domain template builds (not lookups).
    pub fn preparation_build_counts(&self) -> (u64, u64) {
        self.core.preparation_build_counts()
    }

    #[must_use]
    pub fn snapshot(&self) -> LedgerSnapshot {
        self.core.snapshot()
    }

    /// Restore the ledger and begin a fresh experiment batch.
    ///
    /// Pending transactions, receipts and transaction-ID history are discarded,
    /// so the same canonical transaction can be replayed from the snapshot.
    pub fn restore(&mut self, snapshot: &LedgerSnapshot) -> Result<(), ChainError> {
        self.core.restore(snapshot)?;
        self.pending_transactions.clear();
        self.receipts.clear();
        self.seen_transactions.clear();
        Ok(())
    }

    /// Execute the FIFO head using one fresh VM instance.
    pub fn run_next(&mut self) -> Option<TransactionReceipt> {
        #[cfg(feature = "e06-clock-export")]
        if crate::e06_clocks::active() && !self.pending_transactions.is_empty() {
            crate::e06_clocks::begin();
            let start = std::time::Instant::now();
            let receipt = self.run_next_inner()?;
            let end = std::time::Instant::now();
            crate::e06_clocks::record(
                receipt.transaction_id,
                start,
                end,
                self.last_execution_costs(),
                self.last_vm_interval(),
            );
            return Some(receipt);
        }
        self.run_next_inner()
    }

    #[inline]
    fn run_next_inner(&mut self) -> Option<TransactionReceipt> {
        #[cfg(feature = "workload-measurement")]
        let _stage = crate::workload_stages::span("chain.transaction");
        let transaction = self.pending_transactions.pop_front()?;
        #[cfg(feature = "mmu-flow-profile")]
        let mut profile = mmu_flow_profile::begin(mmu_flow_profile::Phase::RunNext);
        let transaction_id = transaction.id;
        self.core.running = Some(transaction_id);
        let receipt = self.core.execute_one(&transaction);
        self.core.running = None;
        self.receipts.insert(transaction_id, receipt.clone());
        #[cfg(feature = "mmu-flow-profile")]
        profile.finish(true);
        Some(receipt)
    }

    pub fn run_all(&mut self) -> Vec<TransactionReceipt> {
        let mut receipts = Vec::with_capacity(self.pending_transactions.len());
        while let Some(receipt) = self.run_next() {
            receipts.push(receipt);
        }
        receipts
    }

    #[cfg(test)]
    fn execute_one(&mut self, transaction: &Transaction) -> TransactionReceipt {
        self.core.execute_one(transaction)
    }

    #[cfg(test)]
    fn resolve_object_inputs(
        &self,
        caller: u64,
        declared: &[ObjectInput],
        manifests: &[ContractManifest],
    ) -> Result<Vec<ObjectSnapshot>, ChainError> {
        self.core.resolve_object_inputs(caller, declared, manifests)
    }
}

#[cfg(test)]
mod rejected_receipt_tests {
    use super::*;

    #[test]
    fn rejected_commit_keeps_candidate_diagnostics_without_success_result() {
        let result = crate::abi::ExecutionResult {
            transaction_id: 9,
            status: VmStatus::Success,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
            effects_submitted: true,
            returned: vec![2, 0, 0, 0],
            events: vec![vec![1]],
            object_materials: vec![],
            event_materials: vec![],
            failure: None,
            root_object_projections: vec![],
            resource_usage: ResourceUsage::default(),
            trace: vec![
                "diagnostic".into(),
                "txplane-suite4-result-v1;returned=02000000".into(),
            ],
        };
        let receipt = rejected_with_result(result, ErrorCode::ObjectVersionMismatch);
        assert_eq!(
            receipt.status,
            ReceiptStatus::Rejected(ErrorCode::ObjectVersionMismatch)
        );
        assert!(receipt.events.is_empty() && receipt.event_materials.is_empty());
        assert!(receipt.fee_settlement.is_none());
        assert_eq!(
            receipt.trace,
            [
                "diagnostic",
                "txplane-suite4-staged-result-v1;returned=02000000"
            ]
        );
    }

    #[test]
    fn vm_execution_rejection_does_not_fabricate_guest_failure_material() {
        let receipt = rejected_receipt(
            7,
            &ChainError::new(ErrorCode::VmExecutionFailed, "KernelFault: module trap"),
            EffectAuthority::TxPlaneGuestSealed,
            NativeUnit::RiscvInstruction,
        );
        assert_eq!(
            receipt.status,
            ReceiptStatus::Rejected(ErrorCode::VmExecutionFailed)
        );
        assert!(receipt.failure.is_none());
        assert_eq!(receipt.trace, ["KernelFault: module trap"]);

        let refused = rejected_receipt(
            8,
            &ChainError::new(ErrorCode::InvalidAbi, "invalid request"),
            EffectAuthority::TxPlaneGuestSealed,
            NativeUnit::RiscvInstruction,
        );
        assert_eq!(
            refused.failure.as_ref().map(|failure| failure.kind),
            Some(FailureKind::SemanticError)
        );
    }
}

// These assertions previously lived behind a scripted fake-kernel factory.
// Exercise the actual host boundary directly; real execution is covered by Foundation/T10.
#[cfg(test)]
mod stable_boundary_tests {
    use super::*;
    use crate::abi::{EntryAbiAccessPlan, RootObjectProjection};

    #[cfg(feature = "workload-measurement")]
    #[test]
    fn archived_receipt_release_keeps_replay_protection_and_pending_transactions() {
        let mut runner = TransactionRunner::new(
            crate::vm::TxPlaneRv32Factory::default(),
            RunnerConfig::default(),
        )
        .unwrap();
        let first = crate::sdk::TransactionBuilder::new(1, 100)
            .caller(42)
            .resource_limit(100)
            .encode()
            .unwrap();
        let second = crate::sdk::TransactionBuilder::new(2, 100)
            .caller(42)
            .resource_limit(100)
            .encode()
            .unwrap();
        runner.submit_transaction(&first).unwrap();
        runner.run_next().unwrap();
        runner.submit_transaction(&second).unwrap();
        runner.workload_release_archived_receipts(1);
        assert!(runner.receipt(1).is_none());
        assert_eq!(runner.workload_history_counts(), (0, 2));
        assert_eq!(runner.pending_len(), 1);
        assert_eq!(
            runner.submit_transaction(&first).unwrap_err().code,
            ErrorCode::DuplicateTransaction
        );
        runner.run_next().unwrap();
        assert!(runner.receipt(2).is_some());
    }

    #[test]
    fn gas_object_alias_is_rejected_before_import_without_charging() {
        let mut runner = TransactionRunner::new(
            crate::vm::TxPlaneRv32Factory::from_environment().expect("selected memory backend"),
            RunnerConfig::default(),
        )
        .unwrap();
        runner
            .register_fee_terms(crate::abi::FeeTerms {
                id: 1,
                gas_price: 2,
                fee_asset: 1,
            })
            .unwrap();
        runner
            .put_gas_object(crate::chain::ledger::GasObject {
                id: 90,
                version: 0,
                owner: 42,
                balance: 1_000,
                object_type_id: 0,
            })
            .unwrap();
        // The alias must fail even before a contract/configuration is looked up.
        let bytes = crate::sdk::TransactionBuilder::new(7, 1)
            .caller(42)
            .resource_limit(100)
            .gas_payment(90, 1)
            .object(90, 0, AccessMode::Read)
            .encode()
            .unwrap();
        let transaction = crate::abi::decode_transaction(&bytes).unwrap();
        let before = runner.gas_object(90).unwrap().clone();
        let receipt = runner.execute_one(&transaction);
        assert_eq!(
            receipt.status,
            ReceiptStatus::Rejected(ErrorCode::GasObjectImported)
        );
        assert!(receipt.fee_settlement.is_none());
        assert_eq!(
            runner.gas_object(90).unwrap(),
            &before,
            "no fee or version change"
        );
        runner
            .core
            .ledger
            .lock_gas_object(90, 42, 100, 1, 0)
            .expect("rejected input released its lock");
        runner.core.ledger.unlock_gas_object(90);
    }

    #[test]
    fn stable_root_projection_access_plan_and_bounds_are_enforced() {
        let mut package = crate::preload_batch::tests::package();
        package.contract_manifests = vec![ContractManifest {
            contract_artifact_id: package.entry_artifact.id,
            ..ContractManifest::default()
        }];
        let mut result = crate::abi::ExecutionResult {
            transaction_id: package.transaction_id,
            status: VmStatus::Success,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
            effects_submitted: true,
            returned: vec![],
            events: vec![],
            object_materials: vec![],
            event_materials: vec![],
            failure: None,
            root_object_projections: vec![],
            resource_usage: Default::default(),
            trace: vec![],
        };
        assert!(validate_root_projections(&package, &result).is_ok());
        package.contract_manifests[0]
            .entry_abi
            .access_plan
            .return_object_paths = vec![3];
        assert!(
            validate_root_projections(&package, &result).is_err(),
            "missing projection"
        );
        let valid = RootObjectProjection {
            value_path_id: 3,
            object_id: 0,
            range_offset: 0,
            range_length: 4,
        };
        result.root_object_projections = vec![valid.clone()];
        assert!(validate_root_projections(&package, &result).is_ok());
        package.contract_manifests[0]
            .entry_abi
            .access_plan
            .return_object_paths = (0..64).map(|index| 2 * index + 1).collect();
        result.root_object_projections = (0..64)
            .map(|index| RootObjectProjection {
                value_path_id: 2 * index + 1,
                ..valid.clone()
            })
            .collect();
        assert!(validate_root_projections(&package, &result).is_ok());
        result.root_object_projections[1].value_path_id = 1;
        assert!(
            validate_root_projections(&package, &result).is_err(),
            "duplicate projection path"
        );
        result.root_object_projections[1].value_path_id = 2;
        assert!(
            validate_root_projections(&package, &result).is_err(),
            "ordinary result is not an object position"
        );
        result.root_object_projections.pop();
        assert!(
            validate_root_projections(&package, &result).is_err(),
            "missing final object projection"
        );
        package.contract_manifests[0]
            .entry_abi
            .access_plan
            .return_object_paths = vec![3];
        for invalid in [
            RootObjectProjection {
                value_path_id: 4,
                ..valid.clone()
            },
            RootObjectProjection {
                object_id: 1,
                ..valid.clone()
            },
            RootObjectProjection {
                range_length: 5,
                ..valid.clone()
            },
            RootObjectProjection {
                range_offset: u32::MAX,
                ..valid.clone()
            },
        ] {
            result.root_object_projections = vec![invalid];
            assert!(validate_root_projections(&package, &result).is_err());
        }
        result.root_object_projections = vec![valid];
        package.contract_manifests[0]
            .entry_abi
            .access_plan
            .return_object_paths
            .clear();
        assert!(
            validate_root_projections(&package, &result).is_err(),
            "empty plan forbids projection"
        );
        package.contract_manifests.clear();
        assert!(
            validate_root_projections(&package, &result).is_err(),
            "missing host manifest"
        );
    }

    #[test]
    fn stable_root_argument_order_preserves_object_identity() {
        let manifest = ContractManifest {
            entry_abi: crate::abi::EntryAbi {
                access_plan: EntryAbiAccessPlan {
                    argument_object_paths: vec![3, 1],
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let declared = [10, 20].map(|object_id| ObjectInput {
            object_id,
            version: 0,
            access_mode: AccessMode::Read,
        });
        let objects = declared
            .iter()
            .map(|object| ObjectSnapshot {
                id: object.object_id,
                version: 0,
                owner: crate::abi::OwnerIdentity::Account(42),
                data: vec![0; 4].into(),
                access_mode: object.access_mode,
            })
            .collect::<Vec<_>>();
        let access = build_root_argument_access(&declared, &objects, &manifest, true).unwrap();
        assert_eq!(
            access
                .iter()
                .map(|row| (row.value_path_id, row.object_import_ref))
                .collect::<Vec<_>>(),
            vec![(1, 1), (3, 0)]
        );
    }

    #[test]
    fn stable_factory_rejects_unleased_execution_and_retired_suites() {
        use crate::vm::VmFactory;
        let mut package = crate::preload_batch::tests::package();
        package.profile.target = crate::abi::ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        };
        let mut factory =
            crate::vm::TxPlaneRv32Factory::from_environment().expect("selected memory backend");
        assert!(factory.create(&package).is_err());
        for retired in 1..=6 {
            package.abi_suite_id = retired;
            let materials = chain_vm_api::PreparedExecutionMaterials {
                abi_suite_id: retired,
                transaction_id: package.transaction_id,
                objects: vec![],
                domains: vec![],
            };
            assert!(
                factory.create_preloaded(&package, materials).is_err(),
                "Suite {retired}"
            );
        }
    }
}

#[cfg(test)]
mod t10_tests {
    use super::*;
    use crate::abi::{AccessMode, ObjectType, OwnerIdentity};
    use std::sync::Arc;

    #[test]
    fn t10_cached_object_does_not_replace_current_ledger_authority() {
        let mut runner = TransactionRunner::new(
            crate::vm::TxPlaneRv32Factory::from_environment().expect("selected memory backend"),
            RunnerConfig::default(),
        )
        .unwrap();
        runner
            .register_object_type(ObjectType {
                id: 1,
                layout_ref: 9,
                max_logical_length: 64,
                transfer_policy: Default::default(),
            })
            .unwrap();
        runner
            .put_genesis_object(LedgerObject {
                id: 17,
                version: 0,
                owner: OwnerIdentity::Account(7),
                object_type_id: 1,
                data: b"body".to_vec(),
            })
            .unwrap();
        let input = ObjectInput {
            object_id: 17,
            version: 0,
            access_mode: AccessMode::Read,
        };
        let first = runner
            .resolve_object_inputs(7, &[input.clone()], &[])
            .unwrap();
        let next = runner
            .resolve_object_inputs(7, &[input.clone()], &[])
            .unwrap();
        assert!(Arc::ptr_eq(&first[0].data, &next[0].data));
        assert!(
            runner
                .resolve_object_inputs(8, &[input.clone()], &[])
                .is_err()
        );
        let mut wrong_version = input.clone();
        wrong_version.version = 1;
        assert!(
            runner
                .resolve_object_inputs(7, &[wrong_version], &[])
                .is_err()
        );
        let snapshot = runner.snapshot();
        runner.restore(&snapshot).unwrap();
        let restored = runner.resolve_object_inputs(7, &[input], &[]).unwrap();
        assert!(!Arc::ptr_eq(&first[0].data, &restored[0].data));
        assert_eq!(first[0].data, restored[0].data);
    }
    #[test]
    fn suite5_restore_rejects_a_different_suite_without_mutation() {
        let mut suite4 = TransactionRunner::new(
            crate::vm::TxPlaneRv32Factory::from_environment().expect("selected memory backend"),
            RunnerConfig::default(),
        )
        .unwrap();
        let mut suite5 = TransactionRunner::new(
            crate::vm::TxPlaneRv32Factory::from_environment().expect("selected memory backend"),
            RunnerConfig::default(),
        )
        .unwrap();
        let before = suite5.snapshot();
        // A saved historical identity must not be relabelled as Stable.
        suite4.core.runtime_suite_id = 4;
        assert!(suite5.restore(&suite4.snapshot()).is_err());
        assert_eq!(suite5.snapshot(), before);
        suite5.restore(&before).unwrap();
        assert_eq!(
            suite5.core.runtime_suite_id,
            txplane_abi::suite::stable_v1::SUITE_ID
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{
        AccessMode, BoundObject, BoundStateSlot, DomainBindingRecord, DomainMemberRef, EntryAbi,
        EntryAbiAccessPlan, ObjectPolicyBinding, ObjectSource, ObjectTransferPolicy, ObjectType,
        OwnerIdentity,
    };

    #[test]
    fn bpa_scalar_returns_follow_the_existing_entry_abi_capacity() {
        let entry: BpaEntry = serde_json::from_value(serde_json::json!({
            "name": "value", "entry_id": 0, "rva_symbol": "__txplane_domain_entry",
        }))
        .unwrap();
        let mut metadata = BpaContractManifest {
            member: "example".into(),
            entries: vec![entry],
            ..Default::default()
        };
        let offsets = BTreeMap::from([(0, 4)]);
        for count in [0, 1, 4, 5, 128] {
            metadata.entries[0].returns = vec!["u32".into(); count];
            let manifest =
                manifest_from_bpa_metadata(&metadata, 100, &BTreeMap::new(), &offsets).unwrap();
            assert_eq!(
                manifest.prelink_entry_signatures[0].returns,
                vec![PrelinkParamKind::U32; count]
            );
        }
        for types in [
            vec!["u32".into(); 129],
            vec!["u64".into()],
            vec!["u32".into(), "u8".into()],
        ] {
            metadata.entries[0].returns = types;
            assert_eq!(
                manifest_from_bpa_metadata(&metadata, 100, &BTreeMap::new(), &offsets)
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidAbi
            );
        }
    }

    // Container-only fixture: these tests exercise chain admission, not RV32 execution.
    fn scheduled_entry_security_fixture() -> (MemoryLedger, crate::abi::KernelConfigSnapshot)
    {
        use txplane_abi::suite::stable_v1::{artifact::*, kernel_config::*, kernel_module::*};

        let mut ledger = MemoryLedger::new();
        let mut activations = Vec::new();
        for index in 0..3u32 {
            let mut elf = vec![0u8; 132];
            elf[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
            elf[16..18].copy_from_slice(&3u16.to_le_bytes());
            elf[18..20].copy_from_slice(&243u16.to_le_bytes());
            elf[20..24].copy_from_slice(&1u32.to_le_bytes());
            elf[28..32].copy_from_slice(&52u32.to_le_bytes());
            elf[40..42].copy_from_slice(&52u16.to_le_bytes());
            elf[42..44].copy_from_slice(&32u16.to_le_bytes());
            elf[44..46].copy_from_slice(&1u16.to_le_bytes());
            for (offset, value) in [
                (52, 1u32),
                (56, 128),
                (68, 4),
                (72, 4),
                (76, 5),
                (80, 4),
                (128, 0x00008067),
            ] {
                elf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            }
            let export_start =
                ArtifactObjectHeaderV1::BYTE_LEN + ModuleArtifactMetadataV2::BYTE_LEN;
            let payload_start = export_start + ModuleExportEntryV1::BYTE_LEN;
            let header = ArtifactObjectHeaderV1::new(
                ARTIFACT_KIND_MODULE_V1,
                (payload_start + elf.len()) as u32,
                ArtifactObjectHeaderV1::BYTE_LEN as u32,
                (payload_start - ArtifactObjectHeaderV1::BYTE_LEN) as u32,
                payload_start as u32,
                elf.len() as u32,
            );
            let metadata = ModuleArtifactMetadataV2 {
                metadata_version: ModuleArtifactMetadataV2::VERSION,
                module_id: index + 1,
                module_kind: KERNEL_MODULE_KIND_SECURITY,
                primary_export_id: 1,
                abi_requirement: ModuleAbiRequirementV1 {
                    txplane_abi: 0x10000,
                    kcall_abi: 0x10000,
                    hcall_abi: 0x10000,
                    hook_abi: 0x10000,
                    kernel_module_abi: 0x10000,
                },
                policy_id: ARTIFACT_INVALID_ID_V1,
                security_hook_mask: txplane_abi::suite::stable_v1::hook::SECURITY_HOOK_CALL_ENTER,
                stack_budget: 256,
                trace_requirement: TRACE_REQUIREMENT_EFFECT,
                export_table: ArtifactTableRefV1::new(
                    export_start as u32,
                    1,
                    ModuleExportEntryV1::BYTE_LEN as u32,
                ),
                ..Default::default()
            };
            let export = ModuleExportEntryV1 {
                export_id: 1,
                entry_offset: 0,
                abi_ref: 0,
                flags: 0,
            };
            let mut bytes = vec![0; header.total_size as usize];
            bytes[..40].copy_from_slice(&header.to_le_bytes());
            bytes[ArtifactObjectHeaderV1::BYTE_LEN..export_start]
                .copy_from_slice(&metadata.to_le_bytes());
            bytes[export_start..payload_start].copy_from_slice(&export.to_le_bytes());
            bytes[payload_start..].copy_from_slice(&elf);
            ledger
                .register_artifact(Artifact::new(
                    100 + u64::from(index),
                    ArtifactKind::SecurityModule,
                    ArtifactFormat::TxPlaneArtifactV1,
                    bytes,
                ))
                .unwrap();
            activations.extend_from_slice(
                &SecurityModuleActivationV1 {
                    module_ref: ModuleRefV1::new(100 + u64::from(index), 1),
                    contract_selectable: u8::from(index != 0),
                    ..Default::default()
                }
                .to_le_bytes(),
            );
        }
        let mut schedules = Vec::new();
        for (index, height) in [(1, 20), (2, 10)] {
            let mut update = ScheduledConfigUpdateV1::with_height(height);
            update.security_first = index;
            update.security_count = 1;
            schedules.extend_from_slice(&update.to_le_bytes());
        }
        let start = KernelDomainConfigV2::BYTE_LEN;
        let header = KernelDomainConfigV2 {
            total_size: (start + schedules.len() + activations.len()) as u32,
            base_kernel_release_ref: KernelReleaseRefV1::new(10, 1),
            cost_schedule_ref: ArtifactRefV1::new(11, 0),
            resource_limits_ref: ArtifactRefV1::new(12, 0),
            object_type_directory_ref: ArtifactRefV1::new(13, 0),
            scheduled_updates: ConfigTableRefV1::new(
                start as u32,
                2,
                2,
                ScheduledConfigUpdateV1::BYTE_LEN as u32,
            ),
            security_modules: ConfigTableRefV1::new(
                (start + schedules.len()) as u32,
                3,
                3,
                SecurityModuleActivationV1::BYTE_LEN as u32,
            ),
            ..Default::default()
        };
        let mut encoded = vec![0; header.total_size as usize];
        header
            .encode_fixed(
                &mut encoded,
                [&[], &schedules, &[], &[], &[], &activations, &[], &[], &[]],
            )
            .unwrap();
        (
            ledger,
            crate::abi::KernelConfigSnapshot {
                object_id: 40,
                object_version: 0,
                block_height: 0,
                encoded,
                referenced_objects: vec![],
            },
        )
    }

    #[test]
    fn security_registration_rejects_unproved_code_without_partial_insert() {
        use txplane_abi::suite::stable_v1::artifact::{
            KernelReleaseRefV1, validate_module_artifact,
        };
        let (fixture, _) = scheduled_entry_security_fixture();
        let original = fixture.artifact(100).unwrap().clone();
        let mut ledger = MemoryLedger::new();
        let mut bytes = original.content.clone();
        // Keep the canonical container and export ID 1, replacing the sole instruction with an indirect tail call
        // to an unknown target.
        let instruction =
            txplane_abi::suite::stable_v1::artifact::ArtifactObjectHeaderV1::from_le_bytes(&bytes)
                .unwrap()
                .payload_offset as usize
                + 128;
        bytes[instruction..instruction + 4].copy_from_slice(&0x00068067u32.to_le_bytes());
        validate_module_artifact(&bytes).unwrap();
        let malformed = Artifact::new(original.id, original.kind, original.format, bytes);
        assert_eq!(
            ledger.register_artifact(malformed).unwrap_err().code,
            ErrorCode::DeploymentVerificationFailed
        );
        assert!(ledger.artifact(original.id).is_err());
        // Resolve explicit kernel references against the ledger. A caller's claim of a binding cannot establish
        // one.
        assert!(
            ledger
                .register_artifact_for_kernel(original.clone(), KernelReleaseRefV1::new(999, 1))
                .is_err()
        );
        assert!(ledger.artifact(original.id).is_err());
    }

    #[test]
    #[cfg(feature = "foundation-e2e")]
    fn shared_security_admission_requires_exact_module_and_kernel() {
        use crate::chain::ledger::SharedSecurityAdmissionCache;
        use txplane_abi::suite::stable_v1::artifact::KernelReleaseRefV1;

        let (fixture, _) = scheduled_entry_security_fixture();
        let module = fixture.artifact(100).unwrap().clone();
        // Identity-only admission fixture: this historical ELF is never run.
        // Executing tests use the source-built, configuration-bound Kernel.
        let kernel_fixture = crate::runtime_bootstrap::configuration_identity_test_elf();
        let kernel = crate::runtime_bootstrap::kernel_release_artifact(
            20,
            &kernel_fixture,
        )
        .unwrap();
        let reference = KernelReleaseRefV1::new(kernel.id, 1);
        let shared = SharedSecurityAdmissionCache::default();
        let mut first = MemoryLedger::new();
        first.register_artifact(kernel.clone()).unwrap();
        first.install_shared_security_admission_cache(shared.clone());
        first
            .register_artifact_for_kernel(module.clone(), reference)
            .unwrap();
        assert_eq!(shared.stats(), (0, 1));

        let mut second = MemoryLedger::new();
        second.register_artifact(kernel).unwrap();
        second.install_shared_security_admission_cache(shared.clone());
        second
            .register_artifact_for_kernel(module.clone(), reference)
            .unwrap();
        assert_eq!(second.artifact(module.id).unwrap(), &module);
        assert_eq!(shared.stats(), (1, 1));

        let mut bytes = module.content.clone();
        let instruction =
            txplane_abi::suite::stable_v1::artifact::ArtifactObjectHeaderV1::from_le_bytes(&bytes)
                .unwrap()
                .payload_offset as usize
                + 128;
        bytes[instruction..instruction + 4].copy_from_slice(&0x00068067u32.to_le_bytes());
        let changed = Artifact::new(module.id, module.kind, module.format, bytes);
        let mut third = MemoryLedger::new();
        third
            .register_artifact(first.artifact(20).unwrap().clone())
            .unwrap();
        third.install_shared_security_admission_cache(shared.clone());
        assert!(
            third
                .register_artifact_for_kernel(changed, reference)
                .is_err()
        );
        assert_eq!(shared.stats(), (1, 1), "changed bytes must miss the proof");
        assert!(third.artifact(module.id).is_err());

        let other_kernel = crate::runtime_bootstrap::kernel_release_artifact(
            21,
            &kernel_fixture,
        )
        .unwrap();
        let mut fourth = MemoryLedger::new();
        fourth.register_artifact(other_kernel).unwrap();
        fourth.install_shared_security_admission_cache(shared.clone());
        fourth
            .register_artifact_for_kernel(module, KernelReleaseRefV1::new(21, 1))
            .unwrap();
        assert_eq!(
            shared.stats(),
            (1, 2),
            "Kernel identity must be part of the proof"
        );
    }

    #[test]
    fn suite4_entry_security_catalog_uses_frozen_activation_height() {
        let (ledger, mut snapshot) = scheduled_entry_security_fixture();
        let historical = snapshot.clone();
        for (height, expected) in [
            (0, vec![1]),
            (9, vec![1]),
            (10, vec![1, 3]),
            (19, vec![1, 3]),
            (20, vec![1, 2, 3]),
        ] {
            snapshot.block_height = height;
            let modules = suite4_entry_security_modules(Some(&snapshot), &ledger).unwrap();
            assert_eq!(
                modules.keys().copied().collect::<Vec<_>>(),
                expected,
                "height {height}"
            );
            assert!(!modules[&1].contract_selectable);
        }
        assert_eq!(
            suite4_entry_security_modules(Some(&historical), &ledger)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn suite4_entry_security_catalog_rejects_missing_active_artifact() {
        let (complete, mut snapshot) = scheduled_entry_security_fixture();
        let mut ledger = MemoryLedger::new();
        ledger
            .register_artifact(complete.artifact(100).unwrap().clone())
            .unwrap();
        assert_eq!(
            suite4_entry_security_modules(Some(&snapshot), &ledger)
                .unwrap()
                .len(),
            1
        );
        snapshot.block_height = 10;
        let error = suite4_entry_security_modules(Some(&snapshot), &ledger).unwrap_err();
        assert_eq!(error.code, ErrorCode::ArtifactNotFound);
    }

    #[test]
    fn root_only_metadata_projection_preserves_admission_and_call_closures() {
        use txplane_abi::suite::stable_v1::hook::EntryMetadataBundleHeaderV1;
        let mut manifest = ContractManifest {
            contract_artifact_id: 10,
            ..ContractManifest::default()
        };
        manifest.entry_abi.entry_id = 7;
        for id in [2, 7] {
            manifest
                .prelink_entry_signatures
                .push(PrelinkEntrySignature {
                    module: "root_only".into(),
                    function: format!("entry_{id}"),
                    entry_id: id,
                    external_entry_offset: 0x100 * id,
                    visibility: EntryVisibility::Public,
                    caller_contract_artifact_ids: Vec::new(),
                    security_bindings: Vec::new(),
                    params: vec![PrelinkParamKind::U32],
                    returns: vec![PrelinkParamKind::U32],
                    access_plan: EntryAbiAccessPlan::default(),
                });
        }
        let records = [2, 7]
            .into_iter()
            .map(|entry_id| EntryRuntimeRecord {
                contract_artifact_id: 10,
                domain_id: 7,
                member_index: 0,
                entry_id,
                entry_abi_version: 2,
                entry_abi_table_handle: entry_id,
                call_hooks: Vec::new(),
                effect_bindings: Vec::new(),
            })
            .collect::<Vec<_>>();
        let modules = BTreeMap::new();
        let full = build_entry_metadata_bundle(&[manifest.clone()], &records, &modules).unwrap();
        let mut selected = records.clone();
        let projected =
            build_transaction_entry_metadata(10, &[manifest.clone()], &mut selected, &modules, &[])
                .unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(
            selected[0].entry_id, 7,
            "selected root need not be entry zero"
        );
        assert_eq!(selected[0].domain_id, 7);
        assert!(projected.len() < full.len());
        assert_eq!(
            projected,
            build_entry_metadata_bundle(&[manifest.clone()], &selected, &modules).unwrap(),
            "reused parts must match independent preparation byte for byte"
        );
        assert_eq!(
            EntryMetadataBundleHeaderV1::from_le_bytes(
                &projected[..EntryMetadataBundleHeaderV1::BYTE_LEN]
            )
            .unwrap()
            .entry_record_count,
            1
        );
        txplane_abi::suite::stable_v1::entry_abi::validate_entry_metadata_bundle_v2(&projected)
            .unwrap();

        // Any frozen target (including a self-call/callback) keeps the full table.
        let mut selected = records.clone();
        assert_eq!(
            build_transaction_entry_metadata(
                10,
                &[manifest.clone()],
                &mut selected,
                &modules,
                &[CallBindingImport {
                    target_contract_handle: 0,
                    target_entry_id: 2,
                    ..CallBindingImport::default()
                }],
            )
            .unwrap(),
            full
        );
        assert_eq!(selected, records);

        // An unreachable malformed CALLER_SET must still reject, and failure
        // must not partially mutate the caller's runtime record directory.
        let mut invalid = manifest.clone();
        invalid.prelink_entry_signatures[0].visibility = EntryVisibility::CallerSet;
        let mut selected = records.clone();
        let full_error =
            build_entry_metadata_bundle(&[invalid.clone()], &records, &modules).unwrap_err();
        let error = build_transaction_entry_metadata(10, &[invalid], &mut selected, &modules, &[])
            .unwrap_err();
        assert_eq!(error.code, full_error.code);
        assert_eq!(error.message, full_error.message);
        assert_eq!(selected, records);

        // Object ownership can import another contract without a CALL edge.
        // Keep both identities and their selected primary entries, in order.
        let mut owner = manifest.clone();
        owner.contract_artifact_id = 20;
        // Imported image dispatch requires a dense prefix, unlike root dispatch.
        // Retain a sparse invalid import unchanged for its existing rejection.
        let sparse_records = records
            .iter()
            .cloned()
            .chain(records.iter().cloned().map(|mut record| {
                record.contract_artifact_id = 20;
                record.domain_id = 9;
                record
            }))
            .collect::<Vec<_>>();
        let mut sparse = sparse_records.clone();
        build_transaction_entry_metadata(
            10,
            &[manifest.clone(), owner.clone()],
            &mut sparse,
            &modules,
            &[],
        )
        .unwrap();
        assert_eq!(sparse, sparse_records);
        owner.prelink_entry_signatures = (0..=7)
            .map(|id| {
                let mut signature = manifest.prelink_entry_signatures[0].clone();
                signature.entry_id = id;
                signature.external_entry_offset = 0x100 * id;
                signature
            })
            .collect();
        let owner_records = (0..=7)
            .map(|entry_id| {
                let mut record = records[0].clone();
                record.contract_artifact_id = 20;
                record.domain_id = 9;
                record.entry_id = entry_id;
                record
            })
            .collect::<Vec<_>>();
        let mut all = records.clone();
        all.extend(owner_records.clone());
        let originals = all.clone();
        let bundle = build_transaction_entry_metadata(
            10,
            &[manifest.clone(), owner.clone()],
            &mut all,
            &modules,
            &[],
        )
        .unwrap();
        assert_eq!(
            all.iter()
                .map(|r| (r.contract_artifact_id, r.entry_id, r.domain_id))
                .collect::<Vec<_>>(),
            std::iter::once((10, 7, 7))
                .chain((0..=7).map(|id| (20, id, 9)))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            all[1].entry_abi_table_handle,
            all[0].entry_abi_table_handle + 1
        );
        txplane_abi::suite::stable_v1::entry_abi::validate_entry_metadata_bundle_v2(&bundle)
            .unwrap();
        // Retain both A -> B and B -> A callback targets even when only one
        // root executes. Unreferenced export 9 may be omitted in both domains.
        let mut caller = manifest.clone();
        let mut unused = caller.prelink_entry_signatures[1].clone();
        unused.entry_id = 9;
        caller.prelink_entry_signatures.push(unused.clone());
        owner.prelink_entry_signatures.push(unused);
        let mut extended = records.clone();
        let mut unused_root = records[0].clone();
        unused_root.entry_id = 9;
        extended.push(unused_root);
        extended.extend(owner_records.clone());
        let mut unused_owner = owner_records[0].clone();
        unused_owner.entry_id = 9;
        extended.push(unused_owner);
        let full_extended = extended.clone();
        let edges = [
            CallBindingImport {
                caller_contract_handle: 0,
                target_contract_handle: 1,
                target_entry_id: 2,
                ..Default::default()
            },
            CallBindingImport {
                caller_contract_handle: 1,
                target_contract_handle: 0,
                target_entry_id: 2,
                ..Default::default()
            },
        ];
        build_transaction_entry_metadata(
            10,
            &[caller.clone(), owner.clone()],
            &mut extended,
            &modules,
            &edges,
        )
        .unwrap();
        assert_eq!(
            extended
                .iter()
                .map(|r| (r.contract_artifact_id, r.entry_id))
                .collect::<Vec<_>>(),
            [(10, 2), (10, 7)]
                .into_iter()
                .chain((0..=7).map(|id| (20, id)))
                .collect::<Vec<_>>()
        );
        // Handles need not put the root first. A high imported CALL target
        // retains its preceding rows, but omits unused suffixes and keeps the
        // root's sparse callback IDs unchanged.
        let mut first_owner = owner.clone();
        first_owner.entry_abi.entry_id = 0;
        let mut root_last = owner_records.clone();
        root_last.extend(
            full_extended
                .iter()
                .filter(|r| r.contract_artifact_id == 10)
                .cloned(),
        );
        let bundle = build_transaction_entry_metadata(
            10,
            &[first_owner.clone(), caller.clone()],
            &mut root_last,
            &modules,
            &[
                CallBindingImport {
                    caller_contract_handle: 1,
                    target_contract_handle: 0,
                    target_entry_id: 3,
                    ..Default::default()
                },
                CallBindingImport {
                    caller_contract_handle: 0,
                    target_contract_handle: 1,
                    target_entry_id: 2,
                    ..Default::default()
                },
            ],
        )
        .unwrap();
        assert_eq!(
            root_last
                .iter()
                .map(|r| (r.contract_artifact_id, r.entry_id))
                .collect::<Vec<_>>(),
            (0..=3)
                .map(|id| (20, id))
                .chain([(10, 2), (10, 7)])
                .collect::<Vec<_>>()
        );
        assert!(
            root_last
                .windows(2)
                .all(|rows| rows[1].entry_abi_table_handle == rows[0].entry_abi_table_handle + 1)
        );
        assert_eq!(
            bundle,
            build_entry_metadata_bundle(&[first_owner, caller.clone()], &root_last, &modules)
                .unwrap()
        );
        txplane_abi::suite::stable_v1::entry_abi::validate_entry_metadata_bundle_v2(&bundle)
            .unwrap();
        let mut bad_edges = edges;
        bad_edges[0].target_entry_id = 999;
        let mut unchanged_targets = full_extended.clone();
        build_transaction_entry_metadata(
            10,
            &[caller, owner.clone()],
            &mut unchanged_targets,
            &modules,
            &bad_edges,
        )
        .unwrap();
        assert_eq!(unchanged_targets, full_extended);
        owner.prelink_entry_signatures.pop();
        owner.entry_abi.entry_id = 999;
        let mut unchanged = originals.clone();
        build_transaction_entry_metadata(
            10,
            &[manifest.clone(), owner],
            &mut unchanged,
            &modules,
            &[],
        )
        .unwrap();
        assert_eq!(
            unchanged, originals,
            "missing primary preserves the complete directory"
        );

        // Do not omit Kernel admission/configuration checks for unused bindings.
        manifest.prelink_entry_signatures[0]
            .security_bindings
            .push(EntrySecurityBinding {
                binding_id: 0,
                module_id: 3,
                hook_mask: txplane_abi::suite::stable_v1::hook::SECURITY_HOOK_CALL_ENTER,
                config: vec![1, 0, 0, 0],
            });
        let (ledger, mut snapshot) = scheduled_entry_security_fixture();
        snapshot.block_height = 10;
        let modules = suite4_entry_security_modules(Some(&snapshot), &ledger).unwrap();
        let full = build_entry_metadata_bundle(&[manifest.clone()], &records, &modules).unwrap();
        assert_eq!(
            build_transaction_entry_metadata(10, &[manifest], &mut selected, &modules, &[],)
                .unwrap(),
            full
        );
        assert_eq!(selected, records);
    }

    #[test]
    fn suite4_entry_binding_config_is_copied_into_metadata_bundle() {
        use txplane_abi::suite::stable_v1::hook::{
            EntryMetadataBundleHeaderV1, EntrySecurityBindingImportV1, SECURITY_HOOK_CALL_ENTER,
        };

        let config = vec![0, 0, 0, 0, 100, 0, 0, 0];
        let manifest = ContractManifest {
            contract_artifact_id: 10,
            prelink_entry_signatures: vec![PrelinkEntrySignature {
                module: "entryprobe".into(),
                function: "guarded_value".into(),
                entry_id: 2,
                external_entry_offset: 0x200,
                visibility: EntryVisibility::Public,
                caller_contract_artifact_ids: Vec::new(),
                security_bindings: vec![EntrySecurityBinding {
                    binding_id: 0,
                    module_id: 3,
                    hook_mask: SECURITY_HOOK_CALL_ENTER,
                    config: config.clone(),
                }],
                params: vec![PrelinkParamKind::U32],
                returns: vec![PrelinkParamKind::U32],
                access_plan: EntryAbiAccessPlan::default(),
            }],
            ..ContractManifest::default()
        };
        let record = EntryRuntimeRecord {
            contract_artifact_id: 10,
            domain_id: 7,
            member_index: 0,
            entry_id: 2,
            entry_abi_version: 2,
            entry_abi_table_handle: 0,
            call_hooks: Vec::new(),
            effect_bindings: Vec::new(),
        };
        let (ledger, mut snapshot) = scheduled_entry_security_fixture();
        let inactive = suite4_entry_security_modules(Some(&snapshot), &ledger).unwrap();
        let error = build_entry_metadata_bundle(&[manifest.clone()], &[record.clone()], &inactive)
            .expect_err("entry may not select a module before its activation height");
        assert_eq!(error.code, ErrorCode::InvalidManifest);
        assert!(error.message.contains("outside the frozen profile"));
        snapshot.block_height = 10;
        let active_modules = suite4_entry_security_modules(Some(&snapshot), &ledger).unwrap();

        let bundle =
            build_entry_metadata_bundle(&[manifest.clone()], &[record.clone()], &active_modules)
                .expect("canonical entry metadata");
        let header = EntryMetadataBundleHeaderV1::from_le_bytes(
            &bundle[..EntryMetadataBundleHeaderV1::BYTE_LEN],
        )
        .expect("entry metadata header");
        assert_eq!(header.binding_count, 1);
        let binding_start = header.bindings_offset as usize;
        let binding = EntrySecurityBindingImportV1::from_le_bytes(
            &bundle[binding_start..binding_start + EntrySecurityBindingImportV1::BYTE_LEN],
        )
        .expect("entry security binding");
        assert_eq!(binding.module_id, 3);
        assert_eq!(binding.config_length as usize, config.len());
        let config_start = binding.config_offset as usize;
        assert_eq!(&bundle[config_start..config_start + config.len()], config);
        txplane_abi::suite::stable_v1::entry_abi::validate_entry_metadata_bundle_v2(&bundle)
            .expect("bundle including binding configuration remains canonical");
        // Stable artifact identity 10 resolves independently to handle 0 and
        // domain 7. The persistent template must remain unchanged.
        use txplane_artifact::config_refs::{self, IdentityKind, ReferenceV1, ReferencesV1};
        let refs = ReferencesV1 {
            version: 1,
            rows: vec![
                ReferenceV1 {
                    offset: 0,
                    kind: IdentityKind::ContractHandle,
                    target: 10,
                },
                ReferenceV1 {
                    offset: 4,
                    kind: IdentityKind::DomainId,
                    target: 10,
                },
            ],
        };
        let mut linked = manifest;
        linked.prelink_entry_signatures[0].security_bindings[0].config =
            config_refs::encode(&[0; 8], refs.clone()).unwrap();
        let stored = linked.clone();
        let bundle =
            build_entry_metadata_bundle(&[linked.clone()], &[record.clone()], &active_modules)
                .unwrap();
        let h = EntryMetadataBundleHeaderV1::from_le_bytes(
            &bundle[..EntryMetadataBundleHeaderV1::BYTE_LEN],
        )
        .unwrap();
        let start = h.bindings_offset as usize;
        let b = EntrySecurityBindingImportV1::from_le_bytes(
            &bundle[start..start + EntrySecurityBindingImportV1::BYTE_LEN],
        )
        .unwrap();
        assert_eq!(
            &bundle[b.config_offset as usize..b.config_offset as usize + 8],
            &[0, 0, 0, 0, 7, 0, 0, 0]
        );
        assert_eq!(linked, stored);
        let mut missing = refs;
        missing.rows[1].target = 999;
        linked.prelink_entry_signatures[0].security_bindings[0].config =
            config_refs::encode(&[0; 8], missing).unwrap();
        assert!(build_entry_metadata_bundle(&[linked], &[record], &active_modules).is_err());
    }

    #[test]
    fn root_arguments_only_import_sender_slots_and_apply_builtin_policy_ceiling() {
        let manifest = ContractManifest {
            event_types: Vec::new(),
            contract_artifact_id: 10,
            entry_abi: EntryAbi {
                access_plan: EntryAbiAccessPlan {
                    argument_object_paths: vec![7, 9],
                    return_object_paths: Vec::new(),
                    object_bindings: vec![
                        ObjectPolicyBinding {
                            policy_id: txplane_abi::suite::stable_v1::entry_abi::OBJECT_POLICY_NONE,
                            source: ObjectSource::DomainBound,
                            bound_state_key: 11,
                            layout_constraint_ref: 0,
                        },
                        ObjectPolicyBinding {
                            policy_id:
                                txplane_abi::suite::stable_v1::entry_abi::OBJECT_POLICY_READ_ONLY,
                            source: ObjectSource::SenderProvided,
                            bound_state_key: 0,
                            layout_constraint_ref: 0,
                        },
                    ],
                },
                ..EntryAbi::default()
            },
            dependencies: Vec::new(),
            entry_hooks: Vec::new(),
            effect_bindings: Vec::new(),
            bound_state_slots: Vec::new(),
            bound_objects: Vec::new(),
            creatable_object_types: Vec::new(),
            prelink_entry_signatures: Vec::new(),
            call_imports: Vec::new(),
        };
        let declared = [ObjectInput {
            object_id: 100,
            version: 0,
            access_mode: AccessMode::WriteDelete,
        }];
        let objects = [ObjectSnapshot {
            id: 100,
            version: 0,
            owner: OwnerIdentity::Account(1),
            data: vec![1].into(),
            access_mode: AccessMode::WriteDelete,
        }];

        let records = build_root_argument_access(&declared, &objects, &manifest, false).unwrap();

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].value_path_id, 9);
        assert_eq!(records[0].rights, ObjectRights::READ);
    }

    #[test]
    fn root_arguments_publish_external_policy_authority_ceiling() {
        let manifest = ContractManifest {
            event_types: Vec::new(),
            contract_artifact_id: 10,
            entry_abi: EntryAbi {
                access_plan: EntryAbiAccessPlan {
                    argument_object_paths: vec![7],
                    return_object_paths: Vec::new(),
                    object_bindings: vec![ObjectPolicyBinding {
                        policy_id: txplane_abi::suite::stable_v1::entry_abi::OBJECT_POLICY_PIC_MIN,
                        source: ObjectSource::SenderProvided,
                        bound_state_key: 0,
                        layout_constraint_ref: 0,
                    }],
                },
                ..EntryAbi::default()
            },
            dependencies: Vec::new(),
            entry_hooks: Vec::new(),
            effect_bindings: Vec::new(),
            bound_state_slots: Vec::new(),
            bound_objects: Vec::new(),
            creatable_object_types: Vec::new(),
            prelink_entry_signatures: Vec::new(),
            call_imports: Vec::new(),
        };
        let declared = [ObjectInput {
            object_id: 100,
            version: 0,
            access_mode: AccessMode::Read,
        }];
        let objects = [ObjectSnapshot {
            id: 100,
            version: 0,
            owner: OwnerIdentity::Account(1),
            data: vec![1].into(),
            access_mode: AccessMode::Read,
        }];

        assert!(build_root_argument_access(&declared, &objects, &manifest, false).is_err());
        let records = build_root_argument_access(&declared, &objects, &manifest, true).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].rights, ObjectRights::READ);
    }

    #[test]
    fn host_handles_use_independent_namespaces() {
        let contract = host_handle(HOST_CONTRACT_RECORD_BASE, 0).unwrap();
        let domain = host_handle(HOST_DOMAIN_LOAD_BASE, 0).unwrap();
        let entry = host_handle(HOST_ENTRY_ABI_BASE, 0).unwrap();
        let object = host_handle(HOST_OBJECT_BASE, 0).unwrap();
        let mut unique = vec![contract, domain, entry, object];
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), 4);
        assert_ne!(contract, 1);
    }

    fn t6_test_package_parts() -> (
        Vec<(Artifact, ContractManifest)>,
        PackageDeploymentRecord,
        Vec<MemberDeploymentRecord>,
        Vec<PendingDomainDeployment>,
    ) {
        let artifact_ids = [11, 12, 13];
        let contracts = artifact_ids
            .into_iter()
            .map(|artifact_id| {
                (
                    Artifact::new(
                        artifact_id,
                        ArtifactKind::UserContract,
                        ArtifactFormat::FakeBytesV1,
                        vec![artifact_id as u8],
                    ),
                    ContractManifest {
                        contract_artifact_id: artifact_id,
                        ..ContractManifest::default()
                    },
                )
            })
            .collect();
        let layout = DomainLayoutV1 {
            version: txplane_abi::suite::stable_v1::domain_image::DOMAIN_LAYOUT_VERSION_V1,
            code_size: txplane_abi::suite::stable_v1::core::PAGE_SIZE,
            rodata_size: 0,
            data_size: txplane_abi::suite::stable_v1::core::PAGE_SIZE,
            heap_size: txplane_abi::suite::stable_v1::trust_group::MEMBER_ENVELOPE_CAPACITY_V1
                .next_multiple_of(txplane_abi::suite::stable_v1::core::PAGE_SIZE),
            stack_size: txplane_abi::suite::stable_v1::core::PAGE_SIZE,
        };
        let members = artifact_ids
            .into_iter()
            .enumerate()
            .map(|(unit_index, artifact_id)| MemberDeploymentRecord {
                package_id: 0,
                unit_index: unit_index as u32,
                member_index: unit_index as u32,
                contract_artifact_id: artifact_id,
                domain_claim: 7,
                content_hash: [artifact_id as u8; 32],
                domain_image_hash: [artifact_id as u8; 32],
                layout,
                runtime_data_offset: txplane_abi::suite::stable_v1::core::PAGE_SIZE + 4,
                group_import_count: u32::from(unit_index == 0),
                group_exports: if unit_index == 1 {
                    vec![crate::abi::MemberGroupExportV1 {
                        group_export_id: 0,
                        group_entry_offset: 0,
                    }]
                } else {
                    Vec::new()
                },
            })
            .collect();
        (
            contracts,
            PackageDeploymentRecord {
                id: 0,
                format_version: 1,
                bpa_hash: [7; 32],
                dependencies: vec![crate::abi::SYSTEM_PACKAGE_ID],
                members: artifact_ids.to_vec(),
            },
            members,
            vec![PendingDomainDeployment {
                domain_claim: 7,
                members: artifact_ids.to_vec(),
                link_bindings: vec![LinkBindingV1 {
                    caller_member_index: 0,
                    import_id: 0,
                    callee_member_index: 1,
                    group_export_id: 0,
                }],
            }],
        )
    }

    fn call_binding_test_state() -> (MemoryLedger, Vec<ContractManifest>) {
        let mut ledger = MemoryLedger::new();
        for artifact_id in [10, 20] {
            ledger
                .register_artifact(Artifact::new(
                    artifact_id,
                    ArtifactKind::UserContract,
                    ArtifactFormat::FakeBytesV1,
                    vec![artifact_id as u8],
                ))
                .expect("contract artifact");
        }
        let caller = ContractManifest {
            contract_artifact_id: 10,
            dependencies: vec![20],
            call_imports: vec![ContractCallImport {
                import_id: 0,
                target_contract_artifact_id: 20,
                target_entry_id: 0,
            }],
            ..ContractManifest::default()
        };
        let target = ContractManifest {
            contract_artifact_id: 20,
            ..ContractManifest::default()
        };
        ledger
            .register_contract_manifest(caller.clone())
            .expect("caller manifest");
        ledger
            .register_contract_manifest(target.clone())
            .expect("target manifest");
        (ledger, vec![caller, target])
    }

    #[test]
    fn t6_call_binding_rejects_missing_target_entry() {
        let (ledger, mut manifests) = call_binding_test_state();
        assert_eq!(
            build_call_binding_imports(&manifests, &ledger)
                .expect("declared cross-domain target entry")
                .len(),
            1
        );
        manifests[0].call_imports[0].target_entry_id = 9;

        let error = build_call_binding_imports(&manifests, &ledger)
            .expect_err("an undeclared target EntryID must fail during transaction preparation");
        assert_eq!(error.code, ErrorCode::InvalidManifest);
        assert!(error.message.contains("EntryID"), "{}", error.message);
    }

    #[test]
    fn t6_call_binding_rejects_same_domain_target() {
        let (mut ledger, manifests) = call_binding_test_state();
        ledger
            .register_domain_binding(DomainBindingRecord {
                id: 1000,
                members: vec![
                    DomainMemberRef {
                        contract_artifact_id: 10,
                        code_artifact_id: 10,
                    },
                    DomainMemberRef {
                        contract_artifact_id: 20,
                        code_artifact_id: 20,
                    },
                ],
                link_bindings: Vec::new(),
            })
            .expect("test-only legacy domain fixture");

        let error = build_call_binding_imports(&manifests, &ledger)
            .expect_err("same-domain external CallImport must use GroupImport instead");
        assert_eq!(error.code, ErrorCode::InvalidManifest);
        assert!(error.message.contains("same-domain"), "{}", error.message);
    }

    #[test]
    fn t6_deployment_is_atomic_and_freezes_the_group_directory() {
        let mut ledger = MemoryLedger::new();
        let (contracts, package, members, mut domains) = t6_test_package_parts();
        domains[0].link_bindings[0].group_export_id = 1;
        let before = ledger.snapshot();

        let error = ledger
            .deploy_bpa_package_from_account(contracts, package, members, domains, 1)
            .unwrap_err();

        assert_eq!(error.code, ErrorCode::InvalidManifest);
        assert_eq!(ledger.snapshot(), before);
        assert!(ledger.artifact(11).is_err());

        let (contracts, package, members, domains) = t6_test_package_parts();
        let package_id = ledger
            .deploy_bpa_package_from_account(contracts, package, members, domains, 1)
            .unwrap();
        assert_eq!(
            package_id,
            crate::abi::FIRST_USER_PACKAGE_ID,
            "a failed deployment must leave the PackageID available"
        );
        assert_eq!(
            ledger.package(package_id).unwrap().members,
            vec![11, 12, 13]
        );
        let (binding, member_index) = ledger.domain_binding_for_contract(12).unwrap();
        assert_eq!(member_index, 1);
        assert_eq!(binding.members.len(), 3);
        assert_eq!(binding.link_bindings.len(), 1);
    }

    #[test]
    fn t6_load_plan_selects_the_minimal_closed_member_set_and_keeps_holes() {
        let mut ledger = MemoryLedger::new();
        let (contracts, package, members, domains) = t6_test_package_parts();
        ledger
            .deploy_bpa_package_from_account(contracts, package, members, domains, 1)
            .unwrap();

        let (dependencies, manifests) = resolve_contract_closure(&ledger, 11).unwrap();
        assert_eq!(dependencies, vec![12]);
        let imports = build_contract_imports(&manifests, &ledger).unwrap();
        let plans = build_domain_load_plans(
            &manifests,
            &imports,
            &ledger,
            txplane_abi::suite::stable_v1::SUITE_ID,
        )
        .unwrap();

        assert_eq!(imports.len(), 2, "unrelated member C must not receive a ContractHandle");
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].load_member_set, vec![0, 1]);
        assert_eq!(plans[0].members.len(), 3, "the full layout must preserve the gap for member C");
        assert!(plans[0].members[2].member_base_offset > plans[0].members[1].member_base_offset);
    }

    #[test]
    fn t6_load_plan_recursively_closes_group_links() {
        let mut ledger = MemoryLedger::new();
        let (contracts, package, mut members, mut domains) = t6_test_package_parts();
        members[1].group_import_count = 1;
        members[2].group_exports = vec![crate::abi::MemberGroupExportV1 {
            group_export_id: 0,
            group_entry_offset: 0,
        }];
        domains[0].link_bindings.push(LinkBindingV1 {
            caller_member_index: 1,
            import_id: 0,
            callee_member_index: 2,
            group_export_id: 0,
        });
        ledger
            .deploy_bpa_package_from_account(contracts, package, members, domains, 1)
            .unwrap();

        let (dependencies, manifests) = resolve_contract_closure(&ledger, 11).unwrap();
        assert_eq!(dependencies, vec![12, 13]);
        let imports = build_contract_imports(&manifests, &ledger).unwrap();
        let plans = build_domain_load_plans(
            &manifests,
            &imports,
            &ledger,
            txplane_abi::suite::stable_v1::SUITE_ID,
        )
        .unwrap();
        assert_eq!(plans[0].load_member_set, vec![0, 1, 2]);
    }

    #[test]
    fn multi_member_domain_keeps_frozen_member_indices_and_domain_sorted_state() {
        let mut ledger = MemoryLedger::new();
        ledger
            .register_object_type(ObjectType {
                id: 7,
                layout_ref: 9,
                max_logical_length: 64,
                transfer_policy: ObjectTransferPolicy::default(),
            })
            .unwrap();
        for (contract, object, key) in [(10, 100, 7), (20, 200, 11), (30, 300, 9)] {
            ledger
                .register_artifact(Artifact::new(
                    contract,
                    ArtifactKind::UserContract,
                    ArtifactFormat::FakeBytesV1,
                    vec![contract as u8],
                ))
                .unwrap();
            ledger
                .put_genesis_object(LedgerObject {
                    id: object,
                    version: 0,
                    owner: OwnerIdentity::Account(1),
                    object_type_id: 7,
                    data: vec![object as u8],
                })
                .unwrap();
            ledger
                .register_contract_manifest(ContractManifest {
        event_types: Vec::new(),
                    contract_artifact_id: contract,
                    entry_abi: EntryAbi::default(),
                    dependencies: Vec::new(),
                    entry_hooks: Vec::new(),
                    effect_bindings: Vec::new(),
                    bound_state_slots: vec![BoundStateSlot {
                        bound_state_key: key,
                        object_type_id: 7,
                        access_mode: AccessMode::Write,
                    }],
                    bound_objects: vec![BoundObject {
                        object_id: object,
                        bound_state_key: key,
                        access_mode: AccessMode::Write,
                    }],
                    creatable_object_types: Vec::new(),
                    prelink_entry_signatures: Vec::new(),
                    call_imports: Vec::new(),
                })
                .unwrap();
        }
        ledger
            .register_domain_binding(DomainBindingRecord {
                id: 1000,
                // Freeze in the reverse of the canonical contract order in ContractImports deliberately.
                members: vec![
                    DomainMemberRef {
                        contract_artifact_id: 30,
                        code_artifact_id: 30,
                    },
                    DomainMemberRef {
                        contract_artifact_id: 10,
                        code_artifact_id: 10,
                    },
                ],
                link_bindings: Vec::new(),
            })
            .unwrap();

        let manifests = [10, 20, 30]
            .into_iter()
            .map(|id| ledger.contract_manifest(id).unwrap().clone())
            .collect::<Vec<_>>();
        let imports = build_contract_imports(&manifests, &ledger).unwrap();
        assert_eq!(
            imports
                .iter()
                .map(|import| (import.domain_id, import.member_index))
                .collect::<Vec<_>>(),
            vec![(0, 1), (1, 0), (0, 0)]
        );
        assert_eq!(imports[0].domain_load_handle, imports[2].domain_load_handle);
        assert!(imports.iter().all(|import| {
            import.member_base_offset
                == txplane_abi::suite::stable_v1::layout::TXPLANE_SLOT_IMAGE_OFFSET
        }));
        assert_eq!(
            imports[0].create_type_set_ref,
            imports[2].create_type_set_ref
        );
        assert_eq!(
            imports[0].bound_state_key_set_ref,
            imports[2].bound_state_key_set_ref
        );

        let objects = [100, 200, 300]
            .into_iter()
            .map(|id| {
                let object = ledger.object(id).unwrap();
                ObjectSnapshot {
                    id,
                    version: object.version,
                    owner: object.owner,
                    data: object.data.clone().into(),
                    access_mode: AccessMode::Write,
                }
            })
            .collect::<Vec<_>>();
        let accesses = build_bound_state_access(&manifests, &objects, &imports, &ledger).unwrap();
        assert_eq!(
            accesses
                .iter()
                .map(|access| {
                    (
                        imports[access.contract_handle as usize].domain_id,
                        access.bound_state_key,
                    )
                })
                .collect::<Vec<_>>(),
            vec![(0, 7), (0, 9), (1, 11)]
        );
        let mut plan = EntryAbiAccessPlan {
            argument_object_paths: vec![0],
            return_object_paths: Vec::new(),
            object_bindings: vec![ObjectPolicyBinding {
                policy_id: txplane_abi::suite::stable_v1::entry_abi::OBJECT_POLICY_NONE,
                source: ObjectSource::DomainBound,
                bound_state_key: 9,
                layout_constraint_ref: 1,
            }],
        };
        // Same domain, including a different member's binding, is authoritative.
        validate_root_bound_access(&plan, 0, &imports, &accesses).unwrap();
        assert_eq!(
            validate_root_bound_access(&plan, 1, &imports, &accesses)
                .unwrap_err()
                .code,
            ErrorCode::InvalidTransaction
        );
        assert!(validate_root_bound_access(&plan, 0, &imports, &[]).is_err());
        plan.object_bindings[0].bound_state_key = 99;
        assert!(validate_root_bound_access(&plan, 0, &imports, &accesses).is_err());
        // A by-value receiver may target a currently empty declared slot.
        plan.object_bindings[0].source = ObjectSource::SenderProvided;
        validate_root_bound_access(&plan, 0, &imports, &accesses).unwrap();
        validate_root_bound_access(&EntryAbiAccessPlan::default(), 0, &imports, &[]).unwrap();
    }
}
