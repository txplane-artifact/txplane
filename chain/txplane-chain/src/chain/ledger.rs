use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "foundation-e2e")]
use std::sync::{Arc, Mutex};

use crate::{
    abi::{
        AccessMode, ArgumentLayout, Artifact, ArtifactFormat, ArtifactId, ArtifactKind,
        BoundObject, BoundStateSlot, ContractManifest, DomainBindingId, DomainBindingRecord,
        DomainMemberRef, EffectAuthority, ExecutionPackage, ExecutionProfile,
        FIRST_USER_PACKAGE_ID, FeeSettlement, FeeTerms, KCallBinding, LedgerOperation,
        MemberDeploymentRecord, ObjectId, ObjectImport, ObjectMaterial, ObjectType, OwnerIdentity,
        OwnershipMaterial, OwnershipRecipient, PackageDeploymentRecord, PackageId, ProfileId,
        SYSTEM_PACKAGE_ID, SealedWrite, KernelConfigSnapshot, PersistentObjectSnapshot,
        SystemHookBinding, SystemHookKind, TransactionId, VmKind, encode_execution_profile,
    },
    error::{ChainError, ErrorCode},
};
#[path = "coin_economics.rs"]
mod coin_economics;
pub use coin_economics::{NativeCoinEconomy, NativeCoinGenesis, TX_GAS_TYPE};
#[path = "coin_migration.rs"]
mod coin_migration;
pub use coin_migration::{CoinMigrationPlan, CoinMigrationReport, LegacyCoinObject};

use sha2::{Digest, Sha256};
use txplane_abi::suite::stable_v1::{
    artifact::{ArtifactRefV1, KernelReleaseRefV1, ModuleRefV1},
    execution_profile::{
        OBJECT_DELETE_OWNER, ObjectTypeRuntimeEntryV1, object_delete_policy_is_known,
    },
    kernel_config::{
        ActivatedErrorCodeV1, ConfigError, ConfigTableRefV1, FunctionKCallBindingV1,
        FunctionModuleActivationV1, KCallSecurityBindingV1, KernelDomainConfigV2,
        PolicyModuleActivationV1, ScheduledConfigUpdateV1, SecurityModuleActivationV1,
        SystemHookBindingV1, rebase_function_module_kcall_slices,
        rebase_security_module_indices,
    },
};

fn suite4_object_delete_policy(
    package: &ExecutionPackage,
    object_type_id: u32,
) -> Result<u32, ChainError> {
    let snapshot = package.kernel_config.as_ref().ok_or_else(|| {
        ChainError::new(
            ErrorCode::InvalidEffect,
            "delete has no frozen kernel configuration",
        )
    })?;
    suite4_object_delete_policy_from_snapshot(snapshot, object_type_id)
}

fn suite4_object_delete_policy_from_snapshot(
    snapshot: &KernelConfigSnapshot,
    object_type_id: u32,
) -> Result<u32, ChainError> {
    let config = KernelDomainConfigV2::decode_and_validate(&snapshot.encoded).map_err(|error| {
        ChainError::new(
            ErrorCode::InvalidEffect,
            format!("invalid frozen kernel configuration: {error:?}"),
        )
    })?;
    let reference = config.object_type_directory_ref;
    let directory = snapshot
        .referenced_objects
        .iter()
        .find(|object| {
            object.object_id == reference.artifact_id
                && object.object_version == reference.artifact_version
        })
        .ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidEffect,
                "delete has no frozen object-type directory",
            )
        })?;
    if directory.data.len() % ObjectTypeRuntimeEntryV1::BYTE_LEN != 0 {
        return Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "object-type directory has a partial row",
        ));
    }
    let mut previous = None;
    let mut selected = None;
    for bytes in directory
        .data
        .chunks_exact(ObjectTypeRuntimeEntryV1::BYTE_LEN)
    {
        let row = ObjectTypeRuntimeEntryV1::from_le_bytes(bytes).ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidEffect,
                "object-type directory row is malformed",
            )
        })?;
        if row.object_type_id == 0
            || previous.is_some_and(|prior| prior >= row.object_type_id)
            || !object_delete_policy_is_known(row.delete_policy)
        {
            return Err(ChainError::new(
                ErrorCode::InvalidEffect,
                "object-type directory is non-canonical",
            ));
        }
        if row.object_type_id == object_type_id {
            selected = Some(row.delete_policy);
        }
        previous = Some(row.object_type_id);
    }
    selected.ok_or_else(|| {
        ChainError::new(
            ErrorCode::InvalidEffect,
            "delete references an unknown object type",
        )
    })
}

#[cfg(test)]
mod create_namespace_tests {
    use super::*;
    use txplane_abi::suite::stable_v1::domain_table::SYSTEM_OBJECT_TYPE_PREFIX;

    #[test]
    fn direct_manifest_cannot_bypass_registered_defining_code() {
        let mut ledger = MemoryLedger::new();
        ledger.register_object_type(ObjectType { id: 7, layout_ref: 9,
            max_logical_length: 4096, transfer_policy: Default::default() }).unwrap();
        let id = ledger.register_genesis_type_definition(10, 7).unwrap();
        let mut manifest = ContractManifest { contract_artifact_id: 10,
            entry_abi: crate::abi::EntryAbi { abi_version: 1, ..Default::default() },
            creatable_object_types: vec![id], ..Default::default() };
        ledger.check_contract_manifest(&manifest, ArtifactKind::UserContract, false).unwrap();
        manifest.contract_artifact_id = 11;
        let error = ledger.check_contract_manifest(&manifest, ArtifactKind::UserContract, false).unwrap_err();
        assert!(error.message.contains("another code object"));
    }

    #[test]
    fn registered_system_layout_does_not_confer_user_create_authority() {
        let mut ledger = MemoryLedger::new();
        for id in [7, 0x8a12_0001, SYSTEM_OBJECT_TYPE_PREFIX | 1, SYSTEM_OBJECT_TYPE_PREFIX | 99] {
            ledger.register_object_type(ObjectType { id, layout_ref: 1,
                max_logical_length: 4096, transfer_policy: Default::default() }).unwrap();
        }
        for id in [SYSTEM_OBJECT_TYPE_PREFIX | 1, SYSTEM_OBJECT_TYPE_PREFIX | 99] {
            let manifest = ContractManifest { contract_artifact_id: 10,
                entry_abi: crate::abi::EntryAbi { abi_version: 1, ..Default::default() },
                creatable_object_types: vec![id], ..Default::default() };
            let before = ledger.snapshot();
            for genesis in [false, true] {
                let error = ledger.check_contract_manifest(&manifest, ArtifactKind::UserContract, genesis).unwrap_err();
                assert_eq!(error.code, ErrorCode::InvalidManifest);
                assert!(error.message.contains("Kernel namespace"));
            }
            assert!(ledger.intern_create_type_set(&[id]).is_err());
            assert!(before.rollback_state_eq(&ledger.snapshot()));
        }
        let user = ContractManifest { contract_artifact_id: 10,
            entry_abi: crate::abi::EntryAbi { abi_version: 1, ..Default::default() },
            creatable_object_types: vec![7, 0x8a12_0001], ..Default::default() };
        ledger.check_contract_manifest(&user, ArtifactKind::UserContract, false).unwrap();
        assert_ne!(ledger.intern_create_type_set(&user.creatable_object_types).unwrap(), 0);
    }
}

#[cfg(test)]
mod suite4_delete_policy_tests {
    use super::*;
    use txplane_abi::suite::stable_v1::{
        artifact::{ArtifactRefV1, KernelReleaseRefV1},
        execution_profile::{
            OBJECT_DELETE_FORBIDDEN, OBJECT_DELETE_MODULE_ONLY, OBJECT_DELETE_OWNER,
        },
    };

    fn snapshot(rows: &[ObjectTypeRuntimeEntryV1]) -> KernelConfigSnapshot {
        let config = KernelDomainConfigV2 {
            total_size: KernelDomainConfigV2::BYTE_LEN as u32,
            base_kernel_release_ref: KernelReleaseRefV1::new(20, 1),
            cost_schedule_ref: ArtifactRefV1::new(30, 0),
            resource_limits_ref: ArtifactRefV1::new(31, 0),
            object_type_directory_ref: ArtifactRefV1::new(32, 0),
            ..Default::default()
        };
        let mut encoded = vec![0; KernelDomainConfigV2::BYTE_LEN];
        config
            .encode_fixed(&mut encoded, [&[]; 9])
            .expect("fixed config");
        KernelConfigSnapshot {
            object_id: 40,
            object_version: 0,
            block_height: 0,
            encoded,
            referenced_objects: vec![PersistentObjectSnapshot {
                object_id: 32,
                object_version: 0,
                object_type_id: 7,
                data: rows.iter().flat_map(|row| row.to_le_bytes()).collect(),
            }],
        }
    }

    fn row(object_type_id: u32, delete_policy: u32) -> ObjectTypeRuntimeEntryV1 {
        ObjectTypeRuntimeEntryV1 {
            object_type_id,
            object_layout_ref: 1,
            owner_access_rights: 3,
            transfer_flags: 0,
            delete_policy,
            effect_projection: 0,
            max_logical_length: 4096,
            capacity_length: 4096,
        }
    }

    #[test]
    fn frozen_object_type_directory_is_the_delete_policy_authority() {
        for policy in [
            OBJECT_DELETE_OWNER,
            OBJECT_DELETE_MODULE_ONLY,
            OBJECT_DELETE_FORBIDDEN,
        ] {
            assert_eq!(
                suite4_object_delete_policy_from_snapshot(&snapshot(&[row(7, policy)]), 7).unwrap(),
                policy
            );
        }
        assert!(suite4_object_delete_policy_from_snapshot(&snapshot(&[row(7, 0)]), 7).is_err());
        assert!(
            suite4_object_delete_policy_from_snapshot(&snapshot(&[row(7, u32::MAX)]), 7).is_err()
        );
    }

    #[test]
    fn delete_policy_lookup_validates_the_whole_frozen_directory() {
        let malformed_tail = snapshot(&[row(7, OBJECT_DELETE_OWNER), row(8, 0)]);
        assert!(suite4_object_delete_policy_from_snapshot(&malformed_tail, 7).is_err());
        let duplicate = snapshot(&[row(7, OBJECT_DELETE_OWNER), row(7, OBJECT_DELETE_FORBIDDEN)]);
        assert!(suite4_object_delete_policy_from_snapshot(&duplicate, 7).is_err());
        assert!(
            suite4_object_delete_policy_from_snapshot(
                &snapshot(&[row(7, OBJECT_DELETE_OWNER)]),
                8,
            )
            .is_err()
        );
    }
}

pub use crate::abi::LedgerObject;

fn validate_suite4_artifact_object(artifact: &Artifact) -> Result<(), ChainError> {
    use txplane_abi::suite::stable_v1::{artifact as wire, kernel_module};

    let invalid = |detail: &str| {
        ChainError::new(
            ErrorCode::DeploymentVerificationFailed,
            format!("invalid artifact object: {detail}"),
        )
    };
    match artifact.kind {
        ArtifactKind::KernelImage => {
            artifact
                .content
                .checked_kernel_release()
                .map_err(|error| invalid(&format!("kernel release: {error:?}")))?;
            if !artifact.content.kernel_execution_config_matches() {
                return Err(invalid("Kernel execution configuration identity mismatch"));
            }
        }
        ArtifactKind::Service | ArtifactKind::SecurityModule | ArtifactKind::PolicyModule => {
            let metadata = wire::validate_module_artifact(&artifact.content)
                .map_err(|error| invalid(&format!("module: {error:?}")))?;
            let expected = match artifact.kind {
                ArtifactKind::Service => kernel_module::KERNEL_MODULE_KIND_FUNCTION,
                ArtifactKind::SecurityModule => kernel_module::KERNEL_MODULE_KIND_SECURITY,
                ArtifactKind::PolicyModule => kernel_module::KERNEL_MODULE_KIND_POLICY,
                _ => unreachable!(),
            };
            if metadata.module_kind != expected {
                return Err(invalid(
                    "outer artifact kind differs from ModuleArtifact kind",
                ));
            }
        }
        ArtifactKind::UserContract | ArtifactKind::PrelinkedImage | ArtifactKind::Manifest => {
            return Err(invalid(
                "TXAR format is reserved for kernel releases and kernel-domain modules",
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LedgerSnapshot {
    pub(super) catalog: std::sync::Arc<FrozenCatalog>,
    pub(super) objects: BTreeMap<ObjectId, LedgerObject>,
    pub(super) gas_objects: BTreeMap<ObjectId, GasObject>,
    pub(super) locked_gas_objects: BTreeMap<ObjectId, u32>,
    pub(super) next_gas_handle: u32,
    pub(super) next_object_id: ObjectId,
    pub(super) coin_uids: BTreeMap<[u8; 32], ObjectId>,
    pub(super) coin_registered: bool,
    pub(super) native_coin: Option<NativeCoinEconomy>,
    pub(super) coin_migrations: BTreeMap<u64, CoinMigrationReport>,
    pub(super) bound_state_bindings: BTreeMap<(ArtifactId, u32), ObjectId>,
    /// Present only when the snapshot was captured through `TransactionRunner`.
    /// The ledger itself does not own block height, but runner restore must move
    /// the height and the derived active profile back as one atomic state.
    runner_block_height: Option<u64>,
    runner_environment: Option<(u64, u64, u64)>,
    runner_epoch_history: BTreeMap<u64, crate::chain::runner::EpochTransition>,
    runner_epoch_system_invocations: BTreeSet<u64>,
    runner_runtime_suite_id: Option<u32>,
    /// Kernel configuration view frozen at the runner's block boundary. This can be
    /// older than the durable config above when governance appended a future
    /// update earlier in the same block.
    runner_suite4_kernel_config: Option<KernelConfigSnapshot>,
}

#[cfg(feature = "foundation-e2e")]
impl LedgerSnapshot {
    /// E02 genesis layout selection, before any measured invocation. Only the
    /// native authority representation changes; body, version and fees do not.
    pub fn unbind_genesis_for_experiment(
        &mut self,
        contract: ArtifactId,
        key: u32,
        caller: u64,
    ) -> Result<(), ChainError> {
        let domain = *self.contract_domains.get(&contract).ok_or_else(|| {
            ChainError::new(ErrorCode::InvalidManifest, "experiment domain absent")
        })?;
        let id = *self
            .bound_state_bindings
            .get(&(domain, key))
            .ok_or_else(|| {
                ChainError::new(ErrorCode::InvalidManifest, "experiment binding absent")
            })?;
        let object = self.objects.get_mut(&id).ok_or_else(|| {
            ChainError::new(ErrorCode::ObjectNotFound, "experiment object absent")
        })?;
        if object.version != 0 || object.owner != OwnerIdentity::Contract(contract) {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "not genesis authority",
            ));
        }
        object.owner = OwnerIdentity::Account(caller);
        self.bound_state_bindings.remove(&(domain, key));
        Ok(())
    }

    /// Read-only durable binding evidence; cannot create execution authority.
    pub fn bound_state_binding_for_experiment(
        &self,
        contract: ArtifactId,
        key: u32,
    ) -> Option<ObjectId> {
        self.bound_state_bindings
            .get(&(*self.contract_domains.get(&contract)?, key))
            .copied()
    }

    /// Controlled corruption of a detached experiment snapshot. Never exposed
    /// in production builds or accepted through transaction/wire data.
    pub fn corrupt_bound_source_for_experiment(
        &mut self,
        contract: ArtifactId,
        key: u32,
        fault: &str,
    ) -> Result<String, ChainError> {
        let domain = *self.contract_domains.get(&contract).ok_or_else(|| {
            ChainError::new(ErrorCode::InvalidManifest, "experiment contract absent")
        })?;
        let object_id = *self
            .bound_state_bindings
            .get(&(domain, key))
            .ok_or_else(|| {
                ChainError::new(ErrorCode::InvalidManifest, "experiment binding absent")
            })?;
        let before = format!(
            "{:?}",
            (
                self.bound_state_bindings.get(&(domain, key)),
                self.objects.get(&object_id)
            )
        );
        match fault {
            "missing_binding" => {
                self.bound_state_bindings.remove(&(domain, key));
            }
            "wrong_key" => {
                self.bound_state_bindings.remove(&(domain, key));
                self.bound_state_bindings
                    .insert((domain, key + 100), object_id);
            }
            "wrong_owner" => {
                self.objects.get_mut(&object_id).unwrap().owner = OwnerIdentity::Account(999);
            }
            "forged_code_owner" => {
                self.objects.get_mut(&object_id).unwrap().owner = OwnerIdentity::Contract(u64::MAX);
            }
            "wrong_domain" => {
                self.bound_state_bindings.remove(&(domain, key));
                self.bound_state_bindings.insert((u64::MAX, key), object_id);
            }
            "wrong_type" => {
                self.objects.get_mut(&object_id).unwrap().object_type_id = u32::MAX;
            }
            _ => {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "unknown experiment corruption",
                ));
            }
        }
        let after = format!(
            "{:?}",
            (
                self.bound_state_bindings.get(&(domain, key)),
                self.objects.get(&object_id)
            )
        );
        if before == after {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "experiment corruption did not change state",
            ));
        }
        Ok(format!("{fault}: {before} -> {after}"))
    }
}

impl LedgerSnapshot {
    /// Compare all durable acceptance state while ignoring only the opaque,
    /// process-local gas-lock handle allocator. The lock table itself remains
    /// part of the comparison, so a leaked lock cannot be hidden.
    #[must_use]
    pub fn durable_eq(&self, other: &Self) -> bool {
        let mut left = self.clone();
        let mut right = other.clone();
        left.next_gas_handle = 0;
        right.next_gas_handle = 0;
        left == right
    }

    /// Stable host evidence across the serial and sharded representations.
    /// Every catalog field participates; only the opaque Gas handle allocator is omitted.
    pub fn durable_evidence(&self) -> serde_json::Value {
        let mut catalog = Sha256::new();
        catalog.update(format!("artifacts={:?}\n", self.artifacts).as_bytes());
        catalog.update(format!("profiles={:?}\n", self.profiles).as_bytes());
        catalog.update(format!("contract_manifests={:?}\n", self.contract_manifests).as_bytes());
        catalog.update(format!("active_profile={:?}\n", self.active_profile).as_bytes());
        catalog.update(format!("object_types={:?}\n", self.object_types).as_bytes());
        catalog.update(format!("declared_object_types={:?}\nobject_type_definers={:?}\nnext_declared_object_type={}\ndeclared_type_templates={:?}\n",
            self.declared_object_types, self.object_type_definers, self.next_declared_object_type,
            self.declared_type_templates).as_bytes());
        catalog.update(format!("fee_terms={:?}\n", self.fee_terms).as_bytes());
        catalog.update(format!("create_type_sets={:?}\n", self.create_type_sets).as_bytes());
        catalog.update(
            format!(
                "next_create_type_set_ref={:?}\n",
                self.next_create_type_set_ref
            )
            .as_bytes(),
        );
        catalog.update(
            format!(
                "contract_create_type_sets={:?}\n",
                self.contract_create_type_sets
            )
            .as_bytes(),
        );
        catalog
            .update(format!("bound_state_key_sets={:?}\n", self.bound_state_key_sets).as_bytes());
        catalog.update(
            format!(
                "next_bound_state_key_set_ref={:?}\n",
                self.next_bound_state_key_set_ref
            )
            .as_bytes(),
        );
        catalog.update(
            format!(
                "contract_bound_state_key_sets={:?}\n",
                self.contract_bound_state_key_sets
            )
            .as_bytes(),
        );
        catalog.update(
            format!(
                "contract_bound_state_slots={:?}\n",
                self.contract_bound_state_slots
            )
            .as_bytes(),
        );
        catalog.update(format!("domain_bindings={:?}\n", self.domain_bindings).as_bytes());
        catalog.update(format!("contract_domains={:?}\n", self.contract_domains).as_bytes());
        catalog.update(
            format!(
                "domain_create_type_sets={:?}\n",
                self.domain_create_type_sets
            )
            .as_bytes(),
        );
        catalog.update(
            format!(
                "domain_bound_state_key_sets={:?}\n",
                self.domain_bound_state_key_sets
            )
            .as_bytes(),
        );
        catalog.update(
            format!("next_domain_binding_id={:?}\n", self.next_domain_binding_id).as_bytes(),
        );
        catalog.update(format!("packages={:?}\n", self.packages).as_bytes());
        catalog.update(format!("package_members={:?}\n", self.package_members).as_bytes());
        catalog.update(format!("next_package_id={:?}\n", self.next_package_id).as_bytes());
        catalog
            .update(format!("kernel_domain_config={:?}\n", self.kernel_domain_config).as_bytes());
        // Preserve the type labels used in the experiment's catalog hash.
        let config_for_digest = format!("{:?}", self.kernel_artifact_config)
            .replace("KernelArtifactConfig {", "Suite4KernelDomainConfig {")
            .replace("BuiltinSecurityActivation {", "Suite4SecurityBuiltinActivation {")
            .replace("BuiltinSecurityRegistration {", "Suite4SecurityBuiltinUpdate {");
        catalog.update(format!("suite4_kernel_domain_config={config_for_digest}\n").as_bytes());
        catalog.update(
            format!(
                "candidate_kernel_images={:?}\n",
                self.candidate_kernel_images
            )
            .as_bytes(),
        );
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        serde_json::json!({
            "catalog_sha256": hex(&catalog.finalize()),
            "objects": self.objects.values().map(|o| serde_json::json!({"id":o.id,"version":o.version,"owner":format!("{:?}",o.owner),"type":o.object_type_id,"data":hex(&o.data)})).collect::<Vec<_>>(),
            "gas": self.gas_objects.values().map(|g|serde_json::json!({"id":g.id,"version":g.version,"owner":g.owner,"balance":g.balance,"type":g.object_type_id})).collect::<Vec<_>>(),
            "bindings":self.bound_state_bindings.iter().map(|(&(d,k),&id)|(d,k,id)).collect::<Vec<_>>(),
            "next_object_id":self.next_object_id,"gas_locks":self.locked_gas_objects,
            "block_height":self.runner_block_height,"suite_id":self.runner_runtime_suite_id,
            "block_config":format!("{:?}",self.runner_suite4_kernel_config),
        })
    }
    /// Check rollback of a rejected transaction. Exclude only the separately settled gas balance/version and the
    /// process-local lock handle count. Compare the lock table, allocator, business objects and all configuration.
    /// Verify fees separately.
    #[must_use]
    pub fn rollback_state_eq(&self, other: &Self) -> bool {
        let mut normalized = self.clone();
        for (id, gas) in &mut normalized.gas_objects {
            if let Some(settled) = other.gas_objects.get(id) {
                gas.balance = settled.balance;
                gas.version = settled.version;
            }
        }
        normalized.next_gas_handle = other.next_gas_handle;
        if let (Some(before), Some(after)) = (&mut normalized.native_coin, &other.native_coin) {
            before.fee_pool = after.fee_pool;
            for bank in normalized.objects.values_mut().filter(|object| {
                object.object_type_id == txplane_abi::suite::stable_v1::coin::CURRENCY_REGISTRY_TYPE
                    && object.data.len() == 178
            }) {
                if let Some(settled) = other.objects.get(&bank.id) {
                    bank.data[162..170].copy_from_slice(&settled.data[162..170]);
                    bank.version = settled.version;
                }
            }
        }
        normalized == *other
    }

    pub(crate) fn with_runner_context(
        mut self,
        block_height: u64,
        environment: (u64, u64, u64),
        epoch_history: BTreeMap<u64, crate::chain::runner::EpochTransition>,
        epoch_system_invocations: BTreeSet<u64>,
        kernel_config: Option<KernelConfigSnapshot>,
        runtime_suite_id: u32,
    ) -> Self {
        self.runner_block_height = Some(block_height);
        self.runner_environment = Some(environment);
        self.runner_epoch_history = epoch_history;
        self.runner_epoch_system_invocations = epoch_system_invocations;
        self.runner_runtime_suite_id = Some(runtime_suite_id);
        self.runner_suite4_kernel_config = kernel_config;
        self
    }

    pub(crate) fn runner_environment(&self) -> Option<(u64, u64, u64)> {
        self.runner_environment
    }
    pub(crate) fn runner_epoch_system_invocations(&self) -> &BTreeSet<u64> {
        &self.runner_epoch_system_invocations
    }
    pub(crate) fn runner_epoch_history(
        &self,
    ) -> &BTreeMap<u64, crate::chain::runner::EpochTransition> {
        &self.runner_epoch_history
    }

    pub(crate) const fn runner_block_height(&self) -> Option<u64> {
        self.runner_block_height
    }

    pub(crate) const fn runner_runtime_suite_id(&self) -> Option<u32> {
        self.runner_runtime_suite_id
    }

    pub(crate) fn runner_suite4_kernel_config(&self) -> Option<&KernelConfigSnapshot> {
        self.runner_suite4_kernel_config.as_ref()
    }
}

#[cfg(test)]
mod rollback_snapshot_tests {
    use super::*;

    #[test]
    fn rollback_comparison_preserves_business_allocators_and_locks() {
        let before = LedgerSnapshot::default();
        let mut after = before.clone();
        after.next_gas_handle = 9;
        assert!(before.rollback_state_eq(&after));
        after.next_object_id = 1;
        assert!(!before.rollback_state_eq(&after));
        after.next_object_id = 0;
        after.locked_gas_objects.insert(90, 1);
        assert!(!before.rollback_state_eq(&after));
        after.locked_gas_objects.clear();
        after.active_profile = Some(7);
        assert!(!before.rollback_state_eq(&after));
    }

    #[test]
    fn rollback_comparison_only_ignores_gas_balance_and_version() {
        let mut before = LedgerSnapshot::default();
        before.gas_objects.insert(
            90,
            GasObject {
                id: 90,
                version: 0,
                owner: 1,
                balance: 1000,
                object_type_id: 1,
            },
        );
        let mut after = before.clone();
        let gas = after.gas_objects.get_mut(&90).unwrap();
        gas.balance = 900;
        gas.version = 1;
        assert!(before.rollback_state_eq(&after));
        after.gas_objects.get_mut(&90).unwrap().owner = 2;
        assert!(!before.rollback_state_eq(&after));
        after.gas_objects.remove(&90);
        assert!(!before.rollback_state_eq(&after));
        after = before.clone();
        after.objects.insert(
            500,
            LedgerObject {
                id: 500,
                version: 0,
                owner: crate::abi::OwnerIdentity::Account(1),
                object_type_id: 1,
                data: vec![19],
            },
        );
        assert!(!before.rollback_state_eq(&after));
    }
}

/// Immutable execution metadata shared by independent transaction views.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FrozenCatalog {
    pub(super) artifacts: BTreeMap<ArtifactId, Artifact>,
    pub(super) profiles: BTreeMap<ProfileId, ExecutionProfile>,
    pub(super) contract_manifests: BTreeMap<ArtifactId, ContractManifest>,
    pub(super) active_profile: Option<ProfileId>,
    pub(super) object_types: BTreeMap<u32, ObjectType>,
    /// Deployment-only namespace directory; never copied into KernelState.
    pub(super) declared_object_types: BTreeMap<(ArtifactId, u32), u32>,
    pub(super) object_type_definers: BTreeMap<u32, ArtifactId>,
    pub(super) next_declared_object_type: u32,
    /// Deployment-only local layout rules; never extra runtime type rows.
    pub(super) declared_type_templates: BTreeMap<u32, ObjectTypeRuntimeEntryV1>,
    pub(super) fee_terms: BTreeMap<u32, FeeTerms>,
    pub(super) create_type_sets: BTreeMap<u32, Vec<u32>>,
    pub(super) next_create_type_set_ref: u32,
    pub(super) contract_create_type_sets: BTreeMap<ArtifactId, u32>,
    pub(super) bound_state_key_sets: BTreeMap<u32, Vec<u32>>,
    pub(super) next_bound_state_key_set_ref: u32,
    pub(super) contract_bound_state_key_sets: BTreeMap<ArtifactId, u32>,
    pub(super) contract_bound_state_slots: BTreeMap<ArtifactId, BTreeMap<u32, BoundStateSlot>>,
    pub(super) domain_bindings: BTreeMap<DomainBindingId, DomainBindingRecord>,
    pub(super) contract_domains: BTreeMap<ArtifactId, DomainBindingId>,
    pub(super) domain_create_type_sets: BTreeMap<DomainBindingId, u32>,
    pub(super) domain_bound_state_key_sets: BTreeMap<DomainBindingId, u32>,
    pub(super) next_domain_binding_id: DomainBindingId,
    pub(super) packages: BTreeMap<PackageId, PackageDeploymentRecord>,
    pub(super) package_members: BTreeMap<ArtifactId, MemberDeploymentRecord>,
    pub(super) next_package_id: PackageId,
    pub(super) kernel_domain_config: Option<KernelDomainConfig>,
    pub(super) kernel_artifact_config: Option<KernelArtifactConfig>,
    pub(super) candidate_kernel_images: BTreeMap<[u8; 32], CandidateKernelImage>,
}

/// Private validated installation; no state changes during validation.
struct StagedLedgerCommit {
    native_coin: Option<NativeCoinEconomy>,
    coin_uids: BTreeMap<[u8; 32], ObjectId>,
    coin_registered: bool,
    objects: BTreeMap<ObjectId, LedgerObject>,
    gas: BTreeMap<ObjectId, GasObject>,
    bindings: BTreeMap<(ArtifactId, u32), ObjectId>,
    next_id: ObjectId,
    config: Option<KernelArtifactConfig>,
    outcome: CommitOutcome,
}

#[cfg(test)]
mod e04_fee_arithmetic_tests {
    use super::*;

    #[test]
    fn e04_fee_lock_and_settlement_reject_overflow_without_mutating_gas() {
        let mut ledger = MemoryLedger::default();
        ledger
            .register_fee_terms(FeeTerms {
                id: 7,
                gas_price: u64::MAX,
                fee_asset: 0,
            })
            .unwrap();
        ledger
            .put_gas_object(GasObject {
                id: 90,
                version: 0,
                owner: 42,
                balance: 30,
                object_type_id: 0,
            })
            .unwrap();
        let before = ledger.gas_object(90).unwrap().clone();
        assert_eq!(
            ledger.lock_gas_object(90, 42, 2, 7, 0).unwrap_err().code,
            ErrorCode::ResourceLimitExceeded,
        );
        assert!(ledger.locked_gas_objects.is_empty());
        assert_eq!(ledger.gas_object(90).unwrap(), &before);
        assert_eq!(
            ledger.fee_settlement(90, 7, 2).unwrap_err().code,
            ErrorCode::CommitFailed,
        );
        assert_eq!(ledger.gas_object(90).unwrap(), &before);

        ledger
            .register_fee_terms(FeeTerms {
                id: 8,
                gas_price: 3,
                fee_asset: 0,
            })
            .unwrap();
        ledger.lock_gas_object(90, 42, 10, 8, 0).unwrap();
        let settlement = ledger.fee_settlement(90, 8, 7).unwrap();
        assert_eq!((settlement.gas_used, settlement.fee_amount), (7, 21));
        let excessive = FeeSettlement {
            fee_amount: u64::MAX,
            ..settlement.clone()
        };
        assert_eq!(
            ledger
                .apply_writes_and_fee(200, &[], Some(&excessive))
                .unwrap_err()
                .code,
            ErrorCode::CommitFailed,
        );
        assert_eq!(ledger.gas_object(90).unwrap(), &before);
        assert!(
            ledger
                .apply_writes_and_fee(200, &[], Some(&settlement))
                .is_ok()
        );
        let charged = ledger.gas_object(90).unwrap();
        assert_eq!((charged.balance, charged.version), (9, 1));
    }
}

/// Single-process ledger used by the paper harness.
#[derive(Clone, Debug, Default)]
pub struct MemoryLedger {
    pub(super) catalog: std::sync::Arc<FrozenCatalog>,
    pub(super) objects: BTreeMap<ObjectId, LedgerObject>,
    pub(super) gas_objects: BTreeMap<ObjectId, GasObject>,
    pub(super) locked_gas_objects: BTreeMap<ObjectId, u32>,
    pub(super) next_gas_handle: u32,
    pub(super) next_object_id: ObjectId,
    pub(super) coin_uids: BTreeMap<[u8; 32], ObjectId>,
    pub(super) coin_registered: bool,
    pub(super) native_coin: Option<NativeCoinEconomy>,
    pub(super) coin_migrations: BTreeMap<u64, CoinMigrationReport>,
    pub(super) bound_state_bindings: BTreeMap<(ArtifactId, u32), ObjectId>,
    #[cfg(feature = "foundation-e2e")]
    pub(super) shared_security_admission: Option<SharedSecurityAdmissionCache>,
}

/// Cross-runner handoff of successful immutable module admission proofs. A lookup
/// compares the complete module and selected Kernel artifacts, including their
/// ledger IDs, kinds, formats, digests and bytes. Failed proofs are never saved.
#[cfg(feature = "foundation-e2e")]
#[derive(Clone, Debug, Default)]
pub struct SharedSecurityAdmissionCache(Arc<Mutex<SecurityAdmissionState>>);

#[cfg(feature = "foundation-e2e")]
#[derive(Debug, Default)]
struct SecurityAdmissionState {
    proofs: Vec<(Artifact, Artifact)>,
    hits: u64,
}

#[cfg(feature = "foundation-e2e")]
impl SharedSecurityAdmissionCache {
    fn contains(&self, module: &Artifact, kernel: &Artifact) -> bool {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let hit = state
            .proofs
            .iter()
            .any(|(verified_module, verified_kernel)| {
                verified_module == module && verified_kernel == kernel
            });
        state.hits += u64::from(hit);
        hit
    }

    fn insert(&self, module: Artifact, kernel: Artifact) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.proofs.len() >= 16 {
            state.proofs.remove(0);
        }
        state.proofs.push((module, kernel));
    }

    pub fn stats(&self) -> (u64, usize) {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.hits, state.proofs.len())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GovernanceCapability {
    pub id: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelDomainConfig {
    pub object_id: ObjectId,
    pub version: u64,
    pub governance_capability: GovernanceCapability,
    pub governance_contract_id: Option<ArtifactId>,
    pub base_profile_id: ProfileId,
    pub scheduled_updates: Vec<ScheduledConfigUpdate>,
    pub applied_updates: usize,
}

/// On-chain kernel configuration root containing artifact and configuration references, append-only tables and the
/// activation timeline.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelArtifactConfig {
    pub object_id: ObjectId,
    pub version: u64,
    pub governance_capability: GovernanceCapability,
    pub governance_contract_id: Option<ArtifactId>,
    pub base_kernel_release: KernelReleaseRefV1,
    pub cost_schedule: ArtifactRefV1,
    pub resource_limits: ArtifactRefV1,
    pub object_type_directory: ArtifactRefV1,
    pub trace_level: u32,
    pub core_services: Vec<txplane_abi::suite::stable_v1::kernel_config::CoreServiceBindingV1>,
    pub policy_modules: Vec<PolicyModuleActivationV1>,
    pub function_modules: Vec<FunctionModuleActivationV1>,
    pub security_modules: Vec<SecurityModuleActivationV1>,
    pub security_builtins: Vec<BuiltinSecurityActivation>,
    pub function_kcalls: Vec<FunctionKCallBindingV1>,
    pub kcall_security: Vec<KCallSecurityBindingV1>,
    pub system_hooks: Vec<SystemHookBindingV1>,
    pub error_codes: Vec<ActivatedErrorCodeV1>,
    pub scheduled_updates: Vec<ScheduledConfigUpdateV1>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelConfigGenesis {
    pub object_id: ObjectId,
    pub governance_capability: GovernanceCapability,
    pub governance_contract_id: Option<ArtifactId>,
    pub base_kernel_release: KernelReleaseRefV1,
    pub cost_schedule: ArtifactRefV1,
    pub resource_limits: ArtifactRefV1,
    pub object_type_directory: ArtifactRefV1,
    pub trace_level: u32,
    pub core_services: Vec<txplane_abi::suite::stable_v1::kernel_config::CoreServiceBindingV1>,
    pub policy_modules: Vec<PolicyModuleActivationV1>,
    pub function_modules: Vec<FunctionModuleActivationV1>,
    pub security_modules: Vec<SecurityModuleActivationV1>,
    pub function_kcalls: Vec<FunctionKCallBindingV1>,
    pub kcall_security: Vec<KCallSecurityBindingV1>,
    pub system_hooks: Vec<SystemHookBindingV1>,
    pub error_codes: Vec<ActivatedErrorCodeV1>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionModuleRegistration {
    pub module_ref: ModuleRefV1,
    pub kcall_bindings: Vec<FunctionKCallBindingV1>,
    pub kcall_security_bindings: Vec<KCallSecurityBindingV1>,
    pub error_codes: Vec<ActivatedErrorCodeV1>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecurityModuleRegistration {
    pub module_ref: ModuleRefV1,
    pub contract_selectable: bool,
    pub kcall_security_bindings: Vec<KCallSecurityBindingV1>,
    pub system_hook_bindings: Vec<SystemHookBindingV1>,
    pub error_codes: Vec<ActivatedErrorCodeV1>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuiltinSecurityRegistration {
    pub module_id: u32,
    pub contract_selectable: bool,
    pub configs: Vec<Vec<u8>>,
    pub kcall_security_bindings: Vec<KCallSecurityBindingV1>,
    pub system_hook_bindings: Vec<SystemHookBindingV1>,
    pub error_codes: Vec<ActivatedErrorCodeV1>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuiltinSecurityActivation {
    pub activate_at_height: u64,
    pub schedule_seq: u32,
    pub update: BuiltinSecurityRegistration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigScheduleReceipt {
    pub activate_at_height: u64,
    pub schedule_seq: u64,
    pub config_object_version: u64,
}

fn checked_u32(value: usize, label: &str) -> Result<u32, ChainError> {
    u32::try_from(value).map_err(|_| {
        ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            format!("{label} exceeds u32 capacity"),
        )
    })
}

fn suite4_config_error(action: &str, error: ConfigError) -> ChainError {
    ChainError::new(
        ErrorCode::InvalidAbi,
        format!("{action} failed: {error:?}"),
    )
}

fn checked_u64(value: usize, label: &str) -> Result<u64, ChainError> {
    u64::try_from(value).map_err(|_| {
        ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            format!("{label} exceeds u64 capacity"),
        )
    })
}

fn suite4_table_ref(
    cursor: &mut u32,
    count: usize,
    capacity: usize,
    entry_size: usize,
) -> Result<ConfigTableRefV1, ChainError> {
    if count > capacity {
        return Err(ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            "kernel config fixed-capacity table is full",
        ));
    }
    if capacity == 0 {
        return Ok(ConfigTableRefV1::empty());
    }
    let count = checked_u32(count, "table row count")?;
    let capacity = checked_u32(capacity, "table row capacity")?;
    let entry_size = checked_u32(entry_size, "table row size")?;
    let bytes = capacity.checked_mul(entry_size).ok_or_else(|| {
        ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            "kernel config table size overflow",
        )
    })?;
    let table = ConfigTableRefV1::new(*cursor, count, capacity, entry_size);
    *cursor = cursor.checked_add(bytes).ok_or_else(|| {
        ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            "kernel config size overflow",
        )
    })?;
    Ok(table)
}

/// Chain-native type of the sole configuration object. It is not a
/// guest-created application type and cannot be transferred.
pub use txplane_abi::suite::stable_v1::kernel_config::{
    KERNEL_DOMAIN_CONFIG_OBJECT_TYPE_ID as KERNEL_CONFIG_OBJECT_TYPE_ID,
    KERNEL_DOMAIN_CONFIG_BOUND_STATE_KEY as KERNEL_CONFIG_BOUND_STATE_KEY,
};
pub const KERNEL_CONFIG_OBJECT_BYTES: usize = 8_192;

const SUITE4_POLICY_MODULE_CAPACITY: usize = 8;
const SUITE4_SCHEDULE_CAPACITY: usize = 32;
const SUITE4_FUNCTION_MODULE_CAPACITY: usize = 16;
const SUITE4_FUNCTION_KCALL_CAPACITY: usize = 32;
const SUITE4_KCALL_SECURITY_CAPACITY: usize = 32;
const SUITE4_SECURITY_MODULE_CAPACITY: usize = 16;
const SUITE4_SYSTEM_HOOK_CAPACITY: usize = 32;
const SUITE4_ERROR_CODE_CAPACITY: usize = 64;

fn encode_suite4_kernel_config(config: &KernelArtifactConfig) -> Result<Vec<u8>, ChainError> {
    let policy_modules: Vec<u8> = config
        .policy_modules
        .iter()
        .flat_map(|row| row.to_le_bytes())
        .collect();
    let scheduled_updates: Vec<u8> = config
        .scheduled_updates
        .iter()
        .flat_map(|row| row.to_le_bytes())
        .collect();
    let function_modules: Vec<u8> = config
        .function_modules
        .iter()
        .flat_map(|row| row.to_le_bytes())
        .collect();
    let function_kcalls: Vec<u8> = config
        .function_kcalls
        .iter()
        .flat_map(|row| row.to_le_bytes())
        .collect();
    let kcall_security: Vec<u8> = config
        .kcall_security
        .iter()
        .flat_map(|row| row.to_le_bytes())
        .collect();
    let security_modules: Vec<u8> = config
        .security_modules
        .iter()
        .flat_map(|row| row.to_le_bytes())
        .collect();
    let system_hooks: Vec<u8> = config
        .system_hooks
        .iter()
        .flat_map(|row| row.to_le_bytes())
        .collect();
    let error_codes: Vec<u8> = config
        .error_codes
        .iter()
        .flat_map(|row| row.to_le_bytes())
        .collect();

    let core_services: Vec<u8> = config
        .core_services
        .iter()
        .flat_map(|row| row.to_le_bytes())
        .collect();
    let mut total_size = KernelDomainConfigV2::BYTE_LEN as u32;
    let tables = [
        suite4_table_ref(
            &mut total_size,
            config.policy_modules.len(),
            SUITE4_POLICY_MODULE_CAPACITY,
            PolicyModuleActivationV1::BYTE_LEN,
        )?,
        suite4_table_ref(
            &mut total_size,
            config.scheduled_updates.len(),
            SUITE4_SCHEDULE_CAPACITY,
            ScheduledConfigUpdateV1::BYTE_LEN,
        )?,
        suite4_table_ref(
            &mut total_size,
            config.function_modules.len(),
            SUITE4_FUNCTION_MODULE_CAPACITY,
            FunctionModuleActivationV1::BYTE_LEN,
        )?,
        suite4_table_ref(
            &mut total_size,
            config.function_kcalls.len(),
            SUITE4_FUNCTION_KCALL_CAPACITY,
            FunctionKCallBindingV1::BYTE_LEN,
        )?,
        suite4_table_ref(
            &mut total_size,
            config.kcall_security.len(),
            SUITE4_KCALL_SECURITY_CAPACITY,
            KCallSecurityBindingV1::BYTE_LEN,
        )?,
        suite4_table_ref(
            &mut total_size,
            config.security_modules.len(),
            SUITE4_SECURITY_MODULE_CAPACITY,
            SecurityModuleActivationV1::BYTE_LEN,
        )?,
        suite4_table_ref(
            &mut total_size,
            config.system_hooks.len(),
            SUITE4_SYSTEM_HOOK_CAPACITY,
            SystemHookBindingV1::BYTE_LEN,
        )?,
        suite4_table_ref(
            &mut total_size,
            config.error_codes.len(),
            SUITE4_ERROR_CODE_CAPACITY,
            ActivatedErrorCodeV1::BYTE_LEN,
        )?,
        suite4_table_ref(
            &mut total_size,
            config.core_services.len(),
            16,
            txplane_abi::suite::stable_v1::kernel_config::CoreServiceBindingV1::BYTE_LEN,
        )?,
    ];
    let builtin_offset = total_size;
    total_size = checked_u32(KERNEL_CONFIG_OBJECT_BYTES, "config object bytes")?;
    let header = KernelDomainConfigV2::new(
        config.version,
        config.base_kernel_release,
        config.cost_schedule,
        config.resource_limits,
        config.object_type_directory,
        config.trace_level,
        tables,
        total_size,
    );
    let mut encoded = vec![0; total_size as usize];
    header
        .encode_fixed(
            &mut encoded,
            [
                &policy_modules,
                &scheduled_updates,
                &function_modules,
                &function_kcalls,
                &kcall_security,
                &security_modules,
                &system_hooks,
                &error_codes,
                &core_services,
            ],
        )
        .map_err(|error| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                format!("kernel config encoding failed: {error:?}"),
            )
        })?;
    if !config.security_builtins.is_empty() {
        use txplane_abi::suite::stable_v1::hook::provider::{
            KERNEL_BUILTIN, SecurityProviderActivationV2,
        };
        use txplane_abi::suite::stable_v1::kernel_config::{
            KERNEL_DOMAIN_CONFIG_V4_MAGIC, KERNEL_DOMAIN_CONFIG_V4_VERSION,
        };
        let mut extension = Vec::new();
        for builtin in &config.security_builtins {
            let update = &builtin.update;
            let mut configs = Vec::new();
            for value in &update.configs {
                configs
                    .extend_from_slice(&checked_u32(value.len(), "builtin config")?.to_le_bytes());
                configs.extend_from_slice(value);
                while configs.len() % 4 != 0 {
                    configs.push(0);
                }
            }
            let row = SecurityProviderActivationV2 {
                version: 2,
                row_size: 48,
                module_id: update.module_id,
                provider_kind: KERNEL_BUILTIN,
                rule_contract_version: 1,
                contract_selectable: u32::from(update.contract_selectable),
                builtin_config_count: checked_u32(update.configs.len(), "builtin config count")?,
                ..Default::default()
            };
            let size = 80
                + configs.len()
                + 12 * (update.error_codes.len()
                    + update.kcall_security_bindings.len()
                    + update.system_hook_bindings.len());
            for word in [
                checked_u32(size, "builtin row")?,
                builtin.activate_at_height as u32,
                (builtin.activate_at_height >> 32) as u32,
                checked_u32(configs.len(), "builtin config bytes")?,
                checked_u32(update.error_codes.len(), "builtin errors")?,
                checked_u32(update.kcall_security_bindings.len(), "builtin kcalls")?,
                checked_u32(update.system_hook_bindings.len(), "builtin hooks")?,
                builtin.schedule_seq,
            ] {
                extension.extend_from_slice(&word.to_le_bytes());
            }
            extension.extend_from_slice(&row.to_le_bytes());
            extension.extend(configs);
            for value in &update.error_codes {
                extension.extend_from_slice(&value.to_le_bytes());
            }
            for value in &update.kcall_security_bindings {
                extension.extend_from_slice(&value.to_le_bytes());
            }
            for value in &update.system_hook_bindings {
                extension.extend_from_slice(&value.to_le_bytes());
            }
        }
        let end = (builtin_offset as usize)
            .checked_add(extension.len())
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::ResourceLimitExceeded,
                    "builtin extension overflow",
                )
            })?;
        encoded
            .get_mut(builtin_offset as usize..end)
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::ResourceLimitExceeded,
                    "builtin config extension exceeds fixed object capacity",
                )
            })?
            .copy_from_slice(&extension);
        let mut header = header;
        header.magic = KERNEL_DOMAIN_CONFIG_V4_MAGIC;
        header.version = KERNEL_DOMAIN_CONFIG_V4_VERSION;
        header.reserved = [
            builtin_offset,
            checked_u32(extension.len(), "builtin extension")?,
            checked_u32(config.security_builtins.len(), "builtin count")?,
        ];
        encoded[..KernelDomainConfigV2::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        header
            .validate(&encoded)
            .map_err(|e| suite4_config_error("builtin config", e))?;
    }
    Ok(encoded)
}

fn decode_suite4_rows<T>(
    count: u32,
    label: &str,
    mut decode: impl FnMut(u32) -> Option<T>,
) -> Result<Vec<T>, ChainError> {
    (0..count)
        .map(|index| {
            decode(index).ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidAbi,
                    format!("config {label} row {index} cannot be decoded"),
                )
            })
        })
        .collect()
}

fn decode_suite4_kernel_config(
    bytes: &[u8],
    authority: &KernelArtifactConfig,
) -> Result<KernelArtifactConfig, ChainError> {
    use txplane_abi::suite::stable_v1::kernel_config::{
        activated_error_code_at, function_kcall_at, function_module_at, kcall_security_at,
        policy_module_at, scheduled_update_at, security_module_at, system_hook_at,
    };

    let header = KernelDomainConfigV2::decode_and_validate(bytes).map_err(|error| {
        ChainError::new(
            ErrorCode::InvalidAbi,
            format!("invalid kernel config object: {error:?}"),
        )
    })?;
    Ok(KernelArtifactConfig {
        object_id: authority.object_id,
        version: header.object_version(),
        governance_capability: authority.governance_capability,
        governance_contract_id: authority.governance_contract_id,
        base_kernel_release: header.base_kernel_release_ref,
        cost_schedule: header.cost_schedule_ref,
        resource_limits: header.resource_limits_ref,
        object_type_directory: header.object_type_directory_ref,
        trace_level: header.trace_level,
        core_services: (0..header.core_services.count)
            .map(|index| {
                txplane_abi::suite::stable_v1::kernel_config::core_service_at(bytes, header, index)
                    .ok_or_else(|| {
                        ChainError::new(ErrorCode::InvalidAbi, "invalid Core service binding")
                    })
            })
            .collect::<Result<Vec<_>, _>>()?,
        policy_modules: decode_suite4_rows(
            header.policy_modules.count,
            "policy module",
            |index| policy_module_at(bytes, header, index),
        )?,
        scheduled_updates: decode_suite4_rows(
            header.scheduled_updates.count,
            "scheduled update",
            |index| scheduled_update_at(bytes, header, index),
        )?,
        function_modules: decode_suite4_rows(
            header.function_modules.count,
            "function module",
            |index| function_module_at(bytes, header, index),
        )?,
        function_kcalls: decode_suite4_rows(
            header.function_kcalls.count,
            "function KCALL",
            |index| function_kcall_at(bytes, header, index),
        )?,
        kcall_security: decode_suite4_rows(
            header.kcall_security.count,
            "KCALL security",
            |index| kcall_security_at(bytes, header, index),
        )?,
        security_builtins: header
            .security_builtins(bytes, u64::MAX)
            .map_err(|e| suite4_config_error("builtin decode", e))?
            .map(|row| BuiltinSecurityActivation {
                activate_at_height: row.activate_at_height,
                schedule_seq: row.schedule_seq,
                update: BuiltinSecurityRegistration {
                    module_id: row.activation.module_id,
                    contract_selectable: row.activation.contract_selectable != 0,
                    configs: row.configs().map(|b| b.to_vec()).collect(),
                    error_codes: row.error_codes().collect(),
                    kcall_security_bindings: row.kcall_bindings().collect(),
                    system_hook_bindings: row.system_hooks().collect(),
                },
            })
            .collect(),
        security_modules: decode_suite4_rows(
            header.security_modules.count,
            "security module",
            |index| security_module_at(bytes, header, index),
        )?,
        system_hooks: decode_suite4_rows(header.system_hooks.count, "system hook", |index| {
            system_hook_at(bytes, header, index)
        })?,
        error_codes: decode_suite4_rows(header.error_codes.count, "error code", |index| {
            activated_error_code_at(bytes, header, index)
        })?,
    })
}

fn find_suite4_export(
    bytes: &[u8],
    metadata: txplane_abi::suite::stable_v1::artifact::ModuleArtifactMetadataV2,
    export_id: u32,
) -> Option<txplane_abi::suite::stable_v1::artifact::ModuleExportEntryV1> {
    (0..metadata.export_table.count)
        .filter_map(|index| {
            txplane_abi::suite::stable_v1::artifact::module_export_at(bytes, metadata, index)
        })
        .find(|entry| entry.export_id == export_id)
}

fn suite4_module_error_codes(
    bytes: &[u8],
    metadata: txplane_abi::suite::stable_v1::artifact::ModuleArtifactMetadataV2,
) -> Result<Vec<u32>, ChainError> {
    (0..metadata.error_code_table.count)
        .map(|index| {
            txplane_abi::suite::stable_v1::artifact::module_error_code_at(bytes, metadata, index)
                .ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidAbi,
                        "module error table cannot be decoded after artifact validation",
                    )
                })
        })
        .collect()
}

fn validate_suite4_module_config_ref(
    security_metadata: &[txplane_abi::suite::stable_v1::artifact::ModuleArtifactMetadataV2],
    security_module_index: u32,
    module_config_index: u32,
) -> Result<(), ChainError> {
    let metadata = security_metadata
        .get(security_module_index as usize)
        .ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidAbi,
                "security binding module index is out of range",
            )
        })?;
    if module_config_index > metadata.config_table.count {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "security binding config index is out of range",
        ));
    }
    Ok(())
}

fn suite4_base_prefix_len(
    total: usize,
    schedules: &[ScheduledConfigUpdateV1],
    slice: impl Fn(ScheduledConfigUpdateV1) -> (u32, u32),
    label: &str,
) -> Result<usize, ChainError> {
    let mut cursor = None;
    for schedule in schedules.iter().copied() {
        let (first, count) = slice(schedule);
        if count == 0 {
            if first != 0 {
                return Err(ChainError::new(
                    ErrorCode::InvalidAbi,
                    format!("empty {label} slice has a non-zero start"),
                ));
            }
            continue;
        }
        let first = first as usize;
        let count = count as usize;
        let expected = *cursor.get_or_insert(first);
        if first != expected {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                format!("{label} updates are not an append-only suffix"),
            ));
        }
        cursor = Some(expected.checked_add(count).ok_or_else(|| {
            ChainError::new(
                ErrorCode::ResourceLimitExceeded,
                format!("{label} slice overflows"),
            )
        })?);
    }
    let Some(end) = cursor else {
        return Ok(total);
    };
    if end != total {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            format!("{label} timeline does not cover the appended suffix"),
        ));
    }
    let first = schedules
        .iter()
        .copied()
        .map(slice)
        .find_map(|(first, count)| (count != 0).then_some(first as usize))
        .unwrap_or(total);
    Ok(first)
}

fn suite4_append_first(current_len: usize, appended: usize) -> usize {
    if appended == 0 { 0 } else { current_len }
}

fn activate_suite4_slice(
    active: &mut [bool],
    first: u32,
    count: u32,
    label: &str,
) -> Result<(), ChainError> {
    if count == 0 {
        return Ok(());
    }
    let start = first as usize;
    let end = start.checked_add(count as usize).ok_or_else(|| {
        ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            format!("{label} activation overflows"),
        )
    })?;
    let rows = active.get_mut(start..end).ok_or_else(|| {
        ChainError::new(
            ErrorCode::InvalidAbi,
            format!("{label} activation is out of range"),
        )
    })?;
    rows.fill(true);
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScheduledConfigUpdate {
    pub activate_at_height: u64,
    pub schedule_seq: u64,
    pub profile_id: ProfileId,
    pub kind: ScheduledConfigUpdateKind,
    pub derived_profile: ExecutionProfile,
    pub contract_selectable_security_modules: Vec<ArtifactId>,
    change: ScheduledConfigChange,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ScheduledConfigChange {
    FunctionModule(FunctionModuleUpdate),
    SecurityModule(SecurityModuleUpdate),
    KernelRelease(KernelReleaseUpdate),
}

impl ScheduledConfigChange {
    const fn kind(&self) -> ScheduledConfigUpdateKind {
        match self {
            Self::FunctionModule(_) => ScheduledConfigUpdateKind::FunctionModule,
            Self::SecurityModule(_) => ScheduledConfigUpdateKind::SecurityModule,
            Self::KernelRelease(_) => ScheduledConfigUpdateKind::KernelRelease,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum ScheduledConfigUpdateKind {
    FunctionModule,
    SecurityModule,
    KernelRelease,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionModuleUpdate {
    pub profile_id: ProfileId,
    pub module_artifact_id: ArtifactId,
    pub kcall_bindings: Vec<KCallBinding>,
    pub error_codes: BTreeMap<u16, String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecurityModuleUpdate {
    pub profile_id: ProfileId,
    pub module_artifact_id: ArtifactId,
    pub contract_selectable: bool,
    pub system_hook_bindings: Vec<SystemHookBinding>,
    pub error_codes: BTreeMap<u16, String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelReleaseUpdate {
    pub profile_id: ProfileId,
    pub kernel_artifact_id: ArtifactId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelConfigScheduled {
    pub activate_at_height: u64,
    pub schedule_seq: u64,
    pub profile_id: ProfileId,
    pub kind: ScheduledConfigUpdateKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KCallRuntimeEntry {
    pub kcall_id: u32,
    pub handler_artifact_id: ArtifactId,
    pub handler_export_id: u32,
    pub abi_version: u32,
    pub cost_key: String,
    pub security_module_ids: Vec<ArtifactId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemHookRuntimeEntry {
    pub hook_kind: SystemHookKind,
    pub security_artifact_id: ArtifactId,
    pub handler_export_id: u32,
    pub abi_version: u32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KernelRuntimeTables {
    pub active_profile_id: ProfileId,
    pub config_object_version: Option<u64>,
    pub active_revision_digest: [u8; 32],
    pub kcall_table: Vec<KCallRuntimeEntry>,
    pub system_hook_table: Vec<SystemHookRuntimeEntry>,
    pub contract_selectable_security_modules: Vec<ArtifactId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateKernelImage {
    pub activate_at_height: u64,
    pub profile_id: ProfileId,
    pub config_object_version: Option<u64>,
    pub revision_digest: [u8; 32],
    pub kernel_artifact_id: Option<ArtifactId>,
    pub module_artifact_ids: Vec<ArtifactId>,
    pub prepared_tables: KernelRuntimeTables,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CandidateImageCacheStats {
    pub prepared: usize,
}

const KERNEL_DOMAIN_CONFIG_WIRE_MAGIC: &[u8; 4] = b"KDCF";
const KERNEL_DOMAIN_CONFIG_WIRE_VERSION: u16 = 1;
const KERNEL_DOMAIN_CONFIG_MAX_SCHEDULED_UPDATES: usize =
    txplane_abi::configuration::SCHEDULED_KERNEL_UPDATES as usize;
const KERNEL_DOMAIN_CONFIG_RECORD_BYTES: usize = 60;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GasObject {
    pub id: ObjectId,
    pub version: u64,
    pub owner: u64,
    pub balance: u64,
    pub object_type_id: u32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CommitOutcome {
    pub changed_objects: Vec<ObjectId>,
    pub created_objects: Vec<ObjectId>,
    pub deleted_objects: Vec<ObjectId>,
}

/// Fully verified package-local domain declaration waiting for one atomic ledger write.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PendingDomainDeployment {
    pub domain_claim: u32,
    pub members: Vec<ArtifactId>,
    pub link_bindings: Vec<txplane_abi::suite::stable_v1::trust_group::LinkBindingV1>,
}

impl MemoryLedger {
    #[cfg(feature = "foundation-e2e")]
    pub fn install_shared_security_admission_cache(&mut self, cache: SharedSecurityAdmissionCache) {
        self.shared_security_admission = Some(cache);
    }
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_gas_handle: 1,
            catalog: std::sync::Arc::new(FrozenCatalog {
                next_create_type_set_ref: 1,
                next_bound_state_key_set_ref: 1,
                next_domain_binding_id: 1,
                next_package_id: FIRST_USER_PACKAGE_ID,
                ..FrozenCatalog::default()
            }),
            ..Self::default()
        }
    }

    pub fn register_artifact(&mut self, artifact: Artifact) -> Result<ArtifactId, ChainError> {
        self.check_artifact(&artifact)?;
        let id = artifact.id;
        self.artifacts.insert(id, artifact);
        Ok(id)
    }

    /// Register a helper-dependent SECURITY artifact against an explicitly selected immutable kernel already in the
    /// ledger. Caller-supplied proofs are inadmissible. Success does not authorize activation against another
    /// kernel.
    pub fn register_artifact_for_kernel(
        &mut self,
        artifact: Artifact,
        kernel: KernelReleaseRefV1,
    ) -> Result<ArtifactId, ChainError> {
        #[cfg(feature = "foundation-e2e")]
        let selected_kernel = self.suite4_kernel_release(kernel)?.0.clone();
        #[cfg(not(feature = "foundation-e2e"))]
        self.suite4_kernel_release(kernel)?;
        #[cfg(feature = "foundation-e2e")]
        let reusable = artifact.kind == ArtifactKind::SecurityModule
            && artifact.format == ArtifactFormat::TxPlaneArtifactV1
            && self
                .shared_security_admission
                .as_ref()
                .is_some_and(|cache| cache.contains(&artifact, &selected_kernel));
        #[cfg(not(feature = "foundation-e2e"))]
        let reusable = false;
        if reusable {
            // The first admission fully validated these exact immutable bytes.
            // Ledger-local ID conflicts still have to be checked on every runner.
            self.check_artifact_conflict(&artifact)?;
        } else {
            self.check_artifact_with_kernel(&artifact, Some(kernel))?;
            #[cfg(feature = "foundation-e2e")]
            if artifact.kind == ArtifactKind::SecurityModule
                && artifact.format == ArtifactFormat::TxPlaneArtifactV1
                && let Some(cache) = &self.shared_security_admission
            {
                cache.insert(artifact.clone(), selected_kernel);
            }
        }
        let id = artifact.id;
        self.artifacts.insert(id, artifact);
        Ok(id)
    }

    /// Publishes contract code together with the manifest that describes it.
    ///
    /// Deployment is one logical change, so either both land or neither does. Registering
    /// them separately would let a refused manifest strand the code under an identifier
    /// that can afterwards be neither called nor replaced: not callable because the
    /// runner requires a manifest, not replaceable because the identifier now resolves to
    /// different content.
    pub fn deploy_contract(
        &mut self,
        artifact: Artifact,
        manifest: ContractManifest,
    ) -> Result<(), ChainError> {
        let manifest = self.normalize_manifest(manifest, false)?;
        if artifact.id != manifest.contract_artifact_id {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "manifest does not describe the deployed artifact",
            ));
        }
        self.check_artifact(&artifact)?;
        // The artifact is not in the map yet, so its kind is vouched for here rather than
        // looked up.
        self.check_contract_manifest(&manifest, artifact.kind, false)?;
        self.install_manifest_directories(&manifest, false)?;
        self.artifacts.insert(artifact.id, artifact);
        self.contract_manifests
            .insert(manifest.contract_artifact_id, manifest);
        Ok(())
    }

    /// Transactional deployment may claim only objects owned by the deploying account.
    /// Replaying the same deployment also accepts objects already owned by that contract.
    pub(crate) fn deploy_contract_from_account(
        &mut self,
        artifact: Artifact,
        manifest: ContractManifest,
        deployer: u64,
    ) -> Result<(), ChainError> {
        let before = self.snapshot();
        let result = (|| {
            let manifest = self.normalize_manifest(manifest, false)?;
            if artifact.id != manifest.contract_artifact_id {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "manifest does not describe the deployed artifact",
                ));
            }
            for binding in &manifest.bound_objects {
                let owner = self.object(binding.object_id)?.owner;
                if !owner.matches_account(deployer)
                    && owner != OwnerIdentity::Contract(manifest.contract_artifact_id)
                {
                    return Err(ChainError::new(
                        ErrorCode::InvalidManifest,
                        "deployer does not own the initially bound object",
                    ));
                }
            }
            self.check_artifact(&artifact)?;
            // Every binding was resolved and its exact owner was checked above. The legacy
            // claim flag is used only to let the common validator and installer perform the
            // Account -> Contract transition without duplicating their slot checks.
            self.check_contract_manifest(&manifest, artifact.kind, true)?;
            self.install_manifest_directories(&manifest, true)?;
            self.artifacts.insert(artifact.id, artifact);
            self.contract_manifests
                .insert(manifest.contract_artifact_id, manifest);
            Ok(())
        })();
        if result.is_err() {
            self.restore(&before);
        }
        result
    }

    /// Atomically publishes one verified BPA package and freezes every domain.
    ///
    /// All artifacts are made visible only inside a private candidate ledger before
    /// manifest validation, allowing deterministic forward references and call cycles.
    /// The candidate is installed only after package, member and domain directories all
    /// validate, so every allocator and index rolls back together on failure.
    pub(crate) fn deploy_bpa_package_from_account(
        &mut self,
        contracts: Vec<(Artifact, ContractManifest)>,
        mut package: PackageDeploymentRecord,
        mut members: Vec<MemberDeploymentRecord>,
        domains: Vec<PendingDomainDeployment>,
        deployer: u64,
    ) -> Result<PackageId, ChainError> {
        if package.id != 0
            || package.format_version == 0
            || package.bpa_hash == [0; 32]
            || package.members.is_empty()
        {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "unpublished BPA package identity is incomplete",
            ));
        }
        if package.dependencies.contains(&0)
            || package
                .dependencies
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            || package
                .dependencies
                .iter()
                .any(|id| *id != SYSTEM_PACKAGE_ID && !self.packages.contains_key(id))
        {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "BPA package dependencies must be sorted, unique and already deployed",
            ));
        }
        if contracts.len() != members.len() || package.members.len() != members.len() {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "BPA artifact, member and package directories differ in length",
            ));
        }

        let mut candidate = self.clone();
        let package_id = candidate.next_package_id.max(FIRST_USER_PACKAGE_ID);
        candidate.next_package_id = package_id.checked_add(1).ok_or_else(|| {
            ChainError::new(ErrorCode::ResourceExhausted, "package id space exhausted")
        })?;
        if candidate.packages.contains_key(&package_id) {
            return Err(ChainError::new(
                ErrorCode::ArtifactConflict,
                "package id already exists",
            ));
        }

        let actual_artifacts = contracts
            .iter()
            .map(|(artifact, manifest)| {
                if artifact.id != manifest.contract_artifact_id {
                    return Err(ChainError::new(
                        ErrorCode::InvalidManifest,
                        "BPA member manifest does not describe its artifact",
                    ));
                }
                candidate.check_artifact(artifact)?;
                Ok(artifact.id)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if actual_artifacts != package.members {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "BPA package member order does not match its artifact directory",
            ));
        }
        for (expected_index, member) in members.iter().enumerate() {
            if member.package_id != 0
                || usize::try_from(member.unit_index).ok() != Some(expected_index)
                || member.contract_artifact_id != package.members[expected_index]
                || candidate
                    .package_members
                    .contains_key(&member.contract_artifact_id)
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "BPA member deployment directory is not canonical",
                ));
            }
        }

        // Make the complete package visible only in the private candidate so cyclic
        // cross-domain manifests can be validated without exposing a partial deploy.
        for (artifact, _) in &contracts {
            candidate.artifacts.insert(artifact.id, artifact.clone());
        }
        for (artifact, manifest) in contracts {
            candidate.deploy_contract_from_account(artifact, manifest, deployer)?;
        }
        for member in &mut members {
            member.package_id = package_id;
            candidate
                .package_members
                .insert(member.contract_artifact_id, member.clone());
        }

        let mut claimed_domains = BTreeSet::new();
        let mut claimed_members = BTreeSet::new();
        for domain in domains {
            if domain.domain_claim == 0
                || domain.members.is_empty()
                || !claimed_domains.insert(domain.domain_claim)
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "BPA domain claims must be non-zero and unique",
                ));
            }
            if domain
                .members
                .iter()
                .any(|member| !claimed_members.insert(*member))
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "one BPA member appears in multiple domain declarations",
                ));
            }
            if domain.members.iter().any(|artifact_id| {
                candidate
                    .package_members
                    .get(artifact_id)
                    .is_none_or(|member| member.domain_claim != domain.domain_claim)
            }) {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "BPA domain declaration differs from its member records",
                ));
            }
            if domain.members.len() == 1 && domain.link_bindings.is_empty() {
                continue;
            }
            let binding_id = candidate.next_domain_binding_id.max(1);
            candidate.next_domain_binding_id = binding_id.checked_add(1).ok_or_else(|| {
                ChainError::new(ErrorCode::ResourceExhausted, "domain id space exhausted")
            })?;
            candidate.register_domain_binding(DomainBindingRecord {
                id: binding_id,
                members: domain
                    .members
                    .iter()
                    .map(|artifact_id| DomainMemberRef {
                        contract_artifact_id: *artifact_id,
                        code_artifact_id: *artifact_id,
                    })
                    .collect(),
                link_bindings: domain.link_bindings,
            })?;
        }
        if claimed_members != package.members.iter().copied().collect() {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "BPA domain declarations do not cover every package member",
            ));
        }

        package.id = package_id;
        candidate.packages.insert(package_id, package);
        *self = candidate;
        Ok(package_id)
    }

    #[must_use]
    pub fn package(&self, id: PackageId) -> Option<&PackageDeploymentRecord> {
        self.packages.get(&id)
    }

    #[must_use]
    pub fn member_deployment(&self, artifact: ArtifactId) -> Option<&MemberDeploymentRecord> {
        self.package_members.get(&artifact)
    }

    fn check_artifact(&self, artifact: &Artifact) -> Result<(), ChainError> {
        self.check_artifact_with_kernel(artifact, None)
    }

    fn check_artifact_with_kernel(
        &self,
        artifact: &Artifact,
        kernel: Option<KernelReleaseRefV1>,
    ) -> Result<(), ChainError> {
        if artifact.content.is_empty() {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "artifact content must not be empty",
            ));
        }
        if !artifact.has_valid_digest() {
            return Err(ChainError::new(
                ErrorCode::ArtifactDigestMismatch,
                "artifact content does not match its digest",
            ));
        }
        if artifact.format == ArtifactFormat::TxPlaneArtifactV1 {
            validate_suite4_artifact_object(artifact)?;
            if artifact.kind == ArtifactKind::PolicyModule {
                // Run only at artifact admission. Runtime suite4_artifact lookups do not repeat the analysis.
                txplane_kernel_module::module_analysis::analyze_policy_artifact(&artifact.content)
                    .map_err(|error| {
                        ChainError::new(
                            ErrorCode::DeploymentVerificationFailed,
                            format!("POLICY static proof: {error}"),
                        )
                    })?;
            }
            if artifact.kind == ArtifactKind::Service {
                txplane_kernel_module::module_analysis::analyze_function_artifact(
                    &artifact.content,
                )
                .map_err(|error| {
                    ChainError::new(
                        ErrorCode::DeploymentVerificationFailed,
                        format!("FUNCTION static proof: {error}"),
                    )
                })?;
            }
            if artifact.kind == ArtifactKind::SecurityModule {
                use txplane_kernel_module::module_analysis::{
                    analyze_security_artifact_with_helper,
                    analyze_security_artifact_with_kernel_helpers,
                };
                if let Err(unbound_error) =
                    analyze_security_artifact_with_helper(&artifact.content, None)
                {
                    let proof_error = |error: String| {
                        ChainError::new(
                            ErrorCode::DeploymentVerificationFailed,
                            format!("SECURITY static proof: {error}"),
                        )
                    };
                    let metadata =
                        txplane_abi::suite::stable_v1::artifact::validate_module_artifact(
                            &artifact.content,
                        )
                        .map_err(|error| proof_error(format!("module metadata: {error:?}")))?;
                    // Adding helper context cannot repair an invalid budget. Preserve the module's own rejection
                    // reason first.
                    crate::module_admission::validate_stack_budget(&metadata)
                        .map_err(|error| proof_error(error.to_string()))?;
                    let reference = kernel.ok_or_else(|| proof_error(format!(
                        "{unbound_error}; no immutable Kernel reference supplied for helper binding")))?;
                    let (selected, _) = self.suite4_kernel_release(reference)?;
                    if selected.content.len()
                        > txplane_abi::support::rv32_verify::MAX_EXECUTABLE_BYTES as usize
                    {
                        return Err(proof_error(
                            "selected Kernel exceeds analysis input limit".into(),
                        ));
                    }
                    let header = txplane_abi::suite::stable_v1::artifact::ArtifactObjectHeaderV1::from_le_bytes(&selected.content)
                        .ok_or_else(|| proof_error("missing Kernel artifact header".into()))?;
                    let end = header
                        .payload_offset
                        .checked_add(header.payload_length)
                        .ok_or_else(|| proof_error("Kernel payload wraps".into()))?;
                    let payload = selected
                        .content
                        .get(header.payload_offset as usize..end as usize)
                        .ok_or_else(|| proof_error("Kernel payload is outside artifact".into()))?;
                    analyze_security_artifact_with_kernel_helpers(&artifact.content, payload)
                        .map_err(|error| proof_error(error.to_string()))?;
                }
            }
        }
        // Re-publishing identical bytes is a no-op rather than an error, which keeps a
        // retried deploy from failing. Anything else would silently change what an
        // identifier means.
        self.check_artifact_conflict(artifact)
    }

    fn check_artifact_conflict(&self, artifact: &Artifact) -> Result<(), ChainError> {
        if let Some(existing) = self.artifacts.get(&artifact.id)
            && existing != artifact
        {
            return Err(ChainError::new(
                ErrorCode::ArtifactConflict,
                "artifact id already refers to different content",
            ));
        }
        Ok(())
    }

    pub fn artifact(&self, id: ArtifactId) -> Result<&Artifact, ChainError> {
        self.artifacts.get(&id).ok_or_else(|| {
            ChainError::new(
                ErrorCode::ArtifactNotFound,
                format!("artifact {id} does not exist"),
            )
        })
    }

    pub fn put_genesis_object(&mut self, mut object: LedgerObject) -> Result<(), ChainError> {
        if self.objects.contains_key(&object.id) || self.gas_objects.contains_key(&object.id) {
            return Err(ChainError::new(
                ErrorCode::CommitFailed,
                format!("object {} already exists", object.id),
            ));
        }
        let pending: Vec<_> = self
            .bound_state_bindings
            .iter()
            .filter_map(|((contract, key), object_id)| {
                (*object_id == object.id).then_some((*contract, *key))
            })
            .collect();
        if pending.len() > 1 {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "one genesis object cannot initialize multiple bound-state slots",
            ));
        }
        if let Some((domain, key)) = pending.first().copied() {
            let source_contract = self
                .domain_bindings
                .get(&domain)
                .and_then(|record| {
                    record.members.iter().find_map(|member| {
                        self.contract_bound_state_slots
                            .get(&member.contract_artifact_id)
                            .and_then(|slots| {
                                slots
                                    .contains_key(&key)
                                    .then_some(member.contract_artifact_id)
                            })
                    })
                })
                .ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidManifest,
                        "pending state domain is missing",
                    )
                })?;
            let slot = self
                .contract_bound_state_slots
                .get(&source_contract)
                .and_then(|slots| slots.get(&key))
                .ok_or_else(|| {
                    ChainError::new(ErrorCode::InvalidManifest, "pending state slot is missing")
                })?;
            if slot.object_type_id != 0 && slot.object_type_id != object.object_type_id {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "genesis object type does not match its bound-state slot",
                ));
            }
            match object.owner {
                OwnerIdentity::Account(_) | OwnerIdentity::Address(_) => {
                    object.owner = OwnerIdentity::Contract(source_contract)
                }
                OwnerIdentity::Contract(owner) if owner == source_contract => {}
                _ => {
                    return Err(ChainError::new(
                        ErrorCode::InvalidManifest,
                        "genesis bound object is owned by another identity",
                    ));
                }
            }
        }
        if let Some(uid) = coin_object_uid(&object)? {
            if self.coin_uids.contains_key(&uid) {
                return Err(ChainError::new(
                    ErrorCode::CommitFailed,
                    "coin UID already exists",
                ));
            }
            self.coin_uids.insert(uid, object.id);
        }
        if object.object_type_id == txplane_abi::suite::stable_v1::coin::TREASURY_TYPE {
            self.coin_registered = true;
        }
        self.next_object_id = self.next_object_id.max(object.id.saturating_add(1));
        self.objects.insert(object.id, object);
        Ok(())
    }

    pub fn register_object_type(&mut self, object_type: ObjectType) -> Result<(), ChainError> {
        if txplane_abi::suite::stable_v1::coin::is_retired_coin_type(object_type.id) {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "retired reserved Coin type",
            ));
        }
        if object_type.id == 0 || object_type.max_logical_length == 0 {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "object type id and maximum length must be non-zero",
            ));
        }
        let transfer = &object_type.transfer_policy;
        if !transfer.transferable
            && (!transfer.allowed_recipient_kinds.is_empty()
                || !transfer.allowed_recipient_object_types.is_empty()
                || transfer.policy_id.is_some())
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "a non-transferable object type cannot declare transfer terms",
            ));
        }
        validate_sorted_unique(&transfer.allowed_recipient_kinds, "allowed recipient kinds")?;
        validate_sorted_unique(
            &transfer.allowed_recipient_object_types,
            "allowed recipient object types",
        )?;
        if transfer.transferable && transfer.allowed_recipient_kinds.is_empty() {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "a transferable object type must allow at least one recipient kind",
            ));
        }
        let allows_object = transfer
            .allowed_recipient_kinds
            .binary_search(&crate::abi::OwnerKind::Object)
            .is_ok();
        if allows_object == transfer.allowed_recipient_object_types.is_empty() {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "object recipient kinds and object-type allowlist disagree",
            ));
        }
        if transfer.policy_id == Some(0) {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "transfer policy id must be non-zero",
            ));
        }
        if let Some(existing) = self.object_types.get(&object_type.id) {
            return if existing == &object_type {
                Ok(())
            } else {
                Err(ChainError::new(
                    ErrorCode::ArtifactConflict,
                    "object type id already has different terms",
                ))
            };
        }
        self.object_types.insert(object_type.id, object_type);
        Ok(())
    }

    pub fn register_fee_terms(&mut self, terms: FeeTerms) -> Result<(), ChainError> {
        if terms.gas_price == 0 {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "gas price must be non-zero",
            ));
        }
        if let Some(existing) = self.fee_terms.get(&terms.id) {
            return if existing == &terms {
                Ok(())
            } else {
                Err(ChainError::new(
                    ErrorCode::ArtifactConflict,
                    "fee terms handle already has different terms",
                ))
            };
        }
        self.fee_terms.insert(terms.id, terms);
        Ok(())
    }

    pub fn put_gas_object(&mut self, object: GasObject) -> Result<(), ChainError> {
        if self.objects.contains_key(&object.id) || self.gas_objects.contains_key(&object.id) {
            return Err(ChainError::new(
                ErrorCode::CommitFailed,
                "gas object identity already exists",
            ));
        }
        self.gas_objects.insert(object.id, object);
        Ok(())
    }

    pub fn lock_gas_object(
        &mut self,
        id: ObjectId,
        owner: u64,
        gas_limit: u64,
        fee_terms_handle: u32,
        expected_version: u64,
    ) -> Result<crate::abi::GasPayment, ChainError> {
        let terms = self.fee_terms.get(&fee_terms_handle).ok_or_else(|| {
            ChainError::new(ErrorCode::InvalidTransaction, "fee terms do not exist")
        })?;
        let native_gas = self
            .native_coin
            .as_ref()
            .is_some_and(|state| state.gas_objects.contains(&id));
        if (native_gas && terms.fee_asset != txplane_abi::suite::stable_v1::coin::TX_COIN_TYPE)
            || (!native_gas && terms.fee_asset == txplane_abi::suite::stable_v1::coin::TX_COIN_TYPE)
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "fee asset does not match TX gas backing",
            ));
        }
        let maximum_fee = gas_limit.checked_mul(terms.gas_price).ok_or_else(|| {
            ChainError::new(ErrorCode::ResourceLimitExceeded, "maximum fee overflows")
        })?;
        let object = self.gas_objects.get(&id).ok_or_else(|| {
            ChainError::new(ErrorCode::ObjectNotFound, "gas object does not exist")
        })?;
        if object.owner != owner {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "caller does not own the gas object",
            ));
        }
        if object.version != expected_version {
            return Err(ChainError::new(
                ErrorCode::ObjectVersionMismatch,
                "gas object version does not match the payment request",
            ));
        }
        if object.object_type_id != 0 && !self.object_types.contains_key(&object.object_type_id) {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "gas object references an unknown object type",
            ));
        }
        if object.balance < maximum_fee {
            return Err(ChainError::new(
                ErrorCode::ResourceExhausted,
                "gas object cannot cover the maximum fee",
            ));
        }
        if self.locked_gas_objects.contains_key(&id) {
            return Err(ChainError::new(
                ErrorCode::ProfileBusy,
                "gas object is already locked",
            ));
        }
        let handle = self.next_gas_handle.max(1);
        self.next_gas_handle = handle.checked_add(1).ok_or_else(|| {
            ChainError::new(ErrorCode::ResourceExhausted, "gas handle space exhausted")
        })?;
        self.locked_gas_objects.insert(id, handle);
        Ok(crate::abi::GasPayment {
            host_gas_object_handle: handle,
            gas_object_id: id,
            gas_limit,
            fee_terms_handle,
        })
    }

    pub fn unlock_gas_object(&mut self, id: ObjectId) {
        self.locked_gas_objects.remove(&id);
    }

    pub fn fee_settlement(
        &self,
        gas_object_id: ObjectId,
        fee_terms_handle: u32,
        gas_used: u64,
    ) -> Result<FeeSettlement, ChainError> {
        let terms = self.fee_terms.get(&fee_terms_handle).ok_or_else(|| {
            ChainError::new(ErrorCode::InvalidTransaction, "fee terms do not exist")
        })?;
        let fee_amount = gas_used
            .checked_mul(terms.gas_price)
            .ok_or_else(|| ChainError::new(ErrorCode::CommitFailed, "fee calculation overflows"))?;
        Ok(FeeSettlement {
            gas_object_id,
            gas_used,
            fee_amount,
        })
    }

    pub fn object(&self, id: ObjectId) -> Result<&LedgerObject, ChainError> {
        self.objects.get(&id).ok_or_else(|| {
            ChainError::new(
                ErrorCode::ObjectNotFound,
                format!("object {id} does not exist"),
            )
        })
    }

    pub(crate) fn coin_control_objects(&self) -> Vec<&LedgerObject> {
        use txplane_abi::suite::stable_v1::coin::*;
        self.objects
            .values()
            .filter(|object| matches!(object.object_type_id, TREASURY_TYPE | METADATA_TYPE))
            .collect()
    }

    pub(crate) fn service_public_objects(&self) -> Vec<&LedgerObject> {
        self.objects
            .values()
            .filter(|object| {
                matches!(
                    object.owner,
                    OwnerIdentity::Shared(_) | OwnerIdentity::Immutable
                )
            })
            .collect()
    }
    pub(crate) fn dynamic_field_objects(&self) -> Vec<&LedgerObject> {
        self.objects
            .values()
            .filter(|object| {
                object.object_type_id == txplane_abi::suite::stable_v1::coin::DYNAMIC_FIELD_TYPE
                    || (matches!(
                        object.object_type_id,
                        txplane_abi::suite::stable_v1::coin::TX_COIN_TYPE
                            | txplane_abi::suite::stable_v1::coin::TREASURY_TYPE
                    ) && object.data.len() == 41
                        && object.data[40] == 1)
            })
            .collect()
    }

    pub(crate) fn coin_system_objects(&self) -> Vec<&LedgerObject> {
        use txplane_abi::suite::stable_v1::coin::CURRENCY_REGISTRY_TYPE;
        self.objects
            .values()
            .filter(|object| matches!(object.object_type_id, CURRENCY_REGISTRY_TYPE))
            .collect()
    }

    /// Persistent UID lookup. This is ledger identity only, never a guest Grant.
    pub fn coin_object_by_uid(&self, uid: &[u8; 32]) -> Result<&LedgerObject, ChainError> {
        let id = self
            .coin_uids
            .get(uid)
            .ok_or_else(|| ChainError::new(ErrorCode::ObjectNotFound, "coin UID not found"))?;
        self.object(*id)
    }

    pub fn gas_object(&self, id: ObjectId) -> Result<&GasObject, ChainError> {
        self.gas_objects.get(&id).ok_or_else(|| {
            ChainError::new(
                ErrorCode::ObjectNotFound,
                format!("gas object {id} does not exist"),
            )
        })
    }

    pub fn intern_create_type_set(&mut self, types: &[u32]) -> Result<u32, ChainError> {
        if types.is_empty() {
            return Ok(0);
        }
        if types.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "creatable object types must be strictly sorted",
            ));
        }
        for object_type in types {
            if !txplane_abi::suite::stable_v1::domain_table::is_user_creatable_type(*object_type)
                || !self.object_types.contains_key(object_type) {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "creatable object type is unregistered or belongs to the Kernel namespace",
                ));
            }
        }
        if let Some((handle, _)) = self
            .create_type_sets
            .iter()
            .find(|(_, existing)| existing.as_slice() == types)
        {
            return Ok(*handle);
        }
        let handle = self.next_create_type_set_ref.max(1);
        self.next_create_type_set_ref = handle.checked_add(1).ok_or_else(|| {
            ChainError::new(
                ErrorCode::ResourceExhausted,
                "create-type-set handle space exhausted",
            )
        })?;
        self.create_type_sets.insert(handle, types.to_vec());
        Ok(handle)
    }

    pub fn create_type_set_ref(&self, contract_artifact_id: ArtifactId) -> u32 {
        self.contract_create_type_sets
            .get(&contract_artifact_id)
            .copied()
            .unwrap_or(0)
    }

    /// Interns the slot names a domain declared, so that key legality has one authority.
    ///
    /// Interned rather than stored per contract because two domains declaring the same
    /// slots are asking the same question of the directory, and giving them separate
    /// handles would let the answers drift apart.
    pub fn intern_bound_state_key_set(&mut self, keys: &[u32]) -> Result<u32, ChainError> {
        if keys.is_empty() {
            return Ok(0);
        }
        let mut sorted = keys.to_vec();
        sorted.sort_unstable();
        if let Some((handle, _)) = self
            .bound_state_key_sets
            .iter()
            .find(|(_, existing)| existing.as_slice() == sorted)
        {
            return Ok(*handle);
        }
        let handle = self.next_bound_state_key_set_ref.max(1);
        self.next_bound_state_key_set_ref = handle.checked_add(1).ok_or_else(|| {
            ChainError::new(
                ErrorCode::ResourceExhausted,
                "bound-state-key-set handle space exhausted",
            )
        })?;
        self.bound_state_key_sets.insert(handle, sorted);
        Ok(handle)
    }

    pub fn bound_state_key_set_ref(&self, contract_artifact_id: ArtifactId) -> u32 {
        self.contract_domains
            .get(&contract_artifact_id)
            .and_then(|domain| self.domain_bound_state_key_sets.get(domain))
            .copied()
            .unwrap_or(0)
    }

    /// Atomic BPA deployment registers an immutable multi-member protection domain internally. Only a single
    /// deployment witnessed by all members can create the trust group.
    pub(crate) fn register_domain_binding(
        &mut self,
        record: DomainBindingRecord,
    ) -> Result<(), ChainError> {
        if record.id == 0 || record.members.is_empty() {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "domain binding id and member set must be non-zero",
            ));
        }
        if let Some(existing) = self.domain_bindings.get(&record.id)
            && existing == &record
        {
            return Ok(());
        }

        let mut contracts = BTreeSet::new();
        let mut old_domains = BTreeSet::new();
        let mut create_types = BTreeSet::new();
        let mut bound_keys = BTreeSet::new();
        for member in &record.members {
            if !contracts.insert(member.contract_artifact_id) {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "domain binding contains a contract twice",
                ));
            }
            let manifest = self.contract_manifest(member.contract_artifact_id)?;
            let code =
                self.require_artifact_kind(member.code_artifact_id, ArtifactKind::UserContract)?;
            if member.code_artifact_id != manifest.contract_artifact_id
                || code.id != member.contract_artifact_id
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "domain member code does not match its deployed contract",
                ));
            }
            let old = *self
                .contract_domains
                .get(&member.contract_artifact_id)
                .ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidManifest,
                        "domain member has no deployment binding",
                    )
                })?;
            let old_record = self.domain_bindings.get(&old).ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidManifest,
                    "domain member binding is missing",
                )
            })?;
            if old_record.members.len() != 1 {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "a frozen multi-member domain cannot be regrouped",
                ));
            }
            old_domains.insert(old);
            create_types.extend(manifest.creatable_object_types.iter().copied());
            for slot in &manifest.bound_state_slots {
                if !bound_keys.insert(slot.bound_state_key) {
                    return Err(ChainError::new(
                        ErrorCode::InvalidManifest,
                        "bound-state keys must be unique across a domain",
                    ));
                }
            }
        }
        let deployment_members = record
            .members
            .iter()
            .map(|member| self.package_members.get(&member.contract_artifact_id))
            .collect::<Vec<_>>();
        if deployment_members.iter().any(Option::is_some) {
            if deployment_members.iter().any(Option::is_none) {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "a trust-group binding cannot mix package and legacy members",
                ));
            }
            let deployment_members = deployment_members
                .into_iter()
                .map(Option::unwrap)
                .collect::<Vec<_>>();
            if deployment_members
                .iter()
                .enumerate()
                .any(|(index, member)| usize::try_from(member.member_index).ok() != Some(index))
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "trust-group MemberIndex values must be dense and frozen",
                ));
            }
            let import_counts = deployment_members
                .iter()
                .map(|member| member.group_import_count)
                .collect::<Vec<_>>();
            txplane_abi::suite::stable_v1::trust_group::validate_link_bindings(
                &import_counts,
                &record.link_bindings,
            )
            .map_err(|error| {
                ChainError::new(
                    ErrorCode::InvalidManifest,
                    format!("invalid trust-group link bindings: {error:?}"),
                )
            })?;
            for binding in &record.link_bindings {
                let callee = deployment_members
                    .get(binding.callee_member_index as usize)
                    .ok_or_else(|| {
                        ChainError::new(
                            ErrorCode::InvalidManifest,
                            "trust-group link target is outside the member directory",
                        )
                    })?;
                if !callee
                    .group_exports
                    .iter()
                    .any(|export| export.group_export_id == binding.group_export_id)
                {
                    return Err(ChainError::new(
                        ErrorCode::InvalidManifest,
                        "trust-group link target export is missing",
                    ));
                }
            }
        } else if !record.link_bindings.is_empty() {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "legacy domain bindings cannot declare group links",
            ));
        }
        if self.domain_bindings.contains_key(&record.id) && !old_domains.contains(&record.id) {
            return Err(ChainError::new(
                ErrorCode::ArtifactConflict,
                "domain binding id already refers to another domain",
            ));
        }

        let create_types: Vec<_> = create_types.into_iter().collect();
        let bound_keys: Vec<_> = bound_keys.into_iter().collect();
        let create_ref = self.intern_create_type_set(&create_types)?;
        let key_ref = self.intern_bound_state_key_set(&bound_keys)?;

        let mut migrated = BTreeMap::new();
        for old in &old_domains {
            for ((domain, key), object) in &self.bound_state_bindings {
                if domain == old && migrated.insert((record.id, *key), *object).is_some() {
                    return Err(ChainError::new(
                        ErrorCode::InvalidManifest,
                        "domain members bind the same state key more than once",
                    ));
                }
            }
        }
        self.bound_state_bindings
            .retain(|(domain, _), _| !old_domains.contains(domain));
        self.bound_state_bindings.extend(migrated);
        for old in old_domains {
            self.domain_bindings.remove(&old);
            self.domain_create_type_sets.remove(&old);
            self.domain_bound_state_key_sets.remove(&old);
        }
        for member in &record.members {
            self.contract_domains
                .insert(member.contract_artifact_id, record.id);
        }
        self.domain_create_type_sets.insert(record.id, create_ref);
        self.domain_bound_state_key_sets.insert(record.id, key_ref);
        self.next_domain_binding_id = self.next_domain_binding_id.max(record.id.saturating_add(1));
        self.domain_bindings.insert(record.id, record);
        Ok(())
    }

    /// Look up a contract's persistent domain and frozen MemberIndex for transaction input, kernel load planning
    /// and the VM adapter.
    pub fn domain_binding_for_contract(
        &self,
        contract: ArtifactId,
    ) -> Result<(&DomainBindingRecord, u32), ChainError> {
        let domain = self.contract_domains.get(&contract).ok_or_else(|| {
            ChainError::new(ErrorCode::InvalidManifest, "contract has no domain binding")
        })?;
        let record = self.domain_bindings.get(domain).ok_or_else(|| {
            ChainError::new(ErrorCode::InvalidManifest, "domain binding is missing")
        })?;
        let index = record
            .members
            .iter()
            .position(|member| member.contract_artifact_id == contract)
            .ok_or_else(|| {
                ChainError::new(ErrorCode::InvalidManifest, "domain member is missing")
            })?;
        Ok((
            record,
            u32::try_from(index).map_err(|_| {
                ChainError::new(ErrorCode::ResourceLimitExceeded, "too many domain members")
            })?,
        ))
    }

    pub fn domain_create_type_set_ref(&self, domain: DomainBindingId) -> u32 {
        self.domain_create_type_sets
            .get(&domain)
            .copied()
            .unwrap_or(0)
    }

    pub fn domain_bound_state_key_set_ref(&self, domain: DomainBindingId) -> u32 {
        self.domain_bound_state_key_sets
            .get(&domain)
            .copied()
            .unwrap_or(0)
    }

    /// The object's entry in the frozen type directory.
    pub fn object_type_id(&self, id: ObjectId) -> Result<u32, ChainError> {
        Ok(self.object(id)?.object_type_id)
    }

    pub fn contains_gas_object(&self, id: ObjectId) -> bool {
        self.gas_objects.contains_key(&id)
    }

    pub fn object_layout_ref(&self, id: ObjectId) -> Result<u32, ChainError> {
        let object = self.object(id)?;
        if object.object_type_id == 0 {
            return Ok(0);
        }
        self.object_types
            .get(&object.object_type_id)
            .map(|object_type| object_type.layout_ref)
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "ledger object references an unknown object type",
                )
            })
    }

    pub fn register_profile(&mut self, profile: ExecutionProfile) -> Result<(), ChainError> {
        validate_execution_target(&profile)?;
        validate_kcall_bindings(&profile)?;
        validate_system_hook_bindings(&profile)?;
        if profile.max_tx_input_bytes == 0 || profile.max_effect_material_bytes == 0 {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "profile material limits must be non-zero",
            ));
        }
        if let Some(kernel_id) = profile.kernel_artifact_id {
            let kernel = self.require_artifact_kind(kernel_id, ArtifactKind::KernelImage)?;
            let expected_format = match profile.target.vm_kind {
                VmKind::FakeTest => ArtifactFormat::FakeBytesV1,
                VmKind::TxPlaneRv32 => {
                    if !matches!(
                        kernel.format,
                        ArtifactFormat::FakeBytesV1
                            | ArtifactFormat::RiscvElf32Le
                            | ArtifactFormat::TxPlaneArtifactV1
                    ) {
                        return Err(ChainError::new(
                            ErrorCode::InvalidTransaction,
                            "TxPlane RV32 kernel must be a protocol fixture, RV32 ELF, or kernel release",
                        ));
                    }
                    kernel.format
                }
                VmKind::Riscv32Vm
                | VmKind::Riscv32VmPool
                | VmKind::Riscv32VmPrelink
                | VmKind::Riscv32VmPrelinkMiniKernel => unreachable!("profile rejects kernels"),
            };
            require_artifact_format(kernel, expected_format, "profile kernel")?;
        }
        validate_sorted_unique(&profile.service_artifact_ids, "profile services")?;
        validate_sorted_unique(&profile.security_module_ids, "profile security modules")?;
        for artifact_id in &profile.service_artifact_ids {
            self.require_artifact_kind(*artifact_id, ArtifactKind::Service)?;
        }
        for artifact_id in &profile.security_module_ids {
            self.require_artifact_kind(*artifact_id, ArtifactKind::SecurityModule)?;
        }
        if profile
            .service_artifact_ids
            .iter()
            .any(|id| profile.security_module_ids.binary_search(id).is_ok())
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "profile artifact cannot be both service and security module",
            ));
        }
        self.validate_profile_policy_set(&profile)?;

        if let Some(existing) = self.profiles.get(&profile.id) {
            return if existing == &profile {
                Ok(())
            } else {
                Err(ChainError::new(
                    ErrorCode::ArtifactConflict,
                    "profile id already refers to different content",
                ))
            };
        }
        self.profiles.insert(profile.id, profile);
        Ok(())
    }

    pub fn initialize_kernel_domain_config(
        &mut self,
        object_id: ObjectId,
        governance_capability: GovernanceCapability,
        base_profile_id: ProfileId,
    ) -> Result<(), ChainError> {
        self.initialize_kernel_domain_config_with_governance_contract(
            object_id,
            governance_capability,
            None,
            base_profile_id,
        )
    }

    pub fn initialize_kernel_domain_config_with_governance_contract(
        &mut self,
        object_id: ObjectId,
        governance_capability: GovernanceCapability,
        governance_contract_id: Option<ArtifactId>,
        base_profile_id: ProfileId,
    ) -> Result<(), ChainError> {
        if self.kernel_domain_config.is_some() {
            return Err(ChainError::new(
                ErrorCode::ArtifactConflict,
                "kernel domain config already exists",
            ));
        }
        if !self.profiles.contains_key(&base_profile_id) {
            return Err(ChainError::new(
                ErrorCode::ProfileNotFound,
                format!("base profile {base_profile_id} does not exist"),
            ));
        }
        if let Some(contract_id) = governance_contract_id {
            self.require_artifact_kind(contract_id, ArtifactKind::UserContract)?;
            if !self.contract_manifests.contains_key(&contract_id) {
                return Err(ChainError::new(
                    ErrorCode::ManifestNotFound,
                    "kernel governance contract manifest is missing",
                ));
            }
        }
        self.kernel_domain_config = Some(KernelDomainConfig {
            object_id,
            version: 0,
            governance_capability,
            governance_contract_id,
            base_profile_id,
            scheduled_updates: Vec::new(),
            applied_updates: 0,
        });
        Ok(())
    }

    #[must_use]
    pub fn kernel_domain_config(&self) -> Option<&KernelDomainConfig> {
        self.kernel_domain_config.as_ref()
    }

    #[must_use]
    pub fn kernel_artifact_config(&self) -> Option<&KernelArtifactConfig> {
        self.kernel_artifact_config.as_ref()
    }

    /// Create the kernel configuration root at version 1. Derive the runtime profile from this object at the
    /// specified block height. Callers cannot supply a ProfileId or prebuilt profile.
    pub fn initialize_kernel_config_genesis(
        &mut self,
        genesis: KernelConfigGenesis,
    ) -> Result<(), ChainError> {
        if self.kernel_artifact_config.is_some() {
            return Err(ChainError::new(
                ErrorCode::ArtifactConflict,
                "kernel domain config already exists",
            ));
        }
        if genesis.object_id == 0
            || self.objects.contains_key(&genesis.object_id)
            || self.gas_objects.contains_key(&genesis.object_id)
        {
            return Err(ChainError::new(
                ErrorCode::ArtifactConflict,
                "configuration requires a unique non-zero object id",
            ));
        }
        if let Some(contract_id) = genesis.governance_contract_id
            && self.artifacts.contains_key(&contract_id)
        {
            self.require_artifact_kind(contract_id, ArtifactKind::UserContract)?;
            if !self.contract_manifests.contains_key(&contract_id) {
                return Err(ChainError::new(
                    ErrorCode::ManifestNotFound,
                    "governance contract manifest is missing",
                ));
            }
        }
        let candidate = KernelArtifactConfig {
            object_id: genesis.object_id,
            version: 1,
            governance_capability: genesis.governance_capability,
            governance_contract_id: genesis.governance_contract_id,
            base_kernel_release: genesis.base_kernel_release,
            cost_schedule: genesis.cost_schedule,
            resource_limits: genesis.resource_limits,
            object_type_directory: genesis.object_type_directory,
            trace_level: genesis.trace_level,
            core_services: genesis.core_services,
            policy_modules: genesis.policy_modules,
            function_modules: genesis.function_modules,
            security_modules: genesis.security_modules,
            security_builtins: Vec::new(),
            function_kcalls: genesis.function_kcalls,
            kcall_security: genesis.kcall_security,
            system_hooks: genesis.system_hooks,
            error_codes: genesis.error_codes,
            scheduled_updates: Vec::new(),
        };
        self.validate_suite4_kernel_config(&candidate)?;
        let encoded = encode_suite4_kernel_config(&candidate)?;
        self.object_types
            .entry(KERNEL_CONFIG_OBJECT_TYPE_ID)
            .or_insert_with(|| ObjectType {
                id: KERNEL_CONFIG_OBJECT_TYPE_ID,
                layout_ref: KERNEL_CONFIG_OBJECT_TYPE_ID,
                max_logical_length: KERNEL_CONFIG_OBJECT_BYTES as u32,
                transfer_policy: Default::default(),
            });
        self.objects.insert(
            genesis.object_id,
            LedgerObject {
                id: genesis.object_id,
                version: candidate.version,
                owner: genesis
                    .governance_contract_id
                    .map_or(OwnerIdentity::Account(0), OwnerIdentity::Contract),
                object_type_id: KERNEL_CONFIG_OBJECT_TYPE_ID,
                data: encoded,
            },
        );
        self.next_object_id = self.next_object_id.max(genesis.object_id.saturating_add(1));
        self.kernel_artifact_config = Some(candidate);
        self.candidate_kernel_images.clear();
        Ok(())
    }

    pub fn encode_kernel_artifact_config(&self) -> Result<Vec<u8>, ChainError> {
        let config = self.kernel_artifact_config.as_ref().ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "kernel domain config is missing",
            )
        })?;
        encode_suite4_kernel_config(config)
    }

    pub(super) fn commit_suite4_kernel_config(
        &mut self,
        candidate: KernelArtifactConfig,
    ) -> Result<(), ChainError> {
        self.validate_suite4_kernel_config(&candidate)?;
        let encoded = encode_suite4_kernel_config(&candidate)?;
        let expected_owner = candidate
            .governance_contract_id
            .map_or(OwnerIdentity::Account(0), OwnerIdentity::Contract);
        let object = self.objects.get_mut(&candidate.object_id).ok_or_else(|| {
            ChainError::new(
                ErrorCode::ObjectNotFound,
                "kernel config ledger object is missing",
            )
        })?;
        if object.object_type_id != KERNEL_CONFIG_OBJECT_TYPE_ID
            || object.owner != expected_owner
            || object.version.checked_add(1) != Some(candidate.version)
        {
            return Err(ChainError::new(
                ErrorCode::ObjectVersionMismatch,
                "kernel config object authority or version is inconsistent",
            ));
        }
        object.version = candidate.version;
        object.data = encoded;
        self.kernel_artifact_config = Some(candidate);
        self.candidate_kernel_images.clear();
        Ok(())
    }

    pub fn kernel_artifact_config_snapshot(
        &self,
        block_height: u64,
    ) -> Result<Option<KernelConfigSnapshot>, ChainError> {
        let Some(config) = &self.kernel_artifact_config else {
            return Ok(None);
        };
        let mut referenced_objects = Vec::with_capacity(3);
        for reference in [
            config.cost_schedule,
            config.resource_limits,
            config.object_type_directory,
        ] {
            let object = self.object(reference.artifact_id)?;
            if object.version != reference.artifact_version || object.object_type_id == 0 {
                return Err(ChainError::new(
                    ErrorCode::ObjectVersionMismatch,
                    "persistent configuration object no longer matches its reference",
                ));
            }
            referenced_objects.push(PersistentObjectSnapshot {
                object_id: object.id,
                object_version: object.version,
                object_type_id: object.object_type_id,
                data: object.data.clone(),
            });
        }
        referenced_objects.sort_by_key(|object| object.object_id);
        if referenced_objects
            .windows(2)
            .any(|pair| pair[0].object_id == pair[1].object_id)
        {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "persistent configuration references must be distinct",
            ));
        }
        Ok(Some(KernelConfigSnapshot {
            object_id: config.object_id,
            object_version: config.version,
            block_height,
            encoded: encode_suite4_kernel_config(config)?,
            referenced_objects,
        }))
    }

    pub fn schedule_function_module(
        &mut self,
        governance_contract_id: Option<ArtifactId>,
        capability: GovernanceCapability,
        current_height: u64,
        activate_at_height: u64,
        update: FunctionModuleRegistration,
    ) -> Result<ConfigScheduleReceipt, ChainError> {
        self.validate_suite4_governance_actor(
            governance_contract_id,
            capability,
            current_height,
            activate_at_height,
        )?;
        let mut candidate = self.kernel_artifact_config.clone().ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "kernel domain config is missing",
            )
        })?;
        let function_first = checked_u32(candidate.function_modules.len(), "function modules")?;
        let kcall_first = checked_u32(candidate.function_kcalls.len(), "function KCALLs")?;
        let security_first =
            checked_u32(candidate.kcall_security.len(), "KCALL security bindings")?;
        let error_first = checked_u32(candidate.error_codes.len(), "error codes")?;
        let schedule_seq = checked_u64(
            candidate.scheduled_updates.len() + candidate.security_builtins.len(),
            "schedule",
        )?;
        let kcall_count = checked_u32(update.kcall_bindings.len(), "function KCALL batch")?;
        let mut function_modules = [FunctionModuleActivationV1 {
            module_ref: update.module_ref,
            kcall_first: 0,
            kcall_count,
        }];
        rebase_function_module_kcall_slices(&mut function_modules, kcall_first, kcall_count)
            .map_err(|error| suite4_config_error("function-module batch relocation", error))?;
        candidate.function_modules.push(function_modules[0]);
        candidate.function_kcalls.extend(update.kcall_bindings);
        candidate
            .kcall_security
            .extend(update.kcall_security_bindings);
        candidate.error_codes.extend(update.error_codes);
        candidate.scheduled_updates.push(ScheduledConfigUpdateV1 {
            activate_at_height,
            function_first,
            function_count: 1,
            function_kcall_first: kcall_first,
            function_kcall_count: checked_u32(
                candidate.function_kcalls.len() - kcall_first as usize,
                "function KCALL batch",
            )?,
            kcall_security_first: suite4_append_first(
                security_first as usize,
                candidate.kcall_security.len() - security_first as usize,
            ) as u32,
            kcall_security_count: checked_u32(
                candidate.kcall_security.len() - security_first as usize,
                "KCALL security batch",
            )?,
            error_first: suite4_append_first(
                error_first as usize,
                candidate.error_codes.len() - error_first as usize,
            ) as u32,
            error_count: checked_u32(
                candidate.error_codes.len() - error_first as usize,
                "error batch",
            )?,
            ..ScheduledConfigUpdateV1::default()
        });
        candidate.version = candidate.version.checked_add(1).ok_or_else(|| {
            ChainError::new(
                ErrorCode::ResourceLimitExceeded,
                "config version overflow",
            )
        })?;
        let version = candidate.version;
        self.commit_suite4_kernel_config(candidate)?;
        Ok(ConfigScheduleReceipt {
            activate_at_height,
            schedule_seq,
            config_object_version: version,
        })
    }

    pub fn schedule_security_builtin(
        &mut self,
        governance_contract_id: Option<ArtifactId>,
        capability: GovernanceCapability,
        current_height: u64,
        activate_at_height: u64,
        update: BuiltinSecurityRegistration,
    ) -> Result<ConfigScheduleReceipt, ChainError> {
        self.validate_suite4_governance_actor(
            governance_contract_id,
            capability,
            current_height,
            activate_at_height,
        )?;
        let mut candidate = self.kernel_artifact_config.clone().ok_or_else(|| {
            ChainError::new(ErrorCode::InvalidTransaction, "kernel config missing")
        })?;
        if candidate
            .security_builtins
            .iter()
            .any(|b| b.update.module_id == update.module_id)
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "duplicate builtin activation",
            ));
        }
        let schedule_seq = checked_u64(
            candidate.security_builtins.len() + candidate.scheduled_updates.len(),
            "builtin schedule",
        )?;
        candidate
            .security_builtins
            .push(BuiltinSecurityActivation {
                activate_at_height,
                schedule_seq: checked_u32(schedule_seq as usize, "builtin sequence")?,
                update,
            });
        candidate.version = candidate.version.checked_add(1).ok_or_else(|| {
            ChainError::new(ErrorCode::ResourceLimitExceeded, "config version overflow")
        })?;
        let config_object_version = candidate.version;
        self.commit_suite4_kernel_config(candidate)?;
        Ok(ConfigScheduleReceipt {
            activate_at_height,
            schedule_seq,
            config_object_version,
        })
    }

    pub fn schedule_security_module(
        &mut self,
        governance_contract_id: Option<ArtifactId>,
        capability: GovernanceCapability,
        current_height: u64,
        activate_at_height: u64,
        update: SecurityModuleRegistration,
    ) -> Result<ConfigScheduleReceipt, ChainError> {
        self.validate_suite4_governance_actor(
            governance_contract_id,
            capability,
            current_height,
            activate_at_height,
        )?;
        let mut candidate = self.kernel_artifact_config.clone().ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "kernel domain config is missing",
            )
        })?;
        let module_first = checked_u32(candidate.security_modules.len(), "security modules")?;
        let kcall_first = checked_u32(candidate.kcall_security.len(), "KCALL security bindings")?;
        let hook_first = checked_u32(candidate.system_hooks.len(), "system hooks")?;
        let error_first = checked_u32(candidate.error_codes.len(), "error codes")?;
        let schedule_seq = checked_u64(
            candidate.scheduled_updates.len() + candidate.security_builtins.len(),
            "schedule",
        )?;
        candidate.security_modules.push(SecurityModuleActivationV1 {
            module_ref: update.module_ref,
            contract_selectable: u8::from(update.contract_selectable),
            reserved: [0; 3],
        });
        let mut kcall_security_bindings = update.kcall_security_bindings;
        let mut system_hook_bindings = update.system_hook_bindings;
        rebase_security_module_indices(
            &mut kcall_security_bindings,
            &mut system_hook_bindings,
            module_first,
            1,
        )
        .map_err(|error| suite4_config_error("security-module batch relocation", error))?;
        candidate.kcall_security.extend(kcall_security_bindings);
        candidate.system_hooks.extend(system_hook_bindings);
        candidate.error_codes.extend(update.error_codes);
        candidate.scheduled_updates.push(ScheduledConfigUpdateV1 {
            activate_at_height,
            kcall_security_first: suite4_append_first(
                kcall_first as usize,
                candidate.kcall_security.len() - kcall_first as usize,
            ) as u32,
            kcall_security_count: checked_u32(
                candidate.kcall_security.len() - kcall_first as usize,
                "KCALL security batch",
            )?,
            security_first: module_first,
            security_count: 1,
            system_hook_first: suite4_append_first(
                hook_first as usize,
                candidate.system_hooks.len() - hook_first as usize,
            ) as u32,
            system_hook_count: checked_u32(
                candidate.system_hooks.len() - hook_first as usize,
                "system hook batch",
            )?,
            error_first: suite4_append_first(
                error_first as usize,
                candidate.error_codes.len() - error_first as usize,
            ) as u32,
            error_count: checked_u32(
                candidate.error_codes.len() - error_first as usize,
                "error batch",
            )?,
            ..ScheduledConfigUpdateV1::default()
        });
        candidate.version = candidate.version.checked_add(1).ok_or_else(|| {
            ChainError::new(
                ErrorCode::ResourceLimitExceeded,
                "config version overflow",
            )
        })?;
        let version = candidate.version;
        self.commit_suite4_kernel_config(candidate)?;
        Ok(ConfigScheduleReceipt {
            activate_at_height,
            schedule_seq,
            config_object_version: version,
        })
    }

    pub fn schedule_kernel_release(
        &mut self,
        governance_contract_id: Option<ArtifactId>,
        capability: GovernanceCapability,
        current_height: u64,
        activate_at_height: u64,
        kernel_release: KernelReleaseRefV1,
    ) -> Result<ConfigScheduleReceipt, ChainError> {
        self.validate_suite4_governance_actor(
            governance_contract_id,
            capability,
            current_height,
            activate_at_height,
        )?;
        let mut candidate = self.kernel_artifact_config.clone().ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "kernel domain config is missing",
            )
        })?;
        let schedule_seq = checked_u64(
            candidate.scheduled_updates.len() + candidate.security_builtins.len(),
            "schedule",
        )?;
        candidate.scheduled_updates.push(ScheduledConfigUpdateV1 {
            activate_at_height,
            kernel_release_ref: kernel_release,
            ..ScheduledConfigUpdateV1::default()
        });
        candidate.version = candidate.version.checked_add(1).ok_or_else(|| {
            ChainError::new(
                ErrorCode::ResourceLimitExceeded,
                "config version overflow",
            )
        })?;
        let version = candidate.version;
        self.commit_suite4_kernel_config(candidate)?;
        Ok(ConfigScheduleReceipt {
            activate_at_height,
            schedule_seq,
            config_object_version: version,
        })
    }

    fn validate_suite4_governance_actor(
        &self,
        governance_contract_id: Option<ArtifactId>,
        capability: GovernanceCapability,
        current_height: u64,
        activate_at_height: u64,
    ) -> Result<(), ChainError> {
        let config = self.kernel_artifact_config.as_ref().ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "kernel domain config is missing",
            )
        })?;
        if capability != config.governance_capability
            || governance_contract_id != config.governance_contract_id
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "kernel governance authority does not match the config object",
            ));
        }
        if activate_at_height <= current_height {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "config updates must activate at a future height",
            ));
        }
        Ok(())
    }

    fn validate_suite4_kernel_config(
        &self,
        config: &KernelArtifactConfig,
    ) -> Result<(), ChainError> {
        use txplane_abi::suite::stable_v1::{artifact as wire, kcall, kernel_module};

        let encoded = encode_suite4_kernel_config(config)?;
        KernelDomainConfigV2::decode_and_validate(&encoded).map_err(|error| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                format!("invalid kernel config wire: {error:?}"),
            )
        })?;
        let mut persistent_ids = BTreeSet::new();
        for reference in [
            config.cost_schedule,
            config.resource_limits,
            config.object_type_directory,
        ] {
            let object = self.object(reference.artifact_id)?;
            if !persistent_ids.insert(reference.artifact_id) || object.object_type_id == 0 {
                return Err(ChainError::new(
                    ErrorCode::InvalidAbi,
                    "persistent configuration references must be distinct typed objects",
                ));
            }
            if object.version != reference.artifact_version {
                return Err(ChainError::new(
                    ErrorCode::ObjectVersionMismatch,
                    "persistent config reference version mismatch",
                ));
            }
        }

        let (_, base_release) = self.suite4_kernel_release(config.base_kernel_release)?;
        let mut scheduled_releases = Vec::with_capacity(config.scheduled_updates.len());
        for update in &config.scheduled_updates {
            scheduled_releases.push(if update.kernel_release_ref.is_valid() {
                Some(
                    self.suite4_kernel_release(update.kernel_release_ref)?
                        .1
                        .compatibility,
                )
            } else {
                None
            });
        }

        let mut module_ids = BTreeSet::new();
        let mut policy_requirements = Vec::new();
        let mut policy_error_codes = Vec::new();
        let mut previous_policy_id = None;
        for activation in &config.policy_modules {
            let (artifact, metadata) =
                self.module_admission(activation.module_ref, ArtifactKind::PolicyModule)?;
            if metadata.module_kind != kernel_module::KERNEL_MODULE_KIND_POLICY
                || previous_policy_id.is_some_and(|prior| prior >= metadata.policy_id)
                || wire::primary_module_export(&artifact.content, metadata).is_none()
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "policy modules require an ordered unique PolicyID and primary export",
                ));
            }
            previous_policy_id = Some(metadata.policy_id);
            if !module_ids.insert(metadata.module_id) {
                return Err(ChainError::new(
                    ErrorCode::ArtifactConflict,
                    "module ids must be globally unique",
                ));
            }
            policy_requirements.push(metadata.abi_requirement);
            policy_error_codes.push(suite4_module_error_codes(&artifact.content, metadata)?);
            if metadata.trace_requirement > config.trace_level {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "trace level is below a policy module requirement",
                ));
            }
        }

        let mut function_metadata = Vec::with_capacity(config.function_modules.len());
        let mut function_error_codes = Vec::with_capacity(config.function_modules.len());
        let mut function_error_slices = Vec::with_capacity(config.function_modules.len());
        for activation in &config.function_modules {
            let (artifact, metadata) =
                self.module_admission(activation.module_ref, ArtifactKind::Service)?;
            if metadata.module_kind != kernel_module::KERNEL_MODULE_KIND_FUNCTION
                || !module_ids.insert(metadata.module_id)
            {
                return Err(ChainError::new(
                    ErrorCode::ArtifactConflict,
                    "function module kind or module id is invalid",
                ));
            }
            let end = activation
                .kcall_first
                .checked_add(activation.kcall_count)
                .ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::ResourceLimitExceeded,
                        "function KCALL slice wraps",
                    )
                })?;
            let bindings = config
                .function_kcalls
                .get(activation.kcall_first as usize..end as usize)
                .ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidTransaction,
                        "function KCALL slice is out of range",
                    )
                })?;
            let mut declared_errors = Vec::new();
            let mut error_slices = Vec::new();
            for binding in bindings {
                let export = find_suite4_export(
                    &artifact.content,
                    metadata,
                    binding.handler_export_id,
                )
                .filter(|export| export.abi_ref != 0)
                .ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidAbi,
                        "function binding does not resolve to a typed module export",
                    )
                })?;
                let call_abi =
                    wire::function_kcall_abi_for_export(&artifact.content, metadata, export)
                        .ok_or_else(|| {
                            ChainError::new(
                                ErrorCode::InvalidAbi,
                                "function export ABI cannot be resolved",
                            )
                        })?;
                let error_end = call_abi.error_list_end().ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidAbi,
                        "function export error slice wraps",
                    )
                })?;
                let mut error_slice = Vec::new();
                for error_index in call_abi.error_list_first..error_end {
                    let error_code =
                        wire::module_error_code_at(&artifact.content, metadata, error_index)
                            .ok_or_else(|| {
                                ChainError::new(
                                    ErrorCode::InvalidAbi,
                                    "function export error slice is out of range",
                                )
                            })?;
                    if !declared_errors.contains(&error_code) {
                        declared_errors.push(error_code);
                    }
                    error_slice.push(error_code);
                }
                error_slice.sort_unstable();
                error_slices.push(error_slice);
            }
            function_error_slices.push(error_slices);
            function_metadata.push(metadata);
            function_error_codes.push(declared_errors);
            if metadata.trace_requirement > config.trace_level {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "trace level is below a function module requirement",
                ));
            }
            for binding in bindings {
                if kcall::is_builtin_kcall(binding.kcall_id)
                    || binding.kcall_id & 0x8000_0000 != 0
                    || find_suite4_export(&artifact.content, metadata, binding.handler_export_id)
                        .is_none_or(|export| export.abi_ref == 0)
                {
                    return Err(ChainError::new(
                        ErrorCode::InvalidAbi,
                        "function binding does not resolve to a typed module export",
                    ));
                }
            }
        }

        let mut security_metadata = Vec::with_capacity(config.security_modules.len());
        let mut security_error_codes = Vec::with_capacity(config.security_modules.len());
        for activation in &config.security_modules {
            let (artifact, metadata) =
                self.module_admission(activation.module_ref, ArtifactKind::SecurityModule)?;
            if metadata.module_kind != kernel_module::KERNEL_MODULE_KIND_SECURITY
                || !module_ids.insert(metadata.module_id)
                || wire::primary_module_export(&artifact.content, metadata).is_none()
            {
                return Err(ChainError::new(
                    ErrorCode::ArtifactConflict,
                    "security module kind, module id, or primary export is invalid",
                ));
            }
            security_metadata.push(metadata);
            security_error_codes.push(suite4_module_error_codes(&artifact.content, metadata)?);
            if metadata.trace_requirement > config.trace_level {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "trace level is below a security module requirement",
                ));
            }
        }

        for binding in &config.kcall_security {
            if !kcall::is_builtin_kcall(binding.kcall_id)
                && !config
                    .function_kcalls
                    .iter()
                    .any(|entry| entry.kcall_id == binding.kcall_id)
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidAbi,
                    "KCALL security binding targets an inactive KCALL",
                ));
            }
            validate_suite4_module_config_ref(
                &security_metadata,
                binding.security_module_index,
                binding.module_config_index,
            )?;
            if security_metadata[binding.security_module_index as usize].security_hook_mask
                & txplane_abi::suite::stable_v1::hook::SECURITY_HOOK_KCALL_REQUEST
                == 0
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidAbi,
                    "KCALL security binding selects a module without KCALL_REQUEST support",
                ));
            }
        }
        for binding in &config.system_hooks {
            validate_suite4_module_config_ref(
                &security_metadata,
                binding.security_module_index,
                binding.module_config_index,
            )?;
            let required_mask = match binding.event_kind {
                txplane_abi::suite::stable_v1::hook::SECURITY_EVENT_CALL_ENTER => {
                    txplane_abi::suite::stable_v1::hook::SECURITY_HOOK_CALL_ENTER
                }
                txplane_abi::suite::stable_v1::hook::SECURITY_EVENT_TX_EFFECT_CHECK => {
                    txplane_abi::suite::stable_v1::hook::SECURITY_HOOK_TX_EFFECT_CHECK
                }
                _ => {
                    return Err(ChainError::new(
                        ErrorCode::InvalidAbi,
                        "system hook event is invalid",
                    ));
                }
            };
            if security_metadata[binding.security_module_index as usize].security_hook_mask
                & required_mask
                == 0
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidAbi,
                    "system hook selects a module that does not support the event",
                ));
            }
        }
        // Builtins are formal providers, not fabricated ModuleRefs. Validate
        // every future activation and every future KernelRelease replacement.
        if !config.security_builtins.is_empty() {
            use crate::vm::load_builtin_security_exports;
            for builtin in &config.security_builtins {
                if !module_ids.insert(builtin.update.module_id) {
                    return Err(ChainError::new(
                        ErrorCode::ArtifactConflict,
                        "builtin ModuleID conflicts with another provider",
                    ));
                }
            }
            let mut heights = config
                .security_builtins
                .iter()
                .map(|b| b.activate_at_height)
                .collect::<BTreeSet<_>>();
            heights.extend(
                config
                    .scheduled_updates
                    .iter()
                    .filter(|u| u.kernel_release_ref.is_valid())
                    .map(|u| u.activate_at_height),
            );
            for height in heights {
                let mut release = config.base_kernel_release;
                for update in &config.scheduled_updates {
                    if update.activate_at_height <= height && update.kernel_release_ref.is_valid() {
                        release = update.kernel_release_ref;
                    }
                }
                let (artifact, _) = self.suite4_kernel_release(release)?;
                let directory = load_builtin_security_exports(&artifact.content).map_err(|e| {
                    ChainError::new(
                        ErrorCode::InvalidAbi,
                        format!("builtin export directory: {e}"),
                    )
                })?;
                for activation in config
                    .security_builtins
                    .iter()
                    .filter(|b| b.activate_at_height <= height)
                {
                    let update = &activation.update;
                    let export = directory
                        .exports
                        .iter()
                        .find(|row| row.module_id == update.module_id)
                        .ok_or_else(|| {
                            ChainError::new(
                                ErrorCode::InvalidAbi,
                                "KernelRelease does not export activated builtin",
                            )
                        })?;
                    if export.rule_contract_version != 1
                        || export.config_schema_version != 1
                        || (update.contract_selectable && export.contract_selectable != 1)
                        || update.configs.iter().any(|b| {
                            b.len() < (export.config_min_bytes as usize)
                                || b.len() > (export.config_max_bytes as usize)
                        })
                    {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "builtin rule/config/selectability contract mismatch",
                        ));
                    }
                    let errors = &directory.error_codes[export.error_code_first as usize
                        ..(export.error_code_first + export.error_code_count) as usize];
                    let mut seen = BTreeSet::new();
                    if update.error_codes.iter().any(|e| {
                        e.error_class == 0
                            || !errors.contains(&e.error_code)
                            || !seen.insert(e.error_code)
                    }) {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "builtin activated undeclared/duplicate error",
                        ));
                    }
                    if update.kcall_security_bindings.iter().any(|b| {
                        b.security_module_index != 0
                            || b.module_config_index as usize >= update.configs.len()
                            || b.kcall_id & 0x8000_0000 != 0
                            || export.hook_mask & 2 == 0
                    }) || update.system_hook_bindings.iter().any(|b| {
                        b.security_module_index != 0
                            || b.module_config_index as usize >= update.configs.len()
                            || match b.event_kind {
                                1 => export.hook_mask & 1 == 0,
                                3 => export.hook_mask & 4 == 0,
                                _ => true,
                            }
                    }) {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "builtin binding does not match exported event/config",
                        ));
                    }
                }
            }
        }
        if config
            .error_codes
            .iter()
            .any(|entry| entry.error_class == 0)
        {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "activated error class must be non-zero",
            ));
        }

        let function_base = suite4_base_prefix_len(
            config.function_modules.len(),
            &config.scheduled_updates,
            |row| (row.function_first, row.function_count),
            "function-module",
        )?;
        let function_kcall_base = suite4_base_prefix_len(
            config.function_kcalls.len(),
            &config.scheduled_updates,
            |row| (row.function_kcall_first, row.function_kcall_count),
            "function-KCALL",
        )?;
        let kcall_security_base = suite4_base_prefix_len(
            config.kcall_security.len(),
            &config.scheduled_updates,
            |row| (row.kcall_security_first, row.kcall_security_count),
            "KCALL-security",
        )?;
        let security_base = suite4_base_prefix_len(
            config.security_modules.len(),
            &config.scheduled_updates,
            |row| (row.security_first, row.security_count),
            "security-module",
        )?;
        let system_hook_base = suite4_base_prefix_len(
            config.system_hooks.len(),
            &config.scheduled_updates,
            |row| (row.system_hook_first, row.system_hook_count),
            "system-hook",
        )?;
        let error_base = suite4_base_prefix_len(
            config.error_codes.len(),
            &config.scheduled_updates,
            |row| (row.error_first, row.error_count),
            "error-code",
        )?;

        let mut active_functions = vec![false; config.function_modules.len()];
        active_functions[..function_base].fill(true);
        let mut active_function_kcalls = vec![false; config.function_kcalls.len()];
        active_function_kcalls[..function_kcall_base].fill(true);
        let mut active_kcall_security = vec![false; config.kcall_security.len()];
        active_kcall_security[..kcall_security_base].fill(true);
        let mut active_security = vec![false; config.security_modules.len()];
        active_security[..security_base].fill(true);
        let mut active_system_hooks = vec![false; config.system_hooks.len()];
        active_system_hooks[..system_hook_base].fill(true);
        let mut active_errors = vec![false; config.error_codes.len()];
        active_errors[..error_base].fill(true);
        let mut active_release = base_release.compatibility;

        let validate_active =
            |release: txplane_abi::suite::stable_v1::artifact::KernelReleaseCompatibilityV1,
             active_functions: &[bool],
             active_function_kcalls: &[bool],
             active_kcall_security: &[bool],
             active_security: &[bool],
             active_system_hooks: &[bool],
             active_errors: &[bool]|
             -> Result<(), ChainError> {
                for requirement in policy_requirements
                    .iter()
                    .copied()
                    .chain(function_metadata.iter().zip(active_functions).filter_map(
                        |(metadata, active)| active.then_some(metadata.abi_requirement),
                    ))
                    .chain(security_metadata.iter().zip(active_security).filter_map(
                        |(metadata, active)| active.then_some(metadata.abi_requirement),
                    ))
                {
                    if !release.supports(requirement) {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "kernel release is incompatible with the modules active at one timeline height",
                        ));
                    }
                }

                let declared_error_is_active = |error_code: u32| {
                    config
                        .error_codes
                        .iter()
                        .zip(active_errors)
                        .any(|(entry, active)| *active && entry.error_code == error_code)
                };
                for error_code in policy_error_codes.iter().flatten().copied() {
                    if !declared_error_is_active(error_code) {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "policy module declares an inactive error code",
                        ));
                    }
                }
                for (module_errors, active) in function_error_codes.iter().zip(active_functions) {
                    if *active
                        && module_errors
                            .iter()
                            .copied()
                            .any(|error_code| !declared_error_is_active(error_code))
                    {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "function module declares an inactive error code",
                        ));
                    }
                }
                // Frozen Profile V4 represents each FUNCTION's permitted errors
                // as an exact slice of the sorted directory. Reject a future
                // activation which would split it, before committing governance;
                // never widen a module's allowed error set to span unrelated codes.
                let active_codes = config
                    .error_codes
                    .iter()
                    .zip(active_errors)
                    .filter_map(|(row, active)| active.then_some(row.error_code))
                    .collect::<BTreeSet<_>>();
                for (slices, active) in function_error_slices.iter().zip(active_functions) {
                    if !*active {
                        continue;
                    }
                    for slice in slices {
                        if let (Some(first), Some(last)) = (slice.first(), slice.last()) {
                            if active_codes
                                .range(*first..=*last)
                                .copied()
                                .ne(slice.iter().copied())
                            {
                                return Err(ChainError::new(
                                    ErrorCode::InvalidAbi,
                                    "function errors cannot form an exact sorted Profile slice",
                                ));
                            }
                        }
                    }
                }
                for (module_errors, active) in security_error_codes.iter().zip(active_security) {
                    if *active
                        && module_errors
                            .iter()
                            .copied()
                            .any(|error_code| !declared_error_is_active(error_code))
                    {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "security module declares an inactive error code",
                        ));
                    }
                }

                for (index, activation) in config.function_modules.iter().enumerate() {
                    if !active_functions[index] {
                        continue;
                    }
                    let start = activation.kcall_first as usize;
                    let end = start + activation.kcall_count as usize;
                    if active_function_kcalls
                        .get(start..end)
                        .is_none_or(|rows| rows.iter().any(|active| !active))
                    {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "active function module references an inactive KCALL slice",
                        ));
                    }
                }
                for (index, active) in active_function_kcalls.iter().copied().enumerate() {
                    if active
                        && !config
                            .function_modules
                            .iter()
                            .enumerate()
                            .any(|(module, row)| {
                                active_functions[module]
                                    && index >= row.kcall_first as usize
                                    && index < (row.kcall_first + row.kcall_count) as usize
                            })
                    {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "active function KCALL has no active owning module",
                        ));
                    }
                }
                for (index, binding) in config.kcall_security.iter().enumerate() {
                    if !active_kcall_security[index] {
                        continue;
                    }
                    let target_active = kcall::is_builtin_kcall(binding.kcall_id)
                        || config
                            .function_kcalls
                            .iter()
                            .zip(active_function_kcalls)
                            .any(|(entry, active)| *active && entry.kcall_id == binding.kcall_id);
                    if !target_active
                        || !active_security
                            .get(binding.security_module_index as usize)
                            .copied()
                            .unwrap_or(false)
                    {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "active KCALL security binding references inactive state",
                        ));
                    }
                }
                for (index, binding) in config.system_hooks.iter().enumerate() {
                    if active_system_hooks[index]
                        && !active_security
                            .get(binding.security_module_index as usize)
                            .copied()
                            .unwrap_or(false)
                    {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "active system hook references an inactive security module",
                        ));
                    }
                }
                Ok(())
            };

        validate_active(
            active_release,
            &active_functions,
            &active_function_kcalls,
            &active_kcall_security,
            &active_security,
            &active_system_hooks,
            &active_errors,
        )?;
        let mut order: Vec<usize> = (0..config.scheduled_updates.len()).collect();
        order.sort_by_key(|index| (config.scheduled_updates[*index].activate_at_height, *index));
        let mut cursor = 0;
        while cursor < order.len() {
            let height = config.scheduled_updates[order[cursor]].activate_at_height;
            while cursor < order.len()
                && config.scheduled_updates[order[cursor]].activate_at_height == height
            {
                let index = order[cursor];
                let update = config.scheduled_updates[index];
                if let Some(release) = scheduled_releases[index] {
                    let active_requirement = wire::ModuleAbiRequirementV1 {
                        txplane_abi: active_release.txplane_abi,
                        kcall_abi: active_release.kcall_abi,
                        hcall_abi: active_release.hcall_abi,
                        hook_abi: active_release.hook_abi,
                        kernel_module_abi: active_release.kernel_module_abi,
                    };
                    if !release.supports(active_requirement) {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "kernel update is not backward-compatible with the active release",
                        ));
                    }
                    active_release = release;
                }
                activate_suite4_slice(
                    &mut active_functions,
                    update.function_first,
                    update.function_count,
                    "function-module",
                )?;
                activate_suite4_slice(
                    &mut active_function_kcalls,
                    update.function_kcall_first,
                    update.function_kcall_count,
                    "function-KCALL",
                )?;
                activate_suite4_slice(
                    &mut active_kcall_security,
                    update.kcall_security_first,
                    update.kcall_security_count,
                    "KCALL-security",
                )?;
                activate_suite4_slice(
                    &mut active_security,
                    update.security_first,
                    update.security_count,
                    "security-module",
                )?;
                activate_suite4_slice(
                    &mut active_system_hooks,
                    update.system_hook_first,
                    update.system_hook_count,
                    "system-hook",
                )?;
                activate_suite4_slice(
                    &mut active_errors,
                    update.error_first,
                    update.error_count,
                    "error-code",
                )?;
                cursor += 1;
            }
            validate_active(
                active_release,
                &active_functions,
                &active_function_kcalls,
                &active_kcall_security,
                &active_security,
                &active_system_hooks,
                &active_errors,
            )?;
        }
        Ok(())
    }

    fn suite4_artifact(&self, reference: ArtifactRefV1) -> Result<&Artifact, ChainError> {
        let artifact = self.suite4_artifact_source(reference)?;
        validate_suite4_artifact_object(artifact)?;
        Ok(artifact)
    }

    // Resolve the immutable source. The typed consumer must validate its
    // container and metadata together, instead of validating the container twice.
    fn suite4_artifact_source(&self, reference: ArtifactRefV1) -> Result<&Artifact, ChainError> {
        if !reference.is_valid() || reference.artifact_version != 1 {
            return Err(ChainError::new(
                ErrorCode::ObjectVersionMismatch,
                "artifact reference must select immutable version 1",
            ));
        }
        let artifact = self.artifact(reference.artifact_id)?;
        if artifact.format != ArtifactFormat::TxPlaneArtifactV1 {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "artifact reference cannot resolve a legacy raw artifact",
            ));
        }
        Ok(artifact)
    }

    fn module_admission(
        &self,
        reference: ModuleRefV1,
        expected_kind: ArtifactKind,
    ) -> Result<
        (
            &Artifact,
            txplane_abi::suite::stable_v1::artifact::ModuleArtifactMetadataV2,
        ),
        ChainError,
    > {
        let artifact = self.suite4_artifact(reference.as_artifact_ref())?;
        if artifact.kind != expected_kind {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "module reference resolves to the wrong immutable artifact kind",
            ));
        }
        let metadata =
            txplane_abi::suite::stable_v1::artifact::validate_module_artifact(&artifact.content)
                .map_err(|error| {
                    ChainError::new(
                        ErrorCode::InvalidAbi,
                        format!("invalid module artifact: {error:?}"),
                    )
                })?;
        crate::module_admission::validate_stack_budget(&metadata)?;
        Ok((artifact, metadata))
    }

    pub(crate) fn suite4_kernel_release(
        &self,
        reference: KernelReleaseRefV1,
    ) -> Result<
        (
            &Artifact,
            txplane_abi::suite::stable_v1::artifact::KernelReleaseMetadataV1,
        ),
        ChainError,
    > {
        let artifact = self.suite4_artifact_source(reference.as_artifact_ref())?;
        if artifact.kind != ArtifactKind::KernelImage {
            // Preserve the generic entry's rejection and error classification
            // for a malformed artifact of another kind.
            validate_suite4_artifact_object(artifact)?;
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "kernel release reference resolves to a non-kernel artifact",
            ));
        }
        let (metadata, _) = artifact.content.checked_kernel_release().map_err(|error| {
            ChainError::new(
                ErrorCode::DeploymentVerificationFailed,
                format!("invalid artifact object: kernel release: {error:?}"),
            )
        })?;
        if !artifact.content.kernel_execution_config_matches() {
            return Err(ChainError::new(
                ErrorCode::DeploymentVerificationFailed,
                "Kernel execution configuration identity mismatch",
            ));
        }
        Ok((artifact, metadata))
    }

    pub fn governance_extend_function_module(
        &mut self,
        capability: GovernanceCapability,
        current_height: u64,
        activate_at_height: u64,
        update: FunctionModuleUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.governance_extend_function_module_inner(
            None,
            capability,
            current_height,
            activate_at_height,
            update,
        )
    }

    pub fn governance_extend_function_module_from_contract(
        &mut self,
        governance_contract_id: ArtifactId,
        capability: GovernanceCapability,
        current_height: u64,
        activate_at_height: u64,
        update: FunctionModuleUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.governance_extend_function_module_inner(
            Some(governance_contract_id),
            capability,
            current_height,
            activate_at_height,
            update,
        )
    }

    fn governance_extend_function_module_inner(
        &mut self,
        governance_contract_id: Option<ArtifactId>,
        capability: GovernanceCapability,
        current_height: u64,
        activate_at_height: u64,
        update: FunctionModuleUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.validate_kernel_governance_actor(
            governance_contract_id,
            capability,
            current_height,
            activate_at_height,
        )?;
        let profile_id = update.profile_id;
        self.schedule_kernel_update(
            current_height,
            activate_at_height,
            profile_id,
            ScheduledConfigChange::FunctionModule(update),
        )
    }

    pub fn governance_extend_security_module(
        &mut self,
        capability: GovernanceCapability,
        current_height: u64,
        activate_at_height: u64,
        update: SecurityModuleUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.governance_extend_security_module_inner(
            None,
            capability,
            current_height,
            activate_at_height,
            update,
        )
    }

    pub fn governance_extend_security_module_from_contract(
        &mut self,
        governance_contract_id: ArtifactId,
        capability: GovernanceCapability,
        current_height: u64,
        activate_at_height: u64,
        update: SecurityModuleUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.governance_extend_security_module_inner(
            Some(governance_contract_id),
            capability,
            current_height,
            activate_at_height,
            update,
        )
    }

    fn governance_extend_security_module_inner(
        &mut self,
        governance_contract_id: Option<ArtifactId>,
        capability: GovernanceCapability,
        current_height: u64,
        activate_at_height: u64,
        update: SecurityModuleUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.validate_kernel_governance_actor(
            governance_contract_id,
            capability,
            current_height,
            activate_at_height,
        )?;
        let profile_id = update.profile_id;
        self.schedule_kernel_update(
            current_height,
            activate_at_height,
            profile_id,
            ScheduledConfigChange::SecurityModule(update),
        )
    }

    pub fn governance_update_kernel(
        &mut self,
        capability: GovernanceCapability,
        current_height: u64,
        activate_at_height: u64,
        update: KernelReleaseUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.governance_update_kernel_inner(
            None,
            capability,
            current_height,
            activate_at_height,
            update,
        )
    }

    pub fn governance_update_kernel_from_contract(
        &mut self,
        governance_contract_id: ArtifactId,
        capability: GovernanceCapability,
        current_height: u64,
        activate_at_height: u64,
        update: KernelReleaseUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.governance_update_kernel_inner(
            Some(governance_contract_id),
            capability,
            current_height,
            activate_at_height,
            update,
        )
    }

    fn governance_update_kernel_inner(
        &mut self,
        governance_contract_id: Option<ArtifactId>,
        capability: GovernanceCapability,
        current_height: u64,
        activate_at_height: u64,
        update: KernelReleaseUpdate,
    ) -> Result<KernelConfigScheduled, ChainError> {
        self.validate_kernel_governance_actor(
            governance_contract_id,
            capability,
            current_height,
            activate_at_height,
        )?;
        let profile_id = update.profile_id;
        self.schedule_kernel_update(
            current_height,
            activate_at_height,
            profile_id,
            ScheduledConfigChange::KernelRelease(update),
        )
    }

    pub fn apply_scheduled_kernel_updates(&mut self, height: u64) -> Result<(), ChainError> {
        let consumes_candidate = self.validate_candidate_barrier(height)?;
        let before = self.snapshot();
        let result = (|| {
            loop {
                let Some(update) = self.next_due_kernel_update(height).cloned() else {
                    break;
                };
                self.register_profile(update.derived_profile)?;
                self.activate_profile(update.profile_id)?;
                let config = self.kernel_domain_config.as_mut().ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidTransaction,
                        "kernel domain config disappeared during activation",
                    )
                })?;
                config.applied_updates =
                    config.applied_updates.checked_add(1).ok_or_else(|| {
                        ChainError::new(
                            ErrorCode::ResourceLimitExceeded,
                            "kernel config applied cursor overflow",
                        )
                    })?;
            }
            if consumes_candidate {
                self.candidate_kernel_images.clear();
            }
            Ok(())
        })();
        if result.is_err() {
            self.restore(&before);
        }
        result
    }

    pub fn active_revision_digest(&self) -> Result<[u8; 32], ChainError> {
        self.revision_digest_for_profile(self.active_profile()?)
    }

    pub fn encode_kernel_domain_config_fixed(&self) -> Result<Vec<u8>, ChainError> {
        let config = self.kernel_domain_config.as_ref().ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "kernel domain config is missing",
            )
        })?;
        if config.scheduled_updates.len() > KERNEL_DOMAIN_CONFIG_MAX_SCHEDULED_UPDATES {
            return Err(ChainError::new(
                ErrorCode::ResourceLimitExceeded,
                "kernel domain config fixed-capacity schedule is full",
            ));
        }
        let mut out = Vec::with_capacity(
            4 + 2
                + 2
                + 8 * 7
                + KERNEL_DOMAIN_CONFIG_MAX_SCHEDULED_UPDATES * KERNEL_DOMAIN_CONFIG_RECORD_BYTES,
        );
        out.extend_from_slice(KERNEL_DOMAIN_CONFIG_WIRE_MAGIC);
        out.extend_from_slice(&KERNEL_DOMAIN_CONFIG_WIRE_VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&config.object_id.to_le_bytes());
        out.extend_from_slice(&config.version.to_le_bytes());
        out.extend_from_slice(&config.governance_capability.id.to_le_bytes());
        out.extend_from_slice(&config.governance_contract_id.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&config.base_profile_id.to_le_bytes());
        out.extend_from_slice(&(config.scheduled_updates.len() as u64).to_le_bytes());
        out.extend_from_slice(&(config.applied_updates as u64).to_le_bytes());
        for update in &config.scheduled_updates {
            out.extend_from_slice(&update.activate_at_height.to_le_bytes());
            out.extend_from_slice(&update.schedule_seq.to_le_bytes());
            out.extend_from_slice(&update.profile_id.to_le_bytes());
            out.extend_from_slice(&(update.kind as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            let digest = self.revision_digest_for_profile(&update.derived_profile)?;
            out.extend_from_slice(&digest);
        }
        let remaining = KERNEL_DOMAIN_CONFIG_MAX_SCHEDULED_UPDATES - config.scheduled_updates.len();
        out.resize(out.len() + remaining * KERNEL_DOMAIN_CONFIG_RECORD_BYTES, 0);
        Ok(out)
    }

    pub fn derive_kernel_runtime_tables(&self) -> Result<KernelRuntimeTables, ChainError> {
        self.derive_kernel_runtime_tables_for_profile(self.active_profile()?)
    }

    fn next_candidate_update_for_config(
        config: &KernelDomainConfig,
    ) -> Option<&ScheduledConfigUpdate> {
        let order = Self::scheduled_update_order(config);
        let pending = order.get(config.applied_updates..)?;
        let first_index = *pending.first()?;
        let next_height = config.scheduled_updates[first_index].activate_at_height;
        pending
            .iter()
            .copied()
            .map(|index| &config.scheduled_updates[index])
            .take_while(|update| update.activate_at_height == next_height)
            .last()
    }

    fn next_candidate_identity_for_config(
        &self,
        config: &KernelDomainConfig,
    ) -> Result<Option<(u64, [u8; 32])>, ChainError> {
        let Some(update) = Self::next_candidate_update_for_config(config) else {
            return Ok(None);
        };
        Ok(Some((
            update.activate_at_height,
            self.revision_digest_for_profile(&update.derived_profile)?,
        )))
    }

    fn validate_candidate_barrier(&self, height: u64) -> Result<bool, ChainError> {
        let Some(config) = &self.kernel_domain_config else {
            return Ok(false);
        };
        let order = Self::scheduled_update_order(config);
        let pending = order.get(config.applied_updates..).ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "kernel config applied cursor exceeds the schedule length",
            )
        })?;
        let due = pending
            .iter()
            .copied()
            .map(|index| &config.scheduled_updates[index])
            .take_while(|update| update.activate_at_height <= height)
            .collect::<Vec<_>>();
        let Some(first) = due.first() else {
            return Ok(false);
        };
        if due
            .iter()
            .any(|update| update.activate_at_height != first.activate_at_height)
        {
            return Err(ChainError::new(
                ErrorCode::VmExecutionFailed,
                "block height crosses more than one unprepared kernel activation point",
            ));
        }
        let final_update = due.last().expect("non-empty due update list");
        let digest = self.revision_digest_for_profile(&final_update.derived_profile)?;
        self.require_candidate_kernel_image(digest)?;
        Ok(true)
    }

    pub fn prepare_candidate_kernel_image(
        &mut self,
        activate_at_height: u64,
    ) -> Result<[u8; 32], ChainError> {
        let config = self.kernel_domain_config.as_ref().ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "kernel domain config is missing",
            )
        })?;
        let update = Self::next_candidate_update_for_config(config)
            .cloned()
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "kernel config has no unapplied activation point",
                )
            })?;
        if update.activate_at_height != activate_at_height {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "only the nearest next kernel activation point may be prepared",
            ));
        }
        let revision_digest = self.revision_digest_for_profile(&update.derived_profile)?;
        let prepared_tables =
            self.derive_kernel_runtime_tables_for_profile(&update.derived_profile)?;
        let mut module_artifact_ids = update.derived_profile.service_artifact_ids.clone();
        module_artifact_ids.extend(update.derived_profile.security_module_ids.iter().copied());
        module_artifact_ids.sort_unstable();
        module_artifact_ids.dedup();
        self.candidate_kernel_images.clear();
        self.candidate_kernel_images.insert(
            revision_digest,
            CandidateKernelImage {
                activate_at_height: update.activate_at_height,
                profile_id: update.profile_id,
                config_object_version: prepared_tables.config_object_version,
                revision_digest,
                kernel_artifact_id: update.derived_profile.kernel_artifact_id,
                module_artifact_ids,
                prepared_tables,
            },
        );
        Ok(revision_digest)
    }

    pub fn require_candidate_kernel_image(
        &self,
        revision_digest: [u8; 32],
    ) -> Result<&CandidateKernelImage, ChainError> {
        let config = self.kernel_domain_config.as_ref().ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "kernel domain config is missing",
            )
        })?;
        let update = Self::next_candidate_update_for_config(config).ok_or_else(|| {
            ChainError::new(
                ErrorCode::VmExecutionFailed,
                "kernel config has no next activation candidate",
            )
        })?;
        let expected_digest = self.revision_digest_for_profile(&update.derived_profile)?;
        if revision_digest != expected_digest || self.candidate_kernel_images.len() != 1 {
            return Err(ChainError::new(
                ErrorCode::VmExecutionFailed,
                "candidate kernel image does not match the current next activation",
            ));
        }
        let candidate = self
            .candidate_kernel_images
            .get(&revision_digest)
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::VmExecutionFailed,
                    "candidate kernel image was not prepared before activation",
                )
            })?;
        if candidate.activate_at_height != update.activate_at_height
            || candidate.revision_digest != expected_digest
        {
            return Err(ChainError::new(
                ErrorCode::VmExecutionFailed,
                "candidate kernel image identity is stale",
            ));
        }
        Ok(candidate)
    }

    pub fn next_kernel_activation(&self) -> Result<Option<(u64, [u8; 32])>, ChainError> {
        let Some(config) = &self.kernel_domain_config else {
            return Ok(None);
        };
        self.next_candidate_identity_for_config(config)
    }

    #[must_use]
    pub fn candidate_image_cache_stats(&self) -> CandidateImageCacheStats {
        CandidateImageCacheStats {
            prepared: self.candidate_kernel_images.len(),
        }
    }

    fn revision_digest_for_profile(
        &self,
        profile: &ExecutionProfile,
    ) -> Result<[u8; 32], ChainError> {
        let mut digest = Sha256::new();
        digest.update(encode_execution_profile(profile)?);
        if let Some(config) = &self.kernel_domain_config {
            digest.update(config.object_id.to_le_bytes());
            digest.update(config.base_profile_id.to_le_bytes());
        }
        if let Some(kernel_id) = profile.kernel_artifact_id {
            digest.update(self.artifact(kernel_id)?.digest.to_le_bytes());
        }
        for service_id in &profile.service_artifact_ids {
            digest.update(self.artifact(*service_id)?.digest.to_le_bytes());
        }
        for security_id in &profile.security_module_ids {
            digest.update(self.artifact(*security_id)?.digest.to_le_bytes());
        }
        for (id, object_type) in &self.object_types {
            digest.update(id.to_le_bytes());
            digest.update(object_type.layout_ref.to_le_bytes());
            digest.update(object_type.max_logical_length.to_le_bytes());
            digest.update([u8::from(object_type.transfer_policy.transferable)]);
            digest.update(
                (object_type.transfer_policy.allowed_recipient_kinds.len() as u64).to_le_bytes(),
            );
            for kind in &object_type.transfer_policy.allowed_recipient_kinds {
                digest.update([*kind as u8]);
            }
            digest.update(
                (object_type
                    .transfer_policy
                    .allowed_recipient_object_types
                    .len() as u64)
                    .to_le_bytes(),
            );
            for recipient_type in &object_type.transfer_policy.allowed_recipient_object_types {
                digest.update(recipient_type.to_le_bytes());
            }
            match object_type.transfer_policy.policy_id {
                Some(policy_id) => {
                    digest.update([1]);
                    digest.update(policy_id.to_le_bytes());
                }
                None => digest.update([0]),
            }
        }
        Ok(digest.finalize().into())
    }

    fn derive_kernel_runtime_tables_for_profile(
        &self,
        profile: &ExecutionProfile,
    ) -> Result<KernelRuntimeTables, ChainError> {
        validate_kcall_bindings(profile)?;
        validate_system_hook_bindings(profile)?;
        for binding in &profile.kcall_bindings {
            self.require_artifact_kind(binding.handler_artifact_id, ArtifactKind::Service)?;
            for security_id in &binding.security_module_ids {
                self.require_artifact_kind(*security_id, ArtifactKind::SecurityModule)?;
            }
        }
        for binding in &profile.system_hook_bindings {
            self.require_artifact_kind(binding.security_artifact_id, ArtifactKind::SecurityModule)?;
        }
        let contract_selectable_security_modules =
            self.contract_selectable_security_modules_for_profile(profile.id)?;
        for security_id in &contract_selectable_security_modules {
            self.require_artifact_kind(*security_id, ArtifactKind::SecurityModule)?;
            if profile
                .security_module_ids
                .binary_search(security_id)
                .is_err()
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "contract-selectable security module is not in the active profile",
                ));
            }
        }
        Ok(KernelRuntimeTables {
            active_profile_id: profile.id,
            config_object_version: self
                .kernel_domain_config
                .as_ref()
                .map(|config| config.version),
            active_revision_digest: self.revision_digest_for_profile(profile)?,
            kcall_table: profile
                .kcall_bindings
                .iter()
                .map(|binding| KCallRuntimeEntry {
                    kcall_id: binding.kcall_id,
                    handler_artifact_id: binding.handler_artifact_id,
                    handler_export_id: binding.handler_export_id,
                    abi_version: binding.abi_version,
                    cost_key: binding.cost_key.clone(),
                    security_module_ids: binding.security_module_ids.clone(),
                })
                .collect(),
            system_hook_table: profile
                .system_hook_bindings
                .iter()
                .map(|binding| SystemHookRuntimeEntry {
                    hook_kind: binding.hook_kind,
                    security_artifact_id: binding.security_artifact_id,
                    handler_export_id: binding.handler_export_id,
                    abi_version: binding.abi_version,
                })
                .collect(),
            contract_selectable_security_modules,
        })
    }

    fn validate_kernel_governance_actor(
        &self,
        governance_contract_id: Option<ArtifactId>,
        capability: GovernanceCapability,
        current_height: u64,
        activate_at_height: u64,
    ) -> Result<(), ChainError> {
        let config = self.kernel_domain_config.as_ref().ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "kernel domain config is missing",
            )
        })?;
        if capability != config.governance_capability {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "invalid kernel governance capability",
            ));
        }
        match (config.governance_contract_id, governance_contract_id) {
            (Some(expected), Some(actual)) if expected == actual => {}
            (Some(_), Some(_)) => {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "kernel governance update must be submitted by the configured governance contract",
                ));
            }
            (Some(_), None) => {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "kernel governance update requires the configured governance contract",
                ));
            }
            (None, Some(_)) => {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "kernel domain config has no governance contract",
                ));
            }
            (None, None) => {}
        }
        if activate_at_height <= current_height {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "kernel config updates must activate at a future height",
            ));
        }
        Ok(())
    }

    fn scheduled_update_order(config: &KernelDomainConfig) -> Vec<usize> {
        let mut order = (0..config.scheduled_updates.len()).collect::<Vec<_>>();
        order.sort_by_key(|index| {
            let update = &config.scheduled_updates[*index];
            (update.activate_at_height, update.schedule_seq)
        });
        order
    }

    fn apply_scheduled_change(
        &self,
        profile: &mut ExecutionProfile,
        contract_selectable_security_modules: &mut Vec<ArtifactId>,
        profile_id: ProfileId,
        change: &ScheduledConfigChange,
    ) -> Result<(), ChainError> {
        profile.id = profile_id;
        match change {
            ScheduledConfigChange::FunctionModule(update) => {
                let artifact =
                    self.require_artifact_kind(update.module_artifact_id, ArtifactKind::Service)?;
                validate_module_metadata(artifact, "function")?;
                insert_sorted_unique(&mut profile.service_artifact_ids, update.module_artifact_id)?;
                for binding in &update.kcall_bindings {
                    if binding.handler_artifact_id != update.module_artifact_id {
                        return Err(ChainError::new(
                            ErrorCode::InvalidTransaction,
                            "function module binding must target the scheduled module artifact",
                        ));
                    }
                    if profile
                        .kcall_bindings
                        .binary_search_by_key(&binding.kcall_id, |item| item.kcall_id)
                        .is_ok()
                        || profile.kcall_catalog.contains_key(&binding.kcall_id)
                    {
                        return Err(ChainError::new(
                            ErrorCode::ArtifactConflict,
                            "kcall id already exists in the active configuration",
                        ));
                    }
                    profile.kcall_catalog.insert(
                        binding.kcall_id,
                        format!(
                            "module:{}:export:{}:abi={}:fee={}",
                            binding.handler_artifact_id,
                            binding.handler_export_id,
                            binding.abi_version,
                            binding.cost_key
                        ),
                    );
                    profile.kcall_bindings.push(binding.clone());
                }
                profile
                    .kcall_bindings
                    .sort_by_key(|binding| binding.kcall_id);
                for (code, message) in &update.error_codes {
                    if profile
                        .error_catalog
                        .insert(*code, message.clone())
                        .is_some()
                    {
                        return Err(ChainError::new(
                            ErrorCode::ArtifactConflict,
                            "error code already exists in the active configuration",
                        ));
                    }
                }
            }
            ScheduledConfigChange::SecurityModule(update) => {
                let artifact = self.require_artifact_kind(
                    update.module_artifact_id,
                    ArtifactKind::SecurityModule,
                )?;
                validate_module_metadata(artifact, "security")?;
                insert_sorted_unique(&mut profile.security_module_ids, update.module_artifact_id)?;
                if update.contract_selectable {
                    insert_sorted_unique(
                        contract_selectable_security_modules,
                        update.module_artifact_id,
                    )?;
                }
                for binding in &update.system_hook_bindings {
                    if binding.security_artifact_id != update.module_artifact_id {
                        return Err(ChainError::new(
                            ErrorCode::InvalidTransaction,
                            "system hook binding must target the scheduled security module artifact",
                        ));
                    }
                    profile.system_hook_bindings.push(binding.clone());
                }
                for (code, message) in &update.error_codes {
                    if profile
                        .error_catalog
                        .insert(*code, message.clone())
                        .is_some()
                    {
                        return Err(ChainError::new(
                            ErrorCode::ArtifactConflict,
                            "error code already exists in the active configuration",
                        ));
                    }
                }
            }
            ScheduledConfigChange::KernelRelease(update) => {
                let artifact = self
                    .require_artifact_kind(update.kernel_artifact_id, ArtifactKind::KernelImage)?;
                validate_module_metadata(artifact, "kernel release")?;
                profile.kernel_artifact_id = Some(update.kernel_artifact_id);
            }
        }
        Ok(())
    }

    fn validate_replayed_profile(
        &self,
        profile: &ExecutionProfile,
        contract_selectable_security_modules: &[ArtifactId],
    ) -> Result<(), ChainError> {
        let mut validation = self.clone();
        validation.register_profile(profile.clone())?;
        validate_sorted_unique(
            contract_selectable_security_modules,
            "contract-selectable security modules",
        )?;
        for artifact_id in contract_selectable_security_modules {
            validation.require_artifact_kind(*artifact_id, ArtifactKind::SecurityModule)?;
            if profile
                .security_module_ids
                .binary_search(artifact_id)
                .is_err()
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "contract-selectable security module is outside the replayed profile",
                ));
            }
        }
        if let Some(kernel_id) = profile.kernel_artifact_id {
            validate_module_metadata(
                validation.require_artifact_kind(kernel_id, ArtifactKind::KernelImage)?,
                "kernel release",
            )?;
        }
        for artifact_id in &profile.service_artifact_ids {
            validate_module_metadata(
                validation.require_artifact_kind(*artifact_id, ArtifactKind::Service)?,
                "function",
            )?;
        }
        for artifact_id in &profile.security_module_ids {
            validate_module_metadata(
                validation.require_artifact_kind(*artifact_id, ArtifactKind::SecurityModule)?,
                "security",
            )?;
        }
        Ok(())
    }

    fn replay_kernel_schedule(&self, config: &mut KernelDomainConfig) -> Result<(), ChainError> {
        if config.applied_updates > config.scheduled_updates.len() {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "kernel config applied cursor exceeds the schedule length",
            ));
        }
        let mut profile = self
            .profiles
            .get(&config.base_profile_id)
            .cloned()
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::ProfileNotFound,
                    "kernel domain base profile is missing",
                )
            })?;
        let mut contract_selectable_security_modules = Vec::new();
        let order = Self::scheduled_update_order(config);
        for (position, index) in order.iter().copied().enumerate() {
            let profile_id = config.scheduled_updates[index].profile_id;
            let change = config.scheduled_updates[index].change.clone();
            self.apply_scheduled_change(
                &mut profile,
                &mut contract_selectable_security_modules,
                profile_id,
                &change,
            )?;
            config.scheduled_updates[index].derived_profile = profile.clone();
            config.scheduled_updates[index].contract_selectable_security_modules =
                contract_selectable_security_modules.clone();
            let end_of_height = order.get(position + 1).is_none_or(|next_index| {
                config.scheduled_updates[*next_index].activate_at_height
                    != config.scheduled_updates[index].activate_at_height
            });
            if end_of_height {
                self.validate_replayed_profile(&profile, &contract_selectable_security_modules)?;
            }
        }
        Ok(())
    }

    fn contract_selectable_security_modules_for_profile(
        &self,
        profile_id: ProfileId,
    ) -> Result<Vec<ArtifactId>, ChainError> {
        let Some(config) = &self.kernel_domain_config else {
            return Ok(Vec::new());
        };
        let Some(update) = config
            .scheduled_updates
            .iter()
            .rev()
            .find(|update| update.profile_id == profile_id)
        else {
            return Ok(Vec::new());
        };
        Ok(update.contract_selectable_security_modules.clone())
    }

    fn schedule_kernel_update(
        &mut self,
        current_height: u64,
        activate_at_height: u64,
        profile_id: ProfileId,
        change: ScheduledConfigChange,
    ) -> Result<KernelConfigScheduled, ChainError> {
        if self.kernel_domain_config.as_ref().is_some_and(|config| {
            config.scheduled_updates.len() >= KERNEL_DOMAIN_CONFIG_MAX_SCHEDULED_UPDATES
        }) {
            return Err(ChainError::new(
                ErrorCode::ResourceLimitExceeded,
                "kernel domain config fixed-capacity schedule is full",
            ));
        }
        if self.profiles.contains_key(&profile_id)
            || self.kernel_domain_config.as_ref().is_some_and(|config| {
                config
                    .scheduled_updates
                    .iter()
                    .any(|update| update.profile_id == profile_id)
            })
        {
            return Err(ChainError::new(
                ErrorCode::ArtifactConflict,
                "scheduled profile id already exists",
            ));
        }
        let mut config = self.kernel_domain_config.clone().ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "kernel domain config is missing",
            )
        })?;
        let schedule_seq = u64::try_from(config.scheduled_updates.len()).map_err(|_| {
            ChainError::new(
                ErrorCode::ResourceLimitExceeded,
                "too many scheduled updates",
            )
        })?;
        let kind = change.kind();
        config.scheduled_updates.push(ScheduledConfigUpdate {
            activate_at_height,
            schedule_seq,
            profile_id,
            kind,
            derived_profile: self.active_profile()?.clone(),
            contract_selectable_security_modules: Vec::new(),
            change,
        });
        config.version = config.version.checked_add(1).ok_or_else(|| {
            ChainError::new(
                ErrorCode::ResourceLimitExceeded,
                "kernel domain config version overflow",
            )
        })?;
        self.replay_kernel_schedule(&mut config)?;
        if Self::scheduled_update_order(&config)
            .into_iter()
            .skip(config.applied_updates)
            .any(|index| config.scheduled_updates[index].activate_at_height <= current_height)
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "kernel config has an unapplied update at or before the current height",
            ));
        }

        let next_identity = self.next_candidate_identity_for_config(&config)?;
        let mut candidates = self.candidate_kernel_images.clone();
        match next_identity {
            Some((height, digest)) => {
                candidates.retain(|key, candidate| {
                    *key == digest
                        && candidate.revision_digest == digest
                        && candidate.activate_at_height == height
                });
                for candidate in candidates.values_mut() {
                    candidate.config_object_version = Some(config.version);
                    candidate.prepared_tables.config_object_version = Some(config.version);
                }
            }
            None => candidates.clear(),
        }
        self.kernel_domain_config = Some(config);
        self.candidate_kernel_images = candidates;
        Ok(KernelConfigScheduled {
            activate_at_height,
            schedule_seq,
            profile_id,
            kind,
        })
    }

    fn next_due_kernel_update(&self, height: u64) -> Option<&ScheduledConfigUpdate> {
        let config = self.kernel_domain_config.as_ref()?;
        Self::scheduled_update_order(config)
            .into_iter()
            .skip(config.applied_updates)
            .map(|index| &config.scheduled_updates[index])
            .next()
            .filter(|update| update.activate_at_height <= height)
    }

    fn validate_profile_policy_set(&self, profile: &ExecutionProfile) -> Result<(), ChainError> {
        if profile
            .policy_set
            .windows(2)
            .any(|pair| pair[0].policy_id >= pair[1].policy_id)
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "profile policy set must be strictly sorted",
            ));
        }
        for policy in &profile.policy_set {
            if !txplane_abi::suite::stable_v1::entry_abi::is_layout_object_policy(policy.policy_id)
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "profile contains a reserved policy id",
                ));
            }
            if policy.trace_requirement > profile.trace_level {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "profile trace level is lower than a policy requirement",
                ));
            }
            if txplane_abi::suite::stable_v1::entry_abi::is_builtin_object_policy(policy.policy_id)
            {
                if policy.artifact_id.is_some()
                    || policy.abi_version != 1
                    || policy.entry_offset != 0
                    || policy.stack_budget != 0
                {
                    return Err(ChainError::new(
                        ErrorCode::InvalidTransaction,
                        "built-in policies must use the fixed ABI and no external module stack",
                    ));
                }
            } else {
                let artifact_id = policy.artifact_id.ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidTransaction,
                        "external policy has no security-module artifact",
                    )
                })?;
                self.require_artifact_kind(artifact_id, ArtifactKind::SecurityModule)?;
                if policy.abi_version
                    != txplane_abi::suite::stable_v1::kernel_module::GRANT_POLICY_ABI_V1
                    || policy.stack_budget == 0
                {
                    return Err(ChainError::new(
                        ErrorCode::InvalidTransaction,
                        "external policy has an unsupported ABI or zero stack bound",
                    ));
                }
                if profile
                    .security_module_ids
                    .binary_search(&artifact_id)
                    .is_err()
                {
                    return Err(ChainError::new(
                        ErrorCode::InvalidTransaction,
                        "policy artifact is not part of the profile security modules",
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn register_contract_manifest(
        &mut self,
        manifest: ContractManifest,
    ) -> Result<(), ChainError> {
        let manifest = self.normalize_manifest(manifest, true)?;
        let kind = self.artifact(manifest.contract_artifact_id)?.kind;
        self.check_contract_manifest(&manifest, kind, true)?;
        self.install_manifest_directories(&manifest, true)?;
        self.contract_manifests
            .insert(manifest.contract_artifact_id, manifest);
        Ok(())
    }

    /// Older fixtures described only already-bound objects. Convert those declarations
    /// into explicit slots before validation and storage, so runtime code has one model
    /// while old setup APIs remain source-compatible after callers add an empty slot list.
    fn normalize_manifest(
        &self,
        mut manifest: ContractManifest,
        allow_missing_legacy: bool,
    ) -> Result<ContractManifest, ChainError> {
        if manifest.bound_state_slots.is_empty() && !manifest.bound_objects.is_empty() {
            manifest.bound_state_slots = manifest
                .bound_objects
                .iter()
                .map(|binding| {
                    let object_type_id = match self.object(binding.object_id) {
                        Ok(object) => object.object_type_id,
                        Err(error)
                            if allow_missing_legacy && error.code == ErrorCode::ObjectNotFound =>
                        {
                            0
                        }
                        Err(error) => return Err(error),
                    };
                    if object_type_id == 0 && !allow_missing_legacy {
                        return Err(ChainError::new(
                            ErrorCode::InvalidManifest,
                            "a bound object must have a declared object type",
                        ));
                    }
                    Ok(BoundStateSlot {
                        bound_state_key: binding.bound_state_key,
                        object_type_id,
                        access_mode: binding.access_mode,
                    })
                })
                .collect::<Result<Vec<_>, ChainError>>()?;
            manifest
                .bound_state_slots
                .sort_by_key(|slot| slot.bound_state_key);
        }
        Ok(manifest)
    }

    fn install_manifest_directories(
        &mut self,
        manifest: &ContractManifest,
        allow_genesis_claim: bool,
    ) -> Result<(), ChainError> {
        let create_ref = self.intern_create_type_set(&manifest.creatable_object_types)?;
        self.contract_create_type_sets
            .insert(manifest.contract_artifact_id, create_ref);
        let key_set: Vec<u32> = manifest
            .bound_state_slots
            .iter()
            .map(|slot| slot.bound_state_key)
            .collect();
        let key_ref = self.intern_bound_state_key_set(&key_set)?;
        self.contract_bound_state_key_sets
            .insert(manifest.contract_artifact_id, key_ref);
        self.contract_bound_state_slots.insert(
            manifest.contract_artifact_id,
            manifest
                .bound_state_slots
                .iter()
                .map(|slot| (slot.bound_state_key, *slot))
                .collect(),
        );
        let domain_id = self.ensure_singleton_domain(manifest, create_ref, key_ref)?;
        for binding in &manifest.bound_objects {
            if let Some(object) = self.objects.get_mut(&binding.object_id) {
                let expected = OwnerIdentity::Contract(manifest.contract_artifact_id);
                if object.owner != expected {
                    if allow_genesis_claim
                        && matches!(
                            object.owner,
                            OwnerIdentity::Account(_) | OwnerIdentity::Address(_)
                        )
                    {
                        object.owner = expected;
                    } else {
                        return Err(ChainError::new(
                            ErrorCode::InvalidManifest,
                            "bound object is not owned by the declaring contract",
                        ));
                    }
                }
            }
            self.bound_state_bindings
                .insert((domain_id, binding.bound_state_key), binding.object_id);
        }
        Ok(())
    }

    fn ensure_singleton_domain(
        &mut self,
        manifest: &ContractManifest,
        create_ref: u32,
        key_ref: u32,
    ) -> Result<DomainBindingId, ChainError> {
        if let Some(domain) = self.contract_domains.get(&manifest.contract_artifact_id) {
            return Ok(*domain);
        }
        let preferred = manifest.contract_artifact_id;
        let id = if preferred != 0 && !self.domain_bindings.contains_key(&preferred) {
            preferred
        } else {
            let mut candidate = self.next_domain_binding_id.max(1);
            while self.domain_bindings.contains_key(&candidate) {
                candidate = candidate.checked_add(1).ok_or_else(|| {
                    ChainError::new(ErrorCode::ResourceExhausted, "domain id space exhausted")
                })?;
            }
            candidate
        };
        self.next_domain_binding_id = self.next_domain_binding_id.max(id.saturating_add(1));
        self.domain_bindings.insert(
            id,
            DomainBindingRecord {
                id,
                members: vec![DomainMemberRef {
                    contract_artifact_id: manifest.contract_artifact_id,
                    code_artifact_id: manifest.contract_artifact_id,
                }],
                link_bindings: Vec::new(),
            },
        );
        self.contract_domains
            .insert(manifest.contract_artifact_id, id);
        self.domain_create_type_sets.insert(id, create_ref);
        self.domain_bound_state_key_sets.insert(id, key_ref);
        Ok(id)
    }

    /// Validates a manifest without storing it.
    ///
    /// `own_kind` is passed in rather than looked up so that this also works during a
    /// deployment, where the artifact it describes has not been inserted yet.
    fn check_contract_manifest(
        &self,
        manifest: &ContractManifest,
        own_kind: ArtifactKind,
        allow_genesis_claim: bool,
    ) -> Result<(), ChainError> {
        if own_kind != ArtifactKind::UserContract {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "a contract manifest must describe a user contract",
            ));
        }
        validate_sorted_unique(&manifest.dependencies, "manifest dependencies")?;
        if manifest
            .dependencies
            .contains(&manifest.contract_artifact_id)
        {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "manifest must not list itself as a direct dependency",
            ));
        }
        for dependency in &manifest.dependencies {
            self.require_artifact_kind(*dependency, ArtifactKind::UserContract)?;
        }
        let mut previous_key = None;
        let mut keys = BTreeSet::new();
        for slot in &manifest.bound_state_slots {
            if previous_key.is_some_and(|key| key >= slot.bound_state_key) {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "bound state slots must be strictly sorted by key",
                ));
            }
            previous_key = Some(slot.bound_state_key);
            if slot.bound_state_key == 0 {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "bound state key must be non-zero",
                ));
            }
            if (slot.object_type_id == 0 && !allow_genesis_claim)
                || (slot.object_type_id != 0
                    && !self.object_types.contains_key(&slot.object_type_id))
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "bound state slot references an unknown object type",
                ));
            }
            keys.insert(slot.bound_state_key);
        }
        let mut previous = None;
        let mut bound_keys = BTreeSet::new();
        for binding in &manifest.bound_objects {
            if previous.is_some_and(|id| id >= binding.object_id) {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "bound objects must be strictly sorted",
                ));
            }
            previous = Some(binding.object_id);
            // Zero is how an ownership material says "owned, but in no slot", so a
            // declaration cannot claim it as a slot name.
            if binding.bound_state_key == 0 {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "bound state key must be non-zero",
                ));
            }
            if !bound_keys.insert(binding.bound_state_key) {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "bound state key is declared twice",
                ));
            }
            let slot = manifest
                .bound_state_slots
                .binary_search_by_key(&binding.bound_state_key, |slot| slot.bound_state_key)
                .ok()
                .and_then(|index| manifest.bound_state_slots.get(index))
                .ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidManifest,
                        "initial binding does not name a declared state slot",
                    )
                })?;
            let object = match self.object(binding.object_id) {
                Ok(object) => Some(object),
                Err(error) if allow_genesis_claim && error.code == ErrorCode::ObjectNotFound => {
                    None
                }
                Err(error) => return Err(error),
            };
            if object.is_some_and(|object| {
                slot.object_type_id != 0 && object.object_type_id != slot.object_type_id
            }) {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "bound object type does not match its state slot",
                ));
            }
            let expected = OwnerIdentity::Contract(manifest.contract_artifact_id);
            if object.is_some_and(|object| {
                object.owner != expected
                    && !(allow_genesis_claim
                        && matches!(
                            object.owner,
                            OwnerIdentity::Account(_) | OwnerIdentity::Address(_)
                        ))
            }) {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "bound object is not owned by the declaring contract",
                ));
            }
        }
        self.validate_entry_object_bindings(manifest)?;
        if manifest.entry_abi.abi_version == 0 {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "entry ABI version must be non-zero",
            ));
        }
        if matches!(
            manifest.entry_abi.loader,
            crate::abi::EntryLoader::PrelinkDynamic { .. }
        ) && manifest.entry_abi.abi_version < 2
        {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "PrelinkDynamic entry loader requires entry ABI version 2",
            ));
        }
        if let ArgumentLayout::RawBytes { min_len, max_len } = manifest.entry_abi.argument_layout
            && min_len > max_len
        {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "entry ABI minimum exceeds maximum",
            ));
        }
        if manifest
            .entry_hooks
            .windows(2)
            .any(|pair| pair[0].binding_id >= pair[1].binding_id)
        {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "entry hook bindings must be strictly sorted by BindingID",
            ));
        }
        for binding in &manifest.entry_hooks {
            if binding.hook_kind != SystemHookKind::CallEnter || binding.abi_version == 0 {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "entry hook binding must be CALL_ENTER with a non-zero ABI",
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
                "effect bindings must be strictly sorted by BindingID",
            ));
        }
        if manifest
            .effect_bindings
            .iter()
            .any(|binding| binding.abi_version == 0 || binding.scope_root_frame_id != 0)
        {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "effect binding must have a non-zero ABI and no deployment-time frame scope",
            ));
        }
        if manifest
            .creatable_object_types
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "creatable object types must be strictly sorted",
            ));
        }
        if manifest.event_types.len()
            > txplane_abi::suite::stable_v1::ledger::MAX_MEMBER_EVENT_DECLARATIONS as usize
            || manifest.event_types.contains(&0)
            || manifest.event_types.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "event declarations must be sorted, nonzero and at most 64",
            ));
        }
        for object_type in &manifest.creatable_object_types {
            if !txplane_abi::suite::stable_v1::domain_table::is_user_creatable_type(*object_type)
                || !self.object_types.contains_key(object_type) {
                return Err(ChainError::new(
                    ErrorCode::InvalidManifest,
                    "creatable object type is unregistered or belongs to the Kernel namespace",
                ));
            }
            if self.object_type_definers.get(object_type)
                .is_some_and(|definer| *definer != manifest.contract_artifact_id)
            {
                return Err(ChainError::new(ErrorCode::InvalidManifest,
                    "a contract cannot declare another code object's registered type"));
            }
        }
        if manifest
            .call_imports
            .iter()
            .enumerate()
            .any(|(index, import)| {
                import.import_id != index as u32
                    || import.target_contract_artifact_id == 0
                    || import.target_contract_artifact_id == manifest.contract_artifact_id
            })
        {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "call imports must be dense and target another non-zero contract",
            ));
        }
        if let Some(existing) = self.contract_manifests.get(&manifest.contract_artifact_id)
            && existing != manifest
        {
            return Err(ChainError::new(
                ErrorCode::ArtifactConflict,
                "contract manifest is immutable",
            ));
        }
        Ok(())
    }

    fn validate_entry_object_bindings(
        &self,
        manifest: &ContractManifest,
    ) -> Result<(), ChainError> {
        let plan = &manifest.entry_abi.access_plan;
        let expected = plan
            .argument_object_paths
            .len()
            .checked_add(plan.return_object_paths.len())
            .ok_or_else(|| ChainError::new(ErrorCode::InvalidAbi, "too many object positions"))?;
        if plan.object_bindings.is_empty() {
            return Ok(());
        }
        if plan.object_bindings.len() != expected {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "object policy bindings do not match the entry object positions",
            ));
        }
        for (index, binding) in plan.object_bindings.iter().enumerate() {
            match binding.source {
                crate::abi::ObjectSource::SenderProvided => {
                    if !txplane_abi::suite::stable_v1::entry_abi::is_layout_object_policy(
                        binding.policy_id,
                    ) {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "sender-provided object uses an invalid policy id",
                        ));
                    }
                    if index >= plan.argument_object_paths.len() && binding.bound_state_key != 0 {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "a return object position cannot name caller state",
                        ));
                    }
                }
                crate::abi::ObjectSource::DomainBound => {
                    if index >= plan.argument_object_paths.len()
                        || binding.policy_id
                            != txplane_abi::suite::stable_v1::entry_abi::OBJECT_POLICY_NONE
                        || binding.bound_state_key == 0
                    {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "DOMAIN_BOUND must be an input position with a non-zero key and no policy",
                        ));
                    }
                    let slot = manifest
                        .bound_state_slots
                        .binary_search_by_key(&binding.bound_state_key, |slot| slot.bound_state_key)
                        .ok()
                        .and_then(|at| manifest.bound_state_slots.get(at))
                        .ok_or_else(|| {
                            ChainError::new(
                                ErrorCode::InvalidAbi,
                                "DOMAIN_BOUND key is not declared by the contract",
                            )
                        })?;
                    let layout = self
                        .object_types
                        .get(&slot.object_type_id)
                        .map(|object_type| object_type.layout_ref)
                        .ok_or_else(|| {
                            ChainError::new(
                                ErrorCode::InvalidAbi,
                                "DOMAIN_BOUND slot has no object type",
                            )
                        })?;
                    if binding.layout_constraint_ref != 0 && binding.layout_constraint_ref != layout
                    {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "DOMAIN_BOUND layout does not match the declared slot type",
                        ));
                    }
                }
            }
        }
        if let Some(profile) = self.active_profile.and_then(|id| self.profiles.get(&id)) {
            self.validate_manifest_policy_admission(manifest, profile)?;
        }
        Ok(())
    }

    fn validate_manifest_policy_admission(
        &self,
        manifest: &ContractManifest,
        profile: &ExecutionProfile,
    ) -> Result<(), ChainError> {
        for binding in &manifest.entry_abi.access_plan.object_bindings {
            if binding.policy_id == txplane_abi::suite::stable_v1::entry_abi::OBJECT_POLICY_NONE {
                continue;
            }
            if let Some(config) = &self.kernel_artifact_config {
                if !txplane_abi::suite::stable_v1::entry_abi::is_builtin_object_policy(
                    binding.policy_id,
                ) {
                    let admitted = config.policy_modules.iter().any(|row| {
                        self.module_admission(row.module_ref, ArtifactKind::PolicyModule)
                            .is_ok_and(|(_, metadata)| metadata.policy_id == binding.policy_id)
                    });
                    if !admitted {
                        return Err(ChainError::new(
                            ErrorCode::InvalidAbi,
                            "entry object policy is absent from the genesis PolicyTable",
                        ));
                    }
                    continue;
                }
            }
            if profile
                .policy_set
                .binary_search_by_key(&binding.policy_id, |entry| entry.policy_id)
                .is_err()
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidAbi,
                    "entry object policy is not admitted by the active profile",
                ));
            }
        }
        Ok(())
    }

    pub fn contract_manifest(&self, id: ArtifactId) -> Result<&ContractManifest, ChainError> {
        self.contract_manifests.get(&id).ok_or_else(|| {
            ChainError::new(
                ErrorCode::ManifestNotFound,
                format!("contract manifest {id} does not exist"),
            )
        })
    }

    /// Resolve only the state slots that currently hold an object. Empty declared slots
    /// remain absent from the transaction import until CREATE or transfer binds them.
    pub fn bound_objects(&self, contract: ArtifactId) -> Result<Vec<BoundObject>, ChainError> {
        let slots = self
            .contract_bound_state_slots
            .get(&contract)
            .ok_or_else(|| {
                ChainError::new(ErrorCode::ManifestNotFound, "state slots are missing")
            })?;
        let mut resolved = Vec::new();
        for (key, slot) in slots {
            let domain = self.contract_domains.get(&contract).ok_or_else(|| {
                ChainError::new(ErrorCode::InvalidManifest, "contract has no domain binding")
            })?;
            if let Some(object_id) = self.bound_state_bindings.get(&(*domain, *key)) {
                let object = self.object(*object_id)?;
                if object.owner != OwnerIdentity::Contract(contract)
                    || object.object_type_id != slot.object_type_id
                {
                    return Err(ChainError::new(
                        ErrorCode::InvalidTransaction,
                        "bound-state directory disagrees with the ledger object",
                    ));
                }
                resolved.push(BoundObject {
                    object_id: *object_id,
                    bound_state_key: *key,
                    access_mode: slot.access_mode,
                });
            }
        }
        resolved.sort_by_key(|binding| binding.object_id);
        Ok(resolved)
    }

    #[must_use]
    pub fn bound_state_binding(&self, contract: ArtifactId, key: u32) -> Option<ObjectId> {
        let domain = self.contract_domains.get(&contract)?;
        self.bound_state_bindings.get(&(*domain, key)).copied()
    }

    /// Return all occupied slots in the domain and the declaring member of each slot. Query once per domain to
    /// avoid duplicate imports across members.
    pub fn domain_bound_objects(
        &self,
        contract: ArtifactId,
    ) -> Result<Vec<(ArtifactId, BoundObject)>, ChainError> {
        let (domain, _) = self.domain_binding_for_contract(contract)?;
        let mut resolved = Vec::new();
        for member in &domain.members {
            let slots = self
                .contract_bound_state_slots
                .get(&member.contract_artifact_id)
                .ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::ManifestNotFound,
                        "domain state slots are missing",
                    )
                })?;
            for (key, slot) in slots {
                if let Some(object_id) = self.bound_state_bindings.get(&(domain.id, *key)) {
                    let object = self.object(*object_id)?;
                    if object.owner != OwnerIdentity::Contract(member.contract_artifact_id)
                        || object.object_type_id != slot.object_type_id
                    {
                        return Err(ChainError::new(
                            ErrorCode::InvalidTransaction,
                            "domain bound-state directory disagrees with the ledger object",
                        ));
                    }
                    resolved.push((
                        member.contract_artifact_id,
                        BoundObject {
                            object_id: *object_id,
                            bound_state_key: *key,
                            access_mode: slot.access_mode,
                        },
                    ));
                }
            }
        }
        resolved.sort_by_key(|(source, binding)| (*source, binding.bound_state_key));
        Ok(resolved)
    }

    pub fn activate_profile(&mut self, id: ProfileId) -> Result<(), ChainError> {
        let Some(profile) = self.profiles.get(&id) else {
            return Err(ChainError::new(
                ErrorCode::ProfileNotFound,
                format!("profile {id} does not exist"),
            ));
        };
        for manifest in self.contract_manifests.values() {
            self.validate_manifest_policy_admission(manifest, profile)?;
        }
        for object_type in self.object_types.values() {
            if let Some(policy_id) = object_type.transfer_policy.policy_id
                && profile
                    .policy_set
                    .binary_search_by_key(&policy_id, |entry| entry.policy_id)
                    .is_err()
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "object transfer policy is not admitted by the profile",
                ));
            }
        }
        self.active_profile = Some(id);
        Ok(())
    }

    pub fn active_profile(&self) -> Result<&ExecutionProfile, ChainError> {
        let id = self
            .active_profile
            .ok_or_else(|| ChainError::new(ErrorCode::ProfileNotFound, "no profile is active"))?;
        self.profiles.get(&id).ok_or_else(|| {
            ChainError::new(
                ErrorCode::ProfileNotFound,
                "active profile record is missing",
            )
        })
    }

    fn suite4_config_written_by_governance(
        &self,
        package: &ExecutionPackage,
        materials: &[ObjectMaterial],
        next_objects: &BTreeMap<ObjectId, LedgerObject>,
    ) -> Result<Option<KernelArtifactConfig>, ChainError> {
        let Some(current) = self.kernel_artifact_config.as_ref() else {
            return Ok(None);
        };
        let config_materials = materials
            .iter()
            .filter(|material| {
                package
                    .object_imports
                    .get(material.object_id as usize)
                    .is_some_and(|import| import.ledger_object_id == current.object_id)
            })
            .collect::<Vec<_>>();
        if config_materials.is_empty() {
            return Ok(None);
        }
        if config_materials.len() != 1
            || materials.len() != 1
            || config_materials[0].operation != LedgerOperation::Update
            || config_materials[0].ownership.is_some()
        {
            return Err(ChainError::new(
                ErrorCode::InvalidEffect,
                "governance must update only the configuration object",
            ));
        }

        let governance_contract = current.governance_contract_id.ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "configuration has no governance contract",
            )
        })?;
        if package.entry_artifact.id != governance_contract {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "only KernelGovernance may write the configuration object",
            ));
        }
        let entry_id = package
            .contract_manifests
            .iter()
            .find(|manifest| manifest.contract_artifact_id == governance_contract)
            .map(|manifest| manifest.entry_abi.entry_id)
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidManifest,
                    "KernelGovernance entry manifest is missing",
                )
            })?;
        if self.bound_state_binding(governance_contract, KERNEL_CONFIG_BOUND_STATE_KEY)
            != Some(current.object_id)
        {
            return Err(ChainError::new(
                ErrorCode::InvalidManifest,
                "KernelGovernance does not own the configuration state slot",
            ));
        }

        let current_object = self.object(current.object_id)?;
        if current_object.owner != OwnerIdentity::Contract(governance_contract)
            || current_object.object_type_id != KERNEL_CONFIG_OBJECT_TYPE_ID
            || current_object.version != current.version
            || current_object.data != encode_suite4_kernel_config(current)?
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "configuration object disagrees with chain authority",
            ));
        }
        let config_input = package
            .object_inputs
            .iter()
            .find(|input| input.id == current.object_id)
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "governance transaction omitted the writable configuration object",
                )
            })?;
        if config_input.version != current.version || !config_input.access_mode.allows_write() {
            return Err(ChainError::new(
                ErrorCode::ObjectVersionMismatch,
                "governance configuration input has stale version or no write authority",
            ));
        }
        let capability = package
            .object_inputs
            .iter()
            .find(|input| input.id == current.governance_capability.id)
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "governance transaction omitted GovernanceCapability",
                )
            })?;
        if capability.owner != OwnerIdentity::Account(package.caller)
            || capability.access_mode != AccessMode::Read
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "GovernanceCapability is not read-authorized by the caller",
            ));
        }

        let next_object = next_objects.get(&current.object_id).ok_or_else(|| {
            ChainError::new(
                ErrorCode::CommitFailed,
                "configuration object disappeared during governance",
            )
        })?;
        let next_version = current.version.checked_add(1).ok_or_else(|| {
            ChainError::new(
                ErrorCode::ResourceLimitExceeded,
                "config version overflow",
            )
        })?;
        if next_object.version != next_version {
            return Err(ChainError::new(
                ErrorCode::ObjectVersionMismatch,
                "governance object version did not advance exactly once",
            ));
        }
        let candidate = decode_suite4_kernel_config(&next_object.data, current)?;
        if candidate.version != next_version
            || candidate.base_kernel_release != current.base_kernel_release
            || candidate.cost_schedule != current.cost_schedule
            || candidate.resource_limits != current.resource_limits
            || candidate.object_type_directory != current.object_type_directory
            || candidate.trace_level != current.trace_level
            || candidate.security_builtins != current.security_builtins
            || candidate.policy_modules != current.policy_modules
            || !candidate
                .function_modules
                .starts_with(&current.function_modules)
            || !candidate
                .function_kcalls
                .starts_with(&current.function_kcalls)
            || !candidate
                .kcall_security
                .starts_with(&current.kcall_security)
            || !candidate
                .security_modules
                .starts_with(&current.security_modules)
            || !candidate.system_hooks.starts_with(&current.system_hooks)
            || !candidate.error_codes.starts_with(&current.error_codes)
            || !candidate
                .scheduled_updates
                .starts_with(&current.scheduled_updates)
            || candidate.scheduled_updates.len() != current.scheduled_updates.len() + 1
            || encode_suite4_kernel_config(&candidate)? != next_object.data
        {
            return Err(ChainError::new(
                ErrorCode::InvalidEffect,
                "KernelGovernance must append one canonical update without rewriting history",
            ));
        }

        let update = *candidate
            .scheduled_updates
            .last()
            .expect("one append checked");
        if update.activate_at_height <= package.environment.block_height {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "config updates must activate at a future height",
            ));
        }
        let function_delta = candidate.function_modules.len() - current.function_modules.len();
        let kcall_delta = candidate.function_kcalls.len() - current.function_kcalls.len();
        let kcall_security_delta = candidate.kcall_security.len() - current.kcall_security.len();
        let security_delta = candidate.security_modules.len() - current.security_modules.len();
        let hook_delta = candidate.system_hooks.len() - current.system_hooks.len();
        let error_delta = candidate.error_codes.len() - current.error_codes.len();
        let expected_ref = match entry_id {
            0 if function_delta == 1
                && kcall_delta > 0
                && security_delta == 0
                && hook_delta == 0 =>
            {
                if update.kernel_release_ref.is_valid()
                    || update.function_first as usize != current.function_modules.len()
                    || update.function_count as usize != function_delta
                    || update.function_kcall_first as usize != current.function_kcalls.len()
                    || update.function_kcall_count as usize != kcall_delta
                    || update.kcall_security_first as usize
                        != suite4_append_first(current.kcall_security.len(), kcall_security_delta)
                    || update.kcall_security_count as usize != kcall_security_delta
                    || update.security_count != 0
                    || update.system_hook_count != 0
                    || update.error_first as usize
                        != suite4_append_first(current.error_codes.len(), error_delta)
                    || update.error_count as usize != error_delta
                {
                    return Err(ChainError::new(
                        ErrorCode::InvalidEffect,
                        "function governance append has inconsistent table slices",
                    ));
                }
                candidate.function_modules[current.function_modules.len()]
                    .module_ref
                    .as_artifact_ref()
            }
            1 if function_delta == 0 && kcall_delta == 0 && security_delta == 1 => {
                if update.kernel_release_ref.is_valid()
                    || update.function_count != 0
                    || update.function_kcall_count != 0
                    || update.kcall_security_first as usize
                        != suite4_append_first(current.kcall_security.len(), kcall_security_delta)
                    || update.kcall_security_count as usize != kcall_security_delta
                    || update.security_first as usize != current.security_modules.len()
                    || update.security_count as usize != security_delta
                    || update.system_hook_first as usize
                        != suite4_append_first(current.system_hooks.len(), hook_delta)
                    || update.system_hook_count as usize != hook_delta
                    || update.error_first as usize
                        != suite4_append_first(current.error_codes.len(), error_delta)
                    || update.error_count as usize != error_delta
                {
                    return Err(ChainError::new(
                        ErrorCode::InvalidEffect,
                        "security governance append has inconsistent table slices",
                    ));
                }
                candidate.security_modules[current.security_modules.len()]
                    .module_ref
                    .as_artifact_ref()
            }
            2 if function_delta == 0
                && kcall_delta == 0
                && kcall_security_delta == 0
                && security_delta == 0
                && hook_delta == 0
                && error_delta == 0
                && update.kernel_release_ref.is_valid()
                && update.function_count == 0
                && update.function_kcall_count == 0
                && update.kcall_security_count == 0
                && update.security_count == 0
                && update.system_hook_count == 0
                && update.error_count == 0 =>
            {
                update.kernel_release_ref.as_artifact_ref()
            }
            _ => {
                return Err(ChainError::new(
                    ErrorCode::InvalidEffect,
                    "governance entry and appended configuration payload disagree",
                ));
            }
        };
        let artifact_input = package
            .object_inputs
            .iter()
            .find(|input| input.id == expected_ref.artifact_id)
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "governance transaction omitted the referenced readonly artifact",
                )
            })?;
        let artifact = self.suite4_artifact(expected_ref)?;
        if artifact_input.version != expected_ref.artifact_version
            || artifact_input.access_mode != AccessMode::Read
            || artifact_input.data.as_ref() != artifact.content.as_slice()
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "governance artifact input does not match its persistent reference",
            ));
        }
        self.validate_suite4_kernel_config(&candidate)?;
        Ok(Some(candidate))
    }

    /// Atomically validate and apply a transaction's complete write set.
    pub fn apply_writes(
        &mut self,
        transaction_id: TransactionId,
        writes: &[SealedWrite],
    ) -> Result<Vec<ObjectId>, ChainError> {
        self.apply_writes_and_fee(transaction_id, writes, None)
    }

    /// Compatibility commit for legacy backends. Writes and the system fee effect
    /// are validated against clones and become visible together.
    pub fn apply_writes_and_fee(
        &mut self,
        _transaction_id: TransactionId,
        writes: &[SealedWrite],
        fee: Option<&FeeSettlement>,
    ) -> Result<Vec<ObjectId>, ChainError> {
        if writes.iter().any(|write| {
            self.objects.get(&write.object_id).is_some_and(|object| {
                txplane_abi::suite::stable_v1::coin::is_coin_type(object.object_type_id)
            })
        }) {
            return Err(ChainError::new(
                ErrorCode::InvalidEffect,
                "native coin requires sealed Kernel effects",
            ));
        }
        let mut seen = BTreeSet::new();
        for write in writes {
            if !seen.insert(write.object_id) {
                return Err(ChainError::new(
                    ErrorCode::InvalidEffect,
                    format!("object {} is written more than once", write.object_id),
                ));
            }
            let object = self.object(write.object_id)?;
            if object.version != write.expected_version {
                return Err(ChainError::new(
                    ErrorCode::ObjectVersionMismatch,
                    format!(
                        "object {} expected version {}, found {}",
                        write.object_id, write.expected_version, object.version
                    ),
                ));
            }
            if object.version == u64::MAX {
                return Err(ChainError::new(
                    ErrorCode::CommitFailed,
                    format!("object {} version would overflow", write.object_id),
                ));
            }
        }

        let mut next_objects = self.objects.clone();
        let mut changed = Vec::with_capacity(writes.len());
        for write in writes {
            let object = next_objects.get_mut(&write.object_id).ok_or_else(|| {
                ChainError::new(
                    ErrorCode::CommitFailed,
                    format!("object {} disappeared before commit", write.object_id),
                )
            })?;
            object.data.clone_from(&write.data);
            object.version += 1;
            changed.push(object.id);
        }
        let mut next_gas = self.gas_objects.clone();
        if let Some(fee) = fee {
            if !self.locked_gas_objects.contains_key(&fee.gas_object_id) {
                return Err(ChainError::new(
                    ErrorCode::CommitFailed,
                    "fee gas object is not locked",
                ));
            }
            let gas = next_gas.get_mut(&fee.gas_object_id).ok_or_else(|| {
                ChainError::new(ErrorCode::ObjectNotFound, "gas object disappeared")
            })?;
            gas.balance = gas.balance.checked_sub(fee.fee_amount).ok_or_else(|| {
                ChainError::new(ErrorCode::CommitFailed, "gas balance is insufficient")
            })?;
            gas.version = gas.version.checked_add(1).ok_or_else(|| {
                ChainError::new(ErrorCode::CommitFailed, "gas object version overflows")
            })?;
        }
        let next_native = self.settle_native_candidates(&mut next_objects, &mut next_gas, fee)?;
        self.objects = next_objects;
        self.gas_objects = next_gas;
        self.native_coin = next_native;
        if let Some(fee) = fee {
            self.locked_gas_objects.remove(&fee.gas_object_id);
        }
        Ok(changed)
    }

    /// Compatibility commit for host-collected backends. `TxPlane` must call
    /// [`Self::commit_execution_materials`] so transaction-local ownership handles can be
    /// resolved against the package that introduced them.
    pub fn commit_materials(
        &mut self,
        imports: &[ObjectImport],
        materials: &[ObjectMaterial],
        fee: Option<&FeeSettlement>,
    ) -> Result<CommitOutcome, ChainError> {
        self.commit_materials_inner(
            imports,
            None,
            &[],
            None,
            materials,
            fee,
            false,
            txplane_abi::suite::stable_v1::SUITE_ID,
            None,
        )
    }

    /// Atomically project guest-sealed object and ownership materials into ledger state.
    pub fn commit_execution_materials(
        &mut self,
        package: &ExecutionPackage,
        materials: &[ObjectMaterial],
        fee: Option<&FeeSettlement>,
    ) -> Result<CommitOutcome, ChainError> {
        if !txplane_abi::suite::stable_v1::accepts_suite(package.abi_suite_id) {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "retired TxPlane execution suite",
            ));
        }
        self.commit_materials_inner(
            &package.object_imports,
            Some(&package.object_inputs),
            &package.contract_manifests,
            Some(&package.profile),
            materials,
            fee,
            true,
            package.abi_suite_id,
            Some(package),
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn commit_materials_inner(
        &mut self,
        imports: &[ObjectImport],
        input_authority: Option<&[crate::abi::ObjectSnapshot]>,
        manifests: &[ContractManifest],
        profile: Option<&ExecutionProfile>,
        materials: &[ObjectMaterial],
        fee: Option<&FeeSettlement>,
        strict_ownership: bool,
        abi_suite_id: u32,
        execution_package: Option<&ExecutionPackage>,
    ) -> Result<CommitOutcome, ChainError> {
        let staged = self.validate_and_stage(
            imports,
            input_authority,
            manifests,
            profile,
            materials,
            fee,
            strict_ownership,
            abi_suite_id,
            execution_package,
        )?;
        // Acceptance diagnostics observe the actual atomic publication point.
        // No span is emitted for fee-only settlement of a rejected transaction.
        #[cfg(feature = "workload-measurement")]
        let _publication = (!materials.is_empty())
            .then(|| crate::workload_stages::span("ledger.publish_business"));
        self.native_coin = staged.native_coin;
        self.coin_uids = staged.coin_uids;
        self.coin_registered = staged.coin_registered;
        self.objects = staged.objects;
        self.gas_objects = staged.gas;
        self.bound_state_bindings = staged.bindings;
        self.next_object_id = staged.next_id;
        if let Some(config) = staged.config {
            self.kernel_artifact_config = Some(config);
            self.candidate_kernel_images.clear();
        }
        if let Some(fee) = fee {
            self.locked_gas_objects.remove(&fee.gas_object_id);
        }
        Ok(staged.outcome)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn validate_and_stage(
        &self,
        imports: &[ObjectImport],
        input_authority: Option<&[crate::abi::ObjectSnapshot]>,
        manifests: &[ContractManifest],
        profile: Option<&ExecutionProfile>,
        materials: &[ObjectMaterial],
        fee: Option<&FeeSettlement>,
        strict_ownership: bool,
        abi_suite_id: u32,
        execution_package: Option<&ExecutionPackage>,
    ) -> Result<StagedLedgerCommit, ChainError> {
        let mut next_objects = self.objects.clone();
        let mut next_gas = self.gas_objects.clone();
        let mut next_bindings = self.bound_state_bindings.clone();
        let mut next_id = self.next_object_id;
        let import_count = u32::try_from(imports.len()).map_err(|_| {
            ChainError::new(
                ErrorCode::ResourceLimitExceeded,
                "too many imported objects",
            )
        })?;
        let mut next_created_object_id = import_count;
        let mut previous_material = None;
        let mut created_ids = BTreeMap::<u32, ObjectId>::new();
        let mut created_types = BTreeMap::<ObjectId, u32>::new();
        let mut deleted_object_ids = BTreeSet::<ObjectId>::new();

        if let Some(authority) = input_authority
            && authority.len() != imports.len()
        {
            return Err(ChainError::new(
                ErrorCode::InvalidEffect,
                "host object authority does not match ObjectImports",
            ));
        }

        // Reserve every ledger id before resolving recipients. This makes a recipient
        // object deterministic even when it is created later in the material array.
        for material in materials {
            if previous_material.is_some_and(|previous| previous >= material.object_id) {
                return Err(ChainError::new(
                    ErrorCode::InvalidEffect,
                    "object materials must be strictly ordered",
                ));
            }
            previous_material = Some(material.object_id);
            match material.operation {
                LedgerOperation::Create => {
                    // A transaction-local CREATE followed by DELETE has no net
                    // material. Its ObjectID therefore leaves a canonical gap
                    // between retained CREATE rows (for example 0, 2). Preserve
                    // strict creation order, but do not require deleted transient
                    // objects to be resurrected merely to make IDs dense.
                    if material.object_id < next_created_object_id {
                        return Err(ChainError::new(
                            ErrorCode::InvalidEffect,
                            "created object ids must follow imports in strictly increasing order",
                        ));
                    }
                    let object_type_id = material.object_type_id.ok_or_else(|| {
                        ChainError::new(ErrorCode::InvalidEffect, "create has no object type")
                    })?;
                    created_ids.insert(material.object_id, next_id);
                    created_types.insert(next_id, object_type_id);
                    next_id = next_id.checked_add(1).ok_or_else(|| {
                        ChainError::new(ErrorCode::CommitFailed, "object id space exhausted")
                    })?;
                    next_created_object_id =
                        material.object_id.checked_add(1).ok_or_else(|| {
                            ChainError::new(
                                ErrorCode::ResourceLimitExceeded,
                                "transaction object id space exhausted",
                            )
                        })?;
                }
                LedgerOperation::Update | LedgerOperation::Delete => {
                    if material.object_id >= import_count {
                        return Err(ChainError::new(
                            ErrorCode::InvalidEffect,
                            "update or delete does not identify an imported object",
                        ));
                    }
                    if material.operation == LedgerOperation::Delete {
                        let import = imports.get(material.object_id as usize).ok_or_else(|| {
                            ChainError::new(
                                ErrorCode::InvalidEffect,
                                "delete does not identify an imported object",
                            )
                        })?;
                        deleted_object_ids.insert(import.ledger_object_id);
                    }
                }
            }
        }

        let mut outcome = CommitOutcome::default();

        for material in materials {
            validate_write_epoch_shape(material, abi_suite_id)?;
            match material.operation {
                LedgerOperation::Create => {
                    let object_type_id = material.object_type_id.expect("reserved above");
                    let object_type = self.object_types.get(&object_type_id).ok_or_else(|| {
                        ChainError::new(ErrorCode::InvalidEffect, "unknown created object type")
                    })?;
                    validate_material_length(material, object_type.max_logical_length)?;
                    let id = created_ids[&material.object_id];
                    let ownership = material.ownership.as_ref().ok_or_else(|| {
                        ChainError::new(
                            ErrorCode::InvalidEffect,
                            "created object has no ownership material",
                        )
                    })?;
                    validate_ownership_source(ownership, abi_suite_id)?;
                    let owner =
                        resolve_recipient(&ownership.recipient, manifests, imports, &created_ids)?;
                    reject_deleted_object_recipient(&owner, &deleted_object_ids)?;
                    if strict_ownership {
                        let creator_handle = ownership.source_contract_handle.ok_or_else(|| {
                            ChainError::new(
                                ErrorCode::InvalidEffect,
                                "create authority has no host-resolved source contract",
                            )
                        })?;
                        let manifest = manifests.get(creator_handle as usize).ok_or_else(|| {
                            ChainError::new(
                                ErrorCode::InvalidEffect,
                                "create authority names an unknown source contract",
                            )
                        })?;
                        let can_create = if crate::abi::uses_ledger_v4(abi_suite_id) {
                            // Suite 4 makes CreateTypeSet a protection-domain
                            // authority: a trust group publishes the verified
                            // union of its member declarations at deployment.
                            self.contract_domains
                                .get(&manifest.contract_artifact_id)
                                .and_then(|domain| self.domain_create_type_sets.get(domain))
                                .and_then(|set_ref| self.create_type_sets.get(set_ref))
                                .is_some_and(|types| types.binary_search(&object_type_id).is_ok())
                        } else {
                            manifest
                                .creatable_object_types
                                .binary_search(&object_type_id)
                                .is_ok()
                        };
                        let coin_service_create =
                            txplane_abi::suite::stable_v1::coin::is_coin_type(object_type_id)
                                && coin_service_enabled(
                                    execution_package
                                        .and_then(|package| package.kernel_config.as_ref()),
                                );
                        let can_create = can_create || coin_service_create;
                        if !can_create {
                            return Err(ChainError::new(
                                ErrorCode::InvalidEffect,
                                "source authority is not allowed to create this object type",
                            ));
                        }
                        if crate::abi::uses_ledger_v4(abi_suite_id) {
                            // Suite 4 keeps GrantTable lifecycle private to the
                            // Mini-kernel. The chain still rechecks the creator's
                            // type authority and every native transfer constraint,
                            // but it must not require the retired cross-component
                            // Grant snapshot merely to infer whether the final
                            // recipient differs from the creator.
                            if owner != OwnerIdentity::Contract(manifest.contract_artifact_id) {
                                validate_transfer(
                                    object_type,
                                    &owner,
                                    &next_objects,
                                    &created_types,
                                    profile,
                                )?;
                            }
                        } else {
                            match ownership.source_grant_status {
                                Some(
                                    txplane_abi::suite::stable_v1::ledger::GRANT_STATUS_ACTIVE,
                                ) => {
                                    if owner
                                        != OwnerIdentity::Contract(manifest.contract_artifact_id)
                                    {
                                        return Err(ChainError::new(
                                            ErrorCode::InvalidEffect,
                                            "unconsumed create authority changed the final owner",
                                        ));
                                    }
                                }
                                Some(
                                    txplane_abi::suite::stable_v1::ledger::GRANT_STATUS_CONSUMED,
                                ) => {
                                    validate_transfer(
                                        object_type,
                                        &owner,
                                        &next_objects,
                                        &created_types,
                                        profile,
                                    )?;
                                }
                                _ => {
                                    return Err(ChainError::new(
                                        ErrorCode::InvalidEffect,
                                        "create authority has no valid host-resolved grant status",
                                    ));
                                }
                            }
                        }
                    }
                    next_objects.insert(
                        id,
                        LedgerObject {
                            id,
                            version: 0,
                            owner,
                            object_type_id,
                            data: material.data.clone(),
                        },
                    );
                    rebind_object(
                        &mut next_bindings,
                        &self.contract_bound_state_slots,
                        &self.contract_domains,
                        id,
                        object_type_id,
                        &owner,
                        ownership.bound_state_key,
                    )?;
                    outcome.created_objects.push(id);
                    outcome.changed_objects.push(id);
                }
                LedgerOperation::Update | LedgerOperation::Delete => {
                    let import = imports.get(material.object_id as usize).ok_or_else(|| {
                        ChainError::new(
                            ErrorCode::InvalidEffect,
                            "material does not identify an imported object",
                        )
                    })?;
                    if let Some(authority) = input_authority {
                        let snapshot =
                            authority.get(material.object_id as usize).ok_or_else(|| {
                                ChainError::new(
                                    ErrorCode::InvalidEffect,
                                    "material has no host object authority",
                                )
                            })?;
                        if snapshot.id != import.ledger_object_id
                            || snapshot.version != import.input_version
                        {
                            return Err(ChainError::new(
                                ErrorCode::InvalidEffect,
                                "host object authority names a different import",
                            ));
                        }
                        match material.operation {
                            LedgerOperation::Update if !snapshot.access_mode.allows_write() => {
                                return Err(ChainError::new(
                                    ErrorCode::InvalidEffect,
                                    "UPDATE exceeds the host-authorized object rights",
                                ));
                            }
                            LedgerOperation::Delete if !snapshot.access_mode.allows_delete() => {
                                return Err(ChainError::new(
                                    ErrorCode::InvalidEffect,
                                    "DELETE exceeds the host-authorized object rights",
                                ));
                            }
                            _ => {}
                        }
                        if material.ownership.is_some() && !snapshot.access_mode.allows_delete() {
                            return Err(ChainError::new(
                                ErrorCode::InvalidEffect,
                                "ownership transfer exceeds the host-authorized object rights",
                            ));
                        }
                    }
                    let object = next_objects.get(&import.ledger_object_id).ok_or_else(|| {
                        ChainError::new(ErrorCode::ObjectNotFound, "imported object disappeared")
                    })?;
                    if object.version != import.input_version {
                        return Err(ChainError::new(
                            ErrorCode::ObjectVersionMismatch,
                            "imported object version changed before commit",
                        ));
                    }
                    if material.operation == LedgerOperation::Delete {
                        if !material.write_epochs.is_empty()
                            || material.ownership.is_some()
                            || material.logical_length != 0
                            || !material.data.is_empty()
                        {
                            return Err(ChainError::new(
                                ErrorCode::InvalidEffect,
                                "delete must not carry ownership or object bytes",
                            ));
                        }
                        if strict_ownership {
                            let package = execution_package.ok_or_else(|| {
                                ChainError::new(
                                    ErrorCode::InvalidEffect,
                                    "delete has no execution package",
                                )
                            })?;
                            if suite4_object_delete_policy(package, object.object_type_id)?
                                != OBJECT_DELETE_OWNER
                            {
                                return Err(ChainError::new(
                                    ErrorCode::InvalidEffect,
                                    "generic DELETE is not allowed by the frozen object-type policy",
                                ));
                            }
                        }
                        next_objects.remove(&import.ledger_object_id);
                        remove_object_bindings(&mut next_bindings, import.ledger_object_id);
                        outcome.deleted_objects.push(import.ledger_object_id);
                        outcome.changed_objects.push(import.ledger_object_id);
                    } else {
                        if strict_ownership
                            && material.data != object.data
                            && material.write_epochs.is_empty()
                        {
                            return Err(ChainError::new(
                                ErrorCode::InvalidEffect,
                                "changed object bytes have no verified write epoch",
                            ));
                        }
                        let object_type = self.object_types.get(&object.object_type_id);
                        if let Some(object_type) = object_type {
                            validate_material_length(material, object_type.max_logical_length)?;
                        } else if strict_ownership || object.object_type_id != 0 {
                            return Err(ChainError::new(
                                ErrorCode::InvalidEffect,
                                "updated object references an unknown object type",
                            ));
                        } else if material.data.len()
                            != usize::try_from(material.logical_length).unwrap_or(usize::MAX)
                        {
                            return Err(ChainError::new(
                                ErrorCode::InvalidEffect,
                                "updated object length is inconsistent",
                            ));
                        }
                        let mut next_owner = object.owner;
                        if let Some(ownership) = &material.ownership {
                            validate_ownership_source(ownership, abi_suite_id)?;
                            next_owner = resolve_recipient(
                                &ownership.recipient,
                                manifests,
                                imports,
                                &created_ids,
                            )?;
                            reject_deleted_object_recipient(&next_owner, &deleted_object_ids)?;
                            validate_transfer(
                                object_type.ok_or_else(|| {
                                    ChainError::new(
                                        ErrorCode::InvalidEffect,
                                        "untyped object cannot transfer ownership",
                                    )
                                })?,
                                &next_owner,
                                &next_objects,
                                &created_types,
                                profile,
                            )?;
                            rebind_object(
                                &mut next_bindings,
                                &self.contract_bound_state_slots,
                                &self.contract_domains,
                                import.ledger_object_id,
                                object.object_type_id,
                                &next_owner,
                                ownership.bound_state_key,
                            )?;
                        }
                        let object =
                            next_objects
                                .get_mut(&import.ledger_object_id)
                                .ok_or_else(|| {
                                    ChainError::new(ErrorCode::CommitFailed, "object disappeared")
                                })?;
                        object.version = object.version.checked_add(1).ok_or_else(|| {
                            ChainError::new(ErrorCode::CommitFailed, "object version overflows")
                        })?;
                        object.data.clone_from(&material.data);
                        object.owner = next_owner;
                        outcome.changed_objects.push(object.id);
                    }
                }
            }
        }

        let next_suite4_config = if let Some(package) = execution_package {
            self.suite4_config_written_by_governance(package, materials, &next_objects)?
        } else {
            None
        };

        if let Some(fee) = fee {
            if !self.locked_gas_objects.contains_key(&fee.gas_object_id) {
                return Err(ChainError::new(
                    ErrorCode::CommitFailed,
                    "fee gas object is not locked",
                ));
            }
            let gas = next_gas.get_mut(&fee.gas_object_id).ok_or_else(|| {
                ChainError::new(ErrorCode::ObjectNotFound, "gas object disappeared")
            })?;
            gas.balance = gas.balance.checked_sub(fee.fee_amount).ok_or_else(|| {
                ChainError::new(ErrorCode::CommitFailed, "gas balance is insufficient")
            })?;
            gas.version = gas.version.checked_add(1).ok_or_else(|| {
                ChainError::new(ErrorCode::CommitFailed, "gas object version overflows")
            })?;
        }

        validate_public_object_transition(&self.objects, &next_objects)?;
        let next_coin_uids = validate_coin_uid_transition(
            &self.objects,
            &next_objects,
            execution_package.map(|package| package.transaction_id),
        )?;
        if next_objects.values().any(|object| {
            object.object_type_id == txplane_abi::suite::stable_v1::coin::TREASURY_TYPE
                && !self.objects.values().any(|old| {
                    old.object_type_id == txplane_abi::suite::stable_v1::coin::TREASURY_TYPE
                })
                && !self.objects.contains_key(&object.id)
        }) && execution_package.is_none_or(|package| package.caller != 0)
        {
            return Err(ChainError::new(
                ErrorCode::InvalidEffect,
                "TX registration requires the system actor",
            ));
        }
        let newly_registered =
            validate_coin_amount_transition(&self.objects, &next_objects, self.coin_registered)?;
        let next_native = self.settle_native_candidates(&mut next_objects, &mut next_gas, fee)?;
        outcome.changed_objects.sort_unstable();
        outcome.created_objects.sort_unstable();
        outcome.deleted_objects.sort_unstable();
        Ok(StagedLedgerCommit {
            native_coin: next_native,
            coin_uids: next_coin_uids,
            coin_registered: self.coin_registered || newly_registered,
            objects: next_objects,
            gas: next_gas,
            bindings: next_bindings,
            next_id,
            config: next_suite4_config,
            outcome,
        })
    }

    #[must_use]
    pub fn snapshot(&self) -> LedgerSnapshot {
        LedgerSnapshot {
            catalog: self.catalog.clone(),
            bound_state_bindings: self.bound_state_bindings.clone(),
            gas_objects: self.gas_objects.clone(),
            locked_gas_objects: self.locked_gas_objects.clone(),
            next_gas_handle: self.next_gas_handle,
            next_object_id: self.next_object_id,
            objects: self.objects.clone(),
            coin_uids: self.coin_uids.clone(),
            coin_registered: self.coin_registered,
            native_coin: self.native_coin.clone(),
            coin_migrations: self.coin_migrations.clone(),
            runner_block_height: None,
            runner_environment: None,
            runner_epoch_history: BTreeMap::new(),
            runner_epoch_system_invocations: BTreeSet::new(),
            runner_runtime_suite_id: None,
            runner_suite4_kernel_config: None,
        }
    }

    pub fn restore(&mut self, snapshot: &LedgerSnapshot) {
        self.catalog = snapshot.catalog.clone();
        self.bound_state_bindings = snapshot.bound_state_bindings.clone();
        self.gas_objects = snapshot.gas_objects.clone();
        self.locked_gas_objects = snapshot.locked_gas_objects.clone();
        self.next_gas_handle = snapshot.next_gas_handle;
        self.next_object_id = snapshot.next_object_id;
        self.objects = snapshot.objects.clone();
        self.coin_uids.clone_from(&snapshot.coin_uids);
        self.coin_registered = snapshot.coin_registered;
        self.native_coin = snapshot.native_coin.clone();
        self.coin_migrations = snapshot.coin_migrations.clone();
    }

    fn require_artifact_kind(
        &self,
        id: ArtifactId,
        expected: ArtifactKind,
    ) -> Result<&Artifact, ChainError> {
        let artifact = self.artifact(id)?;
        if artifact.kind != expected {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                format!("artifact {id} has the wrong kind"),
            ));
        }
        Ok(artifact)
    }
}

fn validate_material_length(
    material: &ObjectMaterial,
    max_logical_length: u32,
) -> Result<(), ChainError> {
    if material.logical_length > max_logical_length
        || material.data.len() != usize::try_from(material.logical_length).unwrap_or(usize::MAX)
    {
        return Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "object material length violates its type",
        ));
    }
    Ok(())
}

/// Reject authority material that cannot possibly have come from the runtime tables.
///
/// This is the chain's first, table-independent gate. The shared contextual validator
/// performs the stronger Grant -> object, Frame -> contract and dirty-set lookup before
/// these records are accepted from a real interpreter.
fn validate_write_epoch_shape(
    material: &ObjectMaterial,
    abi_suite_id: u32,
) -> Result<(), ChainError> {
    let invalid_grant_id = if crate::abi::uses_ledger_v4(abi_suite_id) {
        txplane_abi::suite::stable_v1::ledger::GRANT_ID_NONE
    } else {
        txplane_abi::suite::stable_v1::ledger::GRANT_ID_NONE
    };
    let invalid_frame_id = if crate::abi::uses_ledger_v4(abi_suite_id) {
        txplane_abi::suite::stable_v1::ledger::INVALID_FRAME_ID
    } else {
        txplane_abi::suite::stable_v1::ledger::INVALID_FRAME_ID
    };
    for epoch in &material.write_epochs {
        if epoch.grant_id == invalid_grant_id || epoch.source_frame_id == invalid_frame_id {
            return Err(ChainError::new(
                ErrorCode::InvalidEffect,
                "write epoch has no authoritative Grant, Frame or dirty-set",
            ));
        }
    }
    Ok(())
}

fn validate_ownership_source(
    ownership: &OwnershipMaterial,
    abi_suite_id: u32,
) -> Result<(), ChainError> {
    let invalid_grant_id = if crate::abi::uses_ledger_v4(abi_suite_id) {
        txplane_abi::suite::stable_v1::ledger::GRANT_ID_NONE
    } else {
        txplane_abi::suite::stable_v1::ledger::GRANT_ID_NONE
    };
    let invalid_frame_id = if crate::abi::uses_ledger_v4(abi_suite_id) {
        txplane_abi::suite::stable_v1::ledger::INVALID_FRAME_ID
    } else {
        txplane_abi::suite::stable_v1::ledger::INVALID_FRAME_ID
    };
    // Frame 0 is the valid root frame. Suite 4 also assigns Grant 0; its
    // sentinel is u32::MAX, while the legacy suites retain zero.
    if ownership.source_grant_id == invalid_grant_id
        || ownership.source_frame_id == invalid_frame_id
    {
        return Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "ownership material has no authoritative grant or frame",
        ));
    }
    Ok(())
}

fn resolve_recipient(
    recipient: &OwnershipRecipient,
    manifests: &[ContractManifest],
    imports: &[ObjectImport],
    created_ids: &BTreeMap<u32, ObjectId>,
) -> Result<OwnerIdentity, ChainError> {
    match recipient {
        OwnershipRecipient::Shared(version) if *version == 0 => Ok(OwnerIdentity::Shared(*version)),
        OwnershipRecipient::Immutable => Ok(OwnerIdentity::Immutable),
        OwnershipRecipient::Shared(_) => Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "invalid initial shared version",
        )),
        OwnershipRecipient::Encoded(bytes) => match bytes.len() {
            8 => Ok(OwnerIdentity::Account(u64::from_le_bytes(
                bytes
                    .as_slice()
                    .try_into()
                    .expect("recipient length checked above"),
            ))),
            32 => Ok(OwnerIdentity::Address(
                bytes
                    .as_slice()
                    .try_into()
                    .expect("recipient length checked above"),
            )),
            _ => Err(ChainError::new(
                ErrorCode::InvalidEffect,
                "native recipient must be an 8-byte legacy account or 32-byte AddressV1",
            )),
        },
        OwnershipRecipient::Contract(handle) => manifests
            .get(*handle as usize)
            .map(|manifest| OwnerIdentity::Contract(manifest.contract_artifact_id))
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidEffect,
                    "ownership material names an unknown contract handle",
                )
            }),
        OwnershipRecipient::Object(local_id) => {
            if let Some(import) = imports.get(*local_id as usize) {
                return Ok(OwnerIdentity::Object(import.ledger_object_id));
            }
            created_ids
                .get(local_id)
                .copied()
                .map(OwnerIdentity::Object)
                .ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidEffect,
                        "ownership material names an unknown transaction object",
                    )
                })
        }
    }
}

pub(crate) fn coin_service_enabled(snapshot: Option<&KernelConfigSnapshot>) -> bool {
    #[cfg(feature = "workload-measurement")]
    let _cost = txplane_abi::support::host_cost::span("coin.enabled_query");
    let Some(snapshot) = snapshot else {
        return false;
    };
    let (enabled, _hit) = super::coin_config::enabled(snapshot);
    #[cfg(feature = "workload-measurement")]
    txplane_abi::support::host_cost::count(
        if _hit {
            "coin.enabled_cache_hit"
        } else {
            "coin.enabled_cache_miss"
        },
        0,
    );
    enabled
}

// This predicate determines only the Coin mode. It does not admit a profile or
// authorize an object operation; those checks remain at their original callers.
pub(super) fn coin_service_enabled_uncached(snapshot: &KernelConfigSnapshot) -> bool {
    use txplane_abi::suite::stable_v1::{
        coin, execution_profile::ObjectTypeRuntimeEntryV1, kernel_config::KernelDomainConfigV2,
    };
    let config = {
        #[cfg(feature = "workload-measurement")]
        let _cost = txplane_abi::support::host_cost::span("coin.config_decode_and_validate");
        let Ok(config) = KernelDomainConfigV2::decode_and_validate(&snapshot.encoded) else {
            return false;
        };
        config
    };
    let declared = (0..config.core_services.count).any(|index| {
        txplane_abi::suite::stable_v1::kernel_config::core_service_at(
            &snapshot.encoded,
            config,
            index,
        )
        .is_some_and(|row| coin::basic::Service::from_kcall(row.kcall_id).is_some())
    });
    let declared = declared
        || (0..config.function_kcalls.count).any(|index| {
            txplane_abi::suite::stable_v1::kernel_config::function_kcall_at(
                &snapshot.encoded,
                config,
                index,
            )
            .is_some_and(|row| coin::basic::Service::from_kcall(row.kcall_id).is_some())
        });
    if !declared {
        return false;
    }
    let Some(directory) = snapshot
        .referenced_objects
        .iter()
        .find(|object| object.object_id == config.object_type_directory_ref.artifact_id)
    else {
        return false;
    };
    if directory.data.len() % ObjectTypeRuntimeEntryV1::BYTE_LEN != 0 {
        return false;
    }
    // This candidate Kernel exports the basic Core services. The complete
    // controlled type directory opts a profile into those registrations.
    [
        coin::TX_COIN_TYPE,
        coin::TREASURY_TYPE,
        coin::METADATA_TYPE,
        coin::CURRENCY_REGISTRY_TYPE,
    ]
    .iter()
    .all(|kind| {
        directory
            .data
            .chunks_exact(ObjectTypeRuntimeEntryV1::BYTE_LEN)
            .any(|bytes| {
                ObjectTypeRuntimeEntryV1::from_le_bytes(bytes)
                    .is_some_and(|row| row.object_type_id == *kind)
            })
    })
}

fn coin_object_uid(object: &LedgerObject) -> Result<Option<[u8; 32]>, ChainError> {
    use txplane_abi::suite::stable_v1::coin::{
        CURRENCY_REGISTRY_TYPE, is_basic_registry, is_retired_coin_type,
    };
    if is_retired_coin_type(object.object_type_id)
        || (object.object_type_id == CURRENCY_REGISTRY_TYPE && !is_basic_registry(&object.data))
    {
        return Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "retired Coin extension state is not supported",
        ));
    }
    if !txplane_abi::suite::stable_v1::coin::is_coin_type(object.object_type_id) {
        return Ok(None);
    }
    let uid: [u8; 32] = object
        .data
        .get(..32)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| ChainError::new(ErrorCode::InvalidEffect, "coin object has no UID"))?;
    if uid == [0; 32] {
        return Err(ChainError::new(ErrorCode::InvalidEffect, "zero coin UID"));
    }
    Ok(Some(uid))
}

/// Independent chain check: no Guest/Kernel amount change can mint value without
/// the matching supply delta. Capabilities retain their real ledger identities.
fn validate_coin_amount_transition(
    before: &BTreeMap<ObjectId, LedgerObject>,
    after: &BTreeMap<ObjectId, LedgerObject>,
    registered: bool,
) -> Result<bool, ChainError> {
    use txplane_abi::suite::stable_v1::coin::{
        CURRENCY_REGISTRY_TYPE, TREASURY_TYPE, TX_COIN_TYPE,
    };
    let totals =
        |objects: &BTreeMap<ObjectId, LedgerObject>| -> Result<(i128, i128, usize), ChainError> {
            let mut coins = 0i128;
            let mut supply = 0i128;
            let mut caps = 0usize;
            for object in objects.values() {
                if object.object_type_id == CURRENCY_REGISTRY_TYPE && object.data.len() == 178 {
                    coins += txplane_abi::suite::stable_v1::coin::native_fee_pool(&object.data)
                        .ok_or_else(|| {
                            ChainError::new(ErrorCode::InvalidEffect, "invalid native bank layout")
                        })? as i128;
                }
                if !matches!(object.object_type_id, TX_COIN_TYPE | TREASURY_TYPE) {
                    continue;
                }
                let (amount, tag) = txplane_abi::suite::stable_v1::coin::amount_record(
                    &object.data,
                )
                .ok_or_else(|| {
                    ChainError::new(
                        ErrorCode::InvalidEffect,
                        "invalid concrete coin amount layout",
                    )
                })?;
                if object.object_type_id == TX_COIN_TYPE && tag == 2 {
                    return Err(ChainError::new(
                        ErrorCode::InvalidEffect,
                        "invalid balance resource kind",
                    ));
                }
                let amount = amount as i128;
                if object.object_type_id == TX_COIN_TYPE {
                    coins += amount;
                } else {
                    supply += amount;
                    caps += 1;
                }
            }
            Ok((coins, supply, caps))
        };
    let (old_coins, old_supply, _) = totals(before)?;
    let (new_coins, new_supply, caps) = totals(after)?;
    let new_cap = after.values().any(|o| {
        o.object_type_id == TREASURY_TYPE && o.data.len() == 40 && !before.contains_key(&o.id)
    });
    validate_supply_resource_transition(before, after, registered)?;
    if caps > 1 || (registered && new_cap) {
        return Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "TX currency already registered",
        ));
    }
    if new_cap
        && !after
            .values()
            .any(|o| o.object_type_id == CURRENCY_REGISTRY_TYPE)
    {
        return Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "TX registration has no registry",
        ));
    }
    if new_coins - old_coins != new_supply - old_supply {
        return Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "TX amount does not match supply delta",
        ));
    }
    use txplane_abi::suite::stable_v1::coin::METADATA_TYPE;
    for kind in [CURRENCY_REGISTRY_TYPE, METADATA_TYPE] {
        if after
            .values()
            .filter(|object| object.object_type_id == kind)
            .count()
            > 1
        {
            return Err(ChainError::new(
                ErrorCode::InvalidEffect,
                "duplicate TX system role",
            ));
        }
    }
    for registry in before
        .values()
        .filter(|o| o.object_type_id == CURRENCY_REGISTRY_TYPE)
    {
        if !matches!(registry.data.len(), 162 | 178) {
            return Err(ChainError::new(
                ErrorCode::InvalidEffect,
                "invalid TX registry layout",
            ));
        }
        if registry.data[161] == 1 {
            let metadata_uid = &registry.data[64..96];
            let old = before.values().find(|o| {
                o.object_type_id == METADATA_TYPE && o.data.get(..32) == Some(metadata_uid)
            });
            let new = after.values().find(|o| {
                o.object_type_id == METADATA_TYPE && o.data.get(..32) == Some(metadata_uid)
            });
            if old.is_none()
                || old
                    .zip(new)
                    .is_none_or(|(old, new)| old.data != new.data || old.owner != new.owner)
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidEffect,
                    "frozen TX metadata changed",
                ));
            }
            if after
                .get(&registry.id)
                .is_none_or(|next| next.data.len() != registry.data.len() || next.data[161] != 1)
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidEffect,
                    "TX metadata freeze was reversed",
                ));
            }
        }
    }
    Ok(new_cap
        || (!registered
            && after
                .values()
                .any(|o| o.object_type_id == CURRENCY_REGISTRY_TYPE)
            && !before
                .values()
                .any(|o| o.object_type_id == CURRENCY_REGISTRY_TYPE)))
}

/// Supply conversion is irreversible; destroying the authority retains an
/// Immutable supply receipt so outstanding assets remain accounted for.
fn validate_supply_resource_transition(
    before: &BTreeMap<ObjectId, LedgerObject>,
    after: &BTreeMap<ObjectId, LedgerObject>,
    registered: bool,
) -> Result<(), ChainError> {
    use txplane_abi::suite::stable_v1::coin::{
        CURRENCY_REGISTRY_TYPE, TREASURY_TYPE, amount_record,
    };
    let invalid = || {
        ChainError::new(
            ErrorCode::InvalidEffect,
            "invalid supply resource transition",
        )
    };
    for old in before
        .values()
        .filter(|o| o.object_type_id == TREASURY_TYPE)
    {
        let (_, old_tag) = amount_record(&old.data).ok_or_else(invalid)?;
        if let Some(new) = after.get(&old.id) {
            let (_, new_tag) = amount_record(&new.data).ok_or_else(invalid)?;
            if old_tag != new_tag
                || (old_tag == 2 && (new.data != old.data || new.owner != old.owner))
            {
                return Err(invalid());
            }
        } else {
            let new = after
                .values()
                .find(|o| o.object_type_id == TREASURY_TYPE && !before.contains_key(&o.id))
                .ok_or_else(invalid)?;
            let (_, tag) = amount_record(&new.data).ok_or_else(invalid)?;
            if old_tag == 2 || tag == 0 || tag <= old_tag {
                return Err(invalid());
            }
            let old_reg = before
                .values()
                .find(|o| o.object_type_id == CURRENCY_REGISTRY_TYPE)
                .ok_or_else(invalid)?;
            let new_reg = after.get(&old_reg.id).ok_or_else(invalid)?;
            if old_reg.data.get(32..64) != old.data.get(..32)
                || new_reg.data.get(32..64) != new.data.get(..32)
            {
                return Err(invalid());
            }
        }
    }
    for new in after.values().filter(|o| {
        o.object_type_id == TREASURY_TYPE && o.data.len() == 41 && !before.contains_key(&o.id)
    }) {
        let replaced = before
            .values()
            .any(|o| o.object_type_id == TREASURY_TYPE && !after.contains_key(&o.id));
        // Registration and conversion may occur in the same transaction; the
        // service's protected registry still binds the sole supply authority.
        if !replaced
            && (registered
                || before
                    .values()
                    .any(|o| o.object_type_id == CURRENCY_REGISTRY_TYPE))
        {
            return Err(invalid());
        }
        let reg = after
            .values()
            .find(|o| o.object_type_id == CURRENCY_REGISTRY_TYPE)
            .ok_or_else(invalid)?;
        if reg.data.get(32..64) != new.data.get(..32) {
            return Err(invalid());
        }
    }
    Ok(())
}

fn validate_public_object_transition(
    before: &BTreeMap<ObjectId, LedgerObject>,
    after: &BTreeMap<ObjectId, LedgerObject>,
) -> Result<(), ChainError> {
    use txplane_abi::suite::stable_v1::coin::{DYNAMIC_FIELD_TYPE, MAX_DYNAMIC_FIELDS};
    let invalid = || {
        ChainError::new(
            ErrorCode::InvalidEffect,
            "invalid shared/immutable/dynamic field transition",
        )
    };
    for object in after.values() {
        let mut current = object;
        let mut ancestors = BTreeSet::new();
        while let OwnerIdentity::Object(parent) = current.owner {
            if !ancestors.insert(current.id) {
                return Err(invalid());
            }
            current = after.get(&parent).ok_or_else(invalid)?;
        }
    }
    for old in before.values() {
        let mut current = old;
        let mut seen = BTreeSet::new();
        while let OwnerIdentity::Object(parent) = current.owner {
            if !seen.insert(current.id) {
                return Err(invalid());
            }
            current = before.get(&parent).ok_or_else(invalid)?;
            if current.owner == OwnerIdentity::Immutable
                && after
                    .get(&old.id)
                    .is_none_or(|new| new.owner != old.owner || new.data != old.data)
            {
                return Err(invalid());
            }
        }
    }
    for old in before.values() {
        if old.owner == OwnerIdentity::Immutable
            && after
                .get(&old.id)
                .is_none_or(|new| new.owner != old.owner || new.data != old.data)
        {
            return Err(invalid());
        }
        if matches!(old.owner, OwnerIdentity::Shared(_))
            && after.get(&old.id).is_none_or(|new| new.owner != old.owner)
        {
            return Err(invalid());
        }
    }
    let mut fields = BTreeSet::new();
    let mut counts = BTreeMap::<u64, usize>::new();
    for field in after
        .values()
        .filter(|field| field.object_type_id == DYNAMIC_FIELD_TYPE)
    {
        let OwnerIdentity::Object(parent) = field.owner else {
            return Err(invalid());
        };
        let parent = after.get(&parent).ok_or_else(invalid)?;
        if field.data.len() != 104 || parent.data.get(..32) != field.data.get(32..64) {
            return Err(invalid());
        }
        if !fields.insert((parent.id, field.data[64..96].to_vec())) {
            return Err(invalid());
        }
        let count = counts.entry(parent.id).or_default();
        *count += 1;
        if *count > MAX_DYNAMIC_FIELDS {
            return Err(invalid());
        }
        if let Some(old) = before.get(&field.id) {
            if old.owner != field.owner || old.data.get(..96) != field.data.get(..96) {
                return Err(invalid());
            }
            if old.data != field.data
                && before
                    .get(&parent.id)
                    .is_some_and(|parent| parent.owner == OwnerIdentity::Immutable)
            {
                return Err(invalid());
            }
        }
    }
    for old in before.values().filter(|field| {
        field.object_type_id == DYNAMIC_FIELD_TYPE && !after.contains_key(&field.id)
    }) {
        if let OwnerIdentity::Object(parent) = old.owner {
            if before
                .get(&parent)
                .is_some_and(|parent| parent.owner == OwnerIdentity::Immutable)
            {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

fn validate_coin_uid_transition(
    before: &BTreeMap<ObjectId, LedgerObject>,
    after: &BTreeMap<ObjectId, LedgerObject>,
    transaction: Option<u64>,
) -> Result<BTreeMap<[u8; 32], ObjectId>, ChainError> {
    let mut index = BTreeMap::new();
    for (id, object) in after {
        let Some(uid) = coin_object_uid(object)? else {
            continue;
        };
        if index.insert(uid, *id).is_some() {
            return Err(ChainError::new(
                ErrorCode::InvalidEffect,
                "duplicate coin UID",
            ));
        }
        if let Some(old) = before.get(id) {
            if coin_object_uid(old)? != Some(uid) || old.object_type_id != object.object_type_id {
                return Err(ChainError::new(
                    ErrorCode::InvalidEffect,
                    "coin identity/type changed",
                ));
            }
        } else {
            let ordinal = u64::from_le_bytes(uid[24..32].try_into().unwrap());
            let Some(tx) = transaction else {
                return Err(ChainError::new(
                    ErrorCode::InvalidEffect,
                    "coin CREATE needs a frozen transaction identity",
                ));
            };
            if ordinal == 0
                || ordinal > 64
                || uid != txplane_abi::suite::stable_v1::coin::transaction_uid(tx, ordinal)
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidEffect,
                    "coin UID does not belong to this transaction",
                ));
            }
        }
    }
    Ok(index)
}

#[cfg(test)]
mod coin_identity_tests {
    #[test]
    fn immutable_parent_and_dynamic_field_identity_cannot_be_changed() {
        use txplane_abi::suite::stable_v1::coin::{DYNAMIC_FIELD_TYPE, transaction_uid};
        let mut parent = object(1, transaction_uid(1, 1));
        parent.owner = OwnerIdentity::Shared(0);
        let mut field = object(2, transaction_uid(1, 2));
        field.object_type_id = DYNAMIC_FIELD_TYPE;
        field.owner = OwnerIdentity::Object(1);
        field.data.resize(104, 0);
        field.data[32..64].copy_from_slice(&parent.data[..32]);
        let before = BTreeMap::from([(1, parent), (2, field)]);
        let mut after = before.clone();
        after.get_mut(&2).unwrap().data[96] = 7;
        assert!(validate_public_object_transition(&before, &after).is_ok());
        after.get_mut(&2).unwrap().data[64] = 1;
        assert!(validate_public_object_transition(&before, &after).is_err());
        let mut frozen = before.clone();
        frozen.get_mut(&1).unwrap().owner = OwnerIdentity::Immutable;
        let mut edited = frozen.clone();
        edited.get_mut(&2).unwrap().data[96] = 7;
        assert!(validate_public_object_transition(&frozen, &edited).is_err());
        edited = frozen.clone();
        edited.remove(&1);
        assert!(validate_public_object_transition(&frozen, &edited).is_err());
    }
    #[test]
    fn immutable_ancestors_lock_embedded_balances_and_parent_cycles_are_rejected() {
        use txplane_abi::suite::stable_v1::coin::transaction_uid;
        let mut parent = object(1, transaction_uid(1, 1));
        parent.owner = OwnerIdentity::Immutable;
        let mut child = object(2, transaction_uid(1, 2));
        child.owner = OwnerIdentity::Object(1);
        child.data.push(1);
        let before = BTreeMap::from([(1, parent), (2, child)]);
        let mut after = before.clone();
        after.get_mut(&2).unwrap().data[32] = 9;
        assert!(validate_public_object_transition(&before, &after).is_err());
        after = before.clone();
        after.remove(&2);
        assert!(validate_public_object_transition(&before, &after).is_err());
        after = before.clone();
        after.get_mut(&1).unwrap().owner = OwnerIdentity::Object(2);
        assert!(validate_public_object_transition(&BTreeMap::new(), &after).is_err());
    }
    #[test]
    fn resource_supply_conversion_is_irreversible_and_locked_receipts_are_immutable() {
        use txplane_abi::suite::stable_v1::coin::{
            CURRENCY_REGISTRY_TYPE, TREASURY_TYPE, transaction_uid,
        };
        let mut cap = object(1, transaction_uid(1, 1));
        cap.object_type_id = TREASURY_TYPE;
        cap.data[32..40].copy_from_slice(&10u64.to_le_bytes());
        let mut registry = object(2, transaction_uid(1, 2));
        registry.object_type_id = CURRENCY_REGISTRY_TYPE;
        registry.data.resize(162, 0);
        registry.data[32..64].copy_from_slice(&cap.data[..32]);
        let cash = object(3, transaction_uid(1, 3));
        let before = BTreeMap::from([(1, cap.clone()), (2, registry.clone()), (3, cash)]);
        let mut supply = cap.clone();
        supply.id = 4;
        supply.data[..32].copy_from_slice(&transaction_uid(2, 1));
        supply.data.push(1);
        registry.data[32..64].copy_from_slice(&supply.data[..32]);
        let mut after = before.clone();
        after.remove(&1);
        after.insert(2, registry);
        after.insert(4, supply);
        assert!(validate_coin_amount_transition(&before, &after, true).is_ok());
        let mut forged = after.clone();
        forged.get_mut(&4).unwrap().data.pop();
        assert!(validate_coin_amount_transition(&after, &forged, true).is_err());
        let mut locked = after.clone();
        let mut receipt = locked.remove(&4).unwrap();
        receipt.id = 5;
        receipt.data[..32].copy_from_slice(&transaction_uid(3, 1));
        receipt.data[40] = 2;
        locked.get_mut(&2).unwrap().data[32..64].copy_from_slice(&receipt.data[..32]);
        locked.insert(5, receipt);
        assert!(validate_coin_amount_transition(&after, &locked, true).is_ok());
        let mut edited = locked.clone();
        edited.get_mut(&5).unwrap().owner = OwnerIdentity::Account(99);
        assert!(validate_coin_amount_transition(&locked, &edited, true).is_err());
    }
    use super::*;
    use txplane_abi::suite::stable_v1::coin::{TX_COIN_TYPE, transaction_uid};
    fn object(id: u64, uid: [u8; 32]) -> LedgerObject {
        let mut data = uid.to_vec();
        data.extend_from_slice(&10u64.to_le_bytes());
        LedgerObject {
            id,
            version: 0,
            owner: OwnerIdentity::Account(42),
            object_type_id: TX_COIN_TYPE,
            data,
        }
    }

    #[test]
    fn independent_amount_check_rejects_unfunded_creation_and_accepts_matching_supply() {
        use txplane_abi::suite::stable_v1::coin::{CURRENCY_REGISTRY_TYPE, TREASURY_TYPE};
        let before = BTreeMap::new();
        let cash = object(1, transaction_uid(2, 1));
        let mut after = BTreeMap::from([(1, cash)]);
        assert!(validate_coin_amount_transition(&before, &after, false).is_err());
        let mut cap = object(2, transaction_uid(2, 2));
        cap.object_type_id = TREASURY_TYPE;
        after.insert(2, cap);
        assert!(validate_coin_amount_transition(&before, &after, false).is_err());
        let mut registry = object(3, transaction_uid(2, 3));
        registry.object_type_id = CURRENCY_REGISTRY_TYPE;
        registry.data.resize(162, 0);
        after.insert(3, registry);
        assert!(validate_coin_amount_transition(&before, &after, false).unwrap());
        assert!(validate_coin_amount_transition(&before, &after, true).is_err());
        let mut updated = after.clone();
        updated.get_mut(&1).unwrap().data[32..40].copy_from_slice(&11u64.to_le_bytes());
        assert!(validate_coin_amount_transition(&after, &updated, true).is_err());
        updated.get_mut(&2).unwrap().data[32..40].copy_from_slice(&11u64.to_le_bytes());
        assert!(validate_coin_amount_transition(&after, &updated, true).is_ok());
    }
    #[test]
    fn frozen_metadata_is_checked_independently_and_cannot_be_unfrozen() {
        use txplane_abi::suite::stable_v1::coin::{CURRENCY_REGISTRY_TYPE, METADATA_TYPE};
        let uid = transaction_uid(0, 1);
        let mut metadata = object(1, uid);
        metadata.object_type_id = METADATA_TYPE;
        let mut registry = object(2, transaction_uid(0, 2));
        registry.object_type_id = CURRENCY_REGISTRY_TYPE;
        registry.data.resize(162, 0);
        registry.data[64..96].copy_from_slice(&uid);
        registry.data[161] = 1;
        let before = BTreeMap::from([(1, metadata), (2, registry)]);
        let mut after = before.clone();
        assert!(validate_coin_amount_transition(&before, &after, false).is_ok());
        after.get_mut(&1).unwrap().data[32] = 9;
        assert!(validate_coin_amount_transition(&before, &after, false).is_err());
        after = before.clone();
        after.get_mut(&2).unwrap().data[161] = 0;
        assert!(validate_coin_amount_transition(&before, &after, false).is_err());
    }
    #[test]
    fn genesis_uid_mapping_is_restored_with_the_ledger_snapshot() {
        let mut ledger = MemoryLedger::default();
        let uid = transaction_uid(0, 1);
        ledger.put_genesis_object(object(7, uid)).unwrap();
        let snapshot = ledger.snapshot();
        assert_eq!(ledger.coin_object_by_uid(&uid).unwrap().id, 7);
        assert!(ledger.put_genesis_object(object(8, uid)).is_err());
        ledger.restore(&snapshot);
        assert_eq!(ledger.coin_object_by_uid(&uid).unwrap().id, 7);
    }
    #[test]
    fn forged_duplicate_and_mutated_uids_are_rejected_before_publish() {
        let before = BTreeMap::from([(7, object(7, transaction_uid(1, 1)))]);
        let mut after = before.clone();
        after.insert(8, object(8, transaction_uid(2, 1)));
        assert_eq!(
            validate_coin_uid_transition(&before, &after, Some(2))
                .unwrap()
                .len(),
            2
        );
        assert!(validate_coin_uid_transition(&before, &after, Some(3)).is_err());
        after.insert(8, object(8, transaction_uid(1, 1)));
        assert!(validate_coin_uid_transition(&before, &after, Some(2)).is_err());
        after = before.clone();
        after.get_mut(&7).unwrap().data[..32].copy_from_slice(&transaction_uid(2, 1));
        assert!(validate_coin_uid_transition(&before, &after, Some(2)).is_err());
        assert_eq!(before[&7].data[..32], transaction_uid(1, 1));
    }
}

fn reject_deleted_object_recipient(
    recipient: &OwnerIdentity,
    deleted_object_ids: &BTreeSet<ObjectId>,
) -> Result<(), ChainError> {
    if let OwnerIdentity::Object(object_id) = recipient
        && deleted_object_ids.contains(object_id)
    {
        return Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "ownership recipient is deleted by the same transaction",
        ));
    }
    Ok(())
}

fn remove_object_bindings(
    bindings: &mut BTreeMap<(ArtifactId, u32), ObjectId>,
    object_id: ObjectId,
) {
    bindings.retain(|_, bound| *bound != object_id);
}

fn rebind_object(
    bindings: &mut BTreeMap<(ArtifactId, u32), ObjectId>,
    slots: &BTreeMap<ArtifactId, BTreeMap<u32, BoundStateSlot>>,
    contract_domains: &BTreeMap<ArtifactId, DomainBindingId>,
    object_id: ObjectId,
    object_type_id: u32,
    owner: &OwnerIdentity,
    bound_state_key: u32,
) -> Result<(), ChainError> {
    if bound_state_key == 0 {
        remove_object_bindings(bindings, object_id);
        return Ok(());
    }
    let OwnerIdentity::Contract(contract) = owner else {
        return Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "only a contract owner can name a bound-state key",
        ));
    };
    let slot = slots
        .get(contract)
        .and_then(|contract_slots| contract_slots.get(&bound_state_key))
        .ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidEffect,
                "ownership material names an undeclared bound-state key",
            )
        })?;
    if slot.object_type_id != object_type_id {
        return Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "object type does not match the recipient bound-state slot",
        ));
    }
    if bindings
        .get(&(
            *contract_domains.get(contract).ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidEffect,
                    "recipient contract has no domain binding",
                )
            })?,
            bound_state_key,
        ))
        .is_some_and(|existing| *existing != object_id)
    {
        return Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "recipient bound-state key is already occupied",
        ));
    }
    remove_object_bindings(bindings, object_id);
    bindings.insert((contract_domains[contract], bound_state_key), object_id);
    Ok(())
}

fn validate_transfer(
    object_type: &ObjectType,
    owner: &OwnerIdentity,
    objects: &BTreeMap<ObjectId, LedgerObject>,
    created_types: &BTreeMap<ObjectId, u32>,
    profile: Option<&ExecutionProfile>,
) -> Result<(), ChainError> {
    let transfer = &object_type.transfer_policy;
    if !transfer.transferable {
        return Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "object type is not transferable",
        ));
    }
    let kind = owner.kind();
    if transfer
        .allowed_recipient_kinds
        .binary_search(&kind)
        .is_err()
    {
        return Err(ChainError::new(
            ErrorCode::InvalidEffect,
            "object type does not allow this recipient kind",
        ));
    }
    if let OwnerIdentity::Object(recipient) = owner {
        let recipient_type = objects
            .get(recipient)
            .map(|object| object.object_type_id)
            .or_else(|| created_types.get(recipient).copied())
            .ok_or_else(|| {
                ChainError::new(ErrorCode::InvalidEffect, "recipient object does not exist")
            })?;
        if transfer
            .allowed_recipient_object_types
            .binary_search(&recipient_type)
            .is_err()
        {
            return Err(ChainError::new(
                ErrorCode::InvalidEffect,
                "recipient object type is not allowed",
            ));
        }
    }
    if let Some(policy_id) = transfer.policy_id {
        let admitted = profile.is_some_and(|profile| {
            profile
                .policy_set
                .binary_search_by_key(&policy_id, |entry| entry.policy_id)
                .is_ok()
        });
        if !admitted {
            return Err(ChainError::new(
                ErrorCode::InvalidEffect,
                "required transfer policy is not admitted by the execution profile",
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn validate_execution_target(profile: &ExecutionProfile) -> Result<(), ChainError> {
    if profile.target.vm_abi_version != 1 {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "current execution targets require VM ABI version 1",
        ));
    }
    if matches!(
        profile.target.vm_kind,
        VmKind::Riscv32Vm
            | VmKind::Riscv32VmPool
            | VmKind::Riscv32VmPrelink
            | VmKind::Riscv32VmPrelinkMiniKernel
    ) {
        return Err(ChainError::new(
            ErrorCode::VmBackendUnavailable,
            "pre-TxPlane RV32 execution profiles are retired; use VmKind::TxPlaneRv32",
        ));
    }
    let valid_authority = matches!(
        (profile.target.vm_kind, profile.target.effect_authority),
        (VmKind::FakeTest, EffectAuthority::FakeTest)
            | (VmKind::TxPlaneRv32, EffectAuthority::TxPlaneGuestSealed)
    );
    if !valid_authority {
        return Err(ChainError::new(
            ErrorCode::InvalidTransaction,
            "effect authority does not match VM kind",
        ));
    }
    match profile.target.vm_kind {
        VmKind::TxPlaneRv32 if profile.kernel_artifact_id.is_none() => Err(ChainError::new(
            ErrorCode::InvalidTransaction,
            "TxPlane RV32 profile requires a kernel artifact",
        )),
        _ => Ok(()),
    }
}

fn validate_kcall_bindings(profile: &ExecutionProfile) -> Result<(), ChainError> {
    if profile
        .kcall_bindings
        .windows(2)
        .any(|pair| pair[0].kcall_id >= pair[1].kcall_id)
    {
        return Err(ChainError::new(
            ErrorCode::InvalidTransaction,
            "kcall bindings must be strictly sorted by KCallID",
        ));
    }
    for binding in &profile.kcall_bindings {
        if !profile
            .service_artifact_ids
            .binary_search(&binding.handler_artifact_id)
            .is_ok()
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "kcall binding references a service artifact outside the profile",
            ));
        }
        if binding.abi_version == 0 {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "kcall binding ABI version must be non-zero",
            ));
        }
        if binding
            .security_module_ids
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "kcall binding security modules must be strictly sorted",
            ));
        }
        for security_id in &binding.security_module_ids {
            if profile
                .security_module_ids
                .binary_search(security_id)
                .is_err()
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "kcall binding references a security module outside the profile",
                ));
            }
        }
        if !binding.cost_key.is_empty() && !profile.cost_schedule.contains_key(&binding.cost_key) {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "kcall binding references an unknown cost schedule key",
            ));
        }
    }
    Ok(())
}

fn validate_system_hook_bindings(profile: &ExecutionProfile) -> Result<(), ChainError> {
    for binding in &profile.system_hook_bindings {
        if binding.abi_version == 0 {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "system hook binding ABI must be non-zero",
            ));
        }
        if profile
            .security_module_ids
            .binary_search(&binding.security_artifact_id)
            .is_err()
        {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "system hook binding references a security module outside the profile",
            ));
        }
    }
    Ok(())
}

fn validate_module_metadata(artifact: &Artifact, role: &str) -> Result<(), ChainError> {
    if let Some(abi) = artifact.metadata.get("kernel_module_abi")
        && abi != "1"
    {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            format!("{role} artifact declares unsupported Kernel Module ABI {abi}"),
        ));
    }
    if let Some(exports) = artifact.metadata.get("exports")
        && exports.trim().is_empty()
    {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            format!("{role} artifact declares an empty export set"),
        ));
    }
    Ok(())
}

fn insert_sorted_unique<T: Ord + Copy>(values: &mut Vec<T>, value: T) -> Result<(), ChainError> {
    match values.binary_search(&value) {
        Ok(_) => Err(ChainError::new(
            ErrorCode::ArtifactConflict,
            "profile list already contains this item",
        )),
        Err(index) => {
            values.insert(index, value);
            Ok(())
        }
    }
}

fn require_artifact_format(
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

fn validate_sorted_unique<T: Ord>(values: &[T], name: &str) -> Result<(), ChainError> {
    if values.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(ChainError::new(
            ErrorCode::InvalidTransaction,
            format!("{name} must be strictly sorted"),
        ));
    }
    Ok(())
}

impl std::ops::Deref for MemoryLedger {
    type Target = FrozenCatalog;
    fn deref(&self) -> &FrozenCatalog {
        &self.catalog
    }
}
impl std::ops::DerefMut for MemoryLedger {
    fn deref_mut(&mut self) -> &mut FrozenCatalog {
        std::sync::Arc::make_mut(&mut self.catalog)
    }
}

impl std::ops::Deref for LedgerSnapshot {
    type Target = FrozenCatalog;
    fn deref(&self) -> &FrozenCatalog {
        &self.catalog
    }
}
impl std::ops::DerefMut for LedgerSnapshot {
    fn deref_mut(&mut self) -> &mut FrozenCatalog {
        std::sync::Arc::make_mut(&mut self.catalog)
    }
}

#[cfg(test)]
mod kernel_static_validation_tests {
    use super::*;

    #[test]
    fn kernel_configuration_identity_is_required_before_admission_and_reuse() {
        let note = txplane_abi::configuration::EXECUTION_CONFIG_NOTE;
        let mut wrong = note.to_vec();
        *wrong.last_mut().unwrap() ^= 1;
        for bytes in [
            vec![1, 2, 3],
            wrong,
            [note.as_slice(), note.as_slice()].concat(),
        ] {
            let artifact = crate::runtime_bootstrap::kernel_release_artifact(900, &bytes).unwrap();
            assert!(!artifact.content.kernel_execution_config_matches());
            let mut ledger = MemoryLedger::new();
            assert!(
                ledger
                    .register_artifact(artifact)
                    .unwrap_err()
                    .to_string()
                    .contains("configuration identity")
            );
        }
        let elf = crate::runtime_bootstrap::configuration_identity_test_elf();
        let mut overlay = elf.clone();
        overlay[128..].fill(0);
        overlay.extend_from_slice(&note);
        let mut writable = elf.clone();
        writable[76..80].copy_from_slice(&6u32.to_le_bytes());
        for payload in [note.to_vec(), overlay, writable] {
            let artifact = crate::runtime_bootstrap::kernel_release_artifact(900, &payload).unwrap();
            assert!(!artifact.content.kernel_execution_config_matches());
            let mut ledger = MemoryLedger::new();
            assert!(ledger.register_artifact(artifact.clone()).is_err());
            // Even a preexisting catalog entry cannot pass governance/reference lookup.
            ledger.artifacts.insert(900, artifact);
            assert!(
                ledger
                    .suite4_kernel_release(KernelReleaseRefV1::new(900, 1))
                    .is_err()
            );
        }
        let mut valid = crate::runtime_bootstrap::kernel_release_artifact(900, &elf).unwrap();
        assert!(valid.content.kernel_execution_config_matches());
        let copy = valid.content.clone();
        valid.content[96] ^= 1;
        assert!(!valid.content.kernel_execution_config_matches());
        assert!(copy.kernel_execution_config_matches());
    }

    #[test]
    fn admitted_kernel_rejects_same_id_replacement_and_malformed_raw_inputs() {
        let good = crate::runtime_bootstrap::kernel_release_artifact(
            900,
            &crate::runtime_bootstrap::configuration_identity_test_elf(),
        )
        .unwrap();
        let reference = KernelReleaseRefV1::new(good.id, 1);
        let mut ledger = MemoryLedger::new();
        ledger.register_artifact(good.clone()).unwrap();
        for _ in 0..20 {
            ledger.suite4_kernel_release(reference).unwrap();
        }
        // Same ID and length, recomputed outer digest: static validation alone
        // must not authorize replacing an existing immutable ledger artifact.
        let mut changed = good.content.to_vec();
        changed[96] ^= 1;
        let replacement = Artifact::new(good.id, good.kind, good.format, changed);
        assert!(ledger.register_artifact(replacement).is_err());
        assert_eq!(ledger.suite4_kernel_release(reference).unwrap().0, &good);
        let mut malformed = Vec::new();
        for (offset, value) in [(28, 92u32), (32, u32::MAX), (40, 0u32)] {
            let mut bytes = good.content.to_vec();
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            malformed.push(bytes);
        }
        let mut padding = good.content.to_vec();
        *padding.last_mut().unwrap() = 1;
        malformed.push(padding);
        let mut truncated = good.content.to_vec();
        truncated.pop();
        malformed.push(truncated);
        for bytes in malformed {
            let mut fresh = MemoryLedger::new();
            assert!(
                fresh
                    .register_artifact(Artifact::new(good.id, good.kind, good.format, bytes))
                    .is_err()
            );
            assert!(fresh.artifact(good.id).is_err());
        }
    }

    #[test]
    #[cfg(feature = "workload-measurement")]
    fn admitted_kernel_reads_do_not_repeat_full_validation_or_padding_scans() {
        use txplane_abi::support::host_cost::Session;
        let kernel = crate::runtime_bootstrap::kernel_release_artifact(
            901,
            &crate::runtime_bootstrap::configuration_identity_test_elf(),
        )
        .unwrap();
        let reference = KernelReleaseRefV1::new(kernel.id, 1);
        let mut ledger = MemoryLedger::new();
        let session = Session::start();
        ledger.register_artifact(kernel).unwrap();
        assert_eq!(session.finish()["validate.kernel_release_input_bytes"].0, 1);
        let session = Session::start();
        for _ in 0..100 {
            ledger.suite4_kernel_release(reference).unwrap();
        }
        let rows = session.finish();
        assert!(!rows.contains_key("validate.kernel_release_input_bytes"));
        assert!(!rows.contains_key("scan.kernel_txar_padding_pass"));
    }
}

#[cfg(test)]
mod builtin_config_codec_tests {
    use super::*;
    fn empty() -> KernelArtifactConfig {
        KernelArtifactConfig {
            object_id: 1,
            version: 1,
            governance_capability: GovernanceCapability { id: 2 },
            governance_contract_id: None,
            base_kernel_release: KernelReleaseRefV1::new(3, 1),
            cost_schedule: ArtifactRefV1::new(4, 1),
            resource_limits: ArtifactRefV1::new(5, 1),
            object_type_directory: ArtifactRefV1::new(6, 1),
            trace_level: 1,
            core_services: vec![],
            policy_modules: vec![],
            function_modules: vec![],
            security_modules: vec![],
            security_builtins: vec![],
            function_kcalls: vec![],
            kcall_security: vec![],
            system_hooks: vec![],
            error_codes: vec![],
            scheduled_updates: vec![],
        }
    }
    fn update() -> BuiltinSecurityRegistration {
        BuiltinSecurityRegistration {
            module_id: 91,
            contract_selectable: true,
            configs: vec![vec![1, 0, 0, 0, 2, 0, 0, 0]],
            kcall_security_bindings: vec![],
            system_hook_bindings: vec![],
            error_codes: vec![ActivatedErrorCodeV1 {
                error_code: 77,
                error_class: 1,
                message_ref: 0,
            }],
        }
    }
    #[test]
    fn clean_v2_and_versioned_builtin_roundtrip() {
        let mut config = empty();
        let clean = encode_suite4_kernel_config(&config).unwrap();
        assert_eq!(&clean[..4], b"KDC2");
        assert_eq!(
            decode_suite4_kernel_config(&clean, &config).unwrap(),
            config
        );
        config
            .security_builtins
            .push(BuiltinSecurityActivation {
                activate_at_height: 9,
                schedule_seq: 0,
                update: update(),
            });
        let bytes = encode_suite4_kernel_config(&config).unwrap();
        assert_eq!(&bytes[..4], b"KDC4");
        assert_eq!(bytes.len(), clean.len());
        assert_eq!(
            decode_suite4_kernel_config(&bytes, &config).unwrap(),
            config
        );
        let header = KernelDomainConfigV2::decode_and_validate(&bytes).unwrap();
        assert_eq!(header.security_builtins(&bytes, 8).unwrap().count(), 0);
        assert_eq!(header.security_builtins(&bytes, 9).unwrap().count(), 1);
        assert!(config.security_modules.is_empty());
    }
    #[test]
    fn mixed_schedule_roundtrip_preserves_append_order_and_height_filter() {
        use txplane_abi::suite::stable_v1::kernel_config::SecurityConfigUpdateV4;
        // Two legacy batches surround the builtin at exactly the same height.
        // Real module activation batches share the persisted sequence with builtins.
        let mut config = empty();
        for index in 0..2u32 {
            let mut update = ScheduledConfigUpdateV1::with_height(20);
            update.security_first = index;
            update.security_count = 1;
            config
                .security_modules
                .push(SecurityModuleActivationV1::new(
                    ModuleRefV1::new(100 + u64::from(index), 1),
                    true,
                ));
            config.scheduled_updates.push(update);
        }
        config
            .security_builtins
            .push(BuiltinSecurityActivation {
                activate_at_height: 20,
                schedule_seq: 1,
                update: update(),
            });
        for builtin_seq in [0, 1, 2] {
            config.security_builtins[0].schedule_seq = builtin_seq;
            let bytes = encode_suite4_kernel_config(&config).unwrap();
            assert_eq!(
                decode_suite4_kernel_config(&bytes, &config).unwrap(),
                config
            );
            let header = KernelDomainConfigV2::decode_and_validate(&bytes).unwrap();
            let order: Vec<_> = header
                .ordered_security_updates(&bytes, 20)
                .unwrap()
                .map(|u| match u {
                    SecurityConfigUpdateV4::Builtin(_) => 9,
                    SecurityConfigUpdateV4::Scheduled { index, .. } => index,
                })
                .collect();
            let mut expected = vec![0, 1];
            expected.insert(builtin_seq as usize, 9);
            assert_eq!(order, expected);
        }
        // Earlier activation can be appended later: filters preserve sequence.
        config.security_builtins[0].schedule_seq = 1;
        config.security_builtins[0].activate_at_height = 15;
        config.scheduled_updates[1].activate_at_height = 15;
        let bytes = encode_suite4_kernel_config(&config).unwrap();
        let header = KernelDomainConfigV2::decode_and_validate(&bytes).unwrap();
        for (height, expected) in [(16, vec![9, 1]), (21, vec![0, 9, 1])] {
            let order: Vec<_> = header
                .ordered_security_updates(&bytes, height)
                .unwrap()
                .map(|u| match u {
                    SecurityConfigUpdateV4::Builtin(_) => 9,
                    SecurityConfigUpdateV4::Scheduled { index, .. } => index,
                })
                .collect();
            assert_eq!(order, expected);
        }
        config.security_builtins[0].schedule_seq = 3;
        assert!(encode_suite4_kernel_config(&config).is_err());
        config.security_builtins.clear();
        let bytes = encode_suite4_kernel_config(&config).unwrap();
        assert_eq!(&bytes[..4], b"KDC2");
        assert_eq!(
            decode_suite4_kernel_config(&bytes, &config).unwrap(),
            config
        );
    }
    #[test]
    fn duplicate_provider_and_oversized_extension_rejected() {
        let mut config = empty();
        let row = BuiltinSecurityActivation {
            activate_at_height: 9,
            schedule_seq: 0,
            update: update(),
        };
        config.security_builtins = vec![row.clone(), row];
        assert!(encode_suite4_kernel_config(&config).is_err());
        config.security_builtins.truncate(1);
        config.security_builtins[0].update.configs = vec![vec![0; 8192]];
        assert!(encode_suite4_kernel_config(&config).is_err());
    }
}
