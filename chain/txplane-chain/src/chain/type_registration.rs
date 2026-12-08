//! Bind member-local object types once, while publishing a BPA.
//!
//! Existing numeric object-directory entries describe admitted layout/capacity
//! templates. A BPA declaration never acquires that template's identity: it gets
//! a fresh TypeID owned by its immutable code object. Runtime records use only
//! that compact TypeID; names/origin proofs stay in the deployment catalogue.

use std::collections::{BTreeMap, BTreeSet};

use super::ledger::MemoryLedger;
use crate::{
    abi::ArtifactId,
    bpa::VerifiedBpaPackage,
    error::{ChainError, ErrorCode},
};
use txplane_abi::suite::stable_v1::{
    domain_table::is_user_creatable_type, execution_profile::ObjectTypeRuntimeEntryV1,
};

fn invalid(message: impl Into<String>) -> ChainError {
    ChainError::new(ErrorCode::InvalidManifest, message)
}

// These two pre-existing chain configuration types are not USER definitions.
// They are installed by trusted genesis, just like the Kernel Coin namespace.
// Keep this a closed list: an arbitrary registered layout is not a global type.
fn is_chain_type(id: u32) -> bool {
    matches!(
        id,
        super::ledger::KERNEL_CONFIG_OBJECT_TYPE_ID | 0xffff_ff09
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::ObjectType;

    fn ledger() -> MemoryLedger {
        let mut ledger = MemoryLedger::new();
        ledger
            .register_object_type(ObjectType {
                id: 7,
                layout_ref: 9,
                max_logical_length: 4096,
                transfer_policy: Default::default(),
            })
            .unwrap();
        ledger
    }

    #[test]
    fn same_local_id_belongs_to_distinct_immutable_code_objects() {
        let mut ledger = ledger();
        let a = ledger.register_genesis_type_definition(100, 7).unwrap();
        let b = ledger.register_genesis_type_definition(101, 7).unwrap();
        assert_eq!((a, b), (0x8000_0000, 0x8000_0001));
        assert_ne!(a, 7);
        assert_eq!(ledger.declared_object_type(100, 7), Some(a));
        assert_eq!(ledger.declared_object_type(101, 7), Some(b));
        assert_eq!(ledger.object_type_definers[&a], 100);
        assert_eq!(
            ledger.object_types[&a].layout_ref,
            ledger.object_types[&b].layout_ref
        );
        let before = ledger.snapshot();
        assert_eq!(ledger.register_genesis_type_definition(100, 7).unwrap(), a);
        assert!(before.rollback_state_eq(&ledger.snapshot()));
    }

    #[test]
    fn declarations_cannot_claim_kernel_ids_or_redeclare_an_existing_global_id() {
        let mut ledger = ledger();
        let a = ledger.register_genesis_type_definition(100, 7).unwrap();
        let before = ledger.snapshot();
        assert!(ledger.register_genesis_type_definition(101, a).is_err());
        assert!(
            ledger
                .register_genesis_type_definition(
                    101,
                    txplane_abi::suite::stable_v1::coin::TX_COIN_TYPE
                )
                .is_err()
        );
        assert!(ledger.register_genesis_type_definition(101, 8).is_err());
        assert!(before.rollback_state_eq(&ledger.snapshot()));
    }

    #[test]
    fn rollback_restores_both_namespace_and_allocator() {
        let mut ledger = ledger();
        let before = ledger.snapshot();
        let a = ledger.register_genesis_type_definition(100, 7).unwrap();
        ledger.restore(&before);
        assert_eq!(ledger.declared_object_type(100, 7), None);
        assert!(!ledger.object_types.contains_key(&a));
        assert_eq!(ledger.register_genesis_type_definition(101, 7).unwrap(), a);
    }

    fn fixture_package() -> (VerifiedBpaPackage, BTreeMap<String, ArtifactId>) {
        let base = crate::bpa::VerifiedBpaModule {
            unit_index: 0,
            name: "base".into(),
            content_hash: [0; 32],
            abi: vec![],
            layout: vec![],
            elf: crate::bpa::tests::type_cell_elf(99),
            entry_offsets: BTreeMap::new(),
            runtime_data_offset: 0,
            group_exports: vec![],
            contract_manifest: txplane_artifact::ContractManifestV1 {
                entries: vec![txplane_artifact::EntryV1 {
                    name: "entry".into(),
                    entry_id: 0,
                    rva_symbol: "unused".into(),
                    parameters: vec![],
                    returns: vec![],
                    object_slots: vec![],
                    visibility: Default::default(),
                    caller_contracts: vec![],
                    security_bindings: vec![],
                }],
                ..Default::default()
            },
        };
        let mut package = VerifiedBpaPackage {
            format_version: 1,
            hash: [0; 32],
            dependencies: vec![],
            modules: vec![],
        };
        package.modules = ["A", "B", "consumer"]
            .into_iter()
            .enumerate()
            .map(|(i, name)| {
                let mut member = base.clone();
                member.name = name.into();
                member.unit_index = i as u32;
                member.contract_manifest.member = name.into();
                member.contract_manifest.domain_id = i as u32 + 1;
                member.contract_manifest.creatable_object_types =
                    if i < 2 { vec![7] } else { vec![] };
                member.contract_manifest.call_imports.clear();
                member.contract_manifest.object_type_imports.clear();
                member
            })
            .collect();
        let artifacts = [
            ("A".into(), 100),
            ("B".into(), 101),
            ("consumer".into(), 102),
        ]
        .into_iter()
        .collect();
        (package, artifacts)
    }

    fn slot(id: u32) -> txplane_artifact::ObjectSlotV1 {
        txplane_artifact::ObjectSlotV1 {
            position: 0,
            direction: txplane_artifact::ObjectDirectionV1::Input,
            policy_id: 1,
            source: txplane_artifact::ObjectSourceV1::SenderProvided,
            bound_state_key: 0,
            object_type_id: id,
            layout_ref: 9,
        }
    }

    #[test]
    fn imported_identity_never_becomes_a_definition_or_write_qualification() {
        let mut ledger = ledger();
        let (mut package, artifacts) = fixture_package();
        package.modules[2].contract_manifest.object_type_imports = vec![
            txplane_artifact::ObjectTypeImportV1 {
                local_type_id: 7,
                defining_contract: "self::A".into(),
                defining_type_id: 7,
            },
            txplane_artifact::ObjectTypeImportV1 {
                local_type_id: 8,
                defining_contract: "self::B".into(),
                defining_type_id: 7,
            },
        ];
        package.modules[2].contract_manifest.entries[0].object_slots = vec![slot(7), slot(8)];
        ledger
            .bind_package_type_identities(&mut package, &artifacts)
            .unwrap();
        let a = ledger.declared_object_type(100, 7).unwrap();
        let b = ledger.declared_object_type(101, 7).unwrap();
        assert_ne!(a, b);
        let consumer = &package.modules[2].contract_manifest;
        assert_eq!(
            consumer.entries[0]
                .object_slots
                .iter()
                .map(|s| s.object_type_id)
                .collect::<Vec<_>>(),
            vec![a, b]
        );
        assert!(consumer.creatable_object_types.is_empty());
        assert_eq!(ledger.declared_object_type(102, 7), None);
    }

    #[test]
    fn ambiguous_unqualified_reference_is_rejected_and_metadata_only_definitions_work() {
        let mut ledger = ledger();
        let (mut package, artifacts) = fixture_package();
        package.modules[2].contract_manifest.entries[0].object_slots = vec![slot(7)];
        assert!(
            ledger
                .bind_package_type_identities(&mut package, &artifacts)
                .unwrap_err()
                .message
                .contains("ambiguous")
        );
        // An unused type declaration does not require an ELF binding cell.
        let (mut package, artifacts) = fixture_package();
        ledger
            .bind_package_type_identities(&mut package, &artifacts)
            .unwrap();
        assert_ne!(
            package.modules[0].contract_manifest.creatable_object_types,
            package.modules[1].contract_manifest.creatable_object_types
        );
    }
}

impl MemoryLedger {
    /// Trusted genesis setup only. Transaction deployments call the same binder
    /// on a private candidate ledger; an uploaded BPA cannot choose its TypeID.
    /// This permits fixtures to seed typed objects before their code is published.
    pub fn register_genesis_type_definition(
        &mut self,
        code: ArtifactId,
        local: u32,
    ) -> Result<u32, ChainError> {
        if code == 0 || !is_user_creatable_type(local) || is_chain_type(local) {
            return Err(invalid("invalid local USER type declaration"));
        }
        if let Some(&id) = self.declared_object_types.get(&(code, local)) {
            return Ok(id);
        }
        if self.artifacts.contains_key(&code) {
            return Err(invalid(
                "cannot add a type to an already published code object",
            ));
        }
        if self.object_type_definers.contains_key(&local) {
            return Err(invalid(
                "a deployed type is a reference, not a layout template",
            ));
        }
        let mut definition = self.object_types.get(&local).cloned().ok_or_else(|| {
            invalid(format!(
                "local type {local} has no admitted layout template"
            ))
        })?;
        let mut id = self.next_declared_object_type.max(0x8000_0000);
        while self.object_types.contains_key(&id) || !is_user_creatable_type(id) {
            id = id
                .checked_add(1)
                .ok_or_else(|| invalid("object type identity space exhausted"))?;
        }
        let next = id
            .checked_add(1)
            .ok_or_else(|| invalid("object type identity space exhausted"))?;
        definition.id = id;
        self.object_types.insert(id, definition);
        self.declared_object_types.insert((code, local), id);
        self.object_type_definers.insert(id, code);
        self.next_declared_object_type = next;
        Ok(id)
    }

    /// Immutable lookup for clients/test setup, not an authorization operation.
    pub fn declared_object_type(&self, code: ArtifactId, local: u32) -> Option<u32> {
        self.declared_object_types.get(&(code, local)).copied()
    }

    /// Called inside the deployment rollback boundary. No partially bound image,
    /// allocator, type directory or profile is published if any member fails.
    pub(super) fn bind_bpa_object_types(
        &mut self,
        package: &mut VerifiedBpaPackage,
        artifacts: &BTreeMap<String, ArtifactId>,
    ) -> Result<(), ChainError> {
        let declarations = self.bind_package_type_identities(package, artifacts)?;
        self.install_declared_type_rules(&declarations)
    }

    fn bind_package_type_identities(
        &mut self,
        package: &mut VerifiedBpaPackage,
        artifacts: &BTreeMap<String, ArtifactId>,
    ) -> Result<Vec<(u32, u32)>, ChainError> {
        let mut package_types = BTreeMap::<u32, Vec<u32>>::new();
        let mut declarations = Vec::new();
        // Allocate all definitions before resolving references (forward references
        // and mutually calling members therefore do not depend on traversal order).
        for member in &package.modules {
            let code = artifacts[&member.name];
            let mut seen = BTreeSet::new();
            for &local in &member.contract_manifest.creatable_object_types {
                if !seen.insert(local) {
                    return Err(invalid("duplicate local type declaration"));
                }
                let id = self.register_genesis_type_definition(code, local)?;
                package_types.entry(local).or_default().push(id);
                declarations.push((local, id));
            }
        }
        for member in &mut package.modules {
            let code = artifacts[&member.name];
            let metadata = &mut member.contract_manifest;
            let mut bindings = BTreeMap::new();
            for &local in &metadata.creatable_object_types {
                bindings.insert(local, self.declared_object_types[&(code, local)]);
            }
            for import in &metadata.object_type_imports {
                if !is_user_creatable_type(import.local_type_id)
                    || is_chain_type(import.local_type_id)
                {
                    return Err(invalid("invalid local type import alias"));
                }
                let definer = if let Some(name) = import.defining_contract.strip_prefix("self::") {
                    *artifacts
                        .get(name)
                        .ok_or_else(|| invalid("type import member not found"))?
                } else {
                    let id = import.defining_contract.parse::<u64>().map_err(|_| {
                        invalid("type import requires self::<member> or a deployed ArtifactID")
                    })?;
                    let deployed = self
                        .package_members
                        .get(&id)
                        .ok_or_else(|| invalid("type import code object has not been deployed"))?;
                    if package
                        .dependencies
                        .binary_search(&deployed.package_id)
                        .is_err()
                    {
                        return Err(invalid(
                            "type import package is not an admitted BPA dependency",
                        ));
                    }
                    id
                };
                let id = self
                    .declared_object_type(definer, import.defining_type_id)
                    .ok_or_else(|| invalid("type import does not name a registered definition"))?;
                if bindings.insert(import.local_type_id, id).is_some() {
                    return Err(invalid("type import overlaps a local declaration or alias"));
                }
            }
            // No repeated module prefix is needed for local declarations. A
            // reference to a unique package definition can also be implicit;
            // ambiguous references require an explicit object_type_import.
            let resolve = |local: u32| -> Result<u32, ChainError> {
                if let Some(&id) = bindings.get(&local) {
                    return Ok(id);
                }
                if (!is_user_creatable_type(local) || is_chain_type(local))
                    && local != 0
                    && self.object_types.contains_key(&local)
                {
                    return Ok(local); // reserved Kernel identity, never a USER definition
                }
                match package_types.get(&local).map(Vec::as_slice) {
                    Some([id]) => Ok(*id),
                    Some(_) => Err(invalid(format!(
                        "type {local} is ambiguous; declare an object_type_import"
                    ))),
                    None => Err(invalid(format!(
                        "type {local} has no defining member/import"
                    ))),
                }
            };
            let transfer_targets = metadata
                .creatable_object_types
                .iter()
                .map(|&local| {
                    let id = bindings[&local];
                    let targets = self.object_types[&local]
                        .transfer_policy
                        .allowed_recipient_object_types
                        .iter()
                        .map(|&target| resolve(target))
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok((id, targets))
                })
                .collect::<Result<Vec<_>, ChainError>>()?;
            for slot in metadata
                .entries
                .iter_mut()
                .flat_map(|e| &mut e.object_slots)
                .chain(
                    metadata
                        .call_imports
                        .iter_mut()
                        .flat_map(|e| &mut e.object_slots),
                )
            {
                slot.object_type_id = resolve(slot.object_type_id)?;
            }
            for local in &mut metadata.creatable_object_types {
                let id = bindings[local];
                // Metadata alone defines a type. Code needs a cell only when
                // it actually refers to the numeric TypeID (e.g. CREATE).
                crate::bpa::bind_optional_type_cell(&mut member.elf, &member.name, *local, id)?;
                *local = id;
            }
            metadata.creatable_object_types.sort_unstable();
            // Import cells are optional: most imports occur only in typed ABI
            // metadata. An imported cell never changes the defining set above.
            for import in &metadata.object_type_imports {
                crate::bpa::bind_optional_type_cell(
                    &mut member.elf,
                    &member.name,
                    import.local_type_id,
                    bindings[&import.local_type_id],
                )?;
            }
            for (id, mut targets) in transfer_targets {
                targets.sort_unstable();
                targets.dedup();
                self.object_types
                    .get_mut(&id)
                    .expect("allocated definition")
                    .transfer_policy
                    .allowed_recipient_object_types = targets;
            }
        }
        crate::bpa::validate_resolved_package(&package.modules)?;
        Ok(declarations)
    }

    fn install_declared_type_rules(
        &mut self,
        declarations: &[(u32, u32)],
    ) -> Result<(), ChainError> {
        if declarations.is_empty() {
            return Ok(());
        }
        let Some(mut config) = self.kernel_artifact_config.clone() else {
            return Err(invalid(
                "typed BPA deployment requires the active type-template directory",
            ));
        };
        let reference = config.object_type_directory;
        let mut object = self.object(reference.artifact_id)?.clone();
        if object.version != reference.artifact_version {
            return Err(invalid("type-template directory version mismatch"));
        }
        if object.data.len() % ObjectTypeRuntimeEntryV1::BYTE_LEN != 0 {
            return Err(invalid("invalid type-template directory length"));
        }
        let mut rows = BTreeMap::new();
        for bytes in object.data.chunks_exact(ObjectTypeRuntimeEntryV1::BYTE_LEN) {
            let row = ObjectTypeRuntimeEntryV1::from_le_bytes(bytes)
                .ok_or_else(|| invalid("invalid type-template row"))?;
            rows.insert(row.object_type_id, row);
        }
        let mut changed = false;
        for &(local, id) in declarations {
            let mut row = rows
                .get(&local)
                .copied()
                .or_else(|| self.declared_type_templates.get(&local).copied())
                .ok_or_else(|| invalid(format!("type {local} has no active runtime template")))?;
            self.declared_type_templates.insert(local, row);
            row.object_type_id = id;
            if let Some(existing) = rows.get(&id) {
                if existing != &row {
                    return Err(invalid("registered type runtime rule changed"));
                }
            } else {
                rows.insert(id, row);
                changed = true;
            }
        }
        // The local layout template is not another admitted global type.
        // Keep it in the deployment catalogue for subsequent deployments, not
        // in every Kernel Profile. In particular 64 definitions use 64 rows,
        // not 128. Unrelated trusted configuration rows remain unchanged.
        for &(local, _) in declarations {
            changed |= rows.remove(&local).is_some();
        }
        if !changed {
            return Ok(());
        }
        object.data = rows.values().flat_map(|row| row.to_le_bytes()).collect();
        object.version = object
            .version
            .checked_add(1)
            .ok_or_else(|| invalid("type-directory version exhausted"))?;
        config.object_type_directory.artifact_version = object.version;
        config.version = config
            .version
            .checked_add(1)
            .ok_or_else(|| invalid("configuration version exhausted"))?;
        self.objects.insert(object.id, object);
        self.commit_suite4_kernel_config(config)
    }
}
