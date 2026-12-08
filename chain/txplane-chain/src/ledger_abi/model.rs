//! Host-owned adapters for the shared ledger runtime ABI V1.
//!
//! Fixed records and all wire constants are re-exported from `txplane_abi`. The two
//! aggregates below own `Vec`s because the chain constructs and materializes data; they
//! are not independent wire definitions.

pub const ALIGNMENT: usize = 4;

pub use txplane_abi::suite::stable_v1::effect::{
    EffectStageRequestHeaderV1, EventMaterialV1, FailureKindV1, FailureMaterialV1,
    LedgerOperationV1, ObjectMaterialV1, OwnershipMaterialV1, RecipientFormV1,
    RootObjectProjectionV1, RootResultMaterialV1, WriteEpochMaterialV1,
};
pub use txplane_abi::suite::stable_v1::ledger::{
    BOUND_STATE_ACCESS_V1_SIZE, BoundStateAccessV1, CALL_BINDING_IMPORT_V1_SIZE,
    CONTRACT_IMPORT_V1_SIZE, CallBindingImportV1, ContractImportV1, ENVIRONMENT_V1_SIZE,
    EnvironmentV1, GAS_PAYMENT_V1_SIZE, GasPaymentV1, OBJECT_IMPORT_V1_SIZE, ObjectImportV1,
    ROOT_ARGUMENT_ACCESS_V1_SIZE, ROOT_CALL_V1_SIZE, RootArgumentAccessV1, RootCallV1,
    TX_EXECUTION_INPUT_HEADER_V1_SIZE, TxExecutionInputHeaderV1,
};
pub use txplane_abi::suite::stable_v1::ledger::{
    EFFECT_STAGE_REQUEST_V1_SIZE, EVENT_MATERIAL_V1_SIZE, FAILURE_MATERIAL_V1_SIZE,
    FAILURE_SEMANTIC_ERROR, FAILURE_USER_PANIC, FAILURE_USER_TRAP, GRANT_READ, GRANT_RIGHTS_MASK,
    GRANT_WRITE, HCALL_EFFECT_ABORT, HCALL_EFFECT_STAGE, HCALL_STATE_IMPORT_TX, LEDGER_CREATE,
    LEDGER_DELETE, LEDGER_UPDATE, OBJECT_MATERIAL_V1_SIZE, OWNERSHIP_MATERIAL_V1_SIZE,
    PAGE_SPAN_HANDLE_MAX, RECIPIENT_ADDRESS, RECIPIENT_CONTRACT, RECIPIENT_OBJECT,
    ROOT_OBJECT_PROJECTION_V1_SIZE, ROOT_RESULT_MATERIAL_V1_SIZE, WRITE_EPOCH_MATERIAL_V1_SIZE,
};

/// Owned chain-side transaction input. Offsets and bytes are derived by `txplane_abi`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxExecutionInputV1 {
    pub root_contract_handle: u32,
    pub entry_id: u32,
    pub contract_imports: Vec<ContractImportV1>,
    pub event_declarations: Vec<txplane_abi::suite::stable_v1::ledger::EventDeclarationV1>,
    pub call_bindings: Vec<CallBindingImportV1>,
    pub object_imports: Vec<ObjectImportV1>,
    pub bound_state_access: Vec<BoundStateAccessV1>,
    pub root_argument_access: Vec<RootArgumentAccessV1>,
    pub block_height: u64,
    pub epoch: u64,
    pub timestamp: u64,
    pub entry_metadata: Vec<u8>,
    pub root_arguments: Vec<u8>,
    pub sender: Vec<u8>,
    pub tx_identity: Vec<u8>,
}

/// Owned chain-side success effects. The shared encoder derives all offsets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectStageRequestV1 {
    pub object_materials: Vec<ObjectMaterialV1>,
    pub write_epochs: Vec<WriteEpochMaterialV1>,
    pub ownership_materials: Vec<OwnershipMaterialV1>,
    pub event_materials: Vec<EventMaterialV1>,
    pub root_memory_view_id: u32,
    pub result_address: u32,
    pub result_length: u32,
    pub object_projections: Vec<RootObjectProjectionV1>,
    /// Concatenated recipient identities, in ownership-material order.
    pub recipient_bytes: Vec<u8>,
}

impl TryFrom<&crate::abi::ExecutionPackage> for TxExecutionInputV1 {
    type Error = super::AbiError;

    fn try_from(package: &crate::abi::ExecutionPackage) -> Result<Self, Self::Error> {
        if package
            .bound_state_access
            .iter()
            .any(|a| !a.rights.is_valid())
            || package
                .root_argument_access
                .iter()
                .any(|a| !a.rights.is_valid())
        {
            return Err(super::AbiError::InvalidReference(
                "non-canonical host object rights",
            ));
        }
        let root_contract_index = package
            .contract_manifests
            .iter()
            .position(|manifest| manifest.contract_artifact_id == package.entry_artifact.id)
            .ok_or(super::AbiError::InvalidReference("root contract manifest"))?;
        let root_manifest = package
            .contract_manifests
            .get(root_contract_index)
            .ok_or(super::AbiError::InvalidReference("root contract manifest"))?;
        let root_contract_handle =
            u32::try_from(root_contract_index).map_err(|_| super::AbiError::IntegerOverflow)?;
        let contract_imports: Vec<ContractImportV1> = package
            .contract_imports
            .iter()
            .map(|item| ContractImportV1 {
                host_contract_record_handle: item.host_contract_record_handle,
                domain_id: item.domain_id,
                member_index: item.member_index,
                domain_load_handle: item.domain_load_handle,
                entry_first: item.entry_first,
                call_binding_first: item.call_binding_first,
                create_type_set_ref: item.create_type_set_ref,
                bound_state_key_set_ref: item.bound_state_key_set_ref,
                member_base_offset: item.member_base_offset,
                initial_sp_offset: item.initial_sp_offset,
            })
            .collect();
        let call_bindings = package
            .call_binding_imports
            .iter()
            .map(|item| CallBindingImportV1 {
                target_contract_handle: item.target_contract_handle,
                entry_id: item.target_entry_id,
            })
            .collect();
        let object_imports = package
            .object_imports
            .iter()
            .map(|item| ObjectImportV1 {
                host_object_handle: item.host_object_handle,
                page_span_handle: item.page_span_handle,
                object_type_id: item.object_type_id,
                object_layout_ref: item.object_layout_ref,
                logical_length: item.logical_length,
            })
            .collect();
        let mut bound_state_access: Vec<_> = package
            .bound_state_access
            .iter()
            .map(|item| BoundStateAccessV1 {
                object_import_ref: item.object_import_ref,
                contract_handle: item.contract_handle,
                bound_state_key: item.bound_state_key,
                // Suite 4 Grants publish only read/write access. Delete remains
                // a chain-validated lifecycle operation and is never a PTE right.
                rights: item.rights.0 & txplane_abi::suite::stable_v1::ledger::GRANT_RIGHTS_MASK,
            })
            .collect();
        bound_state_access.sort_by_key(|access| {
            (
                contract_imports
                    .get(access.contract_handle as usize)
                    .map_or(u32::MAX, |import| import.domain_id),
                access.bound_state_key,
            )
        });
        let root_argument_access = package
            .root_argument_access
            .iter()
            .map(|item| RootArgumentAccessV1 {
                object_import_ref: item.object_import_ref,
                value_path_id: item.value_path_id,
                rights: item.rights.0 & txplane_abi::suite::stable_v1::ledger::GRANT_RIGHTS_MASK,
            })
            .collect();
        Ok(Self {
            root_contract_handle,
            entry_id: package
                .contract_manifests
                .iter()
                .find(|manifest| manifest.contract_artifact_id == package.entry_artifact.id)
                .map_or(0, |manifest| manifest.entry_abi.entry_id),
            contract_imports,
            event_declarations: package
                .contract_manifests
                .iter()
                .enumerate()
                .flat_map(|(member, manifest)| {
                    manifest.event_types.iter().map(move |id| {
                        txplane_abi::suite::stable_v1::ledger::EventDeclarationV1 {
                            contract_handle: member as u32,
                            event_type: *id,
                        }
                    })
                })
                .collect(),
            call_bindings,
            object_imports,
            bound_state_access,
            root_argument_access,
            block_height: package.environment.block_height,
            epoch: package.environment.epoch,
            timestamp: package.environment.timestamp,
            entry_metadata: package.entry_metadata.clone(),
            root_arguments: project_root_execution_arguments(root_manifest, &package.arguments)?,
            // Ledger V4 carries the fixed-width chain-native AddressV1. Derive it
            // from the authoritative package caller instead of trusting a second,
            // variable-length environment copy.
            sender: crate::abi::account_address_v1(package.caller).to_vec(),
            tx_identity: package.environment.transaction_identity.clone(),
        })
    }
}

fn project_root_execution_arguments(
    manifest: &crate::abi::ContractManifest,
    arguments: &[u8],
) -> Result<Vec<u8>, super::AbiError> {
    use crate::abi::{EntryLoader, PrelinkParamKind};
    use txplane_abi::suite::stable_v1::entry_abi::*;
    let Some(signature) = manifest
        .prelink_entry_signatures
        .iter()
        .find(|entry| entry.entry_id == manifest.entry_abi.entry_id)
    else {
        return Ok(arguments.to_vec());
    };
    let object_paths = &signature.access_plan.argument_object_paths;
    let projected = signature
        .params
        .iter()
        .any(|kind| !matches!(kind, PrelinkParamKind::U32));
    if object_paths.is_empty() && !projected {
        return Ok(arguments.to_vec());
    }
    let payload_offset = match manifest.entry_abi.loader {
        EntryLoader::PrelinkDynamic { .. } => {
            let module_end = arguments
                .iter()
                .position(|b| *b == 0)
                .ok_or(super::AbiError::InvalidField("root entry selector"))?;
            let function_end = arguments[module_end + 1..]
                .iter()
                .position(|b| *b == 0)
                .ok_or(super::AbiError::InvalidField("root entry selector"))?;
            module_end
                .checked_add(function_end)
                .and_then(|n| n.checked_add(2))
                .ok_or(super::AbiError::IntegerOverflow)?
        }
        _ => 0,
    };
    let payload = arguments
        .get(payload_offset..)
        .ok_or(super::AbiError::InvalidField("root entry payload"))?;
    let bcs = signature.params.iter().any(|k| {
        txplane_abi::suite::stable_v1::entry_abi::dynamic_ordinary_size(k.abi_type()).is_some()
            || matches!(k, PrelinkParamKind::StructValue(_))
    });
    if bcs && object_paths.is_empty() {
        let mut record = EntryAbiRecordV1::default();
        record.param_type_count = signature.params.len() as u32;
        if signature.params.len() > ENTRY_ABI_MAX_TYPES {
            return Err(super::AbiError::InvalidField("root ABI position quota"));
        }
        for (to, kind) in record.param_types.iter_mut().zip(&signature.params) {
            *to = kind
                .entry_type_word()
                .ok_or(super::AbiError::InvalidField("root ordinary type"))?;
        }
        let wire = record.to_le_bytes();
        let view = EntryAbiWireView::parse(&wire)
            .ok_or(super::AbiError::InvalidField("root ordinary layout"))?;
        let mut bytes = vec![0; view.compact_plan_len()];
        view.write_compact_plan(|at, value| bytes[at..at + value.len()].copy_from_slice(value));
        let plan = EntryAbiPlanWireView::from_validated(&bytes)
            .ok_or(super::AbiError::InvalidField("root ordinary plan"))?;
        validate_call(&plan, payload.len() as u32, 0, Some(payload))
            .map_err(|_| super::AbiError::InvalidField("root entry scalar payload"))?;
        return Ok(payload.to_vec());
    }
    let count = signature
        .params
        .len()
        .checked_add(object_paths.len())
        .ok_or(super::AbiError::IntegerOverflow)?;
    if count > ENTRY_ABI_MAX_TYPES || object_paths.len() > ENTRY_ABI_MAX_OBJECTS_PER_DIRECTION {
        return Err(super::AbiError::InvalidField("root ABI position quota"));
    }
    if object_paths
        .iter()
        .enumerate()
        .any(|(i, path)| *path as usize >= count || i > 0 && object_paths[i - 1] >= *path)
    {
        return Err(super::AbiError::NonCanonicalOrder(
            "root argument object paths",
        ));
    }
    let ordinary = signature
        .params
        .iter()
        .map(|kind| kind.entry_type_word())
        .collect::<Option<Vec<_>>>()
        .ok_or(super::AbiError::InvalidField("root ordinary type"))?;
    // Admit the caller's ordinary fixed head and consecutive dynamic tail
    // before inserting object placeholders. A descriptor is never authority.
    let mut source = EntryAbiRecordV1::default();
    source.param_type_count = ordinary.len() as u32;
    source.param_types[..ordinary.len()].copy_from_slice(&ordinary);
    let source_bytes = source.to_le_bytes();
    let source = EntryAbiWireView::parse(&source_bytes)
        .ok_or(super::AbiError::InvalidField("root ordinary layout"))?;
    let mut plan_bytes = vec![0; source.compact_plan_len()];
    source.write_compact_plan(|at, bytes| plan_bytes[at..at + bytes.len()].copy_from_slice(bytes));
    let plan = EntryAbiPlanWireView::from_validated(&plan_bytes)
        .ok_or(super::AbiError::InvalidField("root ordinary plan"))?;
    let payload_len = u32::try_from(payload.len()).map_err(|_| super::AbiError::IntegerOverflow)?;
    validate_call(&plan, payload_len, 0, Some(payload))
        .map_err(|_| super::AbiError::InvalidField("root entry scalar payload"))?;
    let align4 = |n: usize| {
        n.checked_add(3)
            .map(|v| v & !3)
            .ok_or(super::AbiError::IntegerOverflow)
    };
    let mut destinations = Vec::with_capacity(count);
    let mut head = 0usize;
    let mut ordinary_index = 0;
    let mut object_index = 0;
    for path in 0..count {
        head = align4(head)?;
        let kind = if object_paths.get(object_index).copied() == Some(path as u32) {
            object_index += 1;
            ABI_TY_OBJECT
        } else {
            let kind = ordinary[ordinary_index];
            ordinary_index += 1;
            kind
        };
        destinations.push((head, kind));
        head = head
            .checked_add(
                EntryAbiRecordV1::type_size(kind)
                    .ok_or(super::AbiError::InvalidField("root entry type"))?
                    as usize,
            )
            .ok_or(super::AbiError::IntegerOverflow)?;
    }
    let tail_length = payload
        .len()
        .checked_sub(source.param_exact_len as usize)
        .ok_or(super::AbiError::IntegerOverflow)?;
    let total = head
        .checked_add(tail_length)
        .ok_or(super::AbiError::IntegerOverflow)?;
    if total > MAX_CALL_DATA_BYTES as usize {
        return Err(super::AbiError::InvalidField("root CALL byte quota"));
    }
    // Legacy scalar adapters retain their established selector. Typed bytes
    // adapters receive canonical values selected by their declaration alone.
    let selector_len = if projected { 0 } else { payload_offset };
    let mut result = vec![
        0;
        selector_len
            .checked_add(total)
            .ok_or(super::AbiError::IntegerOverflow)?
    ];
    result[..selector_len].copy_from_slice(&arguments[..selector_len]);
    let mut source_offset = 0usize;
    let mut tail = head;
    for (offset, kind) in destinations {
        if kind == ABI_TY_OBJECT {
            continue;
        }
        source_offset = align4(source_offset)?;
        let width = EntryAbiRecordV1::type_size(kind)
            .ok_or(super::AbiError::InvalidField("root entry type"))? as usize;
        if type_kind(kind) == ABI_TY_BYTES {
            let descriptor = &payload[source_offset..source_offset + 8];
            let at = u32::from_le_bytes(
                descriptor[..4]
                    .try_into()
                    .map_err(|_| super::AbiError::IntegerOverflow)?,
            ) as usize;
            let len = u32::from_le_bytes(
                descriptor[4..]
                    .try_into()
                    .map_err(|_| super::AbiError::IntegerOverflow)?,
            ) as usize;
            result[selector_len + offset..selector_len + offset + 4]
                .copy_from_slice(&(tail as u32).to_le_bytes());
            result[selector_len + offset + 4..selector_len + offset + 8]
                .copy_from_slice(&(len as u32).to_le_bytes());
            result[selector_len + tail..selector_len + tail + len]
                .copy_from_slice(&payload[at..at + len]);
            tail += len;
        } else {
            result[selector_len + offset..selector_len + offset + width]
                .copy_from_slice(&payload[source_offset..source_offset + width]);
        }
        source_offset += width;
    }
    debug_assert_eq!(tail, total);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{
        ArgumentLayout, EntryAbiAccessPlan, EntryVisibility, PrelinkEntrySignature,
        PrelinkParamKind,
    };

    fn manifest_with_object_path(object_paths: Vec<u32>) -> crate::abi::ContractManifest {
        let mut entry_abi = crate::abi::EntryAbi::prelink_dynamic(
            "__txplane_domain_entry",
            "root",
            "run",
            ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: u32::MAX,
            },
        );
        entry_abi.entry_id = 7;
        crate::abi::ContractManifest {
            entry_abi,
            prelink_entry_signatures: vec![PrelinkEntrySignature {
                module: "root".into(),
                function: "run".into(),
                entry_id: 7,
                external_entry_offset: 0,
                visibility: EntryVisibility::Public,
                caller_contract_artifact_ids: Vec::new(),
                security_bindings: Vec::new(),
                params: vec![PrelinkParamKind::U32],
                returns: Vec::new(),
                access_plan: EntryAbiAccessPlan {
                    argument_object_paths: object_paths,
                    ..EntryAbiAccessPlan::default()
                },
            }],
            ..crate::abi::ContractManifest::default()
        }
    }

    #[test]
    fn vector_root_projection_checks_canonical_length_and_scalar_prefix() {
        let mut manifest = manifest_with_object_path(vec![]);
        manifest.prelink_entry_signatures[0].params =
            vec![PrelinkParamKind::U32, PrelinkParamKind::VectorU32];
        let mut input = b"root\0run\0".to_vec();
        input.extend_from_slice(&7u32.to_le_bytes());
        input.extend_from_slice(&[1, 42, 0, 0, 0]);
        assert_eq!(
            project_root_execution_arguments(&manifest, &input).unwrap(),
            input[b"root\0run\0".len()..]
        );
        input.push(0);
        assert!(project_root_execution_arguments(&manifest, &input).is_err());
        input.truncate(input.len() - 2);
        assert!(project_root_execution_arguments(&manifest, &input).is_err());
        manifest.prelink_entry_signatures[0].params.reverse();
        assert!(project_root_execution_arguments(&manifest, &input).is_err());
    }

    #[test]
    fn ledger_projection_inserts_object_slots_without_replacing_host_arguments() {
        let mut arguments = b"root\0run\0".to_vec();
        arguments.extend_from_slice(&7u32.to_le_bytes());
        let projected =
            project_root_execution_arguments(&manifest_with_object_path(vec![0]), &arguments)
                .expect("project root arguments");

        let selector_len = b"root\0run\0".len();
        let slot_len = txplane_abi::suite::stable_v1::entry_abi::OBJECT_VALUE_SLOT_BYTES as usize;
        assert_eq!(&arguments[selector_len..], &7u32.to_le_bytes());
        assert_eq!(&projected[..selector_len], &arguments[..selector_len]);
        assert_eq!(
            &projected[selector_len..selector_len + slot_len],
            vec![0; slot_len]
        );
        assert_eq!(&projected[selector_len + slot_len..], &7u32.to_le_bytes());
    }

    #[test]
    fn bytes256_root_projection_strips_only_selector_and_checks_exact_length() {
        let mut manifest = manifest_with_object_path(vec![]);
        manifest.prelink_entry_signatures[0].params = vec![PrelinkParamKind::Bytes256];
        let mut input = b"root\0run\0".to_vec();
        input.extend([0x42; 256]);
        assert_eq!(
            project_root_execution_arguments(&manifest, &input).unwrap(),
            vec![0x42; 256]
        );
        input.pop();
        assert!(project_root_execution_arguments(&manifest, &input).is_err());
        input.extend([0x42; 2]);
        assert!(project_root_execution_arguments(&manifest, &input).is_err());
        input.pop();
        manifest.prelink_entry_signatures[0]
            .access_plan
            .argument_object_paths = vec![0];
        let projected = project_root_execution_arguments(&manifest, &input).unwrap();
        assert_eq!(&projected[..24], &[0; 24]);
        assert_eq!(&projected[24..], &[0x42; 256]);
        manifest.prelink_entry_signatures[0]
            .access_plan
            .argument_object_paths
            .clear();
        manifest.prelink_entry_signatures[0].params = vec![PrelinkParamKind::Bytes256; 64];
        let mut full = b"root\0run\0".to_vec();
        full.extend([0x42; 16384]);
        assert_eq!(
            project_root_execution_arguments(&manifest, &full)
                .unwrap()
                .len(),
            16384
        );
        manifest.prelink_entry_signatures[0]
            .params
            .push(PrelinkParamKind::U32);
        full.extend([0; 4]);
        assert!(project_root_execution_arguments(&manifest, &full).is_err());
    }

    #[test]
    fn dynamic_root_projection_rebases_tails_around_real_object_paths() {
        let mut manifest = manifest_with_object_path(vec![1]);
        manifest.prelink_entry_signatures[0].params =
            vec![PrelinkParamKind::FixedBytes(1), PrelinkParamKind::Bytes(5)];
        let mut input = b"root\0run\0".to_vec();
        // Ordinary-only head: one byte, three zero padding, one Bytes header.
        input.extend_from_slice(&[9, 0, 0, 0]);
        input.extend_from_slice(&12u32.to_le_bytes());
        input.extend_from_slice(&5u32.to_le_bytes());
        input.extend_from_slice(b"abcde");
        let projected = project_root_execution_arguments(&manifest, &input).unwrap();
        assert_eq!(&projected[..4], &[9, 0, 0, 0]);
        assert_eq!(&projected[4..28], &[0; 24]);
        assert_eq!(&projected[28..32], &36u32.to_le_bytes());
        assert_eq!(&projected[32..36], &5u32.to_le_bytes());
        assert_eq!(&projected[36..], b"abcde");
        for (offset, value) in [(10, 1), (13, 13), (17, 6)] {
            let mut bad = input.clone();
            bad[offset] = value;
            assert!(project_root_execution_arguments(&manifest, &bad).is_err());
        }
        manifest.prelink_entry_signatures[0]
            .access_plan
            .argument_object_paths = vec![2];
        let moved = project_root_execution_arguments(&manifest, &input).unwrap();
        assert_eq!(&moved[4..8], &36u32.to_le_bytes());
        assert_eq!(&moved[12..36], &[0; 24]);
        assert_eq!(&moved[36..], b"abcde");
    }

    #[test]
    fn dynamic_root_projection_enforces_total_budget_after_object_insertion() {
        use txplane_abi::suite::stable_v1::entry_abi::encode_bounded_bytes;
        let mut manifest = manifest_with_object_path(vec![]);
        manifest.prelink_entry_signatures[0].params = vec![PrelinkParamKind::Bytes(16384)];
        for length in [0, 1, 257, 16376] {
            let body = vec![0x5a; length];
            let mut value = vec![0; length + 8];
            encode_bounded_bytes(&body, 16384, &mut value).unwrap();
            let mut input = b"root\0run\0".to_vec();
            input.extend_from_slice(&value);
            assert_eq!(
                project_root_execution_arguments(&manifest, &input).unwrap(),
                value
            );
            manifest.prelink_entry_signatures[0]
                .access_plan
                .argument_object_paths = vec![0];
            assert_eq!(
                project_root_execution_arguments(&manifest, &input).is_ok(),
                length + 32 <= 16384
            );
            manifest.prelink_entry_signatures[0]
                .access_plan
                .argument_object_paths
                .clear();
        }
        let mut too_long = b"root\0run\0".to_vec();
        too_long.extend_from_slice(&8u32.to_le_bytes());
        too_long.extend_from_slice(&16377u32.to_le_bytes());
        too_long.extend(vec![0; 16377]);
        assert!(project_root_execution_arguments(&manifest, &too_long).is_err());
    }

    #[test]
    fn ledger_projection_leaves_scalar_only_arguments_unchanged() {
        let mut arguments = b"root\0run\0".to_vec();
        arguments.extend_from_slice(&7u32.to_le_bytes());

        assert_eq!(
            project_root_execution_arguments(&manifest_with_object_path(Vec::new()), &arguments),
            Ok(arguments)
        );
    }
}
