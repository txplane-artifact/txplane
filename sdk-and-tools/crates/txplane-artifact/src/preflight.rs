//! Explicit target checks for ordinary Stable V1 entries. Format validation and
//! target compatibility are separate: a BPA may contain more members/entries
//! than one transaction can load. Transaction capacity needs the actual closure.

use serde::Serialize;
use txplane_abi::suite::stable_v1::entry_abi::*;

use crate::{ContractManifestV1, ObjectDirectionV1, ObjectSlotV1, ObjectSourceV1};

#[derive(Debug, Clone, Serialize)]
pub struct EntryBudget {
    pub context: String,
    pub argument_types: usize,
    pub return_types: usize,
    pub object_slots: u32,
    pub argument_bytes: u32,
    pub return_bytes: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManifestPreflight {
    pub creatable_object_types: Vec<u32>,
    pub creatable_type_limit: usize,
    /// JSON storage bytes, not the resolved runtime EntryMetadataBundle size.
    pub manifest_json_bytes: usize,
    pub entry_config_bytes: usize,
    pub target_profile: &'static str,
    pub member: String,
    pub entries: Vec<EntryBudget>,
    pub call_imports: Vec<EntryBudget>,
    pub transaction_capacity: &'static str,
    pub execution: &'static str,
}

#[derive(Debug, Clone)]
pub struct PreflightError {
    pub context: String,
    pub detail: String,
}

impl std::fmt::Display for PreflightError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "stable-v1 preflight {}: {}", self.context, self.detail)
    }
}
impl std::error::Error for PreflightError {}

/// Check per-entry and imported ABI shapes using the shared access-plan
/// derivation. Does not resolve dependencies, policy catalogues or permissions.
pub fn check_stable_manifest(
    manifest: &ContractManifestV1,
) -> Result<ManifestPreflight, PreflightError> {
    if manifest.schema != crate::CONTRACT_MANIFEST_SCHEMA {
        return Err(PreflightError {
            context: manifest.member.clone(),
            detail: format!("unsupported contract manifest schema {}", manifest.schema),
        });
    }
    if manifest.event_types.len() > crate::MAX_MEMBER_EVENT_DECLARATIONS as usize
        || manifest.event_types.contains(&0)
        || manifest.event_types.windows(2).any(|w| w[0] >= w[1])
    {
        return Err(PreflightError { context: format!("{}::event_types", manifest.member),
            detail: "event declarations must be sorted, nonzero and at most 64".into() });
    }
    let mut creatable_object_types = manifest.creatable_object_types.clone();
    creatable_object_types.sort_unstable();
    creatable_object_types.dedup();
    let mut aliases = std::collections::BTreeSet::new();
    for import in &manifest.object_type_imports {
        if import.local_type_id == 0 || import.defining_type_id == 0
            || import.defining_contract.is_empty()
            || creatable_object_types.binary_search(&import.local_type_id).is_ok()
            || !aliases.insert(import.local_type_id)
        {
            return Err(PreflightError { context: format!("{}::object_type_imports", manifest.member),
                detail: "imports require nonzero aliases/definitions and cannot overlap declarations or aliases".into() });
        }
    }
    let creatable_type_limit = txplane_abi::suite::stable_v1::domain_table::CREATE_TYPE_SET_CAP;
    if creatable_object_types.len() > creatable_type_limit {
        return Err(PreflightError {
            context: format!("{}::creatable_object_types", manifest.member),
            detail: format!(
                "requires {} types, limit {creatable_type_limit}",
                creatable_object_types.len()
            ),
        });
    }
    let manifest_json_bytes = serde_json::to_vec(manifest)
        .map_err(|error| PreflightError {
            context: manifest.member.clone(),
            detail: error.to_string(),
        })?
        .len();
    let entry_config_bytes = manifest
        .entries
        .iter()
        .flat_map(|entry| &entry.security_bindings)
        .map(|binding| binding.config.len())
        .sum();
    let entries = manifest
        .entries
        .iter()
        .map(|entry| {
            check_signature(
                format!("{}::{}", manifest.member, entry.name),
                &entry.parameters,
                &entry.returns,
                &entry.object_slots,
            )
        })
        .collect::<Result<_, _>>()?;
    let call_imports = manifest
        .call_imports
        .iter()
        .map(|import| {
            check_signature(
                format!(
                    "{}::call_import[{}] -> {}:{}",
                    manifest.member,
                    import.import_id,
                    import.target_contract,
                    import.target_entry_id
                ),
                &import.parameters,
                &import.returns,
                &import.object_slots,
            )
        })
        .collect::<Result<_, _>>()?;
    Ok(ManifestPreflight {
        creatable_object_types,
        creatable_type_limit,
        manifest_json_bytes,
        entry_config_bytes,
        target_profile: "stable-v1",
        member: manifest.member.clone(),
        entries,
        call_imports,
        transaction_capacity: "REQUIRES_RESOLVED_TRANSACTION",
        execution: "NOT_RUN",
    })
}

fn check_signature(
    context: String,
    parameters: &[String],
    returns: &[String],
    objects: &[ObjectSlotV1],
) -> Result<EntryBudget, PreflightError> {
    let fail = |detail: String| PreflightError {
        context: context.clone(),
        detail,
    };
    if objects.len() > ENTRY_ABI_MAX_OBJECT_SLOTS {
        return Err(fail(format!(
            "combined input/return object slots require {}, limit {}",
            objects.len(),
            ENTRY_ABI_MAX_OBJECT_SLOTS
        )));
    }
    let mut slots = objects.iter().collect::<Vec<_>>();
    slots.sort_by_key(|slot| {
        (
            matches!(slot.direction, ObjectDirectionV1::Return),
            slot.position,
        )
    });
    let mut record = EntryAbiRecordV1::default();
    for (direction, values) in [
        (ObjectDirectionV1::Input, parameters),
        (ObjectDirectionV1::Return, returns),
    ] {
        let selected = slots
            .iter()
            .copied()
            .filter(|slot| slot.direction == direction)
            .collect::<Vec<_>>();
        let count = values
            .len()
            .checked_add(selected.len())
            .ok_or_else(|| fail("type count overflow".into()))?;
        if count > ENTRY_ABI_MAX_TYPES {
            return Err(fail(format!(
                "{direction:?} types require {count}, limit {ENTRY_ABI_MAX_TYPES}"
            )));
        }
        let mut types = values
            .iter()
            .map(|value| {
                ordinary_type_tag(value)
                    .ok_or_else(|| fail(format!("unsupported {direction:?} type `{value}`")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut previous = None;
        for slot in selected {
            let position = slot.position as usize;
            if previous == Some(position) || position > types.len() {
                return Err(fail(format!(
                    "invalid/duplicate {direction:?} object position {position}"
                )));
            }
            types.insert(position, ABI_TY_OBJECT);
            previous = Some(position);
        }
        match direction {
            ObjectDirectionV1::Input => {
                record.param_type_count = count as u32;
                record.param_types[..count].copy_from_slice(&types);
            }
            ObjectDirectionV1::Return => {
                record.return_type_count = count as u32;
                record.return_types[..count].copy_from_slice(&types);
            }
        }
    }
    for (index, slot) in slots.iter().enumerate() {
        record.object_policy_ids[index] = slot.policy_id;
        record.object_sources[index] = match slot.source {
            ObjectSourceV1::SenderProvided => OBJECT_SOURCE_SENDER_PROVIDED,
            ObjectSourceV1::DomainBound => OBJECT_SOURCE_DOMAIN_BOUND,
        };
        record.object_bound_state_keys[index] = slot.bound_state_key;
        record.object_layout_constraint_refs[index] = slot.layout_ref;
    }
    let record_bytes = record.to_le_bytes();
    let plan = EntryAbiWireView::parse(&record_bytes).ok_or_else(|| fail(format!(
        "shared Entry ABI rejects the shape/bindings (CALL limit {MAX_CALL_DATA_BYTES} B, RETURN limit {MAX_RETURN_BYTES} B)")))?;
    Ok(EntryBudget {
        context,
        argument_types: record.param_type_count as usize,
        return_types: record.return_type_count as usize,
        object_slots: plan.object_slot_count,
        argument_bytes: plan.param_exact_len.max(plan.param_max_len),
        return_bytes: plan.return_exact_len,
    })
}
