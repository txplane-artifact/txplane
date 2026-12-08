//! Read-only projection of the actual execution package and Ledger V4 encoder.
//!
//! These reports describe static capacity at one ledger/configuration snapshot.
//! They are neither transaction admission nor evidence of VM execution.

use std::collections::BTreeMap;

use serde::Serialize;
use txplane_abi::suite::stable_v1::{
    contract_table::CONTRACT_TABLE_MAX_ENTRIES,
    domain_table::{DOMAIN_TABLE_MAX_DOMAINS, DOMAIN_TABLE_MAX_MEMBERS},
    entry_abi::ENTRY_METADATA_MAX_ENTRIES,
    ledger::{self, MAX_CALL_BINDINGS, MAX_IMPORTED_OBJECTS, TX_EXECUTION_INPUT_CAPACITY},
};

use crate::{
    abi::ExecutionPackage,
    error::{ChainError, ErrorCode},
    ledger_abi::{TxExecutionInputV1, encode_tx_execution_input},
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StaticCapacity {
    pub used: usize,
    pub limit: usize,
    pub within_limit: bool,
}

impl StaticCapacity {
    fn new(used: usize, limit: usize) -> Self {
        Self {
            used,
            limit,
            within_limit: used <= limit,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MeasurementStatus {
    NotMeasured,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DynamicConsumption {
    pub frames: MeasurementStatus,
    pub grants: MeasurementStatus,
    pub write_epochs: MeasurementStatus,
    pub events: MeasurementStatus,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ContractContribution {
    pub artifact_id: u64,
    pub artifact_digest: u64,
    pub domain_id: u32,
    pub member_index: u32,
    pub entry_ids: Vec<u32>,
    pub call_binding_count: usize,
    pub creatable_object_types: Vec<u32>,
    pub entry_config_bytes: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DomainLoadContribution {
    pub domain_id: u32,
    pub domain_load_handle: u32,
    /// Includes directory holes; this is not the number of selected members.
    pub frozen_member_count: usize,
    pub load_member_indices: Vec<u32>,
    /// Absent for legacy singleton imports without a domain load plan.
    pub domain_span_bytes: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CallBindingContribution {
    pub caller_contract_handle: u32,
    pub call_import_id: u32,
    pub target_contract_handle: u32,
    pub target_entry_id: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ObjectContribution {
    pub object_id: u64,
    pub object_version: u64,
    pub object_type_id: u32,
    pub logical_bytes: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InputByteContribution {
    pub component: &'static str,
    pub bytes: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InvokePreflightReport {
    pub schema_version: u32,
    pub transaction_id: u64,
    pub block_height: u64,
    pub profile_id: u64,
    pub abi_suite_id: u32,
    pub kernel_artifact_id: u64,
    pub kernel_artifact_digest: u64,
    pub configuration_object_id: u64,
    pub configuration_version: u64,
    pub configuration_block_height: u64,
    pub entry_contract: u64,
    pub entry_id: u32,
    /// Only the capacities listed below; never an execution/admission verdict.
    pub static_capacity_fits: bool,
    pub contracts: StaticCapacity,
    pub entries: StaticCapacity,
    pub domains: StaticCapacity,
    pub load_members: StaticCapacity,
    pub call_bindings: StaticCapacity,
    pub object_imports: StaticCapacity,
    /// Exact encoded Ledger V4 input, including static metadata and root arguments.
    pub static_input_bytes: StaticCapacity,
    pub entry_metadata_bytes: usize,
    pub loaded_contracts: Vec<ContractContribution>,
    pub domain_loads: Vec<DomainLoadContribution>,
    pub resolved_call_bindings: Vec<CallBindingContribution>,
    pub resolved_objects: Vec<ObjectContribution>,
    /// Payload rows plus alignment; sums to `static_input_bytes.used`.
    pub input_byte_contributors: Vec<InputByteContribution>,
    pub execution: MeasurementStatus,
    pub dynamic_consumption: DynamicConsumption,
    pub limitations: Vec<&'static str>,
}

#[allow(clippy::too_many_lines)]
pub(super) fn report(package: &ExecutionPackage) -> Result<InvokePreflightReport, ChainError> {
    let invalid = |message| ChainError::new(ErrorCode::InvalidAbi, message);
    let config = package
        .kernel_config
        .as_ref()
        .ok_or_else(|| invalid("preflight requires authoritative kernel configuration".into()))?;
    let kernel = package
        .kernel_artifact
        .as_ref()
        .ok_or_else(|| invalid("preflight requires an active kernel artifact".into()))?;
    let input = TxExecutionInputV1::try_from(package)
        .map_err(|error| invalid(format!("invalid Stable TxExecutionInputV1: {error}")))?;
    // This is exactly the production wire adapter/encoder. It performs no VM
    // preload, materialization, syscall or ledger publication.
    let encoded = encode_tx_execution_input(&input)
        .map_err(|error| invalid(format!("invalid Stable TxExecutionInputV1: {error}")))?;

    let loaded_contracts = package
        .contract_manifests
        .iter()
        .zip(&package.contract_imports)
        .map(|(manifest, import)| {
            let artifact = if manifest.contract_artifact_id == package.entry_artifact.id {
                &package.entry_artifact
            } else {
                package
                    .referenced_artifacts
                    .iter()
                    .find(|a| a.id == manifest.contract_artifact_id)
                    .expect("build_package resolves every contract artifact")
            };
            Ok::<_, ChainError>(ContractContribution {
                artifact_id: manifest.contract_artifact_id,
                artifact_digest: artifact.digest,
                domain_id: import.domain_id,
                member_index: import.member_index,
                // Capacity covers every external export in the loaded closure,
                // even when Kernel metadata projects only primary/CALL targets.
                entry_ids: super::execution_core::manifest_entry_ids(manifest)?,
                call_binding_count: manifest.call_imports.len(),
                creatable_object_types: manifest.creatable_object_types.clone(),
                entry_config_bytes: manifest
                    .prelink_entry_signatures
                    .iter()
                    .flat_map(|entry| &entry.security_bindings)
                    .map(|binding| binding.config.len())
                    .sum(),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut domains = BTreeMap::new();
    for import in &package.contract_imports {
        let domain = domains
            .entry(import.domain_id)
            .or_insert_with(|| DomainLoadContribution {
                domain_id: import.domain_id,
                domain_load_handle: import.domain_load_handle,
                frozen_member_count: 0,
                load_member_indices: Vec::new(),
                domain_span_bytes: None,
            });
        domain.load_member_indices.push(import.member_index);
        domain.frozen_member_count += 1;
    }
    for plan in &package.domain_load_plans {
        domains.insert(
            plan.domain_id,
            DomainLoadContribution {
                domain_id: plan.domain_id,
                domain_load_handle: plan.domain_load_handle,
                frozen_member_count: plan.members.len(),
                load_member_indices: plan.load_member_set.clone(),
                domain_span_bytes: Some(plan.domain_span),
            },
        );
    }
    let mut domain_loads = domains.into_values().collect::<Vec<_>>();
    for domain in &mut domain_loads {
        domain.load_member_indices.sort_unstable();
    }

    let mut input_byte_contributors = [
        ("header", ledger::TX_EXECUTION_INPUT_HEADER_V1_SIZE),
        ("root_call", ledger::ROOT_CALL_V1_SIZE),
        (
            "contract_imports",
            input.contract_imports.len() * ledger::CONTRACT_IMPORT_V1_SIZE,
        ),
        (
            "call_bindings",
            input.call_bindings.len() * ledger::CALL_BINDING_IMPORT_V1_SIZE,
        ),
        (
            "object_imports",
            input.object_imports.len() * ledger::OBJECT_IMPORT_V1_SIZE,
        ),
        (
            "bound_state_access",
            input.bound_state_access.len() * ledger::BOUND_STATE_ACCESS_V1_SIZE,
        ),
        (
            "root_argument_access",
            input.root_argument_access.len() * ledger::ROOT_ARGUMENT_ACCESS_V1_SIZE,
        ),
        ("environment", ledger::ENVIRONMENT_V1_SIZE),
        ("entry_metadata", input.entry_metadata.len()),
        ("root_arguments", input.root_arguments.len()),
        ("sender", input.sender.len()),
        ("transaction_identity", input.tx_identity.len()),
    ]
    .into_iter()
    .map(|(component, bytes)| InputByteContribution { component, bytes })
    .collect::<Vec<_>>();
    let payload_bytes: usize = input_byte_contributors.iter().map(|row| row.bytes).sum();
    input_byte_contributors.push(InputByteContribution {
        component: "alignment",
        bytes: encoded.len() - payload_bytes,
    });

    let contracts = StaticCapacity::new(loaded_contracts.len(), CONTRACT_TABLE_MAX_ENTRIES);
    let entries = StaticCapacity::new(
        loaded_contracts
            .iter()
            .map(|contract| contract.entry_ids.len())
            .sum(),
        ENTRY_METADATA_MAX_ENTRIES,
    );
    let domain_capacity = StaticCapacity::new(domain_loads.len(), DOMAIN_TABLE_MAX_DOMAINS);
    let load_members = StaticCapacity::new(
        domain_loads
            .iter()
            .map(|d| d.load_member_indices.len())
            .sum(),
        DOMAIN_TABLE_MAX_MEMBERS,
    );
    let call_bindings = StaticCapacity::new(package.call_binding_imports.len(), MAX_CALL_BINDINGS);
    let object_imports = StaticCapacity::new(package.object_imports.len(), MAX_IMPORTED_OBJECTS);
    let static_input_bytes = StaticCapacity::new(
        encoded.len(),
        (TX_EXECUTION_INPUT_CAPACITY.min(package.profile.max_tx_input_bytes)) as usize,
    );
    let static_capacity_fits = [
        &contracts,
        &entries,
        &domain_capacity,
        &load_members,
        &call_bindings,
        &object_imports,
        &static_input_bytes,
    ]
    .iter()
    .all(|c| c.within_limit);
    Ok(InvokePreflightReport {
        schema_version: 1,
        transaction_id: package.transaction_id,
        block_height: package.environment.block_height,
        profile_id: package.profile.id,
        abi_suite_id: package.abi_suite_id,
        kernel_artifact_id: kernel.id,
        kernel_artifact_digest: kernel.digest,
        configuration_object_id: config.object_id,
        configuration_version: config.object_version,
        configuration_block_height: config.block_height,
        entry_contract: package.entry_artifact.id,
        entry_id: input.entry_id,
        static_capacity_fits,
        contracts,
        entries,
        domains: domain_capacity,
        load_members,
        call_bindings,
        object_imports,
        static_input_bytes,
        entry_metadata_bytes: package.entry_metadata.len(),
        loaded_contracts,
        domain_loads,
        resolved_call_bindings: package
            .call_binding_imports
            .iter()
            .map(|binding| CallBindingContribution {
                caller_contract_handle: binding.caller_contract_handle,
                call_import_id: binding.call_import_id,
                target_contract_handle: binding.target_contract_handle,
                target_entry_id: binding.target_entry_id,
            })
            .collect(),
        resolved_objects: package
            .object_inputs
            .iter()
            .zip(&package.object_imports)
            .map(|(object, import)| ObjectContribution {
                object_id: object.id,
                object_version: object.version,
                object_type_id: import.object_type_id,
                logical_bytes: import.logical_length,
            })
            .collect(),
        input_byte_contributors,
        execution: MeasurementStatus::NotMeasured,
        dynamic_consumption: DynamicConsumption {
            frames: MeasurementStatus::NotMeasured,
            grants: MeasurementStatus::NotMeasured,
            write_epochs: MeasurementStatus::NotMeasured,
            events: MeasurementStatus::NotMeasured,
        },
        limitations: vec![
            "Static capacities at this ledger/configuration snapshot only; not transaction admission or an execution guarantee.",
            "No VM creation, preload, execution, fee settlement or state commit is performed.",
            "Cumulative Frame, Grant, WriteEpoch and event consumption requires execution and is not measured.",
            "The production package builder may memoize immutable object backing in process-local caches.",
        ],
    })
}

/// Simulation is separate from a static estimate and retains rejected receipts.
#[derive(Debug)]
pub struct InvokeSimulationReport {
    pub static_report: InvokePreflightReport,
    pub observed: chain_vm_api::CapacityObservation,
    pub receipt: crate::abi::TransactionReceipt,
    pub limitations: Vec<&'static str>,
}

impl InvokeSimulationReport {
    /// JSON for tools: unknown usage stays null; receipts retain the actual
    /// execution/commit outcome. No single all-branches capacity PASS is emitted.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        use chain_vm_api::CapacityObservationSource;
        use txplane_abi::suite::stable_v1::{
            capacity_observation::{EVENT_BYTES_LIMIT, EVENT_COUNT_LIMIT, WRITE_EPOCH_LIMIT},
            frame_history::FRAME_HISTORY_CAPACITY,
            ledger::MAX_GRANTS,
        };
        let terminal =
            self.observed.source == Some(CapacityObservationSource::GuestTerminalSnapshot);
        let observed = |used: Option<u32>, limit: usize, source: &str| {
            serde_json::json!({
                "used": used, "limit": limit, "source": source,
                "status": if used.is_some() { "OBSERVED" } else { "NOT_OBSERVED" },
                "within_limit": used.map(|n| n as usize <= limit),
            })
        };
        serde_json::json!({
            "schema_version": 1,
            "static": self.static_report,
            "simulation_status": format!("{:?}", self.receipt.status),
            "observation_source": self.observed.source.map(|source| format!("{source:?}")),
            "terminal_boundary": self.observed.terminal_boundary.map(|boundary| format!("{boundary:?}")),
            "frames": observed(self.observed.frames, FRAME_HISTORY_CAPACITY, if terminal { "Guest terminal cumulative frame allocations, including root" } else { "legacy frame history, or unavailable" }),
            "grants": observed(self.observed.grants, MAX_GRANTS, if terminal { "Guest terminal cumulative grant allocations" } else { "last published grant authority snapshot; may precede terminal failure, or unavailable" }),
            "write_epochs": observed(self.observed.write_epochs, WRITE_EPOCH_LIMIT as usize, "Guest terminal allocated WriteEpoch rows before rollback; clean/closed rows included; reused provenance does not allocate a row"),
            "events": observed(self.observed.events, EVENT_COUNT_LIMIT as usize, "Guest terminal successful event appends before rollback"),
            "event_bytes": observed(self.observed.event_bytes, EVENT_BYTES_LIMIT as usize, "Guest terminal appended topics + payload bytes before rollback; excludes headers and rejected appends"),
            "retained_events": self.receipt.event_materials.iter().map(|e| serde_json::json!({
                "source_frame_id": e.source_frame_id, "emitter_contract_handle": e.emitter_contract_handle,
                "topics_bytes": e.topics.len(), "payload_bytes": e.payload.len(),
            })).collect::<Vec<_>>(),
            "retained_event_bytes": self.receipt.event_materials.iter().map(|e| e.topics.len() + e.payload.len()).sum::<usize>(),
            "limitations": self.limitations,
        })
    }
}
