//! Compatibility facade over the canonical codecs in `txplane_abi`.

use core::fmt;

use txplane_abi::{
    suite::stable_v1::effect::{
        EffectAbiError, EffectField, EffectRegion, EffectStageError, EpochReference,
        OwnershipReference, validate_effect_stage_request as shared_validate_effect,
        validate_failure_material as shared_validate_failure,
    },
    suite::stable_v1::ledger::encode_effect_stage_with_ownership_into as shared_encode_effect,
    suite::stable_v1::ledger::{
        LedgerLayoutError, TxExecutionInputPartsV1,
        encode_tx_execution_input_into as shared_encode_tx,
        tx_execution_input_encoded_len as shared_tx_len,
        validate_tx_execution_input as shared_validate_tx,
    },
};

#[allow(clippy::wildcard_imports)]
use super::model::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AbiError {
    WrongSize { expected: usize, actual: usize },
    Truncated,
    IntegerOverflow,
    InvalidField(&'static str),
    InvalidOffset(&'static str),
    InvalidReference(&'static str),
    NonCanonicalOrder(&'static str),
    NonZeroPadding,
    TrailingBytes,
}

impl fmt::Display for AbiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongSize { expected, actual } => {
                write!(f, "wrong size: expected {expected}, got {actual}")
            }
            Self::Truncated => f.write_str("truncated ABI value"),
            Self::IntegerOverflow => f.write_str("ABI integer overflow"),
            Self::InvalidField(name) => write!(f, "invalid field: {name}"),
            Self::InvalidOffset(name) => write!(f, "invalid offset: {name}"),
            Self::InvalidReference(name) => write!(f, "invalid reference: {name}"),
            Self::NonCanonicalOrder(name) => write!(f, "non-canonical order: {name}"),
            Self::NonZeroPadding => f.write_str("non-zero alignment padding"),
            Self::TrailingBytes => f.write_str("unexplained trailing bytes"),
        }
    }
}

impl std::error::Error for AbiError {}

fn ledger_error(error: LedgerLayoutError) -> AbiError {
    match error {
        LedgerLayoutError::Truncated => AbiError::Truncated,
        LedgerLayoutError::Header | LedgerLayoutError::Reserved | LedgerLayoutError::Kind => {
            AbiError::InvalidField("transaction input")
        }
        LedgerLayoutError::Alignment
        | LedgerLayoutError::EmptyArrayRule
        | LedgerLayoutError::OverlapOrOrder => AbiError::InvalidOffset("transaction input"),
        LedgerLayoutError::Range => AbiError::IntegerOverflow,
        LedgerLayoutError::Padding => AbiError::NonZeroPadding,
        LedgerLayoutError::Trailing => AbiError::TrailingBytes,
        LedgerLayoutError::Index => AbiError::InvalidReference("transaction input"),
        LedgerLayoutError::Sort => AbiError::NonCanonicalOrder("transaction input"),
        LedgerLayoutError::Rights => AbiError::InvalidField("grant rights"),
        LedgerLayoutError::Conflict => AbiError::InvalidField("already bound"),
    }
}

fn effect_region(region: EffectRegion) -> &'static str {
    match region {
        EffectRegion::ObjectMaterials => "object materials",
        EffectRegion::WriteEpochs => "write epochs",
        EffectRegion::OwnershipMaterials => "ownership materials",
        EffectRegion::EventMaterials => "event materials",
        EffectRegion::RootResult => "root result",
        EffectRegion::ObjectProjections => "root object projections",
        EffectRegion::RecipientBytes => "recipient bytes",
    }
}

fn effect_field(field: EffectField) -> &'static str {
    match field {
        EffectField::HeaderSize => "header_size",
        EffectField::RootResultReserved => "root result reserved",
        EffectField::CreateObjectTypeId => "CREATE object_type_id",
        EffectField::CreateMaterializationRef => "CREATE materialization_ref",
        EffectField::UpdateObjectTypeId => "UPDATE object_type_id",
        EffectField::UpdateMaterializationRef => "UPDATE materialization_ref",
        EffectField::DeleteMaterialization => "DELETE materialization",
        EffectField::LedgerOperation => "ledger operation",
        EffectField::WriteEpochFlags => "write epoch flags",
        EffectField::CreateOwnershipRef => "CREATE ownership_ref",
        EffectField::DeleteOwnershipRef => "DELETE ownership_ref",
        EffectField::RecipientForm => "recipient_form",
        EffectField::RecipientLength => "recipient length",
        EffectField::EventTopics => "event topics address/length",
        EffectField::EventPayload => "event payload address/length",
        EffectField::RootResultRange => "root result address/length",
        EffectField::FailureReserved => "failure reserved",
        EffectField::FailureKind => "failure kind",
        EffectField::PanicMessageTuple => "panic message tuple",
        EffectField::NonPanicMessage => "non-panic message",
    }
}

fn effect_error(error: EffectAbiError) -> AbiError {
    match error {
        EffectAbiError::WrongSize { expected, actual } => AbiError::WrongSize {
            expected: expected as usize,
            actual: actual as usize,
        },
        EffectAbiError::Truncated => AbiError::Truncated,
        EffectAbiError::TrailingBytes => AbiError::TrailingBytes,
        EffectAbiError::IntegerOverflow => AbiError::IntegerOverflow,
        EffectAbiError::InvalidField(field) => AbiError::InvalidField(effect_field(field)),
        EffectAbiError::InvalidOffset(region) => AbiError::InvalidOffset(effect_region(region)),
        EffectAbiError::InvalidReference(reference) => {
            AbiError::InvalidReference(match reference {
                EpochReference::EmptyInterval => "empty write epoch interval",
                EpochReference::Partition => "write epoch partition",
                EpochReference::Orphans => "orphan write epochs",
            })
        }
        EffectAbiError::InvalidOwnership(reference) => {
            AbiError::InvalidReference(match reference {
                OwnershipReference::OutOfRange => "ownership_ref",
                OwnershipReference::Duplicate => "shared ownership material",
                OwnershipReference::Orphans => "orphan ownership materials",
                OwnershipReference::RecipientRange => "recipient bytes",
            })
        }
        EffectAbiError::NonCanonicalOrder(region) => {
            AbiError::NonCanonicalOrder(effect_region(region))
        }
    }
}

fn stage_error(error: EffectStageError) -> AbiError {
    match error {
        EffectStageError::Truncated => AbiError::Truncated,
        EffectStageError::TrailingBytes => AbiError::TrailingBytes,
        EffectStageError::IntegerOverflow => AbiError::IntegerOverflow,
        EffectStageError::OutputTooSmall { required, actual } => AbiError::WrongSize {
            expected: required as usize,
            actual,
        },
        EffectStageError::InvalidOffset(_) => AbiError::InvalidOffset("effect stage"),
        EffectStageError::NonCanonicalObjectOrder
        | EffectStageError::NonCanonicalProjectionOrder => {
            AbiError::NonCanonicalOrder("effect stage")
        }
        EffectStageError::InvalidEpochPartition | EffectStageError::InvalidOwnershipReference => {
            AbiError::InvalidReference("effect stage")
        }
        _ => AbiError::InvalidField("effect stage"),
    }
}

/// Compatibility helper retained for callers that operate on standalone fixed records.
/// Implementations delegate directly to the shared record methods.
pub trait FixedWireV1: Sized {
    const SIZE: usize;
    fn encode_fixed(&self) -> Vec<u8>;
    fn decode_fixed(bytes: &[u8]) -> Result<Self, AbiError>;
}

macro_rules! shared_fixed_wire {
    ($type:ty, $size:expr) => {
        impl FixedWireV1 for $type {
            const SIZE: usize = $size;

            fn encode_fixed(&self) -> Vec<u8> {
                self.to_le_bytes().to_vec()
            }

            fn decode_fixed(bytes: &[u8]) -> Result<Self, AbiError> {
                if bytes.len() != $size {
                    return Err(AbiError::WrongSize {
                        expected: $size,
                        actual: bytes.len(),
                    });
                }
                Self::from_le_bytes(bytes).ok_or(AbiError::Truncated)
            }
        }
    };
}

shared_fixed_wire!(GasPaymentV1, GAS_PAYMENT_V1_SIZE);
shared_fixed_wire!(TxExecutionInputHeaderV1, TX_EXECUTION_INPUT_HEADER_V1_SIZE);
shared_fixed_wire!(RootCallV1, ROOT_CALL_V1_SIZE);
shared_fixed_wire!(ContractImportV1, CONTRACT_IMPORT_V1_SIZE);
shared_fixed_wire!(CallBindingImportV1, CALL_BINDING_IMPORT_V1_SIZE);
shared_fixed_wire!(ObjectImportV1, OBJECT_IMPORT_V1_SIZE);
shared_fixed_wire!(BoundStateAccessV1, BOUND_STATE_ACCESS_V1_SIZE);
shared_fixed_wire!(RootArgumentAccessV1, ROOT_ARGUMENT_ACCESS_V1_SIZE);
shared_fixed_wire!(EnvironmentV1, ENVIRONMENT_V1_SIZE);
shared_fixed_wire!(ObjectMaterialV1, OBJECT_MATERIAL_V1_SIZE);
shared_fixed_wire!(WriteEpochMaterialV1, WRITE_EPOCH_MATERIAL_V1_SIZE);
shared_fixed_wire!(OwnershipMaterialV1, OWNERSHIP_MATERIAL_V1_SIZE);
shared_fixed_wire!(EventMaterialV1, EVENT_MATERIAL_V1_SIZE);
shared_fixed_wire!(RootObjectProjectionV1, ROOT_OBJECT_PROJECTION_V1_SIZE);
shared_fixed_wire!(RootResultMaterialV1, ROOT_RESULT_MATERIAL_V1_SIZE);
shared_fixed_wire!(EffectStageRequestHeaderV1, EFFECT_STAGE_REQUEST_V1_SIZE);
shared_fixed_wire!(FailureMaterialV1, FAILURE_MATERIAL_V1_SIZE);

fn tx_parts(value: &TxExecutionInputV1) -> TxExecutionInputPartsV1<'_> {
    TxExecutionInputPartsV1 {
        root_contract_handle: value.root_contract_handle,
        entry_id: value.entry_id,
        contract_imports: &value.contract_imports,
        event_declarations: &value.event_declarations,
        call_bindings: &value.call_bindings,
        object_imports: &value.object_imports,
        bound_state_access: &value.bound_state_access,
        root_argument_access: &value.root_argument_access,
        block_height: value.block_height,
        epoch: value.epoch,
        timestamp: value.timestamp,
        entry_metadata: &value.entry_metadata,
        root_arguments: &value.root_arguments,
        sender: &value.sender,
        tx_identity: &value.tx_identity,
    }
}

pub fn validate_tx_execution_input(value: &TxExecutionInputV1) -> Result<(), AbiError> {
    shared_tx_len(&tx_parts(value))
        .map(|_| ())
        .map_err(ledger_error)
}

pub fn encode_tx_execution_input(value: &TxExecutionInputV1) -> Result<Vec<u8>, AbiError> {
    let parts = tx_parts(value);
    let len = shared_tx_len(&parts).map_err(ledger_error)?;
    let mut bytes = vec![0; len as usize];
    shared_encode_tx(&mut bytes, &parts).map_err(ledger_error)?;
    Ok(bytes)
}

pub fn decode_tx_execution_input(bytes: &[u8]) -> Result<TxExecutionInputV1, AbiError> {
    let view = shared_validate_tx(bytes).map_err(ledger_error)?;
    let header = view.header();
    let root = view.root_call();
    let environment = view.environment();
    let value = TxExecutionInputV1 {
        event_declarations: (0..header.event_declaration_count)
            .map(|i| view.event_declaration(i).ok_or(AbiError::Truncated))
            .collect::<Result<_, _>>()?,
        root_contract_handle: root.root_contract_handle,
        entry_id: root.entry_id,
        contract_imports: (0..header.contract_import_count)
            .map(|index| view.contract_import(index).ok_or(AbiError::Truncated))
            .collect::<Result<_, _>>()?,
        call_bindings: (0..header.call_binding_count)
            .map(|index| view.call_binding(index).ok_or(AbiError::Truncated))
            .collect::<Result<_, _>>()?,
        object_imports: (0..header.object_import_count)
            .map(|index| view.object_import(index).ok_or(AbiError::Truncated))
            .collect::<Result<_, _>>()?,
        bound_state_access: (0..header.bound_state_access_count)
            .map(|index| view.bound_state_access(index).ok_or(AbiError::Truncated))
            .collect::<Result<_, _>>()?,
        root_argument_access: (0..header.root_argument_access_count)
            .map(|index| view.root_argument_access(index).ok_or(AbiError::Truncated))
            .collect::<Result<_, _>>()?,
        block_height: environment.block_height(),
        epoch: environment.epoch(),
        timestamp: environment.timestamp(),
        entry_metadata: view.entry_metadata().to_vec(),
        root_arguments: view.root_arguments().to_vec(),
        sender: view.sender().to_vec(),
        tx_identity: view.tx_identity().to_vec(),
    };
    validate_tx_execution_input(&value)?;
    Ok(value)
}

fn effect_recipients(value: &EffectStageRequestV1) -> Result<Vec<&[u8]>, AbiError> {
    let mut cursor = 0usize;
    let mut recipients = Vec::with_capacity(value.ownership_materials.len());
    for ownership in &value.ownership_materials {
        let len =
            usize::try_from(ownership.recipient_length).map_err(|_| AbiError::IntegerOverflow)?;
        let end = cursor.checked_add(len).ok_or(AbiError::IntegerOverflow)?;
        recipients.push(
            value
                .recipient_bytes
                .get(cursor..end)
                .ok_or(AbiError::InvalidReference("recipient bytes"))?,
        );
        cursor = end;
    }
    if cursor != value.recipient_bytes.len() {
        return Err(AbiError::InvalidReference("recipient bytes"));
    }
    Ok(recipients)
}

fn encode_effect(value: &EffectStageRequestV1) -> Result<Vec<u8>, AbiError> {
    let recipients = effect_recipients(value)?;
    let fixed = EFFECT_STAGE_REQUEST_V1_SIZE
        .checked_add(
            value
                .object_materials
                .len()
                .checked_mul(OBJECT_MATERIAL_V1_SIZE)
                .ok_or(AbiError::IntegerOverflow)?,
        )
        .and_then(|size| {
            size.checked_add(
                value
                    .write_epochs
                    .len()
                    .checked_mul(WRITE_EPOCH_MATERIAL_V1_SIZE)?,
            )
        })
        .and_then(|size| {
            size.checked_add(
                value
                    .ownership_materials
                    .len()
                    .checked_mul(OWNERSHIP_MATERIAL_V1_SIZE)?,
            )
        })
        .and_then(|size| {
            size.checked_add(
                value
                    .event_materials
                    .len()
                    .checked_mul(EVENT_MATERIAL_V1_SIZE)?,
            )
        })
        .and_then(|size| size.checked_add(ROOT_RESULT_MATERIAL_V1_SIZE))
        .and_then(|size| {
            size.checked_add(
                value
                    .object_projections
                    .len()
                    .checked_mul(ROOT_OBJECT_PROJECTION_V1_SIZE)?,
            )
        })
        .ok_or(AbiError::IntegerOverflow)?;
    let total = fixed
        .checked_add(value.recipient_bytes.len())
        .ok_or(AbiError::IntegerOverflow)?;
    let mut bytes = vec![0; total];
    let root = RootResultMaterialV1 {
        root_memory_view_id: value.root_memory_view_id,
        result_address: value.result_address,
        result_length: value.result_length,
        object_projections_offset: 0,
        object_projection_count: 0,
        reserved: 0,
    };
    let written = shared_encode_effect(
        &mut bytes,
        &value.object_materials,
        &value.write_epochs,
        &value.ownership_materials,
        &recipients,
        &value.event_materials,
        root,
        &value.object_projections,
    )
    .map_err(stage_error)?;
    bytes.truncate(written as usize);
    Ok(bytes)
}

pub fn validate_effect_stage_request(value: &EffectStageRequestV1) -> Result<(), AbiError> {
    let bytes = encode_effect(value)?;
    shared_validate_effect(&bytes)
        .map(|_| ())
        .map_err(stage_error)
}

pub fn encode_effect_stage_request(value: &EffectStageRequestV1) -> Result<Vec<u8>, AbiError> {
    let bytes = encode_effect(value)?;
    shared_validate_effect(&bytes).map_err(stage_error)?;
    Ok(bytes)
}

pub fn decode_effect_stage_request(bytes: &[u8]) -> Result<EffectStageRequestV1, AbiError> {
    let view = shared_validate_effect(bytes).map_err(stage_error)?;
    Ok(EffectStageRequestV1 {
        object_materials: view.object_materials().collect(),
        write_epochs: view.write_epochs().collect(),
        ownership_materials: view.ownership_materials().collect(),
        event_materials: view.event_materials().collect(),
        root_memory_view_id: view.root_result.root_memory_view_id,
        result_address: view.root_result.result_address,
        result_length: view.root_result.result_length,
        object_projections: view.object_projections().collect(),
        recipient_bytes: view.recipient_segment().to_vec(),
    })
}

pub fn validate_failure_material(value: &FailureMaterialV1) -> Result<(), AbiError> {
    shared_validate_failure(&value.to_le_bytes())
        .map(|_| ())
        .map_err(effect_error)
}

pub fn encode_failure_material(value: &FailureMaterialV1) -> Result<Vec<u8>, AbiError> {
    validate_failure_material(value)?;
    Ok(value.to_le_bytes().to_vec())
}

pub fn decode_failure_material(bytes: &[u8]) -> Result<FailureMaterialV1, AbiError> {
    shared_validate_failure(bytes).map_err(effect_error)
}
