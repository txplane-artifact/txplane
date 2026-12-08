//! Stable effect material: 40/8/8 layout with one encoder and validator.
mod rows;
pub(crate) mod wire;
pub use rows::*;
use wire::wire_struct;

pub const OBJECT_MATERIAL_V1_SIZE: usize = 40;
pub const WRITE_EPOCH_MATERIAL_V1_SIZE: usize = 8;
pub const ROOT_OBJECT_PROJECTION_V1_SIZE: usize = 8;

pub type LedgerOperationV1 = u32;
pub const LEDGER_CREATE: LedgerOperationV1 = 1;
pub const LEDGER_UPDATE: LedgerOperationV1 = 2;
pub const LEDGER_DELETE: LedgerOperationV1 = 3;

pub const INVALID_OBJECT_ID: u32 = u32::MAX;
pub const INVALID_GRANT_ID: u32 = u32::MAX;
pub const INVALID_FRAME_ID: u32 = u32::MAX;
pub const INVALID_OBJECT_TYPE_ID: u32 = u32::MAX;
pub const PAGE_SPAN_HANDLE_MAX: u32 = 0x7fff_ffff;

pub type RecipientFormV1 = u32;
pub const RECIPIENT_ADDRESS: RecipientFormV1 = 1;
pub const RECIPIENT_CONTRACT: RecipientFormV1 = 2;
pub const RECIPIENT_OBJECT: RecipientFormV1 = 3;
pub const RECIPIENT_SHARED: RecipientFormV1 = 4;
pub const RECIPIENT_IMMUTABLE: RecipientFormV1 = 5;
pub const RECIPIENT_ADDRESS_LEN: u32 = 32;
pub const RECIPIENT_CONTRACT_LEN: u32 = 4;

/// One object selected by the Mini-kernel for final effect checking.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjectMaterialV1 {
    pub object_id: u32,
    pub operation: u32,
    /// Valid for CREATE, UPDATE and DELETE.
    pub object_type_id: u32,
    /// Current PageSpanHandle for CREATE/UPDATE; zero for DELETE.
    pub materialization_ref: u32,
    pub logical_length: u32,
    pub write_epoch_first: u32,
    pub write_epoch_count: u32,
    /// One-based index; zero means ownership did not change.
    pub ownership_ref: u32,
    /// DELETE-only consumed natural-owner Grant.
    pub lifecycle_grant_id: u32,
    /// DELETE-only source Frame.
    pub lifecycle_frame_id: u32,
}

/// Optional LINEAGE provenance. Actual-write state remains Host-private.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteEpochMaterialV1 {
    pub grant_id: u32,
    pub source_frame_id: u32,
}

/// One object-valued position in the root result.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RootObjectProjectionV1 {
    /// Index among all declared return values, including ordinary values.
    pub value_path_id: u32,
    pub object_id: u32,
}

wire_struct!(
    ObjectMaterialV1,
    40,
    [
        object_id,
        operation,
        object_type_id,
        materialization_ref,
        logical_length,
        write_epoch_first,
        write_epoch_count,
        ownership_ref,
        lifecycle_grant_id,
        lifecycle_frame_id,
    ]
);
wire_struct!(WriteEpochMaterialV1, 8, [grant_id, source_frame_id]);
wire_struct!(RootObjectProjectionV1, 8, [value_path_id, object_id]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectRecordError {
    WrongSize { expected: usize, actual: usize },
    InvalidObject,
    InvalidObjectType,
    InvalidOperation,
    InvalidMaterialization,
    InvalidOwnership,
    InvalidLifecycle,
    InvalidGrant,
    InvalidFrame,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectStageRegion {
    ObjectMaterials,
    WriteEpochs,
    OwnershipMaterials,
    EventMaterials,
    RootResult,
    ObjectProjections,
    RecipientBytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectStageError {
    Truncated,
    TrailingBytes,
    IntegerOverflow,
    OutputTooSmall { required: u32, actual: usize },
    RecipientCountMismatch,
    InvalidHeaderSize,
    InvalidOffset(EffectStageRegion),
    InvalidRecord(EffectRecordError),
    InvalidRootResult,
    InvalidEvent,
    NonCanonicalObjectOrder,
    NonCanonicalProjectionOrder,
    InvalidEpochPartition,
    InvalidOwnershipReference,
    InvalidRecipient,
}

/// Structurally validated 40/8/8 stage request borrowing its source bytes.
#[derive(Clone, Copy, Debug)]
pub struct EffectStageRequestV1<'a> {
    bytes: &'a [u8],
    pub header: EffectStageRequestHeaderV1,
    pub root_result: RootResultMaterialV1,
    recipient_segment_offset: u32,
}

#[derive(Clone, Copy, Debug)]
struct FixedRecords<'a, const STRIDE: usize> {
    bytes: &'a [u8],
    next: usize,
    end: usize,
}

impl<'a, const STRIDE: usize> FixedRecords<'a, STRIDE> {
    fn new(bytes: &'a [u8], offset: u32, count: u32) -> Self {
        let start = offset as usize;
        let end = start.saturating_add((count as usize).saturating_mul(STRIDE));
        Self {
            bytes,
            next: start,
            end: end.min(bytes.len()),
        }
    }

    fn take(&mut self) -> Option<&'a [u8]> {
        let stop = self.next.checked_add(STRIDE)?;
        if stop > self.end {
            return None;
        }
        let record = self.bytes.get(self.next..stop)?;
        self.next = stop;
        Some(record)
    }
}

macro_rules! record_iterator {
    ($name:ident, $stride:expr, $record:ty) => {
        #[derive(Clone, Copy, Debug)]
        pub struct $name<'a>(FixedRecords<'a, $stride>);

        impl<'a> Iterator for $name<'a> {
            type Item = $record;

            fn next(&mut self) -> Option<Self::Item> {
                self.0.take().and_then(<$record>::from_le_bytes)
            }
        }
    };
}

record_iterator!(ObjectMaterials, 40, ObjectMaterialV1);
record_iterator!(WriteEpochs, 8, WriteEpochMaterialV1);
record_iterator!(OwnershipMaterials, 24, OwnershipMaterialV1);
record_iterator!(EventMaterials, 28, EventMaterialV1);
record_iterator!(ObjectProjections, 8, RootObjectProjectionV1);

impl<'a> EffectStageRequestV1<'a> {
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub fn object_materials(&self) -> ObjectMaterials<'a> {
        ObjectMaterials(FixedRecords::new(
            self.bytes,
            self.header.object_materials_offset,
            self.header.object_material_count,
        ))
    }

    pub fn write_epochs(&self) -> WriteEpochs<'a> {
        WriteEpochs(FixedRecords::new(
            self.bytes,
            self.header.write_epochs_offset,
            self.header.write_epoch_count,
        ))
    }

    pub fn ownership_materials(&self) -> OwnershipMaterials<'a> {
        OwnershipMaterials(FixedRecords::new(
            self.bytes,
            self.header.ownership_materials_offset,
            self.header.ownership_material_count,
        ))
    }

    pub fn event_materials(&self) -> EventMaterials<'a> {
        EventMaterials(FixedRecords::new(
            self.bytes,
            self.header.event_materials_offset,
            self.header.event_material_count,
        ))
    }

    pub fn object_projections(&self) -> ObjectProjections<'a> {
        ObjectProjections(FixedRecords::new(
            self.bytes,
            self.root_result.object_projections_offset,
            self.root_result.object_projection_count,
        ))
    }

    pub fn epochs_of(&self, material: &ObjectMaterialV1) -> WriteEpochs<'a> {
        let offset = self.header.write_epochs_offset.saturating_add(
            material
                .write_epoch_first
                .saturating_mul(WriteEpochMaterialV1::BYTE_LEN as u32),
        );
        WriteEpochs(FixedRecords::new(
            self.bytes,
            offset,
            material.write_epoch_count,
        ))
    }

    pub fn ownership_of(&self, material: &ObjectMaterialV1) -> Option<OwnershipMaterialV1> {
        self.ownership_materials()
            .nth(material.ownership_ref.checked_sub(1)? as usize)
    }

    pub fn recipient_segment(&self) -> &'a [u8] {
        self.bytes
            .get(self.recipient_segment_offset as usize..)
            .unwrap_or(&[])
    }

    pub fn recipient_of(&self, material: &OwnershipMaterialV1) -> &'a [u8] {
        let start = material.recipient_offset as usize;
        let end = start.saturating_add(material.recipient_length as usize);
        self.bytes.get(start..end).unwrap_or(&[])
    }
}

impl ObjectMaterialV1 {
    /// Decode one table row, rejecting both truncation and retired wider/narrower rows.
    pub fn from_exact_le_bytes(bytes: &[u8]) -> Result<Self, EffectRecordError> {
        if bytes.len() != Self::BYTE_LEN {
            return Err(EffectRecordError::WrongSize {
                expected: Self::BYTE_LEN,
                actual: bytes.len(),
            });
        }
        Self::from_le_bytes(bytes).ok_or(EffectRecordError::WrongSize {
            expected: Self::BYTE_LEN,
            actual: bytes.len(),
        })
    }

    /// Validate operation-specific zero and authority rules that need no runtime table.
    pub fn validate_fixed(self) -> Result<(), EffectRecordError> {
        if self.object_id == INVALID_OBJECT_ID {
            return Err(EffectRecordError::InvalidObject);
        }
        if self.object_type_id == INVALID_OBJECT_TYPE_ID {
            return Err(EffectRecordError::InvalidObjectType);
        }
        match self.operation {
            LEDGER_CREATE => {
                if !valid_span(self.materialization_ref) {
                    return Err(EffectRecordError::InvalidMaterialization);
                }
                if self.ownership_ref == 0 {
                    return Err(EffectRecordError::InvalidOwnership);
                }
                if self.lifecycle_grant_id != INVALID_GRANT_ID
                    || self.lifecycle_frame_id != INVALID_FRAME_ID
                {
                    return Err(EffectRecordError::InvalidLifecycle);
                }
            }
            LEDGER_UPDATE => {
                if !valid_span(self.materialization_ref) {
                    return Err(EffectRecordError::InvalidMaterialization);
                }
                if self.lifecycle_grant_id != INVALID_GRANT_ID
                    || self.lifecycle_frame_id != INVALID_FRAME_ID
                {
                    return Err(EffectRecordError::InvalidLifecycle);
                }
            }
            LEDGER_DELETE => {
                if self.materialization_ref != 0 || self.logical_length != 0 {
                    return Err(EffectRecordError::InvalidMaterialization);
                }
                if self.ownership_ref != 0 {
                    return Err(EffectRecordError::InvalidOwnership);
                }
                if self.lifecycle_grant_id == INVALID_GRANT_ID {
                    return Err(EffectRecordError::InvalidGrant);
                }
                if self.lifecycle_frame_id == INVALID_FRAME_ID {
                    return Err(EffectRecordError::InvalidFrame);
                }
            }
            _ => return Err(EffectRecordError::InvalidOperation),
        }
        Ok(())
    }
}

impl WriteEpochMaterialV1 {
    pub fn from_exact_le_bytes(bytes: &[u8]) -> Result<Self, EffectRecordError> {
        if bytes.len() != Self::BYTE_LEN {
            return Err(EffectRecordError::WrongSize {
                expected: Self::BYTE_LEN,
                actual: bytes.len(),
            });
        }
        Self::from_le_bytes(bytes).ok_or(EffectRecordError::WrongSize {
            expected: Self::BYTE_LEN,
            actual: bytes.len(),
        })
    }

    pub fn validate_fixed(self) -> Result<(), EffectRecordError> {
        if self.grant_id == INVALID_GRANT_ID {
            return Err(EffectRecordError::InvalidGrant);
        }
        if self.source_frame_id == INVALID_FRAME_ID {
            return Err(EffectRecordError::InvalidFrame);
        }
        Ok(())
    }
}

impl RootObjectProjectionV1 {
    pub fn from_exact_le_bytes(bytes: &[u8]) -> Result<Self, EffectRecordError> {
        if bytes.len() != Self::BYTE_LEN {
            return Err(EffectRecordError::WrongSize {
                expected: Self::BYTE_LEN,
                actual: bytes.len(),
            });
        }
        Self::from_le_bytes(bytes).ok_or(EffectRecordError::WrongSize {
            expected: Self::BYTE_LEN,
            actual: bytes.len(),
        })
    }

    pub fn validate_fixed(self) -> Result<(), EffectRecordError> {
        if self.object_id == INVALID_OBJECT_ID {
            return Err(EffectRecordError::InvalidObject);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
struct EffectStageLayout {
    object_materials_offset: u32,
    write_epochs_offset: u32,
    ownership_materials_offset: u32,
    event_materials_offset: u32,
    root_result_offset: u32,
    object_projections_offset: u32,
    recipient_bytes_offset: u32,
    total_size: u32,
}

/// Encode a canonical current-design Stage request without ownership changes.
///
/// The function is allocation-free and atomic on error: it validates every
/// input and computes every offset before modifying `buffer`.
pub fn encode_effect_stage_into(
    buffer: &mut [u8],
    objects: &[ObjectMaterialV1],
    epochs: &[WriteEpochMaterialV1],
    events: &[EventMaterialV1],
    root: RootResultMaterialV1,
    projections: &[RootObjectProjectionV1],
) -> Result<u32, EffectStageError> {
    encode_effect_stage_with_ownership_into(
        buffer,
        objects,
        epochs,
        &[],
        &[],
        events,
        root,
        projections,
    )
}

/// Encode one canonical 40/8/8 `EffectMaterialSet`.
///
/// `recipient_offset`, `object_projections_offset`, projection count and
/// reserved words are layout-owned fields and are canonicalized here. The
/// caller supplies each recipient's declared length, which must exactly match
/// the corresponding byte slice. No output byte changes unless the full
/// request is valid and fits in `buffer`.
#[allow(clippy::too_many_arguments)]
pub fn encode_effect_stage_with_ownership_into(
    buffer: &mut [u8],
    objects: &[ObjectMaterialV1],
    epochs: &[WriteEpochMaterialV1],
    ownerships: &[OwnershipMaterialV1],
    recipients: &[&[u8]],
    events: &[EventMaterialV1],
    root: RootResultMaterialV1,
    projections: &[RootObjectProjectionV1],
) -> Result<u32, EffectStageError> {
    if ownerships.len() != recipients.len() {
        return Err(EffectStageError::RecipientCountMismatch);
    }
    let layout = effect_stage_layout(objects, epochs, ownerships, recipients, events, projections)?;
    validate_encode_inputs(
        objects,
        epochs,
        ownerships,
        recipients,
        events,
        root,
        projections,
    )?;
    if layout.total_size as usize > buffer.len() {
        return Err(EffectStageError::OutputTooSmall {
            required: layout.total_size,
            actual: buffer.len(),
        });
    }

    let object_count = count_u32(objects.len())?;
    let epoch_count = count_u32(epochs.len())?;
    let ownership_count = count_u32(ownerships.len())?;
    let event_count = count_u32(events.len())?;
    let projection_count = count_u32(projections.len())?;
    let header = EffectStageRequestHeaderV1 {
        header_size: EffectStageRequestHeaderV1::BYTE_LEN as u32,
        total_size: layout.total_size,
        object_materials_offset: layout.object_materials_offset,
        object_material_count: object_count,
        write_epochs_offset: layout.write_epochs_offset,
        write_epoch_count: epoch_count,
        ownership_materials_offset: layout.ownership_materials_offset,
        ownership_material_count: ownership_count,
        event_materials_offset: layout.event_materials_offset,
        event_material_count: event_count,
        root_result_offset: layout.root_result_offset,
        root_result_size: RootResultMaterialV1::BYTE_LEN as u32,
    };
    let root = RootResultMaterialV1 {
        object_projections_offset: layout.object_projections_offset,
        object_projection_count: projection_count,
        reserved: 0,
        ..root
    };

    buffer[..layout.total_size as usize].fill(0);
    put_encoded(buffer, 0, header.to_le_bytes());
    write_records(
        buffer,
        layout.object_materials_offset,
        objects,
        ObjectMaterialV1::to_le_bytes,
    );
    write_records(
        buffer,
        layout.write_epochs_offset,
        epochs,
        WriteEpochMaterialV1::to_le_bytes,
    );

    let mut recipient_offset = layout.recipient_bytes_offset;
    for (index, (ownership, recipient)) in ownerships.iter().zip(recipients).enumerate() {
        let placed = OwnershipMaterialV1 {
            recipient_offset,
            ..*ownership
        };
        let record_offset =
            layout.ownership_materials_offset as usize + index * OwnershipMaterialV1::BYTE_LEN;
        put_encoded(buffer, record_offset, placed.to_le_bytes());
        let recipient_start = recipient_offset as usize;
        buffer[recipient_start..recipient_start + recipient.len()].copy_from_slice(recipient);
        recipient_offset += recipient.len() as u32;
    }

    write_records(
        buffer,
        layout.event_materials_offset,
        events,
        EventMaterialV1::to_le_bytes,
    );
    put_encoded(
        buffer,
        layout.root_result_offset as usize,
        root.to_le_bytes(),
    );
    write_records(
        buffer,
        layout.object_projections_offset,
        projections,
        RootObjectProjectionV1::to_le_bytes,
    );
    Ok(layout.total_size)
}

fn effect_stage_layout(
    objects: &[ObjectMaterialV1],
    epochs: &[WriteEpochMaterialV1],
    ownerships: &[OwnershipMaterialV1],
    recipients: &[&[u8]],
    events: &[EventMaterialV1],
    projections: &[RootObjectProjectionV1],
) -> Result<EffectStageLayout, EffectStageError> {
    let mut cursor = EffectStageRequestHeaderV1::BYTE_LEN as u32;
    let object_materials_offset = place_records(
        &mut cursor,
        count_u32(objects.len())?,
        ObjectMaterialV1::BYTE_LEN as u32,
    )?;
    let write_epochs_offset = place_records(
        &mut cursor,
        count_u32(epochs.len())?,
        WriteEpochMaterialV1::BYTE_LEN as u32,
    )?;
    let ownership_materials_offset = place_records(
        &mut cursor,
        count_u32(ownerships.len())?,
        OwnershipMaterialV1::BYTE_LEN as u32,
    )?;
    let event_materials_offset = place_records(
        &mut cursor,
        count_u32(events.len())?,
        EventMaterialV1::BYTE_LEN as u32,
    )?;
    let root_result_offset = cursor;
    cursor = advance(cursor, RootResultMaterialV1::BYTE_LEN as u32)?;
    let object_projections_offset = place_records(
        &mut cursor,
        count_u32(projections.len())?,
        RootObjectProjectionV1::BYTE_LEN as u32,
    )?;
    let recipient_bytes_offset = cursor;
    for recipient in recipients {
        cursor = advance(cursor, count_u32(recipient.len())?)?;
    }
    Ok(EffectStageLayout {
        object_materials_offset,
        write_epochs_offset,
        ownership_materials_offset,
        event_materials_offset,
        root_result_offset,
        object_projections_offset,
        recipient_bytes_offset,
        total_size: cursor,
    })
}

#[allow(clippy::too_many_arguments)]
fn validate_encode_inputs(
    objects: &[ObjectMaterialV1],
    epochs: &[WriteEpochMaterialV1],
    ownerships: &[OwnershipMaterialV1],
    recipients: &[&[u8]],
    events: &[EventMaterialV1],
    root: RootResultMaterialV1,
    projections: &[RootObjectProjectionV1],
) -> Result<(), EffectStageError> {
    let ownership_count = count_u32(ownerships.len())?;
    let mut previous_object = None;
    let mut epoch_cursor = 0u32;
    for (index, material) in objects.iter().enumerate() {
        if previous_object.is_some_and(|previous| previous >= material.object_id) {
            return Err(EffectStageError::NonCanonicalObjectOrder);
        }
        previous_object = Some(material.object_id);
        material
            .validate_fixed()
            .map_err(EffectStageError::InvalidRecord)?;
        if material.write_epoch_count == 0 {
            if material.write_epoch_first != 0 {
                return Err(EffectStageError::InvalidEpochPartition);
            }
        } else {
            if material.write_epoch_first != epoch_cursor {
                return Err(EffectStageError::InvalidEpochPartition);
            }
            epoch_cursor = advance(epoch_cursor, material.write_epoch_count)?;
        }
        if material.ownership_ref != 0
            && (material.ownership_ref > ownership_count
                || objects[..index]
                    .iter()
                    .any(|earlier| earlier.ownership_ref == material.ownership_ref))
        {
            return Err(EffectStageError::InvalidOwnershipReference);
        }
    }
    if epoch_cursor != count_u32(epochs.len())? {
        return Err(EffectStageError::InvalidEpochPartition);
    }
    for epoch in epochs {
        epoch
            .validate_fixed()
            .map_err(EffectStageError::InvalidRecord)?;
    }

    for (index, (ownership, recipient)) in ownerships.iter().zip(recipients).enumerate() {
        let reference = count_u32(index + 1)?;
        if !objects
            .iter()
            .any(|material| material.ownership_ref == reference)
        {
            return Err(EffectStageError::InvalidOwnershipReference);
        }
        if ownership.source_grant_id == INVALID_GRANT_ID
            || ownership.source_frame_id == INVALID_FRAME_ID
        {
            return Err(EffectStageError::InvalidRecipient);
        }
        let recipient_len = count_u32(recipient.len())?;
        if ownership.recipient_length != recipient_len {
            return Err(EffectStageError::InvalidRecipient);
        }
        match ownership.recipient_form {
            RECIPIENT_ADDRESS
                if ownership.bound_state_key == 0 && recipient_len == RECIPIENT_ADDRESS_LEN => {}
            RECIPIENT_CONTRACT if recipient_len == RECIPIENT_CONTRACT_LEN => {}
            RECIPIENT_OBJECT if ownership.bound_state_key == 0 && recipient_len == 4 => {}
            RECIPIENT_SHARED
                if ownership.bound_state_key == 0
                    && recipient_len == 8
                    && recipient.iter().all(|byte| *byte == 0) => {}
            RECIPIENT_IMMUTABLE
                if ownership.bound_state_key == 0
                    && recipient_len == 4
                    && recipient.iter().all(|byte| *byte == 0) => {}
            _ => return Err(EffectStageError::InvalidRecipient),
        }
    }

    for event in events {
        if (event.topics_address == 0) != (event.topics_length == 0)
            || (event.payload_address == 0) != (event.payload_length == 0)
            || !range_does_not_wrap(event.topics_address, event.topics_length)
            || !range_does_not_wrap(event.payload_address, event.payload_length)
        {
            return Err(EffectStageError::InvalidEvent);
        }
    }
    if (root.result_address == 0) != (root.result_length == 0)
        || !range_does_not_wrap(root.result_address, root.result_length)
    {
        return Err(EffectStageError::InvalidRootResult);
    }
    let mut previous_path = None;
    for projection in projections {
        projection
            .validate_fixed()
            .map_err(EffectStageError::InvalidRecord)?;
        if previous_path.is_some_and(|previous| previous >= projection.value_path_id) {
            return Err(EffectStageError::NonCanonicalProjectionOrder);
        }
        previous_path = Some(projection.value_path_id);
    }
    Ok(())
}

fn count_u32(value: usize) -> Result<u32, EffectStageError> {
    u32::try_from(value).map_err(|_| EffectStageError::IntegerOverflow)
}

fn place_records(cursor: &mut u32, count: u32, stride: u32) -> Result<u32, EffectStageError> {
    if count == 0 {
        return Ok(0);
    }
    let offset = *cursor;
    *cursor = advance(*cursor, segment_len(count, stride)?)?;
    Ok(offset)
}

fn put_encoded<const N: usize>(buffer: &mut [u8], offset: usize, bytes: [u8; N]) {
    buffer[offset..offset + N].copy_from_slice(&bytes);
}

fn write_records<T, const N: usize>(
    buffer: &mut [u8],
    offset: u32,
    records: &[T],
    encode: impl Fn(&T) -> [u8; N],
) {
    if records.is_empty() {
        return;
    }
    let mut cursor = offset as usize;
    for record in records {
        put_encoded(buffer, cursor, encode(record));
        cursor += N;
    }
}

/// Decode and validate the current-design Stage layout without consulting VM tables.
pub fn validate_effect_stage_request(
    bytes: &[u8],
) -> Result<EffectStageRequestV1<'_>, EffectStageError> {
    let header = fixed_record(
        bytes,
        0,
        EffectStageRequestHeaderV1::BYTE_LEN,
        EffectStageRequestHeaderV1::from_le_bytes,
    )?;
    if header.header_size != EffectStageRequestHeaderV1::BYTE_LEN as u32 {
        return Err(EffectStageError::InvalidHeaderSize);
    }
    let actual_len = u32::try_from(bytes.len()).map_err(|_| EffectStageError::IntegerOverflow)?;
    if header.total_size != actual_len {
        return Err(if header.total_size < actual_len {
            EffectStageError::TrailingBytes
        } else {
            EffectStageError::Truncated
        });
    }

    let mut cursor = EffectStageRequestHeaderV1::BYTE_LEN as u32;
    require_array(
        header.object_materials_offset,
        header.object_material_count,
        cursor,
        EffectStageRegion::ObjectMaterials,
    )?;
    cursor = advance(
        cursor,
        segment_len(
            header.object_material_count,
            ObjectMaterialV1::BYTE_LEN as u32,
        )?,
    )?;

    require_array(
        header.write_epochs_offset,
        header.write_epoch_count,
        cursor,
        EffectStageRegion::WriteEpochs,
    )?;
    cursor = advance(
        cursor,
        segment_len(
            header.write_epoch_count,
            WriteEpochMaterialV1::BYTE_LEN as u32,
        )?,
    )?;

    require_array(
        header.ownership_materials_offset,
        header.ownership_material_count,
        cursor,
        EffectStageRegion::OwnershipMaterials,
    )?;
    cursor = advance(
        cursor,
        segment_len(
            header.ownership_material_count,
            OwnershipMaterialV1::BYTE_LEN as u32,
        )?,
    )?;

    require_array(
        header.event_materials_offset,
        header.event_material_count,
        cursor,
        EffectStageRegion::EventMaterials,
    )?;
    cursor = advance(
        cursor,
        segment_len(
            header.event_material_count,
            EventMaterialV1::BYTE_LEN as u32,
        )?,
    )?;

    if header.root_result_offset != cursor
        || header.root_result_size != RootResultMaterialV1::BYTE_LEN as u32
    {
        return Err(EffectStageError::InvalidOffset(
            EffectStageRegion::RootResult,
        ));
    }
    let root_result = fixed_record(
        bytes,
        cursor,
        RootResultMaterialV1::BYTE_LEN,
        RootResultMaterialV1::from_le_bytes,
    )?;
    if root_result.reserved != 0 {
        return Err(EffectStageError::InvalidRootResult);
    }
    cursor = advance(cursor, RootResultMaterialV1::BYTE_LEN as u32)?;

    require_array(
        root_result.object_projections_offset,
        root_result.object_projection_count,
        cursor,
        EffectStageRegion::ObjectProjections,
    )?;
    cursor = advance(
        cursor,
        segment_len(
            root_result.object_projection_count,
            RootObjectProjectionV1::BYTE_LEN as u32,
        )?,
    )?;
    if cursor > actual_len {
        return Err(EffectStageError::Truncated);
    }
    if header.ownership_material_count == 0 && cursor != actual_len {
        return Err(EffectStageError::TrailingBytes);
    }

    let request = EffectStageRequestV1 {
        bytes,
        header,
        root_result,
        recipient_segment_offset: cursor,
    };
    validate_stage_contents(&request)?;
    Ok(request)
}

fn validate_stage_contents(request: &EffectStageRequestV1<'_>) -> Result<(), EffectStageError> {
    let mut previous_object = None;
    let mut epoch_cursor = 0u32;
    for material in request.object_materials() {
        if previous_object.is_some_and(|previous| previous >= material.object_id) {
            return Err(EffectStageError::NonCanonicalObjectOrder);
        }
        previous_object = Some(material.object_id);
        material
            .validate_fixed()
            .map_err(EffectStageError::InvalidRecord)?;
        if material.write_epoch_count == 0 {
            if material.write_epoch_first != 0 {
                return Err(EffectStageError::InvalidEpochPartition);
            }
        } else {
            if material.write_epoch_first != epoch_cursor {
                return Err(EffectStageError::InvalidEpochPartition);
            }
            epoch_cursor = advance(epoch_cursor, material.write_epoch_count)?;
        }
    }
    if epoch_cursor != request.header.write_epoch_count {
        return Err(EffectStageError::InvalidEpochPartition);
    }
    for epoch in request.write_epochs() {
        epoch
            .validate_fixed()
            .map_err(EffectStageError::InvalidRecord)?;
    }

    validate_ownership(request)?;

    for event in request.event_materials() {
        if (event.topics_address == 0) != (event.topics_length == 0)
            || (event.payload_address == 0) != (event.payload_length == 0)
            || !range_does_not_wrap(event.topics_address, event.topics_length)
            || !range_does_not_wrap(event.payload_address, event.payload_length)
        {
            return Err(EffectStageError::InvalidEvent);
        }
    }

    if (request.root_result.result_address == 0) != (request.root_result.result_length == 0)
        || !range_does_not_wrap(
            request.root_result.result_address,
            request.root_result.result_length,
        )
    {
        return Err(EffectStageError::InvalidRootResult);
    }
    let mut previous_path = None;
    for projection in request.object_projections() {
        projection
            .validate_fixed()
            .map_err(EffectStageError::InvalidRecord)?;
        if previous_path.is_some_and(|previous| previous >= projection.value_path_id) {
            return Err(EffectStageError::NonCanonicalProjectionOrder);
        }
        previous_path = Some(projection.value_path_id);
    }
    Ok(())
}

fn validate_ownership(request: &EffectStageRequestV1<'_>) -> Result<(), EffectStageError> {
    let count = request.header.ownership_material_count;
    for (index, material) in request.object_materials().enumerate() {
        if material.ownership_ref == 0 {
            continue;
        }
        if material.ownership_ref > count
            || request
                .object_materials()
                .take(index)
                .any(|earlier| earlier.ownership_ref == material.ownership_ref)
        {
            return Err(EffectStageError::InvalidOwnershipReference);
        }
    }

    let mut expected_recipient_offset = request.recipient_segment_offset;
    for (index, ownership) in request.ownership_materials().enumerate() {
        let reference = u32::try_from(index + 1).map_err(|_| EffectStageError::IntegerOverflow)?;
        if !request
            .object_materials()
            .any(|material| material.ownership_ref == reference)
        {
            return Err(EffectStageError::InvalidOwnershipReference);
        }
        if ownership.source_grant_id == INVALID_GRANT_ID
            || ownership.source_frame_id == INVALID_FRAME_ID
        {
            return Err(EffectStageError::InvalidRecipient);
        }
        match ownership.recipient_form {
            RECIPIENT_ADDRESS => {
                if ownership.bound_state_key != 0
                    || ownership.recipient_length != RECIPIENT_ADDRESS_LEN
                {
                    return Err(EffectStageError::InvalidRecipient);
                }
            }
            RECIPIENT_CONTRACT => {
                if ownership.recipient_length != RECIPIENT_CONTRACT_LEN {
                    return Err(EffectStageError::InvalidRecipient);
                }
            }
            RECIPIENT_OBJECT
                if ownership.bound_state_key == 0 && ownership.recipient_length == 4 => {}
            RECIPIENT_SHARED
                if ownership.bound_state_key == 0 && ownership.recipient_length == 8 => {}
            RECIPIENT_IMMUTABLE
                if ownership.bound_state_key == 0 && ownership.recipient_length == 4 => {}
            _ => return Err(EffectStageError::InvalidRecipient),
        }
        let end = ownership
            .recipient_offset
            .checked_add(ownership.recipient_length)
            .ok_or(EffectStageError::IntegerOverflow)?;
        if ownership.recipient_offset != expected_recipient_offset
            || end > request.header.total_size
        {
            return Err(EffectStageError::InvalidOffset(
                EffectStageRegion::RecipientBytes,
            ));
        }
        expected_recipient_offset = end;
    }
    if expected_recipient_offset != request.header.total_size {
        return Err(EffectStageError::InvalidOffset(
            EffectStageRegion::RecipientBytes,
        ));
    }
    Ok(())
}

fn fixed_record<T>(
    bytes: &[u8],
    offset: u32,
    len: usize,
    decode: impl Fn(&[u8]) -> Option<T>,
) -> Result<T, EffectStageError> {
    let start = offset as usize;
    let end = start
        .checked_add(len)
        .ok_or(EffectStageError::IntegerOverflow)?;
    decode(bytes.get(start..end).ok_or(EffectStageError::Truncated)?)
        .ok_or(EffectStageError::Truncated)
}

fn require_array(
    offset: u32,
    count: u32,
    expected: u32,
    region: EffectStageRegion,
) -> Result<(), EffectStageError> {
    if (count == 0 && offset != 0) || (count != 0 && offset != expected) || offset % 4 != 0 {
        return Err(EffectStageError::InvalidOffset(region));
    }
    Ok(())
}

fn segment_len(count: u32, stride: u32) -> Result<u32, EffectStageError> {
    count
        .checked_mul(stride)
        .ok_or(EffectStageError::IntegerOverflow)
}

fn advance(cursor: u32, length: u32) -> Result<u32, EffectStageError> {
    cursor
        .checked_add(length)
        .ok_or(EffectStageError::IntegerOverflow)
}

const fn range_does_not_wrap(address: u32, length: u32) -> bool {
    address.checked_add(length).is_some()
}

const fn valid_span(handle: u32) -> bool {
    handle != 0 && handle <= PAGE_SPAN_HANDLE_MAX
}

#[cfg(test)]
mod tests {
    use core::mem::{offset_of, size_of};
    use std::{vec, vec::Vec};

    use super::*;

    fn write_record(bytes: &mut [u8], offset: usize, record: &[u8]) {
        bytes[offset..offset + record.len()].copy_from_slice(record);
    }

    fn current_stage_bytes() -> Vec<u8> {
        const OBJECTS: u32 = 48;
        const EPOCHS: u32 = OBJECTS + 2 * OBJECT_MATERIAL_V1_SIZE as u32;
        const OWNERSHIPS: u32 = EPOCHS + WRITE_EPOCH_MATERIAL_V1_SIZE as u32;
        const ROOT: u32 = OWNERSHIPS + OwnershipMaterialV1::BYTE_LEN as u32;
        const PROJECTIONS: u32 = ROOT + RootResultMaterialV1::BYTE_LEN as u32;
        const RECIPIENT: u32 = PROJECTIONS + ROOT_OBJECT_PROJECTION_V1_SIZE as u32;
        const TOTAL: u32 = RECIPIENT + RECIPIENT_CONTRACT_LEN;

        let header = EffectStageRequestHeaderV1 {
            header_size: EffectStageRequestHeaderV1::BYTE_LEN as u32,
            total_size: TOTAL,
            object_materials_offset: OBJECTS,
            object_material_count: 2,
            write_epochs_offset: EPOCHS,
            write_epoch_count: 1,
            ownership_materials_offset: OWNERSHIPS,
            ownership_material_count: 1,
            event_materials_offset: 0,
            event_material_count: 0,
            root_result_offset: ROOT,
            root_result_size: RootResultMaterialV1::BYTE_LEN as u32,
        };
        let update = ObjectMaterialV1 {
            object_id: 0,
            operation: LEDGER_UPDATE,
            object_type_id: 7,
            materialization_ref: 1,
            logical_length: 5,
            write_epoch_first: 0,
            write_epoch_count: 1,
            ownership_ref: 1,
            lifecycle_grant_id: INVALID_GRANT_ID,
            lifecycle_frame_id: INVALID_FRAME_ID,
        };
        let delete = ObjectMaterialV1 {
            object_id: 1,
            operation: LEDGER_DELETE,
            object_type_id: 8,
            materialization_ref: 0,
            logical_length: 0,
            write_epoch_first: 0,
            write_epoch_count: 0,
            ownership_ref: 0,
            lifecycle_grant_id: 3,
            lifecycle_frame_id: 0,
        };
        let epoch = WriteEpochMaterialV1 {
            grant_id: 2,
            source_frame_id: 0,
        };
        let ownership = OwnershipMaterialV1 {
            source_grant_id: 4,
            source_frame_id: 0,
            bound_state_key: 0,
            recipient_form: RECIPIENT_CONTRACT,
            recipient_offset: RECIPIENT,
            recipient_length: RECIPIENT_CONTRACT_LEN,
        };
        let root = RootResultMaterialV1 {
            root_memory_view_id: 1,
            result_address: 0,
            result_length: 0,
            object_projections_offset: PROJECTIONS,
            object_projection_count: 1,
            reserved: 0,
        };
        let projection = RootObjectProjectionV1 {
            value_path_id: 0,
            object_id: 0,
        };

        let mut bytes = vec![0u8; TOTAL as usize];
        write_record(&mut bytes, 0, &header.to_le_bytes());
        write_record(&mut bytes, OBJECTS as usize, &update.to_le_bytes());
        write_record(
            &mut bytes,
            OBJECTS as usize + ObjectMaterialV1::BYTE_LEN,
            &delete.to_le_bytes(),
        );
        write_record(&mut bytes, EPOCHS as usize, &epoch.to_le_bytes());
        write_record(&mut bytes, OWNERSHIPS as usize, &ownership.to_le_bytes());
        write_record(&mut bytes, ROOT as usize, &root.to_le_bytes());
        write_record(&mut bytes, PROJECTIONS as usize, &projection.to_le_bytes());
        write_record(&mut bytes, RECIPIENT as usize, &9u32.to_le_bytes());
        bytes
    }

    #[test]
    fn current_design_layout_is_exactly_40_8_8() {
        assert_eq!(size_of::<ObjectMaterialV1>(), 40);
        assert_eq!(offset_of!(ObjectMaterialV1, object_id), 0);
        assert_eq!(offset_of!(ObjectMaterialV1, operation), 4);
        assert_eq!(offset_of!(ObjectMaterialV1, object_type_id), 8);
        assert_eq!(offset_of!(ObjectMaterialV1, materialization_ref), 12);
        assert_eq!(offset_of!(ObjectMaterialV1, logical_length), 16);
        assert_eq!(offset_of!(ObjectMaterialV1, write_epoch_first), 20);
        assert_eq!(offset_of!(ObjectMaterialV1, write_epoch_count), 24);
        assert_eq!(offset_of!(ObjectMaterialV1, ownership_ref), 28);
        assert_eq!(offset_of!(ObjectMaterialV1, lifecycle_grant_id), 32);
        assert_eq!(offset_of!(ObjectMaterialV1, lifecycle_frame_id), 36);

        assert_eq!(size_of::<WriteEpochMaterialV1>(), 8);
        assert_eq!(offset_of!(WriteEpochMaterialV1, grant_id), 0);
        assert_eq!(offset_of!(WriteEpochMaterialV1, source_frame_id), 4);

        assert_eq!(size_of::<RootObjectProjectionV1>(), 8);
        assert_eq!(offset_of!(RootObjectProjectionV1, value_path_id), 0);
        assert_eq!(offset_of!(RootObjectProjectionV1, object_id), 4);
    }

    #[test]
    fn fixed_records_have_manual_little_endian_goldens() {
        let object = ObjectMaterialV1 {
            object_id: 0x0102_0304,
            operation: LEDGER_DELETE,
            object_type_id: 0x1112_1314,
            materialization_ref: 0,
            logical_length: 0,
            write_epoch_first: 0x2122_2324,
            write_epoch_count: 0x3132_3334,
            ownership_ref: 0,
            lifecycle_grant_id: 0x4142_4344,
            lifecycle_frame_id: 0x5152_5354,
        };
        assert_eq!(
            object.to_le_bytes(),
            [
                0x04, 0x03, 0x02, 0x01, 0x03, 0, 0, 0, 0x14, 0x13, 0x12, 0x11, 0, 0, 0, 0, 0, 0, 0,
                0, 0x24, 0x23, 0x22, 0x21, 0x34, 0x33, 0x32, 0x31, 0, 0, 0, 0, 0x44, 0x43, 0x42,
                0x41, 0x54, 0x53, 0x52, 0x51,
            ]
        );
        let epoch = WriteEpochMaterialV1 {
            grant_id: 0x6162_6364,
            source_frame_id: 0x7172_7374,
        };
        assert_eq!(
            epoch.to_le_bytes(),
            [0x64, 0x63, 0x62, 0x61, 0x74, 0x73, 0x72, 0x71]
        );
        let projection = RootObjectProjectionV1 {
            value_path_id: 0x8182_8384,
            object_id: 0x9192_9394,
        };
        assert_eq!(
            projection.to_le_bytes(),
            [0x84, 0x83, 0x82, 0x81, 0x94, 0x93, 0x92, 0x91]
        );
    }

    #[test]
    fn retired_32_16_16_rows_fail_exact_decoding() {
        assert_eq!(
            ObjectMaterialV1::from_exact_le_bytes(&[0; 32]),
            Err(EffectRecordError::WrongSize {
                expected: 40,
                actual: 32,
            })
        );
        assert_eq!(
            WriteEpochMaterialV1::from_exact_le_bytes(&[0; 16]),
            Err(EffectRecordError::WrongSize {
                expected: 8,
                actual: 16,
            })
        );
        assert_eq!(
            RootObjectProjectionV1::from_exact_le_bytes(&[0; 16]),
            Err(EffectRecordError::WrongSize {
                expected: 8,
                actual: 16,
            })
        );
    }

    #[test]
    fn operation_specific_lifecycle_rules_fail_closed() {
        let create = ObjectMaterialV1 {
            object_id: 0,
            operation: LEDGER_CREATE,
            object_type_id: 7,
            materialization_ref: 1,
            logical_length: 0,
            ownership_ref: 1,
            lifecycle_grant_id: INVALID_GRANT_ID,
            lifecycle_frame_id: INVALID_FRAME_ID,
            ..ObjectMaterialV1::default()
        };
        assert_eq!(create.validate_fixed(), Ok(()));

        let update = ObjectMaterialV1 {
            operation: LEDGER_UPDATE,
            ownership_ref: 0,
            ..create
        };
        assert_eq!(update.validate_fixed(), Ok(()));

        let delete = ObjectMaterialV1 {
            operation: LEDGER_DELETE,
            materialization_ref: 0,
            logical_length: 0,
            ownership_ref: 0,
            lifecycle_grant_id: 9,
            lifecycle_frame_id: 0,
            ..create
        };
        assert_eq!(delete.validate_fixed(), Ok(()));
        assert_eq!(
            ObjectMaterialV1 {
                lifecycle_grant_id: INVALID_GRANT_ID,
                ..delete
            }
            .validate_fixed(),
            Err(EffectRecordError::InvalidGrant)
        );
        assert_eq!(
            ObjectMaterialV1 {
                ownership_ref: 1,
                ..delete
            }
            .validate_fixed(),
            Err(EffectRecordError::InvalidOwnership)
        );
    }

    #[test]
    fn current_stage_layout_round_trips_all_changed_strides() {
        let bytes = current_stage_bytes();
        let request = validate_effect_stage_request(&bytes).unwrap();
        assert_eq!(request.as_bytes(), bytes);
        assert_eq!(request.object_materials().count(), 2);
        assert_eq!(request.write_epochs().count(), 1);
        assert_eq!(request.ownership_materials().count(), 1);
        assert_eq!(request.object_projections().count(), 1);
        assert_eq!(request.recipient_segment(), 9u32.to_le_bytes());
        let update = request.object_materials().next().unwrap();
        assert_eq!(request.epochs_of(&update).next().unwrap().grant_id, 2);
        let ownership = request.ownership_of(&update).unwrap();
        assert_eq!(request.recipient_of(&ownership), 9u32.to_le_bytes());
    }

    #[test]
    fn root_projection_paths_preserve_interleaved_results_and_reject_noncanonical_order() {
        // Sixty-four object positions among 128 results, not 64 consecutive
        // object ordinals. Completeness is checked against the entry by Host.
        let projections: Vec<_> = (0..64)
            .map(|index| RootObjectProjectionV1 {
                value_path_id: index * 2 + 1,
                object_id: index,
            })
            .collect();
        let root = RootResultMaterialV1 {
            root_memory_view_id: 1,
            result_address: 0x4000,
            result_length: 64 * (4 + 24),
            ..RootResultMaterialV1::default()
        };
        let mut output = vec![0xa5; 1024];
        let written = encode_effect_stage_into(&mut output, &[], &[], &[], root, &projections)
            .unwrap() as usize;
        let request = validate_effect_stage_request(&output[..written]).unwrap();
        assert_eq!(request.object_projections().collect::<Vec<_>>(), projections);
        assert!(output[written..].iter().all(|byte| *byte == 0xa5));
        let offset = request.root_result.object_projections_offset as usize;

        for path in [1, 0] {
            let mut invalid = projections.clone();
            invalid[1].value_path_id = path;
            let mut destination = vec![0xa5; 1024];
            assert_eq!(
                encode_effect_stage_into(&mut destination, &[], &[], &[], root, &invalid),
                Err(EffectStageError::NonCanonicalProjectionOrder)
            );
            assert!(destination.iter().all(|byte| *byte == 0xa5));
            let mut malformed = output[..written].to_vec();
            malformed[offset + 8..offset + 12].copy_from_slice(&path.to_le_bytes());
            assert_eq!(
                validate_effect_stage_request(&malformed).unwrap_err(),
                EffectStageError::NonCanonicalProjectionOrder
            );
        }
    }

    #[test]
    fn shared_encoder_reproduces_the_current_golden_without_touching_the_tail() {
        let expected = current_stage_bytes();
        let request = validate_effect_stage_request(&expected).unwrap();
        let objects: Vec<_> = request.object_materials().collect();
        let epochs: Vec<_> = request.write_epochs().collect();
        let ownerships: Vec<_> = request.ownership_materials().collect();
        let events: Vec<_> = request.event_materials().collect();
        let projections: Vec<_> = request.object_projections().collect();
        let recipients: Vec<_> = ownerships
            .iter()
            .map(|ownership| request.recipient_of(ownership))
            .collect();
        let mut output = vec![0xa5; expected.len() + 8];

        let written = encode_effect_stage_with_ownership_into(
            &mut output,
            &objects,
            &epochs,
            &ownerships,
            &recipients,
            &events,
            request.root_result,
            &projections,
        )
        .unwrap();

        assert_eq!(written as usize, expected.len());
        assert_eq!(&output[..expected.len()], expected);
        assert_eq!(&output[expected.len()..], &[0xa5; 8]);
        assert_eq!(
            validate_effect_stage_request(&output[..written as usize])
                .unwrap()
                .as_bytes(),
            expected
        );
    }

    #[test]
    fn shared_encoder_is_atomic_for_semantic_shape_and_capacity_errors() {
        let expected = current_stage_bytes();
        let request = validate_effect_stage_request(&expected).unwrap();
        let objects: Vec<_> = request.object_materials().collect();
        let epochs: Vec<_> = request.write_epochs().collect();
        let ownerships: Vec<_> = request.ownership_materials().collect();
        let projections: Vec<_> = request.object_projections().collect();
        let recipient = request.recipient_of(&ownerships[0]);

        let mut output = vec![0xa5; expected.len()];
        assert_eq!(
            encode_effect_stage_with_ownership_into(
                &mut output,
                &objects,
                &epochs,
                &ownerships,
                &[],
                &[],
                request.root_result,
                &projections,
            ),
            Err(EffectStageError::RecipientCountMismatch)
        );
        assert!(output.iter().all(|byte| *byte == 0xa5));

        assert_eq!(
            encode_effect_stage_with_ownership_into(
                &mut output,
                &objects,
                &epochs,
                &ownerships,
                &[&recipient[..recipient.len() - 1]],
                &[],
                request.root_result,
                &projections,
            ),
            Err(EffectStageError::InvalidRecipient)
        );
        assert!(output.iter().all(|byte| *byte == 0xa5));

        let mut short = vec![0xa5; expected.len() - 1];
        let short_len = short.len();
        assert_eq!(
            encode_effect_stage_with_ownership_into(
                &mut short,
                &objects,
                &epochs,
                &ownerships,
                &[recipient],
                &[],
                request.root_result,
                &projections,
            ),
            Err(EffectStageError::OutputTooSmall {
                required: expected.len() as u32,
                actual: short_len,
            })
        );
        assert!(short.iter().all(|byte| *byte == 0xa5));
    }

    #[test]
    fn retired_object_stride_cannot_hide_behind_the_unchanged_header() {
        const OLD_OBJECTS: u32 = 48;
        const OLD_ROOT: u32 = OLD_OBJECTS + 32;
        const OLD_TOTAL: u32 = OLD_ROOT + 24;
        let header = EffectStageRequestHeaderV1 {
            header_size: 48,
            total_size: OLD_TOTAL,
            object_materials_offset: OLD_OBJECTS,
            object_material_count: 1,
            write_epochs_offset: 0,
            write_epoch_count: 0,
            ownership_materials_offset: 0,
            ownership_material_count: 0,
            event_materials_offset: 0,
            event_material_count: 0,
            root_result_offset: OLD_ROOT,
            root_result_size: 24,
        };
        let root = RootResultMaterialV1 {
            root_memory_view_id: 1,
            ..RootResultMaterialV1::default()
        };
        let mut bytes = vec![0u8; OLD_TOTAL as usize];
        write_record(&mut bytes, 0, &header.to_le_bytes());
        write_record(&mut bytes, OLD_ROOT as usize, &root.to_le_bytes());
        assert_eq!(
            validate_effect_stage_request(&bytes).unwrap_err(),
            EffectStageError::InvalidOffset(EffectStageRegion::RootResult)
        );
    }

    #[test]
    fn stage_semantics_reject_noncanonical_authority_and_recipient_bytes() {
        let mut bytes = current_stage_bytes();
        // The second ObjectID must be greater than the first.
        bytes[48 + ObjectMaterialV1::BYTE_LEN..48 + ObjectMaterialV1::BYTE_LEN + 4]
            .copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            validate_effect_stage_request(&bytes).unwrap_err(),
            EffectStageError::NonCanonicalObjectOrder
        );

        let mut bytes = current_stage_bytes();
        // Ownership recipient_form is offset 12 of the 24-byte ownership row.
        let ownership_offset = 48 + 2 * ObjectMaterialV1::BYTE_LEN + WriteEpochMaterialV1::BYTE_LEN;
        bytes[ownership_offset + 12..ownership_offset + 16]
            .copy_from_slice(&RECIPIENT_OBJECT.to_le_bytes());
        assert!(validate_effect_stage_request(&bytes).is_ok());
        // Forms 3..5 are admitted service recipients; unknown forms stay invalid.
        bytes[ownership_offset + 12..ownership_offset + 16].copy_from_slice(&6u32.to_le_bytes());
        assert_eq!(
            validate_effect_stage_request(&bytes).unwrap_err(),
            EffectStageError::InvalidRecipient
        );
    }
}
