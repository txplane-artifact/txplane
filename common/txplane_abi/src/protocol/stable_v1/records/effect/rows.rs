//! Unchanged Stable Effect subrecords and validation of failure material.
use super::wire::wire_struct;
pub const EFFECT_ALIGNMENT: u32 = 4;
/// How a transaction failed when the kernel reports the failure itself.
pub type FailureKindV1 = u32;
/// `KCALL_PANIC` from user code. The only kind that may carry a message borrow.
pub const FAILURE_USER_PANIC: FailureKindV1 = 1;
/// A user physical exception the kernel normalised.
pub const FAILURE_USER_TRAP: FailureKindV1 = 2;
/// The kernel refused the transaction on semantic grounds.
pub const FAILURE_SEMANTIC_ERROR: FailureKindV1 = 3;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwnershipMaterialV1 {
    /// The Grant this ownership came from: the consumed source Grant on a transfer, the
    /// root Grant on a create, or the natural root Grant on a host-verified
    /// sender-provided by-value root acquisition (which has no parent Grant).
    pub source_grant_id: u32,
    pub source_frame_id: u32,
    /// Named slot the owner holds it in; [`crate::suite::stable_v1::ledger::BOUND_STATE_KEY_NONE`] when it occupies none.
    pub bound_state_key: u32,
    /// One of the `RECIPIENT_*` forms.
    pub recipient_form: u32,
    /// Relative to the start of the request buffer.
    pub recipient_offset: u32,
    pub recipient_length: u32,
}

/// One event, referencing bytes the kernel already copied into its event arena.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EventMaterialV1 {
    pub source_frame_id: u32,
    pub emitter_contract_handle: u32,
    pub event_type: u32,
    /// Kernel virtual address; zero together with its length when empty.
    pub topics_address: u32,
    pub topics_length: u32,
    pub payload_address: u32,
    pub payload_length: u32,
}

/// The root call's ordinary result, plus where its object positions are.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RootResultMaterialV1 {
    /// View bound to the finalizing root slot.
    pub root_memory_view_id: u32,
    /// Guest address of the frozen result region; zero together with its length when
    /// the result is empty.
    pub result_address: u32,
    pub result_length: u32,
    pub object_projections_offset: u32,
    pub object_projection_count: u32,
    /// V1 fixes this at zero.
    pub reserved: u32,
}

/// Fixed 48-byte header of a success request.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EffectStageRequestHeaderV1 {
    /// Must equal [`EffectStageRequestHeaderV1::BYTE_LEN`].
    pub header_size: u32,
    /// Covers the last segment exactly.
    pub total_size: u32,
    pub object_materials_offset: u32,
    pub object_material_count: u32,
    pub write_epochs_offset: u32,
    pub write_epoch_count: u32,
    pub ownership_materials_offset: u32,
    pub ownership_material_count: u32,
    pub event_materials_offset: u32,
    pub event_material_count: u32,
    pub root_result_offset: u32,
    /// Must equal [`RootResultMaterialV1::BYTE_LEN`].
    pub root_result_size: u32,
}

/// Everything the kernel reports about a failure it chose to declare.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FailureMaterialV1 {
    /// One of the `FAILURE_*` kinds.
    pub kind: u32,
    pub error_code: u32,
    pub source_frame_id: u32,
    pub source_contract_handle: u32,
    /// Only [`FAILURE_USER_PANIC`] may set the message triple; all three fields move
    /// together.
    pub message_memory_view_id: u32,
    pub message_address: u32,
    pub message_length: u32,
    /// V1 fixes this at zero.
    pub reserved: u32,
}

wire_struct!(
    OwnershipMaterialV1,
    24,
    [
        source_grant_id,
        source_frame_id,
        bound_state_key,
        recipient_form,
        recipient_offset,
        recipient_length,
    ]
);
wire_struct!(
    EventMaterialV1,
    28,
    [
        source_frame_id,
        emitter_contract_handle,
        event_type,
        topics_address,
        topics_length,
        payload_address,
        payload_length,
    ]
);
wire_struct!(
    RootResultMaterialV1,
    24,
    [
        root_memory_view_id,
        result_address,
        result_length,
        object_projections_offset,
        object_projection_count,
        reserved,
    ]
);
wire_struct!(
    EffectStageRequestHeaderV1,
    48,
    [
        header_size,
        total_size,
        object_materials_offset,
        object_material_count,
        write_epochs_offset,
        write_epoch_count,
        ownership_materials_offset,
        ownership_material_count,
        event_materials_offset,
        event_material_count,
        root_result_offset,
        root_result_size,
    ]
);
wire_struct!(
    FailureMaterialV1,
    32,
    [
        kind,
        error_code,
        source_frame_id,
        source_contract_handle,
        message_memory_view_id,
        message_address,
        message_length,
        reserved,
    ]
);

/// A segment of an effect request, for naming which one an offset error is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectRegion {
    ObjectMaterials,
    WriteEpochs,
    OwnershipMaterials,
    EventMaterials,
    RootResult,
    ObjectProjections,
    /// The recipient identity bytes, the one variable-length tail of a request.
    RecipientBytes,
}

/// A field whose value V1 constrains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectField {
    HeaderSize,
    RootResultReserved,
    /// `object_type_id` must name a type on `CREATE`.
    CreateObjectTypeId,
    /// `materialization_ref` must name a span on `CREATE`.
    CreateMaterializationRef,
    /// `object_type_id` must be zero on `UPDATE`.
    UpdateObjectTypeId,
    /// `materialization_ref` must name a span on `UPDATE`.
    UpdateMaterializationRef,
    /// `DELETE` carries no materialization at all.
    DeleteMaterialization,
    LedgerOperation,
    WriteEpochFlags,
    /// A create always hands over ownership, to the code object that created it.
    CreateOwnershipRef,
    /// A delete has no new owner, so it cannot also claim one.
    DeleteOwnershipRef,
    /// `recipient_form` must be one of the three `RECIPIENT_*` values.
    RecipientForm,
    /// The in-transaction forms are exactly one handle wide; encoded ones are non-empty.
    RecipientLength,
    /// A topics address and length must be zero or non-zero together.
    EventTopics,
    /// A payload address and length must be zero or non-zero together.
    EventPayload,
    /// The root result address and length must be zero or non-zero together.
    RootResultRange,
    FailureReserved,
    FailureKind,
    /// A panic's three message fields must all be zero or all be set.
    PanicMessageTuple,
    /// Only a panic may carry a message.
    NonPanicMessage,
}

/// A reference between the object materials and the global write-epoch array.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochReference {
    /// An object with no epochs must point at index zero.
    EmptyInterval,
    /// Intervals must be contiguous, in object order, starting at zero.
    Partition,
    /// Every epoch in the array must belong to exactly one object.
    Orphans,
}

/// A reference between the object materials and the ownership array.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnershipReference {
    /// A one-based `ownership_ref` past the end of the array.
    OutOfRange,
    /// Two object materials naming the same ownership material.
    Duplicate,
    /// An ownership material no object material refers to.
    Orphans,
    /// Recipient bytes that leave the request's recipient segment.
    RecipientRange,
}

/// Why an encoded effect record is not acceptable.
///
/// The variants are the categories the chain's own codec reports, so the same malformed
/// bytes can be shown to be rejected the same way on both sides. That check is the
/// point: two implementations of one format tend to drift in what they *reject* long
/// before they drift in what they accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectAbiError {
    /// A fixed record was handed a buffer of the wrong length.
    WrongSize { expected: u32, actual: u32 },
    /// A declared segment reaches past the buffer.
    Truncated,
    /// Bytes the header does not account for.
    TrailingBytes,
    /// An offset or length computation would wrap.
    IntegerOverflow,
    /// A field holds a value V1 does not allow.
    InvalidField(EffectField),
    /// A segment is not where the canonical order puts it, is misaligned, or an empty
    /// array has a non-zero offset.
    InvalidOffset(EffectRegion),
    /// The write-epoch partition does not hold.
    InvalidReference(EpochReference),
    /// Object materials and ownership materials do not correspond one to one.
    InvalidOwnership(OwnershipReference),
    /// Records that must be sorted are not.
    NonCanonicalOrder(EffectRegion),
}

/// Read a fixed record, reporting the length mismatch rather than a bare `None`.
fn fixed<T, F>(bytes: &[u8], offset: u32, len: usize, decode: F) -> Result<T, EffectAbiError>
where
    F: Fn(&[u8]) -> Option<T>,
{
    let start = offset as usize;
    let end = start
        .checked_add(len)
        .ok_or(EffectAbiError::IntegerOverflow)?;
    let slice = bytes.get(start..end).ok_or(EffectAbiError::Truncated)?;
    decode(slice).ok_or(EffectAbiError::WrongSize {
        expected: len as u32,
        actual: slice.len() as u32,
    })
}

/// No-wrap arithmetic on a borrowed range. The value is discarded: what matters is
/// that `address + length` exists, so a range can never wrap into unrelated memory.
fn range_does_not_wrap(address: u32, length: u32) -> Result<(), EffectAbiError> {
    address
        .checked_add(length)
        .map(|_| ())
        .ok_or(EffectAbiError::IntegerOverflow)
}

/// Decode and structurally validate a failure material.
pub fn validate_failure_material(bytes: &[u8]) -> Result<FailureMaterialV1, EffectAbiError> {
    // The length is checked before the fields, and a mismatch in *either* direction is
    // the same answer. A failure material is a standalone fixed record with no header
    // declaring a size, so there is nothing here that could be "truncated" as opposed to
    // simply the wrong length — and saying which length was expected is more use to a
    // caller than saying the buffer ran out.
    let actual_len = u32::try_from(bytes.len()).map_err(|_| EffectAbiError::IntegerOverflow)?;
    if actual_len != FailureMaterialV1::BYTE_LEN as u32 {
        return Err(EffectAbiError::WrongSize {
            expected: FailureMaterialV1::BYTE_LEN as u32,
            actual: actual_len,
        });
    }
    let material: FailureMaterialV1 = fixed(
        bytes,
        0,
        FailureMaterialV1::BYTE_LEN,
        FailureMaterialV1::from_le_bytes,
    )?;
    if material.reserved != 0 {
        return Err(EffectAbiError::InvalidField(EffectField::FailureReserved));
    }
    match material.kind {
        FAILURE_USER_PANIC => {
            // All three message fields move together: a view without an address, or a
            // length without a view, would leave the host guessing what to copy.
            let empty = material.message_memory_view_id == 0
                && material.message_address == 0
                && material.message_length == 0;
            let present = material.message_memory_view_id != 0
                && material.message_address != 0
                && material.message_length != 0;
            if !empty && !present {
                return Err(EffectAbiError::InvalidField(EffectField::PanicMessageTuple));
            }
            range_does_not_wrap(material.message_address, material.message_length)?;
        }
        FAILURE_USER_TRAP | FAILURE_SEMANTIC_ERROR => {
            // Only a panic carries a message. A trap's text would be the kernel's
            // words, not the contract's, and there is no request to check it against.
            if material.message_memory_view_id != 0
                || material.message_address != 0
                || material.message_length != 0
            {
                return Err(EffectAbiError::InvalidField(EffectField::NonPanicMessage));
            }
        }
        _ => return Err(EffectAbiError::InvalidField(EffectField::FailureKind)),
    }
    Ok(material)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn panic_material() -> FailureMaterialV1 {
        FailureMaterialV1 {
            kind: FAILURE_USER_PANIC,
            error_code: 42,
            source_frame_id: 1,
            source_contract_handle: 2,
            message_memory_view_id: 3,
            message_address: 0x1_0000,
            message_length: 16,
            reserved: 0,
        }
    }

    #[test]
    fn a_panic_may_carry_a_message_and_round_trips() {
        let material = panic_material();
        let bytes = material.to_le_bytes();
        assert_eq!(validate_failure_material(&bytes), Ok(material));

        // And a panic with no message at all is equally valid.
        let silent = FailureMaterialV1 {
            message_memory_view_id: 0,
            message_address: 0,
            message_length: 0,
            ..material
        };
        assert_eq!(validate_failure_material(&silent.to_le_bytes()), Ok(silent));
    }

    #[test]
    fn a_partial_panic_message_is_rejected() {
        let material = FailureMaterialV1 {
            message_length: 0,
            ..panic_material()
        };
        assert_eq!(
            validate_failure_material(&material.to_le_bytes()),
            Err(EffectAbiError::InvalidField(EffectField::PanicMessageTuple))
        );
    }

    #[test]
    fn only_a_panic_may_carry_a_message() {
        for kind in [FAILURE_USER_TRAP, FAILURE_SEMANTIC_ERROR] {
            let material = FailureMaterialV1 {
                kind,
                ..panic_material()
            };
            assert_eq!(
                validate_failure_material(&material.to_le_bytes()),
                Err(EffectAbiError::InvalidField(EffectField::NonPanicMessage))
            );

            // The same kind with the message cleared is fine.
            let quiet = FailureMaterialV1 {
                kind,
                message_memory_view_id: 0,
                message_address: 0,
                message_length: 0,
                ..panic_material()
            };
            assert!(validate_failure_material(&quiet.to_le_bytes()).is_ok());
        }
    }

    #[test]
    fn an_unknown_failure_kind_is_rejected() {
        let material = FailureMaterialV1 {
            kind: 4,
            message_memory_view_id: 0,
            message_address: 0,
            message_length: 0,
            ..panic_material()
        };
        assert_eq!(
            validate_failure_material(&material.to_le_bytes()),
            Err(EffectAbiError::InvalidField(EffectField::FailureKind))
        );
    }

    /// A standalone fixed record has one legal length, and both ways of missing it are
    /// the same answer — which is also what the chain's copy reports, so the same bytes
    /// are refused in the same category on both sides.
    #[test]
    fn a_failure_material_is_exactly_thirty_two_bytes() {
        let bytes = panic_material().to_le_bytes();
        assert_eq!(bytes.len(), 32);
        assert_eq!(
            validate_failure_material(&bytes[..31]),
            Err(EffectAbiError::WrongSize {
                expected: 32,
                actual: 31
            })
        );

        let mut padded = [0u8; 36];
        padded[..32].copy_from_slice(&bytes);
        assert_eq!(
            validate_failure_material(&padded),
            Err(EffectAbiError::WrongSize {
                expected: 32,
                actual: 36
            })
        );
    }

    #[test]
    fn the_failure_reserved_word_must_be_zero() {
        let material = FailureMaterialV1 {
            reserved: 1,
            ..panic_material()
        };
        assert_eq!(
            validate_failure_material(&material.to_le_bytes()),
            Err(EffectAbiError::InvalidField(EffectField::FailureReserved))
        );
    }
}
