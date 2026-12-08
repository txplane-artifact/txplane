use crate::{bcs, call, type_name, CopyAbility, DropAbility};

/// Runtime catalog entry for typed SDK events.
///
/// The concrete Rust type name is carried in `topics`; the event value is BCS
/// encoded in `payload`. The member manifest must declare this local ID in event_types. The Kernel validates it
/// against the trusted member directory.
pub const TYPED_EVENT_V1: u32 = txplane_abi::support::compact_event::EVENT_TYPE;

pub fn emit<T: CopyAbility + DropAbility + bcs::BcsSerializable>(event: T) {
    let event_type_name = type_name::get::<T>().into_string();
    if let Err(error) = call::emit_bcs_event(
        TYPED_EVENT_V1,
        event_type_name.as_bytes().as_slice(),
        &event,
    ) {
        crate::runtime::unsupported::abort_status(b"event::emit", error.status);
    }
}

pub use txplane_abi::support::compact_event::{
    Descriptor, EventBudget, EventError, EventLimits, EventSize,
};

/// Application-owned event identity and bounded payload encoder.
///
/// Freeze the ID independently of the Rust type name. Increment SCHEMA_VERSION
/// whenever the payload layout changes; consumers select a decoder using the
/// emitting contract identity, ID and schema version. IDs/versions must be nonzero.
/// `payload_len` must be cheap and allocation-free. `encode_payload` receives
/// exactly that many bytes and must fill them completely, without allocating.
pub trait CompactEvent {
    const EVENT_ID: u64;
    const SCHEMA_VERSION: u16;
    fn payload_len(&self) -> usize;
    fn encode_payload(&self, output: &mut [u8]) -> call::KcallResult<()>;
}

/// Estimate before serializing. Kernel/profile quotas can be planned separately
/// with EventBudget; this estimator only checks representable wire lengths.
pub fn compact_size<T: CompactEvent>(event: &T) -> Result<EventSize, EventError> {
    Descriptor::new(T::EVENT_ID, T::SCHEMA_VERSION)?;
    EventSize::compact(event.payload_len())
}

/// Encode directly into caller storage: no type-name generation, intermediate
/// BCS Vec or second payload copy. Length/capacity errors leave scratch unchanged
/// and do not run the payload encoder. A user encoder error may leave partial
/// bytes, which must not be submitted. The unused tail is never included.
pub fn encode_compact<'a, T: CompactEvent>(
    event: &T,
    scratch: &'a mut [u8],
) -> call::KcallResult<&'a [u8]> {
    let invalid = call::KcallError {
        status: call::STATUS_EINVAL,
    };
    let descriptor = Descriptor::new(T::EVENT_ID, T::SCHEMA_VERSION).map_err(|_| invalid)?;
    let size = EventSize::compact(event.payload_len()).map_err(|_| invalid)?;
    let input = scratch
        .get_mut(..size.request_bytes)
        .ok_or(call::KcallError {
            status: call::STATUS_ENOSPC,
        })?;
    // EventSize verified that the entire request fits the 32-bit wire length.
    const HEADER_LEN: usize =
        txplane_abi::suite::stable_v1::kcall::EventRequestV1::BYTE_LEN as usize;
    const PAYLOAD_OFFSET: usize = HEADER_LEN + txplane_abi::support::compact_event::TOPICS_LEN;
    let header = [
        TYPED_EVENT_V1,
        size.topics_bytes as u32,
        size.payload_bytes as u32,
    ];
    for (word, output) in header.iter().zip(input[..HEADER_LEN].chunks_exact_mut(4)) {
        output.copy_from_slice(&word.to_le_bytes());
    }
    input[HEADER_LEN..PAYLOAD_OFFSET].copy_from_slice(&descriptor.to_topics());
    input[PAYLOAD_OFFSET..].fill(0);
    event.encode_payload(&mut input[PAYLOAD_OFFSET..])?;
    Ok(input)
}

/// Emit the opt-in compact format. Legacy emit<T> remains byte-compatible.
/// Keep separate scratch for each active nested call and check the planned
/// EventBudget before encoding when batch limits must be enforced early.
pub fn emit_compact<T: CompactEvent>(event: &T, scratch: &mut [u8]) -> call::KcallResult<()> {
    let input = encode_compact(event, scratch)?;
    call::emit_encoded_event(input)
}
