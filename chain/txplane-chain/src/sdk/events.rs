//! Borrowed decoding of SDK compact events from transaction receipts.
//! Payload schemas belong to applications; unknown schemas are never guessed.

use crate::abi::{ContractHandle, EventMaterial};
use txplane_abi::support::compact_event::{Descriptor, EVENT_TYPE, EventError, MAGIC};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventEncoding {
    /// Includes legacy canonical Rust-name topics and raw application events.
    LegacyOrRaw,
    Compact(Descriptor),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedEvent<'a> {
    pub source_frame_id: u32,
    /// Transaction-local identity. Resolve through this receipt's execution
    /// package before selecting a persistent application schema registry.
    pub emitter_contract_handle: ContractHandle,
    pub event_type: u32,
    pub encoding: EventEncoding,
    pub topics: &'a [u8],
    pub payload: &'a [u8],
}

/// Decode an envelope without allocation, preserving legacy/raw bytes. A compact
/// magic tag with a malformed or unsupported version is an error, never silently
/// interpreted as a legacy event. This is a consumer API, not an admission gate.
pub fn decode_event(material: &EventMaterial) -> Result<DecodedEvent<'_>, EventError> {
    let encoding = if material.event_type == EVENT_TYPE && material.topics.starts_with(&MAGIC) {
        EventEncoding::Compact(Descriptor::from_topics(&material.topics)?)
    } else {
        EventEncoding::LegacyOrRaw
    };
    Ok(DecodedEvent {
        source_frame_id: material.source_frame_id,
        emitter_contract_handle: material.emitter_contract_handle,
        event_type: material.event_type,
        encoding,
        topics: &material.topics,
        payload: &material.payload,
    })
}
