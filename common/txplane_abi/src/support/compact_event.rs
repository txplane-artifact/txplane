//! Opt-in SDK event envelope, carried inside the existing EVENT topics bytes.
//! This does not change the Kernel wire ABI or reserve a new Kernel event type.
//! Stable IDs are assigned by the application, scoped by the emitting contract;
//! they are never derived from Rust names or deployment-local handles.

use crate::suite::stable_v1::kcall::EventRequestV1;

pub const EVENT_TYPE: u32 = 1;
pub const MAGIC: [u8; 4] = *b"TXEV";
pub const FORMAT_VERSION: u16 = 2;
pub const TOPICS_LEN: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventError {
    BadTopics,
    UnsupportedVersion(u16),
    InvalidDescriptor,
    LengthOverflow,
    ItemTooLarge,
    TooManyEvents,
    BodyBudgetExceeded,
    InconsistentSize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Descriptor {
    event_id: u64,
    schema_version: u16,
}

impl Descriptor {
    pub fn new(event_id: u64, schema_version: u16) -> Result<Self, EventError> {
        if event_id == 0 || schema_version == 0 {
            return Err(EventError::InvalidDescriptor);
        }
        Ok(Self {
            event_id,
            schema_version,
        })
    }

    #[must_use]
    pub const fn event_id(self) -> u64 {
        self.event_id
    }
    #[must_use]
    pub const fn schema_version(self) -> u16 {
        self.schema_version
    }

    #[must_use]
    pub fn to_topics(self) -> [u8; TOPICS_LEN] {
        let mut topics = [0; TOPICS_LEN];
        topics[..4].copy_from_slice(&MAGIC);
        topics[4..6].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        topics[6..8].copy_from_slice(&self.schema_version.to_le_bytes());
        topics[8..].copy_from_slice(&self.event_id.to_le_bytes());
        topics
    }

    pub fn from_topics(topics: &[u8]) -> Result<Self, EventError> {
        if topics.len() != TOPICS_LEN || topics[..4] != MAGIC {
            return Err(EventError::BadTopics);
        }
        let version = u16::from_le_bytes([topics[4], topics[5]]);
        if version != FORMAT_VERSION {
            return Err(EventError::UnsupportedVersion(version));
        }
        Self::new(
            u64::from_le_bytes(
                topics[8..16]
                    .try_into()
                    .map_err(|_| EventError::BadTopics)?,
            ),
            u16::from_le_bytes([topics[6], topics[7]]),
        )
    }
}

/// Serialized sizes: the event arena counts topics + payload, not KCALL headers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventSize {
    pub topics_bytes: usize,
    pub payload_bytes: usize,
    pub body_bytes: usize,
    pub request_bytes: usize,
}
impl EventSize {
    pub fn new(topics_bytes: usize, payload_bytes: usize) -> Result<Self, EventError> {
        let body_bytes = topics_bytes
            .checked_add(payload_bytes)
            .ok_or(EventError::LengthOverflow)?;
        let request_bytes = body_bytes
            .checked_add(EventRequestV1::BYTE_LEN as usize)
            .ok_or(EventError::LengthOverflow)?;
        u32::try_from(request_bytes).map_err(|_| EventError::LengthOverflow)?;
        Ok(Self {
            topics_bytes,
            payload_bytes,
            body_bytes,
            request_bytes,
        })
    }
    pub fn compact(payload_bytes: usize) -> Result<Self, EventError> {
        Self::new(TOPICS_LEN, payload_bytes)
    }
}

/// Caller-supplied plan limits. This helper is not a source of Kernel authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventLimits {
    pub max_events: usize,
    pub max_topics_bytes: usize,
    pub max_payload_bytes: usize,
    pub max_body_bytes: usize,
}

/// Cumulative planning budget. Reserve every planned event, including raw/legacy
/// events via `EventSize::new`. It does not read the Kernel's current event arena.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventBudget {
    limits: EventLimits,
    events: usize,
    body_bytes: usize,
}
impl EventBudget {
    #[must_use]
    pub const fn new(limits: EventLimits) -> Self {
        Self {
            limits,
            events: 0,
            body_bytes: 0,
        }
    }
    #[must_use]
    pub const fn events(&self) -> usize {
        self.events
    }
    #[must_use]
    pub const fn body_bytes(&self) -> usize {
        self.body_bytes
    }

    /// Errors do not consume budget. There is deliberately no refund operation.
    pub fn reserve(&mut self, size: EventSize) -> Result<(), EventError> {
        if EventSize::new(size.topics_bytes, size.payload_bytes)? != size {
            return Err(EventError::InconsistentSize);
        }
        if size.topics_bytes > self.limits.max_topics_bytes
            || size.payload_bytes > self.limits.max_payload_bytes
        {
            return Err(EventError::ItemTooLarge);
        }
        let events = self
            .events
            .checked_add(1)
            .ok_or(EventError::LengthOverflow)?;
        if events > self.limits.max_events {
            return Err(EventError::TooManyEvents);
        }
        let bytes = self
            .body_bytes
            .checked_add(size.body_bytes)
            .ok_or(EventError::LengthOverflow)?;
        if bytes > self.limits.max_body_bytes {
            return Err(EventError::BodyBudgetExceeded);
        }
        self.events = events;
        self.body_bytes = bytes;
        Ok(())
    }
}
