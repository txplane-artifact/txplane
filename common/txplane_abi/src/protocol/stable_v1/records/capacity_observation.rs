//! Kernel-only terminal capacity diagnostics, never effect or admission authority.
//!
//! Counts are cumulative allocations/appends, including clean WriteEpoch rows
//! and events discarded on ABORT. The Host must also confirm the matching
//! terminal HCALL completed; a stamp alone does not prove completion (e.g. OOG).

use super::{frame_history, hook, ledger};

pub const CAPACITY_OBSERVATION_MAGIC: u32 = u32::from_le_bytes(*b"CAP1");
pub const CAPACITY_OBSERVATION_VERSION: u32 = 1;
/// Share the existing Kernel-only diagnostic page, never the historical
/// metadata page (which aliases transaction-import bytes).
pub const CAPACITY_OBSERVATION_PAGE_VA: u32 = hook::SECURITY_EXECUTION_EVIDENCE_PAGE_VA;
/// Immediately after the 80-byte security record at +0x130.
pub const CAPACITY_OBSERVATION_PAGE_OFFSET: u32 = 0x180;
pub const CAPACITY_BOUNDARY_STAGE: u32 = 1;
pub const CAPACITY_BOUNDARY_ABORT: u32 = 2;
pub const EVENT_COUNT_LIMIT: u32 = super::resource_budget::EVENTS_PER_TX;
pub const EVENT_BYTES_LIMIT: u32 = super::resource_budget::EVENT_BODY_BYTES_PER_TX;
pub const WRITE_EPOCH_LIMIT: u32 = ledger::DIRTY_SET_AUTHORITY_SNAPSHOT_CAPACITY as u32;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapacityObservationV1 {
    pub magic: u32,
    pub version: u32,
    pub terminal_boundary: u32,
    pub frames: u32,
    pub grants: u32,
    /// All allocated rows, including clean, closed and conservative intervals.
    pub write_epochs: u32,
    /// Successful appends only; a rejected append does not consume capacity.
    pub events: u32,
    /// Accepted topics + payload bytes, without record headers or alignment.
    pub event_bytes: u32,
    pub reserved: [u32; 8],
}

impl CapacityObservationV1 {
    pub const WORD_COUNT: usize = 16;
    pub const BYTE_LEN: usize = Self::WORD_COUNT * 4;

    pub const fn diagnostic_page_address() -> u32 {
        CAPACITY_OBSERVATION_PAGE_VA + CAPACITY_OBSERVATION_PAGE_OFFSET
    }

    pub const fn to_words(self) -> [u32; Self::WORD_COUNT] {
        [
            self.magic,
            self.version,
            self.terminal_boundary,
            self.frames,
            self.grants,
            self.write_epochs,
            self.events,
            self.event_bytes,
            self.reserved[0],
            self.reserved[1],
            self.reserved[2],
            self.reserved[3],
            self.reserved[4],
            self.reserved[5],
            self.reserved[6],
            self.reserved[7],
        ]
    }

    pub fn from_words(words: [u32; Self::WORD_COUNT]) -> Option<Self> {
        let value = Self {
            magic: words[0],
            version: words[1],
            terminal_boundary: words[2],
            frames: words[3],
            grants: words[4],
            write_epochs: words[5],
            events: words[6],
            event_bytes: words[7],
            reserved: words[8..].try_into().ok()?,
        };
        (value.magic == CAPACITY_OBSERVATION_MAGIC
            && value.version == CAPACITY_OBSERVATION_VERSION
            && matches!(
                value.terminal_boundary,
                CAPACITY_BOUNDARY_STAGE | CAPACITY_BOUNDARY_ABORT
            )
            && value.frames as usize <= frame_history::FRAME_HISTORY_CAPACITY
            && value.grants as usize <= ledger::MAX_GRANTS
            && value.write_epochs <= WRITE_EPOCH_LIMIT
            && value.events <= EVENT_COUNT_LIMIT
            && value.event_bytes <= EVENT_BYTES_LIMIT
            && (value.events != 0 || value.event_bytes == 0)
            && value.reserved == [0; 8])
            .then_some(value)
    }
}

const _: () = assert!(core::mem::size_of::<CapacityObservationV1>() == 64);
const _: () = assert!(
    CAPACITY_OBSERVATION_PAGE_OFFSET
        >= hook::SECURITY_EXECUTION_EVIDENCE_PAGE_OFFSET
            + hook::SecurityExecutionEvidenceV1::BYTE_LEN as u32
);
const _: () = assert!(
    CAPACITY_OBSERVATION_PAGE_OFFSET + CapacityObservationV1::BYTE_LEN as u32
        <= hook::SECURITY_EXECUTION_EVIDENCE_PAGE_SIZE
);
const _: () = assert!(
    CAPACITY_OBSERVATION_PAGE_VA + hook::SECURITY_EXECUTION_EVIDENCE_PAGE_SIZE
        <= ledger::TX_EXECUTION_INPUT_VA
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_both_boundaries_and_rejects_absent_partial_or_over_limit_records() {
        let mut words = [0; 16];
        assert_eq!(CapacityObservationV1::from_words(words), None);
        words[..8].copy_from_slice(&[
            CAPACITY_OBSERVATION_MAGIC,
            1,
            1,
            frame_history::FRAME_HISTORY_CAPACITY as u32,
            ledger::MAX_GRANTS as u32,
            WRITE_EPOCH_LIMIT,
            EVENT_COUNT_LIMIT,
            EVENT_BYTES_LIMIT,
        ]);
        for boundary in [CAPACITY_BOUNDARY_STAGE, CAPACITY_BOUNDARY_ABORT] {
            words[2] = boundary;
            assert_eq!(
                CapacityObservationV1::from_words(words).unwrap().to_words(),
                words
            );
        }
        for (index, invalid) in [
            (0, 0),
            (1, 2),
            (2, 0),
            (2, 3),
            (3, frame_history::FRAME_HISTORY_CAPACITY as u32 + 1),
            (4, ledger::MAX_GRANTS as u32 + 1),
            (5, WRITE_EPOCH_LIMIT + 1),
            (6, EVENT_COUNT_LIMIT + 1),
            (7, EVENT_BYTES_LIMIT + 1),
            (8, 1),
            (15, 1),
            (6, 0),
        ] {
            let mut bad = words;
            bad[index] = invalid;
            assert_eq!(CapacityObservationV1::from_words(bad), None, "word {index}");
        }
    }
}
