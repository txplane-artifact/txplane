//! Terminal diagnostic counters, captured before abort discards its materials.
use kernel_abi::selected_suite::capacity_observation::{
    CAPACITY_OBSERVATION_MAGIC, CAPACITY_OBSERVATION_VERSION, CapacityObservationV1,
};

/// Invalidate a previous stamp before any transaction boot work. A trap/OOG
/// before terminal publication must leave unavailable observations, not zeros.
pub fn init() {
    write_words([0; CapacityObservationV1::WORD_COUNT]);
}

pub fn stamp(terminal_boundary: u32) {
    let (events, event_bytes) = crate::event_log::usage();
    let words = [
        CAPACITY_OBSERVATION_VERSION,
        terminal_boundary,
        crate::frame_table::frame_count(),
        crate::grant::count(),
        crate::write_epoch::count() as u32,
        events,
        event_bytes,
    ];
    // init invalidates and zeroes the complete diagnostic record once per
    // transaction. Reserved words never acquire another writer; stamping only
    // the seven live words preserves that invariant without zeroing them again.
    #[cfg(not(test))]
    {
        let base = CapacityObservationV1::diagnostic_page_address();
        gkostd::mm::guest::write_u32(base, 0);
        gkostd::mm::guest::write_words(base + 4, &words).expect("capacity diagnostic geometry");
        gkostd::mm::guest::write_u32(base, CAPACITY_OBSERVATION_MAGIC);
    }
    #[cfg(test)]
    TEST_WORDS.with_mut(|record| {
        record[0] = CAPACITY_OBSERVATION_MAGIC;
        record[1..8].copy_from_slice(&words);
    });
}

#[cfg(not(test))]
fn write_words(words: [u32; CapacityObservationV1::WORD_COUNT]) {
    let base = CapacityObservationV1::diagnostic_page_address();
    // Publish magic last. Interrupted writes cannot appear as a valid stamp.
    gkostd::mm::guest::write_u32(base, 0);
    gkostd::mm::guest::write_words(base + 4, &words[1..]).expect("capacity diagnostic geometry");
    gkostd::mm::guest::write_u32(base, words[0]);
}

#[cfg(test)]
static TEST_WORDS: gkostd::cell::SingleHartCell<[u32; 16]> = gkostd::cell::SingleHartCell::new([0; 16]);

#[cfg(test)]
fn write_words(words: [u32; 16]) {
    TEST_WORDS.set(words);
}

#[cfg(test)]
mod tests {
    use kernel_abi::selected_suite::capacity_observation::{CAPACITY_BOUNDARY_ABORT, CAPACITY_BOUNDARY_STAGE};

    use super::*;

    #[test]
    fn terminal_usage_retains_clean_epochs_and_abort_events_until_reset() {
        crate::object_table::reset_for_test();
        crate::event_log::reset_for_test();
        init();
        assert_eq!(CapacityObservationV1::from_words(TEST_WORDS.get()), None);
        // Allocated clean intervals count even without a DirtySet entry.
        crate::write_epoch::open(0, 0, 0).unwrap();
        crate::event_log::append(0, 0, 1, b"abc", b"hello").unwrap();
        assert!(crate::event_log::append(0, 0, 0, b"ignored", b"ignored").is_err());
        stamp(CAPACITY_BOUNDARY_STAGE);
        let success = CapacityObservationV1::from_words(TEST_WORDS.get()).unwrap();
        assert_eq!((success.write_epochs, success.events, success.event_bytes), (1, 1, 8));
        assert_eq!(success.frames, crate::frame_table::frame_count());
        assert_eq!(success.grants, crate::grant::count());
        stamp(CAPACITY_BOUNDARY_ABORT);
        crate::event_log::discard();
        crate::write_epoch::discard();
        let failure = CapacityObservationV1::from_words(TEST_WORDS.get()).unwrap();
        assert_eq!((failure.write_epochs, failure.events, failure.event_bytes), (1, 1, 8));
        assert_eq!(failure.terminal_boundary, CAPACITY_BOUNDARY_ABORT);
        assert_eq!(crate::event_log::usage(), (0, 0));
        assert_eq!(crate::write_epoch::count(), 0);
        init();
        assert_eq!(CapacityObservationV1::from_words(TEST_WORDS.get()), None);
    }
}
