use txplane_abi::support::compact_event::{Descriptor, EventBudget, EventLimits, EventSize};

#[test]
fn descriptor_has_stable_golden_bytes_and_strict_versioning() {
    let descriptor = Descriptor::new(0x0102_0304_0506_0708, 3).unwrap();
    let golden = [b'T', b'X', b'E', b'V', 2, 0, 3, 0, 8, 7, 6, 5, 4, 3, 2, 1];
    assert_eq!(descriptor.to_topics(), golden);
    assert_eq!(Descriptor::from_topics(&golden).unwrap(), descriptor);
    for length in 0..16 {
        assert!(Descriptor::from_topics(&golden[..length]).is_err());
    }
    assert!(Descriptor::from_topics(&[0; 17]).is_err());
    for index in [0, 4, 5] {
        let mut bad = golden;
        bad[index] ^= 0xff;
        assert!(Descriptor::from_topics(&bad).is_err());
    }
    assert!(Descriptor::new(0, 1).is_err());
    assert!(Descriptor::new(1, 0).is_err());
}

#[test]
fn budget_counts_topics_and_payload_but_not_kcall_header() {
    let size = EventSize::compact(112).unwrap();
    assert_eq!(
        (
            size.topics_bytes,
            size.payload_bytes,
            size.body_bytes,
            size.request_bytes
        ),
        (16, 112, 128, 140)
    );
    let mut budget = EventBudget::new(EventLimits {
        max_events: 8,
        max_topics_bytes: 128,
        max_payload_bytes: 128,
        max_body_bytes: 512,
    });
    for _ in 0..4 {
        budget.reserve(size).unwrap();
    }
    assert_eq!((budget.events(), budget.body_bytes()), (4, 512));
    assert!(budget.reserve(EventSize::compact(0).unwrap()).is_err());
    assert_eq!((budget.events(), budget.body_bytes()), (4, 512));
}

#[test]
fn budget_checks_per_event_limits_count_and_overflow_independently() {
    let mut budget = EventBudget::new(EventLimits {
        max_events: 8,
        max_topics_bytes: 128,
        max_payload_bytes: 128,
        max_body_bytes: 512,
    });
    assert!(budget.reserve(EventSize::compact(129).unwrap()).is_err());
    for _ in 0..8 {
        budget.reserve(EventSize::compact(0).unwrap()).unwrap();
    }
    assert!(budget.reserve(EventSize::compact(0).unwrap()).is_err());
    assert_eq!((budget.events(), budget.body_bytes()), (8, 128));
    assert!(EventSize::compact(usize::MAX).is_err());
    // Public diagnostic fields cannot be forged to undercharge the budget.
    let mut forged = EventSize::compact(112).unwrap();
    forged.body_bytes = 0;
    assert!(
        EventBudget::new(EventLimits {
            max_events: 8,
            max_topics_bytes: 128,
            max_payload_bytes: 128,
            max_body_bytes: 512
        })
        .reserve(forged)
        .is_err()
    );
}
