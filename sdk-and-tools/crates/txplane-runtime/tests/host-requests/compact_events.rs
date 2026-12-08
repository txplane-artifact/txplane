use super::allocation::measure;
use crate::{call, event};
use core::cell::Cell;

struct Payment<'a> {
    writes: &'a Cell<usize>,
    length: usize,
}
impl event::CompactEvent for Payment<'_> {
    const EVENT_ID: u64 = 0x0102_0304_0506_0708;
    const SCHEMA_VERSION: u16 = 3;
    fn payload_len(&self) -> usize {
        self.length
    }
    fn encode_payload(&self, output: &mut [u8]) -> call::KcallResult<()> {
        self.writes.set(self.writes.get() + 1);
        output.copy_from_slice(&42u32.to_le_bytes());
        Ok(())
    }
}

#[test]
fn compact_event_checks_size_before_serialization_and_encodes_once_without_allocating() {
    let writes = Cell::new(0);
    let payment = Payment {
        writes: &writes,
        length: 4,
    };
    let mut scratch = [0xa5; 40];
    for capacity in 0..32 {
        assert_eq!(
            event::encode_compact(&payment, &mut scratch[..capacity]),
            Err(call::KcallError {
                status: call::STATUS_ENOSPC
            })
        );
        assert_eq!(writes.get(), 0);
        assert_eq!(scratch, [0xa5; 40]);
    }
    let (result, counts) = measure(0, || event::encode_compact(&payment, &mut scratch));
    assert_eq!(
        result.unwrap(),
        [
            1, 0, 0, 0, 16, 0, 0, 0, 4, 0, 0, 0, b'T', b'X', b'E', b'V', 2, 0, 3, 0, 8, 7, 6, 5, 4,
            3, 2, 1, 42, 0, 0, 0
        ]
    );
    assert_eq!(writes.get(), 1);
    assert_eq!(&scratch[32..], &[0xa5; 8]);
    assert_eq!((counts.allocs, counts.reallocs), (0, 0));
    let overflow = Payment {
        writes: &writes,
        length: usize::MAX,
    };
    assert!(event::encode_compact(&overflow, &mut scratch).is_err());
    assert_eq!(writes.get(), 1);
}

#[test]
fn compact_emission_reuses_buffer_and_propagates_host_kcall_error() {
    let writes = Cell::new(0);
    let payment = Payment {
        writes: &writes,
        length: 4,
    };
    let mut scratch = [0; 32];
    let (_, counts) = measure(0, || {
        for _ in 0..100 {
            assert_eq!(
                event::emit_compact(&payment, &mut scratch),
                Err(call::KcallError {
                    status: call::STATUS_UNKNOWN_KCALL
                })
            );
        }
    });
    assert_eq!(writes.get(), 100);
    assert_eq!((counts.allocs, counts.reallocs), (0, 0));
}

#[test]
fn payload_encoder_errors_do_not_emit_an_event() {
    struct Broken;
    impl event::CompactEvent for Broken {
        const EVENT_ID: u64 = 1;
        const SCHEMA_VERSION: u16 = 1;
        fn payload_len(&self) -> usize {
            4
        }
        fn encode_payload(&self, output: &mut [u8]) -> call::KcallResult<()> {
            output[0] = 42;
            Err(call::KcallError {
                status: call::STATUS_EINVAL,
            })
        }
    }
    // A host KCALL would return UNKNOWN_KCALL; the serializer error must win.
    assert_eq!(
        event::emit_compact(&Broken, &mut [0; 32]),
        Err(call::KcallError {
            status: call::STATUS_EINVAL
        })
    );
}

#[test]
fn size_estimation_does_not_serialize_payload() {
    let writes = Cell::new(0);
    let payment = Payment {
        writes: &writes,
        length: 129,
    };
    let mut budget = event::EventBudget::new(event::EventLimits {
        max_events: 8,
        max_topics_bytes: 128,
        max_payload_bytes: 128,
        max_body_bytes: 512,
    });
    assert_eq!(
        budget.reserve(event::compact_size(&payment).unwrap()),
        Err(event::EventError::ItemTooLarge)
    );
    assert_eq!(writes.get(), 0);
    assert_eq!(budget.events(), 0);
}
