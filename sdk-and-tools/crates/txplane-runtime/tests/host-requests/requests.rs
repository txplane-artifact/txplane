use super::allocation::measure;
use super::std::println;
use crate::call::{self, KcallError, STATUS_UNKNOWN_KCALL};

fn unavailable<T: core::fmt::Debug>(result: call::KcallResult<T>) {
    assert_eq!(
        result.unwrap_err(),
        KcallError {
            status: STATUS_UNKNOWN_KCALL
        }
    );
}

#[test]
fn fixed_requests_do_not_allocate() {
    let (_, counts) = measure(0, || {
        unavailable(call::object_create(0x0102_0304, 5));
        unavailable(call::object_delete(7));
        unavailable(call::object_lookup_by_bound_state_key(8));
        unavailable(call::object_lookup_by_object_id(9));
        unavailable(call::alloc(10, &mut []));
    });
    println!("fixed requests: {counts:?}");
    assert_eq!(counts.allocs, 0);
    assert_eq!(counts.reallocs, 0);
}

#[test]
fn invoke_allocates_once_and_keeps_wire_bytes() {
    let expected = [4, 3, 2, 1, 0xab, 0xcd, 0xef];
    let (result, counts) = measure(expected.len(), || {
        call::invoke(0x0102_0304, &[0xab, 0xcd, 0xef], &mut [])
    });
    unavailable(result);
    println!("invoke: {counts:?}");
    assert_eq!(counts.wire(), expected);
    assert_eq!(
        (counts.allocs, counts.reallocs, counts.bytes_requested),
        (1, 0, 7)
    );
}

#[test]
fn event_allocates_once_and_keeps_topics_before_payload() {
    let expected = [
        4, 3, 2, 1, 2, 0, 0, 0, 3, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
    ];
    let (result, counts) = measure(expected.len(), || {
        call::emit_event(0x0102_0304, &[0xaa, 0xbb], &[0xcc, 0xdd, 0xee])
    });
    unavailable(result);
    println!("event: {counts:?}");
    assert_eq!(counts.wire(), expected);
    assert_eq!(
        (counts.allocs, counts.reallocs, counts.bytes_requested),
        (1, 0, 17)
    );
}

#[test]
fn transfer_preserves_unfiltered_invalid_recipient_wire() {
    let expected = [
        4, 3, 2, 1, 0xef, 0xbe, 0xad, 0xde, 3, 0, 0, 0, 0xaa, 0xbb, 0xcc,
    ];
    let (result, counts) = measure(expected.len(), || {
        call::object_transfer(0x0102_0304, 0xdead_beef, &[0xaa, 0xbb, 0xcc])
    });
    unavailable(result);
    println!("transfer: {counts:?}");
    assert_eq!(counts.wire(), expected);
    assert_eq!(
        (counts.allocs, counts.reallocs, counts.bytes_requested),
        (1, 0, 15)
    );
}

#[test]
fn service_allocates_once_and_keeps_magic_version_and_id() {
    let expected = [
        0x4b, 0x4b, 0x52, 0x31, 1, 0, 0, 0, 4, 3, 2, 1, 0xaa, 0xbb, 0xcc,
    ];
    let (result, counts) = measure(expected.len(), || {
        call::service(0x0102_0304, &[0xaa, 0xbb, 0xcc], &mut [])
    });
    unavailable(result);
    println!("service: {counts:?}");
    assert_eq!(counts.wire(), expected);
    assert_eq!(
        (counts.allocs, counts.reallocs, counts.bytes_requested),
        (1, 0, 15)
    );
}

#[test]
fn state_read_does_not_allocate_a_payload_or_request() {
    let mut output = [0xa5; 7];
    let (result, counts) = measure(0, || call::service_state_read(0x0102_0304, 5, &mut output));
    unavailable(result);
    println!("state read: {counts:?}");
    assert_eq!(output, [0xa5; 7]);
    assert_eq!(
        (counts.allocs, counts.reallocs, counts.bytes_requested),
        (0, 0, 0)
    );
}

#[test]
fn invoke_request_length_checks_the_whole_u32_wire_range() {
    assert_eq!(call::invoke_request_len(0), Ok(4));
    assert_eq!(call::invoke_request_len(3), Ok(7));
    assert_eq!(
        call::invoke_request_len(u32::MAX as usize - 4),
        Ok(u32::MAX as usize)
    );
    for length in [u32::MAX as usize - 3, u32::MAX as usize, usize::MAX] {
        assert_eq!(
            call::invoke_request_len(length),
            Err(KcallError {
                status: call::STATUS_EINVAL
            })
        );
    }
}

#[test]
fn encode_invoke_accepts_exact_scratch_without_allocating() {
    let mut scratch = [0xa5; 7];
    let (result, counts) = measure(0, || {
        call::encode_invoke(0x0102_0304, &[0xab, 0xcd, 0xef], &mut scratch)
    });
    assert_eq!(result.unwrap(), [4, 3, 2, 1, 0xab, 0xcd, 0xef]);
    assert_eq!((counts.allocs, counts.reallocs), (0, 0));
}

#[test]
fn encode_invoke_rejects_short_scratch_without_partial_writes() {
    for capacity in 0..7 {
        let mut scratch = [0xa5; 7];
        let (result, counts) = measure(0, || {
            call::encode_invoke(0x0102_0304, &[0xab, 0xcd, 0xef], &mut scratch[..capacity])
        });
        assert_eq!(
            result,
            Err(KcallError {
                status: call::STATUS_ENOSPC
            })
        );
        assert_eq!(scratch, [0xa5; 7]);
        assert_eq!((counts.allocs, counts.reallocs), (0, 0));
    }
}

#[test]
fn encode_invoke_reuses_scratch_and_excludes_stale_tail() {
    let mut scratch = [0xa5; 10];
    assert_eq!(
        call::encode_invoke(0x0102_0304, &[0xab, 0xcd, 0xef], &mut scratch).unwrap(),
        [4, 3, 2, 1, 0xab, 0xcd, 0xef]
    );
    assert_eq!(
        call::encode_invoke(0x0506_0708, &[], &mut scratch).unwrap(),
        [8, 7, 6, 5]
    );
    assert_eq!(scratch, [8, 7, 6, 5, 0xab, 0xcd, 0xef, 0xa5, 0xa5, 0xa5]);
}

#[test]
fn scratch_invoke_keeps_host_fail_closed_behavior_and_allocates_nothing() {
    let mut scratch = [0xa5; 7];
    let mut output = [0x5a; 8];
    let (result, counts) = measure(0, || {
        call::invoke_with_scratch(0, &[0xab, 0xcd, 0xef], &mut scratch, &mut output)
    });
    unavailable(result);
    assert_eq!(scratch, [0, 0, 0, 0, 0xab, 0xcd, 0xef]);
    assert_eq!(output, [0x5a; 8]);
    assert_eq!((counts.allocs, counts.reallocs), (0, 0));
}

#[test]
fn scratch_invoke_reports_capacity_before_host_kcall() {
    let mut scratch = [0xa5; 6];
    let mut output = [0x5a; 8];
    assert_eq!(
        call::invoke_with_scratch(1, &[0xab, 0xcd, 0xef], &mut scratch, &mut output),
        Err(KcallError {
            status: call::STATUS_ENOSPC
        })
    );
    assert_eq!(scratch, [0xa5; 6]);
    assert_eq!(output, [0x5a; 8]);
}

#[test]
fn fixed_word_encoding_is_little_endian_without_padding() {
    assert_eq!(
        call::fixed_words([0x0102_0304, 0x1020_3040, u32::MAX]).as_flattened(),
        &[4, 3, 2, 1, 0x40, 0x30, 0x20, 0x10, 0xff, 0xff, 0xff, 0xff]
    );
}

#[test]
fn event_reserves_both_large_slices_in_one_allocation() {
    let (result, counts) = measure(0, || call::emit_event(0, &[0xaa; 64], &[0xbb; 64]));
    unavailable(result);
    assert_eq!(
        (counts.allocs, counts.reallocs, counts.bytes_requested),
        (1, 0, 140)
    );
}

#[test]
fn empty_payloads_still_submit_the_complete_headers() {
    let (result, counts) = measure(4, || call::invoke(0, &[], &mut []));
    unavailable(result);
    assert_eq!(counts.wire(), [0, 0, 0, 0]);
    assert_eq!(
        (counts.allocs, counts.reallocs, counts.bytes_requested),
        (1, 0, 4)
    );

    let (result, counts) = measure(12, || call::emit_event(0, &[], &[]));
    unavailable(result);
    assert_eq!(counts.wire(), [0; 12]);
    assert_eq!(
        (counts.allocs, counts.reallocs, counts.bytes_requested),
        (1, 0, 12)
    );
}

#[test]
fn event_scratch_checks_lengths_and_capacity_before_writing() {
    assert_eq!(call::event_request_len(2, 3), Ok(17));
    for (topics, payload) in [
        (usize::MAX, 0),
        (0, usize::MAX),
        (u32::MAX as usize - 12, 1),
    ] {
        assert_eq!(
            call::event_request_len(topics, payload),
            Err(KcallError {
                status: call::STATUS_EINVAL
            })
        );
    }
    let mut scratch = [0xa5; 19];
    for capacity in 0..17 {
        assert_eq!(
            call::encode_event(
                0x0102_0304,
                &[0xaa, 0xbb],
                &[0xcc, 0xdd, 0xee],
                &mut scratch[..capacity]
            ),
            Err(KcallError {
                status: call::STATUS_ENOSPC
            })
        );
        assert_eq!(scratch, [0xa5; 19]);
    }
    let (result, counts) = measure(0, || {
        call::encode_event(
            0x0102_0304,
            &[0xaa, 0xbb],
            &[0xcc, 0xdd, 0xee],
            &mut scratch,
        )
    });
    assert_eq!(
        result.unwrap(),
        [4, 3, 2, 1, 2, 0, 0, 0, 3, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]
    );
    assert_eq!((counts.allocs, counts.reallocs), (0, 0));
    assert_eq!(&scratch[17..], &[0xa5; 2]);
    assert_eq!(
        call::encode_event(1, &[], &[], &mut scratch).unwrap(),
        [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
}

#[test]
fn scratch_wrappers_reuse_storage_without_allocations() {
    let mut scratch = [0xa5; 32];
    let mut output = [0x5a; 8];
    let (_, counts) = measure(0, || {
        for _ in 0..100 {
            unavailable(call::emit_event_with_scratch(1, &[2], &[3], &mut scratch));
            unavailable(call::service_with_scratch(
                4,
                &[5],
                &mut scratch,
                &mut output,
            ));
            unavailable(call::object_transfer_with_scratch(
                6,
                0xdead_beef,
                &[7],
                &mut scratch,
            ));
        }
    });
    assert_eq!(
        (counts.allocs, counts.reallocs, counts.bytes_requested),
        (0, 0, 0)
    );
    assert_eq!(output, [0x5a; 8]);
    assert_eq!(
        &scratch[..13],
        &[6, 0, 0, 0, 0xef, 0xbe, 0xad, 0xde, 1, 0, 0, 0, 7]
    );
}

#[test]
fn service_and_transfer_encoders_preserve_wire_and_reject_short_buffers() {
    let mut scratch = [0xa5; 15];
    assert_eq!(call::service_request_len(3), Ok(15));
    assert_eq!(call::object_transfer_request_len(3), Ok(15));
    assert!(call::service_request_len(usize::MAX).is_err());
    assert!(call::object_transfer_request_len(usize::MAX).is_err());
    for capacity in 0..15 {
        assert_eq!(
            call::encode_service(0x0102_0304, &[0xaa, 0xbb, 0xcc], &mut scratch[..capacity]),
            Err(KcallError {
                status: call::STATUS_ENOSPC
            })
        );
        assert_eq!(
            call::encode_object_transfer(1, 2, &[0xaa, 0xbb, 0xcc], &mut scratch[..capacity]),
            Err(KcallError {
                status: call::STATUS_ENOSPC
            })
        );
        assert_eq!(scratch, [0xa5; 15]);
    }
    assert_eq!(
        call::encode_service(0x0102_0304, &[0xaa, 0xbb, 0xcc], &mut scratch).unwrap(),
        [0x4b, 0x4b, 0x52, 0x31, 1, 0, 0, 0, 4, 3, 2, 1, 0xaa, 0xbb, 0xcc]
    );
    assert_eq!(
        call::encode_object_transfer(1, 2, &[0xaa, 0xbb, 0xcc], &mut scratch).unwrap(),
        [1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xaa, 0xbb, 0xcc]
    );
}

#[test]
fn nested_encoders_keep_outer_request_live_and_unchanged() {
    let mut outer = [0u8; 8];
    let request = call::encode_invoke(1, &[2, 3, 4, 5], &mut outer).unwrap();
    let mut inner = [0u8; 14];
    call::encode_event(6, &[7], &[8], &mut inner).unwrap();
    call::encode_service(9, &[10], &mut inner).unwrap();
    assert_eq!(request, [1, 0, 0, 0, 2, 3, 4, 5]);
}

#[test]
fn new_scratch_calls_reject_capacity_before_entering_kernel() {
    let mut scratch = [0xa5; 12];
    let mut output = [0x5a; 8];
    let expected = KcallError {
        status: call::STATUS_ENOSPC,
    };
    assert_eq!(
        call::emit_event_with_scratch(1, &[2], &[], &mut scratch),
        Err(expected)
    );
    assert_eq!(
        call::service_with_scratch(1, &[2], &mut scratch, &mut output),
        Err(expected)
    );
    assert_eq!(
        call::object_transfer_with_scratch(1, 2, &[3], &mut scratch),
        Err(expected)
    );
    assert_eq!(scratch, [0xa5; 12]);
    assert_eq!(output, [0x5a; 8]);
}

#[test]
fn request_lengths_reject_aggregate_overflow_without_allocation() {
    let (_, counts) = measure(0, || {
        assert_eq!(
            call::request_len(12, &[u32::MAX as usize - 12, 0]),
            Ok(u32::MAX as usize)
        );
        assert_eq!(
            call::request_len(12, &[u32::MAX as usize - 12, 1]),
            Err(KcallError {
                status: call::STATUS_EINVAL
            })
        );
        assert_eq!(
            call::request_len(12, &[usize::MAX, usize::MAX]),
            Err(KcallError {
                status: call::STATUS_EINVAL
            })
        );
    });
    assert_eq!((counts.allocs, counts.reallocs), (0, 0));
}

#[test]
fn wide_scalar_returns_use_the_entry_return_interface() {
    fn accepts<T: call::EntryReturn>() {}
    accepts::<(u32, u32, u32, u32, u32)>();
    accepts::<(
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
    )>();
}
