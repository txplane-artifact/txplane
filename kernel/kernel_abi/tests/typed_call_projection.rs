use kernel_abi::{gate::typed_call_enter_projection_len, wire::hook::*};

fn envelope(payload: CallEnterPayloadV2) -> Vec<u8> {
    let total = typed_call_enter_projection_len(payload).unwrap();
    let header = SecurityHookInputHeaderV1 {
        event_kind: SECURITY_EVENT_CALL_ENTER,
        current_frame_id: 0,
        scope_root_frame_id: u32::MAX,
        payload_offset: 44,
        payload_length: 64,
        metadata_base: 0x1000,
        total_length: total,
        ..Default::default()
    };
    let mut bytes = vec![0; total as usize];
    bytes[..44].copy_from_slice(&header.to_le_bytes());
    bytes[44..108].copy_from_slice(&payload.to_le_bytes());
    bytes
}

#[test]
fn variable_arguments_use_logical_length_not_scratch_alignment() {
    for length in 0..=20 {
        let payload = CallEnterPayloadV2::new(CallEnterPayloadV1 {
            argument_offset: if length == 0 { 0 } else { 108 },
            argument_length: length,
            ..Default::default()
        });
        let mut bytes = envelope(payload);
        assert_eq!(bytes.len(), 108 + length as usize);
        assert!(TypedCallEnterView::decode(&bytes).is_some(), "length {length}");
        // Publishing a private tail is not made legal by updating total_length.
        bytes.push(0);
        let padded = bytes.len() as u32;
        bytes[36..40].copy_from_slice(&padded.to_le_bytes());
        assert!(TypedCallEnterView::decode(&bytes).is_none());
    }
}

#[test]
fn typed_projection_preserves_internal_alignment_and_rejects_bad_ranges() {
    let mut payload = CallEnterPayloadV2::new(CallEnterPayloadV1 {
        argument_offset: 108,
        argument_length: 1,
        ancestors_offset: 112,
        ancestor_count: 1,
        ..Default::default()
    });
    assert_eq!(typed_call_enter_projection_len(payload), Some(128));
    assert!(TypedCallEnterView::decode(&envelope(payload)).is_some());
    for offset in [0, 104, 108, 110, u32::MAX - 3] {
        payload.call.ancestors_offset = offset;
        assert_eq!(typed_call_enter_projection_len(payload), None, "offset {offset}");
    }
    payload.call.ancestors_offset = 0;
    payload.call.ancestor_count = 0;
    payload.call.proposed_grants_offset = 112;
    payload.call.proposed_grant_count = u32::MAX;
    assert_eq!(typed_call_enter_projection_len(payload), None);
}
