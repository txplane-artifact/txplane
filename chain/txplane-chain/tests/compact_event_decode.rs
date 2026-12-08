use txplane_chain::{
    abi::EventMaterial,
    sdk::events::{EventEncoding, decode_event},
};

#[test]
fn decodes_versioned_receipt_and_preserves_emitter_and_payload() {
    let material = EventMaterial {
        emitter_artifact_id: None,
        source_frame_id: 2,
        emitter_contract_handle: 7,
        event_type: 1,
        topics: vec![b'T', b'X', b'E', b'V', 2, 0, 3, 0, 8, 7, 6, 5, 4, 3, 2, 1],
        payload: vec![42, 0, 0, 0],
    };
    let decoded = decode_event(&material).unwrap();
    let EventEncoding::Compact(descriptor) = decoded.encoding else {
        panic!("missing compact descriptor")
    };
    assert_eq!(descriptor.event_id(), 0x0102_0304_0506_0708);
    assert_eq!(descriptor.schema_version(), 3);
    assert_eq!(
        (decoded.source_frame_id, decoded.emitter_contract_handle),
        (2, 7)
    );
    assert_eq!(decoded.payload, &[42, 0, 0, 0]);
    assert_eq!(decoded.payload.as_ptr(), material.payload.as_ptr());
}

#[test]
fn legacy_and_raw_events_remain_opaque_and_unknown_compact_versions_fail() {
    let mut material = EventMaterial {
        emitter_artifact_id: None,
        source_frame_id: 0,
        emitter_contract_handle: 1,
        event_type: 1,
        topics: b"0x1::payments::Paid".to_vec(),
        payload: vec![1],
    };
    assert_eq!(
        decode_event(&material).unwrap().encoding,
        EventEncoding::LegacyOrRaw
    );
    assert_eq!(
        decode_event(&material).unwrap().topics,
        b"0x1::payments::Paid"
    );
    material.topics = vec![b'T', b'X', b'E', b'V', 99, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    assert!(decode_event(&material).is_err());
    material.topics.truncate(4);
    assert!(decode_event(&material).is_err());
    material.event_type = 2;
    assert_eq!(
        decode_event(&material).unwrap().encoding,
        EventEncoding::LegacyOrRaw
    );
}
