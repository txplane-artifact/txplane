mod test_tools;

use std::{
    fs,
    path::{Path, PathBuf},
};

use txplane_chain::abi::{
    EffectAuthority, EventMaterial, ReceiptStatus, ResourceUsage, TransactionReceipt,
};

use test_tools::{RUNTIME_PRINT_EVENT_TOPICS, RUNTIME_PRINT_EVENT_TYPE, write_runtime_events};

fn log_path(filename: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-logs")
        .join(filename)
}

#[test]
fn runtime_println_event_is_written_to_log_file() {
    let filename = "test-guest-event.log";
    let output = log_path(filename);

    match fs::remove_file(&output) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("remove stale {}: {error}", output.display()),
    }

    let expected = b"###public_noop_test###\n";
    let receipt = TransactionReceipt {
        transaction_id: 1,
        status: ReceiptStatus::Committed,
        effect_authority: EffectAuthority::TxPlaneGuestSealed,
        changed_objects: Vec::new(),
        created_objects: Vec::new(),
        deleted_objects: Vec::new(),
        events: vec![expected.to_vec()],
        event_materials: vec![
            EventMaterial {
                emitter_artifact_id: None,
                source_frame_id: 0,
                emitter_contract_handle: 0,
                event_type: 3,
                topics: b"application.event".to_vec(),
                payload: b"must not be written\n".to_vec(),
            },
            EventMaterial {
                emitter_artifact_id: None,
                source_frame_id: 0,
                emitter_contract_handle: 0,
                event_type: RUNTIME_PRINT_EVENT_TYPE,
                topics: RUNTIME_PRINT_EVENT_TOPICS.to_vec(),
                payload: expected.to_vec(),
            },
        ],
        failure: None,
        fee_settlement: None,
        resource_usage: ResourceUsage::default(),
        trace: Vec::new(),
    };

    write_runtime_events(
        &receipt,
        &output,
        RUNTIME_PRINT_EVENT_TYPE,
        RUNTIME_PRINT_EVENT_TOPICS.to_vec(),
    )
    .expect("write runtime events");

    let actual = fs::read(&output).expect("read guest event log");
    assert_eq!(actual, expected);
    println!("guest event log written to {}", output.display());
}
