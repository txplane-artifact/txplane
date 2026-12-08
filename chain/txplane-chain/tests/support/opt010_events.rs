//! OPT-010 L11/L12: real Guest emission, settlement, abort and reuse.
use super::opt010_l02::assert_returned;
use super::opt010_objects::{invoke, setup, unchanged_on_failure};

#[test]
fn maximum_event_typed_hook_consumes_full_body_denies_and_recovers() {
    use sha2::{Digest, Sha256};
    use txplane_abi::suite::stable_v1::{
        artifact::ModuleRefV1,
        kernel_config::{ActivatedErrorCodeV1, KCallSecurityBindingV1},
    };
    use txplane_chain::{
        abi::{Artifact, ArtifactFormat, ArtifactKind},
        chain::ledger::{GovernanceCapability, SecurityModuleRegistration},
    };
    let (mut runner, ids, probe) = setup(4, 4096);
    let path = std::env::var_os("TXPLANE_OPT010_OBJECT_FIXTURE").unwrap();
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let bytes = std::fs::read(manifest["event_guard"]["path"].as_str().unwrap()).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&bytes)),
        manifest["event_guard"]["sha256"]
    );
    runner
        .register_artifact(Artifact::new(
            80_000,
            ArtifactKind::SecurityModule,
            ArtifactFormat::TxPlaneArtifactV1,
            bytes,
        ))
        .unwrap();
    runner
        .schedule_security_module(
            None,
            GovernanceCapability { id: 77 },
            1,
            SecurityModuleRegistration {
                module_ref: ModuleRefV1::new(80_000, 1),
                contract_selectable: false,
                kcall_security_bindings: vec![KCallSecurityBindingV1 {
                    kcall_id: 4,
                    security_module_index: 0,
                    module_config_index: 0,
                }],
                system_hook_bindings: vec![],
                error_codes: vec![ActivatedErrorCodeV1 {
                    error_code: 77,
                    error_class: 1,
                    message_ref: 0,
                }],
            },
        )
        .unwrap();
    runner.set_block_height(1).unwrap();
    for (nonce, topics, payload, mode, success) in [
        (5000, 128, 16_384, 0, true),
        (5001, 127, 16_384, 2, false), // Typed rule denies after a real object write.
        (5002, 1, 1, 0, true),
    ] {
        let before = runner.snapshot();
        let receipt = invoke(
            &mut runner,
            &ids,
            &probe,
            "objects_root",
            "events",
            &[1, topics, payload, mode],
            nonce,
            None,
        );
        if success {
            assert_returned(&probe, &receipt, &1u32.to_le_bytes());
            assert_eq!(receipt.event_materials.len(), 1);
            assert_eq!(
                receipt.event_materials[0].topics,
                vec![0x3c; topics as usize]
            );
            assert_eq!(
                receipt.event_materials[0].payload,
                vec![0x6d; payload as usize]
            );
        } else {
            unchanged_on_failure(&runner, &receipt, &before);
            assert!(receipt.event_materials.is_empty() && receipt.events.is_empty());
            let failure = receipt.failure.as_ref().unwrap();
            assert_eq!(failure.kind, txplane_chain::abi::FailureKind::SemanticError);
            assert_eq!(failure.error_code, u32::MAX);
            assert_eq!(probe.0.lock().unwrap().capacity[&nonce].events, Some(0));
        }
    }
}

#[test]
fn independent_event_item_count_bytes_and_abort_recover() {
    let (mut runner, ids, probe) = setup(4, 4096);
    let cases = [
        (1, 128, 16_384, 0, true), // Complete EVENT request = 16,524 bytes.
        (1, 129, 0, 2, false),
        (1, 0, 16_385, 2, false),
        (64, 0, 0, 0, true),
        (65, 0, 0, 2, false),
        (4, 0, 16_384, 0, true),
        (4, 1, 16_384, 2, false),   // Four bytes over the total body budget.
        (5, 0, 16_384, 4, false),   // Four full payloads, then one byte: 65,537.
        (1, 128, 16_384, 1, false), // Explicit panic after event and write.
        (1, 0, 129, 0, true),       // First payload beyond the former limit.
        (9, 0, 0, 0, true),         // First event count beyond the former limit.
        (63, 0, 0, 0, true),        // Immediately below the new count boundary.
    ];
    let mut nonce = 4000;
    for (count, topics, payload, mode, success) in cases {
        let before = runner.snapshot();
        let receipt = invoke(
            &mut runner,
            &ids,
            &probe,
            "objects_root",
            "events",
            &[count, topics, payload, mode],
            nonce,
            None,
        );
        nonce += 1;
        if success {
            assert_returned(&probe, &receipt, &count.to_le_bytes());
            assert_eq!(receipt.event_materials.len(), count as usize);
            for event in &receipt.event_materials {
                assert_eq!(event.source_frame_id, 0);
                assert_eq!(event.emitter_contract_handle, 0);
                assert_eq!(event.event_type, 1);
                assert_eq!(event.topics, vec![0x3c; topics as usize]);
                assert_eq!(event.payload, vec![0x6d; payload as usize]);
            }
        } else {
            unchanged_on_failure(&runner, &receipt, &before);
            assert!(receipt.event_materials.is_empty() && receipt.events.is_empty());
            let failure = receipt
                .failure
                .as_ref()
                .expect("Guest reached the failing boundary");
            if mode == 1 {
                assert_eq!(failure.kind, txplane_chain::abi::FailureKind::UserPanic);
                assert_eq!(failure.error_code, 0xC301);
            } else {
                assert_eq!(failure.kind, txplane_chain::abi::FailureKind::UserTrap);
                assert_eq!(failure.error_code, u32::MAX);
            }
        }
        // Same runner/engine immediately recovers; no large-event tail leaks.
        let recovery = invoke(
            &mut runner,
            &ids,
            &probe,
            "objects_root",
            "events",
            &[1, 1, 1, 0],
            nonce,
            None,
        );
        nonce += 1;
        assert_returned(&probe, &recovery, &1u32.to_le_bytes());
        assert_eq!(recovery.event_materials.len(), 1);
        assert_eq!(recovery.event_materials[0].topics, [0x3c]);
        assert_eq!(recovery.event_materials[0].payload, [0x6d]);
    }
}
