//! L13/L15 acceptance covers real guest execution, frozen services, borrow hooks and ledger rollback.
use super::opt010_l02::assert_returned;
use super::opt010_objects::{invoke, setup, unchanged_on_failure};
use sha2::{Digest, Sha256};
use txplane_abi::suite::stable_v1::{
    artifact::ModuleRefV1,
    kernel_config::{ActivatedErrorCodeV1, FunctionKCallBindingV1, KCallSecurityBindingV1},
};
use txplane_chain::{
    abi::{Artifact, ArtifactFormat, ArtifactKind},
    chain::ledger::{GovernanceCapability, FunctionModuleRegistration, SecurityModuleRegistration},
};

#[test]
fn declared_event_65_preserves_persistent_member_identity_and_recovers() {
    let (mut runner, ids, probe) = setup(4, 4096);
    for (nonce, member, mode, success) in [
        (6100, "objects_root", 5, true),
        (6101, "objects_child", 5, true),
        (6102, "objects_root", 6, false),
        (6103, "objects_root", 5, true),
        (6104, "objects_root", 7, true),
    ] {
        let before = runner.snapshot();
        let receipt = invoke(
            &mut runner,
            &ids,
            &probe,
            member,
            "events",
            &[1, 0, 4, mode],
            nonce,
            None,
        );
        if success {
            assert_returned(&probe, &receipt, &1u32.to_le_bytes());
            assert_eq!(receipt.event_materials.len(), if mode == 7 { 2 } else { 1 });
            if mode == 7 {
                assert_ne!(
                    receipt.event_materials[0].emitter_contract_handle,
                    receipt.event_materials[1].emitter_contract_handle
                );
                assert_eq!(
                    receipt.event_materials[1].emitter_artifact_id,
                    Some(ids["objects_child"])
                );
                assert_eq!(receipt.event_materials[1].event_type, 65);
            }
            let event = &receipt.event_materials[0];
            assert_eq!(event.event_type, 65);
            assert_eq!(event.emitter_artifact_id, Some(ids[member]));
            let bytes = txplane_chain::abi::encode_receipt(&receipt).unwrap();
            assert_eq!(txplane_chain::abi::decode_receipt(&bytes).unwrap(), receipt);
        } else {
            unchanged_on_failure(&runner, &receipt, &before);
            assert!(receipt.events.is_empty() && receipt.event_materials.is_empty());
        }
    }
}

#[test]
fn function_request_hook_allows_denies_aliases_and_rolls_back_nonempty_writes() {
    let (mut runner, ids, probe) = setup(4, 4096);
    let manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(std::env::var_os("TXPLANE_OPT010_OBJECT_FIXTURE").unwrap()).unwrap(),
    )
    .unwrap();
    for (name, id, kind) in [
        ("function_service", 81_000, ArtifactKind::Service),
        ("function_guard", 81_001, ArtifactKind::SecurityModule),
    ] {
        let bytes = std::fs::read(manifest[name]["path"].as_str().unwrap()).unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(&bytes)),
            manifest[name]["sha256"]
        );
        runner
            .register_artifact(Artifact::new(
                id,
                kind,
                ArtifactFormat::TxPlaneArtifactV1,
                bytes,
            ))
            .unwrap();
    }
    runner
        .schedule_function_module(
            None,
            GovernanceCapability { id: 77 },
            1,
            FunctionModuleRegistration {
                module_ref: ModuleRefV1::new(81_000, 1),
                kcall_bindings: vec![FunctionKCallBindingV1 {
                    kcall_id: 0x710,
                    handler_export_id: 0,
                }],
                kcall_security_bindings: vec![],
                error_codes: vec![ActivatedErrorCodeV1 {
                    error_code: 78,
                    error_class: 2,
                    message_ref: 0,
                }],
            },
        )
        .unwrap();
    runner.set_block_height(1).unwrap();
    let plain = invoke(
        &mut runner,
        &ids,
        &probe,
        "objects_root",
        "function_request",
        &[513, 0],
        6200,
        None,
    );
    assert_returned(&probe, &plain, &(513u32 * 3).to_le_bytes());
    runner
        .schedule_security_module(
            None,
            GovernanceCapability { id: 77 },
            2,
            SecurityModuleRegistration {
                module_ref: ModuleRefV1::new(81_001, 1),
                contract_selectable: false,
                kcall_security_bindings: vec![KCallSecurityBindingV1 {
                    kcall_id: 0x710,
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
    runner.set_block_height(2).unwrap();
    for (nonce, length, mode, success) in [
        (6201, 513, 0, true),
        (6202, 16_384, 0, true),
        (6203, 16_384, 2, false),
        (6204, 513, 1, false),
        (6205, 16_385, 0, false),
        (6206, 4, 0, true),
    ] {
        let before = runner.snapshot();
        let receipt = invoke(
            &mut runner,
            &ids,
            &probe,
            "objects_root",
            "function_request",
            &[length, mode],
            nonce,
            None,
        );
        if success {
            assert_returned(&probe, &receipt, &(length * 3).to_le_bytes());
            assert_eq!(receipt.created_objects.len(), 1);
        } else {
            unchanged_on_failure(&runner, &receipt, &before);
            assert!(receipt.event_materials.is_empty());
            if mode == 2 {
                // The USER boundary rejects overlapping top-level inputs and outputs under the original rejection
                // rules.
                let failure = receipt.failure.as_ref().unwrap();
                assert_eq!(failure.kind, txplane_chain::abi::FailureKind::UserTrap);
                assert_eq!(failure.error_code, (-14i32) as u32);
            }
            if mode == 1 {
                let failure = receipt.failure.as_ref().unwrap();
                assert_eq!(failure.kind, txplane_chain::abi::FailureKind::SemanticError);
                // The handler traps on 0xdd. SemanticError therefore demonstrates rejection before execution.
                assert_eq!(failure.error_code, u32::MAX);
            }
        }
    }
}
