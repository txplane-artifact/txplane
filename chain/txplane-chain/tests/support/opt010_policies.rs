//! L14: cumulative real policy activations and returned sibling scopes.
use super::opt010_l02::assert_returned;
use super::opt010_objects::{invoke, setup, unchanged_on_failure};

#[test]
fn root_and_returned_siblings_share_64_policy_instances_and_recover() {
    use sha2::{Digest, Sha256};
    use txplane_abi::suite::stable_v1::{
        artifact::ModuleRefV1, kernel_config::ActivatedErrorCodeV1,
    };
    use txplane_chain::{
        abi::{Artifact, ArtifactFormat, ArtifactKind},
        chain::ledger::{GovernanceCapability, SecurityModuleRegistration},
    };
    let (mut runner, ids, probe) = setup(4, 4096);
    let path = std::env::var_os("TXPLANE_OPT010_OBJECT_FIXTURE").unwrap();
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(manifest["policies"], true);
    assert_eq!(manifest["coin"], false);
    let bytes = std::fs::read(manifest["policy_guard"]["path"].as_str().unwrap()).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&bytes)),
        manifest["policy_guard"]["sha256"]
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
                contract_selectable: true,
                kcall_security_bindings: vec![],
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
    for (nonce, children, mode, success) in [
        (6000, 4, 0, true),   // Fifth instance, including root.
        (6001, 63, 0, true),  // 64 instances, same child binding repeatedly activated.
        (6002, 64, 0, false), // 65th candidate must not activate.
        (6003, 3, 1, false),  // Returned last child has two events: deny its own subtree.
        (6004, 1, 0, true),
    ] {
        let before = runner.snapshot();
        let receipt = invoke(
            &mut runner,
            &ids,
            &probe,
            "objects_root",
            "policy_root",
            &[children, mode],
            nonce,
            None,
        );
        if success {
            assert_returned(&probe, &receipt, &children.to_le_bytes());
            assert_eq!(receipt.event_materials.len(), children as usize);
            assert_eq!(
                receipt
                    .event_materials
                    .iter()
                    .map(|e| e.source_frame_id)
                    .collect::<Vec<_>>(),
                (1..=children).collect::<Vec<_>>()
            );
        } else {
            unchanged_on_failure(&runner, &receipt, &before);
            let failure = receipt.failure.as_ref().unwrap();
            if mode == 1 {
                assert_eq!(failure.error_code, 77);
                assert_eq!(failure.source_frame_id, children);
            } else {
                assert_eq!(failure.error_code, u32::MAX);
                // Still below the event limit: rejection must precede child emission.
                assert_eq!(probe.0.lock().unwrap().capacity[&nonce].events, Some(63));
            }
            let recovery = invoke(
                &mut runner,
                &ids,
                &probe,
                "objects_root",
                "policy_root",
                &[1, 0],
                nonce + 100,
                None,
            );
            assert_returned(&probe, &recovery, &1u32.to_le_bytes());
        }
    }
}
