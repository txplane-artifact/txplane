//! Real source-built Stable V1 artifacts; no synthetic guest instruction or grant table.
use super::*;
use riscv32_vm::core::{MemoryBackendKind, host_mmu, test_support::TxPlaneObservationKind};
use txplane_chain::abi::OwnerIdentity;

type HostResourceSnapshot = (
    host_mmu::resources::ResourceUsage,
    host_mmu::resources::ResourceUsage,
);

/// A successful Host transaction can retain only P4's bounded cache of empty,
/// detached `PROT_NONE` reservations.  Canonical stores, pages, aliases and
/// all transaction authority must return to their baseline; a cache entry is
/// still charged and must therefore be accounted for rather than ignored.
fn host_reclaim_snapshot() -> HostResourceSnapshot {
    (
        host_mmu::resources::process_usage().unwrap(),
        host_mmu::state::process_empty_window_cache_usage(),
    )
}

fn assert_host_reclaim_boundary((before, cached_before): HostResourceSnapshot) {
    let after = host_mmu::resources::process_usage().unwrap();
    let cached_after = host_mmu::state::process_empty_window_cache_usage();
    assert_eq!(
        after.stores, before.stores,
        "canonical store escaped reclaim"
    );
    assert_eq!(after.pages, before.pages, "canonical page escaped reclaim");
    assert_eq!(after.aliases, before.aliases, "Host alias escaped reclaim");
    assert_eq!(
        after.windows + cached_before.windows,
        before.windows + cached_after.windows,
        "only the empty process reservation cache may retain windows"
    );
    assert_eq!(
        after.reserved_bytes + cached_before.reserved_bytes,
        before.reserved_bytes + cached_after.reserved_bytes,
        "only the empty process reservation cache may retain reserved bytes"
    );
}

pub(super) fn run() {
    let before = host_reclaim_snapshot();
    // Compiling the Host backend must not change the product default.  The
    // differential below deliberately creates each backend explicitly, so
    // this proves both the legacy Software path and the opt-in Host path in
    // the same feature-enabled test binary.
    assert_eq!(MemoryBackendKind::default(), MemoryBackendKind::SoftwareMmu);
    let mut runs = Vec::new();
    let mut records = Vec::new();
    for backend in [MemoryBackendKind::SoftwareMmu, MemoryBackendKind::HostMmu] {
        let mut results = Vec::new();
        {
            let (mut runner, probe) =
                new_runner_backend(0, false, backend, "TXPLANE_T10_OBSERVE_MODULE");
            deploy(&mut runner, required_file("TXPLANE_T10_FIB_BPA"));
            for id in [2, 3] {
                let receipt = invoke(&mut runner, id, "fib", "fib_boot_with_params", 10);
                assert_eq!(
                    receipt.status,
                    ReceiptStatus::Committed,
                    "{backend}: {receipt:#?}"
                );
                let result = probe.lock().unwrap().executions.last().unwrap().clone();
                assert_eq!(result.returned, 55u32.to_le_bytes());
                results.push(result);
            }
            assert_eq!(probe.lock().unwrap().engine_counts, (1, 1));
            assert_eq!(probe.lock().unwrap().cleanups, 2);
        }
        assert_host_reclaim_boundary(before);
        let hook_deny_verified = {
            // This uses a source-built typed V4 CALL_ENTER guard through the
            // same canonical factory/profile path as the successful workload.
            // A deny must occur before the target Guest entry can publish any
            // effect; Host selection may not turn it into a software fallback.
            let (mut runner, probe) =
                new_runner_backend(0, false, backend, "TXPLANE_T10_OBSERVE_MODULE");
            install_call_enter_deny(&mut runner);
            deploy(&mut runner, required_file("TXPLANE_T10_FIB_BPA"));
            let before_hook_executions = {
                let locked = probe.lock().unwrap();
                locked.executions.len()
            };
            let receipt = invoke(&mut runner, 2, "fib", "fib_boot_with_params", 10);
            assert_ne!(
                receipt.status,
                ReceiptStatus::Committed,
                "{backend}: {receipt:#?}"
            );
            let locked = probe.lock().unwrap();
            assert_eq!(
                locked.executions.len(),
                before_hook_executions,
                "{backend}: CALL_ENTER deny must prevent target Guest execution"
            );
            true
        };
        assert!(hook_deny_verified);
        assert_host_reclaim_boundary(before);
        // The strict OBSERVE fixtures independently expect either no stores
        // or a store to object 0. Select them before genesis; the mixed
        // sequence cannot use the write oracle for object_work(0).
        for no_write in [true, false] {
            let fixture = if no_write {
                "TXPLANE_T10_OBSERVE_NO_WRITE_MODULE"
            } else {
                "TXPLANE_T10_OBSERVE_MODULE"
            };
            let (mut runner, probe) = new_runner_backend(1, false, backend, fixture);
            let mut original = vec![0x5A; 4099];
            original[..4].copy_from_slice(&7u32.to_le_bytes());
            deploy_with_objects(
                &mut runner,
                required_file("TXPLANE_T10_OBJECT_BPA"),
                [original.clone()],
            );
            let cases: &[(u64, u32, u64, u32)] = if no_write {
                &[(2, 0, 0, 7)]
            } else {
                &[(3, 1, 1, 8), (4, 2, 2, 8), (5, 3, 2, 8)]
            };
            for &(id, mode, version, value) in cases {
                let receipt = invoke(&mut runner, id, "cache_probe", "object_work", mode);
                if mode == 3 {
                    assert_ne!(receipt.status, ReceiptStatus::Committed);
                } else {
                    assert_eq!(
                        receipt.status,
                        ReceiptStatus::Committed,
                        "{backend}: {receipt:#?}"
                    );
                }
                let object = runner.object(1000).unwrap();
                assert_eq!(object.version, version);
                assert_eq!(&object.data[..4], &u32::to_le_bytes(value));
                assert_eq!(&object.data[4..], &original[4..]);
                results.push(probe.lock().unwrap().executions.last().unwrap().clone());
            }
            let events = probe.lock().unwrap().observer.vm_events();
            assert!(
                events
                    .iter()
                    .any(|event| event.kind == TxPlaneObservationKind::EffectObserveCompleted),
                "the real TX_EFFECT_CHECK module must call OBSERVE"
            );
            if no_write {
                assert_eq!(probe.lock().unwrap().engine_counts, (1, 0));
                assert_eq!(probe.lock().unwrap().cleanups, 1);
                drop(runner);
                drop(probe);
                assert_host_reclaim_boundary(before);
                continue;
            }
            let before_object = runner.object(1000).unwrap().clone();
            let receipt = invoke_with_limit(&mut runner, 6, "cache_probe", "object_work", 1, 1);
            assert_ne!(receipt.status, ReceiptStatus::Committed);
            let result = probe.lock().unwrap().executions.last().unwrap().clone();
            assert_eq!(
                result.status,
                txplane_chain::abi::VmStatus::Failed(
                    txplane_chain::error::ErrorCode::ResourceExhausted
                )
            );
            assert_eq!(result.resource_usage.gas_consumed, 1);
            assert_eq!(runner.object(1000).unwrap(), &before_object);
            results.push(result);
            assert_eq!(probe.lock().unwrap().engine_counts, (1, 3));
            assert_eq!(probe.lock().unwrap().cleanups, 4);
        }
        assert_host_reclaim_boundary(before);
        let cross_view_restore_results = run_cross_view_restore(backend);
        results.extend(cross_view_restore_results);
        assert_host_reclaim_boundary(before);
        // Trace carries host-local timing and diagnostics; compare all other
        // encoded execution fields, including gas, fees' source and effects.
        for result in &mut results {
            result.trace.clear();
        }
        records.push(
            // `create_inner` obtains `active_memory_backend()` after canonical
            // publication and rejects any mismatch before this test can reach
            // a receipt.  Record that checked identity explicitly so the
            // outer verification manifest does not have to infer it from the
            // requested factory setting.
            serde_json::json!({"requested_backend": backend.as_str(),
            "actual_backend": backend.as_str(), "backend_attestation": "factory-active-backend-check",
            "call_enter_deny_verified": hook_deny_verified,
            "cross_view_restore_verified": true,
            "executions": results.iter().map(|r| {
            serde_json::json!({"id": r.transaction_id, "status": format!("{:?}", r.status),
                "returned": hex(&r.returned), "gas": r.resource_usage.gas_consumed,
                "instructions": r.resource_usage.native_instructions,
                "effects": format!("{:?}", r.object_materials)})
        }).collect::<Vec<_>>(), "resources_restored": true}),
        );
        runs.push(results);
    }
    assert_eq!(
        runs[0], runs[1],
        "same artifacts/input must have identical guest results"
    );
    let manifest_path = std::env::var("TXPLANE_T10_ARTIFACT_MANIFEST").unwrap();
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(manifest_path).unwrap()).unwrap();
    let evidence = serde_json::json!({"status": "PASS", "scope": "real-stable-v1-smoke",
        "execution_kind": "real_vm", "suite_id": 7, "profile_version": 2, "fallback": 0, "runs": records,
        "artifacts": manifest, "transactions_per_backend": 10, "backend_results_equal": true});
    let path = std::env::var("TXPLANE_HOST_SMOKE_EVIDENCE").unwrap();
    fs::write(path, serde_json::to_vec_pretty(&evidence).unwrap()).unwrap();
    println!("HOST_MMU_REAL_SMOKE status=PASS backends=2 transactions=20 fallback=0");
}

/// Exercise two protection domains through real OBSERVE/STAGE material, then
/// restore the runner snapshot and execute the same closure again.  This is a
/// real backing hand-off: it must not reuse the first transaction's active
/// Host mappings or its logical view identifiers.
fn run_cross_view_restore(backend: MemoryBackendKind) -> Vec<ExecutionResult> {
    use riscv32_vm::core::test_support::TxPlaneObservationKind as Kind;

    let (mut runner, probe) = new_runner_backend(1, false, backend, "TXPLANE_T10_OBSERVE_MODULE");
    let bpa = required_file("TXPLANE_T10_CROSS_BPA");
    let verified = txplane_chain::bpa::read_verified_package(&bpa).unwrap();
    let ids = txplane_chain::bpa_artifact_ids(&verified, CONTRACT).unwrap();
    let worker = ids["worker_probe"];
    deploy_with_objects(&mut runner, bpa, [7u32.to_le_bytes().to_vec()]);
    let bound_owner = runner.object(1000).unwrap().owner;
    assert_eq!(bound_owner, OwnerIdentity::Contract(CONTRACT));
    let snapshot = runner.snapshot();

    let execute = |runner: &mut TransactionRunner<Factory>| {
        let bytes = TransactionBuilder::new(2, CONTRACT)
            .caller(CALLER)
            .resource_limit(LIMIT)
            .gas_payment(GAS, 1)
            .expected_gas_version(runner.gas_object(GAS).unwrap().version)
            .contract_dependency(worker)
            .arguments(encode_prelink_call_arguments(
                "root_probe",
                "cross_write",
                &91u32.to_le_bytes(),
            ))
            .encode()
            .unwrap();
        runner.submit_transaction(&bytes).unwrap();
        let receipt = runner.run_next().unwrap();
        assert_eq!(
            receipt.status,
            ReceiptStatus::Committed,
            "{backend}: {receipt:#?}"
        );
    };

    execute(&mut runner);
    assert_eq!(runner.object(1000).unwrap().data, 91u32.to_le_bytes());
    assert_eq!(runner.object(1000).unwrap().version, 1);
    assert_eq!(runner.object(1000).unwrap().owner, bound_owner);
    let first = {
        let locked = probe.lock().unwrap();
        let events = locked.observer.vm_events();
        let contexts: std::collections::BTreeSet<_> = events
            .iter()
            .filter(|event| event.transaction_id == 2 && event.kind == Kind::ContextInstalled)
            .filter_map(|event| event.memory_view)
            .collect();
        assert_eq!(contexts.len(), 2, "{backend}: cross write needs two views");
        let observed = events
            .iter()
            .find(|event| event.transaction_id == 2 && event.kind == Kind::EffectObserveCompleted)
            .unwrap();
        let staged = events
            .iter()
            .find(|event| event.transaction_id == 2 && event.kind == Kind::EffectStageWrites)
            .unwrap();
        assert_eq!(observed.write_bits, vec![true]);
        assert_eq!(staged.write_bits, observed.write_bits);
        locked.executions.last().unwrap().clone()
    };
    assert_eq!(first.returned, 91u32.to_le_bytes());

    runner.restore(&snapshot).unwrap();
    assert_eq!(runner.object(1000).unwrap().data, 7u32.to_le_bytes());
    assert_eq!(runner.object(1000).unwrap().version, 0);
    execute(&mut runner);
    let second = probe.lock().unwrap().executions.last().unwrap().clone();
    assert_equal_execution(&first, &second);
    vec![first, second]
}

/// Schedule a typed CALL_ENTER module against the real Suite 4 source config.
/// The invocation's status must be a deny before its root Guest function can
/// return or form an object/event effect.
fn install_call_enter_deny(runner: &mut TransactionRunner<Factory>) {
    use txplane_abi::suite::stable_v1::{
        artifact::ModuleRefV1,
        hook::SECURITY_HOOK_CALL_ENTER,
        kernel_config::{SYSTEM_HOOK_CALL_ENTER_V1, SystemHookBindingV1},
    };
    use txplane_chain::chain::ledger::SecurityModuleRegistration;

    const MODULE_INDEX: u32 = 0;
    const MODULE_ARTIFACT: u64 = 700;
    runner
        .register_artifact(security_artifact_bytes(
            MODULE_INDEX,
            required_file("TXPLANE_T10_CALL_ENTER_DENY_MODULE"),
            SECURITY_HOOK_CALL_ENTER,
        ))
        .unwrap();
    let config = runner.kernel_artifact_config().unwrap().clone();
    runner
        .schedule_security_module(
            None,
            config.governance_capability,
            1,
            SecurityModuleRegistration {
                module_ref: ModuleRefV1::new(MODULE_ARTIFACT, 1),
                contract_selectable: false,
                kcall_security_bindings: vec![],
                system_hook_bindings: vec![SystemHookBindingV1 {
                    event_kind: SYSTEM_HOOK_CALL_ENTER_V1,
                    security_module_index: MODULE_INDEX,
                    module_config_index: 0,
                }],
                error_codes: vec![],
            },
        )
        .unwrap();
    runner.set_block_height(1).unwrap();
}
