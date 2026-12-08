use chain_vm_mock::NeverRuns;
use std::collections::BTreeMap;
use txplane_chain::{
    ErrorCode, RunnerConfig, TransactionRunner,
    abi::{EffectAuthority, ExecutionProfile, ExecutionTarget, VmKind},
};

#[test]
fn retired_rv32_profile_kinds_are_decode_only_tombstones() {
    let mut runner =
        TransactionRunner::new(NeverRuns, RunnerConfig::default()).expect("create runner");
    for kind in [
        VmKind::Riscv32Vm,
        VmKind::Riscv32VmPool,
        VmKind::Riscv32VmPrelink,
        VmKind::Riscv32VmPrelinkMiniKernel,
    ] {
        let error = runner
            .register_profile(ExecutionProfile {
                id: kind as u64,
                target: ExecutionTarget {
                    vm_kind: kind,
                    vm_abi_version: 1,
                    effect_authority: EffectAuthority::HostCollected,
                },
                kernel_artifact_id: None,
                service_artifact_ids: Vec::new(),
                security_module_ids: Vec::new(),
                kcall_catalog: BTreeMap::new(),
                error_catalog: BTreeMap::new(),
                cost_schedule: BTreeMap::new(),
                ..ExecutionProfile::default()
            })
            .expect_err("retired VM kind must not register");
        assert_eq!(error.code, ErrorCode::VmBackendUnavailable, "kind={kind:?}");
        assert!(error.message.contains("retired"), "kind={kind:?}");
    }
}
