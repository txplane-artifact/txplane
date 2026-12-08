//! T1-T5 real kernel + real VM + real chain joint acceptance.
//!
//! These are positive capability tests. A currently missing contract package, metadata
//! decoder, observer, fault hook, or product feature is expected to remain red with a
//! structured reason; no test accepts the present error as success.

#![cfg(feature = "foundation-e2e")]

#[path = "support/foundation_e2e.rs"]
mod foundation_e2e;

use foundation_e2e::{FoundationArtifacts, FoundationScenario, assert_gate, run_scenario_rows};

#[test]
fn foundation_gate_artifacts_match_frozen_profile() {
    let result = FoundationArtifacts::from_environment()
        .and_then(|artifacts| artifacts.assert_artifacts_match_frozen_profile());
    assert_gate("ArtifactsMatchFrozenProfile", result);
}

#[test]
fn foundation_gate_bpa_metadata_drives_chain_deployment() {
    let result = FoundationArtifacts::from_environment()
        .and_then(|artifacts| artifacts.assert_bpa_metadata_drives_chain_deployment());
    assert_gate("BpaMetadataDrivesChainDeployment", result);
}

#[test]
fn foundation_real_root_service_round_trip_commits() {
    run_scenario_rows(&[FoundationScenario::RootSuccess]);
}

#[test]
fn foundation_real_cross_domain_grant_round_trip_matrix() {
    run_scenario_rows(&[
        FoundationScenario::ReadOnly,
        FoundationScenario::ReadWriteNoStore,
        FoundationScenario::ReadWriteOneStore,
    ]);
}

#[test]
fn foundation_real_nested_reentry_affinity_round_trip() {
    run_scenario_rows(&[FoundationScenario::A1B1A2]);
}

#[test]
fn foundation_real_object_lifecycle_and_authority_round_trip() {
    run_scenario_rows(&[
        FoundationScenario::CreateTransferLookupUpdate,
        FoundationScenario::TransferImportedDelete,
    ]);
}

#[test]
fn foundation_real_terminal_failure_matrix_is_atomic() {
    run_scenario_rows(&[
        FoundationScenario::ChildPanic,
        FoundationScenario::ChildCrossSlotJalr,
        FoundationScenario::ChildPrivilegedHcall,
        FoundationScenario::ExactOutOfGas,
    ]);
}

#[test]
fn foundation_real_candidate_publication_failure_is_atomic() {
    run_scenario_rows(&[
        FoundationScenario::MemoryBeforePublish,
        FoundationScenario::ContextBeforeInstall,
    ]);
}

#[test]
fn foundation_real_commit_conflict_retries_once_without_double_charge() {
    run_scenario_rows(&[FoundationScenario::CommitConflictThenRetry]);
}

#[test]
fn foundation_real_replay_reclaim_and_residency_are_deterministic() {
    run_scenario_rows(&[
        FoundationScenario::InTransactionResidentVsEvicted,
        FoundationScenario::CrossTransactionScrubAndReadonlyCache,
    ]);
}
