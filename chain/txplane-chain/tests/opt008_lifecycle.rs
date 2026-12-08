//! Explicit OPT008 acceptance target, never part of formal timing.
#![cfg(feature = "foundation-e2e")]
#[path = "support/foundation_e2e.rs"]
#[allow(dead_code)] // This target uses only the OPT-008 subset of shared helpers.
mod foundation;

#[test]
fn real_lifecycle_publication_faults_and_recovery() {
    foundation::run_opt008_lifecycle_faults();
}

#[test]
fn real_output_and_missing_context_faults() {
    foundation::run_opt008_return_faults();
}
