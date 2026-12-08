//! Real Kernel copy coverage; test-support evidence is NOT a TPS measurement.
#![cfg(feature = "foundation-e2e")]

#[path = "support/foundation_e2e.rs"]
#[allow(dead_code)] // This target uses only the copy-attribution subset of shared helpers.
mod foundation_e2e;

#[test]
fn real_cross_domain_argument_copy_coverage_and_guest_gas() {
    foundation_e2e::run_call_args_copy_attribution();
}

#[test]
fn real_cross_domain_copy_oog_boundaries_are_atomic_and_retryable() {
    foundation_e2e::run_call_args_copy_oog_boundaries();
}
