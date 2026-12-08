//! Opt-in real-ledger transport equivalence. Requires a current Foundation
//! artifact manifest; missing/stale artifacts fail, never skip or synthesize.
#![cfg(all(feature = "foundation-e2e", feature = "e06-transport"))]
#[path = "support/foundation_e2e.rs"]
mod foundation_e2e;

#[test]
fn e06_transport_real_writeback_revocation_and_rollback() {
    foundation_e2e::assert_transport_equivalence();
}
