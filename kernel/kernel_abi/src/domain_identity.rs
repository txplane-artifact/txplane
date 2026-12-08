//! Kernel-private DomainID identity rules.
//!
//! Stable V1 uses dense, transaction-local DomainIDs, so zero is the first
//! valid identity.  This module is intentionally not a cross-component wire
//! definition: it only centralizes the Kernel's interpretation of the frozen
//! `u32` field and prevents legacy zero-sentinel checks from reappearing in
//! independent Kernel consumers.

/// Sentinel for an absent DomainID in Kernel-private facts.
pub const INVALID_DOMAIN_ID: u32 = u32::MAX;

/// Returns whether a DomainID denotes a concrete Stable V1 domain.
#[must_use]
pub const fn is_valid_domain_id(domain_id: u32) -> bool {
    domain_id != INVALID_DOMAIN_ID
}

#[cfg(test)]
mod tests {
    use super::{INVALID_DOMAIN_ID, is_valid_domain_id};

    #[test]
    fn zero_is_the_first_valid_suite4_domain_id() {
        assert!(is_valid_domain_id(0));
        assert!(!is_valid_domain_id(INVALID_DOMAIN_ID));
    }
}
