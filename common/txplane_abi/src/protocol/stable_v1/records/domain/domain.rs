//! Frozen Domain V1 call-route classification (tech point 3).
//!
//! Domain packing tables are **host-stamped**
//! [`crate::protocol::stable_v1::records::domain::domain_catalog::DomainCatalogV1`]
//! (D1/D2). This module no longer ships a static `DOMAIN_CATALOG`.
//!
//! **T3-policy P-B:** same-domain `KCALL_CALL` is rejected (paper `SameDomainCall`);
//! colocated members use prelinked direct calls, not SameSlot nest.

/// How GK should route a `KCALL_CALL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallRoute {
    /// Different domain → activate callee deploy slot + allocate `FrameID`.
    CrossDomain,
    /// Same domain — paper / P-B: fail the call (do **not** nest).
    SameDomain,
    /// Not in the stamped packing table.
    Unknown,
}
