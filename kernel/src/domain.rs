// SPDX-License-Identifier: MPL-2.0

//! Protection-domain packing for the TxPlane Kernel.
//!
//! CALL classification consumes the transaction-bound CTT0/DomainTable
//! projections. DCT0 is historical decode-only data and is not runtime input.
//!
//! **D3:** Catalog / table `deploy_pid` is the **image / load anchor only**.
//! CrossDomain CALL rents via [`crate::slot_alloc`] (`SelectSlot` + `LastDomainID`).
//!
//! **T3-policy P-B:** same-domain `KCALL_CALL` → [`CallRoute::SameDomain`] (reject;
//! colocated members use prelinked direct calls — no SameSlot nest).

pub use kernel_abi::domain::CallRoute;

use crate::slot_alloc;

fn ctt0_domain_for_slot(slot: u32) -> Option<u32> {
    if let Some((handle, entry_id)) = crate::frame_table::identity_on_slot(slot) {
        if let Some(row) = crate::contract_table::resolve(handle, entry_id) {
            if let Some(d) = crate::domain_table::domain_id_for_target(row.target_id) {
                return Some(d);
            }
            // Stable V1 assigns dense DomainIDs from zero.
            return Some(row.domain_id);
        }
    }
    if let Some(d) = crate::contract_table::domain_id_for_deploy_pid(slot) {
        return Some(d);
    }
    let image = slot_alloc::image_anchor_pid(slot)?;
    crate::contract_table::domain_id_for_deploy_pid(image)
}

/// Domain of the process currently running in `slot`.
#[inline]
pub fn domain_id_for_active_slot(slot: u32) -> Option<u32> {
    ctt0_domain_for_slot(slot)
}

fn callee_domain_id(callee_target_id: u32) -> Option<u32> {
    if let Some(d) = crate::domain_table::domain_id_for_target(callee_target_id) {
        return Some(d);
    }
    if let Some(d) = crate::contract_table::domain_id_for_target(callee_target_id) {
        return Some(d);
    }
    crate::contract_table::domain_id_for_target(callee_target_id)
}

/// Classifies `KCALL_CALL` for the active slot from transaction directories.
#[inline]
pub fn classify_copy_call(caller_slot: u32, callee_target_id: u32) -> CallRoute {
    let Some(caller) = domain_id_for_active_slot(caller_slot) else {
        return CallRoute::Unknown;
    };
    let Some(callee) = callee_domain_id(callee_target_id) else {
        return CallRoute::Unknown;
    };
    if caller != callee {
        CallRoute::CrossDomain
    } else {
        CallRoute::SameDomain
    }
}
