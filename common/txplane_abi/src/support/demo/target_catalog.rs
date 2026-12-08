//! Static `target_id` registry for micro contract packing (FNV-1a basename).
//!
//! Independent of the call-gate ABI; used by domain packing and KCALL invoke resolve.

use crate::suite::stable_v1::pool::pool_resident_manifest::fnv1a_bytes;

/// Returns the catalog [`target_id`] for `name` (FNV-1a over UTF-8 bytes).
#[inline]
pub const fn target_id_for_name(name: &[u8]) -> u32 {
    fnv1a_bytes(name)
}

/// One static catalog row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetCatalogEntry {
    pub name: &'static str,
    pub target_id: u32,
}

const fn catalog_entry(name: &'static str) -> TargetCatalogEntry {
    TargetCatalogEntry {
        name,
        target_id: fnv1a_bytes(name.as_bytes()),
    }
}

/// Well-known targets shipped in `F2_pre_env/ELF_demon/contracts`.
pub const TARGET_CATALOG: &[TargetCatalogEntry] = &[
    catalog_entry("micro_a"),
    catalog_entry("micro_b"),
    catalog_entry("micro_c"),
    catalog_entry("micro_d"),
    catalog_entry("micro_e"),
];

/// Deploy pid / contract_id → [`target_id`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeployIdEntry {
    pub deploy_pid: u32,
    pub name: &'static str,
    pub target_id: u32,
}

const fn deploy_id_entry(deploy_pid: u32, name: &'static str) -> DeployIdEntry {
    DeployIdEntry {
        deploy_pid,
        name,
        target_id: fnv1a_bytes(name.as_bytes()),
    }
}

/// GkSpawn micro packing (domain-aware):
/// - pid1 = micro_a (D_A)
/// - pid2 = micro_b (+ same-domain micro_c / micro_e; no separate pid3)
/// - pid4 = micro_d (D_D)
pub const DEPLOY_ID_MAP: &[DeployIdEntry] = &[
    deploy_id_entry(1, "micro_a"),
    deploy_id_entry(2, "micro_b"),
    deploy_id_entry(2, "micro_c"),
    deploy_id_entry(2, "micro_e"),
    deploy_id_entry(4, "micro_d"),
];

#[inline]
pub fn is_known_target(target_id: u32) -> bool {
    TARGET_CATALOG
        .iter()
        .any(|entry| entry.target_id == target_id)
}

#[inline]
pub fn name_for_target_id(target_id: u32) -> Option<&'static str> {
    TARGET_CATALOG
        .iter()
        .find(|entry| entry.target_id == target_id)
        .map(|entry| entry.name)
}

#[inline]
pub fn target_id_for_deploy_pid(deploy_pid: u32) -> Option<u32> {
    DEPLOY_ID_MAP
        .iter()
        .find(|entry| entry.deploy_pid == deploy_pid)
        .map(|entry| entry.target_id)
}

#[inline]
pub fn deploy_pid_for_target_id(target_id: u32) -> Option<u32> {
    DEPLOY_ID_MAP
        .iter()
        .find(|entry| entry.target_id == target_id)
        .map(|entry| entry.deploy_pid)
}

/// Alias used by older resolve paths (`contract_id` == deploy pid).
#[inline]
pub fn legacy_contract_id_for_target_id(target_id: u32) -> Option<u32> {
    deploy_pid_for_target_id(target_id)
}

#[inline]
pub fn target_id_for_legacy_contract_id(contract_id: u32) -> Option<u32> {
    target_id_for_deploy_pid(contract_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_unique_and_packing() {
        for index in 0..TARGET_CATALOG.len() {
            let left = TARGET_CATALOG[index].target_id;
            for other in index + 1..TARGET_CATALOG.len() {
                assert_ne!(left, TARGET_CATALOG[other].target_id);
            }
        }
        assert_eq!(
            legacy_contract_id_for_target_id(target_id_for_name(b"micro_c")),
            Some(2)
        );
        assert_eq!(
            legacy_contract_id_for_target_id(target_id_for_name(b"micro_d")),
            Some(4)
        );
    }
}
