//! Frozen Pool V1 deploy seal (**oph** block + address-space profile).
//!
//! See the [`crate::protocol::stable_v1::records::pool::pool_process`] module documentation.
//!
//! [`PoolHostOph`] is the in-memory layout; it is **not** a process **pcb**
//! ([`crate::protocol::stable_v1::records::pool::pool_process::PoolProcessPcb`]).
//!
//! Layout in the ABI reservation:
//! - `+0x00` [`AbiBootInfoV1`]
//! - `+0x40` [`PoolHostOph`] (`OPH0`)
//! - `+0x60` [`AddressSpaceProfileV1`] (T2-E; before OPTH @ `0x80`)

use crate::protocol::stable_v1::records::abi_image::AbiBootInfoV1;
use crate::protocol::stable_v1::records::layout::address_space::{
    ADDRESS_SPACE_PROFILE_V1_VERSION, AddressSpaceProfileV1, KERNEL_SPAWN_ADDRESS_SPACE_V1,
    is_kernel_spawn_profile, max_slots, profile_struct_ok,
};
use crate::protocol::stable_v1::records::pool::pool_layout::{
    POOL_ABI_RESERVATION_BASE, POOL_KERNEL_BASE, kernel_region_end_exclusive_u64,
};
use crate::protocol::stable_v1::records::slot::slot_allocator::{
    SlotFreeBitmapV1, TXPLANE_DEMO_MAX_SLOTS,
};

/// Filename for the pool mini-kernel image loaded at VA 0.
pub const POOL_KERNEL_ELF_NAME: &str = "minikernel";

/// Wire magic for [`PoolHostOph`]. On-guest tag `"OPH0"` (little-endian).
pub const POOL_OPH_MAGIC: u32 = u32::from_le_bytes(*b"OPH0");
pub const POOL_OPH_OFFSET: u32 = 0x40;
pub const POOL_OPH_WIRE_VERSION: u32 = 0;

/// [`AddressSpaceProfileV1`] stamped after OPH (20 B; fits before OPTH @ `0x80`).
pub const POOL_ASP_OFFSET: u32 = 0x60;

pub const POOL_DEPLOY_PHASE_SEALED: u32 = 1;
pub const POOL_DEPLOY_PHASE_KERNEL_RUNNING: u32 = 2;

/// Host **oph** block stamped during pool deploy @ [`POOL_OPH_OFFSET`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolHostOph {
    pub magic: u32,
    pub version: u32,
    pub slot_id: u32,
    pub phase: u32,
    pub kernel_base: u32,
    pub kernel_size: u32,
    /// Must equal [`ADDRESS_SPACE_PROFILE_V1_VERSION`] (T2-E).
    pub address_profile_version: u32,
    pub reserved1: u32,
}

/// Host-side inputs for pool deployment.
#[derive(Clone, Copy, Debug)]
pub struct PoolHostDeployLoad<'a> {
    pub pool_kernel_elf: Option<&'a [u8]>,
    pub slot_id: u32,
    pub seal_abi_reservation: bool,
    /// [`crate::protocol::stable_v1::records::layout::abi_boot_layout_flags`] profile written into `AbiBootInfoV1.abi_boot_flags`.
    pub abi_boot_flags: u32,
}

impl<'a> Default for PoolHostDeployLoad<'a> {
    fn default() -> Self {
        Self {
            pool_kernel_elf: None,
            slot_id: 0,
            seal_abi_reservation: false,
            abi_boot_flags: 0,
        }
    }
}

/// Seal metadata written by the host loader (boot header + **oph** + ASP).
#[derive(Clone, Copy, Debug, Default)]
pub struct PoolDeploySeal {
    pub boot: AbiBootInfoV1,
    pub oph: PoolHostOph,
    pub address_space: AddressSpaceProfileV1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolDeployError {
    InvalidBootBase,
    MissingSealMagic,
    UnsupportedSealVersion,
    InvalidPhase,
    InvalidKernelRange,
    BootSealMismatch,
    InvalidSlotId,
    KernelNotLoaded,
    /// Host `address_profile_version` / profile.`version` ≠ frozen V1.
    AddressProfileVersionMismatch,
    /// Stamped profile ≠ [`KERNEL_SPAWN_ADDRESS_SPACE_V1`].
    AddressProfileMismatch,
}

/// TxPlane-boot geometry seal (Epic A): ASP + optional OPH.`kernel_base` + demo MaxSlots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxplaneBootSealError {
    AddressProfileVersionMismatch,
    AddressProfileMismatch,
    /// Geometric MaxSlots < the active admission budget, or valid SFB0 `max_slots` ≠ [`TXPLANE_DEMO_MAX_SLOTS`].
    DemoMaxSlotsDrift,
    /// Well-formed OPH present but `kernel_base` ≠ ASP / [`POOL_KERNEL_BASE`].
    KernelBaseMismatch,
}

/// Validates the host deploy boot header, **oph**, and frozen address-space profile.
pub fn validate_pool_deploy_seal(
    boot: &AbiBootInfoV1,
    oph: &PoolHostOph,
    profile: &AddressSpaceProfileV1,
) -> Result<(), PoolDeployError> {
    if boot.abi_base != POOL_ABI_RESERVATION_BASE {
        return Err(PoolDeployError::InvalidBootBase);
    }
    if oph.magic != POOL_OPH_MAGIC {
        return Err(PoolDeployError::MissingSealMagic);
    }
    if oph.version != POOL_OPH_WIRE_VERSION {
        return Err(PoolDeployError::UnsupportedSealVersion);
    }
    if oph.phase != POOL_DEPLOY_PHASE_SEALED && oph.phase != POOL_DEPLOY_PHASE_KERNEL_RUNNING {
        return Err(PoolDeployError::InvalidPhase);
    }
    if oph.kernel_base != POOL_KERNEL_BASE {
        return Err(PoolDeployError::InvalidKernelRange);
    }
    let kernel_end = (oph.kernel_base as u64).saturating_add(oph.kernel_size as u64);
    // Image must fit below the ABI slab inside KernelReserve.
    if oph.kernel_size == 0
        || kernel_end > kernel_region_end_exclusive_u64()
        || kernel_end > POOL_ABI_RESERVATION_BASE as u64
    {
        return Err(PoolDeployError::KernelNotLoaded);
    }
    if oph.slot_id != 0 {
        return Err(PoolDeployError::InvalidSlotId);
    }
    if boot.abi_version == 0 && oph.phase == POOL_DEPLOY_PHASE_KERNEL_RUNNING {
        return Err(PoolDeployError::BootSealMismatch);
    }
    if oph.address_profile_version != ADDRESS_SPACE_PROFILE_V1_VERSION
        || profile.version != ADDRESS_SPACE_PROFILE_V1_VERSION
    {
        return Err(PoolDeployError::AddressProfileVersionMismatch);
    }
    if !profile_struct_ok(profile) || !is_kernel_spawn_profile(profile) {
        return Err(PoolDeployError::AddressProfileMismatch);
    }
    let _ = KERNEL_SPAWN_ADDRESS_SPACE_V1;
    Ok(())
}

/// TxPlane boot: TxPlane kernel ASP, demo MaxSlots=31, optional OPH `kernel_base`.
///
/// Does not read OPD0/user PC. An absent all-zero SFB0 is optional; a present
/// malformed stamp or a different admission budget is a hard error.
pub fn validate_txplane_boot_seal(
    profile: &AddressSpaceProfileV1,
    oph: &PoolHostOph,
    sfb: &SlotFreeBitmapV1,
) -> Result<(), TxplaneBootSealError> {
    if profile.version != ADDRESS_SPACE_PROFILE_V1_VERSION {
        return Err(TxplaneBootSealError::AddressProfileVersionMismatch);
    }
    if !profile_struct_ok(profile) || !is_kernel_spawn_profile(profile) {
        return Err(TxplaneBootSealError::AddressProfileMismatch);
    }
    if max_slots(profile) < TXPLANE_DEMO_MAX_SLOTS {
        return Err(TxplaneBootSealError::DemoMaxSlotsDrift);
    }
    if oph.magic == POOL_OPH_MAGIC {
        if oph.kernel_base != POOL_KERNEL_BASE || oph.kernel_base != profile.kernel_base {
            return Err(TxplaneBootSealError::KernelBaseMismatch);
        }
    }
    if *sfb != SlotFreeBitmapV1::default() && !sfb.is_txplane_demo_root_only() {
        return Err(TxplaneBootSealError::DemoMaxSlotsDrift);
    }
    Ok(())
}

/// Default TxPlane kernel profile for host stamp helpers.
#[inline]
pub const fn txplane_seal_address_space_profile() -> AddressSpaceProfileV1 {
    KERNEL_SPAWN_ADDRESS_SPACE_V1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::stable_v1::records::abi_image::{ABI_V1_VERSION, AbiBootInfoV1};
    use crate::protocol::stable_v1::records::pool::pool_layout::POOL_ABI_RESERVATION_SIZE;

    fn sealed_boot_oph() -> (AbiBootInfoV1, PoolHostOph) {
        let boot = AbiBootInfoV1 {
            abi_base: POOL_ABI_RESERVATION_BASE,
            abi_size: POOL_ABI_RESERVATION_SIZE,
            abi_version: ABI_V1_VERSION,
            abi_boot_flags: 1, // GkSpawn
        };
        let oph = PoolHostOph {
            magic: POOL_OPH_MAGIC,
            version: POOL_OPH_WIRE_VERSION,
            slot_id: 0,
            phase: POOL_DEPLOY_PHASE_SEALED,
            kernel_base: POOL_KERNEL_BASE,
            kernel_size: 0x8000,
            address_profile_version: ADDRESS_SPACE_PROFILE_V1_VERSION,
            reserved1: 0,
        };
        (boot, oph)
    }

    #[test]
    fn seal_accepts_kernel_spawn_profile() {
        let (boot, oph) = sealed_boot_oph();
        let asp = txplane_seal_address_space_profile();
        assert_eq!(validate_pool_deploy_seal(&boot, &oph, &asp), Ok(()));
    }

    #[test]
    fn seals_reject_retired_128_mib_geometry_even_with_current_version() {
        let (boot, oph) = sealed_boot_oph();
        let sfb = SlotFreeBitmapV1::txplane_demo_root_only();
        let mut old = txplane_seal_address_space_profile();
        old.version = 1;
        old.slot_span = 0x0800_0000;
        assert_eq!(
            validate_pool_deploy_seal(&boot, &oph, &old),
            Err(PoolDeployError::AddressProfileVersionMismatch)
        );
        assert_eq!(
            validate_txplane_boot_seal(&old, &oph, &sfb),
            Err(TxplaneBootSealError::AddressProfileVersionMismatch)
        );
        old.version = ADDRESS_SPACE_PROFILE_V1_VERSION;
        assert_eq!(
            validate_pool_deploy_seal(&boot, &oph, &old),
            Err(PoolDeployError::AddressProfileMismatch)
        );
        assert_eq!(
            validate_txplane_boot_seal(&old, &oph, &sfb),
            Err(TxplaneBootSealError::AddressProfileMismatch)
        );
    }

    #[test]
    fn seal_rejects_profile_version_drift() {
        let (boot, mut oph) = sealed_boot_oph();
        let asp = txplane_seal_address_space_profile();
        oph.address_profile_version = ADDRESS_SPACE_PROFILE_V1_VERSION + 1;
        assert_eq!(
            validate_pool_deploy_seal(&boot, &oph, &asp),
            Err(PoolDeployError::AddressProfileVersionMismatch)
        );
    }

    #[test]
    fn seal_rejects_geometry_drift() {
        let (boot, oph) = sealed_boot_oph();
        let mut asp = txplane_seal_address_space_profile();
        asp.slot_span = 0x0400_0000;
        assert_eq!(
            validate_pool_deploy_seal(&boot, &oph, &asp),
            Err(PoolDeployError::AddressProfileMismatch)
        );
    }

    #[test]
    fn txplane_seal_accepts_txplane_asp_and_demo_sfb() {
        let (_boot, oph) = sealed_boot_oph();
        let asp = txplane_seal_address_space_profile();
        let sfb = SlotFreeBitmapV1::txplane_demo_root_only();
        assert_eq!(validate_txplane_boot_seal(&asp, &oph, &sfb), Ok(()));
        assert_eq!(sfb.max_slots, TXPLANE_DEMO_MAX_SLOTS);
        assert!(max_slots(&asp) >= TXPLANE_DEMO_MAX_SLOTS);
    }

    #[test]
    fn txplane_seal_skips_unformed_oph_and_sfb() {
        let asp = txplane_seal_address_space_profile();
        let oph = PoolHostOph::default();
        let sfb = SlotFreeBitmapV1::default();
        assert_eq!(validate_txplane_boot_seal(&asp, &oph, &sfb), Ok(()));
    }

    #[test]
    fn txplane_seal_rejects_asp_geometry_drift() {
        let (_boot, oph) = sealed_boot_oph();
        let mut asp = txplane_seal_address_space_profile();
        asp.slot_span = 0x0400_0000;
        let sfb = SlotFreeBitmapV1::txplane_demo_root_only();
        assert_eq!(
            validate_txplane_boot_seal(&asp, &oph, &sfb),
            Err(TxplaneBootSealError::AddressProfileMismatch)
        );
    }

    #[test]
    fn txplane_seal_rejects_oph_kernel_base_drift() {
        let (_boot, mut oph) = sealed_boot_oph();
        oph.kernel_base = 0;
        let asp = txplane_seal_address_space_profile();
        let sfb = SlotFreeBitmapV1::txplane_demo_root_only();
        assert_eq!(
            validate_txplane_boot_seal(&asp, &oph, &sfb),
            Err(TxplaneBootSealError::KernelBaseMismatch)
        );
    }

    #[test]
    fn txplane_seal_rejects_sfb_max_slots_drift() {
        let (_boot, oph) = sealed_boot_oph();
        let asp = txplane_seal_address_space_profile();
        let sfb = SlotFreeBitmapV1::from_template_pids(&[1], 10);
        assert_eq!(
            validate_txplane_boot_seal(&asp, &oph, &sfb),
            Err(TxplaneBootSealError::DemoMaxSlotsDrift)
        );
        let root = SlotFreeBitmapV1::txplane_demo_root_only();
        for malformed in [
            SlotFreeBitmapV1 {
                free_bits: root.free_bits | (1 << 31),
                ..root
            },
            SlotFreeBitmapV1 {
                template_bits: root.template_bits | 2,
                ..root
            },
            SlotFreeBitmapV1 { version: 1, ..root },
        ] {
            assert_eq!(
                validate_txplane_boot_seal(&asp, &oph, &malformed),
                Err(TxplaneBootSealError::DemoMaxSlotsDrift)
            );
        }
    }
}
