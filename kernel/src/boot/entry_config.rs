// SPDX-License-Identifier: MPL-2.0

//! T1-B2 / G8: KernelEntryConfig SSOT verification at boot (link symbols + control-page stamp).

use kernel_abi::{
    gate::{GATE_DEFAULT_ENTRY_PC, GATE_DEFAULT_STACK_TOP, KernelEntryConfigV1},
    pool_deploy::{TxplaneBootSealError, validate_txplane_boot_seal},
};

use crate::{gate_error, pool_probe};

#[gkostd::linker_address(guest_kernel_ecall_entry)]
fn linked_entry_address() -> u32 {
    0
}

#[gkostd::linker_address(boot_stack_top)]
fn linked_stack_top_address() -> u32 {
    0
}

/// Fail-stop with a KernelFault diagnostic when EntryConfig / link SSOT mismatches.
pub fn verify_kernel_entry_config_ssot() {
    verify_link_symbols();
    verify_stamped_entry_config();
}

fn verify_link_symbols() {
    let entry = linked_entry_address();
    let stack = linked_stack_top_address();
    if entry != GATE_DEFAULT_ENTRY_PC || stack != GATE_DEFAULT_STACK_TOP {
        gate_error::terminate_internal(
            gate_error::exit::ENTRY_CONFIG,
            "minikernel: KernelEntryConfig link SSOT mismatch (entry_pc / stack_top)\n",
        );
    }
}

fn verify_stamped_entry_config() {
    let base = KernelEntryConfigV1::control_page_stamp_address();
    let stamped = KernelEntryConfigV1 {
        abi_version: gkostd::mm::guest::read_u32(base),
        entry_pc: gkostd::mm::guest::read_u32(base.wrapping_add(4)),
        stack_top: gkostd::mm::guest::read_u32(base.wrapping_add(8)),
        control_page_va: gkostd::mm::guest::read_u32(base.wrapping_add(12)),
    };
    if stamped.validate_txplane().is_err() {
        gate_error::terminate_internal(
            gate_error::exit::ENTRY_CONFIG,
            "minikernel: KernelEntryConfig stamp SSOT mismatch (abi_version / control_page_va / …)\n",
        );
    }
}

/// Epic A: TxPlane kernel ASP + demo MaxSlots=31 + optional OPH.`kernel_base`. Fail-stop before USER.
pub fn verify_txplane_geometry_seal() {
    let profile = pool_probe::read_host_address_space_profile();
    let oph = pool_probe::read_host_deploy_oph_volatile();
    let sfb = pool_probe::read_host_slot_free_bitmap();
    match validate_txplane_boot_seal(&profile, &oph, &sfb) {
        Ok(()) => {}
        Err(TxplaneBootSealError::AddressProfileVersionMismatch) => {
            gate_error::terminate_internal(
                gate_error::exit::CONTEXT_LOCAL,
                "minikernel: TxPlane ASP version mismatch\n",
            );
        }
        Err(TxplaneBootSealError::AddressProfileMismatch) => {
            gate_error::terminate_internal(
                gate_error::exit::CONTEXT_LOCAL,
                "minikernel: TxPlane ASP mismatch (require TxPlane kernel ASP revision 2)\n",
            );
        }
        Err(TxplaneBootSealError::DemoMaxSlotsDrift) => {
            gate_error::terminate_internal(
                gate_error::exit::CONTEXT_LOCAL,
                "minikernel: TxPlane invalid active-slot stamp (require 31 slots, root only)\n",
            );
        }
        Err(TxplaneBootSealError::KernelBaseMismatch) => {
            gate_error::terminate_internal(
                gate_error::exit::CONTEXT_LOCAL,
                "minikernel: TxPlane OPH kernel_base mismatch\n",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use kernel_abi::gate::{GATE_ABI_VERSION, GATE_CONTROL_PAGE_VA};

    use super::*;

    #[test]
    fn ssot_constants_match_paper_layout() {
        assert_eq!(GATE_DEFAULT_ENTRY_PC, 0xFC00_2000);
        assert_eq!(GATE_DEFAULT_STACK_TOP, 0xFCE4_0000);
        assert_eq!(GATE_CONTROL_PAGE_VA, 0xFD01_0000);
        assert_eq!(GATE_ABI_VERSION, 0x0001_0000);
        assert!(KernelEntryConfigV1::from_frozen_layout().is_txplane_ssot());
    }
}
