//! Frozen TxPlane boot records needed by the dynamic prelink loader.
//!
//! This is deliberately limited to data stamping. It contains no syscall
//! dispatcher, executable compatibility backend, or host effect path.

use crate::core::{
    elf_loader::{ElfFile, ElfParser},
    vm_state::VMState,
};
use txplane_abi::{
    suite::stable_v1::entry::KernelEntryConfigV1,
    suite::stable_v1::layout::{
        address_space::KERNEL_SPAWN_ADDRESS_SPACE_V1,
        shared::{POOL_ABI_RESERVATION_BASE, POOL_ABI_RESERVATION_SIZE, POOL_KERNEL_BASE},
    },
    suite::stable_v1::pool::pool_deploy::{
        POOL_ASP_OFFSET, POOL_DEPLOY_PHASE_SEALED, POOL_OPH_OFFSET,
    },
    suite::stable_v1::slot::slot_allocator::SlotFreeBitmapV1,
};

pub const POOL_ABI_BASE: u32 = POOL_ABI_RESERVATION_BASE;
const POOL_ABI_SIZE: u32 = POOL_ABI_RESERVATION_SIZE;
const POOL_OPTH_OFFSET: u32 = 0x80;
const POOL_OPD0_OFFSET: u32 = 0x200;
const POOL_PCB_OFFSET: u32 = 0x1000;
const POOL_PCB_SIZE: u32 = 256;
const POOL_LAYOUT_GK_SPAWN: u32 = 1;

pub const POOL_MEMORY_SIZE: usize = 1usize << 32;

fn word(state: &mut VMState, address: u32, value: u32) -> Result<(), String> {
    state.store_word(address, value)
}

fn kernel_image_size(elf: &ElfFile) -> u32 {
    elf.program_headers()
        .iter()
        .filter(|header| header.r#type == 1)
        .map(|header| header.vaddr.saturating_add(header.memsz))
        .max()
        .unwrap_or(0)
        .min(0x0240_0000)
}

pub fn apply_pool_chain_seal_bytes(state: &mut VMState, kernel: &[u8]) -> Result<u32, String> {
    state.ensure_bootstrap_memory("prelink::apply_pool_chain_seal_bytes")?;
    let elf = ElfParser::parse_data(kernel).map_err(|error| error.to_string())?;
    let kernel_size = kernel_image_size(&elf);
    if kernel_size == 0 {
        return Err("prelink kernel image has no loadable bytes".to_owned());
    }

    word(state, POOL_ABI_BASE, POOL_ABI_BASE)?;
    word(state, POOL_ABI_BASE + 4, POOL_ABI_SIZE)?;
    word(state, POOL_ABI_BASE + 8, 1)?;
    word(state, POOL_ABI_BASE + 12, POOL_LAYOUT_GK_SPAWN)?;
    let oph = POOL_ABI_BASE + POOL_OPH_OFFSET;
    word(state, oph, u32::from_le_bytes(*b"OPH0"))?;
    word(state, oph + 4, 0)?;
    word(state, oph + 8, 0)?;
    word(state, oph + 12, POOL_DEPLOY_PHASE_SEALED)?;
    word(state, oph + 16, POOL_KERNEL_BASE)?;
    word(state, oph + 20, kernel_size)?;
    word(state, oph + 24, KERNEL_SPAWN_ADDRESS_SPACE_V1.version)?;
    word(state, oph + 28, 0)?;
    let asp = KERNEL_SPAWN_ADDRESS_SPACE_V1;
    for (offset, value) in [
        (0, asp.version),
        (4, asp.user_arena_base),
        (8, asp.slot_span),
        (12, asp.object_arena_base),
        (16, asp.kernel_base),
    ] {
        word(state, POOL_ABI_BASE + POOL_ASP_OFFSET + offset, value)?;
    }
    let slots = SlotFreeBitmapV1::txplane_demo_root_only();
    for (offset, value) in [
        (0, slots.magic),
        (4, slots.version),
        (8, slots.max_slots),
        (12, slots.free_bits),
        (16, slots.template_bits),
    ] {
        word(
            state,
            SlotFreeBitmapV1::reservation_address() + offset,
            value,
        )?;
    }
    let entry = KernelEntryConfigV1::from_frozen_layout();
    for (offset, value) in [
        (0, entry.abi_version),
        (4, entry.entry_pc),
        (8, entry.stack_top),
        (12, entry.control_page_va),
    ] {
        word(
            state,
            KernelEntryConfigV1::control_page_stamp_address() + offset,
            value,
        )?;
    }
    Ok(kernel_size)
}

pub fn stamp_sdk_contract_user_slice(
    state: &mut VMState,
    entry: u32,
    sp: u32,
    text_end: u32,
    memory_lo: u32,
    memory_hi: u32,
) -> Result<(), String> {
    state.ensure_bootstrap_memory("prelink::stamp_sdk_contract_user_slice")?;
    // This adapter also serves the independent high-address SDK prelink window.
    // Derive its coarse PCB boundaries from the supplied window, not from the
    // production process-slot geometry stamped into the ASP above.
    let window_span = memory_hi
        .checked_sub(memory_lo)
        .filter(|span| *span != 0)
        .ok_or_else(|| "prelink user memory window is empty or reversed".to_string())?;
    let opth = POOL_ABI_BASE + POOL_OPTH_OFFSET;
    word(state, opth, u32::from_le_bytes(*b"OPTH"))?;
    word(state, opth + 4, 1)?;
    word(state, opth + 8, 1)?;
    word(state, opth + 12, 3)?;

    let opd = POOL_ABI_BASE + POOL_OPD0_OFFSET;
    word(state, opd, u32::from_le_bytes(*b"OPD0"))?;
    word(state, opd + 4, 1)?;
    word(state, opd + 8, entry)?;
    word(state, opd + 12, sp)?;
    word(state, opd + 16, 0)?;
    word(state, opd + 20, 0)?;

    let pcb = POOL_ABI_BASE + POOL_PCB_OFFSET;
    for (offset, value) in [
        (0, u32::from_le_bytes(*b"OPC0")),
        (4, 1),
        (8, 1),
        (12, 1),
        (16, u32::MAX),
        (20, 0),
        (24, entry),
        (28, sp),
        (32, text_end),
        (36, memory_hi),
        (40, memory_hi),
        (44, memory_hi - window_span / 8),
        (48, memory_hi - window_span / 16),
        (204, memory_lo),
        (208, memory_hi),
    ] {
        word(state, pcb + offset, value)?;
    }
    let _ = POOL_PCB_SIZE;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcb_boundaries_follow_the_selected_user_window() {
        // Both the formal 16 MiB window and the independent SDK 128 MiB window
        // must remain self-consistent when the process-slot profile changes.
        for (lo, hi) in [(0, 0x0100_0000), (0x7000_0000, 0x7800_0000)] {
            let mut state = VMState::new(POOL_MEMORY_SIZE);
            stamp_sdk_contract_user_slice(
                &mut state,
                lo + 0x1000,
                hi - 16,
                lo + 0x2000,
                lo,
                hi,
            )
            .unwrap();
            let pcb = POOL_ABI_BASE + POOL_PCB_OFFSET;
            assert_eq!(state.load_word(pcb + 44).unwrap(), hi - (hi - lo) / 8);
            assert_eq!(state.load_word(pcb + 48).unwrap(), hi - (hi - lo) / 16);
            assert_eq!(state.load_word(pcb + 204).unwrap(), lo);
            assert_eq!(state.load_word(pcb + 208).unwrap(), hi);
        }
    }

    #[test]
    fn invalid_user_window_is_rejected_before_stamping() {
        for (lo, hi) in [(0x1000, 0x1000), (0x2000, 0x1000)] {
            let mut state = VMState::new(POOL_MEMORY_SIZE);
            assert!(stamp_sdk_contract_user_slice(&mut state, lo, hi, lo, lo, hi).is_err());
            assert_eq!(state.load_word(POOL_ABI_BASE + POOL_OPTH_OFFSET).unwrap(), 0);
        }
    }
}
