//! ELF PT_LOAD parsing for pool PCB layout (T2-H).
//!
//! Derives RX extent from R+X PT_LOAD segments, then stamps PCB boundaries via the
//! canonical slot algorithm (ELF bridge fills data up to the stack guard).

use crate::{
    domain_image::{DOMAIN_LAYOUT_VERSION, DomainLayoutV1, apply_domain_layout_to_pcb},
    layout::{LayoutSizesV1, PoolLayoutProfile, layout_sizes_fill_data_to_stack_guard, slot_image_base_for_profile},
    pool_process::PoolProcessPcb,
};

/// Default stack reservation for TxPlane kernel ELF → DomainLayout bridge (matches TXDI packer).
pub const ELF_BRIDGE_DEFAULT_STACK_SIZE: u32 = 0x0004_0000;

pub const PT_LOAD: u32 = 1;
pub const PF_X: u32 = 0x1;
pub const PF_W: u32 = 0x2;
pub const PF_R: u32 = 0x4;
/// ELF `e_type`: executable (RVA-0 Demo).
pub const ELF_ET_EXEC: u16 = 2;
/// ELF `e_type`: shared object / PIE (`ET_DYN`).
pub const ELF_ET_DYN: u16 = 3;
/// ELF section type: `.bss` / NOBITS.
pub const SHT_NOBITS: u32 = 8;
/// ELF section type: relocation with addends (`.rela.*`).
pub const SHT_RELA: u32 = 4;
/// ELF section type: relocation without addends (`.rel.*`).
pub const SHT_REL: u32 = 9;
/// ELF section type: symbol table.
pub const SHT_SYMTAB: u32 = 2;
/// ELF section type: dynamic symbol table.
pub const SHT_DYNSYM: u32 = 11;

/// RISC-V `R_RISCV_32` (member symbol + addend).
pub const R_RISCV_32: u32 = 1;
/// RISC-V `R_RISCV_RELATIVE` (`B + A`, I3 BASE32 source).
pub const R_RISCV_RELATIVE: u32 = 3;
pub const R_RISCV_NONE: u32 = 0;

pub const SHN_UNDEF: u16 = 0;

const ELF32_PHDR_SIZE: usize = 32;
const PAGE_BYTES: u32 = 4096;

/// Maps segment `p_vaddr` to runtime VA for a slot image base.
#[inline]
pub const fn runtime_va_for_load_base(load_base: u32, segment_vaddr: u32) -> u32 {
    let base = load_base as u64;
    let r = segment_vaddr as u64;
    if r >= base {
        segment_vaddr
    } else {
        load_base.wrapping_add(segment_vaddr)
    }
}

#[inline]
const fn align_up_page(value: u32) -> u32 {
    (value.wrapping_add(PAGE_BYTES - 1)) & !(PAGE_BYTES - 1)
}

fn for_each_phdr(elf: &[u8], mut f: impl FnMut(u32, u32, u32, u32) -> ()) -> bool {
    if elf.len() < 52 {
        return false;
    }
    let e_phoff = u32::from_le_bytes([elf[28], elf[29], elf[30], elf[31]]) as usize;
    let e_phnum = u16::from_le_bytes([elf[44], elf[45]]) as usize;
    let e_phentsize = u16::from_le_bytes([elf[42], elf[43]]) as usize;
    let phentsize = e_phentsize.max(ELF32_PHDR_SIZE);

    for index in 0..e_phnum {
        let off = e_phoff.saturating_add(index.saturating_mul(phentsize));
        if off.saturating_add(28) > elf.len() {
            break;
        }
        let p_type = u32::from_le_bytes([elf[off], elf[off + 1], elf[off + 2], elf[off + 3]]);
        let p_vaddr = u32::from_le_bytes([elf[off + 8], elf[off + 9], elf[off + 10], elf[off + 11]]);
        let p_memsz = u32::from_le_bytes([elf[off + 20], elf[off + 21], elf[off + 22], elf[off + 23]]);
        let p_flags = if off + 28 <= elf.len() {
            u32::from_le_bytes([elf[off + 24], elf[off + 25], elf[off + 26], elf[off + 27]])
        } else {
            0
        };
        f(p_type, p_vaddr, p_memsz, p_flags);
    }
    true
}

/// Half-open runtime end of R+X PT_LOAD segments mapped at `load_base`.
pub fn executable_text_end_from_elf(elf: &[u8], load_base: u32) -> Option<u32> {
    let mut max_end = 0u32;
    let mut saw_exec = false;
    if !for_each_phdr(elf, |p_type, p_vaddr, p_memsz, p_flags| {
        if p_type != PT_LOAD || p_memsz == 0 || p_flags & PF_X == 0 {
            return;
        }
        saw_exec = true;
        let start = runtime_va_for_load_base(load_base, p_vaddr);
        max_end = max_end.max(start.wrapping_add(p_memsz));
    }) {
        return None;
    }
    if !saw_exec {
        return None;
    }
    Some(align_up_page(max_end))
}

/// Updates PCB boundaries from ELF via canonical layout (T2-H).
///
/// On success, boundaries match [`apply_domain_layout_to_pcb`] stamp contract.
/// Falls back to coarse `text_end` only when the canonical fit fails.
pub fn apply_executable_text_end_pcb(pcb: &mut PoolProcessPcb, elf: &[u8], load_base: u32) -> bool {
    let Some(mut text_end) = executable_text_end_from_elf(elf, load_base) else {
        return false;
    };
    if text_end <= pcb.addr_start || text_end > pcb.addr_end {
        return false;
    }
    if text_end <= pcb.entry_pc {
        text_end = align_up_page(pcb.entry_pc.wrapping_add(4));
    }
    if text_end <= load_base || text_end > pcb.addr_end {
        return false;
    }
    let code_size = text_end.saturating_sub(load_base);
    if code_size == 0 {
        return false;
    }
    let slot_span = pcb.addr_end.saturating_sub(pcb.addr_start);
    let base_sizes = LayoutSizesV1 {
        code_size,
        rodata_size: 0,
        data_size: 0,
        heap_size: 0,
        stack_size: ELF_BRIDGE_DEFAULT_STACK_SIZE,
    };
    if let Some(sizes) = layout_sizes_fill_data_to_stack_guard(pcb.addr_start, slot_span, load_base, base_sizes) {
        let layout = DomainLayoutV1 {
            version: DOMAIN_LAYOUT_VERSION,
            code_size: sizes.code_size,
            rodata_size: sizes.rodata_size,
            data_size: sizes.data_size,
            heap_size: sizes.heap_size,
            stack_size: sizes.stack_size,
        };
        if apply_domain_layout_to_pcb(pcb, &layout, load_base).is_ok() {
            return true;
        }
    }
    // Legacy coarse stamp (kernel may still build SlotLayoutV1 from text_end).
    pcb.boundaries.text_end = text_end;
    true
}

/// Builds a default PCB and stamps canonical (or coarse) layout from `elf`.
pub fn pcb_for_slot_with_elf(profile: PoolLayoutProfile, pid: u32, entry: u32, elf: &[u8]) -> PoolProcessPcb {
    let mut pcb = crate::pool_process::default_pcb_for_slot(profile, pid, entry);
    let load_base = slot_image_base_for_profile(profile, pid);
    let _ = apply_executable_text_end_pcb(&mut pcb, elf, load_base);
    pcb
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_rx_pt_load_elf(vaddr: u32, memsz: u32) -> std::vec::Vec<u8> {
        let mut elf = std::vec![0u8; 128];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1;
        elf[5] = 1;
        elf[6] = 1;
        elf[18] = 0x03;
        elf[28..32].copy_from_slice(&52u32.to_le_bytes());
        elf[42..44].copy_from_slice(&32u16.to_le_bytes());
        elf[44..46].copy_from_slice(&1u16.to_le_bytes());

        let ph = 52usize;
        elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[ph + 8..ph + 12].copy_from_slice(&vaddr.to_le_bytes());
        elf[ph + 20..ph + 24].copy_from_slice(&memsz.to_le_bytes());
        elf[ph + 24..ph + 28].copy_from_slice(&(PF_X | 0x4).to_le_bytes());
        elf
    }

    #[test]
    fn runtime_va_for_load_base_matches_loader_rule() {
        assert_eq!(runtime_va_for_load_base(0x4000_0000, 0), 0x4000_0000);
        assert_eq!(runtime_va_for_load_base(0x4000_0000, 0x4000_0100), 0x4000_0100);
    }

    #[test]
    fn executable_text_end_from_rx_pt_load() {
        let elf = synthetic_rx_pt_load_elf(0, 0x2000);
        assert_eq!(executable_text_end_from_elf(&elf, 0x4000_0000), Some(0x4000_2000));
    }
}

#[cfg(test)]
mod t2h_micro_elf_pcb {
    use super::*;
    use crate::layout::regions_from_pcb;

    #[test]
    fn synthetic_micro_elf_stamps_canonical_regions() {
        let mut elf = std::vec![0u8; 128];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1;
        elf[5] = 1;
        elf[6] = 1;
        elf[18] = 0x03;
        elf[28..32].copy_from_slice(&52u32.to_le_bytes());
        elf[42..44].copy_from_slice(&32u16.to_le_bytes());
        elf[44..46].copy_from_slice(&1u16.to_le_bytes());
        let ph = 52usize;
        elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[ph + 20..ph + 24].copy_from_slice(&0x2000u32.to_le_bytes());
        elf[ph + 24..ph + 28].copy_from_slice(&(PF_X | 0x4).to_le_bytes());
        let image = crate::layout::gk_slot_image_base(1);
        let pcb = pcb_for_slot_with_elf(PoolLayoutProfile::GkSpawn, 1, image, &elf);
        let r = regions_from_pcb(&pcb).expect("canonical regions from micro_a PCB");
        assert!(r.code.len() > 0);
        assert!(r.stack.len() >= ELF_BRIDGE_DEFAULT_STACK_SIZE);
        assert_eq!(r.code.base, image);
        // ELF bridge: data fills to stack guard
        assert_eq!(r.data.end, r.stack_guard.base);
    }
}
