//! Pool ELF PT_LOAD implementation support; not a wire protocol.
//!
//! Host loaders perform the actual
//! copy + BSS zero-fill; this module validates segments against pool layout invariants.

use crate::suite::stable_v1::layout::shared::{PoolLayoutError, check_pt_load_allowed};
use crate::suite::stable_v1::layout::{
    POOL_USER_PID_MAX, PoolLayoutProfile, slot_end_for_profile, slot_image_base_for_profile,
};
use crate::support::elf::segments::{PT_LOAD, runtime_va_for_load_base};

/// One PT_LOAD segment mapped at runtime for a pool user slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolPtLoadSegment {
    pub load_addr: u32,
    pub filesz: u32,
    pub memsz: u32,
    pub bss_bytes: u32,
}

/// Error while planning or validating a pool ELF load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolElfLoadError {
    ElfTooSmall,
    SegmentBelowKernelEnd,
    SegmentAbovePoolEnd,
    InvalidPid,
}

impl From<PoolLayoutError> for PoolElfLoadError {
    fn from(value: PoolLayoutError) -> Self {
        match value {
            PoolLayoutError::KernelBaseMismatch
            | PoolLayoutError::UserBaseBelowKernelEnd
            | PoolLayoutError::SegmentBelowKernelEnd => Self::SegmentBelowKernelEnd,
            PoolLayoutError::UserBaseOutOfRange | PoolLayoutError::SegmentAbovePoolEnd => {
                Self::SegmentAbovePoolEnd
            }
        }
    }
}

fn for_each_pt_load(
    elf: &[u8],
    mut f: impl FnMut(u32, u32, u32) -> Result<(), PoolElfLoadError>,
) -> Result<(), PoolElfLoadError> {
    if elf.len() < 52 {
        return Err(PoolElfLoadError::ElfTooSmall);
    }
    let e_phoff = u32::from_le_bytes([elf[28], elf[29], elf[30], elf[31]]) as usize;
    let e_phnum = u16::from_le_bytes([elf[44], elf[45]]) as usize;
    let e_phentsize = u16::from_le_bytes([elf[42], elf[43]]) as usize;
    let phentsize = e_phentsize.max(32);

    for index in 0..e_phnum {
        let off = e_phoff.saturating_add(index.saturating_mul(phentsize));
        if off.saturating_add(24) > elf.len() {
            break;
        }
        let p_type = u32::from_le_bytes([elf[off], elf[off + 1], elf[off + 2], elf[off + 3]]);
        if p_type != PT_LOAD {
            continue;
        }
        let p_vaddr =
            u32::from_le_bytes([elf[off + 8], elf[off + 9], elf[off + 10], elf[off + 11]]);
        let p_filesz =
            u32::from_le_bytes([elf[off + 16], elf[off + 17], elf[off + 18], elf[off + 19]]);
        let p_memsz =
            u32::from_le_bytes([elf[off + 20], elf[off + 21], elf[off + 22], elf[off + 23]]);
        if p_memsz == 0 {
            continue;
        }
        f(p_vaddr, p_filesz, p_memsz)?;
    }
    Ok(())
}

/// Maps raw phdr fields to a runtime segment descriptor.
#[inline]
pub const fn pt_load_segment_at(
    load_base: u32,
    p_vaddr: u32,
    p_filesz: u32,
    p_memsz: u32,
) -> PoolPtLoadSegment {
    let load_addr = runtime_va_for_load_base(load_base, p_vaddr);
    PoolPtLoadSegment {
        load_addr,
        filesz: p_filesz,
        memsz: p_memsz,
        bss_bytes: p_memsz.saturating_sub(p_filesz),
    }
}

/// Iterates PT_LOAD segments mapped at `load_base`.
pub fn for_each_pt_load_segment(
    elf: &[u8],
    load_base: u32,
    mut f: impl FnMut(PoolPtLoadSegment) -> Result<(), PoolElfLoadError>,
) -> Result<(), PoolElfLoadError> {
    for_each_pt_load(elf, |p_vaddr, p_filesz, p_memsz| {
        f(pt_load_segment_at(load_base, p_vaddr, p_filesz, p_memsz))
    })
}

/// Returns the total BSS bytes that a loader must zero after file copy.
pub fn total_bss_bytes_for_elf(elf: &[u8], load_base: u32) -> Result<u32, PoolElfLoadError> {
    let mut total = 0u32;
    for_each_pt_load_segment(elf, load_base, |segment| {
        total = total.saturating_add(segment.bss_bytes);
        Ok(())
    })?;
    Ok(total)
}

/// Returns true when every PT_LOAD segment fits the slot for `pid`.
pub fn validate_pt_load_for_slot(
    profile: PoolLayoutProfile,
    pid: u32,
    elf: &[u8],
) -> Result<(), PoolElfLoadError> {
    if pid == 0 || pid > POOL_USER_PID_MAX {
        return Err(PoolElfLoadError::InvalidPid);
    }
    let load_base = slot_image_base_for_profile(profile, pid);
    let slot_end = slot_end_for_profile(profile, pid);
    for_each_pt_load_segment(elf, load_base, |segment| {
        check_pt_load_allowed(segment.load_addr, segment.memsz, false)?;
        let end = segment.load_addr.saturating_add(segment.memsz);
        if end > slot_end {
            return Err(PoolElfLoadError::SegmentAbovePoolEnd);
        }
        Ok(())
    })
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suite::stable_v1::layout::PoolLayoutProfile;

    fn synthetic_pt_load_elf(vaddr: u32, filesz: u32, memsz: u32) -> std::vec::Vec<u8> {
        let mut elf = std::vec![0u8; 256];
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
        elf[ph + 16..ph + 20].copy_from_slice(&filesz.to_le_bytes());
        elf[ph + 20..ph + 24].copy_from_slice(&memsz.to_le_bytes());
        elf
    }

    #[test]
    fn loader_bss_zero_fill() {
        let elf = synthetic_pt_load_elf(0, 0x1000, 0x2000);
        let bss = total_bss_bytes_for_elf(&elf, 0x4601_0000).expect("plan");
        assert_eq!(bss, 0x1000);
        let segment = pt_load_segment_at(0x4601_0000, 0, 0x1000, 0x2000);
        assert_eq!(segment.bss_bytes, 0x1000);
    }

    #[test]
    fn loader_rejects_oob_segment() {
        // memsz larger than active slot_span (16 MiB).
        let elf = synthetic_pt_load_elf(0, 0x1000, 0x0100_0000);
        let err = validate_pt_load_for_slot(PoolLayoutProfile::GkSpawn, 2, &elf)
            .expect_err("must reject OOB");
        assert_eq!(err, PoolElfLoadError::SegmentAbovePoolEnd);
    }

    #[test]
    fn validate_micro_b_slot_accepts_realistic_size() {
        let elf = synthetic_pt_load_elf(0, 0x2000, 0x4000);
        validate_pt_load_for_slot(PoolLayoutProfile::GkSpawn, 2, &elf).expect("fits slot");
    }
}
