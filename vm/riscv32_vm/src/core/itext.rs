//! Contiguous I-text windows for sparse Pool I-fetch (Phase 1 challenger).
//!
//! Gate with `RISCV_ITEXT=1`. Copies PF_X guest ranges into host-contiguous
//! buffers so the sparse perf loop can cross page boundaries without an
//! outer I-TLB miss. Data stays on the sparse map + D-TLB.
//!
//! Coherence: mirrors are snapshots taken after deploy. Pool-Micro does not
//! self-modify RX text during the timed window.

// Raw copy out of the sparse map; the crate denies `unsafe_code` everywhere else.
#![allow(unsafe_code)]

use super::guest_memory::GuestMemory;

/// One contiguous host mirror of `[guest_lo, guest_hi)`.
#[derive(Debug, Clone)]
pub struct ITextWindow {
    pub guest_lo: u32,
    pub guest_hi: u32,
    pub host: Box<[u8]>,
}

impl ITextWindow {
    #[inline(always)]
    pub fn contains(&self, pc: u32) -> bool {
        pc >= self.guest_lo && pc < self.guest_hi
    }

    #[inline(always)]
    pub fn words_ptr(&self) -> *const u32 {
        self.host.as_ptr() as *const u32
    }

    #[inline(always)]
    pub fn word_index(&self, pc: u32) -> usize {
        ((pc - self.guest_lo) >> 2) as usize
    }
}

/// Small set of I-text windows (kernel + micro slots).
#[derive(Debug, Clone, Default)]
pub struct ITextMap {
    pub windows: Vec<ITextWindow>,
}

impl ITextMap {
    /// Build mirrors for page-aligned half-open `[lo, hi)` ranges.
    pub fn from_memory(mem: &GuestMemory, ranges: &[(u32, u32)]) -> Self {
        const PAGE: u32 = GuestMemory::PAGE_SIZE as u32;
        let mut windows = Vec::with_capacity(ranges.len());
        for &(raw_lo, raw_hi) in ranges {
            let lo = raw_lo & !(PAGE - 1);
            let hi = raw_hi.wrapping_add(PAGE - 1) & !(PAGE - 1);
            if hi <= lo {
                continue;
            }
            let len = (hi - lo) as usize;
            let mut buf = vec![0u8; len];
            let mut off = 0usize;
            let mut addr = lo;
            while addr < hi {
                if let Some(p) = mem.sparse_page_ptr(addr >> 12) {
                    // SAFETY: both sides are PAGE_SIZE bytes; buf covers the window.
                    unsafe {
                        std::ptr::copy_nonoverlapping(p, buf.as_mut_ptr().add(off), PAGE as usize);
                    }
                }
                off += PAGE as usize;
                addr = addr.wrapping_add(PAGE);
            }
            windows.push(ITextWindow {
                guest_lo: lo,
                guest_hi: hi,
                host: buf.into_boxed_slice(),
            });
        }
        Self { windows }
    }

    #[inline(always)]
    pub fn find(&self, pc: u32) -> Option<&ITextWindow> {
        self.windows.iter().find(|w| w.contains(pc))
    }
}

/// Env gate shared with the sparse hot loop.
#[inline]
pub fn itext_env_enabled() -> bool {
    std::env::var_os("RISCV_ITEXT").is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_round_ranges_to_page_aligned_half_open_intervals() {
        let memory = GuestMemory::new_sparse(2 * GuestMemory::PAGE_SIZE);
        let map = ITextMap::from_memory(&memory, &[(3, GuestMemory::PAGE_SIZE as u32 + 5)]);
        assert_eq!(map.windows.len(), 1);
        let window = &map.windows[0];
        assert_eq!(window.guest_lo, 0);
        assert_eq!(window.guest_hi, 2 * GuestMemory::PAGE_SIZE as u32);
        assert!(window.contains(0));
        assert!(window.contains(window.guest_hi - 1));
        assert!(!window.contains(window.guest_hi));
    }

    #[test]
    fn sparse_holes_are_zero_in_the_mirror() {
        let mut memory = GuestMemory::new_sparse(2 * GuestMemory::PAGE_SIZE);
        memory
            .write_bytes(GuestMemory::PAGE_SIZE as u32, &[0x5a, 0xa5])
            .unwrap();
        let map = ITextMap::from_memory(&memory, &[(0, 2 * GuestMemory::PAGE_SIZE as u32)]);
        let window = &map.windows[0];
        assert_eq!(&window.host[..4], &[0, 0, 0, 0]);
        let at = GuestMemory::PAGE_SIZE as usize;
        assert_eq!(&window.host[at..at + 2], &[0x5a, 0xa5]);
    }

    #[test]
    fn mirror_is_a_snapshot_of_the_original_backing() {
        let mut memory = GuestMemory::new_sparse(GuestMemory::PAGE_SIZE);
        memory.write_bytes(0, &[1, 2, 3, 4]).unwrap();
        let map = ITextMap::from_memory(&memory, &[(0, 4)]);
        memory.write_bytes(0, &[9, 9, 9, 9]).unwrap();
        assert_eq!(&map.windows[0].host[..4], &[1, 2, 3, 4]);
    }
}
