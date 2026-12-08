//! Typed static-link boundary for the G2 causal experiment, absent from clean.
//! The core creates a token only after normal authority and backing preflight.
//! The one linked transport object cannot be replaced by a runtime selector.
#![allow(unsafe_code)] // Checked Rust ABI/static symbol; no dynamic selector or guest pointer.
use super::*;

unsafe extern "Rust" {
    fn txplane_g2_apply(token: G2Transport<'_>) -> Result<(), String>;
    fn txplane_g2_needs_page_list() -> bool;
    fn txplane_g2_transport_name() -> &'static str;
}

pub(super) fn needs_page_list() -> bool {
    // Resolved by the same static object that implements the transport.
    unsafe { txplane_g2_needs_page_list() }
}

pub(crate) fn g2_static_transport_name() -> &'static str {
    // The build verifies exactly one definition and binds its object hash.
    unsafe { txplane_g2_transport_name() }
}

pub(super) fn apply(
    memory: &mut GuestMemory,
    ranges: &[(u32, u32)],
    view: u32,
) -> Result<(), String> {
    // Rust ABI, identical compiler/rlib and checked static symbol; no dynamic
    // dispatch or foreign representation. Token fields are not public.
    unsafe {
        txplane_g2_apply(G2Transport {
            memory,
            ranges,
            view,
        })
    }
}

/// Host-only prevalidated page capability. Cannot be constructed by a caller.
pub struct G2Transport<'a> {
    memory: &'a mut GuestMemory,
    ranges: &'a [(u32, u32)],
    view: u32,
}

// Keep all three mechanisms in the same optimized core. The selected native
// object contains only a static forwarding call, so fat LTO cannot specialize
// the interpreter for one mode or discard symbols needed by another mode.
// There is no runtime transport selector, and none of this is in production.
#[used]
static G2_COMMON_OPERATIONS: [for<'a> fn(G2Transport<'a>) -> Result<(), String>; 2] =
    [txplane_g2_copy_impl, txplane_g2_handoff_impl];
#[cfg(feature = "e07-cow-backend")]
#[used]
static G2_COMMON_COW: for<'a> fn(G2Transport<'a>) -> Result<(), String> = txplane_g2_cow_impl;

#[unsafe(no_mangle)]
#[inline(never)]
pub fn txplane_g2_copy_impl(mut token: G2Transport<'_>) -> Result<(), String> {
    if !token.ranges().is_empty() {
        let copies = token.ranges().iter().map(|&(address, _)|
            (address / 4096, token.copy_page(address / 4096))).collect();
        token.replace_pages(copies);
    }
    token.observe_copy();
    Ok(())
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn txplane_g2_handoff_impl(_token: G2Transport<'_>) -> Result<(), String> { Ok(()) }

#[cfg(feature = "e07-cow-backend")]
#[unsafe(no_mangle)]
#[inline(never)]
pub fn txplane_g2_cow_impl(mut token: G2Transport<'_>) -> Result<(), String> {
    for index in 0..token.ranges().len() {
        token.arm_page(token.ranges()[index].0);
    }
    token.observe_cow();
    Ok(())
}

impl G2Transport<'_> {
    #[inline(always)]
    pub fn ranges(&self) -> &[(u32, u32)] {
        self.ranges
    }

    #[inline(always)]
    pub fn copy_page(&self, index: u32) -> Box<[u8; PAGE_SIZE]> {
        let copy = self.memory.copy_page(index);
        #[cfg(all(feature = "e07-object-source", any(feature = "e07-probe-count", feature = "e07-probe-trace")))]
        if self.memory.private_source_page(index).is_some() {
            crate::e07_transport::add("source_transport_copy_bytes", PAGE_SIZE as u64);
        }
        copy
    }

    /// Commit an already allocated replacement set. The selected copy object
    /// builds every page first, preserving the existing all-or-nothing order.
    #[inline(always)]
    pub fn replace_pages(&mut self, copies: Vec<(u32, Box<[u8; PAGE_SIZE]>)>) {
        debug_assert!(
            copies
                .iter()
                .zip(self.ranges)
                .all(|((index, _), (address, _))| *index == address / PAGE_SIZE as u32)
        );
        debug_assert_eq!(copies.len(), self.ranges.len());
        let Backend::Sparse(pages) = &mut self.memory.backend else {
            unreachable!()
        };
        for (index, copy) in copies {
            let (hi, lo) = SparsePages::split(index);
            let slot = &mut pages.l1[hi].as_mut().unwrap()[lo];
            if let Some(SparsePage::Private(old)) = slot.as_mut() {
                securely_zero_bytes(old.as_mut_slice());
            }
            *slot = Some(SparsePage::Private(copy));
        }
        #[cfg(any(test, feature = "software-fetch-cache"))]
        self.memory.invalidate_backing_positions();
    }

    /// A backend primitive, available only in the CoW-capable core. The static
    /// CoW transport object decides which prevalidated pages to arm.
    #[cfg(feature = "e07-cow-backend")]
    #[inline(always)]
    pub fn arm_page(&mut self, address: u32) {
        let Backend::Sparse(pages) = &mut self.memory.backend else {
            unreachable!()
        };
        pages.arm_cow_page(address / PAGE_SIZE as u32);
    }

    #[inline(always)]
    pub fn observe_copy(&self) {
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        {
            if !self.ranges.is_empty() {
                crate::opt008_probe::count("transport_temporary_vec_allocations", 1);
                crate::opt008_probe::count("transport_page_allocations", self.ranges.len() as u64);
            }
            crate::e07_transport::add(
                "ipc_copy_bytes",
                self.ranges.len() as u64 * PAGE_SIZE as u64,
            );
            crate::e07_transport::peak("peak_transport_extra_pages", self.ranges.len() as u64);
            crate::e07_transport::isolated_return_copy(
                self.view,
                self.ranges.len() as u64 * PAGE_SIZE as u64,
            );
        }
        #[cfg(not(any(feature = "e07-probe-count", feature = "e07-probe-trace")))]
        let _ = self.view;
    }

    #[inline(always)]
    pub fn observe_cow(&self) {
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        crate::e07_transport::add("cow_armed_pages", self.ranges.len() as u64);
    }
}
