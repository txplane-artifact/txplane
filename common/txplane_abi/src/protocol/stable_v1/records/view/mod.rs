//! Frozen View V1 MemoryView descriptors.
//!
//! Interpreter-private layout helpers. The live [`ViewTable`] runs inside the
//! simulator (`cycle/memory_view.rs`); guest ELF must not map this state.
//!
//! - View id `0`
//!   ([`MEMORY_VIEW_ID_INVALID`](crate::protocol::stable_v1::records::core::MEMORY_VIEW_ID_INVALID))
//!   is the TxPlane kernel transitional “no view” sentinel (C1 ValidRange only).
//! - Live ids are allocated from `1` by `HCALL_MEMORY_CREATE_VIEW`.

use crate::protocol::stable_v1::records::core::{
    MemoryViewID, PAGE_R, PAGE_SHIFT, PAGE_SIZE, PAGE_U, PAGE_W, PAGE_X, PagePermV1,
    is_live_opaque_id, page_perm_reserved_clear, page_perm_wx_illegal,
};

/// Max views in the TxPlane kernel interpreter table (id `1..CAPACITY`).
pub const VIEW_TABLE_CAPACITY: usize = 8;
/// Max page spans recorded per view.
pub const VIEW_SPAN_CAPACITY: usize = 64;

/// `HCALL_MEMORY_CREATE_VIEW` `flags` bit0: view class.
pub const VIEW_CREATE_FLAG_CLASS_KERNEL: u32 = 1;
/// Mask of CREATE_VIEW flags defined in V1.
pub const VIEW_CREATE_FLAG_MASK: u32 = 0x1;

/// Logical class of a MemoryView.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewClass {
    /// User-activatable view (CONTEXT target).
    User = 0,
    /// Kernel-only view (SoftTrap / trusted service); not installed as USER context.
    Kernel = 1,
}

impl ViewClass {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::User),
            1 => Some(Self::Kernel),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// One contiguous VPN range with permissions (`PageSpanV1` descriptor).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageSpanV1 {
    pub vpn: u32,
    pub page_count: u32,
    pub perm: PagePermV1,
    pub reserved: u16,
}

impl PageSpanV1 {
    #[inline]
    pub const fn new(vpn: u32, page_count: u32, perm: PagePermV1) -> Self {
        Self {
            vpn,
            page_count,
            perm,
            reserved: 0,
        }
    }

    /// Half-open byte range `[lo, hi)`, or `None` on overflow / empty.
    #[inline]
    pub const fn byte_range(self) -> Option<(u32, u32)> {
        span_byte_range(self.vpn, self.page_count)
    }
}

/// Parse CREATE_VIEW `flags` → [`ViewClass`] (undefined bits rejected).
#[inline]
pub const fn parse_create_view_class(flags: u32) -> Option<ViewClass> {
    if flags & !VIEW_CREATE_FLAG_MASK != 0 {
        return None;
    }
    if flags & VIEW_CREATE_FLAG_CLASS_KERNEL != 0 {
        Some(ViewClass::Kernel)
    } else {
        Some(ViewClass::User)
    }
}

/// Parse SET_VIEW_PERM `flags` → [`PagePermV1`] (WX illegal / reserved bits rejected).
#[inline]
pub const fn parse_page_perm_flags(flags: u32) -> Option<PagePermV1> {
    if flags > 0xffff {
        return None;
    }
    let perm = flags as PagePermV1;
    if !page_perm_reserved_clear(perm) || page_perm_wx_illegal(perm) {
        return None;
    }
    Some(perm)
}

/// Virtual page number for a VA (4 KiB pages).
#[inline]
pub const fn va_to_vpn(va: u32) -> u32 {
    va >> PAGE_SHIFT
}

/// Base VA for a VPN.
#[inline]
pub const fn vpn_to_va(vpn: u32) -> u32 {
    vpn << PAGE_SHIFT
}

/// Byte span for `[vpn, vpn+page_count)` pages.
#[inline]
pub const fn span_byte_range(vpn: u32, page_count: u32) -> Option<(u32, u32)> {
    if page_count == 0 {
        return None;
    }
    let lo = vpn_to_va(vpn);
    let Some(bytes) = page_count.checked_mul(PAGE_SIZE) else {
        return None;
    };
    let Some(hi) = lo.checked_add(bytes) else {
        return None;
    };
    Some((lo, hi))
}

/// Whether `view_id` is the transitional invalid / “no view” sentinel.
#[inline]
pub const fn is_transitional_view(view_id: MemoryViewID) -> bool {
    view_id == 0
}

/// Whether `view_id` is a live allocated id (not transitional zero).
#[inline]
pub const fn is_live_view_id(view_id: MemoryViewID) -> bool {
    is_live_opaque_id(view_id)
}

/// Default USER bind perm when BIND_GLOBAL does not carry SET_PERM yet: R|W|U.
pub const VIEW_DEFAULT_USER_BIND_PERM: PagePermV1 = PAGE_R | PAGE_W | PAGE_U;
/// Default KERNEL bind perm: R|W (no U).
pub const VIEW_DEFAULT_KERNEL_BIND_PERM: PagePermV1 = PAGE_R | PAGE_W;

const _: () = assert!(PAGE_X != 0);
const _: () = assert!(core::mem::size_of::<PageSpanV1>() == 12);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_flags_and_perm() {
        assert_eq!(parse_create_view_class(0), Some(ViewClass::User));
        assert_eq!(
            parse_create_view_class(VIEW_CREATE_FLAG_CLASS_KERNEL),
            Some(ViewClass::Kernel)
        );
        assert_eq!(parse_create_view_class(0x2), None);
        assert_eq!(
            parse_page_perm_flags(PAGE_R as u32 | PAGE_U as u32),
            Some(PAGE_R | PAGE_U)
        );
        assert_eq!(parse_page_perm_flags((PAGE_W | PAGE_X) as u32), None);
        assert_eq!(parse_page_perm_flags(0x1000), None);
    }

    #[test]
    fn span_math() {
        assert_eq!(va_to_vpn(0x4000_1000), 0x4000_1);
        assert_eq!(vpn_to_va(0x4000_1), 0x4000_1000);
        assert_eq!(span_byte_range(1, 2), Some((0x1000, 0x3000)));
        assert_eq!(span_byte_range(0, 0), None);
    }

    #[test]
    fn view_id_sentinels() {
        assert!(is_transitional_view(0));
        assert!(!is_live_view_id(0));
        assert!(is_live_view_id(1));
        assert_eq!(VIEW_TABLE_CAPACITY, 8);
        assert_eq!(VIEW_SPAN_CAPACITY, 64);
    }
}
