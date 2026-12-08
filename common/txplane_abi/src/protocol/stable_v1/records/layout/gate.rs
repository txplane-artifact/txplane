//! Frozen Layout V1 gate-visible address skeleton and kernel image layout that derives the
//! immutable [`KernelEntryConfigV1`].
//!
//! The host must not pick the three kernel entry addresses
//! itself: they follow from `AddressSpaceProfileV1.kernel_base` plus the offsets
//! the kernel artifact carries in [`KernelImageLayoutV1`].

use crate::protocol::stable_v1::records::core::{PAGE_SIZE, TXPLANE_ABI_V1};
use crate::protocol::stable_v1::records::entry::KernelEntryConfigV1;

pub const ADDRESS_SPACE_PROFILE_V1_SIZE: usize = 20;
pub const KERNEL_IMAGE_LAYOUT_V1_SIZE: usize = 32;

/// V1 requires the kernel control page to be exactly one page.
pub const CONTROL_PAGE_V1_SIZE: u32 = PAGE_SIZE;

/// A stack pointer must stay 16-byte aligned (kernel service stack and user SP).
pub const STACK_ALIGNMENT: u32 = 16;

/// The frozen P1 global address skeleton.
///
/// T2 §5: three non-overlapping regions, `slot_span` a power of two so the
/// slot-level `jalr` mask is a single high-bit compare (§6.2).
///
/// This is the one definition. Hosts must not restate these values, and a kernel
/// that needs slot geometry derives it from here rather than carrying its own. The
/// values live in [`crate::protocol::stable_v1::records::layout::address_space`] next to the region constants they
/// are built from; this module used to declare a second, differently-valued profile of
/// the same name, which is what let the kernel link against one geometry while the
/// gate enforced another.
pub use crate::protocol::stable_v1::records::layout::address_space::ADDRESS_SPACE_PROFILE_V1;

/// Sv32 root-table coverage. §5.1 asks the prototype to align the two global
/// boundaries to it so the object and kernel regions occupy whole root entries and
/// every view can share the kernel page-table subtree.
const SV32_ROOT_TABLE_SPAN: u32 = 0x0040_0000;

// §5.1 in executable form: the profile cannot reach a build if it breaks a rule.
const _: () = assert!(ADDRESS_SPACE_PROFILE_V1.slot_span >= PAGE_SIZE);
const _: () = assert!(ADDRESS_SPACE_PROFILE_V1.slot_span.is_power_of_two());
const _: () =
    assert!(ADDRESS_SPACE_PROFILE_V1.user_arena_base % ADDRESS_SPACE_PROFILE_V1.slot_span == 0);
const _: () =
    assert!(ADDRESS_SPACE_PROFILE_V1.user_arena_base < ADDRESS_SPACE_PROFILE_V1.object_arena_base);
const _: () =
    assert!(ADDRESS_SPACE_PROFILE_V1.object_arena_base < ADDRESS_SPACE_PROFILE_V1.kernel_base);
const _: () = assert!(ADDRESS_SPACE_PROFILE_V1.object_arena_base % SV32_ROOT_TABLE_SPAN == 0);
const _: () = assert!(ADDRESS_SPACE_PROFILE_V1.kernel_base % SV32_ROOT_TABLE_SPAN == 0);
const _: () = assert!(ADDRESS_SPACE_PROFILE_V1.max_slots() > 0);

/// Byte offset from a slot base to the loaded image (`.text`).
///
/// The slot's own prefix carries per-slot boot data; the canonical intra-slot
/// layout beyond that belongs to `DomainLayoutV1` (T2 §4).
pub const TXPLANE_SLOT_IMAGE_OFFSET: u32 = 0x0001_0000;
/// Initial user `sp` is `slot_end - this`, keeping RV32's 16-byte alignment.
pub const TXPLANE_SLOT_INITIAL_SP_DELTA: u32 = 16;

const _: () = assert!(TXPLANE_SLOT_IMAGE_OFFSET % PAGE_SIZE == 0);
const _: () = assert!(TXPLANE_SLOT_IMAGE_OFFSET < ADDRESS_SPACE_PROFILE_V1.slot_span);
const _: () = assert!(TXPLANE_SLOT_INITIAL_SP_DELTA % STACK_ALIGNMENT == 0);

/// Exclusive end of slot `slot_id`, i.e. its `stack_top` (§4.2).
pub const fn txplane_slot_end(slot_id: u32) -> Option<u32> {
    match ADDRESS_SPACE_PROFILE_V1.slot_base(slot_id) {
        Some(base) => base.checked_add(ADDRESS_SPACE_PROFILE_V1.slot_span),
        None => None,
    }
}

/// Load base of the image inside slot `slot_id`.
pub const fn txplane_slot_image_base(slot_id: u32) -> Option<u32> {
    match ADDRESS_SPACE_PROFILE_V1.slot_base(slot_id) {
        Some(base) => base.checked_add(TXPLANE_SLOT_IMAGE_OFFSET),
        None => None,
    }
}

/// Initial user stack pointer for slot `slot_id`.
pub const fn txplane_slot_initial_sp(slot_id: u32) -> Option<u32> {
    match txplane_slot_end(slot_id) {
        Some(end) => Some(end - TXPLANE_SLOT_INITIAL_SP_DELTA),
        None => None,
    }
}

/// Base of the kernel-private region in the frozen P1 profile.
///
/// T2 §2.1 sizes this from the protocol maximum of the kernel image, system
/// modules, the single `KernelState`, the kernel stack and the control page, plus
/// version headroom, and offers 64 MiB (`0xFC00_0000`) and 32 MiB (`0xFE00_0000`)
/// as the two worked examples. P1 runs the 64 MiB one: it is the geometry the
/// interpreter's call gate has frozen (`pool_gate.rs` checks `entry_pc`,
/// `stack_top` and `control_page_va` for equality), so the three repositories only
/// agree at this value. Moving to 32 MiB is a coordinated change across the kernel,
/// the host and the gate, and §2.1 requires it to carry a new profile version.
///
/// The kernel is not PIC (PIC is a protection-domain requirement, §180 / §189), so
/// the artifact is linked against this value and a profile change means rebuilding it.
pub const KERNEL_BASE: u32 = crate::configuration::KERNEL_BASE;

/// Layout the P1 kernel artifact is linked to.
///
/// Every kernel address derives from `KERNEL_BASE + offset` here; nothing may
/// hardcode an absolute kernel address. `stack_size` matches the artifact's boot
/// stack, so the host maps exactly the pages the kernel actually uses.
///
/// The boot stack sits *below* the entry: the artifact's `.boot` section carries
/// boot code and the stack in the first pages, and the unified entry follows at
/// `+0x2000`. The control page keeps its long-standing home one page-group into the
/// pool ABI reservation (`POOL_ABI_RESERVATION_BASE + 0x1_0000`), expressed here as
/// an offset from `KERNEL_BASE` so the address can be derived from the selected base.
pub const KERNEL_IMAGE_LAYOUT_V1: KernelImageLayoutV1 = KernelImageLayoutV1 {
    version: KernelImageLayoutV1::VERSION,
    kernel_span: u32::MAX - KERNEL_BASE + 1,
    entry_offset: 0x0000_2000,
    stack_base_offset: 0x00e0_0000,
    stack_size: crate::configuration::KERNEL_STACK_BYTES,
    control_page_offset: 0x0101_0000,
    control_page_size: CONTROL_PAGE_V1_SIZE,
    reserved: 0,
};

/// Kernel-private control area: the kernel's own tables (process table, PCB
/// array, user-return stack, dispatch, policy hooks).
///
/// T2 §3 keeps the single `KernelState` in the kernel-private region, so these
/// must not live in user-visible memory. The pool platform parks the same
/// structures in its ABI reservation at a low VA; that address stays reserved for
/// hosts still using it, and TxPlane gives them a kernel-region home instead. The
/// structures' internal offsets are unchanged — only the base moves.
pub const KERNEL_STATE_OFFSET: u32 = 0x0103_0000;
/// Two pages carry every offset the tables use today (up to `+0x1000` plus the PCB
/// array); the rest is version headroom.
pub const KERNEL_STATE_SIZE: u32 = 0x0000_4000;
/// Base VA of the kernel control area.
pub const KERNEL_STATE_VA: u32 = KERNEL_BASE + KERNEL_STATE_OFFSET;

const _: () = assert!(KERNEL_STATE_OFFSET % PAGE_SIZE == 0);
const _: () = assert!(KERNEL_STATE_SIZE % PAGE_SIZE == 0);
const _: () = assert!(
    KERNEL_STATE_OFFSET
        > KERNEL_IMAGE_LAYOUT_V1.control_page_offset + KERNEL_IMAGE_LAYOUT_V1.control_page_size,
    "the control area must clear the control page"
);
const _: () = assert!(
    KERNEL_STATE_OFFSET + KERNEL_STATE_SIZE <= KERNEL_IMAGE_LAYOUT_V1.kernel_span,
    "the control area must stay inside the kernel region"
);

/// Unified kernel entry PC (`KCALL` and every physical fault land here).
pub const KERNEL_ENTRY_PC: u32 = KERNEL_BASE + KERNEL_IMAGE_LAYOUT_V1.entry_offset;
/// Kernel service stack top, which the interpreter loads on every kernel entry.
pub const KERNEL_STACK_TOP: u32 =
    KERNEL_BASE + KERNEL_IMAGE_LAYOUT_V1.stack_base_offset + KERNEL_IMAGE_LAYOUT_V1.stack_size;
/// Kernel-only control page carrying `TrapRecordV1`.
pub const KERNEL_CONTROL_PAGE_VA: u32 = KERNEL_BASE + KERNEL_IMAGE_LAYOUT_V1.control_page_offset;

// The same rules `derive_kernel_entry` enforces, checked once at compile time so a
// bad edit to the frozen layout cannot reach a build.
const _: () = assert!(KERNEL_BASE % PAGE_SIZE == 0);
const _: () = assert!(KERNEL_ENTRY_PC % 4 == 0);
const _: () = assert!(KERNEL_STACK_TOP % STACK_ALIGNMENT == 0);
const _: () = assert!(KERNEL_CONTROL_PAGE_VA % PAGE_SIZE == 0);
const _: () = assert!(
    KERNEL_IMAGE_LAYOUT_V1.control_page_offset + KERNEL_IMAGE_LAYOUT_V1.control_page_size
        <= KERNEL_IMAGE_LAYOUT_V1.kernel_span
);
const _: () = assert!(
    KERNEL_IMAGE_LAYOUT_V1.stack_base_offset + KERNEL_IMAGE_LAYOUT_V1.stack_size
        <= KERNEL_IMAGE_LAYOUT_V1.control_page_offset,
    "the stack must not run into the control page"
);
const _: () = assert!(
    KERNEL_IMAGE_LAYOUT_V1.stack_base_offset + KERNEL_IMAGE_LAYOUT_V1.stack_size
        <= KERNEL_IMAGE_LAYOUT_V1.kernel_span,
    "the boot stack must not run into the unified entry"
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError {
    UnsupportedVersion,
    NotPageAligned,
    NotStackAligned,
    SlotSpanNotPowerOfTwo,
    RegionOrder,
    Overflow,
    OutsideKernelSpan,
    ControlPageSize,
    ReservedNotZero,
}

/// Global address skeleton frozen for the whole transaction.
///
/// Regions are `[user_arena_base, object_arena_base)` for user slots,
/// `[object_arena_base, kernel_base)` for shared objects and
/// `[kernel_base, 2^32)` for kernel-private memory.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AddressSpaceProfileV1 {
    pub version: u32,
    pub user_arena_base: u32,
    pub slot_span: u32,
    pub object_arena_base: u32,
    pub kernel_base: u32,
}

const _: () =
    assert!(core::mem::size_of::<AddressSpaceProfileV1>() == ADDRESS_SPACE_PROFILE_V1_SIZE);
const _: () = assert!(core::mem::align_of::<AddressSpaceProfileV1>() <= 4);

impl AddressSpaceProfileV1 {
    /// Geometry revision 2 uses 16 MiB slots; revision 1 used 128 MiB.
    /// The five-word record shape and Stable ABI V1 Suite identity are unchanged.
    pub const VERSION: u32 = 2;
    pub const BYTE_LEN: u32 = ADDRESS_SPACE_PROFILE_V1_SIZE as u32;

    /// Encode the frozen transaction address-space skeleton as five little-endian
    /// words. Host boot publishers must not copy the native Rust representation
    /// into guest memory because its byte order is part of the wire contract.
    pub fn to_le_bytes(&self) -> [u8; ADDRESS_SPACE_PROFILE_V1_SIZE] {
        let mut bytes = [0u8; ADDRESS_SPACE_PROFILE_V1_SIZE];
        for (index, value) in [
            self.version,
            self.user_arena_base,
            self.slot_span,
            self.object_arena_base,
            self.kernel_base,
        ]
        .into_iter()
        .enumerate()
        {
            let offset = index * 4;
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    /// Decode a containing byte slice into the fixed-width V1 profile. Structural
    /// geometry validation remains an explicit caller decision via [`Self::validate`].
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < ADDRESS_SPACE_PROFILE_V1_SIZE {
            return None;
        }
        let word = |index: usize| {
            let offset = index * 4;
            u32::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ])
        };
        Some(Self {
            version: word(0),
            user_arena_base: word(1),
            slot_span: word(2),
            object_arena_base: word(3),
            kernel_base: word(4),
        })
    }

    pub const fn validate(&self) -> Result<(), LayoutError> {
        if self.version != Self::VERSION {
            return Err(LayoutError::UnsupportedVersion);
        }
        if self.slot_span < PAGE_SIZE || !self.slot_span.is_power_of_two() {
            return Err(LayoutError::SlotSpanNotPowerOfTwo);
        }
        if self.user_arena_base % self.slot_span != 0 {
            return Err(LayoutError::NotPageAligned);
        }
        if self.object_arena_base % PAGE_SIZE != 0 || self.kernel_base % PAGE_SIZE != 0 {
            return Err(LayoutError::NotPageAligned);
        }
        if !(self.user_arena_base < self.object_arena_base
            && self.object_arena_base < self.kernel_base)
        {
            return Err(LayoutError::RegionOrder);
        }
        Ok(())
    }

    /// `MaxSlots = floor((object_arena_base - user_arena_base) / slot_span)`.
    pub const fn max_slots(&self) -> u32 {
        (self.object_arena_base - self.user_arena_base) / self.slot_span
    }

    pub const fn slot_base(&self, slot_id: u32) -> Option<u32> {
        if slot_id >= self.max_slots() {
            return None;
        }
        match slot_id.checked_mul(self.slot_span) {
            Some(offset) => self.user_arena_base.checked_add(offset),
            None => None,
        }
    }

    /// Slot-level CFI mask from T2 §6.2: `slot_span - 1`.
    pub const fn slot_mask(&self) -> u32 {
        self.slot_span - 1
    }

    /// Whether `slot_base` names an aligned slot fully inside the user arena.
    pub const fn contains_user_slot(&self, slot_base: u32) -> bool {
        if slot_base < self.user_arena_base || slot_base % self.slot_span != 0 {
            return false;
        }
        match slot_base.checked_add(self.slot_span) {
            Some(end) => end <= self.object_arena_base,
            None => false,
        }
    }
}

/// Offsets carried by the kernel artifact, relative to `kernel_base`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelImageLayoutV1 {
    pub version: u32,
    pub kernel_span: u32,
    pub entry_offset: u32,
    pub stack_base_offset: u32,
    pub stack_size: u32,
    pub control_page_offset: u32,
    pub control_page_size: u32,
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<KernelImageLayoutV1>() == KERNEL_IMAGE_LAYOUT_V1_SIZE);
const _: () = assert!(core::mem::align_of::<KernelImageLayoutV1>() <= 4);

impl KernelImageLayoutV1 {
    pub const VERSION: u32 = 2;
}

/// Derive the immutable entry configuration:
///
/// ```text
/// entry_pc        = kernel_base + entry_offset
/// stack_top       = kernel_base + stack_base_offset + stack_size
/// control_page_va = kernel_base + control_page_offset
/// ```
///
/// Every addition is wrap-checked and all three regions must land inside
/// `[kernel_base, kernel_base + kernel_span)`.
pub fn derive_kernel_entry(
    kernel_base: u32,
    layout: &KernelImageLayoutV1,
) -> Result<KernelEntryConfigV1, LayoutError> {
    if layout.version != KernelImageLayoutV1::VERSION {
        return Err(LayoutError::UnsupportedVersion);
    }
    if layout.reserved != 0 {
        return Err(LayoutError::ReservedNotZero);
    }
    if layout.control_page_size != CONTROL_PAGE_V1_SIZE {
        return Err(LayoutError::ControlPageSize);
    }

    let kernel_end = u64::from(kernel_base) + u64::from(layout.kernel_span);
    if kernel_end > u64::from(u32::MAX) + 1 {
        return Err(LayoutError::Overflow);
    }

    let entry_pc = kernel_base
        .checked_add(layout.entry_offset)
        .ok_or(LayoutError::Overflow)?;
    let stack_base = kernel_base
        .checked_add(layout.stack_base_offset)
        .ok_or(LayoutError::Overflow)?;
    let stack_top = stack_base
        .checked_add(layout.stack_size)
        .ok_or(LayoutError::Overflow)?;
    let control_page_va = kernel_base
        .checked_add(layout.control_page_offset)
        .ok_or(LayoutError::Overflow)?;
    let control_page_end = control_page_va
        .checked_add(layout.control_page_size)
        .ok_or(LayoutError::Overflow)?;

    if control_page_va % PAGE_SIZE != 0 {
        return Err(LayoutError::NotPageAligned);
    }
    if stack_top % STACK_ALIGNMENT != 0 || stack_base % STACK_ALIGNMENT != 0 {
        return Err(LayoutError::NotStackAligned);
    }

    let inside = |address: u64| address >= u64::from(kernel_base) && address <= kernel_end;
    if !inside(u64::from(entry_pc) + 4)
        || !inside(u64::from(stack_top))
        || !inside(u64::from(control_page_end))
    {
        return Err(LayoutError::OutsideKernelSpan);
    }

    Ok(KernelEntryConfigV1 {
        abi_version: TXPLANE_ABI_V1,
        entry_pc,
        stack_top,
        control_page_va,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> AddressSpaceProfileV1 {
        AddressSpaceProfileV1 {
            version: AddressSpaceProfileV1::VERSION,
            user_arena_base: 0x4000_0000,
            slot_span: 0x0040_0000,
            object_arena_base: 0xE000_0000,
            kernel_base: 0xF000_0000,
        }
    }

    fn layout() -> KernelImageLayoutV1 {
        KernelImageLayoutV1 {
            version: 2,
            kernel_span: 0x0100_0000,
            entry_offset: 0x2000,
            stack_base_offset: 0x0010_0000,
            stack_size: 0x0001_0000,
            control_page_offset: 0x0020_0000,
            control_page_size: CONTROL_PAGE_V1_SIZE,
            reserved: 0,
        }
    }

    #[test]
    fn structure_field_offsets() {
        let profile = profile();
        let base = &profile as *const AddressSpaceProfileV1 as usize;
        assert_eq!(&profile.version as *const u32 as usize - base, 0);
        assert_eq!(&profile.user_arena_base as *const u32 as usize - base, 4);
        assert_eq!(&profile.slot_span as *const u32 as usize - base, 8);
        assert_eq!(&profile.object_arena_base as *const u32 as usize - base, 12);
        assert_eq!(&profile.kernel_base as *const u32 as usize - base, 16);

        let layout = layout();
        let base = &layout as *const KernelImageLayoutV1 as usize;
        assert_eq!(&layout.kernel_span as *const u32 as usize - base, 4);
        assert_eq!(&layout.control_page_size as *const u32 as usize - base, 24);
        assert_eq!(&layout.reserved as *const u32 as usize - base, 28);
    }

    #[test]
    fn profile_derives_slots_from_region_boundaries() {
        let profile = profile();
        profile.validate().unwrap();
        assert_eq!(profile.max_slots(), 0xA000_0000 / 0x0040_0000);
        assert_eq!(profile.slot_base(0), Some(0x4000_0000));
        assert_eq!(profile.slot_base(1), Some(0x4040_0000));
        assert_eq!(profile.slot_base(profile.max_slots()), None);
        assert_eq!(profile.slot_mask(), 0x003F_FFFF);
        assert!(profile.contains_user_slot(0x4040_0000));
        assert!(!profile.contains_user_slot(0x4040_1000), "must be aligned");
        assert!(!profile.contains_user_slot(0xE000_0000), "object arena");
    }

    #[test]
    fn profile_has_one_canonical_little_endian_wire_image() {
        let profile = AddressSpaceProfileV1 {
            version: 0x0102_0304,
            user_arena_base: 0x1112_1314,
            slot_span: 0x2122_2324,
            object_arena_base: 0x3132_3334,
            kernel_base: 0x4142_4344,
        };
        let encoded = profile.to_le_bytes();

        assert_eq!(
            encoded,
            [
                0x04, 0x03, 0x02, 0x01, 0x14, 0x13, 0x12, 0x11, 0x24, 0x23, 0x22, 0x21, 0x34, 0x33,
                0x32, 0x31, 0x44, 0x43, 0x42, 0x41,
            ]
        );
        assert_eq!(
            AddressSpaceProfileV1::from_le_bytes(&encoded),
            Some(profile)
        );
        assert_eq!(
            AddressSpaceProfileV1::from_le_bytes(&encoded[..ADDRESS_SPACE_PROFILE_V1_SIZE - 1]),
            None
        );
        let mut containing = encoded.to_vec();
        containing.extend_from_slice(&[0xA5; 4]);
        assert_eq!(
            AddressSpaceProfileV1::from_le_bytes(&containing),
            Some(profile)
        );
    }

    #[test]
    fn profile_rejects_bad_geometry() {
        let mut bad = profile();
        bad.slot_span = 0x3000;
        assert_eq!(bad.validate(), Err(LayoutError::SlotSpanNotPowerOfTwo));

        let mut bad = profile();
        bad.slot_span = 0x800;
        assert_eq!(bad.validate(), Err(LayoutError::SlotSpanNotPowerOfTwo));

        let mut bad = profile();
        bad.user_arena_base = 0x4000_1000;
        assert_eq!(bad.validate(), Err(LayoutError::NotPageAligned));

        let mut bad = profile();
        bad.kernel_base = 0x1000_0000;
        assert_eq!(bad.validate(), Err(LayoutError::RegionOrder));

        let mut bad = profile();
        bad.version = AddressSpaceProfileV1::VERSION + 1;
        assert_eq!(bad.validate(), Err(LayoutError::UnsupportedVersion));
    }

    #[test]
    fn kernel_entry_follows_the_documented_formulas() {
        let config = derive_kernel_entry(0xF000_0000, &layout()).unwrap();
        assert_eq!(config.abi_version, TXPLANE_ABI_V1);
        assert_eq!(config.entry_pc, 0xF000_2000);
        assert_eq!(config.stack_top, 0xF011_0000);
        assert_eq!(config.control_page_va, 0xF020_0000);
    }

    #[test]
    fn kernel_entry_rejects_bad_layouts() {
        let mut bad = layout();
        bad.control_page_size = 0x2000;
        assert_eq!(
            derive_kernel_entry(0xF000_0000, &bad),
            Err(LayoutError::ControlPageSize)
        );

        let mut bad = layout();
        bad.reserved = 1;
        assert_eq!(
            derive_kernel_entry(0xF000_0000, &bad),
            Err(LayoutError::ReservedNotZero)
        );

        let mut bad = layout();
        bad.control_page_offset = 0x0020_0800;
        assert_eq!(
            derive_kernel_entry(0xF000_0000, &bad),
            Err(LayoutError::NotPageAligned)
        );

        let mut bad = layout();
        bad.stack_size = 0x0001_0008;
        assert_eq!(
            derive_kernel_entry(0xF000_0000, &bad),
            Err(LayoutError::NotStackAligned)
        );

        let mut bad = layout();
        bad.entry_offset = bad.kernel_span;
        assert_eq!(
            derive_kernel_entry(0xF000_0000, &bad),
            Err(LayoutError::OutsideKernelSpan)
        );

        let mut bad = layout();
        bad.kernel_span = 0x2000_0000;
        assert_eq!(
            derive_kernel_entry(0xF000_0000, &bad),
            Err(LayoutError::Overflow),
            "kernel_base + kernel_span must fit under 2^32"
        );
    }

    /// The frozen profile must satisfy the same rules `validate` enforces, and its
    /// slot geometry must agree with the `jalr` mask the interpreter applies.
    #[test]
    fn the_frozen_profile_obeys_the_documented_rules() {
        let profile = ADDRESS_SPACE_PROFILE_V1;
        profile.validate().unwrap();
        assert_eq!(profile.kernel_base, KERNEL_BASE);
        // Geometry revision 2 keeps the 64 MiB kernel reserve and uses 16 MiB slots.
        // Other geometries are formula-test inputs, not production profiles.
        assert_eq!(profile.slot_span, 16 * 1024 * 1024);
        // §6.2: one high-bit compare only works for a power-of-two span whose bases
        // are span-aligned.
        assert_eq!(profile.slot_mask(), profile.slot_span - 1);
        for slot in [0, 1, profile.max_slots() - 1] {
            let base = profile.slot_base(slot).unwrap();
            assert_eq!(base & profile.slot_mask(), 0);
            assert!(profile.contains_user_slot(base));
            assert_eq!(
                txplane_slot_end(slot).unwrap(),
                base + profile.slot_span,
                "§4.2 stack_top = S + slot_span"
            );
            assert_eq!(
                txplane_slot_image_base(slot).unwrap(),
                base + TXPLANE_SLOT_IMAGE_OFFSET
            );
            assert_eq!(txplane_slot_initial_sp(slot).unwrap() % STACK_ALIGNMENT, 0);
        }
        assert_eq!(txplane_slot_end(profile.max_slots()), None);
        // The last slot must not spill into the object arena.
        let last_end = txplane_slot_end(profile.max_slots() - 1).unwrap();
        assert!(last_end <= profile.object_arena_base);
    }

    #[test]
    fn frozen_layout_little_endian_golden_bytes() {
        fn equal_le_words(actual: &[u32], golden: &[u32]) -> bool {
            actual
                .iter()
                .flat_map(|word| word.to_le_bytes())
                .eq(golden.iter().flat_map(|word| word.to_le_bytes()))
        }

        assert!(equal_le_words(
            &[
                ADDRESS_SPACE_PROFILE_V1.version,
                ADDRESS_SPACE_PROFILE_V1.user_arena_base,
                ADDRESS_SPACE_PROFILE_V1.slot_span,
                ADDRESS_SPACE_PROFILE_V1.object_arena_base,
                ADDRESS_SPACE_PROFILE_V1.kernel_base,
            ],
            &[2, 0, 0x0100_0000, 0xF800_0000, 0xFC00_0000],
        ));
        assert!(equal_le_words(
            &[
                KERNEL_IMAGE_LAYOUT_V1.version,
                KERNEL_IMAGE_LAYOUT_V1.kernel_span,
                KERNEL_IMAGE_LAYOUT_V1.entry_offset,
                KERNEL_IMAGE_LAYOUT_V1.stack_base_offset,
                KERNEL_IMAGE_LAYOUT_V1.stack_size,
                KERNEL_IMAGE_LAYOUT_V1.control_page_offset,
                KERNEL_IMAGE_LAYOUT_V1.control_page_size,
                KERNEL_IMAGE_LAYOUT_V1.reserved,
            ],
            &[
                2,
                0x0400_0000,
                0x0000_2000,
                0x00e0_0000,
                0x0004_0000,
                0x0101_0000,
                0x0000_1000,
                0,
            ],
        ));
        let entry = KernelEntryConfigV1::from_frozen_layout();
        assert!(equal_le_words(
            &[
                entry.abi_version,
                entry.entry_pc,
                entry.stack_top,
                entry.control_page_va,
            ],
            &[0x0001_0000, 0xFC00_2000, 0xFCE4_0000, 0xFD01_0000],
        ));
    }

    /// A kernel-low layout is still expressible: `kernel_base = 0`.
    #[test]
    fn kernel_base_zero_is_supported() {
        let layout = KernelImageLayoutV1 {
            version: 2,
            kernel_span: 0x4000_0000,
            entry_offset: 0x2000,
            stack_base_offset: 0x3FFF_D000,
            stack_size: 0x1000,
            control_page_offset: 0x3FFF_F000,
            control_page_size: CONTROL_PAGE_V1_SIZE,
            reserved: 0,
        };
        let config = derive_kernel_entry(0, &layout).unwrap();
        assert_eq!(config.entry_pc, 0x0000_2000);
        assert_eq!(config.stack_top, 0x3FFF_E000);
        assert_eq!(config.control_page_va, 0x3FFF_F000);
    }
}

/// Kernel-owned metadata page used for frozen runtime authority snapshots.
///
/// The gate control page is an interpreter-owned read-only mailbox. Kernel
/// observations therefore live on a distinct RW, USER-invisible page.
pub const KERNEL_METADATA_PAGE_OFFSET: u32 = 0x010a_0000;
pub const KERNEL_METADATA_PAGE_SIZE: u32 = 0x8000;
pub const KERNEL_METADATA_PAGE_VA: u32 = KERNEL_BASE + KERNEL_METADATA_PAGE_OFFSET;

const _: () = assert!(KERNEL_METADATA_PAGE_OFFSET % PAGE_SIZE == 0);
const _: () = assert!(KERNEL_METADATA_PAGE_SIZE % PAGE_SIZE == 0);
const _: () = assert!(
    KERNEL_METADATA_PAGE_OFFSET
        >= KERNEL_IMAGE_LAYOUT_V1.control_page_offset + KERNEL_IMAGE_LAYOUT_V1.control_page_size
);
const _: () = assert!(KERNEL_STATE_OFFSET + KERNEL_STATE_SIZE <= KERNEL_METADATA_PAGE_OFFSET);
const _: () = assert!(KERNEL_METADATA_PAGE_VA % PAGE_SIZE == 0);

/// Stripped Kernel images declare their incompatible private placement contract.
/// Suite identity alone cannot distinguish layouts within the candidate Suite.
pub const KERNEL_LAYOUT_NOTE: [u8; 24] = *b"TXPLANE_KERNEL_LAYOUT_2\0";

pub fn kernel_layout_note_matches(bytes: &[u8]) -> bool {
    let prefix = b"TXPLANE_KERNEL_LAYOUT_";
    let mut count = 0;
    for (offset, window) in bytes.windows(prefix.len()).enumerate() {
        if window != prefix {
            continue;
        }
        if bytes.get(offset..offset + KERNEL_LAYOUT_NOTE.len())
            != Some(KERNEL_LAYOUT_NOTE.as_slice())
        {
            return false;
        }
        count += 1;
    }
    count == 1
}
#[cfg(test)]
mod layout_note_tests {
    use super::*;
    #[test]
    fn old_missing_truncated_and_mixed_kernel_layouts_fail_closed() {
        assert!(kernel_layout_note_matches(&KERNEL_LAYOUT_NOTE));
        assert!(!kernel_layout_note_matches(b"TXPLANE_ABI_SUITE_7"));
        assert!(!kernel_layout_note_matches(&KERNEL_LAYOUT_NOTE[..23]));
        let mut old = KERNEL_LAYOUT_NOTE;
        old[22] = b'1';
        assert!(!kernel_layout_note_matches(&old));
        let mut mixed = std::vec::Vec::from(KERNEL_LAYOUT_NOTE);
        mixed.extend_from_slice(&old);
        assert!(!kernel_layout_note_matches(&mixed));
        mixed[24..].copy_from_slice(&KERNEL_LAYOUT_NOTE);
        assert!(!kernel_layout_note_matches(&mixed));
    }
}
