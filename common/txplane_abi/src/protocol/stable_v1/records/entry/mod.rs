//! Frozen Entry V1 kernel configuration installed at VM init.

use crate::protocol::stable_v1::records::core::{PAGE_SIZE, TXPLANE_ABI_V1};
use crate::protocol::stable_v1::records::layout::{
    KERNEL_BASE, KERNEL_CONTROL_PAGE_VA, KERNEL_ENTRY_PC, KERNEL_IMAGE_LAYOUT_V1, KERNEL_STACK_TOP,
};

/// Packed global ABI version in [`KernelEntryConfigV1::abi_version`].
///
/// Alias of [`TXPLANE_ABI_V1`] (`0x0001_0000` = major 1, minor 0).
pub const GATE_ABI_VERSION: u32 = TXPLANE_ABI_V1;

// The host derives the three addresses below from the artifact and profile.
// The kernel artifact carries a
// `KernelImageLayoutV1`, the profile carries `kernel_base`, and the three addresses are
// the two added together. A host-picked constant would be a second authority on where
// the kernel lives, and the guest kernel's own boot-time SSOT check compares its linker
// symbols against exactly these values — so a divergence here is a fail-stop, not a
// cosmetic difference.

/// Control page offset inside the kernel region, from the frozen image layout.
pub const GATE_CONTROL_PAGE_OFFSET: u32 = KERNEL_IMAGE_LAYOUT_V1.control_page_offset;

/// 4 KiB kernel-only control page (TrapRecord mailbox).
///
/// Host must map it kernel-readable / user-invisible in every activatable MemoryView.
pub const GATE_CONTROL_PAGE_VA: u32 = KERNEL_CONTROL_PAGE_VA;
/// Control page size in bytes.
pub const GATE_CONTROL_PAGE_SIZE: u32 = PAGE_SIZE;

/// Unified kernel entry offset from [`KERNEL_BASE`] (linker `GUEST_KERNEL_ENTRY`).
pub const GATE_DEFAULT_ENTRY_PC_OFFSET: u32 = KERNEL_IMAGE_LAYOUT_V1.entry_offset;
/// Unified kernel entry PC: shared by KCALL delivery and physical faults.
pub const GATE_DEFAULT_ENTRY_PC: u32 = KERNEL_ENTRY_PC;

/// Service stack top offset from [`KERNEL_BASE`] (linked `boot_stack_top`).
///
/// The stack sits at its own declared offset rather than at the end of the boot code:
/// The entry must be RX and the stack RW. One section holding
/// both would make a single page writable *and* executable.
pub const GATE_DEFAULT_STACK_TOP_OFFSET: u32 =
    KERNEL_IMAGE_LAYOUT_V1.stack_base_offset + KERNEL_IMAGE_LAYOUT_V1.stack_size;
/// Kernel service stack top (mini-kernel linked `boot_stack_top`).
pub const GATE_DEFAULT_STACK_TOP: u32 = KERNEL_STACK_TOP;

/// Host-stamped [`KernelEntryConfigV1`] shadow on the control page (T1-B2).
///
/// Between TrapRecord (140 B) and
/// [`TERM_SUMMARY_PAGE_OFFSET`](crate::protocol::stable_v1::records::term::TERM_SUMMARY_PAGE_OFFSET) (`0x100`).
/// The interpreter owns the live configuration. GK boot checks this copy against that source of truth.
pub const ENTRY_CONFIG_PAGE_OFFSET: u32 = 0x00F0;

// Each address is the sum the specification names, and nothing else.
const _: () = assert!(GATE_DEFAULT_ENTRY_PC == KERNEL_BASE + GATE_DEFAULT_ENTRY_PC_OFFSET);
const _: () = assert!(GATE_DEFAULT_STACK_TOP == KERNEL_BASE + GATE_DEFAULT_STACK_TOP_OFFSET);
const _: () = assert!(GATE_CONTROL_PAGE_VA == KERNEL_BASE + GATE_CONTROL_PAGE_OFFSET);
// The entry text, boot stack and control page occupy distinct pages so the linker and
// VM can enforce RX, RW/NX and kernel-only permissions independently. The stack is a
// right-open range ending exactly where the entry page starts.
const _: () = assert!(GATE_DEFAULT_STACK_TOP_OFFSET <= crate::protocol::stable_v1::records::layout::gate::KERNEL_IMAGE_LAYOUT_V1.kernel_span);
const _: () = assert!(GATE_DEFAULT_ENTRY_PC_OFFSET < GATE_CONTROL_PAGE_OFFSET);
const _: () = assert!(ENTRY_CONFIG_PAGE_OFFSET >= 140);
const _: () = assert!(ENTRY_CONFIG_PAGE_OFFSET + KernelEntryConfigV1::BYTE_LEN as u32 <= 0x100);

/// Why a [`KernelEntryConfigV1`] failed TxPlane kernel SSOT validation (T1-B2 / G8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryConfigError {
    AbiVersion,
    EntryPc,
    StackTop,
    ControlPageVa,
}

/// 16-byte immutable entry config after VM init (`KernelEntryConfigV1`).
///
/// Installed by the host; interpreter loads `entry_pc` / `stack_top` on trap.
/// Guest kernel may use the same link constants to find the control page but
/// must not modify entry address or stack top at runtime.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelEntryConfigV1 {
    pub abi_version: u32,
    /// Shared stub for KCALL and physical faults (`TrapRecord.cause` distinguishes).
    pub entry_pc: u32,
    pub stack_top: u32,
    /// Kernel-only TrapRecord page VA.
    pub control_page_va: u32,
}

impl KernelEntryConfigV1 {
    /// Stable little-endian wire size of the host stamp.
    pub const BYTE_LEN: usize = 16;

    /// The config the frozen kernel layout derives.
    ///
    /// For hosts that stamp the gate without reading a layout record out of the
    /// artifact; a host that has the artifact should derive from *its* layout instead,
    /// which is what makes the linker's `ASSERT`s worth having.
    pub const fn from_frozen_layout() -> Self {
        Self {
            abi_version: GATE_ABI_VERSION,
            entry_pc: GATE_DEFAULT_ENTRY_PC,
            stack_top: GATE_DEFAULT_STACK_TOP,
            control_page_va: GATE_CONTROL_PAGE_VA,
        }
    }

    /// Deprecated alias: prefer [`Self::from_frozen_layout`].
    ///
    /// The name is from the TxPlane kernel transition, when these addresses were pool-relative
    /// constants rather than derived ones. Same value; kept so a guest kernel
    /// mid-rename still compiles.
    pub const fn transitional_default() -> Self {
        Self::from_frozen_layout()
    }

    /// Absolute VA of the host-stamped EntryConfig shadow on the control page.
    pub const fn stamp_address(control_page_va: u32) -> u32 {
        control_page_va.wrapping_add(ENTRY_CONFIG_PAGE_OFFSET)
    }

    /// Stamp VA on the frozen layout's control page ([`GATE_CONTROL_PAGE_VA`] + offset).
    pub const fn control_page_stamp_address() -> u32 {
        Self::stamp_address(GATE_CONTROL_PAGE_VA)
    }

    /// Encode the host-owned control-page stamp without relying on host layout or
    /// endianness. Both the VM publisher and conformance tests use this exact image.
    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        for (index, value) in [
            self.abi_version,
            self.entry_pc,
            self.stack_top,
            self.control_page_va,
        ]
        .into_iter()
        .enumerate()
        {
            let offset = index * 4;
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    /// Decode a host stamp. Trailing bytes are ignored, matching the other fixed
    /// gate records and allowing callers to pass a containing control-page slice.
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN {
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
            abi_version: word(0),
            entry_pc: word(1),
            stack_top: word(2),
            control_page_va: word(3),
        })
    }

    /// True when all four fields match the TxPlane kernel SSOT constants.
    pub const fn is_txplane_ssot(&self) -> bool {
        self.abi_version == GATE_ABI_VERSION
            && self.entry_pc == GATE_DEFAULT_ENTRY_PC
            && self.stack_top == GATE_DEFAULT_STACK_TOP
            && self.control_page_va == GATE_CONTROL_PAGE_VA
    }

    /// Validate against TxPlane kernel SSOT (`abi_boot_common::gate` + linker).
    pub const fn validate_txplane(&self) -> Result<(), EntryConfigError> {
        if self.abi_version != GATE_ABI_VERSION {
            return Err(EntryConfigError::AbiVersion);
        }
        if self.entry_pc != GATE_DEFAULT_ENTRY_PC {
            return Err(EntryConfigError::EntryPc);
        }
        if self.stack_top != GATE_DEFAULT_STACK_TOP {
            return Err(EntryConfigError::StackTop);
        }
        if self.control_page_va != GATE_CONTROL_PAGE_VA {
            return Err(EntryConfigError::ControlPageVa);
        }
        Ok(())
    }
}

const _: () = assert!(core::mem::size_of::<KernelEntryConfigV1>() == KernelEntryConfigV1::BYTE_LEN);
const _: () = assert!(core::mem::align_of::<KernelEntryConfigV1>() <= 4);
const _: () = assert!(KernelEntryConfigV1::from_frozen_layout().is_txplane_ssot());

#[cfg(test)]
mod tests {
    use super::*;

    /// The three addresses, spelled out. Literals on purpose: this is the one place
    /// that says what the derivation actually produces, so a changed offset shows up
    /// here instead of silently moving the kernel out from under the linker.
    ///
    /// Keep these addresses in sync with the VM entry checks and the kernel linker script.
    #[test]
    fn the_frozen_layout_derives_the_three_addresses() {
        let cfg = KernelEntryConfigV1::from_frozen_layout();
        assert!(cfg.validate_txplane().is_ok());
        assert_eq!(cfg.abi_version, 0x0001_0000);
        assert_eq!(cfg.entry_pc, 0xFC00_2000, "kernel_base + entry_offset");
        assert_eq!(
            cfg.stack_top, 0xFCE4_0000,
            "kernel_base + stack_base_offset + stack_size"
        );
        assert_eq!(
            cfg.control_page_va, 0xFD01_0000,
            "kernel_base + control_page_offset"
        );
        assert_eq!(
            cfg,
            KernelEntryConfigV1::transitional_default(),
            "the deprecated alias must not drift from the real constructor"
        );
    }

    #[test]
    fn entry_config_stamp_has_one_canonical_little_endian_encoding() {
        let cfg = KernelEntryConfigV1::from_frozen_layout();
        let bytes = cfg.to_le_bytes();

        assert_eq!(bytes.len(), KernelEntryConfigV1::BYTE_LEN);
        assert_eq!(&bytes[0..4], &GATE_ABI_VERSION.to_le_bytes());
        assert_eq!(&bytes[4..8], &GATE_DEFAULT_ENTRY_PC.to_le_bytes());
        assert_eq!(&bytes[8..12], &GATE_DEFAULT_STACK_TOP.to_le_bytes());
        assert_eq!(&bytes[12..16], &GATE_CONTROL_PAGE_VA.to_le_bytes());
        assert_eq!(KernelEntryConfigV1::from_le_bytes(&bytes), Some(cfg));
        assert_eq!(
            KernelEntryConfigV1::from_le_bytes(&bytes[..KernelEntryConfigV1::BYTE_LEN - 1]),
            None
        );

        let mut containing_page = bytes.to_vec();
        containing_page.extend_from_slice(&[0xA5; 4]);
        assert_eq!(
            KernelEntryConfigV1::from_le_bytes(&containing_page),
            Some(cfg)
        );

        let sentinel = KernelEntryConfigV1 {
            abi_version: 0x0102_0304,
            entry_pc: 0x1112_1314,
            stack_top: 0x2122_2324,
            control_page_va: 0x3132_3334,
        };
        assert_eq!(
            sentinel.to_le_bytes(),
            [
                0x04, 0x03, 0x02, 0x01, 0x14, 0x13, 0x12, 0x11, 0x24, 0x23, 0x22, 0x21, 0x34, 0x33,
                0x32, 0x31,
            ],
            "every field must occupy its frozen little-endian word"
        );
        assert_eq!(
            KernelEntryConfigV1::from_le_bytes(&sentinel.to_le_bytes()),
            Some(sentinel)
        );
    }

    #[test]
    fn rejects_bad_abi_version() {
        let mut cfg = KernelEntryConfigV1::transitional_default();
        cfg.abi_version = 0;
        assert_eq!(cfg.validate_txplane(), Err(EntryConfigError::AbiVersion));
    }

    #[test]
    fn rejects_bad_control_page_va() {
        let mut cfg = KernelEntryConfigV1::transitional_default();
        cfg.control_page_va = 0x0101_0000;
        assert_eq!(cfg.validate_txplane(), Err(EntryConfigError::ControlPageVa));
    }

    #[test]
    fn rejects_bad_entry_pc() {
        let mut cfg = KernelEntryConfigV1::transitional_default();
        cfg.entry_pc = GATE_DEFAULT_ENTRY_PC + 4;
        assert_eq!(cfg.validate_txplane(), Err(EntryConfigError::EntryPc));
    }

    #[test]
    fn stamp_address_in_control_page_gap() {
        assert_eq!(
            KernelEntryConfigV1::control_page_stamp_address(),
            GATE_CONTROL_PAGE_VA + ENTRY_CONFIG_PAGE_OFFSET
        );
    }
}
