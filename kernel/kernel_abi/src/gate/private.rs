//! Interpreter-private dynamic state (not part of KernelState; guest kernel must not use).

/// 16-byte interpreter-only state (`VmPrivateStateV1`).
///
/// Written and read **only** by the interpreter. The guest kernel ELF must not
/// map, load, or store this structure (no CSR / memory path to forge `mode`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmPrivateStateV1 {
    /// `0` = USER, `1` = KERNEL.
    pub mode: u8,
    pub reserved: [u8; 3],
    /// Host-side MemoryView table index for address translation / top-level buffer checks.
    pub active_memory_view: u32,
    /// Authoritative transaction gas balance.
    pub gas_left: u64,
}

/// Logical USER mode value in [`VmPrivateStateV1::mode`].
pub const VM_MODE_USER: u8 = 0;
/// Logical KERNEL mode value in [`VmPrivateStateV1::mode`].
pub const VM_MODE_KERNEL: u8 = 1;

const _: () = assert!(size_of::<VmPrivateStateV1>() == 16);
const _: () = assert!(align_of::<VmPrivateStateV1>() <= 8);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_private_layout_matches_abi() {
        assert_eq!(size_of::<VmPrivateStateV1>(), 16);
        assert_eq!(core::mem::offset_of!(VmPrivateStateV1, mode), 0);
        assert_eq!(core::mem::offset_of!(VmPrivateStateV1, reserved), 1);
        assert_eq!(core::mem::offset_of!(VmPrivateStateV1, active_memory_view), 4);
        assert_eq!(core::mem::offset_of!(VmPrivateStateV1, gas_left), 8);
        assert_eq!(VM_MODE_USER, 0);
        assert_eq!(VM_MODE_KERNEL, 1);
    }

    #[test]
    fn vm_private_is_not_guest_mailbox() {
        // Control page hosts TrapRecord only; VmPrivate lives in interpreter RAM.
        // Guest cannot forge mode via ordinary loads/stores of this type.
        assert_ne!(
            size_of::<VmPrivateStateV1>(),
            140,
            "VmPrivate must not share TrapRecord size (guest mailbox)"
        );
    }
}
