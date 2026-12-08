//! Frozen Context V1 wire (`ContextRecordV1` via HCALL_CONTEXT).

/// 136-byte context record for [`crate::protocol::stable_v1::records::hcall::HCALL_CONTEXT`].
///
/// Constructed in kernel memory; interpreter validates then atomically installs
/// MemoryView, GPRs, PC, and sets mode = USER. Success does not return to kernel.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContextRecordV1 {
    pub target_memory_view: u32,
    pub next_pc: u32,
    pub gpr: [u32; 32],
}

impl ContextRecordV1 {
    pub const BYTE_LEN: usize = 136;

    /// Number of general-purpose registers carried in [`Self::gpr`].
    pub const GPR_COUNT: usize = 32;

    /// RISC-V `sp` index in [`Self::gpr`].
    pub const GPR_SP: usize = 2;

    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        bytes[0..4].copy_from_slice(&self.target_memory_view.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.next_pc.to_le_bytes());
        for (index, value) in self.gpr.iter().enumerate() {
            let offset = 8 + index * 4;
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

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
        let mut gpr = [0u32; Self::GPR_COUNT];
        for (index, slot) in gpr.iter_mut().enumerate() {
            *slot = word(2 + index);
        }
        Some(Self {
            target_memory_view: word(0),
            next_pc: word(1),
            gpr,
        })
    }
}

const _: () = assert!(core::mem::size_of::<ContextRecordV1>() == ContextRecordV1::BYTE_LEN);
const _: () = assert!(core::mem::align_of::<ContextRecordV1>() <= 4);
/// Standalone trusted-context services; not Coin Operation subcommands.
pub mod services;

pub mod object_services;
