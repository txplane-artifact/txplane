//! Frozen Pool V1 guest process table in the ABI reservation.
//!
//! # Terminology
//!
//! - **pcb** ([`PoolProcessPcb`]): authoritative per-process control block (256 bytes @ `+0x1000`).
//! - **process table header** ([`PoolProcessTableHeader`]): @ `+0x80`.
//! - Host deploy **oph** and boot **dispatch** live in other modules; they are not process PCBs.
//!
//! **seal** = deploy finish; **oph** = host block; **pcb** = [`PoolProcessPcb`] only.
//!
//! # Naming (Rust types vs wire revision)
//!
//! Wire revision is carried by each block's `magic` / `version` fields; Rust constant names use
//! role prefixes ([`POOL_PROCESS_PCB_*`], [`POOL_PROCESS_DISPATCH_*`], …). On-guest tag bytes (`OPC0`,
//! `OPD0`, `PBI0`, `PAS0`, …) are documented at the magic constant definitions.

use crate::protocol::stable_v1::records::layout::PoolLayoutProfile;
use crate::protocol::stable_v1::records::pool::pool_layout::{
    POOL_ABI_RESERVATION_BASE, POOL_PROCESS_SLOT_STRIDE, POOL_USER_PID_MAX, POOL_USER_PID_MIN,
    initial_sp_for_profile, process_slot_base_for_profile, slot_end_for_profile,
    slot_image_base_for_profile, user_pid_to_slot_index,
};

pub use crate::protocol::stable_v1::records::pool::pool_layout::{
    POOL_USER_PID_INIT as POOL_PID_INIT, POOL_USER_PID_MAX as POOL_PID_MAX,
    POOL_USER_PID_MIN as POOL_PID_MIN,
};

/// Maximum physical PCB slots in the array (`mem_slot` 0..31).
pub const POOL_MEM_SLOT_CAPACITY: u32 = 32;

/// Number of user process slots (`pid` `1`..=`POOL_PID_MAX`).
pub const POOL_PROCESS_SLOT_MAX: u32 = POOL_USER_PID_MAX - POOL_USER_PID_MIN + 1;

/// Wire magic for [`PoolProcessTableHeader`]. On-guest tag `"OPTH"` (little-endian).
pub const POOL_PROCESS_TABLE_MAGIC: u32 = u32::from_le_bytes(*b"OPTH");
pub const POOL_PROCESS_TABLE_HEADER_OFFSET: u32 = 0x80;
/// Value stored in [`PoolProcessTableHeader::pcb_abi_version`] for the unified PCB layout.
pub const POOL_PROCESS_TABLE_PCB_ABI: u32 = 3;

/// Wire magic for [`PoolProcessPcb`]. On-guest tag `"OPC0"` (little-endian).
pub const POOL_PROCESS_PCB_MAGIC: u32 = u32::from_le_bytes(*b"OPC0");
pub const POOL_PROCESS_PCB_WIRE_VERSION: u32 = 1;
pub const POOL_PROCESS_PCB_SIZE: u32 = 256;
pub const POOL_PROCESS_PCB_ARRAY_OFFSET: u32 = 0x1000;
/// Deprecated OPC1 array at `+0x100`; reserved, do not write.
pub const POOL_PROCESS_PCB_LEGACY_ARRAY_OFFSET: u32 = 0x100;

/// `parent_pid` sentinel for a root process (design: `0xFF` widened to `u32`).
pub const POOL_PARENT_PID_ROOT: u32 = 0xffff_ffff;

pub const POOL_PROCESS_STATE_READY: u32 = 1;
pub const POOL_PROCESS_STATE_RUNNING: u32 = 2;
pub const POOL_PROCESS_STATE_BLOCKED: u32 = 3;
pub const POOL_PROCESS_STATE_EXITED: u32 = 4;

/// Process table header at [`POOL_PROCESS_TABLE_HEADER_OFFSET`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolProcessTableHeader {
    pub magic: u32,
    pub process_count: u32,
    pub runnable_pid: u32,
    /// PCB ABI generation ([`POOL_PROCESS_TABLE_PCB_ABI`]).
    pub pcb_abi_version: u32,
}

/// Logical ELF segment boundaries for software PMP
/// ([`crate::support::elf::segments`] fills `text_end` on deploy).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SegmentBoundaries {
    pub text_end: u32,
    pub rodata_end: u32,
    pub data_end: u32,
    pub heap_top: u32,
    pub stack_bottom: u32,
}

/// IPC context (placeholder; not used by the pool kernel yet).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpcContext {
    pub result_buf: u32,
    pub result_buf_len: u32,
    pub result_len_ptr: u32,
    pub shared_addr: u32,
    pub shared_len: u32,
}

/// Process control block (PCB) in the ABI reservation (`+0x1000`, 256 bytes per `mem_slot`).
/// On-wire magic is [`POOL_PROCESS_PCB_MAGIC`]; validate with [`POOL_PROCESS_PCB_WIRE_VERSION`].
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolProcessPcb {
    pub magic: u32,
    pub version: u32,
    pub pid: u32,
    pub state: u32,
    pub parent_pid: u32,
    pub mem_slot: u32,
    pub entry_pc: u32,
    pub stack_top: u32,
    pub boundaries: SegmentBoundaries,
    pub saved_regs: [u32; 32],
    pub saved_pc: u32,
    pub ipc: IpcContext,
    /// Coarse software-PMP window `[addr_start, addr_end)`.
    pub addr_start: u32,
    pub addr_end: u32,
    pub reserved: [u32; 11],
}

/// Software-PMP window for a process slot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessMemoryWindow {
    pub pid: u32,
    pub addr_start: u32,
    pub addr_end: u32,
}

const _: () = assert!(core::mem::size_of::<PoolProcessPcb>() == POOL_PROCESS_PCB_SIZE as usize);

impl Default for PoolProcessPcb {
    fn default() -> Self {
        Self {
            magic: 0,
            version: 0,
            pid: 0,
            state: 0,
            parent_pid: 0,
            mem_slot: 0,
            entry_pc: 0,
            stack_top: 0,
            boundaries: SegmentBoundaries::default(),
            saved_regs: [0; 32],
            saved_pc: 0,
            ipc: IpcContext::default(),
            addr_start: 0,
            addr_end: 0,
            reserved: [0; 11],
        }
    }
}

impl PoolProcessTableHeader {
    pub const fn new(process_count: u32, runnable_pid: u32) -> Self {
        Self {
            magic: POOL_PROCESS_TABLE_MAGIC,
            process_count,
            runnable_pid,
            pcb_abi_version: POOL_PROCESS_TABLE_PCB_ABI,
        }
    }

    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE + POOL_PROCESS_TABLE_HEADER_OFFSET
    }
}

impl PoolProcessPcb {
    /// ABI address for user `pid` (indexed by [`user_pid_to_slot_index`]).
    pub const fn slot_address(pid: u32) -> u32 {
        POOL_ABI_RESERVATION_BASE
            + POOL_PROCESS_PCB_ARRAY_OFFSET
            + user_pid_to_slot_index(pid).saturating_mul(POOL_PROCESS_PCB_SIZE)
    }

    /// Address for physical `mem_slot` (`0`..[`POOL_MEM_SLOT_CAPACITY`]).
    pub const fn mem_slot_address(mem_slot: u32) -> u32 {
        POOL_ABI_RESERVATION_BASE
            + POOL_PROCESS_PCB_ARRAY_OFFSET
            + mem_slot.saturating_mul(POOL_PROCESS_PCB_SIZE)
    }
}

/// Returns whether `entry_pc` lies in the executable text window `[addr_start, text_end)`.
#[inline]
pub const fn entry_pc_in_text_window(pcb: &PoolProcessPcb) -> bool {
    pcb.entry_pc >= pcb.addr_start && pcb.entry_pc < pcb.boundaries.text_end
}

/// Builds a default PCB for a probed ELF entry in slot `pid` (placeholder segment boundaries).
pub const fn default_pcb_for_slot(
    profile: PoolLayoutProfile,
    pid: u32,
    entry: u32,
) -> PoolProcessPcb {
    let addr_start = process_slot_base_for_profile(profile, pid);
    let addr_end = slot_end_for_profile(profile, pid);
    let image_base = slot_image_base_for_profile(profile, pid);
    let mem_slot = user_pid_to_slot_index(pid);
    let parent_pid = if pid == POOL_USER_PID_MIN {
        POOL_PARENT_PID_ROOT
    } else if pid > POOL_USER_PID_MIN {
        pid - 1
    } else {
        POOL_PARENT_PID_ROOT
    };
    PoolProcessPcb {
        magic: POOL_PROCESS_PCB_MAGIC,
        version: POOL_PROCESS_PCB_WIRE_VERSION,
        pid,
        state: POOL_PROCESS_STATE_READY,
        parent_pid,
        mem_slot,
        entry_pc: entry,
        stack_top: initial_sp_for_profile(profile, pid),
        boundaries: SegmentBoundaries {
            text_end: image_base.saturating_add(POOL_PROCESS_SLOT_STRIDE / 4),
            rodata_end: addr_end,
            data_end: addr_end,
            heap_top: addr_end.saturating_sub(POOL_PROCESS_SLOT_STRIDE / 8),
            stack_bottom: addr_end.saturating_sub(POOL_PROCESS_SLOT_STRIDE / 16),
        },
        saved_regs: [0; 32],
        saved_pc: 0,
        ipc: IpcContext {
            result_buf: 0,
            result_buf_len: 0,
            result_len_ptr: 0,
            shared_addr: 0,
            shared_len: 0,
        },
        addr_start,
        addr_end,
        reserved: [0; 11],
    }
}

/// Returns whether `pcb` is a stamped process PCB block.
#[inline]
pub const fn is_valid_pool_process_pcb(pcb: &PoolProcessPcb) -> bool {
    pcb.magic == POOL_PROCESS_PCB_MAGIC && pcb.version == POOL_PROCESS_PCB_WIRE_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::stable_v1::records::layout::PoolLayoutProfile;
    use crate::protocol::stable_v1::records::pool::pool_layout::POOL_SLOT_INITIAL_SP_DELTA;

    #[test]
    fn pcb_layout_size_and_slot_addresses() {
        assert_eq!(core::mem::size_of::<PoolProcessPcb>(), 256);
        assert_eq!(
            PoolProcessPcb::slot_address(1),
            POOL_ABI_RESERVATION_BASE + 0x1000
        );
        assert_eq!(
            PoolProcessPcb::slot_address(2),
            POOL_ABI_RESERVATION_BASE + 0x1000 + 256
        );
    }

    #[test]
    fn default_pcb_gk_spawn_paper_asp() {
        let p1 = default_pcb_for_slot(PoolLayoutProfile::GkSpawn, 1, 0x0001_0100);
        assert_eq!(p1.addr_start, 0x0000_0000);
        assert_eq!(p1.addr_end, POOL_PROCESS_SLOT_STRIDE);
        assert_eq!(
            p1.stack_top,
            POOL_PROCESS_SLOT_STRIDE - POOL_SLOT_INITIAL_SP_DELTA
        );
    }

    #[test]
    fn header_uses_pcb_abi() {
        let header = PoolProcessTableHeader::new(2, 1);
        assert_eq!(header.pcb_abi_version, POOL_PROCESS_TABLE_PCB_ABI);
    }
}
