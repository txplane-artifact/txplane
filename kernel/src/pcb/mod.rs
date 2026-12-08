//! Process PCB ([`PoolProcessPcb`]) read/write in the ABI reservation (PR-1).
//!
//! **pcb** is [`PoolProcessPcb`] (SSOT). Wire magic is
//! [`kernel_abi::pool_process::POOL_PROCESS_PCB_MAGIC`].

use kernel_abi::pool_process::PoolProcessPcb;

use crate::pool_probe;

/// Reads the raw PCB slot for `pid` (no magic/version check; trust install-time stamp).
pub fn read_pcb(pid: u32) -> Option<PoolProcessPcb> {
    Some(pool_probe::read_process_pcb_volatile(pid))
}
