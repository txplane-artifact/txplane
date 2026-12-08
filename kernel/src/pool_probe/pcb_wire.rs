// SPDX-License-Identifier: MPL-2.0

//! Process table / PCB wire probes and copy-spawn handoff patches.

use kernel_abi::{
    pool_layout::POOL_ABI_RESERVATION_BASE,
    pool_process::{
        IpcContext, POOL_PROCESS_PCB_ARRAY_OFFSET, POOL_PROCESS_PCB_SIZE, POOL_PROCESS_STATE_BLOCKED,
        POOL_PROCESS_STATE_EXITED, POOL_PROCESS_STATE_RUNNING, PoolProcessPcb, SegmentBoundaries,
    },
};

use crate::context::UserCalleeSaved;

const OFFSET_PCB_PARENT_PID: u32 = core::mem::offset_of!(PoolProcessPcb, parent_pid) as u32;
const OFFSET_PCB_STATE: u32 = core::mem::offset_of!(PoolProcessPcb, state) as u32;
const OFFSET_PCB_SAVED_REGS: u32 = core::mem::offset_of!(PoolProcessPcb, saved_regs) as u32;
const OFFSET_PCB_SAVED_PC: u32 = core::mem::offset_of!(PoolProcessPcb, saved_pc) as u32;
const OFFSET_PCB_IPC: u32 = core::mem::offset_of!(PoolProcessPcb, ipc) as u32;

/// Reads one process PCB slot from the ABI reservation.
pub fn read_process_pcb_volatile(pid: u32) -> PoolProcessPcb {
    let base = PoolProcessPcb::slot_address(pid);
    let word = |offset: u32| gkostd::mm::guest::read_u32(base.wrapping_add(offset));
    let saved_regs_offset = core::mem::offset_of!(PoolProcessPcb, saved_regs) as u32;
    let reserved_offset = core::mem::offset_of!(PoolProcessPcb, reserved) as u32;
    PoolProcessPcb {
        magic: word(0),
        version: word(4),
        pid: word(8),
        state: word(12),
        parent_pid: word(16),
        mem_slot: word(20),
        entry_pc: word(24),
        stack_top: word(28),
        boundaries: SegmentBoundaries {
            text_end: word(32),
            rodata_end: word(36),
            data_end: word(40),
            heap_top: word(44),
            stack_bottom: word(48),
        },
        saved_regs: core::array::from_fn(|index| word(saved_regs_offset + index as u32 * 4)),
        saved_pc: word(OFFSET_PCB_SAVED_PC),
        ipc: IpcContext {
            result_buf: word(OFFSET_PCB_IPC),
            result_buf_len: word(OFFSET_PCB_IPC + 4),
            result_len_ptr: word(OFFSET_PCB_IPC + 8),
            shared_addr: word(OFFSET_PCB_IPC + 12),
            shared_len: word(OFFSET_PCB_IPC + 16),
        },
        addr_start: word(core::mem::offset_of!(PoolProcessPcb, addr_start) as u32),
        addr_end: word(core::mem::offset_of!(PoolProcessPcb, addr_end) as u32),
        reserved: core::array::from_fn(|index| word(reserved_offset + index as u32 * 4)),
    }
}

/// Updates only the IPC descriptor of one PCB.
///
/// CALL candidate preparation runs on the fixed 4 KiB GK trap stack.  Reading
/// and rewriting the complete 256-byte PCB here needlessly enlarges that
/// already-deep frame and can corrupt its return chain.  Keep this patch as a
/// wire-local volatile store, matching the other copy-spawn PCB updates.
#[inline(never)]
pub fn patch_process_ipc_volatile(pid: u32, ipc: IpcContext) {
    let ipc_addr = PoolProcessPcb::slot_address(pid).wrapping_add(OFFSET_PCB_IPC);
    for (index, value) in [
        ipc.result_buf,
        ipc.result_buf_len,
        ipc.result_len_ptr,
        ipc.shared_addr,
        ipc.shared_len,
    ]
    .into_iter()
    .enumerate()
    {
        gkostd::mm::guest::write_u32(ipc_addr.wrapping_add(index as u32 * 4), value);
    }
}

/// Blocked-parent resume context stamped by Copy-spawn (`PCB` saved fields).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockedParentResume {
    pub entry: u32,
    pub ra: u32,
    pub sp: u32,
    pub gp: u32,
    pub tp: u32,
    pub trap_a0: u32,
    pub callee_saved: UserCalleeSaved,
}

/// Merged PCB read + state commit for copy-spawn child exit (single child/parent base pass).
#[inline]
pub fn finish_copy_spawn_exit_pcb(child_pid: u32) -> (u32, BlockedParentResume) {
    let child_base = PoolProcessPcb::slot_address(child_pid);
    let parent_pid = gkostd::mm::guest::read_u32(child_base + OFFSET_PCB_PARENT_PID);
    let parent_base = if child_pid == parent_pid.wrapping_add(1) {
        child_base.wrapping_sub(POOL_PROCESS_PCB_SIZE)
    } else {
        PoolProcessPcb::slot_address(parent_pid)
    };
    let resume = read_resume_at(parent_base);
    gkostd::mm::guest::write_u32(child_base + OFFSET_PCB_STATE, POOL_PROCESS_STATE_EXITED);
    gkostd::mm::guest::write_u32(parent_base + OFFSET_PCB_STATE, POOL_PROCESS_STATE_RUNNING);
    (parent_pid, resume)
}

#[inline]
fn read_resume_at(parent_base: u32) -> BlockedParentResume {
    let entry = gkostd::mm::guest::read_u32(parent_base + OFFSET_PCB_SAVED_PC);
    let saved_regs = parent_base + OFFSET_PCB_SAVED_REGS;
    BlockedParentResume {
        entry,
        ra: gkostd::mm::guest::read_u32(saved_regs + 4),
        sp: gkostd::mm::guest::read_u32(saved_regs + 8),
        gp: gkostd::mm::guest::read_u32(saved_regs + 12),
        tp: gkostd::mm::guest::read_u32(saved_regs + 16),
        trap_a0: gkostd::mm::guest::read_u32(saved_regs + UserCalleeSaved::PCB_TRAP_A0_INDEX as u32 * 4),
        callee_saved: UserCalleeSaved::read_from_pcb_saved_regs_address(saved_regs),
    }
}

/// Resolves the ABI PCB slot base without `slot_address` const-fold (LLVM miscompiles pid checks).
#[inline(never)]
fn pcb_slot_base_for_user_pid(pid: u32) -> u32 {
    let pid = core::hint::black_box(pid);
    let index = pid.wrapping_sub(1);
    POOL_ABI_RESERVATION_BASE
        .wrapping_add(POOL_PROCESS_PCB_ARRAY_OFFSET)
        .wrapping_add(index.wrapping_mul(POOL_PROCESS_PCB_SIZE))
}

/// Resolves parent/child PCB slot bases for copy-spawn handoff.
#[inline]
fn pcb_slot_bases_for_handoff(parent_pid: u32, child_pid: u32) -> (u32, u32) {
    let parent_pid = core::hint::black_box(parent_pid);
    let parent_base = pcb_slot_base_for_user_pid(parent_pid);
    let child_base = if child_pid == parent_pid.wrapping_add(1) {
        parent_base.wrapping_add(POOL_PROCESS_PCB_SIZE)
    } else {
        pcb_slot_base_for_user_pid(child_pid)
    };
    (parent_base, child_base)
}

/// P0-optimized PCB patch for GkSpawn copy-spawn handoff (minimal volatile stores).
#[inline(never)]
pub(crate) fn patch_copy_spawn_handoff_core(
    parent_pid: u32,
    child_pid: u32,
    resume_pc: u32,
    user_ra: u32,
    sp: u32,
    gp: u32,
    tp: u32,
    trap_a0: u32,
    callee_saved: UserCalleeSaved,
) {
    let (parent_base, child_base) = pcb_slot_bases_for_handoff(parent_pid, child_pid);
    gkostd::mm::guest::write_u32(parent_base + OFFSET_PCB_SAVED_PC, resume_pc);
    let parent_saved_regs = parent_base + OFFSET_PCB_SAVED_REGS;
    gkostd::mm::guest::write_u32(parent_saved_regs + 4, user_ra);
    gkostd::mm::guest::write_u32(parent_saved_regs + 8, sp);
    gkostd::mm::guest::write_u32(parent_saved_regs + 12, gp);
    gkostd::mm::guest::write_u32(parent_saved_regs + 16, tp);
    callee_saved.write_copy_spawn_parent_fields(parent_saved_regs, trap_a0);
    gkostd::mm::guest::write_u32(parent_base + OFFSET_PCB_STATE, POOL_PROCESS_STATE_BLOCKED);
    gkostd::mm::guest::write_u32(child_base + OFFSET_PCB_STATE, POOL_PROCESS_STATE_RUNNING);
    gkostd::mm::guest::write_u32(child_base + OFFSET_PCB_PARENT_PID, parent_pid);
}

/// PCB patch from a [`crate::softtrap::CopySpawnGprs`] snapshot (spawn fast path).
#[inline(never)]
pub fn patch_copy_spawn_handoff(parent_pid: u32, g: &crate::softtrap::CopySpawnGprs) {
    patch_copy_spawn_handoff_core(
        parent_pid,
        g.child_pid,
        g.resume_pc,
        g.ra,
        g.sp,
        g.gp,
        g.tp,
        g.trap_a0,
        g.callee_saved,
    )
}
