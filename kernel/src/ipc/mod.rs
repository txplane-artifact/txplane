//! Copy IPC: spawn stamps parent result buffers into the child PCB; exit copies
//! the child blob back under M-mode (PCB window checks, not shared-grant).

use kernel_abi::pool_process::IpcContext;

use crate::pmp;

/// Spawn-time IPC buffer descriptors (`KCALL_CALL` result window).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpawnIpcArgs {
    pub result_buf: u32,
    pub result_buf_len: u32,
    pub result_len_ptr: u32,
    /// Parent view against which the Gate validated `result_buf/result_buf_len`
    /// before stamping the trusted KCALL TrapRecord.
    pub source_view_id: u32,
}

impl SpawnIpcArgs {
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.result_buf == 0
    }
}

/// IPC validation / copy failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcError {
    InvalidArg,
    Fault,
}

/// Stamps spawn IPC into the child PCB (trusted copy-spawn fast path; no buffer checks).
pub fn stamp_spawn_ipc(child_pid: u32, args: SpawnIpcArgs) {
    if args.is_empty() {
        return;
    }
    let _ = stamp_ipc_into_pcb(child_pid, args);
}

/// Copies child exit payload into the parent buffer stamped at spawn (M-mode copy).
pub(crate) fn copy_prepared_exit(child_pid: u32, parent_pid: u32, bytes: &[u8]) -> Result<(), IpcError> {
    if bytes.is_empty() {
        return Ok(());
    }
    let result_len = bytes.len() as u32;
    let Some(child_pcb) = crate::pcb::read_pcb(child_pid) else {
        return Err(IpcError::Fault);
    };
    if child_pcb.ipc.result_buf == 0 {
        return Err(IpcError::InvalidArg);
    }

    let result_buf = child_pcb.ipc.result_buf;
    let result_buf_cap = child_pcb.ipc.result_buf_len;
    let result_len_ptr = child_pcb.ipc.result_len_ptr;
    if result_buf == 0 || result_buf_cap == 0 {
        return Err(IpcError::InvalidArg);
    }
    let nbytes = result_len;
    let Some(parent_ctx) = crate::slot_context::get(parent_pid) else {
        return Err(IpcError::Fault);
    };
    let (trusted_result_buf, trusted_result_cap) = parent_ctx.result_window();
    // The per-slot context retains the ViewID and a2/a3 window from the exact
    // trusted TrapRecord accepted at CALL entry. RETURN may legitimately see a
    // new ViewID after convergence, so bind the PCB copy destination back to
    // that saved tuple, then require a live parent view and coarse slot bounds.
    if crate::slot_context::source_view_id(parent_pid) == 0
        || result_buf != trusted_result_buf
        || result_buf_cap != trusted_result_cap
        || crate::hcall::view_id_for_pid(parent_pid) == 0
        || !pmp::slot_contains_range(parent_pid, result_buf, nbytes)
    {
        return Err(IpcError::Fault);
    }
    gkostd::mm::guest::copy_out(result_buf, bytes).map_err(|()| IpcError::Fault)?;
    write_result_len_on_slot(parent_pid, result_len_ptr, nbytes)
}

fn stamp_ipc_into_pcb(child_pid: u32, args: SpawnIpcArgs) -> Result<(), IpcError> {
    if !kernel_abi::pool_layout::is_valid_user_pid(child_pid) {
        return Err(IpcError::Fault);
    }
    crate::pool_probe::patch_process_ipc_volatile(
        child_pid,
        IpcContext {
            result_buf: args.result_buf,
            result_buf_len: args.result_buf_len,
            result_len_ptr: args.result_len_ptr,
            ..Default::default()
        },
    );
    Ok(())
}

fn write_result_len_on_slot(parent_pid: u32, result_len_ptr: u32, len: u32) -> Result<(), IpcError> {
    if result_len_ptr == 0 {
        return Ok(());
    }
    if !pmp::slot_contains_range(parent_pid, result_len_ptr, 4) {
        return Err(IpcError::Fault);
    }
    gkostd::mm::guest::write_u32(result_len_ptr, len);
    Ok(())
}
