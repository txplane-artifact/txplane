//! SoftTrap spawn/exit handoff views for GkSpawn PCB patch.

use kernel_abi::{contract_table::ContractTableEntryV1, gate::CallEnvelopeRegs};

use crate::{context::UserCalleeSaved, ipc::SpawnIpcArgs};

/// Copy-spawn handoff for GkSpawn PCB patch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopySpawnGprs {
    pub resume_pc: u32,
    pub ra: u32,
    pub sp: u32,
    pub gp: u32,
    pub tp: u32,
    pub child_pid: u32,
    /// Absolute user entry (`image_base + catalog entry_rva`).
    pub entry_pc: u32,
    /// Absolute sealed member stack pointer. Zero selects the legacy
    /// single-image slot-top derivation.
    pub entry_sp: u32,
    pub trap_a0: u32,
    pub spawn_ipc: SpawnIpcArgs,
    pub callee_saved: UserCalleeSaved,
    /// §6 envelope for child CONTEXT (`a0`/`a1`/`a2`).
    pub envelope: CallEnvelopeRegs,
    /// Complete preflight CTT0 binding.  It is compared byte-for-byte after
    /// Host image materialization and before the first child CONTEXT.
    pub binding: ContractTableEntryV1,
}
