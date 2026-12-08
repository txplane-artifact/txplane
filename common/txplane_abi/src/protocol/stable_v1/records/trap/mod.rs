//! Frozen Trap V1 interpreter → kernel mailbox (`TrapRecordV1`).
//!
//! Cause numbers match the trap ABI (`txplane_abi` / tech point 1):
//! `1..3` ecall class, `0x10..0x14` USER physical faults.

use crate::protocol::stable_v1::records::status::{
    STATUS_EFAULT, STATUS_UNKNOWN_KCALL, STATUS_USER_FAULT, STATUS_USER_PRIVILEGED_ECALL,
};

/// `TRAP_KCALL` — user KCALL after top-level buffer checks.
pub const TRAP_KCALL: u32 = 0x0000_0001;
/// `TRAP_USER_PRIVILEGED_ECALL` — USER issued an HCALL id.
pub const TRAP_USER_PRIVILEGED_ECALL: u32 = 0x0000_0002;
/// `TRAP_INVALID_KCALL` — `A7 == 0` or wrap-unsafe top-level buffers.
pub const TRAP_INVALID_KCALL: u32 = 0x0000_0003;
/// `TRAP_INVALID_BUFFER` — a KCALL top-level range failed `ValidRange`
/// (T1 §3.2). Continues the ecall-class block.
pub const TRAP_INVALID_BUFFER: u32 = 0x0000_0004;
/// `TRAP_ILLEGAL_INSTRUCTION`.
pub const TRAP_ILLEGAL_INSTRUCTION: u32 = 0x0000_0010;
/// `TRAP_INSTRUCTION_ACCESS` — bad fetch / NX page.
pub const TRAP_INSTRUCTION_ACCESS: u32 = 0x0000_0011;
/// `TRAP_LOAD_ACCESS`.
pub const TRAP_LOAD_ACCESS: u32 = 0x0000_0012;
/// `TRAP_STORE_ACCESS`.
pub const TRAP_STORE_ACCESS: u32 = 0x0000_0013;
/// `TRAP_BAD_JUMP` — illegal `jalr` target (HRAC / alignment).
pub const TRAP_BAD_JUMP: u32 = 0x0000_0014;

/// Cause codes written by the interpreter into [`TrapRecordV1::cause`].
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapCause {
    /// User KCALL (non-zero `A7` in KCALL namespace) after buffer checks.
    Kcall = TRAP_KCALL,
    /// User attempted an HCALL (`A7[31] = 1`).
    UserPrivilegedEcall = TRAP_USER_PRIVILEGED_ECALL,
    /// `A7 == 0` or otherwise invalid call id from USER.
    InvalidKcall = TRAP_INVALID_KCALL,
    /// A KCALL top-level input/output range failed `ValidRange`.
    InvalidBuffer = TRAP_INVALID_BUFFER,
    /// Illegal instruction (decoded insn word in `trap_value` when available).
    IllegalInstruction = TRAP_ILLEGAL_INSTRUCTION,
    /// Instruction fetch / execute access fault (fault VA in `trap_value`).
    InstructionAccess = TRAP_INSTRUCTION_ACCESS,
    /// Load access fault (fault VA in `trap_value`).
    LoadAccess = TRAP_LOAD_ACCESS,
    /// Store access fault (fault VA in `trap_value`).
    StoreAccess = TRAP_STORE_ACCESS,
    /// Bad jump / `jalr` target (candidate VA in `trap_value`).
    BadJump = TRAP_BAD_JUMP,
}

impl TrapCause {
    #[inline]
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            TRAP_KCALL => Some(Self::Kcall),
            TRAP_USER_PRIVILEGED_ECALL => Some(Self::UserPrivilegedEcall),
            TRAP_INVALID_KCALL => Some(Self::InvalidKcall),
            TRAP_INVALID_BUFFER => Some(Self::InvalidBuffer),
            TRAP_ILLEGAL_INSTRUCTION => Some(Self::IllegalInstruction),
            TRAP_INSTRUCTION_ACCESS => Some(Self::InstructionAccess),
            TRAP_LOAD_ACCESS => Some(Self::LoadAccess),
            TRAP_STORE_ACCESS => Some(Self::StoreAccess),
            TRAP_BAD_JUMP => Some(Self::BadJump),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Whether this is a USER physical-fault cause (`0x10`‥`0x14`).
    #[inline]
    pub const fn is_user_physical_fault(self) -> bool {
        matches!(
            self,
            Self::IllegalInstruction
                | Self::InstructionAccess
                | Self::LoadAccess
                | Self::StoreAccess
                | Self::BadJump
        )
    }

    /// Stable status for Phase E terminal user-errors (not used for normal `Kcall`).
    #[inline]
    pub const fn user_error_status(self) -> i32 {
        match self {
            Self::Kcall => STATUS_UNKNOWN_KCALL,
            Self::UserPrivilegedEcall => STATUS_USER_PRIVILEGED_ECALL,
            Self::InvalidKcall => STATUS_UNKNOWN_KCALL,
            Self::InvalidBuffer => STATUS_EFAULT,
            Self::IllegalInstruction
            | Self::InstructionAccess
            | Self::LoadAccess
            | Self::StoreAccess
            | Self::BadJump => STATUS_USER_FAULT,
        }
    }

    /// Whether this cause must end the transaction (no USER resume).
    #[inline]
    pub const fn is_terminal_user_error(self) -> bool {
        matches!(
            self,
            Self::UserPrivilegedEcall
                | Self::InvalidKcall
                | Self::InvalidBuffer
                | Self::IllegalInstruction
                | Self::InstructionAccess
                | Self::LoadAccess
                | Self::StoreAccess
                | Self::BadJump
        )
    }
}

/// SoftTrap / CallGate user resume PC from a stamped TrapRecord (T1 §2.3, T1-A1).
///
/// - KCALL / InvalidKcall / privileged ecall → `trap_pc + 4` (RV32IM, no C extension)
/// - USER physical faults → keep `trap_pc`
/// - `trap_pc == 0` → `mepc_fallback` **only at capture**; resume must not re-read `mepc`
#[inline]
pub const fn softtrap_resume_pc(trap_pc: u32, cause: u32, mepc_fallback: u32) -> u32 {
    if trap_pc == 0 {
        return mepc_fallback;
    }
    match TrapCause::from_u32(cause) {
        Some(c) if c.is_user_physical_fault() => trap_pc,
        _ => trap_pc.wrapping_add(4),
    }
}

/// 140-byte trap record at the control page (`TrapRecordV1`).
///
/// Written by the interpreter on user trap; read by the kernel via ordinary loads.
/// Does **not** carry SlotID / MemoryViewID / frame identity (those live in KernelState).
///
/// `trap_value` interpretation (trap ABI):
/// - `TRAP_KCALL`: **0** (call id from `gpr[a7]`)
/// - `TRAP_USER_PRIVILEGED_ECALL`: illegal HCALL id
/// - `TRAP_INVALID_KCALL`: 0
/// - `TRAP_ILLEGAL_INSTRUCTION`: raw insn word, or 0 if unread
/// - access faults: faulting VA
/// - `TRAP_BAD_JUMP`: candidate `jalr` target
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrapRecordV1 {
    pub cause: u32,
    /// PC of the trapping instruction. KCALL resume is `trap_pc + 4` (kernel decides).
    pub trap_pc: u32,
    /// Fault address, illegal call id, or other sideband (see module docs).
    pub trap_value: u32,
    /// Full GPR file; `gpr[0]` is always written as zero.
    pub gpr: [u32; 32],
}

impl TrapRecordV1 {
    pub const BYTE_LEN: usize = 140;

    /// Number of general-purpose registers captured in [`Self::gpr`].
    pub const GPR_COUNT: usize = 32;

    /// Byte offset of this record within the control page (fixed at page base).
    pub const PAGE_OFFSET: u32 = 0;

    #[inline]
    pub const fn control_page_address(control_page_va: u32) -> u32 {
        control_page_va.wrapping_add(Self::PAGE_OFFSET)
    }

    /// Build a record, forcing `x0` to zero as the ABI requires.
    pub fn new(cause: u32, trap_pc: u32, trap_value: u32, gpr: [u32; Self::GPR_COUNT]) -> Self {
        let mut record = Self {
            cause,
            trap_pc,
            trap_value,
            gpr,
        };
        record.gpr[0] = 0;
        record
    }

    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        for (index, value) in [self.cause, self.trap_pc, self.trap_value]
            .into_iter()
            .enumerate()
        {
            let offset = index * 4;
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (index, value) in self.gpr.iter().enumerate() {
            let offset = 12 + index * 4;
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
            *slot = word(3 + index);
        }
        Some(Self {
            cause: word(0),
            trap_pc: word(1),
            trap_value: word(2),
            gpr,
        })
    }
}

const _: () = assert!(core::mem::size_of::<TrapRecordV1>() == TrapRecordV1::BYTE_LEN);
const _: () = assert!(core::mem::align_of::<TrapRecordV1>() <= 4);
const _: () = assert!(TrapCause::Kcall as u32 == TRAP_KCALL);
const _: () = assert!(TrapCause::BadJump as u32 == TRAP_BAD_JUMP);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::stable_v1::records::status::{
        STATUS_EINVAL, STATUS_UNKNOWN_KCALL, STATUS_USER_FAULT, STATUS_USER_PRIVILEGED_ECALL,
        is_terminal_user_error_status,
    };

    #[test]
    fn trap_cause_to_halt_status_mapping() {
        assert_eq!(
            TrapCause::UserPrivilegedEcall.user_error_status(),
            STATUS_USER_PRIVILEGED_ECALL
        );
        assert_eq!(
            TrapCause::InvalidKcall.user_error_status(),
            STATUS_UNKNOWN_KCALL
        );
        assert_eq!(TrapCause::LoadAccess.user_error_status(), STATUS_USER_FAULT);
        assert_eq!(TrapCause::BadJump.user_error_status(), STATUS_USER_FAULT);
        assert!(TrapCause::UserPrivilegedEcall.is_terminal_user_error());
        assert!(!TrapCause::Kcall.is_terminal_user_error());
        assert!(is_terminal_user_error_status(STATUS_UNKNOWN_KCALL));
        assert!(is_terminal_user_error_status(STATUS_EINVAL));
    }

    #[test]
    fn cause_values_match_trap_abi() {
        assert_eq!(TRAP_KCALL, 1);
        assert_eq!(TRAP_USER_PRIVILEGED_ECALL, 2);
        assert_eq!(TRAP_INVALID_KCALL, 3);
        assert_eq!(TRAP_ILLEGAL_INSTRUCTION, 0x10);
        assert_eq!(TRAP_INSTRUCTION_ACCESS, 0x11);
        assert_eq!(TRAP_LOAD_ACCESS, 0x12);
        assert_eq!(TRAP_STORE_ACCESS, 0x13);
        assert_eq!(TRAP_BAD_JUMP, 0x14);
        for (v, cause) in [
            (1u32, TrapCause::Kcall),
            (2, TrapCause::UserPrivilegedEcall),
            (3, TrapCause::InvalidKcall),
            (4, TrapCause::InvalidBuffer),
            (0x10, TrapCause::IllegalInstruction),
            (0x11, TrapCause::InstructionAccess),
            (0x12, TrapCause::LoadAccess),
            (0x13, TrapCause::StoreAccess),
            (0x14, TrapCause::BadJump),
        ] {
            assert_eq!(TrapCause::from_u32(v), Some(cause));
            assert_eq!(cause.as_u32(), v);
        }
        assert_eq!(TrapCause::from_u32(5), None);
        assert_eq!(TrapCause::from_u32(0), None);
    }

    #[test]
    fn phase_e_cause_status_matrix() {
        assert!(TrapCause::UserPrivilegedEcall.is_terminal_user_error());
        assert!(TrapCause::InvalidKcall.is_terminal_user_error());
        assert!(TrapCause::LoadAccess.is_terminal_user_error());
        assert!(TrapCause::LoadAccess.is_user_physical_fault());
        assert!(!TrapCause::Kcall.is_terminal_user_error());
        assert_eq!(
            TrapCause::UserPrivilegedEcall.user_error_status(),
            STATUS_USER_PRIVILEGED_ECALL
        );
        assert_eq!(
            TrapCause::InvalidKcall.user_error_status(),
            STATUS_UNKNOWN_KCALL
        );
        assert_eq!(
            TrapCause::IllegalInstruction.user_error_status(),
            STATUS_USER_FAULT
        );
        assert_eq!(TrapCause::BadJump.user_error_status(), STATUS_USER_FAULT);
    }

    #[test]
    fn softtrap_resume_pc_kcall_plus_4_ignores_mepc() {
        let trap_pc = 0x1000_0040;
        let bogus_mepc = 0xDEAD_BEEF;
        assert_eq!(
            softtrap_resume_pc(trap_pc, TrapCause::Kcall.as_u32(), bogus_mepc),
            trap_pc.wrapping_add(4)
        );
        assert_eq!(
            softtrap_resume_pc(trap_pc, TrapCause::InvalidKcall.as_u32(), bogus_mepc),
            trap_pc.wrapping_add(4)
        );
        assert_eq!(
            softtrap_resume_pc(trap_pc, TrapCause::UserPrivilegedEcall.as_u32(), bogus_mepc),
            trap_pc.wrapping_add(4)
        );
    }

    #[test]
    fn softtrap_resume_pc_fault_keeps_trap_pc() {
        let fault_pc = 0x1000_0080;
        assert_eq!(
            softtrap_resume_pc(fault_pc, TrapCause::LoadAccess.as_u32(), 0),
            fault_pc
        );
        assert_eq!(
            softtrap_resume_pc(fault_pc, TrapCause::BadJump.as_u32(), 0x1111),
            fault_pc
        );
    }

    #[test]
    fn softtrap_resume_pc_zero_trap_pc_uses_fallback_at_capture() {
        assert_eq!(
            softtrap_resume_pc(0, TrapCause::Kcall.as_u32(), 0x2000_0100),
            0x2000_0100
        );
    }

    #[test]
    fn trap_record_layout() {
        assert_eq!(core::mem::offset_of!(TrapRecordV1, cause), 0);
        assert_eq!(core::mem::offset_of!(TrapRecordV1, trap_pc), 4);
        assert_eq!(core::mem::offset_of!(TrapRecordV1, trap_value), 8);
        assert_eq!(core::mem::offset_of!(TrapRecordV1, gpr), 12);
    }
}
