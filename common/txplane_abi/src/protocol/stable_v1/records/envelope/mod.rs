//! Frozen Envelope V1 call envelope + new-slot CONTEXT register ABI.
//!
//! On enter via `HCALL_CONTEXT`, the kernel clears GPRs then installs:
//! - `sp` = stack top
//! - `a0` = [`CallEnvelopeV1`] packet pointer (child-slot private; never a parent VA)
//! - `a1` = packet length (`CallEnvelopeV1::BYTE_LEN + args_len`)
//! - `a2` = `member_index` (from ContractTable)
//! - `a3` = `entry_id` (from CallRequest / ContractTable)
//! - `next_pc` = export entry VA (TxPlane kernel thin: each linked export acts as entry stub;
//!   unified multi-member domain stub lands with tech-point 6 prelink)
//!
//! Packet layout in the **child** slot:
//! ```text
//! [0, 4)  CallEnvelopeV1.caller_contract_handle
//! [4, …)  ABI args (ordinary bytes; demo: u32 addend)
//! ```

use crate::protocol::stable_v1::records::contract_table::CONTRACT_HANDLE_INVALID;

/// `ContextRecordV1.gpr` / RISC-V index for envelope pointer (`a0`).
pub const CALL_ENVELOPE_GPR_PTR: usize = 10;
/// Envelope length (`a1`).
pub const CALL_ENVELOPE_GPR_LEN: usize = 11;
/// Member index (`a2`).
pub const CALL_ENVELOPE_GPR_MEMBER_INDEX: usize = 12;
/// Entry id (`a3`).
pub const CALL_ENVELOPE_GPR_ENTRY_ID: usize = 13;

/// Paper / TxPlane kernel `CallEnvelopeV1` fixed head (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallEnvelopeV1 {
    /// Real caller member; root uses [`CONTRACT_HANDLE_INVALID`].
    pub caller_contract_handle: u32,
}

impl CallEnvelopeV1 {
    pub const BYTE_LEN: u32 = 4;

    #[inline]
    pub const fn root() -> Self {
        Self {
            caller_contract_handle: CONTRACT_HANDLE_INVALID,
        }
    }

    #[inline]
    pub const fn from_caller(caller_contract_handle: u32) -> Self {
        Self {
            caller_contract_handle,
        }
    }
}

/// Register quadruple installed into a fresh user context for §6 entry (T3-3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallEnvelopeRegs {
    /// `a0` — pointer to envelope packet in the **child** slot (0 if none).
    pub ptr: u32,
    /// `a1` — byte length of packet (`header + args`).
    pub len: u32,
    /// `a2` — `member_index`.
    pub member_index: u32,
    /// `a3` — `entry_id`.
    pub entry_id: u32,
}

impl CallEnvelopeRegs {
    #[inline]
    pub const fn empty(member_index: u32, entry_id: u32) -> Self {
        Self {
            ptr: 0,
            len: 0,
            member_index,
            entry_id,
        }
    }

    #[inline]
    pub const fn packet(ptr: u32, len: u32, member_index: u32, entry_id: u32) -> Self {
        Self {
            ptr,
            len,
            member_index,
            entry_id,
        }
    }
}

/// Guest slot offset for the call-envelope staging window (user-mapped boot prefix).
///
/// Lies after PAS0 (`0x80`); paper prefers heap base when `DomainLayout.heap` is
/// non-empty — TxPlane kernel micro keeps this fixed window for deterministic PMP.
pub const POOL_CALL_ENVELOPE_SLOT_OFFSET: u32 = 0xC0;
/// Max envelope packet size (header + args) in the staging window.
pub const POOL_CALL_ENVELOPE_MAX_BYTES: u32 = 0x100;

const _: () = assert!(core::mem::size_of::<CallEnvelopeV1>() == 4);
const _: () = assert!(POOL_CALL_ENVELOPE_SLOT_OFFSET >= 0xC0);
const _: () = assert!(POOL_CALL_ENVELOPE_SLOT_OFFSET + POOL_CALL_ENVELOPE_MAX_BYTES <= 0x1000);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpr_indices_match_riscv_abi() {
        assert_eq!(CALL_ENVELOPE_GPR_PTR, 10);
        assert_eq!(CALL_ENVELOPE_GPR_LEN, 11);
        assert_eq!(CALL_ENVELOPE_GPR_MEMBER_INDEX, 12);
        assert_eq!(CALL_ENVELOPE_GPR_ENTRY_ID, 13);
    }

    #[test]
    fn root_envelope_uses_invalid_caller() {
        let e = CallEnvelopeV1::root();
        assert_eq!(e.caller_contract_handle, CONTRACT_HANDLE_INVALID);
        assert_eq!(CallEnvelopeV1::BYTE_LEN, 4);
    }

    #[test]
    fn packet_len_includes_header() {
        let r = CallEnvelopeRegs::packet(0x1000, 4 + 4, 1, 0);
        assert_eq!(r.len, 8);
        assert_eq!(r.member_index, 1);
        assert_eq!(r.entry_id, 0);
    }
}
