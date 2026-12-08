//! TxPlane Demo V1 deterministic Gas schedule.
//!
//! These values are protocol inputs, not measurements of host wall time.  The
//! interpreter freezes this schedule when a transaction meter is armed and uses
//! checked arithmetic before entering any HCALL implementation.

/// Every RV32 instruction, including `ecall`, pays this before execution.
pub const GAS_INSTRUCTION_BASE: u64 = 1;

/// Fixed HCALL costs for the non-compute families.
pub const GAS_HCALL_CONTEXT_BASE: u64 = 5;
pub const GAS_HCALL_MEMORY_BASE: u64 = 5;
pub const GAS_HCALL_STATE_IMPORT_BASE: u64 = 5;
pub const GAS_HCALL_STATE_READ_BASE: u64 = 10;
pub const GAS_HCALL_STATE_READ_BYTE: u64 = 1;
pub const GAS_HCALL_EFFECT_BASE: u64 = super::ledger::HCALL_EFFECT_FEE_UNITS;

/// Compute gas formula coefficients for the Demo V1 profile.
pub const GAS_SHA256_BASE: u64 = 20;
pub const GAS_SHA256_BLOCK: u64 = 5;
pub const GAS_BLAKE2S_BASE: u64 = 20;
pub const GAS_BLAKE2S_BLOCK: u64 = 5;
pub const GAS_BLS_VERIFY_BASE: u64 = 50_000;
pub const GAS_BLS_VERIFY_MESSAGE_BYTE: u64 = 2;
pub const GAS_ED25519_VERIFY_BASE: u64 = 10_000;
pub const GAS_ED25519_VERIFY_MESSAGE_BYTE: u64 = 1;

/// A checked `base + coefficient * units` fee formula.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GasLinearCostV1 {
    pub base: u64,
    pub coefficient: u64,
}

impl GasLinearCostV1 {
    #[inline]
    pub const fn checked_cost(self, units: u64) -> Option<u64> {
        let Some(variable) = self.coefficient.checked_mul(units) else {
            return None;
        };
        self.base.checked_add(variable)
    }
}

#[inline]
const fn ceil_div_64(value: u64) -> Option<u64> {
    let Some(with_padding) = value.checked_add(63) else {
        return None;
    };
    Some(with_padding / 64)
}

/// SHA-256 charges padded 64-byte blocks: `ceil((message_len + 9) / 64)`.
#[inline]
pub const fn sha256_cost(message_len: u64) -> Option<u64> {
    let Some(padded) = message_len.checked_add(9) else {
        return None;
    };
    let Some(blocks) = ceil_div_64(padded) else {
        return None;
    };
    GasLinearCostV1 {
        base: GAS_SHA256_BASE,
        coefficient: GAS_SHA256_BLOCK,
    }
    .checked_cost(blocks)
}

/// BLAKE2s charges at least one 64-byte block.
#[inline]
pub const fn blake2s_cost(message_len: u64) -> Option<u64> {
    let Some(blocks) = ceil_div_64(message_len) else {
        return None;
    };
    GasLinearCostV1 {
        base: GAS_BLAKE2S_BASE,
        coefficient: GAS_BLAKE2S_BLOCK,
    }
    .checked_cost(if blocks == 0 { 1 } else { blocks })
}

#[inline]
pub const fn state_read_cost(byte_len: u64) -> Option<u64> {
    GasLinearCostV1 {
        base: GAS_HCALL_STATE_READ_BASE,
        coefficient: GAS_HCALL_STATE_READ_BYTE,
    }
    .checked_cost(byte_len)
}

#[inline]
pub const fn bls_verify_cost(message_len: u64) -> Option<u64> {
    GasLinearCostV1 {
        base: GAS_BLS_VERIFY_BASE,
        coefficient: GAS_BLS_VERIFY_MESSAGE_BYTE,
    }
    .checked_cost(message_len)
}

#[inline]
pub const fn ed25519_verify_cost(message_len: u64) -> Option<u64> {
    GasLinearCostV1 {
        base: GAS_ED25519_VERIFY_BASE,
        coefficient: GAS_ED25519_VERIFY_MESSAGE_BYTE,
    }
    .checked_cost(message_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_boundaries_follow_frozen_formulas() {
        assert_eq!(sha256_cost(0), Some(25));
        assert_eq!(sha256_cost(55), Some(25));
        assert_eq!(sha256_cost(56), Some(30));
        assert_eq!(blake2s_cost(0), Some(25));
        assert_eq!(blake2s_cost(64), Some(25));
        assert_eq!(blake2s_cost(65), Some(30));
    }

    #[test]
    fn fee_arithmetic_never_wraps() {
        assert_eq!(sha256_cost(u64::MAX), None);
        assert_eq!(blake2s_cost(u64::MAX), None);
        assert_eq!(
            GasLinearCostV1 {
                base: 1,
                coefficient: u64::MAX,
            }
            .checked_cost(2),
            None
        );
    }
}
